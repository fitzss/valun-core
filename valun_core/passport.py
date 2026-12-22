"""Portable Owner-Sovereign Economic Passport (`valun_core/passport.py`).

Pure Python 3.12+ standard library only. Built strictly above the frozen
`v1.1.0-surety-verified` cryptographic core:

- Seals `.valun` passports inside `VALUNPQ1` Hybrid `X25519 + ML-KEM-768` +
  `AES-256-GCM` envelopes via `valun_core.pq_hybrid_envelope` with a strict
  fail-closed downgrade guard rejecting legacy `VALUNENC1` payloads.
- Enforces `$0` fail-closed default caps (`root_cap=0`, `per_tx_cap=0`,
  `daily_cap=0`, `allowed_domains=()`, `allowed_schemes=("https",)`).
- Never stores the owner's signing key inside a `.valun` file or SQLite state.
- Holds the root agent's signing secret strictly inside an `IsolatedSigner`
  closure with zero public key-export attributes or methods.
- All Schnorr signatures delegate to `surety_kernel.schnorr_sign_ergo` (hedged
  nonces via `schnorr.hedged_nonce_scalar`); all Pedersen balance commitments
  derive blinding scalars via `hedged_nonce_scalar`.
- Persists monotonic anti-rollback state in SQLite WAL (`synchronous=FULL`,
  `BEGIN IMMEDIATE`), rejecting stale `policy_seq`, stale `state_seq`,
  decreased `total_spent`, same-sequence forks, and unauthenticated unfreezes.
"""

from __future__ import annotations

import copy
import errno
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import tempfile
import threading
import time
import weakref
from collections import deque
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .cbor import DEFAULT_MAX_JSON_DEPTH, JsonDepthError, blake2b256, check_json_depth, jcs_encode
from .pq_hybrid_envelope import (
    ENVELOPE_MAGIC,
    ENVELOPE_OVERHEAD_BYTES,
    MODE_SQLITE_SNAPSHOT,
    EnvelopeAuthenticationError,
    HybridKeyPair,
    derive_hybrid_keypair_from_seed,
    generate_hybrid_keypair,
    open_hybrid_envelope,
    seal_hybrid_envelope,
)
from .schnorr import KeyPair, N, decode_point, hedged_nonce_scalar
from .surety_kernel import ValunBearerWarrant, schnorr_sign_ergo, schnorr_verify_ergo
from .zk_credit_bureau import BlindCreditCredential
from .zk_privacy import pedersen_commit as _pedersen_commit

PASSPORT_SCHEMA = "valun-passport/1"
POLICY_SCHEMA = "valun-passport-policy/1"
STATE_DOMAIN_TAG = "valun-passport-state/1"
SNAPSHOT_DOMAIN_TAG = "valun-passport-snapshot/1"
CREDIT_HANDLE_DOMAIN_TAG = "valun-credit-handle/1"
PASSPORT_ENVELOPE_AAD = b"valun-passport/1:"
LEGACY_ENVELOPE_MAGIC = b"VALUNENC1"

ALLOWED_UNITS: tuple[str, ...] = ("USD_CENTS", "SATS", "ATOMIC")
DEFAULT_ALLOWED_SCHEMES: tuple[str, ...] = ("https",)
MAX_I63 = (1 << 63) - 1
X402_SEQ_WINDOW = 64
X402_SEQ_MASK64 = (1 << 64) - 1
MAX_PASSPORT_PLAINTEXT_BYTES = 4 * 1024 * 1024
MAX_PASSPORT_ENVELOPE_BYTES = MAX_PASSPORT_PLAINTEXT_BYTES + ENVELOPE_OVERHEAD_BYTES
MAX_ALLOWED_DOMAINS = 256
MAX_ALLOWED_SCHEMES = 16
MAX_DELEGATION_DEPTH = 3
MAX_DELEGATION_DEPTH_LIMIT = MAX_DELEGATION_DEPTH
MAX_RAW_WAL_WRITER_HANDLES = 1
WAL_CONTENTION_CLIFF_HANDLES = 8
MIN_DAILY_WINDOW_SEC = 60
MAX_DAILY_WINDOW_SEC = 31_536_000

_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+$")
_DOMAIN_ALLOWED_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,15}\Z")
_ATOMIC_STR_RE = re.compile(r"^(0|[1-9][0-9]*)\Z")

_ZERO_HEX32 = "00" * 32


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PassportError(ValueError):
    """Base error for `.valun` passport operations."""

    def __init__(self, message: str, error_code: str = "E_PASSPORT") -> None:
        super().__init__(message)
        self.error_code = error_code


class PassportDowngradeError(PassportError):
    """Raised when an envelope attempts downgrade away from `VALUNPQ1` (e.g. `VALUNENC1`)."""

    def __init__(self, message: str = "downgrade away from VALUNPQ1 rejected") -> None:
        super().__init__(message, error_code="E_DOWNGRADE_REJECTED")


class PassportAuthError(PassportError):
    """Raised on `VALUNPQ1` authentication, magic, mode, or signature verification failure."""

    def __init__(self, message: str, error_code: str = "E_ENVELOPE_AUTH") -> None:
        super().__init__(message, error_code=error_code)


class PassportValidationError(PassportError):
    """Raised on schema, domain, range, or invariant violation."""

    def __init__(self, message: str, error_code: str = "E_INVALID_PASSPORT") -> None:
        super().__init__(message, error_code=error_code)


class PassportRollbackError(PassportError):
    """Raised when an imported/mounted snapshot attempts rollback or same-sequence fork."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_ROLLBACK_REJECTED")


# ---------------------------------------------------------------------------
# Strict Parsing & Canonical Validators
# ---------------------------------------------------------------------------


def _reject_float(raw: str) -> Any:
    raise PassportValidationError(f"floating-point literal {raw!r} forbidden", error_code="E_FLOAT_FORBIDDEN")


def _reject_constant(raw: str) -> Any:
    raise PassportValidationError(f"non-standard JSON constant {raw!r} forbidden", error_code="E_FLOAT_FORBIDDEN")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise PassportValidationError(f"duplicate JSON key {key!r}", error_code="E_DUPLICATE_KEY")
        out[key] = val
    return out


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _assert_no_json_surrogates(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _SURROGATE_RE.search(cur) is not None:
                raise PassportValidationError(
                    "malformed JSON: lone UTF-16 surrogate not allowed",
                    error_code="E_PARSE_ERROR",
                )
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


def strict_json_loads_bytes(
    raw: bytes,
    *,
    max_bytes: int = MAX_PASSPORT_PLAINTEXT_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> Any:
    """Decode strict UTF-8 JSON with size and depth ceilings, rejecting floats, NaN/Inf, and duplicate keys."""
    if not isinstance(raw, (bytes, bytearray)):
        raise PassportValidationError("JSON input must be bytes", error_code="E_PARSE_ERROR")
    if len(raw) > max_bytes:
        raise PassportValidationError(
            f"payload length {len(raw)} exceeds ceiling {max_bytes}",
            error_code="E_REQUEST_TOO_LARGE",
        )
    raw_bytes = bytes(raw)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PassportValidationError("payload is not valid UTF-8", error_code="E_PARSE_ERROR") from exc
    try:
        check_json_depth(text, max_depth=max_depth)
    except JsonDepthError as exc:
        raise PassportValidationError(str(exc), error_code="E_JSON_DEPTH") from exc
    try:
        obj = json.loads(
            text,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except PassportValidationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise PassportValidationError(f"malformed JSON: {exc}", error_code="E_PARSE_ERROR") from exc
    if b"\\u" in raw_bytes or b"\\U" in raw_bytes:
        _assert_no_json_surrogates(obj)
    return obj


def domain_digest(tag: str, obj: Any) -> bytes:
    """Compute `BLAKE2b256(UTF8(tag) || 0x00 || jcs_encode(obj))`."""
    tag_bytes = tag.encode("utf-8")
    if b"\x00" in tag_bytes:
        raise ValueError("domain tag must not contain NUL byte")
    return blake2b256(tag_bytes + b"\x00" + jcs_encode(obj))


def require_closed_keys(obj: Any, *, allowed: set[str], required: set[str], context: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise PassportValidationError(f"{context} must be a JSON object")
    keys = set(obj.keys())
    unknown = sorted(keys - allowed)
    if unknown:
        raise PassportValidationError(f"{context} contains unknown field(s): {unknown}", error_code="E_UNKNOWN_FIELD")
    missing = sorted(required - keys)
    if missing:
        raise PassportValidationError(f"{context} missing required field(s): {missing}", error_code="E_MISSING_FIELD")
    return obj


def validate_hex(value: Any, nbytes: int, name: str) -> str:
    if not isinstance(value, str):
        raise PassportValidationError(f"{name} must be a hex string")
    expected_len = nbytes * 2
    if len(value) != expected_len or not _LOWER_HEX_RE.match(value):
        raise PassportValidationError(f"{name} must be {expected_len} lowercase hex chars")
    return value


def validate_pubkey_hex(value: Any, name: str = "pubkey") -> str:
    hex_str = validate_hex(value, 33, name)
    try:
        decode_point(bytes.fromhex(hex_str))
    except Exception as exc:
        raise PassportValidationError(f"{name} is not a valid compressed secp256k1 point: {exc}") from exc
    return hex_str


def validate_sig_hex(value: Any, name: str = "signature") -> str:
    return validate_hex(value, 65, name)


def validate_u63(value: Any, name: str, *, lo: int = 0, hi: int = MAX_I63) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PassportValidationError(f"{name} must be an integer")
    if value < lo or value > hi:
        raise PassportValidationError(f"{name}={value} outside [{lo}, {hi}]")
    return value


def parse_atomic_int_str(value: Any, *, allow_zero: bool = True, name: str = "amount") -> int:
    """Parse canonical base-10 integer string in `[0|1, 2^63 - 1]`."""
    if not isinstance(value, str) or not _ATOMIC_STR_RE.match(value):
        raise PassportValidationError(
            f"{name} must be a canonical non-negative base-10 integer string",
            error_code="E_INVALID_ATOMIC_STR",
        )
    if len(value) > 20:
        raise PassportValidationError(f"{name} exceeds 63-bit integer range", error_code="E_ATOMIC_RANGE")
    parsed = int(value)
    lo = 0 if allow_zero else 1
    if parsed < lo or parsed > MAX_I63:
        raise PassportValidationError(f"{name}={parsed} outside [{lo}, {MAX_I63}]", error_code="E_ATOMIC_RANGE")
    return parsed


def normalize_domain(domain: Any) -> str:
    """Strictly validate and normalize an ASCII FQDN (rejects spoofing characters & whitespace)."""
    if not isinstance(domain, str) or not domain:
        raise PassportValidationError("domain must be a non-empty string", error_code="E_INVALID_DOMAIN")
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in domain):
        raise PassportValidationError(
            f"domain {domain!r} contains whitespace, control, or non-ASCII characters",
            error_code="E_INVALID_DOMAIN",
        )
    if not _DOMAIN_ALLOWED_RE.match(domain):
        raise PassportValidationError(f"domain {domain!r} contains forbidden characters", error_code="E_INVALID_DOMAIN")
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        raise PassportValidationError(f"domain {domain!r} has invalid dot placement", error_code="E_INVALID_DOMAIN")
    lower = domain.lower()
    for label in lower.split("."):
        if not _DOMAIN_LABEL_RE.match(label):
            raise PassportValidationError(f"domain {domain!r} has invalid label {label!r}", error_code="E_INVALID_DOMAIN")
    return lower


def normalize_scheme(scheme: Any) -> str:
    """Strictly validate and normalize a URL/payment scheme."""
    if not isinstance(scheme, str) or not _SCHEME_RE.match(scheme):
        raise PassportValidationError(f"invalid scheme {scheme!r}", error_code="E_INVALID_SCHEME")
    return scheme.lower()


def parse_target_url(url: Any) -> tuple[str, str]:
    """Parse a target URL strictly, rejecting userinfo, backslashes, control chars, and bad hosts."""
    if not isinstance(url, str) or not (1 <= len(url) <= 2048):
        raise PassportValidationError("url must be a string of length 1..2048", error_code="E_INVALID_URL")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url) or "\\" in url:
        raise PassportValidationError("url contains forbidden control character or backslash", error_code="E_INVALID_URL")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise PassportValidationError(f"malformed url: {exc}", error_code="E_INVALID_URL") from exc
    if not parts.scheme or not parts.netloc:
        raise PassportValidationError("url must include scheme and host", error_code="E_INVALID_URL")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise PassportValidationError("url userinfo is forbidden", error_code="E_INVALID_URL")
    if "[" in parts.netloc or "]" in parts.netloc:
        raise PassportValidationError("IPv6 literal host is forbidden", error_code="E_INVALID_URL")
    try:
        port = parts.port
    except ValueError as exc:
        raise PassportValidationError(f"invalid url port: {exc}", error_code="E_INVALID_URL") from exc
    if port is not None and not (1 <= port <= 65535):
        raise PassportValidationError("url port out of range", error_code="E_INVALID_URL")
    scheme = normalize_scheme(parts.scheme)
    host = normalize_domain(parts.hostname or "")
    expected_netloc = f"{host}:{port}" if port is not None else host
    if parts.netloc.lower() != expected_netloc:
        raise PassportValidationError("url netloc mismatch", error_code="E_INVALID_URL")
    return scheme, host


def normalize_domain_list(domains: Any, *, name: str = "allowed_domains") -> tuple[str, ...]:
    if not isinstance(domains, (list, tuple)):
        raise PassportValidationError(f"{name} must be a list of domains")
    if len(domains) > MAX_ALLOWED_DOMAINS:
        raise PassportValidationError(f"{name} exceeds max {MAX_ALLOWED_DOMAINS} entries")
    seen: set[str] = set()
    for item in domains:
        seen.add(normalize_domain(item))
    return tuple(sorted(seen))


def normalize_scheme_list(schemes: Any, *, name: str = "allowed_schemes") -> tuple[str, ...]:
    if not isinstance(schemes, (list, tuple)):
        raise PassportValidationError(f"{name} must be a list of schemes")
    if len(schemes) > MAX_ALLOWED_SCHEMES:
        raise PassportValidationError(f"{name} exceeds max {MAX_ALLOWED_SCHEMES} entries")
    seen: set[str] = set()
    for item in schemes:
        seen.add(normalize_scheme(item))
    return tuple(sorted(seen))


def _sk_to_int(key: KeyPair | bytes | int) -> tuple[int, bytes]:
    if isinstance(key, KeyPair):
        sk_bytes = key.secret_bytes
        pk_bytes = key.pubkey
    elif isinstance(key, (bytes, bytearray)):
        if len(key) != 32:
            raise PassportValidationError("secret key must be 32 bytes")
        kp = KeyPair.from_secret(bytes(key))
        sk_bytes, pk_bytes = kp.secret_bytes, kp.pubkey
    elif isinstance(key, int) and not isinstance(key, bool):
        if not (1 <= key < N):
            raise PassportValidationError("secret scalar out of range [1, N-1]")
        kp = KeyPair.from_secret(key.to_bytes(32, "big"))
        sk_bytes, pk_bytes = kp.secret_bytes, kp.pubkey
    else:
        raise PassportValidationError("invalid secret key type")
    return int.from_bytes(sk_bytes, "big"), pk_bytes


def _resolve_pq_recipient(
    recipient: HybridKeyPair | tuple[bytes, bytes],
) -> tuple[bytes, bytes]:
    if isinstance(recipient, HybridKeyPair):
        return recipient.x25519_pk, recipient.mlkem768_ek
    if isinstance(recipient, tuple) and len(recipient) == 2:
        return bytes(recipient[0]), bytes(recipient[1])
    raise PassportValidationError("recipient must be HybridKeyPair or (x25519_pk32, mlkem768_ek1184)")


def write_bytes_atomic(path: Path | str, data: bytes, *, mode: int = 0o600) -> Path:
    """Write bytes atomically via temp file + fsync + os.replace, preserving symlinks."""
    raw_target = Path(path)
    try:
        target = raw_target.resolve(strict=False)
    except RuntimeError as exc:
        raise OSError(errno.ELOOP, "too many levels of symbolic links", str(raw_target)) from exc
    if target.is_symlink():
        raise OSError(errno.ELOOP, "too many levels of symbolic links", str(raw_target))
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.tmp-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.chmod(tmp_name, mode)
        except OSError:
            pass
        os.replace(tmp_name, target)
        try:
            os.chmod(target, mode)
        except OSError:
            pass
    finally:
        Path(tmp_name).unlink(missing_ok=True)
    return target


# ---------------------------------------------------------------------------
# Isolated Root Signer (Closure-Backed, Zero Key-Export Surface)
# ---------------------------------------------------------------------------


class IsolatedSigner:
    """Holds `root_agent_sk` strictly inside a private closure with zero export API."""

    __slots__ = ("pubkey_bytes", "pubkey_hex", "_sign_fn", "_commit_fn", "_seal_fn")

    def __init__(self, secret_bytes32: bytes, expected_pubkey33: bytes | None = None) -> None:
        if not isinstance(secret_bytes32, (bytes, bytearray)) or len(secret_bytes32) != 32:
            raise PassportValidationError("root secret must be exactly 32 bytes")
        kp = KeyPair.from_secret(bytes(secret_bytes32))
        if expected_pubkey33 is not None and not hmac.compare_digest(kp.pubkey, expected_pubkey33):
            raise PassportAuthError("root_agent_secret does not match root_agent_pubkey", error_code="E_KEY_MISMATCH")

        _sk_bytes = bytes(kp.secret_bytes)
        _sk_int = int.from_bytes(_sk_bytes, "big")
        _pk_bytes = bytes(kp.pubkey)
        _secret_hex = _sk_bytes.hex()

        def _sign(digest32: bytes, context: bytes) -> bytes:
            if not isinstance(digest32, (bytes, bytearray)) or len(digest32) != 32:
                raise PassportValidationError("digest32 must be 32 bytes")
            # Always delegates to hedged-nonce schnorr_sign_ergo (zero unhedged randomness).
            return schnorr_sign_ergo(_sk_int, bytes(digest32), aux_seed=bytes(context))

        def _commit(value: int, context: bytes) -> str:
            validate_u63(value, "pedersen_value")
            blinding = hedged_nonce_scalar(
                _sk_bytes,
                _pk_bytes,
                bytes(context) + value.to_bytes(8, "big"),
                domain=b"valun/passport-pedersen/1",
            )
            c_bytes, _ = _pedersen_commit(value, blinding)
            return c_bytes.hex()

        def _seal_envelope(
            public_payload: dict[str, Any],
            recipient_x25519_pk: bytes,
            recipient_mlkem768_ek: bytes,
            state_dek32: bytes | None,
            backend: str,
        ) -> bytes:
            full = dict(public_payload)
            full["root_agent_secret_hex"] = _secret_hex
            raw_pt = jcs_encode(full)
            if len(raw_pt) > MAX_PASSPORT_PLAINTEXT_BYTES:
                raise PassportValidationError("passport plaintext exceeds 4 MiB ceiling")
            return seal_hybrid_envelope(
                raw_pt,
                recipient_x25519_pk,
                recipient_mlkem768_ek,
                aad=PASSPORT_ENVELOPE_AAD,
                mode=MODE_SQLITE_SNAPSHOT,
                state_dek32=state_dek32,
                backend=backend,
            )

        self.pubkey_bytes: bytes = _pk_bytes
        self.pubkey_hex: str = _pk_bytes.hex()
        self._sign_fn = _sign
        self._commit_fn = _commit
        self._seal_fn = _seal_envelope

    def sign_digest(self, digest32: bytes, *, context: bytes = b"") -> bytes:
        return self._sign_fn(digest32, context)

    def sign_object(self, domain_tag: str, unsigned_obj: dict[str, Any]) -> str:
        digest = domain_digest(domain_tag, unsigned_obj)
        return self._sign_fn(digest, domain_tag.encode("utf-8")).hex()

    def pedersen_commit(self, value: int, *, context: bytes) -> str:
        return self._commit_fn(value, context)

    def seal_passport_payload(
        self,
        public_payload: dict[str, Any],
        recipient: HybridKeyPair | tuple[bytes, bytes],
        *,
        state_dek32: bytes | None = None,
        backend: str = "auto",
    ) -> bytes:
        rx_pk, r_ek = _resolve_pq_recipient(recipient)
        return self._seal_fn(public_payload, rx_pk, r_ek, state_dek32, backend)

    def __repr__(self) -> str:
        return f"IsolatedSigner(pubkey={self.pubkey_hex[:12]}...)"


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OwnerPolicy:
    """Owner-signed hard-cap policy (`valun-passport-policy/1`). Fail-closed `$0` defaults."""

    passport_id: str
    owner_pubkey: str
    root_agent_pubkey: str
    issued_at: int
    owner_signature: str
    policy_seq: int = 0
    unit: str = "USD_CENTS"
    root_cap: int = 0
    per_tx_cap: int = 0
    daily_cap: int = 0
    daily_window_sec: int = 86_400
    allowed_domains: tuple[str, ...] = ()
    allowed_schemes: tuple[str, ...] = DEFAULT_ALLOWED_SCHEMES
    kill_switch: bool = False
    max_delegation_depth: int = MAX_DELEGATION_DEPTH
    expires_at: int | None = None
    allow_batch_ttl_override: bool = False

    def unsigned_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": POLICY_SCHEMA,
            "passport_id": self.passport_id,
            "owner_pubkey": self.owner_pubkey,
            "root_agent_pubkey": self.root_agent_pubkey,
            "policy_seq": self.policy_seq,
            "unit": self.unit,
            "root_cap": self.root_cap,
            "per_tx_cap": self.per_tx_cap,
            "daily_cap": self.daily_cap,
            "daily_window_sec": self.daily_window_sec,
            "allowed_domains": list(self.allowed_domains),
            "allowed_schemes": list(self.allowed_schemes),
            "kill_switch": self.kill_switch,
            "max_delegation_depth": self.max_delegation_depth,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }
        if self.allow_batch_ttl_override:
            out["allow_batch_ttl_override"] = True
        return out

    def to_dict(self) -> dict[str, Any]:
        out = self.unsigned_dict()
        out["owner_signature"] = self.owner_signature
        return out

    def signing_digest(self) -> bytes:
        return domain_digest(POLICY_SCHEMA, self.unsigned_dict())

    def verify_signature(self, expected_owner_pubkey: str | None = None) -> None:
        if expected_owner_pubkey is not None and not hmac.compare_digest(self.owner_pubkey, expected_owner_pubkey):
            raise PassportAuthError("policy owner_pubkey mismatch", error_code="E_POLICY_SIG")
        sig = bytes.fromhex(self.owner_signature)
        pk = bytes.fromhex(self.owner_pubkey)
        if not schnorr_verify_ergo(sig, self.signing_digest(), pk):
            raise PassportAuthError("invalid owner signature on passport policy", error_code="E_POLICY_SIG")

    @classmethod
    def sign_new(
        cls,
        owner_key: KeyPair | bytes | int,
        *,
        passport_id: str,
        root_agent_pubkey: str,
        policy_seq: int = 0,
        unit: str = "USD_CENTS",
        root_cap: int = 0,
        per_tx_cap: int = 0,
        daily_cap: int = 0,
        daily_window_sec: int = 86_400,
        allowed_domains: list[str] | tuple[str, ...] = (),
        allowed_schemes: list[str] | tuple[str, ...] = DEFAULT_ALLOWED_SCHEMES,
        kill_switch: bool = False,
        max_delegation_depth: int = MAX_DELEGATION_DEPTH,
        issued_at: int | None = None,
        expires_at: int | None = None,
        allow_batch_ttl_override: bool = False,
    ) -> OwnerPolicy:
        sk_int, owner_pk_bytes = _sk_to_int(owner_key)
        owner_pk_hex = owner_pk_bytes.hex()
        pid = validate_hex(passport_id, 32, "passport_id")
        rpk = validate_pubkey_hex(root_agent_pubkey, "root_agent_pubkey")
        pseq = validate_u63(policy_seq, "policy_seq")
        if unit not in ALLOWED_UNITS:
            raise PassportValidationError(f"unsupported unit {unit!r}")
        rcap = validate_u63(root_cap, "root_cap")
        ptx = validate_u63(per_tx_cap, "per_tx_cap", hi=rcap)
        dcap = validate_u63(daily_cap, "daily_cap", hi=rcap)
        dwin = validate_u63(daily_window_sec, "daily_window_sec", lo=MIN_DAILY_WINDOW_SEC, hi=MAX_DAILY_WINDOW_SEC)
        doms = normalize_domain_list(list(allowed_domains))
        schs = normalize_scheme_list(list(allowed_schemes))
        if not isinstance(kill_switch, bool):
            raise PassportValidationError("kill_switch must be boolean")
        if not isinstance(allow_batch_ttl_override, bool):
            raise PassportValidationError("allow_batch_ttl_override must be boolean")
        mdepth = validate_u63(max_delegation_depth, "max_delegation_depth", lo=0, hi=MAX_DELEGATION_DEPTH_LIMIT)
        iat = validate_u63(int(time.time()) if issued_at is None else issued_at, "issued_at")
        exp: int | None = None
        if expires_at is not None:
            exp = validate_u63(expires_at, "expires_at", lo=iat + 1)

        draft = cls(
            passport_id=pid,
            owner_pubkey=owner_pk_hex,
            root_agent_pubkey=rpk,
            issued_at=iat,
            owner_signature="00" * 65,
            policy_seq=pseq,
            unit=unit,
            root_cap=rcap,
            per_tx_cap=ptx,
            daily_cap=dcap,
            daily_window_sec=dwin,
            allowed_domains=doms,
            allowed_schemes=schs,
            kill_switch=kill_switch,
            max_delegation_depth=mdepth,
            expires_at=exp,
            allow_batch_ttl_override=allow_batch_ttl_override,
        )
        sig = schnorr_sign_ergo(sk_int, draft.signing_digest(), aux_seed=POLICY_SCHEMA.encode("utf-8"))
        return cls(
            passport_id=pid,
            owner_pubkey=owner_pk_hex,
            root_agent_pubkey=rpk,
            issued_at=iat,
            owner_signature=sig.hex(),
            policy_seq=pseq,
            unit=unit,
            root_cap=rcap,
            per_tx_cap=ptx,
            daily_cap=dcap,
            daily_window_sec=dwin,
            allowed_domains=doms,
            allowed_schemes=schs,
            kill_switch=kill_switch,
            max_delegation_depth=mdepth,
            expires_at=exp,
            allow_batch_ttl_override=allow_batch_ttl_override,
        )

    @classmethod
    def from_dict(cls, raw: Any, *, verify: bool = True, expected_owner_pubkey: str | None = None) -> OwnerPolicy:
        required = {
            "schema",
            "passport_id",
            "owner_pubkey",
            "root_agent_pubkey",
            "policy_seq",
            "unit",
            "root_cap",
            "per_tx_cap",
            "daily_cap",
            "daily_window_sec",
            "allowed_domains",
            "allowed_schemes",
            "kill_switch",
            "max_delegation_depth",
            "issued_at",
            "expires_at",
            "owner_signature",
        }
        allowed = required | {"allow_batch_ttl_override"}
        obj = require_closed_keys(raw, allowed=allowed, required=required, context="policy")
        if obj["schema"] != POLICY_SCHEMA:
            raise PassportValidationError(f"policy schema must be {POLICY_SCHEMA!r}")
        pid = validate_hex(obj["passport_id"], 32, "passport_id")
        opk = validate_pubkey_hex(obj["owner_pubkey"], "owner_pubkey")
        rpk = validate_pubkey_hex(obj["root_agent_pubkey"], "root_agent_pubkey")
        pseq = validate_u63(obj["policy_seq"], "policy_seq")
        unit = obj["unit"]
        if unit not in ALLOWED_UNITS:
            raise PassportValidationError(f"unsupported unit {unit!r}")
        rcap = validate_u63(obj["root_cap"], "root_cap")
        ptx = validate_u63(obj["per_tx_cap"], "per_tx_cap", hi=rcap)
        dcap = validate_u63(obj["daily_cap"], "daily_cap", hi=rcap)
        dwin = validate_u63(obj["daily_window_sec"], "daily_window_sec", lo=MIN_DAILY_WINDOW_SEC, hi=MAX_DAILY_WINDOW_SEC)
        if not isinstance(obj["allowed_domains"], list):
            raise PassportValidationError("allowed_domains must be a list")
        doms = normalize_domain_list(obj["allowed_domains"])
        if list(doms) != obj["allowed_domains"]:
            raise PassportValidationError("allowed_domains must be strictly sorted unique normalized FQDNs")
        if not isinstance(obj["allowed_schemes"], list):
            raise PassportValidationError("allowed_schemes must be a list")
        schs = normalize_scheme_list(obj["allowed_schemes"])
        if list(schs) != obj["allowed_schemes"]:
            raise PassportValidationError("allowed_schemes must be strictly sorted unique normalized schemes")
        if not isinstance(obj["kill_switch"], bool):
            raise PassportValidationError("kill_switch must be boolean")
        batch_override = False
        if "allow_batch_ttl_override" in obj:
            if obj["allow_batch_ttl_override"] is not True:
                raise PassportValidationError("allow_batch_ttl_override must be omitted when false or strictly true")
            batch_override = True
        mdepth = validate_u63(obj["max_delegation_depth"], "max_delegation_depth", lo=0, hi=MAX_DELEGATION_DEPTH_LIMIT)
        iat = validate_u63(obj["issued_at"], "issued_at")
        exp = obj["expires_at"]
        if exp is not None:
            exp = validate_u63(exp, "expires_at", lo=iat + 1)
        sig_hex = validate_sig_hex(obj["owner_signature"], "owner_signature")
        policy = cls(
            passport_id=pid,
            owner_pubkey=opk,
            root_agent_pubkey=rpk,
            issued_at=iat,
            owner_signature=sig_hex,
            policy_seq=pseq,
            unit=unit,
            root_cap=rcap,
            per_tx_cap=ptx,
            daily_cap=dcap,
            daily_window_sec=dwin,
            allowed_domains=doms,
            allowed_schemes=schs,
            kill_switch=obj["kill_switch"],
            max_delegation_depth=mdepth,
            expires_at=exp,
            allow_batch_ttl_override=batch_override,
        )
        if verify:
            policy.verify_signature(expected_owner_pubkey=expected_owner_pubkey)
        return policy


@dataclass(frozen=True)
class CreditTierHandle:
    """Slot 4 blind credit tier credential handle carried inside a sealed `.valun` passport."""

    tier_bucket: int
    clean_settlement_count: int
    default_epoch_bitmap: int
    expiry_height: int
    cohort_index: int
    credential_bytes_hex: str = field(repr=False)
    credential_commitment_hex: str
    bureau_pubkey_hex: str
    sk_rep_hex: str | None = field(default=None, repr=False)

    @classmethod
    def from_blind_credential(
        cls,
        credential: BlindCreditCredential,
        bureau_pubkey33: bytes,
        *,
        sk_rep: int | None = None,
    ) -> CreditTierHandle:
        raw = credential.to_bytes()
        if len(raw) != 149:
            raise PassportValidationError(f"expected 149-byte blind credential, got {len(raw)}")
        bpk = validate_pubkey_hex(bytes(bureau_pubkey33).hex(), "bureau_pubkey_hex")
        commit = blake2b256(CREDIT_HANDLE_DOMAIN_TAG.encode("utf-8") + b"\x00" + raw).hex()
        sk_hex: str | None = None
        if sk_rep is not None:
            if isinstance(sk_rep, bool) or not isinstance(sk_rep, int) or not (1 <= sk_rep < N):
                raise PassportValidationError("sk_rep must be scalar in [1, N-1]")
            sk_hex = sk_rep.to_bytes(32, "big").hex()
        return cls(
            tier_bucket=validate_u63(credential.tier_bucket, "tier_bucket", hi=255),
            clean_settlement_count=validate_u63(credential.clean_settlement_count, "clean_settlement_count", hi=0xFFFFFFFF),
            default_epoch_bitmap=validate_u63(credential.default_epoch_bitmap, "default_epoch_bitmap", hi=MAX_I63),
            expiry_height=validate_u63(credential.expiry_height, "expiry_height", hi=0xFFFFFFFF),
            cohort_index=validate_u63(credential.cohort_index, "cohort_index", hi=0xFFFF),
            credential_bytes_hex=raw.hex(),
            credential_commitment_hex=commit,
            bureau_pubkey_hex=bpk,
            sk_rep_hex=sk_hex,
        )

    def to_blind_credential(self) -> BlindCreditCredential:
        raw = bytes.fromhex(self.credential_bytes_hex)
        tier, count, bmp, exp_h, cidx = struct.unpack(">BIQIH", raw[:19])
        beta = int.from_bytes(raw[19:51], "big")
        b_leaf = raw[51:84]
        sig65 = raw[84:149]
        return BlindCreditCredential(
            tier_bucket=tier,
            clean_settlement_count=count,
            default_epoch_bitmap=bmp,
            expiry_height=exp_h,
            beta_blind=beta,
            b_leaf_bytes=b_leaf,
            cohort_index=cidx,
            frost_signature65=sig65,
        )

    def to_sealed_dict(self) -> dict[str, Any]:
        return {
            "tier_bucket": self.tier_bucket,
            "clean_settlement_count": self.clean_settlement_count,
            "default_epoch_bitmap": self.default_epoch_bitmap,
            "expiry_height": self.expiry_height,
            "cohort_index": self.cohort_index,
            "credential_bytes_hex": self.credential_bytes_hex,
            "credential_commitment_hex": self.credential_commitment_hex,
            "bureau_pubkey_hex": self.bureau_pubkey_hex,
            "sk_rep_hex": self.sk_rep_hex,
        }

    def to_public_dict(self) -> dict[str, Any]:
        """Public non-secret summary safe for CLI inspect, SQLite, and MCP proofs."""
        return {
            "tier_bucket": self.tier_bucket,
            "clean_settlement_count": self.clean_settlement_count,
            "default_epoch_bitmap": self.default_epoch_bitmap,
            "cohort_index": self.cohort_index,
            "credential_commitment_hex": self.credential_commitment_hex,
            "bureau_pubkey_hex": self.bureau_pubkey_hex,
        }

    def digest_hex(self) -> str:
        return domain_digest(CREDIT_HANDLE_DOMAIN_TAG, self.to_public_dict()).hex()

    @classmethod
    def from_sealed_dict(cls, raw: Any) -> CreditTierHandle:
        allowed = {
            "tier_bucket",
            "clean_settlement_count",
            "default_epoch_bitmap",
            "expiry_height",
            "cohort_index",
            "credential_bytes_hex",
            "credential_commitment_hex",
            "bureau_pubkey_hex",
            "sk_rep_hex",
        }
        obj = require_closed_keys(raw, allowed=allowed, required=allowed, context="credit_tier_handle")
        cred_hex = validate_hex(obj["credential_bytes_hex"], 149, "credential_bytes_hex")
        cred_bytes = bytes.fromhex(cred_hex)
        tier, count, bmp, exp_h, cidx = struct.unpack(">BIQIH", cred_bytes[:19])
        if (
            validate_u63(obj["tier_bucket"], "tier_bucket", hi=255) != tier
            or validate_u63(obj["clean_settlement_count"], "clean_settlement_count", hi=0xFFFFFFFF) != count
            or validate_u63(obj["default_epoch_bitmap"], "default_epoch_bitmap", hi=MAX_I63) != bmp
            or validate_u63(obj["expiry_height"], "expiry_height", hi=0xFFFFFFFF) != exp_h
            or validate_u63(obj["cohort_index"], "cohort_index", hi=0xFFFF) != cidx
        ):
            raise PassportValidationError("credit_tier_handle metadata does not match credential_bytes_hex")
        commit_hex = validate_hex(obj["credential_commitment_hex"], 32, "credential_commitment_hex")
        expected_commit = blake2b256(CREDIT_HANDLE_DOMAIN_TAG.encode("utf-8") + b"\x00" + cred_bytes).hex()
        if not hmac.compare_digest(commit_hex, expected_commit):
            raise PassportValidationError("credit_tier_handle commitment mismatch")
        bpk = validate_pubkey_hex(obj["bureau_pubkey_hex"], "bureau_pubkey_hex")
        sk_hex = obj["sk_rep_hex"]
        if sk_hex is not None:
            sk_hex = validate_hex(sk_hex, 32, "sk_rep_hex")
            sk_val = int(sk_hex, 16)
            if not (1 <= sk_val < N):
                raise PassportValidationError("sk_rep_hex out of scalar range")
        return cls(
            tier_bucket=tier,
            clean_settlement_count=count,
            default_epoch_bitmap=bmp,
            expiry_height=exp_h,
            cohort_index=cidx,
            credential_bytes_hex=cred_hex,
            credential_commitment_hex=commit_hex,
            bureau_pubkey_hex=bpk,
            sk_rep_hex=sk_hex,
        )


@dataclass(frozen=True)
class WarrantAuthorityHandle:
    """Active `X-Valun-Warranty` bearer warrant handle attached to a passport."""

    x_valun_warranty_header: str
    warrant_id: str
    quorum_pubkey: str
    vault_nft_id: str
    claimant_pubkey: str
    payout_cap: int
    expiry_height: int
    predicate_hash: str

    @classmethod
    def from_bearer_warrant(cls, warrant: ValunBearerWarrant, quorum_pubkey33: bytes) -> WarrantAuthorityHandle:
        qpk = validate_pubkey_hex(bytes(quorum_pubkey33).hex(), "quorum_pubkey")
        hdr = warrant.to_http_header()
        return cls(
            x_valun_warranty_header=hdr,
            warrant_id=warrant.warrant_id.hex(),
            quorum_pubkey=qpk,
            vault_nft_id=warrant.vault_nft_id.hex(),
            claimant_pubkey=warrant.claimant_pk.hex(),
            payout_cap=validate_u63(warrant.payout_cap, "payout_cap", lo=1),
            expiry_height=validate_u63(warrant.expiry_height, "expiry_height", lo=1),
            predicate_hash=warrant.predicate_hash.hex(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "x_valun_warranty_header": self.x_valun_warranty_header,
            "warrant_id": self.warrant_id,
            "quorum_pubkey": self.quorum_pubkey,
            "vault_nft_id": self.vault_nft_id,
            "claimant_pubkey": self.claimant_pubkey,
            "payout_cap": self.payout_cap,
            "expiry_height": self.expiry_height,
            "predicate_hash": self.predicate_hash,
        }

    def digest_hex(self) -> str:
        return domain_digest("valun-warrant-authority/1", self.to_dict()).hex()

    @classmethod
    def from_dict(cls, raw: Any) -> WarrantAuthorityHandle:
        allowed = {
            "x_valun_warranty_header",
            "warrant_id",
            "quorum_pubkey",
            "vault_nft_id",
            "claimant_pubkey",
            "payout_cap",
            "expiry_height",
            "predicate_hash",
        }
        obj = require_closed_keys(raw, allowed=allowed, required=allowed, context="warrant_authority")
        hdr = obj["x_valun_warranty_header"]
        if not isinstance(hdr, str) or len(hdr) != 280:
            raise PassportValidationError("x_valun_warranty_header must be 280 base64url chars")
        try:
            decoded = ValunBearerWarrant.from_http_header(hdr)
        except Exception as exc:
            raise PassportValidationError(f"invalid x_valun_warranty_header: {exc}") from exc
        wid = validate_hex(obj["warrant_id"], 32, "warrant_id")
        qpk = validate_pubkey_hex(obj["quorum_pubkey"], "quorum_pubkey")
        vnft = validate_hex(obj["vault_nft_id"], 32, "vault_nft_id")
        cpk = validate_pubkey_hex(obj["claimant_pubkey"], "claimant_pubkey")
        pcap = validate_u63(obj["payout_cap"], "payout_cap", lo=1)
        exph = validate_u63(obj["expiry_height"], "expiry_height", lo=1)
        phash = validate_hex(obj["predicate_hash"], 32, "predicate_hash")
        if (
            decoded.warrant_id.hex() != wid
            or decoded.vault_nft_id.hex() != vnft
            or decoded.claimant_pk.hex() != cpk
            or decoded.payout_cap != pcap
            or decoded.expiry_height != exph
            or decoded.predicate_hash.hex() != phash
        ):
            raise PassportValidationError("warrant_authority fields do not match header payload")
        return cls(
            x_valun_warranty_header=hdr,
            warrant_id=wid,
            quorum_pubkey=qpk,
            vault_nft_id=vnft,
            claimant_pubkey=cpk,
            payout_cap=pcap,
            expiry_height=exph,
            predicate_hash=phash,
        )


@dataclass
class PassportState:
    """Mutable monotonic snapshot of passport spend accounting, notes, and active warrants."""

    state_seq: int
    total_spent: int
    reserved: int
    window_started_at: int
    window_spent: int
    local_frozen: bool
    local_frozen_reason: str | None
    pedersen_balance_commitment_hex: str
    notes: list[dict[str, Any]]
    warrants: list[dict[str, Any]]
    consumed_spend_nonces: list[str]
    vault_nft_id: str | None
    updated_at: int
    ap2_mandate_spent: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "state_seq": self.state_seq,
            "total_spent": self.total_spent,
            "reserved": self.reserved,
            "window_started_at": self.window_started_at,
            "window_spent": self.window_spent,
            "local_frozen": self.local_frozen,
            "local_frozen_reason": self.local_frozen_reason,
            "pedersen_balance_commitment_hex": self.pedersen_balance_commitment_hex,
            "notes": copy.deepcopy(self.notes),
            "warrants": copy.deepcopy(self.warrants),
            "consumed_spend_nonces": sorted(set(self.consumed_spend_nonces)),
            "vault_nft_id": self.vault_nft_id,
            "updated_at": self.updated_at,
        }
        if self.ap2_mandate_spent:
            out["ap2_mandate_spent"] = {k: int(v) for k, v in sorted(self.ap2_mandate_spent.items())}
        return out

    def state_hash_hex(self) -> str:
        return domain_digest(STATE_DOMAIN_TAG, self.to_dict()).hex()

    @classmethod
    def from_dict(cls, raw: Any) -> PassportState:
        required = {
            "state_seq",
            "total_spent",
            "reserved",
            "window_started_at",
            "window_spent",
            "local_frozen",
            "local_frozen_reason",
            "pedersen_balance_commitment_hex",
            "notes",
            "warrants",
            "consumed_spend_nonces",
            "vault_nft_id",
            "updated_at",
        }
        allowed = required | {"ap2_mandate_spent"}
        obj = require_closed_keys(raw, allowed=allowed, required=required, context="state")
        if not isinstance(obj["local_frozen"], bool):
            raise PassportValidationError("local_frozen must be boolean")
        reason = obj["local_frozen_reason"]
        if reason is not None and (not isinstance(reason, str) or len(reason) > 256):
            raise PassportValidationError("local_frozen_reason must be null or string <= 256 chars")
        if not isinstance(obj["notes"], list) or not isinstance(obj["warrants"], list):
            raise PassportValidationError("notes and warrants must be lists")
        nonces = obj["consumed_spend_nonces"]
        if not isinstance(nonces, list):
            raise PassportValidationError("consumed_spend_nonces must be a list")
        validated_nonces: list[str] = []
        for n in nonces:
            if not isinstance(n, str) or not (1 <= len(n) <= 132):
                raise PassportValidationError("invalid consumed spend nonce entry")
            validated_nonces.append(n)
        vnft = obj["vault_nft_id"]
        if vnft is not None:
            vnft = validate_hex(vnft, 32, "vault_nft_id")
        raw_ap2_spent = obj.get("ap2_mandate_spent")
        ap2_spent: dict[str, int] = {}
        if raw_ap2_spent is not None:
            if not isinstance(raw_ap2_spent, dict):
                raise PassportValidationError("ap2_mandate_spent must be a mapping")
            for mk, mv in raw_ap2_spent.items():
                clean_mk = validate_hex(mk, 16, "ap2_mandate_id16")
                ap2_spent[clean_mk] = validate_u63(mv, f"ap2_mandate_spent[{clean_mk}]")
        return cls(
            state_seq=validate_u63(obj["state_seq"], "state_seq"),
            total_spent=validate_u63(obj["total_spent"], "total_spent"),
            reserved=validate_u63(obj["reserved"], "reserved"),
            window_started_at=validate_u63(obj["window_started_at"], "window_started_at"),
            window_spent=validate_u63(obj["window_spent"], "window_spent"),
            local_frozen=obj["local_frozen"],
            local_frozen_reason=reason,
            pedersen_balance_commitment_hex=validate_pubkey_hex(
                obj["pedersen_balance_commitment_hex"], "pedersen_balance_commitment_hex"
            ),
            notes=copy.deepcopy(obj["notes"]),
            warrants=copy.deepcopy(obj["warrants"]),
            consumed_spend_nonces=sorted(set(validated_nonces)),
            vault_nft_id=vnft,
            updated_at=validate_u63(obj["updated_at"], "updated_at"),
            ap2_mandate_spent=ap2_spent,
        )


def _snapshot_sig_payload(
    *,
    passport_id: str,
    policy_seq: int,
    state_seq: int,
    state_hash: str,
    credit_tier: CreditTierHandle | None,
    warrant_authority: WarrantAuthorityHandle | None,
) -> dict[str, Any]:
    return {
        "passport_id": passport_id,
        "policy_seq": policy_seq,
        "state_seq": state_seq,
        "state_hash": state_hash,
        "credit_tier_digest": credit_tier.digest_hex() if credit_tier is not None else _ZERO_HEX32,
        "warrant_authority_digest": warrant_authority.digest_hex() if warrant_authority is not None else _ZERO_HEX32,
    }


@dataclass
class UnsealedPassport:
    """In-memory authenticated passport with isolated root signing closure (zero raw secret attr)."""

    passport_id: str
    owner_pubkey: str
    root_agent_pubkey: str
    policy: OwnerPolicy
    state: PassportState
    credit_tier_handle: CreditTierHandle | None
    warrant_authority: WarrantAuthorityHandle | None
    state_hash: str
    snapshot_signature: str
    signer: IsolatedSigner

    def remaining(self) -> int:
        used = self.state.total_spent + self.state.reserved
        return max(0, self.policy.root_cap - used)

    def refresh_integrity(self) -> None:
        """Recompute `pedersen_balance_commitment_hex`, `state_hash`, and hedged `snapshot_signature`."""
        rem = self.remaining()
        ctx = (
            b"passport:"
            + bytes.fromhex(self.passport_id)
            + self.state.state_seq.to_bytes(8, "big")
            + self.state.total_spent.to_bytes(8, "big")
        )
        self.state.pedersen_balance_commitment_hex = self.signer.pedersen_commit(rem, context=ctx)
        self.state_hash = self.state.state_hash_hex()
        sig_payload = _snapshot_sig_payload(
            passport_id=self.passport_id,
            policy_seq=self.policy.policy_seq,
            state_seq=self.state.state_seq,
            state_hash=self.state_hash,
            credit_tier=self.credit_tier_handle,
            warrant_authority=self.warrant_authority,
        )
        self.snapshot_signature = self.signer.sign_object(SNAPSHOT_DOMAIN_TAG, sig_payload)

    def verify_integrity(self, *, expected_owner_pubkey: str | None = None) -> None:
        self.policy.verify_signature(expected_owner_pubkey=expected_owner_pubkey or self.owner_pubkey)
        if self.policy.passport_id != self.passport_id:
            raise PassportValidationError("policy.passport_id mismatch")
        if self.policy.owner_pubkey != self.owner_pubkey:
            raise PassportValidationError("policy.owner_pubkey mismatch")
        if self.policy.root_agent_pubkey != self.root_agent_pubkey:
            raise PassportValidationError("policy.root_agent_pubkey mismatch")
        if self.signer.pubkey_hex != self.root_agent_pubkey:
            raise PassportAuthError("signer pubkey mismatch", error_code="E_KEY_MISMATCH")
        calc_hash = self.state.state_hash_hex()
        if not hmac.compare_digest(calc_hash, self.state_hash):
            raise PassportAuthError("passport state_hash mismatch", error_code="E_STATE_HASH")
        sig_payload = _snapshot_sig_payload(
            passport_id=self.passport_id,
            policy_seq=self.policy.policy_seq,
            state_seq=self.state.state_seq,
            state_hash=self.state_hash,
            credit_tier=self.credit_tier_handle,
            warrant_authority=self.warrant_authority,
        )
        digest = domain_digest(SNAPSHOT_DOMAIN_TAG, sig_payload)
        if not schnorr_verify_ergo(
            bytes.fromhex(self.snapshot_signature),
            digest,
            bytes.fromhex(self.root_agent_pubkey),
        ):
            raise PassportAuthError("invalid root_agent snapshot_signature", error_code="E_SNAPSHOT_SIG")

    def to_public_summary(self) -> dict[str, Any]:
        """Non-secret inspection summary (zero private keys or blinding factors)."""
        active_warrants = sum(1 for w in self.state.warrants if w.get("status") == "ACTIVE")
        status = "kill_switch" if self.policy.kill_switch else ("frozen" if self.state.local_frozen else "active")
        return {
            "schema": PASSPORT_SCHEMA,
            "passport_id": self.passport_id,
            "status": status,
            "owner_pubkey": self.owner_pubkey,
            "root_agent_pubkey": self.root_agent_pubkey,
            "policy_seq": self.policy.policy_seq,
            "state_seq": self.state.state_seq,
            "state_hash": self.state_hash,
            "unit": self.policy.unit,
            "root_cap": self.policy.root_cap,
            "per_tx_cap": self.policy.per_tx_cap,
            "daily_cap": self.policy.daily_cap,
            "daily_window_sec": self.policy.daily_window_sec,
            "total_spent": self.state.total_spent,
            "reserved": self.state.reserved,
            "remaining": self.remaining(),
            "window_spent": self.state.window_spent,
            "allowed_domains": list(self.policy.allowed_domains),
            "allowed_schemes": list(self.policy.allowed_schemes),
            "kill_switch": self.policy.kill_switch,
            "local_frozen": self.state.local_frozen,
            "max_delegation_depth": self.policy.max_delegation_depth,
            "expires_at": self.policy.expires_at,
            "pedersen_balance_commitment_hex": self.state.pedersen_balance_commitment_hex,
            "notes_count": len(self.state.notes),
            "active_warrants_count": active_warrants,
            "credit_tier": self.credit_tier_handle.to_public_dict() if self.credit_tier_handle else None,
            "has_warrant_authority": self.warrant_authority is not None,
        }

    def seal(
        self,
        recipient: HybridKeyPair | tuple[bytes, bytes],
        *,
        state_dek32: bytes | None = None,
        backend: str = "auto",
    ) -> bytes:
        """Seal passport inside a `VALUNPQ1` Hybrid `X25519 + ML-KEM-768` envelope."""
        self.verify_integrity()
        public_payload: dict[str, Any] = {
            "schema": PASSPORT_SCHEMA,
            "passport_id": self.passport_id,
            "owner_pubkey": self.owner_pubkey,
            "root_agent_pubkey": self.root_agent_pubkey,
            "policy": self.policy.to_dict(),
            "state": self.state.to_dict(),
            "credit_tier_handle": (
                self.credit_tier_handle.to_sealed_dict() if self.credit_tier_handle is not None else None
            ),
            "warrant_authority": (
                self.warrant_authority.to_dict() if self.warrant_authority is not None else None
            ),
            "state_hash": self.state_hash,
            "snapshot_signature": self.snapshot_signature,
        }
        return self.signer.seal_passport_payload(
            public_payload,
            recipient,
            state_dek32=state_dek32,
            backend=backend,
        )


# ---------------------------------------------------------------------------
# Factory, Seal, Unseal & Policy Update Functions
# ---------------------------------------------------------------------------


def create_passport(
    owner_key: KeyPair | bytes | int,
    *,
    root_agent_key: KeyPair | bytes | int | None = None,
    passport_id: str | None = None,
    unit: str = "USD_CENTS",
    root_cap: int = 0,
    per_tx_cap: int | None = None,
    daily_cap: int | None = None,
    daily_window_sec: int = 86_400,
    allowed_domains: list[str] | tuple[str, ...] = (),
    allowed_schemes: list[str] | tuple[str, ...] = DEFAULT_ALLOWED_SCHEMES,
    kill_switch: bool = False,
    max_delegation_depth: int = MAX_DELEGATION_DEPTH,
    expires_at: int | None = None,
    allow_batch_ttl_override: bool = False,
    credit_tier_handle: CreditTierHandle | None = None,
    warrant_authority: WarrantAuthorityHandle | None = None,
    vault_nft_id: str | None = None,
    now: int | None = None,
) -> UnsealedPassport:
    """Create a new owner-signed passport (defaults strictly to `$0` / 0-unit spend cap)."""
    _, owner_pk_bytes = _sk_to_int(owner_key)
    if root_agent_key is None:
        root_kp = KeyPair.generate()
        root_sk_bytes, root_pk_bytes = root_kp.secret_bytes, root_kp.pubkey
    else:
        r_int, root_pk_bytes = _sk_to_int(root_agent_key)
        root_sk_bytes = r_int.to_bytes(32, "big")

    pid = secrets.token_hex(32) if passport_id is None else validate_hex(passport_id, 32, "passport_id")
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    rcap = validate_u63(root_cap, "root_cap")
    ptx = 0 if (per_tx_cap is None and rcap == 0) else validate_u63(rcap if per_tx_cap is None else per_tx_cap, "per_tx_cap", hi=rcap)
    dcap = 0 if (daily_cap is None and rcap == 0) else validate_u63(rcap if daily_cap is None else daily_cap, "daily_cap", hi=rcap)
    vnft = None if vault_nft_id is None else validate_hex(vault_nft_id, 32, "vault_nft_id")

    policy = OwnerPolicy.sign_new(
        owner_key,
        passport_id=pid,
        root_agent_pubkey=root_pk_bytes.hex(),
        policy_seq=0,
        unit=unit,
        root_cap=rcap,
        per_tx_cap=ptx,
        daily_cap=dcap,
        daily_window_sec=daily_window_sec,
        allowed_domains=allowed_domains,
        allowed_schemes=allowed_schemes,
        kill_switch=kill_switch,
        max_delegation_depth=max_delegation_depth,
        issued_at=ts,
        expires_at=expires_at,
        allow_batch_ttl_override=allow_batch_ttl_override,
    )
    signer = IsolatedSigner(root_sk_bytes, root_pk_bytes)
    state = PassportState(
        state_seq=0,
        total_spent=0,
        reserved=0,
        window_started_at=ts,
        window_spent=0,
        local_frozen=False,
        local_frozen_reason=None,
        pedersen_balance_commitment_hex=root_pk_bytes.hex(),  # overwritten in refresh_integrity
        notes=[],
        warrants=[],
        consumed_spend_nonces=[],
        vault_nft_id=vnft,
        updated_at=ts,
    )
    passport = UnsealedPassport(
        passport_id=pid,
        owner_pubkey=owner_pk_bytes.hex(),
        root_agent_pubkey=root_pk_bytes.hex(),
        policy=policy,
        state=state,
        credit_tier_handle=credit_tier_handle,
        warrant_authority=warrant_authority,
        state_hash=_ZERO_HEX32,
        snapshot_signature="00" * 65,
        signer=signer,
    )
    passport.refresh_integrity()
    return passport


def seal_passport(
    passport: UnsealedPassport,
    recipient: HybridKeyPair | tuple[bytes, bytes],
    *,
    state_dek32: bytes | None = None,
    backend: str = "auto",
) -> bytes:
    """Seal an `UnsealedPassport` inside a `VALUNPQ1` envelope."""
    return passport.seal(recipient, state_dek32=state_dek32, backend=backend)


def unseal_passport(
    envelope: bytes,
    seal_keypair: HybridKeyPair,
    *,
    expected_owner_pubkey: str | None = None,
    state_dek32: bytes | None = None,
    backend: str = "auto",
) -> UnsealedPassport:
    """Unseal and strictly authenticate a `.valun` `VALUNPQ1` envelope (fail-closed)."""
    if not isinstance(envelope, (bytes, bytearray)):
        raise PassportAuthError("envelope must be bytes")
    raw = bytes(envelope)
    if raw.startswith(LEGACY_ENVELOPE_MAGIC):
        raise PassportDowngradeError("legacy VALUNENC1 envelope rejected; VALUNPQ1 is mandatory")
    if len(raw) < ENVELOPE_OVERHEAD_BYTES:
        raise PassportAuthError("envelope truncated or shorter than VALUNPQ1 overhead")
    if len(raw) > MAX_PASSPORT_ENVELOPE_BYTES:
        raise PassportAuthError("envelope exceeds maximum passport size ceiling")
    if not hmac.compare_digest(raw[:8], ENVELOPE_MAGIC):
        raise PassportAuthError("invalid envelope magic; expected VALUNPQ1")
    if raw[8] != MODE_SQLITE_SNAPSHOT:
        raise PassportAuthError(f"invalid VALUNPQ1 mode byte 0x{raw[8]:02x}; expected 0x{MODE_SQLITE_SNAPSHOT:02x}")

    try:
        plaintext = open_hybrid_envelope(
            raw,
            seal_keypair,
            aad=PASSPORT_ENVELOPE_AAD,
            expected_mode=MODE_SQLITE_SNAPSHOT,
            state_dek32=state_dek32,
            backend=backend,
        )
    except EnvelopeAuthenticationError as exc:
        raise PassportAuthError(f"VALUNPQ1 authentication failed: {exc}") from exc

    obj = strict_json_loads_bytes(plaintext, max_bytes=MAX_PASSPORT_PLAINTEXT_BYTES)
    allowed = {
        "schema",
        "passport_id",
        "owner_pubkey",
        "root_agent_pubkey",
        "root_agent_secret_hex",
        "policy",
        "state",
        "credit_tier_handle",
        "warrant_authority",
        "state_hash",
        "snapshot_signature",
    }
    doc = require_closed_keys(obj, allowed=allowed, required=allowed, context="passport")
    if doc["schema"] != PASSPORT_SCHEMA:
        raise PassportValidationError(f"passport schema must be {PASSPORT_SCHEMA!r}")
    pid = validate_hex(doc["passport_id"], 32, "passport_id")
    opk = validate_pubkey_hex(doc["owner_pubkey"], "owner_pubkey")
    if expected_owner_pubkey is not None and not hmac.compare_digest(opk, expected_owner_pubkey):
        raise PassportAuthError("passport owner_pubkey mismatch", error_code="E_POLICY_SIG")
    rpk = validate_pubkey_hex(doc["root_agent_pubkey"], "root_agent_pubkey")
    rsk_hex = validate_hex(doc["root_agent_secret_hex"], 32, "root_agent_secret_hex")
    signer = IsolatedSigner(bytes.fromhex(rsk_hex), bytes.fromhex(rpk))

    policy = OwnerPolicy.from_dict(doc["policy"], verify=True, expected_owner_pubkey=opk)
    state = PassportState.from_dict(doc["state"])
    credit = (
        CreditTierHandle.from_sealed_dict(doc["credit_tier_handle"])
        if doc["credit_tier_handle"] is not None
        else None
    )
    wauth = (
        WarrantAuthorityHandle.from_dict(doc["warrant_authority"])
        if doc["warrant_authority"] is not None
        else None
    )
    state_hash = validate_hex(doc["state_hash"], 32, "state_hash")
    snap_sig = validate_sig_hex(doc["snapshot_signature"], "snapshot_signature")

    passport = UnsealedPassport(
        passport_id=pid,
        owner_pubkey=opk,
        root_agent_pubkey=rpk,
        policy=policy,
        state=state,
        credit_tier_handle=credit,
        warrant_authority=wauth,
        state_hash=state_hash,
        snapshot_signature=snap_sig,
        signer=signer,
    )
    passport.verify_integrity(expected_owner_pubkey=opk)
    return passport


def apply_owner_policy(passport: UnsealedPassport, new_policy: OwnerPolicy, *, now: int | None = None) -> None:
    """Verify and install a strictly higher-`policy_seq` owner-signed policy onto `passport`."""
    new_policy.verify_signature(expected_owner_pubkey=passport.owner_pubkey)
    cur = passport.policy
    if new_policy.passport_id != cur.passport_id:
        raise PassportValidationError("new_policy passport_id mismatch", error_code="E_POLICY_MISMATCH")
    if new_policy.owner_pubkey != cur.owner_pubkey:
        raise PassportValidationError("new_policy owner_pubkey mismatch", error_code="E_POLICY_MISMATCH")
    if new_policy.root_agent_pubkey != cur.root_agent_pubkey:
        raise PassportValidationError("new_policy root_agent_pubkey mismatch", error_code="E_POLICY_MISMATCH")
    if new_policy.unit != cur.unit:
        raise PassportValidationError("new_policy unit cannot change in place", error_code="E_POLICY_MISMATCH")
    if new_policy.policy_seq <= cur.policy_seq:
        raise PassportRollbackError(
            f"stale policy_seq {new_policy.policy_seq} <= current {cur.policy_seq}"
        )
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    passport.policy = new_policy
    # A strictly newer owner-signed policy with kill_switch=False clears local emergency freeze.
    if not new_policy.kill_switch and passport.state.local_frozen:
        passport.state.local_frozen = False
        passport.state.local_frozen_reason = None
    passport.state.state_seq += 1
    passport.state.updated_at = max(ts, passport.state.updated_at)
    passport.refresh_integrity()


def export_passport_file(
    passport: UnsealedPassport,
    dst_path: Path | str,
    recipient: HybridKeyPair | tuple[bytes, bytes],
    *,
    state_dek32: bytes | None = None,
    backend: str = "auto",
) -> bytes:
    """Atomically write a `VALUNPQ1`-sealed `.valun` passport to disk."""
    raw = seal_passport(passport, recipient, state_dek32=state_dek32, backend=backend)
    write_bytes_atomic(dst_path, raw, mode=0o600)
    return raw


def import_passport_file(
    src_path: Path | str,
    seal_keypair: HybridKeyPair,
    *,
    store: PassportStateStore | None = None,
    expected_owner_pubkey: str | None = None,
    state_dek32: bytes | None = None,
    backend: str = "auto",
    now: int | None = None,
) -> UnsealedPassport:
    """Load, authenticate, and optionally mount a `.valun` file against an anti-rollback WAL store."""
    raw = Path(src_path).read_bytes()
    passport = unseal_passport(
        raw,
        seal_keypair,
        expected_owner_pubkey=expected_owner_pubkey,
        state_dek32=state_dek32,
        backend=backend,
    )
    if store is not None:
        store.mount_passport(passport, now=now)
    return passport


# ---------------------------------------------------------------------------
# Atomic SQLite WAL Monotonic State Store
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HighWaterMark:
    passport_id: str
    max_policy_seq: int
    max_state_seq: int
    max_total_spent: int
    last_state_hash: str
    local_frozen: bool
    updated_at: int


_LOCK_HANDOFF = object()


class FairFifoWriterLock:
    """Strict FIFO fair mutex with same-thread reentrancy (prevents SQLite WAL > 8 writer cliff)."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._owner: int | object | None = None
        self._depth: int = 0
        self._waiters: deque[threading.Event] = deque()

    def acquire(self) -> None:
        tid = threading.get_ident()
        waiter: threading.Event | None = None
        with self._guard:
            if self._owner is None:
                self._owner = tid
                self._depth = 1
                return
            if self._owner == tid:
                self._depth += 1
                return
            waiter = threading.Event()
            self._waiters.append(waiter)
        waiter.wait()
        with self._guard:
            self._owner = tid
            self._depth = 1

    def release(self) -> None:
        tid = threading.get_ident()
        with self._guard:
            if self._owner != tid:
                raise RuntimeError("cannot release FairFifoWriterLock not owned by current thread")
            self._depth -= 1
            if self._depth > 0:
                return
            if self._waiters:
                next_waiter = self._waiters.popleft()
                self._owner = _LOCK_HANDOFF
                next_waiter.set()
            else:
                self._owner = None

    def __enter__(self) -> FairFifoWriterLock:
        self.acquire()
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


_WRITER_LOCKS_GUARD = threading.Lock()
_WRITER_LOCKS_BY_PATH: weakref.WeakValueDictionary[str, FairFifoWriterLock] = weakref.WeakValueDictionary()


def get_fair_writer_lock(path: Path | str) -> FairFifoWriterLock:
    """Return the process-wide fair FIFO writer lock for `path` (or a fresh lock for `:memory:`)."""
    raw = str(path)
    if raw == ":memory:":
        return FairFifoWriterLock()
    key = os.path.normcase(str(Path(raw).resolve()))
    with _WRITER_LOCKS_GUARD:
        lock = _WRITER_LOCKS_BY_PATH.get(key)
        if lock is None:
            lock = FairFifoWriterLock()
            _WRITER_LOCKS_BY_PATH[key] = lock
        return lock


@dataclass(frozen=True)
class SealedCheckpoint:
    """Durable record of the last confirmed and in-flight sealed passport file write."""

    passport_id: str
    persist_path: str
    persisted_state_hash: str
    pending_state_hash: str | None
    persisted_policy_seq: int
    persisted_state_seq: int
    persisted_total_spent: int
    updated_at: int
    pending_state_hashes: tuple[str, ...] = ()


class PassportStateStore:
    """Atomic SQLite WAL store enforcing monotonic anti-rollback state (zero secret keys stored)."""

    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._writer_lock = get_fair_writer_lock(self.path)
        self._lock = self._writer_lock
        self._db = sqlite3.connect(
            self.path,
            isolation_level=None,
            check_same_thread=False,
            timeout=30.0,
        )
        try:
            mode = self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(mode).lower() != "wal" and self.path != ":memory:":
                raise PassportError(f"SQLite WAL mode unavailable (got {mode!r})")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA busy_timeout=30000")
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS passport_hwm (
                    passport_id TEXT PRIMARY KEY,
                    max_policy_seq INTEGER NOT NULL,
                    max_state_seq INTEGER NOT NULL,
                    max_total_spent INTEGER NOT NULL,
                    last_state_hash TEXT NOT NULL,
                    local_frozen INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS passport_current (
                    passport_id TEXT PRIMARY KEY,
                    owner_pubkey TEXT NOT NULL,
                    root_agent_pubkey TEXT NOT NULL,
                    policy_json TEXT NOT NULL,
                    state_json TEXT NOT NULL,
                    credit_tier_public_json TEXT,
                    warrant_authority_json TEXT,
                    state_hash TEXT NOT NULL,
                    snapshot_signature TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS idempotency_cache (
                    passport_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    args_hash TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (passport_id, request_id)
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    passport_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    state_seq INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS passport_sealed_checkpoints (
                    passport_id TEXT PRIMARY KEY,
                    persist_path TEXT NOT NULL,
                    persisted_state_hash TEXT NOT NULL,
                    pending_state_hash TEXT,
                    persisted_policy_seq INTEGER NOT NULL,
                    persisted_state_seq INTEGER NOT NULL,
                    persisted_total_spent INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS passport_sealed_pending_hashes (
                    passport_id TEXT NOT NULL,
                    persist_path TEXT NOT NULL,
                    state_hash TEXT NOT NULL,
                    policy_seq INTEGER,
                    state_seq INTEGER,
                    total_spent INTEGER,
                    created_at INTEGER NOT NULL,
                    PRIMARY KEY (passport_id, persist_path, state_hash)
                );
                CREATE TABLE IF NOT EXISTS x402_mandate_seqs (
                    passport_id TEXT NOT NULL,
                    agent_pubkey TEXT NOT NULL,
                    mandate_id_hex TEXT NOT NULL,
                    next_seq INTEGER NOT NULL,
                    highest_seq INTEGER NOT NULL DEFAULT 0,
                    seen_mask_hex TEXT NOT NULL DEFAULT '0000000000000000',
                    PRIMARY KEY (passport_id, agent_pubkey, mandate_id_hex)
                );
                """
            )
            self._migrate_x402_seq_window()
        except BaseException:
            self.close()
            raise

    @property
    def writer_lock(self) -> FairFifoWriterLock:
        return self._writer_lock

    @property
    def connection(self) -> sqlite3.Connection:
        return self._db

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> PassportStateStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Generator[sqlite3.Connection, None, None]:
        with self._lock:
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def get_hwm(self, passport_id: str) -> HighWaterMark | None:
        with self._lock:
            row = self._db.execute(
                """
                SELECT passport_id, max_policy_seq, max_state_seq, max_total_spent,
                       last_state_hash, local_frozen, updated_at
                FROM passport_hwm WHERE passport_id = ?
                """,
                (passport_id,),
            ).fetchone()
            if row is None:
                return None
            return HighWaterMark(
                passport_id=row[0],
                max_policy_seq=int(row[1]),
                max_state_seq=int(row[2]),
                max_total_spent=int(row[3]),
                last_state_hash=str(row[4]),
                local_frozen=bool(row[5]),
                updated_at=int(row[6]),
            )

    @staticmethod
    def _check_hwm(db: sqlite3.Connection, passport: UnsealedPassport) -> HighWaterMark | None:
        row = db.execute(
            """
            SELECT passport_id, max_policy_seq, max_state_seq, max_total_spent,
                   last_state_hash, local_frozen, updated_at
            FROM passport_hwm WHERE passport_id = ?
            """,
            (passport.passport_id,),
        ).fetchone()
        if row is None:
            return None
        hwm = HighWaterMark(
            passport_id=row[0],
            max_policy_seq=int(row[1]),
            max_state_seq=int(row[2]),
            max_total_spent=int(row[3]),
            last_state_hash=str(row[4]),
            local_frozen=bool(row[5]),
            updated_at=int(row[6]),
        )
        pseq = passport.policy.policy_seq
        sseq = passport.state.state_seq
        spent = passport.state.total_spent
        if pseq < hwm.max_policy_seq:
            raise PassportRollbackError(f"policy_seq rollback: {pseq} < {hwm.max_policy_seq}")
        if sseq < hwm.max_state_seq:
            raise PassportRollbackError(f"state_seq rollback: {sseq} < {hwm.max_state_seq}")
        if spent < hwm.max_total_spent:
            raise PassportRollbackError(f"total_spent rollback: {spent} < {hwm.max_total_spent}")
        if pseq == hwm.max_policy_seq and sseq == hwm.max_state_seq:
            if not hmac.compare_digest(passport.state_hash, hwm.last_state_hash):
                raise PassportRollbackError(
                    f"same-sequence fork detected at policy_seq={pseq}, state_seq={sseq}"
                )
        if pseq == hwm.max_policy_seq and hwm.local_frozen and not passport.state.local_frozen:
            raise PassportRollbackError(
                f"unfreeze attempt without higher policy_seq (stuck at {pseq})"
            )
        return hwm

    @staticmethod
    def _write_passport_locked(
        db: sqlite3.Connection,
        passport: UnsealedPassport,
        *,
        ts: int,
        event_type: str,
        audit_payload: dict[str, Any] | None = None,
    ) -> None:
        db.execute(
            """
            INSERT INTO passport_hwm (
                passport_id, max_policy_seq, max_state_seq, max_total_spent,
                last_state_hash, local_frozen, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(passport_id) DO UPDATE SET
                max_policy_seq = excluded.max_policy_seq,
                max_state_seq = excluded.max_state_seq,
                max_total_spent = excluded.max_total_spent,
                last_state_hash = excluded.last_state_hash,
                local_frozen = excluded.local_frozen,
                updated_at = excluded.updated_at
            """,
            (
                passport.passport_id,
                passport.policy.policy_seq,
                passport.state.state_seq,
                passport.state.total_spent,
                passport.state_hash,
                1 if passport.state.local_frozen else 0,
                ts,
            ),
        )
        credit_pub = (
            jcs_encode(passport.credit_tier_handle.to_public_dict()).decode("utf-8")
            if passport.credit_tier_handle is not None
            else None
        )
        wauth_json = (
            jcs_encode(passport.warrant_authority.to_dict()).decode("utf-8")
            if passport.warrant_authority is not None
            else None
        )
        db.execute(
            """
            INSERT INTO passport_current (
                passport_id, owner_pubkey, root_agent_pubkey, policy_json, state_json,
                credit_tier_public_json, warrant_authority_json, state_hash,
                snapshot_signature, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(passport_id) DO UPDATE SET
                owner_pubkey = excluded.owner_pubkey,
                root_agent_pubkey = excluded.root_agent_pubkey,
                policy_json = excluded.policy_json,
                state_json = excluded.state_json,
                credit_tier_public_json = excluded.credit_tier_public_json,
                warrant_authority_json = excluded.warrant_authority_json,
                state_hash = excluded.state_hash,
                snapshot_signature = excluded.snapshot_signature,
                updated_at = excluded.updated_at
            """,
            (
                passport.passport_id,
                passport.owner_pubkey,
                passport.root_agent_pubkey,
                jcs_encode(passport.policy.to_dict()).decode("utf-8"),
                jcs_encode(passport.state.to_dict()).decode("utf-8"),
                credit_pub,
                wauth_json,
                passport.state_hash,
                passport.snapshot_signature,
                ts,
            ),
        )
        db.execute(
            """
            INSERT INTO audit_log (passport_id, event_type, state_seq, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                passport.passport_id,
                event_type,
                passport.state.state_seq,
                jcs_encode(audit_payload or {}).decode("utf-8"),
                ts,
            ),
        )

    @staticmethod
    def get_hwm_in_tx(db: sqlite3.Connection, passport_id: str) -> HighWaterMark | None:
        row = db.execute(
            """
            SELECT passport_id, max_policy_seq, max_state_seq, max_total_spent,
                   last_state_hash, local_frozen, updated_at
            FROM passport_hwm WHERE passport_id = ?
            """,
            (passport_id,),
        ).fetchone()
        if row is None:
            return None
        return HighWaterMark(
            passport_id=row[0],
            max_policy_seq=int(row[1]),
            max_state_seq=int(row[2]),
            max_total_spent=int(row[3]),
            last_state_hash=str(row[4]),
            local_frozen=bool(row[5]),
            updated_at=int(row[6]),
        )

    @staticmethod
    def get_sealed_checkpoint_in_tx(db: sqlite3.Connection, passport_id: str) -> SealedCheckpoint | None:
        row = db.execute(
            """
            SELECT passport_id, persist_path, persisted_state_hash, pending_state_hash,
                   persisted_policy_seq, persisted_state_seq, persisted_total_spent, updated_at
            FROM passport_sealed_checkpoints WHERE passport_id = ?
            """,
            (passport_id,),
        ).fetchone()
        if row is None:
            return None
        persist_path = str(row[1])
        latest_pending = str(row[3]) if row[3] is not None else None
        pending_rows = db.execute(
            """
            SELECT state_hash FROM passport_sealed_pending_hashes
            WHERE passport_id = ? AND persist_path = ?
            ORDER BY created_at ASC, state_hash ASC
            """,
            (passport_id, persist_path),
        ).fetchall()
        pending_list: list[str] = [str(r[0]) for r in pending_rows if r[0]]
        if latest_pending and latest_pending not in pending_list:
            pending_list.append(latest_pending)
        return SealedCheckpoint(
            passport_id=str(row[0]),
            persist_path=persist_path,
            persisted_state_hash=str(row[2]),
            pending_state_hash=latest_pending,
            persisted_policy_seq=int(row[4]),
            persisted_state_seq=int(row[5]),
            persisted_total_spent=int(row[6]),
            updated_at=int(row[7]),
            pending_state_hashes=tuple(pending_list),
        )

    def get_sealed_checkpoint(self, passport_id: str) -> SealedCheckpoint | None:
        with self._lock:
            return self.get_sealed_checkpoint_in_tx(self._db, passport_id)

    def begin_sealed_checkpoint(
        self,
        passport_id: str,
        persist_path: str,
        pending_state_hash: str,
        *,
        now: int,
        policy_seq: int | None = None,
        state_seq: int | None = None,
        total_spent: int | None = None,
    ) -> None:
        """Record an in-flight atomic sealed passport write, retaining unconfirmed pending hashes."""
        ts = int(now)
        with self.transaction() as db:
            row = db.execute(
                """
                SELECT persist_path, pending_state_hash,
                       persisted_policy_seq, persisted_state_seq, persisted_total_spent, updated_at
                FROM passport_sealed_checkpoints WHERE passport_id = ?
                """,
                (passport_id,),
            ).fetchone()
            if row is None:
                db.execute(
                    """
                    INSERT INTO passport_sealed_checkpoints (
                        passport_id, persist_path, persisted_state_hash, pending_state_hash,
                        persisted_policy_seq, persisted_state_seq, persisted_total_spent, updated_at
                    ) VALUES (?, ?, '', ?, 0, 0, 0, ?)
                    """,
                    (passport_id, persist_path, pending_state_hash, ts),
                )
            else:
                if str(row[0]) != persist_path:
                    return
                if (
                    policy_seq is not None
                    and state_seq is not None
                    and total_spent is not None
                    and (policy_seq < int(row[2]) or state_seq < int(row[3]) or total_spent < int(row[4]))
                ):
                    return
                prev_pending = row[1]
                if prev_pending is not None and str(prev_pending):
                    db.execute(
                        """
                        INSERT OR IGNORE INTO passport_sealed_pending_hashes (
                            passport_id, persist_path, state_hash, policy_seq, state_seq, total_spent, created_at
                        ) VALUES (?, ?, ?, NULL, NULL, NULL, ?)
                        """,
                        (passport_id, persist_path, str(prev_pending), int(row[5])),
                    )
                db.execute(
                    """
                    UPDATE passport_sealed_checkpoints
                    SET pending_state_hash = ?, updated_at = ?
                    WHERE passport_id = ? AND persist_path = ?
                    """,
                    (pending_state_hash, ts, passport_id, persist_path),
                )
            if pending_state_hash:
                db.execute(
                    """
                    INSERT INTO passport_sealed_pending_hashes (
                        passport_id, persist_path, state_hash, policy_seq, state_seq, total_spent, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(passport_id, persist_path, state_hash) DO UPDATE SET
                        policy_seq = COALESCE(excluded.policy_seq, passport_sealed_pending_hashes.policy_seq),
                        state_seq = COALESCE(excluded.state_seq, passport_sealed_pending_hashes.state_seq),
                        total_spent = COALESCE(excluded.total_spent, passport_sealed_pending_hashes.total_spent),
                        created_at = excluded.created_at
                    """,
                    (passport_id, persist_path, pending_state_hash, policy_seq, state_seq, total_spent, ts),
                )

    @staticmethod
    def confirm_sealed_checkpoint_in_tx(
        db: sqlite3.Connection,
        passport: UnsealedPassport,
        persist_path: str,
        *,
        now: int,
    ) -> None:
        """Monotonically advance the confirmed sealed checkpoint after atomic file replacement."""
        pseq = passport.policy.policy_seq
        sseq = passport.state.state_seq
        spent = passport.state.total_spent
        cur = db.execute(
            """
            INSERT INTO passport_sealed_checkpoints (
                passport_id, persist_path, persisted_state_hash, pending_state_hash,
                persisted_policy_seq, persisted_state_seq, persisted_total_spent, updated_at
            ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?)
            ON CONFLICT(passport_id) DO UPDATE SET
                persist_path = excluded.persist_path,
                persisted_state_hash = excluded.persisted_state_hash,
                pending_state_hash = NULL,
                persisted_policy_seq = excluded.persisted_policy_seq,
                persisted_state_seq = excluded.persisted_state_seq,
                persisted_total_spent = excluded.persisted_total_spent,
                updated_at = excluded.updated_at
            WHERE excluded.persisted_policy_seq >= passport_sealed_checkpoints.persisted_policy_seq
              AND excluded.persisted_state_seq >= passport_sealed_checkpoints.persisted_state_seq
              AND excluded.persisted_total_spent >= passport_sealed_checkpoints.persisted_total_spent
            """,
            (
                passport.passport_id,
                persist_path,
                passport.state_hash,
                pseq,
                sseq,
                spent,
                int(now),
            ),
        )
        if cur.rowcount > 0:
            db.execute(
                """
                DELETE FROM passport_sealed_pending_hashes
                WHERE passport_id = ?
                  AND (
                      persist_path != ?
                      OR policy_seq IS NULL
                      OR state_seq IS NULL
                      OR total_spent IS NULL
                      OR (policy_seq <= ? AND state_seq <= ? AND total_spent <= ?)
                  )
                """,
                (passport.passport_id, persist_path, pseq, sseq, spent),
            )
            rem = db.execute(
                """
                SELECT state_hash FROM passport_sealed_pending_hashes
                WHERE passport_id = ? AND persist_path = ?
                ORDER BY created_at DESC, state_hash DESC
                LIMIT 1
                """,
                (passport.passport_id, persist_path),
            ).fetchone()
            if rem is not None:
                db.execute(
                    "UPDATE passport_sealed_checkpoints SET pending_state_hash = ? WHERE passport_id = ?",
                    (str(rem[0]), passport.passport_id),
                )

    def confirm_sealed_checkpoint(self, passport: UnsealedPassport, persist_path: str, *, now: int) -> None:
        with self.transaction() as db:
            self.confirm_sealed_checkpoint_in_tx(db, passport, persist_path, now=now)

    def mount_passport(
        self,
        passport: UnsealedPassport,
        *,
        now: int | None = None,
        checkpoint_path: str | None = None,
    ) -> HighWaterMark:
        """Verify and mount a passport snapshot atomically, rejecting rollbacks and forks."""
        passport.verify_integrity()
        ts = int(time.time()) if now is None else validate_u63(now, "now")
        with self.transaction() as db:
            self._check_hwm(db, passport)
            existing = db.execute(
                "SELECT owner_pubkey, root_agent_pubkey FROM passport_current WHERE passport_id = ?",
                (passport.passport_id,),
            ).fetchone()
            if existing is not None:
                if existing[0] != passport.owner_pubkey or existing[1] != passport.root_agent_pubkey:
                    raise PassportAuthError("mounted passport keypair does not match stored passport_id")
            self._write_passport_locked(
                db,
                passport,
                ts=ts,
                event_type="mount",
                audit_payload={
                    "policy_seq": passport.policy.policy_seq,
                    "state_seq": passport.state.state_seq,
                    "total_spent": passport.state.total_spent,
                },
            )
            if checkpoint_path is not None:
                self.confirm_sealed_checkpoint_in_tx(db, passport, checkpoint_path, now=ts)
        hwm = self.get_hwm(passport.passport_id)
        assert hwm is not None
        return hwm

    def save_in_tx(
        self,
        db: sqlite3.Connection,
        passport: UnsealedPassport,
        *,
        event_type: str,
        now: int,
        audit_payload: dict[str, Any] | None = None,
    ) -> None:
        """Persist a verified post-mutation passport inside an open `transaction()`."""
        self._check_hwm(db, passport)
        self._write_passport_locked(db, passport, ts=now, event_type=event_type, audit_payload=audit_payload)

    def load_current_raw(self, passport_id: str) -> tuple[str, str, str, str] | None:
        """Read latest `(policy_json, state_json, state_hash, snapshot_signature)` under `FairFifoWriterLock`."""
        with self._lock:
            row = self._db.execute(
                """
                SELECT policy_json, state_json, state_hash, snapshot_signature
                FROM passport_current WHERE passport_id = ?
                """,
                (passport_id,),
            ).fetchone()
            if row is None:
                return None
            return str(row[0]), str(row[1]), str(row[2]), str(row[3])

    def load_policy_and_state_in_tx(
        self,
        db: sqlite3.Connection,
        passport_id: str,
        *,
        expected_owner_pubkey: str,
    ) -> tuple[OwnerPolicy, PassportState]:
        row = db.execute(
            "SELECT policy_json, state_json FROM passport_current WHERE passport_id = ?",
            (passport_id,),
        ).fetchone()
        if row is None:
            raise PassportError(f"passport {passport_id} is not mounted", error_code="E_NOT_MOUNTED")
        policy = OwnerPolicy.from_dict(
            strict_json_loads_bytes(row[0].encode("utf-8")),
            verify=True,
            expected_owner_pubkey=expected_owner_pubkey,
        )
        state = PassportState.from_dict(strict_json_loads_bytes(row[1].encode("utf-8")))
        return policy, state

    def lookup_idempotency_in_tx(
        self,
        db: sqlite3.Connection,
        passport_id: str,
        request_id: str,
    ) -> tuple[str, str, dict[str, Any]] | None:
        row = db.execute(
            """
            SELECT tool, args_hash, response_json
            FROM idempotency_cache
            WHERE passport_id = ? AND request_id = ?
            """,
            (passport_id, request_id),
        ).fetchone()
        if row is None:
            return None
        return str(row[0]), str(row[1]), strict_json_loads_bytes(row[2].encode("utf-8"))

    def store_idempotency_in_tx(
        self,
        db: sqlite3.Connection,
        *,
        passport_id: str,
        request_id: str,
        tool: str,
        args_hash: str,
        response: dict[str, Any],
        now: int,
    ) -> None:
        db.execute(
            """
            INSERT INTO idempotency_cache (passport_id, request_id, tool, args_hash, response_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (passport_id, request_id, tool, args_hash, jcs_encode(response).decode("utf-8"), now),
        )

    @staticmethod
    def update_idempotency_in_tx(
        db: sqlite3.Connection,
        *,
        passport_id: str,
        request_id: str,
        response: dict[str, Any],
    ) -> None:
        db.execute(
            """
            UPDATE idempotency_cache SET response_json = ?
            WHERE passport_id = ? AND request_id = ?
            """,
            (jcs_encode(response).decode("utf-8"), passport_id, request_id),
        )

    @staticmethod
    def append_audit_in_tx(
        db: sqlite3.Connection,
        *,
        passport_id: str,
        event_type: str,
        state_seq: int,
        payload: dict[str, Any],
        now: int,
    ) -> None:
        db.execute(
            """
            INSERT INTO audit_log (passport_id, event_type, state_seq, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (passport_id, event_type, int(state_seq), jcs_encode(payload).decode("utf-8"), int(now)),
        )

    def _migrate_x402_seq_window(self) -> None:
        cols = {str(row[1]) for row in self._db.execute("PRAGMA table_info(x402_mandate_seqs)").fetchall()}
        if "highest_seq" not in cols:
            self._db.execute("ALTER TABLE x402_mandate_seqs ADD COLUMN highest_seq INTEGER NOT NULL DEFAULT 0")
        if "seen_mask_hex" not in cols:
            self._db.execute(
                "ALTER TABLE x402_mandate_seqs ADD COLUMN seen_mask_hex TEXT NOT NULL DEFAULT '0000000000000000'"
            )
        rows = self._db.execute(
            """
            SELECT passport_id, agent_pubkey, mandate_id_hex, next_seq, highest_seq, seen_mask_hex
            FROM x402_mandate_seqs
            """
        ).fetchall()
        for passport_id, agent_pubkey, mandate_id_hex, next_seq, highest_seq, seen_mask_hex in rows:
            next_seq_i = int(next_seq)
            highest_i = int(highest_seq or 0)
            mask_hex = str(seen_mask_hex or "0000000000000000")
            if highest_i == 0 and mask_hex == "0000000000000000" and next_seq_i > 1:
                highest_i = next_seq_i - 1
                width = min(highest_i, X402_SEQ_WINDOW)
                mask = ((1 << width) - 1) & X402_SEQ_MASK64
                self._db.execute(
                    """
                    UPDATE x402_mandate_seqs
                    SET highest_seq = ?, seen_mask_hex = ?, next_seq = ?
                    WHERE passport_id = ? AND agent_pubkey = ? AND mandate_id_hex = ?
                    """,
                    (
                        highest_i,
                        f"{mask:016x}",
                        highest_i + 1,
                        passport_id,
                        agent_pubkey,
                        mandate_id_hex,
                    ),
                )

    @staticmethod
    def _load_x402_seq_window_in_tx(
        db: sqlite3.Connection,
        passport_id: str,
        agent_pubkey: str,
        mandate_id_hex: str,
    ) -> tuple[int, int, bool]:
        row = db.execute(
            """
            SELECT next_seq, highest_seq, seen_mask_hex FROM x402_mandate_seqs
            WHERE passport_id = ? AND agent_pubkey = ? AND mandate_id_hex = ?
            """,
            (passport_id, agent_pubkey, mandate_id_hex),
        ).fetchone()
        if row is None:
            return 0, 0, False
        next_seq = int(row[0])
        highest = int(row[1] or 0)
        mask_hex = str(row[2] or "0000000000000000")
        if highest == 0 and next_seq > 1:
            highest = next_seq - 1
        mask = int(mask_hex, 16) & X402_SEQ_MASK64
        if mask == 0 and highest > 0:
            width = min(highest, X402_SEQ_WINDOW)
            mask = ((1 << width) - 1) & X402_SEQ_MASK64
        return highest, mask, True

    @staticmethod
    def peek_x402_seq_in_tx(
        db: sqlite3.Connection,
        passport_id: str,
        agent_pubkey: str,
        mandate_id_hex: str,
    ) -> int:
        """Return the durable next unused x402 mandate sequence number (0 if none recorded)."""
        highest, _mask, exists = PassportStateStore._load_x402_seq_window_in_tx(
            db, passport_id, agent_pubkey, mandate_id_hex
        )
        if not exists:
            return 0
        return highest + 1

    @staticmethod
    def check_x402_seq_acceptable_in_tx(
        db: sqlite3.Connection,
        passport_id: str,
        agent_pubkey: str,
        mandate_id_hex: str,
        seq: int,
    ) -> None:
        """Fail closed on exact replay or seq more than 63 behind `highest_seq`."""
        chosen = validate_u63(seq, "seq")
        highest, mask, exists = PassportStateStore._load_x402_seq_window_in_tx(
            db, passport_id, agent_pubkey, mandate_id_hex
        )
        if not exists or highest == 0:
            return
        if chosen > highest:
            return
        if chosen + (X402_SEQ_WINDOW - 1) < highest:
            raise PassportValidationError(
                f"x402 seq stale: {chosen} is more than {X402_SEQ_WINDOW - 1} behind highest_seq {highest}",
                error_code="E_X402_SEQ_REPLAY",
            )
        age = highest - chosen
        if mask & (1 << age):
            raise PassportValidationError(
                f"x402 seq replay: {chosen} already seen (highest_seq {highest})",
                error_code="E_X402_SEQ_REPLAY",
            )

    @staticmethod
    def allocate_x402_seq_in_tx(
        db: sqlite3.Connection,
        passport_id: str,
        agent_pubkey: str,
        mandate_id_hex: str,
        *,
        min_next_seq: int = 1,
        explicit_seq: int | None = None,
    ) -> int:
        """Durably accept an x402 seq into the 64-bit sliding window. Never recycles a burned seq."""
        highest, mask, exists = PassportStateStore._load_x402_seq_window_in_tx(
            db, passport_id, agent_pubkey, mandate_id_hex
        )
        floor = max((highest + 1) if exists else 0, int(min_next_seq), 1)
        if explicit_seq is not None:
            chosen = validate_u63(explicit_seq, "seq")
            PassportStateStore.check_x402_seq_acceptable_in_tx(
                db, passport_id, agent_pubkey, mandate_id_hex, chosen
            )
        else:
            if floor >= MAX_I63:
                raise PassportValidationError(
                    f"x402 seq exhausted: next_seq {floor} >= {MAX_I63}",
                    error_code="E_INVALID_PARAMS",
                )
            chosen = validate_u63(floor, "seq")
        if chosen >= MAX_I63:
            raise PassportValidationError(
                f"x402 seq exhausted: {chosen} >= {MAX_I63}",
                error_code="E_INVALID_PARAMS",
            )
        if chosen < 1:
            raise PassportValidationError(
                f"x402 seq {chosen} must be >= 1",
                error_code="E_INVALID_PARAMS",
            )

        if not exists or highest == 0:
            new_highest = chosen
            new_mask = 1
        elif chosen > highest:
            shift = chosen - highest
            if shift >= X402_SEQ_WINDOW:
                new_mask = 1
            else:
                new_mask = ((mask << shift) | 1) & X402_SEQ_MASK64
            new_highest = chosen
        else:
            age = highest - chosen
            new_mask = (mask | (1 << age)) & X402_SEQ_MASK64
            new_highest = highest

        new_next = new_highest + 1
        db.execute(
            """
            INSERT INTO x402_mandate_seqs (
                passport_id, agent_pubkey, mandate_id_hex, next_seq, highest_seq, seen_mask_hex
            )
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(passport_id, agent_pubkey, mandate_id_hex) DO UPDATE SET
                next_seq = excluded.next_seq,
                highest_seq = excluded.highest_seq,
                seen_mask_hex = excluded.seen_mask_hex
            """,
            (
                passport_id,
                agent_pubkey,
                mandate_id_hex,
                new_next,
                new_highest,
                f"{new_mask:016x}",
            ),
        )
        return chosen


# ---------------------------------------------------------------------------
# Keyfile Helpers (CLI & Host Tooling)
# ---------------------------------------------------------------------------


def load_owner_key(path: Path | str) -> KeyPair:
    raw = Path(path).read_text(encoding="utf-8").strip()
    sk_hex = validate_hex(raw, 32, "owner_key")
    return KeyPair.from_secret(bytes.fromhex(sk_hex))


def load_or_create_owner_key(path: Path | str) -> tuple[KeyPair, bool]:
    target = Path(path)
    if target.exists():
        return load_owner_key(target), False
    kp = KeyPair.generate()
    write_bytes_atomic(target, (kp.secret_bytes.hex() + "\n").encode("ascii"), mode=0o600)
    return kp, True


def load_seal_key(path: Path | str) -> HybridKeyPair:
    raw = Path(path).read_text(encoding="utf-8").strip()
    if len(raw) == 192 and _LOWER_HEX_RE.match(raw):
        return generate_hybrid_keypair(seed96=bytes.fromhex(raw))
    if len(raw) == 64 and _LOWER_HEX_RE.match(raw):
        return derive_hybrid_keypair_from_seed(bytes.fromhex(raw))
    raise PassportValidationError("seal key must be 64-hex (32B) or 192-hex (96B) lowercase seed")


def load_or_create_seal_key(path: Path | str) -> tuple[HybridKeyPair, bool]:
    target = Path(path)
    if target.exists():
        return load_seal_key(target), False
    seed96 = secrets.token_bytes(96)
    write_bytes_atomic(target, (seed96.hex() + "\n").encode("ascii"), mode=0o600)
    return generate_hybrid_keypair(seed96=seed96), True
