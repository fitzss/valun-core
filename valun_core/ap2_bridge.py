"""Google AP2 ES256 SD-JWT Mandate Bridge & Sidecar Slot 3 Witness Builder.

Pure Python standard-library implementation (zero third-party runtime imports) that:
  1. Parses, strictly validates, and verifies Google AP2 SD-JWT Payment Mandates:
     - `vct == "mandate.payment.1"` (closed mandate; requires explicit non-wildcard merchant allowlist).
     - `vct == "mandate.payment.open.1"` (open/standing mandate; optional merchant allowlist).
     - Verifies NIST P-256 (ES256, RFC 7515/7518 IEEE P1363 64-byte `r || s`) signatures
       via `valun_core.three_vendor_dkg` (`P256`, `ECPublicKey`, `ECPrivateKey`) and
       RFC 9901 `_sd` selective-disclosure SHA-256 digests (including nested objects).
     - Rejects duplicate JSON keys, `NaN`/`Infinity`, non-canonical base64url, unsupported
       algorithms, duplicate or unmatched disclosures, claim collisions, and expired mandates.
  2. Canonically binds verified AP2 mandate constraints (`max_amount`, `currency`,
     `merchant_allowlist`, `expires_at`, `mandate_id`, `vct`) into a 57-byte
     `pred_agent_mandate_breach.es` subject (`agentPk33 || mandateId16 || spendCap8`)
     and bridges it into a `surety_kernel.ValunBearerWarrant` (via 2-of-3 FaFROST
     `FrostQuorum` or 2-of-3 blind threshold `EnclaveWarrantSigner`s from `blind_warrant.py`).
  3. Signs/verifies 97-byte `pred_agent_mandate_breach.es` spend receipts using hedged
     ErgoScript Schnorr nonces (`surety_kernel.schnorr_sign_ergo`), selects minimal
     `k in 2..4` breach evidence (spend-cap overrun or duplicate-sequence equivocation),
     and constructs complete unsigned Sidecar Slot 3 Branch A slashing transactions ready
     for `OfflineErgo6VM` / `WarrantySigned` verification on unmodified `ergo-6.0.8.jar`.
  4. Enforces fail-closed `MainnetActivationBlockedError` whenever `btc_network` is not
     an explicitly allowed non-mainnet environment (`offline`, `regtest`, `signet`) without
     a verified `ReadinessAttestation`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
import os
import re
import struct
import time
from typing import Any

from . import blind_warrant as _bw
from . import surety_kernel as _sk
from . import v20_microkernel as _v20
from .taproot_adaptor import (
    MainnetActivationBlockedError,
    ReadinessAttestation,
    assert_btc_network_allowed,
)
from .three_vendor_dkg import (
    P256,
    ECPrivateKey,
    ECPublicKey,
    b64url_decode,
    b64url_encode,
)

__all__ = [
    "AP2_VCT_CLOSED",
    "AP2_VCT_OPEN",
    "AP2_SUPPORTED_VCTS",
    "AP2_ALLOWED_TYPS",
    "AP2_ALLOWED_SD_ALGS",
    "PRED_AGENT_MANDATE_BREACH_CONTRACT",
    "PRED_AGENT_MANDATE_BREACH_MAX_RECEIPTS",
    "PRED_AGENT_MANDATE_BREACH_MAX_SEQ",
    "PRED_AGENT_MANDATE_BREACH_MIN_RECEIPTS",
    "PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT",
    "AP2Error",
    "AP2MandateError",
    "AP2SignatureError",
    "AP2DisclosureError",
    "AP2ExpiredError",
    "MainnetActivationBlockedError",
    "ReadinessAttestation",
    "assert_btc_network_allowed",
    "VerifiedAP2Mandate",
    "BridgedMandateWarrant",
    "MandateReceipt",
    "MandateBreachWitness",
    "Slot3SlashingTransaction",
    "default_mandate_predicate_hash",
    "parse_p256_public_key",
    "p256_public_key_to_jwk",
    "compute_merchant_id16",
    "derive_mandate_id16",
    "pack_mandate_subject57",
    "issue_ap2_sd_jwt",
    "verify_ap2_sd_jwt",
    "bridge_ap2_to_warrant",
    "sign_mandate_receipt",
    "verify_mandate_receipt",
    "select_breach_evidence",
    "build_slot3_slashing_tx",
    "build_default_vault_and_slot3_boxes",
]

AP2_VCT_CLOSED = "mandate.payment.1"
AP2_VCT_OPEN = "mandate.payment.open.1"
AP2_SUPPORTED_VCTS: frozenset[str] = frozenset({AP2_VCT_CLOSED, AP2_VCT_OPEN})
AP2_ALLOWED_TYPS: frozenset[str] = frozenset({"dc+sd-jwt", "vc+sd-jwt", "ap2+sd-jwt", "sd-jwt"})
AP2_ALLOWED_SD_ALGS: frozenset[str] = frozenset({"sha-256"})
AP2_SECURITY_CRITICAL_CLAIMS: frozenset[str] = frozenset(
    {"merchant_allowlist", "agent_pk", "per_tx_max_amount", "max_seq", "nbf", "max_amount", "currency"}
)

PRED_AGENT_MANDATE_BREACH_CONTRACT = "pred_agent_mandate_breach.es"
PRED_AGENT_MANDATE_BREACH_MIN_RECEIPTS = 2
PRED_AGENT_MANDATE_BREACH_MAX_RECEIPTS = 4
PRED_AGENT_MANDATE_BREACH_MAX_SEQ = PRED_AGENT_MANDATE_BREACH_MAX_RECEIPTS  # 4 (closes B5 5-receipt smurfing)
PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT = 9_900_000_000_000_000  # 9.9e15 (pred_agent_mandate_breach.es:14)

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_MANDATE_ID16_DOMAIN = b"valun/ap2/mandate-id16/1:"
_MANDATE_BINDING_DOMAIN = b"valun/ap2/binding/1:"
_MERCHANT_ID16_DOMAIN = b"valun/x402/merchant/1:"
_MAX_SD_DEPTH = 12


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class AP2Error(ValueError):
    """Base fail-closed error for AP2 SD-JWT parsing, verification, and bridging."""

    error_reason: str = "invalid_ap2_mandate"

    def __init__(self, message: str, *, error_reason: str | None = None) -> None:
        super().__init__(message)
        if error_reason is not None:
            self.error_reason = error_reason


class AP2MandateError(AP2Error):
    """Invalid AP2 mandate structure, schema, `vct`, or constraint."""

    error_reason = "invalid_ap2_mandate"


class AP2SignatureError(AP2Error):
    """Invalid ES256 (NIST P-256) JWS header, signature encoding, or ECDSA verification."""

    error_reason = "invalid_ap2_mandate"


class AP2DisclosureError(AP2Error):
    """Invalid SD-JWT disclosure syntax, duplicate disclosure, or `_sd` SHA-256 mismatch."""

    error_reason = "invalid_ap2_disclosure_hash"


class AP2ExpiredError(AP2Error):
    """AP2 mandate is expired or not yet valid."""

    error_reason = "ap2_mandate_expired"


# ---------------------------------------------------------------------------
# Strict JSON, Base64url & Key Helpers
# ---------------------------------------------------------------------------


def _b64u_str(raw: bytes) -> str:
    return b64url_encode(raw).decode("ascii")


_len_frame = _sk._len_frame


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise AP2MandateError(f"duplicate JSON member: {k!r}")
        out[k] = v
    return out


def _reject_constant(token: str) -> None:
    raise AP2MandateError(f"invalid JSON numeric constant: {token!r}")


def _assert_no_surrogates(root: Any) -> None:
    """Iteratively reject lone UTF-16 surrogates decoded from JSON `\\uD800`..`\\uDFFF` escapes."""
    stack: list[Any] = [root]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _SURROGATE_RE.search(cur) is not None:
                raise AP2MandateError("malformed JSON payload: lone UTF-16 surrogate not allowed")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


def _loads_strict_json(raw: bytes) -> Any:
    try:
        obj = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
    except AP2Error:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise AP2MandateError(f"malformed JSON payload: {exc}") from exc
    if b"\\u" in raw or b"\\U" in raw:
        _assert_no_surrogates(obj)
    return obj


def _loads_strict_object(raw: bytes) -> dict[str, Any]:
    obj = _loads_strict_json(raw)
    if not isinstance(obj, dict):
        raise AP2MandateError("expected JSON object")
    return obj


def _require_pos_int(value: Any, name: str, *, allow_zero: bool = False, upper: int | None = None) -> int:
    if type(value) is not int:
        raise AP2MandateError(f"{name} must be an integer")
    low = 0 if allow_zero else 1
    if value < low:
        raise AP2MandateError(f"{name} must be >= {low}")
    if upper is not None and value > upper:
        raise AP2MandateError(f"{name} must be <= {upper}")
    return value


def _require_nonempty_str(value: Any, name: str) -> str:
    if type(value) is not str or not value.strip():
        raise AP2MandateError(f"{name} must be a non-empty string")
    if _SURROGATE_RE.search(value) is not None:
        raise AP2MandateError(f"{name} contains lone UTF-16 surrogate")
    return value


def parse_p256_public_key(pub: Any) -> ECPublicKey:
    """Parse a NIST P-256 public key from `ECPublicKey`, SEC1 bytes (33/65 B), `(x, y)` tuple, or JWK dict."""
    if isinstance(pub, ECPublicKey):
        if pub.curve is not P256:
            raise AP2SignatureError(f"expected NIST P-256 key, got {pub.curve.name!r}")
        if not P256.on_curve(pub.point):
            raise AP2SignatureError("P-256 public key point is not on curve")
        return pub
    if isinstance(pub, (bytes, bytearray)):
        try:
            return ECPublicKey.from_encoded_point(P256, bytes(pub))
        except ValueError as exc:
            raise AP2SignatureError(f"invalid SEC1 P-256 public key: {exc}") from exc
    if isinstance(pub, tuple) and len(pub) == 2 and type(pub[0]) is int and type(pub[1]) is int:
        if not P256.on_curve(pub):
            raise AP2SignatureError("P-256 (x, y) point is not on curve")
        return ECPublicKey(P256, pub)
    if isinstance(pub, Mapping):
        if pub.get("kty") != "EC" or pub.get("crv") != "P-256":
            raise AP2SignatureError("JWK must specify kty='EC' and crv='P-256'")
        try:
            x_raw = b64url_decode(str(pub["x"]))
            y_raw = b64url_decode(str(pub["y"]))
        except (KeyError, ValueError) as exc:
            raise AP2SignatureError(f"invalid P-256 JWK coordinates: {exc}") from exc
        if len(x_raw) != 32 or len(y_raw) != 32:
            raise AP2SignatureError("P-256 JWK coordinates must be exactly 32 bytes each")
        return parse_p256_public_key((int.from_bytes(x_raw, "big"), int.from_bytes(y_raw, "big")))
    raise AP2SignatureError(f"unsupported P-256 public key representation: {type(pub).__name__}")


def p256_public_key_to_jwk(pub: Any, *, kid: str | None = None) -> dict[str, str]:
    """Serialize a NIST P-256 public key into RFC 7517 JWK format."""
    key = parse_p256_public_key(pub)
    jwk: dict[str, str] = {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64u_str(key.point[0].to_bytes(32, "big")),
        "y": _b64u_str(key.point[1].to_bytes(32, "big")),
    }
    if kid is not None:
        jwk["kid"] = kid
    return jwk


def default_mandate_predicate_hash() -> bytes:
    """Return the verified 32-byte BLAKE2b-256 digest of `pred_agent_mandate_breach.es`."""
    meta = _v20.load_v20_surety_metadata()[PRED_AGENT_MANDATE_BREACH_CONTRACT]
    return bytes.fromhex(meta["ergo_tree_blake2b256"])


def compute_merchant_id16(pay_to: str) -> bytes:
    """Deterministically derive the 16-byte `pred_agent_mandate_breach.es` merchant identifier."""
    clean = _require_nonempty_str(pay_to, "pay_to")
    return _sk.blake2b256(_MERCHANT_ID16_DOMAIN + clean.encode("utf-8"))[:16]


def derive_mandate_id16(
    *,
    vct: str,
    mandate_id: str,
    currency: str,
    max_amount: int,
    expires_at: int,
    merchant_allowlist: Sequence[str],
    issuer: str = "",
) -> bytes:
    """Derive a collision-resistant 16-byte L1 `mandateId16` binding all canonical AP2 constraints."""
    try:
        allow_bytes = b"".join(_len_frame(m.encode("utf-8")) for m in sorted(set(merchant_allowlist)))
        preimage = (
            _MANDATE_ID16_DOMAIN
            + _len_frame(vct.encode("utf-8"))
            + _len_frame(issuer.encode("utf-8"))
            + _len_frame(mandate_id.encode("utf-8"))
            + _len_frame(currency.encode("utf-8"))
            + struct.pack(">QQ", max_amount, expires_at)
            + _len_frame(allow_bytes)
        )
    except (UnicodeEncodeError, struct.error, OverflowError) as exc:
        raise AP2MandateError(f"invalid AP2 mandate field encoding: {exc}") from exc
    return _sk.blake2b256(preimage)[:16]


def pack_mandate_subject57(agent_pk33: bytes, mandate_id16: bytes, spend_cap: int) -> bytes:
    """Pack exact 57-byte `pred_agent_mandate_breach.es` R6 subject: `agentPk33 || mandateId16 || spendCap8`."""
    if type(agent_pk33) is not bytes or len(agent_pk33) != 33:
        raise AP2MandateError("agent_pk33 must be 33 bytes")
    _sk.decode_point(agent_pk33)
    if type(mandate_id16) is not bytes or len(mandate_id16) != 16:
        raise AP2MandateError("mandate_id16 must be 16 bytes")
    _require_pos_int(spend_cap, "spend_cap", allow_zero=True, upper=PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT * 10)
    return agent_pk33 + mandate_id16 + struct.pack(">Q", spend_cap)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedAP2Mandate:
    """Verified, canonically parsed Google AP2 SD-JWT Payment Mandate."""

    vct: str
    mandate_id: str
    mandate_id16: bytes
    max_amount: int
    currency: str
    merchant_allowlist: tuple[str, ...]
    expires_at: int
    issuer: str
    subject: str
    agent_pk: bytes | None
    issued_at: int | None
    not_before: int | None
    per_tx_max_amount: int | None
    header: dict[str, Any]
    claims: dict[str, Any]
    disclosed_claims: dict[str, Any]
    disclosed_digests: tuple[str, ...]
    sd_jwt_sha256: bytes
    max_seq: int | None = None
    key_binding_verified: bool = False

    @property
    def is_open(self) -> bool:
        return self.vct == AP2_VCT_OPEN

    @property
    def is_closed(self) -> bool:
        return self.vct == AP2_VCT_CLOSED

    def check_merchant_allowed(self, merchant: str) -> bool:
        """Return True iff `merchant` is authorized under this mandate (open wildcard requires explicit '*')."""
        if not isinstance(merchant, str) or not merchant:
            return False
        if self.is_open and "*" in self.merchant_allowlist:
            return True
        return merchant in self.merchant_allowlist

    def check_active(self, now: int | None = None) -> bool:
        ts = int(time.time()) if now is None else int(now)
        if self.not_before is not None and ts < self.not_before:
            return False
        return ts <= self.expires_at

    def canonical_binding_digest(self) -> bytes:
        """Return 32-byte BLAKE2b-256 canonical binding digest over all verified mandate fields."""
        payload = {
            "vct": self.vct,
            "iss": self.issuer,
            "sub": self.subject,
            "mandate_id": self.mandate_id,
            "mandate_id16": self.mandate_id16.hex(),
            "max_amount": self.max_amount,
            "currency": self.currency,
            "merchant_allowlist": list(self.merchant_allowlist),
            "expires_at": self.expires_at,
            "per_tx_max_amount": self.per_tx_max_amount,
            "max_seq": self.max_seq,
            "agent_pk": self.agent_pk.hex() if self.agent_pk is not None else None,
            "sd_jwt_sha256": self.sd_jwt_sha256.hex(),
        }
        return _sk.blake2b256(_MANDATE_BINDING_DOMAIN + _canonical_json_bytes(payload))


@dataclass(frozen=True)
class BridgedMandateWarrant:
    """Verified AP2 mandate bridged into a `ValunBearerWarrant` + `pred_agent_mandate_breach.es` ABI."""

    warrant: _sk.ValunBearerWarrant
    mandate: VerifiedAP2Mandate
    agent_pk: bytes
    mandate_id16: bytes
    spend_cap_lattice: int
    lattice_scale: int
    subject57: bytes
    warrant_id: bytes
    vault_nft_id: bytes
    predicate_hash: bytes
    blind_result: _bw.BlindIssuanceResult | None = None

    @property
    def warranty_header(self) -> str:
        return self.warrant.to_http_header()


@dataclass(frozen=True)
class MandateReceipt:
    """Decoded 97-byte `pred_agent_mandate_breach.es` off-chain spend receipt."""

    seq: int
    amount: int
    merchant_id16: bytes
    sig65: bytes
    raw97: bytes

    @property
    def record81(self) -> bytes:
        return self.merchant_id16 + self.sig65


@dataclass(frozen=True)
class MandateBreachWitness:
    """Deterministic `pred_agent_mandate_breach.es` witness (`k in 2..4` receipts)."""

    breach_type: str  # "cap_breach" | "equivocation"
    receipts: tuple[MandateReceipt, ...]
    packed_records: bytes
    seqs: tuple[int, ...]
    amts: tuple[int, ...]
    total_amount: int
    spend_cap: int
    payout: int
    vault_nft_id: bytes
    agent_pk: bytes
    mandate_id16: bytes
    subject57: bytes
    warrant_id: bytes | None = None

    def predicate_extension(self) -> dict[str, str]:
        """Return ErgoScript context extension dict for `INPUTS(2)` (`pred_agent_mandate_breach.es`)."""
        return {
            "0": _sk.sigma_coll_byte(self.packed_records),
            "1": _sk.sigma_coll_long(list(self.seqs)),
            "2": _sk.sigma_coll_long(list(self.amts)),
        }

    def digest(self) -> bytes:
        return _sk.blake2b256(
            b"valun/ap2/breach-witness/1:"
            + _len_frame(self.breach_type.encode("ascii"))
            + self.vault_nft_id
            + self.subject57
            + struct.pack(">Q", self.payout)
            + self.packed_records
            + b"".join(struct.pack(">QQ", s, a) for s, a in zip(self.seqs, self.amts, strict=True))
        )


@dataclass(frozen=True)
class Slot3SlashingTransaction:
    """Complete unsigned Sidecar Slot 3 Branch A slashing transaction ready for Ergo 6.0.8 execution."""

    tx_id: str
    height: int
    payout: int
    breach_type: str
    warrant: _sk.ValunBearerWarrant
    witness: MandateBreachWitness
    inputs: tuple[dict[str, Any], dict[str, Any], dict[str, Any]]  # (vault_in, slot3_in, pred_in)
    outputs: tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]
    extensions: tuple[dict[str, str], dict[str, str], dict[str, str]]
    avl_proof: bytes
    next_avl_digest: bytes

    def context_for_input(self, self_index: int) -> dict[str, Any]:
        if self_index not in (0, 1, 2):
            raise ValueError("self_index must be 0, 1, or 2")
        return _sk.make_ergo_like_context(
            height=self.height,
            boxes_to_spend=list(self.inputs),
            outputs=list(self.outputs),
            self_index=self_index,
            extensions=[dict(e) for e in self.extensions],
            tx_id=self.tx_id,
        )


# ---------------------------------------------------------------------------
# ES256 AP2 SD-JWT Issuance & Verification (Pure Stdlib, Hedged Nonces)
# ---------------------------------------------------------------------------


def _normalize_p256_private_key(sk: ECPrivateKey | int) -> ECPrivateKey:
    if isinstance(sk, ECPrivateKey):
        if sk.curve is not P256:
            raise AP2SignatureError(f"expected NIST P-256 private key, got {sk.curve.name!r}")
        return sk
    if type(sk) is int:
        try:
            return ECPrivateKey.from_scalar(P256, sk)
        except ValueError as exc:
            raise AP2SignatureError(f"invalid P-256 private scalar: {exc}") from exc
    raise AP2SignatureError(f"unsupported P-256 private key type: {type(sk).__name__}")


def _make_disclosure_salt(claim_name: str, *, salt_override: str | None = None) -> str:
    if salt_override is not None:
        return _require_nonempty_str(salt_override, "disclosure salt")
    raw = os.urandom(16)
    return _b64u_str(raw)


def issue_ap2_sd_jwt(
    issuer_sk: ECPrivateKey | int,
    *,
    mandate_id: str,
    max_amount: int,
    currency: str,
    expires_at: int,
    vct: str = AP2_VCT_CLOSED,
    merchant_allowlist: Sequence[str] = (),
    issuer: str = "https://wallet.valun.local",
    subject: str = "ap2:agent-payment-mandate",
    agent_pk: bytes | None = None,
    issued_at: int | None = None,
    not_before: int | None = None,
    per_tx_max_amount: int | None = None,
    max_seq: int | None = None,
    breach_enforceable: bool = True,
    selectively_disclose: Sequence[str] = ("max_amount", "currency", "merchant_allowlist", "agent_pk"),
    withhold_claims: Sequence[str] = (),
    extra_claims: Mapping[str, Any] | None = None,
    kid: str | None = None,
    typ: str = "dc+sd-jwt",
    cnf_p256_pub: Any = None,
    holder_kb_sk: ECPrivateKey | int | None = None,
    kb_aud: str | None = None,
    kb_nonce: str | None = None,
    disclosure_salts: Mapping[str, str] | None = None,
) -> tuple[str, ECPublicKey]:
    """Issue a real ES256 (NIST P-256) signed AP2 SD-JWT Payment Mandate.

    Uses `three_vendor_dkg.ECPrivateKey.sign_ecdsa_raw` (hedged ECDSA nonces via
    `valun_core.schnorr.hedged_nonce_scalar` + `os.urandom(32)`).
    """
    priv = _normalize_p256_private_key(issuer_sk)
    if vct not in AP2_SUPPORTED_VCTS:
        raise AP2MandateError(f"unsupported AP2 vct {vct!r}")
    if typ not in AP2_ALLOWED_TYPS:
        raise AP2MandateError(f"unsupported SD-JWT typ {typ!r}")
    _require_nonempty_str(mandate_id, "mandate_id")
    _require_pos_int(max_amount, "max_amount", allow_zero=True, upper=PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT * 10)
    _require_nonempty_str(currency, "currency")
    _require_pos_int(expires_at, "expires_at", allow_zero=False, upper=(1 << 62))
    allow_list = [str(m) for m in merchant_allowlist]
    if vct == AP2_VCT_CLOSED:
        if not allow_list or any(m == "*" or not m.strip() for m in allow_list):
            raise AP2MandateError("closed mandate (mandate.payment.1) requires a non-empty, non-wildcard merchant_allowlist")
    if agent_pk is not None:
        _sk.decode_point(agent_pk)
    if per_tx_max_amount is not None:
        _require_pos_int(per_tx_max_amount, "per_tx_max_amount", allow_zero=False, upper=max_amount)
    if type(breach_enforceable) is not bool:
        raise AP2MandateError("breach_enforceable must be a bool")
    if breach_enforceable:
        eff_max_seq: int | None = PRED_AGENT_MANDATE_BREACH_MAX_SEQ if max_seq is None else max_seq
        if type(eff_max_seq) is not int or eff_max_seq < 1:
            raise AP2MandateError(
                f"breach-enforceable mandate max_seq must be an integer in [1, {PRED_AGENT_MANDATE_BREACH_MAX_SEQ}]"
            )
        if eff_max_seq > PRED_AGENT_MANDATE_BREACH_MAX_SEQ:
            raise AP2MandateError(
                f"breach-enforceable mandate max_seq {eff_max_seq} exceeds "
                f"{PRED_AGENT_MANDATE_BREACH_CONTRACT} limit {PRED_AGENT_MANDATE_BREACH_MAX_SEQ}"
            )
    else:
        eff_max_seq = (
            _require_pos_int(max_seq, "max_seq", allow_zero=False, upper=(1 << 62))
            if max_seq is not None
            else None
        )

    all_claims: dict[str, Any] = {
        "vct": vct,
        "iss": issuer,
        "sub": subject,
        "mandate_id": mandate_id,
        "max_amount": max_amount,
        "currency": currency,
        "expires_at": expires_at,
        "exp": expires_at,
        "iat": int(time.time()) if issued_at is None else int(issued_at),
    }
    if not_before is not None:
        all_claims["nbf"] = int(not_before)
    if allow_list or vct == AP2_VCT_CLOSED:
        all_claims["merchant_allowlist"] = allow_list
    if agent_pk is not None:
        all_claims["agent_pk"] = agent_pk.hex()
    if per_tx_max_amount is not None:
        all_claims["per_tx_max_amount"] = per_tx_max_amount
    if eff_max_seq is not None:
        all_claims["max_seq"] = eff_max_seq
    if cnf_p256_pub is not None:
        all_claims["cnf"] = {"jwk": p256_public_key_to_jwk(cnf_p256_pub)}
    if extra_claims:
        for k, v in extra_claims.items():
            if k in all_claims or k in ("_sd", "_sd_alg", "...", "max_seq"):
                raise AP2MandateError(f"conflicting extra claim {k!r}")
            all_claims[k] = v

    sd_set = set(selectively_disclose)
    withhold_set = set(withhold_claims)
    disclosures: list[str] = []
    sd_hashes: list[str] = []
    payload: dict[str, Any] = {}
    salts = dict(disclosure_salts or {})

    for key in sorted(all_claims.keys()):
        if key in sd_set and key not in ("vct", "iss", "_sd_alg", "cnf"):
            salt = _make_disclosure_salt(key, salt_override=salts.get(key))
            disc_b64 = _b64u_str(_canonical_json_bytes([salt, key, all_claims[key]]))
            sd_hashes.append(_b64u_str(hashlib.sha256(disc_b64.encode("ascii")).digest()))
            if key not in withhold_set:
                disclosures.append(disc_b64)
        else:
            payload[key] = all_claims[key]

    if sd_hashes:
        payload["_sd_alg"] = "sha-256"
        payload["_sd"] = sorted(sd_hashes)

    header: dict[str, Any] = {"alg": "ES256", "typ": typ}
    if kid is not None:
        header["kid"] = kid

    header_b64 = _b64u_str(_canonical_json_bytes(header))
    payload_b64 = _b64u_str(_canonical_json_bytes(payload))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_raw = priv.sign_ecdsa_raw(signing_input)
    sig_b64 = _b64u_str(sig_raw)
    issuer_jwt = f"{header_b64}.{payload_b64}.{sig_b64}"

    sd_jwt_no_kb = issuer_jwt + "~" + "".join(f"{d}~" for d in disclosures)
    kb_jwt = ""
    if holder_kb_sk is not None:
        if not kb_aud or not kb_nonce:
            raise AP2MandateError("kb_aud and kb_nonce are required when issuing a key-binding JWT")
        kb_priv = _normalize_p256_private_key(holder_kb_sk)
        sd_hash = _b64u_str(hashlib.sha256(sd_jwt_no_kb.encode("ascii")).digest())
        kb_hdr_b64 = _b64u_str(_canonical_json_bytes({"alg": "ES256", "typ": "kb+jwt"}))
        kb_pay_b64 = _b64u_str(
            _canonical_json_bytes(
                {
                    "iat": int(time.time()) if issued_at is None else int(issued_at),
                    "aud": kb_aud,
                    "nonce": kb_nonce,
                    "sd_hash": sd_hash,
                }
            )
        )
        kb_sig_b64 = _b64u_str(kb_priv.sign_ecdsa_raw(f"{kb_hdr_b64}.{kb_pay_b64}".encode("ascii")))
        kb_jwt = f"{kb_hdr_b64}.{kb_pay_b64}.{kb_sig_b64}"

    return sd_jwt_no_kb + kb_jwt, priv.public_key()


def _parse_disclosure(disc_b64: str) -> tuple[str, str, Any]:
    if not isinstance(disc_b64, str) or not disc_b64:
        raise AP2DisclosureError("empty SD-JWT disclosure")
    try:
        raw = b64url_decode(disc_b64)
    except ValueError as exc:
        raise AP2DisclosureError(f"invalid base64url in disclosure: {exc}") from exc
    try:
        arr = _loads_strict_json(raw)
    except AP2Error as exc:
        raise AP2DisclosureError(f"invalid JSON in disclosure: {exc}") from exc
    if not isinstance(arr, list) or len(arr) != 3:
        raise AP2DisclosureError("object-property disclosure must be a 3-element JSON array [salt, name, value]")
    salt, name, value = arr
    if type(salt) is not str or not salt:
        raise AP2DisclosureError("disclosure salt must be a non-empty string")
    if type(name) is not str or not name or name in ("_sd", "..."):
        raise AP2DisclosureError(f"illegal disclosure claim name: {name!r}")
    digest = _b64u_str(hashlib.sha256(disc_b64.encode("ascii")).digest())
    return digest, name, value


def _unpack_sd_object(
    obj: Any,
    disc_map: dict[str, tuple[str, Any]],
    declared_digests: set[str],
    consumed: set[str],
    disclosed_out: dict[str, Any],
    *,
    depth: int,
    prefix: str = "",
) -> Any:
    if depth > _MAX_SD_DEPTH:
        raise AP2DisclosureError("SD-JWT nesting exceeds maximum allowed depth")
    if isinstance(obj, list):
        return [
            _unpack_sd_object(item, disc_map, declared_digests, consumed, disclosed_out, depth=depth + 1, prefix=prefix)
            for item in obj
        ]
    if not isinstance(obj, dict):
        return obj

    if depth > 0 and "_sd_alg" in obj:
        raise AP2DisclosureError("_sd_alg is only permitted in the top-level JWT payload")
    if "..." in obj:
        raise AP2DisclosureError("array-element '...' selective disclosures are not supported")

    out: dict[str, Any] = {}
    sd_list = obj.get("_sd")
    if sd_list is not None:
        if not isinstance(sd_list, list) or any(type(x) is not str or not x for x in sd_list):
            raise AP2DisclosureError("_sd claim must be an array of non-empty digest strings")
        if len(set(sd_list)) != len(sd_list):
            raise AP2DisclosureError("duplicate digest entry inside _sd array")
        for digest in sd_list:
            if digest in declared_digests:
                raise AP2DisclosureError(f"duplicate digest entry across _sd arrays: {digest}")
            declared_digests.add(digest)
            if digest in disc_map:
                if digest in consumed:
                    raise AP2DisclosureError(f"disclosure digest referenced more than once: {digest}")
                consumed.add(digest)
                claim_name, claim_val = disc_map[digest]
                if claim_name in obj or claim_name in out:
                    raise AP2DisclosureError(f"disclosed claim collides with existing property: {claim_name!r}")
                path = f"{prefix}.{claim_name}" if prefix else claim_name
                resolved = _unpack_sd_object(
                    claim_val, disc_map, declared_digests, consumed, disclosed_out, depth=depth + 1, prefix=path
                )
                out[claim_name] = resolved
                disclosed_out[path] = resolved

    for k, v in obj.items():
        if k in ("_sd", "_sd_alg"):
            continue
        path = f"{prefix}.{k}" if prefix else k
        out[k] = _unpack_sd_object(
            v, disc_map, declared_digests, consumed, disclosed_out, depth=depth + 1, prefix=path
        )
    return out


def _extract_agent_pk(claims: Mapping[str, Any]) -> bytes | None:
    raw_hex = claims.get("agent_pk") or claims.get("agent_secp256k1_pk") or claims.get("agent_pubkey_hex")
    if raw_hex is None and isinstance(claims.get("cnf"), Mapping):
        raw_hex = claims["cnf"].get("secp256k1_pk")
    if raw_hex is None:
        return None
    if type(raw_hex) is not str or len(raw_hex) != 66 or not _HEX_RE.fullmatch(raw_hex):
        raise AP2MandateError("agent_pk must be a 66-hex compressed secp256k1 public key")
    pk_bytes = bytes.fromhex(raw_hex)
    try:
        _sk.decode_point(pk_bytes)
    except ValueError as exc:
        raise AP2MandateError(f"invalid secp256k1 agent_pk: {exc}") from exc
    return pk_bytes


def verify_ap2_sd_jwt(
    sd_jwt: str,
    issuer_pub: Any,
    *,
    now: int | None = None,
    require_all_disclosed: bool = True,
    expected_issuer: str | None = None,
    expected_vct: str | None = None,
    expected_kb_aud: str | None = None,
    expected_kb_nonce: str | None = None,
    require_key_binding: bool = False,
    mandate_id16_override: bytes | None = None,
) -> VerifiedAP2Mandate:
    """Parse and strictly verify a Google AP2 ES256 SD-JWT Payment Mandate (RFC 9901)."""
    if type(sd_jwt) is not str or "~" not in sd_jwt or len(sd_jwt) > 65_536:
        raise AP2MandateError("expected compact SD-JWT string separated by '~'")

    pub_key = parse_p256_public_key(issuer_pub)
    segments = sd_jwt.split("~")
    issuer_jwt = segments[0]
    kb_jwt = segments[-1]
    disclosures = segments[1:-1]

    if issuer_jwt.count(".") != 2:
        raise AP2SignatureError("issuer JWT must be a compact 3-part JWS")
    hdr_b64, pay_b64, sig_b64 = issuer_jwt.split(".")
    try:
        hdr_raw = b64url_decode(hdr_b64)
        pay_raw = b64url_decode(pay_b64)
        sig_raw = b64url_decode(sig_b64)
    except ValueError as exc:
        raise AP2SignatureError(f"invalid base64url in issuer JWT: {exc}") from exc

    header = _loads_strict_object(hdr_raw)
    if header.get("alg") != "ES256":
        raise AP2SignatureError(f"unsupported JWS alg {header.get('alg')!r}; expected 'ES256'")
    typ = header.get("typ")
    if typ is not None and typ not in AP2_ALLOWED_TYPS:
        raise AP2SignatureError(f"unsupported JWS typ {typ!r}")
    if len(sig_raw) != 64:
        raise AP2SignatureError(f"ES256 raw signature must be 64 bytes, got {len(sig_raw)}")

    signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
    try:
        pub_key.verify_ecdsa_raw(sig_raw, signing_input)
    except ValueError as exc:
        raise AP2SignatureError(f"ES256 P-256 signature verification failed: {exc}") from exc

    raw_payload = _loads_strict_object(pay_raw)
    sd_alg = raw_payload.get("_sd_alg", "sha-256")
    if type(sd_alg) is not str or sd_alg.lower() not in AP2_ALLOWED_SD_ALGS:
        raise AP2DisclosureError(f"unsupported _sd_alg {sd_alg!r}; only 'sha-256' is supported")

    # Parse disclosures and ensure no duplicate disclosures or duplicate digests.
    disc_map: dict[str, tuple[str, Any]] = {}
    disc_digests_order: list[str] = []
    for disc_b64 in disclosures:
        if not disc_b64:
            raise AP2DisclosureError("empty disclosure segment in SD-JWT")
        digest, claim_name, claim_val = _parse_disclosure(disc_b64)
        if digest in disc_map:
            raise AP2DisclosureError(f"duplicate disclosure digest: {digest}")
        disc_map[digest] = (claim_name, claim_val)
        disc_digests_order.append(digest)

    declared_digests: set[str] = set()
    consumed: set[str] = set()
    disclosed_claims: dict[str, Any] = {}
    claims = _unpack_sd_object(raw_payload, disc_map, declared_digests, consumed, disclosed_claims, depth=0)

    # Every supplied disclosure MUST match an _sd digest inside the signed JWT (or nested disclosed obj).
    unmatched = set(disc_map.keys()) - consumed
    if unmatched:
        raise AP2DisclosureError(
            f"disclosure digest mismatch: {len(unmatched)} supplied disclosure(s) not present in signed _sd"
        )

    undisclosed = declared_digests - consumed
    if undisclosed:
        if require_all_disclosed:
            raise AP2DisclosureError(f"missing {len(undisclosed)} required selective disclosure(s)")
        # Even if require_all_disclosed=False, fail closed if any security-critical claim is absent
        # because an undisclosed _sd digest could conceal a withheld mandate restriction.
        if any(k not in claims for k in AP2_SECURITY_CRITICAL_CLAIMS):
            raise AP2DisclosureError(
                f"undisclosed _sd digest(s) cannot conceal security-critical mandate constraints"
            )

    # Validate optional or required Key-Binding JWT (RFC 9901 §4.3).
    # Require key binding automatically whenever cnf.jwk is present in the signed issuer claims.
    cnf_present = isinstance(claims.get("cnf"), Mapping) and "jwk" in claims["cnf"]
    eff_require_kb = bool(require_key_binding) or cnf_present
    kb_verified = False
    if kb_jwt:
        cnf = claims.get("cnf")
        if not isinstance(cnf, Mapping) or "jwk" not in cnf:
            raise AP2SignatureError("kb+jwt present but issuer JWT lacks cnf.jwk")
        holder_pub = parse_p256_public_key(cnf["jwk"])
        if kb_jwt.count(".") != 2:
            raise AP2SignatureError("kb+jwt must be a compact 3-part JWS")
        kh_b64, kp_b64, ks_b64 = kb_jwt.split(".")
        try:
            kh = _loads_strict_object(b64url_decode(kh_b64))
            kp = _loads_strict_object(b64url_decode(kp_b64))
            ks_raw = b64url_decode(ks_b64)
        except ValueError as exc:
            raise AP2SignatureError(f"invalid kb+jwt encoding: {exc}") from exc
        if kh.get("alg") != "ES256" or kh.get("typ") != "kb+jwt" or len(ks_raw) != 64:
            raise AP2SignatureError("invalid kb+jwt header or signature length")
        try:
            holder_pub.verify_ecdsa_raw(ks_raw, f"{kh_b64}.{kp_b64}".encode("ascii"))
        except ValueError as exc:
            raise AP2SignatureError(f"kb+jwt ES256 verification failed: {exc}") from exc
        sd_jwt_no_kb = "~".join(segments[:-1]) + "~"
        expected_sd_hash = _b64u_str(hashlib.sha256(sd_jwt_no_kb.encode("ascii")).digest())
        if kp.get("sd_hash") != expected_sd_hash:
            raise AP2DisclosureError("kb+jwt sd_hash does not match SD-JWT presentation")
        if expected_kb_aud is not None and kp.get("aud") != expected_kb_aud:
            raise AP2MandateError("kb+jwt aud mismatch")
        if expected_kb_nonce is not None and kp.get("nonce") != expected_kb_nonce:
            raise AP2MandateError("kb+jwt nonce mismatch")
        kb_verified = True
    elif eff_require_kb:
        raise AP2SignatureError("key-binding JWT (kb+jwt) is required")

    # Validate AP2 Payment Mandate schema & vct.
    vct = _require_nonempty_str(claims.get("vct"), "vct")
    if vct not in AP2_SUPPORTED_VCTS:
        raise AP2MandateError(f"unsupported AP2 vct {vct!r}; expected one of {sorted(AP2_SUPPORTED_VCTS)}")
    if expected_vct is not None and vct != expected_vct:
        raise AP2MandateError(f"unexpected AP2 vct {vct!r}; expected {expected_vct!r}")

    issuer_str = str(claims.get("iss") or "")
    if expected_issuer is not None and issuer_str != expected_issuer:
        raise AP2MandateError(f"AP2 issuer mismatch: {issuer_str!r} != {expected_issuer!r}")
    subject_str = str(claims.get("sub") or "")

    mandate_id = _require_nonempty_str(claims.get("mandate_id"), "mandate_id")
    max_amount = _require_pos_int(
        claims.get("max_amount"), "max_amount", allow_zero=True, upper=PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT * 10
    )
    currency = _require_nonempty_str(claims.get("currency"), "currency")
    expires_raw = claims.get("expires_at") if "expires_at" in claims else claims.get("exp")
    expires_at = _require_pos_int(expires_raw, "expires_at", allow_zero=False, upper=(1 << 62))

    exp_claim = claims.get("exp")
    if exp_claim is not None:
        exp_int = _require_pos_int(exp_claim, "exp", allow_zero=False, upper=(1 << 62))
        expires_at = min(expires_at, exp_int)

    iat_raw = claims.get("iat")
    issued_at = _require_pos_int(iat_raw, "iat", allow_zero=True, upper=(1 << 62)) if iat_raw is not None else None
    nbf_raw = claims.get("nbf")
    not_before = _require_pos_int(nbf_raw, "nbf", allow_zero=True, upper=(1 << 62)) if nbf_raw is not None else None

    ts = int(time.time()) if now is None else int(now)
    if not_before is not None and ts < not_before:
        raise AP2ExpiredError("AP2 mandate is not yet valid (nbf)")
    if ts > expires_at:
        raise AP2ExpiredError(f"AP2 mandate expired at {expires_at} (now={ts})")

    raw_allow = claims.get("merchant_allowlist")
    if raw_allow is None:
        allow_tuple: tuple[str, ...] = ()
    elif isinstance(raw_allow, list) and all(type(m) is str and m.strip() for m in raw_allow):
        allow_tuple = tuple(sorted(set(raw_allow)))
    else:
        raise AP2MandateError("merchant_allowlist must be an array of non-empty strings")

    if vct == AP2_VCT_CLOSED:
        if not allow_tuple or "*" in allow_tuple:
            raise AP2MandateError("closed mandate (mandate.payment.1) requires a non-empty, non-wildcard merchant_allowlist")

    per_tx_raw = claims.get("per_tx_max_amount")
    per_tx_max = (
        _require_pos_int(per_tx_raw, "per_tx_max_amount", allow_zero=False, upper=PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT)
        if per_tx_raw is not None
        else None
    )
    max_seq_raw = claims.get("max_seq")
    max_seq_val = (
        _require_pos_int(max_seq_raw, "max_seq", allow_zero=False, upper=(1 << 62))
        if max_seq_raw is not None
        else None
    )

    agent_pk = _extract_agent_pk(claims)
    if mandate_id16_override is not None:
        if type(mandate_id16_override) is not bytes or len(mandate_id16_override) != 16:
            raise AP2MandateError("mandate_id16_override must be 16 bytes")
        mandate_id16 = mandate_id16_override
    else:
        mandate_id16 = derive_mandate_id16(
            vct=vct,
            mandate_id=mandate_id,
            currency=currency,
            max_amount=max_amount,
            expires_at=expires_at,
            merchant_allowlist=allow_tuple,
            issuer=issuer_str,
        )

    return VerifiedAP2Mandate(
        vct=vct,
        mandate_id=mandate_id,
        mandate_id16=mandate_id16,
        max_amount=max_amount,
        currency=currency,
        merchant_allowlist=allow_tuple,
        expires_at=expires_at,
        issuer=issuer_str,
        subject=subject_str,
        agent_pk=agent_pk,
        issued_at=issued_at,
        not_before=not_before,
        per_tx_max_amount=per_tx_max,
        header=header,
        claims=claims,
        disclosed_claims=disclosed_claims,
        disclosed_digests=tuple(disc_digests_order),
        sd_jwt_sha256=hashlib.sha256(sd_jwt.encode("ascii")).digest(),
        max_seq=max_seq_val,
        key_binding_verified=kb_verified,
    )


# ---------------------------------------------------------------------------
# Bridge AP2 Mandate -> `ValunBearerWarrant` (FaFROST or Blind Threshold)
# ---------------------------------------------------------------------------


def bridge_ap2_to_warrant(
    mandate_or_sd_jwt: VerifiedAP2Mandate | str,
    issuer_pub: Any = None,
    *,
    vault_nft_id: bytes,
    claimant_pk: bytes,
    payout_cap: int,
    expiry_height: int,
    quorum: _sk.FrostQuorum | None = None,
    blind_signers: Sequence[_bw.EnclaveWarrantSigner] | None = None,
    blind_session_id: bytes | None = None,
    blind_merchant_id: str | None = None,
    blind_rail: str = "AP2",
    agent_pk: bytes | None = None,
    predicate_hash: bytes | None = None,
    lattice_scale: int = 1,
    pair: tuple[int, int] = (1, 2),
    now: int | None = None,
    expected_merchant: str | None = None,
    btc_network: str = "offline",
    readiness_attestation: ReadinessAttestation | None = None,
) -> BridgedMandateWarrant:
    """Bridge a verified AP2 SD-JWT Payment Mandate into a secp256k1 `ValunBearerWarrant`.

    Supports either:
      - `quorum`: `surety_kernel.FrostQuorum` (2-of-3 FaFROST, `ROLE_WARRANT = 0x03`), OR
      - `blind_signers`: sequence of >= 2 `blind_warrant.EnclaveWarrantSigner`s (blind threshold
        2-of-3 `ROLE_WARRANT = 0x03` producing exact 178 B wire bytes / `ValunBearerWarrant`).
    """
    assert_btc_network_allowed(btc_network, readiness_attestation)
    if (quorum is None) == (blind_signers is None):
        raise ValueError("specify exactly one of `quorum` or `blind_signers`")
    _require_pos_int(lattice_scale, "lattice_scale", allow_zero=False)
    _require_pos_int(payout_cap, "payout_cap", allow_zero=False, upper=_sk.VAULT_LIMIT_NANOERG)
    if payout_cap < _sk.UNIT_NANOERG or payout_cap % _sk.UNIT_NANOERG != 0:
        raise ValueError(f"payout_cap must be a positive multiple of {_sk.UNIT_NANOERG}")
    if type(vault_nft_id) is not bytes or len(vault_nft_id) != 32:
        raise ValueError("vault_nft_id must be 32 bytes")
    _sk.decode_point(claimant_pk)

    if isinstance(mandate_or_sd_jwt, VerifiedAP2Mandate):
        mandate = mandate_or_sd_jwt
        if not mandate.check_active(now=now):
            raise AP2ExpiredError("AP2 mandate expired")
    else:
        if issuer_pub is None:
            raise AP2SignatureError("issuer_pub is required when bridging a raw SD-JWT string")
        mandate = verify_ap2_sd_jwt(mandate_or_sd_jwt, issuer_pub, now=now, require_all_disclosed=True)

    if expected_merchant is not None and not mandate.check_merchant_allowed(expected_merchant):
        raise AP2MandateError(
            f"merchant {expected_merchant!r} is not authorized by AP2 mandate",
            error_reason="ap2_merchant_not_allowed",
        )

    if mandate.agent_pk is not None and agent_pk is not None and mandate.agent_pk != agent_pk:
        raise AP2MandateError("explicit agent_pk does not match AP2 mandate agent_pk")
    resolved_agent_pk = mandate.agent_pk if mandate.agent_pk is not None else agent_pk
    if resolved_agent_pk is None:
        raise AP2MandateError("agent_pk must be present in AP2 mandate or supplied explicitly")
    _sk.decode_point(resolved_agent_pk)

    spend_cap_lattice = mandate.max_amount * lattice_scale
    pred_hash = default_mandate_predicate_hash() if predicate_hash is None else predicate_hash
    if pred_hash == default_mandate_predicate_hash():
        if mandate.max_seq is None:
            raise AP2MandateError(
                f"breach-enforceable mandate requires max_seq in [1, {PRED_AGENT_MANDATE_BREACH_MAX_SEQ}] "
                f"matching {PRED_AGENT_MANDATE_BREACH_CONTRACT}"
            )
        if mandate.max_seq < 1 or mandate.max_seq > PRED_AGENT_MANDATE_BREACH_MAX_SEQ:
            raise AP2MandateError(
                f"breach-enforceable mandate max_seq {mandate.max_seq} exceeds "
                f"{PRED_AGENT_MANDATE_BREACH_CONTRACT} limit {PRED_AGENT_MANDATE_BREACH_MAX_SEQ}"
            )
    subject57 = pack_mandate_subject57(resolved_agent_pk, mandate.mandate_id16, spend_cap_lattice)
    warrant_id = _sk.compute_warrant_id(vault_nft_id, claimant_pk, subject57)

    blind_res: _bw.BlindIssuanceResult | None = None
    if quorum is not None:
        warrant = _sk.ValunBearerWarrant.issue(
            quorum,
            vault_nft_id=vault_nft_id,
            warrant_id=warrant_id,
            claimant_pk=claimant_pk,
            payout_cap=payout_cap,
            expiry_height=expiry_height,
            predicate_hash=pred_hash,
            pair=pair,
        )
    else:
        assert blind_signers is not None
        sess_id = blind_session_id if blind_session_id is not None else _sk.blake2b256(
            b"valun/ap2/blind-session/1:" + warrant_id + os.urandom(32)
        )
        m_id = blind_merchant_id or expected_merchant or claimant_pk.hex()
        claim = _bw.WarrantClaim(
            warrant_id=warrant_id,
            claimant_pk=claimant_pk,
            predicate_hash=pred_hash,
            amount_nanoerg=payout_cap,
            vault_nft_id=vault_nft_id,
            expiry_height=expiry_height,
        )
        blind_res = _bw.issue_blind_threshold_warrant(
            blind_signers,
            claim,
            session_id=sess_id,
            merchant_id=m_id,
            rail=blind_rail,
        )
        warrant = _sk.ValunBearerWarrant(
            vault_nft_id=vault_nft_id,
            warrant_id=warrant_id,
            claimant_pk=claimant_pk,
            payout_cap=payout_cap,
            expiry_height=expiry_height,
            predicate_hash=pred_hash,
            frost_signature=blind_res.signature65,
        )

    return BridgedMandateWarrant(
        warrant=warrant,
        mandate=mandate,
        agent_pk=resolved_agent_pk,
        mandate_id16=mandate.mandate_id16,
        spend_cap_lattice=spend_cap_lattice,
        lattice_scale=lattice_scale,
        subject57=subject57,
        warrant_id=warrant_id,
        vault_nft_id=vault_nft_id,
        predicate_hash=pred_hash,
        blind_result=blind_res,
    )


# ---------------------------------------------------------------------------
# 97-Byte `pred_agent_mandate_breach.es` Receipts & Witness Builder
# ---------------------------------------------------------------------------


def _receipt_signing_message(
    *,
    vault_nft_id: bytes,
    agent_pk: bytes,
    mandate_id16: bytes,
    seq: int,
    amount: int,
    merchant_id16: bytes,
) -> bytes:
    """Exact message digest checked by `contracts/pred_agent_mandate_breach.es:24,31`."""
    prefix = b"\x01" + vault_nft_id + agent_pk + mandate_id16
    return _sk.blake2b256(prefix + struct.pack(">QQ", seq, amount) + merchant_id16)


def sign_mandate_receipt(
    agent_sk: int,
    agent_pk: bytes,
    *,
    vault_nft_id: bytes,
    mandate_id16: bytes,
    seq: int,
    amount: int,
    merchant_id16: bytes,
    aux_seed: bytes = b"",
) -> bytes:
    """Sign a 97-byte `pred_agent_mandate_breach.es` receipt using hedged ErgoScript Schnorr."""
    if type(vault_nft_id) is not bytes or len(vault_nft_id) != 32:
        raise ValueError("vault_nft_id must be 32 bytes")
    if type(mandate_id16) is not bytes or len(mandate_id16) != 16:
        raise ValueError("mandate_id16 must be 16 bytes")
    if type(merchant_id16) is not bytes or len(merchant_id16) != 16:
        raise ValueError("merchant_id16 must be 16 bytes")
    _sk.decode_point(agent_pk)
    if type(seq) is not int or not (0 <= seq < (1 << 63)):
        raise ValueError("seq must be a non-negative 63-bit integer")
    if type(amount) is not int or not (1 <= amount <= PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT):
        raise ValueError(f"amount must be in [1, {PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT}]")
    msg = _receipt_signing_message(
        vault_nft_id=vault_nft_id,
        agent_pk=agent_pk,
        mandate_id16=mandate_id16,
        seq=seq,
        amount=amount,
        merchant_id16=merchant_id16,
    )
    framed_aux = _len_frame(merchant_id16) + _len_frame(struct.pack(">QQ", seq, amount)) + _len_frame(bytes(aux_seed))
    sig65 = _sk.schnorr_sign_ergo(agent_sk, msg, aux_seed=framed_aux)
    return struct.pack(">QQ", seq, amount) + merchant_id16 + sig65


def verify_mandate_receipt(
    receipt97: bytes,
    *,
    vault_nft_id: bytes,
    agent_pk: bytes,
    mandate_id16: bytes,
    expected_merchant_id16: bytes | None = None,
) -> MandateReceipt:
    """Verify a 97-byte `pred_agent_mandate_breach.es` receipt and return its decoded record."""
    if type(receipt97) is not bytes or len(receipt97) != 97:
        raise ValueError("expected 97-byte mandate spend receipt")
    if type(vault_nft_id) is not bytes or len(vault_nft_id) != 32:
        raise ValueError("vault_nft_id must be 32 bytes")
    if type(mandate_id16) is not bytes or len(mandate_id16) != 16:
        raise ValueError("mandate_id16 must be 16 bytes")
    seq, amt = struct.unpack(">QQ", receipt97[:16])
    merch16 = receipt97[16:32]
    sig65 = receipt97[32:97]
    if seq >= (1 << 63):
        raise ValueError("receipt seq exceeds signed 64-bit Ergo Long")
    if amt <= 0 or amt > PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT:
        raise ValueError("receipt amount out of pred_agent_mandate_breach bounds")
    if expected_merchant_id16 is not None and merch16 != expected_merchant_id16:
        raise ValueError("receipt merchant_id16 mismatch")
    msg = _receipt_signing_message(
        vault_nft_id=vault_nft_id,
        agent_pk=agent_pk,
        mandate_id16=mandate_id16,
        seq=seq,
        amount=amt,
        merchant_id16=merch16,
    )
    if not _sk.schnorr_verify_ergo(sig65, msg, agent_pk):
        raise ValueError("invalid ErgoScript Schnorr signature on mandate receipt")
    return MandateReceipt(seq=seq, amount=amt, merchant_id16=merch16, sig65=sig65, raw97=receipt97)


def _align_slot3_payout(raw_payout: int, payout_cap: int) -> int:
    capped = min(raw_payout, payout_cap)
    if capped < _sk.UNIT_NANOERG:
        return 0
    return (capped // _sk.UNIT_NANOERG) * _sk.UNIT_NANOERG


def select_breach_evidence(
    receipts: Sequence[bytes | MandateReceipt],
    *,
    vault_nft_id: bytes,
    agent_pk: bytes,
    mandate_id16: bytes,
    spend_cap: int,
    payout_cap: int,
    warrant_id: bytes | None = None,
) -> MandateBreachWitness | None:
    """Select minimal verifiable `k in 2..4` `pred_agent_mandate_breach.es` evidence, or `None` if honest.

    Checks `equivBreach` (same `seq` signed for differing `amount` or `merchant_id16`) first,
    then `capBreach` (`2..4` strictly ascending `seq` receipts whose sum exceeds `spend_cap`).
    Returns `None` when no breach exists or when the lattice-aligned payout is below `100,000`.
    """
    decoded: list[MandateReceipt] = []
    for item in receipts:
        if isinstance(item, MandateReceipt):
            decoded.append(
                verify_mandate_receipt(
                    item.raw97,
                    vault_nft_id=vault_nft_id,
                    agent_pk=agent_pk,
                    mandate_id16=mandate_id16,
                )
            )
        else:
            decoded.append(
                verify_mandate_receipt(
                    item,
                    vault_nft_id=vault_nft_id,
                    agent_pk=agent_pk,
                    mandate_id16=mandate_id16,
                )
            )

    if len(decoded) < PRED_AGENT_MANDATE_BREACH_MIN_RECEIPTS:
        return None

    subject57 = pack_mandate_subject57(agent_pk, mandate_id16, spend_cap)

    # 1. Equivocation check: two receipts with same seq and (amount_a != amount_b or merch_a != merch_b).
    by_seq: dict[int, list[MandateReceipt]] = {}
    for rec in decoded:
        by_seq.setdefault(rec.seq, []).append(rec)

    best_pair: tuple[MandateReceipt, MandateReceipt] | None = None
    best_equiv_payout = 0
    for seq_val in sorted(by_seq):
        bucket = by_seq[seq_val]
        if len(bucket) < 2:
            continue
        for i in range(len(bucket)):
            for j in range(i + 1, len(bucket)):
                ra, rb = bucket[i], bucket[j]
                if ra.amount != rb.amount or ra.merchant_id16 != rb.merchant_id16:
                    payout = _align_slot3_payout(max(ra.amount, rb.amount), payout_cap)
                    if payout > best_equiv_payout:
                        best_equiv_payout = payout
                        best_pair = (ra, rb)
    if best_pair is not None and best_equiv_payout >= _sk.UNIT_NANOERG:
        ra, rb = best_pair
        return MandateBreachWitness(
            breach_type="equivocation",
            receipts=(ra, rb),
            packed_records=ra.record81 + rb.record81,
            seqs=(ra.seq, rb.seq),
            amts=(ra.amount, rb.amount),
            total_amount=ra.amount + rb.amount,
            spend_cap=spend_cap,
            payout=best_equiv_payout,
            vault_nft_id=vault_nft_id,
            agent_pk=agent_pk,
            mandate_id16=mandate_id16,
            subject57=subject57,
            warrant_id=warrant_id,
        )

    # 2. Spend-cap breach check: 2..4 strictly ascending seq receipts summing > spend_cap.
    unique_by_seq: list[MandateReceipt] = [
        max(bucket, key=lambda r: r.amount) for _, bucket in sorted(by_seq.items())
    ]
    if len(unique_by_seq) < PRED_AGENT_MANDATE_BREACH_MIN_RECEIPTS:
        return None
    ranked = sorted(unique_by_seq, key=lambda r: (-r.amount, r.seq))
    top_k = ranked[:PRED_AGENT_MANDATE_BREACH_MAX_RECEIPTS]
    # Keep up to 4 largest receipts to maximize recoverable overrun, sorted strictly ascending by seq.
    chosen = sorted(top_k, key=lambda r: r.seq)
    total = sum(r.amount for r in chosen)
    if total <= spend_cap:
        return None
    payout = _align_slot3_payout(total - spend_cap, payout_cap)
    if payout < _sk.UNIT_NANOERG:
        return None
    return MandateBreachWitness(
        breach_type="cap_breach",
        receipts=tuple(chosen),
        packed_records=b"".join(r.record81 for r in chosen),
        seqs=tuple(r.seq for r in chosen),
        amts=tuple(r.amount for r in chosen),
        total_amount=total,
        spend_cap=spend_cap,
        payout=payout,
        vault_nft_id=vault_nft_id,
        agent_pk=agent_pk,
        mandate_id16=mandate_id16,
        subject57=subject57,
        warrant_id=warrant_id,
    )


# ---------------------------------------------------------------------------
# Full Sidecar Slot 3 Branch A Slashing TX Builder
# ---------------------------------------------------------------------------


def build_default_vault_and_slot3_boxes(
    *,
    vault_nft_id: bytes,
    bill_auth_id: bytes,
    cold_pk: bytes,
    hot_pk: bytes,
    treasury_pk: bytes,
    quorum_pk: bytes,
    avl_digest33: bytes,
    reserve_nanoerg: int = 100 * 10**9,
    epoch_cap_nanoerg: int = 50 * 10**9,
    maturity_height: int = 1_944_000,
    creation_height: int = 1_941_900,
    compiled_contracts: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Construct canonical genesis V20 microkernel vault + Sidecar Slot 3 boxes for offline/regtest verification."""
    compiled = dict(compiled_contracts) if compiled_contracts is not None else _v20.load_v20_all_covenant_metadata()
    table160 = _sk.build_v20_r7_table_160(compiled)
    floor = 2 * _sk.PAD_NANOERG
    vault_in = _sk.make_ergo_box(
        value=floor + reserve_nanoerg,
        ergo_tree_hex=compiled["v20_microkernel_vault.es"]["ergo_tree_hex"],
        creation_height=creation_height,
        assets=[{"tokenId": vault_nft_id.hex(), "amount": 1}, {"tokenId": bill_auth_id.hex(), "amount": 33}],
        registers={
            "R4": _sk.sigma_coll_group_element([cold_pk, hot_pk, treasury_pk]),
            "R5": _sk.sigma_coll_long([floor, maturity_height, 0, creation_height - 100, 0, 32]),
            "R6": _sk.sigma_group_element(_sk.encode_point(_sk.point_mul(73, _sk.G))),
            "R7": _sk.sigma_coll_byte(table160),
            "R8": _sk.sigma_coll_byte(bytes.fromhex(compiled["v20_dark_bill.es"]["ergo_tree_blake2b256"])),
            "R9": _sk.sigma_coll_byte(bytes.fromhex(compiled["v20_prorata_liquidation_pool.es"]["ergo_tree_blake2b256"])),
        },
        tx_id_hex="b1" * 32,
        index=0,
    )
    slot3_in = _sk.make_ergo_box(
        value=_sk.MOD_VALUE_NANOERG,
        ergo_tree_hex=compiled["v20_mod_predicate_claim.es"]["ergo_tree_hex"],
        creation_height=creation_height,
        assets=[{"tokenId": bill_auth_id.hex(), "amount": 1}],
        registers={
            "R4": _sk.sigma_coll_byte(vault_nft_id),
            "R5": _sk.sigma_avl_tree(avl_digest33, tree_flags=0x01, key_length=32, value_length_opt=1),
            "R6": _sk.sigma_coll_long([0, 0, epoch_cap_nanoerg]),
            "R7": _sk.sigma_group_element(quorum_pk),
        },
        tx_id_hex="b2" * 32,
        index=1,
    )
    return vault_in, slot3_in


def build_slot3_slashing_tx(
    *,
    warrant: _sk.ValunBearerWarrant,
    witness: MandateBreachWitness,
    vault_in: Mapping[str, Any],
    slot3_in: Mapping[str, Any],
    avl_prover: _sk.ScorexBatchAVLProver,
    current_height: int,
    compiled_contracts: Mapping[str, Mapping[str, Any]] | None = None,
    pred_box_value: int = 2 * _sk.PAD_NANOERG,
    pred_tx_id_hex: str = "b3" * 32,
    pred_index: int = 2,
    btc_network: str = "offline",
    readiness_attestation: ReadinessAttestation | None = None,
) -> Slot3SlashingTransaction:
    """Build an exact Sidecar Slot 3 Branch A slashing TX consuming `(vault, slot3, pred_agent_mandate_breach)`."""
    assert_btc_network_allowed(btc_network, readiness_attestation)
    if warrant.vault_nft_id != witness.vault_nft_id:
        raise ValueError("warrant vault_nft_id does not match breach witness")
    expected_wid = _sk.compute_warrant_id(warrant.vault_nft_id, warrant.claimant_pk, witness.subject57)
    if warrant.warrant_id != expected_wid:
        raise ValueError("warrant_id does not match claimant-scoped subject57")
    if witness.payout < _sk.UNIT_NANOERG or witness.payout % _sk.UNIT_NANOERG != 0:
        raise ValueError("witness payout must be a positive multiple of 100,000 nanoERG")
    if witness.payout > warrant.payout_cap:
        raise ValueError("witness payout exceeds warrant payout_cap")
    if current_height > warrant.expiry_height:
        raise ValueError("warrant expired at current_height")
    if pred_box_value < 2 * _sk.PAD_NANOERG:
        raise ValueError("pred_box_value must be >= 2,000,000 nanoERG")

    compiled = dict(compiled_contracts) if compiled_contracts is not None else _v20.load_v20_all_covenant_metadata()
    pred_entry = compiled[PRED_AGENT_MANDATE_BREACH_CONTRACT]
    if bytes.fromhex(pred_entry["ergo_tree_blake2b256"]) != warrant.predicate_hash:
        raise ValueError("warrant predicate_hash does not match pred_agent_mandate_breach.es")

    st = _sk.decode_sigma_coll_long(slot3_in["additionalRegisters"]["R6"])
    if len(st) != 3:
        raise ValueError("slot3 R6 must be Coll[Long](lastDisputeH, epochPaid, maxEpochCap)")
    last_h, epoch_paid, max_epoch_cap = st
    eff_paid = 0 if (epoch_paid == 0 or current_height >= last_h + _sk.DISPUTE_EPOCH_BLOCKS) else epoch_paid
    if witness.payout > max_epoch_cap - eff_paid:
        raise ValueError("payout exceeds remaining Slot 3 720-block epoch cap (Branch B freeze required)")
    vault_m = _sk.decode_sigma_coll_long(vault_in["additionalRegisters"]["R5"])
    if len(vault_m) != 6:
        raise ValueError("vault R5 must be Coll[Long] of length 6")
    encumbered = vault_m[0] + vault_m[2] * _sk.MAX_BILL_FACE_NANOERG
    if int(vault_in["value"]) - encumbered < witness.payout:
        raise ValueError("payout exceeds unencumbered vault reserve headroom (Branch B freeze required)")

    avl_prover.insert(warrant.warrant_id, b"\x01")
    avl_proof = avl_prover.generate_proof()
    next_digest = avl_prover.digest()

    pred_in = _sk.make_ergo_box(
        value=pred_box_value,
        ergo_tree_hex=pred_entry["ergo_tree_hex"],
        creation_height=current_height,
        registers={
            "R4": _sk.sigma_coll_byte(warrant.warrant_id),
            "R5": _sk.sigma_coll_byte(warrant.vault_nft_id),
            "R6": _sk.sigma_coll_byte(witness.subject57),
            "R7": _sk.sigma_long(witness.payout),
        },
        tx_id_hex=pred_tx_id_hex,
        index=pred_index,
    )

    exts = (
        {"0": _sk.sigma_byte(3)},
        {
            "0": _sk.sigma_byte(3),
            "1": _sk.sigma_coll_byte(warrant.to_extension_bytes()),
            "2": _sk.sigma_coll_byte(avl_proof),
            "3": _sk.sigma_long(witness.payout),
        },
        witness.predicate_extension(),
    )

    vault_out_cand = {
        "value": int(vault_in["value"]) - witness.payout,
        "ergoTree": vault_in["ergoTree"],
        "creationHeight": current_height,
        "assets": list(vault_in["assets"]),
        "additionalRegisters": dict(vault_in["additionalRegisters"]),
    }
    slot3_out_cand = {
        "value": _sk.MOD_VALUE_NANOERG,
        "ergoTree": slot3_in["ergoTree"],
        "creationHeight": current_height,
        "assets": list(slot3_in["assets"]),
        "additionalRegisters": {
            "R4": slot3_in["additionalRegisters"]["R4"],
            "R5": _sk.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
            "R6": _sk.sigma_coll_long([current_height, eff_paid + witness.payout, max_epoch_cap]),
            "R7": slot3_in["additionalRegisters"]["R7"],
        },
    }
    pay_out_cand = {
        "value": witness.payout + pred_in["value"] - _sk.PAD_NANOERG,
        "ergoTree": _sk.p2pk_ergo_tree_hex(warrant.claimant_pk),
        "creationHeight": current_height,
        "assets": [],
        "additionalRegisters": {},
    }
    fee_out_cand = {
        "value": _sk.PAD_NANOERG,
        "ergoTree": _sk.ERGO_MINER_FEE_TREE_HEX,
        "creationHeight": current_height,
        "assets": [],
        "additionalRegisters": {},
    }
    raw_outs = [vault_out_cand, slot3_out_cand, pay_out_cand, fee_out_cand]
    inputs_tuple = (dict(vault_in), dict(slot3_in), pred_in)
    tx_unsigned = {
        "inputs": [{"boxId": b["boxId"], "extension": e} for b, e in zip(inputs_tuple, exts, strict=True)],
        "dataInputs": [],
        "outputs": raw_outs,
    }
    tx_id = _sk.compute_tx_id(tx_unsigned)
    outs = tuple(
        _sk.make_ergo_box(
            value=o["value"],
            ergo_tree_hex=o["ergoTree"],
            creation_height=current_height,
            assets=o["assets"],
            registers=o["additionalRegisters"],
            tx_id_hex=tx_id,
            index=i,
        )
        for i, o in enumerate(raw_outs)
    )
    return Slot3SlashingTransaction(
        tx_id=tx_id,
        height=current_height,
        payout=witness.payout,
        breach_type=witness.breach_type,
        warrant=warrant,
        witness=witness,
        inputs=inputs_tuple,
        outputs=outs,  # type: ignore[arg-type]
        extensions=exts,
        avl_proof=avl_proof,
        next_avl_digest=next_digest,
    )
