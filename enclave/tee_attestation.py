"""Confidential Space launcher client and /bank/attestation adapters.

The launcher supplies evidence. Only an independent verifier can authenticate it.
"""

import base64
import hashlib
import http.client
import json
import os
import re
import socket
import stat
import time
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import parse_qs

DEFAULT_TEE_SOCKET_PATH = "/run/container_launcher/teeserver.sock"
DEFAULT_ATTESTATION_AUDIENCE = "https://enclave.valun.tech"
EXPECTED_HWMODEL = "GCP_INTEL_TDX"
BINDING_DOMAIN_PREFIX = b"valun-tee-bind/1:"
BINDING_FORMULA = 'sha256(b"valun-tee-bind/1:" + caller_nonce_bytes + peer_pubkey_compressed_bytes).hexdigest()'
EPHEMERAL_BINDING_DOMAIN_PREFIX = b"valun-tee-bind/2:"
EPHEMERAL_BINDING_FORMULA = (
    'sha256(b"valun-tee-bind/2:" + caller_nonce_bytes + peer_pubkey_compressed_bytes '
    '+ sha256(ephemeral_pubkey_compressed_bytes).digest()).hexdigest()'
)
PQ_HYBRID_PUBKEY_BYTES = 1216
PQ_HYBRID_KEY_ALG = "X25519+ML-KEM-768"
PQ_BINDING_DOMAIN_PREFIX = b"valun-tee-bind/3:"
PQ_BINDING_FORMULA = (
    'sha256(b"valun-tee-bind/3:" + caller_nonce_bytes + peer_pubkey_compressed_bytes '
    '+ sha256(ephemeral_pubkey_compressed_bytes).digest() '
    '+ sha256(pq_hybrid_pubkey_bytes).digest()).hexdigest()'
)
_MLKEM768_Q = 3329
STATE_RECEIPT_SCHEMA = "valun-tee-state-receipt/1"
STATE_RECEIPT_DOMAIN_PREFIX = b"valun-tee-state-receipt/1:"
STATE_RECEIPT_SCHEMA_V2 = "valun-tee-state-receipt/2"
STATE_RECEIPT_DOMAIN_PREFIX_V2 = b"valun-tee-state-receipt/2:"
EPHEMERAL_KEY_ALG = "secp256k1-schnorr-v1"
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
NONCE_MIN_BYTES = 10
NONCE_MAX_BYTES = 74
MAX_NONCES = 6
_MAX_RESPONSE = 1 << 20


class TeeAttestationError(RuntimeError):
    """Launcher communication or token response failed."""


class TeeSocketUnavailableError(TeeAttestationError):
    """The local launcher could not be reached."""


def _nonce_bytes(value: bytes | str) -> bytes:
    if isinstance(value, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}){8,64}", value):
        return bytes.fromhex(value)
    if isinstance(value, bytes) and 8 <= len(value) <= 64:
        return value
    raise ValueError("nonce must contain 8 to 64 bytes (16 to 128 even-length hex digits)")


def _peer_bytes(value: bytes | str) -> bytes:
    if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{66}", value):
        value = bytes.fromhex(value)
    if isinstance(value, bytes) and len(value) == 33 and value[0] in (2, 3):
        x = int.from_bytes(value[1:], "big")
        if 0 < x < _SECP256K1_P:
            rhs = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
            if pow(rhs, (_SECP256K1_P - 1) // 2, _SECP256K1_P) == 1:
                return value
        raise ValueError("peer key is not a valid point on secp256k1")
    raise ValueError("peer key must be 33 compressed secp256k1 bytes starting with 02 or 03")


def _opt_hex32(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError(f"{name} must be a 64-char hex string or None")
    return value.lower()


def _state_root_hex(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){32,64}", value):
        raise ValueError("state_root_hex must be 32 to 64 bytes of hex")
    return value.lower()


def compute_binding_hash(caller_nonce: bytes | str, peer_pubkey_compressed: bytes | str) -> str:
    """Bind the raw challenge and compressed bank key to one 64-byte ASCII launcher nonce (v1)."""
    return hashlib.sha256(
        BINDING_DOMAIN_PREFIX + _nonce_bytes(caller_nonce) + _peer_bytes(peer_pubkey_compressed)
    ).hexdigest()


def compute_ephemeral_pubkey_hash(ephemeral_pubkey_compressed: bytes | str) -> bytes:
    """Return the 32-byte SHA-256 fingerprint of the RAM-only ephemeral secp256k1 public key."""
    return hashlib.sha256(_peer_bytes(ephemeral_pubkey_compressed)).digest()


def compute_bound_nonce_preimage(
    caller_nonce: bytes | str,
    peer_pubkey_compressed: bytes | str,
    ephemeral_pubkey_compressed: bytes | str,
) -> bytes:
    """Build exact v2 bound-nonce preimage combining challenge, bank key, and ephemeral pubkey hash."""
    return (
        EPHEMERAL_BINDING_DOMAIN_PREFIX
        + _nonce_bytes(caller_nonce)
        + _peer_bytes(peer_pubkey_compressed)
        + compute_ephemeral_pubkey_hash(ephemeral_pubkey_compressed)
    )


def compute_ephemeral_binding_hash(
    caller_nonce: bytes | str,
    peer_pubkey_compressed: bytes | str,
    ephemeral_pubkey_compressed: bytes | str,
) -> str:
    """Bind caller nonce, persistent bank key, and TDX-RAM-only ephemeral key fingerprint (v2)."""
    return hashlib.sha256(
        compute_bound_nonce_preimage(caller_nonce, peer_pubkey_compressed, ephemeral_pubkey_compressed)
    ).hexdigest()


def _pq_hybrid_pubkey_bytes(value: bytes | str) -> bytes:
    """Validate canonical 1,216-byte (`2,432`-hex) composite `X25519 || ML-KEM-768` public key with FIPS 203 §7.2 check."""
    if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{2432}", value):
        raw = bytes.fromhex(value)
    elif isinstance(value, (bytes, bytearray)) and len(value) == PQ_HYBRID_PUBKEY_BYTES:
        raw = bytes(value)
    else:
        raise ValueError(
            f"pq_hybrid_pubkey must be {PQ_HYBRID_PUBKEY_BYTES} bytes ({PQ_HYBRID_PUBKEY_BYTES * 2} hex chars)"
        )
    ek_poly = raw[32 : 32 + 1152]
    acc = int.from_bytes(ek_poly, "little")
    for idx in range(768):
        if ((acc >> (12 * idx)) & 0xFFF) >= _MLKEM768_Q:
            raise ValueError("FIPS 203 modulus check failed: non-canonical ML-KEM-768 coefficient >= 3329")
    return raw


def compute_pq_hybrid_pubkey_hash(pq_hybrid_pubkey: bytes | str) -> bytes:
    """Return the 32-byte SHA-256 fingerprint of the 1,216-byte composite `X25519 + ML-KEM-768` public key."""
    return hashlib.sha256(_pq_hybrid_pubkey_bytes(pq_hybrid_pubkey)).digest()


def compute_pq_bound_nonce_preimage(
    caller_nonce: bytes | str,
    peer_pubkey_compressed: bytes | str,
    ephemeral_pubkey_compressed: bytes | str,
    pq_hybrid_pubkey: bytes | str,
) -> bytes:
    """Build exact v3 bound-nonce preimage combining challenge, bank key, ephemeral key hash, and PQ hybrid pubkey hash."""
    return (
        PQ_BINDING_DOMAIN_PREFIX
        + _nonce_bytes(caller_nonce)
        + _peer_bytes(peer_pubkey_compressed)
        + compute_ephemeral_pubkey_hash(ephemeral_pubkey_compressed)
        + compute_pq_hybrid_pubkey_hash(pq_hybrid_pubkey)
    )


def compute_pq_binding_hash(
    caller_nonce: bytes | str,
    peer_pubkey_compressed: bytes | str,
    ephemeral_pubkey_compressed: bytes | str,
    pq_hybrid_pubkey: bytes | str,
) -> str:
    """Bind caller nonce, persistent bank key, ephemeral key fingerprint, and SHA-256(pq_hybrid_pubkey) (v3)."""
    return hashlib.sha256(
        compute_pq_bound_nonce_preimage(
            caller_nonce, peer_pubkey_compressed, ephemeral_pubkey_compressed, pq_hybrid_pubkey
        )
    ).hexdigest()


def build_state_receipt_message(
    *,
    caller_nonce_hex: str,
    peer_pubkey_hex: str,
    ephemeral_pubkey_hex: str,
    state_root_hex: str,
    audience: str,
    issued_at: int,
    schema: str | None = None,
    l1_vault_nft_id: str | None = None,
    l1_vault_r8_hex: str | None = None,
    l1_anchor_height: int | None = None,
    l1_anchor_block_hash: str | None = None,
    l1_anchor_verified: bool | None = None,
) -> bytes:
    """Canonical domain-separated message signed by the RAM-only in-enclave ephemeral key (v1 or L1-anchored v2)."""
    nonce = _nonce_bytes(caller_nonce_hex).hex()
    peer = _peer_bytes(peer_pubkey_hex).hex()
    ephemeral = _peer_bytes(ephemeral_pubkey_hex).hex()
    root = _state_root_hex(state_root_hex)
    if not isinstance(audience, str) or not audience or "\x00" in audience:
        raise ValueError("audience must be a nonempty string without NUL bytes")
    try:
        audience.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("audience contains unpaired UTF-16 surrogate") from exc
    if type(issued_at) is not int or issued_at < 0:
        raise ValueError("issued_at must be a nonnegative integer")
    use_v2 = (
        schema == STATE_RECEIPT_SCHEMA_V2
        or (
            schema is None
            and any(
                x is not None
                for x in (l1_vault_nft_id, l1_vault_r8_hex, l1_anchor_height, l1_anchor_block_hash, l1_anchor_verified)
            )
        )
    )
    if schema is not None and schema not in (STATE_RECEIPT_SCHEMA, STATE_RECEIPT_SCHEMA_V2):
        raise ValueError(f"unsupported state receipt schema {schema!r}")
    payload_obj: dict[str, Any] = {
        "audience": audience,
        "caller_nonce_hex": nonce,
        "ephemeral_pubkey_hex": ephemeral,
        "issued_at": issued_at,
        "peer_pubkey_hex": peer,
        "schema": STATE_RECEIPT_SCHEMA_V2 if use_v2 else STATE_RECEIPT_SCHEMA,
        "state_root_hex": root,
    }
    if use_v2:
        nft = _opt_hex32(l1_vault_nft_id, "l1_vault_nft_id")
        r8 = _opt_hex32(l1_vault_r8_hex, "l1_vault_r8_hex")
        bhash = _opt_hex32(l1_anchor_block_hash, "l1_anchor_block_hash")
        if l1_anchor_height is not None and (type(l1_anchor_height) is not int or l1_anchor_height < 0):
            raise ValueError("l1_anchor_height must be a nonnegative integer or None")
        if not isinstance(l1_anchor_verified, bool):
            raise ValueError("l1_anchor_verified must be a boolean for state_receipt/2")
        payload_obj.update({
            "l1_anchor_block_hash": bhash,
            "l1_anchor_height": l1_anchor_height,
            "l1_anchor_verified": l1_anchor_verified,
            "l1_vault_nft_id": nft,
            "l1_vault_r8_hex": r8,
        })
        prefix = STATE_RECEIPT_DOMAIN_PREFIX_V2
    else:
        prefix = STATE_RECEIPT_DOMAIN_PREFIX
    body = json.dumps(
        payload_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return prefix + body


def _b64url(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value) or len(value) % 4 == 1:
        raise ValueError("invalid unpadded base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=") != value.encode("ascii"):
        raise ValueError("noncanonical base64url")
    return raw


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON member")
    return result


def _invalid_number(_: str) -> None:
    raise ValueError("invalid JSON number")


def _reject_surrogates_and_deep_json(root: Any, *, max_depth: int = 64) -> None:
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("JSON nesting too deep")
        if isinstance(node, str):
            try:
                node.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError("unpaired UTF-16 surrogate in JSON") from exc
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth and node:
                raise ValueError("JSON nesting too deep")
            for k, v in node.items():
                if isinstance(k, str):
                    try:
                        k.encode("utf-8")
                    except UnicodeEncodeError as exc:
                        raise ValueError("unpaired UTF-16 surrogate in JSON key") from exc
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth and node:
                raise ValueError("JSON nesting too deep")
            for item in node:
                stack.append((item, next_depth))


def _json_object(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("expected UTF-8 bytes")
    try:
        obj = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_unique_fields,
                         parse_constant=_invalid_number)
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    _reject_surrogates_and_deep_json(obj, max_depth=64)
    return obj


def decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    """Decode for display only. Preserve the original compact text for verification."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise ValueError("expected a compact three-part JWT")
    header, payload, signature = token.split(".")
    try:
        return _json_object(_b64url(header)), _json_object(_b64url(payload)), _b64url(signature)
    except RecursionError as exc:
        raise ValueError("JWT nesting too deep") from exc


def is_confidential_space_socket_available(socket_path: str = DEFAULT_TEE_SOCKET_PATH) -> bool:
    if not hasattr(socket, "AF_UNIX"):
        return False
    try:
        return stat.S_ISSOCK(os.stat(socket_path).st_mode)
    except (OSError, ValueError):
        return False


class _LauncherConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise TeeSocketUnavailableError("Unix sockets unavailable")
        try:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(self.timeout)
            self.sock.connect(self.path)
        except OSError as exc:
            raise TeeSocketUnavailableError("cannot connect to Confidential Space launcher") from exc


def request_tee_token(
    audience: str, nonces: Sequence[str], *, socket_path: str = DEFAULT_TEE_SOCKET_PATH,
    token_type: str = "OIDC", timeout: float = 5.0,
) -> str:
    """Request a custom OIDC or offline-verifiable PKI token from the Confidential Space launcher."""
    if token_type not in ("OIDC", "PKI"):
        raise ValueError("token_type must be OIDC or PKI")
    if not isinstance(audience, str) or not audience:
        raise ValueError("audience must be a nonempty string")
    if not isinstance(nonces, Sequence) or isinstance(nonces, (str, bytes)) or not 1 <= len(nonces) <= MAX_NONCES:
        raise ValueError("expected 1 to 6 nonces")
    values = list(nonces)
    for nonce in values:
        if not isinstance(nonce, str) or not NONCE_MIN_BYTES <= len(nonce.encode()) <= NONCE_MAX_BYTES:
            raise ValueError("each launcher nonce must be 10 to 74 UTF-8 bytes")
    body = json.dumps({"audience": audience, "token_type": token_type, "nonces": values}).encode()
    conn = _LauncherConnection(socket_path, timeout)
    try:
        conn.request("POST", "/v1/token", body, {"Content-Type": "application/json"})
        with conn.getresponse() as response:
            if response.status != 200:
                raise TeeAttestationError(f"launcher returned HTTP {response.status}")
            raw = response.read(_MAX_RESPONSE + 1)
        if len(raw) > _MAX_RESPONSE:
            raise TeeAttestationError("launcher response too large")
        raw = raw.strip()
        token = _json_object(raw).get("token") if raw.startswith(b"{") else raw.decode("ascii")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token):
            raise TeeAttestationError("launcher did not return a compact JWT")
        return token
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise TeeAttestationError("failed to read launcher token") from exc
    finally:
        conn.close()


def build_attestation_payload(
    caller_nonce_hex: str,
    peer_pubkey: bytes | str,
    *,
    audience: str | None = None,
    socket_path: str = DEFAULT_TEE_SOCKET_PATH,
    timeout: float = 5.0,
    ephemeral_pubkey: bytes | str | None = None,
    ephemeral_sign_fn: Callable[[bytes], bytes] | None = None,
    state_root_hex: str | None = None,
    l1_boot_anchor: dict[str, Any] | None = None,
    pq_hybrid_pubkey: bytes | str | None = None,
    token_type: str = "OIDC",
    include_pki: bool = False,
) -> tuple[int, dict[str, Any]]:
    try:
        nonce = _nonce_bytes(caller_nonce_hex if isinstance(caller_nonce_hex, str) else "")
    except ValueError as exc:
        return 400, {"ok": False, "error": "E_INVALID_NONCE", "message": str(exc)}
    mode = token_type.upper() if isinstance(token_type, str) else ""
    if mode not in ("OIDC", "PKI", "BOTH"):
        return 400, {"ok": False, "error": "E_INVALID_TOKEN_TYPE", "message": "token_type must be OIDC, PKI, or BOTH"}
    key = _peer_bytes(peer_pubkey)
    if pq_hybrid_pubkey is not None and ephemeral_pubkey is None:
        raise ValueError("pq_hybrid_pubkey binding (valun-tee-bind/3) requires ephemeral_pubkey")
    aud = audience or os.environ.get("VALUN_ATTESTATION_AUDIENCE") or DEFAULT_ATTESTATION_AUDIENCE
    available = is_confidential_space_socket_available(socket_path)

    if ephemeral_pubkey is not None:
        eph_key = _peer_bytes(ephemeral_pubkey)
        eph_fp = compute_ephemeral_pubkey_hash(eph_key)
        pq_key: bytes | None = None
        pq_fp: bytes | None = None
        if pq_hybrid_pubkey is not None:
            pq_key = _pq_hybrid_pubkey_bytes(pq_hybrid_pubkey)
            pq_fp = hashlib.sha256(pq_key).digest()
            preimage = compute_pq_bound_nonce_preimage(nonce, key, eph_key, pq_key)
            binding = hashlib.sha256(preimage).hexdigest()
            binding_formula = PQ_BINDING_FORMULA
            schema_name = "valun-tee-attestation/3"
            preimage_meta: dict[str, Any] = {
                "domain": PQ_BINDING_DOMAIN_PREFIX.decode("ascii"),
                "caller_nonce_hex": nonce.hex(),
                "peer_pubkey_hex": key.hex(),
                "ephemeral_pubkey_sha256": eph_fp.hex(),
                "pq_hybrid_pubkey_sha256": pq_fp.hex(),
            }
        else:
            preimage = compute_bound_nonce_preimage(nonce, key, eph_key)
            binding = hashlib.sha256(preimage).hexdigest()
            binding_formula = EPHEMERAL_BINDING_FORMULA
            schema_name = "valun-tee-attestation/2"
            preimage_meta = {
                "domain": EPHEMERAL_BINDING_DOMAIN_PREFIX.decode("ascii"),
                "caller_nonce_hex": nonce.hex(),
                "peer_pubkey_hex": key.hex(),
                "ephemeral_pubkey_sha256": eph_fp.hex(),
            }
        state_receipt = None
        if ephemeral_sign_fn is not None and state_root_hex is not None:
            norm_root = _state_root_hex(state_root_hex)
            issued_at = int(time.time())
            if l1_boot_anchor is not None:
                l1_nft = _opt_hex32(l1_boot_anchor.get("vault_nft_id"), "l1_vault_nft_id")
                l1_r8 = _opt_hex32(l1_boot_anchor.get("vault_r8_hex"), "l1_vault_r8_hex")
                l1_bh = _opt_hex32(l1_boot_anchor.get("anchor_block_hash"), "l1_anchor_block_hash")
                l1_h = l1_boot_anchor.get("anchor_height")
                l1_ok = bool(l1_boot_anchor.get("verified", False))
                msg = build_state_receipt_message(
                    caller_nonce_hex=nonce.hex(),
                    peer_pubkey_hex=key.hex(),
                    ephemeral_pubkey_hex=eph_key.hex(),
                    state_root_hex=norm_root,
                    audience=aud,
                    issued_at=issued_at,
                    schema=STATE_RECEIPT_SCHEMA_V2,
                    l1_vault_nft_id=l1_nft,
                    l1_vault_r8_hex=l1_r8,
                    l1_anchor_height=l1_h,
                    l1_anchor_block_hash=l1_bh,
                    l1_anchor_verified=l1_ok,
                )
                sig = bytes(ephemeral_sign_fn(msg))
                state_receipt = {
                    "schema": STATE_RECEIPT_SCHEMA_V2,
                    "audience": aud,
                    "caller_nonce_hex": nonce.hex(),
                    "peer_pubkey_hex": key.hex(),
                    "ephemeral_pubkey_hex": eph_key.hex(),
                    "state_root_hex": norm_root,
                    "l1_vault_nft_id": l1_nft,
                    "l1_vault_r8_hex": l1_r8,
                    "l1_anchor_height": l1_h,
                    "l1_anchor_block_hash": l1_bh,
                    "l1_anchor_verified": l1_ok,
                    "issued_at": issued_at,
                    "signature_alg": EPHEMERAL_KEY_ALG,
                    "signature_hex": sig.hex(),
                }
            else:
                msg = build_state_receipt_message(
                    caller_nonce_hex=nonce.hex(),
                    peer_pubkey_hex=key.hex(),
                    ephemeral_pubkey_hex=eph_key.hex(),
                    state_root_hex=norm_root,
                    audience=aud,
                    issued_at=issued_at,
                )
                sig = bytes(ephemeral_sign_fn(msg))
                state_receipt = {
                    "schema": STATE_RECEIPT_SCHEMA,
                    "audience": aud,
                    "caller_nonce_hex": nonce.hex(),
                    "peer_pubkey_hex": key.hex(),
                    "ephemeral_pubkey_hex": eph_key.hex(),
                    "state_root_hex": norm_root,
                    "issued_at": issued_at,
                    "signature_alg": EPHEMERAL_KEY_ALG,
                    "signature_hex": sig.hex(),
                }
        payload: dict[str, Any] = {
            "ok": True,
            "schema": schema_name,
            "hwmodel_expected": EXPECTED_HWMODEL,
            "enclave_mode": available,
            "attestation_available": available,
            "peer_pubkey_hex": key.hex(),
            "ephemeral_pubkey_hex": eph_key.hex(),
            "ephemeral_pubkey_sha256": eph_fp.hex(),
            "ephemeral_key_alg": EPHEMERAL_KEY_ALG,
            "caller_nonce_hex": nonce.hex(),
            "binding_hash": binding,
            "binding_formula": binding_formula,
            "bound_nonce_preimage_hex": preimage.hex(),
            "bound_nonce_preimage": preimage_meta,
            "state_receipt": state_receipt,
            "l1_boot_anchor": dict(l1_boot_anchor) if l1_boot_anchor is not None else None,
            "audience": aud,
            "token_type": "PKI" if mode == "PKI" else "OIDC",
            "token": None,
            "claims": None,
            "pki_token": None,
            "pki_claims": None,
            "pki_available": False,
        }
        if pq_key is not None and pq_fp is not None:
            payload["pq_hybrid_pubkey_hex"] = pq_key.hex()
            payload["pq_hybrid_pubkey_sha256"] = pq_fp.hex()
            payload["pq_hybrid_key_alg"] = PQ_HYBRID_KEY_ALG
    else:
        binding = compute_binding_hash(nonce, key)
        payload = {
            "ok": True,
            "schema": "valun-tee-attestation/1",
            "enclave_mode": available,
            "attestation_available": available,
            "peer_pubkey_hex": key.hex(),
            "caller_nonce_hex": nonce.hex(),
            "binding_hash": binding,
            "binding_formula": BINDING_FORMULA,
            "audience": aud,
            "token": None,
            "claims": None,
        }

    if not available:
        return 200, {**payload, "reason": "confidential_space_socket_unavailable"}

    want_pki = include_pki or mode in ("PKI", "BOTH")
    primary_type = "PKI" if mode == "PKI" else "OIDC"
    try:
        token = request_tee_token(aud, [binding], socket_path=socket_path, token_type=primary_type, timeout=timeout)
        _, claims, _ = decode_jwt_unverified(token)
    except (TeeAttestationError, ValueError) as exc:
        return 503, {"ok": False, "error": "E_TEE_ATTESTATION_FAILED",
                     "enclave_mode": True, "message": str(exc)}

    result = {**payload, "token": token, "claims": claims}
    if primary_type == "PKI":
        result["token_type"] = "PKI"
        result["pki_token"] = token
        result["pki_claims"] = claims
        result["pki_available"] = True
    elif want_pki:
        try:
            pki_token = request_tee_token(aud, [binding], socket_path=socket_path, token_type="PKI", timeout=timeout)
            _, pki_claims, _ = decode_jwt_unverified(pki_token)
            result["pki_token"] = pki_token
            result["pki_claims"] = pki_claims
            result["pki_available"] = True
        except (TeeAttestationError, ValueError) as exc:
            result["pki_token"] = None
            result["pki_claims"] = None
            result["pki_available"] = False
            result["pki_error"] = str(exc)
    return 200, result


def handle_bank_attestation_query(
    query_string: str,
    peer_pubkey: bytes | str,
    *,
    audience: str | None = None,
    socket_path: str = DEFAULT_TEE_SOCKET_PATH,
    ephemeral_pubkey: bytes | str | None = None,
    ephemeral_sign_fn: Callable[[bytes], bytes] | None = None,
    state_root_hex: str | None = None,
    l1_boot_anchor: dict[str, Any] | None = None,
    pq_hybrid_pubkey: bytes | str | None = None,
    default_include_pki: bool | None = None,
) -> tuple[int, dict[str, Any]]:
    qs = parse_qs(query_string.lstrip("?"), keep_blank_values=True)
    values = qs.get("nonce", [])
    tt_values = qs.get("token_type", [])
    if len(tt_values) > 1:
        return 400, {"ok": False, "error": "E_INVALID_TOKEN_TYPE", "message": "duplicate token_type parameter"}
    if len(tt_values) == 1:
        token_type = tt_values[0].strip().upper()
        include_pki = token_type in ("PKI", "BOTH")
    else:
        include_pki = (ephemeral_pubkey is not None) if default_include_pki is None else bool(default_include_pki)
        token_type = "BOTH" if include_pki else "OIDC"
    return build_attestation_payload(
        values[0] if len(values) == 1 else "",
        peer_pubkey,
        audience=audience,
        socket_path=socket_path,
        ephemeral_pubkey=ephemeral_pubkey,
        ephemeral_sign_fn=ephemeral_sign_fn,
        state_root_hex=state_root_hex,
        l1_boot_anchor=l1_boot_anchor,
        pq_hybrid_pubkey=pq_hybrid_pubkey,
        token_type=token_type,
        include_pki=include_pki,
    )


def create_fastapi_attestation_router(
    get_peer_pubkey: Callable[[], bytes | str], *, audience: str | None = None,
    socket_path: str = DEFAULT_TEE_SOCKET_PATH,
    get_ephemeral_pubkey: Callable[[], bytes | str] | None = None,
    ephemeral_sign_fn: Callable[[bytes], bytes] | None = None,
    get_state_root_hex: Callable[[], str] | None = None,
    get_l1_boot_anchor: Callable[[], dict[str, Any] | None] | None = None,
    get_pq_hybrid_pubkey: Callable[[], bytes | str | None] | None = None,
):
    """Optional adapter. Importing the module itself needs only the standard library."""
    from fastapi import APIRouter, Request
    from fastapi.responses import JSONResponse

    router = APIRouter()

    @router.get("/bank/attestation")
    def attestation(request: Request, nonce: str = "", token_type: str = ""):
        if len(request.query_params.getlist("nonce")) != 1:
            nonce = ""
        eph_pub = get_ephemeral_pubkey() if get_ephemeral_pubkey is not None else None
        root_hex = get_state_root_hex() if get_state_root_hex is not None else None
        l1_anchor = get_l1_boot_anchor() if get_l1_boot_anchor is not None else None
        pq_pub = get_pq_hybrid_pubkey() if get_pq_hybrid_pubkey is not None else None
        mode = token_type.strip().upper() if token_type else ("BOTH" if eph_pub is not None else "OIDC")
        status, payload = build_attestation_payload(
            nonce,
            get_peer_pubkey(),
            audience=audience,
            socket_path=socket_path,
            ephemeral_pubkey=eph_pub,
            ephemeral_sign_fn=ephemeral_sign_fn,
            state_root_hex=root_hex,
            l1_boot_anchor=l1_anchor,
            pq_hybrid_pubkey=pq_pub,
            token_type=mode,
            include_pki=mode in ("PKI", "BOTH"),
        )
        return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})

    return router