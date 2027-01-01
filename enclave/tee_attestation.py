"""Confidential Space launcher client and /bank/attestation adapters.

The launcher supplies evidence. Only an independent verifier can authenticate it.
"""

import base64
from dataclasses import dataclass
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import tempfile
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

# Intel TDX DCAP Quote v4 constants (Intel TDX DCAP Quote Generation/Verification spec)
TDX_QUOTE_VERSION = 4
TDX_ATTESTATION_KEY_TYPE_ECDSA_P256 = 2
TDX_TEE_TYPE = 0x00000081
SGX_TEE_TYPE = 0x00000000
INTEL_QE_VENDOR_ID = bytes.fromhex("939a7233f79c4ca9940a0db3957f0607")
TDX_QUOTE_HEADER_SIZE = 48
TDX_TD10_REPORT_BODY_SIZE = 584
TDX_QE_REPORT_BODY_SIZE = 384
TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN = 5
TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA = 6
TDX_TDATTRIBUTES_DEBUG_BIT = 0x01
TDX_MAX_QUOTE_BYTES = 65536
DEFAULT_TDX_CONFIGFS_TSM_PATH = "/sys/kernel/config/tsm/report"

# NIST P-256 (secp256r1 / prime256v1) domain parameters for zero-dependency ECDSA-P256
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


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


def build_tdx_reportdata(
    caller_nonce: bytes | str,
    peer_pubkey_compressed: bytes | str,
    ephemeral_pubkey_compressed: bytes | str,
    *,
    pq_hybrid_pubkey: bytes | str | None = None,
    ascii_hex: bool = False,
) -> bytes:
    """Build canonical 64-byte Intel TDX TD Report `reportdata` bound to `valun-tee-bind/2:` (or `/3:`).

    Enforces that the RAM-only ephemeral key is distinct from the persistent bank key.
    Default encoding returns `SHA-256(preimage) || 0x00*32` (raw 32-byte digest zero-padded to 64 bytes).
    When `ascii_hex=True`, returns the 64-byte lowercase ASCII hex encoding of that digest.
    """
    peer = _peer_bytes(peer_pubkey_compressed)
    eph = _peer_bytes(ephemeral_pubkey_compressed)
    if hmac.compare_digest(peer, eph):
        raise ValueError("ephemeral_pubkey must be distinct from persistent peer_pubkey")
    if pq_hybrid_pubkey is not None:
        digest_hex = compute_pq_binding_hash(caller_nonce, peer, eph, pq_hybrid_pubkey)
    else:
        digest_hex = compute_ephemeral_binding_hash(caller_nonce, peer, eph)
    if ascii_hex:
        return digest_hex.encode("ascii")
    return bytes.fromhex(digest_hex) + (b"\x00" * 32)


# ---------------------------------------------------------------------------
# Pure-Python NIST P-256 (secp256r1) ECDSA primitives (zero third-party deps)
# ---------------------------------------------------------------------------


def p256_is_on_curve(x: int, y: int) -> bool:
    """Return True iff affine coordinates (x, y) lie on NIST P-256."""
    if type(x) is not int or type(y) is not int:
        return False
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (pow(x, 3, P256_P) + P256_A * x + P256_B)) % P256_P == 0


def _p256_jac_double(pt: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return None
    p = P256_P
    z1_sq = (z1 * z1) % p
    # P-256 has a = -3 mod p: 3*x1^2 + a*z1^4 = 3*(x1 - z1^2)*(x1 + z1^2)
    m = (3 * (x1 - z1_sq) * (x1 + z1_sq)) % p
    y1_sq = (y1 * y1) % p
    s = (4 * x1 * y1_sq) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _p256_jac_add(
    p1: tuple[int, int, int] | None, p2: tuple[int, int, int] | None
) -> tuple[int, int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p = P256_P
    z1_sq = (z1 * z1) % p
    z2_sq = (z2 * z2) % p
    u1 = (x1 * z2_sq) % p
    u2 = (x2 * z1_sq) % p
    s1 = (y1 * z2 * z2_sq) % p
    s2 = (y2 * z1 * z1_sq) % p
    if u1 == u2:
        if s1 == s2:
            return _p256_jac_double(p1)
        return None
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    h_sq = (h * h) % p
    h_cu = (h * h_sq) % p
    u1_h2 = (u1 * h_sq) % p
    x3 = (r * r - h_cu - 2 * u1_h2) % p
    y3 = (r * (u1_h2 - x3) - s1 * h_cu) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _p256_to_affine(pt: tuple[int, int, int] | None) -> tuple[int, int] | None:
    if pt is None or pt[2] == 0:
        return None
    x, y, z = pt
    p = P256_P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    z_inv3 = (z_inv2 * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv3) % p)


def p256_point_mul(k: int, point: tuple[int, int] | None = P256_G) -> tuple[int, int] | None:
    """Multiply a NIST P-256 affine point by scalar k."""
    if point is None:
        return None
    k = k % P256_N
    if k == 0:
        return None
    res: tuple[int, int, int] | None = None
    addend: tuple[int, int, int] | None = (point[0], point[1], 1)
    while k:
        if k & 1:
            res = _p256_jac_add(res, addend)
        addend = _p256_jac_double(addend)
        k >>= 1
    return _p256_to_affine(res)


def p256_decode_raw_pubkey(pubkey: bytes | bytearray) -> tuple[int, int]:
    """Decode and validate an uncompressed P-256 public key (64B `x||y` or 65B `0x04||x||y`)."""
    if not isinstance(pubkey, (bytes, bytearray)):
        raise ValueError("P-256 public key must be bytes")
    raw = bytes(pubkey)
    if len(raw) == 65:
        if raw[0] != 0x04:
            raise ValueError("uncompressed SEC1 P-256 key must start with 0x04")
        raw = raw[1:]
    elif len(raw) != 64:
        raise ValueError("P-256 raw public key must be 64 bytes (x||y) or 65 bytes (04||x||y)")
    x = int.from_bytes(raw[:32], "big")
    y = int.from_bytes(raw[32:], "big")
    if not p256_is_on_curve(x, y):
        raise ValueError("public key point is not on NIST P-256")
    return (x, y)


def p256_public_key_from_private(priv_int: int) -> bytes:
    """Derive 64-byte raw uncompressed P-256 public key (`x || y`) from private scalar."""
    if type(priv_int) is not int or not (1 <= priv_int < P256_N):
        raise ValueError("P-256 private scalar must be in [1, N-1]")
    pt = p256_point_mul(priv_int, P256_G)
    if pt is None:
        raise ValueError("degenerate P-256 key")
    return pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def _p256_hash_int(message: bytes, hash_alg: str = "sha256") -> int:
    if hash_alg == "sha256":
        digest = hashlib.sha256(message).digest()
    elif hash_alg == "sha384":
        digest = hashlib.sha384(message).digest()[:32]
    elif hash_alg == "sha512":
        digest = hashlib.sha512(message).digest()[:32]
    else:
        raise ValueError(f"unsupported ECDSA-P256 hash algorithm: {hash_alg!r}")
    return int.from_bytes(digest, "big")


def _der_read_len_strict(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos >= end:
        raise ValueError("truncated DER length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    if first == 0x80:
        raise ValueError("indefinite DER length forbidden")
    nbytes = first & 0x7F
    if nbytes > 4 or pos + nbytes > end:
        raise ValueError("invalid DER length encoding")
    if data[pos] == 0x00:
        raise ValueError("non-minimal DER length")
    length = int.from_bytes(data[pos : pos + nbytes], "big")
    if length < 0x80:
        raise ValueError("non-minimal DER long-form length")
    pos += nbytes
    if pos + length > end:
        raise ValueError("DER length exceeds input bounds")
    return length, pos


def _der_read_uint_strict(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos >= end or data[pos] != 0x02:
        raise ValueError("expected DER INTEGER")
    length, pos = _der_read_len_strict(data, pos + 1, end)
    if length == 0:
        raise ValueError("empty DER INTEGER")
    raw = data[pos : pos + length]
    if raw[0] & 0x80:
        raise ValueError("negative DER INTEGER forbidden")
    if length > 1 and raw[0] == 0x00 and (raw[1] & 0x80) == 0:
        raise ValueError("non-minimal DER INTEGER leading zero")
    return int.from_bytes(raw, "big"), pos + length


def decode_ecdsa_sig_der(sig_der: bytes | bytearray) -> tuple[int, int]:
    """Strictly decode ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` for ECDSA-P256."""
    if not isinstance(sig_der, (bytes, bytearray)) or not sig_der:
        raise ValueError("empty DER ECDSA signature")
    data = bytes(sig_der)
    if data[0] != 0x30:
        raise ValueError("expected DER SEQUENCE for ECDSA signature")
    seq_len, pos = _der_read_len_strict(data, 1, len(data))
    seq_end = pos + seq_len
    if seq_end != len(data):
        raise ValueError("trailing bytes after DER ECDSA signature")
    r, pos = _der_read_uint_strict(data, pos, seq_end)
    s, pos = _der_read_uint_strict(data, pos, seq_end)
    if pos != seq_end:
        raise ValueError("unexpected trailing elements in DER ECDSA signature")
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        raise ValueError("ECDSA (r, s) out of P-256 curve order range")
    return (r, s)


def encode_ecdsa_sig_der(r: int, s: int) -> bytes:
    """Encode `(r, s)` as canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`."""
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        raise ValueError("ECDSA (r, s) out of P-256 curve order range")

    def _enc_int(val: int) -> bytes:
        raw = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return bytes([0x02, len(raw)]) + raw

    body = _enc_int(r) + _enc_int(s)
    return bytes([0x30, len(body)]) + body


def _p256_verify_rs(message: bytes, r: int, s: int, pubkey: bytes | bytearray, *, hash_alg: str = "sha256") -> bool:
    if not isinstance(message, (bytes, bytearray)):
        return False
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    try:
        q_pt = p256_decode_raw_pubkey(pubkey)
        e = _p256_hash_int(bytes(message), hash_alg)
    except ValueError:
        return False
    w = pow(s, -1, P256_N)
    u1 = (e * w) % P256_N
    u2 = (r * w) % P256_N
    p1 = p256_point_mul(u1, P256_G)
    p2 = p256_point_mul(u2, q_pt)
    if p1 is None and p2 is None:
        return False
    j1 = (p1[0], p1[1], 1) if p1 is not None else None
    j2 = (p2[0], p2[1], 1) if p2 is not None else None
    sum_pt = _p256_to_affine(_p256_jac_add(j1, j2))
    if sum_pt is None:
        return False
    return (sum_pt[0] % P256_N) == r


def p256_ecdsa_verify_raw(
    message: bytes, signature64: bytes | bytearray, pubkey64: bytes | bytearray, *, hash_alg: str = "sha256"
) -> bool:
    """Verify raw 64-byte IEEE P1363 `(r || s)` ECDSA-P256 signature."""
    if not isinstance(signature64, (bytes, bytearray)) or len(signature64) != 64:
        return False
    r = int.from_bytes(signature64[:32], "big")
    s = int.from_bytes(signature64[32:], "big")
    return _p256_verify_rs(message, r, s, pubkey64, hash_alg=hash_alg)


def p256_ecdsa_verify_der(
    message: bytes, signature_der: bytes | bytearray, pubkey64: bytes | bytearray, *, hash_alg: str = "sha256"
) -> bool:
    """Verify ASN.1 DER-encoded ECDSA-P256 signature."""
    try:
        r, s = decode_ecdsa_sig_der(signature_der)
    except ValueError:
        return False
    return _p256_verify_rs(message, r, s, pubkey64, hash_alg=hash_alg)


def _p256_rfc6979_sign_rs(message: bytes, priv_int: int, *, hash_alg: str = "sha256") -> tuple[int, int]:
    """Deterministic RFC 6979 ECDSA-P256 signature generation (pure stdlib)."""
    if type(priv_int) is not int or not (1 <= priv_int < P256_N):
        raise ValueError("P-256 private scalar must be in [1, N-1]")
    if hash_alg != "sha256":
        raise ValueError("RFC 6979 P-256 signer supports sha256")
    h1 = hashlib.sha256(message).digest()
    z1 = int.from_bytes(h1, "big")
    z2 = z1 - P256_N if z1 >= P256_N else z1
    x_octets = priv_int.to_bytes(32, "big")
    h_octets = z2.to_bytes(32, "big")
    v = b"\x01" * 32
    k_mac = b"\x00" * 32
    k_mac = hmac.new(k_mac, v + b"\x00" + x_octets + h_octets, hashlib.sha256).digest()
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    k_mac = hmac.new(k_mac, v + b"\x01" + x_octets + h_octets, hashlib.sha256).digest()
    v = hmac.new(k_mac, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k_mac, v, hashlib.sha256).digest()
        k = int.from_bytes(v, "big")
        if 1 <= k < P256_N:
            pt = p256_point_mul(k, P256_G)
            if pt is not None:
                r = pt[0] % P256_N
                if r != 0:
                    s = (pow(k, -1, P256_N) * (z1 + r * priv_int)) % P256_N
                    if s != 0:
                        return (r, s)
        k_mac = hmac.new(k_mac, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k_mac, v, hashlib.sha256).digest()


def p256_ecdsa_sign_raw(message: bytes, priv_int: int, *, hash_alg: str = "sha256") -> bytes:
    """Produce deterministic RFC 6979 64-byte `(r || s)` ECDSA-P256 signature."""
    r, s = _p256_rfc6979_sign_rs(message, priv_int, hash_alg=hash_alg)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p256_ecdsa_sign_der(message: bytes, priv_int: int, *, hash_alg: str = "sha256") -> bytes:
    """Produce deterministic RFC 6979 ASN.1 DER ECDSA-P256 signature."""
    r, s = _p256_rfc6979_sign_rs(message, priv_int, hash_alg=hash_alg)
    return encode_ecdsa_sig_der(r, s)


# ---------------------------------------------------------------------------
# Intel TDX DCAP Quote v4 Wire-Format Dataclasses & Strict Binary Parser
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TdxQuoteHeader:
    version: int
    attestation_key_type: int
    tee_type: int
    qe_svn: int
    pce_svn: int
    qe_vendor_id: bytes
    user_data: bytes
    raw_bytes: bytes


@dataclass(frozen=True)
class TdxReportBody:
    tee_tcb_svn: bytes
    mrseam: bytes
    mrsignerseam: bytes
    seamattributes: int
    tdattributes: int
    xfam: int
    mrtd: bytes
    mrconfigid: bytes
    mrowner: bytes
    mrownerconfig: bytes
    rtmr0: bytes
    rtmr1: bytes
    rtmr2: bytes
    rtmr3: bytes
    reportdata: bytes
    raw_bytes: bytes

    @property
    def is_debug(self) -> bool:
        return bool(self.tdattributes & TDX_TDATTRIBUTES_DEBUG_BIT)

    @property
    def mrtd_hex(self) -> str:
        return self.mrtd.hex()

    @property
    def rtmrs_hex(self) -> tuple[str, str, str, str]:
        return (self.rtmr0.hex(), self.rtmr1.hex(), self.rtmr2.hex(), self.rtmr3.hex())


@dataclass(frozen=True)
class SgxQeReportBody:
    cpu_svn: bytes
    miscselect: int
    attributes: bytes
    mrenclave: bytes
    mrsigner: bytes
    isv_prod_id: int
    isv_svn: int
    report_data: bytes
    raw_bytes: bytes


@dataclass(frozen=True)
class TdxQuoteSignatureData:
    quote_signature: bytes
    attestation_public_key: bytes
    qe_cert_data_type: int
    qe_report_body: SgxQeReportBody
    qe_report_signature: bytes
    qe_auth_data: bytes
    pck_cert_data_type: int
    pck_cert_chain_pem: bytes


@dataclass(frozen=True)
class TdxQuoteV4:
    header: TdxQuoteHeader
    report_body: TdxReportBody
    signature_data: TdxQuoteSignatureData
    signed_quote_bytes: bytes
    raw_bytes: bytes


def decode_tdx_quote_bytes(quote: bytes | bytearray | str) -> bytes:
    """Normalize raw bytes or standard base64-encoded TDX DCAP quote to bytes."""
    if isinstance(quote, (bytes, bytearray)):
        raw = bytes(quote)
    elif isinstance(quote, str):
        text = quote.strip()
        if not text:
            raise ValueError("empty TDX DCAP quote string")
        try:
            raw = base64.b64decode(text, validate=True)
        except Exception as exc:
            raise ValueError("TDX DCAP quote string must be valid base64") from exc
    else:
        raise ValueError("TDX DCAP quote must be bytes or base64 string")
    if not raw or len(raw) > TDX_MAX_QUOTE_BYTES:
        raise ValueError(f"TDX DCAP quote length out of bounds (1..{TDX_MAX_QUOTE_BYTES} bytes)")
    return raw


def parse_tdx_quote_header(quote: bytes | bytearray | str) -> TdxQuoteHeader:
    """Parse the 48-byte Intel DCAP Quote v4 header."""
    raw = decode_tdx_quote_bytes(quote)
    if len(raw) < TDX_QUOTE_HEADER_SIZE:
        raise ValueError("truncated TDX quote header (need 48 bytes)")
    version, att_key_type, tee_type, qe_svn, pce_svn = struct.unpack_from("<HHIHH", raw, 0)
    qe_vendor_id = raw[12:28]
    user_data = raw[28:48]
    return TdxQuoteHeader(
        version=version,
        attestation_key_type=att_key_type,
        tee_type=tee_type,
        qe_svn=qe_svn,
        pce_svn=pce_svn,
        qe_vendor_id=qe_vendor_id,
        user_data=user_data,
        raw_bytes=raw[:TDX_QUOTE_HEADER_SIZE],
    )


def _parse_td10_report_body(body: bytes) -> TdxReportBody:
    if len(body) != TDX_TD10_REPORT_BODY_SIZE:
        raise ValueError(f"TD10 report body must be exactly {TDX_TD10_REPORT_BODY_SIZE} bytes")
    seamattributes, tdattributes, xfam = struct.unpack_from("<QQQ", body, 112)
    return TdxReportBody(
        tee_tcb_svn=body[0:16],
        mrseam=body[16:64],
        mrsignerseam=body[64:112],
        seamattributes=seamattributes,
        tdattributes=tdattributes,
        xfam=xfam,
        mrtd=body[136:184],
        mrconfigid=body[184:232],
        mrowner=body[232:280],
        mrownerconfig=body[280:328],
        rtmr0=body[328:376],
        rtmr1=body[376:424],
        rtmr2=body[424:472],
        rtmr3=body[472:520],
        reportdata=body[520:584],
        raw_bytes=body,
    )


def _parse_sgx_qe_report_body(body: bytes) -> SgxQeReportBody:
    if len(body) != TDX_QE_REPORT_BODY_SIZE:
        raise ValueError(f"SGX QE report body must be exactly {TDX_QE_REPORT_BODY_SIZE} bytes")
    (miscselect,) = struct.unpack_from("<I", body, 16)
    isv_prod_id, isv_svn = struct.unpack_from("<HH", body, 256)
    return SgxQeReportBody(
        cpu_svn=body[0:16],
        miscselect=miscselect,
        attributes=body[48:64],
        mrenclave=body[64:96],
        mrsigner=body[128:160],
        isv_prod_id=isv_prod_id,
        isv_svn=isv_svn,
        report_data=body[320:384],
        raw_bytes=body,
    )


def parse_tdx_quote_v4(quote: bytes | bytearray | str) -> TdxQuoteV4:
    """Strictly parse an Intel TDX DCAP Quote v4 binary blob (zero unparsed trailing bytes)."""
    raw = decode_tdx_quote_bytes(quote)
    header = parse_tdx_quote_header(raw)
    body_end = TDX_QUOTE_HEADER_SIZE + TDX_TD10_REPORT_BODY_SIZE  # 632
    if len(raw) < body_end + 4:
        raise ValueError("truncated TDX Quote v4 before signature_data_len")
    report_body = _parse_td10_report_body(raw[TDX_QUOTE_HEADER_SIZE:body_end])
    (sig_data_len,) = struct.unpack_from("<I", raw, body_end)
    sig_start = body_end + 4
    if sig_start + sig_data_len != len(raw):
        raise ValueError(
            f"signature_data_len mismatch: header specifies {sig_data_len} bytes, "
            f"but {len(raw) - sig_start} bytes remain"
        )
    sig_data = raw[sig_start:]
    # ECDSA-P256 Quote v4 signature data: 64B sig + 64B att_pubkey + 2B cert_type + 4B cert_size
    if len(sig_data) < 134:
        raise ValueError("truncated TDX Quote v4 ECDSA-P256 signature data")
    quote_signature = sig_data[0:64]
    attestation_public_key = sig_data[64:128]
    qe_cert_data_type, qe_cert_data_size = struct.unpack_from("<HI", sig_data, 128)
    if 134 + qe_cert_data_size != len(sig_data):
        raise ValueError("QE certification data size mismatch in TDX Quote v4")
    qe_cert_blob = sig_data[134:]
    # Inside QE Report Certification Data (type 6):
    # 384B QE Report + 64B QE Report Sig + 2B QE Auth Data Size + var + 2B PCK Cert Type + 4B PCK Cert Size + var
    if len(qe_cert_blob) < TDX_QE_REPORT_BODY_SIZE + 64 + 2:
        raise ValueError("truncated QE report certification data")
    qe_report_body = _parse_sgx_qe_report_body(qe_cert_blob[0:TDX_QE_REPORT_BODY_SIZE])
    qe_report_signature = qe_cert_blob[TDX_QE_REPORT_BODY_SIZE : TDX_QE_REPORT_BODY_SIZE + 64]
    pos = TDX_QE_REPORT_BODY_SIZE + 64
    (qe_auth_data_size,) = struct.unpack_from("<H", qe_cert_blob, pos)
    pos += 2
    if pos + qe_auth_data_size + 6 > len(qe_cert_blob):
        raise ValueError("truncated QE authentication data or inner PCK certification header")
    qe_auth_data = qe_cert_blob[pos : pos + qe_auth_data_size]
    pos += qe_auth_data_size
    pck_cert_data_type, pck_cert_data_size = struct.unpack_from("<HI", qe_cert_blob, pos)
    pos += 6
    if pos + pck_cert_data_size != len(qe_cert_blob):
        raise ValueError("inner PCK certification data size mismatch in TDX Quote v4")
    pck_cert_chain_pem = qe_cert_blob[pos : pos + pck_cert_data_size]
    return TdxQuoteV4(
        header=header,
        report_body=report_body,
        signature_data=TdxQuoteSignatureData(
            quote_signature=quote_signature,
            attestation_public_key=attestation_public_key,
            qe_cert_data_type=qe_cert_data_type,
            qe_report_body=qe_report_body,
            qe_report_signature=qe_report_signature,
            qe_auth_data=qe_auth_data,
            pck_cert_data_type=pck_cert_data_type,
            pck_cert_chain_pem=pck_cert_chain_pem,
        ),
        signed_quote_bytes=raw[:body_end],
        raw_bytes=raw,
    )


def build_tdx_v4_quote_bytes(
    *,
    mrtd: bytes,
    rtmr0: bytes,
    rtmr1: bytes,
    rtmr2: bytes,
    rtmr3: bytes,
    reportdata: bytes,
    attestation_privkey: int,
    pck_leaf_privkey: int,
    pck_cert_chain_pem: bytes,
    version: int = TDX_QUOTE_VERSION,
    attestation_key_type: int = TDX_ATTESTATION_KEY_TYPE_ECDSA_P256,
    tee_type: int = TDX_TEE_TYPE,
    qe_svn: int = 0,
    pce_svn: int = 0,
    qe_vendor_id: bytes = INTEL_QE_VENDOR_ID,
    user_data: bytes = b"\x00" * 20,
    tee_tcb_svn: bytes = bytes([3, 1] + [0] * 14),
    mrseam: bytes = b"\x11" * 48,
    mrsignerseam: bytes = b"\x00" * 48,
    seamattributes: int = 0,
    tdattributes: int = 0,
    xfam: int = 0xE7,
    mrconfigid: bytes = b"\x00" * 48,
    mrowner: bytes = b"\x00" * 48,
    mrownerconfig: bytes = b"\x00" * 48,
    qe_cpu_svn: bytes = bytes([16] * 16),
    qe_miscselect: int = 0,
    qe_attributes: bytes = bytes.fromhex("11000000000000000700000000000000"),
    qe_mrenclave: bytes = b"\x22" * 32,
    qe_mrsigner: bytes = b"\x33" * 32,
    qe_isv_prod_id: int = 1,
    qe_isv_svn: int = 8,
    qe_auth_data: bytes = b"valun-tdx-qe-auth/1",
    qe_cert_data_type: int = TDX_CERT_DATA_TYPE_QE_REPORT_CERT_DATA,
    pck_cert_data_type: int = TDX_CERT_DATA_TYPE_PCK_CERT_CHAIN,
) -> bytes:
    """Serialize a structurally valid, RFC-6979-signed Intel TDX DCAP Quote v4 binary blob."""
    for name, val, size in (
        ("qe_vendor_id", qe_vendor_id, 16),
        ("user_data", user_data, 20),
        ("tee_tcb_svn", tee_tcb_svn, 16),
        ("mrseam", mrseam, 48),
        ("mrsignerseam", mrsignerseam, 48),
        ("mrtd", mrtd, 48),
        ("mrconfigid", mrconfigid, 48),
        ("mrowner", mrowner, 48),
        ("mrownerconfig", mrownerconfig, 48),
        ("rtmr0", rtmr0, 48),
        ("rtmr1", rtmr1, 48),
        ("rtmr2", rtmr2, 48),
        ("rtmr3", rtmr3, 48),
        ("reportdata", reportdata, 64),
        ("qe_cpu_svn", qe_cpu_svn, 16),
        ("qe_attributes", qe_attributes, 16),
        ("qe_mrenclave", qe_mrenclave, 32),
        ("qe_mrsigner", qe_mrsigner, 32),
    ):
        if not isinstance(val, (bytes, bytearray)) or len(val) != size:
            raise ValueError(f"{name} must be exactly {size} bytes")

    header_bytes = (
        struct.pack("<HHIHH", version, attestation_key_type, tee_type, qe_svn, pce_svn)
        + bytes(qe_vendor_id)
        + bytes(user_data)
    )
    td_body_bytes = (
        bytes(tee_tcb_svn)
        + bytes(mrseam)
        + bytes(mrsignerseam)
        + struct.pack("<QQQ", seamattributes, tdattributes, xfam)
        + bytes(mrtd)
        + bytes(mrconfigid)
        + bytes(mrowner)
        + bytes(mrownerconfig)
        + bytes(rtmr0)
        + bytes(rtmr1)
        + bytes(rtmr2)
        + bytes(rtmr3)
        + bytes(reportdata)
    )
    signed_quote = header_bytes + td_body_bytes
    att_pub64 = p256_public_key_from_private(attestation_privkey)
    quote_sig64 = p256_ecdsa_sign_raw(signed_quote, attestation_privkey)

    qe_report_data = hashlib.sha256(att_pub64 + bytes(qe_auth_data)).digest() + (b"\x00" * 32)
    qe_report_bytes = (
        bytes(qe_cpu_svn)
        + struct.pack("<I", qe_miscselect)
        + (b"\x00" * 28)
        + bytes(qe_attributes)
        + bytes(qe_mrenclave)
        + (b"\x00" * 32)
        + bytes(qe_mrsigner)
        + (b"\x00" * 96)
        + struct.pack("<HH", qe_isv_prod_id, qe_isv_svn)
        + (b"\x00" * 60)
        + qe_report_data
    )
    qe_report_sig64 = p256_ecdsa_sign_raw(qe_report_bytes, pck_leaf_privkey)
    pck_chain_bytes = bytes(pck_cert_chain_pem)
    qe_cert_blob = (
        qe_report_bytes
        + qe_report_sig64
        + struct.pack("<H", len(qe_auth_data))
        + bytes(qe_auth_data)
        + struct.pack("<HI", pck_cert_data_type, len(pck_chain_bytes))
        + pck_chain_bytes
    )
    sig_data = (
        quote_sig64
        + att_pub64
        + struct.pack("<HI", qe_cert_data_type, len(qe_cert_blob))
        + qe_cert_blob
    )
    return signed_quote + struct.pack("<I", len(sig_data)) + sig_data


def request_tdx_dcap_quote(
    reportdata: bytes,
    *,
    tsm_path: str = DEFAULT_TDX_CONFIGFS_TSM_PATH,
) -> bytes:
    """Request a raw Intel TDX DCAP quote from Linux configfs-tsm (offline kernel interface, zero network)."""
    if not isinstance(reportdata, (bytes, bytearray)) or len(reportdata) != 64:
        raise ValueError("TDX reportdata must be exactly 64 bytes")
    base = Path(tsm_path)
    if not base.is_dir():
        raise TeeSocketUnavailableError(f"Linux configfs-tsm report interface unavailable at {tsm_path}")
    try:
        report_dir = Path(tempfile.mkdtemp(prefix="valun-tdx-", dir=str(base)))
    except OSError as exc:
        raise TeeSocketUnavailableError("cannot allocate configfs-tsm report entry") from exc
    try:
        (report_dir / "inblob").write_bytes(bytes(reportdata))
        quote = (report_dir / "outblob").read_bytes()
    except OSError as exc:
        raise TeeAttestationError("failed to read TDX DCAP quote from configfs-tsm") from exc
    finally:
        try:
            report_dir.rmdir()
        except OSError:
            pass
    if not quote or len(quote) > TDX_MAX_QUOTE_BYTES:
        raise TeeAttestationError("configfs-tsm returned empty or oversized TDX quote")
    return quote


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
    dcap_quote: bytes | bytearray | str | None = None,
    dcap_quote_fn: Callable[[bytes], bytes] | None = None,
    dcap_collateral: dict[str, Any] | None = None,
    include_dcap: bool = False,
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

    want_dcap = include_dcap or (dcap_quote is not None) or (dcap_quote_fn is not None)
    if want_dcap:
        if ephemeral_pubkey is not None:
            dcap_rd = build_tdx_reportdata(nonce, key, eph_key, pq_hybrid_pubkey=pq_key)
        else:
            dcap_rd = bytes.fromhex(binding) + (b"\x00" * 32)
        payload["dcap_reportdata_hex"] = dcap_rd.hex()
        try:
            if dcap_quote is not None:
                raw_dcap = decode_tdx_quote_bytes(dcap_quote)
            elif dcap_quote_fn is not None:
                raw_dcap = decode_tdx_quote_bytes(dcap_quote_fn(dcap_rd))
            else:
                raw_dcap = request_tdx_dcap_quote(dcap_rd)
            payload["dcap_quote_b64"] = base64.b64encode(raw_dcap).decode("ascii")
            payload["dcap_available"] = True
            if dcap_collateral is not None:
                payload["dcap_collateral"] = dcap_collateral
        except (TeeAttestationError, ValueError) as exc:
            payload["dcap_quote_b64"] = None
            payload["dcap_available"] = False
            payload["dcap_error"] = str(exc)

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
    dcap_quote: bytes | bytearray | str | None = None,
    dcap_quote_fn: Callable[[bytes], bytes] | None = None,
    dcap_collateral: dict[str, Any] | None = None,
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
    dcap_vals = qs.get("include_dcap", [])
    include_dcap = len(dcap_vals) == 1 and dcap_vals[0].strip().lower() in ("1", "true", "yes")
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
        dcap_quote=dcap_quote,
        dcap_quote_fn=dcap_quote_fn,
        dcap_collateral=dcap_collateral,
        include_dcap=include_dcap,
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