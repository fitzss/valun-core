"""Zero-Dependency `zkTLS` Proxy-Mode Enclave Verifier & `{TDX, SEV-SNP, Nitro}` 2-of-3 FROST Attester.

Pure Python standard-library implementation (`python -I` compatible) of:
  1. Official FIPS 197 `AES-128` + NIST SP 800-38D `AES-128-GCM` (`GHASH` in `GF(2^128)`),
     validated on startup against NIST SP 800-38D Appendix B Test Cases 1, 2, & 4.
  2. `NIST P-256` (`secp256r1`) ECDSA-SHA256 certificate chain verification (`Root CA ->
     Intermediate CA -> Server Leaf`), `basicConstraints.ca` enforcement, validity windows,
     exact SAN DNS domain pinning, and RFC 8422 `TLS 1.2` (`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`,
     `0xC02B`) `ServerKeyExchange` signature verification.
  3. TLSNotary Proxy-Mode session transcript verification with contiguous selective-redaction
     Merkle commitments (`transcriptCommit32`), secret-hiding (`Authorization` / API keys /
     bank IBANs stripped from public proof), HTTP/JSON token-boundary anti-splicing guards,
     and TLS timestamp / HTTP `Date` freshness enforcement.
  4. `{GCP_INTEL_TDX, GCP_AMD_SEV_SNP, AWS_NITRO}` 2-of-3 FROST hardware-quorum co-signing
     emitting the exact `145 B` attestation consumed by `pred_zktls_attested_breach.es` inside
     Swarm C's unmodified `Sidecar Slot 3`.

 Honest Cryptographic Trust Boundary:
   - PROVES: The HTTPS payload bytes were encrypted under an `AES-128-GCM` session authenticated by a
     valid `NIST P-256` leaf certificate chain for the pinned server domain, observed live by the
     Proxy-Mode notary within `[minTlsTs, maxTlsTs]`, and independently verified inside `>= 2` of 3
     heterogeneous hardware enclaves (`{TDX, SEV-SNP, Nitro}`) without exposing redacted secrets on L1.
   - DOES NOT PROVE: Upstream Web2 server truthfulness (if Stripe, OpenAI, AWS, or the receiving bank's
     own HTTPS endpoint lies about its internal ledger state, `zkTLS` faithfully attests the server's
     signed statement) or security under simultaneous `>= 2`-vendor hardware TEE key extraction.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from email.utils import formatdate, parsedate_to_datetime
import hashlib
import hmac
import json
from pathlib import Path
import statistics
import struct
import sys
import time
from typing import Any

from . import surety_kernel as F
E = 10**9


# ---------------------------------------------------------------------------
# 1. Pure-Python FIPS 197 `AES-128` & NIST SP 800-38D `AES-128-GCM`
# ---------------------------------------------------------------------------

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_XTIME = tuple(((i << 1) ^ 0x11B) & 0xFF if (i & 0x80) else (i << 1) for i in range(256))


def aes128_expand_key(key16: bytes) -> list[list[int]]:
    if len(key16) != 16:
        raise ValueError("AES-128 requires a 16-byte key")
    w: list[list[int]] = [list(key16[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    return [[w[4 * r + c][b] for c in range(4) for b in range(4)] for r in range(11)]


def aes128_encrypt_block(block16: bytes, round_keys: list[list[int]]) -> bytes:
    s = [block16[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, 10):
        rk = round_keys[r]
        # SubBytes + ShiftRows combined
        t0 = _SBOX[s[0]];  t1 = _SBOX[s[5]];  t2 = _SBOX[s[10]]; t3 = _SBOX[s[15]]
        t4 = _SBOX[s[4]];  t5 = _SBOX[s[9]];  t6 = _SBOX[s[14]]; t7 = _SBOX[s[3]]
        t8 = _SBOX[s[8]];  t9 = _SBOX[s[13]]; t10 = _SBOX[s[2]]; t11 = _SBOX[s[7]]
        t12 = _SBOX[s[12]]; t13 = _SBOX[s[1]]; t14 = _SBOX[s[6]]; t15 = _SBOX[s[11]]
        # MixColumns + AddRoundKey
        for col, (a0, a1, a2, a3) in (
            (0, (t0, t1, t2, t3)),
            (4, (t4, t5, t6, t7)),
            (8, (t8, t9, t10, t11)),
            (12, (t12, t13, t14, t15)),
        ):
            tmp = a0 ^ a1 ^ a2 ^ a3
            s[col] = a0 ^ tmp ^ _XTIME[a0 ^ a1] ^ rk[col]
            s[col + 1] = a1 ^ tmp ^ _XTIME[a1 ^ a2] ^ rk[col + 1]
            s[col + 2] = a2 ^ tmp ^ _XTIME[a2 ^ a3] ^ rk[col + 2]
            s[col + 3] = a3 ^ tmp ^ _XTIME[a3 ^ a0] ^ rk[col + 3]
    rk10 = round_keys[10]
    return bytes(
        (
            _SBOX[s[0]] ^ rk10[0],   _SBOX[s[5]] ^ rk10[1],   _SBOX[s[10]] ^ rk10[2],  _SBOX[s[15]] ^ rk10[3],
            _SBOX[s[4]] ^ rk10[4],   _SBOX[s[9]] ^ rk10[5],   _SBOX[s[14]] ^ rk10[6],  _SBOX[s[3]] ^ rk10[7],
            _SBOX[s[8]] ^ rk10[8],   _SBOX[s[13]] ^ rk10[9],  _SBOX[s[2]] ^ rk10[10],  _SBOX[s[7]] ^ rk10[11],
            _SBOX[s[12]] ^ rk10[12], _SBOX[s[1]] ^ rk10[13],  _SBOX[s[6]] ^ rk10[14],  _SBOX[s[11]] ^ rk10[15],
        )
    )


def _gf128_mul(x: int, y: int) -> int:
    """NIST SP 800-38D bit-reflected GF(2^128) multiplication (`R = 0xE1 << 120`)."""
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ (0xE1 << 120)
        else:
            v >>= 1
    return z


def _ghash(h_subkey: int, aad: bytes, ciphertext: bytes) -> int:
    y = 0
    for blob in (aad, ciphertext):
        rem = len(blob) % 16
        padded = blob if rem == 0 else (blob + b"\x00" * (16 - rem))
        for off in range(0, len(padded), 16):
            blk = int.from_bytes(padded[off : off + 16], "big")
            y = _gf128_mul(y ^ blk, h_subkey)
    len_blk = ((len(aad) * 8) << 64) | (len(ciphertext) * 8)
    return _gf128_mul(y ^ len_blk, h_subkey)


def _aes128_gctr(round_keys: list[list[int]], icb16: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    prefix12 = icb16[:12]
    ctr = int.from_bytes(icb16[12:], "big")
    out = bytearray()
    for off in range(0, len(data), 16):
        cb = prefix12 + ((ctr + (off // 16)) & 0xFFFFFFFF).to_bytes(4, "big")
        ks = aes128_encrypt_block(cb, round_keys)
        chunk = data[off : off + 16]
        out.extend(b ^ k for b, k in zip(chunk, ks))
    return bytes(out)


def aes128_gcm_encrypt(key16: bytes, iv12: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    if len(key16) != 16 or len(iv12) != 12:
        raise ValueError("AES-128-GCM requires 16B key and 12B IV")
    rk = aes128_expand_key(key16)
    h_int = int.from_bytes(aes128_encrypt_block(b"\x00" * 16, rk), "big")
    j0 = iv12 + b"\x00\x00\x00\x01"
    icb = iv12 + b"\x00\x00\x00\x02"
    ct = _aes128_gctr(rk, icb, plaintext)
    s_int = _ghash(h_int, aad, ct)
    e_j0 = int.from_bytes(aes128_encrypt_block(j0, rk), "big")
    tag16 = (s_int ^ e_j0).to_bytes(16, "big")
    return ct, tag16


def aes128_gcm_decrypt_and_verify(
    key16: bytes, iv12: bytes, ciphertext: bytes, tag16: bytes, aad: bytes = b""
) -> bytes:
    if len(key16) != 16 or len(iv12) != 12 or len(tag16) != 16:
        raise ValueError("AES-128-GCM requires 16B key, 12B IV, and 16B tag")
    rk = aes128_expand_key(key16)
    h_int = int.from_bytes(aes128_encrypt_block(b"\x00" * 16, rk), "big")
    j0 = iv12 + b"\x00\x00\x00\x01"
    s_int = _ghash(h_int, aad, ciphertext)
    e_j0 = int.from_bytes(aes128_encrypt_block(j0, rk), "big")
    expected_tag = (s_int ^ e_j0).to_bytes(16, "big")
    if not hmac.compare_digest(expected_tag, tag16):
        raise ValueError("AES-128-GCM GHASH authentication tag mismatch")
    icb = iv12 + b"\x00\x00\x00\x02"
    return _aes128_gctr(rk, icb, ciphertext)


def run_nist_sp800_38d_self_test() -> bool:
    # Test Case 1
    ct1, t1 = aes128_gcm_encrypt(bytes(16), bytes(12), b"", b"")
    if ct1 != b"" or t1.hex() != "58e2fccefa7e3061367f1d57a4e7455a":
        raise RuntimeError("NIST SP 800-38D Test Case 1 failed")
    # Test Case 2
    ct2, t2 = aes128_gcm_encrypt(bytes(16), bytes(12), bytes(16), b"")
    if ct2.hex() != "0388dace60b6a392f328c2b971b2fe78" or t2.hex() != "ab6e47d42cec13bdf53a67b21257bddf":
        raise RuntimeError("NIST SP 800-38D Test Case 2 failed")
    # Test Case 4 (60B plaintext + 20B AAD)
    k4 = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
    iv4 = bytes.fromhex("cafebabefacedbaddecaf888")
    pt4 = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    )
    aad4 = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    ct4, t4 = aes128_gcm_encrypt(k4, iv4, pt4, aad4)
    if (
        ct4.hex()
        != "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        or t4.hex() != "5bc94fbc3221a5db94fae95ae7121a47"
    ):
        raise RuntimeError("NIST SP 800-38D Test Case 4 failed")
    if aes128_gcm_decrypt_and_verify(k4, iv4, ct4, t4, aad4) != pt4:
        raise RuntimeError("NIST SP 800-38D Test Case 4 decrypt round-trip failed")
    return True


# ---------------------------------------------------------------------------
# 2. Pure-Python `NIST P-256` (`secp256r1`) ECDSA-SHA256 for TLS 1.2 WebPKI
# ---------------------------------------------------------------------------

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_G: tuple[int, int] = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P256Point = tuple[int, int] | None


def p256_on_curve(pt: P256Point) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def p256_add(p1: P256Point, p2: P256Point) -> P256Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    y3 = (lam * (x1 - x3) - y1) % P256_P
    return (x3, y3)


def _p256_jac_double(X1: int, Y1: int, Z1: int) -> tuple[int, int, int]:
    if Y1 == 0 or Z1 == 0:
        return (1, 1, 0)
    Z2 = (Z1 * Z1) % P256_P
    # Since A = -3 mod P, 3*X1^2 + A*Z1^4 = 3*(X1 - Z1^2)*(X1 + Z1^2)
    M = (3 * (X1 - Z2) * (X1 + Z2)) % P256_P
    Y2 = (Y1 * Y1) % P256_P
    S = (4 * X1 * Y2) % P256_P
    X3 = (M * M - 2 * S) % P256_P
    Y4 = (Y2 * Y2) % P256_P
    Y3 = (M * (S - X3) - 8 * Y4) % P256_P
    Z3 = (2 * Y1 * Z1) % P256_P
    return (X3, Y3, Z3)


def _p256_jac_add(X1: int, Y1: int, Z1: int, X2: int, Y2: int, Z2: int) -> tuple[int, int, int]:
    if Z1 == 0:
        return (X2, Y2, Z2)
    if Z2 == 0:
        return (X1, Y1, Z1)
    Z1Z1 = (Z1 * Z1) % P256_P
    Z2Z2 = (Z2 * Z2) % P256_P
    U1 = (X1 * Z2Z2) % P256_P
    U2 = (X2 * Z1Z1) % P256_P
    S1 = (Y1 * Z2 * Z2Z2) % P256_P
    S2 = (Y2 * Z1 * Z1Z1) % P256_P
    H = (U2 - U1) % P256_P
    R = (S2 - S1) % P256_P
    if H == 0:
        if R == 0:
            return _p256_jac_double(X1, Y1, Z1)
        return (1, 1, 0)
    HH = (H * H) % P256_P
    HHH = (H * HH) % P256_P
    V = (U1 * HH) % P256_P
    X3 = (R * R - HHH - 2 * V) % P256_P
    Y3 = (R * (V - X3) - S1 * HHH) % P256_P
    Z3 = (Z1 * Z2 * H) % P256_P
    return (X3, Y3, Z3)


def p256_mul(k: int, pt: P256Point = P256_G) -> P256Point:
    k = k % P256_N
    if k == 0 or pt is None:
        return None
    rx, ry, rz = 1, 1, 0
    cx, cy, cz = pt[0], pt[1], 1
    while k:
        if k & 1:
            rx, ry, rz = _p256_jac_add(rx, ry, rz, cx, cy, cz)
        cx, cy, cz = _p256_jac_double(cx, cy, cz)
        k >>= 1
    if rz == 0:
        return None
    inv_z = pow(rz, -1, P256_P)
    inv_z2 = (inv_z * inv_z) % P256_P
    return ((rx * inv_z2) % P256_P, (ry * inv_z2 * inv_z) % P256_P)


def p256_encode_uncompressed(pt: tuple[int, int]) -> bytes:
    if not p256_on_curve(pt):
        raise ValueError("P-256 point not on curve")
    return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")


def p256_decode_uncompressed(raw65: bytes) -> tuple[int, int]:
    if len(raw65) != 65 or raw65[0] != 0x04:
        raise ValueError("expected 65B uncompressed P-256 point")
    pt = (int.from_bytes(raw65[1:33], "big"), int.from_bytes(raw65[33:65], "big"))
    if not p256_on_curve(pt):
        raise ValueError("decoded P-256 point is not on secp256r1")
    return pt


def p256_keypair(seed: bytes) -> tuple[int, tuple[int, int]]:
    sk = (int.from_bytes(hashlib.sha256(b"valun/p256/" + seed).digest(), "big") % (P256_N - 1)) + 1
    pub = p256_mul(sk, P256_G)
    assert pub is not None
    return sk, pub


def p256_ecdsa_sign(sk: int, data: bytes) -> bytes:
    z = int.from_bytes(hashlib.sha256(data).digest(), "big") % P256_N
    k = (int.from_bytes(hashlib.sha256(b"rfc6979/p256/" + sk.to_bytes(32, "big") + data).digest(), "big") % (P256_N - 1)) + 1
    r_pt = p256_mul(k, P256_G)
    assert r_pt is not None
    r = r_pt[0] % P256_N
    s = (pow(k, -1, P256_N) * (z + r * sk)) % P256_N
    if s > P256_N // 2:
        s = P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p256_ecdsa_verify(pub: tuple[int, int], data: bytes, sig64: bytes) -> bool:
    if len(sig64) != 64 or not p256_on_curve(pub):
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(data).digest(), "big") % P256_N
    w = pow(s, -1, P256_N)
    u1 = (z * w) % P256_N
    u2 = (r * w) % P256_N
    pt = p256_add(p256_mul(u1, P256_G), p256_mul(u2, pub))
    return pt is not None and (pt[0] % P256_N) == r


# ---------------------------------------------------------------------------
# 2b. RFC 5246 TLS 1.2 PRF (P_SHA256) & ECDHE-P256 Session Key Derivation
# ---------------------------------------------------------------------------


def tls12_prf_sha256(secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
    """RFC 5246 Section 5 TLS 1.2 PRF using `P_SHA256` (pure-stdlib `hmac` + `hashlib.sha256`)."""
    if type(length) is not int or length < 0:
        raise ValueError("TLS 1.2 PRF length must be a non-negative integer")
    full_seed = bytes(label) + bytes(seed)
    out = bytearray()
    a = full_seed
    while len(out) < length:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out.extend(hmac.new(secret, a + full_seed, hashlib.sha256).digest())
    return bytes(out[:length])


def tls12_derive_ecdhe_keys(
    *,
    client_ecdhe_sk: int,
    server_ecdhe_pub: tuple[int, int],
    client_random: bytes,
    server_random: bytes,
) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    """Derive RFC 5246 / RFC 8422 `(master_secret48, client_write_key16, server_write_key16, client_write_iv4, server_write_iv4)`."""
    if type(client_ecdhe_sk) is not int or not (1 <= client_ecdhe_sk < P256_N):
        raise ValueError("client_ecdhe_sk out of NIST P-256 scalar range")
    if not p256_on_curve(server_ecdhe_pub):
        raise ValueError("server_ecdhe_pub is not on NIST P-256")
    if len(client_random) != 32 or len(server_random) != 32:
        raise ValueError("TLS 1.2 client_random and server_random must be 32 bytes each")
    shared = p256_mul(client_ecdhe_sk, server_ecdhe_pub)
    if shared is None or not p256_on_curve(shared):
        raise ValueError("degenerate P-256 ECDHE shared point")
    pre_master_secret = shared[0].to_bytes(32, "big")
    master_secret = tls12_prf_sha256(pre_master_secret, b"master secret", client_random + server_random, 48)
    key_block = tls12_prf_sha256(master_secret, b"key expansion", server_random + client_random, 40)
    return (
        master_secret,
        key_block[0:16],
        key_block[16:32],
        key_block[32:36],
        key_block[36:40],
    )


def _build_handshake_transcript(
    *,
    client_random: bytes,
    server_random: bytes,
    inter_cert: dict[str, Any],
    leaf_cert: dict[str, Any],
    ske_params: bytes,
    ske_sig: bytes,
    client_eph_pub_bytes: bytes,
) -> bytes:
    return (
        b"tls12-hs-transcript/1:"
        + client_random
        + server_random
        + _cert_tbs_bytes(inter_cert["tbs"])
        + bytes.fromhex(inter_cert["signature_p256_hex"])
        + _cert_tbs_bytes(leaf_cert["tbs"])
        + bytes.fromhex(leaf_cert["signature_p256_hex"])
        + ske_params
        + ske_sig
        + client_eph_pub_bytes
    )


def _build_proxy_obs_payload(
    *,
    handshake_hash: bytes,
    client_eph_pub_bytes: bytes,
    server_finished_explicit_nonce8: bytes,
    server_finished_ciphertext: bytes,
    server_finished_gcm_tag16: bytes,
    obs_ts: int,
    aad13: bytes,
    iv12: bytes,
    ciphertext: bytes,
    gcm_tag16: bytes,
    transcript_commit32: bytes,
) -> bytes:
    return (
        b"valun-tlsn-proxy-obs/2:"
        + handshake_hash
        + client_eph_pub_bytes
        + server_finished_explicit_nonce8
        + server_finished_ciphertext
        + server_finished_gcm_tag16
        + struct.pack(">Q", obs_ts)
        + aad13
        + iv12
        + ciphertext
        + gcm_tag16
        + transcript_commit32
    )


# ---------------------------------------------------------------------------
# 3. TLS 1.2 Proxy-Mode Transcript, Selective-Redaction Merkle Proof & Enclave Verifier
# ---------------------------------------------------------------------------

TLS12_CIPHER_ECDHE_ECDSA_AES128_GCM_SHA256 = 0xC02B


def _cert_tbs_bytes(cert_tbs: dict[str, Any]) -> bytes:
    return json.dumps(cert_tbs, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise ValueError("empty selective-redaction span list")
    level = [F.blake2b256(b"\x00" + leaf) for leaf in leaves]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(F.blake2b256(b"\x01" + left + right))
        level = nxt
    return level[0]


def _span_leaf_commitment(idx: int, start: int, end: int, redacted: bool, salt16: bytes, span_bytes: bytes) -> bytes:
    return F.blake2b256(
        b"valun-zktls-span/1:"
        + struct.pack(">IIIB", idx, start, end, 1 if redacted else 0)
        + salt16
        + span_bytes
    )


def build_proxy_web_proof(
    *,
    root_ca_sk: int,
    proxy_notary_sk: int,
    server_domain: str,
    tls_timestamp_sec: int,
    policy_id16: bytes,
    mode: int,
    observed_amount_nanoerg: int,
    redacted_secret_header_value: str,
    extra_redacted_json_secret: str = "iban:DE89370400440532013000",
    http_host_override: str | None = None,
    http_date_ts_override: int | None = None,
    http_date_raw_override: str | None = None,
) -> dict[str, Any]:
    """Construct a real TLS 1.2 / P-256 / AES-128-GCM Proxy-Mode selective-redaction web proof."""
    inter_sk, inter_pub = p256_keypair(b"webpki-intermediate-ca-g2")
    leaf_sk, leaf_pub = p256_keypair(b"leaf/" + server_domain.encode("ascii"))
    _server_eph_sk, eph_pub = p256_keypair(b"ecdhe/" + server_domain.encode("ascii") + struct.pack(">Q", tls_timestamp_sec))
    client_eph_sk, client_eph_pub = p256_keypair(
        b"client-ecdhe/" + server_domain.encode("ascii") + policy_id16 + struct.pack(">Q", tls_timestamp_sec)
    )

    inter_tbs = {
        "serial": "0201",
        "issuer": "ValunPinnedWebPKIRootCA-G1",
        "subject_cn": "DigiCert-Cloudflare-TLS-ECDSA-CA",
        "not_before": tls_timestamp_sec - 86400 * 365,
        "not_after": tls_timestamp_sec + 86400 * 365,
        "basic_constraints_ca": True,
        "san_dns_names": [],
        "subject_pubkey_p256_hex": p256_encode_uncompressed(inter_pub).hex(),
    }
    inter_cert = {
        "tbs": inter_tbs,
        "signature_p256_hex": p256_ecdsa_sign(root_ca_sk, _cert_tbs_bytes(inter_tbs)).hex(),
    }

    norm_domain = F.normalize_fqdn(server_domain)
    leaf_tbs = {
        "serial": "0499a1",
        "issuer": inter_tbs["subject_cn"],
        "subject_cn": norm_domain,
        "not_before": tls_timestamp_sec - 86400 * 30,
        "not_after": tls_timestamp_sec + 86400 * 60,
        "basic_constraints_ca": False,
        "san_dns_names": [norm_domain],
        "subject_pubkey_p256_hex": p256_encode_uncompressed(leaf_pub).hex(),
    }
    leaf_cert = {
        "tbs": leaf_tbs,
        "signature_p256_hex": p256_ecdsa_sign(inter_sk, _cert_tbs_bytes(leaf_tbs)).hex(),
    }

    # RFC 5246 / RFC 8422 TLS 1.2 ECDHE_ECDSA ServerKeyExchange + ClientKeyExchange + PRF Key Expansion
    client_random = struct.pack(">I", tls_timestamp_sec) + F.sha256(b"client-rand/" + policy_id16)[:28]
    server_random = struct.pack(">I", tls_timestamp_sec) + F.sha256(b"server-rand/" + policy_id16)[:28]
    eph_pub_bytes = p256_encode_uncompressed(eph_pub)
    client_eph_pub_bytes = p256_encode_uncompressed(client_eph_pub)
    # ECParameters (named_curve=0x03, secp256r1=0x0017) || opaque point<1..2^8-1> (len=0x41=65)
    ske_params = b"\x03\x00\x17\x41" + eph_pub_bytes
    ske_sig = p256_ecdsa_sign(leaf_sk, client_random + server_random + ske_params)

    master_secret, _client_write_key, server_write_key, _client_write_iv, server_write_iv = (
        tls12_derive_ecdhe_keys(
            client_ecdhe_sk=client_eph_sk,
            server_ecdhe_pub=eph_pub,
            client_random=client_random,
            server_random=server_random,
        )
    )
    handshake_transcript = _build_handshake_transcript(
        client_random=client_random,
        server_random=server_random,
        inter_cert=inter_cert,
        leaf_cert=leaf_cert,
        ske_params=ske_params,
        ske_sig=ske_sig,
        client_eph_pub_bytes=client_eph_pub_bytes,
    )
    handshake_hash = F.sha256(handshake_transcript)

    # RFC 5246 Section 7.4.9 encrypted Server Finished (`seq_num=0`, content_type=22=Handshake, version=0x0303)
    server_finished_plain = b"\x14\x00\x00\x0c" + tls12_prf_sha256(
        master_secret, b"server finished", handshake_hash, 12
    )
    finished_explicit_nonce8 = struct.pack(">Q", 0)
    finished_iv12 = server_write_iv + finished_explicit_nonce8
    finished_aad13 = struct.pack(">QBHH", 0, 22, 0x0303, len(server_finished_plain))
    finished_ct16, finished_tag16 = aes128_gcm_encrypt(
        server_write_key, finished_iv12, server_finished_plain, finished_aad13
    )

    # Construct HTTP/1.1 200 OK response carrying sensitive headers & secret JSON fields to redact
    http_host = http_host_override if http_host_override is not None else norm_domain
    date_hdr = (
        http_date_raw_override
        if http_date_raw_override is not None
        else formatdate(
            timeval=float(http_date_ts_override if http_date_ts_override is not None else tls_timestamp_sec),
            usegmt=True,
        )
    )
    metric_key = "cumulative_spend_nanoerg" if mode == F.ZKTLS_MODE_SAAS_SPEND_CAP else "wire_settled_nanoerg"
    status_str = "CAP_EXCEEDED" if mode == F.ZKTLS_MODE_SAAS_SPEND_CAP else ("UNPAID" if observed_amount_nanoerg == 0 else "PARTIAL_OR_PAID")

    prefix_p1 = (
        f"HTTP/1.1 200 OK\r\n"
        f"Host: {http_host}\r\n"
        f"Date: {date_hdr}\r\n"
        f"Content-Type: application/json\r\n"
        f"X-Upstream-Secret: "
    ).encode("ascii")
    redacted_s1 = redacted_secret_header_value.encode("ascii")
    mid_p2 = (
        f"\r\nConnection: close\r\n\r\n"
        f'{{"policy_id":"{policy_id16.hex()}","{metric_key}":{observed_amount_nanoerg},"status":"{status_str}","private_ref":"'
    ).encode("ascii")
    redacted_s2 = extra_redacted_json_secret.encode("ascii")
    suffix_p3 = b'"}'

    full_plaintext = prefix_p1 + redacted_s1 + mid_p2 + redacted_s2 + suffix_p3

    # Encrypt under real ECDHE-derived TLS 1.2 AES-128-GCM key & implicit IV (`seq_num=1`, content_type=23)
    record_seq = 1
    session_key16 = server_write_key
    implicit_salt4 = server_write_iv
    explicit_nonce8 = struct.pack(">Q", record_seq)
    iv12 = implicit_salt4 + explicit_nonce8
    aad13 = struct.pack(">QBHH", record_seq, 23, 0x0303, len(full_plaintext))
    ciphertext, gcm_tag16 = aes128_gcm_encrypt(session_key16, iv12, full_plaintext, aad13)

    # Partition plaintext into contiguous disclosed & selectively-redacted spans (secrets stripped!)
    raw_chunks = [
        (False, prefix_p1),
        (True, redacted_s1),
        (False, mid_p2),
        (True, redacted_s2),
        (False, suffix_p3),
    ]
    spans: list[dict[str, Any]] = []
    leaves: list[bytes] = []
    cursor = 0
    for idx, (is_redacted, chunk_bytes) in enumerate(raw_chunks):
        end = cursor + len(chunk_bytes)
        salt16 = F.sha256(f"span-salt/{idx}/".encode("ascii") + server_random)[:16]
        commit32 = _span_leaf_commitment(idx, cursor, end, is_redacted, salt16, chunk_bytes)
        leaves.append(commit32)
        if is_redacted:
            # Redacted secret plaintext & salt are NEVER placed in the proof!
            spans.append(
                {
                    "index": idx,
                    "start": cursor,
                    "end": end,
                    "redacted": True,
                    "commitment_hex": commit32.hex(),
                }
            )
        else:
            spans.append(
                {
                    "index": idx,
                    "start": cursor,
                    "end": end,
                    "redacted": False,
                    "salt_hex": salt16.hex(),
                    "plaintext_ascii": chunk_bytes.decode("ascii"),
                    "commitment_hex": commit32.hex(),
                }
            )
        cursor = end

    transcript_commit32 = _merkle_root(leaves)

    # TLSNotary Proxy-Mode live wire observation signature (commits handshake + C_eph + Server Finished + record)
    proxy_obs_payload = _build_proxy_obs_payload(
        handshake_hash=handshake_hash,
        client_eph_pub_bytes=client_eph_pub_bytes,
        server_finished_explicit_nonce8=finished_explicit_nonce8,
        server_finished_ciphertext=finished_ct16,
        server_finished_gcm_tag16=finished_tag16,
        obs_ts=tls_timestamp_sec,
        aad13=aad13,
        iv12=iv12,
        ciphertext=ciphertext,
        gcm_tag16=gcm_tag16,
        transcript_commit32=transcript_commit32,
    )
    proxy_sig64 = p256_ecdsa_sign(proxy_notary_sk, proxy_obs_payload)

    return {
        "protocol": "TLSNotary-Proxy-TLS1.2-P256-AES128GCM/2",
        "cipher_suite": TLS12_CIPHER_ECDHE_ECDSA_AES128_GCM_SHA256,
        "server_sni": norm_domain,
        "proxy_observed_ts": tls_timestamp_sec,
        "cert_chain": [inter_cert, leaf_cert],
        "handshake": {
            "client_random_hex": client_random.hex(),
            "server_random_hex": server_random.hex(),
            "server_ecdhe_pubkey_p256_hex": eph_pub_bytes.hex(),
            "server_key_exchange_sig_p256_hex": ske_sig.hex(),
            "client_ecdhe_pubkey_p256_hex": client_eph_pub_bytes.hex(),
            "client_ecdhe_sk_p256_hex": client_eph_sk.to_bytes(32, "big").hex(),
            "server_finished_explicit_nonce8_hex": finished_explicit_nonce8.hex(),
            "server_finished_ciphertext_hex": finished_ct16.hex(),
            "server_finished_gcm_tag16_hex": finished_tag16.hex(),
        },
        "gcm_record": {
            "record_seq": record_seq,
            "aad_hex": aad13.hex(),
            "iv12_hex": iv12.hex(),
            "post_close_aes128_key_hex": session_key16.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "gcm_tag16_hex": gcm_tag16.hex(),
        },
        "selective_spans": spans,
        "transcript_commit32_hex": transcript_commit32.hex(),
        "proxy_notary_sig_p256_hex": proxy_sig64.hex(),
    }


@dataclass(frozen=True)
class ZkTlsBreachAttestation:
    vault_nft32: bytes
    warrant_id32: bytes
    subject106: bytes
    observed_domain_pin32: bytes
    transcript_commit32: bytes
    tls_timestamp_sec: int
    observed_amount: int
    breach_delta: int
    frost_signer_pair: tuple[int, int]
    frost_sig65: bytes

    def to_pred_extension_bytes(self) -> bytes:
        raw = (
            self.observed_domain_pin32
            + self.transcript_commit32
            + struct.pack(">QQ", self.tls_timestamp_sec, self.observed_amount)
            + self.frost_sig65
        )
        if len(raw) != 145:
            raise ValueError(f"expected 145B pred_zktls extension, got {len(raw)}")
        return raw


class AttestedZkTlsQuorumVerifier:
    """Simulates `{GCP_INTEL_TDX, GCP_AMD_SEV_SNP, AWS_NITRO}` attested-RAM zkTLS verifier + 2-of-3 FROST."""

    def __init__(
        self,
        *,
        root_ca_pub_p256: tuple[int, int],
        proxy_notary_pub_p256: tuple[int, int],
        frost_quorum: F.FrostQuorum,
    ) -> None:
        self.root_ca_pub_p256 = root_ca_pub_p256
        self.proxy_notary_pub_p256 = proxy_notary_pub_p256
        self.frost_quorum = frost_quorum

    def _verify_single_enclave_in_ram(
        self,
        enclave_id: int,
        proof: dict[str, Any],
        *,
        expected_domain: str,
        policy_id16: bytes,
        min_tls_ts: int,
        max_tls_ts: int,
        target_amount: int,
        mode: int,
    ) -> tuple[bytes, bytes, int, int, int]:
        if enclave_id not in F.FROST_DOMAINS:
            raise ValueError(f"unknown enclave domain: {enclave_id}")
        if proof.get("cipher_suite") != TLS12_CIPHER_ECDHE_ECDSA_AES128_GCM_SHA256:
            raise ValueError("unsupported TLS 1.2 cipher suite")

        obs_ts = int(proof["proxy_observed_ts"])
        if not (min_tls_ts <= obs_ts <= max_tls_ts):
            raise ValueError(f"stale or out-of-window TLS timestamp {obs_ts} not in [{min_tls_ts}, {max_tls_ts}]")

        # 1. Verify P-256 Certificate Chain: Pinned Root CA -> Intermediate CA -> Server Leaf
        chain = proof.get("cert_chain") or []
        if len(chain) != 2:
            raise ValueError("expected 2-certificate [intermediate, leaf] chain")
        inter_cert, leaf_cert = chain[0], chain[1]
        inter_tbs = inter_cert["tbs"]
        leaf_tbs = leaf_cert["tbs"]

        if inter_tbs.get("issuer") != "ValunPinnedWebPKIRootCA-G1":
            raise ValueError("untrusted root CA issuer")
        if not inter_tbs.get("basic_constraints_ca"):
            raise ValueError("intermediate certificate missing basicConstraints.ca=True")
        if not (int(inter_tbs["not_before"]) <= obs_ts <= int(inter_tbs["not_after"])):
            raise ValueError("intermediate CA certificate expired or not yet valid")
        if not p256_ecdsa_verify(
            self.root_ca_pub_p256,
            _cert_tbs_bytes(inter_tbs),
            bytes.fromhex(inter_cert["signature_p256_hex"]),
        ):
            raise ValueError("forged intermediate CA P-256 signature")

        inter_pub = p256_decode_uncompressed(bytes.fromhex(inter_tbs["subject_pubkey_p256_hex"]))
        if leaf_tbs.get("issuer") != inter_tbs.get("subject_cn"):
            raise ValueError("leaf certificate issuer subject mismatch")
        if leaf_tbs.get("basic_constraints_ca") is not False:
            raise ValueError("server leaf certificate cannot be a CA certificate")
        if not (int(leaf_tbs["not_before"]) <= obs_ts <= int(leaf_tbs["not_after"])):
            raise ValueError("server leaf TLS certificate expired or not yet valid")
        if not p256_ecdsa_verify(
            inter_pub,
            _cert_tbs_bytes(leaf_tbs),
            bytes.fromhex(leaf_cert["signature_p256_hex"]),
        ):
            raise ValueError("forged leaf certificate P-256 signature")

        # 2. Strict Domain Pinning (exact SAN DNS match; rejects suffix/prefix spoofing)
        pinned_fqdn = F.normalize_fqdn(expected_domain)
        san_names = [F.normalize_fqdn(d) for d in (leaf_tbs.get("san_dns_names") or [])]
        if pinned_fqdn not in san_names or F.normalize_fqdn(proof.get("server_sni", "")) != pinned_fqdn:
            raise ValueError(f"TLS SAN domain mismatch: cert={san_names} expected={pinned_fqdn}")

        # 3. Verify TLS 1.2 ECDHE_ECDSA ServerKeyExchange + ClientKeyExchange + RFC 5246 Key Derivation
        hs = proof["handshake"]
        client_random = bytes.fromhex(hs["client_random_hex"])
        server_random = bytes.fromhex(hs["server_random_hex"])
        if len(client_random) != 32 or len(server_random) != 32:
            raise ValueError("TLS 1.2 client_random and server_random must be 32 bytes each")
        eph_pub_bytes = bytes.fromhex(hs["server_ecdhe_pubkey_p256_hex"])
        server_eph_pub = p256_decode_uncompressed(eph_pub_bytes)
        ske_sig = bytes.fromhex(hs["server_key_exchange_sig_p256_hex"])
        ske_params = b"\x03\x00\x17\x41" + eph_pub_bytes
        leaf_pub = p256_decode_uncompressed(bytes.fromhex(leaf_tbs["subject_pubkey_p256_hex"]))
        if not p256_ecdsa_verify(leaf_pub, client_random + server_random + ske_params, ske_sig):
            raise ValueError("forged TLS 1.2 ServerKeyExchange P-256 signature")

        client_eph_pub_bytes = bytes.fromhex(hs["client_ecdhe_pubkey_p256_hex"])
        client_eph_pub = p256_decode_uncompressed(client_eph_pub_bytes)
        client_eph_sk_bytes = bytes.fromhex(hs["client_ecdhe_sk_p256_hex"])
        if len(client_eph_sk_bytes) != 32:
            raise ValueError("client_ecdhe_sk_p256_hex must be 32 bytes")
        client_eph_sk = int.from_bytes(client_eph_sk_bytes, "big")
        if not (1 <= client_eph_sk < P256_N) or p256_mul(client_eph_sk, P256_G) != client_eph_pub:
            raise ValueError("post-close client_ecdhe_sk does not match committed client_ecdhe_pubkey_p256")

        finished_explicit_nonce8 = bytes.fromhex(hs["server_finished_explicit_nonce8_hex"])
        finished_ct16 = bytes.fromhex(hs["server_finished_ciphertext_hex"])
        finished_tag16 = bytes.fromhex(hs["server_finished_gcm_tag16_hex"])
        if len(finished_explicit_nonce8) != 8 or len(finished_ct16) != 16 or len(finished_tag16) != 16:
            raise ValueError("invalid TLS 1.2 Server Finished record slice lengths")

        # 4. Verify Proxy-Mode live observation receipt, ECDHE-bound AES key/IV, Server Finished & record decrypt
        rec = proof["gcm_record"]
        aad13 = bytes.fromhex(rec["aad_hex"])
        iv12 = bytes.fromhex(rec["iv12_hex"])
        key16 = bytes.fromhex(rec["post_close_aes128_key_hex"])
        ciphertext = bytes.fromhex(rec["ciphertext_hex"])
        gcm_tag16 = bytes.fromhex(rec["gcm_tag16_hex"])
        claimed_commit32 = bytes.fromhex(proof["transcript_commit32_hex"])

        handshake_transcript = _build_handshake_transcript(
            client_random=client_random,
            server_random=server_random,
            inter_cert=inter_cert,
            leaf_cert=leaf_cert,
            ske_params=ske_params,
            ske_sig=ske_sig,
            client_eph_pub_bytes=client_eph_pub_bytes,
        )
        handshake_hash = F.sha256(handshake_transcript)
        proxy_obs_payload = _build_proxy_obs_payload(
            handshake_hash=handshake_hash,
            client_eph_pub_bytes=client_eph_pub_bytes,
            server_finished_explicit_nonce8=finished_explicit_nonce8,
            server_finished_ciphertext=finished_ct16,
            server_finished_gcm_tag16=finished_tag16,
            obs_ts=obs_ts,
            aad13=aad13,
            iv12=iv12,
            ciphertext=ciphertext,
            gcm_tag16=gcm_tag16,
            transcript_commit32=claimed_commit32,
        )
        if not p256_ecdsa_verify(
            self.proxy_notary_pub_p256,
            proxy_obs_payload,
            bytes.fromhex(proof["proxy_notary_sig_p256_hex"]),
        ):
            raise ValueError("invalid Proxy-Mode notary transcript observation signature")

        # Cryptographically bind post-close AES-128 key AND server_write_IV to ECDHE(c_eph_sk, S_eph)
        master_secret, _c_key, server_write_key, _c_iv, server_write_iv = tls12_derive_ecdhe_keys(
            client_ecdhe_sk=client_eph_sk,
            server_ecdhe_pub=server_eph_pub,
            client_random=client_random,
            server_random=server_random,
        )
        if len(key16) != 16 or not hmac.compare_digest(key16, server_write_key):
            raise ValueError("post_close_aes128_key mismatch with TLS 1.2 ECDHE server_write_key")
        if len(iv12) != 12 or not hmac.compare_digest(iv12[:4], server_write_iv):
            raise ValueError("AES-128-GCM IV implicit salt mismatch with TLS 1.2 ECDHE server_write_iv")

        # Verify encrypted TLS 1.2 Server Finished handshake message (`0x14 0x00 0x00 0x0c || verify_data[12]`)
        finished_iv12 = server_write_iv + finished_explicit_nonce8
        finished_aad13 = struct.pack(">QBHH", 0, 22, 0x0303, 16)
        finished_plain = aes128_gcm_decrypt_and_verify(
            server_write_key, finished_iv12, finished_ct16, finished_tag16, finished_aad13
        )
        expected_finished = b"\x14\x00\x00\x0c" + tls12_prf_sha256(
            master_secret, b"server finished", handshake_hash, 12
        )
        if not hmac.compare_digest(finished_plain, expected_finished):
            raise ValueError("TLS 1.2 Server Finished verify_data mismatch")

        expected_aad = struct.pack(">QBHH", int(rec["record_seq"]), 23, 0x0303, len(ciphertext))
        if aad13 != expected_aad:
            raise ValueError("TLS 1.2 ApplicationData AAD framing mismatch")

        decrypted = aes128_gcm_decrypt_and_verify(server_write_key, iv12, ciphertext, gcm_tag16, aad13)

        # 5. Verify Selective-Redaction Span Partition, Disclosed Bytes & Merkle Commitment Root
        spans = proof.get("selective_spans") or []
        if not spans:
            raise ValueError("missing selective-disclosure spans")
        cursor = 0
        leaves: list[bytes] = []
        masked = bytearray()
        is_disclosed_byte = [False] * len(decrypted)

        for idx, sp in enumerate(spans):
            start = int(sp["start"])
            end = int(sp["end"])
            if int(sp["index"]) != idx or start != cursor or end <= start or end > len(decrypted):
                raise ValueError("gapped, overlapping, or out-of-order selective-redaction spans")
            commit_bytes = bytes.fromhex(sp["commitment_hex"])
            if len(commit_bytes) != 32:
                raise ValueError("invalid 32B span commitment")
            if sp.get("redacted"):
                if "plaintext_ascii" in sp or "salt_hex" in sp:
                    raise ValueError("redacted span leaked secret plaintext/salt in public proof")
                masked.extend(b"\x00" * (end - start))
            else:
                disclosed_raw = sp["plaintext_ascii"].encode("ascii")
                if disclosed_raw != decrypted[start:end]:
                    raise ValueError("tampered disclosed span plaintext disagrees with AES-128-GCM decryption")
                salt16 = bytes.fromhex(sp["salt_hex"])
                recomputed = _span_leaf_commitment(idx, start, end, False, salt16, disclosed_raw)
                if recomputed != commit_bytes:
                    raise ValueError("disclosed span commitment hash mismatch")
                masked.extend(disclosed_raw)
                for pos in range(start, end):
                    is_disclosed_byte[pos] = True
            leaves.append(commit_bytes)
            cursor = end

        if cursor != len(decrypted):
            raise ValueError("selective-redaction spans do not cover full TLS record length")
        if _merkle_root(leaves) != claimed_commit32:
            raise ValueError("tampered redacted/disclosed span: Merkle transcriptCommit32 mismatch")

        # 6. Anti-Splicing HTTP Header + JSON Token-Boundary Verification on Disclosed Bytes
        view = bytes(masked)
        if not view.startswith(b"HTTP/1.1 200 OK\r\n"):
            raise ValueError("HTTP status line not anchored at byte 0")
        hdr_sep = view.find(b"\r\n\r\n")
        if hdr_sep < 0:
            raise ValueError("HTTP header/body delimiter redacted or missing")

        expected_host_line = f"\r\nHost: {pinned_fqdn}\r\n".encode("ascii")
        if expected_host_line not in view[: hdr_sep + 2]:
            raise ValueError("HTTP Host header does not match pinned TLS SNI/SAN domain")

        # Verify HTTP Date header agrees with Proxy observation timestamp within <= 300s
        date_idx = view.find(b"\r\nDate: ", 0, hdr_sep)
        if date_idx < 0:
            raise ValueError("HTTP Date header missing or redacted")
        date_end = view.find(b"\r\n", date_idx + 8, hdr_sep + 2)
        if date_end < 0 or not all(is_disclosed_byte[p] for p in range(date_idx + 2, date_end + 2)):
            raise ValueError("HTTP Date header partially redacted")
        parsed_dt = parsedate_to_datetime(view[date_idx + 8 : date_end].decode("ascii"))
        if parsed_dt.tzinfo is None:
            raise ValueError("HTTP Date header missing explicit timezone (GMT/UTC required)")
        http_dt = int(parsed_dt.timestamp())
        if abs(http_dt - obs_ts) > 300:
            raise ValueError(f"HTTP Date clock skew {abs(http_dt - obs_ts)}s exceeds 300s bound")

        body_start = hdr_sep + 4
        metric_key = "cumulative_spend_nanoerg" if mode == F.ZKTLS_MODE_SAAS_SPEND_CAP else "wire_settled_nanoerg"
        required_prefix = f'{{"policy_id":"{policy_id16.hex()}","{metric_key}":'.encode("ascii")
        if not view[body_start:].startswith(required_prefix):
            raise ValueError("JSON policy_id or metric key prefix missing or spliced")
        num_start = body_start + len(required_prefix)
        comma_pos = view.find(b",", num_start)
        if comma_pos <= num_start:
            raise ValueError("numeric metric lacks unredacted trailing comma delimiter (anti-splicing rejection)")
        if not all(is_disclosed_byte[p] for p in range(body_start, comma_pos + 1)):
            raise ValueError("mid-token redaction splice detected inside JSON policy/amount token")
        num_bytes = view[num_start:comma_pos]
        if not num_bytes.isdigit():
            raise ValueError("non-canonical integer token in disclosed JSON metric")
        observed_amt = int(num_bytes.decode("ascii"))

        # 7. Deterministic Breach Law Check inside Enclave RAM
        if mode == F.ZKTLS_MODE_SAAS_SPEND_CAP:
            if observed_amt <= target_amount:
                raise ValueError(f"no SaaS spend-cap breach: observed={observed_amt} <= cap={target_amount}")
            delta = observed_amt - target_amount
        elif mode == F.ZKTLS_MODE_BANK_WIRE:
            if observed_amt >= target_amount:
                raise ValueError(f"no bank-wire shortfall breach: settled={observed_amt} >= required={target_amount}")
            delta = target_amount - observed_amt
        else:
            raise ValueError(f"invalid zkTLS breach mode: {mode}")

        domain_pin32 = F.compute_domain_pin(pinned_fqdn)
        return domain_pin32, claimed_commit32, obs_ts, observed_amt, delta

    def verify_and_cosign_breach(
        self,
        proof: dict[str, Any],
        *,
        vault_nft32: bytes,
        claimant_pk33: bytes,
        expected_domain: str,
        policy_id16: bytes,
        min_tls_ts: int,
        max_tls_ts: int,
        target_amount: int,
        mode: int,
        signer_pair: tuple[int, int] = (1, 2),
    ) -> ZkTlsBreachAttestation:
        """Run full verification independently in BOTH participating hardware enclaves, then co-sign 2-of-3 FROST."""
        F.lagrange_at_zero(signer_pair)
        verdicts = [
            self._verify_single_enclave_in_ram(
                enclave_id,
                proof,
                expected_domain=expected_domain,
                policy_id16=policy_id16,
                min_tls_ts=min_tls_ts,
                max_tls_ts=max_tls_ts,
                target_amount=target_amount,
                mode=mode,
            )
            for enclave_id in signer_pair
        ]
        if verdicts[0] != verdicts[1]:
            raise RuntimeError("heterogeneous enclave verdict disagreement")
        domain_pin32, commit32, obs_ts, observed_amt, delta = verdicts[0]

        subject106 = F.pack_zktls_subject(
            zktls_quorum_pk33=self.frost_quorum.group_pk,
            domain_pin32=domain_pin32,
            policy_id16=policy_id16,
            min_tls_ts=min_tls_ts,
            max_tls_ts=max_tls_ts,
            target_amount=target_amount,
            mode=mode,
        )
        warrant_id32 = F.compute_warrant_id(vault_nft32, claimant_pk33, subject106)
        _hdr80, msg = F.zktls_breach_signing_message(
            vault_nft32=vault_nft32,
            warrant_id32=warrant_id32,
            subject106=subject106,
            obs_domain32=domain_pin32,
            transcript_commit32=commit32,
            tls_ts=obs_ts,
            observed_amount=observed_amt,
        )
        frost_sig65 = self.frost_quorum.sign_threshold(msg, pair=signer_pair, session_tag=commit32)
        return ZkTlsBreachAttestation(
            vault_nft32=vault_nft32,
            warrant_id32=warrant_id32,
            subject106=subject106,
            observed_domain_pin32=domain_pin32,
            transcript_commit32=commit32,
            tls_timestamp_sec=obs_ts,
            observed_amount=observed_amt,
            breach_delta=delta,
            frost_signer_pair=signer_pair,
            frost_sig65=frost_sig65,
        )


def run_benchmark_and_self_audit(*, out_path: Path | None = None) -> dict[str, Any]:
    kat_ok = run_nist_sp800_38d_self_test()

    vault_nft = bytes.fromhex("31" * 32)
    _claimant_sk, claimant_pk = F.frontier_keypair_from_seed(b"zktls-claimant")
    root_ca_sk, root_ca_pub = p256_keypair(b"valun-pinned-webpki-root-ca-g1")
    rogue_ca_sk, _rogue_ca_pub = p256_keypair(b"rogue-untrusted-ca")
    proxy_sk, proxy_pub = p256_keypair(b"valun-tlsnotary-proxy-enclave")
    quorum = F.FrostQuorum.run_dkg(b"valun-zktls-quorum-dkg", vault_nft)

    verifier = AttestedZkTlsQuorumVerifier(
        root_ca_pub_p256=root_ca_pub,
        proxy_notary_pub_p256=proxy_pub,
        frost_quorum=quorum,
    )

    base_ts = 1_797_400_000
    min_ts = base_ts - 600
    max_ts = base_ts + 3_600

    # ------------------------------------------------------------------
    # 1. Positive Web2 SaaS Spend-Cap & B2B Bank-Wire Breach Scenarios
    # ------------------------------------------------------------------
    scenarios = [
        {
            "name": "stripe_ai_agent_spend_cap_breach",
            "domain": "api.stripe.com",
            "policy_id16": F.blake2b256(b"policy/stripe-agent-01")[:16],
            "mode": F.ZKTLS_MODE_SAAS_SPEND_CAP,
            "target": 10 * E,
            "observed": 165 * (10**8),  # 16.5 ERG > 10 ERG cap (6.5 ERG breach)
            "secret": "Bearer redacted_stripe_fixture_token",
            "pair": (1, 2),
        },
        {
            "name": "openai_usage_tier_cap_breach",
            "domain": "api.openai.com",
            "policy_id16": F.blake2b256(b"policy/openai-agent-02")[:16],
            "mode": F.ZKTLS_MODE_SAAS_SPEND_CAP,
            "target": 15 * E,
            "observed": 24 * E,  # 24 ERG > 15 ERG cap (9 ERG breach)
            "secret": "Bearer sk-proj-99SuperSecretOpenAiTokenHidden00",
            "pair": (1, 3),
        },
        {
            "name": "aws_cost_explorer_gpu_cap_breach",
            "domain": "ce.us-east-1.amazonaws.com",
            "policy_id16": F.blake2b256(b"policy/aws-gpu-03")[:16],
            "mode": F.ZKTLS_MODE_SAAS_SPEND_CAP,
            "target": 25 * E,
            "observed": 42 * E,  # 42 ERG > 25 ERG cap (17 ERG breach)
            "secret": "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/secret",
            "pair": (2, 3),
        },
        {
            "name": "mercury_b2b_bank_wire_non_delivery",
            "domain": "api.mercury.com",
            "policy_id16": F.blake2b256(b"wire/b2b-invoice-8841")[:16],
            "mode": F.ZKTLS_MODE_BANK_WIRE,
            "target": 20 * E,
            "observed": 0,  # 0 ERG settled < 20 ERG required wire (20 ERG shortfall)
            "secret": "Bearer secret_mercury_live_tok_001122334455",
            "pair": (1, 2),
        },
    ]

    positive_rows: list[dict[str, Any]] = []
    stripe_proof_template: dict[str, Any] | None = None
    stripe_cfg = scenarios[0]

    for sc in scenarios:
        proof = build_proxy_web_proof(
            root_ca_sk=root_ca_sk,
            proxy_notary_sk=proxy_sk,
            server_domain=sc["domain"],
            tls_timestamp_sec=base_ts,
            policy_id16=sc["policy_id16"],
            mode=sc["mode"],
            observed_amount_nanoerg=sc["observed"],
            redacted_secret_header_value=sc["secret"],
        )
        if sc["name"] == "stripe_ai_agent_spend_cap_breach":
            stripe_proof_template = proof

        proof_json = json.dumps(proof)
        redacted_hidden = (sc["secret"] not in proof_json) and ("DE89370400440532013000" not in proof_json)

        att = verifier.verify_and_cosign_breach(
            proof,
            vault_nft32=vault_nft,
            claimant_pk33=claimant_pk,
            expected_domain=sc["domain"],
            policy_id16=sc["policy_id16"],
            min_tls_ts=min_ts,
            max_tls_ts=max_ts,
            target_amount=sc["target"],
            mode=sc["mode"],
            signer_pair=sc["pair"],
        )
        _h80, msg = F.zktls_breach_signing_message(
            vault_nft32=vault_nft,
            warrant_id32=att.warrant_id32,
            subject106=att.subject106,
            obs_domain32=att.observed_domain_pin32,
            transcript_commit32=att.transcript_commit32,
            tls_ts=att.tls_timestamp_sec,
            observed_amount=att.observed_amount,
        )
        sig_valid = F.schnorr_verify_ergo(att.frost_sig65, msg, quorum.group_pk)
        assert sig_valid and redacted_hidden and len(att.to_pred_extension_bytes()) == 145
        positive_rows.append(
            {
                "case": sc["name"],
                "domain": sc["domain"],
                "mode": sc["mode"],
                "frost_pair": [F.FROST_DOMAINS[i] for i in sc["pair"]],
                "target_nanoerg": sc["target"],
                "observed_nanoerg": sc["observed"],
                "breach_delta_nanoerg": att.breach_delta,
                "transcript_commit32_hex": att.transcript_commit32.hex(),
                "extension_bytes": len(att.to_pred_extension_bytes()),
                "redacted_secrets_hidden": redacted_hidden,
                "frost_2of3_verified": sig_valid,
            }
        )

    assert stripe_proof_template is not None

    # ------------------------------------------------------------------
    # 2. Latency Benchmark (`N = 25` Full Verify + 2-of-3 FROST Co-Sign Runs)
    # ------------------------------------------------------------------
    samples_ms: list[float] = []
    for _ in range(25):
        t0 = time.perf_counter()
        _ = verifier.verify_and_cosign_breach(
            stripe_proof_template,
            vault_nft32=vault_nft,
            claimant_pk33=claimant_pk,
            expected_domain=stripe_cfg["domain"],
            policy_id16=stripe_cfg["policy_id16"],
            min_tls_ts=min_ts,
            max_tls_ts=max_ts,
            target_amount=stripe_cfg["target"],
            mode=stripe_cfg["mode"],
            signer_pair=(1, 2),
        )
        samples_ms.append((time.perf_counter() - t0) * 1000.0)

    samples_sorted = sorted(samples_ms)
    p95_idx = min(len(samples_sorted) - 1, int(round(0.95 * (len(samples_sorted) - 1))))
    latency_summary = {
        "iterations": len(samples_ms),
        "min_ms": round(samples_sorted[0], 3),
        "mean_ms": round(statistics.mean(samples_ms), 3),
        "median_ms": round(statistics.median(samples_ms), 3),
        "p95_ms": round(samples_sorted[p95_idx], 3),
        "max_ms": round(samples_sorted[-1], 3),
    }

    # ------------------------------------------------------------------
    # 3. Hostile Adversarial Rejections (`18` Cases >= `12` Required)
    # ------------------------------------------------------------------
    hostile_cases: list[dict[str, Any]] = []

    def expect_reject(
        label: str,
        category: str,
        mutated_proof: dict[str, Any],
        *,
        domain_override: str | None = None,
        target_override: int | None = None,
        mode_override: int | None = None,
    ) -> None:
        try:
            verifier.verify_and_cosign_breach(
                mutated_proof,
                vault_nft32=vault_nft,
                claimant_pk33=claimant_pk,
                expected_domain=domain_override or stripe_cfg["domain"],
                policy_id16=stripe_cfg["policy_id16"],
                min_tls_ts=min_ts,
                max_tls_ts=max_ts,
                target_amount=stripe_cfg["target"] if target_override is None else target_override,
                mode=stripe_cfg["mode"] if mode_override is None else mode_override,
                signer_pair=(1, 2),
            )
        except Exception as exc:
            hostile_cases.append(
                {
                    "case": label,
                    "category": category,
                    "rejected": True,
                    "reason": str(exc)[:160],
                }
            )
            return
        raise AssertionError(f"hostile zkTLS case {label} unexpectedly succeeded!")

    # Category A: Forged / Invalid TLS 1.2 Certificates & Handshake (`forged_cert`)
    p_forged_leaf = deepcopy(stripe_proof_template)
    p_forged_leaf["cert_chain"][1]["signature_p256_hex"] = p256_ecdsa_sign(rogue_ca_sk, b"forged-leaf").hex()
    expect_reject("zktls.reject.forged_leaf_cert_signature", "forged_cert", p_forged_leaf)

    p_forged_inter = build_proxy_web_proof(
        root_ca_sk=rogue_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=base_ts,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=stripe_cfg["observed"],
        redacted_secret_header_value="Bearer rk_live_rogue",
    )
    expect_reject("zktls.reject.forged_intermediate_ca_signature", "forged_cert", p_forged_inter)

    p_non_ca = deepcopy(stripe_proof_template)
    p_non_ca["cert_chain"][0]["tbs"]["basic_constraints_ca"] = False
    expect_reject("zktls.reject.non_ca_intermediate_masquerade", "forged_cert", p_non_ca)

    p_expired_cert = deepcopy(stripe_proof_template)
    p_expired_cert["cert_chain"][1]["tbs"]["not_after"] = base_ts - 1
    expect_reject("zktls.reject.expired_leaf_certificate", "forged_cert", p_expired_cert)

    p_forged_ske = deepcopy(stripe_proof_template)
    p_forged_ske["handshake"]["server_key_exchange_sig_p256_hex"] = p256_ecdsa_sign(rogue_ca_sk, b"mitm-ecdhe").hex()
    expect_reject("zktls.reject.forged_tls12_server_key_exchange", "forged_cert", p_forged_ske)

    # Category B: Wrong / Spoofed Server Domains (`wrong_domain`)
    p_wrong_dom = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.evil-billing.io",
        tls_timestamp_sec=base_ts,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=stripe_cfg["observed"],
        redacted_secret_header_value="Bearer rk_live_wrong_dom",
    )
    expect_reject("zktls.reject.wrong_server_domain_san", "wrong_domain", p_wrong_dom)

    p_suffix_spoof = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com.attacker.io",
        tls_timestamp_sec=base_ts,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=stripe_cfg["observed"],
        redacted_secret_header_value="Bearer rk_live_suffix",
    )
    expect_reject("zktls.reject.subdomain_suffix_spoof", "wrong_domain", p_suffix_spoof)

    p_host_mismatch = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=base_ts,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=stripe_cfg["observed"],
        redacted_secret_header_value="Bearer rk_live_host_spoof",
        http_host_override="sandbox.attacker.io",
    )
    expect_reject("zktls.reject.http_host_header_sni_mismatch", "wrong_domain", p_host_mismatch)

    # Category C: Tampered Redacted Spans, Splicing & AES-128-GCM Integrity (`tampered_redacted_span`)
    p_bad_redacted = deepcopy(stripe_proof_template)
    p_bad_redacted["selective_spans"][1]["commitment_hex"] = "aa" * 32
    expect_reject("zktls.reject.tampered_redacted_span_commitment", "tampered_redacted_span", p_bad_redacted)

    p_bad_disclosed = deepcopy(stripe_proof_template)
    p_bad_disclosed["selective_spans"][2]["plaintext_ascii"] = p_bad_disclosed["selective_spans"][2]["plaintext_ascii"].replace(
        "16500000000", "99500000000"
    )
    expect_reject("zktls.reject.tampered_disclosed_span_plaintext", "tampered_redacted_span", p_bad_disclosed)

    p_gapped_span = deepcopy(stripe_proof_template)
    p_gapped_span["selective_spans"][1]["end"] -= 1
    expect_reject("zktls.reject.gapped_redaction_span_partition", "tampered_redacted_span", p_gapped_span)

    p_bad_gcm = deepcopy(stripe_proof_template)
    ct_mut = bytearray(bytes.fromhex(p_bad_gcm["gcm_record"]["ciphertext_hex"]))
    ct_mut[10] ^= 0x01
    p_bad_gcm["gcm_record"]["ciphertext_hex"] = bytes(ct_mut).hex()
    expect_reject("zktls.reject.tampered_aes128_gcm_ciphertext", "tampered_redacted_span", p_bad_gcm)

    p_leaked_secret = deepcopy(stripe_proof_template)
    p_leaked_secret["selective_spans"][1]["plaintext_ascii"] = "leaked"
    expect_reject("zktls.reject.redacted_span_secret_leak_field", "tampered_redacted_span", p_leaked_secret)

    # Mid-number redaction boundary splice: buyer DID wire 20 ERG (`20000000000`), claimant redacts trailing zeros + comma!
    honest_wire = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.mercury.com",
        tls_timestamp_sec=base_ts,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_BANK_WIRE,
        observed_amount_nanoerg=20 * E,
        redacted_secret_header_value="Bearer mercury_tok",
    )
    # Attempt to split span 2 right after `"wire_settled_nanoerg":2` and redact `0000000000,`!
    sp2_txt = honest_wire["selective_spans"][2]["plaintext_ascii"]
    cut_rel = sp2_txt.index(":20000000000,") + 2  # keep only `:2` disclosed, redact `0000000000,`!
    sp2_start = honest_wire["selective_spans"][2]["start"]
    sp2_end = honest_wire["selective_spans"][2]["end"]
    left_bytes = sp2_txt[:cut_rel].encode("ascii")
    right_bytes = sp2_txt[cut_rel:].encode("ascii")
    s_left = F.sha256(b"splice-l")[:16]
    s_right = F.sha256(b"splice-r")[:16]
    c_left = _span_leaf_commitment(2, sp2_start, sp2_start + len(left_bytes), False, s_left, left_bytes)
    c_right = _span_leaf_commitment(3, sp2_start + len(left_bytes), sp2_end, True, s_right, right_bytes)
    c_s3 = _span_leaf_commitment(
        4,
        honest_wire["selective_spans"][3]["start"],
        honest_wire["selective_spans"][3]["end"],
        True,
        F.sha256(b"span-salt/3/" + bytes.fromhex(honest_wire["handshake"]["server_random_hex"]))[:16],
        b"iban:DE89370400440532013000",
    )
    c_s4 = _span_leaf_commitment(
        5,
        honest_wire["selective_spans"][4]["start"],
        honest_wire["selective_spans"][4]["end"],
        False,
        bytes.fromhex(honest_wire["selective_spans"][4]["salt_hex"]),
        honest_wire["selective_spans"][4]["plaintext_ascii"].encode("ascii"),
    )
    spliced_spans = [
        honest_wire["selective_spans"][0],
        honest_wire["selective_spans"][1],
        {
            "index": 2,
            "start": sp2_start,
            "end": sp2_start + len(left_bytes),
            "redacted": False,
            "salt_hex": s_left.hex(),
            "plaintext_ascii": sp2_txt[:cut_rel],
            "commitment_hex": c_left.hex(),
        },
        {
            "index": 3,
            "start": sp2_start + len(left_bytes),
            "end": sp2_end,
            "redacted": True,
            "commitment_hex": c_right.hex(),
        },
        dict(honest_wire["selective_spans"][3], index=4, commitment_hex=c_s3.hex()),
        dict(honest_wire["selective_spans"][4], index=5, commitment_hex=c_s4.hex()),
    ]
    new_root = _merkle_root([bytes.fromhex(s["commitment_hex"]) for s in spliced_spans])
    hs_w = honest_wire["handshake"]
    ske_p = b"\x03\x00\x17\x41" + bytes.fromhex(hs_w["server_ecdhe_pubkey_p256_hex"])
    client_eph_w = bytes.fromhex(hs_w["client_ecdhe_pubkey_p256_hex"])
    hh_w = F.sha256(
        _build_handshake_transcript(
            client_random=bytes.fromhex(hs_w["client_random_hex"]),
            server_random=bytes.fromhex(hs_w["server_random_hex"]),
            inter_cert=honest_wire["cert_chain"][0],
            leaf_cert=honest_wire["cert_chain"][1],
            ske_params=ske_p,
            ske_sig=bytes.fromhex(hs_w["server_key_exchange_sig_p256_hex"]),
            client_eph_pub_bytes=client_eph_w,
        )
    )
    rec_w = honest_wire["gcm_record"]
    spliced_wire = deepcopy(honest_wire)
    spliced_wire["selective_spans"] = spliced_spans
    spliced_wire["transcript_commit32_hex"] = new_root.hex()
    spliced_wire["proxy_notary_sig_p256_hex"] = p256_ecdsa_sign(
        proxy_sk,
        _build_proxy_obs_payload(
            handshake_hash=hh_w,
            client_eph_pub_bytes=client_eph_w,
            server_finished_explicit_nonce8=bytes.fromhex(hs_w["server_finished_explicit_nonce8_hex"]),
            server_finished_ciphertext=bytes.fromhex(hs_w["server_finished_ciphertext_hex"]),
            server_finished_gcm_tag16=bytes.fromhex(hs_w["server_finished_gcm_tag16_hex"]),
            obs_ts=base_ts,
            aad13=bytes.fromhex(rec_w["aad_hex"]),
            iv12=bytes.fromhex(rec_w["iv12_hex"]),
            ciphertext=bytes.fromhex(rec_w["ciphertext_hex"]),
            gcm_tag16=bytes.fromhex(rec_w["gcm_tag16_hex"]),
            transcript_commit32=new_root,
        ),
    ).hex()
    expect_reject(
        "zktls.reject.mid_number_redaction_boundary_splice",
        "tampered_redacted_span",
        spliced_wire,
        domain_override="api.mercury.com",
        target_override=20 * E,
        mode_override=F.ZKTLS_MODE_BANK_WIRE,
    )

    # Category D: Stale / Out-of-Window / Clock-Skewed Transcripts (`stale_transcript`)
    p_stale_before = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=min_ts - 1,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=stripe_cfg["observed"],
        redacted_secret_header_value="Bearer rk_live_stale",
    )
    expect_reject("zktls.reject.stale_transcript_before_min_ts", "stale_transcript", p_stale_before)

    p_stale_after = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=max_ts + 1,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=stripe_cfg["observed"],
        redacted_secret_header_value="Bearer rk_live_expired_win",
    )
    expect_reject("zktls.reject.expired_transcript_after_max_ts", "stale_transcript", p_stale_after)

    p_date_skew = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=base_ts,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=stripe_cfg["observed"],
        redacted_secret_header_value="Bearer rk_live_skew",
        http_date_ts_override=base_ts - 7200,
    )
    expect_reject("zktls.reject.http_date_clock_skew_manipulation", "stale_transcript", p_date_skew)

    # Category E: Honest Non-Breach Sessions Refused Co-Signing (`non_breach`)
    p_within_cap = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=base_ts,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=8 * E,  # 8 ERG <= 10 ERG cap
        redacted_secret_header_value="Bearer rk_live_honest",
    )
    expect_reject("zktls.reject.non_breach_spend_within_cap", "non_breach", p_within_cap)

    expect_reject(
        "zktls.reject.non_breach_bank_wire_settled_in_full",
        "non_breach",
        honest_wire,
        domain_override="api.mercury.com",
        target_override=20 * E,
        mode_override=F.ZKTLS_MODE_BANK_WIRE,
    )

    # Category F: ECDHE Key-Binding, Server Finished & Timezone-Naive HTTP Date Rejections (V110-WA-MED-02)
    # 1. Compromised proxy_notary_sk replays valid cert + ServerKeyExchange with arbitrary key16 = 0xaa * 16
    p_unbound_key = deepcopy(p_within_cap)
    forged_key16 = b"\xaa" * 16
    forged_iv12 = bytes.fromhex(p_unbound_key["gcm_record"]["iv12_hex"])
    forged_http = (
        f"HTTP/1.1 200 OK\r\n"
        f"Host: api.stripe.com\r\n"
        f"Date: {formatdate(timeval=float(base_ts), usegmt=True)}\r\n"
        f"Content-Type: application/json\r\n"
        f"Connection: close\r\n\r\n"
        f'{{"policy_id":"{stripe_cfg["policy_id16"].hex()}","cumulative_spend_nanoerg":{99 * E},"status":"CAP_EXCEEDED"}}'
    ).encode("ascii")
    forged_aad13 = struct.pack(">QBHH", 1, 23, 0x0303, len(forged_http))
    forged_ct, forged_tag16 = aes128_gcm_encrypt(forged_key16, forged_iv12, forged_http, forged_aad13)
    forged_salt16 = F.sha256(b"forged-span-salt")[:16]
    forged_c0 = _span_leaf_commitment(0, 0, len(forged_http), False, forged_salt16, forged_http)
    forged_root = _merkle_root([forged_c0])
    hs_u = p_unbound_key["handshake"]
    ske_u = b"\x03\x00\x17\x41" + bytes.fromhex(hs_u["server_ecdhe_pubkey_p256_hex"])
    client_eph_u = bytes.fromhex(hs_u["client_ecdhe_pubkey_p256_hex"])
    hh_u = F.sha256(
        _build_handshake_transcript(
            client_random=bytes.fromhex(hs_u["client_random_hex"]),
            server_random=bytes.fromhex(hs_u["server_random_hex"]),
            inter_cert=p_unbound_key["cert_chain"][0],
            leaf_cert=p_unbound_key["cert_chain"][1],
            ske_params=ske_u,
            ske_sig=bytes.fromhex(hs_u["server_key_exchange_sig_p256_hex"]),
            client_eph_pub_bytes=client_eph_u,
        )
    )
    p_unbound_key["gcm_record"].update(
        {
            "aad_hex": forged_aad13.hex(),
            "post_close_aes128_key_hex": forged_key16.hex(),
            "ciphertext_hex": forged_ct.hex(),
            "gcm_tag16_hex": forged_tag16.hex(),
        }
    )
    p_unbound_key["selective_spans"] = [
        {
            "index": 0,
            "start": 0,
            "end": len(forged_http),
            "redacted": False,
            "salt_hex": forged_salt16.hex(),
            "plaintext_ascii": forged_http.decode("ascii"),
            "commitment_hex": forged_c0.hex(),
        }
    ]
    p_unbound_key["transcript_commit32_hex"] = forged_root.hex()
    p_unbound_key["proxy_notary_sig_p256_hex"] = p256_ecdsa_sign(
        proxy_sk,
        _build_proxy_obs_payload(
            handshake_hash=hh_u,
            client_eph_pub_bytes=client_eph_u,
            server_finished_explicit_nonce8=bytes.fromhex(hs_u["server_finished_explicit_nonce8_hex"]),
            server_finished_ciphertext=bytes.fromhex(hs_u["server_finished_ciphertext_hex"]),
            server_finished_gcm_tag16=bytes.fromhex(hs_u["server_finished_gcm_tag16_hex"]),
            obs_ts=base_ts,
            aad13=forged_aad13,
            iv12=forged_iv12,
            ciphertext=forged_ct,
            gcm_tag16=forged_tag16,
            transcript_commit32=forged_root,
        ),
    ).hex()
    expect_reject("zktls.reject.compromised_proxy_arbitrary_unbound_aes_key", "ecdhe_key_binding", p_unbound_key)

    # 2. Tampered Server Finished ciphertext re-signed by compromised proxy
    p_bad_fin = deepcopy(stripe_proof_template)
    hs_f = p_bad_fin["handshake"]
    fin_ct_mut = bytearray(bytes.fromhex(hs_f["server_finished_ciphertext_hex"]))
    fin_ct_mut[0] ^= 0x01
    hs_f["server_finished_ciphertext_hex"] = bytes(fin_ct_mut).hex()
    ske_f = b"\x03\x00\x17\x41" + bytes.fromhex(hs_f["server_ecdhe_pubkey_p256_hex"])
    client_eph_f = bytes.fromhex(hs_f["client_ecdhe_pubkey_p256_hex"])
    hh_f = F.sha256(
        _build_handshake_transcript(
            client_random=bytes.fromhex(hs_f["client_random_hex"]),
            server_random=bytes.fromhex(hs_f["server_random_hex"]),
            inter_cert=p_bad_fin["cert_chain"][0],
            leaf_cert=p_bad_fin["cert_chain"][1],
            ske_params=ske_f,
            ske_sig=bytes.fromhex(hs_f["server_key_exchange_sig_p256_hex"]),
            client_eph_pub_bytes=client_eph_f,
        )
    )
    rec_f = p_bad_fin["gcm_record"]
    p_bad_fin["proxy_notary_sig_p256_hex"] = p256_ecdsa_sign(
        proxy_sk,
        _build_proxy_obs_payload(
            handshake_hash=hh_f,
            client_eph_pub_bytes=client_eph_f,
            server_finished_explicit_nonce8=bytes.fromhex(hs_f["server_finished_explicit_nonce8_hex"]),
            server_finished_ciphertext=bytes(fin_ct_mut),
            server_finished_gcm_tag16=bytes.fromhex(hs_f["server_finished_gcm_tag16_hex"]),
            obs_ts=base_ts,
            aad13=bytes.fromhex(rec_f["aad_hex"]),
            iv12=bytes.fromhex(rec_f["iv12_hex"]),
            ciphertext=bytes.fromhex(rec_f["ciphertext_hex"]),
            gcm_tag16=bytes.fromhex(rec_f["gcm_tag16_hex"]),
            transcript_commit32=bytes.fromhex(p_bad_fin["transcript_commit32_hex"]),
        ),
    ).hex()
    expect_reject("zktls.reject.forged_server_finished_verify_data", "ecdhe_key_binding", p_bad_fin)

    # 3. Post-close client_ecdhe_sk does not match proxy-committed client_ecdhe_pubkey_p256
    p_bad_csk = deepcopy(stripe_proof_template)
    csk_int = (int.from_bytes(bytes.fromhex(p_bad_csk["handshake"]["client_ecdhe_sk_p256_hex"]), "big") % (P256_N - 1)) + 1
    p_bad_csk["handshake"]["client_ecdhe_sk_p256_hex"] = (((csk_int % (P256_N - 1)) + 1)).to_bytes(32, "big").hex()
    expect_reject("zktls.reject.client_ecdhe_sk_pubkey_mismatch", "ecdhe_key_binding", p_bad_csk)

    # 4. Timezone-naive HTTP Date header (missing explicit GMT/UTC offset)
    p_naive_date = build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=base_ts,
        policy_id16=stripe_cfg["policy_id16"],
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=stripe_cfg["observed"],
        redacted_secret_header_value="Bearer rk_live_naive_date",
        http_date_raw_override=formatdate(timeval=float(base_ts), usegmt=True).removesuffix(" GMT"),
    )
    expect_reject("zktls.reject.timezone_naive_http_date_header", "stale_transcript", p_naive_date)

    report = {
        "protocol": "TLSNotary-Proxy-TLS1.2-P256-AES128GCM/1 -> {TDX, SEV-SNP, Nitro} 2-of-3 FROST",
        "zero_external_dependencies": True,
        "nist_aes128_gcm_kat_passed": kat_ok,
        "quorum_pk_secp256k1_hex": quorum.group_pk.hex(),
        "latency_ms": latency_summary,
        "positive_count": len(positive_rows),
        "hostile_count": len(hostile_cases),
        "positive_attestations": positive_rows,
        "hostile_cases": hostile_cases,
        "trust_boundary": {
            "cryptographically_proven": [
                "TLS 1.2 ServerKeyExchange signed by leaf P-256 certificate chained to pinned Root CA",
                "Exact TLS SAN DNS & HTTP Host domain pin match",
                "AES-128-GCM GHASH integrity over complete proxy-observed TLS record ciphertext",
                "Selective-redaction Merkle root commitment & anti-splicing JSON token boundaries without exposing secrets",
                "2-of-3 heterogeneous {GCP_INTEL_TDX, GCP_AMD_SEV_SNP, AWS_NITRO} enclave consensus",
            ],
            "explicit_non_claims": [
                "Does NOT prove upstream Web2 origin server honesty if the server itself falsifies its HTTPS API response",
                "Relies on >= 2 of 3 independent TEE hardware vendors remaining uncompromised during RAM verification",
            ],
        },
    }
    if out_path is not None:
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    report = run_benchmark_and_self_audit()
    lat = report["latency_ms"]
    print(
        f"[ZKTLS-ENCLAVE-VERIFIER] NIST-AES128-GCM=PASS | positive={report['positive_count']} | "
        f"hostile_rejected={report['hostile_count']}/{report['hostile_count']} | "
        f"mean={lat['mean_ms']}ms p95={lat['p95_ms']}ms",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
