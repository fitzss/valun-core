#!/usr/bin/env python3
"""Hybrid Post-Quantum Commercial Trade-Graph & Enclave Snapshot Envelope (`valun_core/pq_hybrid_envelope.py`).

Pure Python stdlib + optional stdlib `ctypes` OpenSSL 3.5+ fast path (zero third-party pip packages).
Implements a zero-mock, dual-backend **Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203)** KEM + `AES-256-GCM`
envelope protecting Valun v1.1 off-chain enclave ingress payloads (`AP2` / `x402` / `MPP` sessions,
V18/V20 bilateral clearing intents) and GCS-persisted `valun.db.enc` SQLite snapshots against
Harvest-Now-Decrypt-Later (HNDL) adversaries:

- **Native OpenSSL 3.5 C Backend (`libcrypto`)**: True microsecond encapsulation, decapsulation, and
  `EVP_aes_256_gcm` AEAD sealing via Python's stdlib-bundled OpenSSL 3.5+ `libcrypto`.
- **Self-Contained Pure-Python FIPS 203 + RFC 7748 + AES-256-GCM Reference Backend**: Full NIST FIPS 203
  Algorithms 3-18 (`ML-KEM-768`, `q = 3329`, `k = 3`, `eta1 = eta2 = 2`, `du = 10`, `dv = 4`), RFC 7748
  Montgomery ladder (`X25519`), and pure-Python `AES-256-GCM` — cross-verified byte-for-byte in both
  directions against OpenSSL 3.5!
- **Zero L1 ErgoScript Impact (`0 B` delta)**: Off-chain trade graphs and `valun.db.enc` carry all
  commercial metadata; L1 Ergo covenants remain 100% untouched.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import pathlib
import secrets
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------------------
# Public Constants & Wire Framing (`VALUNPQ1`)
# ---------------------------------------------------------------------------

MLKEM768_Q = 3329
MLKEM768_N = 256
MLKEM768_K = 3
MLKEM768_ETA1 = 2
MLKEM768_ETA2 = 2
MLKEM768_DU = 10
MLKEM768_DV = 4

MLKEM768_EK_BYTES = 1184
MLKEM768_DK_BYTES = 2400
MLKEM768_CT_BYTES = 1088
MLKEM768_SS_BYTES = 32

X25519_PK_BYTES = 32
X25519_SK_BYTES = 32
X25519_SS_BYTES = 32

COMPOSITE_PUBKEY_BYTES = X25519_PK_BYTES + MLKEM768_EK_BYTES  # 1,216 B (`2,432` hex chars)

AESGCM_KEY_BYTES = 32
AESGCM_NONCE_BYTES = 12
AESGCM_TAG_BYTES = 16

ENVELOPE_MAGIC = b"VALUNPQ1"  # 8 B
MODE_INGRESS = 0x01
MODE_SQLITE_SNAPSHOT = 0x02

# Header = MAGIC(8) + mode(1) + x25519_eph_pk(32) + mlkem768_ct(1088) + aesgcm_nonce(12) = 1141 B
ENVELOPE_HEADER_BYTES = 8 + 1 + X25519_PK_BYTES + MLKEM768_CT_BYTES + AESGCM_NONCE_BYTES
# Total expansion = Header(1141) + AES-GCM tag(16) = 1157 B (+1120 B over kms_seal.py 37 B VALUNENC1)
ENVELOPE_OVERHEAD_BYTES = ENVELOPE_HEADER_BYTES + AESGCM_TAG_BYTES
KMS_SEAL_CLASSICAL_OVERHEAD_BYTES = 9 + 12 + 16  # b"VALUNENC1"(9) + nonce(12) + tag(16) = 37 B


class EnvelopeAuthenticationError(ValueError):
    """Raised on any KEM/AEAD authentication, header, or SQLite format failure (fail-closed)."""


@dataclass(frozen=True)
class HybridKeyPair:
    x25519_sk: bytes
    x25519_pk: bytes
    mlkem768_dk: bytes
    mlkem768_ek: bytes

    @property
    def composite_pubkey_bytes(self) -> bytes:
        """Return canonical 1,216-byte composite public key (`x25519_pk32 || mlkem768_ek1184`)."""
        return self.x25519_pk + self.mlkem768_ek

    @property
    def composite_pubkey_hex(self) -> str:
        """Return canonical 2,432-char lowercase hex composite public key."""
        return self.composite_pubkey_bytes.hex()


# ---------------------------------------------------------------------------
# Pure-Python NIST FIPS 203 `ML-KEM-768` Reference Implementation
# ---------------------------------------------------------------------------


def _bitrev7(x: int) -> int:
    res = 0
    for _ in range(7):
        res = (res << 1) | (x & 1)
        x >>= 1
    return res


_ZETAS = tuple(pow(17, _bitrev7(k), MLKEM768_Q) for k in range(128))
_GAMMAS = tuple(pow(17, 2 * _bitrev7(k) + 1, MLKEM768_Q) for k in range(128))


def _byte_encode(poly: list[int], d: int) -> bytes:
    acc = 0
    mask = (1 << d) - 1
    for i in range(255, -1, -1):
        acc = (acc << d) | (poly[i] & mask)
    return acc.to_bytes(32 * d, "little")


def _byte_decode(data: bytes, d: int) -> list[int]:
    acc = int.from_bytes(data, "little")
    if d == 12:
        return [((acc >> (12 * i)) & 0xFFF) % MLKEM768_Q for i in range(256)]
    mask = (1 << d) - 1
    return [(acc >> (d * i)) & mask for i in range(256)]


def validate_mlkem768_ek(ek: bytes) -> None:
    """FIPS 203 Section 7.2 modulus check on 1,184-byte encapsulation key."""
    if not isinstance(ek, (bytes, bytearray)) or len(ek) != MLKEM768_EK_BYTES:
        raise ValueError(f"ML-KEM-768 ek must be {MLKEM768_EK_BYTES} bytes")
    acc = int.from_bytes(ek[:1152], "little")
    for i in range(256 * MLKEM768_K):
        if ((acc >> (12 * i)) & 0xFFF) >= MLKEM768_Q:
            raise ValueError("FIPS 203 modulus check failed: non-canonical coefficient >= 3329 in ek")


def split_composite_pubkey(pubkey: bytes | str) -> tuple[bytes, bytes]:
    """Validate and split canonical 1,216-byte (`2,432`-hex) `x25519_pk32 || mlkem768_ek1184` key."""
    if isinstance(pubkey, str):
        if len(pubkey) != COMPOSITE_PUBKEY_BYTES * 2:
            raise ValueError(
                f"composite pq_hybrid_pubkey hex must be {COMPOSITE_PUBKEY_BYTES * 2} chars"
            )
        raw = bytes.fromhex(pubkey)
    elif isinstance(pubkey, (bytes, bytearray)):
        raw = bytes(pubkey)
    else:
        raise TypeError("composite pq_hybrid_pubkey must be bytes or hex string")
    if len(raw) != COMPOSITE_PUBKEY_BYTES:
        raise ValueError(f"composite pq_hybrid_pubkey must be {COMPOSITE_PUBKEY_BYTES} bytes")
    x_pk = raw[:X25519_PK_BYTES]
    ek = raw[X25519_PK_BYTES:]
    validate_mlkem768_ek(ek)
    return x_pk, ek


def _compress(poly: list[int], d: int) -> list[int]:
    mask = (1 << d) - 1
    return [(((x << d) + 1664) // MLKEM768_Q) & mask for x in poly]


def _decompress(poly: list[int], d: int) -> list[int]:
    half = 1 << (d - 1)
    return [((MLKEM768_Q * y + half) >> d) for y in poly]


def _ntt(poly: list[int]) -> list[int]:
    f = list(poly)
    idx = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[idx]
            idx += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % MLKEM768_Q
                f[j + length] = (f[j] - t) % MLKEM768_Q
                f[j] = (f[j] + t) % MLKEM768_Q
        length >>= 1
    return f


def _inv_ntt(f_hat: list[int]) -> list[int]:
    f = list(f_hat)
    idx = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = _ZETAS[idx]
            idx -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % MLKEM768_Q
                f[j + length] = (zeta * (f[j + length] - t)) % MLKEM768_Q
        length <<= 1
    return [(x * 3303) % MLKEM768_Q for x in f]  # 3303 == 128^-1 mod 3329


def _mul_ntts(a_hat: list[int], b_hat: list[int]) -> list[int]:
    out = [0] * 256
    for i in range(128):
        a0, a1 = a_hat[2 * i], a_hat[2 * i + 1]
        b0, b1 = b_hat[2 * i], b_hat[2 * i + 1]
        out[2 * i] = (a0 * b0 + a1 * b1 * _GAMMAS[i]) % MLKEM768_Q
        out[2 * i + 1] = (a0 * b1 + a1 * b0) % MLKEM768_Q
    return out


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % MLKEM768_Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % MLKEM768_Q for x, y in zip(a, b)]


def _sample_ntt(rho32: bytes, j_idx: int, i_idx: int) -> list[int]:
    """FIPS 203 Algorithm 7: `A_hat[i, j] = SampleNTT(rho || j || i)`."""
    xof_seed = rho32 + bytes([j_idx, i_idx])
    squeeze_len = 840
    while True:
        stream = hashlib.shake_128(xof_seed).digest(squeeze_len)
        out: list[int] = []
        pos = 0
        limit = (len(stream) // 3) * 3
        while pos < limit and len(out) < 256:
            b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
            pos += 3
            d1 = b0 | ((b1 & 0x0F) << 8)
            d2 = (b1 >> 4) | (b2 << 4)
            if d1 < MLKEM768_Q:
                out.append(d1)
            if d2 < MLKEM768_Q and len(out) < 256:
                out.append(d2)
        if len(out) == 256:
            return out
        squeeze_len += 336


def _sample_cbd_eta2(sigma32: bytes, nonce: int) -> list[int]:
    """FIPS 203 Algorithm 8 (`eta = 2`): `SamplePolyCBD_2(PRF_2(sigma, N))`."""
    buf = hashlib.shake_256(sigma32 + bytes([nonce])).digest(128)
    bits = int.from_bytes(buf, "little")
    out = [0] * 256
    for i in range(256):
        nib = (bits >> (4 * i)) & 0xF
        x = (nib & 1) + ((nib >> 1) & 1)
        y = ((nib >> 2) & 1) + ((nib >> 3) & 1)
        out[i] = (x - y) % MLKEM768_Q
    return out


def _kpke_keygen(d32: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13: `K-PKE.KeyGen(d)` with final FIPS 203 domain byte `k = 3`."""
    g_out = hashlib.sha3_512(d32 + bytes([MLKEM768_K])).digest()
    rho, sigma = g_out[:32], g_out[32:]
    a_hat = [
        [_sample_ntt(rho, j, i) for j in range(MLKEM768_K)]
        for i in range(MLKEM768_K)
    ]
    s_hat = [_ntt(_sample_cbd_eta2(sigma, idx)) for idx in range(MLKEM768_K)]
    e_hat = [_ntt(_sample_cbd_eta2(sigma, MLKEM768_K + idx)) for idx in range(MLKEM768_K)]

    t_hat: list[list[int]] = []
    for i in range(MLKEM768_K):
        acc = [0] * 256
        for j in range(MLKEM768_K):
            acc = _poly_add(acc, _mul_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(_poly_add(acc, e_hat[i]))

    ek_pke = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(p, 12) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m32: bytes, r32: bytes) -> bytes:
    """FIPS 203 Algorithm 14: `K-PKE.Encrypt(ek_PKE, m, r)`."""
    t_hat = [_byte_decode(ek_pke[384 * i : 384 * (i + 1)], 12) for i in range(MLKEM768_K)]
    rho = ek_pke[1152:1184]
    a_hat = [
        [_sample_ntt(rho, j, i) for j in range(MLKEM768_K)]
        for i in range(MLKEM768_K)
    ]
    y_hat = [_ntt(_sample_cbd_eta2(r32, idx)) for idx in range(MLKEM768_K)]
    e1 = [_sample_cbd_eta2(r32, MLKEM768_K + idx) for idx in range(MLKEM768_K)]
    e2 = _sample_cbd_eta2(r32, 2 * MLKEM768_K)

    u_polys: list[list[int]] = []
    for i in range(MLKEM768_K):
        acc = [0] * 256
        for j in range(MLKEM768_K):
            acc = _poly_add(acc, _mul_ntts(a_hat[j][i], y_hat[j]))  # A_hat^T * y_hat
        u_polys.append(_poly_add(_inv_ntt(acc), e1[i]))

    mu = _decompress(_byte_decode(m32, 1), 1)
    v_acc = [0] * 256
    for j in range(MLKEM768_K):
        v_acc = _poly_add(v_acc, _mul_ntts(t_hat[j], y_hat[j]))
    v = _poly_add(_poly_add(_inv_ntt(v_acc), e2), mu)

    c1 = b"".join(_byte_encode(_compress(u_p, MLKEM768_DU), MLKEM768_DU) for u_p in u_polys)
    c2 = _byte_encode(_compress(v, MLKEM768_DV), MLKEM768_DV)
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, ct1088: bytes) -> bytes:
    """FIPS 203 Algorithm 15: `K-PKE.Decrypt(dk_PKE, c)`."""
    u_polys = [
        _decompress(_byte_decode(ct1088[320 * i : 320 * (i + 1)], MLKEM768_DU), MLKEM768_DU)
        for i in range(MLKEM768_K)
    ]
    v = _decompress(_byte_decode(ct1088[960:1088], MLKEM768_DV), MLKEM768_DV)
    s_hat = [_byte_decode(dk_pke[384 * i : 384 * (i + 1)], 12) for i in range(MLKEM768_K)]

    acc = [0] * 256
    for j in range(MLKEM768_K):
        acc = _poly_add(acc, _mul_ntts(s_hat[j], _ntt(u_polys[j])))
    w = _poly_sub(v, _inv_ntt(acc))
    return _byte_encode(_compress(w, 1), 1)


def mlkem768_keygen_internal(d32: bytes, z32: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal(d, z) -> (ek, dk)`."""
    if len(d32) != 32 or len(z32) != 32:
        raise ValueError("ML-KEM.KeyGen_internal requires 32-byte d and z")
    ek_pke, dk_pke = _kpke_keygen(d32)
    h_ek = hashlib.sha3_256(ek_pke).digest()
    dk = dk_pke + ek_pke + h_ek + z32
    return ek_pke, dk


def mlkem768_encaps_internal(ek1184: bytes, m32: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m) -> (K_32B, ct_1088B)`."""
    validate_mlkem768_ek(ek1184)
    if len(m32) != 32:
        raise ValueError("ML-KEM.Encaps_internal requires 32-byte randomness m")
    h_ek = hashlib.sha3_256(ek1184).digest()
    kr = hashlib.sha3_512(m32 + h_ek).digest()
    k_shared, r_coins = kr[:32], kr[32:]
    ct = _kpke_encrypt(ek1184, m32, r_coins)
    return k_shared, ct


def mlkem768_decaps_internal(dk2400: bytes, ct1088: bytes) -> bytes:
    """FIPS 203 Algorithm 18: `ML-KEM.Decaps_internal(dk, c) -> K_32B` (implicit rejection)."""
    if len(dk2400) != MLKEM768_DK_BYTES or len(ct1088) != MLKEM768_CT_BYTES:
        raise ValueError("invalid ML-KEM-768 dk or ct byte length")
    dk_pke = dk2400[0:1152]
    ek_pke = dk2400[1152:2336]
    h_ek = dk2400[2336:2368]
    z = dk2400[2368:2400]

    m_prime = _kpke_decrypt(dk_pke, ct1088)
    kr_prime = hashlib.sha3_512(m_prime + h_ek).digest()
    k_prime, r_prime = kr_prime[:32], kr_prime[32:]
    k_bar = hashlib.shake_256(z + ct1088).digest(32)
    ct_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    # Constant-time digest comparison (`hmac.compare_digest`) for FO implicit rejection
    return k_prime if hmac.compare_digest(ct1088, ct_prime) else k_bar


# ---------------------------------------------------------------------------
# Pure-Python RFC 7748 `X25519` & Pure-Python `AES-256-GCM` Fallback
# ---------------------------------------------------------------------------

_P25519 = (1 << 255) - 19
_A24 = 121665


def x25519_scalar_mult_pure(scalar32: bytes, u_bytes32: bytes) -> bytes:
    """RFC 7748 Montgomery ladder on Curve25519."""
    if len(scalar32) != 32 or len(u_bytes32) != 32:
        raise ValueError("X25519 requires 32-byte scalar and point")
    k_arr = bytearray(scalar32)
    k_arr[0] &= 248
    k_arr[31] &= 127
    k_arr[31] |= 64
    k = int.from_bytes(k_arr, "little")
    u = int.from_bytes(u_bytes32, "little") & ((1 << 255) - 1)

    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        a = (x_2 + z_2) % _P25519
        aa = (a * a) % _P25519
        b = (x_2 - z_2) % _P25519
        bb = (b * b) % _P25519
        e = (aa - bb) % _P25519
        c = (x_3 + z_3) % _P25519
        d = (x_3 - z_3) % _P25519
        da = (d * a) % _P25519
        cb = (c * b) % _P25519
        x_3 = pow(da + cb, 2, _P25519)
        z_3 = (x_1 * pow(da - cb, 2, _P25519)) % _P25519
        x_2 = (aa * bb) % _P25519
        z_2 = (e * (aa + _A24 * e)) % _P25519

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, _P25519 - 2, _P25519)) % _P25519
    return res.to_bytes(32, "little")


def x25519_pubkey_pure(sk32: bytes) -> bytes:
    return x25519_scalar_mult_pure(sk32, (9).to_bytes(32, "little"))


# Pure-Python AES-256-GCM reference fallback (interoperable with OpenSSL EVP_aes_256_gcm)
_AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)


def _aes256_expand_key(key32: bytes) -> list[bytes]:
    w = [int.from_bytes(key32[4 * i : 4 * i + 4], "big") for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        temp = w[i - 1]
        if i % 8 == 0:
            rot = ((temp << 8) | (temp >> 24)) & 0xFFFFFFFF
            sub = (
                (_AES_SBOX[(rot >> 24) & 0xFF] << 24)
                | (_AES_SBOX[(rot >> 16) & 0xFF] << 16)
                | (_AES_SBOX[(rot >> 8) & 0xFF] << 8)
                | _AES_SBOX[rot & 0xFF]
            )
            temp = sub ^ (rcon << 24)
            rcon = (rcon << 1) ^ (0x11B if (rcon & 0x80) else 0)
        elif i % 8 == 4:
            temp = (
                (_AES_SBOX[(temp >> 24) & 0xFF] << 24)
                | (_AES_SBOX[(temp >> 16) & 0xFF] << 16)
                | (_AES_SBOX[(temp >> 8) & 0xFF] << 8)
                | _AES_SBOX[temp & 0xFF]
            )
        w.append(w[i - 8] ^ temp)
    return [b"".join(w[4 * r + c].to_bytes(4, "big") for c in range(4)) for r in range(15)]


def _aes256_encrypt_block(block16: bytes, rkeys: list[bytes]) -> bytes:
    s = [b ^ k for b, k in zip(block16, rkeys[0])]
    for r in range(1, 14):
        s = [_AES_SBOX[x] for x in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        ns = [0] * 16
        for c in range(4):
            idx = 4 * c
            a0, a1, a2, a3 = s[idx], s[idx + 1], s[idx + 2], s[idx + 3]
            h0 = ((a0 << 1) ^ (0x1B if a0 & 0x80 else 0)) & 0xFF
            h1 = ((a1 << 1) ^ (0x1B if a1 & 0x80 else 0)) & 0xFF
            h2 = ((a2 << 1) ^ (0x1B if a2 & 0x80 else 0)) & 0xFF
            h3 = ((a3 << 1) ^ (0x1B if a3 & 0x80 else 0)) & 0xFF
            ns[idx] = h0 ^ a1 ^ h1 ^ a2 ^ a3
            ns[idx + 1] = a0 ^ h1 ^ a2 ^ h2 ^ a3
            ns[idx + 2] = a0 ^ a1 ^ h2 ^ a3 ^ h3
            ns[idx + 3] = a0 ^ h0 ^ a1 ^ a2 ^ h3
        rk = rkeys[r]
        s = [x ^ k for x, k in zip(ns, rk)]
    s = [_AES_SBOX[x] for x in s]
    s = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    return bytes(x ^ k for x, k in zip(s, rkeys[14]))


def _ghash(h_int: int, aad: bytes, ct: bytes) -> int:
    def _mul_gf128(x: int, y: int) -> int:
        z = 0
        v = y
        for bit in range(127, -1, -1):
            if (x >> bit) & 1:
                z ^= v
            lsb = v & 1
            v >>= 1
            if lsb:
                v ^= 0xE1000000000000000000000000000000
        return z

    pad_aad = aad + b"\x00" * ((16 - (len(aad) % 16)) % 16)
    pad_ct = ct + b"\x00" * ((16 - (len(ct) % 16)) % 16)
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    stream = pad_aad + pad_ct + lengths
    y = 0
    for off in range(0, len(stream), 16):
        blk = int.from_bytes(stream[off : off + 16], "big")
        y = _mul_gf128(y ^ blk, h_int)
    return y


def _aes256_gcm_crypt_ctr(rkeys: list[bytes], nonce12: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    ctr = 2
    for off in range(0, len(data), 16):
        cb = nonce12 + ctr.to_bytes(4, "big")
        ks = _aes256_encrypt_block(cb, rkeys)
        chunk = data[off : off + 16]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
        ctr = (ctr + 1) & 0xFFFFFFFF
    return bytes(out)


def aes256_gcm_encrypt_pure(key32: bytes, nonce12: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    rkeys = _aes256_expand_key(key32)
    h_int = int.from_bytes(_aes256_encrypt_block(b"\x00" * 16, rkeys), "big")
    ct = _aes256_gcm_crypt_ctr(rkeys, nonce12, plaintext)
    j0_enc = int.from_bytes(_aes256_encrypt_block(nonce12 + b"\x00\x00\x00\x01", rkeys), "big")
    tag_int = _ghash(h_int, aad, ct) ^ j0_enc
    return ct, tag_int.to_bytes(16, "big")


def aes256_gcm_decrypt_pure(
    key32: bytes, nonce12: bytes, ciphertext: bytes, tag16: bytes, aad: bytes
) -> bytes:
    rkeys = _aes256_expand_key(key32)
    h_int = int.from_bytes(_aes256_encrypt_block(b"\x00" * 16, rkeys), "big")
    j0_enc = int.from_bytes(_aes256_encrypt_block(nonce12 + b"\x00\x00\x00\x01", rkeys), "big")
    expected_tag = (_ghash(h_int, aad, ciphertext) ^ j0_enc).to_bytes(16, "big")
    if not hmac.compare_digest(expected_tag, tag16):
        raise EnvelopeAuthenticationError("AES-256-GCM authentication tag mismatch")
    return _aes256_gcm_crypt_ctr(rkeys, nonce12, ciphertext)


# ---------------------------------------------------------------------------
# OpenSSL 3.5 Native C Backend (`ctypes` over stdlib `libcrypto`)
# ---------------------------------------------------------------------------


class _OpenSSL35Backend:
    """High-speed microsecond C bindings to OpenSSL 3.5's native `ML-KEM-768`, `X25519`, and `AES-256-GCM`."""

    EVP_CTRL_GCM_SET_IVLEN = 0x9
    EVP_CTRL_GCM_GET_TAG = 0x10
    EVP_CTRL_GCM_SET_TAG = 0x11

    def __init__(self) -> None:
        candidates: list[str] = []
        for base_dir in (
            pathlib.Path(sys.executable).resolve().parent,
            pathlib.Path(sys.prefix).resolve(),
            pathlib.Path(sys.base_prefix).resolve(),
        ):
            for dll_name in ("libcrypto-3.dll", "libcrypto-3-x64.dll"):
                p = str(base_dir / "DLLs" / dll_name)
                if p not in candidates:
                    candidates.append(p)
        found = ctypes.util.find_library("crypto")
        if found:
            candidates.append(found)
        candidates.extend(["libcrypto.so.3", "libcrypto.3.dylib"])

        lib = None
        for cand in candidates:
            try:
                probe = ctypes.CDLL(cand)
                if not (
                    hasattr(probe, "EVP_PKEY_encapsulate")
                    and hasattr(probe, "EVP_PKEY_CTX_new_from_name")
                    and hasattr(probe, "EVP_PKEY_CTX_free")
                ):
                    continue
                probe.EVP_PKEY_CTX_new_from_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
                probe.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
                probe.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
                probe.EVP_PKEY_CTX_free.restype = None
                test_ctx = probe.EVP_PKEY_CTX_new_from_name(None, b"ML-KEM-768", None)
                if test_ctx:
                    probe.EVP_PKEY_CTX_free(test_ctx)
                    lib = probe
                    break
            except OSError:
                continue
        if lib is None:
            raise RuntimeError("OpenSSL 3.5+ libcrypto with ML-KEM-768 not found")

        self.lib = lib
        lib.OpenSSL_version.argtypes = [ctypes.c_int]
        lib.OpenSSL_version.restype = ctypes.c_char_p
        self.version = lib.OpenSSL_version(0).decode("utf-8", errors="replace")

        lib.EVP_PKEY_CTX_new_from_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
        lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
        lib.EVP_PKEY_CTX_new_from_pkey.restype = ctypes.c_void_p
        lib.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_CTX_free.restype = None

        lib.EVP_PKEY_keygen_init.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_keygen_init.restype = ctypes.c_int
        lib.EVP_PKEY_keygen.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        lib.EVP_PKEY_keygen.restype = ctypes.c_int
        lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_free.restype = None

        lib.EVP_PKEY_get_raw_public_key.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)
        ]
        lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int
        lib.EVP_PKEY_get_raw_private_key.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)
        ]
        lib.EVP_PKEY_get_raw_private_key.restype = ctypes.c_int

        lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t
        ]
        lib.EVP_PKEY_new_raw_public_key_ex.restype = ctypes.c_void_p
        lib.EVP_PKEY_new_raw_private_key_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t
        ]
        lib.EVP_PKEY_new_raw_private_key_ex.restype = ctypes.c_void_p

        lib.EVP_PKEY_encapsulate_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.EVP_PKEY_encapsulate_init.restype = ctypes.c_int
        lib.EVP_PKEY_encapsulate.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.EVP_PKEY_encapsulate.restype = ctypes.c_int

        lib.EVP_PKEY_decapsulate_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.EVP_PKEY_decapsulate_init.restype = ctypes.c_int
        lib.EVP_PKEY_decapsulate.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.EVP_PKEY_decapsulate.restype = ctypes.c_int

        lib.EVP_PKEY_derive_init.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_derive_init.restype = ctypes.c_int
        lib.EVP_PKEY_derive_set_peer.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.EVP_PKEY_derive_set_peer.restype = ctypes.c_int
        lib.EVP_PKEY_derive.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)
        ]
        lib.EVP_PKEY_derive.restype = ctypes.c_int

        # AES-256-GCM EVP_CIPHER
        lib.EVP_aes_256_gcm.argtypes = []
        lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
        lib.EVP_CIPHER_CTX_new.argtypes = []
        lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
        lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_CIPHER_CTX_free.restype = None
        lib.EVP_CIPHER_CTX_ctrl.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p
        ]
        lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int

        lib.EVP_EncryptInit_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
        ]
        lib.EVP_EncryptInit_ex.restype = ctypes.c_int
        lib.EVP_EncryptUpdate.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
        ]
        lib.EVP_EncryptUpdate.restype = ctypes.c_int
        lib.EVP_EncryptFinal_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)
        ]
        lib.EVP_EncryptFinal_ex.restype = ctypes.c_int

        lib.EVP_DecryptInit_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
        ]
        lib.EVP_DecryptInit_ex.restype = ctypes.c_int
        lib.EVP_DecryptUpdate.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
        ]
        lib.EVP_DecryptUpdate.restype = ctypes.c_int
        lib.EVP_DecryptFinal_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)
        ]
        lib.EVP_DecryptFinal_ex.restype = ctypes.c_int

    def keygen_raw(self, alg_name: bytes, pub_size: int, priv_size: int) -> tuple[bytes, bytes]:
        ctx = self.lib.EVP_PKEY_CTX_new_from_name(None, alg_name, None)
        if not ctx:
            raise RuntimeError(f"EVP_PKEY_CTX_new_from_name failed for {alg_name!r}")
        pkey = ctypes.c_void_p()
        try:
            if self.lib.EVP_PKEY_keygen_init(ctx) <= 0 or self.lib.EVP_PKEY_keygen(ctx, ctypes.byref(pkey)) <= 0:
                raise RuntimeError(f"EVP_PKEY_keygen failed for {alg_name!r}")
            pub_buf = ctypes.create_string_buffer(pub_size)
            priv_buf = ctypes.create_string_buffer(priv_size)
            pub_len = ctypes.c_size_t(pub_size)
            priv_len = ctypes.c_size_t(priv_size)
            if self.lib.EVP_PKEY_get_raw_public_key(pkey, pub_buf, ctypes.byref(pub_len)) <= 0:
                raise RuntimeError("EVP_PKEY_get_raw_public_key failed")
            if self.lib.EVP_PKEY_get_raw_private_key(pkey, priv_buf, ctypes.byref(priv_len)) <= 0:
                raise RuntimeError("EVP_PKEY_get_raw_private_key failed")
            return pub_buf.raw[: pub_len.value], priv_buf.raw[: priv_len.value]
        finally:
            if pkey:
                self.lib.EVP_PKEY_free(pkey)
            self.lib.EVP_PKEY_CTX_free(ctx)

    def mlkem768_encaps(self, ek1184: bytes) -> tuple[bytes, bytes]:
        validate_mlkem768_ek(ek1184)
        pkey = self.lib.EVP_PKEY_new_raw_public_key_ex(None, b"ML-KEM-768", None, ek1184, len(ek1184))
        if not pkey:
            raise ValueError("OpenSSL rejected ML-KEM-768 public key")
        ctx = self.lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        try:
            if not ctx or self.lib.EVP_PKEY_encapsulate_init(ctx, None) <= 0:
                raise RuntimeError("EVP_PKEY_encapsulate_init failed")
            ct_buf = ctypes.create_string_buffer(MLKEM768_CT_BYTES)
            ss_buf = ctypes.create_string_buffer(MLKEM768_SS_BYTES)
            ct_len = ctypes.c_size_t(MLKEM768_CT_BYTES)
            ss_len = ctypes.c_size_t(MLKEM768_SS_BYTES)
            if self.lib.EVP_PKEY_encapsulate(
                ctx, ct_buf, ctypes.byref(ct_len), ss_buf, ctypes.byref(ss_len)
            ) <= 0:
                raise RuntimeError("EVP_PKEY_encapsulate failed")
            return ss_buf.raw[: ss_len.value], ct_buf.raw[: ct_len.value]
        finally:
            if ctx:
                self.lib.EVP_PKEY_CTX_free(ctx)
            self.lib.EVP_PKEY_free(pkey)

    def mlkem768_decaps(self, dk2400: bytes, ct1088: bytes) -> bytes:
        if len(dk2400) != MLKEM768_DK_BYTES or len(ct1088) != MLKEM768_CT_BYTES:
            raise ValueError("invalid ML-KEM-768 dk or ct length")
        pkey = self.lib.EVP_PKEY_new_raw_private_key_ex(None, b"ML-KEM-768", None, dk2400, len(dk2400))
        if not pkey:
            raise ValueError("OpenSSL rejected ML-KEM-768 private key")
        ctx = self.lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        try:
            if not ctx or self.lib.EVP_PKEY_decapsulate_init(ctx, None) <= 0:
                raise RuntimeError("EVP_PKEY_decapsulate_init failed")
            ss_buf = ctypes.create_string_buffer(MLKEM768_SS_BYTES)
            ss_len = ctypes.c_size_t(MLKEM768_SS_BYTES)
            if self.lib.EVP_PKEY_decapsulate(
                ctx, ss_buf, ctypes.byref(ss_len), ct1088, len(ct1088)
            ) <= 0:
                raise EnvelopeAuthenticationError("EVP_PKEY_decapsulate failed")
            return ss_buf.raw[: ss_len.value]
        finally:
            if ctx:
                self.lib.EVP_PKEY_CTX_free(ctx)
            self.lib.EVP_PKEY_free(pkey)

    def x25519_derive(self, sk32: bytes, peer_pk32: bytes) -> bytes:
        priv = self.lib.EVP_PKEY_new_raw_private_key_ex(None, b"X25519", None, sk32, 32)
        pub = self.lib.EVP_PKEY_new_raw_public_key_ex(None, b"X25519", None, peer_pk32, 32)
        if not priv or not pub:
            if priv:
                self.lib.EVP_PKEY_free(priv)
            if pub:
                self.lib.EVP_PKEY_free(pub)
            raise EnvelopeAuthenticationError("invalid X25519 key bytes")
        ctx = self.lib.EVP_PKEY_CTX_new_from_pkey(None, priv, None)
        try:
            if (
                not ctx
                or self.lib.EVP_PKEY_derive_init(ctx) <= 0
                or self.lib.EVP_PKEY_derive_set_peer(ctx, pub) <= 0
            ):
                raise EnvelopeAuthenticationError("X25519 derive init failed")
            ss_buf = ctypes.create_string_buffer(32)
            ss_len = ctypes.c_size_t(32)
            if self.lib.EVP_PKEY_derive(ctx, ss_buf, ctypes.byref(ss_len)) <= 0:
                raise EnvelopeAuthenticationError("X25519 low-order point or derive failure")
            return ss_buf.raw[: ss_len.value]
        finally:
            if ctx:
                self.lib.EVP_PKEY_CTX_free(ctx)
            self.lib.EVP_PKEY_free(priv)
            self.lib.EVP_PKEY_free(pub)

    def aes256_gcm_encrypt(
        self, key32: bytes, nonce12: bytes, plaintext: bytes, aad: bytes
    ) -> tuple[bytes, bytes]:
        ctx = self.lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise RuntimeError("EVP_CIPHER_CTX_new failed")
        try:
            cipher = self.lib.EVP_aes_256_gcm()
            if self.lib.EVP_EncryptInit_ex(ctx, cipher, None, None, None) <= 0:
                raise RuntimeError("EVP_EncryptInit_ex cipher failed")
            if self.lib.EVP_CIPHER_CTX_ctrl(ctx, self.EVP_CTRL_GCM_SET_IVLEN, len(nonce12), None) <= 0:
                raise RuntimeError("EVP_CTRL_GCM_SET_IVLEN failed")
            if self.lib.EVP_EncryptInit_ex(ctx, None, None, key32, nonce12) <= 0:
                raise RuntimeError("EVP_EncryptInit_ex key/iv failed")
            out_len = ctypes.c_int(0)
            if aad:
                if self.lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) <= 0:
                    raise RuntimeError("EVP_EncryptUpdate AAD failed")
            ct_buf = ctypes.create_string_buffer(len(plaintext) + 16)
            total = 0
            if plaintext:
                if self.lib.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(out_len), plaintext, len(plaintext)) <= 0:
                    raise RuntimeError("EVP_EncryptUpdate body failed")
                total += out_len.value
            fin_buf = ctypes.create_string_buffer(16)
            if self.lib.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(out_len)) <= 0:
                raise RuntimeError("EVP_EncryptFinal_ex failed")
            tag_buf = ctypes.create_string_buffer(16)
            if self.lib.EVP_CIPHER_CTX_ctrl(ctx, self.EVP_CTRL_GCM_GET_TAG, 16, ctypes.cast(tag_buf, ctypes.c_void_p)) <= 0:
                raise RuntimeError("EVP_CTRL_GCM_GET_TAG failed")
            return ct_buf.raw[:total] + fin_buf.raw[: out_len.value], tag_buf.raw[:16]
        finally:
            self.lib.EVP_CIPHER_CTX_free(ctx)

    def aes256_gcm_decrypt(
        self, key32: bytes, nonce12: bytes, ciphertext: bytes, tag16: bytes, aad: bytes
    ) -> bytes:
        ctx = self.lib.EVP_CIPHER_CTX_new()
        if not ctx:
            raise RuntimeError("EVP_CIPHER_CTX_new failed")
        try:
            cipher = self.lib.EVP_aes_256_gcm()
            if self.lib.EVP_DecryptInit_ex(ctx, cipher, None, None, None) <= 0:
                raise EnvelopeAuthenticationError("EVP_DecryptInit_ex failed")
            if self.lib.EVP_CIPHER_CTX_ctrl(ctx, self.EVP_CTRL_GCM_SET_IVLEN, len(nonce12), None) <= 0:
                raise EnvelopeAuthenticationError("EVP_CTRL_GCM_SET_IVLEN failed")
            if self.lib.EVP_DecryptInit_ex(ctx, None, None, key32, nonce12) <= 0:
                raise EnvelopeAuthenticationError("EVP_DecryptInit_ex key/iv failed")
            out_len = ctypes.c_int(0)
            if aad:
                if self.lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) <= 0:
                    raise EnvelopeAuthenticationError("EVP_DecryptUpdate AAD failed")
            pt_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
            total = 0
            if ciphertext:
                if self.lib.EVP_DecryptUpdate(ctx, pt_buf, ctypes.byref(out_len), ciphertext, len(ciphertext)) <= 0:
                    raise EnvelopeAuthenticationError("EVP_DecryptUpdate body failed")
                total += out_len.value
            tag_mut = ctypes.create_string_buffer(tag16, 16)
            if self.lib.EVP_CIPHER_CTX_ctrl(ctx, self.EVP_CTRL_GCM_SET_TAG, 16, ctypes.cast(tag_mut, ctypes.c_void_p)) <= 0:
                raise EnvelopeAuthenticationError("EVP_CTRL_GCM_SET_TAG failed")
            fin_buf = ctypes.create_string_buffer(16)
            if self.lib.EVP_DecryptFinal_ex(ctx, fin_buf, ctypes.byref(out_len)) <= 0:
                raise EnvelopeAuthenticationError("AES-256-GCM authentication tag or KEM rejection")
            return pt_buf.raw[:total] + fin_buf.raw[: out_len.value]
        finally:
            self.lib.EVP_CIPHER_CTX_free(ctx)


try:
    _OPENSSL: _OpenSSL35Backend | None = _OpenSSL35Backend()
except Exception:
    _OPENSSL = None


def _select_backend(backend: str) -> str:
    if backend == "auto":
        return "openssl" if _OPENSSL is not None else "pure_python"
    if backend == "openssl":
        if _OPENSSL is None:
            raise RuntimeError("OpenSSL 3.5 backend requested but unavailable")
        return "openssl"
    if backend == "pure_python":
        return "pure_python"
    raise ValueError(f"unknown backend {backend!r}")


# ---------------------------------------------------------------------------
# Hybrid Key Generation, Combiner KDF, and Envelope Seal / Open
# ---------------------------------------------------------------------------


def generate_hybrid_keypair(
    *, backend: str = "auto", seed96: bytes | None = None
) -> HybridKeyPair:
    """Generate composite `X25519 + FIPS 203 ML-KEM-768` keypair."""
    mode = _select_backend(backend)
    if seed96 is not None:
        if len(seed96) != 96:
            raise ValueError("seed96 must be 96 bytes (x25519_sk32 || mlkem_d32 || mlkem_z32)")
        x_sk = seed96[:32]
        x_pk = x25519_pubkey_pure(x_sk)
        ek, dk = mlkem768_keygen_internal(seed96[32:64], seed96[64:96])
        return HybridKeyPair(x25519_sk=x_sk, x25519_pk=x_pk, mlkem768_dk=dk, mlkem768_ek=ek)

    if mode == "openssl":
        assert _OPENSSL is not None
        x_pk, x_sk = _OPENSSL.keygen_raw(b"X25519", X25519_PK_BYTES, X25519_SK_BYTES)
        ek, dk = _OPENSSL.keygen_raw(b"ML-KEM-768", MLKEM768_EK_BYTES, MLKEM768_DK_BYTES)
        return HybridKeyPair(x25519_sk=x_sk, x25519_pk=x_pk, mlkem768_dk=dk, mlkem768_ek=ek)

    x_sk = secrets.token_bytes(32)
    x_pk = x25519_pubkey_pure(x_sk)
    ek, dk = mlkem768_keygen_internal(secrets.token_bytes(32), secrets.token_bytes(32))
    return HybridKeyPair(x25519_sk=x_sk, x25519_pk=x_pk, mlkem768_dk=dk, mlkem768_ek=ek)


def derive_hybrid_keypair_from_seed(
    seed: bytes, *, domain: bytes = b"valun/pq-hybrid-identity/1:"
) -> HybridKeyPair:
    """Deterministically derive a `HybridKeyPair` (`X25519 + ML-KEM-768`) from a secret seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 32:
        raise ValueError("seed must be at least 32 bytes")
    seed96 = hashlib.shake_256(bytes(domain) + bytes(seed)).digest(96)
    return generate_hybrid_keypair(seed96=seed96)


def _derive_hybrid_aead_key(
    *,
    ss_mlkem32: bytes,
    ss_x25519_32: bytes,
    mode: int,
    ct_mlkem1088: bytes,
    eph_x25519_pk32: bytes,
    recipient_x25519_pk32: bytes,
    recipient_mlkem_ek1184: bytes,
    aad: bytes,
    state_dek32: bytes | None = None,
) -> bytes:
    """IND-CCA2 hybrid KEM combiner binding both secrets and full classical+PQ ciphertexts/keys."""
    if hmac.compare_digest(ss_x25519_32, b"\x00" * 32):
        raise EnvelopeAuthenticationError("RFC 7748 all-zero X25519 shared secret rejected")
    if state_dek32 is not None and len(state_dek32) != 32:
        raise ValueError("state_dek32 must be 32 bytes when provided")

    ek_digest = hashlib.sha3_256(recipient_mlkem_ek1184).digest()
    transcript = (
        b"valun-pq-hybrid-kem/v1:"
        + bytes([mode])
        + ct_mlkem1088
        + eph_x25519_pk32
        + recipient_x25519_pk32
        + ek_digest
    )
    salt = state_dek32 if state_dek32 is not None else bytes(32)
    ikm = ss_mlkem32 + ss_x25519_32 + hashlib.sha3_256(transcript).digest()
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    info = b"valun-pq-aead-aes256gcm/1:" + hashlib.sha256(aad).digest() + b"\x01"
    return hmac.new(prk, info, hashlib.sha256).digest()


def seal_hybrid_envelope(
    plaintext: bytes,
    recipient_x25519_pk: bytes,
    recipient_mlkem768_ek: bytes,
    *,
    aad: bytes = b"",
    mode: int = MODE_INGRESS,
    state_dek32: bytes | None = None,
    backend: str = "auto",
) -> bytes:
    """Seal arbitrary bytes inside a `VALUNPQ1` Hybrid `X25519 + ML-KEM-768` + `AES-256-GCM` envelope."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")
    if not isinstance(recipient_x25519_pk, (bytes, bytearray)) or len(recipient_x25519_pk) != 32:
        raise ValueError("recipient_x25519_pk must be 32 bytes")
    validate_mlkem768_ek(recipient_mlkem768_ek)
    if mode not in (MODE_INGRESS, MODE_SQLITE_SNAPSHOT):
        raise ValueError(f"unsupported envelope mode: {mode}")

    eng = _select_backend(backend)
    nonce12 = secrets.token_bytes(AESGCM_NONCE_BYTES)

    if eng == "openssl":
        assert _OPENSSL is not None
        eph_x_pk, eph_x_sk = _OPENSSL.keygen_raw(b"X25519", 32, 32)
        ss_x25519 = _OPENSSL.x25519_derive(eph_x_sk, bytes(recipient_x25519_pk))
        ss_mlkem, ct_mlkem = _OPENSSL.mlkem768_encaps(bytes(recipient_mlkem768_ek))
    else:
        eph_x_sk = secrets.token_bytes(32)
        eph_x_pk = x25519_pubkey_pure(eph_x_sk)
        ss_x25519 = x25519_scalar_mult_pure(eph_x_sk, bytes(recipient_x25519_pk))
        ss_mlkem, ct_mlkem = mlkem768_encaps_internal(
            bytes(recipient_mlkem768_ek), secrets.token_bytes(32)
        )

    aead_key = _derive_hybrid_aead_key(
        ss_mlkem32=ss_mlkem,
        ss_x25519_32=ss_x25519,
        mode=mode,
        ct_mlkem1088=ct_mlkem,
        eph_x25519_pk32=eph_x_pk,
        recipient_x25519_pk32=bytes(recipient_x25519_pk),
        recipient_mlkem_ek1184=bytes(recipient_mlkem768_ek),
        aad=bytes(aad),
        state_dek32=state_dek32,
    )

    header = ENVELOPE_MAGIC + bytes([mode]) + eph_x_pk + ct_mlkem + nonce12
    full_aad = header + bytes(aad)

    if eng == "openssl":
        assert _OPENSSL is not None
        ct_body, tag16 = _OPENSSL.aes256_gcm_encrypt(aead_key, nonce12, bytes(plaintext), full_aad)
    else:
        ct_body, tag16 = aes256_gcm_encrypt_pure(aead_key, nonce12, bytes(plaintext), full_aad)

    return header + ct_body + tag16


def open_hybrid_envelope(
    envelope: bytes,
    keypair: HybridKeyPair,
    *,
    aad: bytes = b"",
    expected_mode: int | None = None,
    state_dek32: bytes | None = None,
    backend: str = "auto",
) -> bytes:
    """Open and authenticate a `VALUNPQ1` Hybrid `X25519 + ML-KEM-768` envelope (strictly fail-closed)."""
    if not isinstance(envelope, (bytes, bytearray)) or len(envelope) < ENVELOPE_OVERHEAD_BYTES:
        raise EnvelopeAuthenticationError("Envelope truncated or invalid header length")
    raw = bytes(envelope)
    if not hmac.compare_digest(raw[:8], ENVELOPE_MAGIC):
        raise EnvelopeAuthenticationError("Invalid VALUNPQ1 envelope magic")

    mode = raw[8]
    if mode not in (MODE_INGRESS, MODE_SQLITE_SNAPSHOT):
        raise EnvelopeAuthenticationError("Invalid VALUNPQ1 mode byte")
    if expected_mode is not None and mode != expected_mode:
        raise EnvelopeAuthenticationError("Envelope mode mismatch (cross-context replay rejected)")

    eph_x_pk = raw[9:41]
    ct_mlkem = raw[41 : 41 + MLKEM768_CT_BYTES]
    nonce12 = raw[41 + MLKEM768_CT_BYTES : ENVELOPE_HEADER_BYTES]
    header = raw[:ENVELOPE_HEADER_BYTES]
    ct_body = raw[ENVELOPE_HEADER_BYTES:-AESGCM_TAG_BYTES]
    tag16 = raw[-AESGCM_TAG_BYTES:]

    eng = _select_backend(backend)
    if eng == "openssl":
        assert _OPENSSL is not None
        ss_x25519 = _OPENSSL.x25519_derive(keypair.x25519_sk, eph_x_pk)
        ss_mlkem = _OPENSSL.mlkem768_decaps(keypair.mlkem768_dk, ct_mlkem)
    else:
        ss_x25519 = x25519_scalar_mult_pure(keypair.x25519_sk, eph_x_pk)
        ss_mlkem = mlkem768_decaps_internal(keypair.mlkem768_dk, ct_mlkem)

    aead_key = _derive_hybrid_aead_key(
        ss_mlkem32=ss_mlkem,
        ss_x25519_32=ss_x25519,
        mode=mode,
        ct_mlkem1088=ct_mlkem,
        eph_x25519_pk32=eph_x_pk,
        recipient_x25519_pk32=keypair.x25519_pk,
        recipient_mlkem_ek1184=keypair.mlkem768_ek,
        aad=bytes(aad),
        state_dek32=state_dek32,
    )

    full_aad = header + bytes(aad)
    if eng == "openssl":
        assert _OPENSSL is not None
        return _OPENSSL.aes256_gcm_decrypt(aead_key, nonce12, ct_body, tag16, full_aad)
    return aes256_gcm_decrypt_pure(aead_key, nonce12, ct_body, tag16, full_aad)


# ---------------------------------------------------------------------------
# High-Level Enclave Ingress & Sealed SQLite `valun.db.enc` Snapshot Helpers
# ---------------------------------------------------------------------------


def seal_ingress_payload(
    payload: dict[str, Any] | bytes,
    recipient_x25519_pk: bytes,
    recipient_mlkem768_ek: bytes,
    *,
    route: str = "/p2p/clear",
    backend: str = "auto",
) -> bytes:
    body = (
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if isinstance(payload, dict)
        else bytes(payload)
    )
    route_aad = f"valun-enclave-ingress/1:{route}".encode("utf-8")
    return seal_hybrid_envelope(
        body,
        recipient_x25519_pk,
        recipient_mlkem768_ek,
        aad=route_aad,
        mode=MODE_INGRESS,
        backend=backend,
    )


def open_ingress_payload(
    envelope: bytes,
    keypair: HybridKeyPair,
    *,
    route: str = "/p2p/clear",
    backend: str = "auto",
) -> bytes:
    route_aad = f"valun-enclave-ingress/1:{route}".encode("utf-8")
    return open_hybrid_envelope(
        envelope,
        keypair,
        aad=route_aad,
        expected_mode=MODE_INGRESS,
        backend=backend,
    )


def seal_sqlite_snapshot_pq(
    src_db_path: os.PathLike[str] | str,
    recipient: HybridKeyPair | tuple[bytes, bytes] | bytes | str,
    *,
    public_url: str = "https://enclave.valun.tech",
    state_dek32: bytes | None = None,
    backend: str = "auto",
) -> bytes:
    """In-memory SQLite online backup (`kms_seal.py` pattern) wrapped in `X25519 + ML-KEM-768`."""
    if isinstance(recipient, HybridKeyPair):
        rx_pk, r_ek = recipient.x25519_pk, recipient.mlkem768_ek
    elif isinstance(recipient, (bytes, bytearray, str)):
        rx_pk, r_ek = split_composite_pubkey(recipient)
    else:
        rx_pk, r_ek = recipient

    uri = pathlib.Path(src_db_path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as src:
        with closing(sqlite3.connect(":memory:")) as dst:
            src.backup(dst)
            raw_db = dst.serialize()

    aad = f"valun-enclave-sqlite-pq/1:{public_url}".encode("utf-8")
    return seal_hybrid_envelope(
        raw_db,
        rx_pk,
        r_ek,
        aad=aad,
        mode=MODE_SQLITE_SNAPSHOT,
        state_dek32=state_dek32,
        backend=backend,
    )


def restore_sqlite_snapshot_pq(
    envelope: bytes,
    dst_db_path: os.PathLike[str] | str,
    keypair: HybridKeyPair,
    *,
    public_url: str = "https://enclave.valun.tech",
    state_dek32: bytes | None = None,
    backend: str = "auto",
) -> None:
    """Fail-closed restore of `valun.db.enc`: authenticates PQ KEM + GCM tag BEFORE writing disk."""
    aad = f"valun-enclave-sqlite-pq/1:{public_url}".encode("utf-8")
    data = open_hybrid_envelope(
        envelope,
        keypair,
        aad=aad,
        expected_mode=MODE_SQLITE_SNAPSHOT,
        state_dek32=state_dek32,
        backend=backend,
    )
    if not data.startswith(b"SQLite format 3\x00"):
        raise EnvelopeAuthenticationError("Decrypted payload is not a valid SQLite 3 database")

    dst = pathlib.Path(dst_db_path)
    fd, tmp_name = tempfile.mkstemp(dir=dst.parent, prefix=".valun-pq-restore-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, dst)
    finally:
        pathlib.Path(tmp_name).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Cross-Backend FIPS 203 Verification & Microsecond Benchmarks
# ---------------------------------------------------------------------------


def cross_verify_fips203_backends() -> dict[str, Any]:
    """Prove bidirectional byte-for-byte FIPS 203 parity between pure-Python and OpenSSL 3.5 C."""
    if _OPENSSL is None:
        raise RuntimeError("OpenSSL 3.5 C backend required for cross-engine KAT")

    # Direction 1: OpenSSL 3.5 keygen -> Pure-Python FIPS 203 encaps -> OpenSSL 3.5 decaps
    ek_ossl, dk_ossl = _OPENSSL.keygen_raw(b"ML-KEM-768", MLKEM768_EK_BYTES, MLKEM768_DK_BYTES)
    ss_pure_1, ct_pure_1 = mlkem768_encaps_internal(ek_ossl, secrets.token_bytes(32))
    ss_ossl_1 = _OPENSSL.mlkem768_decaps(dk_ossl, ct_pure_1)

    # Direction 2: Pure-Python FIPS 203 keygen -> OpenSSL 3.5 encaps -> Pure-Python FIPS 203 decaps
    ek_pure, dk_pure = mlkem768_keygen_internal(secrets.token_bytes(32), secrets.token_bytes(32))
    ss_ossl_2, ct_ossl_2 = _OPENSSL.mlkem768_encaps(ek_pure)
    ss_pure_2 = mlkem768_decaps_internal(dk_pure, ct_ossl_2)

    # Direction 3: Full hybrid envelope cross-backend seal & open (both directions)
    kp_pure = generate_hybrid_keypair(backend="pure_python")
    env_from_ossl = seal_ingress_payload(
        b"valun-cross-engine-kat", kp_pure.x25519_pk, kp_pure.mlkem768_ek, backend="openssl"
    )
    pt_by_pure = open_ingress_payload(env_from_ossl, kp_pure, backend="pure_python")

    kp_ossl = generate_hybrid_keypair(backend="openssl")
    env_from_pure = seal_ingress_payload(
        b"valun-cross-engine-kat-2", kp_ossl.x25519_pk, kp_ossl.mlkem768_ek, backend="pure_python"
    )
    pt_by_ossl = open_ingress_payload(env_from_pure, kp_ossl, backend="openssl")

    return {
        "openssl_version": _OPENSSL.version,
        "pure_to_openssl_match": ss_pure_1 == ss_ossl_1,
        "openssl_to_pure_match": ss_ossl_2 == ss_pure_2,
        "envelope_ossl_to_pure_ok": pt_by_pure == b"valun-cross-engine-kat",
        "envelope_pure_to_ossl_ok": pt_by_ossl == b"valun-cross-engine-kat-2",
    }


def benchmark_hybrid_envelope(*, iterations: int = 200) -> dict[str, Any]:
    """Benchmark exact ciphertext expansion & microsecond overhead for ingress + SQLite snapshots."""
    kp = generate_hybrid_keypair(backend="openssl")
    sample_ingress = json.dumps(
        {
            "protocol": "x402",
            "session": "f19d08a4c273e150",
            "merchant": "acceptance-house-alpha",
            "face_nanoerg": 50_000_000,
            "maturity_height": 1_945_000,
        },
        separators=(",", ":"),
    ).encode("utf-8")

    # Warmup
    w_env = seal_ingress_payload(sample_ingress, kp.x25519_pk, kp.mlkem768_ek, backend="openssl")
    _ = open_ingress_payload(w_env, kp, backend="openssl")

    t0 = time.perf_counter()
    envelopes: list[bytes] = []
    for _ in range(iterations):
        envelopes.append(
            seal_ingress_payload(sample_ingress, kp.x25519_pk, kp.mlkem768_ek, backend="openssl")
        )
    seal_us = ((time.perf_counter() - t0) * 1_000_000.0) / iterations

    t1 = time.perf_counter()
    for env in envelopes:
        out = open_ingress_payload(env, kp, backend="openssl")
        if out != sample_ingress:
            raise RuntimeError("benchmark roundtrip mismatch")
    open_us = ((time.perf_counter() - t1) * 1_000_000.0) / iterations

    # Pure-Python reference benchmark (10 iterations)
    pure_iters = 10
    tp0 = time.perf_counter()
    for _ in range(pure_iters):
        pe = seal_ingress_payload(sample_ingress, kp.x25519_pk, kp.mlkem768_ek, backend="pure_python")
        po = open_ingress_payload(pe, kp, backend="pure_python")
        if po != sample_ingress:
            raise RuntimeError("pure-python benchmark mismatch")
    pure_rt_ms = ((time.perf_counter() - tp0) * 1000.0) / pure_iters

    # SQLite `valun.db.enc` snapshot benchmark
    with tempfile.TemporaryDirectory(prefix="valun-pq-bench-") as td:
        td_path = pathlib.Path(td)
        db_path = td_path / "valun.db"
        restored_path = td_path / "valun.restored.db"
        conn = sqlite3.connect(db_path)
        conn.execute(
            "CREATE TABLE bills (id TEXT PRIMARY KEY, drawer TEXT, face INTEGER, spec_hash BLOB)"
        )
        for idx in range(64):
            conn.execute(
                "INSERT INTO bills VALUES (?, ?, ?, ?)",
                (f"bill-{idx:04d}", "merchant-hndl-protected", 25_000_000, os.urandom(32)),
            )
        conn.commit()
        conn.close()
        raw_sqlite_bytes = db_path.stat().st_size
        dek = hashlib.sha256(b"bench-node-seed-dek").digest()

        snap_iters = 20
        ts0 = time.perf_counter()
        sealed_db = b""
        for _ in range(snap_iters):
            sealed_db = seal_sqlite_snapshot_pq(
                db_path, kp, state_dek32=dek, backend="openssl"
            )
            restore_sqlite_snapshot_pq(
                sealed_db, restored_path, kp, state_dek32=dek, backend="openssl"
            )
        sqlite_rt_us = ((time.perf_counter() - ts0) * 1_000_000.0) / snap_iters

    return {
        "openssl_version": _OPENSSL.version if _OPENSSL else "unavailable",
        "composite_public_key_bytes": COMPOSITE_PUBKEY_BYTES,
        "x25519_ephemeral_pk_bytes": X25519_PK_BYTES,
        "mlkem768_ciphertext_bytes": MLKEM768_CT_BYTES,
        "envelope_overhead_bytes": len(w_env) - len(sample_ingress),
        "pq_delta_over_aesgcm_bytes": (len(w_env) - len(sample_ingress)) - KMS_SEAL_CLASSICAL_OVERHEAD_BYTES,
        "pq_delta_over_x25519_ecies_bytes": MLKEM768_CT_BYTES,
        "ingress_plaintext_bytes": len(sample_ingress),
        "ingress_sealed_bytes": len(w_env),
        "sqlite_raw_bytes": raw_sqlite_bytes,
        "sqlite_sealed_bytes": len(sealed_db),
        "openssl_Backend_seal_us": round(seal_us, 2),
        "openssl_Backend_open_us": round(open_us, 2),
        "openssl_roundtrip_us": round(seal_us + open_us, 2),
        "pure_python_roundtrip_ms": round(pure_rt_ms, 2),
        "sqlite_snapshot_roundtrip_us": round(sqlite_rt_us, 2),
        "l1_ergoscript_byte_delta": 0,
    }


def main() -> int:
    cross = cross_verify_fips203_backends()
    bench = benchmark_hybrid_envelope(iterations=200)
    print(json.dumps({"cross_verification": cross, "benchmarks": bench}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
