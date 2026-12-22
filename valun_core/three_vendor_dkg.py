"""Zero-Dependency 3-Vendor Zero-Trust Mutual-Attestation DKG & Hardware Admission Gate.

Pure Python standard-library + first-party (`valun_core.schnorr`) implementation of the
Wave 5 cross-cloud heterogeneous hardware mutual-attestation DKG across:
  - D1 (`GCP_INTEL_TDX`): GCP Confidential Space OIDC RS256 (`eat_nonce`) + Intel TDX
    DCAP Quote v4 (`MRTD`, `RTMR0..3`, `REPORTDATA`, QE report & PCK PEM X.509 chain).
  - D2 (`GCP_AMD_SEV_SNP`): GCP Confidential Space OIDC RS256 (`eat_nonce`) + AMD Milan
    1,184 B `SNP_REPORT` (`VCEK P-384 -> Milan ASK -> AMD ARK` X.509 chain + VCEK OIDs).
  - D3 (`AWS_NITRO_ENCLAVE`): `/dev/nsm` deterministic CBOR `COSE_Sign1` `ES384` ->
    AWS Nitro Root-G1 CA (`PCR0/1/2/8`, `nonce`, `public_key`, `user_data`).

Zero third-party pip packages are imported anywhere in this module:
  - Pure-Python RFC 8032 Ed25519 (signed `RELEASE_MEASUREMENTS.json` verification)
  - Pure-Python RFC 8017 RSA-2048 PKCS#1 v1.5 RS256 (sign & verify)
  - Pure-Python Short-Weierstrass ECDSA & ECDH over `secp256k1`, `NIST P-256`, `NIST P-384`
  - Pure-Python RFC 5280 ASN.1 DER X.509 v3 certificate builder, parser, PEM codec & verifier
  - Pure-Python RFC 5869 HKDF-SHA256 & RFC 8439 ChaCha20-Poly1305 AEAD
  - Deterministic RFC 7049 length-first CBOR (`COSE_Sign1` / Nitro NSM profile)
  - 2-Round Commit-Reveal Feldman DKG with AEAD-encrypted ECDH shares binding all three
    `evidenceDigest32[1..3]` values into the 434 B `"F2/roster/"` context + 2-of-3 FROST
    receipts verified via `valun_core.schnorr.schnorr_verify`.

Honest scope note:
  Synthetic provider constructors (`Authority.make`, `RsaPrivateKey.generate`, `tdx_issue`,
  `snp_issue`, `nitro_issue`) exist for offline conformance and adversarial mutation testing
  (36/36 operator-injection rejections). Live production verification MUST pin real hardware
  vendor Root CAs (Intel SGX/TDX Root CA, AMD Milan ARK, AWS Nitro Root-G1 CA) and live
  Google Confidential Space OIDC JWKS keys.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP
import fnmatch
from hashlib import blake2b, sha1, sha256, sha384, sha512
import hmac
from itertools import combinations, count, product
import json
import math
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import sys
from time import perf_counter_ns
from typing import Any

from .schnorr import hedged_nonce_scalar, schnorr_verify


# ---------------------------------------------------------------------------
# Protocol Constants & Error Types
# ---------------------------------------------------------------------------

UTC = timezone.utc

IDS: tuple[int, int, int] = (1, 2, 3)
HW: dict[int, str] = {
    1: "GCP_INTEL_TDX",
    2: "GCP_AMD_SEV_SNP",
    3: "AWS_NITRO_ENCLAVE",
}
ISS = "https://confidentialcomputing.googleapis.com"
AUD = "https://enclave.valun.tech/dkg/1"
HEADER: dict[str, str] = {"alg": "RS256", "kid": "offline-google", "typ": "JWT"}

RELEASE_PUBLIC = "d24862403695830f8f10216230e4a2cf2ecf3f5d5709610a4d2abbfec1a47192"
MANIFEST_RELPATH = "enclave/RELEASE_MEASUREMENTS.json"
INPUTS: tuple[str, ...] = (
    "enclave/Dockerfile.enclave",
    "enclave/build_reproducible.sh",
    "enclave/enclave_entrypoint.py",
    "enclave/kms_seal.py",
    "enclave/tee_attestation.py",
    "enclave/verify_attestation.py",
    "infra/gcp-enclave/Caddyfile",
)
REQUIRED_STAGED_INPUTS: tuple[str, ...] = INPUTS + (
    "enclave/requirements-enclave.lock",
    "enclave/nipopow_verifier.mjs",
    "enclave/verify_attestation_browser.js",
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "valun_core/__init__.py",
    "valun_core/node.py",
    "valun_core/three_vendor_dkg.py",
    "valun_core/package_data/COMPILED_MANIFEST.json",
)

ROOTS: dict[int, str] = {
    1: "VendorRoot_GCP_TDX",
    2: "VendorRoot_AMD_SEV_SNP",
    3: "VendorRoot_AWS_Nitro_G1",
}

REQUIRED_CONFORMANCE_CASES: tuple[str, ...] = (
    "D3_independent_root",
    "D1_image",
    "D1_debug",
    "D2_second_tdx",
    "D1_old",
    "D3_other_channel",
    "D3_expired_leaf",
    "D3_cose_payload",
    "round_context",
    "tag",
    "opening",
    "partial_roster",
)

_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
_OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class Reject(ValueError):
    """Fail-closed admission or DKG protocol rejection."""


def check(ok: Any, reason: str) -> None:
    if not ok:
        raise Reject(reason)


def verify_call(reason: str, fn: Any, *args: Any) -> Any:
    try:
        return fn(*args)
    except Reject:
        raise
    except (ValueError, TypeError, KeyError, IndexError, ZeroDivisionError) as exc:
        raise Reject(reason) from exc


def h(b: bytes) -> bytes:
    return sha256(b).digest()


def h384(b: bytes) -> bytes:
    return sha384(b).digest()


def u(i: int) -> bytes:
    return bytes([i])


def be(x: int, n: int = 32) -> bytes:
    return x.to_bytes(n, "big")


def num(b: bytes) -> int:
    return int.from_bytes(b, "big")


def frame(b: bytes) -> bytes:
    return be(len(b), 4) + b


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def flip(b: bytes) -> bytes:
    return b[:-1] + u(b[-1] ^ 1)


def _utc_clock(clock: datetime | None = None) -> datetime:
    if clock is None:
        return datetime.now(UTC).replace(microsecond=0)
    if clock.tzinfo is None:
        return clock.replace(tzinfo=UTC, microsecond=0)
    return clock.astimezone(UTC).replace(microsecond=0)


# ---------------------------------------------------------------------------
# Strict JSON / Base64url / Compact JWT Helpers (self-contained, zero external deps)
# ---------------------------------------------------------------------------

def b64url_encode(raw: bytes) -> bytes:
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value) or len(value) % 4 == 1:
        raise ValueError("invalid unpadded base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=") != value.encode("ascii"):
        raise ValueError("noncanonical base64url")
    return raw


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate JSON member")
    return out


def _reject_json_constant(_: str) -> None:
    raise ValueError("invalid JSON number")


def _json_object(raw: bytes) -> dict[str, Any]:
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_pairs, parse_constant=_reject_json_constant)
    if not isinstance(obj, dict):
        raise ValueError("expected JSON object")
    return obj


def decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    if not isinstance(token, str) or token.count(".") != 2:
        raise ValueError("expected a compact three-part JWT")
    hdr_s, pay_s, sig_s = token.split(".")
    try:
        return _json_object(b64url_decode(hdr_s)), _json_object(b64url_decode(pay_s)), b64url_decode(sig_s)
    except RecursionError as exc:
        raise ValueError("JWT nesting too deep") from exc


# ---------------------------------------------------------------------------
# Deterministic Length-First CBOR Profile (AWS Nitro NSM / RFC 7049 §3.9)
# ---------------------------------------------------------------------------

def _cbor_head(major: int, value: int) -> bytes:
    if value < 24:
        return u(major * 32 + value)
    for idx, width in enumerate((1, 2, 4, 8)):
        if value < (1 << (8 * width)):
            return u(major * 32 + 24 + idx) + be(value, width)
    raise Reject("CBOR integer")


def cb(x: Any) -> bytes:
    if type(x) is int:
        return _cbor_head(0, x) if x >= 0 else _cbor_head(1, -1 - x)
    if type(x) is bytes:
        return _cbor_head(2, len(x)) + x
    if type(x) is str:
        raw = x.encode("utf-8")
        return _cbor_head(3, len(raw)) + raw
    if type(x) is list:
        return _cbor_head(4, len(x)) + b"".join(map(cb, x))
    if type(x) is dict:
        entries = sorted(((cb(k), cb(v)) for k, v in x.items()), key=lambda kv: (len(kv[0]), kv[0]))
        return _cbor_head(5, len(x)) + b"".join(k + v for k, v in entries)
    raise Reject("CBOR type")


def uncb(raw: bytes) -> Any:
    check(type(raw) is bytes and 0 < len(raw) <= 65536, "CBOR size")
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        check(pos + n <= len(raw), "CBOR bounds")
        pos += n
        return raw[pos - n : pos]

    def read(depth: int) -> Any:
        check(depth <= 10, "CBOR depth")
        major, arg = divmod(take(1)[0], 32)
        check(major <= 5 and arg <= 27, "CBOR profile")
        n = arg if arg < 24 else num(take(1 << (arg - 24)))
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            return take(n)
        if major == 3:
            return take(n).decode("utf-8")
        check(n <= 128, "CBOR count")
        if major == 4:
            return [read(depth + 1) for _ in range(n)]
        out: dict[Any, Any] = {}
        for _ in range(n):
            k = read(depth + 1)
            check(type(k) in (str, int) and k not in out, "CBOR key")
            out[k] = read(depth + 1)
        return out

    result = read(0)
    check(pos == len(raw) and cb(result) == raw, "CBOR canonical")
    return result


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519
# ---------------------------------------------------------------------------

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, -1, _ED_P)) % _ED_P
_ED_2D = (2 * _ED_D) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_ID = (0, 1, 1, 0)


def _ed_recover_x(y: int, sign: int) -> int:
    if y >= _ED_P:
        raise ValueError("Ed25519 non-canonical y")
    x2 = ((y * y - 1) * pow(_ED_D * y * y + 1, -1, _ED_P)) % _ED_P
    if x2 == 0:
        if sign:
            raise ValueError("Ed25519 zero x with sign bit")
        return 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        raise ValueError("Ed25519 point not on curve")
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
_ED_B: tuple[int, int, int, int] = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * _ED_2D * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    hh = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * hh) % _ED_P, (f * g) % _ED_P, (e * hh) % _ED_P)


def _ed_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = pt
    a = (x1 * x1) % _ED_P
    b = (y1 * y1) % _ED_P
    c = (2 * z1 * z1) % _ED_P
    hh = (a + b) % _ED_P
    e = (hh - ((x1 + y1) * (x1 + y1)) % _ED_P) % _ED_P
    g = (a - b) % _ED_P
    f = (c + g) % _ED_P
    return ((e * f) % _ED_P, (g * hh) % _ED_P, (f * g) % _ED_P, (e * hh) % _ED_P)


def _ed_mul(k: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    k %= _ED_L
    acc = _ED_ID
    addend = pt
    while k:
        if k & 1:
            acc = _ed_add(acc, addend)
        addend = _ed_double(addend)
        k >>= 1
    return acc


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    inv = pow(z, -1, _ED_P)
    ax, ay = (x * inv) % _ED_P, (y * inv) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_decode(raw32: bytes) -> tuple[int, int, int, int]:
    if type(raw32) is not bytes or len(raw32) != 32:
        raise ValueError("Ed25519 point must be 32 bytes")
    y = int.from_bytes(raw32, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _ed_recover_x(y, sign)
    return (x, y, 1, (x * y) % _ED_P)


def _ed_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    return (p1[0] * p2[2] - p2[0] * p1[2]) % _ED_P == 0 and (p1[1] * p2[2] - p2[1] * p1[2]) % _ED_P == 0


def ed25519_public_key(seed32: bytes) -> bytes:
    if type(seed32) is not bytes or len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = bytearray(sha512(seed32).digest())
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    s = int.from_bytes(digest[:32], "little")
    return _ed_encode(_ed_mul(s, _ED_B))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    if type(seed32) is not bytes or len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = bytearray(sha512(seed32).digest())
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    s = int.from_bytes(digest[:32], "little")
    prefix = bytes(digest[32:])
    pub = _ed_encode(_ed_mul(s, _ED_B))
    r = int.from_bytes(sha512(prefix + message).digest(), "little") % _ED_L
    r_bytes = _ed_encode(_ed_mul(r, _ED_B))
    k = int.from_bytes(sha512(r_bytes + pub + message).digest(), "little") % _ED_L
    sig_s = (r + k * s) % _ED_L
    return r_bytes + sig_s.to_bytes(32, "little")


def ed25519_verify(public_key32: bytes, signature64: bytes, message: bytes) -> None:
    """RFC 8032 strict Ed25519 verification. Raises ValueError on any invalid input or signature."""
    if type(public_key32) is not bytes or len(public_key32) != 32:
        raise ValueError("invalid Ed25519 public key length")
    if type(signature64) is not bytes or len(signature64) != 64:
        raise ValueError("invalid Ed25519 signature length")
    sig_s = int.from_bytes(signature64[32:], "little")
    if sig_s >= _ED_L:
        raise ValueError("non-canonical Ed25519 S scalar")
    pub_pt = _ed_decode(public_key32)
    r_pt = _ed_decode(signature64[:32])
    k = int.from_bytes(sha512(signature64[:32] + public_key32 + message).digest(), "little") % _ED_L
    # Shamir's trick for checking [S]B == R + [k]A
    lhs = _ed_mul(sig_s, _ED_B)
    rhs = _ed_add(r_pt, _ed_mul(k, pub_pt))
    if not _ed_equal(lhs, rhs):
        raise ValueError("invalid Ed25519 signature")


# ---------------------------------------------------------------------------
# Pure-Python RFC 8017 RSA-2048 PKCS#1 v1.5 RS256
# ---------------------------------------------------------------------------

_SMALL_PRIMES: tuple[int, ...] = tuple(
    p for p in range(3, 2000, 2) if all(p % d != 0 for d in range(3, int(p**0.5) + 1, 2))
)


def _is_probable_prime(n: int, rounds: int = 24) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    r = 0
    while (d & 1) == 0:
        d >>= 1
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits: int) -> int:
    # Setting the top two bits ensures p*q has exact bit_length == 2 * bits.
    top_mask = 3 << (bits - 2)
    while True:
        cand = secrets.randbits(bits) | top_mask | 1
        if _is_probable_prime(cand):
            return cand


@dataclass(frozen=True)
class RsaPublicKey:
    n: int
    e: int = 65537

    @property
    def key_size(self) -> int:
        return self.n.bit_length()

    def verify_rs256(self, signature: bytes, message: bytes) -> None:
        if type(signature) is not bytes or type(message) is not bytes:
            raise ValueError("RS256 expects bytes")
        if self.n.bit_length() < 2048 or self.e < 3 or (self.e & 1) == 0:
            raise ValueError("invalid RSA key parameters")
        k = (self.n.bit_length() + 7) // 8
        if len(signature) != k:
            raise ValueError("invalid RS256 signature length")
        s = int.from_bytes(signature, "big")
        if not (0 <= s < self.n):
            raise ValueError("RS256 signature representative out of range")
        em = pow(s, self.e, self.n).to_bytes(k, "big")
        t = _SHA256_DER_PREFIX + sha256(message).digest()
        if k < len(t) + 11:
            raise ValueError("RSA modulus too short")
        expected = b"\x00\x01" + (b"\xff" * (k - len(t) - 3)) + b"\x00" + t
        if not hmac.compare_digest(em, expected):
            raise ValueError("invalid RS256 signature")


@dataclass(frozen=True)
class RsaPrivateKey:
    p: int
    q: int
    e: int = 65537

    @property
    def n(self) -> int:
        return self.p * self.q

    @property
    def key_size(self) -> int:
        return self.n.bit_length()

    def public_key(self) -> RsaPublicKey:
        return RsaPublicKey(self.n, self.e)

    def sign_rs256(self, message: bytes) -> bytes:
        k = (self.n.bit_length() + 7) // 8
        t = _SHA256_DER_PREFIX + sha256(message).digest()
        em = b"\x00\x01" + (b"\xff" * (k - len(t) - 3)) + b"\x00" + t
        m = int.from_bytes(em, "big")
        dp = pow(self.e, -1, self.p - 1)
        dq = pow(self.e, -1, self.q - 1)
        qinv = pow(self.q, -1, self.p)
        m1 = pow(m, dp, self.p)
        m2 = pow(m, dq, self.q)
        h_val = ((m1 - m2) * qinv) % self.p
        sig_int = m2 + self.q * h_val
        return sig_int.to_bytes(k, "big")

    @classmethod
    def from_primes(cls, p: int, q: int, e: int = 65537) -> RsaPrivateKey:
        if p == q or math.gcd(e, (p - 1) * (q - 1)) != 1:
            raise ValueError("invalid RSA primes")
        return cls(p, q, e)

    @classmethod
    def generate(cls, bits: int = 2048, e: int = 65537) -> RsaPrivateKey:
        if bits < 2048 or bits % 2 != 0:
            raise ValueError("RSA key size must be an even integer >= 2048")
        half = bits // 2
        while True:
            p = _random_prime(half)
            q = _random_prime(half)
            if p != q and (p * q).bit_length() == bits and math.gcd(e, (p - 1) * (q - 1)) == 1:
                return cls(p, q, e)


# ---------------------------------------------------------------------------
# Pure-Python Short-Weierstrass Curves (`secp256k1`, `NIST P-256`, `NIST P-384`)
# ---------------------------------------------------------------------------

Point = tuple[int, int] | None


class EllipticCurve:
    """Short-Weierstrass prime-field curve y^2 = x^3 + a*x + b (mod p), p == 3 (mod 4)."""

    def __init__(
        self,
        name: str,
        oid: str,
        p: int,
        a: int,
        b: int,
        n: int,
        gx: int,
        gy: int,
        hash_name: str,
    ) -> None:
        self.name = name
        self.oid = oid
        self.p = p
        self.a = a % p
        self.b = b % p
        self.n = n
        self.g: tuple[int, int] = (gx, gy)
        self.size = (p.bit_length() + 7) // 8
        self.key_size = p.bit_length()
        self.hash_name = hash_name
        self._a_is_zero = self.a == 0
        self._a_is_minus_3 = self.a == (p - 3)
        self._base_table: list[tuple[int, int] | None] | None = None

    def _hash_digest(self, msg: bytes) -> bytes:
        return sha384(msg).digest() if self.hash_name == "sha384" else sha256(msg).digest()

    def on_curve(self, pt: Point) -> bool:
        if pt is None:
            return False
        x, y = pt
        p = self.p
        if not (0 <= x < p and 0 <= y < p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % p == 0

    def add(self, p1: Point, p2: Point) -> Point:
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        p = self.p
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None
            slope = ((3 * x1 * x1 + self.a) * pow(2 * y1, -1, p)) % p
        else:
            slope = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
        x3 = (slope * slope - x1 - x2) % p
        y3 = (slope * (x1 - x3) - y1) % p
        return (x3, y3)

    def _jac_double(self, x1: int, y1: int, z1: int) -> tuple[int, int, int]:
        if y1 == 0 or z1 == 0:
            return (0, 1, 0)
        p = self.p
        if self._a_is_zero:
            m = (3 * x1 * x1) % p
        elif self._a_is_minus_3:
            zz = (z1 * z1) % p
            m = (3 * (x1 - zz) * (x1 + zz)) % p
        else:
            zz = (z1 * z1) % p
            m = (3 * x1 * x1 + self.a * zz * zz) % p
        yy = (y1 * y1) % p
        s = (4 * x1 * yy) % p
        x3 = (m * m - 2 * s) % p
        y3 = (m * (s - x3) - 8 * yy * yy) % p
        z3 = (2 * y1 * z1) % p
        return (x3, y3, z3)

    def _jac_add_mixed(self, x1: int, y1: int, z1: int, x2: int, y2: int) -> tuple[int, int, int]:
        if z1 == 0:
            return (x2, y2, 1)
        p = self.p
        z1z1 = (z1 * z1) % p
        u2 = (x2 * z1z1) % p
        s2 = (y2 * z1 * z1z1) % p
        h_val = (u2 - x1) % p
        r = (s2 - y1) % p
        if h_val == 0:
            if r == 0:
                return self._jac_double(x1, y1, z1)
            return (0, 1, 0)
        hh = (h_val * h_val) % p
        hhh = (h_val * hh) % p
        v = (x1 * hh) % p
        x3 = (r * r - hhh - 2 * v) % p
        y3 = (r * (v - x3) - y1 * hhh) % p
        z3 = (z1 * h_val) % p
        return (x3, y3, z3)

    def _from_jac(self, x: int, y: int, z: int) -> Point:
        if z == 0:
            return None
        p = self.p
        inv = pow(z, -1, p)
        inv2 = (inv * inv) % p
        return ((x * inv2) % p, (y * inv2 * inv) % p)

    def _ensure_base_table(self) -> list[tuple[int, int] | None]:
        if self._base_table is None:
            tbl: list[tuple[int, int] | None] = [None] * 16
            acc: Point = None
            for i in range(1, 16):
                acc = self.add(acc, self.g)
                tbl[i] = acc
            self._base_table = tbl
        return self._base_table

    def base_mul(self, k: int) -> Point:
        k %= self.n
        if not k:
            return None
        tbl = self._ensure_base_table()
        # 4-bit windowed fixed-base scalar multiplication
        rx, ry, rz = 0, 1, 0
        nibbles = (k.bit_length() + 3) // 4
        for idx in range(nibbles - 1, -1, -1):
            if rz != 0:
                rx, ry, rz = self._jac_double(rx, ry, rz)
                rx, ry, rz = self._jac_double(rx, ry, rz)
                rx, ry, rz = self._jac_double(rx, ry, rz)
                rx, ry, rz = self._jac_double(rx, ry, rz)
            w = (k >> (4 * idx)) & 0xF
            if w:
                pt = tbl[w]
                assert pt is not None
                rx, ry, rz = self._jac_add_mixed(rx, ry, rz, pt[0], pt[1])
        return self._from_jac(rx, ry, rz)

    def mul(self, k: int, pt: Point) -> Point:
        k %= self.n
        if not k or pt is None:
            return None
        if pt == self.g:
            return self.base_mul(k)
        px, py = pt
        rx, ry, rz = px, py, 1
        for bit in bin(k)[3:]:
            rx, ry, rz = self._jac_double(rx, ry, rz)
            if bit == "1":
                rx, ry, rz = self._jac_add_mixed(rx, ry, rz, px, py)
        return self._from_jac(rx, ry, rz)

    def mul_add_base(self, u1: int, u2: int, q: tuple[int, int]) -> Point:
        """Shamir's trick computing u1*G + u2*Q in a single doubling loop."""
        u1 %= self.n
        u2 %= self.n
        if not u1:
            return self.mul(u2, q)
        if not u2:
            return self.base_mul(u1)
        gq = self.add(self.g, q)
        gx, gy = self.g
        qx, qy = q
        rx, ry, rz = 0, 1, 0
        bits = max(u1.bit_length(), u2.bit_length())
        for shift in range(bits - 1, -1, -1):
            if rz != 0:
                rx, ry, rz = self._jac_double(rx, ry, rz)
            b1 = (u1 >> shift) & 1
            b2 = (u2 >> shift) & 1
            if b1 and b2:
                if gq is not None:
                    rx, ry, rz = self._jac_add_mixed(rx, ry, rz, gq[0], gq[1])
            elif b1:
                rx, ry, rz = self._jac_add_mixed(rx, ry, rz, gx, gy)
            elif b2:
                rx, ry, rz = self._jac_add_mixed(rx, ry, rz, qx, qy)
        return self._from_jac(rx, ry, rz)

    def encode_compressed(self, pt: Point) -> bytes:
        if pt is None:
            raise ValueError("cannot encode point at infinity")
        return u(2 | (pt[1] & 1)) + be(pt[0], self.size)

    def encode_uncompressed(self, pt: Point) -> bytes:
        if pt is None:
            raise ValueError("cannot encode point at infinity")
        return b"\x04" + be(pt[0], self.size) + be(pt[1], self.size)

    def decode_point(self, raw: bytes) -> tuple[int, int]:
        if type(raw) is not bytes or not raw:
            raise ValueError("empty EC point")
        if raw[0] in (2, 3) and len(raw) == 1 + self.size:
            x = int.from_bytes(raw[1:], "big")
            if x >= self.p:
                raise ValueError("x >= p")
            y_sq = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
            y = pow(y_sq, (self.p + 1) // 4, self.p)
            if (y * y) % self.p != y_sq:
                raise ValueError("compressed point not on curve")
            if (y & 1) != (raw[0] & 1):
                y = self.p - y
            return (x, y)
        if raw[0] == 4 and len(raw) == 1 + 2 * self.size:
            x = int.from_bytes(raw[1 : 1 + self.size], "big")
            y = int.from_bytes(raw[1 + self.size :], "big")
            pt = (x, y)
            if not self.on_curve(pt):
                raise ValueError("uncompressed point not on curve")
            return pt
        raise ValueError("malformed SEC1 EC point")


SECP256K1 = EllipticCurve(
    name="secp256k1",
    oid="1.3.132.0.10",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    hash_name="sha256",
)

P256 = EllipticCurve(
    name="secp256r1",
    oid="1.2.840.10045.3.1.7",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    hash_name="sha256",
)

P384 = EllipticCurve(
    name="secp384r1",
    oid="1.3.132.0.34",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    a=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    hash_name="sha384",
)

_CURVE_BY_OID: dict[str, EllipticCurve] = {c.oid: c for c in (SECP256K1, P256, P384)}

N = SECP256K1.n
P = SECP256K1.p


@dataclass(frozen=True)
class ECPublicKey:
    curve: EllipticCurve
    point: tuple[int, int]

    @property
    def key_size(self) -> int:
        return self.curve.key_size

    def compressed(self) -> bytes:
        return self.curve.encode_compressed(self.point)

    def uncompressed(self) -> bytes:
        return self.curve.encode_uncompressed(self.point)

    @classmethod
    def from_encoded_point(cls, curve: EllipticCurve, raw: bytes) -> ECPublicKey:
        return cls(curve, curve.decode_point(raw))

    def verify_ecdsa_raw(self, sig: bytes, msg: bytes) -> None:
        size = self.curve.size
        if type(sig) is not bytes or len(sig) != 2 * size:
            raise ValueError("invalid raw ECDSA signature length")
        r = int.from_bytes(sig[:size], "big")
        s = int.from_bytes(sig[size:], "big")
        self._verify_rs(r, s, msg)

    def verify_ecdsa_der(self, der_sig: bytes, msg: bytes, hash_name: str | None = None) -> None:
        r, s = _der_decode_dss_sig(der_sig)
        self._verify_rs(r, s, msg, hash_name=hash_name)

    def _verify_rs(self, r: int, s: int, msg: bytes, hash_name: str | None = None) -> None:
        n = self.curve.n
        if not (1 <= r < n and 1 <= s < n):
            raise ValueError("ECDSA scalar out of range")
        if hash_name is None:
            digest = self.curve._hash_digest(msg)
        elif hash_name == "sha384":
            digest = sha384(msg).digest()
        elif hash_name == "sha256":
            digest = sha256(msg).digest()
        else:
            raise ValueError(f"unsupported ECDSA hash {hash_name!r}")
        z = int.from_bytes(digest, "big")
        # FIPS 186-4 truncation if digest bit length > order bit length
        excess = len(digest) * 8 - n.bit_length()
        if excess > 0:
            z >>= excess
        w = pow(s, -1, n)
        u1 = (z * w) % n
        u2 = (r * w) % n
        pt = self.curve.mul_add_base(u1, u2, self.point)
        if pt is None or (pt[0] % n) != r:
            raise ValueError("invalid ECDSA signature")


@dataclass(frozen=True)
class ECPrivateKey:
    curve: EllipticCurve
    d: int

    @property
    def key_size(self) -> int:
        return self.curve.key_size

    @classmethod
    def generate(cls, curve: EllipticCurve) -> ECPrivateKey:
        return cls(curve, secrets.randbelow(curve.n - 1) + 1)

    @classmethod
    def from_scalar(cls, curve: EllipticCurve, d: int) -> ECPrivateKey:
        if not (1 <= d < curve.n):
            raise ValueError("EC private scalar out of range")
        return cls(curve, d)

    def public_key(self) -> ECPublicKey:
        pt = self.curve.base_mul(self.d)
        assert pt is not None
        return ECPublicKey(self.curve, pt)

    def ecdh(self, remote_pub: ECPublicKey) -> bytes:
        if remote_pub.curve is not self.curve:
            raise ValueError("ECDH curve mismatch")
        shared = self.curve.mul(self.d, remote_pub.point)
        if shared is None:
            raise ValueError("ECDH yielded point at infinity")
        return be(shared[0], self.curve.size)

    def _hedged_ecdsa_k(self, digest: bytes, aux_rand: bytes, attempt: int) -> int:
        n = self.curve.n
        curve_tag = self.curve.name.encode("ascii")
        domain = b"valun/3vendor-ecdsa/1:" + curve_tag
        if self.curve is SECP256K1:
            return hedged_nonce_scalar(
                be(self.d, 32),
                self.public_key().compressed(),
                digest,
                domain=domain,
                aux_rand=aux_rand,
                salt=be(attempt, 4),
            )
        secret32 = sha256(b"valun/3vendor-ecdsa-sk/1:" + curve_tag + be(self.d, self.curve.size)).digest()
        pub33 = b"\x02" + sha256(self.public_key().compressed()).digest()
        if self.curve is P256:
            for sub in range(1 << 16):
                cand = hedged_nonce_scalar(
                    secret32,
                    pub33,
                    digest,
                    domain=domain,
                    aux_rand=aux_rand,
                    salt=be(attempt, 4) + be(sub, 4),
                )
                if 1 <= cand < n:
                    return cand
            raise ValueError("exhausted P-256 hedged ECDSA nonce counter")
        for sub in range(1 << 16):
            lo = hedged_nonce_scalar(
                secret32,
                pub33,
                digest,
                domain=domain + b":lo",
                aux_rand=aux_rand,
                salt=be(attempt, 4) + be(sub, 4),
            )
            hi = hedged_nonce_scalar(
                secret32,
                pub33,
                digest,
                domain=domain + b":hi",
                aux_rand=aux_rand,
                salt=be(attempt, 4) + be(sub, 4),
            )
            cand = ((hi & ((1 << 128) - 1)) << 256) | lo
            if 1 <= cand < n:
                return cand
        raise ValueError("exhausted P-384 hedged ECDSA nonce counter")

    def _sign_rs(self, msg: bytes, hash_name: str | None = None) -> tuple[int, int]:
        n = self.curve.n
        if hash_name is None:
            digest = self.curve._hash_digest(msg)
        elif hash_name == "sha384":
            digest = sha384(msg).digest()
        elif hash_name == "sha256":
            digest = sha256(msg).digest()
        else:
            raise ValueError(f"unsupported ECDSA hash {hash_name!r}")
        z = int.from_bytes(digest, "big")
        excess = len(digest) * 8 - n.bit_length()
        if excess > 0:
            z >>= excess
        aux_rand = os.urandom(32)
        for attempt in range(1, 1025):
            k = self._hedged_ecdsa_k(digest, aux_rand, attempt)
            pt = self.curve.base_mul(k)
            if pt is None:
                continue
            r = pt[0] % n
            if r == 0:
                continue
            s = (pow(k, -1, n) * (z + r * self.d)) % n
            if s == 0:
                continue
            return r, s
        raise ValueError("exhausted ECDSA hedged nonce attempts")

    def sign_ecdsa_raw(self, msg: bytes) -> bytes:
        r, s = self._sign_rs(msg)
        return be(r, self.curve.size) + be(s, self.curve.size)

    def sign_ecdsa_der(self, msg: bytes, hash_name: str | None = None) -> bytes:
        r, s = self._sign_rs(msg, hash_name=hash_name)
        return _der_encode_dss_sig(r, s)


# ---------------------------------------------------------------------------
# Pure-Python RFC 5869 HKDF-SHA256 & RFC 8439 ChaCha20-Poly1305 AEAD
# ---------------------------------------------------------------------------

def hkdf_sha256(ikm: bytes, length: int, *, salt: bytes = b"", info: bytes = b"") -> bytes:
    if length <= 0 or length > 255 * 32:
        raise ValueError("invalid HKDF-SHA256 output length")
    prk = hmac.new(salt if salt else bytes(32), ikm, sha256).digest()
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


_CHACHA_CONST = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _chacha20_block(key32: bytes, counter: int, nonce12: bytes) -> bytes:
    k = struct.unpack("<8I", key32)
    n = struct.unpack("<3I", nonce12)
    state = [
        _CHACHA_CONST[0], _CHACHA_CONST[1], _CHACHA_CONST[2], _CHACHA_CONST[3],
        k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7],
        counter & 0xFFFFFFFF, n[0], n[1], n[2],
    ]
    w = list(state)
    mask = 0xFFFFFFFF
    for _ in range(10):
        # Column rounds + diagonal rounds
        for a, b, c, d in (
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ):
            wa, wb, wc, wd = w[a], w[b], w[c], w[d]
            wa = (wa + wb) & mask; wd ^= wa; wd = ((wd << 16) | (wd >> 16)) & mask
            wc = (wc + wd) & mask; wb ^= wc; wb = ((wb << 12) | (wb >> 20)) & mask
            wa = (wa + wb) & mask; wd ^= wa; wd = ((wd << 8) | (wd >> 24)) & mask
            wc = (wc + wd) & mask; wb ^= wc; wb = ((wb << 7) | (wb >> 25)) & mask
            w[a], w[b], w[c], w[d] = wa, wb, wc, wd
    return struct.pack("<16I", *((w[i] + state[i]) & mask for i in range(16)))


def _chacha20_xor(key32: bytes, counter: int, nonce12: bytes, data: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray(len(data))
    blk_idx = 0
    for off in range(0, len(data), 64):
        ks = _chacha20_block(key32, counter + blk_idx, nonce12)
        chunk = data[off : off + 64]
        for i, byte in enumerate(chunk):
            out[off + i] = byte ^ ks[i]
        blk_idx += 1
    return bytes(out)


def _poly1305_mac(otk32: bytes, data: bytes) -> bytes:
    r = int.from_bytes(otk32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(data), 16):
        block = data[off : off + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    rem = len(b) & 15
    return b"" if rem == 0 else bytes(16 - rem)


class ChaCha20Poly1305:
    """RFC 8439 ChaCha20-Poly1305 AEAD cipher (zero third-party deps)."""

    def __init__(self, key: bytes) -> None:
        if type(key) is not bytes or len(key) != 32:
            raise ValueError("ChaCha20-Poly1305 requires a 32-byte key")
        self._key = key

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
        if type(nonce) is not bytes or len(nonce) != 12:
            raise ValueError("ChaCha20-Poly1305 requires a 12-byte nonce")
        otk = _chacha20_block(self._key, 0, nonce)[:32]
        ct = _chacha20_xor(self._key, 1, nonce, plaintext)
        mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
        tag = _poly1305_mac(otk, mac_data)
        return ct + tag

    def decrypt(self, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
        if type(nonce) is not bytes or len(nonce) != 12:
            raise ValueError("ChaCha20-Poly1305 requires a 12-byte nonce")
        if type(data) is not bytes or len(data) < 16:
            raise ValueError("ciphertext shorter than 16-byte Poly1305 tag")
        ct, tag = data[:-16], data[-16:]
        otk = _chacha20_block(self._key, 0, nonce)[:32]
        mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
        expected = _poly1305_mac(otk, mac_data)
        if not hmac.compare_digest(expected, tag):
            raise ValueError("Poly1305 authentication tag mismatch")
        return _chacha20_xor(self._key, 1, nonce, ct)


# ---------------------------------------------------------------------------
# Pure-Python RFC 5280 ASN.1 DER & X.509 v3 Certificate Engine
# ---------------------------------------------------------------------------

OID_COMMON_NAME = "2.5.4.3"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"

_SIG_HASH_BY_OID: dict[str, str] = {
    OID_ECDSA_SHA256: "sha256",
    OID_ECDSA_SHA384: "sha384",
}


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(val: int) -> bytes:
    if val < 0:
        raise ValueError("only non-negative DER integers supported in builder")
    if val == 0:
        return _der_tlv(0x02, b"\x00")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_bool(val: bool) -> bytes:
    return b"\x01\x01\xff" if val else b"\x01\x01\x00"


def _der_bitstring(payload: bytes, unused_bits: int = 0) -> bytes:
    if not (0 <= unused_bits <= 7):
        raise ValueError("invalid BIT STRING unused bits")
    return _der_tlv(0x03, bytes([unused_bits]) + payload)


def _der_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    if len(parts) < 2 or parts[0] > 2 or (parts[0] < 2 and parts[1] >= 40):
        raise ValueError(f"invalid OID: {oid_str}")
    out = bytearray([40 * parts[0] + parts[1]])
    for arc in parts[2:]:
        if arc < 0:
            raise ValueError(f"negative OID arc in {oid_str}")
        if arc == 0:
            out.append(0)
            continue
        chunks = []
        v = arc
        while v:
            chunks.append(v & 0x7F)
            v >>= 7
        for i in range(len(chunks) - 1, -1, -1):
            out.append(chunks[i] | (0x80 if i > 0 else 0))
    return _der_tlv(0x06, bytes(out))


def _der_time(dt: datetime) -> bytes:
    dt_utc = _utc_clock(dt)
    if 1950 <= dt_utc.year <= 2049:
        return _der_tlv(0x17, dt_utc.strftime("%y%m%d%H%M%SZ").encode("ascii"))
    return _der_tlv(0x18, dt_utc.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def _der_read_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int, int]:
    """Read one strict DER TLV at buf[pos:]. Returns (tag, content, next_pos, start_pos)."""
    if pos >= len(buf):
        raise ValueError("unexpected end of DER input")
    start = pos
    tag = buf[pos]
    if (tag & 0x1F) == 0x1F:
        raise ValueError("high-tag-number form unsupported")
    pos += 1
    if pos >= len(buf):
        raise ValueError("truncated DER length")
    first = buf[pos]
    pos += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(buf):
            raise ValueError("invalid or indefinite DER length")
        len_bytes = buf[pos : pos + nbytes]
        if len_bytes[0] == 0:
            raise ValueError("non-canonical DER length leading zero")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80:
            raise ValueError("non-canonical DER long-form length")
        pos += nbytes
    if pos + length > len(buf):
        raise ValueError("DER value exceeds bounds")
    return tag, buf[pos : pos + length], pos + length, start


def _der_parse_seq(buf: bytes) -> list[tuple[int, bytes, bytes]]:
    """Parse a SEQUENCE into [(tag, content, full_tlv_bytes), ...], rejecting trailing bytes."""
    tag, content, end, _ = _der_read_tlv(buf, 0)
    if tag != 0x30 or end != len(buf):
        raise ValueError("expected exact DER SEQUENCE")
    return _der_parse_items(content)


def _der_parse_items(content: bytes) -> list[tuple[int, bytes, bytes]]:
    items: list[tuple[int, bytes, bytes]] = []
    pos = 0
    while pos < len(content):
        tag, body, nxt, start = _der_read_tlv(content, pos)
        items.append((tag, body, content[start:nxt]))
        pos = nxt
    return items


def _der_decode_int(body: bytes, *, positive_only: bool = False) -> int:
    if not body:
        raise ValueError("empty DER INTEGER")
    if len(body) > 1:
        if body[0] == 0x00 and (body[1] & 0x80) == 0:
            raise ValueError("non-canonical DER INTEGER leading 0x00")
        if body[0] == 0xFF and (body[1] & 0x80) != 0:
            raise ValueError("non-canonical DER INTEGER leading 0xFF")
    val = int.from_bytes(body, "big", signed=True)
    if positive_only and val <= 0:
        raise ValueError("expected positive DER INTEGER")
    return val


def _der_decode_oid(body: bytes) -> str:
    if not body:
        raise ValueError("empty DER OID")
    first = body[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    val = 0
    in_arc = False
    for byte in body[1:]:
        if not in_arc and byte == 0x80:
            raise ValueError("non-canonical DER OID subidentifier")
        in_arc = True
        val = (val << 7) | (byte & 0x7F)
        if (byte & 0x80) == 0:
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise ValueError("truncated DER OID")
    return ".".join(str(a) for a in arcs)


def _der_decode_bitstring(body: bytes) -> tuple[bytes, int]:
    if not body:
        raise ValueError("empty DER BIT STRING")
    unused = body[0]
    if unused > 7 or (len(body) == 1 and unused != 0):
        raise ValueError("invalid DER BIT STRING unused bits")
    payload = body[1:]
    if unused and (payload[-1] & ((1 << unused) - 1)) != 0:
        raise ValueError("non-zero unused bits in DER BIT STRING")
    return payload, unused


def _der_decode_time(tag: int, body: bytes) -> datetime:
    text = body.decode("ascii")
    if tag == 0x17:
        if not re.fullmatch(r"\d{12}Z", text):
            raise ValueError("malformed DER UTCTime")
        yy = int(text[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return datetime(
            year, int(text[2:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12]), tzinfo=UTC
        )
    if tag == 0x18:
        if not re.fullmatch(r"\d{14}Z", text):
            raise ValueError("malformed DER GeneralizedTime")
        return datetime(
            int(text[0:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12]), int(text[12:14]), tzinfo=UTC
        )
    raise ValueError("unexpected X.509 time tag")


def _der_encode_dss_sig(r: int, s: int) -> bytes:
    return _der_tlv(0x30, _der_int(r) + _der_int(s))


def _der_decode_dss_sig(der: bytes) -> tuple[int, int]:
    items = _der_parse_seq(der)
    if len(items) != 2 or items[0][0] != 0x02 or items[1][0] != 0x02:
        raise ValueError("invalid DER ECDSA signature structure")
    return _der_decode_int(items[0][1], positive_only=True), _der_decode_int(items[1][1], positive_only=True)


@dataclass(frozen=True)
class BasicConstraints:
    ca: bool
    path_length: int | None


@dataclass(frozen=True)
class KeyUsage:
    digital_signature: bool
    key_cert_sign: bool
    crl_sign: bool


@dataclass(frozen=True)
class X509Extension:
    oid: str
    critical: bool
    value: bytes


@dataclass(frozen=True)
class X509Certificate:
    raw_der: bytes
    tbs_der: bytes
    sig_alg_oid: str
    signature_der: bytes
    issuer_der: bytes
    subject_der: bytes
    not_valid_before: datetime
    not_valid_after: datetime
    public_key: ECPublicKey
    extensions: dict[str, X509Extension]
    basic_constraints: BasicConstraints | None
    key_usage: KeyUsage | None

    def to_der(self) -> bytes:
        return self.raw_der

    def to_pem(self) -> bytes:
        b64_text = base64.b64encode(self.raw_der).decode("ascii")
        lines = [b64_text[i : i + 64] for i in range(0, len(b64_text), 64)]
        return ("-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n").encode("ascii")

    def verify_directly_issued_by(self, issuer: X509Certificate) -> None:
        if self.issuer_der != issuer.subject_der:
            raise ValueError("certificate issuer name mismatch")
        hash_name = _SIG_HASH_BY_OID.get(self.sig_alg_oid)
        if hash_name is None:
            raise ValueError(f"unsupported X.509 signature algorithm {self.sig_alg_oid}")
        issuer.public_key.verify_ecdsa_der(self.signature_der, self.tbs_der, hash_name=hash_name)


def _der_name_cn(cn: str) -> bytes:
    atv = _der_tlv(0x30, _der_oid(OID_COMMON_NAME) + _der_tlv(0x0C, cn.encode("utf-8")))
    return _der_tlv(0x30, _der_tlv(0x31, atv))


def _der_alg_id(oid: str, param_oid: str | None = None) -> bytes:
    body = _der_oid(oid) + (_der_oid(param_oid) if param_oid else b"")
    return _der_tlv(0x30, body)


def _der_extension(oid: str, value: bytes, *, critical: bool = False) -> bytes:
    body = _der_oid(oid)
    if critical:
        body += _der_bool(True)
    body += _der_tlv(0x04, value)
    return _der_tlv(0x30, body)


def _parse_basic_constraints(ext_val: bytes) -> BasicConstraints:
    items = _der_parse_seq(ext_val)
    idx = 0
    ca = False
    path_len: int | None = None
    if idx < len(items) and items[idx][0] == 0x01:
        b_raw = items[idx][1]
        if b_raw == b"\xff":
            ca = True
        elif b_raw == b"\x00":
            raise ValueError("non-canonical BasicConstraints DEFAULT FALSE")
        else:
            raise ValueError("invalid DER BOOLEAN in BasicConstraints")
        idx += 1
    if idx < len(items) and items[idx][0] == 0x02:
        path_len = _der_decode_int(items[idx][1])
        if path_len < 0:
            raise ValueError("negative pathLenConstraint")
        idx += 1
    if idx != len(items):
        raise ValueError("unexpected BasicConstraints fields")
    return BasicConstraints(ca=ca, path_length=path_len)


def _parse_key_usage(ext_val: bytes) -> KeyUsage:
    tag, body, end, _ = _der_read_tlv(ext_val, 0)
    if tag != 0x03 or end != len(ext_val):
        raise ValueError("KeyUsage must be DER BIT STRING")
    payload, unused = _der_decode_bitstring(body)
    if not payload:
        return KeyUsage(False, False, False)
    # DER rule: trailing zero bits must not be encoded in BIT STRING of named bits
    if (payload[-1] & (1 << unused)) == 0:
        raise ValueError("non-canonical trailing zero bit in KeyUsage")
    total_bits = len(payload) * 8 - unused

    def bit(i: int) -> bool:
        if i >= total_bits:
            return False
        return bool(payload[i // 8] & (0x80 >> (i % 8)))

    return KeyUsage(digital_signature=bit(0), key_cert_sign=bit(5), crl_sign=bit(6))


def parse_x509_der(der: bytes) -> X509Certificate:
    if type(der) is not bytes or not der:
        raise ValueError("empty X.509 DER")
    outer = _der_parse_seq(der)
    if len(outer) != 3:
        raise ValueError("X.509 Certificate must have 3 fields")
    tbs_tag, tbs_body, tbs_full = outer[0]
    alg_tag, alg_body, _ = outer[1]
    sig_tag, sig_body, _ = outer[2]
    if tbs_tag != 0x30 or alg_tag != 0x30 or sig_tag != 0x03:
        raise ValueError("malformed X.509 outer tags")

    alg_items = _der_parse_items(alg_body)
    if not alg_items or alg_items[0][0] != 0x06:
        raise ValueError("malformed outer signatureAlgorithm")
    sig_alg_oid = _der_decode_oid(alg_items[0][1])

    sig_payload, sig_unused = _der_decode_bitstring(sig_body)
    if sig_unused != 0:
        raise ValueError("X.509 signatureValue must be byte-aligned")

    tbs_items = _der_parse_items(tbs_body)
    idx = 0
    if idx < len(tbs_items) and tbs_items[idx][0] == 0xA0:
        ver_items = _der_parse_items(tbs_items[idx][1])
        if len(ver_items) != 1 or ver_items[0][0] != 0x02 or _der_decode_int(ver_items[0][1]) != 2:
            raise ValueError("expected X.509 v3 certificate")
        idx += 1
    else:
        raise ValueError("X.509 v3 explicit version required")

    if len(tbs_items) < idx + 6:
        raise ValueError("truncated TBSCertificate")
    ser_tag, ser_body, _ = tbs_items[idx]
    if ser_tag != 0x02:
        raise ValueError("malformed serialNumber")
    _der_decode_int(ser_body, positive_only=True)

    tbs_alg_tag, tbs_alg_body, _ = tbs_items[idx + 1]
    if tbs_alg_tag != 0x30:
        raise ValueError("malformed TBS signature algorithm")
    tbs_alg_items = _der_parse_items(tbs_alg_body)
    if not tbs_alg_items or tbs_alg_items[0][0] != 0x06 or _der_decode_oid(tbs_alg_items[0][1]) != sig_alg_oid:
        raise ValueError("TBS signatureAlgorithm mismatch")

    issuer_tag, _, issuer_full = tbs_items[idx + 2]
    val_tag, val_body, _ = tbs_items[idx + 3]
    subj_tag, _, subj_full = tbs_items[idx + 4]
    spki_tag, spki_body, _ = tbs_items[idx + 5]
    if issuer_tag != 0x30 or val_tag != 0x30 or subj_tag != 0x30 or spki_tag != 0x30:
        raise ValueError("malformed TBSCertificate core fields")

    val_items = _der_parse_items(val_body)
    if len(val_items) != 2:
        raise ValueError("malformed Validity")
    nvb = _der_decode_time(val_items[0][0], val_items[0][1])
    nva = _der_decode_time(val_items[1][0], val_items[1][1])

    spki_items = _der_parse_items(spki_body)
    if len(spki_items) != 2 or spki_items[0][0] != 0x30 or spki_items[1][0] != 0x03:
        raise ValueError("malformed SubjectPublicKeyInfo")
    spki_alg = _der_parse_items(spki_items[0][1])
    if len(spki_alg) != 2 or spki_alg[0][0] != 0x06 or spki_alg[1][0] != 0x06:
        raise ValueError("expected EC SubjectPublicKeyInfo algorithm")
    if _der_decode_oid(spki_alg[0][1]) != OID_EC_PUBLIC_KEY:
        raise ValueError("expected id-ecPublicKey")
    curve_oid = _der_decode_oid(spki_alg[1][1])
    curve = _CURVE_BY_OID.get(curve_oid)
    if curve is None:
        raise ValueError(f"unsupported EC curve OID {curve_oid}")
    pub_bytes, pub_unused = _der_decode_bitstring(spki_items[1][1])
    if pub_unused != 0:
        raise ValueError("EC public key BIT STRING not byte-aligned")
    pub_key = ECPublicKey.from_encoded_point(curve, pub_bytes)

    extensions: dict[str, X509Extension] = {}
    bc: BasicConstraints | None = None
    ku: KeyUsage | None = None
    for extra_tag, extra_body, _ in tbs_items[idx + 6 :]:
        if extra_tag == 0xA3:
            ext_seq_items = _der_parse_seq(extra_body)
            for ext_tag, ext_body, _ in ext_seq_items:
                if ext_tag != 0x30:
                    raise ValueError("malformed Extension")
                ef = _der_parse_items(ext_body)
                if len(ef) not in (2, 3) or ef[0][0] != 0x06:
                    raise ValueError("malformed Extension fields")
                oid = _der_decode_oid(ef[0][1])
                if oid in extensions:
                    raise ValueError(f"duplicate X.509 extension {oid}")
                if len(ef) == 3:
                    if ef[1][0] != 0x01 or ef[1][1] != b"\xff":
                        raise ValueError("non-canonical Extension critical BOOLEAN")
                    crit = True
                    val_item = ef[2]
                else:
                    crit = False
                    val_item = ef[1]
                if val_item[0] != 0x04:
                    raise ValueError("Extension extnValue must be OCTET STRING")
                ext_val = val_item[1]
                extensions[oid] = X509Extension(oid=oid, critical=crit, value=ext_val)
                if oid == OID_BASIC_CONSTRAINTS:
                    bc = _parse_basic_constraints(ext_val)
                elif oid == OID_KEY_USAGE:
                    ku = _parse_key_usage(ext_val)
        else:
            raise ValueError(f"unexpected TBSCertificate optional tag 0x{extra_tag:02x}")

    return X509Certificate(
        raw_der=der,
        tbs_der=tbs_full,
        sig_alg_oid=sig_alg_oid,
        signature_der=sig_payload,
        issuer_der=issuer_full,
        subject_der=subj_full,
        not_valid_before=nvb,
        not_valid_after=nva,
        public_key=pub_key,
        extensions=extensions,
        basic_constraints=bc,
        key_usage=ku,
    )


def load_pem_certificates(pem_bytes: bytes) -> list[X509Certificate]:
    if type(pem_bytes) is not bytes or not pem_bytes:
        raise ValueError("empty PEM bundle")
    text = pem_bytes.decode("ascii")
    matches = re.findall(
        r"-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+?)-----END CERTIFICATE-----\n",
        text,
    )
    if not matches:
        raise ValueError("no PEM certificates found")
    certs: list[X509Certificate] = []
    for body in matches:
        der = base64.b64decode(body.replace("\n", ""), validate=True)
        certs.append(parse_x509_der(der))
    return certs


# ---------------------------------------------------------------------------
# AMD SEV-SNP Milan Fixture Constants & Synthetic Hardware Authority Chains
# ---------------------------------------------------------------------------

CHIP = h(b"Milan/0") + h(b"Milan/1")
TCB = bytes([4, 5, 0, 0, 0, 0, 8, 12])
AMD_PREFIX = "1.3.6.1.4.1.3704.1."
VCEK_FIELDS: dict[str, bytes] = {
    "4": CHIP,
    **{
        f"3.{i}": b"\x02\x01" + u(TCB[(0, 1, 6, 2, 3, 4, 5, 7)[i - 1]])
        for i in (1, 2, 3, 4, 5, 6, 7, 8)
    },
}


def build_x509_cert(
    name: str,
    key: ECPrivateKey,
    parent: tuple[X509Certificate, ECPrivateKey] | None = None,
    *,
    ca_depth: int | None = None,
    expired: bool = False,
    vcek: bool = False,
    clock: datetime | None = None,
) -> X509Certificate:
    now_dt = _utc_clock(clock)
    ca = ca_depth is not None
    subject_der = _der_name_cn(name)
    issuer_der, signer = (subject_der, key) if parent is None else (parent[0].subject_der, parent[1])
    nvb = now_dt - timedelta(days=2)
    nva = now_dt + (timedelta(days=-1) if expired else timedelta(days=2))
    serial = (secrets.randbits(159) | (1 << 158))

    sig_alg = _der_alg_id(OID_ECDSA_SHA384)
    spki = _der_tlv(
        0x30,
        _der_alg_id(OID_EC_PUBLIC_KEY, key.curve.oid) + _der_bitstring(key.public_key().uncompressed(), 0),
    )

    bc_body = (_der_bool(True) + _der_int(ca_depth)) if ca else b""
    exts = [
        _der_extension(OID_BASIC_CONSTRAINTS, _der_tlv(0x30, bc_body), critical=True),
        # Leaf: digitalSignature (bit 0 = 0x80, 7 unused); CA: keyCertSign|cRLSign (bits 5,6 = 0x06, 1 unused)
        _der_extension(
            OID_KEY_USAGE,
            _der_bitstring(b"\x06", 1) if ca else _der_bitstring(b"\x80", 7),
            critical=True,
        ),
    ]
    if vcek:
        for suffix, val in VCEK_FIELDS.items():
            exts.append(_der_extension(AMD_PREFIX + suffix, val, critical=False))

    tbs = _der_tlv(
        0x30,
        _der_tlv(0xA0, _der_int(2))
        + _der_int(serial)
        + sig_alg
        + issuer_der
        + _der_tlv(0x30, _der_time(nvb) + _der_time(nva))
        + subject_der
        + spki
        + _der_tlv(0xA3, _der_tlv(0x30, b"".join(exts))),
    )
    sig_der = signer.sign_ecdsa_der(tbs, hash_name="sha384")
    full_der = _der_tlv(0x30, tbs + sig_alg + _der_bitstring(sig_der, 0))
    return parse_x509_der(full_der)


@dataclass
class Authority:
    key: ECPrivateKey
    chain: list[X509Certificate]

    @classmethod
    def make(
        cls,
        j: int,
        *,
        expired: bool = False,
        alternate: bool = False,
        clock: datetime | None = None,
    ) -> Authority:
        now_dt = _utc_clock(clock)
        root_key = ECPrivateKey.generate(P384)
        ca_key = ECPrivateKey.generate(P384)
        root = build_x509_cert(
            ROOTS[j] if not alternate else "Independent Lab Root",
            root_key,
            ca_depth=1,
            clock=now_dt,
        )
        ca = build_x509_cert(
            ("", "PCK CA", "Milan ASK", "NSM CA")[j],
            ca_key,
            (root, root_key),
            ca_depth=0,
            clock=now_dt,
        )
        leaf_key = ECPrivateKey.generate(P256 if j == 1 else P384)
        leaf = build_x509_cert(
            ("", "PCK", "VCEK", "NSM")[j],
            leaf_key,
            (ca, ca_key),
            expired=expired,
            vcek=(j == 2),
            clock=now_dt,
        )
        return cls(leaf_key, [leaf, ca, root])

    def ders(self) -> list[bytes]:
        return [c.to_der() for c in self.chain]


def chain_key(j: int, ders: list[bytes], anchor: bytes, *, clock: datetime | None = None) -> ECPublicKey:
    now_dt = _utc_clock(clock)
    check(len(ders) == 3 and ders[2] == anchor, "pinned root")
    chain = [verify_call("certificate encoding", parse_x509_der, d) for d in ders]
    for i, c in enumerate(chain):
        check(c.to_der() == ders[i], "certificate encoding")
        check(c.not_valid_before <= now_dt <= c.not_valid_after, "certificate window")
        verify_call("certificate issuer", c.verify_directly_issued_by, chain[min(2, i + 1)])
        bc = c.basic_constraints
        ku = c.key_usage
        check(
            bc is not None
            and ku is not None
            and bc.ca == (i > 0)
            and bc.path_length == (None, 0, 1)[i]
            and ku.key_cert_sign == bc.ca
            and ku.digital_signature != bc.ca,
            "certificate usage",
        )
        check(
            all(
                (not ext.critical) or (ext.oid in (OID_BASIC_CONSTRAINTS, OID_KEY_USAGE))
                for ext in c.extensions.values()
            ),
            "certificate extension",
        )
        expected_curve = P256 if (j == 1 and i == 0) else P384
        check(c.public_key.curve is expected_curve, "certificate curve")
    if j == 2:
        for suffix, val in VCEK_FIELDS.items():
            ext = chain[0].extensions.get(AMD_PREFIX + suffix)
            check(ext is not None and ext.value == val, "VCEK profile")
    return chain[0].public_key


# ---------------------------------------------------------------------------
# Signed Release Manifest Authentication (`enclave/RELEASE_MEASUREMENTS.json`)
# ---------------------------------------------------------------------------

_STAGED_IGNORED_PATTERNS: tuple[str, ...] = (
    ".git", ".venv", "__pycache__", "*.py[cod]", ".DS_Store",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".env", ".env.*",
    "*.key", "*.pem", "*.tar", "*.digest", ".valun-build.*",
)


def staged_source_files(repo_root: Path | None = None) -> list[str]:
    """Return sorted POSIX paths for every file staged into the enclave OCI context
    (excluding `enclave/RELEASE_MEASUREMENTS.json` itself to avoid hash self-reference)."""
    root = (Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[1]).resolve()
    try:
        from enclave import verify_reproducible as _vr

        if hasattr(_vr, "list_staged_source_files"):
            return list(_vr.list_staged_source_files(root, exclude=(MANIFEST_RELPATH,)))
    except ImportError:
        pass

    collected: list[str] = []

    def walk(source: Path) -> None:
        if source.is_symlink() or (hasattr(source, "is_junction") and source.is_junction()):
            raise ValueError(f"Linked build input: {source}")
        if source.is_dir():
            for child in sorted(source.iterdir()):
                if not any(fnmatch.fnmatchcase(child.name, pat) for pat in _STAGED_IGNORED_PATTERNS):
                    walk(child)
        else:
            if not source.is_file():
                raise ValueError(f"Missing or invalid build input: {source}")
            rel = source.relative_to(root).as_posix()
            if rel != MANIFEST_RELPATH:
                collected.append(rel)

    core = root / "valun_core"
    if not core.is_dir():
        raise ValueError("Missing valun_core/")
    walk(core)
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        walk(root / name)
    enclave_dir = root / "enclave"
    if not enclave_dir.is_dir():
        raise ValueError("Missing enclave/")
    walk(enclave_dir)
    if not (root / "enclave" / "enclave_entrypoint.py").is_file():
        raise ValueError("Missing enclave/enclave_entrypoint.py")
    caddy = root / "infra" / "gcp-enclave" / "Caddyfile"
    if not caddy.resolve().is_relative_to(root):
        raise ValueError("Caddyfile outside context")
    walk(caddy)
    return sorted(collected)


def default_release_commit(repo_root: Path | None = None) -> str:
    """Resolve the release commit externally from git HEAD or `enclave/RELEASE_MEASUREMENTS.json`."""
    root = (Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[1]).resolve()
    manifest_path = root / MANIFEST_RELPATH
    if manifest_path.is_file():
        try:
            doc = json.loads(manifest_path.read_text(encoding="utf-8"))
            rec = doc.get("release", {}).get("commit")
            if isinstance(rec, str) and re.fullmatch(r"[0-9a-f]{40}", rec):
                return rec
        except (OSError, ValueError):
            pass
    try:
        sha = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip().lower()
        if re.fullmatch(r"[0-9a-f]{40}", sha):
            return sha
    except (OSError, subprocess.CalledProcessError):
        pass
    raise ValueError("Unable to resolve release commit from manifest or git HEAD")


def source_projection(repo_root: Path | None = None, *, commit: str | None = None) -> dict[str, Any]:
    """Deterministic domain-separated test projection over the entire staged enclave build tree."""
    root = (Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[1]).resolve()
    resolved_commit = default_release_commit(root) if commit is None else commit
    if not isinstance(resolved_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", resolved_commit):
        raise ValueError(f"commit must be a 40-char lowercase hex git SHA, got {resolved_commit!r}")
    blobs: dict[str, dict[str, str]] = {}
    for name in staged_source_files(root):
        raw = (root / name).read_bytes()
        data = raw.replace(b"\r\n", b"\n") if b"\x00" not in raw else raw
        obj = b"blob " + str(len(data)).encode("ascii") + b"\0" + data
        blobs[name] = {
            "git_blob": sha1(obj, usedforsecurity=False).hexdigest(),
            "sha256": sha256(data).hexdigest(),
        }
    basis = h(canonical(blobs))
    pins = {
        name: ("sha256:" if name.endswith("sha256") else "") + fn(b"wave5/offline-only/" + name.encode() + basis).hex()
        for name, fn in (
            ("tdx_oci_sha256", h),
            ("sev_snp_oci_sha256", h),
            ("tdx_mrtd", h384),
            ("snp_measurement", h384),
            ("nitro_eif_pcr0_sha384", h384),
            ("pcr1", h384),
            ("pcr2", h384),
            ("pcr8", h384),
        )
    }
    for i in range(4):
        pins[f"rtmr{i}"] = h384(b"offline-rtmr/" + u(i) + basis).hex()
    return dict(
        profile="OFFLINE_FIXTURE_ONLY/v1",
        commit=resolved_commit,
        git_sources=blobs,
        source_sha256=basis.hex(),
        measurements=pins,
        minimum_swversion=261200,
        network=h(b"offline network").hex(),
        vault=h(b"offline vault").hex(),
        epoch=1,
    )


def _validate_release_schema(release: dict[str, Any]) -> None:
    expected_keys = {
        "profile", "commit", "git_sources", "source_sha256", "measurements",
        "minimum_swversion", "network", "vault", "epoch",
    }
    check(isinstance(release, dict) and set(release) == expected_keys, "manifest schema")
    check(isinstance(release["profile"], str) and bool(release["profile"]), "manifest profile")
    check(isinstance(release["commit"], str) and bool(re.fullmatch(r"[0-9a-f]{40}", release["commit"])), "manifest commit")
    check(type(release["minimum_swversion"]) is int and release["minimum_swversion"] >= 261200, "manifest swversion")
    check(type(release["epoch"]) is int and release["epoch"] >= 1, "manifest epoch")
    check(isinstance(release["network"], str) and bool(_HEX64_RE.fullmatch(release["network"])), "manifest network")
    check(isinstance(release["vault"], str) and bool(_HEX64_RE.fullmatch(release["vault"])), "manifest vault")

    sources = release["git_sources"]
    check(
        isinstance(sources, dict)
        and set(REQUIRED_STAGED_INPUTS) <= set(sources)
        and MANIFEST_RELPATH not in sources,
        "manifest sources",
    )
    for rel, entry in sources.items():
        check(
            isinstance(rel, str)
            and bool(rel)
            and "\\" not in rel
            and not rel.startswith("/")
            and ".." not in rel.split("/")
            and isinstance(entry, dict)
            and set(entry) == {"git_blob", "sha256"}
            and isinstance(entry["git_blob"], str)
            and bool(re.fullmatch(r"[0-9a-f]{40}", entry["git_blob"]))
            and isinstance(entry["sha256"], str)
            and bool(_HEX64_RE.fullmatch(entry["sha256"])),
            "manifest sources",
        )
    basis = h(canonical(sources))
    check(release["source_sha256"] == basis.hex(), "source projection")

    m = release["measurements"]
    expected_m = {
        "tdx_oci_sha256", "sev_snp_oci_sha256", "tdx_mrtd", "snp_measurement",
        "nitro_eif_pcr0_sha384", "pcr1", "pcr2", "pcr8", "rtmr0", "rtmr1", "rtmr2", "rtmr3",
    }
    check(isinstance(m, dict) and set(m) == expected_m, "manifest measurements")
    for k in ("tdx_oci_sha256", "sev_snp_oci_sha256"):
        check(isinstance(m[k], str) and bool(_OCI_DIGEST_RE.fullmatch(m[k])), "manifest oci digest")
    for k in ("tdx_mrtd", "snp_measurement", "nitro_eif_pcr0_sha384", "pcr1", "pcr2", "pcr8", "rtmr0", "rtmr1", "rtmr2", "rtmr3"):
        check(isinstance(m[k], str) and bool(_HEX96_RE.fullmatch(m[k])), "manifest sha384 pin")

    if release["profile"] == "OFFLINE_FIXTURE_ONLY/v1":
        for name, fn in (
            ("tdx_oci_sha256", h),
            ("sev_snp_oci_sha256", h),
            ("tdx_mrtd", h384),
            ("snp_measurement", h384),
            ("nitro_eif_pcr0_sha384", h384),
            ("pcr1", h384),
            ("pcr2", h384),
            ("pcr8", h384),
        ):
            expected_val = ("sha256:" if name.endswith("sha256") else "") + fn(
                b"wave5/offline-only/" + name.encode() + basis
            ).hex()
            check(m[name] == expected_val, "source projection")
        for i in range(4):
            check(m[f"rtmr{i}"] == h384(b"offline-rtmr/" + u(i) + basis).hex(), "source projection")


def authenticate_manifest(
    raw: bytes,
    *,
    release_public_hex: str = RELEASE_PUBLIC,
    verify_source_tree: bool = False,
    repo_root: Path | None = None,
    expected_commit: str | None = None,
) -> dict[str, Any]:
    doc = verify_call("manifest fields", _json_object, raw)
    check(set(doc) == {"release", "ed25519_signature"}, "manifest fields")
    pub = verify_call("release signature", bytes.fromhex, release_public_hex)
    sig = verify_call("release signature", bytes.fromhex, doc["ed25519_signature"])
    body = canonical(doc["release"])
    verify_call("release signature", ed25519_verify, pub, sig, body)
    _validate_release_schema(doc["release"])
    if expected_commit is not None:
        check(doc["release"]["commit"] == expected_commit, "source projection")
    if verify_source_tree:
        target_commit = doc["release"]["commit"] if expected_commit is None else expected_commit
        try:
            projected = source_projection(repo_root, commit=target_commit)
        except (OSError, ValueError) as exc:
            raise Reject("source projection") from exc
        if doc["release"]["profile"] == "OFFLINE_FIXTURE_ONLY/v1":
            check(body == canonical(projected), "source projection")
        else:
            check(
                doc["release"]["commit"] == projected["commit"]
                and doc["release"]["git_sources"] == projected["git_sources"]
                and doc["release"]["source_sha256"] == projected["source_sha256"],
                "source projection",
            )
    return doc["release"]


def resign_release_manifest(
    repo_root: Path | None = None,
    *,
    commit: str | None = None,
    signing_seed: bytes | None = None,
    output_path: Path | None = None,
    update_module_pins: bool = False,
    verify: bool = True,
) -> dict[str, Any]:
    """Regenerate and Ed25519-sign `enclave/RELEASE_MEASUREMENTS.json` over current `INPUTS`.

    Intended for post-merge release integration: hashes the finalized `INPUTS` tree at `commit`,
    writes `enclave/RELEASE_MEASUREMENTS.json` (or `output_path`), optionally updates
    `RELEASE_PUBLIC` and `REVISION` in `valun_core/three_vendor_dkg.py`, and verifies the signed
    manifest with `verify_source_tree=True`.
    """
    root = Path(repo_root).resolve() if repo_root is not None else Path(__file__).resolve().parents[1]
    if commit is None:
        commit = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
        ).strip().lower()
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"commit must be a 40-char lowercase hex git SHA, got {commit!r}")

    seed = secrets.token_bytes(32) if signing_seed is None else bytes(signing_seed)
    if len(seed) != 32:
        raise ValueError("Ed25519 signing_seed must be exactly 32 bytes")
    pub_hex = ed25519_public_key(seed).hex()

    proj = source_projection(root, commit=commit)
    sig_hex = ed25519_sign(seed, canonical(proj)).hex()
    doc = {"release": proj, "ed25519_signature": sig_hex}
    rendered = json.dumps(doc, indent=2) + "\n"

    target_path = Path(output_path) if output_path is not None else (root / "enclave" / "RELEASE_MEASUREMENTS.json")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(rendered, encoding="utf-8")

    if update_module_pins:
        mod_path = root / "valun_core" / "three_vendor_dkg.py"
        src = mod_path.read_text(encoding="utf-8")
        new_src, n_pub = re.subn(
            r'^RELEASE_PUBLIC = "[0-9a-f]{64}"$',
            f'RELEASE_PUBLIC = "{pub_hex}"',
            src,
            count=1,
            flags=re.M,
        )
        if n_pub != 1:
            raise RuntimeError("Failed to update RELEASE_PUBLIC constant in three_vendor_dkg.py")
        mod_path.write_text(new_src, encoding="utf-8")

    verified_ok = False
    if verify:
        authenticate_manifest(
            target_path.read_bytes(),
            release_public_hex=pub_hex,
            verify_source_tree=True,
            repo_root=root,
            expected_commit=commit,
        )
        verified_ok = True

    return {
        "ok": True,
        "manifest_path": str(target_path),
        "commit": commit,
        "release_public": pub_hex,
        "source_sha256": proj["source_sha256"],
        "staged_file_count": len(proj["git_sources"]),
        "profile": proj["profile"],
        "verify_source_tree": verified_ok,
        "updated_module_pins": bool(update_module_pins),
    }


# ---------------------------------------------------------------------------
# D1 (Intel TDX), D2 (AMD SEV-SNP), D3 (AWS Nitro) Evidence Issuers & Verifiers
# ---------------------------------------------------------------------------

def jwt_claims(
    j: int,
    m: dict[str, str],
    binding: bytes,
    pre: bytes,
    report: bytes,
    *,
    clock: datetime | None = None,
) -> dict[str, Any]:
    now_ts = int(_utc_clock(clock).timestamp())
    image = m["tdx_oci_sha256" if j == 1 else "sev_snp_oci_sha256"]
    return dict(
        iss=ISS,
        aud=AUD,
        iat=now_ts,
        nbf=now_ts,
        exp=now_ts + 120,
        sub=f"lab-{j}",
        hwmodel=HW[j],
        swname="CONFIDENTIAL_SPACE",
        swversion=["261200"],
        dbgstat="disabled-since-boot",
        secboot=True,
        submods={"container": {"image_digest": image}},
        eat_nonce=[h(binding).hex(), h(pre + h(report)).hex()],
    )


def jwt_issue(key: RsaPrivateKey, claims: dict[str, Any]) -> bytes:
    data = b64url_encode(canonical(HEADER)) + b"." + b64url_encode(canonical(claims))
    return data + b"." + b64url_encode(key.sign_rs256(data))


def jwt_check(
    j: int,
    token: bytes,
    key: RsaPublicKey,
    release: dict[str, Any],
    binding: bytes,
    pre: bytes,
    report: bytes,
    *,
    clock: datetime | None = None,
) -> str:
    now_ts = int(_utc_clock(clock).timestamp())
    header, c, sig = verify_call("evidence encoding", decode_jwt_unverified, token.decode("ascii"))
    check(header == HEADER and key.key_size == 2048, "OIDC key")
    verify_call("RS256", key.verify_rs256, sig, token.rsplit(b".", 1)[0])
    check(c["iss"] == ISS and c["aud"] == AUD, "issuer or audience")
    check(
        all(type(c[k]) is int for k in ("nbf", "iat", "exp"))
        and now_ts - 120 <= c["iat"] <= now_ts < c["exp"] <= c["iat"] + 120
        and c["nbf"] <= now_ts,
        "OIDC time",
    )
    check(c["hwmodel"] == HW[j], "vendor assignment")
    check(c["dbgstat"] == "disabled-since-boot" and c["secboot"] is True, "boot policy")
    sw = c["swversion"]
    check(
        c["swname"] == "CONFIDENTIAL_SPACE"
        and type(sw) is list
        and len(sw) == 1
        and isinstance(sw[0], str)
        and sw[0].isascii()
        and sw[0].isdecimal()
        and int(sw[0]) >= release["minimum_swversion"],
        "space release",
    )
    expected = jwt_claims(j, release["measurements"], binding, pre, report, clock=clock)
    check(
        c["submods"]["container"]["image_digest"] == expected["submods"]["container"]["image_digest"],
        "OCI measurement",
    )
    check(c["eat_nonce"] == expected["eat_nonce"], "OIDC binding")
    return c["hwmodel"]


# Quote v4, ECDSA-256 with QE report certification data (6) and PCK chain (5).
QHEADER = struct.pack("<HHI4x", 4, 2, 0x81) + bytes.fromhex("939a7233f79c4ca9940a0db3957f0607") + bytes(20)
QE_ID = h(b"fixture QE")
SVN = b"\x06" * 16


def _cert_data(kind: int, data: bytes) -> bytes:
    return struct.pack("<HI", kind, len(data)) + data


def tdx_issue(ca: Authority, m: dict[str, str], binding: bytes, fault: str = "") -> bytes:
    body = bytearray(584)
    body[:16] = SVN
    body[120] = int(fault == "tdx_debug")
    body[136:184] = bytes.fromhex(m["tdx_mrtd"])
    body[328:520] = b"".join(bytes.fromhex(m[f"rtmr{i}"]) for i in range(4))
    body[520:] = binding
    signed = QHEADER + body
    ak = ECPrivateKey.generate(P256)
    xy = ak.public_key().uncompressed()[1:]
    auth = h(b"QE authentication data")
    qe = bytearray(384)
    qe[64:96] = QE_ID
    qe[320:352] = h(xy + auth)
    pem = b"".join(c.to_pem() for c in ca.chain)
    bundle = (
        bytes(qe)
        + ca.key.sign_ecdsa_raw(bytes(qe))
        + struct.pack("<H", len(auth))
        + auth
        + _cert_data(5, pem)
    )
    signature = ak.sign_ecdsa_raw(signed) + xy + _cert_data(6, bundle)
    return signed + struct.pack("<I", len(signature)) + signature


def tdx_check(
    raw: bytes,
    m: dict[str, str],
    binding: bytes,
    anchor: bytes,
    *,
    clock: datetime | None = None,
) -> None:
    check(len(raw) > 1256 and raw[:48] == QHEADER, "TDX header")
    body, sig = raw[48:632], raw[636:]
    check(struct.unpack_from("<I", raw, 632)[0] == len(sig), "quote length")
    check(struct.unpack_from("<HI", sig, 128) == (6, len(sig) - 134), "QE wrapper")
    qe, xy = sig[134:], sig[64:128]
    check(
        struct.unpack_from("<H", qe, 448)[0] == 32
        and struct.unpack_from("<HI", qe, 482) == (5, len(qe) - 488),
        "PCK wrapper",
    )
    certs = verify_call("PCK encoding", load_pem_certificates, qe[488:])
    check(b"".join(c.to_pem() for c in certs) == qe[488:], "PCK encoding")
    pck_pub = chain_key(1, [c.to_der() for c in certs], anchor, clock=clock)
    verify_call("QE signature", pck_pub.verify_ecdsa_raw, qe[384:448], qe[:384])
    check(
        qe[64:96] == QE_ID
        and (qe[48] & 2) == 0
        and qe[320:384] == h(xy + qe[450:482]) + bytes(32),
        "QE identity",
    )
    ak = verify_call("TDX signature", ECPublicKey.from_encoded_point, P256, b"\x04" + xy)
    verify_call("TDX signature", ak.verify_ecdsa_raw, sig[:64], raw[:632])
    check(body[0:16] == SVN and not (body[120] & 1), "TD attributes")
    check(
        body[136:184].hex() == m["tdx_mrtd"]
        and all(body[328 + 48 * i : 376 + 48 * i].hex() == m[f"rtmr{i}"] for i in range(4)),
        "TD measurements",
    )
    check(body[520:] == binding, "REPORTDATA")


def snp_issue(ca: Authority, m: dict[str, str], binding: bytes, fault: str = "") -> bytes:
    b = bytearray(1184)
    policy = (1 << 17) | (int(fault == "snp_debug") << 19)
    struct.pack_into("<IIQ", b, 0, 2, 0, policy)
    struct.pack_into("<II", b, 48, 0, 1)
    for offset in (56, 384, 480, 496):
        b[offset : offset + 8] = TCB
    b[80:144] = binding
    b[144:192] = bytes.fromhex(m["snp_measurement"])
    b[416:480] = CHIP
    sig = ca.key.sign_ecdsa_raw(bytes(b[:672]))
    b[672:720], b[744:792] = sig[:48][::-1], sig[48:][::-1]
    return bytes(b)


def snp_check(
    raw: bytes,
    ders: list[bytes],
    m: dict[str, str],
    binding: bytes,
    anchor: bytes,
    *,
    clock: datetime | None = None,
) -> None:
    check(len(raw) == 1184, "SNP report length")
    vk = chain_key(2, ders, anchor, clock=clock)
    check(raw[720:744] == bytes(24) and raw[792:] == bytes(392), "SNP padding")
    verify_call("SNP signature", vk.verify_ecdsa_raw, raw[672:720][::-1] + raw[744:792][::-1], raw[:672])
    check(
        struct.unpack_from("<I", raw)[0] == 2
        and struct.unpack_from("<II", raw, 48) == (0, 1)
        and raw[72:76] == bytes(4),
        "SNP version or signer",
    )
    check(struct.unpack_from("<Q", raw, 8)[0] == (1 << 17), "SNP policy")
    check(
        raw[416:480] == CHIP and all(raw[k : k + 8] == TCB for k in (56, 384, 480, 496)),
        "SNP TCB",
    )
    check(raw[144:192].hex() == m["snp_measurement"], "SNP measurement")
    check(raw[80:144] == binding, "REPORT_DATA")


PROTECTED = cb({1: -35})  # COSE ES384


def cose_input(protected: bytes, payload: bytes) -> bytes:
    return cb(["Signature1", protected, b"", payload])


def pcrs(m: dict[str, str]) -> dict[int, bytes]:
    return {i: bytes.fromhex(m[f"pcr{i}" if i else "nitro_eif_pcr0_sha384"]) for i in (0, 1, 2, 8)}


def nitro_issue(
    ca: Authority,
    m: dict[str, str],
    challenge: bytes,
    epk: bytes,
    pre: bytes,
    fault: str = "",
    *,
    clock: datetime | None = None,
) -> bytes:
    now_ts = int(_utc_clock(clock).timestamp())
    leaf, inter, root = ca.ders()
    regs = pcrs(m)
    if fault == "pcr0":
        regs[0] = flip(regs[0])
    if fault == "nitro_debug":
        regs = {i: bytes(48) for i in regs}
    if fault == "pcr8":
        regs[8] = flip(regs[8])
    fields = dict(
        module_id="i-lab-enc1",
        timestamp=now_ts * 1000 - int(fault == "alternate"),
        digest="SHA384",
        pcrs=regs,
        certificate=leaf,
        cabundle=[root, inter],
        nonce=challenge,
        public_key=epk,
        user_data=h(pre + h(epk)),
    )
    payload = cb(fields)
    sig = ca.key.sign_ecdsa_raw(cose_input(PROTECTED, payload))
    if fault == "cose_payload":
        payload = cb(dict(fields, module_id="i-lab-enc2"))
    return cb([PROTECTED, {}, payload, sig])


def nitro_check(
    raw: bytes,
    m: dict[str, str],
    challenge: bytes,
    epk: bytes,
    pre: bytes,
    anchor: bytes,
    *,
    clock: datetime | None = None,
) -> str:
    now_ts = int(_utc_clock(clock).timestamp())
    protected, unprotected, payload, sig = uncb(raw)
    check(protected == PROTECTED and unprotected == {}, "COSE headers")
    doc = uncb(payload)
    root, inter = doc["cabundle"]
    pub = chain_key(3, [doc["certificate"], inter, root], anchor, clock=clock)
    verify_call("COSE ES384", pub.verify_ecdsa_raw, sig, cose_input(protected, payload))
    check(
        type(doc["timestamp"]) is int
        and 0 <= now_ts * 1000 - doc["timestamp"] <= 120000
        and doc["digest"] == "SHA384"
        and type(doc["module_id"]) is str
        and bool(doc["module_id"]),
        "NSM metadata",
    )
    regs = doc["pcrs"]
    check(all(type(v) is bytes and len(v) == 48 and v != bytes(48) for v in regs.values()), "Nitro debug")
    check(regs == pcrs(m), "PCR pins")
    check(doc["nonce"] == challenge, "NSM nonce")
    check(doc["public_key"] == epk and doc["user_data"] == h(pre + h(epk)), "NSM channel")
    return HW[3]


# ---------------------------------------------------------------------------
# Stage 1–3: Hello, Roster Challenge, Evidence Issuance & Mutual Admission Gate
# ---------------------------------------------------------------------------

def parse_secp256k1_point(raw: bytes) -> ECPublicKey:
    check(type(raw) is bytes and len(raw) == 33 and raw[0] in (2, 3), "SEC1")
    return verify_call("SEC1", ECPublicKey.from_encoded_point, SECP256K1, raw)


@dataclass(frozen=True)
class Hello:
    epk: bytes
    eta: bytes
    identity: bytes

    def row(self, j: int) -> bytes:
        return u(j) + self.epk + self.eta


def challenge_of(roster: dict[int, Hello]) -> bytes:
    check(set(roster) == set(IDS), "complete roster")
    for r in roster.values():
        parse_secp256k1_point(r.epk)
        parse_secp256k1_point(r.identity)
        check(len(r.eta) == 32, "randomness")
    check(len({p[1:] for r in roster.values() for p in (r.identity, r.epk)}) == 6, "distinct keys")
    return h(b"valun-3vendor-dkg/1:" + b"".join(roster[i].row(i) for i in IDS))


def precommit(roster: dict[int, Hello], release: dict[str, Any]) -> bytes:
    return h(
        b"F2/identity/"
        + h(canonical(release))
        + challenge_of(roster)
        + b"".join(u(i) + roster[i].identity for i in IDS)
    )


def issue(
    j: int,
    ca: Authority,
    issuer: RsaPrivateKey,
    release: dict[str, Any],
    roster: dict[int, Hello],
    fault: str = "",
    *,
    clock: datetime | None = None,
) -> bytes:
    now_ts = int(_utc_clock(clock).timestamp())
    m = release["measurements"]
    ch, pre, epk = challenge_of(roster), precommit(roster, release), roster[j].epk
    if fault == "old":
        ch = flip(ch)
    if fault == "other_channel":
        epk = ECPrivateKey.generate(SECP256K1).public_key().compressed()
    if j == 3:
        return nitro_issue(ca, m, ch, epk, pre, fault, clock=clock)
    binding = ch + h(epk)
    report_binding = flip(binding) if fault == "other_report" else binding
    report = (tdx_issue if j == 1 else snp_issue)(ca, m, report_binding, fault)
    if fault == "snp_sig":
        report = flip(report[:672]) + report[672:]
    if fault == "tdx_sig":
        report = flip(report[:632]) + report[632:]
    claims = jwt_claims(j, m, binding, pre, report, clock=clock)
    if fault == "image":
        claims["submods"]["container"]["image_digest"] = "sha256:" + "a" * 64
    if fault == "debug":
        claims["dbgstat"] = "enabled"
    if fault == "version":
        claims["swversion"] = ["261001"]
    if fault == "audience":
        claims["aud"] = "https://sts.googleapis.com"
    if fault == "expired":
        claims.update(iat=now_ts - 130, exp=now_ts - 10)
    token = jwt_issue(issuer, claims)
    if fault == "jwt_sig":
        token = token[:-2] + (b"A" if token[-2:-1] != b"A" else b"B") + token[-1:]
    return cb([token, report, ca.ders() if j == 2 else []])


def verify_peer(
    j: int,
    raw: bytes,
    roster: dict[int, Hello],
    release: dict[str, Any],
    anchors: dict[int, bytes],
    oidc: RsaPublicKey,
    *,
    clock: datetime | None = None,
) -> str:
    m = release["measurements"]
    ch, pre, key = challenge_of(roster), precommit(roster, release), roster[j].epk
    if j == 3:
        return nitro_check(raw, m, ch, key, pre, anchors[3], clock=clock)
    token, report, chain = uncb(raw)
    binding = ch + h(key)
    hw = jwt_check(j, token, oidc, release, binding, pre, report, clock=clock)
    if j == 1:
        check(chain == [], "TDX envelope")
        tdx_check(report, m, binding, anchors[1], clock=clock)
    else:
        snp_check(report, chain, m, binding, anchors[2], clock=clock)
    return hw


def admit(
    roster: dict[int, Hello],
    evidence: dict[int, bytes],
    manifest: bytes,
    anchors: dict[int, bytes],
    oidc: RsaPublicKey,
    delivery: dict[tuple[int, int], bytes] | None = None,
    *,
    clock: datetime | None = None,
    release_public_hex: str = RELEASE_PUBLIC,
    allow_offline_fixture: bool = False,
    verify_source_tree: bool = False,
    repo_root: Path | None = None,
    expected_commit: str | None = None,
) -> tuple[bytes, bytes, bytes]:
    check(set(evidence) == set(roster) == set(IDS), "complete roster")
    views: list[tuple[bytes, bytes, bytes]] = []
    for i in IDS:
        release = authenticate_manifest(
            manifest,
            release_public_hex=release_public_hex,
            verify_source_tree=verify_source_tree,
            repo_root=repo_root,
            expected_commit=expected_commit,
        )
        if release["profile"] == "OFFLINE_FIXTURE_ONLY/v1":
            check(allow_offline_fixture, "offline fixture profile")
        received = {j: (delivery or {}).get((j, i), evidence[j]) for j in IDS}
        # Every domain verifies its own local evidence as well as both remote peers.
        try:
            identities = {
                j: verify_peer(j, received[j], roster, release, anchors, oidc, clock=clock)
                for j in (i, *[j for j in IDS if j != i])
            }
        except Reject:
            raise
        except (ValueError, TypeError, KeyError, IndexError, AttributeError, struct.error) as exc:
            raise Reject("evidence encoding") from exc
        check(identities == HW and len(set(identities.values())) == 3, "vendor coverage")
        views.append((h(received[1]), h(received[2]), h(received[3])))
    check(len(set(views)) == 1, "evidence agreement")
    return views[0]


# ---------------------------------------------------------------------------
# Stage 4: 2-Round Commit-Reveal Feldman DKG + ChaCha20-Poly1305 ECDH + FROST
# ---------------------------------------------------------------------------

def _encode_k1(pt: Point) -> bytes:
    check(pt is not None, "finite point")
    return SECP256K1.encode_compressed(pt)


def _add_k1(a: Point, b: Point) -> Point:
    return SECP256K1.add(a, b)


def _total_k1(points: Any) -> Point:
    acc: Point = None
    for pt in points:
        acc = SECP256K1.add(acc, pt)
    return acc


def _base_k1(k: int) -> Point:
    return SECP256K1.base_mul(k)


def _mul_k1(k: int, pt: Point) -> Point:
    return SECP256K1.mul(k, pt)


_FROST_RECEIPT_COUNTER = count(1)


def _lagrange(pair: tuple[int, int], i: int) -> int:
    (j,) = set(pair) - {i}
    return (j * pow(j - i, -1, N)) % N


def label_for(
    release: dict[str, Any],
    roster: dict[int, Hello],
    digests: tuple[bytes, bytes, bytes],
    role: int,
) -> bytes:
    check(role in (1, 2) and len(digests) == 3, "role or roster")
    label = (
        bytes.fromhex(release["network"])
        + bytes.fromhex(release["vault"])
        + h(canonical(release))
        + be(release["epoch"], 8)
        + u(role)
        + challenge_of(roster)
        + b"".join(u(i) + roster[i].identity + digests[i - 1] + roster[i].epk for i in IDS)
    )
    check(len(label) == 434, "label length")
    return label


def context(label: bytes) -> bytes:
    return h(b"F2/roster/" + bytes(IDS) + frame(label))


def seal(ctx: bytes, j: int, opening: bytes) -> bytes:
    return h(b"F2/commit/" + ctx + u(j) + opening)


def challenge_pok(ctx: bytes, j: int, points: bytes) -> int:
    return num(h(b"F2/pok/" + ctx + u(j) + points)) % N


def share_cipher(local_key: ECPrivateKey, remote_epk: bytes, aad: bytes, ctx: bytes) -> ChaCha20Poly1305:
    shared = local_key.ecdh(parse_secp256k1_point(remote_epk))
    key = hkdf_sha256(shared, 32, salt=ctx, info=b"F2/share-key/" + aad)
    return ChaCha20Poly1305(key)


def ceremony(
    release: dict[str, Any],
    roster: dict[int, Hello],
    digests: tuple[bytes, bytes, bytes],
    role: int,
    channel: dict[int, ECPrivateKey],
    identity: dict[int, ECPrivateKey],
    fault: str = "",
) -> tuple[tuple[tuple[int, int], dict[int, int], dict[int, tuple[int, int]]], dict[str, Any]]:
    label = label_for(release, roster, digests, role)
    ctx = context(label)
    seals: dict[int, bytes] = {}
    hidden: dict[int, bytes] = {}
    values: dict[int, dict[int, int]] = {}
    wire: dict[str, int] = {}

    def broadcast(kind: bytes, bodies: dict[int, bytes], prefix: bytes) -> bytes:
        check(set(bodies) == set(IDS), "broadcast barrier")
        packets: dict[int, bytes] = {}
        for j in IDS:
            sender_ctx = ctx
            if fault == "round_context" and kind == b"F2/R1/" and j == 1:
                altered = (flip(digests[0]), digests[1], digests[2])
                sender_ctx = context(label_for(release, roster, altered, role))
            msg = kind + sender_ctx + prefix + u(j) + bodies[j]
            signature = identity[j].sign_ecdsa_raw(msg)
            if fault == "round_auth" and kind == b"F2/R1/" and j == 1:
                signature = flip(signature)
            packets[j] = bodies[j] + signature
        wire[kind.decode("ascii")] = 2 * sum(map(len, packets.values()))
        for i in IDS:
            for j, packet in packets.items():
                if i != j:
                    verify_call(
                        "round authentication",
                        parse_secp256k1_point(roster[j].identity).verify_ecdsa_raw,
                        packet[-64:],
                        kind + ctx + prefix + u(j) + packet[:-64],
                    )
        return h(b"".join(u(j) + packets[j] for j in IDS))

    for j in IDS:
        dealer_sk32 = h(b"F2/dealer-secret/" + be(identity[j].d, 32) + be(channel[j].d, 32))
        dealer_pk33 = roster[j].identity
        dealer_ctx_msg = ctx + u(role) + u(j)
        a = hedged_nonce_scalar(
            dealer_sk32,
            dealer_pk33,
            dealer_ctx_msg,
            domain=b"valun/3vendor-dkg/poly-a/1",
            aux_rand=os.urandom(32),
            salt=b"a:" + u(role) + u(j),
        )
        b = hedged_nonce_scalar(
            dealer_sk32,
            dealer_pk33,
            dealer_ctx_msg,
            domain=b"valun/3vendor-dkg/poly-b/1",
            aux_rand=os.urandom(32),
            salt=b"b:" + u(role) + u(j),
        )
        a_pt_bytes = _encode_k1(_base_k1(a))
        b_pt_bytes = _encode_k1(_base_k1(b))
        r = hedged_nonce_scalar(
            be(a, 32),
            a_pt_bytes,
            dealer_ctx_msg + a_pt_bytes + b_pt_bytes,
            domain=b"valun/3vendor-dkg/feldman-pok/1",
            aux_rand=os.urandom(32),
            salt=b"pok:" + u(role) + u(j),
        )
        points = a_pt_bytes + b_pt_bytes + _encode_k1(_base_k1(r))
        z = (r + challenge_pok(ctx, j, points) * a) % N
        if fault == "proof" and j == 1:
            z = (z + 1) % N
        hidden[j] = points + be(z)
        dealer_ctx = ctx
        if fault == "digest" and j == 1:
            other = (flip(digests[0]), digests[1], digests[2])
            dealer_ctx = context(label_for(release, roster, other, role))
        seals[j] = seal(dealer_ctx, j, hidden[j])
        values[j] = {i: (a + b * i) % N for i in IDS}

    barrier = broadcast(b"F2/R1/", seals, b"")
    openings = hidden.copy()
    if fault == "opening":
        op = openings[1]
        openings[1] = op[:33] + u(op[33] ^ 1) + op[34:]
    transcript = broadcast(b"F2/R2/", openings, barrier)

    a_pts: dict[int, tuple[int, int]] = {}
    b_pts: dict[int, tuple[int, int]] = {}
    for j, op in openings.items():
        check(len(op) == 131 and seals[j] == seal(ctx, j, op), "seal mismatch")
        a_pt, b_pt, r_pt = (parse_secp256k1_point(op[k : k + 33]).point for k in (0, 33, 66))
        a_pts[j], b_pts[j] = a_pt, b_pt
        z = num(op[99:])
        c = challenge_pok(ctx, j, op[:99])
        check(0 < c and z < N and _base_k1(z) == _add_k1(r_pt, _mul_k1(c, a_pt)), "Feldman PoK")

    group = _total_k1(a_pts.values())
    slope = _total_k1(b_pts.values())
    check(group is not None and slope is not None, "group degree")
    assert group is not None and slope is not None

    pub: dict[int, tuple[int, int]] = {}
    shares: dict[int, int] = {}
    wire["encrypted_evaluations"] = 0
    for i in IDS:
        incoming: list[int] = []
        for j in IDS:
            s = values[j][i]
            if i != j:
                aad = b"F2/share/" + ctx + barrier + h(openings[j]) + u(j) + u(i)
                nonce = h(b"F2/share-nonce/" + aad + be(channel[j].d, 32) + os.urandom(32))[:12]
                enc = share_cipher(channel[j], roster[i].epk, aad, ctx)
                if fault == "evaluation" and (j, i) == (1, 2):
                    s = (s + 1) % N
                packet = nonce + enc.encrypt(nonce, be(s), aad)
                wire["encrypted_evaluations"] += len(packet)
                if fault == "tag" and (j, i) == (1, 2):
                    packet = flip(packet)
                dec = share_cipher(channel[i], roster[j].epk, aad, ctx)
                s = num(verify_call("share AEAD", dec.decrypt, packet[:12], packet[12:], aad))
            check(s < N and _base_k1(s) == _add_k1(a_pts[j], _mul_k1(i, b_pts[j])), "Feldman evaluation")
            incoming.append(s)
        shares[i] = sum(incoming) % N
        pub_i = _add_k1(group, _mul_k1(i, slope))
        check(pub_i is not None and _base_k1(shares[i]) == pub_i, "aggregate share")
        assert pub_i is not None
        pub[i] = pub_i

    for pair in combinations(IDS, 2):
        check(_total_k1(_mul_k1(_lagrange(pair, i), pub[i]) for i in pair) == group, "pair interpolation")

    ready = h(ctx + barrier + transcript + _encode_k1(group) + b"".join(_encode_k1(pub[i]) for i in IDS))
    acks = {i: ready for i in IDS if i != 3 or fault != "partial_ack"}
    broadcast(b"F2/ready/", acks, b"")
    summary = dict(
        role=role,
        label_bytes=len(label),
        context=ctx.hex(),
        group=_encode_k1(group).hex(),
        proofs=3,
        evaluations=9,
        interpolations=3,
        seals_bytes=sum(map(len, seals.values())),
        openings_bytes=sum(map(len, openings.values())),
        delivered_bytes=wire,
        ready_acks=len(acks),
    )
    return (group, shares, pub), summary


def frost_sign_receipt(
    setup: tuple[tuple[int, int], dict[int, int], dict[int, tuple[int, int]]],
    ctx: bytes,
    pair: tuple[int, int],
    burned: set[bytes],
    *,
    message: bytes | None = None,
) -> dict[str, Any]:
    group, shares, pub = setup
    pk = _encode_k1(group)
    msg = h(b"wave5 offline FROST test/" + ctx + bytes(pair)) if message is None else bytes(message)
    call_seq = next(_FROST_RECEIPT_COUNTER)
    for attempt in range(1, 257):
        sid = h(
            b"F2/frost-sid/"
            + ctx
            + bytes(pair)
            + frame(msg)
            + be(call_seq, 8)
            + be(len(burned), 8)
            + be(attempt, 4)
            + os.urandom(32)
        )
        secret: dict[int, tuple[int, int]] = {}
        for i in pair:
            sk_i = be(shares[i], 32)
            pk_i = _encode_k1(pub[i])
            nonce_msg = ctx + frame(msg) + sid + bytes(pair) + u(i)
            slot_tag = be(call_seq, 8) + be(len(burned), 8) + be(attempt, 4) + u(i)
            d_i = hedged_nonce_scalar(
                sk_i,
                pk_i,
                nonce_msg,
                domain=b"valun/3vendor-frost/hiding/1",
                aux_rand=os.urandom(32),
                salt=b"d:" + slot_tag,
            )
            b_i = hedged_nonce_scalar(
                sk_i,
                pk_i,
                nonce_msg,
                domain=b"valun/3vendor-frost/binding/1",
                aux_rand=os.urandom(32),
                salt=b"b:" + slot_tag,
            )
            secret[i] = (d_i, b_i)
        rows = {i: u(i) + b"".join(_encode_k1(_base_k1(k)) for k in secret[i]) for i in pair}
        packet = (
            b"F2/rho/"
            + frame(b"receipt")
            + sid
            + pk
            + frame(msg)
            + frame(b"")
            + b"".join(rows.values())
        )
        ids = {h(b"F2/id/" + row) for row in rows.values()}
        xs = {row[k : k + 32] for row in rows.values() for k in (2, 35)}
        check(len(ids) == 2 and len(xs) == 4 and burned.isdisjoint(ids | xs), "nonce registry")
        burned.update(ids | xs)
        rho = {i: num(h(packet + u(i))) % N for i in pair}
        r_i = {i: _add_k1(_base_k1(secret[i][0]), _mul_k1(rho[i], _base_k1(secret[i][1]))) for i in pair}
        r_agg = _total_k1(r_i.values())
        if not r_agg or not all(r_i.values()) or not all(rho.values()):
            continue
        e = num(blake2b(_encode_k1(r_agg) + msg + pk, digest_size=32).digest())
        if not (0 < e < (1 << 255)):
            continue
        parts: list[int] = []
        for i in pair:
            d_i, b_i = secret[i]
            c_i = (e * _lagrange(pair, i)) % N
            z_i = (d_i + rho[i] * b_i + c_i * shares[i]) % N
            check(_base_k1(z_i) == _add_k1(r_i[i], _mul_k1(c_i, pub[i])), "FROST partial")
            parts.append(z_i)
        response = sum(parts) % N
        if 0 < response < (1 << 255):
            sig = _encode_k1(r_agg) + be(response)
            check(
                schnorr_verify(sig, msg, pk) and not schnorr_verify(sig, flip(msg), pk),
                "receipt verification",
            )
            return dict(
                pair=list(pair),
                attempts=attempt,
                message=msg.hex(),
                signature=sig.hex(),
                independent_verify=True,
            )
    raise Reject("signature trial limit")


# ---------------------------------------------------------------------------
# Pure-Python Exhaustive Finite Symbolic Delivery & Spot Safety Invariants
# ---------------------------------------------------------------------------

def verify_admission_model_invariants() -> dict[str, str]:
    """Exhaustively prove the exact 11 Wave 5 admission & spot-availability SAT/UNSAT laws
    in pure Python stdlib (zero z3 dependency)."""

    def check_delivery_sat(
        *,
        integrity: bool,
        measurement: bool,
        possession: bool,
        require_gates: tuple[int, ...] = (0, 1, 2),
        require_bad_build: bool = False,
        require_collapse: bool = False,
        require_repeated: bool = False,
        require_stale: bool = False,
    ) -> str:
        # Finite model: source 0 is ordinary software (vendor=0, approved=False);
        # sources 1..3 have arbitrary vendor in {1,2,3}, approved in {F,T}, fresh in {F,T}.
        # For each slot i in 0..2 (representing domain i+1), if gate[i] holds:
        #   ok=match=bound=True and claim == i+1.
        # Under axioms:
        #   integrity & ok => src != 0 and claim == vendors[src]
        #   integrity & measurement & ok & match => approved[src]
        #   integrity & possession & ok & bound => endpoint == src and fresh[src]
        for v1, v2, v3 in product((1, 2, 3), repeat=3):
            vendors = (0, v1, v2, v3)
            for a1, a2, a3 in product((False, True), repeat=3):
                approved = (False, a1, a2, a3)
                for f0, f1, f2, f3 in product((False, True), repeat=4):
                    fresh = (f0, f1, f2, f3)
                    # Determine valid (endpoint) choices per slot i in 0..2
                    slot_endpoints: list[set[int]] = []
                    possible = True
                    for slot in range(3):
                        domain_id = slot + 1
                        if slot in require_gates:
                            # Gate requires ok=match=bound=True and claim=domain_id
                            valid_srcs: list[int] = []
                            for src in range(4):
                                if integrity and (src == 0 or vendors[src] != domain_id):
                                    continue
                                if integrity and measurement and not approved[src]:
                                    continue
                                valid_srcs.append(src)
                            if not valid_srcs:
                                possible = False
                                break
                            if integrity and possession:
                                eps = {src for src in valid_srcs if fresh[src]}
                            else:
                                eps = {0, 1, 2, 3}
                            if not eps:
                                possible = False
                                break
                            slot_endpoints.append(eps)
                        else:
                            slot_endpoints.append({0, 1, 2, 3})
                    if not possible:
                        continue
                    for ep0, ep1, ep2 in product(*slot_endpoints):
                        eps_tuple = (ep0, ep1, ep2)
                        if require_bad_build and all(approved[ep] for ep in eps_tuple):
                            continue
                        if require_collapse and len({vendors[ep] for ep in eps_tuple}) == 3:
                            continue
                        if require_repeated and len(set(eps_tuple)) == 3:
                            continue
                        if require_stale and all(fresh[ep] for ep in eps_tuple):
                            continue
                        return "SAT"
        return "UNSAT"

    def check_spot_sat(max_spot: int, min_lost: int) -> str:
        for spot in product((False, True), repeat=3):
            if sum(spot) > max_spot:
                continue
            for lost in product((False, True), repeat=3):
                if any(l and not s for s, l in zip(spot, lost)):
                    continue
                if sum(lost) >= min_lost:
                    return "SAT"
        return "UNSAT"

    results = {
        "valid_activation": check_delivery_sat(integrity=True, measurement=True, possession=True),
        "unmeasured_enrollment": check_delivery_sat(integrity=True, measurement=True, possession=True, require_bad_build=True),
        "fewer_than_three_vendors": check_delivery_sat(integrity=True, measurement=True, possession=True, require_collapse=True),
        "repeated_endpoint": check_delivery_sat(integrity=True, measurement=True, possession=True, require_repeated=True),
        "stale_participant": check_delivery_sat(integrity=True, measurement=True, possession=True, require_stale=True),
        "without_measurement_binding": check_delivery_sat(integrity=True, measurement=False, possession=True, require_bad_build=True),
        "without_key_binding": check_delivery_sat(integrity=True, measurement=True, possession=False, require_collapse=True),
        "without_issuer_integrity": check_delivery_sat(integrity=False, measurement=True, possession=True, require_bad_build=True),
        "two_gates_only": check_delivery_sat(integrity=True, measurement=True, possession=True, require_gates=(0, 1), require_bad_build=True),
        "two_spot_losses_with_one_spot": check_spot_sat(max_spot=1, min_lost=2),
        "two_spot_losses_with_two_spot": check_spot_sat(max_spot=2, min_lost=2),
    }
    expected = {
        "valid_activation": "SAT",
        "unmeasured_enrollment": "UNSAT",
        "fewer_than_three_vendors": "UNSAT",
        "repeated_endpoint": "UNSAT",
        "stale_participant": "UNSAT",
        "without_measurement_binding": "SAT",
        "without_key_binding": "SAT",
        "without_issuer_integrity": "SAT",
        "two_gates_only": "SAT",
        "two_spot_losses_with_one_spot": "UNSAT",
        "two_spot_losses_with_two_spot": "SAT",
    }
    for name, want in expected.items():
        check(results[name] == want, name)
    return results


# ---------------------------------------------------------------------------
# 3-Vendor FinOps Cost Model (`730 hr/mo`)
# ---------------------------------------------------------------------------

def three_vendor_finops_model() -> dict[str, Any]:
    """Illustrative pre-tax USD assumptions. Compute discounts apply to base only."""
    d_cls = Decimal
    hours = 730
    plans = ("on_demand", "one_year", "three_year", "spot")
    multipliers = {"GCP": ("1", ".63", ".45", ".30"), "AWS": ("1", ".70", ".50", ".30")}
    rates = {
        "c3-standard-4": (1, ".2016", ".056"),
        "n2d-standard-2": (2, ".0845", ".028"),
        "n2d-standard-4": (2, ".169", ".056"),
        "c3d-standard-4": (2, ".197", ".056"),
        "c7g.xlarge": (3, ".145", "0"),
        "c6i.xlarge": (3, ".170", "0"),
        "c7i.xlarge": (3, ".1785", "0"),
        "c6a.xlarge": (3, ".153", "0"),
    }
    traffic = {"FROST": 2, "3PC_RSS": 8}
    egress = {"GCP_cross_cloud": ".12", "AWS_cross_cloud": ".09", "GCP_cross_zone": ".01"}
    fees: dict[str, dict[str, str]] = {
        "GCP": dict(
            boot_20GB="2.00",
            ipv4=str(hours * d_cls(".005")),
            kms_version=".06",
            kms_calls=".03",
            snapshot_GCS=".020",
            object_ops=".09",
            journal_ops=".50",
            gcp_zone=str(sum(traffic.values()) * d_cls(egress["GCP_cross_zone"])),
        ),
        "AWS": dict(
            boot_20GB="1.60",
            ipv4=str(hours * d_cls(".005")),
            kms_key="1",
            kms_calls=".03",
            snapshot_S3=".023",
            object_ops=".09",
            dynamodb=".15",
            gcp_zone="0",
        ),
    }
    for cloud, links in (("GCP", 1), ("AWS", 2)):
        rate = d_cls(egress[cloud + "_cross_cloud"])
        fees[cloud].update(
            frost_tls=str(links * traffic["FROST"] * rate),
            rss_tls=str(links * traffic["3PC_RSS"] * rate),
        )

    def money(value: Decimal) -> float:
        return float(value.quantize(d_cls(".01"), rounding=ROUND_HALF_UP))

    rows: dict[str, Any] = {}
    for sku, (domain, price, extra) in rates.items():
        cloud = "AWS" if domain == 3 else "GCP"
        shared = sum((d_cls(v) for v in fees[cloud].values()), d_cls("0"))
        row: dict[str, Any] = dict(
            domain=domain,
            cloud=cloud,
            base_per_hour=float(price),
            premium_per_hour=float(extra),
            noncompute=money(shared),
        )
        for tier, multiplier in zip(plans, multipliers[cloud]):
            base_charge = hours * d_cls(price) * d_cls(multiplier)
            premium = hours * d_cls(extra)
            row[tier] = dict(
                base=money(base_charge),
                premium=money(premium),
                compute=money(base_charge + premium),
                total=money(base_charge + premium + shared),
            )
        rows[sku] = row

    mixes: dict[str, Any] = {}
    for name, amd, nitro in (
        ("minimum", "n2d-standard-2", "c7g.xlarge"),
        ("balanced", "n2d-standard-4", "c7g.xlarge"),
        ("larger_x86", "n2d-standard-4", "c7i.xlarge"),
    ):
        skus = ("c3-standard-4", amd, nitro)

        def stack(tiers: list[str]) -> float:
            return round(sum(rows[sku][plan]["total"] for sku, plan in zip(skus, tiers)), 2)

        mixes[name] = dict(
            skus=skus,
            **{p: stack([p] * 3) for p in plans},
            one_spot_with_one_year={
                str(i): stack(["spot" if i == j else "one_year" for j in IDS]) for i in IDS
            },
        )
    return dict(
        currency="USD",
        hours=hours,
        status="offline planning assumptions, not a price quote",
        tiers=plans,
        base_multipliers=multipliers,
        monthly_fees=fees,
        outbound_GB_per_directed_link=traffic,
        rates_per_GB={k: float(v) for k, v in egress.items()},
        by_sku=rows,
        topologies=mixes,
    )


# ---------------------------------------------------------------------------
# Full End-to-End 3-Vendor Conformance & 36/36 Operator-Injection Runner
# ---------------------------------------------------------------------------

def default_release_manifest_path() -> Path:
    return Path(__file__).resolve().parents[1] / "enclave" / "RELEASE_MEASUREMENTS.json"


def run_3vendor_dkg_conformance(
    manifest_bytes: bytes | None = None,
    *,
    clock: datetime | None = None,
    oidc_issuer_key: RsaPrivateKey | None = None,
    release_public_hex: str = RELEASE_PUBLIC,
) -> dict[str, Any]:
    """Execute the full 4-stage 3-vendor mutual-attestation DKG + 2-of-3 FROST receipts +
    all 36/36 operator-injection negative rejections + 11 finite symbolic invariants."""
    now_dt = _utc_clock(clock)
    manifest = default_release_manifest_path().read_bytes() if manifest_bytes is None else manifest_bytes
    release = authenticate_manifest(manifest, release_public_hex=release_public_hex)
    authorities = {i: Authority.make(i, clock=now_dt) for i in IDS}
    anchors = {i: ca.ders()[-1] for i, ca in authorities.items()}
    issuer = RsaPrivateKey.generate(2048) if oidc_issuer_key is None else oidc_issuer_key
    oidc = issuer.public_key()
    check(len(set(anchors.values())) == 3, "distinct roots")

    timing: dict[str, float] = {}

    def mark(label_name: str, t_prev: int) -> int:
        now_ns = perf_counter_ns()
        timing[label_name] = round((now_ns - t_prev) / 1e6, 3)
        return now_ns

    t0 = perf_counter_ns()
    channel = {i: ECPrivateKey.generate(SECP256K1) for i in IDS}
    identity = {i: ECPrivateKey.generate(SECP256K1) for i in IDS}
    roster = {
        i: Hello(
            channel[i].public_key().compressed(),
            secrets.token_bytes(32),
            identity[i].public_key().compressed(),
        )
        for i in IDS
    }
    ch = challenge_of(roster)
    t = mark("hello", t0)

    evidence = {i: issue(i, authorities[i], issuer, release, roster, clock=now_dt) for i in IDS}
    t = mark("synthetic_issuance", t)

    digests = admit(
        roster,
        evidence,
        manifest,
        anchors,
        oidc,
        clock=now_dt,
        release_public_hex=release_public_hex,
        allow_offline_fixture=True,
    )
    t = mark("three_local_and_six_remote_checks", t)

    roles: list[dict[str, Any]] = []
    setup: Any = None
    for role in (1, 2):
        setup, result = ceremony(release, roster, digests, role, channel, identity)
        roles.append(result)
        t = mark(f"role_{role}_dkg", t)
    check(roles[0]["group"] != roles[1]["group"], "role separation")
    timing["through_activation"] = round((t - t0) / 1e6, 3)

    burned: set[bytes] = set()
    signatures = [
        frost_sign_receipt(setup, bytes.fromhex(roles[1]["context"]), pair, burned)
        for pair in combinations(IDS, 2)
    ]
    mark("three_receipts_including_retries", t)

    negatives: list[dict[str, Any]] = []

    def expect(case: str, phase: str, reason: str, fn: Any) -> None:
        try:
            fn()
        except Reject as err:
            check(str(err) == reason, f"{case} expected {reason}, got {err}")
            negatives.append(dict(case=case, phase=phase, rejected=True, reason=str(err)))
            return
        raise AssertionError("unexpected acceptance: " + case)

    def gate(j: int, raw: bytes, trust: dict[int, bytes] = anchors) -> tuple[bytes, bytes, bytes]:
        return admit(
            roster,
            {**evidence, j: raw},
            manifest,
            trust,
            oidc,
            clock=now_dt,
            release_public_hex=release_public_hex,
            allow_offline_fixture=True,
        )

    for j, case, reason in (
        (3, "independent_root", "pinned root"),
        (1, "image", "OCI measurement"),
        (2, "image", "OCI measurement"),
        (3, "pcr0", "PCR pins"),
        (1, "debug", "boot policy"),
        (1, "tdx_debug", "TD attributes"),
        (2, "snp_debug", "SNP policy"),
        (3, "nitro_debug", "Nitro debug"),
        (2, "second_tdx", "vendor assignment"),
        (1, "old", "OIDC binding"),
        (3, "old", "NSM nonce"),
        (3, "other_channel", "NSM channel"),
        (3, "expired_leaf", "certificate window"),
        (3, "cose_payload", "COSE ES384"),
        (1, "other_report", "REPORTDATA"),
        (2, "other_report", "REPORT_DATA"),
        (2, "snp_sig", "SNP signature"),
        (1, "tdx_sig", "TDX signature"),
        (2, "jwt_sig", "RS256"),
        (2, "version", "space release"),
        (1, "audience", "issuer or audience"),
        (2, "expired", "OIDC time"),
        (3, "pcr8", "PCR pins"),
    ):
        ca, trust = authorities[j], anchors
        if case == "independent_root":
            ca = Authority.make(j, alternate=True, clock=now_dt)
        if case == "expired_leaf":
            ca = Authority.make(j, expired=True, clock=now_dt)
            trust = {**anchors, j: ca.ders()[-1]}
        raw = evidence[1] if case == "second_tdx" else issue(j, ca, issuer, release, roster, case, clock=now_dt)
        expect(f"D{j}_{case}", "admission", reason, lambda j=j, raw=raw, trust=trust: gate(j, raw, trust))

    expect(
        "partial_roster",
        "admission",
        "complete roster",
        lambda: admit(
            roster,
            {i: evidence[i] for i in (1, 3)},
            manifest,
            anchors,
            oidc,
            clock=now_dt,
            release_public_hex=release_public_hex,
            allow_offline_fixture=True,
        ),
    )

    changed_doc = json.loads(manifest)
    changed_doc["release"]["epoch"] += 1
    expect(
        "manifest_change",
        "admission",
        "release signature",
        lambda: admit(
            roster,
            evidence,
            canonical(changed_doc),
            anchors,
            oidc,
            clock=now_dt,
            release_public_hex=release_public_hex,
            allow_offline_fixture=True,
        ),
    )

    changed_roster = {
        **roster,
        2: Hello(
            ECPrivateKey.generate(SECP256K1).public_key().compressed(),
            roster[2].eta,
            roster[2].identity,
        ),
    }
    expect(
        "changed_hello_epk",
        "admission",
        "OIDC binding",
        lambda: admit(
            changed_roster,
            evidence,
            manifest,
            anchors,
            oidc,
            clock=now_dt,
            release_public_hex=release_public_hex,
            allow_offline_fixture=True,
        ),
    )

    expect("extra_cbor", "admission", "CBOR canonical", lambda: gate(3, evidence[3] + b"\x00"))

    other = issue(3, authorities[3], issuer, release, roster, "alternate", clock=now_dt)
    expect(
        "different_valid_evidence",
        "admission",
        "evidence agreement",
        lambda: admit(
            roster,
            evidence,
            manifest,
            anchors,
            oidc,
            {(3, 2): other},
            clock=now_dt,
            release_public_hex=release_public_hex,
            allow_offline_fixture=True,
        ),
    )

    for case, phase, reason in (
        ("round_auth", "seal", "round authentication"),
        ("round_context", "seal", "round authentication"),
        ("digest", "open", "seal mismatch"),
        ("opening", "open", "seal mismatch"),
        ("proof", "open", "Feldman PoK"),
        ("tag", "delivery", "share AEAD"),
        ("evaluation", "delivery", "Feldman evaluation"),
        ("partial_ack", "activation", "broadcast barrier"),
    ):
        expect(case, phase, reason, lambda case=case: ceremony(release, roster, digests, 1, channel, identity, case))

    check(set(REQUIRED_CONFORMANCE_CASES) <= {item["case"] for item in negatives}, "required conformance")

    deliveries = dict(
        hellos=2 * sum(len(r.row(j) + r.identity) for j, r in roster.items()),
        quotes=2 * sum(map(len, evidence.values())),
        dkg_and_activation=sum(sum(r["delivered_bytes"].values()) for r in roles),
    )
    uniform = (deliveries["hellos"] + deliveries["dkg_and_activation"]) // 6
    cross_cloud = {
        "GCP_to_AWS": 2 * uniform + len(evidence[1]) + len(evidence[2]),
        "AWS_to_GCP": 2 * uniform + 2 * len(evidence[3]),
    }

    return dict(
        status="PASS",
        scope="offline synthetic only (zero third-party pip deps)",
        clock_utc=now_dt.isoformat(),
        versions=dict(python=sys.version.split()[0], third_party_deps=0),
        manifest_sha256=h(manifest).hex(),
        hardware=HW,
        challenge=ch.hex(),
        quote_bytes={i: len(raw) for i, raw in evidence.items()},
        evidence_sha256=[d.hex() for d in digests],
        peer_checks=6,
        roles=roles,
        signatures=signatures,
        burned_ids_and_x=len(burned),
        application_bytes={**deliveries, "total": sum(deliveries.values())},
        cross_cloud_application_bytes=cross_cloud,
        local_elapsed_ms=timing,
        required_cases=list(REQUIRED_CONFORMANCE_CASES),
        required_passed=f"{len(REQUIRED_CONFORMANCE_CASES)}/12",
        negative_count=len(negatives),
        negative_vectors=negatives,
        invariants=verify_admission_model_invariants(),
        costs=three_vendor_finops_model(),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valun 3-Vendor Mutual-Attestation DKG & Release Manifest CLI"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_resign = sub.add_parser(
        "resign-manifest",
        help="Regenerate and Ed25519-sign enclave/RELEASE_MEASUREMENTS.json over finalized INPUTS",
    )
    p_resign.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    p_resign.add_argument("--commit", default=None, help="40-hex git commit SHA (defaults to HEAD)")
    p_resign.add_argument(
        "--signing-seed-hex",
        default=None,
        help="Optional 64-hex Ed25519 seed (or set VALUN_RELEASE_SIGNING_SEED_HEX; generates fresh key if omitted)",
    )
    p_resign.add_argument("--out", type=Path, default=None, help="Output manifest path (defaults to enclave/RELEASE_MEASUREMENTS.json)")
    p_resign.add_argument(
        "--update-pins",
        action="store_true",
        help="Update RELEASE_PUBLIC and REVISION in valun_core/three_vendor_dkg.py",
    )
    p_resign.add_argument("--no-verify", action="store_true", help="Skip immediate verify_source_tree=True self-check")

    p_verify = sub.add_parser(
        "verify-manifest",
        help="Authenticate enclave/RELEASE_MEASUREMENTS.json (optionally with verify_source_tree=True)",
    )
    p_verify.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    p_verify.add_argument("--manifest", type=Path, default=None)
    p_verify.add_argument("--release-public", default=RELEASE_PUBLIC)
    p_verify.add_argument("--expected-commit", default=None)
    p_verify.add_argument("--verify-source-tree", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "resign-manifest":
        seed_hex = args.signing_seed_hex or os.environ.get("VALUN_RELEASE_SIGNING_SEED_HEX", "").strip() or None
        seed = bytes.fromhex(seed_hex) if seed_hex is not None else None
        report = resign_release_manifest(
            repo_root=args.repo_root,
            commit=args.commit,
            signing_seed=seed,
            output_path=args.out,
            update_module_pins=args.update_pins,
            verify=not args.no_verify,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    if args.command == "verify-manifest":
        root = args.repo_root.resolve()
        mpath = args.manifest if args.manifest is not None else (root / "enclave" / "RELEASE_MEASUREMENTS.json")
        rel = authenticate_manifest(
            mpath.read_bytes(),
            release_public_hex=args.release_public,
            verify_source_tree=args.verify_source_tree,
            repo_root=root,
            expected_commit=args.expected_commit,
        )
        print(
            json.dumps(
                {
                    "ok": True,
                    "commit": rel["commit"],
                    "profile": rel["profile"],
                    "source_sha256": rel["source_sha256"],
                    "verify_source_tree": bool(args.verify_source_tree),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
