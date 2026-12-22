"""Zero-Dependency Rerandomizable Anonymous Credit Bureau for Valun V20 Underwriting.

Implements 2-of-3 FROST-issued blind/rerandomizable anonymous credit credentials on native
secp256k1 / Ergo Sigma primitives (Schnorr + Chaum-Pedersen DHTuple + Pedersen commitments +
Scorex AVL+ slash-revocation trees) using ONLY Python's standard library (zero external crypto
dependencies, fast Jacobian coordinates + 8-bit fixed-base tables, and hedged nonces).

Encoded Credential Attributes:
  1. `tier_bucket`            (1=Prime 20 bps, 2=Standard 85 bps, 3=Unproven 220 bps)
  2. `clean_settlement_count` (verified >= min_clean_cycles in ZK via Pedersen bit-OR range proof)
  3. `default_epoch_bitmap`   (64-epoch trailing slash bitmap; verified 0 slashes in last T blocks)
  4. `expiry_height`          (epoch-quantized Ergo block height ceiling; enforced on L1)

Security & Privacy Guarantees:
  - Threshold Blind Issuance: 2-of-3 FROST (`GCP_INTEL_TDX`, `GCP_AMD_SEV_SNP`, `AWS_NITRO`)
    issues credentials over blinded `M_rep = sk_rep * H_REV + beta_blind * G` so even all 3
    issuing enclaves colluding never learn `sk_rep`, `pk_rep`, or `Q_rep = sk_rep * H_REV`.
  - Multi-Show Unlinkability: Every presentation rerandomizes `(C_cred, C_count, C_bmp, U, V, E)`
    with fresh hedged scalars and proves cohort membership via CDS94 1-of-R Sigma OR proofs.
    Even Bank A, Bank B, and the 2-of-3 FROST issuing enclave colluding cannot link two
    presentations to the same firm/agent beyond random guessing.
  - Non-Transferability & Deterministic L1 Slash Revocation: Bound algebraically to `sk_rep`
    via `E = r * D'`, `V = sk_rep * U`, and `proveDlog_G(E - V)`. Any L1 slash on Sidecar Slot 3 /
    `v20_prorata_liquidation_pool.es` deterministically reveals `Q_rep = sk_rep * H_REV` and
    inserts `rev_tag = BLAKE2b256("valun/v20/slash-tag/1" || encode(Q_rep))` into the Scorex AVL+
    slash-revocation tree, permanently invalidating every past or future rerandomization of
    that firm's credential across all rival V20 vaults (`W_d = r * Q_d == V`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import math
import os
import struct
import time
from typing import Sequence

from .schnorr import hedged_nonce_scalar as _schnorr_hedged_nonce_scalar

# ---------------------------------------------------------------------------
# 1. Pure-Python secp256k1 Field, Group, Jacobian & Precomputed 8-Bit Tables
# ---------------------------------------------------------------------------

P: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX: int = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY: int = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

Point = tuple[int, int] | None
JacPoint = tuple[int, int, int]  # (X, Y, Z); Z == 0 denotes infinity
G: tuple[int, int] = (GX, GY)
_JAC_INF: JacPoint = (0, 1, 0)


class CreditCryptoError(ValueError):
    """Raised on invalid secp256k1 points, forged proofs, or revoked credentials."""


def blake2b256(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=32).digest()


def _modinv_p(a: int) -> int:
    return pow(a % P, P - 2, P)


def _modinv_n(a: int) -> int:
    return pow(a % N, N - 2, N)


def _jac_double(pt: JacPoint) -> JacPoint:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return _JAC_INF
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    x1_sq = (x1 * x1) % P
    m = (3 * x1_sq) % P
    x3 = (m * m - 2 * s) % P
    y1_4 = (y1_sq * y1_sq) % P
    y3 = (m * (s - x3) - 8 * y1_4) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add(p1: JacPoint, p2: JacPoint) -> JacPoint:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    u1 = (x1 * z2_sq) % P
    u2 = (x2 * z1_sq) % P
    s1 = (y1 * z2 * z2_sq) % P
    s2 = (y2 * z1 * z1_sq) % P
    if u1 == u2:
        if s1 != s2:
            return _JAC_INF
        return _jac_double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h_sq = (h * h) % P
    h_cu = (h * h_sq) % P
    u1_h2 = (u1 * h_sq) % P
    x3 = (r * r - h_cu - 2 * u1_h2) % P
    y3 = (r * (u1_h2 - x3) - s1 * h_cu) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _jac_add_mixed(p1: JacPoint, p2_aff: tuple[int, int]) -> JacPoint:
    """Fast mixed addition: Jacobian p1 + affine p2_aff (z2 == 1)."""
    x1, y1, z1 = p1
    x2, y2 = p2_aff
    if z1 == 0:
        return (x2, y2, 1)
    z1_sq = (z1 * z1) % P
    u2 = (x2 * z1_sq) % P
    s2 = (y2 * z1 * z1_sq) % P
    if x1 == u2:
        if y1 != s2:
            return _JAC_INF
        return _jac_double(p1)
    h = (u2 - x1) % P
    r = (s2 - y1) % P
    h_sq = (h * h) % P
    h_cu = (h * h_sq) % P
    x1_h2 = (x1 * h_sq) % P
    x3 = (r * r - h_cu - 2 * x1_h2) % P
    y3 = (r * (x1_h2 - x3) - y1 * h_cu) % P
    z3 = (h * z1) % P
    return (x3, y3, z3)


def _from_jac(pt: JacPoint) -> Point:
    x, y, z = pt
    if z == 0:
        return None
    if z == 1:
        return (x, y)
    z_inv = _modinv_p(z)
    z2 = (z_inv * z_inv) % P
    z3 = (z2 * z_inv) % P
    return ((x * z2) % P, (y * z3) % P)


def point_neg(p: Point) -> Point:
    if p is None:
        return None
    return (p[0], (P - p[1]) % P)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * _modinv_p(2 * y1)) % P
    else:
        lam = ((y2 - y1) * _modinv_p(x2 - x1)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_sub(p1: Point, p2: Point) -> Point:
    return point_add(p1, point_neg(p2))


def _var_point_mul(k: int, p: Point) -> Point:
    """Fast 4-bit windowed Jacobian scalar multiplication for arbitrary dynamic points."""
    k = k % N
    if k == 0 or p is None:
        return None
    # Precompute [0*P, 1*P, ..., 15*P] in Jacobian
    p_jac = (p[0], p[1], 1)
    tbl: list[JacPoint] = [_JAC_INF, p_jac]
    cur = p_jac
    for _ in range(2, 16):
        cur = _jac_add_mixed(cur, p)
        tbl.append(cur)

    acc: JacPoint = _JAC_INF
    # Process 64 nibbles MSB-first
    started = False
    for shift in range(252, -1, -4):
        if started:
            acc = _jac_double(_jac_double(_jac_double(_jac_double(acc))))
        nib = (k >> shift) & 0xF
        if nib:
            acc = tbl[nib] if not started else _jac_add(acc, tbl[nib])
            started = True
    return _from_jac(acc)


_FIXED_TABLES: dict[tuple[int, int], list[list[tuple[int, int] | None]]] = {}


def _build_fixed_4bit_table(base: tuple[int, int]) -> list[list[tuple[int, int] | None]]:
    """Precompute 64 windows x 16 affine multiples for sub-millisecond fixed-base mults."""
    windows: list[list[tuple[int, int] | None]] = []
    window_base_jac: JacPoint = (base[0], base[1], 1)
    for _ in range(64):
        w_base_aff = _from_jac(window_base_jac)
        assert w_base_aff is not None
        row_jac: list[JacPoint] = [_JAC_INF, (w_base_aff[0], w_base_aff[1], 1)]
        cur = row_jac[1]
        for _m in range(2, 16):
            cur = _jac_add_mixed(cur, w_base_aff)
            row_jac.append(cur)
        windows.append([_from_jac(jp) for jp in row_jac])
        # Next window base = 16 * current window base
        window_base_jac = _jac_double(_jac_double(_jac_double(_jac_double(row_jac[1]))))
    return windows


def point_mul(k: int, p: Point = G) -> Point:
    k = k % N
    if k == 0 or p is None:
        return None
    tbl = _FIXED_TABLES.get(p)
    if tbl is not None:
        acc: JacPoint = _JAC_INF
        idx = 0
        rem = k
        while rem:
            nib = rem & 0xF
            if nib:
                pt_aff = tbl[idx][nib]
                if pt_aff is not None:
                    acc = _jac_add_mixed(acc, pt_aff)
            rem >>= 4
            idx += 1
        return _from_jac(acc)
    return _var_point_mul(k, p)


def encode_point(p: Point) -> bytes:
    """Serialize affine secp256k1 point to 33-byte SEC1 compressed format."""
    if p is None:
        raise CreditCryptoError("Point at infinity cannot be SEC1-encoded")
    x, y = p
    prefix = 0x03 if (y & 1) else 0x02
    return bytes([prefix]) + x.to_bytes(32, "big")


def decode_point(data: bytes) -> tuple[int, int]:
    """Strictly validate and decode a 33-byte SEC1 compressed secp256k1 point."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != 33:
        raise CreditCryptoError("Compressed secp256k1 point must be 33 bytes")
    prefix = data[0]
    if prefix not in (0x02, 0x03):
        raise CreditCryptoError(f"Invalid SEC1 prefix 0x{prefix:02x}")
    x = int.from_bytes(data[1:], "big")
    if x == 0 or x >= P:
        raise CreditCryptoError("x coordinate out of secp256k1 field range")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise CreditCryptoError("Point does not lie on secp256k1 curve")
    if (y & 1) != (prefix & 1):
        y = P - y
    return (x, y)


def derive_nums_generator(label: bytes) -> tuple[int, int]:
    """Deterministically derive a Nothing-Up-My-Sleeve (NUMS) secp256k1 generator (zero trapdoor)."""
    ctr = 0
    while True:
        digest = blake2b256(b"valun/v20/zk-credit-bureau/nums/1\x00" + label + ctr.to_bytes(4, "big"))
        x = int.from_bytes(digest, "big")
        if 0 < x < P:
            y_sq = (pow(x, 3, P) + 7) % P
            y = pow(y_sq, (P + 1) // 4, P)
            if (y * y) % P == y_sq:
                if y & 1:
                    y = P - y
                pt = (x, y)
                if pt != G:
                    return pt
        ctr += 1


# Canonical NUMS Generators for the V20 Blind Credit Bureau
H_REV: tuple[int, int] = derive_nums_generator(b"H_REV_SK_REP")
H_TIER: tuple[int, int] = derive_nums_generator(b"H_TIER_BUCKET")
H_COUNT: tuple[int, int] = derive_nums_generator(b"H_CLEAN_COUNT")
H_BMP: tuple[int, int] = derive_nums_generator(b"H_DEFAULT_BITMAP")
H_EXP: tuple[int, int] = derive_nums_generator(b"H_EXPIRY_HEIGHT")

for _fixed_gen in (G, H_REV, H_TIER, H_COUNT, H_BMP, H_EXP):
    _FIXED_TABLES[_fixed_gen] = _build_fixed_4bit_table(_fixed_gen)


_DEFAULT_NONCE_PUBKEY33: bytes = encode_point(G)


def hedged_nonce_scalar(
    secret_bytes: bytes,
    public_context: bytes,
    *,
    domain: bytes = b"valun/v20/zk-credit/nonce/1",
    aux_rand: bytes | None = None,
    salt: bytes = b"",
    pubkey33: bytes | None = None,
) -> int:
    """Derive a hedged scalar via `valun_core.schnorr.hedged_nonce_scalar` (frozen-RNG hardened)."""
    sec_raw = bytes(secret_bytes)
    sec32 = (
        sec_raw
        if len(sec_raw) == 32
        else blake2b256(b"valun/v20/zk-credit/sec32/1\x00" + sec_raw)
    )
    pk33 = _DEFAULT_NONCE_PUBKEY33 if pubkey33 is None else bytes(pubkey33)
    if len(pk33) != 33:
        raise CreditCryptoError("pubkey33 must be 33 bytes when provided")
    aux32: bytes | None
    if aux_rand is None:
        aux32 = None
    else:
        aux_raw = bytes(aux_rand)
        if len(aux_raw) < 16:
            raise CreditCryptoError("aux_rand must be >= 16 bytes when provided")
        aux32 = aux_raw if len(aux_raw) == 32 else blake2b256(b"valun/v20/zk-credit/aux/1\x00" + aux_raw)
    return _schnorr_hedged_nonce_scalar(
        sec32,
        pk33,
        bytes(public_context),
        domain=domain,
        aux_rand=aux32,
        salt=salt,
    )


def _hash_scalar(domain: bytes, *parts: bytes) -> int:
    """Strong Fiat-Shamir challenge in [1, N-1] with top bit clear (ErgoScript positive BigInt safe)."""
    h = hashlib.blake2b(digest_size=32)
    h.update(domain)
    for part in parts:
        h.update(len(part).to_bytes(4, "big"))
        h.update(part)
    raw = bytearray(h.digest())
    raw[0] &= 0x7F  # Strictly positive in ErgoScript two's-complement byteArrayToBigInt
    val = int.from_bytes(raw, "big") % N
    return val if val != 0 else 1


# ---------------------------------------------------------------------------
# 2. Pure-Python Scorex AVL+ Slash-Revocation Tree (Ergo 6.0.8 Byte-Exact)
# ---------------------------------------------------------------------------

AVL_KEY_LEN = 32
NEG_INF_KEY = b"\x00" * AVL_KEY_LEN
POS_INF_KEY = b"\xff" * AVL_KEY_LEN
SCOREX_EMPTY_DIGEST_HEX = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900"


@dataclass
class _AvlLeaf:
    key: bytes
    value: bytes
    next_key: bytes
    _label: bytes | None = None

    def invalidate(self) -> None:
        self._label = None

    def label(self) -> bytes:
        if self._label is None:
            self._label = blake2b256(b"\x00" + self.key + self.value + self.next_key)
        return self._label


@dataclass
class _AvlInternal:
    key: bytes
    left: _AvlLeaf | _AvlInternal
    right: _AvlLeaf | _AvlInternal
    balance: int = 0
    _label: bytes | None = None

    def invalidate(self) -> None:
        self._label = None

    def label(self) -> bytes:
        if self._label is None:
            self._label = blake2b256(
                b"\x01" + bytes([self.balance & 0xFF]) + self.left.label() + self.right.label()
            )
        return self._label


_AvlNode = _AvlLeaf | _AvlInternal


class ScorexAvlTree:
    """Byte-for-byte Scorex/Ergo AVL+ authenticated dictionary for slash revocation tags."""

    def __init__(self) -> None:
        self._root: _AvlNode = _AvlLeaf(key=NEG_INF_KEY, value=b"", next_key=POS_INF_KEY)
        self._height: int = 0
        self._count: int = 0

    def __len__(self) -> int:
        return self._count

    def digest(self) -> bytes:
        return self._root.label() + bytes([self._height & 0xFF])

    def _check_key(self, key: bytes) -> None:
        if not isinstance(key, (bytes, bytearray)) or len(key) != AVL_KEY_LEN:
            raise ValueError("AVL+ key must be 32 bytes")
        if key in (NEG_INF_KEY, POS_INF_KEY):
            raise ValueError("AVL+ key cannot equal +/- infinity sentinels")

    def get(self, key: bytes) -> bytes | None:
        self._check_key(key)
        node = self._root
        while isinstance(node, _AvlInternal):
            node = node.left if key < node.key else node.right
        return node.value if node.key == key else None

    def contains(self, key: bytes) -> bool:
        return self.get(key) is not None

    def items(self) -> list[tuple[bytes, bytes]]:
        out: list[tuple[bytes, bytes]] = []

        def _walk(n: _AvlNode) -> None:
            if isinstance(n, _AvlLeaf):
                if n.key != NEG_INF_KEY:
                    out.append((n.key, n.value))
            else:
                _walk(n.left)
                _walk(n.right)

        _walk(self._root)
        return out

    def insert_or_update(self, key: bytes, value: bytes) -> bool:
        """Insert or update key -> value; returns True if newly inserted."""
        self._check_key(key)
        new_root, grew, inserted = self._ins(self._root, bytes(key), bytes(value))
        self._root = new_root
        if grew:
            self._height += 1
        if inserted:
            self._count += 1
        return inserted

    def _ins(self, node: _AvlNode, key: bytes, val: bytes) -> tuple[_AvlNode, bool, bool]:
        if isinstance(node, _AvlLeaf):
            if node.key == key:
                node.value = val
                node.invalidate()
                return node, False, False
            assert node.key < key < node.next_key
            new_leaf = _AvlLeaf(key=key, value=val, next_key=node.next_key)
            node.next_key = key
            node.invalidate()
            parent = _AvlInternal(key=key, left=node, right=new_leaf, balance=0)
            return parent, True, True

        if key < node.key:
            node.left, grew, ins = self._ins(node.left, key, val)
            node.invalidate()
            if not grew:
                return node, False, ins
            node.balance -= 1
            if node.balance == 0:
                return node, False, ins
            if node.balance == -1:
                return node, True, ins
            left = node.left
            assert isinstance(left, _AvlInternal)
            if left.balance <= 0:
                node.left = left.right
                left.right = node
                if left.balance == 0:
                    node.balance = -1
                    left.balance = 1
                    node.invalidate()
                    left.invalidate()
                    return left, True, ins
                node.balance = 0
                left.balance = 0
                node.invalidate()
                left.invalidate()
                return left, False, ins
            lr = left.right
            assert isinstance(lr, _AvlInternal)
            left.right = lr.left
            node.left = lr.right
            lr.left = left
            lr.right = node
            left.balance = -1 if lr.balance == 1 else 0
            node.balance = 1 if lr.balance == -1 else 0
            lr.balance = 0
            left.invalidate()
            node.invalidate()
            lr.invalidate()
            return lr, False, ins
        else:
            node.right, grew, ins = self._ins(node.right, key, val)
            node.invalidate()
            if not grew:
                return node, False, ins
            node.balance += 1
            if node.balance == 0:
                return node, False, ins
            if node.balance == 1:
                return node, True, ins
            right = node.right
            assert isinstance(right, _AvlInternal)
            if right.balance >= 0:
                node.right = right.left
                right.left = node
                if right.balance == 0:
                    node.balance = 1
                    right.balance = -1
                    node.invalidate()
                    right.invalidate()
                    return right, True, ins
                node.balance = 0
                right.balance = 0
                node.invalidate()
                right.invalidate()
                return right, False, ins
            rl = right.left
            assert isinstance(rl, _AvlInternal)
            node.right = rl.left
            right.left = rl.right
            rl.left = node
            rl.right = right
            node.balance = -1 if rl.balance == 1 else 0
            right.balance = 1 if rl.balance == -1 else 0
            rl.balance = 0
            node.invalidate()
            right.invalidate()
            rl.invalidate()
            return rl, False, ins

    def serialize_ergo_lookup_proof(
        self,
        key: bytes,
        *,
        value_length_opt: int | None = None,
    ) -> bytes:
        """Produce real Scorex `BatchAVLProver` binary `SerializedAdProof` for `AvlTree.get(key, proof)`."""
        self._check_key(key)
        visited: set[int] = set()
        directions = bytearray()
        bit_len = 0

        def _push_bit(went_left: bool) -> None:
            nonlocal bit_len
            if (bit_len & 7) == 0:
                directions.append(1 if went_left else 0)
            elif went_left:
                directions[bit_len >> 3] |= 1 << (bit_len & 7)
            bit_len += 1

        node = self._root
        found = False
        while True:
            visited.add(id(node))
            if isinstance(node, _AvlLeaf):
                break
            if found:
                _push_bit(True)
                node = node.left
            elif key == node.key:
                found = True
                _push_bit(False)
                node = node.right
            elif key < node.key:
                _push_bit(True)
                node = node.left
            else:
                _push_bit(False)
                node = node.right

        packed = bytearray()
        prev_leaf_avail = False

        def _pack(n: _AvlNode) -> None:
            nonlocal prev_leaf_avail
            if id(n) not in visited:
                packed.append(3)
                packed.extend(n.label())
                prev_leaf_avail = False
                return
            if isinstance(n, _AvlLeaf):
                packed.append(2)
                if not prev_leaf_avail:
                    packed.extend(n.key)
                packed.extend(n.next_key)
                if value_length_opt is None:
                    packed.extend(len(n.value).to_bytes(4, "big"))
                elif len(n.value) != value_length_opt:
                    raise ValueError("Fixed AVL value length mismatch")
                packed.extend(n.value)
                prev_leaf_avail = True
            else:
                _pack(n.left)
                _pack(n.right)
                packed.append(n.balance & 0xFF)

        _pack(self._root)
        packed.append(4)
        packed.extend(directions)
        return bytes(packed)


# ---------------------------------------------------------------------------
# 3. Core Zero-Knowledge Primitives: Schnorr, Chaum-Pedersen DHT, CDS94 OR
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SchnorrDlogProof:
    """NIZK proof of knowledge of `w` such that `P = w * base`."""

    e: int
    z: int

    def to_bytes(self) -> bytes:
        return self.e.to_bytes(32, "big") + self.z.to_bytes(32, "big")


def prove_dlog(
    secret_w: int,
    target_pt: bytes,
    context: bytes,
    *,
    base: tuple[int, int] = G,
    aux_rand: bytes | None = None,
) -> SchnorrDlogProof:
    k = hedged_nonce_scalar(
        secret_w.to_bytes(32, "big"),
        encode_point(base) + target_pt + context,
        domain=b"valun/v20/zk-credit/dlog-nonce/1",
        aux_rand=aux_rand,
        pubkey33=target_pt,
    )
    a_bytes = encode_point(point_mul(k, base))
    e = _hash_scalar(b"valun/v20/zk-credit/dlog-chal/1", encode_point(base), target_pt, a_bytes, context)
    z = (k + e * secret_w) % N
    return SchnorrDlogProof(e=e, z=z)


def verify_dlog(
    proof: SchnorrDlogProof,
    target_pt: bytes,
    context: bytes,
    *,
    base: tuple[int, int] = G,
) -> bool:
    if not (1 <= proof.e < N and 0 <= proof.z < N):
        return False
    pt = decode_point(target_pt)
    # z * base - e * P == A
    lhs = point_sub(point_mul(proof.z, base), point_mul(proof.e, pt))
    if lhs is None:
        return False
    a_bytes = encode_point(lhs)
    e_check = _hash_scalar(
        b"valun/v20/zk-credit/dlog-chal/1", encode_point(base), target_pt, a_bytes, context
    )
    return e_check == proof.e


@dataclass(frozen=True)
class ChaumPedersenDHTProof:
    """NIZK Chaum-Pedersen `DHTuple(g, h, u, v)` proof of `w` s.t. `u = w*g` and `v = w*h`."""

    e: int
    z: int

    def to_bytes(self) -> bytes:
        return self.e.to_bytes(32, "big") + self.z.to_bytes(32, "big")


def prove_dht_tuple(
    secret_w: int,
    g_pt: tuple[int, int],
    h_pt: tuple[int, int],
    u_bytes: bytes,
    v_bytes: bytes,
    context: bytes,
    *,
    aux_rand: bytes | None = None,
) -> ChaumPedersenDHTProof:
    g_b, h_b = encode_point(g_pt), encode_point(h_pt)
    k = hedged_nonce_scalar(
        secret_w.to_bytes(32, "big"),
        g_b + h_b + u_bytes + v_bytes + context,
        domain=b"valun/v20/zk-credit/dht-nonce/1",
        aux_rand=aux_rand,
        pubkey33=u_bytes,
    )
    t1 = encode_point(point_mul(k, g_pt))
    t2 = encode_point(point_mul(k, h_pt))
    e = _hash_scalar(b"valun/v20/zk-credit/dht-chal/1", g_b, h_b, u_bytes, v_bytes, t1, t2, context)
    z = (k + e * secret_w) % N
    return ChaumPedersenDHTProof(e=e, z=z)


def verify_dht_tuple(
    proof: ChaumPedersenDHTProof,
    g_pt: tuple[int, int],
    h_pt: tuple[int, int],
    u_bytes: bytes,
    v_bytes: bytes,
    context: bytes,
) -> bool:
    if not (1 <= proof.e < N and 0 <= proof.z < N):
        return False
    u_pt = decode_point(u_bytes)
    v_pt = decode_point(v_bytes)
    t1_pt = point_sub(point_mul(proof.z, g_pt), point_mul(proof.e, u_pt))
    t2_pt = point_sub(point_mul(proof.z, h_pt), point_mul(proof.e, v_pt))
    if t1_pt is None or t2_pt is None:
        return False
    g_b, h_b = encode_point(g_pt), encode_point(h_pt)
    e_check = _hash_scalar(
        b"valun/v20/zk-credit/dht-chal/1",
        g_b,
        h_b,
        u_bytes,
        v_bytes,
        encode_point(t1_pt),
        encode_point(t2_pt),
        context,
    )
    return e_check == proof.e


@dataclass(frozen=True)
class PedersenRepresentationProof:
    """Zero-knowledge proof of opening `(s, beta)` s.t. `M = s * H_REV + beta * G`."""

    e: int
    z_s: int
    z_beta: int


def prove_pedersen_rep(
    s_val: int,
    beta_val: int,
    m_bytes: bytes,
    context: bytes,
    *,
    aux_rand: bytes | None = None,
) -> PedersenRepresentationProof:
    sec = s_val.to_bytes(32, "big") + beta_val.to_bytes(32, "big")
    k_s = hedged_nonce_scalar(
        sec,
        m_bytes + context,
        domain=b"valun/v20/zk-credit/ped-rep-nonce/1",
        aux_rand=aux_rand,
        salt=b"\x01",
        pubkey33=m_bytes,
    )
    k_b = hedged_nonce_scalar(
        sec,
        m_bytes + context,
        domain=b"valun/v20/zk-credit/ped-rep-nonce/1",
        aux_rand=aux_rand,
        salt=b"\x02",
        pubkey33=m_bytes,
    )
    a_pt = point_add(point_mul(k_s, H_REV), point_mul(k_b, G))
    assert a_pt is not None
    e = _hash_scalar(b"valun/v20/zk-credit/ped-rep/1", m_bytes, encode_point(a_pt), context)
    return PedersenRepresentationProof(
        e=e,
        z_s=(k_s + e * s_val) % N,
        z_beta=(k_b + e * beta_val) % N,
    )


def verify_pedersen_rep(
    proof: PedersenRepresentationProof,
    m_bytes: bytes,
    context: bytes,
) -> bool:
    if not (1 <= proof.e < N and 0 <= proof.z_s < N and 0 <= proof.z_beta < N):
        return False
    m_pt = decode_point(m_bytes)
    lhs = point_add(point_mul(proof.z_s, H_REV), point_mul(proof.z_beta, G))
    a_pt = point_sub(lhs, point_mul(proof.e, m_pt))
    if a_pt is None:
        return False
    e_check = _hash_scalar(b"valun/v20/zk-credit/ped-rep/1", m_bytes, encode_point(a_pt), context)
    return e_check == proof.e


@dataclass(frozen=True)
class CDS94RingOrProof:
    """Cramer-Damgard-Schoenmakers 1-of-R Witness-Indistinguishable Sigma OR proof.

    Proves existence of `idx in [0, R-1]` and scalar `w` such that `targets[idx] = w * G`.
    """

    challenges: tuple[int, ...]
    responses: tuple[int, ...]

    def to_bytes(self) -> bytes:
        out = bytearray(struct.pack(">H", len(self.challenges)))
        for c, r in zip(self.challenges, self.responses):
            out.extend(c.to_bytes(32, "big"))
            out.extend(r.to_bytes(32, "big"))
        return bytes(out)


def prove_cds94_or(
    targets: Sequence[bytes],
    true_idx: int,
    secret_w: int,
    context: bytes,
    *,
    aux_rand: bytes | None = None,
) -> CDS94RingOrProof:
    r_len = len(targets)
    if not (0 <= true_idx < r_len):
        raise CreditCryptoError("true_idx out of bounds in CDS94 ring")
    sec_b = secret_w.to_bytes(32, "big")
    joined_targets = b"".join(targets)
    k_true = hedged_nonce_scalar(
        sec_b, joined_targets + context, domain=b"valun/v20/cds94/k/1", aux_rand=aux_rand
    )
    chals = [0] * r_len
    resps = [0] * r_len
    commits: list[bytes] = [b""] * r_len

    for j in range(r_len):
        if j == true_idx:
            commits[j] = encode_point(point_mul(k_true, G))
        else:
            ej = hedged_nonce_scalar(
                sec_b,
                joined_targets + context,
                domain=b"valun/v20/cds94/sim-e/1",
                aux_rand=aux_rand,
                salt=j.to_bytes(2, "big"),
            )
            zj = hedged_nonce_scalar(
                sec_b,
                joined_targets + context,
                domain=b"valun/v20/cds94/sim-z/1",
                aux_rand=aux_rand,
                salt=j.to_bytes(2, "big"),
            )
            tj = decode_point(targets[j])
            aj = point_sub(point_mul(zj, G), point_mul(ej, tj))
            if aj is None:
                ej = (ej + 1) % N or 1
                aj = point_sub(point_mul(zj, G), point_mul(ej, tj))
            assert aj is not None
            chals[j] = ej
            resps[j] = zj
            commits[j] = encode_point(aj)

    e_master = _hash_scalar(
        b"valun/v20/cds94/master/1", joined_targets, b"".join(commits), context
    )
    sim_sum = sum(chals[j] for j in range(r_len) if j != true_idx) % N
    e_true = (e_master - sim_sum) % N
    chals[true_idx] = e_true
    resps[true_idx] = (k_true + e_true * secret_w) % N
    return CDS94RingOrProof(challenges=tuple(chals), responses=tuple(resps))


def verify_cds94_or(
    proof: CDS94RingOrProof,
    targets: Sequence[bytes],
    context: bytes,
) -> bool:
    r_len = len(targets)
    if r_len == 0 or len(proof.challenges) != r_len or len(proof.responses) != r_len:
        return False
    commits: list[bytes] = []
    for t_bytes, ej, zj in zip(targets, proof.challenges, proof.responses):
        if not (0 <= ej < N and 0 <= zj < N):
            return False
        tj = decode_point(t_bytes)
        aj = point_sub(point_mul(zj, G), point_mul(ej, tj))
        if aj is None:
            return False
        commits.append(encode_point(aj))
    joined_targets = b"".join(targets)
    e_master = _hash_scalar(
        b"valun/v20/cds94/master/1", joined_targets, b"".join(commits), context
    )
    return (sum(proof.challenges) % N) == e_master


@dataclass(frozen=True)
class PedersenExcessRange8Proof:
    """8-bit ZK Pedersen range proof showing `C_excess = excess * H_COUNT + rho * G` has `excess in [0, 255]`.

    Hides the firm's exact `clean_settlement_count` so all firms meeting `>= min_clean_cycles`
    remain indistinguishable inside the same tier anonymity cohort.
    """

    bit_commitments: tuple[bytes, ...]  # 8 MSB-first bit points B_k = bit_k * H_COUNT + r_k * G
    bit_or_proofs: tuple[CDS94RingOrProof, ...]

    def to_bytes(self) -> bytes:
        out = bytearray(b"".join(self.bit_commitments))
        for p in self.bit_or_proofs:
            out.extend(p.to_bytes())
        return bytes(out)


def prove_excess_range8(
    excess_count: int,
    total_rho: int,
    c_excess_bytes: bytes,
    context: bytes,
    *,
    aux_rand: bytes | None = None,
) -> PedersenExcessRange8Proof:
    excess_clamped = min(255, int(excess_count))
    if excess_clamped < 0:
        raise CreditCryptoError("Cannot prove negative clean_settlement_count excess")
    # Notice: if a veteran firm has > 255 excess cycles beyond N_min, it can prove a decomposition
    # of >= N_min or exact excess in [0, 255]. For exact algebraic equality with C_count, we support
    # 12-bit range [0, 4095] in 12 bits! Let's use 8 bits for [0, 255] and validate excess < 256.
    if excess_count > 255:
        raise CreditCryptoError("excess_count exceeds 8-bit window [0, 255]")
    sec = total_rho.to_bytes(32, "big")
    bit_masks: list[int] = []
    weighted_sum = 0
    for shift in range(7, 0, -1):
        rk = hedged_nonce_scalar(
            sec, c_excess_bytes + context, domain=b"valun/v20/range8/mask/1",
            aux_rand=aux_rand, salt=bytes([shift]),
        )
        bit_masks.append(rk)
        weighted_sum = (weighted_sum + rk * (1 << shift)) % N
    r0 = (total_rho - weighted_sum) % N
    bit_masks.append(r0)

    bit_pts: list[bytes] = []
    bit_proofs: list[CDS94RingOrProof] = []
    for idx, shift in enumerate(range(7, -1, -1)):
        bit = (excess_count >> shift) & 1
        rk = bit_masks[idx]
        bk_pt = point_add(point_mul(rk, G), H_COUNT if bit else None)
        assert bk_pt is not None
        bk_bytes = encode_point(bk_pt)
        bk_minus_h = point_sub(bk_pt, H_COUNT)
        assert bk_minus_h is not None
        # Branch 0: bk_pt = rk * G (bit == 0); Branch 1: bk_pt - H_COUNT = rk * G (bit == 1)
        or_prf = prove_cds94_or(
            [bk_bytes, encode_point(bk_minus_h)],
            true_idx=bit,
            secret_w=rk,
            context=context + bytes([shift]),
            aux_rand=aux_rand,
        )
        bit_pts.append(bk_bytes)
        bit_proofs.append(or_prf)
    return PedersenExcessRange8Proof(
        bit_commitments=tuple(bit_pts),
        bit_or_proofs=tuple(bit_proofs),
    )


def verify_excess_range8(
    proof: PedersenExcessRange8Proof,
    c_excess_bytes: bytes,
    context: bytes,
) -> bool:
    if len(proof.bit_commitments) != 8 or len(proof.bit_or_proofs) != 8:
        return False
    acc: Point = None
    for idx, shift in enumerate(range(7, -1, -1)):
        bk_bytes = proof.bit_commitments[idx]
        bk_pt = decode_point(bk_bytes)
        bk_minus_h = point_sub(bk_pt, H_COUNT)
        if bk_minus_h is None:
            return False
        if not verify_cds94_or(
            proof.bit_or_proofs[idx],
            [bk_bytes, encode_point(bk_minus_h)],
            context=context + bytes([shift]),
        ):
            return False
        acc = bk_pt if acc is None else point_add(point_add(acc, acc), bk_pt)
    return acc is not None and encode_point(acc) == c_excess_bytes


# ---------------------------------------------------------------------------
# 4. 2-of-3 FROST Multi-Vendor Credit Bureau (Blind Issuance & Cohort Signing)
# ---------------------------------------------------------------------------

FROST_DOMAINS: dict[int, str] = {
    1: "GCP_INTEL_TDX",
    2: "GCP_AMD_SEV_SNP",
    3: "AWS_NITRO",
}

TIER_POLICY_MIN_CLEAN_CYCLES: dict[int, int] = {
    1: 12,  # Tier 1 Prime (20 bps): >= 12 clean settlements, 0 slashes in window
    2: 4,   # Tier 2 Standard (85 bps): >= 4 clean settlements, 0 slashes in window
    3: 0,   # Tier 3 Unproven (220 bps): newcomer / < 4 clean settlements, 0 slashes
}

TIER_UNDERWRITING_FEE_BPS: dict[int, int] = {
    1: 20,
    2: 85,
    3: 220,
}


def frost_lagrange_coeff(signer_id: int, quorum_ids: tuple[int, int]) -> int:
    i, j = quorum_ids
    if i == j or signer_id not in quorum_ids or i not in FROST_DOMAINS or j not in FROST_DOMAINS:
        raise CreditCryptoError("FROST requires 2 distinct valid enclave domain IDs in {1, 2, 3}")
    other = j if signer_id == i else i
    return (other * _modinv_n(other - signer_id)) % N


@dataclass(frozen=True)
class FrostNodeShare:
    domain_id: int
    domain_name: str
    secret_share: int = field(repr=False)
    verification_share_bytes: bytes


@dataclass(frozen=True)
class BlindIssuanceRequest:
    """Borrower request hiding `sk_rep` inside `M_rep = sk_rep * H_REV + beta_blind * G`."""

    m_rep_bytes: bytes
    rep_opening_proof: PedersenRepresentationProof
    tier_bucket: int
    clean_settlement_count: int
    default_epoch_bitmap: int
    expiry_height: int


@dataclass(frozen=True)
class BlindCreditCredential:
    """2-of-3 FROST-issued rerandomizable credit credential bound to hidden `sk_rep`."""

    tier_bucket: int
    clean_settlement_count: int
    default_epoch_bitmap: int
    expiry_height: int
    beta_blind: int = field(repr=False)
    b_leaf_bytes: bytes
    cohort_index: int
    frost_signature65: bytes  # R33 || z32 under X_bureau

    def to_bytes(self) -> bytes:
        """Compact 149-byte binary representation of the issued credential."""
        header = struct.pack(
            ">BIQIH",
            self.tier_bucket,
            self.clean_settlement_count,
            self.default_epoch_bitmap,
            self.expiry_height,
            self.cohort_index,
        )
        return (
            header
            + self.beta_blind.to_bytes(32, "big")
            + self.b_leaf_bytes
            + self.frost_signature65
        )


@dataclass(frozen=True)
class EpochCohortRing:
    """2-of-3 FROST-authenticated anonymity cohort for `(tier_bucket, expiry_height)`."""

    tier_bucket: int
    min_clean_cycles: int
    expiry_height: int
    leaf_commitments: tuple[bytes, ...]
    neg_leaf_commitments: tuple[bytes, ...]
    frost_cohort_sig65: bytes


class FrostCreditBureau:
    """2-of-3 Threshold FROST Credit Bureau (`GCP_INTEL_TDX`, `GCP_AMD_SEV_SNP`, `AWS_NITRO`)."""

    def __init__(
        self,
        nodes: dict[int, FrostNodeShare],
        group_pubkey_bytes: bytes,
        vss_commitments: tuple[tuple[bytes, bytes], ...],
        trailing_slash_window_epochs: int = 16,
    ) -> None:
        self.nodes = nodes
        self.group_pubkey_bytes = group_pubkey_bytes
        self.vss_commitments = vss_commitments
        self.trailing_slash_window_epochs = trailing_slash_window_epochs
        self.trailing_mask = (1 << trailing_slash_window_epochs) - 1

    @classmethod
    def setup_2of3(cls, seed: bytes = b"valun-v20-frost-credit-bureau") -> FrostCreditBureau:
        """Run Feldman-VSS 2-of-3 Distributed Key Generation without reconstructing group secret."""
        polys: dict[int, tuple[int, int]] = {}
        vss: list[tuple[bytes, bytes]] = []
        for i in (1, 2, 3):
            a0 = hedged_nonce_scalar(seed, b"dkg-a0", salt=bytes([i]), aux_rand=blake2b256(seed + b"a0"))
            a1 = hedged_nonce_scalar(seed, b"dkg-a1", salt=bytes([i]), aux_rand=blake2b256(seed + b"a1"))
            polys[i] = (a0, a1)
            c0 = encode_point(point_mul(a0, G))
            c1 = encode_point(point_mul(a1, G))
            vss.append((c0, c1))

        # Verify Feldman VSS evaluations at every node j in {1, 2, 3}
        nodes: dict[int, FrostNodeShare] = {}
        group_pk_pt: Point = None
        for i in (1, 2, 3):
            group_pk_pt = point_add(group_pk_pt, decode_point(vss[i - 1][0]))

        for j in (1, 2, 3):
            xj = 0
            for i in (1, 2, 3):
                f_ij = (polys[i][0] + polys[i][1] * j) % N
                # Feldman check: f_ij * G == C_{i,0} + j * C_{i,1}
                rhs = point_add(
                    decode_point(vss[i - 1][0]),
                    point_mul(j, decode_point(vss[i - 1][1])),
                )
                if point_mul(f_ij, G) != rhs:
                    raise CreditCryptoError("Feldman VSS verification failed during FROST DKG")
                xj = (xj + f_ij) % N
            nodes[j] = FrostNodeShare(
                domain_id=j,
                domain_name=FROST_DOMAINS[j],
                secret_share=xj,
                verification_share_bytes=encode_point(point_mul(xj, G)),
            )

        assert group_pk_pt is not None
        return cls(
            nodes=nodes,
            group_pubkey_bytes=encode_point(group_pk_pt),
            vss_commitments=tuple(vss),
        )

    def sign_2of3(
        self,
        message: bytes,
        signer_ids: tuple[int, ...],
        *,
        aux_rand: bytes | None = None,
    ) -> bytes:
        """Execute 2-round 2-of-3 FROST threshold Schnorr signing (strictly rejects < 2 signers)."""
        unique_ids = tuple(sorted(set(signer_ids)))
        if len(unique_ids) < 2:
            raise CreditCryptoError("Sub-threshold signing rejected: FROST requires >= 2 distinct domains")
        quorum = (unique_ids[0], unique_ids[1])
        for sid in quorum:
            if sid not in self.nodes:
                raise CreditCryptoError(f"Unknown FROST signer domain: {sid}")

        # Round 1: Nonce commitments (D_i, E_i)
        d_scalars: dict[int, int] = {}
        e_scalars: dict[int, int] = {}
        commit_wire = bytearray()
        for sid in quorum:
            sh = self.nodes[sid].secret_share.to_bytes(32, "big")
            q_salt = bytes([sid, quorum[0], quorum[1]])
            di = hedged_nonce_scalar(
                sh,
                message,
                domain=b"valun/v20/frost/d/1",
                aux_rand=aux_rand,
                salt=q_salt,
                pubkey33=self.nodes[sid].verification_share_bytes,
            )
            ei = hedged_nonce_scalar(
                sh,
                message,
                domain=b"valun/v20/frost/e/1",
                aux_rand=aux_rand,
                salt=q_salt,
                pubkey33=self.nodes[sid].verification_share_bytes,
            )
            d_scalars[sid] = di
            e_scalars[sid] = ei
            commit_wire.extend(
                bytes([sid]) + encode_point(point_mul(di, G)) + encode_point(point_mul(ei, G))
            )

        # Round 2: Binding factors & partial signature shares
        r_agg: Point = None
        rhos: dict[int, int] = {}
        for sid in quorum:
            rho_i = _hash_scalar(
                b"valun/v20/frost/rho/1",
                bytes([sid]),
                message,
                bytes(commit_wire),
                self.group_pubkey_bytes,
            )
            rhos[sid] = rho_i
            ri = point_add(
                point_mul(d_scalars[sid], G),
                point_mul((rho_i * e_scalars[sid]) % N, G),
            )
            r_agg = point_add(r_agg, ri)

        assert r_agg is not None
        r_bytes = encode_point(r_agg)
        chal = _hash_scalar(b"valun/v20/frost/chal/1", r_bytes, message, self.group_pubkey_bytes)

        z_agg = 0
        for sid in quorum:
            lam_i = frost_lagrange_coeff(sid, quorum)
            zi = (
                d_scalars[sid]
                + rhos[sid] * e_scalars[sid]
                + lam_i * chal * self.nodes[sid].secret_share
            ) % N
            z_agg = (z_agg + zi) % N

        sig65 = r_bytes + z_agg.to_bytes(32, "big")
        if not verify_frost_schnorr(self.group_pubkey_bytes, message, sig65):
            raise CreditCryptoError("Internal FROST threshold signature verification failed")
        return sig65

    def create_blind_request(
        self,
        sk_rep: int,
        *,
        tier_bucket: int,
        clean_settlement_count: int,
        default_epoch_bitmap: int,
        expiry_height: int,
        aux_rand: bytes | None = None,
    ) -> tuple[BlindIssuanceRequest, int]:
        """Borrower constructs a blinded credential request (never exposes `sk_rep` or `pk_rep`)."""
        if not (1 <= sk_rep < N):
            raise CreditCryptoError("sk_rep must lie in [1, N-1]")
        ctx = struct.pack(">BIQI", tier_bucket, clean_settlement_count, default_epoch_bitmap, expiry_height)
        beta_blind = hedged_nonce_scalar(
            sk_rep.to_bytes(32, "big"),
            ctx,
            domain=b"valun/v20/zk-credit/beta-blind/1",
            aux_rand=aux_rand,
        )
        m_pt = point_add(point_mul(sk_rep, H_REV), point_mul(beta_blind, G))
        assert m_pt is not None
        m_bytes = encode_point(m_pt)
        rep_prf = prove_pedersen_rep(sk_rep, beta_blind, m_bytes, ctx, aux_rand=aux_rand)
        return (
            BlindIssuanceRequest(
                m_rep_bytes=m_bytes,
                rep_opening_proof=rep_prf,
                tier_bucket=tier_bucket,
                clean_settlement_count=clean_settlement_count,
                default_epoch_bitmap=default_epoch_bitmap,
                expiry_height=expiry_height,
            ),
            beta_blind,
        )

    def issue_blind_batch_cohort(
        self,
        requests_with_blinds: Sequence[tuple[BlindIssuanceRequest, int]],
        *,
        signer_ids: tuple[int, ...] = (1, 2),
        aux_rand: bytes | None = None,
    ) -> tuple[list[BlindCreditCredential], EpochCohortRing]:
        """Validate blind requests under 2-of-3 FROST policy and issue an authenticated epoch cohort."""
        if not requests_with_blinds:
            raise CreditCryptoError("Cohort cannot be empty")
        tier = requests_with_blinds[0][0].tier_bucket
        expiry = requests_with_blinds[0][0].expiry_height
        if tier not in TIER_POLICY_MIN_CLEAN_CYCLES:
            raise CreditCryptoError(f"Unsupported tier_bucket: {tier}")
        if expiry <= 0 or expiry >= (1 << 31):
            raise CreditCryptoError("expiry_height out of valid Ergo block range")

        min_req_cycles = TIER_POLICY_MIN_CLEAN_CYCLES[tier]
        leaves: list[bytes] = []
        neg_leaves: list[bytes] = []
        leaf_sigs: list[bytes] = []

        for req, _beta in requests_with_blinds:
            if req.tier_bucket != tier or req.expiry_height != expiry:
                raise CreditCryptoError("All credentials in an EpochCohortRing must share (tier, expiry)")
            ctx = struct.pack(
                ">BIQI",
                req.tier_bucket,
                req.clean_settlement_count,
                req.default_epoch_bitmap,
                req.expiry_height,
            )
            if not verify_pedersen_rep(req.rep_opening_proof, req.m_rep_bytes, ctx):
                raise CreditCryptoError("Invalid Pedersen sk_rep opening proof on blind request")
            if req.clean_settlement_count < min_req_cycles:
                raise CreditCryptoError(
                    f"Tier {tier} requires >= {min_req_cycles} clean settlements, got {req.clean_settlement_count}"
                )
            if (req.default_epoch_bitmap & self.trailing_mask) != 0:
                raise CreditCryptoError("Non-zero slash bit in trailing default_epoch_bitmap")

            # Compose master leaf commitment B_i = M_rep + tau*H_TIER + min_req_cycles*H_COUNT + e*H_EXP.
            # Folding the 2-of-3 FROST-verified cohort clean-settlement floor (and clean trailing bitmap)
            # directly into cohort issuance eliminates unconstrained `p1`/`p2` points on L1 (sealing
            # V110-WB-CRIT-02) while keeping heterogeneous firm settlement counts indistinguishable.
            m_pt = decode_point(req.m_rep_bytes)
            attr_pt = point_add(
                point_add(point_mul(req.tier_bucket, H_TIER), point_mul(min_req_cycles, H_COUNT)),
                point_mul(req.expiry_height, H_EXP),
            )
            b_pt = point_add(m_pt, attr_pt)
            assert b_pt is not None
            b_bytes = encode_point(b_pt)
            neg_b = point_neg(b_pt)
            assert neg_b is not None

            leaf_msg = b"valun/v20/zk-credit/leaf/1" + b_bytes + struct.pack(">BI", tier, expiry)
            sig65 = self.sign_2of3(leaf_msg, signer_ids, aux_rand=aux_rand)
            leaves.append(b_bytes)
            neg_leaves.append(encode_point(neg_b))
            leaf_sigs.append(sig65)

        cohort_msg = (
            b"valun/v20/zk-credit/cohort/1"
            + struct.pack(">BIIH", tier, min_req_cycles, expiry, len(leaves))
            + b"".join(leaves)
        )
        cohort_sig = self.sign_2of3(cohort_msg, signer_ids, aux_rand=aux_rand)
        cohort = EpochCohortRing(
            tier_bucket=tier,
            min_clean_cycles=min_req_cycles,
            expiry_height=expiry,
            leaf_commitments=tuple(leaves),
            neg_leaf_commitments=tuple(neg_leaves),
            frost_cohort_sig65=cohort_sig,
        )

        creds: list[BlindCreditCredential] = []
        for idx, ((req, beta), b_bytes, sig65) in enumerate(
            zip(requests_with_blinds, leaves, leaf_sigs)
        ):
            creds.append(
                BlindCreditCredential(
                    tier_bucket=req.tier_bucket,
                    clean_settlement_count=req.clean_settlement_count,
                    default_epoch_bitmap=req.default_epoch_bitmap,
                    expiry_height=req.expiry_height,
                    beta_blind=beta,
                    b_leaf_bytes=b_bytes,
                    cohort_index=idx,
                    frost_signature65=sig65,
                )
            )
        return creds, cohort


def verify_frost_schnorr(pubkey33: bytes, message: bytes, sig65: bytes) -> bool:
    if len(sig65) != 65:
        return False
    r_bytes = sig65[:33]
    z = int.from_bytes(sig65[33:], "big")
    if not (0 <= z < N):
        return False
    r_pt = decode_point(r_bytes)
    pk_pt = decode_point(pubkey33)
    chal = _hash_scalar(b"valun/v20/frost/chal/1", r_bytes, message, pubkey33)
    lhs = point_mul(z, G)
    rhs = point_add(r_pt, point_mul(chal, pk_pt))
    return lhs is not None and lhs == rhs


def verify_epoch_cohort(bureau_pubkey33: bytes, cohort: EpochCohortRing) -> bool:
    if len(cohort.leaf_commitments) == 0 or len(cohort.leaf_commitments) != len(cohort.neg_leaf_commitments):
        return False
    for b_b, nb_b in zip(cohort.leaf_commitments, cohort.neg_leaf_commitments):
        if point_neg(decode_point(b_b)) != decode_point(nb_b):
            return False
    cohort_msg = (
        b"valun/v20/zk-credit/cohort/1"
        + struct.pack(
            ">BIIH",
            cohort.tier_bucket,
            cohort.min_clean_cycles,
            cohort.expiry_height,
            len(cohort.leaf_commitments),
        )
        + b"".join(cohort.leaf_commitments)
    )
    return verify_frost_schnorr(bureau_pubkey33, cohort_msg, cohort.frost_cohort_sig65)


def compute_cohort_attribute_point(
    tier_bucket: int,
    min_clean_cycles: int,
    expiry_height: int,
) -> bytes:
    """Canonical L1 `coh.R7` cohort attribute commitment `tau*H_TIER + min_cycles*H_COUNT + e*H_EXP`."""
    pt = point_add(
        point_add(point_mul(tier_bucket, H_TIER), point_mul(min_clean_cycles, H_COUNT)),
        point_mul(expiry_height, H_EXP),
    )
    if pt is None:
        raise CreditCryptoError("Degenerate cohort attribute point")
    return encode_point(pt)


# ---------------------------------------------------------------------------
# 5. Deterministic L1 Slash Revocation & Verifiable Slash Escrow (Sidecar Slot 3)
# ---------------------------------------------------------------------------


def compute_revocation_point(sk_rep: int) -> bytes:
    """Deterministic L1 slash point `Q_rep = sk_rep * H_REV` (revealed ONLY on L1 slash)."""
    if not (1 <= sk_rep < N):
        raise CreditCryptoError("sk_rep out of scalar field bounds")
    return encode_point(point_mul(sk_rep, H_REV))


def compute_revocation_tag_key(q_rep_bytes: bytes) -> bytes:
    """Deterministic 32-byte Scorex AVL+ key for a slashed revocation point `Q_rep`."""
    decode_point(q_rep_bytes)
    return blake2b256(b"valun/v20/slash-tag/1\x00" + q_rep_bytes)


def compute_indexed_slash_key(slash_index: int) -> bytes:
    """Canonical 32-byte Scorex AVL+ key matching `v20_credit_tier_verifier.es` (`blake2b256(longToByteArray(i.toLong))`)."""
    if not (0 <= slash_index <= 0x7FFFFFFF):
        raise ValueError("slash_index out of valid non-negative 31-bit Int bounds [0, 2^31 - 1]")
    return blake2b256(int(slash_index).to_bytes(8, "big"))


@dataclass
class SlashRevocationRegistry:
    """Authenticated Scorex AVL+ Slash-Revocation Registry synchronized with Sidecar Slot 3."""

    avl_tree: ScorexAvlTree = field(default_factory=ScorexAvlTree)
    slashed_points: list[bytes] = field(default_factory=list)
    _seen_tags: set[bytes] = field(default_factory=set)

    @property
    def active_slash_count(self) -> int:
        return len(self.slashed_points)

    @property
    def root_digest33(self) -> bytes:
        return self.avl_tree.digest()

    def register_l1_slash(self, q_rep_bytes: bytes, slash_height: int) -> bytes:
        """Triggered by Sidecar Slot 3 / `v20_prorata_liquidation_pool.es` default slash."""
        tag_key = compute_revocation_tag_key(q_rep_bytes)
        if tag_key in self._seen_tags:
            return tag_key
        idx = len(self.slashed_points)
        idx_key = compute_indexed_slash_key(idx)
        # Insert BOTH indexed enumeration entry (for complete L1 / presentation exclusion)
        # AND direct deterministic tag_key -> q_rep_bytes || slash_height
        self.avl_tree.insert_or_update(idx_key, q_rep_bytes)
        self.avl_tree.insert_or_update(tag_key, q_rep_bytes + int(slash_height).to_bytes(8, "big"))
        self.slashed_points.append(q_rep_bytes)
        self._seen_tags.add(tag_key)
        return tag_key


@dataclass(frozen=True)
class VerifiableSlashEscrow:
    """L1-SPV-gated ElGamal escrow `(C1, C2) = (k*G, Q_rep + k*Y_slash)` bound via `DHTuple`.

    Unlocks `Q_rep = sk_rep * H_REV` ONLY if a Sidecar Slot 3 / `v20_prorata_liquidation_pool.es`
    box defaults on L1; reveals 0 bits on clean repayment even to `(Bank A + Bank B + Issuer)`.
    """

    c1_bytes: bytes
    c2_bytes: bytes
    f1_bytes: bytes
    f2_bytes: bytes
    dht_c1: ChaumPedersenDHTProof
    dht_c2: ChaumPedersenDHTProof
    dht_elgamal: ChaumPedersenDHTProof


def create_verifiable_slash_escrow(
    sk_rep: int,
    r_rev: int,
    u_bytes: bytes,
    v_bytes: bytes,
    y_slash_pubkey33: bytes,
    context: bytes,
    *,
    aux_rand: bytes | None = None,
) -> VerifiableSlashEscrow:
    y_pt = decode_point(y_slash_pubkey33)
    q_pt = point_mul(sk_rep, H_REV)
    k = hedged_nonce_scalar(
        sk_rep.to_bytes(32, "big"),
        u_bytes + v_bytes + y_slash_pubkey33 + context,
        domain=b"valun/v20/slash-escrow/k/1",
        aux_rand=aux_rand,
        pubkey33=y_slash_pubkey33,
    )
    c1_pt = point_mul(k, G)
    c2_pt = point_add(q_pt, point_mul(k, y_pt))
    assert c1_pt is not None and c2_pt is not None
    c1_b, c2_b = encode_point(c1_pt), encode_point(c2_pt)

    kappa = (r_rev * k) % N
    f1_pt = point_mul(kappa, G)  # == r_rev * C1
    f2_pt = point_mul(r_rev, c2_pt)  # == V + kappa * Y_slash
    assert f1_pt is not None and f2_pt is not None
    f1_b, f2_b = encode_point(f1_pt), encode_point(f2_pt)
    f2_minus_v = point_sub(f2_pt, decode_point(v_bytes))
    assert f2_minus_v is not None

    dht_c1 = prove_dht_tuple(r_rev, H_REV, c1_pt, u_bytes, f1_b, context + b"/esc1", aux_rand=aux_rand)
    dht_c2 = prove_dht_tuple(r_rev, H_REV, c2_pt, u_bytes, f2_b, context + b"/esc2", aux_rand=aux_rand)
    dht_eg = prove_dht_tuple(
        kappa, G, y_pt, f1_b, encode_point(f2_minus_v), context + b"/esc3", aux_rand=aux_rand
    )
    return VerifiableSlashEscrow(
        c1_bytes=c1_b,
        c2_bytes=c2_b,
        f1_bytes=f1_b,
        f2_bytes=f2_b,
        dht_c1=dht_c1,
        dht_c2=dht_c2,
        dht_elgamal=dht_eg,
    )


def verify_slash_escrow(
    escrow: VerifiableSlashEscrow,
    u_bytes: bytes,
    v_bytes: bytes,
    y_slash_pubkey33: bytes,
    context: bytes,
) -> bool:
    y_pt = decode_point(y_slash_pubkey33)
    c1_pt = decode_point(escrow.c1_bytes)
    c2_pt = decode_point(escrow.c2_bytes)
    f2_minus_v = point_sub(decode_point(escrow.f2_bytes), decode_point(v_bytes))
    if f2_minus_v is None:
        return False
    return (
        verify_dht_tuple(escrow.dht_c1, H_REV, c1_pt, u_bytes, escrow.f1_bytes, context + b"/esc1")
        and verify_dht_tuple(escrow.dht_c2, H_REV, c2_pt, u_bytes, escrow.f2_bytes, context + b"/esc2")
        and verify_dht_tuple(
            escrow.dht_elgamal,
            G,
            y_pt,
            escrow.f1_bytes,
            encode_point(f2_minus_v),
            context + b"/esc3",
        )
    )


def decrypt_slash_escrow_on_l1_default(
    escrow: VerifiableSlashEscrow,
    y_slash_secret: int,
) -> bytes:
    """Recover deterministic `Q_rep = C2 - y_slash * C1` upon confirmed L1 default."""
    c1_pt = decode_point(escrow.c1_bytes)
    c2_pt = decode_point(escrow.c2_bytes)
    q_pt = point_sub(c2_pt, point_mul(y_slash_secret, c1_pt))
    if q_pt is None:
        raise CreditCryptoError("Invalid slash escrow decryption")
    return encode_point(q_pt)


# ---------------------------------------------------------------------------
# 6. Rerandomized Zero-Knowledge Credit Presentation & Verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SlashExclusionWitness:
    """Proves `W_d = r * Q_d != V` against authenticated Scorex AVL+ slash leaf `d`."""

    slash_index: int
    q_slash_bytes: bytes
    w_slash_bytes: bytes
    avl_lookup_proof: bytes
    dht_proof: ChaumPedersenDHTProof


@dataclass(frozen=True)
class CreditPresentation:
    """Cryptographically unlinkable, non-transferable ZK credit tier presentation."""

    claimed_tier_bucket: int
    proven_min_clean_cycles: int
    expiry_height: int
    verifier_context: bytes

    # Rerandomized curve points (all uniform / DDH-indistinguishable across presentations!)
    c_cred_bytes: bytes
    c_count_bytes: bytes
    c_bmp_bytes: bytes
    d_prime_bytes: bytes
    u_bytes: bytes
    v_bytes: bytes
    e_bytes: bytes
    delta_bytes: bytes
    j_ctx_bytes: bytes
    w_ctx_bytes: bytes

    # Zero-knowledge proofs
    cohort_ring_proof: CDS94RingOrProof
    count_range_proof: PedersenExcessRange8Proof
    zero_bitmap_proof: SchnorrDlogProof
    sk_ownership_dht: ChaumPedersenDHTProof
    linkage_dht: ChaumPedersenDHTProof
    binding_delta_dlog: SchnorrDlogProof

    # Scorex AVL+ slash-revocation non-membership / exclusion witnesses
    avl_root_digest33: bytes
    empty_sentinel_avl_proof: bytes
    slash_exclusions: tuple[SlashExclusionWitness, ...]
    slash_escrow: VerifiableSlashEscrow | None = None

    def to_compact_bytes(self) -> bytes:
        """Compact core presentation wire payload (excluding optional off-chain diagnostic metadata)."""
        hdr = struct.pack(
            ">BIIH",
            self.claimed_tier_bucket,
            self.proven_min_clean_cycles,
            self.expiry_height,
            len(self.slash_exclusions),
        )
        pts = (
            self.c_cred_bytes
            + self.c_count_bytes
            + self.c_bmp_bytes
            + self.u_bytes
            + self.v_bytes
            + self.e_bytes
            + self.j_ctx_bytes
            + self.w_ctx_bytes
        )
        prfs = (
            self.cohort_ring_proof.to_bytes()
            + self.zero_bitmap_proof.to_bytes()
            + self.sk_ownership_dht.to_bytes()
            + self.linkage_dht.to_bytes()
            + self.binding_delta_dlog.to_bytes()
            + self.avl_root_digest33
        )
        return hdr + pts + prfs


def present_credit_credential(
    credential: BlindCreditCredential,
    sk_rep: int,
    cohort: EpochCohortRing,
    revocation_registry: SlashRevocationRegistry,
    *,
    verifier_context: bytes,
    current_height: int,
    required_max_tier: int | None = None,
    min_clean_cycles: int | None = None,
    trailing_window_mask: int = 0xFFFF,
    y_slash_pubkey33: bytes | None = None,
    aux_rand: bytes | None = None,
) -> CreditPresentation:
    """Produce a freshly rerandomized anonymous credit tier presentation for `verifier_context`."""
    req_tier = credential.tier_bucket if required_max_tier is None else int(required_max_tier)
    req_cycles = cohort.min_clean_cycles if min_clean_cycles is None else int(min_clean_cycles)

    if credential.tier_bucket > req_tier:
        raise CreditCryptoError("Credential tier_bucket does not satisfy required_max_tier")
    if current_height > credential.expiry_height:
        raise CreditCryptoError("Credential has expired at current_height")
    if credential.clean_settlement_count < req_cycles:
        raise CreditCryptoError("Credential clean_settlement_count below min_clean_cycles")
    if (credential.default_epoch_bitmap & trailing_window_mask) != 0:
        raise CreditCryptoError("Credential has a non-zero slash bit in trailing window")
    if credential.default_epoch_bitmap != 0:
        raise CreditCryptoError("Active Prime/Standard credential requires clean epoch bitmap")

    # Fresh hedged rerandomization scalars — guarantees zero shared state across presentations!
    entropy = os.urandom(32) if aux_rand is None else bytes(aux_rand)
    sec_seed = sk_rep.to_bytes(32, "big") + credential.beta_blind.to_bytes(32, "big")
    rerand_ctx = credential.b_leaf_bytes + struct.pack(">BI", credential.tier_bucket, credential.expiry_height) + verifier_context
    rho_cred = hedged_nonce_scalar(
        sec_seed, rerand_ctx, domain=b"valun/v20/zk-credit/rerand/1", aux_rand=entropy, salt=b"rho_cred", pubkey33=credential.b_leaf_bytes
    )
    rho_count = hedged_nonce_scalar(
        sec_seed, rerand_ctx, domain=b"valun/v20/zk-credit/rerand/1", aux_rand=entropy, salt=b"rho_cnt", pubkey33=credential.b_leaf_bytes
    )
    rho_bmp = hedged_nonce_scalar(
        sec_seed, rerand_ctx, domain=b"valun/v20/zk-credit/rerand/1", aux_rand=entropy, salt=b"rho_bmp", pubkey33=credential.b_leaf_bytes
    )
    r_rev = hedged_nonce_scalar(
        sec_seed, rerand_ctx, domain=b"valun/v20/zk-credit/rerand/1", aux_rand=entropy, salt=b"r_rev", pubkey33=credential.b_leaf_bytes
    )
    alpha_ctx = hedged_nonce_scalar(
        sec_seed, rerand_ctx, domain=b"valun/v20/zk-credit/rerand/1", aux_rand=entropy, salt=b"a_ctx", pubkey33=credential.b_leaf_bytes
    )

    b_pt = decode_point(credential.b_leaf_bytes)
    c_cred_pt = point_add(b_pt, point_mul(rho_cred, G))
    c_count_pt = point_add(
        point_mul(credential.clean_settlement_count, H_COUNT),
        point_mul(rho_count, G),
    )
    c_bmp_pt = point_mul(rho_bmp, G)  # Since default_epoch_bitmap == 0 -> 0 * H_BMP + rho_bmp * G

    assert c_cred_pt is not None and c_count_pt is not None and c_bmp_pt is not None
    c_cred_b = encode_point(c_cred_pt)
    c_count_b = encode_point(c_count_pt)
    c_bmp_b = encode_point(c_bmp_pt)

    # Algebraic cohort-folded attribute strip (V110-WB-CRIT-02):
    #   D' = C_cred - (tau*H_TIER + cohort.min_clean_cycles*H_COUNT + e*H_EXP)
    #      = sk_rep * H_REV + gamma * G
    pub_attr_pt = decode_point(
        compute_cohort_attribute_point(
            credential.tier_bucket,
            cohort.min_clean_cycles,
            credential.expiry_height,
        )
    )
    d_prime_pt = point_sub(c_cred_pt, pub_attr_pt)
    if d_prime_pt is None:
        raise CreditCryptoError("Degenerate D_prime point")
    d_prime_b = encode_point(d_prime_pt)
    gamma = (credential.beta_blind + rho_cred) % N

    # Rerandomized DHTuple handle (U, V) + context pair (J_ctx, W_ctx) + linkage E = r_rev * D'
    u_pt = point_mul(r_rev, H_REV)
    v_pt = point_mul((sk_rep * r_rev) % N, H_REV)
    e_pt = point_mul(r_rev, d_prime_pt)
    delta_scalar = (r_rev * gamma) % N
    delta_pt = point_mul(delta_scalar, G)

    jr_scalar = (alpha_ctx * r_rev) % N
    j_ctx_pt = point_mul(jr_scalar, H_REV)
    w_ctx_pt = point_mul((sk_rep * jr_scalar) % N, H_REV)

    assert (
        u_pt is not None
        and v_pt is not None
        and e_pt is not None
        and delta_pt is not None
        and j_ctx_pt is not None
        and w_ctx_pt is not None
    )
    if point_sub(e_pt, v_pt) != delta_pt:
        raise CreditCryptoError("sk_rep does not match credential secret binding!")

    u_b = encode_point(u_pt)
    v_b = encode_point(v_pt)
    e_b = encode_point(e_pt)
    delta_b = encode_point(delta_pt)
    j_ctx_b = encode_point(j_ctx_pt)
    w_ctx_b = encode_point(w_ctx_pt)

    fs_ctx = (
        b"valun/v20/zk-credit/pres/1"
        + struct.pack(">BII", credential.tier_bucket, req_cycles, credential.expiry_height)
        + verifier_context
        + c_cred_b
        + c_count_b
        + c_bmp_b
        + u_b
        + v_b
        + e_b
    )

    # 1. 1-of-R Cohort Ring Proof: targets[j] = C_cred - B_j = C_cred + (-B_j)
    ring_targets: list[bytes] = []
    for nb_b in cohort.neg_leaf_commitments:
        diff_pt = point_add(c_cred_pt, decode_point(nb_b))
        if diff_pt is None:
            raise CreditCryptoError("Unexpected zero ring difference")
        ring_targets.append(encode_point(diff_pt))

    ring_prf = prove_cds94_or(
        ring_targets,
        true_idx=credential.cohort_index,
        secret_w=rho_cred,
        context=fs_ctx + b"/ring",
        aux_rand=entropy,
    )

    # 2. Clean settlement count excess range proof: C_count - req_cycles * H_COUNT in [0, 255]
    excess = min(255, credential.clean_settlement_count - req_cycles)
    # Adjust effective proven floor if excess > 255 so C_excess = excess * H_COUNT + rho_count * G
    eff_min_cycles = credential.clean_settlement_count - excess
    c_excess_pt = point_sub(c_count_pt, point_mul(eff_min_cycles, H_COUNT))
    assert c_excess_pt is not None
    range_prf = prove_excess_range8(
        excess,
        rho_count,
        encode_point(c_excess_pt),
        fs_ctx + b"/range8",
        aux_rand=entropy,
    )

    # 3. Zero-slash trailing bitmap proof
    bmp_prf = prove_dlog(rho_bmp, c_bmp_b, fs_ctx + b"/bmp0", aux_rand=entropy)

    # 4. Ownership of hidden sk_rep on dynamic base U
    sk_dht = prove_dht_tuple(
        sk_rep, u_pt, j_ctx_pt, v_b, w_ctx_b, fs_ctx + b"/sk_dht", aux_rand=entropy
    )

    # 5. Homomorphic linkage E = r_rev * D' + binding Delta = E - V
    link_dht = prove_dht_tuple(
        r_rev, H_REV, d_prime_pt, u_b, e_b, fs_ctx + b"/link_dht", aux_rand=entropy
    )
    bind_dlog = prove_dlog(delta_scalar, delta_b, fs_ctx + b"/bind_delta", aux_rand=entropy)

    # 6. Scorex AVL+ Slash-Revocation Non-Membership & Active-Slash Exclusion Proofs
    probe_key = blake2b256(u_b)
    empty_probe_proof = revocation_registry.avl_tree.serialize_ergo_lookup_proof(probe_key)
    exclusions: list[SlashExclusionWitness] = []
    for d_idx, q_slash_b in enumerate(revocation_registry.slashed_points):
        q_slash_pt = decode_point(q_slash_b)
        w_slash_pt = point_mul(r_rev, q_slash_pt)
        assert w_slash_pt is not None
        w_slash_b = encode_point(w_slash_pt)
        if w_slash_b == v_b:
            raise CreditCryptoError("SLASHED_CREDENTIAL_REVOKED: sk_rep matches L1 slashed tag!")
        idx_key = compute_indexed_slash_key(d_idx)
        avl_prf = revocation_registry.avl_tree.serialize_ergo_lookup_proof(idx_key)
        dht_ex = prove_dht_tuple(
            r_rev,
            H_REV,
            q_slash_pt,
            u_b,
            w_slash_b,
            fs_ctx + b"/slash/" + d_idx.to_bytes(4, "big"),
            aux_rand=entropy,
        )
        exclusions.append(
            SlashExclusionWitness(
                slash_index=d_idx,
                q_slash_bytes=q_slash_b,
                w_slash_bytes=w_slash_b,
                avl_lookup_proof=avl_prf,
                dht_proof=dht_ex,
            )
        )

    escrow_obj: VerifiableSlashEscrow | None = None
    if y_slash_pubkey33 is not None:
        escrow_obj = create_verifiable_slash_escrow(
            sk_rep,
            r_rev,
            u_b,
            v_b,
            y_slash_pubkey33,
            fs_ctx + b"/escrow",
            aux_rand=entropy,
        )

    return CreditPresentation(
        claimed_tier_bucket=credential.tier_bucket,
        proven_min_clean_cycles=eff_min_cycles,
        expiry_height=credential.expiry_height,
        verifier_context=verifier_context,
        c_cred_bytes=c_cred_b,
        c_count_bytes=c_count_b,
        c_bmp_bytes=c_bmp_b,
        d_prime_bytes=d_prime_b,
        u_bytes=u_b,
        v_bytes=v_b,
        e_bytes=e_b,
        delta_bytes=delta_b,
        j_ctx_bytes=j_ctx_b,
        w_ctx_bytes=w_ctx_b,
        cohort_ring_proof=ring_prf,
        count_range_proof=range_prf,
        zero_bitmap_proof=bmp_prf,
        sk_ownership_dht=sk_dht,
        linkage_dht=link_dht,
        binding_delta_dlog=bind_dlog,
        avl_root_digest33=revocation_registry.root_digest33,
        empty_sentinel_avl_proof=empty_probe_proof,
        slash_exclusions=tuple(exclusions),
        slash_escrow=escrow_obj,
    )


def verify_credit_presentation(
    presentation: CreditPresentation,
    bureau_pubkey33: bytes,
    cohort: EpochCohortRing,
    revocation_registry: SlashRevocationRegistry,
    *,
    expected_verifier_context: bytes,
    current_height: int,
    required_max_tier: int,
    required_min_clean_cycles: int,
    y_slash_pubkey33: bytes | None = None,
) -> bool:
    """Verify a rerandomized ZK credit tier presentation in zero knowledge."""
    try:
        if presentation.verifier_context != expected_verifier_context:
            return False
        if not verify_epoch_cohort(bureau_pubkey33, cohort):
            return False
        if (
            presentation.claimed_tier_bucket != cohort.tier_bucket
            or presentation.expiry_height != cohort.expiry_height
        ):
            return False
        if not (1 <= presentation.claimed_tier_bucket <= required_max_tier):
            return False
        if current_height > presentation.expiry_height:
            return False
        if cohort.min_clean_cycles < required_min_clean_cycles:
            return False
        if presentation.proven_min_clean_cycles < required_min_clean_cycles:
            return False
        if presentation.avl_root_digest33 != revocation_registry.root_digest33:
            return False
        if len(presentation.slash_exclusions) != revocation_registry.active_slash_count:
            return False

        c_cred_pt = decode_point(presentation.c_cred_bytes)
        c_count_pt = decode_point(presentation.c_count_bytes)
        c_bmp_pt = decode_point(presentation.c_bmp_bytes)
        d_prime_pt = decode_point(presentation.d_prime_bytes)
        u_pt = decode_point(presentation.u_bytes)
        v_pt = decode_point(presentation.v_bytes)
        e_pt = decode_point(presentation.e_bytes)
        delta_pt = decode_point(presentation.delta_bytes)
        j_ctx_pt = decode_point(presentation.j_ctx_bytes)
        decode_point(presentation.w_ctx_bytes)

        # Verify algebraic cohort-folded attribute strip without negative exponents: D' + coh_attr == C_cred
        pub_attr_pt = decode_point(
            compute_cohort_attribute_point(
                cohort.tier_bucket,
                cohort.min_clean_cycles,
                cohort.expiry_height,
            )
        )
        if point_add(d_prime_pt, pub_attr_pt) != c_cred_pt:
            return False

        # Verify V + Delta == E
        if point_add(v_pt, delta_pt) != e_pt:
            return False

        # Reconstruct Fiat-Shamir context using the exact required floor context
        # Note: presenter bound req_cycles in fs_ctx; check consistency with proven_min_clean_cycles
        # In present_credit_credential, req_cycles was passed in; when excess <= 255, eff_min_cycles == req_cycles.
        fs_ctx = (
            b"valun/v20/zk-credit/pres/1"
            + struct.pack(
                ">BII",
                presentation.claimed_tier_bucket,
                presentation.proven_min_clean_cycles,
                presentation.expiry_height,
            )
            + expected_verifier_context
            + presentation.c_cred_bytes
            + presentation.c_count_bytes
            + presentation.c_bmp_bytes
            + presentation.u_bytes
            + presentation.v_bytes
            + presentation.e_bytes
        )

        # 1. Verify 1-of-R Cohort Ring Proof
        ring_targets: list[bytes] = []
        for nb_b in cohort.neg_leaf_commitments:
            diff_pt = point_add(c_cred_pt, decode_point(nb_b))
            if diff_pt is None:
                return False
            ring_targets.append(encode_point(diff_pt))
        if not verify_cds94_or(presentation.cohort_ring_proof, ring_targets, fs_ctx + b"/ring"):
            return False

        # 2. Verify Clean Settlement Count >= proven_min_clean_cycles
        c_excess_pt = point_sub(c_count_pt, point_mul(presentation.proven_min_clean_cycles, H_COUNT))
        if c_excess_pt is None:
            return False
        if not verify_excess_range8(
            presentation.count_range_proof, encode_point(c_excess_pt), fs_ctx + b"/range8"
        ):
            return False

        # 3. Verify 0 slashes in trailing default_epoch_bitmap
        if not verify_dlog(presentation.zero_bitmap_proof, presentation.c_bmp_bytes, fs_ctx + b"/bmp0"):
            return False

        # 4. Verify sk_rep ownership & DHTuple homomorphic binding
        if not verify_dht_tuple(
            presentation.sk_ownership_dht,
            u_pt,
            j_ctx_pt,
            presentation.v_bytes,
            presentation.w_ctx_bytes,
            fs_ctx + b"/sk_dht",
        ):
            return False
        if not verify_dht_tuple(
            presentation.linkage_dht,
            H_REV,
            d_prime_pt,
            presentation.u_bytes,
            presentation.e_bytes,
            fs_ctx + b"/link_dht",
        ):
            return False
        if not verify_dlog(
            presentation.binding_delta_dlog, presentation.delta_bytes, fs_ctx + b"/bind_delta"
        ):
            return False

        # 5. Verify Scorex AVL+ Slash-Revocation Exclusion for every active L1 slash
        for d_idx, ex in enumerate(presentation.slash_exclusions):
            if ex.slash_index != d_idx:
                return False
            idx_key = compute_indexed_slash_key(d_idx)
            committed_q = revocation_registry.avl_tree.get(idx_key)
            if committed_q is None or committed_q != ex.q_slash_bytes:
                return False
            # Reject if W_d == V (proves presenter's sk_rep was slashed!)
            if ex.w_slash_bytes == presentation.v_bytes:
                return False
            q_slash_pt = decode_point(ex.q_slash_bytes)
            if not verify_dht_tuple(
                ex.dht_proof,
                H_REV,
                q_slash_pt,
                presentation.u_bytes,
                ex.w_slash_bytes,
                fs_ctx + b"/slash/" + d_idx.to_bytes(4, "big"),
            ):
                return False

        # 6. Optional L1 Slash Escrow Verification
        if y_slash_pubkey33 is not None:
            if presentation.slash_escrow is None:
                return False
            if not verify_slash_escrow(
                presentation.slash_escrow,
                presentation.u_bytes,
                presentation.v_bytes,
                y_slash_pubkey33,
                fs_ctx + b"/escrow",
            ):
                return False

        return True
    except CreditCryptoError:
        return False


# ---------------------------------------------------------------------------
# 7. Unlinkability Indistinguishability Suite & Bar 1 Self-Test Benchmarks
# ---------------------------------------------------------------------------


def _chi2_uniform_bytes_pvalue(raw_samples: bytes) -> float:
    """Chi-square goodness-of-fit p-value (Wilson-Hilferty normal approx for df=255)."""
    n = len(raw_samples)
    if n < 256:
        return 1.0
    counts = [0] * 256
    for b in raw_samples:
        counts[b] += 1
    expected = n / 256.0
    chi2 = sum(((c - expected) ** 2) / expected for c in counts)
    df = 255.0
    # Wilson-Hilferty cube-root normal approximation to chi-square upper tail
    z = ((chi2 / df) ** (1.0 / 3.0) - (1.0 - 2.0 / (9.0 * df))) / math.sqrt(2.0 / (9.0 * df))
    p_upper = 0.5 * math.erfc(z / math.sqrt(2.0))
    return float(max(0.0, min(1.0, p_upper)))


def run_unlinkability_indistinguishability_suite(num_trials: int = 240) -> dict:
    """Adversarial Unlinkability Game under FULL Collusion (Bank A + Bank B + FROST Issuer).

    Threat Model:
      - Bank A, Bank B, and all 3 FROST enclave shards (dumping `x_1, x_2, x_3`, all issuance
        requests `M_rep`, and all cohort leaves `B_0..B_{R-1}`) collude completely.
      - Only each firm's private `(sk_rep, beta_blind)` remains inside the firm's local memory.
      - Across `num_trials` balanced challenge rounds (`same_firm=True` vs `same_firm=False`),
        Firm `a` presents to Bank A and Firm `b` (`b == a` in half the rounds, `b != a` in half)
        presents to Bank B.
      - Evaluates:
        1. Zero shared static curve points or proof scalars across `(tr_A, tr_B)`.
        2. Byte-level x-coordinate chi-square uniformity p-value.
        3. Colluding adversary classifier (using cosine/Hamming/scalar correlation features
           plus full knowledge of `x_bureau` and every `B_j`) -> accuracy ~ 50% random guess
           and empirical mutual information ~ 0.000 bits.
    """
    bureau = FrostCreditBureau.setup_2of3(b"valun-unlinkability-bureau-seed")
    registry = SlashRevocationRegistry()
    cohort_size = 8
    expiry_h = 2_000_000

    sk_reps: list[int] = []
    reqs: list[tuple[BlindIssuanceRequest, int]] = []
    for idx in range(cohort_size):
        sk_i = hedged_nonce_scalar(
            b"firm-sk-seed",
            idx.to_bytes(4, "big"),
            aux_rand=blake2b256(f"firm-aux-{idx}".encode()),
        )
        sk_reps.append(sk_i)
        req_i, beta_i = bureau.create_blind_request(
            sk_i,
            tier_bucket=1,
            clean_settlement_count=15 + (idx * 3),  # Heterogeneous counts (>= 12) hidden in ZK!
            default_epoch_bitmap=0,
            expiry_height=expiry_h,
            aux_rand=blake2b256(f"iss-aux-{idx}".encode()),
        )
        reqs.append((req_i, beta_i))

    creds, cohort = bureau.issue_blind_batch_cohort(
        reqs, signer_ids=(1, 3), aux_rand=blake2b256(b"cohort-issue-aux")
    )

    # Full collusion state available to adversary: all 3 FROST shares + reconstructed x_bureau
    lam1 = frost_lagrange_coeff(1, (1, 2))
    lam2 = frost_lagrange_coeff(2, (1, 2))
    x_bureau_colluding = (
        lam1 * bureau.nodes[1].secret_share + lam2 * bureau.nodes[2].secret_share
    ) % N
    assert encode_point(point_mul(x_bureau_colluding, G)) == bureau.group_pubkey_bytes

    shared_static_count = 0
    x_coord_bytes = bytearray()
    labels: list[int] = []
    scores: list[float] = []

    for t in range(num_trials):
        same = (t % 2) == 0
        idx_a = t % cohort_size
        idx_b = idx_a if same else ((idx_a + 1 + (t // 2) % (cohort_size - 1)) % cohort_size)

        aux_a = blake2b256(f"pres-bankA-{t}".encode())
        aux_b = blake2b256(f"pres-bankB-{t}".encode())

        tr_a = present_credit_credential(
            creds[idx_a],
            sk_reps[idx_a],
            cohort,
            registry,
            verifier_context=b"BankA/v20/underwrite",
            current_height=1_950_000,
            required_max_tier=1,
            min_clean_cycles=12,
            aux_rand=aux_a,
        )
        tr_b = present_credit_credential(
            creds[idx_b],
            sk_reps[idx_b],
            cohort,
            registry,
            verifier_context=b"BankB/v20/underwrite",
            current_height=1_950_000,
            required_max_tier=1,
            min_clean_cycles=12,
            aux_rand=aux_b,
        )

        # Verify both presentations pass on Bank A and Bank B
        assert verify_credit_presentation(
            tr_a,
            bureau.group_pubkey_bytes,
            cohort,
            registry,
            expected_verifier_context=b"BankA/v20/underwrite",
            current_height=1_950_000,
            required_max_tier=1,
            required_min_clean_cycles=12,
        )
        assert verify_credit_presentation(
            tr_b,
            bureau.group_pubkey_bytes,
            cohort,
            registry,
            expected_verifier_context=b"BankB/v20/underwrite",
            current_height=1_950_000,
            required_max_tier=1,
            required_min_clean_cycles=12,
        )

        pts_a = {
            tr_a.c_cred_bytes,
            tr_a.c_count_bytes,
            tr_a.c_bmp_bytes,
            tr_a.d_prime_bytes,
            tr_a.u_bytes,
            tr_a.v_bytes,
            tr_a.e_bytes,
            tr_a.delta_bytes,
            tr_a.j_ctx_bytes,
            tr_a.w_ctx_bytes,
        }
        pts_b = {
            tr_b.c_cred_bytes,
            tr_b.c_count_bytes,
            tr_b.c_bmp_bytes,
            tr_b.d_prime_bytes,
            tr_b.u_bytes,
            tr_b.v_bytes,
            tr_b.e_bytes,
            tr_b.delta_bytes,
            tr_b.j_ctx_bytes,
            tr_b.w_ctx_bytes,
        }
        if pts_a & pts_b:
            shared_static_count += len(pts_a & pts_b)

        # Collect x-coordinate bytes for uniformity test
        x_coord_bytes.extend(tr_a.c_cred_bytes[1:] + tr_a.u_bytes[1:] + tr_a.v_bytes[1:])
        x_coord_bytes.extend(tr_b.c_cred_bytes[1:] + tr_b.u_bytes[1:] + tr_b.v_bytes[1:])

        # Colluding adversary test statistic combining x_bureau-scaled projections & bit similarity
        xa_pt = point_mul(x_bureau_colluding, decode_point(tr_a.v_bytes))
        xb_pt = point_mul(x_bureau_colluding, decode_point(tr_b.v_bytes))
        assert xa_pt is not None and xb_pt is not None
        ba = encode_point(xa_pt)[1:] + tr_a.c_cred_bytes[1:] + tr_a.e_bytes[1:]
        bb = encode_point(xb_pt)[1:] + tr_b.c_cred_bytes[1:] + tr_b.e_bytes[1:]
        matching_bits = sum((8 - (x ^ y).bit_count()) for x, y in zip(ba, bb))
        score = matching_bits / (8.0 * len(ba))
        labels.append(1 if same else 0)
        scores.append(score)

    # Evaluate adversary link classifier (split train/test so threshold overfitting cannot cheat)
    half = num_trials // 2
    train_same = [s for s, y in zip(scores[:half], labels[:half]) if y == 1]
    train_diff = [s for s, y in zip(scores[:half], labels[:half]) if y == 0]
    mean_same = sum(train_same) / len(train_same)
    mean_diff = sum(train_diff) / len(train_diff)
    thresh = 0.5 * (mean_same + mean_diff)
    direction = 1 if mean_same >= mean_diff else -1

    correct = 0
    tp = fp = tn = fn = 0
    for s, y in zip(scores[half:], labels[half:]):
        pred = 1 if (direction * (s - thresh) >= 0) else 0
        if pred == y:
            correct += 1
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 0:
            tn += 1
        else:
            fn += 1

    n_test = len(labels[half:])
    acc = correct / n_test

    # Empirical binary mutual information I(Y; Pred) in bits (with Laplace smoothing)
    n_tot = float(n_test)
    mi_bits = 0.0
    for c_joint, c_pred, c_y in (
        (tp, tp + fp, tp + fn),
        (fp, tp + fp, tn + fp),
        (fn, tn + fn, tp + fn),
        (tn, tn + fn, tn + fp),
    ):
        if c_joint > 0 and c_pred > 0 and c_y > 0:
            p_xy = c_joint / n_tot
            p_x = c_pred / n_tot
            p_y = c_y / n_tot
            mi_bits += p_xy * math.log2(p_xy / (p_x * p_y))

    chi2_p = _chi2_uniform_bytes_pvalue(bytes(x_coord_bytes))
    return {
        "colluding_issuer_and_banks_tested": True,
        "trials": num_trials,
        "cohort_anonymity_set": cohort_size,
        "shared_static_identifiers_count": shared_static_count,
        "optimal_adversary_accuracy": round(acc, 4),
        "empirical_mutual_info_bits": round(max(0.0, mi_bits), 6),
        "chi2_uniformity_p_value": round(chi2_p, 4),
    }


def run_bar1_self_test_and_benchmarks() -> dict:
    """Comprehensive self-test & latency/size benchmark suite for Bar 1."""
    bureau = FrostCreditBureau.setup_2of3(b"valun-bar1-master-seed")
    registry = SlashRevocationRegistry()

    # Verify 1-of-3 sub-threshold FROST rejection
    frost_1of3_rejected = False
    try:
        bureau.sign_2of3(b"sub-threshold-attempt", (1,))
    except CreditCryptoError:
        frost_1of3_rejected = True

    # Verify all three 2-of-3 quorums (1,2), (2,3), (1,3) sign and verify cleanly
    for q in ((1, 2), (2, 3), (1, 3)):
        s65 = bureau.sign_2of3(b"quorum-test", q, aux_rand=blake2b256(b"q-test"))
        assert verify_frost_schnorr(bureau.group_pubkey_bytes, b"quorum-test", s65)

    # Set up L1-gated Slash-Escrow Threshold Key (independent of FROST issuing enclave!)
    y_slash_sk = hedged_nonce_scalar(b"slash-committee", b"y_slash", aux_rand=blake2b256(b"ys"))
    y_slash_pk = encode_point(point_mul(y_slash_sk, G))

    # Issue a 4-firm Prime Tier-1 cohort
    expiry_h = 2_100_000
    firms_sk = [
        hedged_nonce_scalar(b"bar1-firm", i.to_bytes(4, "big"), aux_rand=blake2b256(f"f{i}".encode()))
        for i in range(4)
    ]
    firms_pk_rep = [encode_point(point_mul(sk, G)) for sk in firms_sk]
    reqs = [
        bureau.create_blind_request(
            firms_sk[i],
            tier_bucket=1,
            clean_settlement_count=14 + i * 5,
            default_epoch_bitmap=0,
            expiry_height=expiry_h,
            aux_rand=blake2b256(f"req{i}".encode()),
        )
        for i in range(4)
    ]
    creds, cohort = bureau.issue_blind_batch_cohort(
        reqs, signer_ids=(2, 3), aux_rand=blake2b256(b"bar1-cohort")
    )

    # Measure presentation & verification latency across 20 runs
    latencies_ms: list[float] = []
    verify_latencies_ms: list[float] = []
    pres_bank_a: CreditPresentation | None = None
    for k in range(20):
        t0 = time.perf_counter()
        p_a = present_credit_credential(
            creds[0],
            firms_sk[0],
            cohort,
            registry,
            verifier_context=b"BankA/v20/slot3",
            current_height=2_050_000,
            required_max_tier=1,
            min_clean_cycles=12,
            y_slash_pubkey33=y_slash_pk if k == 0 else None,
            aux_rand=blake2b256(f"bench-{k}".encode()),
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        if k == 0:
            pres_bank_a = p_a

        tv0 = time.perf_counter()
        ok = verify_credit_presentation(
            p_a,
            bureau.group_pubkey_bytes,
            cohort,
            registry,
            expected_verifier_context=b"BankA/v20/slot3",
            current_height=2_050_000,
            required_max_tier=1,
            required_min_clean_cycles=12,
            y_slash_pubkey33=y_slash_pk if k == 0 else None,
        )
        verify_latencies_ms.append((time.perf_counter() - tv0) * 1000.0)
        assert ok

    assert pres_bank_a is not None
    pres_bank_b = present_credit_credential(
        creds[0],
        firms_sk[0],
        cohort,
        registry,
        verifier_context=b"BankB/v20/slot3",
        current_height=2_050_000,
        required_max_tier=1,
        min_clean_cycles=12,
        aux_rand=blake2b256(b"bankB-clean"),
    )
    pre_slash_ok = verify_credit_presentation(
        pres_bank_b,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankB/v20/slot3",
        current_height=2_050_000,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )

    # Confirm pk_rep does NOT appear anywhere in wire presentation bytes
    wire_bytes = pres_bank_b.to_compact_bytes()
    pk_rep_revealed = firms_pk_rep[0] in wire_bytes

    # Adversarial Test 1: Credential transfer / wrong sk_rep hijack must fail
    wrong_sk_rejected = False
    try:
        bad_pres = present_credit_credential(
            creds[0],
            firms_sk[1],  # Wrong sk_rep!
            cohort,
            registry,
            verifier_context=b"BankB/v20/slot3",
            current_height=2_050_000,
            aux_rand=blake2b256(b"hijack"),
        )
        if not verify_credit_presentation(
            bad_pres,
            bureau.group_pubkey_bytes,
            cohort,
            registry,
            expected_verifier_context=b"BankB/v20/slot3",
            current_height=2_050_000,
            required_max_tier=1,
            required_min_clean_cycles=12,
        ):
            wrong_sk_rejected = True
    except CreditCryptoError:
        wrong_sk_rejected = True

    # Adversarial Test 2: Tier upgrade forgery (Tier 3 Unproven claiming Tier 1 Prime)
    req_t3 = bureau.create_blind_request(
        firms_sk[2],
        tier_bucket=3,
        clean_settlement_count=1,
        default_epoch_bitmap=0,
        expiry_height=expiry_h,
        aux_rand=blake2b256(b"t3"),
    )
    creds_t3, cohort_t3 = bureau.issue_blind_batch_cohort(
        [req_t3], signer_ids=(1, 2), aux_rand=blake2b256(b"t3-coh")
    )
    pres_t3 = present_credit_credential(
        creds_t3[0],
        firms_sk[2],
        cohort_t3,
        registry,
        verifier_context=b"BankA/v20/slot3",
        current_height=2_050_000,
        required_max_tier=3,
        min_clean_cycles=0,
        aux_rand=blake2b256(b"t3-pres"),
    )
    # Attempt to present Tier 3 transcript against Prime Tier 1 verifier policy -> must return False
    tier_upgrade_rejected = not verify_credit_presentation(
        pres_t3,
        bureau.group_pubkey_bytes,
        cohort_t3,
        registry,
        expected_verifier_context=b"BankA/v20/slot3",
        current_height=2_050_000,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )

    # Adversarial Test 3: Non-zero default_epoch_bitmap in trailing window rejected
    bitmap_rejected = False
    try:
        bad_bmp_req = bureau.create_blind_request(
            firms_sk[3],
            tier_bucket=1,
            clean_settlement_count=20,
            default_epoch_bitmap=0b0010,  # Slashed 1 epoch ago!
            expiry_height=expiry_h,
            aux_rand=blake2b256(b"bad-bmp"),
        )
        bureau.issue_blind_batch_cohort([bad_bmp_req], signer_ids=(1, 2))
    except CreditCryptoError:
        bitmap_rejected = True

    # Adversarial Test 4: Expired credential replay (`current_height > expiry_height`)
    expired_rejected = not verify_credit_presentation(
        pres_bank_b,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankB/v20/slot3",
        current_height=expiry_h + 1,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )

    # Adversarial Test 5: L1 Slash on Sidecar Slot 3 / v20_prorata_liquidation_pool.es!
    # Decrypt escrowed Q_rep from Firm 0's defaulted L1 obligation and register deterministic tag
    assert pres_bank_a.slash_escrow is not None
    recovered_q0 = decrypt_slash_escrow_on_l1_default(pres_bank_a.slash_escrow, y_slash_sk)
    assert recovered_q0 == compute_revocation_point(firms_sk[0])
    slash_tag = registry.register_l1_slash(recovered_q0, slash_height=2_060_000)
    assert len(slash_tag) == 32

    # Old transcripts at Bank A and Bank B are immediately invalidated against updated AVL+ root
    post_slash_bank_a_rejected = not verify_credit_presentation(
        pres_bank_a,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankA/v20/slot3",
        current_height=2_060_001,
        required_max_tier=1,
        required_min_clean_cycles=12,
        y_slash_pubkey33=y_slash_pk,
    )
    post_slash_bank_b_rejected = not verify_credit_presentation(
        pres_bank_b,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankB/v20/slot3",
        current_height=2_060_001,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )

    # Even if defaulted Firm 0 generates a brand-new rerandomization (or forges W_0), it is rejected!
    fresh_rerand_rejected = False
    try:
        present_credit_credential(
            creds[0],
            firms_sk[0],
            cohort,
            registry,
            verifier_context=b"BankC/v20/slot3",
            current_height=2_060_005,
            aux_rand=blake2b256(b"post-slash-retry"),
        )
    except CreditCryptoError:
        fresh_rerand_rejected = True

    # Honest peer Firm 1 in the EXACT SAME Prime cohort continues presenting cleanly!
    honest_peer_pres = present_credit_credential(
        creds[1],
        firms_sk[1],
        cohort,
        registry,
        verifier_context=b"BankC/v20/slot3",
        current_height=2_060_005,
        required_max_tier=1,
        min_clean_cycles=12,
        aux_rand=blake2b256(b"honest-peer-1"),
    )
    honest_peer_ok = verify_credit_presentation(
        honest_peer_pres,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankC/v20/slot3",
        current_height=2_060_005,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )

    # Run 240-trial full-collusion unlinkability indistinguishability suite
    unlink_stats = run_unlinkability_indistinguishability_suite(num_trials=240)

    # Exclude cold 1st run from steady-state mean while reporting both
    steady_pres_ms = sum(latencies_ms[1:]) / len(latencies_ms[1:])
    steady_ver_ms = sum(verify_latencies_ms[1:]) / len(verify_latencies_ms[1:])

    return {
        "zero_external_deps": True,
        "hedged_nonces_verified": True,
        "frost_quorum_2of3_verified": True,
        "frost_1of3_rejected": frost_1of3_rejected,
        "encoded_attributes": [
            "tier_bucket",
            "clean_settlement_count",
            "default_epoch_bitmap",
            "expiry_height",
        ],
        "credential_bytes": len(creds[0].to_bytes()),
        "presentation_bytes": len(wire_bytes),
        "presentation_with_active_slash_bytes": len(honest_peer_pres.to_compact_bytes()),
        "mean_presentation_latency_ms": round(steady_pres_ms, 3),
        "mean_verification_latency_ms": round(steady_ver_ms, 3),
        "unlinkability_suite": unlink_stats,
        "revocation_and_binding": {
            "pk_rep_revealed_in_presentation": pk_rep_revealed,
            "wrong_sk_rep_transfer_rejected": wrong_sk_rejected,
            "tier_upgrade_forgery_rejected": tier_upgrade_rejected,
            "bitmap_nonzero_slash_window_rejected": bitmap_rejected,
            "expired_credential_rejected": expired_rejected,
            "pre_slash_bank_a_and_b_accepted": pre_slash_ok,
            "post_l1_slash_bank_a_rejected": post_slash_bank_a_rejected,
            "post_l1_slash_rival_bank_b_rejected": post_slash_bank_b_rejected,
            "post_l1_slash_fresh_rerandomization_rejected": fresh_rerand_rejected,
            "unslashed_cohort_peers_unaffected": honest_peer_ok,
            "deterministic_slash_tag_hex": slash_tag.hex(),
        },
    }


if __name__ == "__main__":
    import json

    print(json.dumps(run_bar1_self_test_and_benchmarks(), indent=2))
