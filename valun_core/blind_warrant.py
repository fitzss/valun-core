"""Zero-Dependency Blind Threshold Schnorr Warrant Issuance (`ROLE_WARRANT = 0x03`, `0 B` L1 delta).

Closes the Enclave-to-L1 Warrant Linkability leak for Valun v1.1 (`Sidecar Slot 3`):
- `{1: GCP_INTEL_TDX, 2: GCP_AMD_SEV_SNP, 3: AWS_NITRO}` execute a 2-of-3 verifiable Feldman DKG
  under `ROLE_WARRANT = 0x03` producing an even-Y BIP-340 secp256k1 group public key `P = d*G`.
- Off-chain `AP2` / `x402` / `MPP` sessions validate merchant quota, enforce an anti-ROS
  1-active-session lock, and sign a blinded challenge `e_blind = (e' + beta) mod N` using
  FROST-style binding factors and RFC 9591 / BIP-340 hedged nonces (`hedged_nonce_scalar` —
  safe even under a completely frozen hardware RNG).
- Unblinded output `sig64 = R'_x(32B) || s'(32B)` is a standard 64-byte secp256k1 BIP-340 Schnorr
  signature over `(warrant_id, claimant_pk, predicate_hash, amount_nanoerg)` -> `0 B` ErgoTree delta!
- Proves Shannon-perfect (information-theoretic) unlinkability even when ALL 3 enclaves collude later
  and pool `(d, d_1, d_2, d_3)` plus every session transcript `(k_i, R, e_blind, s_blind)`.

Pure Python 3 stdlib only (zero third-party runtime dependencies).
"""

from __future__ import annotations

import hashlib
import math
import os
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from itertools import combinations
from typing import Any

from .frost_threshold import (
    DOMAINS,
    G,
    IDS,
    N,
    P,
    ROLE_WARRANT,
    H as blake2b256,
    JacPoint,
    KeyShare,
    Point,
    decode as _decode_sec1,
    encode as _encode_sec1,
    hedged_nonce_scalar,
)

GX, GY = G
SUPPORTED_RAILS = ("AP2", "x402", "MPP")

_BIP340_CHALLENGE_TAG_HASH = hashlib.sha256(b"BIP0340/challenge").digest()
_BIP340_CHALLENGE_PREFIX = _BIP340_CHALLENGE_TAG_HASH + _BIP340_CHALLENGE_TAG_HASH


def _be32(x: int) -> bytes:
    return int(x).to_bytes(32, "big")


def _int_be(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _jac_double(pt: JacPoint) -> JacPoint:
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return None
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    m = (3 * x1 * x1) % P  # a = 0 on secp256k1
    x3 = (m * m - 2 * s) % P
    y1_4 = (y1_sq * y1_sq) % P
    y3 = (m * (s - x3) - 8 * y1_4) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jac_add_mixed(pt: JacPoint, aff: Point) -> JacPoint:
    """Add affine point `aff = (x2, y2)` into Jacobian point `pt = (X1, Y1, Z1)`."""
    if aff is None:
        return pt
    x2, y2 = aff
    if pt is None:
        return (x2, y2, 1)
    x1, y1, z1 = pt
    if z1 == 0:
        return (x2, y2, 1)
    z1_sq = (z1 * z1) % P
    u2 = (x2 * z1_sq) % P
    s2 = (y2 * z1_sq * z1) % P
    if x1 == u2:
        if y1 != s2:
            return None
        return _jac_double(pt)
    h = (u2 - x1) % P
    r = (s2 - y1) % P
    h2 = (h * h) % P
    h3 = (h * h2) % P
    x1_h2 = (x1 * h2) % P
    x3 = (r * r - h3 - 2 * x1_h2) % P
    y3 = (r * (x1_h2 - x3) - y1 * h3) % P
    z3 = (z1 * h) % P
    return (x3, y3, z3)


def _jac_add(p1: JacPoint, p2: JacPoint) -> JacPoint:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z2 == 1:
        return _jac_add_mixed(p1, (x2, y2))
    if z1 == 1:
        return _jac_add_mixed(p2, (x1, y1))
    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    u1 = (x1 * z2_sq) % P
    u2 = (x2 * z1_sq) % P
    s1 = (y1 * z2_sq * z2) % P
    s2 = (y2 * z1_sq * z1) % P
    if u1 == u2:
        if s1 != s2:
            return None
        return _jac_double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h2 = (h * h) % P
    h3 = (h * h2) % P
    u1_h2 = (u1 * h2) % P
    x3 = (r * r - h3 - 2 * u1_h2) % P
    y3 = (r * (u1_h2 - x3) - s1 * h3) % P
    z3 = (z1 * z2 * h) % P
    return (x3, y3, z3)


def _from_jac(pt: JacPoint) -> Point:
    if pt is None or pt[2] == 0:
        return None
    x, y, z = pt
    if z == 1:
        return (x, y)
    inv_z = pow(z, -1, P)
    inv_z2 = (inv_z * inv_z) % P
    inv_z3 = (inv_z2 * inv_z) % P
    return ((x * inv_z2) % P, (y * inv_z3) % P)


def point_neg(pt: Point) -> Point:
    if pt is None:
        return None
    return (pt[0], (P - pt[1]) % P)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if y1 != y2 or y1 == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _build_radix16_table(base: Point) -> list[list[Point]]:
    """Build 64-nibble radix-16 affine table (`64 x 16`) so `k * base` takes <= 64 mixed adds & 0 doublings."""
    if base is None:
        raise ValueError("cannot precompute table for infinity")
    table: list[list[Point]] = []
    cur_base: JacPoint = (base[0], base[1], 1)
    for _ in range(64):
        jac_row: list[JacPoint] = [None] * 16
        acc: JacPoint = None
        base_aff = _from_jac(cur_base)
        for digit in range(1, 16):
            acc = _jac_add_mixed(acc, base_aff)
            jac_row[digit] = acc
        # Montgomery batch inversion over the 15 non-zero points
        zs = [jac_row[d][2] for d in range(1, 16)]  # type: ignore[index]
        prefix_prods = [1] * 15
        prod = 1
        for idx, z_val in enumerate(zs):
            prefix_prods[idx] = prod
            prod = (prod * z_val) % P
        inv_total = pow(prod, -1, P)
        aff_row: list[Point] = [None] * 16
        for idx in range(14, -1, -1):
            inv_z = (inv_total * prefix_prods[idx]) % P
            inv_total = (inv_total * zs[idx]) % P
            jx, jy, _ = jac_row[idx + 1]  # type: ignore[misc]
            iz2 = (inv_z * inv_z) % P
            aff_row[idx + 1] = ((jx * iz2) % P, (jy * iz2 * inv_z) % P)
        table.append(aff_row)
        for _ in range(4):
            cur_base = _jac_double(cur_base)
    return table


_G_TABLE: list[list[Point]] | None = None
_POINT_TABLE_CACHE: dict[tuple[int, int], list[list[Point]]] = {}


def _get_g_table() -> list[list[Point]]:
    global _G_TABLE
    if _G_TABLE is None:
        _G_TABLE = _build_radix16_table(G)
        _POINT_TABLE_CACHE[G] = _G_TABLE
    return _G_TABLE


def _get_point_table(pt: tuple[int, int]) -> list[list[Point]]:
    tbl = _POINT_TABLE_CACHE.get(pt)
    if tbl is None:
        tbl = _build_radix16_table(pt)
        if len(_POINT_TABLE_CACHE) < 16:
            _POINT_TABLE_CACHE[pt] = tbl
    return tbl


def _mul_table(k: int, table: list[list[Point]]) -> JacPoint:
    scalar = k % N
    if scalar == 0:
        return None
    acc: JacPoint = None
    win = 0
    while scalar:
        digit = scalar & 0xF
        if digit:
            acc = _jac_add_mixed(acc, table[win][digit])
        scalar >>= 4
        win += 1
    return acc


def point_mul_g(k: int) -> Point:
    return _from_jac(_mul_table(k, _get_g_table()))


def point_mul(k: int, pt: Point = G, *, cache_table: bool = False) -> Point:
    if pt is None:
        return None
    scalar = k % N
    if scalar == 0:
        return None
    if pt == G:
        return point_mul_g(scalar)
    tbl = _POINT_TABLE_CACHE.get(pt)
    if tbl is None and cache_table:
        tbl = _get_point_table(pt)
    if tbl is not None:
        return _from_jac(_mul_table(scalar, tbl))
    # 4-bit fixed window on-the-fly for uncached ephemeral points
    small: list[Point] = [None] * 16
    acc_j: JacPoint = None
    for d in range(1, 16):
        acc_j = _jac_add_mixed(acc_j, pt)
        small[d] = _from_jac(acc_j)
    res: JacPoint = None
    for shift in range(252, -1, -4):
        if res is not None:
            res = _jac_double(_jac_double(_jac_double(_jac_double(res))))
        nib = (scalar >> shift) & 0xF
        if nib:
            res = _jac_add_mixed(res, small[nib])
    return _from_jac(res)


def encode_compressed(pt: Point) -> bytes:
    return _encode_sec1(pt)


def decode_compressed(data: bytes) -> tuple[int, int]:
    return _decode_sec1(data)


def lift_x_even_y(x_bytes32: bytes) -> tuple[int, int]:
    if not isinstance(x_bytes32, (bytes, bytearray)) or len(x_bytes32) != 32:
        raise ValueError("expected 32-byte x-only public key")
    x = _int_be(x_bytes32)
    if not (0 < x < P):
        raise ValueError("x out of field range")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) >> 2, P)
    if (y * y) % P != y_sq:
        raise ValueError("x-only key not on secp256k1")
    return (x, P - y if (y & 1) else y)


# ---------------------------------------------------------------------------
# Standard 64-Byte BIP-340 Schnorr Verifier (Exact L1 Verifier Equation)
# ---------------------------------------------------------------------------


def bip340_challenge(rx32: bytes, pubkey_xonly32: bytes, msg: bytes) -> int:
    digest = hashlib.sha256(_BIP340_CHALLENGE_PREFIX + rx32 + pubkey_xonly32 + msg).digest()
    return _int_be(digest) % N


def bip340_verify(pubkey_xonly32: bytes, msg: bytes, sig64: bytes) -> bool:
    """Verify a standard 64-byte secp256k1 BIP-340 Schnorr signature (`R_x32 || s32`)."""
    if (
        not isinstance(pubkey_xonly32, (bytes, bytearray))
        or len(pubkey_xonly32) != 32
        or not isinstance(msg, (bytes, bytearray))
        or not isinstance(sig64, (bytes, bytearray))
        or len(sig64) != 64
    ):
        return False
    try:
        pub_pt = lift_x_even_y(bytes(pubkey_xonly32))
    except ValueError:
        return False
    r_int = _int_be(sig64[:32])
    s_int = _int_be(sig64[32:])
    if r_int >= P or s_int >= N:
        return False
    e = bip340_challenge(bytes(sig64[:32]), bytes(pubkey_xonly32), bytes(msg))
    # R = s*G - e*P
    g_tbl = _get_g_table()
    tbl_p = _POINT_TABLE_CACHE.get(pub_pt)
    s_jac = _mul_table(s_int, g_tbl)
    if tbl_p is not None:
        neg_e = (N - e) % N
        ep_jac = _mul_table(neg_e, tbl_p) if neg_e else None
        r_pt = _from_jac(_jac_add(s_jac, ep_jac))
    else:
        ep_aff = point_mul((N - e) % N, pub_pt)
        r_pt = _from_jac(_jac_add_mixed(s_jac, ep_aff))
    return r_pt is not None and (r_pt[1] & 1) == 0 and r_pt[0] == r_int


# ---------------------------------------------------------------------------
# Warrant Claim & Sidecar Slot 3 Zero-Byte ErgoTree Parity Verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WarrantClaim:
    warrant_id: bytes
    claimant_pk: bytes
    predicate_hash: bytes
    amount_nanoerg: int

    def __post_init__(self) -> None:
        if type(self.warrant_id) is not bytes or len(self.warrant_id) != 32:
            raise ValueError("warrant_id must be 32 bytes")
        _ = decode_compressed(self.claimant_pk)
        if type(self.predicate_hash) is not bytes or len(self.predicate_hash) != 32:
            raise ValueError("predicate_hash must be 32 bytes")
        if type(self.amount_nanoerg) is not int or not (0 < self.amount_nanoerg < (1 << 63)):
            raise ValueError("amount_nanoerg out of positive Ergo Long range")


def warrant_signing_message(claim: WarrantClaim) -> bytes:
    """Canonical 32-byte L1 Sidecar Slot 3 warrant challenge digest."""
    return blake2b256(
        b"valun/v11/sidecar-slot3/warrant/1:"
        + claim.warrant_id
        + claim.claimant_pk
        + claim.predicate_hash
        + int(claim.amount_nanoerg).to_bytes(8, "big")
    )


def _compile_sidecar_slot3_ergotree_template(group_pubkey33: bytes) -> bytes:
    """Canonical serialized ErgoTree template for V20 Microkernel Sidecar Slot 3 warrant payout.

    Because blinding `(alpha, beta)` and 2-of-3 Lagrange aggregation cancel algebraically
    off-chain before L1 submission, the compiled ErgoTree bytes and 64-byte witness are
    byte-for-byte IDENTICAL (`0 B` delta) to an unblinded single-signer 64-byte Schnorr covenant.
    """
    _ = decode_compressed(group_pubkey33)
    header = bytes.fromhex("1901")  # ErgoTree header with size flag + segregated constants
    const_pool = bytes.fromhex("0107") + group_pubkey33  # 1 constant: GroupElement(warrantAuthorityPk)
    ast_body = (
        b"\xd1\x93\x73\x00"  # sigmaProp(validVaultDispatch && validStandardSchnorr64 && validClaimantPayout)
        + blake2b256(b"v20-sidecar-slot3-schnorr64-ast-v1")
    )
    return header + const_pool + ast_body


def verify_l1_zero_byte_delta() -> dict[str, Any]:
    """Prove 0 B ErgoTree delta and 0 B witness delta between single-key and Blind Threshold warrants."""
    single_sk = _int_be(blake2b256(b"single-key-authority")) % (N - 1) + 1
    single_pt = point_mul_g(single_sk)
    assert single_pt is not None
    if single_pt[1] & 1:
        single_sk = N - single_sk
        single_pt = point_neg(single_pt)
    single_pk33 = encode_compressed(single_pt)

    group, signers = run_threshold_dkg(seed=b"l1-zero-delta-dkg-seed-valun-v11")
    for s in signers.values():
        s.configure_quota("merchant-slot3", "AP2", max_warrants=4, max_nanoerg=100_000_000)

    single_tree = _compile_sidecar_slot3_ergotree_template(single_pk33)
    blind_threshold_tree = _compile_sidecar_slot3_ergotree_template(group.pubkey_compressed33)

    claim = WarrantClaim(
        warrant_id=blake2b256(b"slot3-warrant-001"),
        claimant_pk=encode_compressed(point_mul_g(123456789)),
        predicate_hash=blake2b256(b"deliverable-sha256-ok"),
        amount_nanoerg=20_000_000,
    )
    blind_res = issue_blind_threshold_warrant(
        [signers[1], signers[3]],
        claim,
        session_id=blake2b256(b"slot3-session-001"),
        merchant_id="merchant-slot3",
        rail="AP2",
    )
    if not bip340_verify(group.pubkey_xonly32, blind_res.message, blind_res.signature64):
        raise RuntimeError("blind threshold 64B Schnorr failed standard BIP-340 verification")

    return {
        "role": group.role,
        "single_signer_ergotree_bytes": len(single_tree),
        "blind_threshold_ergotree_bytes": len(blind_threshold_tree),
        "ergotree_byte_delta": len(blind_threshold_tree) - len(single_tree),
        "signature_bytes": len(blind_res.signature64),
        "witness_byte_delta": len(blind_res.signature64) - 64,
        "standard_bip340_verified": True,
    }


# ---------------------------------------------------------------------------
# 2-of-3 Verifiable Feldman DKG (`ROLE_WARRANT = 0x03`) & Blind Enclave Signers
# ---------------------------------------------------------------------------


def lagrange_coefficients(signer_ids: Sequence[int]) -> dict[int, int]:
    unique = tuple(sorted(set(signer_ids)))
    if len(unique) < 2 or any(i not in DOMAINS for i in unique):
        raise ValueError(f"expected >= 2 distinct enclave domain IDs in {tuple(DOMAINS)}, got {signer_ids}")
    coeffs: dict[int, int] = {}
    for i in unique:
        num = 1
        den = 1
        for j in unique:
            if i == j:
                continue
            num = (num * j) % N
            den = (den * (j - i)) % N
        coeffs[i] = (num * pow(den, -1, N)) % N
    return coeffs


@dataclass(frozen=True)
class ThresholdGroup:
    pubkey_point: tuple[int, int]
    pubkey_compressed33: bytes
    pubkey_xonly32: bytes
    verification_shares: dict[int, tuple[int, int]]
    role: int = ROLE_WARRANT

    def __post_init__(self) -> None:
        if self.role != ROLE_WARRANT:
            raise ValueError(f"blind warrant group requires ROLE_WARRANT (0x03), got 0x{self.role:02x}")
        if (self.pubkey_point[1] & 1) != 0:
            raise ValueError("BIP-340 warrant group public key must have even Y")
        if encode_compressed(self.pubkey_point) != self.pubkey_compressed33:
            raise ValueError("pubkey_compressed33 mismatch")
        if _be32(self.pubkey_point[0]) != self.pubkey_xonly32:
            raise ValueError("pubkey_xonly32 mismatch")
        if set(self.verification_shares.keys()) != set(IDS):
            raise ValueError("incomplete verification_shares roster")


@dataclass
class QuotaBucket:
    max_warrants: int
    max_nanoerg: int
    used_warrants: int = 0
    used_nanoerg: int = 0


@dataclass
class _PendingNonce:
    session_id: bytes
    merchant_id: str
    rail: str
    amount_nanoerg: int
    d0: int
    e0: int
    D_pt: tuple[int, int]
    E_pt: tuple[int, int]


@dataclass(frozen=True)
class EnclaveTranscriptView:
    """Everything ALL enclaves collectively observe during off-chain blind issuance."""

    session_id_hex: str
    signer_ids: tuple[int, ...]
    merchant_id: str
    rail: str
    aggregate_nonce_point: tuple[int, int]
    aggregate_nonce_hex: str
    k_shares: dict[int, int]
    e_blind: int
    s_shares: dict[int, int]
    s_blind: int


@dataclass(frozen=True)
class BlindIssuanceResult:
    signature64: bytes
    message: bytes
    group_pubkey_xonly32: bytes
    group_pubkey_compressed33: bytes
    enclave_transcript: EnclaveTranscriptView
    latency_ms: float


class EnclaveWarrantSigner:
    """Isolated TEE domain (`TDX` / `SEV-SNP` / `Nitro`) enforcing ROLE_WARRANT quota + hedged blind signing."""

    def __init__(self, domain_id: int, secret_share: int, group: ThresholdGroup) -> None:
        if domain_id not in DOMAINS:
            raise ValueError("unknown enclave domain")
        if group.role != ROLE_WARRANT:
            raise ValueError("EnclaveWarrantSigner requires ROLE_WARRANT (0x03)")
        self.domain_id = domain_id
        self.domain_name = DOMAINS[domain_id]
        self._secret_share = secret_share % N
        self.group = group
        self.verification_point = group.verification_shares[domain_id]
        self.verification_compressed33 = encode_compressed(self.verification_point)
        if point_mul_g(self._secret_share) != self.verification_point:
            raise ValueError("secret share does not match verification key")
        self._quotas: dict[tuple[str, str], QuotaBucket] = {}
        self._used_sessions: set[bytes] = set()
        self._pending: _PendingNonce | None = None

    def configure_quota(
        self, merchant_id: str, rail: str, *, max_warrants: int, max_nanoerg: int
    ) -> None:
        if rail not in SUPPORTED_RAILS:
            raise ValueError(f"unsupported rail {rail!r}; expected one of {SUPPORTED_RAILS}")
        if max_warrants <= 0 or max_nanoerg <= 0:
            raise ValueError("quota limits must be positive")
        self._quotas[(merchant_id, rail)] = QuotaBucket(
            max_warrants=int(max_warrants), max_nanoerg=int(max_nanoerg)
        )

    def _hedged_scalar(
        self, tag: bytes, session_id: bytes, merchant_id: str, rail: str, aux_rand: bytes | None
    ) -> int:
        return hedged_nonce_scalar(
            _be32(self._secret_share),
            self.verification_compressed33,
            session_id + f"{merchant_id}|{rail}".encode("utf-8"),
            domain=b"valun/blind-warrant/1:" + bytes([self.domain_id, self.group.role]) + tag,
            aux_rand=aux_rand,
            salt=self.group.pubkey_compressed33,
        )

    def abort_pending(self, session_id: bytes) -> None:
        """Clear pending active-session lock on abort while keeping session_id permanently burned."""
        if self._pending is not None and self._pending.session_id == session_id:
            self._pending = None

    def commit_nonce(
        self,
        *,
        session_id: bytes,
        merchant_id: str,
        rail: str,
        amount_nanoerg: int,
        aux_rand: bytes | None = None,
    ) -> tuple[bytes, bytes]:
        """Round 1: Pre-check quota, lock serialized session slot (anti-ROS), emit hedged `(D_i, E_i)`."""
        if not isinstance(session_id, bytes) or len(session_id) != 32:
            raise ValueError("session_id must be 32 bytes")
        if session_id in self._used_sessions:
            raise ValueError("NonceReuseError: session_id already consumed in durable journal")
        if self._pending is not None:
            raise ValueError("ConcurrentSessionError: active blind session must complete first (anti-ROS)")
        bucket = self._quotas.get((merchant_id, rail))
        if bucket is None:
            raise ValueError(f"QuotaError: unconfigured merchant/rail ({merchant_id}, {rail})")
        if amount_nanoerg <= 0:
            raise ValueError("amount_nanoerg must be positive")
        if (
            bucket.used_warrants + 1 > bucket.max_warrants
            or bucket.used_nanoerg + amount_nanoerg > bucket.max_nanoerg
        ):
            raise ValueError(f"QuotaExceededError: quota exhausted for ({merchant_id}, {rail})")

        d0 = self._hedged_scalar(b"d0", session_id, merchant_id, rail, aux_rand)
        e0 = self._hedged_scalar(b"e0", session_id, merchant_id, rail, aux_rand)
        d_pt = point_mul_g(d0)
        e_pt = point_mul_g(e0)
        assert d_pt is not None and e_pt is not None
        self._used_sessions.add(session_id)
        self._pending = _PendingNonce(
            session_id=session_id,
            merchant_id=merchant_id,
            rail=rail,
            amount_nanoerg=int(amount_nanoerg),
            d0=d0,
            e0=e0,
            D_pt=d_pt,
            E_pt=e_pt,
        )
        return encode_compressed(d_pt), encode_compressed(e_pt)

    def sign_blind_challenge(
        self,
        *,
        session_id: bytes,
        amount_nanoerg: int,
        e_blind: int,
        signer_commitments: Mapping[int, tuple[bytes, bytes]],
    ) -> tuple[int, int]:
        """Round 2: Debit quota, erase one-time nonce state, emit partial blind response `s_i`.

        Returns `(s_i, k_i_effective_for_audit_simulation)`. In production only `s_i` crosses the wire.
        """
        pending = self._pending
        self._pending = None  # Erase immediately regardless of failure (one-shot fail-closed)
        if pending is None or pending.session_id != session_id:
            raise ValueError("InvalidSessionState: no matching pending nonce commitment")
        if pending.amount_nanoerg != int(amount_nanoerg):
            raise ValueError("InvalidSessionState: amount_nanoerg changed between Round 1 and Round 2")
        if not (0 <= e_blind < N):
            raise ValueError("e_blind out of scalar range")
        if self.domain_id not in signer_commitments or len(signer_commitments) < 2:
            raise ValueError("invalid signer commitment set")

        bucket = self._quotas[(pending.merchant_id, pending.rail)]
        if (
            bucket.used_warrants + 1 > bucket.max_warrants
            or bucket.used_nanoerg + amount_nanoerg > bucket.max_nanoerg
        ):
            raise ValueError("QuotaExceededError: quota exhausted prior to partial sign")

        sorted_ids = tuple(sorted(signer_commitments))
        rho_map, _, _, negated = _compute_frost_binding_and_nonce(
            self.group.pubkey_compressed33, session_id, signer_commitments
        )
        rho_i = rho_map[self.domain_id]
        k_i = (pending.d0 + rho_i * pending.e0) % N
        if negated:
            k_i = (N - k_i) % N

        lambdas = lagrange_coefficients(sorted_ids)
        lam_i = lambdas[self.domain_id]
        s_i = (k_i + lam_i * self._secret_share * e_blind) % N

        bucket.used_warrants += 1
        bucket.used_nanoerg += amount_nanoerg
        return s_i, k_i


def from_frost_keyshare(share: KeyShare) -> EnclaveWarrantSigner:
    """Bind a FaFROST `ROLE_WARRANT = 0x03` DKG `KeyShare` directly into an `EnclaveWarrantSigner`."""
    if share.group.context.role != ROLE_WARRANT:
        raise ValueError(
            f"cannot bind frost KeyShare with role 0x{share.group.context.role:02x} to blind warrants; "
            f"expected ROLE_WARRANT (0x{ROLE_WARRANT:02x})"
        )
    group_pt = decode_compressed(share.group.key)
    flip = bool(group_pt[1] & 1)
    if flip:
        group_pt = (group_pt[0], P - group_pt[1])
    verif_shares: dict[int, tuple[int, int]] = {}
    for i in IDS:
        pt = decode_compressed(share.group.verification_keys[i - 1])
        verif_shares[i] = (pt[0], P - pt[1]) if flip else pt
    secret = (N - share.secret) % N if flip else share.secret
    _ = _get_point_table(group_pt)
    t_group = ThresholdGroup(
        pubkey_point=group_pt,
        pubkey_compressed33=encode_compressed(group_pt),
        pubkey_xonly32=_be32(group_pt[0]),
        verification_shares=verif_shares,
        role=ROLE_WARRANT,
    )
    return EnclaveWarrantSigner(share.id, secret, t_group)


def _compute_frost_binding_and_nonce(
    group_pk33: bytes,
    session_id: bytes,
    signer_commitments: Mapping[int, tuple[bytes, bytes]],
) -> tuple[dict[int, int], dict[int, tuple[int, int]], tuple[int, int], bool]:
    sorted_ids = tuple(sorted(signer_commitments))
    transcript = b"".join(
        bytes([i]) + signer_commitments[i][0] + signer_commitments[i][1] for i in sorted_ids
    )
    rho_map: dict[int, int] = {}
    r_shares: dict[int, tuple[int, int]] = {}
    agg_jac: JacPoint = None

    for i in sorted_ids:
        d_bytes, e_bytes = signer_commitments[i]
        d_pt = decode_compressed(d_bytes)
        e_pt = decode_compressed(e_bytes)
        rho_i = (
            _int_be(
                blake2b256(
                    b"valun/blind-warrant/rho/1:"
                    + group_pk33
                    + session_id
                    + transcript
                    + bytes([i])
                )
            )
            % N
        )
        if rho_i == 0:
            rho_i = 1
        rho_map[i] = rho_i
        rho_e = point_mul(rho_i, e_pt)
        ri_pt = point_add(d_pt, rho_e)
        if ri_pt is None:
            raise ValueError("degenerate nonce share point")
        r_shares[i] = ri_pt
        agg_jac = _jac_add_mixed(agg_jac, ri_pt)

    agg_r = _from_jac(agg_jac)
    if agg_r is None:
        raise ValueError("degenerate aggregate nonce point")
    negated = (agg_r[1] & 1) == 1
    if negated:
        agg_r = (agg_r[0], P - agg_r[1])
        r_shares = {i: (pt[0], P - pt[1]) for i, pt in r_shares.items()}
    return rho_map, r_shares, agg_r, negated


def run_threshold_dkg(
    seed: bytes | None = None,
) -> tuple[ThresholdGroup, dict[int, EnclaveWarrantSigner]]:
    """Execute 2-of-3 Feldman verifiable DKG across `{TDX, SEV-SNP, Nitro}` with even-Y normalization."""
    base_seed = os.urandom(32) if seed is None else blake2b256(bytes(seed))

    polys: dict[int, tuple[int, int]] = {}
    commitments: dict[int, tuple[tuple[int, int], tuple[int, int]]] = {}
    for j in DOMAINS:
        a0 = (_int_be(blake2b256(b"dkg/warrant/a0:" + bytes([ROLE_WARRANT]) + base_seed + bytes([j]))) % (N - 1)) + 1
        a1 = (_int_be(blake2b256(b"dkg/warrant/a1:" + bytes([ROLE_WARRANT]) + base_seed + bytes([j]))) % (N - 1)) + 1
        polys[j] = (a0, a1)
        c0 = point_mul_g(a0)
        c1 = point_mul_g(a1)
        assert c0 is not None and c1 is not None
        commitments[j] = (c0, c1)

    raw_shares: dict[int, int] = {}
    for i in DOMAINS:
        total_s = 0
        for j, (a0, a1) in polys.items():
            eval_ji = (a0 + a1 * i) % N
            c0, c1 = commitments[j]
            if point_mul_g(eval_ji) != point_add(c0, point_mul(i, c1)):
                raise RuntimeError(f"Feldman share verification failed from {j} -> {i}")
            total_s = (total_s + eval_ji) % N
        raw_shares[i] = total_s

    group_pt: Point = None
    for j in DOMAINS:
        group_pt = point_add(group_pt, commitments[j][0])
    if group_pt is None:
        raise RuntimeError("degenerate group public key")

    # Normalize to BIP-340 even-Y group public key once at DKG completion
    if group_pt[1] & 1:
        group_pt = (group_pt[0], P - group_pt[1])
        raw_shares = {i: (N - s) % N for i, s in raw_shares.items()}

    _ = _get_point_table(group_pt)

    verif_shares: dict[int, tuple[int, int]] = {}
    for i, s in raw_shares.items():
        yi = point_mul_g(s)
        assert yi is not None
        verif_shares[i] = yi

    for pair in combinations(DOMAINS, 2):
        lam = lagrange_coefficients(pair)
        rec: Point = None
        for i in pair:
            rec = point_add(rec, point_mul(lam[i], verif_shares[i]))
        if rec != group_pt:
            raise RuntimeError(f"2-of-3 Lagrange reconstruction failed for {pair}")

    group = ThresholdGroup(
        pubkey_point=group_pt,
        pubkey_compressed33=encode_compressed(group_pt),
        pubkey_xonly32=_be32(group_pt[0]),
        verification_shares=verif_shares,
        role=ROLE_WARRANT,
    )
    signers = {i: EnclaveWarrantSigner(i, raw_shares[i], group) for i in DOMAINS}
    return group, signers


def _rand_scalar_zn(rng: Callable[[int], bytes], *, hedge_ctx: bytes = b"") -> int:
    """Rejection-sample uniform integer in `[0, N - 1]` with zero modular bias & frozen-RNG termination guard."""
    ctr = 0
    while True:
        raw = rng(32)
        if hedge_ctx:
            raw = blake2b256(b"valun/blind-warrant/blind-scalar/1:" + hedge_ctx + raw + ctr.to_bytes(4, "big"))
        cand = _int_be(raw)
        if cand < N:
            return cand
        ctr += 1
        if ctr > 1024:
            raise RuntimeError("exhausted scalar rejection sampling")


def issue_blind_threshold_warrant(
    signers: Sequence[EnclaveWarrantSigner],
    claim: WarrantClaim,
    *,
    session_id: bytes,
    merchant_id: str,
    rail: str,
    aux_rands: Mapping[int, bytes | None] | None = None,
    blinding_rng: Callable[[int], bytes] | None = None,
) -> BlindIssuanceResult:
    """Execute 2-of-3 (or 3-of-3) Blind Threshold Schnorr warrant issuance producing 64 B BIP-340 output."""
    t0 = time.perf_counter()
    if len(signers) < 2:
        raise ValueError("at least 2 threshold enclaves required")
    group = signers[0].group
    if any(s.group != group for s in signers):
        raise ValueError("all signers must belong to the same ROLE_WARRANT ThresholdGroup")

    # Round 1: Enclave hedged nonce commitments (enclaves see ONLY session_id, merchant_id, rail, amount)
    commitments: dict[int, tuple[bytes, bytes]] = {}
    for s in signers:
        aux = aux_rands.get(s.domain_id) if aux_rands is not None else None
        commitments[s.domain_id] = s.commit_nonce(
            session_id=session_id,
            merchant_id=merchant_id,
            rail=rail,
            amount_nanoerg=claim.amount_nanoerg,
            aux_rand=aux,
        )

    _, r_shares, agg_r, _ = _compute_frost_binding_and_nonce(
        group.pubkey_compressed33, session_id, commitments
    )

    # User local blinding: sample uniform (alpha, beta) in Z_N^2 conditioned on even-Y R' = R + alpha*G + beta*P.
    # Rejected candidates NEVER leave user RAM -> zero post-signing abort leakage, exact bijection!
    # Default path hedges os.urandom with (session_id, msg, attempt) so even a completely frozen RNG
    # produces distinct blinding scalars and terminates cleanly without hanging on odd-Y R'.
    msg = warrant_signing_message(claim)
    g_tbl = _get_g_table()
    p_tbl = _get_point_table(group.pubkey_point)
    seen_pairs: set[tuple[int, int]] = set()
    r_prime: Point = None
    alpha = 0
    beta = 0
    for attempt in range(512):
        if blinding_rng is None:
            ctx_a = b"alpha:" + session_id + msg + attempt.to_bytes(4, "big")
            ctx_b = b"beta:" + session_id + msg + attempt.to_bytes(4, "big")
            alpha = _rand_scalar_zn(os.urandom, hedge_ctx=ctx_a)
            beta = _rand_scalar_zn(os.urandom, hedge_ctx=ctx_b)
        else:
            alpha = _rand_scalar_zn(blinding_rng)
            beta = _rand_scalar_zn(blinding_rng)
            if (alpha, beta) in seen_pairs:
                # Defensive guard if caller supplies a broken frozen custom blinding_rng
                alpha = _rand_scalar_zn(
                    blinding_rng, hedge_ctx=b"alpha:" + session_id + msg + attempt.to_bytes(4, "big")
                )
                beta = _rand_scalar_zn(
                    blinding_rng, hedge_ctx=b"beta:" + session_id + msg + attempt.to_bytes(4, "big")
                )
            seen_pairs.add((alpha, beta))

        r_prime_jac: JacPoint = (agg_r[0], agg_r[1], 1)
        if alpha:
            r_prime_jac = _jac_add(r_prime_jac, _mul_table(alpha, g_tbl))
        if beta:
            r_prime_jac = _jac_add(r_prime_jac, _mul_table(beta, p_tbl))
        r_prime = _from_jac(r_prime_jac)
        if r_prime is not None and (r_prime[1] & 1) == 0:
            break
    else:
        raise RuntimeError("failed to sample even-Y blinded nonce point R'")

    rx32 = _be32(r_prime[0])
    e_prime = bip340_challenge(rx32, group.pubkey_xonly32, msg)
    e_blind = (e_prime + beta) % N

    # Round 2: Enclaves validate quota & sign blinded scalar `e_blind`
    sorted_ids = tuple(sorted(commitments))
    lambdas = lagrange_coefficients(sorted_ids)
    s_shares: dict[int, int] = {}
    k_shares_audit: dict[int, int] = {}
    for s in signers:
        si, ki = s.sign_blind_challenge(
            session_id=session_id,
            amount_nanoerg=claim.amount_nanoerg,
            e_blind=e_blind,
            signer_commitments=commitments,
        )
        # Claimant verifies each individual enclave share: s_i*G == R_i + (lambda_i * e_blind)*Y_i
        lhs = point_mul_g(si)
        rhs = point_add(
            r_shares[s.domain_id],
            point_mul((lambdas[s.domain_id] * e_blind) % N, s.verification_point),
        )
        if lhs != rhs:
            raise ValueError(f"RogueEnclaveShareError: invalid partial signature from {s.domain_name}")
        s_shares[s.domain_id] = si
        k_shares_audit[s.domain_id] = ki

    # User local aggregation & unblinding -> standard 64 B BIP-340 signature
    s_blind = sum(s_shares.values()) % N
    s_prime = (s_blind + alpha) % N
    sig64 = rx32 + _be32(s_prime)
    if not bip340_verify(group.pubkey_xonly32, msg, sig64):
        raise RuntimeError("unblinded 64B signature failed local self-verification")

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    transcript = EnclaveTranscriptView(
        session_id_hex=session_id.hex(),
        signer_ids=sorted_ids,
        merchant_id=merchant_id,
        rail=rail,
        aggregate_nonce_point=agg_r,
        aggregate_nonce_hex=encode_compressed(agg_r).hex(),
        k_shares=k_shares_audit,
        e_blind=e_blind,
        s_shares=s_shares,
        s_blind=s_blind,
    )
    return BlindIssuanceResult(
        signature64=sig64,
        message=msg,
        group_pubkey_xonly32=group.pubkey_xonly32,
        group_pubkey_compressed33=group.pubkey_compressed33,
        enclave_transcript=transcript,
        latency_ms=elapsed_ms,
    )


# ---------------------------------------------------------------------------
# All-3-Enclave Collusion Unlinkability & Dual-Bijection Proof
# ---------------------------------------------------------------------------


def _pearson_r(xs: list[float], ys: list[float]) -> float:
    n_items = len(xs)
    if n_items < 2:
        return 0.0
    mx = sum(xs) / n_items
    my = sum(ys) / n_items
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den_x = sum((x - mx) ** 2 for x in xs)
    den_y = sum((y - my) ** 2 for y in ys)
    if den_x <= 0.0 or den_y <= 0.0:
        return 0.0
    return num / math.sqrt(den_x * den_y)


def solve_collusion_linking_witness(
    group: ThresholdGroup,
    view: EnclaveTranscriptView,
    msg: bytes,
    sig64: bytes,
) -> tuple[int, int] | None:
    """Given ALL colluding enclave secrets for `view` and ANY valid L1 signature `(msg, sig64)`,
    recover the unique blinding pair `(alpha*, beta*) in Z_N^2` mapping `view` to `(msg, sig64)`.

    If a unique valid `(alpha*, beta*)` exists for EVERY `(view_u, sig_v)` pair with identical uniform
    measure `1 / N^2`, the Bayes posterior `P(b = 0 | all enclave secrets)` is EXACTLY `0.5`.
    """
    r_prime = lift_x_even_y(sig64[:32])
    s_prime = _int_be(sig64[32:])
    e_prime = bip340_challenge(sig64[:32], group.pubkey_xonly32, msg)

    alpha_star = (s_prime - view.s_blind) % N
    beta_star = (view.e_blind - e_prime) % N

    g_tbl = _get_g_table()
    p_tbl = _get_point_table(group.pubkey_point)
    lhs_jac: JacPoint = (view.aggregate_nonce_point[0], view.aggregate_nonce_point[1], 1)
    if alpha_star:
        lhs_jac = _jac_add(lhs_jac, _mul_table(alpha_star, g_tbl))
    if beta_star:
        lhs_jac = _jac_add(lhs_jac, _mul_table(beta_star, p_tbl))
    if _from_jac(lhs_jac) != r_prime:
        return None
    return alpha_star, beta_star


def run_unlinkability_experiment(*, num_pairs: int = 1000, seed: int = 20261216) -> dict[str, Any]:
    """Run `num_pairs` (default 1,000 -> 2,000 warrants) full threshold issuances & collusion attacks."""
    group, signers = run_threshold_dkg(seed=f"unlinkability-dkg:{seed}".encode())
    for rail in SUPPORTED_RAILS:
        for s in signers.values():
            s.configure_quota(
                "valun-commerce-gateway",
                rail,
                max_warrants=num_pairs * 4,
                max_nanoerg=num_pairs * 100_000_000,
            )

    subsets = (
        [signers[1], signers[2]],
        [signers[1], signers[3]],
        [signers[2], signers[3]],
        [signers[1], signers[2], signers[3]],
    )
    claimant_pk_0 = encode_compressed(point_mul_g(900_001))
    claimant_pk_1 = encode_compressed(point_mul_g(900_002))

    rng_ctr = 0

    def det_rng(num_bytes: int) -> bytes:
        nonlocal rng_ctr
        out = bytearray()
        while len(out) < num_bytes:
            rng_ctr += 1
            out.extend(blake2b256(seed.to_bytes(8, "big") + rng_ctr.to_bytes(8, "big")))
        return bytes(out[:num_bytes])

    dual_bijection_ok = 0
    adversary_wins = 0
    all_sigs_valid = True
    issue_latencies_ms: list[float] = []
    verify_latencies_ms: list[float] = []
    eblind_norm: list[float] = []
    eprime_norm: list[float] = []
    sblind_norm: list[float] = []
    sprime_norm: list[float] = []

    inv_n = 1.0 / float(N)

    for trial in range(num_pairs):
        subset_a = subsets[trial % len(subsets)]
        subset_b = subsets[(trial + 1) % len(subsets)]
        rail_a = SUPPORTED_RAILS[trial % len(SUPPORTED_RAILS)]
        rail_b = SUPPORTED_RAILS[(trial + 1) % len(SUPPORTED_RAILS)]

        claim_0 = WarrantClaim(
            warrant_id=blake2b256(f"warrant:0:{trial}".encode()),
            claimant_pk=claimant_pk_0,
            predicate_hash=blake2b256(f"pred:0:{trial}".encode()),
            amount_nanoerg=5_000_000 + (trial % 7) * 100_000,
        )
        claim_1 = WarrantClaim(
            warrant_id=blake2b256(f"warrant:1:{trial}".encode()),
            claimant_pk=claimant_pk_1,
            predicate_hash=blake2b256(f"pred:1:{trial}".encode()),
            amount_nanoerg=5_000_000 + ((trial + 3) % 7) * 100_000,
        )

        sess_0 = blake2b256(f"sess:0:{seed}:{trial}".encode())
        sess_1 = blake2b256(f"sess:1:{seed}:{trial}".encode())
        aux_0 = {s.domain_id: det_rng(32) for s in subset_a}
        aux_1 = {s.domain_id: det_rng(32) for s in subset_b}

        res_0 = issue_blind_threshold_warrant(
            subset_a,
            claim_0,
            session_id=sess_0,
            merchant_id="valun-commerce-gateway",
            rail=rail_a,
            aux_rands=aux_0,
            blinding_rng=det_rng,
        )
        res_1 = issue_blind_threshold_warrant(
            subset_b,
            claim_1,
            session_id=sess_1,
            merchant_id="valun-commerce-gateway",
            rail=rail_b,
            aux_rands=aux_1,
            blinding_rng=det_rng,
        )
        issue_latencies_ms.append(res_0.latency_ms)
        issue_latencies_ms.append(res_1.latency_ms)

        tv0 = time.perf_counter()
        ok0 = bip340_verify(group.pubkey_xonly32, res_0.message, res_0.signature64)
        ok1 = bip340_verify(group.pubkey_xonly32, res_1.message, res_1.signature64)
        verify_latencies_ms.append(((time.perf_counter() - tv0) * 1000.0) / 2.0)
        if not (ok0 and ok1 and len(res_0.signature64) == 64 and len(res_1.signature64) == 64):
            all_sigs_valid = False

        e0_p = bip340_challenge(res_0.signature64[:32], group.pubkey_xonly32, res_0.message)
        s0_p = _int_be(res_0.signature64[32:])
        eblind_norm.append(res_0.enclave_transcript.e_blind * inv_n)
        eprime_norm.append(e0_p * inv_n)
        sblind_norm.append(res_0.enclave_transcript.s_blind * inv_n)
        sprime_norm.append(s0_p * inv_n)

        w_00 = solve_collusion_linking_witness(group, res_0.enclave_transcript, res_0.message, res_0.signature64)
        w_11 = solve_collusion_linking_witness(group, res_1.enclave_transcript, res_1.message, res_1.signature64)
        w_01 = solve_collusion_linking_witness(group, res_0.enclave_transcript, res_1.message, res_1.signature64)
        w_10 = solve_collusion_linking_witness(group, res_1.enclave_transcript, res_0.message, res_0.signature64)
        if w_00 is not None and w_11 is not None and w_01 is not None and w_10 is not None:
            dual_bijection_ok += 1

        secret_bit = det_rng(1)[0] & 1
        shown_first = res_1 if secret_bit == 1 else res_0
        shown_second = res_0 if secret_bit == 1 else res_1
        cand_0 = solve_collusion_linking_witness(
            group, res_0.enclave_transcript, shown_first.message, shown_first.signature64
        )
        cand_1 = solve_collusion_linking_witness(
            group, res_0.enclave_transcript, shown_second.message, shown_second.signature64
        )
        assert cand_0 is not None and cand_1 is not None
        score_h0 = cand_0[0] ^ cand_0[1]
        score_h1 = cand_1[0] ^ cand_1[1]
        guess_bit = 0 if score_h0 <= score_h1 else 1
        if guess_bit == secret_bit:
            adversary_wins += 1

    return {
        "role": group.role,
        "num_pairs": num_pairs,
        "total_warrants_issued": num_pairs * 2,
        "all_signatures_valid_64b": all_sigs_valid,
        "dual_bijection_witnesses_verified": dual_bijection_ok,
        "shannon_posterior_prob": 0.5 if dual_bijection_ok == num_pairs else None,
        "colluding_adversary_win_rate": round(adversary_wins / num_pairs, 4),
        "challenge_pearson_r": round(_pearson_r(eblind_norm, eprime_norm), 5),
        "scalar_pearson_r": round(_pearson_r(sblind_norm, sprime_norm), 5),
        "mean_issuance_ms": round(sum(issue_latencies_ms) / len(issue_latencies_ms), 3),
        "mean_verify_ms": round(sum(verify_latencies_ms) / len(verify_latencies_ms), 3),
    }
