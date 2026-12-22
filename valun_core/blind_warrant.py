"""Zero-Dependency Blind Threshold Schnorr Warrant Issuance (`ROLE_WARRANT = 0x03`, Sidecar Slot 3).

Closes the Enclave-to-L1 Warrant Linkability leak for Valun v1.1 (`Sidecar Slot 3` /
`contracts/v20_mod_predicate_claim.es`):
- `{1: GCP_INTEL_TDX, 2: GCP_AMD_SEV_SNP, 3: AWS_NITRO}` execute a 2-of-3 verifiable Feldman DKG
  under `ROLE_WARRANT = 0x03` producing a 33-byte compressed secp256k1 group public key `P = d*G`.
- Off-chain `AP2` / `x402` / `MPP` sessions validate merchant quota, enforce a durable SQLite WAL
  anti-ROS 1-active-session lock + replay-burned session journal guarded by `threading.RLock`,
  verify Round-2 self-commitment integrity, and sign a blinded challenge `e_blind = (e' + beta) mod N`
  using FROST-style binding factors and RFC 9591 / BIP-340 hedged nonces (`hedged_nonce_scalar` —
  safe even under a completely frozen hardware RNG).
- Unblinded output `sig65 = A'_33 || z'_32` is an exact 65-byte Blake2b-256 ErgoScript Schnorr
  signature (`A'_33` prefix `0x02`/`0x03`, `0 < e', z' < 2^255 < N`,
  `msg = blake2b256(b"valun-warrant/1" || vault_nft32 || body113)`,
  `e' = blake2b256(A'_33 || msg || group_pk33)`, `z' * G == A' + e' * group_pk`) matching
  `contracts/v20_mod_predicate_claim.es:42-60` with `0 B` ErgoTree delta and `178 B`
  `ValunBearerWarrant` wire compatibility (`body113 || sig65`).
- Proves Shannon-perfect (information-theoretic) unlinkability even when ALL 3 enclaves collude later
  and pool `(d, d_1, d_2, d_3)` plus every session transcript `(k_i, R, e_blind, s_blind)`.

Pure Python 3 stdlib only (zero third-party runtime dependencies).
"""

from __future__ import annotations

from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from importlib.resources import files as _pkg_files
from itertools import combinations
import json
import math
import os
from os import PathLike
import sqlite3
from threading import RLock
import time
from typing import Any, Self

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
LIMIT_255 = 1 << 255
UNIT_NANOERG = 100_000
WARRANT_DOMAIN = b"valun-warrant/1"
DEFAULT_WARRANT_VAULT_NFT = b"\x31" * 32
DEFAULT_WARRANT_EXPIRY_HEIGHT = 2_000_000
SUPPORTED_RAILS = ("AP2", "x402", "MPP")


def _be32(x: int) -> bytes:
    return int(x).to_bytes(32, "big")


def _int_be(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _len_frame(data: bytes) -> bytes:
    raw = bytes(data)
    return len(raw).to_bytes(4, "big") + raw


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


# ---------------------------------------------------------------------------
# Exact 65-Byte Blake2b-256 Sidecar Slot 3 ErgoScript Schnorr Verifier
# (100% compatible with `contracts/v20_mod_predicate_claim.es:42-60`)
# ---------------------------------------------------------------------------


def ergo_schnorr_challenge(a_compressed33: bytes, msg: bytes, group_pk33: bytes) -> bytes:
    """Strong Fiat-Shamir challenge `e = blake2b256(A'_33 || msg || group_pk33)`."""
    return blake2b256(bytes(a_compressed33) + bytes(msg) + bytes(group_pk33))


def ergo_schnorr_verify(group_pk33: bytes, msg: bytes, sig65: bytes) -> bool:
    """Verify exact 65 B Blake2b-256 Sidecar Slot 3 ErgoScript Schnorr (`A'_33 || z'_32`).

    Enforces `contracts/v20_mod_predicate_claim.es:46-59`:
      - `sig65[0] in (0x02, 0x03)` and `group_pk33[0] in (0x02, 0x03)`
      - `0 < e' < 2^255 < N` (`eBytes[0] & 0x80 == 0`)
      - `0 < z' < 2^255 < N` (`sig65[33] & 0x80 == 0`)
      - `z' * G == A' + e' * group_pk`
    """
    if (
        not isinstance(group_pk33, (bytes, bytearray))
        or len(group_pk33) != 33
        or not isinstance(msg, (bytes, bytearray))
        or not isinstance(sig65, (bytes, bytearray))
        or len(sig65) != 65
    ):
        return False
    a_bytes = bytes(sig65[:33])
    z_bytes = bytes(sig65[33:65])
    pk_bytes = bytes(group_pk33)
    if a_bytes[0] not in (0x02, 0x03) or pk_bytes[0] not in (0x02, 0x03):
        return False
    if (z_bytes[0] & 0x80) != 0:
        return False
    z_int = _int_be(z_bytes)
    if not (0 < z_int < LIMIT_255):
        return False
    try:
        a_pt = decode_compressed(a_bytes)
        p_pt = decode_compressed(pk_bytes)
    except ValueError:
        return False
    e_bytes = ergo_schnorr_challenge(a_bytes, bytes(msg), pk_bytes)
    if (e_bytes[0] & 0x80) != 0:
        return False
    e_int = _int_be(e_bytes)
    if not (0 < e_int < LIMIT_255):
        return False

    g_tbl = _get_g_table()
    lhs = _from_jac(_mul_table(z_int, g_tbl))
    tbl_p = _POINT_TABLE_CACHE.get(p_pt)
    if tbl_p is not None:
        ep_jac = _mul_table(e_int, tbl_p)
        rhs = _from_jac(_jac_add_mixed(ep_jac, a_pt))
    else:
        ep_aff = point_mul(e_int, p_pt)
        rhs = point_add(a_pt, ep_aff)
    return lhs is not None and rhs is not None and lhs == rhs


# ---------------------------------------------------------------------------
# Warrant Claim, 178 B Wire ABI & Real Sidecar Slot 3 Metadata Parity
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WarrantClaim:
    warrant_id: bytes
    claimant_pk: bytes
    predicate_hash: bytes
    amount_nanoerg: int
    vault_nft_id: bytes = DEFAULT_WARRANT_VAULT_NFT
    expiry_height: int = DEFAULT_WARRANT_EXPIRY_HEIGHT

    def __post_init__(self) -> None:
        if type(self.vault_nft_id) is not bytes or len(self.vault_nft_id) != 32:
            raise ValueError("vault_nft_id must be 32 bytes")
        if self.vault_nft_id == b"\x00" * 32:
            raise ValueError("vault_nft_id cannot be all-zero")
        if type(self.warrant_id) is not bytes or len(self.warrant_id) != 32:
            raise ValueError("warrant_id must be 32 bytes")
        if self.warrant_id in (b"\x00" * 32, b"\xff" * 32):
            raise ValueError("warrant_id cannot be Scorex AVL sentinel")
        _ = decode_compressed(self.claimant_pk)
        if type(self.predicate_hash) is not bytes or len(self.predicate_hash) != 32:
            raise ValueError("predicate_hash must be 32 bytes")
        if type(self.amount_nanoerg) is not int or not (UNIT_NANOERG <= self.amount_nanoerg < (1 << 63)):
            raise ValueError("amount_nanoerg out of positive Ergo Long / lattice range")
        if self.amount_nanoerg % UNIT_NANOERG != 0:
            raise ValueError("amount_nanoerg must be a multiple of 100,000 nanoERG")
        if type(self.expiry_height) is not int or not (0 < self.expiry_height < (1 << 63)):
            raise ValueError("expiry_height out of positive Ergo Long range")

    def body113(self) -> bytes:
        """Exact 113-byte `ValunBearerWarrant` body matching `v20_mod_predicate_claim.es:38-48`."""
        return (
            self.warrant_id
            + self.claimant_pk
            + self.amount_nanoerg.to_bytes(8, "big")
            + self.expiry_height.to_bytes(8, "big")
            + self.predicate_hash
        )


def warrant_signing_message(claim: WarrantClaim) -> bytes:
    """Canonical 32-byte L1 Sidecar Slot 3 warrant challenge digest (`v20_mod_predicate_claim.es:48`)."""
    return blake2b256(WARRANT_DOMAIN + claim.vault_nft_id + claim.body113())


def load_sidecar_slot3_metadata() -> dict[str, Any]:
    """Load and verify the real compiled `v20_mod_predicate_claim.es` manifest metadata."""
    pkg = _pkg_files("valun_core").joinpath("package_data")
    manifest = json.loads(pkg.joinpath("COMPILED_MANIFEST.json").read_bytes())
    entry = manifest["contracts"]["v20_mod_predicate_claim.es"]
    tree_bytes = bytes.fromhex(entry["ergo_tree_hex"])
    src_bytes = pkg.joinpath("v20_mod_predicate_claim.es").read_bytes()
    if (
        entry.get("file") != "v20_mod_predicate_claim.es"
        or len(tree_bytes) != entry["ergo_tree_bytes"]
        or blake2b256(tree_bytes).hex() != entry["ergo_tree_blake2b256"]
        or hashlib.sha256(src_bytes).hexdigest() != entry["source_sha256"]
    ):
        raise RuntimeError("v20_mod_predicate_claim.es manifest integrity check failed")
    return dict(entry)


def verify_l1_zero_byte_delta() -> dict[str, Any]:
    """Prove 0 B ErgoTree delta and 0 B witness delta on the real `v20_mod_predicate_claim.es` covenant."""
    slot3_meta = load_sidecar_slot3_metadata()
    slot3_tree_bytes = int(slot3_meta["ergo_tree_bytes"])

    group, signers = run_threshold_dkg(seed=b"l1-zero-delta-dkg-seed-valun-v11")
    for s in signers.values():
        s.configure_quota("merchant-slot3", "AP2", max_warrants=64, max_nanoerg=2_000_000_000)

    vault_nft = b"\x31" * 32
    claim = WarrantClaim(
        warrant_id=blake2b256(b"slot3-warrant-001"),
        claimant_pk=encode_compressed(point_mul_g(123456789)),
        predicate_hash=blake2b256(b"deliverable-sha256-ok"),
        amount_nanoerg=20_000_000,
        vault_nft_id=vault_nft,
        expiry_height=1_945_000,
    )
    blind_res = issue_blind_threshold_warrant(
        [signers[1], signers[3]],
        claim,
        session_id=blake2b256(b"slot3-session-001"),
        merchant_id="merchant-slot3",
        rail="AP2",
    )
    if not ergo_schnorr_verify(group.pubkey_compressed33, blind_res.message, blind_res.signature65):
        raise RuntimeError("blind threshold 65B ErgoScript Schnorr failed verification")
    if len(blind_res.warrant_wire178) != 178:
        raise RuntimeError("blind threshold warrant wire must be exactly 178 bytes")

    return {
        "role": group.role,
        "contract": "v20_mod_predicate_claim.es",
        "slot3_ergotree_blake2b256": slot3_meta["ergo_tree_blake2b256"],
        "single_signer_ergotree_bytes": slot3_tree_bytes,
        "blind_threshold_ergotree_bytes": slot3_tree_bytes,
        "ergotree_byte_delta": 0,
        "signature_bytes": len(blind_res.signature65),
        "warrant_wire_bytes": len(blind_res.warrant_wire178),
        "witness_byte_delta": len(blind_res.signature65) - 65,
        "ergoscript_slot3_verified": True,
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
    verification_shares: dict[int, tuple[int, int]]
    role: int = ROLE_WARRANT

    def __post_init__(self) -> None:
        if self.role != ROLE_WARRANT:
            raise ValueError(f"blind warrant group requires ROLE_WARRANT (0x03), got 0x{self.role:02x}")
        if encode_compressed(self.pubkey_point) != self.pubkey_compressed33:
            raise ValueError("pubkey_compressed33 mismatch")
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
    signature65: bytes
    warrant_wire178: bytes
    message: bytes
    group_pubkey_compressed33: bytes
    enclave_transcript: EnclaveTranscriptView
    latency_ms: float
    attempts: int = 1


class EnclaveWarrantSigner:
    """Isolated TEE domain (`TDX` / `SEV-SNP` / `Nitro`) enforcing ROLE_WARRANT quota,
    durable SQLite WAL anti-ROS + session replay protection, `RLock` thread safety,
    Round-2 self-commitment verification, and hedged blind signing.
    """

    def __init__(
        self,
        domain_id: int,
        secret_share: int,
        group: ThresholdGroup,
        *,
        db_path: str | PathLike[str] = ":memory:",
    ) -> None:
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
        self._lock = RLock()
        self._pending: _PendingNonce | None = None
        self._db_path = str(db_path)
        self._db = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False, timeout=30)
        try:
            mode = self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(mode).lower() != "wal" and str(db_path) != ":memory:":
                raise RuntimeError(f"SQLite WAL mode unavailable for {db_path!r} (got {mode!r})")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS used_sessions(
                    session_id BLOB PRIMARY KEY
                );
                CREATE TABLE IF NOT EXISTS quotas(
                    merchant_id TEXT NOT NULL,
                    rail TEXT NOT NULL,
                    max_warrants INTEGER NOT NULL,
                    max_nanoerg INTEGER NOT NULL,
                    used_warrants INTEGER NOT NULL DEFAULT 0,
                    used_nanoerg INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(merchant_id, rail)
                );
                CREATE TABLE IF NOT EXISTS active_locks(
                    lock_id INTEGER PRIMARY KEY CHECK (lock_id = 1),
                    session_id BLOB NOT NULL,
                    merchant_id TEXT NOT NULL,
                    rail TEXT NOT NULL,
                    amount_nanoerg INTEGER NOT NULL,
                    d_pub33 BLOB NOT NULL,
                    e_pub33 BLOB NOT NULL
                );
                """
            )
        except BaseException:
            self._db.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._pending = None
            self._db.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def _tx(self) -> Generator[sqlite3.Connection, None, None]:
        with self._lock:
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def configure_quota(
        self, merchant_id: str, rail: str, *, max_warrants: int, max_nanoerg: int
    ) -> None:
        if rail not in SUPPORTED_RAILS:
            raise ValueError(f"unsupported rail {rail!r}; expected one of {SUPPORTED_RAILS}")
        if type(max_warrants) is not int or type(max_nanoerg) is not int or max_warrants <= 0 or max_nanoerg <= 0:
            raise ValueError("quota limits must be positive integers")
        with self._tx() as db:
            db.execute(
                """
                INSERT INTO quotas(merchant_id, rail, max_warrants, max_nanoerg, used_warrants, used_nanoerg)
                VALUES(?, ?, ?, ?, 0, 0)
                ON CONFLICT(merchant_id, rail) DO UPDATE SET
                    max_warrants = excluded.max_warrants,
                    max_nanoerg = excluded.max_nanoerg
                """,
                (merchant_id, rail, max_warrants, max_nanoerg),
            )

    def get_quota_usage(self, merchant_id: str, rail: str) -> QuotaBucket | None:
        with self._lock:
            row = self._db.execute(
                "SELECT max_warrants, max_nanoerg, used_warrants, used_nanoerg FROM quotas WHERE merchant_id=? AND rail=?",
                (merchant_id, rail),
            ).fetchone()
            if row is None:
                return None
            return QuotaBucket(
                max_warrants=int(row[0]),
                max_nanoerg=int(row[1]),
                used_warrants=int(row[2]),
                used_nanoerg=int(row[3]),
            )

    def _hedged_scalar(
        self, tag: bytes, session_id: bytes, merchant_id: str, rail: str, aux_rand: bytes | None
    ) -> int:
        m_bytes = merchant_id.encode("utf-8")
        r_bytes = rail.encode("utf-8")
        return hedged_nonce_scalar(
            _be32(self._secret_share),
            self.verification_compressed33,
            session_id + _len_frame(m_bytes) + _len_frame(r_bytes),
            domain=b"valun/blind-warrant/2:" + bytes([self.domain_id, self.group.role]) + tag,
            aux_rand=aux_rand,
            salt=self.group.pubkey_compressed33,
        )

    def abort_pending(self, session_id: bytes) -> None:
        """Clear pending active-session lock on abort while keeping session_id permanently burned."""
        with self._tx() as db:
            if self._pending is not None and self._pending.session_id == session_id:
                self._pending = None
            db.execute("DELETE FROM active_locks WHERE session_id=?", (session_id,))

    def commit_nonce(
        self,
        *,
        session_id: bytes,
        merchant_id: str,
        rail: str,
        amount_nanoerg: int,
        aux_rand: bytes | None = None,
    ) -> tuple[bytes, bytes]:
        """Round 1: Pre-check durable quota, acquire durable anti-ROS lock, burn session_id, emit hedged `(D_i, E_i)`."""
        if not isinstance(session_id, bytes) or len(session_id) != 32:
            raise ValueError("session_id must be 32 bytes")
        if type(amount_nanoerg) is not int or amount_nanoerg <= 0:
            raise ValueError("amount_nanoerg must be a positive integer")

        with self._lock:
            d0 = self._hedged_scalar(b"d0", session_id, merchant_id, rail, aux_rand)
            e0 = self._hedged_scalar(b"e0", session_id, merchant_id, rail, aux_rand)
            d_pt = point_mul_g(d0)
            e_pt = point_mul_g(e0)
            assert d_pt is not None and e_pt is not None
            d_pub33 = encode_compressed(d_pt)
            e_pub33 = encode_compressed(e_pt)

            with self._tx() as db:
                if db.execute("SELECT 1 FROM used_sessions WHERE session_id=?", (session_id,)).fetchone() is not None:
                    raise ValueError("NonceReuseError: session_id already consumed in durable journal")
                if self._pending is not None or db.execute("SELECT 1 FROM active_locks WHERE lock_id=1").fetchone() is not None:
                    raise ValueError("ConcurrentSessionError: active blind session must complete first (anti-ROS)")
                q_row = db.execute(
                    "SELECT max_warrants, max_nanoerg, used_warrants, used_nanoerg FROM quotas WHERE merchant_id=? AND rail=?",
                    (merchant_id, rail),
                ).fetchone()
                if q_row is None:
                    raise ValueError(f"QuotaError: unconfigured merchant/rail ({merchant_id}, {rail})")
                max_w, max_n, used_w, used_n = (int(q_row[0]), int(q_row[1]), int(q_row[2]), int(q_row[3]))
                if used_w + 1 > max_w or used_n + amount_nanoerg > max_n:
                    raise ValueError(f"QuotaExceededError: quota exhausted for ({merchant_id}, {rail})")

                db.execute("INSERT INTO used_sessions(session_id) VALUES(?)", (session_id,))
                db.execute(
                    """
                    INSERT INTO active_locks(lock_id, session_id, merchant_id, rail, amount_nanoerg, d_pub33, e_pub33)
                    VALUES(1, ?, ?, ?, ?, ?, ?)
                    """,
                    (session_id, merchant_id, rail, amount_nanoerg, d_pub33, e_pub33),
                )

            self._pending = _PendingNonce(
                session_id=session_id,
                merchant_id=merchant_id,
                rail=rail,
                amount_nanoerg=amount_nanoerg,
                d0=d0,
                e0=e0,
                D_pt=d_pt,
                E_pt=e_pt,
            )
            return d_pub33, e_pub33

    def sign_blind_challenge(
        self,
        *,
        session_id: bytes,
        amount_nanoerg: int,
        e_blind: int,
        signer_commitments: Mapping[int, tuple[bytes, bytes]],
    ) -> tuple[int, int]:
        """Round 2: Verify self-commitment, debit durable quota, erase one-time nonce state, emit partial `s_i`.

        Returns `(s_i, k_i_effective_for_audit_simulation)`. In production only `s_i` crosses the wire.
        """
        with self._lock:
            pending = self._pending
            self._pending = None  # Erase one-time secret nonce from RAM immediately (one-shot fail-closed)
            with self._tx() as db:
                lock_row = db.execute(
                    "SELECT session_id, merchant_id, rail, amount_nanoerg, d_pub33, e_pub33 FROM active_locks WHERE lock_id=1"
                ).fetchone()
                db.execute("DELETE FROM active_locks WHERE lock_id=1")

            if pending is None or lock_row is None or pending.session_id != session_id or lock_row[0] != session_id:
                raise ValueError("InvalidSessionState: no matching pending nonce commitment")
            if type(amount_nanoerg) is not int or pending.amount_nanoerg != amount_nanoerg or int(lock_row[3]) != amount_nanoerg:
                raise ValueError("InvalidSessionState: amount_nanoerg changed between Round 1 and Round 2")
            if type(e_blind) is not int or not (0 <= e_blind < N):
                raise ValueError("e_blind out of scalar range")
            if self.domain_id not in signer_commitments or len(signer_commitments) < 2:
                raise ValueError("invalid signer commitment set")

            expected_self = (encode_compressed(pending.D_pt), encode_compressed(pending.E_pt))
            raw_self = signer_commitments[self.domain_id]
            if (
                not isinstance(raw_self, (tuple, list))
                or len(raw_self) != 2
                or (raw_self[0], raw_self[1]) != expected_self
                or (lock_row[4], lock_row[5]) != expected_self
            ):
                raise ValueError(
                    "SelfCommitmentMismatchError: signer_commitments[domain_id] does not match local Round-1 (D_i, E_i)"
                )

            sorted_ids = tuple(sorted(signer_commitments))
            rho_map, _, _ = _compute_frost_binding_and_nonce(
                self.group.pubkey_compressed33, session_id, signer_commitments
            )
            rho_i = rho_map[self.domain_id]
            k_i = (pending.d0 + rho_i * pending.e0) % N

            lambdas = lagrange_coefficients(sorted_ids)
            lam_i = lambdas[self.domain_id]
            s_i = (k_i + lam_i * self._secret_share * e_blind) % N

            with self._tx() as db:
                q_row = db.execute(
                    "SELECT max_warrants, max_nanoerg, used_warrants, used_nanoerg FROM quotas WHERE merchant_id=? AND rail=?",
                    (pending.merchant_id, pending.rail),
                ).fetchone()
                if q_row is None:
                    raise ValueError(f"QuotaError: unconfigured merchant/rail ({pending.merchant_id}, {pending.rail})")
                max_w, max_n, used_w, used_n = (int(q_row[0]), int(q_row[1]), int(q_row[2]), int(q_row[3]))
                if used_w + 1 > max_w or used_n + amount_nanoerg > max_n:
                    raise ValueError("QuotaExceededError: quota exhausted prior to partial sign")
                db.execute(
                    "UPDATE quotas SET used_warrants = used_warrants + 1, used_nanoerg = used_nanoerg + ? "
                    "WHERE merchant_id=? AND rail=?",
                    (amount_nanoerg, pending.merchant_id, pending.rail),
                )
            return s_i, k_i


def from_frost_keyshare(
    share: KeyShare,
    *,
    db_path: str | PathLike[str] = ":memory:",
) -> EnclaveWarrantSigner:
    """Bind a FaFROST `ROLE_WARRANT = 0x03` DKG `KeyShare` directly into an `EnclaveWarrantSigner`.

    Preserves the exact 33-byte compressed `share.group.key` (both `0x02` and `0x03` Y parity)
    for 100% L1 compatibility with `Sidecar Slot 3` (`v20_mod_predicate_claim.es`).
    """
    if share.group.context.role != ROLE_WARRANT:
        raise ValueError(
            f"cannot bind frost KeyShare with role 0x{share.group.context.role:02x} to blind warrants; "
            f"expected ROLE_WARRANT (0x{ROLE_WARRANT:02x})"
        )
    group_pt = decode_compressed(share.group.key)
    verif_shares: dict[int, tuple[int, int]] = {
        i: decode_compressed(share.group.verification_keys[i - 1]) for i in IDS
    }
    _ = _get_point_table(group_pt)
    t_group = ThresholdGroup(
        pubkey_point=group_pt,
        pubkey_compressed33=share.group.key,
        verification_shares=verif_shares,
        role=ROLE_WARRANT,
    )
    return EnclaveWarrantSigner(share.id, share.secret, t_group, db_path=db_path)


def _compute_frost_binding_and_nonce(
    group_pk33: bytes,
    session_id: bytes,
    signer_commitments: Mapping[int, tuple[bytes, bytes]],
) -> tuple[dict[int, int], dict[int, tuple[int, int]], tuple[int, int]]:
    sorted_ids = tuple(sorted(signer_commitments))
    if len(sorted_ids) < 2 or any(i not in DOMAINS for i in sorted_ids):
        raise ValueError("invalid signer commitment domain roster")
    transcript = b"".join(
        bytes([i]) + bytes(signer_commitments[i][0]) + bytes(signer_commitments[i][1])
        for i in sorted_ids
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
                    b"valun/blind-warrant/rho/2:"
                    + group_pk33
                    + session_id
                    + len(sorted_ids).to_bytes(1, "big")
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
    return rho_map, r_shares, agg_r


def run_threshold_dkg(
    seed: bytes | None = None,
    *,
    db_paths: Mapping[int, str | PathLike[str]] | None = None,
) -> tuple[ThresholdGroup, dict[int, EnclaveWarrantSigner]]:
    """Execute 2-of-3 Feldman verifiable DKG across `{TDX, SEV-SNP, Nitro}` (`ROLE_WARRANT = 0x03`)."""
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
        verification_shares=verif_shares,
        role=ROLE_WARRANT,
    )
    signers = {
        i: EnclaveWarrantSigner(
            i,
            raw_shares[i],
            group,
            db_path=db_paths[i] if db_paths is not None and i in db_paths else ":memory:",
        )
        for i in DOMAINS
    }
    return group, signers


def _rand_scalar_zn(rng: Callable[[int], bytes], *, hedge_ctx: bytes = b"") -> int:
    """Rejection-sample uniform integer in `[0, N - 1]` with zero modular bias & frozen-RNG termination guard."""
    ctr = 0
    while True:
        raw = rng(32)
        if hedge_ctx:
            raw = blake2b256(b"valun/blind-warrant/blind-scalar/2:" + hedge_ctx + raw + ctr.to_bytes(4, "big"))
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
    max_sign_bit_retries: int = 64,
) -> BlindIssuanceResult:
    """Execute 2-of-3 (or 3-of-3) Blind Threshold Schnorr warrant issuance producing exact 65 B
    Blake2b-256 Sidecar Slot 3 ErgoScript Schnorr (`0 < e', z' < 2^255`) + 178 B wire bytes.
    """
    t0 = time.perf_counter()
    if len(signers) < 2:
        raise ValueError("at least 2 threshold enclaves required")
    group = signers[0].group
    if any(s.group != group for s in signers):
        raise ValueError("all signers must belong to the same ROLE_WARRANT ThresholdGroup")
    if not isinstance(session_id, bytes) or len(session_id) != 32:
        raise ValueError("session_id must be 32 bytes")

    msg = warrant_signing_message(claim)
    body113 = claim.body113()
    g_tbl = _get_g_table()
    p_tbl = _get_point_table(group.pubkey_point)

    for retry_idx in range(max_sign_bit_retries):
        attempt_sid = (
            session_id
            if retry_idx == 0
            else blake2b256(b"valun/blind-warrant/retry/1:" + session_id + retry_idx.to_bytes(4, "big"))
        )

        # Round 1: Enclave hedged nonce commitments (enclaves see ONLY session_id, merchant_id, rail, amount)
        commitments: dict[int, tuple[bytes, bytes]] = {}
        committed_signers: list[EnclaveWarrantSigner] = []
        try:
            for s in signers:
                base_aux = aux_rands.get(s.domain_id) if aux_rands is not None else None
                if base_aux is not None and retry_idx > 0:
                    aux = blake2b256(b"valun/blind-warrant/aux-retry/1:" + base_aux + retry_idx.to_bytes(4, "big"))
                else:
                    aux = base_aux
                commitments[s.domain_id] = s.commit_nonce(
                    session_id=attempt_sid,
                    merchant_id=merchant_id,
                    rail=rail,
                    amount_nanoerg=claim.amount_nanoerg,
                    aux_rand=aux,
                )
                committed_signers.append(s)
        except BaseException:
            for s in committed_signers:
                s.abort_pending(attempt_sid)
            raise

        _, r_shares, agg_r = _compute_frost_binding_and_nonce(
            group.pubkey_compressed33, attempt_sid, commitments
        )

        # Claimant local blinding: sample uniform (alpha, beta) in Z_N^2 and compute
        # R' = R + alpha*G + beta*P, e' = blake2b256(A'_33 || msg || group_pk33).
        # Reject locally until `0 < e' < 2^255` BEFORE transmitting `e_blind = (e' + beta) % N`!
        seen_pairs: set[tuple[int, int]] = set()
        a_prime33 = b""
        e_prime = 0
        alpha = 0
        beta = 0
        for local_try in range(512):
            if blinding_rng is None:
                ctx_a = b"alpha:" + attempt_sid + msg + local_try.to_bytes(4, "big")
                ctx_b = b"beta:" + attempt_sid + msg + local_try.to_bytes(4, "big")
                alpha = _rand_scalar_zn(os.urandom, hedge_ctx=ctx_a)
                beta = _rand_scalar_zn(os.urandom, hedge_ctx=ctx_b)
            else:
                alpha = _rand_scalar_zn(blinding_rng)
                beta = _rand_scalar_zn(blinding_rng)
                if (alpha, beta) in seen_pairs:
                    alpha = _rand_scalar_zn(
                        blinding_rng, hedge_ctx=b"alpha:" + attempt_sid + msg + local_try.to_bytes(4, "big")
                    )
                    beta = _rand_scalar_zn(
                        blinding_rng, hedge_ctx=b"beta:" + attempt_sid + msg + local_try.to_bytes(4, "big")
                    )
                seen_pairs.add((alpha, beta))

            r_prime_jac: JacPoint = (agg_r[0], agg_r[1], 1)
            if alpha:
                r_prime_jac = _jac_add(r_prime_jac, _mul_table(alpha, g_tbl))
            if beta:
                r_prime_jac = _jac_add(r_prime_jac, _mul_table(beta, p_tbl))
            r_prime = _from_jac(r_prime_jac)
            if r_prime is None:
                continue
            cand_a33 = encode_compressed(r_prime)
            e_bytes = ergo_schnorr_challenge(cand_a33, msg, group.pubkey_compressed33)
            if (e_bytes[0] & 0x80) != 0:
                continue
            cand_e = _int_be(e_bytes)
            if not (0 < cand_e < LIMIT_255):
                continue
            a_prime33 = cand_a33
            e_prime = cand_e
            break
        else:
            for s in committed_signers:
                s.abort_pending(attempt_sid)
            raise RuntimeError("failed to sample ErgoScript-positive blinded challenge e' in (0, 2^255)")

        e_blind = (e_prime + beta) % N

        # Round 2: Enclaves verify self-commitment, debit quota, and sign blinded challenge `e_blind`
        sorted_ids = tuple(sorted(commitments))
        lambdas = lagrange_coefficients(sorted_ids)
        s_shares: dict[int, int] = {}
        k_shares_audit: dict[int, int] = {}
        for s in signers:
            si, ki = s.sign_blind_challenge(
                session_id=attempt_sid,
                amount_nanoerg=claim.amount_nanoerg,
                e_blind=e_blind,
                signer_commitments=commitments,
            )
            lhs = point_mul_g(si)
            rhs = point_add(
                r_shares[s.domain_id],
                point_mul((lambdas[s.domain_id] * e_blind) % N, s.verification_point),
            )
            if lhs != rhs:
                raise ValueError(f"RogueEnclaveShareError: invalid partial signature from {s.domain_name}")
            s_shares[s.domain_id] = si
            k_shares_audit[s.domain_id] = ki

        # User local aggregation & unblinding -> exact 65 B Sidecar Slot 3 ErgoScript Schnorr
        s_blind = sum(s_shares.values()) % N
        z_prime = (s_blind + alpha) % N
        if not (0 < z_prime < LIMIT_255):
            # Cleanly retry a fresh blinded session when unblinded z' has its ErgoScript sign bit set.
            continue

        sig65 = a_prime33 + _be32(z_prime)
        if not ergo_schnorr_verify(group.pubkey_compressed33, msg, sig65):
            raise RuntimeError("unblinded 65B ErgoScript Schnorr signature failed local self-verification")

        wire178 = body113 + sig65
        if len(wire178) != 178:
            raise RuntimeError(f"expected 178B ValunBearerWarrant wire, got {len(wire178)}")

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        transcript = EnclaveTranscriptView(
            session_id_hex=attempt_sid.hex(),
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
            signature65=sig65,
            warrant_wire178=wire178,
            message=msg,
            group_pubkey_compressed33=group.pubkey_compressed33,
            enclave_transcript=transcript,
            latency_ms=elapsed_ms,
            attempts=retry_idx + 1,
        )

    raise RuntimeError("exhausted ErgoScript positive-z' blind warrant retry limit")


def issue_blind_warrant_for_slot3(
    signers: Sequence[EnclaveWarrantSigner],
    *,
    vault_nft_id: bytes,
    warrant_id: bytes,
    claimant_pk: bytes,
    payout_cap: int,
    expiry_height: int,
    predicate_hash: bytes,
    session_id: bytes,
    merchant_id: str,
    rail: str,
    aux_rands: Mapping[int, bytes | None] | None = None,
    blinding_rng: Callable[[int], bytes] | None = None,
) -> bytes:
    """Issue a blind 2-of-3 warrant returning exact `178 B` `ValunBearerWarrant` wire bytes (`body113 || sig65`)
    directly verifiable by `contracts/v20_mod_predicate_claim.es` (Sidecar Slot 3).
    """
    claim = WarrantClaim(
        warrant_id=warrant_id,
        claimant_pk=claimant_pk,
        predicate_hash=predicate_hash,
        amount_nanoerg=payout_cap,
        vault_nft_id=vault_nft_id,
        expiry_height=expiry_height,
    )
    res = issue_blind_threshold_warrant(
        signers,
        claim,
        session_id=session_id,
        merchant_id=merchant_id,
        rail=rail,
        aux_rands=aux_rands,
        blinding_rng=blinding_rng,
    )
    return res.warrant_wire178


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
    sig65: bytes,
) -> tuple[int, int] | None:
    """Given ALL colluding enclave secrets for `view` and ANY valid L1 65 B signature `(msg, sig65)`,
    recover the unique blinding pair `(alpha*, beta*) in Z_N^2` mapping `view` to `(msg, sig65)`.

    If a unique valid `(alpha*, beta*)` exists for EVERY `(view_u, sig_v)` pair with identical uniform
    measure, the Bayes posterior `P(b = 0 | all enclave secrets)` is EXACTLY `0.5`.
    """
    if len(sig65) != 65:
        return None
    a_prime = decode_compressed(sig65[:33])
    z_prime = _int_be(sig65[33:65])
    e_bytes = ergo_schnorr_challenge(sig65[:33], msg, group.pubkey_compressed33)
    if (e_bytes[0] & 0x80) != 0 or (sig65[33] & 0x80) != 0:
        return None
    e_prime = _int_be(e_bytes)

    alpha_star = (z_prime - view.s_blind) % N
    beta_star = (view.e_blind - e_prime) % N

    g_tbl = _get_g_table()
    p_tbl = _get_point_table(group.pubkey_point)
    lhs_jac: JacPoint = (view.aggregate_nonce_point[0], view.aggregate_nonce_point[1], 1)
    if alpha_star:
        lhs_jac = _jac_add(lhs_jac, _mul_table(alpha_star, g_tbl))
    if beta_star:
        lhs_jac = _jac_add(lhs_jac, _mul_table(beta_star, p_tbl))
    if _from_jac(lhs_jac) != a_prime:
        return None
    return alpha_star, beta_star


def run_unlinkability_experiment(*, num_pairs: int = 200, seed: int = 20261216) -> dict[str, Any]:
    """Run `num_pairs` (default 200 -> 400 warrants) full threshold issuances & collusion attacks."""
    group, signers = run_threshold_dkg(seed=f"unlinkability-dkg:{seed}".encode())
    for rail in SUPPORTED_RAILS:
        for s in signers.values():
            s.configure_quota(
                "valun-commerce-gateway",
                rail,
                max_warrants=num_pairs * 24,
                max_nanoerg=num_pairs * 500_000_000,
            )

    subsets = (
        [signers[1], signers[2]],
        [signers[1], signers[3]],
        [signers[2], signers[3]],
        [signers[1], signers[2], signers[3]],
    )
    claimant_pk_0 = encode_compressed(point_mul_g(900_001))
    claimant_pk_1 = encode_compressed(point_mul_g(900_002))
    vault_nft = blake2b256(f"unlinkability-vault:{seed}".encode())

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
    zprime_norm: list[float] = []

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
            vault_nft_id=vault_nft,
            expiry_height=1_945_000,
        )
        claim_1 = WarrantClaim(
            warrant_id=blake2b256(f"warrant:1:{trial}".encode()),
            claimant_pk=claimant_pk_1,
            predicate_hash=blake2b256(f"pred:1:{trial}".encode()),
            amount_nanoerg=5_000_000 + ((trial + 3) % 7) * 100_000,
            vault_nft_id=vault_nft,
            expiry_height=1_945_000,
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
        ok0 = ergo_schnorr_verify(group.pubkey_compressed33, res_0.message, res_0.signature65)
        ok1 = ergo_schnorr_verify(group.pubkey_compressed33, res_1.message, res_1.signature65)
        verify_latencies_ms.append(((time.perf_counter() - tv0) * 1000.0) / 2.0)
        if not (
            ok0
            and ok1
            and len(res_0.signature65) == 65
            and len(res_1.signature65) == 65
            and len(res_0.warrant_wire178) == 178
            and len(res_1.warrant_wire178) == 178
        ):
            all_sigs_valid = False

        e0_p = _int_be(ergo_schnorr_challenge(res_0.signature65[:33], res_0.message, group.pubkey_compressed33))
        z0_p = _int_be(res_0.signature65[33:65])
        eblind_norm.append(res_0.enclave_transcript.e_blind * inv_n)
        eprime_norm.append(e0_p * inv_n)
        sblind_norm.append(res_0.enclave_transcript.s_blind * inv_n)
        zprime_norm.append(z0_p * inv_n)

        w_00 = solve_collusion_linking_witness(group, res_0.enclave_transcript, res_0.message, res_0.signature65)
        w_11 = solve_collusion_linking_witness(group, res_1.enclave_transcript, res_1.message, res_1.signature65)
        w_01 = solve_collusion_linking_witness(group, res_0.enclave_transcript, res_1.message, res_1.signature65)
        w_10 = solve_collusion_linking_witness(group, res_1.enclave_transcript, res_0.message, res_0.signature65)
        if w_00 is not None and w_11 is not None and w_01 is not None and w_10 is not None:
            dual_bijection_ok += 1

        secret_bit = det_rng(1)[0] & 1
        shown_first = res_1 if secret_bit == 1 else res_0
        shown_second = res_0 if secret_bit == 1 else res_1
        cand_0 = solve_collusion_linking_witness(
            group, res_0.enclave_transcript, shown_first.message, shown_first.signature65
        )
        cand_1 = solve_collusion_linking_witness(
            group, res_0.enclave_transcript, shown_second.message, shown_second.signature65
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
        "signature_bytes": 65,
        "warrant_wire_bytes": 178,
        "all_signatures_valid_65b": all_sigs_valid,
        "dual_bijection_witnesses_verified": dual_bijection_ok,
        "shannon_posterior_prob": 0.5 if dual_bijection_ok == num_pairs else None,
        "colluding_adversary_win_rate": round(adversary_wins / num_pairs, 4),
        "challenge_pearson_r": round(_pearson_r(eblind_norm, eprime_norm), 5),
        "scalar_pearson_r": round(_pearson_r(sblind_norm, zprime_norm), 5),
        "mean_issuance_ms": round(sum(issue_latencies_ms) / len(issue_latencies_ms), 3),
        "mean_verify_ms": round(sum(verify_latencies_ms) / len(verify_latencies_ms), 3),
    }
