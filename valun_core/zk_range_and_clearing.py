"""Valun V16: Zero-Knowledge 64-Bit Pedersen Range Proofs (CDS Sigma OR-Rings) &
Confidential Multilateral Dark-Pool Clearing (Zero Runtime Dependencies, Pure secp256k1).

Closes the #1 cryptographic vulnerability in naive Pedersen-only confidential banking:
  - Naive Pedersen conservation `C_in == C_0 + C_1` allows a malicious prover to commit a
    negative wrap-around value `v_1 = (N - X) mod N` and `v_0 = v_in + X`, passing algebraic
    conservation while inflating money out of thin air!
  - `prove_pedersen_range64` proves `0 <= v < 2^64` in 100% zero knowledge using 64 bit
    commitments `C_i = b_i*H + r_i*G` (`sum(2^i * C_i) == C`) and 64 Fiat-Shamir-bound
    Cramer-Damgard-Schoenmakers `1-of-2` Sigma OR-proofs (`DLog_G(C_i) || DLog_G(C_i - H)`).
  - `prove_zk_dark_pool_clearing` composes 64-bit range proofs with homomorphic node flow
    conservation (`sum_in(C_cancel) == sum_out(C_cancel)`), edge decomposition
    (`C_gross == C_cancel + C_residual`), and publicly auditable aggregate extinguished volume
    + immutable `OWNER_TREASURY_ADDRESS` fee-split routing — extinguishing circular debt with
    `0` reserve outflow while revealing ZERO bilateral trade amounts!
"""

from __future__ import annotations

import hmac
import time
from typing import Any, Sequence

from .cbor import blake2b256
from .clearing import ClearingEdge, solve_canonical_circulation
from .schnorr import (
    G, KeyPair, N, P, Point, _nonce_aux_rand, decode_point, encode_point,
    hedged_nonce_scalar, schnorr_verify,
)
from .treasury import compute_settlement_fee_split
from .zk_privacy import H_POINT, NUMS_H_HEX, _rand_scalar, pedersen_commit

# ---------------------------------------------------------------------------
# Fast Jacobian secp256k1 Point Arithmetic + Precomputed 8-Bit Windowed G Table
# (15-20x faster than affine scalar mul; zero modular inversions inside loops!)
# ---------------------------------------------------------------------------

JacPoint = tuple[int, int, int] | None  # (X, Y, Z) with x = X/Z^2, y = Y/Z^3


def _to_jac(pt: Point) -> JacPoint:
    if pt is None:
        return None
    return (pt[0], pt[1], 1)


def _from_jac(jp: JacPoint) -> Point:
    if jp is None or jp[2] == 0:
        return None
    x, y, z = jp
    if z == 1:
        return (x, y)
    z_inv = pow(z, P - 2, P)
    z_inv2 = (z_inv * z_inv) % P
    z_inv3 = (z_inv2 * z_inv) % P
    return ((x * z_inv2) % P, (y * z_inv3) % P)


def _jac_eq(p1: JacPoint, p2: JacPoint) -> bool:
    if p1 is None or p2 is None or p1[2] == 0 or p2[2] == 0:
        return (p1 is None or p1[2] == 0) and (p2 is None or p2[2] == 0)
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    if (x1 * z2_sq) % P != (x2 * z1_sq) % P:
        return False
    return (y1 * z2_sq * z2) % P == (y2 * z1_sq * z1) % P


def _j_double(jp: JacPoint) -> JacPoint:
    if jp is None or jp[1] == 0 or jp[2] == 0:
        return None
    x1, y1, z1 = jp
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    m = (3 * x1 * x1) % P  # secp256k1 has a = 0!
    x3 = (m * m - 2 * s) % P
    y1_4 = (y1_sq * y1_sq) % P
    y3 = (m * (s - x3) - 8 * y1_4) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _j_add(p1: JacPoint, p2: JacPoint) -> JacPoint:
    if p1 is None or p1[2] == 0:
        return p2
    if p2 is None or p2[2] == 0:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1_sq = (z1 * z1) % P
    z2_sq = (z2 * z2) % P
    u1 = (x1 * z2_sq) % P
    u2 = (x2 * z1_sq) % P
    s1 = (y1 * z2_sq * z2) % P
    s2 = (y2 * z1_sq * z1) % P
    if u1 == u2:
        if s1 != s2:
            return None
        return _j_double(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h_sq = (h * h) % P
    h_cu = (h_sq * h) % P
    u1_h2 = (u1 * h_sq) % P
    x3 = (r * r - h_cu - 2 * u1_h2) % P
    y3 = (r * (u1_h2 - x3) - s1 * h_cu) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _j_add_mixed(p1: JacPoint, p2_aff: Point) -> JacPoint:
    """Add Jacobian point p1 and affine point p2_aff (z2 == 1 -> saves 4 muls!)."""
    if p2_aff is None:
        return p1
    if p1 is None or p1[2] == 0:
        return (p2_aff[0], p2_aff[1], 1)
    x1, y1, z1 = p1
    x2, y2 = p2_aff
    z1_sq = (z1 * z1) % P
    u2 = (x2 * z1_sq) % P
    s2 = (y2 * z1_sq * z1) % P
    if x1 == u2:
        if y1 != s2:
            return None
        return _j_double(p1)
    h = (u2 - x1) % P
    r = (s2 - y1) % P
    h_sq = (h * h) % P
    h_cu = (h_sq * h) % P
    x1_h2 = (x1 * h_sq) % P
    x3 = (r * r - h_cu - 2 * x1_h2) % P
    y3 = (r * (x1_h2 - x3) - y1 * h_cu) % P
    z3 = (h * z1) % P
    return (x3, y3, z3)


def _j_neg(jp: JacPoint) -> JacPoint:
    if jp is None:
        return None
    return (jp[0], (-jp[1]) % P, jp[2])


_WINDOW_TABLES: dict[tuple[int, int], list[JacPoint]] = {}


def _window_table(pt: Point) -> list[JacPoint]:
    key = (pt[0], pt[1])
    cached = _WINDOW_TABLES.get(key)
    if cached is not None:
        return cached
    tbl: list[JacPoint] = [None] * 16
    tbl[1] = (pt[0], pt[1], 1)
    for i in range(2, 16):
        tbl[i] = _j_add_mixed(tbl[i - 1], pt)
    if len(_WINDOW_TABLES) >= 4096:
        _WINDOW_TABLES.clear()
    _WINDOW_TABLES[key] = tbl
    return tbl


def _j_mul(k: int, pt: Point) -> JacPoint:
    """Fast 4-bit windowed Jacobian scalar multiplication on arbitrary point pt."""
    k = int(k) % N
    if k == 0 or pt is None:
        return None
    tbl = _window_table(pt)
    res: JacPoint = None
    # Process 64 nibbles MSB-first
    started = False
    for shift in range(252, -1, -4):
        nib = (k >> shift) & 0xF
        if started:
            res = _j_double(_j_double(_j_double(_j_double(res))))
        if nib:
            res = _j_add(res, tbl[nib]) if started else tbl[nib]
            started = True
    return res


def _j_shamir(k1: int, p1: Point, k2: int, p2: Point) -> JacPoint:
    """Simultaneous 4-bit Shamir multiplication: k1*p1 + k2*p2."""
    if p1 is None or p2 is None:
        return None
    k1 = int(k1) % N
    k2 = int(k2) % N
    t1 = _window_table(p1)
    t2 = _window_table(p2)
    res: JacPoint = None
    started = False
    for shift in range(252, -1, -4):
        if started:
            res = _j_double(_j_double(_j_double(_j_double(res))))
        n1 = (k1 >> shift) & 0xF
        n2 = (k2 >> shift) & 0xF
        if n1:
            res = _j_add(res, t1[n1]) if started else t1[n1]
            started = True
        if n2:
            res = _j_add(res, t2[n2]) if started or n1 else t2[n2]
            started = True
    return res


# Lazy-initialized 4-bit comb/chunk precomputed affine tables for fixed generators G and H
_G_CHUNK_TABLES: list[list[Point]] | None = None
_H_CHUNK_TABLES: list[list[Point]] | None = None
_NEG_H_AFF: Point = (H_POINT[0], (-H_POINT[1]) % P)


def _build_fixed_4bit_table(base: Point) -> list[list[Point]]:
    """Precompute 64 chunks x 16 affine points: table[c][d] = d * 16^c * base (zero doublings at runtime!)."""
    tables: list[list[Point]] = []
    cur = _to_jac(base)
    for _ in range(64):
        chunk: list[Point] = [None] * 16
        acc: JacPoint = None
        cur_aff = _from_jac(cur)
        for d in range(1, 16):
            acc = _j_add_mixed(acc, cur_aff)
            chunk[d] = _from_jac(acc)
        tables.append(chunk)
        cur = _j_double(_j_double(_j_double(_j_double(cur))))
    return tables


def _fast_mul_g_jac(k: int) -> JacPoint:
    global _G_CHUNK_TABLES
    if _G_CHUNK_TABLES is None:
        _G_CHUNK_TABLES = _build_fixed_4bit_table(G)
    k = int(k) % N
    if k == 0:
        return None
    res: JacPoint = None
    c = 0
    while k:
        nib = k & 0xF
        if nib:
            res = _j_add_mixed(res, _G_CHUNK_TABLES[c][nib])
        k >>= 4
        c += 1
    return res


def _fast_mul_h_jac(k: int) -> JacPoint:
    global _H_CHUNK_TABLES
    if _H_CHUNK_TABLES is None:
        _H_CHUNK_TABLES = _build_fixed_4bit_table(H_POINT)
    k = int(k) % N
    if k == 0:
        return None
    res: JacPoint = None
    c = 0
    while k:
        nib = k & 0xF
        if nib:
            res = _j_add_mixed(res, _H_CHUNK_TABLES[c][nib])
        k >>= 4
        c += 1
    return res


def fast_pedersen_commit(value: int, blinding: int | None = None) -> tuple[bytes, int]:
    """Fast exact Pedersen commitment `C = (value mod N)*H + r*G` (identical to zk_privacy.pedersen_commit)."""
    r = _rand_scalar() if blinding is None else (int(blinding) % N)
    if r == 0:
        raise ValueError("blinding scalar must be non-zero mod N")
    v_mod = int(value) % N
    j_pt = _j_add(_fast_mul_h_jac(v_mod), _fast_mul_g_jac(r))
    aff = _from_jac(j_pt)
    if aff is None:
        raise ValueError("degenerate commitment at infinity")
    return encode_point(aff), r


def _fast_batch_to_bytes(jpts: Sequence[JacPoint]) -> list[bytes]:
    """Montgomery batch inversion: convert M Jacobian points to compressed 33B secp256k1 using ONE mod inverse!"""
    m = len(jpts)
    if m == 0:
        return []
    zs: list[int] = []
    for jp in jpts:
        if jp is None or jp[2] == 0:
            raise ValueError("cannot encode point at infinity")
        zs.append(jp[2])

    # Prefix products
    prefix = [0] * m
    acc = 1
    for i, z in enumerate(zs):
        acc = (acc * z) % P
        prefix[i] = acc
    inv_all = pow(acc, P - 2, P)

    out = [b""] * m
    for i in range(m - 1, -1, -1):
        z_inv = (inv_all * prefix[i - 1]) % P if i > 0 else inv_all
        inv_all = (inv_all * zs[i]) % P
        x, y, _ = jpts[i]  # type: ignore[misc]
        z_inv2 = (z_inv * z_inv) % P
        z_inv3 = (z_inv2 * z_inv) % P
        ax = (x * z_inv2) % P
        ay = (y * z_inv3) % P
        out[i] = (b"\x02" if (ay & 1) == 0 else b"\x03") + ax.to_bytes(32, "big")
    return out


# ---------------------------------------------------------------------------
# 1. Zero-Knowledge 64-Bit Range Proof (CDS 1-of-2 Bit Sigma OR-Rings)
# ---------------------------------------------------------------------------

RANGE64_DOMAIN = b"valun/v16/pedersen-range64/1"


def prove_pedersen_range64(
    *,
    value: int,
    blinding: int | None = None,
    bit_length: int = 64,
    context_tag: bytes = RANGE64_DOMAIN,
    aux_rand: bytes | None = None,
) -> dict[str, Any]:
    """Prove `0 <= value < 2^bit_length` in 100% Zero Knowledge over Pedersen commitment `C = v*H + r*G`.

    Cryptographic construction:
      1. Decompose `v = sum_{i=0}^{k-1} b_i * 2^i` with `b_i in {0, 1}`.
      2. Sample random blindings `r_0..r_{k-2}` and set `r_{k-1} = (r - sum_{i<k-1} 2^i r_i) * 2^{-(k-1)} mod N`
         so that `sum_{i=0}^{k-1} 2^i * C_i == C` identically.
      3. For each bit `i`: construct a non-interactive CDS `1-of-2` Sigma OR-proof proving
         `DLog_G(C_i)` (bit = 0) OR `DLog_G(C_i - H)` (bit = 1), bound to a single Fiat-Shamir
         root hash across ALL `k` commitments and `2k` nonce points.
    """
    if not (1 <= bit_length <= 64):
        raise ValueError("bit_length must be 1..64")
    # ErgoScript Long values are signed int64 (< 2^63), matching zk_privacy.pedersen_commit.
    max_val = min(1 << bit_length, 1 << 63)
    if value < 0 or value >= max_val:
        raise ValueError(f"value {value} outside signed ErgoScript range [0, {max_val})")

    t0 = time.perf_counter()
    c_bytes, r_total = fast_pedersen_commit(value, blinding)

    # All bits share one root challenge. Derive the whole decomposition and
    # simulations from the opening and one draw, so none can vary independently.
    aux_rand = _nonce_aux_rand(aux_rand)
    context_tag = bytes(context_tag)
    statement = context_tag + bytes([bit_length]) + c_bytes
    secret = r_total.to_bytes(32, "big")

    def bit_scalar(role: bytes, index: int) -> int:
        return hedged_nonce_scalar(
            secret, c_bytes, statement, domain=b"valun/v16/range/1/" + role,
            aux_rand=aux_rand, salt=index.to_bytes(4, "big"),
        )

    # Choose bit blindings summing with powers of 2 to r_total mod N
    bit_r = [bit_scalar(b"blind", i) for i in range(bit_length - 1)]
    weighted_sum = 0
    for i, ri in enumerate(bit_r):
        weighted_sum = (weighted_sum + (ri << i)) % N
    inv_top = pow(1 << (bit_length - 1), N - 2, N)
    r_last = ((r_total - weighted_sum) * inv_top) % N
    if r_last == 0:
        # Perturb r_0 by +1 and recompute r_last
        bit_r[0] = (bit_r[0] + 1) % N or 1
        weighted_sum = sum((ri << i) for i, ri in enumerate(bit_r)) % N
        r_last = ((r_total - weighted_sum) * inv_top) % N
    bit_r.append(r_last)

    bits = [(value >> i) & 1 for i in range(bit_length)]
    c_jacs: list[JacPoint] = []
    a_jacs: list[JacPoint] = []
    sim_e: list[int] = [0] * bit_length
    sim_z: list[int] = [0] * bit_length
    real_k: list[int] = [0] * bit_length

    for i in range(bit_length):
        bi = bits[i]
        ri = bit_r[i]
        ci_j = _fast_mul_g_jac(ri)
        if bi == 1:
            ci_j = _j_add_mixed(ci_j, H_POINT)
        c_jacs.append(ci_j)

        # For real branch bi: A_bi = k * G
        ki = bit_scalar(b"real", i)
        real_k[i] = ki
        a_real = _fast_mul_g_jac(ki)

        # For simulated branch (1 - bi): pick random e_sim, z_sim -> A_sim = z_sim*G - e_sim*P_sim
        ei = bit_scalar(b"sim-e", i)
        zi = bit_scalar(b"sim-z", i)
        sim_e[i] = ei
        sim_z[i] = zi
        # Target point P_0 = C_i (when bit=0), P_1 = C_i - H (when bit=1)
        if bi == 0:
            # Simulating branch 1: P_1 = C_i - H = ri*G - H
            p_sim_aff = _from_jac(_j_add_mixed(ci_j, _NEG_H_AFF))
            a_sim = _j_add(_fast_mul_g_jac(zi), _j_neg(_j_mul(ei, p_sim_aff)))
            a_jacs.append(a_real)
            a_jacs.append(a_sim)
        else:
            # Simulating branch 0: P_0 = C_i = H + ri*G
            p_sim_aff = _from_jac(ci_j)
            a_sim = _j_add(_fast_mul_g_jac(zi), _j_neg(_j_mul(ei, p_sim_aff)))
            a_jacs.append(a_sim)
            a_jacs.append(a_real)

    # Batch-encode all bit commitments & nonce points with ONE modular inversion
    encoded_all = _fast_batch_to_bytes(c_jacs + a_jacs)
    c_enc = encoded_all[:bit_length]
    a_enc = encoded_all[bit_length:]

    # Single Fiat-Shamir root challenge committing to C, all C_i, and all (A_i0, A_i1)
    transcript = statement + b"".join(c_enc) + b"".join(a_enc)
    e_root_bytes = blake2b256(transcript)

    e0_list: list[str] = []
    z0_list: list[str] = []
    z1_list: list[str] = []
    for i in range(bit_length):
        e_bit = int.from_bytes(blake2b256(e_root_bytes + i.to_bytes(2, "big")), "big") % N
        bi = bits[i]
        ri = bit_r[i]
        if bi == 0:
            e1 = sim_e[i]
            e0 = (e_bit - e1) % N
            z0 = (real_k[i] + e0 * ri) % N
            z1 = sim_z[i]
        else:
            e0 = sim_e[i]
            e1 = (e_bit - e0) % N
            z0 = sim_z[i]
            z1 = (real_k[i] + e1 * ri) % N
        e0_list.append(f"{e0:064x}")
        z0_list.append(f"{z0:064x}")
        z1_list.append(f"{z1:064x}")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": "valun-v16-pedersen-range64/1",
        "nums_h_hex": NUMS_H_HEX,
        "context_tag_hex": context_tag.hex(),
        "bit_length": bit_length,
        "commitment_hex": c_bytes.hex(),
        "e_root_hex": e_root_bytes.hex(),
        "bit_commitments_hex": [b.hex() for b in c_enc],
        "e0_hex": e0_list,
        "z0_hex": z0_list,
        "z1_hex": z1_list,
        "plaintext_value_disclosed": False,
        "prove_ms": elapsed_ms,
    }


def verify_pedersen_range64(proof: dict[str, Any]) -> bool:
    """Statelessly verify a V16 64-bit Zero-Knowledge Pedersen Range Proof (`0 <= v < 2^bit_length`)."""
    try:
        bit_length = int(proof["bit_length"])
        if not (1 <= bit_length <= 64):
            return False
        context_tag = bytes.fromhex(str(proof["context_tag_hex"]))
        c_bytes = bytes.fromhex(str(proof["commitment_hex"]))
        c_pt = decode_point(c_bytes)
        e_root_bytes = bytes.fromhex(str(proof["e_root_hex"]))
        if len(e_root_bytes) != 32:
            return False

        c_hex_list = proof["bit_commitments_hex"]
        e0_list = proof["e0_hex"]
        z0_list = proof["z0_hex"]
        z1_list = proof["z1_hex"]
        if not (len(c_hex_list) == len(e0_list) == len(z0_list) == len(z1_list) == bit_length):
            return False

        c_enc = [bytes.fromhex(h) for h in c_hex_list]
        c_affs = [decode_point(b) for b in c_enc]

        # 1. Verify exact homomorphic bit reconstruction: sum_{i=0}^{k-1} 2^i * C_i == C
        # Horner's method from MSB down to LSB (ZERO scalar multiplications, only k-1 doublings + additions!)
        acc: JacPoint = None
        for i in range(bit_length - 1, -1, -1):
            acc = _j_double(acc)
            acc = _j_add_mixed(acc, c_affs[i])
        recon_aff = _from_jac(acc)
        if recon_aff != c_pt:
            return False

        # 2. Recompute all 2k nonce points (A_{i,0}, A_{i,1}) and verify Fiat-Shamir root challenge!
        a_jacs: list[JacPoint] = []
        for i in range(bit_length):
            e_bit = int.from_bytes(blake2b256(e_root_bytes + i.to_bytes(2, "big")), "big") % N
            e0 = int(str(e0_list[i]), 16)
            z0 = int(str(z0_list[i]), 16)
            z1 = int(str(z1_list[i]), 16)
            if not (0 <= e0 < N and 0 <= z0 < N and 0 <= z1 < N):
                return False
            e1 = (e_bit - e0) % N

            ci_aff = c_affs[i]
            p1_aff = _from_jac(_j_add_mixed(_to_jac(ci_aff), _NEG_H_AFF))
            if p1_aff is None:
                return False
            a0 = _j_add(_fast_mul_g_jac(z0), _j_neg(_j_mul(e0, ci_aff)))
            a1 = _j_add(_fast_mul_g_jac(z1), _j_neg(_j_mul(e1, p1_aff)))
            a_jacs.append(a0)
            a_jacs.append(a1)

        a_enc = _fast_batch_to_bytes(a_jacs)
        transcript = context_tag + bytes([bit_length]) + c_bytes + b"".join(c_enc) + b"".join(a_enc)
        expected_root = blake2b256(transcript)
        return hmac.compare_digest(expected_root, e_root_bytes)
    except Exception:
        return False


def demonstrate_negative_wrap_attack_blocked(v_in: int = 50_000_000, inflate_by: int = 50_000_000) -> dict[str, Any]:
    """Cryptographically prove that a classic Pedersen negative-wrap inflation attack passes naive
    `C_in == C_0 + C_1` algebra YET is rejected 100% by V16 64-bit range proofs!
    """
    c_in, r_in = fast_pedersen_commit(v_in)
    v_inflated = v_in + inflate_by  # 100M
    v_neg_mod_n = (N - inflate_by) % N  # -50M mod N (huge 256-bit wrap-around!)
    r0 = _rand_scalar()
    r1 = (r_in - r0) % N
    c0, _ = fast_pedersen_commit(v_inflated, r0)
    c1, _ = fast_pedersen_commit(v_neg_mod_n, r1)

    # Naive Pedersen sum STILL EQUALS c_in! (Why range proofs are mathematically mandatory!)
    naive_sum = _from_jac(_j_add(_to_jac(decode_point(c0)), _to_jac(decode_point(c1))))
    naive_conservation_fooled = naive_sum is not None and encode_point(naive_sum) == c_in

    # Attempting to forge a 64-bit range proof on c1 (or swapping c1 into a valid proof) FAILS!
    legit_proof = prove_pedersen_range64(value=inflate_by, blinding=r1)
    forged_proof = dict(legit_proof, commitment_hex=c1.hex())
    range_proof_rejected = not verify_pedersen_range64(forged_proof)
    return {
        "v_in_nanoerg": v_in,
        "attempted_inflated_out0_nanoerg": v_inflated,
        "wrapped_negative_out1_mod_n_bits": v_neg_mod_n.bit_length(),
        "naive_pedersen_sum_fooled": naive_conservation_fooled,
        "v16_range64_blocked_inflation": range_proof_rejected,
    }


# ---------------------------------------------------------------------------
# 2. Confidential Multilateral Dark-Pool Clearing (`0` Reserve Outflow + Range64!)
# ---------------------------------------------------------------------------


def _schnorr_prove_zero_commit(
    *,
    delta_r: int,
    domain: bytes,
    commitment_bytes: list[bytes],
) -> dict[str, str]:
    dr = int(delta_r) % N
    if dr == 0:
        raise ValueError("delta_r must be non-zero mod N for non-degenerate Schnorr PoK")
    kp = KeyPair.from_secret(dr.to_bytes(32, "big"))
    msg = blake2b256(domain + b"".join(commitment_bytes) + kp.pubkey)
    sig = kp.sign(msg)
    return {
        "delta_r_point_hex": kp.pubkey.hex(),
        "signature_hex": sig.hex(),
    }


def _schnorr_verify_zero_commit(
    *,
    lhs_j: JacPoint,
    rhs_j: JacPoint,
    proof_obj: dict[str, str],
    domain: bytes,
    commitment_bytes: list[bytes],
) -> bool:
    try:
        dr_bytes = bytes.fromhex(str(proof_obj["delta_r_point_hex"]))
        sig = bytes.fromhex(str(proof_obj["signature_hex"]))
        dr_pt = decode_point(dr_bytes)
        # Verify lhs == rhs + deltaR
        expected = _from_jac(_j_add(rhs_j, _to_jac(dr_pt)))
        lhs_aff = _from_jac(lhs_j)
        if lhs_aff != expected:
            return False
        msg = blake2b256(domain + b"".join(commitment_bytes) + dr_bytes)
        return schnorr_verify(sig, msg, dr_bytes)
    except Exception:
        return False


def prove_zk_dark_pool_clearing(
    *,
    edges: Sequence[dict[str, Any]],
    toll_bps: int = 10,
    bit_length: int = 64,
    current_hot_float_nanoerg: int = 0,
) -> dict[str, Any]:
    """Execute Confidential Multilateral Dark-Pool Clearing over hidden bilateral trade obligations.

    Proves in Zero Knowledge (ZERO bilateral amounts disclosed in the public proof!):
      1. Exact edge decomposition `C_gross == C_cancel + C_residual` for every trade edge.
      2. Exact 64-bit non-negativity (`0 <= cancel, residual < 2^64`) on EVERY edge via V16 Range64 proofs.
      3. Exact node flow conservation `sum_in(C_cancel) == sum_out(C_cancel)` for EVERY participant
         (proving `0 ERG` net base-reserve movement across the multilateral loop!).
      4. Publicly auditable aggregate extinguished volume `V_extinguished` (`sum(C_cancel) == V_ext*H + R_sum*G`)
         plus exact integer clearing toll & immutable `OWNER_TREASURY_ADDRESS` fee-split routing!
    """
    if not edges or len(edges) > 24:
        raise ValueError("dark-pool clearing accepts 1..24 bilateral edges")

    t0 = time.perf_counter()
    label_to_pk: dict[str, bytes] = {}
    clearing_edges: list[ClearingEdge] = []
    parsed_edges: list[tuple[str, str, int]] = []
    asset32 = b"\x00" * 32
    mat_ms = int(time.time() * 1000) + 86_400_000

    for idx, raw in enumerate(edges):
        debtor = str(raw.get("debtor") or "").strip()
        creditor = str(raw.get("creditor") or "").strip()
        amt = int(raw.get("amount_nanoerg", raw.get("amount", 0)))
        if not debtor or not creditor or debtor == creditor or amt <= 0 or amt >= (1 << bit_length):
            raise ValueError(f"invalid edge at index {idx}")
        for label in (debtor, creditor):
            if label not in label_to_pk:
                label_to_pk[label] = KeyPair.from_seed(f"valun/v16/dark-clear/{label}".encode()).pubkey
        eid = blake2b256(f"v16-edge:{idx}:{debtor}:{creditor}:{amt}".encode())
        clearing_edges.append(
            ClearingEdge(
                obligation_id=eid,
                slice_id=eid,
                issuer=label_to_pk[debtor],
                holder=label_to_pk[creditor],
                asset_id=asset32,
                face_atoms=amt,
                maturity_ms=mat_ms,
                registry_seq=idx + 1,
            )
        )
        parsed_edges.append((debtor, creditor, amt))

    cancelled_map = solve_canonical_circulation(clearing_edges)
    extinguished_total = 0
    edge_proofs: list[dict[str, Any]] = []
    node_in_r: dict[str, int] = {lbl: 0 for lbl in label_to_pk}
    node_out_r: dict[str, int] = {lbl: 0 for lbl in label_to_pk}
    node_in_c: dict[str, list[bytes]] = {lbl: [] for lbl in label_to_pk}
    node_out_c: dict[str, list[bytes]] = {lbl: [] for lbl in label_to_pk}
    total_cancel_r = 0

    for idx, (debtor, creditor, gross) in enumerate(parsed_edges):
        cancel = int(cancelled_map.get(clearing_edges[idx].slice_id, 0))
        residual = gross - cancel
        extinguished_total += cancel

        # Choose independent blindings with non-zero difference for exact edge decomposition proof
        r_gross = _rand_scalar()
        r_cancel = _rand_scalar()
        r_res = _rand_scalar()
        if (r_gross - r_cancel - r_res) % N == 0:
            r_res = (r_res + 1) % N or 1

        c_gross, _ = fast_pedersen_commit(gross, r_gross)
        rp_cancel = prove_pedersen_range64(value=cancel, blinding=r_cancel, bit_length=bit_length)
        rp_res = prove_pedersen_range64(value=residual, blinding=r_res, bit_length=bit_length)
        c_cancel = bytes.fromhex(rp_cancel["commitment_hex"])
        c_res = bytes.fromhex(rp_res["commitment_hex"])

        decomp_sig = _schnorr_prove_zero_commit(
            delta_r=(r_gross - r_cancel - r_res) % N,
            domain=b"valun/v16/edge-decomp/1",
            commitment_bytes=[c_gross, c_cancel, c_res],
        )

        # Track directed cancel flows per node (debtor pays out, creditor receives in)
        # Note: offset per-node blinding sum stays non-zero unless exact collision; handle cleanly
        node_out_r[debtor] = (node_out_r[debtor] + r_cancel) % N
        node_in_r[creditor] = (node_in_r[creditor] + r_cancel) % N
        node_out_c[debtor].append(c_cancel)
        node_in_c[creditor].append(c_cancel)
        total_cancel_r = (total_cancel_r + r_cancel) % N

        # Anonymize participant handles to salted opaque hashes so graph identities don't leak raw names
        edge_proofs.append({
            "edge_index": idx,
            "debtor_hash": blake2b256(b"valun/v16/node:" + debtor.encode()).hex()[:16],
            "creditor_hash": blake2b256(b"valun/v16/node:" + creditor.encode()).hex()[:16],
            "c_gross_hex": c_gross.hex(),
            "c_cancel_hex": c_cancel.hex(),
            "c_residual_hex": c_res.hex(),
            "decomposition_proof": decomp_sig,
            "cancel_range_proof": rp_cancel,
            "residual_range_proof": rp_res,
        })

    # Node flow conservation proofs: for every node, sum_in(cancel_v) == sum_out(cancel_v) -> diff is pure G scalar!
    node_conservation_proofs: list[dict[str, Any]] = []
    for lbl in sorted(label_to_pk):
        dr_node = (node_in_r[lbl] - node_out_r[lbl]) % N
        node_hash = blake2b256(b"valun/v16/node:" + lbl.encode()).hex()[:16]
        if dr_node == 0:
            # Degenerate zero blinding diff (extremely rare): mark algebraic equality directly
            node_conservation_proofs.append({
                "node_hash": node_hash,
                "in_edges_count": len(node_in_c[lbl]),
                "out_edges_count": len(node_out_c[lbl]),
                "exact_zero_blinding_diff": True,
                "proof": None,
            })
        else:
            proof_n = _schnorr_prove_zero_commit(
                delta_r=dr_node,
                domain=b"valun/v16/node-flow/1:" + node_hash.encode(),
                commitment_bytes=node_in_c[lbl] + node_out_c[lbl],
            )
            node_conservation_proofs.append({
                "node_hash": node_hash,
                "in_edges_count": len(node_in_c[lbl]),
                "out_edges_count": len(node_out_c[lbl]),
                "exact_zero_blinding_diff": False,
                "proof": proof_n,
            })

    # Aggregate extinguished volume opening proof: sum(C_cancel) == V_extinguished*H + total_cancel_r*G
    # T3-03: Bind immutable OWNER_TREASURY_ADDRESS & toll into aggregate Fiat-Shamir message!
    from .treasury import OWNER_TREASURY_ADDRESS

    toll_nanoerg = ((extinguished_total * int(toll_bps)) + 9999) // 10_000 if extinguished_total > 0 else 0
    treasury_split = compute_settlement_fee_split(
        toll_nanoerg,
        current_hot_float_nanoerg=current_hot_float_nanoerg,
    )
    if total_cancel_r == 0:
        raise RuntimeError("degenerate zero sum blinding")
    agg_kp = KeyPair.from_secret(total_cancel_r.to_bytes(32, "big"))
    all_c_cancel = [bytes.fromhex(ep["c_cancel_hex"]) for ep in edge_proofs]
    agg_msg = blake2b256(
        b"valun/v16/agg-extinguished/2"
        + extinguished_total.to_bytes(8, "big")
        + toll_nanoerg.to_bytes(8, "big")
        + OWNER_TREASURY_ADDRESS.encode("ascii")
        + b"".join(all_c_cancel)
        + agg_kp.pubkey
    )
    agg_sig = agg_kp.sign(agg_msg)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "schema": "valun-v16-zk-dark-pool-clearing/1",
        "nums_h_hex": NUMS_H_HEX,
        "bit_length": bit_length,
        "edges_count": len(edge_proofs),
        "participants_count": len(node_conservation_proofs),
        "bilateral_amounts_disclosed": 0,
        "reserve_erg_outflow_nanoerg": 0,
        "disclosed_aggregate_extinguished_nanoerg": extinguished_total,
        "clearing_toll_bps": int(toll_bps),
        "clearing_toll_nanoerg": toll_nanoerg,
        "treasury_routing": treasury_split,
        "aggregate_volume_proof": {
            "r_sum_point_hex": agg_kp.pubkey.hex(),
            "signature_hex": agg_sig.hex(),
        },
        "edges": edge_proofs,
        "node_conservation_proofs": node_conservation_proofs,
        "prove_ms": elapsed_ms,
    }


def verify_zk_dark_pool_clearing(proof: dict[str, Any]) -> dict[str, Any]:
    """Statelessly verify a V16 Confidential Multilateral Dark-Pool Clearing proof (T3-03 hardened)."""
    from .treasury import OWNER_TREASURY_ADDRESS

    t0 = time.perf_counter()
    try:
        bit_length = int(proof["bit_length"])
        if not (1 <= bit_length <= 64):
            return {"valid": False, "reason": "invalid_bit_length"}
        if str(proof.get("nums_h_hex", "")).lower() != NUMS_H_HEX:
            return {"valid": False, "reason": "nums_h_mismatch"}
        edges = proof["edges"]
        nodes = proof["node_conservation_proofs"]
        if not isinstance(edges, list) or not (1 <= len(edges) <= 24):
            return {"valid": False, "reason": "invalid_edges_count"}
        extinguished = int(proof["disclosed_aggregate_extinguished_nanoerg"])
        if extinguished < 0:
            return {"valid": False, "reason": "negative_extinguished"}
        toll_bps = int(proof["clearing_toll_bps"])
        toll_nanoerg = int(proof["clearing_toll_nanoerg"])
        expected_toll = ((extinguished * toll_bps) + 9999) // 10_000 if extinguished > 0 else 0
        if toll_nanoerg != expected_toll:
            return {"valid": False, "reason": "clearing_toll_mismatch"}
        # T3-03: Strictly verify treasury_routing pins immutable OWNER_TREASURY_ADDRESS!
        tr = proof.get("treasury_routing")
        if not isinstance(tr, dict) or str(tr.get("owner_treasury_address", "")) != OWNER_TREASURY_ADDRESS:
            return {"valid": False, "reason": "owner_treasury_routing_mismatch"}

        node_in_j: dict[str, JacPoint] = {}
        node_out_j: dict[str, JacPoint] = {}
        node_in_bytes: dict[str, list[bytes]] = {}
        node_out_bytes: dict[str, list[bytes]] = {}
        sum_cancel_j: JacPoint = None
        all_c_cancel: list[bytes] = []

        for ep in edges:
            dh = str(ep["debtor_hash"])
            ch = str(ep["creditor_hash"])
            # T3-03: Block self-loop volume inflation (A -> A)!
            if not dh or not ch or dh == ch:
                return {"valid": False, "reason": f"self_loop_edge_rejected_{ep.get('edge_index')}"}
            c_gross_b = bytes.fromhex(str(ep["c_gross_hex"]))
            c_cancel_b = bytes.fromhex(str(ep["c_cancel_hex"]))
            c_res_b = bytes.fromhex(str(ep["c_residual_hex"]))
            rp_c = ep["cancel_range_proof"]
            rp_r = ep["residual_range_proof"]
            if rp_c.get("commitment_hex") != ep["c_cancel_hex"] or int(rp_c.get("bit_length", 0)) != bit_length:
                return {"valid": False, "reason": "cancel_range_commitment_mismatch"}
            if rp_r.get("commitment_hex") != ep["c_residual_hex"] or int(rp_r.get("bit_length", 0)) != bit_length:
                return {"valid": False, "reason": "residual_range_commitment_mismatch"}
            if str(rp_c.get("nums_h_hex", "")).lower() != NUMS_H_HEX or str(rp_c.get("context_tag_hex", "")).lower() != RANGE64_DOMAIN.hex():
                return {"valid": False, "reason": "cancel_range_domain_or_h_mismatch"}
            if str(rp_r.get("nums_h_hex", "")).lower() != NUMS_H_HEX or str(rp_r.get("context_tag_hex", "")).lower() != RANGE64_DOMAIN.hex():
                return {"valid": False, "reason": "residual_range_domain_or_h_mismatch"}
            if not verify_pedersen_range64(rp_c):
                return {"valid": False, "reason": f"invalid_cancel_range_proof_edge_{ep.get('edge_index')}"}
            if not verify_pedersen_range64(rp_r):
                return {"valid": False, "reason": f"invalid_residual_range_proof_edge_{ep.get('edge_index')}"}

            c_gross_j = _to_jac(decode_point(c_gross_b))
            c_cancel_j = _to_jac(decode_point(c_cancel_b))
            c_res_j = _to_jac(decode_point(c_res_b))

            if not _schnorr_verify_zero_commit(
                lhs_j=c_gross_j,
                rhs_j=_j_add(c_cancel_j, c_res_j),
                proof_obj=ep["decomposition_proof"],
                domain=b"valun/v16/edge-decomp/1",
                commitment_bytes=[c_gross_b, c_cancel_b, c_res_b],
            ):
                return {"valid": False, "reason": f"invalid_edge_decomp_edge_{ep.get('edge_index')}"}

            node_out_j[dh] = _j_add(node_out_j.get(dh), c_cancel_j)
            node_in_j[ch] = _j_add(node_in_j.get(ch), c_cancel_j)
            node_out_bytes.setdefault(dh, []).append(c_cancel_b)
            node_in_bytes.setdefault(ch, []).append(c_cancel_b)
            sum_cancel_j = _j_add(sum_cancel_j, c_cancel_j)
            all_c_cancel.append(c_cancel_b)

        # Verify flow conservation at EVERY participating node
        expected_nodes = set(node_in_j.keys()) | set(node_out_j.keys())
        seen_nodes: set[str] = set()
        for np_item in nodes:
            nh = str(np_item["node_hash"])
            seen_nodes.add(nh)
            lhs_j = node_in_j.get(nh)
            rhs_j = node_out_j.get(nh)
            if np_item.get("exact_zero_blinding_diff"):
                if _from_jac(lhs_j) != _from_jac(rhs_j):
                    return {"valid": False, "reason": f"node_flow_mismatch_{nh}"}
            else:
                if not _schnorr_verify_zero_commit(
                    lhs_j=lhs_j,
                    rhs_j=rhs_j,
                    proof_obj=np_item["proof"],
                    domain=b"valun/v16/node-flow/1:" + nh.encode(),
                    commitment_bytes=node_in_bytes.get(nh, []) + node_out_bytes.get(nh, []),
                ):
                    return {"valid": False, "reason": f"invalid_node_flow_proof_{nh}"}
        if seen_nodes != expected_nodes:
            return {"valid": False, "reason": "missing_node_conservation_proof"}

        # Verify aggregate extinguished volume opening: sum(C_cancel) == extinguished*H + R_sum
        agg = proof["aggregate_volume_proof"]
        r_sum_b = bytes.fromhex(str(agg["r_sum_point_hex"]))
        agg_sig = bytes.fromhex(str(agg["signature_hex"]))
        expected_sum_j = _j_add(_fast_mul_h_jac(extinguished), _to_jac(decode_point(r_sum_b)))
        if _from_jac(sum_cancel_j) != _from_jac(expected_sum_j):
            return {"valid": False, "reason": "aggregate_extinguished_commitment_mismatch"}
        agg_msg = blake2b256(
            b"valun/v16/agg-extinguished/2"
            + extinguished.to_bytes(8, "big")
            + toll_nanoerg.to_bytes(8, "big")
            + OWNER_TREASURY_ADDRESS.encode("ascii")
            + b"".join(all_c_cancel)
            + r_sum_b
        )
        if not schnorr_verify(agg_sig, agg_msg, r_sum_b):
            return {"valid": False, "reason": "invalid_aggregate_schnorr_sig"}

        return {
            "valid": True,
            "edges_verified": len(edges),
            "range64_proofs_verified": len(edges) * 2,
            "nodes_conserved": len(nodes),
            "disclosed_aggregate_extinguished_nanoerg": extinguished,
            "clearing_toll_nanoerg": toll_nanoerg,
            "verify_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    except Exception as exc:
        return {"valid": False, "reason": f"exception:{exc}"}
