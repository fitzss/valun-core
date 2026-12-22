"""Valun V15: Zero-Knowledge Dark-Pool Clearing, Homomorphic Pedersen Solvency,
Diffie-Hellman Stealth Addresses, Zcash-Style Viewing Keys, Chaum-Pedersen `proveDHTuple`
Selective-Disclosure Proofs, and 1-of-N Anonymous Acceptance House Ring Signatures.

Zero external runtime dependencies (pure Python stdlib + secp256k1 arithmetic).
Every algebraic primitive matches unmodified Ergo 6.0.8 Sigma L1 consensus (`v15_zk_dark_pool_bill.es`
and `v15_zk_solvency_vault.es`) byte-for-byte:
  - Generator G: canonical secp256k1 generator (0279be66...1798)
  - Generator H: Nothing-Up-My-Sleeve (NUMS) point derived deterministically via
                 `0x02 || sha256("valun/v15/pedersen-H/1:" || 0x02)`
                 = `024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53`
                 (discrete log log_G(H) is unknown to anyone on Earth -> binding & perfectly hiding).
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from typing import Any

from .cbor import blake2b256
from .schnorr import (
    G,
    N,
    KeyPair,
    Point,
    _nonce_aux_rand,
    _point_add,
    _point_mul,
    decode_point,
    encode_point,
    hedged_nonce_scalar,
    schnorr_sign,
    schnorr_verify,
    validate_pubkey,
)

# Deterministic NUMS Pedersen secondary generator H (counter = 2 on sha256("valun/v15/pedersen-H/1:" || i))
NUMS_H_DOMAIN = b"valun/v15/pedersen-H/1:"
NUMS_H_COUNTER = 2
NUMS_H_HEX = "024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"
NUMS_H_BYTES = bytes.fromhex(NUMS_H_HEX)
H_POINT: tuple[int, int] = decode_point(NUMS_H_BYTES)


def verify_nums_h() -> bool:
    """Verify NUMS generator H is reproducibly derived with zero trapdoor knowledge."""
    cand = b"\x02" + hashlib.sha256(NUMS_H_DOMAIN + bytes([NUMS_H_COUNTER])).digest()
    return cand == NUMS_H_BYTES and decode_point(cand) == H_POINT


def _rand_scalar() -> int:
    while True:
        s = int.from_bytes(os.urandom(32), "big") % N
        if 1 <= s < N:
            return s


def _hash_to_scalar_with_counter(domain: bytes, data: bytes) -> tuple[int, int]:
    for ctr in range(256):
        s = int.from_bytes(blake2b256(domain + bytes([ctr]) + data), "big") % N
        if 1 <= s < N:
            return s, ctr
    raise RuntimeError("failed to derive non-zero scalar")


def _hash_to_scalar(domain: bytes, data: bytes) -> int:
    s, _ = _hash_to_scalar_with_counter(domain, data)
    return s


def _point_neg(p: Point) -> Point:
    if p is None:
        return None
    from .schnorr import P

    return (p[0], (-p[1]) % P)


def _point_sub(p1: Point, p2: Point) -> Point:
    return _point_add(p1, _point_neg(p2))


# ---------------------------------------------------------------------------
# 1. Homomorphic Pedersen Commitments (`C = v*H + r*G`) & Zero-Knowledge Conservation
# ---------------------------------------------------------------------------


def pedersen_commit(value: int, blinding: int | None = None) -> tuple[bytes, int]:
    """Compute perfectly hiding, computationally binding Pedersen commitment `C = v*H + r*G`."""
    if value < 0 or value >= (1 << 63):
        raise ValueError(f"Pedersen value must be non-negative int64, got {value}")
    r = _rand_scalar() if blinding is None else (int(blinding) % N)
    if r == 0:
        raise ValueError("Pedersen blinding scalar must be non-zero mod N")
    v_h = _point_mul(value, H_POINT) if value > 0 else None
    r_g = _point_mul(r, G)
    c_pt = _point_add(v_h, r_g)
    if c_pt is None:
        raise ValueError("degenerate Pedersen commitment at infinity")
    return encode_point(c_pt), r


def pedersen_verify_opening(commitment33: bytes, value: int, blinding: int) -> bool:
    """Verify an explicit opening `(value, blinding)` matches Pedersen commitment `C`."""
    try:
        expected, _ = pedersen_commit(value, blinding)
        return expected == commitment33
    except Exception:
        return False


def pedersen_add(c1_33: bytes, c2_33: bytes) -> bytes:
    """Homomorphically add two Pedersen commitments: `C1 + C2 = (v1+v2)*H + (r1+r2)*G`."""
    p = _point_add(decode_point(c1_33), decode_point(c2_33))
    if p is None:
        raise ValueError("homomorphic sum reached infinity")
    return encode_point(p)


def pedersen_prove_conservation(
    *,
    v_in: int,
    r_in: int,
    outputs: list[tuple[int, int]],
    context_tag: bytes = b"valun/v15/conservation/1",
) -> dict[str, Any]:
    """Prove `sum(v_out) == v_in` in 100% zero knowledge via `C_in == sum(C_out) + deltaR` + Schnorr PoK(delta_r)."""
    c_in, _ = pedersen_commit(v_in, r_in)
    c_outs = [pedersen_commit(v, r)[0] for v, r in outputs]
    sum_v = sum(v for v, _ in outputs)
    if sum_v != v_in:
        raise ValueError(f"conservation violated: sum(outputs)={sum_v} != v_in={v_in}")
    sum_r = sum(r for _, r in outputs) % N
    delta_r = (r_in - sum_r) % N
    if delta_r == 0:
        raise ValueError("choose distinct blindings so delta_r != 0 mod N")
    delta_kp = KeyPair.from_secret(delta_r.to_bytes(32, "big"))
    msg = blake2b256(context_tag + c_in + b"".join(c_outs) + delta_kp.pubkey)
    sig65 = delta_kp.sign(msg)
    return {
        "c_in_hex": c_in.hex(),
        "c_outs_hex": [c.hex() for c in c_outs],
        "delta_r_point_hex": delta_kp.pubkey.hex(),
        "delta_r_scalar_int": delta_r,
        "proof_sig_hex": sig65.hex(),
        "context_tag_hex": context_tag.hex(),
    }


def pedersen_verify_conservation(proof: dict[str, Any]) -> bool:
    """Statelessly verify zero-knowledge Pedersen conservation without learning any values `v`."""
    try:
        c_in = bytes.fromhex(proof["c_in_hex"])
        c_outs = [bytes.fromhex(h) for h in proof["c_outs_hex"]]
        delta_pt = bytes.fromhex(proof["delta_r_point_hex"])
        sig65 = bytes.fromhex(proof["proof_sig_hex"])
        ctx = bytes.fromhex(proof["context_tag_hex"])
        if not c_outs:
            return False
        acc = decode_point(c_outs[0])
        for c in c_outs[1:]:
            acc = _point_add(acc, decode_point(c))
        rhs = _point_add(acc, decode_point(delta_pt))
        if rhs is None or encode_point(rhs) != c_in:
            return False
        msg = blake2b256(ctx + c_in + b"".join(c_outs) + delta_pt)
        return schnorr_verify(sig65, msg, delta_pt)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 2. Chaum-Pedersen Non-Interactive Zero-Knowledge `DHTuple` Proof
#    Proves `log_G(P) == log_R(S)` WITHOUT revealing secret scalar `view_sk`!
# ---------------------------------------------------------------------------


def prove_dh_tuple(
    *,
    secret_scalar: int,
    r_point33: bytes,
    domain: bytes = b"valun/v15/dh-tuple/1",
    aux_rand: bytes | None = None,
) -> dict[str, Any]:
    """Generate a non-interactive Chaum-Pedersen ZK proof that `(G, R, x*G, x*R)` is a valid DH tuple."""
    x = int(secret_scalar) % N
    if x == 0:
        raise ValueError("secret_scalar must be non-zero mod N")
    r_pt = decode_point(r_point33)
    r_point33 = bytes(r_point33)
    domain = bytes(domain)
    p_pt = _point_mul(x, G)
    s_pt = _point_mul(x, r_pt)
    assert p_pt is not None and s_pt is not None
    p33 = encode_point(p_pt)
    s33 = encode_point(s_pt)

    k = hedged_nonce_scalar(
        x.to_bytes(32, "big"), p33, domain + r_point33 + p33 + s33,
        domain=b"valun/v15/chaum-pedersen/1", aux_rand=aux_rand,
    )
    a1 = encode_point(_point_mul(k, G))
    a2 = encode_point(_point_mul(k, r_pt))
    e, ctr_used = _hash_to_scalar_with_counter(domain, r_point33 + p33 + s33 + a1 + a2)
    z = (k + e * x) % N
    return {
        "schema": "valun-chaum-pedersen-dht/1",
        "r_point_hex": r_point33.hex(),
        "p_view_hex": p33.hex(),
        "shared_s_hex": s33.hex(),
        "a1_hex": a1.hex(),
        "a2_hex": a2.hex(),
        "z_hex": z.to_bytes(32, "big").hex(),
        "domain_hex": domain.hex(),
        "fiat_shamir": {
            "curve": "secp256k1",
            "curve_order_n_hex": f"{N:064x}",
            "generator_g_hex": encode_point(G).hex(),
            "hash_function": "blake2b256 (BLAKE2b, digest_size=32)",
            "counter_byte": ctr_used,
            "challenge_e_hex": e.to_bytes(32, "big").hex(),
            "transcript_order": [
                "domain_bytes (from domain_hex)",
                "counter_u8 (1 byte, first 0..255 with 1 <= e < N)",
                "r_point (33B compressed SEC1)",
                "p_view (33B compressed SEC1)",
                "shared_s (33B compressed SEC1)",
                "a1 (33B compressed SEC1)",
                "a2 (33B compressed SEC1)",
            ],
            "challenge_formula": "e = int.from_bytes(blake2b256(domain || bytes([counter_byte]) || r_point || p_view || shared_s || a1 || a2), 'big') % N",
            "verification_equations": [
                "z * G == a1 + e * p_view",
                "z * r_point == a2 + e * shared_s",
            ],
        },
    }


def verify_dh_tuple(
    proof: dict[str, Any],
    *,
    expected_domain: bytes | None = b"valun/v15/dh-tuple/1",
) -> bool:
    """Verify Chaum-Pedersen `DHTuple(G, R, P_view, S)` proof in zero knowledge (never sees `view_sk`)."""
    try:
        r33 = bytes.fromhex(proof["r_point_hex"])
        p33 = bytes.fromhex(proof["p_view_hex"])
        s33 = bytes.fromhex(proof["shared_s_hex"])
        a1_33 = bytes.fromhex(proof["a1_hex"])
        a2_33 = bytes.fromhex(proof["a2_hex"])
        z_hex = str(proof["z_hex"])
        if len(z_hex) != 64:
            return False
        z = int.from_bytes(bytes.fromhex(z_hex), "big")
        dom = bytes.fromhex(proof["domain_hex"])
        # T3-05: Prevent cross-protocol domain confusion
        if expected_domain is not None and dom != expected_domain:
            return False
        if not (1 <= z < N):
            return False
        r_pt = decode_point(r33)
        p_pt = decode_point(p33)
        s_pt = decode_point(s33)
        a1_pt = decode_point(a1_33)
        a2_pt = decode_point(a2_33)
        e, ctr_used = _hash_to_scalar_with_counter(dom, r33 + p33 + s33 + a1_33 + a2_33)
        # T3-05: Cross-check fiat_shamir metadata if present so tampered metadata cannot slip through
        fs_meta = proof.get("fiat_shamir")
        if isinstance(fs_meta, dict):
            if "counter_byte" in fs_meta and int(fs_meta["counter_byte"]) != ctr_used:
                return False
            if "challenge_e_hex" in fs_meta and str(fs_meta["challenge_e_hex"]).lower() != e.to_bytes(32, "big").hex():
                return False
        lhs1 = _point_mul(z, G)
        rhs1 = _point_add(a1_pt, _point_mul(e, p_pt))
        lhs2 = _point_mul(z, r_pt)
        rhs2 = _point_add(a2_pt, _point_mul(e, s_pt))
        return lhs1 == rhs1 and lhs2 == rhs2
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 3. Diffie-Hellman Stealth One-Time Addresses + Zcash-Style Read-Only Viewing Keys
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StealthIdentity:
    """Dual-key Zcash/EIP-0017 institutional identity: cold Spend Key + read-only Viewing Key."""

    spend_kp: KeyPair
    view_kp: KeyPair

    @classmethod
    def generate(cls) -> StealthIdentity:
        return cls(spend_kp=KeyPair.generate(), view_kp=KeyPair.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> StealthIdentity:
        return cls(
            spend_kp=KeyPair.from_seed(seed, domain="valun/v15/stealth-spend/1"),
            view_kp=KeyPair.from_seed(seed, domain="valun/v15/stealth-view/1"),
        )

    def public_stealth_address(self) -> dict[str, str]:
        return {
            "spend_pubkey_hex": self.spend_kp.pubkey.hex(),
            "view_pubkey_hex": self.view_kp.pubkey.hex(),
        }

    def export_read_only_viewing_key(self) -> dict[str, str]:
        """Export Zcash-style read-only viewing key (can decrypt bills & audit, CANNOT spend!)."""
        return {
            "schema": "valun-v15-viewing-key/1",
            "spend_pubkey_hex": self.spend_kp.pubkey.hex(),
            "view_pubkey_hex": self.view_kp.pubkey.hex(),
            "view_secret_hex": self.view_kp.secret_bytes.hex(),
        }


def _note_stream_pad(shared_s33: bytes, length: int) -> bytes:
    if length < 0 or length > 65536:
        raise ValueError("viewing note length out of bounds (0..65536)")
    out = bytearray()
    ctr = 0
    while len(out) < length:
        # Preserve 1-byte counter for blocks 0..255 (100% compatible with live Mainnet 72B V15 bills),
        # and extend seamlessly to 4-byte counter for >8,192B payloads (T3-05: zero ValueError crash!)
        ctr_bytes = bytes([ctr]) if ctr < 256 else ctr.to_bytes(4, "big")
        out.extend(blake2b256(b"valun/v15/note-pad/1:" + shared_s33 + ctr_bytes))
        ctr += 1
    return bytes(out[:length])


ESCAPE_GRACE_BLOCKS = 2160


def timed_spec_hash(maturity_height: int, digest: bytes) -> bytes:
    """Immutable R8 for timed bills. Preserve 192 bits of the salted work digest."""
    if not 0 < maturity_height <= (1 << 31) - 1 - ESCAPE_GRACE_BLOCKS or len(digest) != 32:
        raise ValueError("unreachable maturity or invalid digest")
    return maturity_height.to_bytes(8, "big") + digest[:24]


def create_shielded_dark_pool_bill(
    *,
    recipient_spend_pubkey33: bytes,
    recipient_view_pubkey33: bytes,
    amount_nanoerg: int,
    work_spec: str,
    ring_pubkeys33: list[bytes] | None = None,
    maturity_height: int | None = None,
) -> dict[str, Any]:
    """Create a fully shielded V15 Dark-Pool Commercial Bill (unlinkable stealth key + Pedersen C + viewing note)."""
    validate_pubkey(recipient_spend_pubkey33)
    validate_pubkey(recipient_view_pubkey33)
    if amount_nanoerg <= 0 or amount_nanoerg >= (1 << 63):
        raise ValueError("amount_nanoerg must be positive int64")

    # Ephemeral ECDH keypair (e, R = e*G)
    ephem_kp = KeyPair.generate()
    e_scalar = int.from_bytes(ephem_kp.secret_bytes, "big")
    shared_pt = _point_mul(e_scalar, decode_point(recipient_view_pubkey33))
    assert shared_pt is not None
    shared_s33 = encode_point(shared_pt)

    # One-time unlinkable stealth beneficiary pubkey: P_one_time = H_scalar(S)*G + spend_pk
    tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
    one_time_pt = _point_add(_point_mul(tweak, G), decode_point(recipient_spend_pubkey33))
    assert one_time_pt is not None
    one_time_pk33 = encode_point(one_time_pt)

    # Pedersen commitment to hidden face value: C = v*H + r*G
    blinding_r = _rand_scalar()
    pedersen_c33, _ = pedersen_commit(amount_nanoerg, blinding_r)

    # Salted work-spec commitment (zero repo/client leakage on-chain)
    salt16 = os.urandom(16)
    salted_spec_hash = blake2b256(salt16 + work_spec.encode("utf-8"))

    if maturity_height is not None:
        salted_spec_hash = timed_spec_hash(maturity_height, salted_spec_hash)

    # Encrypted Viewing-Key Note Envelope:
    # Plaintext (72B): u64be(amount) || u256be(blinding_r) || salt16 || mac16(blake2b256(S || payload)[:16])
    payload56 = struct.pack(">Q", amount_nanoerg) + blinding_r.to_bytes(32, "big") + salt16
    mac16 = blake2b256(b"valun/v15/note-mac/1:" + shared_s33 + payload56)[:16]
    plain72 = payload56 + mac16
    pad72 = _note_stream_pad(shared_s33, len(plain72))
    encrypted_note = bytes(a ^ b for a, b in zip(plain72, pad72))

    # Optional 4-house acceptance ring (defaults to 4 deterministic independent houses)
    if ring_pubkeys33 is None:
        ring = [KeyPair.from_seed(f"valun/v15/ring-house/{i}".encode()).pubkey for i in range(4)]
    else:
        for pk in ring_pubkeys33:
            validate_pubkey(pk)
        ring = list(ring_pubkeys33)

    return {
        "schema": "valun-v15-dark-pool-bill/1",
        "public_onchain_box_registers": {
            "R4_ephemeral_pubkey_hex": ephem_kp.pubkey.hex(),
            "R5_stealth_one_time_pubkey_hex": one_time_pk33.hex(),
            "R6_pedersen_commitment_hex": pedersen_c33.hex(),
            "R7_acceptance_ring_pubkeys_hex": [pk.hex() for pk in ring],
            "R8_salted_spec_hash_hex": salted_spec_hash.hex(),
            "R9_encrypted_viewing_note_hex": encrypted_note.hex(),
        },
        "public_leakage_audit": {
            "amount_visible_onchain": False,
            "recipient_identity_visible_onchain": False,
            "work_spec_visible_onchain": False,
            "underwriting_house_identifiable_onchain": False,
        },
        "sender_private_witness": {
            "amount_nanoerg": amount_nanoerg,
            "blinding_r_hex": blinding_r.to_bytes(32, "big").hex(),
            "salt_hex": salt16.hex(),
            "shared_s_hex": shared_s33.hex(),
        },
    }


def decrypt_with_viewing_key(
    *,
    view_secret_bytes: bytes,
    spend_pubkey33: bytes,
    public_registers: dict[str, Any],
    expected_work_spec: str | None = None,
    expected_maturity_height: int | None = None,
) -> dict[str, Any]:
    """Zcash-style Read-Only Viewing Key decryption & full cryptographic verification (ZERO spend key needed!)."""
    view_sk = int.from_bytes(view_secret_bytes, "big") % N
    ephem_r33 = bytes.fromhex(public_registers["R4_ephemeral_pubkey_hex"])
    stealth_pk33 = bytes.fromhex(public_registers["R5_stealth_one_time_pubkey_hex"])
    pedersen_c33 = bytes.fromhex(public_registers["R6_pedersen_commitment_hex"])
    salted_spec_hash = bytes.fromhex(public_registers["R8_salted_spec_hash_hex"])
    encrypted_note = bytes.fromhex(public_registers["R9_encrypted_viewing_note_hex"])

    shared_pt = _point_mul(view_sk, decode_point(ephem_r33))
    assert shared_pt is not None
    shared_s33 = encode_point(shared_pt)

    # Verify one-time stealth pubkey belongs to this recipient
    tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
    expected_stealth = encode_point(_point_add(_point_mul(tweak, G), decode_point(spend_pubkey33)))
    if expected_stealth != stealth_pk33:
        return {"ok": False, "belongs_to_viewing_key": False, "reason": "stealth pubkey mismatch"}

    # Decrypt 72-byte viewing note and verify MAC + Pedersen commitment opening!
    pad72 = _note_stream_pad(shared_s33, len(encrypted_note))
    plain = bytes(a ^ b for a, b in zip(encrypted_note, pad72))
    if len(plain) != 72:
        return {"ok": False, "belongs_to_viewing_key": False, "reason": "invalid note length"}
    payload56, mac16 = plain[:56], plain[56:]
    expected_mac = blake2b256(b"valun/v15/note-mac/1:" + shared_s33 + payload56)[:16]
    if mac16 != expected_mac:
        return {"ok": False, "belongs_to_viewing_key": False, "reason": "note MAC mismatch"}

    amount = struct.unpack(">Q", payload56[:8])[0]
    blinding_r = int.from_bytes(payload56[8:40], "big")
    salt16 = payload56[40:56]
    pedersen_ok = pedersen_verify_opening(pedersen_c33, amount, blinding_r)
    spec_match = None
    if expected_work_spec is not None:
        expected = blake2b256(salt16 + expected_work_spec.encode("utf-8"))
        if expected_maturity_height is not None:
            expected = timed_spec_hash(expected_maturity_height, expected)
        spec_match = expected == salted_spec_hash

    return {
        "ok": pedersen_ok,
        "belongs_to_viewing_key": True,
        "pedersen_commitment_verified": pedersen_ok,
        "amount_nanoerg": amount,
        "blinding_r_hex": blinding_r.to_bytes(32, "big").hex(),
        "salt_hex": salt16.hex(),
        "work_spec_matches": spec_match,
        "shared_s_hex": shared_s33.hex(),
    }


def recover_stealth_spend_keypair(
    *,
    spend_secret_bytes: bytes,
    view_secret_bytes: bytes,
    ephemeral_r33: bytes,
) -> KeyPair:
    """Recover the exact one-time secp256k1 private key controlling `R5_stealth_one_time_pubkey`."""
    spend_sk = int.from_bytes(spend_secret_bytes, "big") % N
    view_sk = int.from_bytes(view_secret_bytes, "big") % N
    shared_pt = _point_mul(view_sk, decode_point(ephemeral_r33))
    assert shared_pt is not None
    tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", encode_point(shared_pt))
    one_time_sk = (spend_sk + tweak) % N
    return KeyPair.from_secret(one_time_sk.to_bytes(32, "big"))


def create_selective_disclosure_audit_cert(
    *,
    view_secret_bytes: bytes,
    spend_pubkey33: bytes,
    public_registers: dict[str, Any],
) -> dict[str, Any]:
    """Generate a single-bill Selective-Disclosure Audit Certificate via Chaum-Pedersen `DHTuple` (NEVER exposes `view_sk`!)."""
    dec = decrypt_with_viewing_key(
        view_secret_bytes=view_secret_bytes,
        spend_pubkey33=spend_pubkey33,
        public_registers=public_registers,
    )
    if not dec.get("ok"):
        raise ValueError(f"cannot generate audit cert: {dec.get('reason')}")
    view_sk = int.from_bytes(view_secret_bytes, "big") % N
    ephem_r33 = bytes.fromhex(public_registers["R4_ephemeral_pubkey_hex"])
    dht_proof = prove_dh_tuple(secret_scalar=view_sk, r_point33=ephem_r33)
    return {
        "schema": "valun-v15-selective-disclosure-audit/1",
        "auditor_note": "Verifies exact hidden bill amount & ownership for THIS bill ONLY without exposing master viewing key.",
        "spend_pubkey_hex": spend_pubkey33.hex(),
        "public_registers": public_registers,
        "dht_proof": dht_proof,
        "disclosed_amount_nanoerg": dec["amount_nanoerg"],
        "disclosed_blinding_r_hex": dec["blinding_r_hex"],
    }


def verify_selective_disclosure_audit_cert(
    cert: dict[str, Any],
    *,
    expected_view_pubkey33: bytes | None = None,
) -> bool:
    """Statelessly verify a single-bill Selective-Disclosure Audit Certificate (needs ZERO secret keys!)."""
    try:
        pub_regs = cert["public_registers"]
        dht = cert["dht_proof"]
        if dht["r_point_hex"] != pub_regs["R4_ephemeral_pubkey_hex"]:
            return False
        if expected_view_pubkey33 is not None and bytes.fromhex(str(dht["p_view_hex"])) != expected_view_pubkey33:
            return False
        if not verify_dh_tuple(dht, expected_domain=b"valun/v15/dh-tuple/1"):
            return False
        shared_s33 = bytes.fromhex(dht["shared_s_hex"])
        spend_pk33 = bytes.fromhex(cert["spend_pubkey_hex"])
        tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
        expected_stealth = encode_point(_point_add(_point_mul(tweak, G), decode_point(spend_pk33)))
        if expected_stealth != bytes.fromhex(pub_regs["R5_stealth_one_time_pubkey_hex"]):
            return False
        enc = bytes.fromhex(pub_regs["R9_encrypted_viewing_note_hex"])
        pad = _note_stream_pad(shared_s33, len(enc))
        plain = bytes(a ^ b for a, b in zip(enc, pad))
        if len(plain) != 72:
            return False
        payload56, mac16 = plain[:56], plain[56:]
        if blake2b256(b"valun/v15/note-mac/1:" + shared_s33 + payload56)[:16] != mac16:
            return False
        amount = struct.unpack(">Q", payload56[:8])[0]
        blinding_r = int.from_bytes(payload56[8:40], "big")
        if amount != int(cert["disclosed_amount_nanoerg"]):
            return False
        # T3-05: Enforce disclosed_blinding_r_hex strictly matches decrypted blinding_r!
        if str(cert.get("disclosed_blinding_r_hex", "")).lower() != blinding_r.to_bytes(32, "big").hex():
            return False
        return pedersen_verify_opening(bytes.fromhex(pub_regs["R6_pedersen_commitment_hex"]), amount, blinding_r)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 4. 1-of-N Anonymous Acceptance House Ring Signature (CDS Schnorr OR-Proof)
# ---------------------------------------------------------------------------


def ring_sign_1_of_n(
    *, signer_kp: KeyPair, ring_pubkeys33: list[bytes], message: bytes, aux_rand: bytes | None = None
) -> dict[str, Any]:
    """Cramer-Damgard-Schoenmakers 1-of-N zero-knowledge Schnorr ring signature (hides which house signed!)."""
    ring_pubkeys33 = list(ring_pubkeys33)
    message = bytes(message)
    n = len(ring_pubkeys33)
    if n < 2:
        raise ValueError("ring must have >= 2 members")
    # T3-01: Reject duplicate ring pubkeys & validate all points
    for pk in ring_pubkeys33:
        validate_pubkey(pk)
    if len(set(ring_pubkeys33)) != n:
        raise ValueError("ring pubkeys must be strictly distinct")
    try:
        signer_idx = ring_pubkeys33.index(signer_kp.pubkey)
    except ValueError as exc:
        raise ValueError("signer pubkey not in ring") from exc

    ring_bytes = b"".join(ring_pubkeys33)
    statement = blake2b256(ring_bytes)
    aux_rand = _nonce_aux_rand(aux_rand)

    def ring_scalar(role: bytes, index: int, attempt: int) -> int:
        return hedged_nonce_scalar(
            signer_kp.secret_bytes, signer_kp.pubkey, message,
            domain=b"valun/v15/ring-or/2/" + role, aux_rand=aux_rand,
            salt=statement + struct.pack(">II", index, attempt),
        )

    for attempt in range(256):
        k_real = ring_scalar(b"real", signer_idx, attempt)
        a_points: list[bytes | None] = [None] * n
        e_vals: list[int] = [0] * n
        z_vals: list[int] = [0] * n

        # Simulate proofs for all decoy houses j != signer_idx
        for j in range(n):
            if j == signer_idx:
                continue
            e_j = ring_scalar(b"sim-e", j, attempt)
            z_j = ring_scalar(b"sim-z", j, attempt)
            aj = _point_sub(_point_mul(z_j, G), _point_mul(e_j, decode_point(ring_pubkeys33[j])))
            assert aj is not None
            a_points[j] = encode_point(aj)
            e_vals[j] = e_j
            z_vals[j] = z_j

        # Real commitment for signer_idx
        a_real = _point_mul(k_real, G)
        assert a_real is not None
        a_points[signer_idx] = encode_point(a_real)

        # T3-01: Length-framed Fiat-Shamir transcript prevents ring/message/commitment boundary collisions!
        fs_payload = (
            struct.pack(">I", n)
            + ring_bytes
            + struct.pack(">I", len(message))
            + message
            + b"".join(a_points)  # type: ignore[arg-type]
        )
        e_total = _hash_to_scalar(b"valun/v15/ring-or/2", fs_payload)
        e_real = (e_total - sum(e_vals)) % N
        sk = int.from_bytes(signer_kp.secret_bytes, "big")
        z_real = (k_real + e_real * sk) % N
        if 1 <= e_real < N and 1 <= z_real < N:
            e_vals[signer_idx] = e_real
            z_vals[signer_idx] = z_real
            break
    else:
        raise RuntimeError("failed to derive nonzero ring response")

    return {
        "schema": "valun-v15-cds-ring-1ofn/2",
        "ring_size": n,
        "ring_pubkeys_hex": [pk.hex() for pk in ring_pubkeys33],
        "message_hex": message.hex(),
        "challenges_hex": [e.to_bytes(32, "big").hex() for e in e_vals],
        "responses_hex": [z.to_bytes(32, "big").hex() for z in z_vals],
    }


def ring_verify_1_of_n(sig: dict[str, Any]) -> bool:
    """Verify a 1-of-N CDS zero-knowledge ring signature without learning which member signed (T3-01 hardened)."""
    try:
        raw_ring_hex = sig["ring_pubkeys_hex"]
        raw_e_hex = sig["challenges_hex"]
        raw_z_hex = sig["responses_hex"]
        ring = [bytes.fromhex(str(h)) for h in raw_ring_hex]
        msg = bytes.fromhex(str(sig["message_hex"]))
        n = len(ring)
        if n < 2 or len(raw_e_hex) != n or len(raw_z_hex) != n:
            return False
        if int(sig.get("ring_size", n)) != n:
            return False
        # T3-01: Distinct valid pubkeys only
        for pk in ring:
            validate_pubkey(pk)
        if len(set(ring)) != n:
            return False
        # T3-01: Canonical 32-byte scalars strictly in [1, N-1] (eliminates unbounded m*N malleability & zero challenges!)
        e_vals: list[int] = []
        z_vals: list[int] = []
        for eh, zh in zip(raw_e_hex, raw_z_hex):
            es = str(eh).strip()
            zs = str(zh).strip()
            if len(es) != 64 or len(zs) != 64:
                return False
            eb = bytes.fromhex(es)
            zb = bytes.fromhex(zs)
            ev = int.from_bytes(eb, "big")
            zv = int.from_bytes(zb, "big")
            if not (1 <= ev < N) or not (1 <= zv < N):
                return False
            e_vals.append(ev)
            z_vals.append(zv)
        a_points: list[bytes] = []
        for j in range(n):
            aj = _point_sub(_point_mul(z_vals[j], G), _point_mul(e_vals[j], decode_point(ring[j])))
            if aj is None:
                return False
            a_points.append(encode_point(aj))
        fs_payload = (
            struct.pack(">I", n)
            + b"".join(ring)
            + struct.pack(">I", len(msg))
            + msg
            + b"".join(a_points)
        )
        e_total = _hash_to_scalar(b"valun/v15/ring-or/2", fs_payload)
        return (sum(e_vals) % N) == e_total
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 5. Dark-Pool Aggregate Solvency Proof (Public Solvency, Zero Customer Leakage!)
# ---------------------------------------------------------------------------


def prove_dark_pool_solvency(
    *,
    reserve_nanoerg: int,
    min_reserve_floor_nanoerg: int,
    shielded_bills: list[tuple[int, int]],
) -> dict[str, Any]:
    """Prove `reserve >= sum(hidden_bills) + floor` via homomorphic Pedersen sum + per-bill 64-bit range proofs (T3-03)."""
    from .zk_range_and_clearing import prove_pedersen_range64

    if not shielded_bills:
        raise ValueError("need at least 1 shielded bill")
    bill_commitments: list[bytes] = []
    bill_range_proofs: list[dict[str, Any]] = []
    for v, r in shielded_bills:
        if not (0 <= int(v) < (1 << 64)):
            raise ValueError(f"bill value {v} outside non-negative 64-bit range [0, 2^64)")
        c_i, r_i = pedersen_commit(int(v), int(r))
        rp_i = prove_pedersen_range64(value=int(v), blinding=r_i)
        bill_commitments.append(c_i)
        bill_range_proofs.append(rp_i)
    total_liab = sum(int(v) for v, _ in shielded_bills)
    total_r = sum(int(r) for _, r in shielded_bills) % N
    if total_r == 0:
        raise ValueError("degenerate aggregate blinding == 0")
    if reserve_nanoerg < total_liab + min_reserve_floor_nanoerg:
        raise ValueError(
            f"INSOLVENT: reserve {reserve_nanoerg} < total_liabilities {total_liab} + floor {min_reserve_floor_nanoerg}"
        )
    agg_c, _ = pedersen_commit(total_liab, total_r)
    r_kp = KeyPair.from_secret(total_r.to_bytes(32, "big"))
    msg = blake2b256(
        b"valun/v15/dark-pool-solvency/1"
        + struct.pack(">QQQ", reserve_nanoerg, min_reserve_floor_nanoerg, total_liab)
        + agg_c
        + r_kp.pubkey
    )
    sig65 = r_kp.sign(msg)
    return {
        "schema": "valun-v15-dark-pool-solvency/2",
        "bill_count": len(bill_commitments),
        "individual_bill_commitments_hex": [c.hex() for c in bill_commitments],
        "individual_bill_range_proofs": bill_range_proofs,
        "aggregate_liability_commitment_hex": agg_c.hex(),
        "reserve_nanoerg": reserve_nanoerg,
        "min_reserve_floor_nanoerg": min_reserve_floor_nanoerg,
        "disclosed_aggregate_liabilities_nanoerg": total_liab,
        "surplus_equity_nanoerg": reserve_nanoerg - total_liab,
        "solvency_ratio_bps": (reserve_nanoerg * 10_000) // max(1, total_liab),
        "r_total_point_hex": r_kp.pubkey.hex(),
        "solvency_proof_sig_hex": sig65.hex(),
    }


def verify_dark_pool_solvency(proof: dict[str, Any]) -> bool:
    """Statelessly verify Dark-Pool Bank Solvency: per-bill 64-bit range proofs + homomorphic sum <= reserve (T3-03)."""
    from .zk_range_and_clearing import RANGE64_DOMAIN, verify_pedersen_range64

    try:
        reserve = int(proof["reserve_nanoerg"])
        floor = int(proof["min_reserve_floor_nanoerg"])
        total_liab = int(proof["disclosed_aggregate_liabilities_nanoerg"])
        if reserve < total_liab + floor or total_liab < 0:
            return False
        commits_hex = [str(h).lower() for h in proof["individual_bill_commitments_hex"]]
        commits = [bytes.fromhex(h) for h in commits_hex]
        agg_c = bytes.fromhex(proof["aggregate_liability_commitment_hex"])
        r_pt = bytes.fromhex(proof["r_total_point_hex"])
        sig65 = bytes.fromhex(proof["solvency_proof_sig_hex"])
        if not commits:
            return False
        range_proofs = proof.get("individual_bill_range_proofs")
        if not isinstance(range_proofs, list) or len(range_proofs) != len(commits):
            return False
        # 1. Fast (<1ms) homomorphic Pedersen sum + Schnorr PoK(r_total) checks BEFORE the 64-bit range loop (NEW-04)
        acc = decode_point(commits[0])
        for c in commits[1:]:
            acc = _point_add(acc, decode_point(c))
        if acc is None or encode_point(acc) != agg_c:
            return False
        lhs = _point_add(_point_mul(total_liab, H_POINT) if total_liab > 0 else None, decode_point(r_pt))
        if lhs is None or encode_point(lhs) != agg_c:
            return False
        msg = blake2b256(
            b"valun/v15/dark-pool-solvency/1"
            + struct.pack(">QQQ", reserve, floor, total_liab)
            + agg_c
            + r_pt
        )
        if not schnorr_verify(sig65, msg, r_pt):
            return False
        # 2. T3-03: Require verified non-negative 64-bit Pedersen range proof for EVERY individual bill commitment!
        # Blocks appending fake negative-wrap (-L mod N)*H bills to forge solvency!
        for c_hex, rp in zip(commits_hex, range_proofs):
            if not isinstance(rp, dict):
                return False
            if str(rp.get("commitment_hex", "")).lower() != c_hex:
                return False
            if str(rp.get("nums_h_hex", "")).lower() != NUMS_H_HEX:
                return False
            if str(rp.get("context_tag_hex", "")).lower() != RANGE64_DOMAIN.hex():
                return False
            if not verify_pedersen_range64(rp):
                return False
        return True
    except Exception:
        return False
