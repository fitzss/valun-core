"""Comprehensive tests for cbor.py, schnorr.py, avl.py, real_bill.py, and fault_proofs.py."""

from __future__ import annotations

import hashlib
import pytest

from valun_core.avl import SCOREX_EMPTY_DIGEST_HEX, ScorexAvlTree
from valun_core.cbor import (
    CborError,
    RefKind,
    TypedRef33,
    blake2b256,
    cbor_decode,
    cbor_encode,
    domain_hash_cbor,
    jcs_encode,
)
from valun_core.fault_proofs import (
    FP01EquivocationProof,
    FP02RootSubstitutionProof,
    FP03ReplayMismatchProof,
    FP04OmissionProof,
    FP05DeadlineOrRedemptionProof,
    FaultVerdict,
    SignedAdmissionReceipt,
    SignedCheckpoint,
    verify_fault,
)
from valun_core.real_bill import (
    DeliveryClass,
    DeliveryReceipt,
    Facility,
    FacilityDrawTracker,
    GuaranteeBinding,
    MAX_3_WITNESS_ENVELOPE_BYTES,
    MAX_UNSIGNED_RECEIPT_BYTES,
    RealBillError,
    SignedReceiptEnvelope,
    VerificationProfile,
    WitnessAttestation,
    WitnessPolicy,
    compute_30_70_tranches,
    draw_nullifier,
    staged_expected_loss_bps,
)
from valun_core.schnorr import (
    KeyPair,
    N,
    _point_mul,
    basis_debt_key,
    basis_signing_message,
    compute_challenge,
    encode_point,
    is_ergoscript_positive_be32,
    schnorr_sign,
    schnorr_verify,
)


def test_cbor_deterministic_and_rejects_floats_and_noncanonical() -> None:
    obj = {2: b"\x01\x02", 0: "valun", 1: [10, -5, True, False, None]}
    enc = cbor_encode(obj)
    assert cbor_decode(enc) == obj
    # Canonical key sorting regardless of insertion order
    assert enc == cbor_encode({0: "valun", 1: [10, -5, True, False, None], 2: b"\x01\x02"})
    # Floats strictly rejected
    with pytest.raises(CborError):
        cbor_encode(1.5)
    with pytest.raises(CborError):
        cbor_decode(b"\xfb\x3f\xf0\x00\x00\x00\x00\x00\x00")
    # Non-canonical uint encoding rejected (23 encoded as 1-byte extra 0x18 0x17)
    with pytest.raises(CborError):
        cbor_decode(b"\x18\x17")
    # Duplicate map key rejected ({0: 1, 0: 2} -> 0xa2 0x00 0x01 0x00 0x02)
    with pytest.raises(CborError):
        cbor_decode(b"\xa2\x00\x01\x00\x02")
    # Unsorted map keys rejected ({1: 1, 0: 2} -> 0xa2 0x01 0x01 0x00 0x02)
    with pytest.raises(CborError):
        cbor_decode(b"\xa2\x01\x01\x00\x02")
    # JCS rejects floats
    assert jcs_encode({"b": "100", "a": 2}) == b'{"a":2,"b":"100"}'
    with pytest.raises(ValueError):
        jcs_encode({"x": 0.1})


def test_typed_ref33_prevents_eip4_box_token_aliasing() -> None:
    same_32 = blake2b256(b"same-genesis-input0")
    box_ref = TypedRef33(RefKind.BOX, same_32)
    trk_ref = TypedRef33(RefKind.TRACKER, same_32)
    res_ref = TypedRef33(RefKind.RESERVE, same_32)
    ch_ref = TypedRef33(RefKind.CHANNEL, same_32)
    assert len(box_ref.to_bytes()) == 33
    assert len({box_ref.to_bytes(), trk_ref.to_bytes(), res_ref.to_bytes(), ch_ref.to_bytes()}) == 4
    with pytest.raises(ValueError):
        TypedRef33.from_bytes(box_ref.to_bytes(), expected_kind=RefKind.TRACKER)


def test_schnorr_ergoscript_signed_bigint_compatibility() -> None:
    kp = KeyPair.from_seed(b"issuer-A")
    rx = KeyPair.from_seed(b"receiver-B")
    tracker_nft = blake2b256(b"tracker-nft-1")
    msg = basis_signing_message(kp.pubkey, rx.pubkey, 1_000_000_000, 1765500000000, tracker_nft)
    assert len(msg) == 80

    sig = kp.sign(msg)
    assert len(sig) == 65
    # Must pass BOTH ErgoScript signed-BigInt checks (top bit clear on z and e)
    assert is_ergoscript_positive_be32(sig[33:65])
    assert is_ergoscript_positive_be32(compute_challenge(sig[:33], msg, kp.pubkey))
    assert schnorr_verify(sig, msg, kp.pubkey)

    # 1-byte tamper fails
    tampered = bytearray(sig)
    tampered[40] ^= 0x01
    assert not schnorr_verify(bytes(tampered), msg, kp.pubkey)

    # Craft mathematically valid Schnorr signature with z[0] >= 0x80 and verify strict rejection
    s = int.from_bytes(kp.secret_bytes, "big")
    for k in range(1, 2000):
        a_bytes = encode_point(_point_mul(k))
        e_bytes = compute_challenge(a_bytes, msg, kp.pubkey)
        e = int.from_bytes(e_bytes, "big")
        z = (k + e * s) % N
        z_bytes = z.to_bytes(32, "big")
        if (z_bytes[0] & 0x80) != 0 and (e_bytes[0] & 0x80) == 0:
            bad_z_sig = a_bytes + z_bytes
            assert not schnorr_verify(bad_z_sig, msg, kp.pubkey)
            break
    else:
        pytest.fail("did not find bad-z test vector")

    # Multi-collateral token debtKey differs from ERG debtKey
    tok_id = blake2b256(b"use-token")
    assert basis_debt_key(kp.pubkey, rx.pubkey) != basis_debt_key(kp.pubkey, rx.pubkey, tok_id)


def test_scorex_avl_tree_empty_digest_insert_update_and_proofs() -> None:
    tree = ScorexAvlTree()
    assert tree.digest_hex() == SCOREX_EMPTY_DIGEST_HEX
    assert len(tree) == 0

    keys = [blake2b256(f"edge-{i}".encode()) for i in range(60)]
    for i, k in enumerate(keys):
        tree.insert(k, ((i + 1) * 1000).to_bytes(8, "big"))
    assert len(tree) == 60

    # Duplicate insert must fail; insert_or_update updates in place
    with pytest.raises(KeyError):
        tree.insert(keys[0], (9999).to_bytes(8, "big"))
    tree.insert_or_update(keys[0], (9999).to_bytes(8, "big"))
    assert int.from_bytes(tree.get(keys[0]), "big") == 9999

    # Inclusion proofs for all 60 keys verify against root digest; 1-byte tamper fails
    root = tree.digest()
    for k in keys:
        proof = tree.lookup_with_proof(k)
        assert proof.found
        assert proof.verify(root)
        bad_root = bytes([root[0] ^ 0xFF]) + root[1:]
        assert not proof.verify(bad_root)

    # Non-membership proofs verify cleanly
    missing_key = blake2b256(b"never-inserted-key")
    nm_proof = tree.lookup_with_proof(missing_key)
    assert not nm_proof.found
    assert nm_proof.verify(root)


def test_real_bill_30_70_staged_draws_nullifiers_and_guarantee_activation() -> None:
    buyer = KeyPair.from_seed(b"buyer")
    supplier = KeyPair.from_seed(b"supplier")
    house = KeyPair.from_seed(b"house")
    w1 = KeyPair.from_seed(b"w1")
    w2 = KeyPair.from_seed(b"w2")
    w3 = KeyPair.from_seed(b"w3")

    policy = WitnessPolicy(
        quorum_m=2,
        witness_pubkeys=(w1.pubkey, w2.pubkey, w3.pubkey),
        witness_domains=("ops-a.example", "ops-b.example", "ops-c.example"),
        require_buyer_final=True,
    )
    erg_asset = b"\x00" * 32
    base_fac = Facility(
        nonce=1,
        buyer_pubkey=buyer.pubkey,
        supplier_pubkey=supplier.pubkey,
        asset_id=erg_asset,
        face_ceiling=10_000,
        effective_at=1000,
        draw_deadline=5000,
        maturity=10000,
        contract_root=blake2b256(b"contract-spec"),
        witness_policy_hash=policy.policy_hash(),
    )
    assert compute_30_70_tranches(10_000) == (3_000, 7_000)

    # Non-circular valun-guarantee/2 binding (80% coverage = 8,000 max guarantee)
    gb_unsigned = GuaranteeBinding(
        house_pubkey=house.pubkey,
        facility_pre_hash=base_fac.pre_guarantee_hash(),
        coverage_bps=8_000,
        max_guarantee=8_000,
        premium_atoms=95,
        circuit_ref=TypedRef33(RefKind.RESERVE, blake2b256(b"circuit-1")),
    )
    gb = GuaranteeBinding(
        house_pubkey=gb_unsigned.house_pubkey,
        facility_pre_hash=gb_unsigned.facility_pre_hash,
        coverage_bps=gb_unsigned.coverage_bps,
        max_guarantee=gb_unsigned.max_guarantee,
        premium_atoms=gb_unsigned.premium_atoms,
        circuit_ref=gb_unsigned.circuit_ref,
        house_signature=house.sign(gb_unsigned.signing_digest()),
    )
    fac_with_g = Facility(
        nonce=base_fac.nonce,
        buyer_pubkey=base_fac.buyer_pubkey,
        supplier_pubkey=base_fac.supplier_pubkey,
        asset_id=base_fac.asset_id,
        face_ceiling=base_fac.face_ceiling,
        effective_at=base_fac.effective_at,
        draw_deadline=base_fac.draw_deadline,
        maturity=base_fac.maturity,
        contract_root=base_fac.contract_root,
        witness_policy_hash=base_fac.witness_policy_hash,
        guarantee_commitment=gb.commitment_hash(),
    )
    fid = fac_with_g.facility_id()
    signed_fac = Facility(
        nonce=fac_with_g.nonce,
        buyer_pubkey=fac_with_g.buyer_pubkey,
        supplier_pubkey=fac_with_g.supplier_pubkey,
        asset_id=fac_with_g.asset_id,
        face_ceiling=fac_with_g.face_ceiling,
        effective_at=fac_with_g.effective_at,
        draw_deadline=fac_with_g.draw_deadline,
        maturity=fac_with_g.maturity,
        contract_root=fac_with_g.contract_root,
        witness_policy_hash=fac_with_g.witness_policy_hash,
        guarantee_commitment=fac_with_g.guarantee_commitment,
        buyer_signature=buyer.sign(fid),
        supplier_signature=supplier.sign(fid),
    )

    tracker = FacilityDrawTracker(signed_fac, policy, guarantee=gb)
    assert tracker.guarantee_reserved == 8_000
    assert tracker.guarantee_active == 0

    def attest(kp: KeyPair, rid: bytes, ts: int) -> WitnessAttestation:
        sig = kp.sign(domain_hash_cbor("valun/attestation/1", [rid, ts]))
        return WitnessAttestation(kp.pubkey, ts, sig)

    # Tranche 0 (30% milestone) across compact receipt <= 768B / 3-witness <= 1,536B
    r0 = DeliveryReceipt(
        facility_id=fid,
        tranche=0,
        delivery_class=DeliveryClass.SOFTWARE_PATCH,
        predicate_root=blake2b256(b"p0"),
        input_root=blake2b256(b"in0"),
        environment_root=blake2b256(b"env0"),
        output_root=blake2b256(b"out0"),
        execution_trace_root=blake2b256(b"trace0"),
        evidence_manifest_root=blake2b256(b"ev0"),
        started_at=1100,
        completed_at=1200,
        evidence_expiry=50_000,
        contract_nonce=1,
        predecessor_receipt=None,
        verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
        passed=True,
    )
    assert len(r0.encode_unsigned()) <= MAX_UNSIGNED_RECEIPT_BYTES
    rid0 = r0.receipt_id()
    env0 = SignedReceiptEnvelope(r0, (attest(w1, rid0, 1210), attest(w2, rid0, 1215), attest(w3, rid0, 1220)))
    assert len(env0.encode()) <= MAX_3_WITNESS_ENVELOPE_BYTES

    n0, draw0, dg0 = tracker.execute_draw(env0, now_ts=1300)
    assert n0 == draw_nullifier(fid, 0)
    assert draw0 == 3_000
    assert dg0 == 2_400  # 80% of 3,000
    assert tracker.guarantee_active == 2_400 and tracker.guarantee_reserved == 5_600

    # Re-running with rotated witnesses on tranche 0 MUST be blocked by nullifier N_0
    env0_rot = SignedReceiptEnvelope(r0, (attest(w2, rid0, 1250), attest(w3, rid0, 1255)))
    with pytest.raises(RealBillError, match="duplicate draw"):
        tracker.execute_draw(env0_rot, now_ts=1310)

    # Tranche 1 (70% final) requires buyer acceptance signature
    r1 = DeliveryReceipt(
        facility_id=fid,
        tranche=1,
        delivery_class=DeliveryClass.SOFTWARE_PATCH,
        predicate_root=blake2b256(b"p1"),
        input_root=blake2b256(b"in1"),
        environment_root=blake2b256(b"env1"),
        output_root=blake2b256(b"out1"),
        execution_trace_root=blake2b256(b"trace1"),
        evidence_manifest_root=blake2b256(b"ev1"),
        started_at=1400,
        completed_at=1500,
        evidence_expiry=50_000,
        contract_nonce=1,
        predecessor_receipt=rid0,
        verification_profile=VerificationProfile.V4_BUYER_CONFIRMED,
        passed=True,
    )
    rid1 = r1.receipt_id()
    env1_no_buyer = SignedReceiptEnvelope(r1, (attest(w1, rid1, 1510), attest(w2, rid1, 1515)))
    with pytest.raises(RealBillError, match="buyer acceptance"):
        tracker.execute_draw(env1_no_buyer, now_ts=1600)

    buyer_sig = buyer.sign(domain_hash_cbor("valun/buyer-accept/1", [fid, rid1, 1]))
    env1 = SignedReceiptEnvelope(r1, (attest(w1, rid1, 1510), attest(w2, rid1, 1515)), buyer_sig)
    _, draw1, dg1 = tracker.execute_draw(env1, now_ts=1600)
    assert draw1 == 7_000 and dg1 == 5_600
    assert tracker.total_drawn == 10_000 and tracker.guarantee_active == 8_000 and tracker.guarantee_reserved == 0

    # Honest EL reduction check (35% holds only when early == late default hazard; 0% when all late)
    _, _, red_equal = staged_expected_loss_bps(500, 526)
    assert 3490 <= red_equal <= 3510
    _, _, red_late_only = staged_expected_loss_bps(0, 1000)
    assert red_late_only == 0


def test_fp01_through_fp05_stateless_fault_proofs() -> None:
    trk = KeyPair.from_seed(b"tracker-node")
    gen = blake2b256(b"genesis-1")

    def make_cp(epoch: int, digest33: bytes, jhash: bytes, phase: str = "COMMITMENT") -> SignedCheckpoint:
        unsigned = SignedCheckpoint(gen, trk.pubkey, epoch, phase, digest33, jhash, b"")
        return SignedCheckpoint(gen, trk.pubkey, epoch, phase, digest33, jhash, trk.sign(unsigned.signing_digest()))

    t0 = ScorexAvlTree()
    d0 = t0.digest()
    k1 = blake2b256(b"A->B")
    k2 = blake2b256(b"B->C")

    # FP-01: Equivocation
    cp1a = make_cp(1, d0, blake2b256(b"jA"))
    cp1b = make_cp(1, d0, blake2b256(b"jB"))
    assert verify_fault(FP01EquivocationProof(cp1a, cp1b)).verdict == FaultVerdict.VALID_MISCONDUCT
    assert verify_fault(FP01EquivocationProof(cp1a, cp1a)).verdict == FaultVerdict.INVALID

    # FP-02: On-chain root substitution vs unavailable INDETERMINATE
    wrong_root = bytes([d0[0] ^ 1]) + d0[1:]
    assert verify_fault(FP02RootSubstitutionProof(cp1a, wrong_root, 1, 12)).verdict == FaultVerdict.VALID_MISCONDUCT
    assert verify_fault(FP02RootSubstitutionProof(cp1a, d0, 1, 12)).verdict == FaultVerdict.INVALID
    assert verify_fault(FP02RootSubstitutionProof(cp1a, None, 1, 0)).verdict == FaultVerdict.INDETERMINATE

    # FP-03: Certified replay root mismatch
    parent_cp = make_cp(0, d0, blake2b256(b"empty"))
    updates = ((k1, (500).to_bytes(8, "big")),)
    jhash = domain_hash_cbor("valun/epoch-journal/1", [[k, v] for k, v in updates])
    t1 = ScorexAvlTree()
    t1.insert_or_update(k1, (500).to_bytes(8, "big"))
    honest_cp1 = make_cp(1, t1.digest(), jhash)
    lying_cp1 = make_cp(1, wrong_root, jhash)
    assert verify_fault(FP03ReplayMismatchProof((), parent_cp, updates, honest_cp1)).verdict == FaultVerdict.INVALID
    assert verify_fault(FP03ReplayMismatchProof((), parent_cp, updates, lying_cp1)).verdict == FaultVerdict.VALID_MISCONDUCT

    # FP-04: Admitted key omission & under-credit
    adm_omit_u = SignedAdmissionReceipt(gen, trk.pubkey, 1, k2, 200, b"")
    adm_omit = SignedAdmissionReceipt(gen, trk.pubkey, 1, k2, 200, trk.sign(adm_omit_u.signing_digest()))
    assert verify_fault(FP04OmissionProof(adm_omit, honest_cp1, t1.lookup_with_proof(k2))).verdict == FaultVerdict.VALID_MISCONDUCT

    adm_under_u = SignedAdmissionReceipt(gen, trk.pubkey, 1, k1, 800, b"")
    adm_under = SignedAdmissionReceipt(gen, trk.pubkey, 1, k1, 800, trk.sign(adm_under_u.signing_digest()))
    assert verify_fault(FP04OmissionProof(adm_under, honest_cp1, t1.lookup_with_proof(k1))).verdict == FaultVerdict.VALID_MISCONDUCT

    adm_ok_u = SignedAdmissionReceipt(gen, trk.pubkey, 1, k1, 500, b"")
    adm_ok = SignedAdmissionReceipt(gen, trk.pubkey, 1, k1, 500, trk.sign(adm_ok_u.signing_digest()))
    assert verify_fault(FP04OmissionProof(adm_ok, honest_cp1, t1.lookup_with_proof(k1))).verdict == FaultVerdict.INVALID

    # FP-05: Publication deadline miss & false redemption accounting
    assert verify_fault(
        FP05DeadlineOrRedemptionProof(
            mode="DEADLINE_MISS",
            tracker_pubkey=trk.pubkey,
            target_epoch=5,
            deadline_height=100_059,
            observed_header_height=100_060,
            observed_box_epoch=4,
            header_confirmations=12,
        )
    ).verdict == FaultVerdict.VALID_MISCONDUCT
    assert verify_fault(
        FP05DeadlineOrRedemptionProof(
            mode="DEADLINE_MISS",
            tracker_pubkey=trk.pubkey,
            target_epoch=5,
            deadline_height=100_059,
            observed_header_height=None,
            observed_box_epoch=None,
            header_confirmations=0,
        )
    ).verdict == FaultVerdict.INDETERMINATE

    from valun_core.fault_proofs import encode_redemption_claim_payload, redemption_claim_signing_digest

    # T3-02: Unbound arbitrary historical signature MUST NOT frame an honest tracker!
    unbound_payload = blake2b256(b"claim-500")
    unbound_sig = trk.sign(unbound_payload)
    assert verify_fault(
        FP05DeadlineOrRedemptionProof(
            mode="FALSE_REDEMPTION",
            tracker_pubkey=trk.pubkey,
            claimed_redemption_atoms=500,
            verified_onchain_payout_atoms=300,
            redemption_claim_sig=unbound_sig,
            redemption_claim_payload=unbound_payload,
        )
    ).verdict == FaultVerdict.INVALID

    # Properly domain-bound canonical CBOR RedemptionClaim validly proves misconduct
    payload = encode_redemption_claim_payload(
        tracker_pubkey=trk.pubkey,
        redemption_id=blake2b256(b"redemption-1"),
        claimed_redemption_atoms=500,
    )
    sig = trk.sign(redemption_claim_signing_digest(payload))
    assert verify_fault(
        FP05DeadlineOrRedemptionProof(
            mode="FALSE_REDEMPTION",
            tracker_pubkey=trk.pubkey,
            claimed_redemption_atoms=500,
            verified_onchain_payout_atoms=300,
            redemption_claim_sig=sig,
            redemption_claim_payload=payload,
        )
    ).verdict == FaultVerdict.VALID_MISCONDUCT
