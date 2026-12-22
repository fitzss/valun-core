"""Valun v1.1 FaFROST Adaptive Threshold, Identifiable Abort & Blind Warrant Tests.

Covers:
  1. 2-Round Commit-Reveal Feldman + ECDH Blinding DKG (229 B openings & legacy 131 B compat),
     strict role separation (`ROLE_HOT = 0x01`, `ROLE_RECEIPT = 0x02`, `ROLE_WARRANT = 0x03`).
  2. Round-2 pairwise share masking (+/- mu_{a,b}(sid)) across all profiles
     (`receipt`, `bip340`, `dlog`, `cand`, `issue24`, shifted-CAND adaptor) with 0 B wire delta.
  3. All 5 Byzantine sabotage vectors (`bad_share`, `bad_pairwise_mask`, `silent_withhold`,
     `fake_accusation_frame_up`, `frozen_rng_splice`) emitting verified `TraitorFraudCertificate`s
     with 0% false-positive honest blame and 100% automatic 2-of-2 cluster recovery.
  4. V100-FINAL-HIGH-01 cross-domain reflection immunity under BOTH FaFROST `Coordinator`
     and `FaFrostCandCoordinator` (including identity-signed Byzantine reflection -> 2-round IA).
  5. FaFROST 4-bit comb Jacobian speedup verification.
  6. Unlinkable blind threshold warrants (`valun_core.blind_warrant`, `ROLE_WARRANT = 0x03`):
     64 B BIP-340 verification, 0 B L1 delta, anti-ROS 1-active-session lock, quota enforcement,
     FROST `ROLE_WARRANT` keyshare binding, and dual-bijection unlinkability proof.
  7. Pure Python stdlib AST verification across `frost_threshold.py`, `taproot_adaptor.py`,
     and `blind_warrant.py`.
"""

from __future__ import annotations

import ast
import pathlib
import sys
import time
from contextlib import ExitStack
from dataclasses import replace

import pytest

from valun_core import blind_warrant as bw
from valun_core import ergo_sigma_prover as sigma
from valun_core import frost_threshold as f
from valun_core import schnorr
from valun_core import taproot as btc
from valun_core import taproot_adaptor as ta
from valun_core.cbor import blake2b256 as H
from valun_core.schnorr import N


def _lbl(tag: str) -> bytes:
    return H(f"v110-fafrost/{tag}".encode())


def _sk(tag: str) -> int:
    return int.from_bytes(_lbl(tag), "big") % (N - 1) + 1


def _be32(x: int) -> bytes:
    return int(x).to_bytes(32, "big")


def _build_fafrost_cluster(role: int, tag: str) -> tuple[f.DKGContext, dict[int, bytes], list[f.KeyShare]]:
    id_secrets = {i: _be32(_sk(f"{tag}/id/{i}")) for i in f.IDS}
    roster = tuple(
        f.Domain(
            i,
            f._pub(int.from_bytes(id_secrets[i], "big")),
            _lbl(f"{tag}/quote/{i}"),
            f._pub(_sk(f"{tag}/chan/{i}")),
        )
        for i in f.IDS
    )
    ctx = f.DKGContext(
        network=_lbl(f"{tag}/net"),
        vault_nft=_lbl(f"{tag}/nft"),
        policy_digest=_lbl(f"{tag}/policy"),
        epoch=1,
        role=role,
        ceremony_nonce=_lbl(f"{tag}/ceremony/{role}"),
        roster=roster,
    )
    ceremony = f.Ceremony(ctx)
    dealers = {i: f.FaFrostDealer(ctx, i) for i in f.IDS}
    for i, d in dealers.items():
        ceremony.commit(i, d.seal)
    for i, d in dealers.items():
        op = d.reveal(ceremony)
        assert len(op) == 229
        ceremony.open(i, op)
    shares = [
        ceremony.receive(i, {j: dealers[j].evaluation(ceremony, i) for j in f.IDS})
        for i in f.IDS
    ]
    return ctx, id_secrets, shares


def _make_proposal(ctx: f.DKGContext, msg: bytes, *, slot: int = 0, profile: bytes | None = None) -> f.Proposal:
    return f.Proposal(
        network=ctx.network,
        vault_nft=ctx.vault_nft,
        epoch=ctx.epoch,
        slot=slot,
        parent_box_id=H(f"v110-parent/{slot}".encode()),
        parent_root=f._pub(10 + slot),
        next_root=f._pub(20 + slot),
        policy_hash=ctx.policy_digest,
        journal_hash=H(f"v110-journal/{slot}".encode()),
        unsigned_tx_hash=H(msg),
        profile=profile,
    )


def _advance_slot(
    journals: list[f.NonceJournal],
    prev_prop: f.Proposal,
    ctx: f.DKGContext,
    next_msg: bytes,
    slot: int,
    *,
    profile: bytes | None = None,
) -> f.Proposal:
    succ = H(f"v110-succ/{slot}/{next_msg!r}".encode())
    spend = f.ConfirmedSpend(prev_prop, succ)
    for j in journals:
        j.reconcile_l1_confirmed_parent(prev_prop, lambda *_, sp=spend: sp)
    return replace(
        _make_proposal(ctx, next_msg, slot=slot, profile=profile),
        parent_box_id=succ,
        parent_root=prev_prop.next_root,
    )


# ---------------------------------------------------------------------------
# 1. FaFROST 2-Round Feldman + ECDH Blinding DKG & Role Separation
# ---------------------------------------------------------------------------


def test_fafrost_dkg_229b_ecdh_pairwise_keys_and_downgrade_rejection():
    ctx, _, shares = _build_fafrost_cluster(f.ROLE_HOT, "dkg-229b")
    group = shares[0].group
    assert len(group.blinding_keys) == 3 and len(set(group.blinding_keys)) == 3
    for s in shares:
        assert s.blinding_secret is not None
        assert f._pub(s.blinding_secret) == group.blinding_keys[s.id - 1]
        assert set(s.pairwise_keys.keys()) == {p for p in f.IDS if p != s.id}
        for peer_id, pw_key in s.pairwise_keys.items():
            assert len(pw_key) == 32
            assert shares[peer_id - 1].pairwise_keys[s.id] == pw_key
            assert shares[peer_id - 1].pairwise_points[s.id] == s.pairwise_points[peer_id]
    assert len({shares[0].pairwise_keys[2], shares[0].pairwise_keys[3], shares[1].pairwise_keys[3]}) == 3

    # Mixed 229B + legacy 131B openings in the same ceremony must fail closed (anti-downgrade).
    cer = f.Ceremony(ctx)
    d1 = f.FaFrostDealer(ctx, 1)
    d2 = f.Dealer(ctx, 2, pairwise_blinding=False)
    d3 = f.FaFrostDealer(ctx, 3)
    for d in (d1, d2, d3):
        cer.commit(d.id, d.seal)
    cer.open(1, d1.reveal(cer))
    with pytest.raises(f.DomainFault, match="inconsistent opening length"):
        cer.open(2, d2.reveal(cer))

    # Bad blinding PoK fails closed and faults the offending dealer.
    cer2 = f.Ceremony(ctx)
    dealers2 = {i: f.FaFrostDealer(ctx, i) for i in f.IDS}
    bad_op = dealers2[1]._opening[:-1] + bytes([dealers2[1]._opening[-1] ^ 1])
    bad_seal = f.opening_seal(ctx.digest, 1, bad_op)
    cer2.commit(1, bad_seal)
    cer2.commit(2, dealers2[2].seal)
    cer2.commit(3, dealers2[3].seal)
    with pytest.raises(f.DomainFault, match="blinding PoK"):
        cer2.open(1, bad_op)


def test_role_warrant_strict_separation():
    assert f.ROLE_HOT == 0x01 and f.ROLE_RECEIPT == 0x02 and f.ROLE_WARRANT == 0x03
    ctx_w, id_sk_w, shares_w = _build_fafrost_cluster(f.ROLE_WARRANT, "role-warrant")
    ctx_h, id_sk_h, shares_h = _build_fafrost_cluster(f.ROLE_HOT, "role-hot")
    ctx_r, id_sk_r, shares_r = _build_fafrost_cluster(f.ROLE_RECEIPT, "role-receipt")
    msg32 = H(b"strict-role-check")

    with ExitStack() as stack:
        jw = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        jh = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        jr = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        pw = _make_proposal(ctx_w, msg32)
        ph = _make_proposal(ctx_h, msg32)
        pr = _make_proposal(ctx_r, msg32)
        for j_list, prop in ((jw, pw), (jh, ph), (jr, pr)):
            for j in j_list:
                j.initialize_parent(prop)
        cw = f.Coordinator([f.Signer(shares_w[i - 1], jw[i - 1], id_sk_w[i]) for i in f.IDS])
        ch = f.Coordinator([f.Signer(shares_h[i - 1], jh[i - 1], id_sk_h[i]) for i in f.IDS])
        cr = f.Coordinator([f.Signer(shares_r[i - 1], jr[i - 1], id_sk_r[i]) for i in f.IDS])

        # ROLE_WARRANT must never sign hot or receipt profiles.
        with pytest.raises(ValueError, match="wrong role"):
            cw.sign_dlog(pw, msg32)
        with pytest.raises(ValueError, match="wrong role"):
            cw.sign_receipt(pw)
        with pytest.raises(ValueError, match="wrong role"):
            cw.sign_bip340(pw, msg32)

        # ROLE_HOT and ROLE_RECEIPT must never sign warrant profile or bind to blind_warrant.
        req_w_hot = f.Request(ph, b"warrant", msg32, b"", H(b"s1"), (1, 2))
        with pytest.raises(ValueError, match="wrong role"):
            req_w_hot.validate(ch.group)
        req_w_rec = f.Request(pr, b"warrant", msg32, b"", H(b"s2"), (1, 2))
        with pytest.raises(ValueError, match="wrong role"):
            req_w_rec.validate(cr.group)
        with pytest.raises(ValueError, match="ROLE_WARRANT"):
            bw.from_frost_keyshare(shares_h[0])
        with pytest.raises(ValueError, match="ROLE_WARRANT"):
            bw.from_frost_keyshare(shares_r[0])

        # ROLE_WARRANT signs 65 B Blake2b-256 ErgoScript-Schnorr warrants cleanly via Coordinator.sign_warrant!
        sp_w = cw.sign_warrant(pw, msg32, pair=(1, 2))
        assert len(sp_w.proof) == 65
        assert f.verify_warrant(cw.group.key, msg32, sp_w.proof)
        assert schnorr.schnorr_verify(sp_w.proof, msg32, cw.group.key)

        # Valid ROLE_WARRANT KeyShares bind directly into blind_warrant.EnclaveWarrantSigner preserving exact key!
        w_signers = [bw.from_frost_keyshare(s) for s in shares_w]
        assert w_signers[0].group.pubkey_compressed33 == shares_w[0].group.key
        for s in w_signers:
            s.configure_quota("merchant-w", "AP2", max_warrants=64, max_nanoerg=2_000_000_000)
        claim = bw.WarrantClaim(
            warrant_id=H(b"w-id-1"),
            claimant_pk=f._pub(991),
            predicate_hash=H(b"pred-1"),
            amount_nanoerg=10_000_000,
            vault_nft_id=ctx_w.vault_nft,
            expiry_height=1_945_000,
        )
        res = bw.issue_blind_threshold_warrant(
            [w_signers[0], w_signers[2]],
            claim,
            session_id=H(b"w-sess-1"),
            merchant_id="merchant-w",
            rail="AP2",
        )
        assert len(res.signature65) == 65
        assert len(res.warrant_wire178) == 178
        assert bw.ergo_schnorr_verify(res.group_pubkey_compressed33, res.message, res.signature65)
        assert schnorr.schnorr_verify(res.signature65, res.message, res.group_pubkey_compressed33)


# ---------------------------------------------------------------------------
# 2. Pairwise Masked Signing Across All Profiles & 0 B Wire Parity
# ---------------------------------------------------------------------------


def test_fafrost_pairwise_masked_all_profiles_zero_byte_parity_and_ia_guard():
    ctx_hot, id_hot, shares_hot = _build_fafrost_cluster(f.ROLE_HOT, "profiles-hot")
    ctx_rec, id_rec, shares_rec = _build_fafrost_cluster(f.ROLE_RECEIPT, "profiles-rec")
    group_hot = shares_hot[0].group
    group_rec = shares_rec[0].group

    with ExitStack() as stack:
        j_hot = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        j_rec = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        s_hot = [f.Signer(shares_hot[i - 1], j_hot[i - 1], id_hot[i]) for i in f.IDS]
        s_rec = [f.Signer(shares_rec[i - 1], j_rec[i - 1], id_rec[i]) for i in f.IDS]
        c_hot = f.Coordinator(s_hot)
        c_rec = f.Coordinator(s_rec)

        # Profile 1: receipt (65 B)
        p_rec = _make_proposal(ctx_rec, b"receipt-tx", slot=0)
        for j in j_rec:
            j.initialize_parent(p_rec)
        sp_rec = c_rec.sign_receipt(p_rec, pair=(1, 2))
        assert len(sp_rec.proof) == 65
        assert f.verify_receipt(group_rec.key, p_rec.wire(), sp_rec.proof)
        assert schnorr.schnorr_verify(sp_rec.proof, p_rec.wire(), group_rec.key)
        assert not sp_rec.session.verify_partial(1, int(sp_rec.partials[0]))
        assert not sp_rec.session.verify_partial(2, int(sp_rec.partials[1]))
        assert c_rec.ia_runs == 0

        # Guarded IA challenge: honest enclaves MUST refuse IA opening on valid aggregate transcripts!
        valid_challenge = f.IAChallenge(
            sid=sp_rec.session.request.sid(group_rec),
            request=sp_rec.session.request,
            rows=sp_rec.session.rows,
            share_a=int(sp_rec.partials[0]),
            sig_a=sp_rec.partials[0].signature,
            share_b=int(sp_rec.partials[1]),
            sig_b=sp_rec.partials[1].signature,
        )
        with pytest.raises(ValueError, match="refusing IA opening on valid aggregate"):
            s_rec[0].ia_commit(valid_challenge)

        # Profile 2: bip340 (64 B)
        msg32 = H(b"bip340-msg")
        p0 = _make_proposal(ctx_hot, msg32, slot=0)
        for j in j_hot:
            j.initialize_parent(p0)
        sp_bip = c_hot.sign_bip340(p0, msg32, pair=(1, 2))
        assert len(sp_bip.proof) == 64
        assert f.verify_bip340(group_hot.key[1:], msg32, sp_bip.proof)
        assert btc.bip340_verify(group_hot.key[1:], msg32, sp_bip.proof)
        assert not sp_bip.session.verify_partial(1, int(sp_bip.partials[0]))
        assert not sp_bip.session.verify_partial(2, int(sp_bip.partials[1]))

        # Profile 3: dlog (56 B)
        msg_dlog = b"ergo-dlog-bytes"
        p1 = _advance_slot(j_hot, p0, ctx_hot, msg_dlog, slot=1)
        sp_dlog = c_hot.sign_dlog(p1, msg_dlog, pair=(1, 3))
        assert len(sp_dlog.proof) == 56
        assert f.verify_dlog(group_hot.key, msg_dlog, sp_dlog.proof)
        assert sigma.verify_dlog_sigma(group_hot.key, msg_dlog, sp_dlog.proof)
        assert not sp_dlog.session.verify_partial(1, int(sp_dlog.partials[0]))
        assert not sp_dlog.session.verify_partial(3, int(sp_dlog.partials[1]))

        # Profile 4: cand (88 B)
        msg_cand = b"ergo-cand-bytes"
        p2 = _advance_slot(j_hot, p1, ctx_hot, msg_cand, slot=2)
        sp_cand = c_hot.sign_cand(p2, msg_cand, 4242, pair=(2, 3))
        assert len(sp_cand.proof) == 88
        assert f.verify_cand(f._pub(4242), group_hot.key, msg_cand, sp_cand.proof)
        assert sigma.verify_cand_dlog_sigma([f._pub(4242), group_hot.key], msg_cand, sp_cand.proof)
        assert not sp_cand.session.verify_partial(2, int(sp_cand.partials[0]))
        assert not sp_cand.session.verify_partial(3, int(sp_cand.partials[1]))

        # Profile 5: issue24 (2200 B for k=1)
        batch = f.Issuance.prepare([(f.UNIT * 7, 555)], allow_below_equilibrium_floor=True)
        msg_v20 = b"ergo-v20-issue24-bytes"
        p3 = _advance_slot(j_hot, p2, ctx_hot, msg_v20, slot=3)
        sp_v20 = c_hot.sign_issuance(p3, msg_v20, batch, pair=(1, 2))
        assert len(sp_v20.proof) == 2200
        assert f.verify_issuance(batch.statement, group_hot.key, msg_v20, sp_v20.proof)
        assert not sp_v20.session.verify_partial(1, int(sp_v20.partials[0]))
        assert not sp_v20.session.verify_partial(2, int(sp_v20.partials[1]))
        assert c_hot.ia_runs == 0

        # Profile 6: shifted-CAND adaptor pre-sign via FaFrostCandCoordinator (88 B, 0 B delta)
        msg_adaptor = b"ergo-shifted-cand-adaptor-bytes"
        p4 = _advance_slot(j_hot, p3, ctx_hot, msg_adaptor, slot=4)
        cand_signers = [ta.FaFrostCandSigner(shares_hot[i - 1], j_hot[i - 1], id_hot[i]) for i in f.IDS]
        cand_coord = ta.FaFrostCandCoordinator(cand_signers)
        t_secret = 98765
        t_point = f._pub(t_secret)
        sibling_sk = _be32(121212)
        keys = (group_hot.key, f._pub(121212))
        pre88 = ta.fafrost_cand_pre_sign(cand_coord, p4, msg_adaptor, t_point, sibling_sk, pair=(1, 3))
        assert len(pre88) == 88 and cand_coord.ia_runs == 0
        assert ta.cand_pre_verify(keys, msg_adaptor, t_point, pre88)
        completed = ta.cand_complete(keys, msg_adaptor, t_point, pre88, t_secret)
        assert len(completed) == 88 and sigma.verify_cand_dlog_sigma(keys, msg_adaptor, completed)
        assert ta.cand_extract(keys, msg_adaptor, t_point, pre88, completed) == t_secret


# ---------------------------------------------------------------------------
# 3. All 5 Byzantine Sabotage Vectors -> Verified TraitorFraudCertificates
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vector",
    [
        "bad_share",
        "bad_pairwise_mask",
        "silent_withhold",
        "fake_accusation_frame_up",
        "frozen_rng_splice",
    ],
)
@pytest.mark.parametrize("saboteur", [1, 2, 3])
def test_fafrost_all_5_byzantine_vectors_pin_traitor_and_recover(vector, saboteur):
    honest = tuple(i for i in f.IDS if i != saboteur)
    ctx, id_sk, shares = _build_fafrost_cluster(f.ROLE_HOT, f"byz-{vector}-{saboteur}")
    group = shares[0].group
    msg = f"byz-tx-{vector}-{saboteur}".encode()
    prop = _make_proposal(ctx, msg, slot=0)

    if vector == "fake_accusation_frame_up":
        preferred_pair = honest
    else:
        partner = honest[0]
        preferred_pair = (min(saboteur, partner), max(saboteur, partner))

    with ExitStack() as stack:
        journals = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        for j in journals:
            j.initialize_parent(prop)
        signers = [f.Signer(shares[i - 1], journals[i - 1], id_sk[i]) for i in f.IDS]
        target = signers[saboteur - 1]

        if vector == "bad_share":
            orig_resp = target.respond

            def bad_share_resp(req, rows):
                z_ok = orig_resp(req, rows)
                return target.sign_share_value(req, (int(z_ok) + 99991) % N)

            target.respond = bad_share_resp

        elif vector == "bad_pairwise_mask":
            orig_resp = target.respond
            orig_ia_reveal = target.ia_reveal

            def bad_mask_resp(req, rows):
                z_ok = orig_resp(req, rows)
                return target.sign_share_value(req, (int(z_ok) + 777777) % N)

            def forged_ia_reveal(challenge, seals):
                real_open = orig_ia_reveal(challenge, seals)
                return target.sign_ia_opening(replace(real_open, shared_point=f._pub(88888)))

            target.respond = bad_mask_resp
            target.ia_reveal = forged_ia_reveal

        elif vector == "silent_withhold":
            def withhold_resp(req, rows):
                raise TimeoutError("simulated enclave drop")

            target.respond = withhold_resp

        elif vector == "fake_accusation_frame_up":
            def lying_observe(req, row):
                sid = req.sid(group)
                fake_proof = f.ReplayFraudProof(
                    offender_id=row.id,
                    sid_a=H(b"fake-prior-sid"),
                    row_a=row,
                    sid_b=sid,
                    row_b=row,
                )
                acc_sig = target.sign_accusation(sid, row)
                raise f.NonceReuse(
                    "forged accusation",
                    fake_proof,
                    accuser_id=target.id,
                    accusation_signature=acc_sig,
                )

            target.observe = lying_observe

        elif vector == "frozen_rng_splice":
            prior_req = f.Request(prop, b"dlog", msg, b"", H(b"prior-frozen-session"), preferred_pair)
            p_rows = {pid: signers[pid - 1].commit(prior_req) for pid in preferred_pair}
            prior_row = p_rows[saboteur]
            for pid, prow in p_rows.items():
                for idx_o in f.IDS:
                    if idx_o != pid:
                        signers[idx_o - 1].observe(prior_req, prow)
            for pid in preferred_pair:
                signers[pid - 1].abort(prior_req)

            def spliced_commit(req):
                flipped_hiding = bytes([prior_row.binding[0] ^ 1]) + prior_row.binding[1:]
                spliced = f.Commitment(target.id, flipped_hiding, f._pub(88123))
                signed_spliced = target.sign_commitment_row(req.sid(group), spliced)
                target._pending[req.sid(group)] = (req, signed_spliced, 1, 1)
                return signed_spliced

            target.commit = spliced_commit

        coord = f.Coordinator(signers)
        signed = coord.sign_dlog(prop, msg, pair=preferred_pair)

        assert coord.quarantined == frozenset({saboteur})
        assert not (coord.quarantined & set(honest))
        assert signed.signers == honest
        assert f.verify_dlog(group.key, msg, signed.proof)

        if vector == "silent_withhold":
            # Transport/liveness timeouts record local telemetry, never a public TraitorFraudCertificate.
            assert len(coord.fraud_certificates) == 0
            assert len(coord.transport_faults) >= 1
            tf = coord.transport_faults[-1]
            assert tf.kind == f.TraitorKind.SILENT_WITHHOLD
            assert tf.domain_id == saboteur
            assert tf.stage == "round2_respond"
        else:
            assert len(coord.fraud_certificates) >= 1
            cert = coord.fraud_certificates[-1]
            assert cert.traitor_id == saboteur
            assert f.verify_traitor_fraud_certificate(group, cert)
            if cert.kind in (
                f.TraitorKind.BAD_MASKED_SHARE,
                f.TraitorKind.FORGED_PAIRWISE_MASK,
                f.TraitorKind.NONCE_REPLAY_SPLICE,
            ):
                # Non-repudiable cryptographic blame certificates reject ANY honest domain substitution!
                for honest_id in honest:
                    assert not f.verify_traitor_fraud_certificate(group, replace(cert, traitor_id=honest_id))
            elif cert.kind == f.TraitorKind.FALSE_ACCUSATION:
                assert cert.accused_id is not None and cert.accused_row is not None
                assert len(cert.accusation_signature) == 65
                assert not f.verify_traitor_fraud_certificate(group, replace(cert, traitor_id=cert.accused_id))
                for honest_id in honest:
                    assert not f.verify_traitor_fraud_certificate(group, replace(cert, traitor_id=honest_id))
                assert not f.verify_traitor_fraud_certificate(group, replace(cert, accusation_signature=b""))
                assert not f.verify_traitor_fraud_certificate(group, replace(cert, accusation_signature=bytes(65)))
                assert not f.verify_traitor_fraud_certificate(
                    group, replace(cert, accused_row=replace(cert.accused_row, signature=bytes(65)))
                )


def test_v110_wa_med01_public_verify_traitor_fraud_certificate_rejects_unsigned_blame():
    """Close V110-WA-MED-01: standalone verify_traitor_fraud_certificate strictly requires a valid
    cryptographic signature under group.context.domain(cert.traitor_id).identity_key for EVERY cert."""
    ctx, id_sk, shares = _build_fafrost_cluster(f.ROLE_HOT, "med01-unsigned-blame")
    group = shares[0].group
    msg = b"med01-tx"
    prop = _make_proposal(ctx, msg, slot=0)
    req = f.Request(prop, b"dlog", msg, b"", H(b"med01-salt"), (1, 2))
    sid = req.sid(group)

    with ExitStack() as stack:
        journals = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        for j in journals:
            j.initialize_parent(prop)
        s1, s2, s3 = [f.Signer(shares[i - 1], journals[i - 1], id_sk[i]) for i in f.IDS]
        row1 = s1.commit(req)
        row2 = s2.commit(req)
        s1.abort(req)
        s2.abort(req)

        # 1. Fabricated SILENT_WITHHOLD against Honest Domain 2 MUST FAIL CLOSED!
        for stage in ("round1_commit", "round1_observe", "round2_respond"):
            fake_withhold = f.TraitorFraudCertificate(
                kind=f.TraitorKind.SILENT_WITHHOLD,
                traitor_id=2,
                sid=sid,
                request=req,
                stage=stage,
            )
            assert f.verify_traitor_fraud_certificate(group, fake_withhold) is False

        # 2. Fabricated INVALID_COMMITMENT against Honest Domain 2 (None or forged unsigned row) MUST FAIL CLOSED!
        for bad_row in (None, f.Commitment(2, f._pub(111), f._pub(222), bytes(65))):
            fake_invalid_comm = f.TraitorFraudCertificate(
                kind=f.TraitorKind.INVALID_COMMITMENT,
                traitor_id=2,
                sid=sid,
                request=req,
                accused_row=bad_row,
                stage="round1_commit",
            )
            assert f.verify_traitor_fraud_certificate(group, fake_invalid_comm) is False

        # 3. Fabricated UNAUTHENTICATED_RESPONSE against Honest Domain 2 MUST FAIL CLOSED!
        for bad_share, bad_sig in ((None, b""), (12345, b""), (12345, bytes(65))):
            fake_unauth = f.TraitorFraudCertificate(
                kind=f.TraitorKind.UNAUTHENTICATED_RESPONSE,
                traitor_id=2,
                sid=sid,
                request=req,
                rows=(row1, row2),
                offending_share=bad_share,
                offending_share_sig=bad_sig,
                stage="round2_respond",
            )
            assert f.verify_traitor_fraud_certificate(group, fake_unauth) is False

        # 4. Byzantine Domain 1 attempting to fabricate FALSE_ACCUSATION blaming Honest Domain 2
        # using ONLY id_sk_1 (unsigned, zero sig, or signed by Domain 1 instead of Domain 2) MUST FAIL CLOSED!
        sig_by_domain1 = s1.sign_accusation(sid, row1)
        for bad_acc_sig in (b"", bytes(65), sig_by_domain1):
            forged_false_acc = f.TraitorFraudCertificate(
                kind=f.TraitorKind.FALSE_ACCUSATION,
                traitor_id=2,
                sid=sid,
                request=req,
                accused_id=1,
                accused_row=row1,
                accusation_signature=bad_acc_sig,
                stage="observer_replay_claim",
            )
            assert f.verify_traitor_fraud_certificate(group, forged_false_acc) is False

        # 5. Unsigned lying observer in-protocol STILL gets quarantined as transport_fault & cluster recovers!
        class UnsignedLyingObserver:
            def __init__(self, inner: f.Signer):
                self._inner, self.group, self.id = inner, inner.group, inner.id

            def commit(self, r):
                return self._inner.commit(r)

            def observe(self, r, row):
                raise f.NonceReuse("unsigned bogus accusation")

            def respond(self, r, rows):
                return self._inner.respond(r, rows)

            def abort(self, r):
                return self._inner.abort(r)

        coord = f.Coordinator([s1, s2, UnsignedLyingObserver(s3)])
        sp = coord.sign_dlog(prop, msg, pair=(1, 2))
        assert coord.quarantined == frozenset({3})
        assert len(coord.fraud_certificates) == 0
        assert len(coord.transport_faults) == 1
        assert coord.transport_faults[0].kind == f.TraitorKind.FALSE_ACCUSATION
        assert coord.transport_faults[0].domain_id == 3
        assert f.verify_dlog(group.key, msg, sp.proof)


# ---------------------------------------------------------------------------
# 4. V100-FINAL-HIGH-01 Cross-Domain Reflection Immunity Under FaFROST + IA
# ---------------------------------------------------------------------------


def test_v100_final_high01_fafrost_coordinator_signed_reflection_pins_only_byzantine():
    """Byzantine domain 1 reflects honest domain 2's D_2 AND signs a forged Round-2 masked share.
    Per-domain NonceJournal prevents false accusation of {2, 3}, then 2-round IA pins ONLY {1}."""
    ctx, id_sk, shares = _build_fafrost_cluster(f.ROLE_HOT, "high01-fafrost")
    group = shares[0].group
    p1 = _make_proposal(ctx, b"high01-s1", slot=0)

    with ExitStack() as stack:
        journals = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        for j in journals:
            j.initialize_parent(p1)
        s_init = [f.Signer(shares[i - 1], journals[i - 1], id_sk[i]) for i in f.IDS]
        sp1 = f.Coordinator(s_init).sign_dlog(p1, b"high01-s1", pair=(1, 2))
        stolen_d2 = sp1.session.rows[1].hiding
        assert sp1.session.rows[1].id == 2
        assert all(stolen_d2[1:] in j.consumed_x_coords for j in journals)

        p2 = _advance_slot(journals, p1, ctx, b"high01-s2", slot=1)
        s1, s2, s3 = [f.Signer(shares[i - 1], journals[i - 1], id_sk[i]) for i in f.IDS]
        ctr = iter(range(710, 730))

        class SignedReflectingDomain1:
            def __init__(self, inner: f.Signer):
                self._inner, self.group, self.id = inner, inner.group, inner.id

            def commit(self, req: f.Request) -> f.Commitment:
                sid = req.sid(self.group)
                row = f.Commitment(1, stolen_d2, f._pub(next(ctr)))
                return self._inner.sign_commitment_row(sid, row)

            def observe(self, req: f.Request, row: f.Commitment) -> None:
                return None

            def respond(self, req: f.Request, rows: f.Rows) -> f.AuthenticatedShare:
                # Signs bad share with valid id_sk_1 to force full 2-round Chaum-Pedersen DLEQ IA!
                return self._inner.sign_share_value(req, 123456789)

            def abort(self, req: f.Request) -> None:
                self._inner.abort(req)

            def ia_commit(self, challenge: f.IAChallenge) -> f.IASeal:
                raise TimeoutError("traitor refuses IA")

            def ia_reveal(self, challenge: f.IAChallenge, seals) -> f.IAMaskOpening:
                raise TimeoutError("traitor refuses IA")

        coord2 = f.Coordinator([SignedReflectingDomain1(s1), s2, s3])
        sp2 = coord2.sign_dlog(p2, b"high01-s2", pair=(1, 2))
        assert coord2.ia_runs == 1
        assert coord2.quarantined == frozenset({1})
        assert sp2.signers == (2, 3)
        assert f.verify_dlog(group.key, b"high01-s2", sp2.proof)
        cert = coord2.fraud_certificates[-1]
        assert cert.kind == f.TraitorKind.BAD_MASKED_SHARE and cert.traitor_id == 1
        assert f.verify_traitor_fraud_certificate(group, cert)


def test_v100_final_high01_fafrost_cand_coordinator_signed_reflection_and_ia():
    """Same V100-FINAL-HIGH-01 + 2-round IA test on FaFrostCandCoordinator (shifted CAND adaptor)."""
    ctx, id_sk, shares = _build_fafrost_cluster(f.ROLE_HOT, "high01-fafrost-cand")
    group = shares[0].group
    msg1 = b"cand-high01-session-1"
    msg2 = b"cand-high01-session-2"
    p1 = _make_proposal(ctx, msg1, slot=0)
    t_secret = 424242
    t_point = f._pub(t_secret)
    sibling_sk = _be32(515151)
    keys = (group.key, f._pub(515151))

    with ExitStack() as stack:
        journals = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
        for j in journals:
            j.initialize_parent(p1)
        s1_a, s2_a, s3_a = [ta.FaFrostCandSigner(shares[i - 1], journals[i - 1], id_sk[i]) for i in f.IDS]
        aux1 = ta._FROST_TAG + t_point + keys[1] + f._pub(333)
        req1 = f.Request(p1, b"cand", msg1, aux1, _be32(101), (1, 2))
        row1 = s1_a.commit(req1)
        row2 = s2_a.commit(req1)
        for row in (row1, row2):
            for signer in (s1_a, s2_a, s3_a):
                if signer.id != row.id:
                    signer.observe(req1, row)
        s1_a.abort(req1)
        s2_a.abort(req1)
        stolen_d2 = row2.hiding
        assert all(stolen_d2[1:] in j.consumed_x_coords for j in journals)

        p2 = _advance_slot(journals, p1, ctx, msg2, slot=1)
        s1, s2, s3 = [ta.FaFrostCandSigner(shares[i - 1], journals[i - 1], id_sk[i]) for i in f.IDS]
        ctr = iter(range(810, 830))

        class SignedReflectingCandDomain1:
            def __init__(self, inner: ta.FaFrostCandSigner):
                self._inner, self.group, self.id = inner, inner.group, inner.id

            def commit(self, req: f.Request) -> f.Commitment:
                sid = req.sid(self.group)
                row = f.Commitment(1, stolen_d2, f._pub(next(ctr)))
                return self._inner.sign_commitment_row(sid, row)

            def observe(self, req: f.Request, row: f.Commitment) -> None:
                return None

            def respond(self, req: f.Request, rows: f.Rows) -> f.AuthenticatedShare:
                return self._inner.sign_share_value(req, 987654321)

            def abort(self, req: f.Request) -> None:
                self._inner.abort(req)

            def ia_commit(self, challenge: f.IAChallenge) -> f.IASeal:
                raise TimeoutError("traitor refuses IA")

            def ia_reveal(self, challenge: f.IAChallenge, seals) -> f.IAMaskOpening:
                raise TimeoutError("traitor refuses IA")

        coord = ta.FaFrostCandCoordinator([SignedReflectingCandDomain1(s1), s2, s3])
        pre = ta.fafrost_cand_pre_sign(coord, p2, msg2, t_point, sibling_sk, pair=(1, 2))
        assert coord.ia_runs == 1
        assert coord.quarantined == frozenset({1})
        assert len(coord.fraud_certificates) == 1
        cert = coord.fraud_certificates[0]
        assert cert.kind == f.TraitorKind.BAD_MASKED_SHARE and cert.traitor_id == 1
        assert f.verify_traitor_fraud_certificate(group, cert)
        assert ta.cand_pre_verify(keys, msg2, t_point, pre)
        proof = ta.cand_complete(keys, msg2, t_point, pre, t_secret)
        assert sigma.verify_cand_dlog_sigma(keys, msg2, proof)
        assert ta.cand_extract(keys, msg2, t_point, pre, proof) == t_secret


# ---------------------------------------------------------------------------
# 5. FaFROST Speedup Benchmark (4-Bit Comb Jacobian vs Affine Baseline)
# ---------------------------------------------------------------------------


def test_fafrost_jacobian_speedup_over_affine_schnorr_baseline(monkeypatch):
    ctx, id_sk, shares = _build_fafrost_cluster(f.ROLE_HOT, "bench-speedup")
    # Warm fixed-base comb table before timing
    f._mul(7)

    def run_sessions(n_sessions: int, *, use_affine: bool) -> float:
        with monkeypatch.context() as mp:
            if use_affine:
                mp.setattr(f, "schnorr_sign", schnorr.schnorr_sign)
                mp.setattr(f, "schnorr_verify", schnorr.schnorr_verify)
            with ExitStack() as stack:
                journals = [stack.enter_context(f.NonceJournal(":memory:")) for _ in f.IDS]
                signers = [f.Signer(shares[i - 1], journals[i - 1], id_sk[i]) for i in f.IDS]
                coord = f.Coordinator(signers)
                prop = _make_proposal(ctx, b"bench-0", slot=0)
                for j in journals:
                    j.initialize_parent(prop)
                t0 = time.perf_counter_ns()
                for idx in range(n_sessions):
                    msg = f"bench-{idx}".encode()
                    if idx > 0:
                        prop = _advance_slot(journals, prop, ctx, msg, slot=idx)
                    sp = coord.sign_dlog(prop, msg, pair=((1, 2), (1, 3), (2, 3))[idx % 3])
                    assert len(sp.proof) == 56
                return (time.perf_counter_ns() - t0) / 1e6

    n_runs = 6
    # Discard one warmup pair so the timed samples are less sensitive to cache fill.
    run_sessions(n_runs, use_affine=True)
    run_sessions(n_runs, use_affine=False)
    samples = []
    for _ in range(5):
        baseline_ms = run_sessions(n_runs, use_affine=True)
        fafrost_ms = run_sessions(n_runs, use_affine=False)
        samples.append((baseline_ms / fafrost_ms, fafrost_ms, baseline_ms))
    samples.sort()
    speedup, fafrost_ms, baseline_ms = samples[2]
    assert speedup >= 3.0, f"expected >= 3x FaFROST Jacobian speedup, got {speedup:.2f}x ({fafrost_ms:.1f}ms vs {baseline_ms:.1f}ms)"


# ---------------------------------------------------------------------------
# 6. Blind Threshold Warrants (`ROLE_WARRANT = 0x03`, `0 B` L1 Delta, Anti-ROS)
# ---------------------------------------------------------------------------


def test_blind_warrant_zero_delta_anti_ros_and_unlinkability(tmp_path):
    from valun_core import surety_kernel as sk_mod

    assert not hasattr(bw, "_compile_sidecar_slot3_ergotree_template")
    l1 = bw.verify_l1_zero_byte_delta()
    assert l1["role"] == f.ROLE_WARRANT == 0x03
    assert l1["contract"] == "v20_mod_predicate_claim.es"
    assert l1["single_signer_ergotree_bytes"] == 2477
    assert l1["ergotree_byte_delta"] == 0
    assert l1["witness_byte_delta"] == 0
    assert l1["signature_bytes"] == 65
    assert l1["warrant_wire_bytes"] == 178
    assert l1["ergoscript_slot3_verified"] is True

    group, signers = bw.run_threshold_dkg(seed=b"test-anti-ros-seed")
    assert group.role == f.ROLE_WARRANT
    for rail in bw.SUPPORTED_RAILS:
        for s in signers.values():
            s.configure_quota("merchant-alpha", rail, max_warrants=128, max_nanoerg=5_000_000_000)

    # Anti-ROS 1-active-session lock: opening a second concurrent session must fail closed!
    s1 = signers[1]
    sess_a = H(b"ros-session-a")
    sess_b = H(b"ros-session-b")
    s1.commit_nonce(session_id=sess_a, merchant_id="merchant-alpha", rail="x402", amount_nanoerg=10_000_000)
    with pytest.raises(ValueError, match="ConcurrentSessionError"):
        s1.commit_nonce(session_id=sess_b, merchant_id="merchant-alpha", rail="x402", amount_nanoerg=10_000_000)
    # Aborting clears the active slot while permanently burning sess_a against replay!
    s1.abort_pending(sess_a)
    with pytest.raises(ValueError, match="NonceReuseError"):
        s1.commit_nonce(session_id=sess_a, merchant_id="merchant-alpha", rail="x402", amount_nanoerg=10_000_000)

    # Amount mismatch between Round 1 and Round 2 fails closed!
    d1, e1 = s1.commit_nonce(session_id=sess_b, merchant_id="merchant-alpha", rail="x402", amount_nanoerg=10_000_000)
    d2, e2 = signers[2].commit_nonce(session_id=sess_b, merchant_id="merchant-alpha", rail="x402", amount_nanoerg=10_000_000)
    with pytest.raises(ValueError, match="amount_nanoerg changed"):
        s1.sign_blind_challenge(
            session_id=sess_b,
            amount_nanoerg=20_000_000,
            e_blind=12345,
            signer_commitments={1: (d1, e1), 2: (d2, e2)},
        )
    signers[2].abort_pending(sess_b)

    # Round-2 self-commitment tampering MUST fail closed (closing V110-WA-HIGH-02 self-commitment bug)!
    sess_tamper = H(b"ros-session-self-tamper")
    td1, te1 = s1.commit_nonce(session_id=sess_tamper, merchant_id="merchant-alpha", rail="x402", amount_nanoerg=10_000_000)
    td2, te2 = signers[2].commit_nonce(session_id=sess_tamper, merchant_id="merchant-alpha", rail="x402", amount_nanoerg=10_000_000)
    forged_d1 = f._pub(999911)
    assert forged_d1 != td1
    with pytest.raises(ValueError, match="SelfCommitmentMismatchError"):
        s1.sign_blind_challenge(
            session_id=sess_tamper,
            amount_nanoerg=10_000_000,
            e_blind=12345,
            signer_commitments={1: (forged_d1, te1), 2: (td2, te2)},
        )
    signers[2].abort_pending(sess_tamper)

    # 2-of-3 across all 3 pairs & rails -> exact 65 B Blake2b-256 Sidecar Slot 3 + 178 B wire!
    vault_nft = b"\x31" * 32
    for idx, (pair, rail) in enumerate([((1, 2), "AP2"), ((1, 3), "x402"), ((2, 3), "MPP")]):
        claimant_pk = f._pub(500 + idx)
        w_id = H(f"warrant-{idx}".encode())
        p_hash = H(f"pred-{idx}".encode())
        wire178 = bw.issue_blind_warrant_for_slot3(
            [signers[pair[0]], signers[pair[1]]],
            vault_nft_id=vault_nft,
            warrant_id=w_id,
            claimant_pk=claimant_pk,
            payout_cap=15_000_000,
            expiry_height=1_945_000,
            predicate_hash=p_hash,
            session_id=H(f"iss-sess-{idx}".encode()),
            merchant_id="merchant-alpha",
            rail=rail,
        )
        assert len(wire178) == 178
        sig65 = wire178[113:178]
        assert sig65[0] in (0x02, 0x03) and (sig65[33] & 0x80) == 0
        warrant = sk_mod.ValunBearerWarrant(
            vault_nft_id=vault_nft,
            warrant_id=w_id,
            claimant_pk=claimant_pk,
            payout_cap=15_000_000,
            expiry_height=1_945_000,
            predicate_hash=p_hash,
            frost_signature=sig65,
        )
        assert warrant.to_extension_bytes() == wire178
        assert warrant.verify_offchain(group.pubkey_compressed33, current_height=1_944_000)
        assert bw.ergo_schnorr_verify(group.pubkey_compressed33, warrant.signing_message(), sig65)
        assert schnorr.schnorr_verify(sig65, warrant.signing_message(), group.pubkey_compressed33)

    # SQLite WAL durability across simulated enclave restart (sessions, anti-ROS lock, and quotas persist!)
    db_paths = {i: tmp_path / f"warrant_enclave_{i}.sqlite" for i in f.IDS}
    p_group, p_signers = bw.run_threshold_dkg(seed=b"sqlite-restart-dkg", db_paths=db_paths)
    secret_1 = p_signers[1]._secret_share
    secret_2 = p_signers[2]._secret_share
    for s in (p_signers[1], p_signers[2]):
        s.configure_quota("merchant-wal", "AP2", max_warrants=1, max_nanoerg=20_000_000)

    # Start Round 1 on sess_crash, then simulate crash/restart before Round 2!
    sess_crash = H(b"wal-crash-session")
    p_signers[1].commit_nonce(session_id=sess_crash, merchant_id="merchant-wal", rail="AP2", amount_nanoerg=10_000_000)
    for s in p_signers.values():
        s.close()

    # Reopen domain 1 after simulated restart on the SAME SQLite file:
    restarted_1 = bw.EnclaveWarrantSigner(1, secret_1, p_group, db_path=db_paths[1])
    restarted_2 = bw.EnclaveWarrantSigner(2, secret_2, p_group, db_path=db_paths[2])
    try:
        # 1. Durable anti-ROS lock STILL blocks concurrent sessions after restart!
        with pytest.raises(ValueError, match="ConcurrentSessionError"):
            restarted_1.commit_nonce(
                session_id=H(b"wal-other-sess"), merchant_id="merchant-wal", rail="AP2", amount_nanoerg=10_000_000
            )
        # 2. Aborting clears lock, while sess_crash remains permanently burned across restarts!
        restarted_1.abort_pending(sess_crash)
        with pytest.raises(ValueError, match="NonceReuseError"):
            restarted_1.commit_nonce(
                session_id=sess_crash, merchant_id="merchant-wal", rail="AP2", amount_nanoerg=10_000_000
            )
        # 3. Complete Round 1 + Round 2 (exhausting max_warrants=1), restart AGAIN -> quota stays exhausted!
        sess_ok = H(b"wal-debit-session")
        rd1, re1 = restarted_1.commit_nonce(session_id=sess_ok, merchant_id="merchant-wal", rail="AP2", amount_nanoerg=10_000_000)
        rd2, re2 = restarted_2.commit_nonce(session_id=sess_ok, merchant_id="merchant-wal", rail="AP2", amount_nanoerg=10_000_000)
        restarted_1.sign_blind_challenge(
            session_id=sess_ok, amount_nanoerg=10_000_000, e_blind=777, signer_commitments={1: (rd1, re1), 2: (rd2, re2)}
        )
        restarted_2.sign_blind_challenge(
            session_id=sess_ok, amount_nanoerg=10_000_000, e_blind=777, signer_commitments={1: (rd1, re1), 2: (rd2, re2)}
        )
    finally:
        restarted_1.close()
        restarted_2.close()

    with bw.EnclaveWarrantSigner(1, secret_1, p_group, db_path=db_paths[1]) as restarted_1_again:
        usage = restarted_1_again.get_quota_usage("merchant-wal", "AP2")
        assert usage is not None and usage.used_warrants == 1 and usage.used_nanoerg == 10_000_000
        # Even re-calling configure_quota with the same cap must NOT reset durable used_warrants!
        restarted_1_again.configure_quota("merchant-wal", "AP2", max_warrants=1, max_nanoerg=20_000_000)
        with pytest.raises(ValueError, match="QuotaExceededError"):
            restarted_1_again.commit_nonce(
                session_id=H(b"wal-over-quota"), merchant_id="merchant-wal", rail="AP2", amount_nanoerg=10_000_000
            )

    # Dual-bijection unlinkability proof (200 pairs = 400 65 B Slot 3 warrants)
    exp = bw.run_unlinkability_experiment(num_pairs=200, seed=20261216)
    assert exp["role"] == f.ROLE_WARRANT
    assert exp["signature_bytes"] == 65
    assert exp["warrant_wire_bytes"] == 178
    assert exp["all_signatures_valid_65b"] is True
    assert exp["dual_bijection_witnesses_verified"] == 200
    assert exp["shannon_posterior_prob"] == 0.5


# ---------------------------------------------------------------------------
# 7. Zero Third-Party Dependency AST Audit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("relpath", [
    "valun_core/frost_threshold.py",
    "valun_core/taproot_adaptor.py",
    "valun_core/blind_warrant.py",
])
def test_zero_third_party_dependencies_ast(relpath):
    root = pathlib.Path(__file__).resolve().parents[1]
    path = root / relpath
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    stdlib = set(sys.stdlib_module_names) | {"__future__", "valun_core"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in stdlib, f"non-stdlib import {alias.name} in {relpath}"
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                continue  # internal relative import within valun_core
            assert node.module is not None
            assert node.module.split(".")[0] in stdlib, f"non-stdlib from-import {node.module} in {relpath}"
