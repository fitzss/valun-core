"""Disposable Phase 5 fixtures only. No chain, wallet or network access."""
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path

import pytest

from valun_core import ergo_sigma_prover as sigma
from valun_core import frost_threshold as f
from valun_core import taproot as btc
from valun_core import taproot_adaptor as a
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import ERGO_MINER_FEE_TREE_HEX, sigma_int, vlq_encode
from valun_core.schnorr import N, P, encode_point


def be(i):
    return i.to_bytes(32, "big")


def pub(i):
    return encode_point(f._mul(i))


def sha(data):
    return sha256(data).digest()


def flip(data):
    return bytes([data[0] ^ 1]) + data[1:]


def draw(name, i):
    # Recreate the original Wave 2 public deterministic stream.
    return sha(b"valun/w2/w3/disposable/v2/" + len(name).to_bytes(4, "big") + name + be(i))


def test_1004_bidirectional_vectors_and_29140_rejections():
    samples = [1, 2, N - 2, N - 1] + [int.from_bytes(draw(b"random", i)) for i in range(1, 1001)]
    assert len(set(samples)) == 1004
    parity = Counter()
    rejected = 0
    keys = pub(17), pub(23)
    for i, t in enumerate(samples):
        point = pub(t)
        parity[point[0]] += 1
        m, em = sha(b"btc" + be(i)), sha(b"ergo" + be(i))
        sk = draw(b"signer", i)
        x = pub(int.from_bytes(sk))[1:]
        pre = a.btc_pre_sign(sk, m, point, aux_rand=be(i))
        w = a.btc_complete(x, m, point, pre, t)
        recovered = a.btc_extract(x, m, point, pre, w)
        assert recovered == t
        ep = a.cand_pre_sign((be(17), be(23)), em, point, aux_rand=be(i))
        proof = a.cand_complete(keys, em, point, ep, recovered)
        assert a.cand_extract(keys, em, point, ep, proof) == t
        assert len(pre) == 64 and len(w) == 65 and len(ep) == len(proof) == 88

        failures = [
            a.btc_pre_verify(x, m, point, pre[:32] + be(N)),
            a.btc_pre_verify(x, m, point, be(P) + pre[32:]),
            a.btc_pre_verify(x, m, point, pre[:32] + be(0)),
            a.btc_pre_verify(x, m, point, pre[:-1]),
            a.btc_pre_verify(x, m, point, pre + b"\x83"),
            a.btc_pre_verify(x, m, flip(point), pre),
            a.btc_pre_verify(x, flip(m), point, pre),
            a.btc_verify(x, m, pre + b"\x83"),
            a.btc_verify(x, m, w[:32] + be(N) + b"\x83"),
            a.btc_verify(x, m, w[:32] + be(0) + b"\x83"),
            a.btc_verify(x, m, be(P) + w[32:]),
            a.btc_verify(x, m, w[:-1]),
            a.btc_verify(x, m, w + b"\x83"),
            a.btc_verify(x, m, w[:-1] + b"\x03"),
            a.cand_pre_verify(keys, em, point, ep[:24] + be(N) + ep[56:]),
            a.cand_pre_verify(keys, em, point, ep[:56] + be(N)),
            a.cand_pre_verify(keys, em, point, ep[:56] + be(0)),
            a.cand_pre_verify(keys, em, point, bytes(24) + ep[24:]),
            a.cand_pre_verify(keys, em, point, ep[:-1]),
            a.cand_pre_verify(keys, em, point, ep + b"\0"),
            a.cand_pre_verify(keys, em, flip(point), ep),
            a.cand_pre_verify(keys, flip(em), point, ep),
            a.cand_pre_verify(keys[::-1], em, point, ep),
            a.cand_verify(keys, em, ep),
            a.cand_verify(keys, em, proof[:24] + be(N) + proof[56:]),
            a.cand_verify(keys, em, proof[:24] + be(0) + proof[56:]),
            a.cand_verify(keys, em, proof[:56] + be(N)),
            a.cand_verify(keys, em, proof[:-1]),
            a.cand_verify(keys, em, proof + b"\0"),
        ]
        assert all(result is False for result in failures), i
        rejected += len(failures)
        if i < 8:
            assert btc.bip340_verify(x, m, w[:64])
            assert sigma.verify_cand_dlog_sigma(keys, em, proof)
            with pytest.raises(ValueError):
                a.btc_extract(x, m, point, pre, w[:-1] + b"\x81")
            with pytest.raises(ValueError):
                a.cand_extract(keys, em, point, ep, proof[:56] + flip(proof[56:]))
            with pytest.raises(ValueError):
                a.cand_extract(keys, em, flip(point), ep, proof)
            rejected += 3
    assert parity == {2: 508, 3: 496}
    assert rejected == 29140


@pytest.fixture(scope="module")
def vault():
    return a.TaprootVault(*(pub(int.from_bytes(draw(b"dynamic", i)))[1:] for i in (1, 2, 3)),
                          draw(b"dynamic", 5) + bytes(4), 100_000)


def test_wave2_fixed_transcript(vault):
    assert a.NUMS.hex() == "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
    assert vault.script_pubkey.hex() == "51205e1c50a47e24fd582d64c208246d3166d3a39f7b1fbcda9e228f1f46bb3bfbde"
    assert vault.claim_script == b"\x20" + vault.x + b"\xad\x20" + vault.y + b"\xac"
    assert vault.refund_script == b"\x01\x24\xb2\x75\x20" + vault.z + b"\xac"
    assert vault.claim_control == b"\xc0" + a.NUMS + btc.tagged_hash("TapLeaf", b"\xc0\x26" + vault.refund_script)
    assert vault.refund_control == b"\xc0" + a.NUMS + btc.tagged_hash("TapLeaf", b"\xc0\x44" + vault.claim_script)
    msg = vault.claim_sighash()
    assert msg.hex() == "50264a9be36fb27702cffa8a3fcad6105f17b32e617e5ac4857a0298fca0d3e4"
    pre = bytes.fromhex("fa48da8e29e11d2f7467d68b7b69f5de7ae9e4708a94157bc32528e1b5f1d0c9"
                        "50262f4cccfe1d4c6711735d5106ce2b6391451db4177b16c5a5f70305bbb7c2")
    t = int.from_bytes(draw(b"dynamic", 4))
    witness = a.btc_complete(vault.x, msg, pub(t), pre, t)
    assert witness.hex() == ("fa48da8e29e11d2f7467d68b7b69f5de7ae9e4708a94157bc32528e1b5f1d0c9"
                             "cf8d9680d213f6097a8275b84a504fe807802f89f320353732d7fafeea78a18583")
    for other in (replace(vault, principal_sats=99_999), replace(vault, outpoint=flip(vault.outpoint)),
                  replace(vault, y=pub(87)[1:]), replace(vault, z=pub(73)[1:])):
        assert not a.btc_pre_verify(vault.x, other.claim_sighash(), pub(t), pre)
        assert not a.btc_verify(vault.x, other.claim_sighash(), witness)


def fee_coin(i=7):
    return a.FeeUTXO(sha(be(i)) + b"\x01\0\0\0", 110_000, pub(i)[1:], 2, True, 3)


def policy(rate=5, previous=0):
    return dict(btc_height=900029, funding_height=900000, safety_margin=6,
                max_fee_sats=66000, min_net_sats=34000,
                watcher=a.FeeEscalationWatcher(True, 900029, rate, previous,
                                                previous_fee_sats=previous * 262),
                allow_below_equilibrium_floor=True)


def le(i, width=4):
    return i.to_bytes(width, "little")


def default_digest(raw, amounts, scripts, index, leaf):
    """Independently compute DEFAULT from the signed wire and prevout metadata."""
    count = len(amounts)
    assert raw[:7] == le(3) + b"\0\x01" + bytes([count])
    assert raw[-4:] == le(0)
    ins = [raw[i:i + 41] for i in range(7, 7 + 41 * count, 41)]
    assert all(txin[36] == 0 for txin in ins)
    outputs_start = 8 + 41 * count
    outputs_end = outputs_start + 43 * raw[outputs_start - 1]
    msg = (b"\0\0" + raw[:4] + raw[-4:] + sha(b"".join(txin[:36] for txin in ins))
           + sha(b"".join(le(n, 8) for n in amounts)) + sha(b"".join(b"\x22" + s for s in scripts))
           + sha(b"".join(txin[-4:] for txin in ins)) + sha(raw[outputs_start:outputs_end])
           + bytes([2 if leaf else 0]) + le(index))
    if leaf:
        msg += btc.tagged_hash("TapLeaf", bytes([192, len(leaf)]) + leaf) + b"\0" + le(0xffffffff)
    return btc.tagged_hash("TapSighash", msg)


def ergo_message():
    return sigma.tx_bytes_to_sign({
        "inputs": [{"boxId": be(5).hex(), "extension": {"0": "0200"}}, {"boxId": be(6).hex()}],
        "outputs": [{"value": 300_000_000_000, "creationHeight": 1944299,
                     "ergoTree": "0008cd" + pub(17).hex()},
                    {"value": 1_000_000, "creationHeight": 1944299,
                     "ergoTree": ERGO_MINER_FEE_TREE_HEX}],
    })


def test_btc_first_reprice_and_complete_ergo(vault):
    msg, t = vault.claim_sighash(), int.from_bytes(draw(b"dynamic", 4))
    point = pub(t)
    pre = a.btc_pre_sign(draw(b"dynamic", 1), msg, point, aux_rand=be(0))
    em = ergo_message()
    keys = pub(17), point
    ep = a.cand_pre_sign((be(17), be(t)), em, point, aux_rand=be(0))
    assert not a.cand_verify(keys, em, ep)
    seen = set()
    previous = 0
    signatures = []
    for i, rate in enumerate((5, 50, 250, 251), 7):
        coin = fee_coin(i)
        assert a.btc_pre_verify(vault.x, msg, point, pre)
        w = a.btc_complete(vault.x, msg, point, pre, t)
        spend = a.build_claim(vault, w, draw(b"dynamic", 2), coin, be(i), rate_sat_vb=rate,
                              **policy(rate, previous), network="regtest")
        previous = rate
        raw = spend.wire
        assert (len(raw), spend.weight_wu, spend.vbytes, spend.fee_sats) == (513, 1047, 262, 262 * rate)
        assert raw[7:48] == vault.outpoint + b"\0" + le(0xfffffffd)
        assert raw[48:89] == coin.outpoint + b"\0" + le(0xfffffffd)
        assert raw[90:133] == vault.payout == le(100000, 8) + b"\x22\x51\x20" + btc.taproot_tweak_pubkey(vault.y)[1]
        assert raw[133:176] == le(coin.amount_sats - spend.fee_sats, 8) + b"\x22\x51\x20" + coin.output_key
        assert raw[176:178] == b"\x04\x40" and raw[242:244] == b"\x41" + w[:1]
        assert raw[243:308] == w
        assert raw[308:445] == b"\x44" + vault.claim_script + b"\x41" + vault.claim_control + b"\x01\x40"
        seen.add(raw[243:308])
        y, sponsor = raw[178:242], raw[445:509]
        signatures.append((y, sponsor))
        amounts = [100000, coin.amount_sats]
        scripts = [vault.script_pubkey, b"\x51\x20" + coin.output_key]
        for index, key, sig, leaf in ((0, vault.y, y, vault.claim_script), (1, coin.output_key, sponsor, None)):
            digest = default_digest(raw, amounts, scripts, index, leaf)
            assert btc.bip340_verify(key, digest, sig)
            altered = raw[:133] + flip(raw[133:])
            assert not btc.bip340_verify(key, default_digest(altered, amounts, scripts, index, leaf), sig)
    assert len(seen) == 1 and all(len(set(column)) == 4 for column in zip(*signatures))
    recovered = a.btc_extract(vault.x, msg, point, pre, seen.pop())
    final = a.cand_complete(keys, em, point, ep, recovered)
    assert len(final) == 88 and sigma.verify_cand_dlog_sigma(keys, em, final)


def test_refund(vault):
    spend = a.build_refund(vault, draw(b"dynamic", 3), rate_sat_vb=5)
    raw = spend.wire
    assert (len(raw), spend.weight_wu, spend.vbytes, spend.fee_sats) == (267, 549, 138, 690)
    assert raw[7:48] == vault.outpoint + b"\0" + le(36)
    assert raw[49:92] == le(99310, 8) + b"\x22\x51\x20" + btc.taproot_tweak_pubkey(vault.z)[1]
    assert raw[92:94] == b"\x03\x40"
    assert raw[158:-4] == b"\x26" + vault.refund_script + b"\x41" + vault.refund_control
    digest = default_digest(raw, [100000], [vault.script_pubkey], 0, vault.refund_script)
    assert btc.bip340_verify(vault.z, digest, raw[94:158])
    with pytest.raises(ValueError):
        a.build_refund(vault, be(1), rate_sat_vb=5)


def cand_fixture(msg):
    roster = tuple(f.Domain(i, pub(i), be(i), pub(i + 3)) for i in f.IDS)
    ctx = f.DKGContext(be(4), be(5), be(6), 1, f.ROLE_HOT, be(7), roster)
    group = f.Group(ctx, pub(11), tuple(pub(11 + 19 * i) for i in f.IDS))
    p = f.Proposal(ctx.network, ctx.vault_nft, 1, 1, be(5), bytes(33), bytes(33),
                   ctx.policy_digest, be(8), blake2b256(msg))
    return group, p


def test_frost_cand_frozen_rng_binds_both_nonces_to_session(monkeypatch):
    monkeypatch.setattr(os, "urandom", bytes)
    monkeypatch.setattr(a.secrets, "token_bytes", bytes)
    monkeypatch.setattr(a.secrets, "randbelow", lambda n: 7)
    msg = ergo_message()
    group, proposal = cand_fixture(msg)
    aux = a._FROST_TAG + pub(6) + pub(12) + pub(123)
    sids, coords = set(), set()
    # Independent journals model the same share starting from the same checkpoint.
    for message, salt in ((msg, be(1)), (flip(msg), be(1)), (msg, be(2))):
        p = replace(proposal, unsigned_tx_hash=blake2b256(message))
        req = f.Request(p, b"cand", message, aux, salt, (1, 2))
        sids.add(req.sid(group))
        with f.NonceJournal(":memory:") as journal:
            journal.initialize_parent(p)
            signer = a.FrostCandSigner(f.KeyShare(group, 1, 30), journal, identity_secret=1)
            row = signer.commit(req)
            assert f._authenticated(group, req.sid(group), row)
            coords.update((row.hiding[1:], row.binding[1:]))
            with pytest.raises(f.NonceReuse):
                signer.commit(req)
            signer.abort(req)
    assert len(sids) == 3 and len(coords) == 6


@pytest.mark.parametrize("pair", [(1, 2), (1, 3), (2, 3)])
def test_ergo_first_threshold_extraction_and_direct_claim(vault, pair):
    msg = ergo_message()
    group, p = cand_fixture(msg)
    t = 6  # odd-Y adaptor
    point, keys = pub(t), (group.key, pub(12))
    assert point[0] == 3
    with f.NonceJournal(":memory:") as j1, f.NonceJournal(":memory:") as j2, f.NonceJournal(":memory:") as j3:
        journals = {1: j1, 2: j2, 3: j3}
        signers = []
        for i in f.IDS:
            journals[i].initialize_parent(p)
            signers.append(a.FrostCandSigner(f.KeyShare(group, i, 11 + 19 * i), journals[i], identity_secret=i))
        # Reject 2-signer bypasses (mandatory 3-domain roster + 3rd-replica observe).
        with pytest.raises(ValueError, match="incomplete signer roster"):
            a.frost_cand_pre_sign(tuple(signers[:2]), p, msg, point, be(12))
        with pytest.raises(ValueError):
            a.frost_cand_pre_sign(signers, p, flip(msg), point, be(12), pair=pair)
        pre = a.frost_cand_pre_sign(signers, p, msg, point, be(12), pair=pair)
        # ALL THREE journals (including the 3rd non-signing observer!) recorded both signers' x-coords.
        assert len(j1.consumed_x_coords) == 4
        assert j1.consumed_x_coords == j2.consumed_x_coords == j3.consumed_x_coords
        # Even on a retry of the same authorized parent and message, a domain
        # cannot answer a second challenge with an already published nonce.
        aux = a._FROST_TAG + point + keys[1] + pub(123)
        req = f.Request(p, b"cand", msg, aux, be(321), pair)
        active = [signers[i - 1] for i in pair]
        rows = tuple(s.commit(req) for s in active)
        for row in rows:
            for s in signers:
                if s.id != row.id:
                    s.observe(req, row)
        with pytest.raises(ValueError):
            active[0].respond(req, rows[::-1])
        # Failed respond wiped live nonce so replay fails closed; fresh session can still consume cleanly.
        req2 = f.Request(p, b"cand", msg, aux, be(322), pair)
        rows2 = tuple(s.commit(req2) for s in active)
        for row in rows2:
            for s in signers:
                if s.id != row.id:
                    s.observe(req2, row)
        active[0].respond(req2, rows2)
        assert journals[pair[0]].nonce_state(rows2[0]) == "CONSUMED"
        with pytest.raises(ValueError, match="no live nonce"):
            active[0].respond(req2, rows2)
        with pytest.raises(f.NonceReuse):
            active[0].commit(req2)
        assert a.cand_pre_verify(keys, msg, point, pre) and not a.cand_verify(keys, msg, pre)
        proof = a.cand_complete(keys, msg, point, pre, t)
        assert sigma.verify_cand_dlog_sigma(keys, msg, proof)
        recovered = a.cand_extract(keys, msg, point, pre, proof)
        assert recovered == (int.from_bytes(proof[24:56]) - int.from_bytes(pre[24:56])) % N == t
    v = replace(vault, x=point[1:])
    w = btc.bip340_sign(be(recovered), v.claim_sighash(), be(0)) + b"\x83"
    spend = a.build_claim(v, w, draw(b"dynamic", 2), fee_coin(), be(7), rate_sat_vb=50, **policy(50))
    assert spend.wire[243:308] == w and spend.fee_sats == 13100


def test_frost_cand_3rd_replica_observe_blocks_rollback_and_lying_observer():
    """Close V100-P5-HIGH-01: 3rd replica blocks (1,2)->(2,3) rollback replay & lying observer is quarantined."""
    msg = ergo_message()
    group, p = cand_fixture(msg)
    point = pub(6)
    aux = a._FROST_TAG + point + pub(12) + pub(123)
    with f.NonceJournal(":memory:") as j1, f.NonceJournal(":memory:") as j2, f.NonceJournal(":memory:") as j3:
        for j in (j1, j2, j3):
            j.initialize_parent(p)
        s1 = a.FrostCandSigner(f.KeyShare(group, 1, 30), j1, identity_secret=1)
        s2 = a.FrostCandSigner(f.KeyShare(group, 2, 49), j2, identity_secret=2)
        s3 = a.FrostCandSigner(f.KeyShare(group, 3, 68), j3, identity_secret=3)
        # Session 1 on (1, 2): 3rd replica (Domain 3) observes Domain 2's signed commitment.
        req1 = f.Request(p, b"cand", msg, aux, be(101), (1, 2))
        row1 = s1.commit(req1)
        row2 = s2.commit(req1)
        s3.observe(req1, row1)
        s3.observe(req1, row2)
        assert row2.hiding[1:] in j3.consumed_x_coords and row2.binding[1:] in j3.consumed_x_coords

        # Rolled-back Domain 2 tries to reuse the exact (hiding, binding) points with Domain 3 in a new session!
        req2 = f.Request(p, b"cand", msg, aux, be(102), (2, 3))
        s3.commit(req2)
        sid2 = req2.sid(group)
        replayed = f.Commitment(2, row2.hiding, row2.binding)
        sig2 = a.schnorr_sign(f._row_message(group.context.digest, sid2, replayed), be(2))
        replayed = replace(replayed, signature=sig2)
        with pytest.raises(f.NonceReuse) as exc_info:
            s3.observe(req2, replayed)
        assert exc_info.value.proof is not None
        assert f.verify_replay_fraud_proof(group, exc_info.value.proof)
        assert exc_info.value.proof.offender_id == 2

    # Lying 3rd observer raising unproven NonceReuse gets quarantined; honest {1, 2} succeeds!
    with f.NonceJournal(":memory:") as j1, f.NonceJournal(":memory:") as j2, f.NonceJournal(":memory:") as j3:
        for j in (j1, j2, j3):
            j.initialize_parent(p)
        s1 = a.FrostCandSigner(f.KeyShare(group, 1, 30), j1, identity_secret=1)
        s2 = a.FrostCandSigner(f.KeyShare(group, 2, 49), j2, identity_secret=2)
        s3 = a.FrostCandSigner(f.KeyShare(group, 3, 68), j3, identity_secret=3)

        class LyingObserver:
            def __init__(self, inner):
                self._inner, self.group, self.id = inner, inner.group, inner.id
            def commit(self, req): return self._inner.commit(req)
            def observe(self, req, row): raise f.NonceReuse("forged replay accusation")
            def respond(self, req, rows): return self._inner.respond(req, rows)
            def abort(self, req): return self._inner.abort(req)

        coord = a.FrostCandCoordinator([s1, s2, LyingObserver(s3)])
        pre = coord.pre_sign(p, msg, point, be(12), pair=(1, 2))
        assert coord.quarantined == frozenset({3})
        assert a.cand_pre_verify((group.key, pub(12)), msg, point, pre)


def test_v100_final_high01_frost_cand_cross_domain_reflection():
    """Close V100-FINAL-HIGH-01 on FrostCandCoordinator: Byzantine domain 1 reflecting honest
    domain 2's prior D_2 must quarantine only {1} and complete valid CAND pre-sig on (2, 3)."""
    msg = ergo_message()
    group, p = cand_fixture(msg)
    t, point = 6, pub(6)
    keys = (group.key, pub(12))
    aux = a._FROST_TAG + point + keys[1] + pub(123)
    with f.NonceJournal(":memory:") as j1, f.NonceJournal(":memory:") as j2, f.NonceJournal(":memory:") as j3:
        for j in (j1, j2, j3):
            j.initialize_parent(p)
        s1 = a.FrostCandSigner(f.KeyShare(group, 1, 30), j1, identity_secret=1)
        s2 = a.FrostCandSigner(f.KeyShare(group, 2, 49), j2, identity_secret=2)
        s3 = a.FrostCandSigner(f.KeyShare(group, 3, 68), j3, identity_secret=3)

        # Session 1 on (1, 2): honest domain 2 publishes D_2, observed by domains 1 and 3.
        req1 = f.Request(p, b"cand", msg, aux, be(201), (1, 2))
        row1 = s1.commit(req1)
        row2 = s2.commit(req1)
        for row in (row1, row2):
            for signer in (s1, s2, s3):
                if signer.id != row.id:
                    signer.observe(req1, row)
        s1.abort(req1)
        s2.abort(req1)
        stolen_d2 = row2.hiding
        assert all(stolen_d2[1:] in j.consumed_x_coords for j in (j1, j2, j3))

        # Session 2: Byzantine domain 1 reflects honest domain 2's prior D_2 with valid id_sk_1 sig.
        counter = iter(range(900, 920))

        class ReflectingCandDomain1:
            def __init__(self, inner):
                self._inner, self.group, self.id = inner, inner.group, inner.id

            def commit(self, req):
                sid = req.sid(self.group)
                row = f.Commitment(1, stolen_d2, pub(next(counter)))
                sig = a.schnorr_sign(f._row_message(self.group.context.digest, sid, row), be(1))
                return replace(row, signature=sig)

            def observe(self, req, row):
                # Malicious domain 1 ignores peer validation and waits for Round 2.
                return None

            def respond(self, req, rows):
                # Without log_G(stolen_d2), domain 1 cannot produce a valid FROST partial.
                return 1

            def abort(self, req):
                return self._inner.abort(req)

        coord = a.FrostCandCoordinator([ReflectingCandDomain1(s1), s2, s3])
        pre = coord.pre_sign(p, msg, point, be(12), pair=(1, 2))
        assert coord.quarantined == frozenset({1})
        assert a.cand_pre_verify(keys, msg, point, pre)
        proof = a.cand_complete(keys, msg, point, pre, t)
        assert sigma.verify_cand_dlog_sigma(keys, msg, proof)
        assert a.cand_extract(keys, msg, point, pre, proof) == t


def test_btc_pre_verify_rejects_point_at_infinity(vault, monkeypatch):
    """Close V100-P5-LOW-02: btc_pre_verify must fail closed if add() yields None (point at infinity)."""
    m, point = vault.claim_sighash(), pub(6)
    pre = a.btc_pre_sign(draw(b"dynamic", 1), m, point, aux_rand=be(0))
    assert a.btc_pre_verify(vault.x, m, point, pre) is True
    monkeypatch.setattr(a, "add", lambda *args: None)
    assert a.btc_pre_verify(vault.x, m, point, pre) is False


@pytest.mark.parametrize("bad", [None, b"", bytes(33), b"\x04" + be(1), b"\x02" + be(P),
                                 b"\x03" + be(0), b"\x02" + be(1) + b"\0"])
def test_reject_invalid_points(vault, bad):
    m = vault.claim_sighash()
    pre = a.btc_pre_sign(draw(b"dynamic", 1), m, pub(2), aux_rand=be(0))
    keys = (pub(11), pub(12))
    ep = a.cand_pre_sign((be(11), be(12)), m, pub(2), aux_rand=be(0))
    assert not a.btc_pre_verify(vault.x, m, bad, pre)
    assert not a.cand_pre_verify(keys, m, bad, ep)
    assert not a.cand_pre_verify((bad, keys[1]), m, pub(2), ep)
    with pytest.raises(ValueError):
        a.btc_pre_sign(be(1), m, bad)
    with pytest.raises(ValueError):
        a.cand_pre_sign((be(11), be(12)), m, bad)


def test_bad_transcripts(vault):
    m, point = vault.claim_sighash(), pub(6)
    pre = a.btc_pre_sign(draw(b"dynamic", 1), m, point, aux_rand=be(0))
    w = a.btc_complete(vault.x, m, point, pre, 6)
    assert not a.btc_verify(vault.x, m, flip(w))
    assert not a.btc_verify(be(0), m, w)
    assert not a.btc_pre_verify(vault.x, m, point, be(0) + pre[32:])
    for flag in range(256):
        assert a.btc_verify(vault.x, m, w[:64] + bytes([flag])) == (flag == 0x83)
    keys = (pub(11), pub(12))
    ep = a.cand_pre_sign((be(11), be(12)), m, point, aux_rand=be(0))
    for bad in (0, -1, True, N, N + 6, N - 6):
        with pytest.raises(ValueError):
            a.btc_complete(vault.x, m, point, pre, bad)
        with pytest.raises(ValueError):
            a.cand_complete(keys, m, point, ep, bad)
    for bad in (be(0), be(N), bytes(31), bytes(33)):
        with pytest.raises(ValueError):
            a.btc_pre_sign(bad, m, point)
        with pytest.raises(ValueError):
            a.cand_pre_sign((be(11), bad), m, point)
    with pytest.raises(ValueError):
        a.cand_pre_sign((be(11), be(11)), m, point)
    other_w = btc.bip340_sign(draw(b"dynamic", 1), m, be(4)) + b"\x83"
    assert a.btc_verify(vault.x, m, other_w)
    with pytest.raises(ValueError):
        a.btc_extract(vault.x, m, point, pre, other_w)
    other = sigma.prove_cand_dlog_sigma([be(11), be(12)], m, aux_rand=be(1))
    assert a.cand_verify(keys, m, other)
    with pytest.raises(ValueError):
        a.cand_extract(keys, m, point, ep, other)


@pytest.mark.parametrize("i,j", [(1, 0), (0, 1), (1, 1), (False, 0), (0, -1)])
def test_absolute_slot_zero(vault, i, j):
    slots = dict(input_index=i, output_index=j)
    with pytest.raises(a.SlotAlignmentError):
        vault.claim_sighash(**slots)
    with pytest.raises(a.SlotAlignmentError):
        a.build_claim(vault, bytes(65), be(2), fee_coin(), be(7), rate_sat_vb=5, **policy(), **slots)


def test_fee_policy_and_watcher(vault):
    good = dict(principal_sats=100000, fee_sats=65500, fee_utxo=fee_coin(), **policy(250, 50))
    a.validate_claim_fee_and_cutoff(**good)
    a.validate_claim_fee_and_cutoff(**dict(good, fee_sats=66000))
    for changes in (
        dict(fee_sats=66001), dict(max_fee_sats=65499), dict(min_net_sats=34501),
        dict(fee_sats=-1), dict(fee_sats=65500.0), dict(safety_margin=0), dict(safety_margin=True),
        dict(btc_height=899999, watcher=a.FeeEscalationWatcher(True, 899999, 5)),
        dict(btc_height=900030, watcher=a.FeeEscalationWatcher(True, 900030, 250)),
        dict(watcher=None), dict(watcher=a.FeeEscalationWatcher(False, 900029, 250)),
        dict(watcher=a.FeeEscalationWatcher(True, 900028, 250)),
        dict(watcher=a.FeeEscalationWatcher(True, 900029, 251)),
        dict(watcher=a.FeeEscalationWatcher(True, 900029, 250, 250)),
        dict(watcher=a.FeeEscalationWatcher(True, 900029, 250, 50, 0)),
        dict(watcher=replace(good["watcher"], previous_fee_sats=-1)),
        dict(watcher=replace(good["watcher"], incremental_relay_sat_vb=0)),
        dict(fee_utxo=replace(fee_coin(), version=2, confirmations=0)),
        dict(fee_utxo=replace(fee_coin(), version=4)),
        dict(fee_utxo=replace(fee_coin(), version=True)),
        dict(fee_utxo=replace(fee_coin(), standalone=False)),
        dict(fee_utxo=replace(fee_coin(), confirmations=0)),
        dict(fee_utxo=replace(fee_coin(), confirmations=True)),
        dict(fee_utxo=replace(fee_coin(), amount_sats=65829)),
    ):
        with pytest.raises(ValueError):
            a.validate_claim_fee_and_cutoff(**dict(good, **changes))
    w = btc.bip340_sign(draw(b"dynamic", 1), vault.claim_sighash(), be(2)) + b"\x83"
    for coin, sig, rate, signer in ((replace(fee_coin(), outpoint=vault.outpoint), w, 5, 7),
                                     (fee_coin(), w, 252, 7), (fee_coin(), flip(w), 5, 7),
                                     (fee_coin(), w, 5, 8)):
        with pytest.raises(ValueError):
            a.build_claim(vault, sig, draw(b"dynamic", 2), coin, be(signer), rate_sat_vb=rate, **policy())


def test_csv_tip_and_confirmed_fee_versions():
    h = 900000
    assert a.csv_mempool_eligible_height(h) == h + 35
    for version in (1, 2, 3):
        coin = replace(fee_coin(), version=version, confirmations=1)
        args = dict(principal_sats=100000, fee_sats=1310, fee_utxo=coin, **policy())
        a.validate_claim_fee_and_cutoff(**args)
        with pytest.raises(ValueError, match="unconfirmed fee UTXO"):
            a.validate_claim_fee_and_cutoff(**dict(args, fee_utxo=replace(coin, confirmations=0)))
    for margin in (1, 6, 35):
        for tip in (h, h + 35 - margin, h + 36 - margin):
            args.update(safety_margin=margin, btc_height=tip, watcher=a.FeeEscalationWatcher(True, tip, 5))
            if tip == h + 36 - margin:
                with pytest.raises(ValueError, match="safe claim window"):
                    a.validate_claim_fee_and_cutoff(**args)
            else:
                a.validate_claim_fee_and_cutoff(**args)
    with pytest.raises(ValueError):
        a.validate_claim_fee_and_cutoff(**dict(args, safety_margin=36, btc_height=h,
                                              watcher=a.FeeEscalationWatcher(True, h, 5)))


def test_truc_package_limits_and_p2a():
    a.validate_truc_package_limits(10000)
    a.validate_truc_package_limits(1000, unconfirmed_parents=1, unconfirmed_ancestors=1)
    for size, parents, ancestors in ((10001, 0, 0), (1001, 1, 0), (219, 2, 1), (219, 1, 2),
                                     (0, 0, 0), (219, -1, 0), (219, 0, -1)):
        with pytest.raises(ValueError):
            a.validate_truc_package_limits(size, unconfirmed_parents=parents,
                                           unconfirmed_ancestors=ancestors)
    assert a.P2A_SCRIPT_PUBKEY.hex() == "51024e73"
    a.validate_p2a_anchor_output(240, parent_fee_sats=10)
    for dust in (0, 239):
        a.validate_p2a_anchor_output(dust, parent_fee_sats=0, package_1p1c=True)
        for fee, package in ((0, False), (1, False), (1, True), (0, 1)):
            with pytest.raises(ValueError, match="dust"):
                a.validate_p2a_anchor_output(dust, parent_fee_sats=fee, package_1p1c=package)
    with pytest.raises(ValueError):
        a.validate_p2a_anchor_output(-1, parent_fee_sats=0, package_1p1c=True)


def test_claim_dust_cure_and_fee_limits(vault):
    msg = vault.claim_sighash()
    pre = a.btc_pre_sign(draw(b"dynamic", 1), msg, pub(6))
    witness = a.btc_complete(vault.x, msg, pub(6), pre, 6)

    def claim(amount, **kwargs):
        coin = replace(fee_coin(), amount_sats=amount)
        return a.build_claim(vault, witness, draw(b"dynamic", 2), coin, be(7),
                             rate_sat_vb=50, **dict(policy(50), **kwargs))

    for amount in (10950, 13099, 13100, 13429):
        spend = claim(amount)
        raw = spend.wire
        assert (spend.fee_sats, spend.weight_wu, spend.vbytes, len(raw)) == (amount, 875, 219, 470)
        assert raw[89:133] == b"\x01" + vault.payout and raw[200:265] == witness
        scripts = [vault.script_pubkey, btc.p2tr_scriptpubkey(fee_coin().output_key)]
        for i, key, sig, leaf in ((0, vault.y, raw[135:199], vault.claim_script),
                                  (1, fee_coin().output_key, raw[402:466], None)):
            digest = default_digest(raw, [100000, amount], scripts, i, leaf)
            assert btc.bip340_verify(key, digest, sig)
    spend = claim(13430)
    assert (spend.fee_sats, spend.weight_wu, spend.vbytes) == (13100, 1047, 262)
    assert spend.wire[89] == 2 and spend.wire[133:141] == le(330, 8)
    assert spend.wire[243:308] == witness
    with pytest.raises(ValueError, match="insufficient fee input"):
        claim(10949)
    exact = dict(principal_sats=100000, fee_utxo=replace(fee_coin(), amount_sats=10950), **policy(50))
    assert a.validate_claim_fee_and_cutoff(**exact, fee_sats=10950) == 10950
    assert a.validate_claim_fee_and_cutoff(**exact, rate_sat_vb=50) == 10950
    with pytest.raises(ValueError, match="specify"):
        a.validate_claim_fee_and_cutoff(**exact, fee_sats=10950, rate_sat_vb=50)
    with pytest.raises(ValueError, match="specify"):
        a.validate_claim_fee_and_cutoff(**exact)
    for limits in (dict(max_fee_sats=13428), dict(min_net_sats=86572)):
        with pytest.raises(ValueError, match="fee cap"):
            claim(13429, **limits)
    watcher = policy(50)["watcher"]
    with pytest.raises(ValueError, match="priority fee"):
        claim(10950, watcher=replace(watcher, market_sat_vb=51))
    for amount, fee, size in ((10950, 10950, 219), (13430, 13100, 262)):
        for relay in (1, 2):
            previous = fee - relay * size
            bump = replace(watcher, previous_fee_sats=previous, incremental_relay_sat_vb=relay)
            assert claim(amount, watcher=bump).fee_sats == fee
            with pytest.raises(ValueError, match="incremental RBF"):
                claim(amount, watcher=replace(bump, previous_fee_sats=previous + 1))


def test_confirmed_rpc_extraction(vault):
    txid, blockhash = be(12).hex(), "AB" * 32
    assert a.fetch_confirmed_tx_rpc_params(txid, blockhash) == [txid, True, blockhash]
    for bad in (None, 1, bytes(64), "0" * 63, "0" * 65, "g" * 64, "00 " * 21 + "0"):
        with pytest.raises(ValueError):
            a.fetch_confirmed_tx_rpc_params(bad, blockhash)
        with pytest.raises(ValueError):
            a.fetch_confirmed_tx_rpc_params(txid, bad)
    msg, point = vault.claim_sighash(), pub(6)
    pre = a.btc_pre_sign(draw(b"dynamic", 1), msg, point)
    w = a.btc_complete(vault.x, msg, point, pre, 6)
    args = vault.x, msg, point, pre
    vin = {"txinwitness": ["00", w.hex(), vault.claim_script.hex(), vault.claim_control.hex()]}
    assert a.extract_adaptor_from_rpc_tx({"vin": [vin]}, *args) == 6
    for tx in (None, {}, {"vin": []}, {"vin": [{}, vin]}, {"vin": [{"txinwitness": [w.hex()]}]}):
        with pytest.raises(ValueError):
            a.extract_adaptor_from_rpc_tx(tx, *args)
    for bad in (None, w, "gg" * 64 + "83", w[:-1].hex(), w[:-1].hex() + "03", flip(w).hex()):
        with pytest.raises(ValueError):
            a.extract_adaptor_from_rpc_tx({"vin": [{"txinwitness": [w.hex(), bad]}]}, *args)


def test_network_attestation_fail_closed(vault, monkeypatch):
    for network in ("offline", "regtest", "signet"):
        a.assert_btc_network_allowed(network)
    for network in ("mainnet", "bitcoin", "MAINNET", "testnet", "", None, 1):
        with pytest.raises(a.MainnetActivationBlockedError):
            a.assert_btc_network_allowed(network)
    with pytest.raises(a.MainnetActivationBlockedError):
        a.build_refund(vault, be(0), network="mainnet", rate_sat_vb=5)
    with pytest.raises(a.MainnetActivationBlockedError):
        a.build_claim(vault, b"", be(0), fee_coin(), be(0), rate_sat_vb=5, **policy(), network="mainnet")
    blank = a.ReadinessAttestation(True, True, True, True, True, True, sha(b"synthetic"), b"")
    fake = replace(blank, signature=btc.bip340_sign(be(45), blank.message(), be(0)))
    for att in (blank, fake, True, {"verified": True, "regtest_rehearsal_verified": True,
                                    "fitz_mainnet_signoff": True}):
        with pytest.raises(a.MainnetActivationBlockedError):
            a.assert_btc_network_allowed("mainnet", att)
    # Exercise the verifier with a disposable public key only inside this test.
    monkeypatch.setattr(a, "_READINESS_KEY", pub(45)[1:])
    a.assert_btc_network_allowed("mainnet", fake)
    for field in ("basis_verification", "fitz_decision_2_authorized", "network_guardrails_verified",
                  "distinct_live_lnd_endpoints_verified", "regtest_rehearsal_verified", "fitz_mainnet_signoff"):
        for value in (False, 1, "true"):
            with pytest.raises(a.MainnetActivationBlockedError):
                a.assert_btc_network_allowed("mainnet", replace(fake, **{field: value}))
    with pytest.raises(a.MainnetActivationBlockedError):
        a.assert_btc_network_allowed("mainnet", replace(fake, evidence_digest=be(32)))


def test_lock_writer():
    tokens = [(be(i + 1), 2**63 - 1) for i in range(32)]
    keys = pub(1), pub(2)
    params = dict(keys=keys, refund_pk=pub(3), deadline=1944300, claim_script=b"claim",
                  refund_script=b"refund", terms_hash=be(4), swap_id=be(5))
    assert a.V100_MAX_LOCKED_TOKENS == 31
    for count in (0, 31):
        regs = a.adaptor_lock_registers(**params, tokens=tokens[:count])
        assert regs["R4"] == "0e42" + b"".join(keys).hex()
        assert regs["R5"] == "07" + pub(3).hex()
        assert regs["R6"] == sigma_int(params["deadline"])
        assert regs["R7"] == "0e40" + (blake2b256(b"claim") + blake2b256(b"refund")).hex()
        assert regs["R8"] == "0e20" + be(4).hex() and regs["R9"] == "0e20" + be(5).hex()
    for height, encoded in ((2**30 - 1, 2**31 - 2), (2**30, 2**64 - 2**31), (2**31 - 1, 2**64 - 2)):
        regs = a.adaptor_lock_registers(**dict(params, deadline=height), tokens=[])
        assert regs["R6"] == "04" + vlq_encode(encoded).hex()
    for bad in (tokens, tokens[:1] * 2, [(be(1), 0)], [(bytes(33), 1)]):
        with pytest.raises(ValueError):
            a.adaptor_lock_registers(**params, tokens=bad)
    for change in (dict(keys=keys[:1] * 2), dict(refund_pk=bytes(33)), dict(deadline=0),
                   dict(terms_hash=bytes(33)), dict(swap_id=bytes(31))):
        with pytest.raises(ValueError):
            a.adaptor_lock_registers(**dict(params, **change), tokens=[])


def test_vm_receipt_and_package_parity():
    root = Path(__file__).resolve().parents[1]
    for name in ("v100_adaptor_lock.es", "V100_ADAPTOR_LOCK_VM_PROOFS.json"):
        raw = (root / "contracts" / name).read_bytes()
        assert raw.isascii() and raw == (root / "valun_core" / "package_data" / name).read_bytes()
    meta = a.load_v100_adaptor_lock_metadata()
    receipt = meta["receipt"]
    assert receipt == json.loads(raw)
    assert receipt["engine"].startswith("ergo-6.0.8 offline")
    assert receipt["jar_sha256"] == "e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346"
    assert meta["ergo_tree_bytes"] == 475
    assert [(r["tokens"], r["full_box_bytes"], r["within_budget"]) for r in receipt["stress"]] == [
        (0, 773, True), (31, 2044, True), (32, 2085, False)]
    for row in receipt["stress"]:
        assert row["result"]["value"]["condition"] is True
        assert f"SELF.bytes.size == {row['full_box_bytes']}" in row["check_script"]
    cases = {c["name"]: c for c in receipt["cases"]}
    assert receipt["cases_total"] == receipt["cases_passed"] == len(cases) == 40
    assert receipt["positive_cases"] == 5 and receipt["adversarial_rejections"] == 35
    assert cases["identity_refund"]["expected"] == "reject"
    assert cases["claim_31"]["tokens"] == cases["refund_31"]["tokens"] == 31
    for case in cases.values():
        if case["expected"] == "reject":
            assert case["result"] == {"op": -46, "condition": False}
            continue
        claim = case["action"] == 0
        assert case["result"] == ({"op": -106, "args": [{"op": -51, "h": pub(i).hex()} for i in (11, 12)]}
                                  if claim else {"op": -51, "h": pub(13).hex()})
        metrics = case["verification"]
        assert metrics["proof_bytes"] == [88 if claim else 56, 56]
        assert metrics["stateful_cost"] < metrics["max_tx_cost"]
        if not case["tokens"]:
            assert metrics["transaction_bytes"] == (379 if claim else 347)
