"""Exercise actual commitments under repeated entropy and repeated inputs."""

import os
import secrets
from contextlib import ExitStack
from dataclasses import replace

import pytest

from valun_core import ergo_sigma_prover as sigma
from valun_core import frost_threshold as frost
from valun_core.cbor import blake2b256
from valun_core.schnorr import (
    G, N, CryptoError, KeyPair, _point_add, _point_mul, decode_point, encode_point,
    hedged_nonce_scalar, schnorr_sign, schnorr_verify,
)
from valun_core.taproot import bip340_sign, bip340_verify
from valun_core.zk_privacy import (
    H_POINT, prove_dh_tuple, ring_sign_1_of_n, ring_verify_1_of_n, verify_dh_tuple,
)
from valun_core.zk_range_and_clearing import prove_pedersen_range64, verify_pedersen_range64

ZERO = bytes(32)
G33 = encode_point(G)
H33 = encode_point(_point_mul(2))


def _key(x):
    return KeyPair.from_secret(x.to_bytes(32, "big"))


def _rx(z, e, x):
    # Test witnesses are known, including decoys. Compare x coordinates so
    # even opposite commitments collide across SEC1 and x-only BIP340.
    return encode_point(_point_mul((z - e * x) % N))[1:]


def _sigma_points(proof, witnesses, ring_size=0):
    root = int.from_bytes(proof[:24], "big")
    challenges = [root] * len(witnesses)
    pos = 24
    if ring_size:
        # Left-nested COR stores the prefix XORs in descending order.
        for i in reversed(range(1, ring_size)):
            prefix = int.from_bytes(proof[pos:pos + 24], "big")
            challenges[i] = challenges[i] ^ prefix
            challenges[i - 1] = prefix
            pos += 24
    points = []
    for x, e in zip(witnesses, challenges, strict=True):
        z = int.from_bytes(proof[pos:pos + 32], "big")
        points.append(_rx(z, e, x))
        pos += 32
    assert pos == len(proof)
    return points


def _verified_batch(x, msg, **kwargs):
    kp = _key(x)
    sk, pk = kp.secret_bytes, kp.pubkey
    sig = schnorr_sign(msg, sk, pk, **kwargs)
    assert schnorr_verify(sig, msg, pk)
    tap = bip340_sign(sk, msg, **kwargs)
    assert bip340_verify(pk[1:], msg, tap)

    dlog = sigma.prove_dlog_sigma(sk, msg, **kwargs)
    assert sigma.verify_dlog_sigma(pk, msg, dlog)
    # Same witness twice forces leaf separation even with a frozen RNG.
    cand = sigma.prove_cand_dlog_sigma([sk, sk], msg, **kwargs)
    assert sigma.verify_cand_dlog_sigma([pk, pk], msg, cand)
    statement = G33, H33, pk, encode_point(_point_mul(2 * x))
    dht = sigma.prove_dht_sigma(sk, *statement, msg, **kwargs)
    assert sigma.verify_dht_sigma(*statement, msg, dht)

    ring = [G33, pk]
    cor = sigma.prove_cor_dlog_sigma(1, sk, ring, msg, **kwargs)
    assert sigma.verify_cor_dlog_sigma(ring, msg, cor)
    combined = sigma.prove_cand_cor_dlog_sigma(1, sk, ring, sk, msg, **kwargs)
    assert sigma.verify_cand_cor_dlog_sigma(ring, pk, msg, combined)

    points = [sig[1:33], tap[:32]]
    points += _sigma_points(dlog, [x])
    points += _sigma_points(cand, [x, x])
    points += _sigma_points(dht, [x])
    points += _sigma_points(cor, [1, x], 2)
    points += _sigma_points(combined, [1, x, x], 2)
    return (sig, tap, dlog, cand, dht, cor, combined), points


def test_frozen_rng_across_messages_keys_protocols_and_leaves(monkeypatch):
    monkeypatch.setattr(os, "urandom", lambda n: bytes(n))
    # Vary each input independently, keeping the other fixed.
    cases = [(73, i.to_bytes(32, "big")) for i in range(52)]
    cases += [(x, b"fixed message") for x in range(3, 55)]
    seen = set()
    for x, msg in cases:
        _, points = _verified_batch(x, msg)
        for rx in points:
            assert rx not in seen
            seen.add(rx)
    assert len(seen) == 104 * 11


def test_live_rng_repeated_inputs():
    batches = [_verified_batch(73, b"same", aux_rand=None) for _ in range(4)]
    assert len({rx for _, points in batches for rx in points}) == 4 * 11
    for signatures in zip(*(proofs for proofs, _ in batches), strict=True):
        assert len(set(signatures)) == 4


def test_explicit_zero_aux_is_reproducible(monkeypatch):
    first = _verified_batch(73, b"same", aux_rand=ZERO)
    assert first == _verified_batch(73, b"same", aux_rand=ZERO)
    monkeypatch.setattr(os, "urandom", lambda n: bytes(n))
    assert first == _verified_batch(73, b"same")


def test_raw_nonce_kwargs_rejected():
    sk = _key(3).secret_bytes
    with pytest.raises(TypeError, match="nonce_scalar"):
        sigma.prove_dlog_sigma(sk, b"m", nonce_scalar=1)
    with pytest.raises(TypeError, match="nonces"):
        sigma.prove_cand_dlog_sigma([sk, sk], b"m", nonces=[1, 2])


def test_combined_proof_requires_co_witness():
    with pytest.raises(sigma.SigmaProverError, match="co-secret"):
        sigma.prove_cand_cor_dlog_sigma(0, _key(1).secret_bytes, [G33, H33], None, b"m")


def test_nonce_known_answer_and_separation():
    def derive(domain=b"test", salt=b"leaf"):
        return hedged_nonce_scalar(
            bytes(range(32)), G33, b"message", domain=domain,
            aux_rand=bytes(range(32, 64)), salt=salt,
        )

    assert derive() == 0x2B3151516D693E4E7A97AF5FEA24F3D6ABDA4C9469B0EE2661376DAEFE2D7E4F
    assert len({derive(), derive(domain=b"other"), derive(salt=b"other")}) == 3


def test_nonce_retries_zero_mod_order(monkeypatch):
    from valun_core import schnorr

    counters = []

    def digest(data):
        if data.startswith(b"valun/hedged-nonce/k/1:"):
            counters.append(int.from_bytes(data[-4:], "big"))
            return (N + counters[-1]).to_bytes(32, "big")
        return blake2b256(data)

    monkeypatch.setattr(schnorr, "blake2b256", digest)
    assert hedged_nonce_scalar(_key(1).secret_bytes, G33, b"m", domain=b"test", aux_rand=ZERO) == 1
    assert counters == [0, 1]


@pytest.mark.parametrize("bad", [b"", bytes(31), bytes(33), "0" * 32])
def test_aux_length_and_type(bad):
    with pytest.raises(CryptoError, match="aux_rand"):
        hedged_nonce_scalar(_key(3).secret_bytes, G33, b"m", domain=b"test", aux_rand=bad)


def test_sibling_changes_rekey_real_leaves(monkeypatch):
    monkeypatch.setattr(os, "urandom", lambda n: bytes(n))
    kp = _key(7)
    msg = b"same"
    seen = set()
    for y in (2, 3):
        other = _key(y)
        pair = [kp.pubkey, other.pubkey]
        cand = sigma.prove_cand_dlog_sigma([kp.secret_bytes, other.secret_bytes], msg)
        assert sigma.verify_cand_dlog_sigma(pair, msg, cand)
        seen.add(_sigma_points(cand, [7, y])[0])

        statement = G33, other.pubkey, kp.pubkey, _key(7 * y).pubkey
        dht = sigma.prove_dht_sigma(kp.secret_bytes, *statement, msg)
        assert sigma.verify_dht_sigma(*statement, msg, dht)
        assert not sigma.verify_dht_sigma(*statement, msg + b"!", dht)
        assert not sigma.verify_dht_sigma(*statement, msg, dht[:24] + N.to_bytes(32, "big"))
        seen.add(_sigma_points(dht, [7])[0])

        cor = sigma.prove_cor_dlog_sigma(0, kp.secret_bytes, pair, msg)
        assert sigma.verify_cor_dlog_sigma(pair, msg, cor)
        seen.add(_sigma_points(cor, [7, y], 2)[0])

        ring = [kp.pubkey, G33]
        combined = sigma.prove_cand_cor_dlog_sigma(0, kp.secret_bytes, ring, other.secret_bytes, msg)
        assert sigma.verify_cand_cor_dlog_sigma(ring, other.pubkey, msg, combined)
        seen.add(_sigma_points(combined, [7, 1, y], 2)[0])
    assert len(seen) == 8

    # The co-witness must also be bound to the choice of real ring member.
    for i, x in enumerate([7, 1]):
        proof = sigma.prove_cand_cor_dlog_sigma(i, _key(x).secret_bytes, ring, kp.secret_bytes, msg)
        assert sigma.verify_cand_cor_dlog_sigma(ring, kp.pubkey, msg, proof)
        seen.add(_sigma_points(proof, [7, 1, 7], 2)[-1])
    assert len(seen) == 10


def _privacy_batch(tag, **kwargs):
    dh = prove_dh_tuple(secret_scalar=7, r_point33=H33, domain=tag, **kwargs)
    assert verify_dh_tuple(dh, expected_domain=tag)
    kp = _key(7)
    ring = ring_sign_1_of_n(signer_kp=kp, ring_pubkeys33=[kp.pubkey, G33], message=tag, **kwargs)
    assert ring_verify_1_of_n(ring)
    ring_rx = _rx(int(ring["responses_hex"][0], 16), int(ring["challenges_hex"][0], 16), 7)
    proof = prove_pedersen_range64(value=5, blinding=7, bit_length=3, context_tag=tag, **kwargs)
    assert verify_pedersen_range64(proof)
    # Recover the low bit's real commitment (bit 1) from the public transcript.
    root = bytes.fromhex(proof["e_root_hex"])
    e = int.from_bytes(blake2b256(root + bytes(2)), "big") % N
    e1 = (e - int(proof["e0_hex"][0], 16)) % N
    z1 = int(proof["z1_hex"][0], 16)
    ci = decode_point(bytes.fromhex(proof["bit_commitments_hex"][0]))
    p1 = _point_add(ci, _point_mul(-1, H_POINT))
    bit_rx = encode_point(_point_add(_point_mul(z1), _point_mul(-e1, p1)))[1:]
    return bytes.fromhex(dh["a1_hex"])[1:], ring_rx, bit_rx


def test_privacy_proofs_live_and_frozen(monkeypatch):
    live = [_privacy_batch(b"same") for _ in range(4)]
    assert len({rx for batch in live for rx in batch}) == 12
    explicit = _privacy_batch(b"same", aux_rand=ZERO)
    monkeypatch.setattr(os, "urandom", lambda n: bytes(n))
    assert explicit == _privacy_batch(b"same")
    assert len(set(explicit + _privacy_batch(b"other"))) == 6


@pytest.fixture
def frozen_frost(monkeypatch):
    monkeypatch.setattr(os, "urandom", lambda n: bytes(n))
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes(n))
    monkeypatch.setattr(secrets, "randbelow", lambda n: 72)
    monkeypatch.setattr(frost, "time_ns", lambda: 0)
    roster = tuple(frost.Domain(i, _key(i).pubkey, ZERO, _key(i + 3).pubkey) for i in frost.IDS)
    return frost.DKGContext(ZERO, ZERO, ZERO, 1, frost.ROLE_HOT, ZERO, roster)


def test_frost_dealer_hedges_repeated_coefficients(frozen_frost):
    points = set()
    for ctx in (frozen_frost, replace(frozen_frost, ceremony_nonce=b"x" * 32)):
        ceremony = frost.Ceremony(ctx)
        dealers = [frost.Dealer(ctx, i) for i in frost.IDS]
        for dealer in dealers:
            ceremony.commit(dealer.id, dealer.seal)
        for dealer in dealers:
            opening = dealer.reveal(ceremony)
            ceremony.open(dealer.id, opening)
            assert opening[:66] == _key(73).pubkey * 2
            challenge = frost._pok(ctx.digest, dealer.id, opening[:99])
            rx = _rx(int.from_bytes(opening[99:], "big"), challenge, 73)
            assert rx == opening[67:99] and rx not in points
            points.add(rx)
    assert len(points) == 6


@pytest.mark.parametrize("profile", [b"cand", b"dlog", b"issue24", b"receipt"])
def test_frost_repeated_signing_under_frozen_entropy(frozen_frost, profile):
    ctx = frozen_frost
    msg = b"tx-payload"
    if profile == b"receipt":
        ctx = replace(ctx, role=frost.ROLE_RECEIPT)
    shares = [73 + i * 19 for i in frost.IDS]
    group = frost.Group(ctx, _key(73).pubkey, tuple(_key(x).pubkey for x in shares))
    p = frost.Proposal(ZERO, ZERO, 1, 0, ZERO, G33, H33, ZERO, ZERO, blake2b256(msg), profile=profile)
    seen = set()

    def unique(rx):
        assert len(rx) == 32 and rx not in seen
        seen.add(rx)

    with ExitStack() as stack:
        endpoints = []
        for i, x in zip(frost.IDS, shares, strict=True):
            db = stack.enter_context(frost.NonceJournal(":memory:"))
            db.initialize_parent(p)
            endpoints.append(frost.Signer(frost.KeyShare(group, i, x), db, identity_secret=i))
        coord = frost.Coordinator(endpoints)
        if profile == b"issue24":
            batch = frost.Issuance.prepare([(13 * frost.UNIT, 555)], allow_below_equilibrium_floor=True)
            # Repeated masks stress per-leaf separation as well as cross-proof separation.
            assert batch.rho == 73 and all(x == 73 for _, x in batch.witnesses[:-1])
        for _ in range(2):
            if profile == b"cand":
                signed = coord.sign_cand(p, msg, 73)
                assert frost.verify_cand(group.key, group.key, msg, signed.proof)
                unique(_sigma_points(signed.proof, [73, 73])[0])
            elif profile == b"dlog":
                signed = coord.sign_dlog(p, msg)
                assert frost.verify_dlog(group.key, msg, signed.proof)
            elif profile == b"receipt":
                signed = coord.sign_receipt(p)
                assert schnorr_verify(signed.proof, p.wire(), group.key)
            else:
                signed = coord.sign_issuance(p, msg, batch)
                proof = signed.proof
                assert frost.verify_issuance(batch.statement, group.key, msg, proof)
                root = int.from_bytes(proof[:24], "big")
                for index, (bit, mask) in enumerate(batch.witnesses):
                    start = 24 + 88 * index
                    left = int.from_bytes(proof[start:start + 24], "big")
                    offset = start + 24 + 32 * bit
                    response = int.from_bytes(proof[offset:offset + 32], "big")
                    unique(_rx(response, left ^ root if bit else left, mask))
                unique(_rx(int.from_bytes(proof[-64:-32], "big"), root, batch.rho))
            session = signed.session
            unique(session.aggregate[1:])
            for row, z in zip(session.rows, signed.partials, strict=True):
                assert session.verify_partial(row.id, z)
                unique(row.hiding[1:])
                unique(row.binding[1:])
                unique(row.signature[1:33])
                # Subtract the known test witness contribution. Distinct x coordinates
                # exclude both equal and negated nonces in the two response equations.
                weight = frost.lagrange(signed.signers)[row.id]
                unique(_rx(z, session.challenge * weight, shares[row.id - 1]))
        assert not coord.quarantined


def test_frost_cand_adaptor_repeated_presign_under_frozen_entropy(frozen_frost):
    """Close V100-P5-HIGH-01: FrostCandSigner + frost_cand_pre_sign hedge nonces under frozen RNG."""
    from valun_core import taproot_adaptor as ta

    ctx = frozen_frost
    msg = b"ergo-adaptor-bytes-to-sign"
    shares = [73 + i * 19 for i in frost.IDS]
    group = frost.Group(ctx, _key(73).pubkey, tuple(_key(x).pubkey for x in shares))
    p = frost.Proposal(ZERO, ZERO, 1, 0, ZERO, G33, H33, ZERO, ZERO, blake2b256(msg), profile=b"cand")
    point = _key(6).pubkey
    sibling_sk = (79).to_bytes(32, "big")
    keys = (group.key, _key(79).pubkey)

    with ExitStack() as stack:
        journals = [stack.enter_context(frost.NonceJournal(":memory:")) for _ in frost.IDS]
        for j in journals:
            j.initialize_parent(p)
        signers = [
            ta.FrostCandSigner(frost.KeyShare(group, i, x), j, identity_secret=i)
            for i, x, j in zip(frost.IDS, shares, journals, strict=True)
        ]
        coord = ta.FrostCandCoordinator(signers)
        pre1 = ta.frost_cand_pre_sign(coord, p, msg, point, sibling_sk, pair=(1, 2))
        pre2 = ta.frost_cand_pre_sign(coord, p, msg, point, sibling_sk, pair=(1, 2))
        assert pre1 != pre2
        assert ta.cand_pre_verify(keys, msg, point, pre1)
        assert ta.cand_pre_verify(keys, msg, point, pre2)
        # All 3 journals (including 3rd non-signing replica) recorded 4 distinct x-coords per call = 8 total.
        assert len(journals[0].consumed_x_coords) == 8
        assert journals[0].consumed_x_coords == journals[1].consumed_x_coords == journals[2].consumed_x_coords
        assert not coord.quarantined


@pytest.mark.parametrize("fill_byte", [0x00, 0x42])
def test_fafrost_dealer_blinding_pok_hedged_under_frozen_rng(monkeypatch, fill_byte):
    """FaFrostDealer 229 B openings hedge BOTH threshold PoK and ECDH blinding PoK under frozen RNG."""
    monkeypatch.setattr(os, "urandom", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(secrets, "randbelow", lambda n: 72)
    monkeypatch.setattr(frost, "time_ns", lambda: 0)
    roster = tuple(frost.Domain(i, _key(i).pubkey, ZERO, _key(i + 3).pubkey) for i in frost.IDS)
    base_ctx = frost.DKGContext(ZERO, ZERO, ZERO, 1, frost.ROLE_HOT, ZERO, roster)

    seen_rx = set()
    for ctx in (base_ctx, replace(base_ctx, ceremony_nonce=b"x" * 32)):
        ceremony = frost.Ceremony(ctx)
        dealers = [frost.FaFrostDealer(ctx, i) for i in frost.IDS]
        for dealer in dealers:
            ceremony.commit(dealer.id, dealer.seal)
        for dealer in dealers:
            opening = dealer.reveal(ceremony)
            assert len(opening) == 229
            ceremony.open(dealer.id, opening)
            assert opening[:66] == _key(73).pubkey * 2
            assert opening[131:164] == _key(73).pubkey
            c_pok = frost._pok(ctx.digest, dealer.id, opening[:99])
            rx_pok = _rx(int.from_bytes(opening[99:131], "big"), c_pok, 73)
            assert rx_pok == opening[67:99] and rx_pok not in seen_rx
            seen_rx.add(rx_pok)
            c_blind = frost._blind_pok(ctx.digest, dealer.id, opening[:99] + opening[131:197])
            rx_blind = _rx(int.from_bytes(opening[197:229], "big"), c_blind, 73)
            assert rx_blind == opening[165:197] and rx_blind not in seen_rx
            seen_rx.add(rx_blind)
    assert len(seen_rx) == 12


@pytest.mark.parametrize("fill_byte", [0x00, 0x42])
def test_fafrost_signer_ia_dleq_and_cand_hedged_under_frozen_rng(monkeypatch, fill_byte):
    """FaFROST Signer, IAMaskOpening Chaum-Pedersen DLEQ, and FaFrostCandSigner hedge under frozen RNG."""
    from valun_core import taproot_adaptor as ta

    # Build a real 229 B FaFROST group with distinct shares & blinding keys first, then freeze RNG!
    roster = tuple(frost.Domain(i, _key(i).pubkey, ZERO, _key(i + 3).pubkey) for i in frost.IDS)
    ctx = frost.DKGContext(ZERO, ZERO, ZERO, 1, frost.ROLE_HOT, b"\x11" * 32, roster)
    cer = frost.Ceremony(ctx)
    dealers = {i: frost.FaFrostDealer(ctx, i) for i in frost.IDS}
    for i, d in dealers.items():
        cer.commit(i, d.seal)
    for i, d in dealers.items():
        cer.open(i, d.reveal(cer))
    shares = [cer.receive(i, {j: dealers[j].evaluation(cer, i) for j in frost.IDS}) for i in frost.IDS]
    group = shares[0].group

    monkeypatch.setattr(os, "urandom", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(frost.secrets, "token_bytes", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(ta.secrets, "token_bytes", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(secrets, "randbelow", lambda n: 72)
    monkeypatch.setattr(frost, "time_ns", lambda: 0)
    monkeypatch.setattr(ta, "time_ns", lambda: 0)

    msg = b"fafrost-frozen-rng-payload"
    p = frost.Proposal(ZERO, ZERO, 1, 0, ZERO, G33, H33, ZERO, ZERO, blake2b256(msg))

    # 1. Repeated FaFROST Signer sessions + repeated IA DLEQ openings under frozen RNG
    dleq_t1_points = set()
    dleq_t2_points = set()
    agg_nonces = set()
    with ExitStack() as stack:
        journals = [stack.enter_context(frost.NonceJournal(":memory:")) for _ in frost.IDS]
        for j in journals:
            j.initialize_parent(p)
        signers = [frost.Signer(shares[i - 1], journals[i - 1], identity_secret=i) for i in frost.IDS]
        coord = frost.Coordinator(signers)
        for _ in range(2):
            sp = coord.sign_dlog(p, msg, pair=(1, 2))
            assert frost.verify_dlog(group.key, msg, sp.proof)
            assert not sp.session.verify_partial(1, int(sp.partials[0]))
            assert sp.session.aggregate[1:] not in agg_nonces
            agg_nonces.add(sp.session.aggregate[1:])
            # Trigger IA DLEQ mask opening on a forged peer share across 2 distinct recorded sessions
            forged_share = signers[0].sign_share_value(sp.session.request, (int(sp.partials[0]) + 7) % N)
            challenge = frost.IAChallenge(
                sid=sp.session.request.sid(group),
                request=sp.session.request,
                rows=sp.session.rows,
                share_a=int(forged_share),
                sig_a=forged_share.signature,
                share_b=int(sp.partials[1]),
                sig_b=sp.partials[1].signature,
            )
            seal = signers[1].ia_commit(challenge)
            assert frost.verify_ia_seal(group, seal)
            opening = signers[1].ia_reveal(challenge, {2: seal})
            assert frost.verify_ia_mask_opening(group, opening, expected_seal=seal.seal)
            dleq_t1_points.add(opening.dleq_t1[1:])
            dleq_t2_points.add(opening.dleq_t2[1:])
        assert len(agg_nonces) == 2
        assert len(dleq_t1_points) == 2
        assert len(dleq_t2_points) == 2
        assert not coord.quarantined

    # 2. Repeated FaFrostCandSigner + fafrost_cand_pre_sign under frozen RNG (pairwise masked)
    point = _key(6).pubkey
    sibling_sk = (79).to_bytes(32, "big")
    keys = (group.key, _key(79).pubkey)
    with ExitStack() as stack:
        journals = [stack.enter_context(frost.NonceJournal(":memory:")) for _ in frost.IDS]
        for j in journals:
            j.initialize_parent(p)
        cand_signers = [ta.FaFrostCandSigner(shares[i - 1], journals[i - 1], identity_secret=i) for i in frost.IDS]
        cand_coord = ta.FaFrostCandCoordinator(cand_signers)
        pre1 = ta.fafrost_cand_pre_sign(cand_coord, p, msg, point, sibling_sk, pair=(1, 2))
        pre2 = ta.fafrost_cand_pre_sign(cand_coord, p, msg, point, sibling_sk, pair=(1, 2))
        assert pre1 != pre2
        assert ta.cand_pre_verify(keys, msg, point, pre1)
        assert ta.cand_pre_verify(keys, msg, point, pre2)
        assert len(journals[0].consumed_x_coords) == 8
        assert journals[0].consumed_x_coords == journals[1].consumed_x_coords == journals[2].consumed_x_coords
        assert not cand_coord.quarantined


@pytest.mark.parametrize("fill_byte", [0x00, 0x42])
def test_blind_warrant_hedged_under_frozen_rng(monkeypatch, fill_byte):
    """Blind threshold warrants (ROLE_WARRANT = 0x03) hedge enclave & blinding nonces under frozen RNG."""
    from valun_core import blind_warrant as bw

    group, signers = bw.run_threshold_dkg(seed=b"frozen-rng-warrant-dkg")
    for s in signers.values():
        s.configure_quota("merchant-frozen", "AP2", max_warrants=128, max_nanoerg=2_000_000_000)

    monkeypatch.setattr(os, "urandom", lambda n: bytes([fill_byte]) * n)

    claim = bw.WarrantClaim(
        warrant_id=blake2b256(b"frozen-warrant-id"),
        claimant_pk=_key(55).pubkey,
        predicate_hash=blake2b256(b"frozen-predicate"),
        amount_nanoerg=10_000_000,
        vault_nft_id=b"\x31" * 32,
        expiry_height=1_945_000,
    )
    seen_ax = set()
    seen_agg = set()
    for idx in range(4):
        custom_rng = (lambda n: bytes([fill_byte]) * n) if idx >= 2 else None
        res = bw.issue_blind_threshold_warrant(
            [signers[1], signers[2]],
            claim,
            session_id=blake2b256(f"frozen-warrant-session-{fill_byte}-{idx}".encode()),
            merchant_id="merchant-frozen",
            rail="AP2",
            blinding_rng=custom_rng,
        )
        assert len(res.signature65) == 65
        assert len(res.warrant_wire178) == 178
        assert bw.ergo_schnorr_verify(group.pubkey_compressed33, res.message, res.signature65)
        assert schnorr_verify(res.signature65, res.message, group.pubkey_compressed33)
        ax = res.signature65[1:33]
        agg_hex = res.enclave_transcript.aggregate_nonce_hex
        assert ax not in seen_ax
        assert agg_hex not in seen_agg
        seen_ax.add(ax)
        seen_agg.add(agg_hex)
    assert len(seen_ax) == 4 and len(seen_agg) == 4


@pytest.mark.parametrize("fill_byte", [0x00, 0x42])
def test_v110_wa_crit02_surety_kernel_concat_and_frozen_rng_zero_key_leak(monkeypatch, fill_byte):
    """Lane 4's exact 2-signature key-extraction reproducer (`msg_a + tag_a == msg_b + tag_b` + frozen RNG)
    against BOTH `schnorr_sign_ergo` and `FrostQuorum.sign_threshold` proves 0-bit key leakage."""
    from itertools import count as _count
    from valun_core import surety_kernel as sk_mod

    vault_nft = bytes.fromhex("31" * 32)
    quorum = sk_mod.FrostQuorum.run_dkg(b"lane4-crit02-quorum", vault_nft)
    assert not hasattr(quorum, "_secret_shares")
    assert len(quorum.journals) == 3

    victim_sk, victim_pk = sk_mod.keypair_from_seed(b"lane4-crit02-victim")

    # Completely freeze OS RNG + secrets + wall-clock timers!
    monkeypatch.setattr(os, "urandom", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(frost.secrets, "token_bytes", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(frost, "time_ns", lambda: 0)
    monkeypatch.setattr(sk_mod.time, "time_ns", lambda: 0)

    def _assert_no_key_extraction(sig_a: bytes, msg_a: bytes, sig_b: bytes, msg_b: bytes, pk: bytes) -> None:
        assert sk_mod.schnorr_verify_ergo(sig_a, msg_a, pk)
        assert sk_mod.schnorr_verify_ergo(sig_b, msg_b, pk)
        assert sig_a[:33] != sig_b[:33]
        assert sig_a[1:33] != sig_b[1:33]
        e_a = int.from_bytes(blake2b256(sig_a[:33] + msg_a + pk), "big")
        e_b = int.from_bytes(blake2b256(sig_b[:33] + msg_b + pk), "big")
        z_a = int.from_bytes(sig_a[33:65], "big")
        z_b = int.from_bytes(sig_b[33:65], "big")
        if e_a != e_b:
            cand_sk = ((z_a - z_b) * pow((e_a - e_b) % N, -1, N)) % N
            if cand_sk != 0:
                assert encode_point(_point_mul(cand_sk, G)) != pk

    # 1. `schnorr_sign_ergo`: 16 concatenation-collision pairs + VM rollback counter reset
    seen_single_rx = set()
    for i in range(16):
        msg_a = f"msg-{i}-".encode()
        tag_a = b"AB" + f"-tail-{i}".encode()
        msg_b = msg_a + b"A"
        tag_b = b"B" + f"-tail-{i}".encode()
        assert msg_a != msg_b and (msg_a + tag_a == msg_b + tag_b)
        sig_a = sk_mod.schnorr_sign_ergo(victim_sk, msg_a, aux_seed=tag_a)
        sig_b = sk_mod.schnorr_sign_ergo(victim_sk, msg_b, aux_seed=tag_b)
        _assert_no_key_extraction(sig_a, msg_a, sig_b, msg_b, victim_pk)
        seen_single_rx.update((sig_a[1:33], sig_b[1:33]))
    assert len(seen_single_rx) == 32

    # Even under full VM snapshot rollback (resetting monotonic counter + frozen RNG + frozen clock),
    # explicit 4-byte length framing on `(message, aux_seed)` still prevents nonce reuse!
    monkeypatch.setattr(sk_mod, "_SCHNORR_NONCE_COUNTER", _count(0))
    rb_a = sk_mod.schnorr_sign_ergo(victim_sk, b"A", aux_seed=b"BC")
    monkeypatch.setattr(sk_mod, "_SCHNORR_NONCE_COUNTER", _count(0))
    rb_b = sk_mod.schnorr_sign_ergo(victim_sk, b"AB", aux_seed=b"C")
    _assert_no_key_extraction(rb_a, b"A", rb_b, b"AB", victim_pk)

    # 2. `FrostQuorum.sign_threshold`: concatenation-collision pairs + repeated identical inputs
    seen_frost_rx = set()
    for i in range(8):
        msg_a = f"warrant-{i}-".encode()
        tag_a = b"XY" + f"-s-{i}".encode()
        msg_b = msg_a + b"X"
        tag_b = b"Y" + f"-s-{i}".encode()
        assert msg_a != msg_b and (msg_a + tag_a == msg_b + tag_b)
        pair = ((1, 2), (1, 3), (2, 3))[i % 3]
        sig_a = quorum.sign_threshold(msg_a, pair=pair, session_tag=tag_a)
        sig_b = quorum.sign_threshold(msg_b, pair=pair, session_tag=tag_b)
        _assert_no_key_extraction(sig_a, msg_a, sig_b, msg_b, quorum.group_pk)
        seen_frost_rx.update((sig_a[1:33], sig_b[1:33]))
    # Identical (msg, tag) signed twice under frozen RNG must still produce distinct nonces!
    rep_1 = quorum.sign_threshold(b"identical-msg", pair=(1, 2), session_tag=b"identical-tag")
    rep_2 = quorum.sign_threshold(b"identical-msg", pair=(1, 2), session_tag=b"identical-tag")
    assert sk_mod.schnorr_verify_ergo(rep_1, b"identical-msg", quorum.group_pk)
    assert sk_mod.schnorr_verify_ergo(rep_2, b"identical-msg", quorum.group_pk)
    assert rep_1[1:33] != rep_2[1:33]
    seen_frost_rx.update((rep_1[1:33], rep_2[1:33]))
    assert len(seen_frost_rx) == 18

    # All 3 independent per-domain NonceJournals recorded every observed commitment x-coord!
    assert quorum.journals[0].consumed_x_coords == quorum.journals[1].consumed_x_coords == quorum.journals[2].consumed_x_coords
    assert len(quorum.journals[0].consumed_x_coords) >= 18 * 4
    quorum.close()


@pytest.mark.parametrize("fill_byte", [0x00, 0x42])
def test_zk_credit_bureau_hedged_under_frozen_rng(monkeypatch, fill_byte):
    """Sidecar Slot 4 ZK Blind Credit Bureau hedges all FROST, rerandomization, and NIZK nonces under frozen RNG."""
    from valun_core import zk_credit_bureau as zk

    bureau = zk.FrostCreditBureau.setup_2of3(b"frozen-rng-credit-bureau")
    registry = zk.SlashRevocationRegistry()
    expiry_h = 2_100_000
    firms_sk = [
        zk.hedged_nonce_scalar(b"frozen-firm", i.to_bytes(4, "big"), aux_rand=blake2b256(f"ff-{i}".encode()))
        for i in range(4)
    ]
    reqs = [
        bureau.create_blind_request(
            firms_sk[i],
            tier_bucket=1,
            clean_settlement_count=12 + i * 3,
            default_epoch_bitmap=0,
            expiry_height=expiry_h,
            aux_rand=blake2b256(f"freq-{i}".encode()),
        )
        for i in range(4)
    ]
    creds, cohort = bureau.issue_blind_batch_cohort(
        reqs, signer_ids=(1, 2), aux_rand=blake2b256(b"fcoh")
    )
    y_slash_sk = zk.hedged_nonce_scalar(b"frozen-slash", b"y", aux_rand=blake2b256(b"fys"))
    y_slash_pk = zk.encode_point(zk.point_mul(y_slash_sk, zk.G))

    # Freeze OS entropy completely!
    monkeypatch.setattr(os, "urandom", lambda n: bytes([fill_byte]) * n)

    # 1. FROST 2-of-3 signing produces distinct aggregate nonces across messages AND across quorums
    seen_frost_r = set()
    for msg in (b"credit-msg-1", b"credit-msg-2"):
        for quorum in ((1, 2), (1, 3), (2, 3)):
            sig65 = bureau.sign_2of3(msg, quorum)
            assert zk.verify_frost_schnorr(bureau.group_pubkey_bytes, msg, sig65)
            rx = sig65[1:33]
            assert rx not in seen_frost_r
            seen_frost_r.add(rx)
    assert len(seen_frost_r) == 6

    # 2. Credit presentations across distinct verifier contexts & firms share 0 curve points or NIZK nonces
    seen_pts = set()
    seen_chals = set()
    for bank_ctx in (b"BankA/slot4", b"BankB/slot4", b"BankC/slot4"):
        for idx in (0, 1):
            pres = zk.present_credit_credential(
                creds[idx],
                firms_sk[idx],
                cohort,
                registry,
                verifier_context=bank_ctx,
                current_height=2_050_000,
                required_max_tier=1,
                min_clean_cycles=12,
                y_slash_pubkey33=y_slash_pk,
            )
            assert zk.verify_credit_presentation(
                pres,
                bureau.group_pubkey_bytes,
                cohort,
                registry,
                expected_verifier_context=bank_ctx,
                current_height=2_050_000,
                required_max_tier=1,
                required_min_clean_cycles=12,
                y_slash_pubkey33=y_slash_pk,
            )
            pres_pts = [
                pres.c_cred_bytes, pres.c_count_bytes, pres.c_bmp_bytes, pres.d_prime_bytes,
                pres.u_bytes, pres.v_bytes, pres.e_bytes, pres.delta_bytes,
                pres.j_ctx_bytes, pres.w_ctx_bytes,
                pres.slash_escrow.c1_bytes, pres.slash_escrow.c2_bytes,
            ]
            for pt in pres_pts:
                assert pt not in seen_pts
                seen_pts.add(pt)
            for chal in (
                pres.zero_bitmap_proof.e,
                pres.sk_ownership_dht.e,
                pres.linkage_dht.e,
                pres.binding_delta_dlog.e,
            ):
                assert chal not in seen_chals
                seen_chals.add(chal)
    assert len(seen_pts) == 6 * 12
    assert len(seen_chals) == 6 * 4


@pytest.mark.parametrize("fill_byte", [0x00, 0x42])
def test_v110_wb_high02_three_vendor_dkg_frozen_rng_zero_key_leak(monkeypatch, fill_byte):
    """V110-WB-HIGH-02: Under completely frozen RNG (`secrets.randbelow -> 40`, `os.urandom -> const`),
    `three_vendor_dkg` ECDSA (`SECP256K1`/`P256`/`P384`), Feldman DKG openings, and 2-of-3 FROST
    receipts leak 0 bits of `identity_sk` or the 2-of-3 DKG master key."""
    from datetime import datetime, timezone
    from valun_core import three_vendor_dkg as dkg

    clock = datetime(2026, 12, 16, 19, 0, 0, tzinfo=timezone.utc)
    manifest = dkg.default_release_manifest_path().read_bytes()
    release = dkg.authenticate_manifest(manifest)

    # Generate distinct real identities/channels BEFORE freezing RNG
    channel = {i: dkg.ECPrivateKey.from_scalar(dkg.SECP256K1, 100 + i * 37) for i in dkg.IDS}
    identity = {i: dkg.ECPrivateKey.from_scalar(dkg.SECP256K1, 500 + i * 97) for i in dkg.IDS}
    roster = {
        i: dkg.Hello(
            channel[i].public_key().compressed(),
            blake2b256(f"eta-{fill_byte}-{i}".encode()),
            identity[i].public_key().compressed(),
        )
        for i in dkg.IDS
    }
    digests = tuple(blake2b256(f"ev-{fill_byte}-{i}".encode()) for i in dkg.IDS)

    # Completely freeze OS RNG + secrets.randbelow (Lane 4's exact `40` reproducer!) + secrets.token_bytes
    monkeypatch.setattr(os, "urandom", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(secrets, "randbelow", lambda n: 40 % max(n, 1))
    monkeypatch.setattr(dkg.secrets, "token_bytes", lambda n: bytes([fill_byte]) * n)
    monkeypatch.setattr(dkg.secrets, "randbelow", lambda n: 40 % max(n, 1))

    # 1. ECDSA identity signing across SECP256K1, P-256, and P-384 leaks 0 bits across F2/R1/ vs F2/R2/
    for curve, sk_val in (
        (dkg.SECP256K1, identity[1].d),
        (dkg.P256, 0x123456789ABCDEF0123456789ABCDEF),
        (dkg.P384, 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF),
    ):
        ec_sk = dkg.ECPrivateKey.from_scalar(curve, sk_val)
        ec_pk = ec_sk.public_key()
        m1 = b"F2/R1/round-1-seal-message"
        m2 = b"F2/R2/round-2-opening-message"
        sig1 = ec_sk.sign_ecdsa_raw(m1)
        sig2 = ec_sk.sign_ecdsa_raw(m2)
        ec_pk.verify_ecdsa_raw(sig1, m1)
        ec_pk.verify_ecdsa_raw(sig2, m2)
        r1 = int.from_bytes(sig1[: curve.size], "big")
        r2 = int.from_bytes(sig2[: curve.size], "big")
        # Distinct messages MUST produce distinct r values (zero repeated-k ECDSA key extraction!)
        assert r1 != r2

    # 2. 2-Round Feldman DKG ceremony under frozen RNG:
    #    - Distinct roles produce distinct group keys
    #    - Lane 4's `a_j = z_j * (1 + c_j)^-1 mod N` extraction MUST FAIL for every dealer
    #    - Reconstructed 2-of-3 master secret is NOT equal to any frozen constant (e.g., 3 * 41 = 123)
    captured_openings: dict[int, bytes] = {}
    orig_verify = dkg.ECPublicKey.verify_ecdsa_raw

    def spy_verify(self_pk, sig_raw, msg_raw):
        if msg_raw.startswith(b"F2/R2/"):
            # msg = b"F2/R2/" (6) + ctx (32) + barrier (32) + u(j) (1) + opening (131)
            j_id = msg_raw[6 + 32 + 32]
            captured_openings[j_id] = msg_raw[6 + 32 + 32 + 1 :]
        return orig_verify(self_pk, sig_raw, msg_raw)

    monkeypatch.setattr(dkg.ECPublicKey, "verify_ecdsa_raw", spy_verify)

    setup1, summary1 = dkg.ceremony(release, roster, digests, 1, channel, identity)
    openings_role1 = dict(captured_openings)
    captured_openings.clear()
    setup2, summary2 = dkg.ceremony(release, roster, digests, 2, channel, identity)
    assert summary1["group"] != summary2["group"]

    ctx1 = bytes.fromhex(summary1["context"])
    assert set(openings_role1) == {1, 2, 3}
    extracted_sum = 0
    seen_a_pts = set()
    seen_r_pts = set()
    for j in dkg.IDS:
        op = openings_role1[j]
        assert len(op) == 131
        a_pt_bytes, b_pt_bytes, r_pt_bytes = op[0:33], op[33:66], op[66:99]
        # Under frozen RNG, a_j != b_j != r_j and every dealer has distinct commitments
        assert a_pt_bytes != b_pt_bytes
        assert a_pt_bytes != r_pt_bytes
        assert b_pt_bytes != r_pt_bytes
        assert a_pt_bytes not in seen_a_pts
        assert r_pt_bytes not in seen_r_pts
        seen_a_pts.add(a_pt_bytes)
        seen_r_pts.add(r_pt_bytes)
        # Lane 4 extraction check: z_j * (1 + c_j)^-1 mod N MUST NOT recover a_j!
        z_j = int.from_bytes(op[99:131], "big")
        c_j = dkg.challenge_pok(ctx1, j, op[:99])
        cand_a = (z_j * pow((1 + c_j) % N, -1, N)) % N
        assert dkg._encode_k1(dkg._base_k1(cand_a)) != a_pt_bytes
        extracted_sum = (extracted_sum + cand_a) % N
    group1_pt, shares1, _pub1 = setup1
    assert dkg._encode_k1(dkg._base_k1(extracted_sum)) != dkg._encode_k1(group1_pt)
    # Reconstructed master secret != frozen 3 * 41
    master_sk1 = (shares1[1] * dkg._lagrange((1, 2), 1) + shares1[2] * dkg._lagrange((1, 2), 2)) % N
    assert dkg._base_k1(master_sk1) == group1_pt
    assert master_sk1 != (3 * 41) % N

    # 3. 2-of-3 FROST receipt signing under frozen RNG produces distinct nonces & leaks 0 bits
    burned: set[bytes] = set()
    ctx2 = bytes.fromhex(summary2["context"])
    group2_pk = bytes.fromhex(summary2["group"])
    seen_frost_rx = set()
    sigs_same_pair = []
    for pair in ((1, 2), (1, 3), (2, 3)):
        rec = dkg.frost_sign_receipt(setup2, ctx2, pair, burned)
        sig_bytes = bytes.fromhex(rec["signature"])
        msg_bytes = bytes.fromhex(rec["message"])
        assert schnorr_verify(sig_bytes, msg_bytes, group2_pk)
        assert sig_bytes[1:33] not in seen_frost_rx
        seen_frost_rx.add(sig_bytes[1:33])

    # Sign two distinct messages AND repeated identical messages with same pair under frozen RNG
    for msg in (b"frost-frozen-msg-A", b"frost-frozen-msg-B", b"frost-frozen-msg-A"):
        rec = dkg.frost_sign_receipt(setup2, ctx2, (1, 2), burned, message=msg)
        sig_bytes = bytes.fromhex(rec["signature"])
        assert schnorr_verify(sig_bytes, msg, group2_pk)
        assert sig_bytes[1:33] not in seen_frost_rx
        seen_frost_rx.add(sig_bytes[1:33])
        sigs_same_pair.append((sig_bytes, msg))
    assert len(seen_frost_rx) == 6

    # Verify Schnorr 2-signature key extraction fails across distinct-message pair
    (sig_a, msg_a), (sig_b, msg_b) = sigs_same_pair[0], sigs_same_pair[1]
    e_a = int.from_bytes(blake2b256(sig_a[:33] + msg_a + group2_pk), "big")
    e_b = int.from_bytes(blake2b256(sig_b[:33] + msg_b + group2_pk), "big")
    z_a = int.from_bytes(sig_a[33:65], "big")
    z_b = int.from_bytes(sig_b[33:65], "big")
    if e_a != e_b:
        cand_master = ((z_a - z_b) * pow((e_a - e_b) % N, -1, N)) % N
        if cand_master != 0:
            assert encode_point(_point_mul(cand_master, G)) != group2_pk
