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
            batch = frost.Issuance.prepare([(13 * frost.UNIT, 555)])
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
