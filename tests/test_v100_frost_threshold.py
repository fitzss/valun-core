"""Offline, disposable Wave 3 vectors. No enclave credentials or network calls."""

import json
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from itertools import combinations, permutations
from threading import Barrier

import pytest

from enclave.tee_attestation import build_state_receipt_message
from valun_core import ergo_sigma_prover as sigma
from valun_core import frost_threshold as f
from valun_core import schnorr, zk_privacy
from valun_core.cbor import blake2b256 as H
from valun_core.frost_threshold import IDS, MAX_VALUE, ROLE_HOT, ROLE_RECEIPT, UNIT
from valun_core.schnorr import N
from valun_core.schnorr import decode_point as dec
from valun_core.schnorr import encode_point as enc


def be(n, size=32):
    return n.to_bytes(size, "big")


def label(name):
    return H(b"wave3/" + name.encode())


def secret(name):
    return int.from_bytes(label(name), "big") % (N - 1) + 1


def pub(n):
    return enc(f._mul(n))


def flip(b):
    return bytes([b[0] ^ 1]) + b[1:]


class Draw(random.Random):
    randbelow = random.Random.randrange
    token_bytes = random.Random.randbytes


@pytest.fixture(autouse=True)
def disposable_entropy(monkeypatch, request):
    monkeypatch.setattr(f, "secrets", Draw(request.node.name))


def context(role=ROLE_HOT):
    roster = tuple(f.Domain(i, pub(secret(f"A/identity{i}")), label(f"A/quote{i}"),
                            pub(secret(f"A/channel{i}"))) for i in reversed(IDS))
    name = "A/hot" if role == ROLE_HOT else "A/receipt"
    return f.DKGContext(label("network"), label("A/nft"), label("policy"), 1,
                        role, label(name + "/ceremony"), roster)


def sealed(ctx, quarantine=None):
    ceremony = f.Ceremony(ctx, quarantine)
    dealers = {i: f.Dealer(ctx, i) for i in IDS}
    for i, dealer in dealers.items():
        ceremony.commit(i, dealer.seal)
    return ceremony, dealers


def deliveries(ceremony, dealers, i):
    return {j: d.evaluation(ceremony, i) for j, d in dealers.items()}


@pytest.fixture(scope="module")
def ceremonies():
    results = {}
    # Match the independent Wave 3 synthetic A/hot and A/receipt SHA256 streams.
    for role, name in [(ROLE_HOT, "A/hot"), (ROLE_RECEIPT, "A/receipt")]:
        ctx = context(role)
        scalars = []
        for j in IDS:
            tag = f"{name}/{j}".encode()
            prefix = b"wave3/synthetic/" + be(len(tag), 4) + tag
            # Preserve the two coefficient draws. The proof nonce is now hedged.
            scalars.extend(int.from_bytes(sha256(prefix + be(k)).digest(), "big") for k in (1, 2))
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(f, "_scalar", iter(scalars).__next__)
            ceremony, dealers = sealed(ctx)
        openings = {j: d.reveal(ceremony) for j, d in dealers.items()}
        for j, op in openings.items():
            ceremony.open(j, op)
        shares = [ceremony.receive(i, deliveries(ceremony, dealers, i)) for i in IDS]
        results[role] = ceremony, dealers, shares
    return results


@pytest.mark.parametrize("role,digest,key", [
    (ROLE_HOT, "c408bca49053c637c76d2fc9bab4942ea306831ea7f3908b2e6dc511366a729c",
     "021fe075dd5ba6fdb8716ba09ca818a4af1e932a5a8a2d3d1c5232c4797043f1f3"),
    (ROLE_RECEIPT, "2d13485ec220c4a6ef10b355d643da3341aa5ed49906b44b137649ef8ec43ecb",
     "02230f150325e8fa73170621c7600f7152a54f80c0ce758bdd16f857c0f7843bb8"),
])
def test_wave3_dkg_vectors(ceremonies, role, digest, key):
    ceremony, dealers, shares = ceremonies[role]
    ctx, group = ceremony.context, shares[0].group
    assert len(ctx.wire()) == 434 and ctx.digest.hex() == digest
    assert group.key.hex() == key and all(s.group == group for s in shares)
    assert sum(len(d.seal) for d in dealers.values()) == 96
    assert sum(len(d.reveal(ceremony)) for d in dealers.values()) == 393
    for j, d in dealers.items():
        op = d.reveal(ceremony)
        prefix = ctx.digest + bytes([j])
        assert d.seal == H(b"F2/commit/" + prefix + op)
        a, b, r = (dec(op[k:k + 33]) for k in (0, 33, 66))
        c = int.from_bytes(H(b"F2/pok/" + prefix + op[:99]), "big") % N
        assert f._mul(int.from_bytes(op[99:], "big")) == f.add(r, f._mul(c, a))
        for i in IDS:
            share = d.evaluation(ceremony, i)
            assert len(share) == 32
            assert f._mul(int.from_bytes(share, "big")) == f.add(a, f._mul(i, b))
    for pair in combinations(IDS, 2):
        weights = f.lagrange(pair)
        assert pub(sum(weights[i] * shares[i - 1].secret for i in pair) % N) == group.key
    assert f.lagrange((2, 3)) == {2: 3, 3: N - 2}


def test_full_roster_barrier_and_seal_swap(ceremonies):
    ctx = context()
    assert f.DOMAINS == {1: "GCP_INTEL_TDX", 2: "GCP_AMD_SEV_SNP", 3: "AWS_NITRO"}
    for roster in [ctx.roster[:2], ctx.roster[:2] + (ctx.roster[0],),
                   ctx.roster[:2] + (replace(ctx.roster[2], identity_key=flip(ctx.roster[0].identity_key)),)]:
        with pytest.raises(ValueError):
            replace(ctx, roster=roster)
    with pytest.raises(ValueError):
        replace(ctx, role=0)
    with pytest.raises(ValueError):
        replace(ctx, network=b"")
    ref, dealers, shares = ceremonies[ROLE_HOT]
    c = f.Ceremony(ctx)
    for j in (1, 2):
        c.commit(j, dealers[j].seal)
    with pytest.raises(ValueError, match="barrier"):
        dealers[1].reveal(c)
    with pytest.raises(ValueError, match="barrier"):
        c.open(1, dealers[1].reveal(ref))
    c.commit(3, dealers[3].seal)
    c.open(1, dealers[1].reveal(c))
    with pytest.raises(ValueError, match="incomplete"):
        c.receive(1, deliveries(c, dealers, 1))
    # Last dealer cannot change its seal after seeing honest openings.
    with pytest.raises(f.DomainFault, match="seal"):
        c.commit(3, f.Dealer(ctx, 3).seal)
    with pytest.raises(ValueError):
        c.open(3, dealers[3].reveal(ref))
    with pytest.raises(ValueError, match="incomplete"):
        f.Coordinator(shares[:2])
    with pytest.raises(ValueError, match="inconsistent"):
        f.Coordinator(shares[:2] + ceremonies[ROLE_RECEIPT][2][2:])


@pytest.mark.parametrize("attack,reason", [
    ("seal", "opening"), ("pok", "PoK"), ("scalar", "PoK"),
    ("curve", "curve"), ("prefix", "prefix"), ("x", "field prime"),
])
def test_dkg_bad_opening(attack, reason):
    ctx = context()
    ref, dealers = sealed(ctx)
    op = dealers[1].reveal(ref)
    bad = {
        "seal": op, "pok": op[:-1] + flip(op[-1:]), "scalar": op[:99] + be(N),
        "curve": op[:33] + b"\x02" + bytes(32) + op[66:],
        "prefix": op[:66] + b"\x04" + op[67:], "x": b"\x02" + be(schnorr.P) + op[33:],
    }[attack]
    c = f.Ceremony(ctx)
    seal = f.opening_seal(ctx.digest, 1, bad)
    c.commit(1, flip(seal) if attack == "seal" else seal)
    for j in (2, 3):
        c.commit(j, dealers[j].seal)
    with pytest.raises(f.DomainFault, match=reason):
        c.open(1, bad)
    with pytest.raises(ValueError):
        c.open(1, op)


def test_bad_private_share_aborts_candidate():
    c, dealers = sealed(context())
    for i, d in dealers.items():
        c.open(i, d.reveal(c))
    packet = deliveries(c, dealers, 3)
    with pytest.raises(ValueError, match="incomplete"):
        c.receive(3, {1: packet[1]})
    with pytest.raises(f.DomainFault, match="Feldman"):
        c.receive(3, {**packet, 2: flip(packet[2])})
    with pytest.raises(ValueError, match="aborted"):
        c.receive(3, packet)


MSG = b"disposable unsigned transaction"


def proposal(message=MSG):
    return f.Proposal(label("network"), label("A/nft"), 1, 0, label("B0"), pub(11),
                      pub(12), label("policy"), label("journal"), H(message))


@pytest.fixture
def journals():
    with ExitStack() as stack:
        yield [stack.enter_context(f.NonceJournal(":memory:")) for _ in IDS]


def members(ceremonies, role, journals, p):
    for journal in journals:
        journal.initialize_parent(p)
    return [f.Signer(s, db, identity_secret=secret(f"A/identity{s.id}"))
            for s, db in zip(ceremonies[role][2], journals, strict=True)]


@pytest.mark.parametrize("profile", [b"dlog", b"cand"])
def test_concurrent_sessions_and_all_splices(ceremonies, journals, profile):
    p = proposal()
    coord = f.Coordinator(members(ceremonies, ROLE_HOT, journals, p))
    barrier = Barrier(4)

    def worker(index):
        barrier.wait(timeout=15)
        if profile == b"cand":
            return coord.sign_cand(p, MSG, 321)
        return coord.sign_dlog(p, MSG)

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(worker, range(8)))
    key = coord.group.key
    assert len({s.session.request.sid(coord.group) for s in results}) == 8
    for i, signed in enumerate(results):
        assert signed.signers == (1, 2)
        if profile == b"cand":
            assert sigma.verify_cand_dlog_sigma([pub(321), key], MSG, signed.proof)
        else:
            assert sigma.verify_dlog_sigma(key, MSG, signed.proof)
        assert all(signed.session.verify_partial(j, signed.partials[j - 1]) for j in (1, 2))
    splices = list(permutations(results, 2))
    assert sum(not x.session.verify_partial(1, y.partials[0]) for x, y in splices) == 56
    assert all(len(db.consumed_x_coords) == 32 for db in journals)


def signed_row(group, sid, row):
    digest = H(b"F2/row/" + group.context.digest + sid + row.row())
    sig = schnorr.schnorr_sign(digest, be(secret(f"A/identity{row.id}")))
    return replace(row, signature=sig)


class MaliciousObserverEndpoint:
    def __init__(self, inner):
        self._inner, self.group, self.id = inner, inner.group, inner.id

    def commit(self, req):
        return self._inner.commit(req)

    def observe(self, req, row):
        raise f.NonceReuse("forged accusation")

    def respond(self, req, rows):
        return self._inner.respond(req, rows)

    def abort(self, req):
        self._inner.abort(req)


def test_forged_observer_accusation(ceremonies, journals):
    msg = b"tx-payload"
    p = proposal(msg)
    one, two, three = members(ceremonies, ROLE_HOT, journals, p)
    coord = f.Coordinator([one, two, MaliciousObserverEndpoint(three)])
    result = coord.sign_dlog(p, msg, pair=(1, 2))
    assert result.signers == (1, 2) and f.verify_dlog(coord.group.key, msg, result.proof)
    assert coord.quarantined == frozenset({3})


def test_signed_replay_after_restart(ceremonies, journals, tmp_path, monkeypatch):
    p = proposal()
    path = tmp_path / "observer.sqlite"
    req = f.Request(p, b"dlog", MSG, b"", label("previous"), (1, 3))
    with f.NonceJournal(path) as db:
        one, two, _ = members(ceremonies, ROLE_HOT, [journals[0], db, journals[2]], p)
        row = one.commit(req)
        two.observe(req, row)
        one.abort(req)
    group = one.group
    proofs = []

    def replay(request):
        reflected = f.Commitment(1, flip(row.binding), pub(91))
        return signed_row(group, request.sid(group), reflected)

    with f.NonceJournal(path) as db:
        signers = members(ceremonies, ROLE_HOT, [journals[0], db, journals[2]], p)
        observe = db.observe

        def record(sid, peer, **kwargs):
            try:
                observe(sid, peer, **kwargs)
            except f.NonceReuse as exc:
                proofs.append(exc.proof)
                raise

        monkeypatch.setattr(db, "observe", record)
        monkeypatch.setattr(signers[0], "commit", replay)
        coord = f.Coordinator(signers)
        result = coord.sign_dlog(p, MSG)
    assert coord.quarantined == {1} and result.signers == (2, 3)
    assert f.verify_dlog(group.key, MSG, result.proof)
    proof, = proofs
    assert proof.offender_id == 1 and proof.sid_a == req.sid(group) and proof.row_a == row
    assert proof.row_b.hiding == flip(row.binding) and f.verify_replay_fraud_proof(group, proof)
    for bad in (replace(proof, offender_id=2), replace(proof, sid_a=bytes(32)),
                replace(proof, row_a=replace(row, signature=b"")),
                replace(proof, sid_b=proof.sid_a, row_b=row),
                replace(proof, row_b=signed_row(group, proof.sid_b, f.Commitment(1, pub(92), pub(93))))):
        assert not f.verify_replay_fraud_proof(group, bad)
    # A published row is evidence too, even if the conflicting row has the same SID.
    conflict = signed_row(group, proof.sid_a, proof.row_b)
    with pytest.raises(f.NonceReuse) as caught:
        journals[0].observe(proof.sid_a, conflict)
    assert f.verify_replay_fraud_proof(group, caught.value.proof)


def test_observer_rejects_invalid_request_or_signature_before_burn(ceremonies, journals):
    p = proposal()
    share = ceremonies[ROLE_HOT][2][0]
    one, _, three = members(ceremonies, ROLE_HOT, journals, p)
    with pytest.raises(ValueError, match="identity"):
        f.Signer(share, journals[0], secret("A/identity2"))
    one = f.Signer(share, journals[0], be(secret("A/identity1")))
    req = f.Request(p, b"dlog", MSG, b"", label("observe"), (1, 2))
    row = one.commit(req)
    digest = H(b"F2/row/" + one.group.context.digest + req.sid(one.group) + row.row())
    assert schnorr.schnorr_verify(row.signature, digest, one.group.context.roster[0].identity_key)
    foreign = replace(p, network=b"\xff" * 32, slot=999999)
    for invalid in (replace(req, proposal=foreign, profile=b"NOT_A_PROFILE"),
                    replace(req, message=b"bad"), replace(req, profile=b"NOT_A_PROFILE")):
        with pytest.raises(ValueError):
            three.observe(invalid, signed_row(one.group, invalid.sid(one.group), row))
    for invalid in (replace(row, signature=b""), replace(row, signature=bytes(65)),
                    replace(row, hiding=flip(row.hiding))):
        with pytest.raises(ValueError, match="signature"):
            three.observe(req, invalid)
    assert journals[2].nonce_state(row) is None and not journals[2].consumed_x_coords
    three.observe(req, row)
    assert journals[2].nonce_state(row) == "OBSERVED"


@pytest.mark.parametrize("signature", [b"", bytes(65)])
def test_coordinator_excludes_unauthenticated_signer(ceremonies, journals, monkeypatch, signature):
    p = proposal()
    signers = members(ceremonies, ROLE_HOT, journals, p)
    row = f.Commitment(1, pub(801), pub(802), signature)
    monkeypatch.setattr(signers[0], "commit", lambda req: row)
    coord = f.Coordinator(signers)
    result = coord.sign_dlog(p, MSG)
    assert coord.quarantined == {1} and result.signers == (2, 3)
    assert f.verify_dlog(coord.group.key, MSG, result.proof)
    assert all(db.nonce_state(row) is None for db in journals)


def test_concurrent_pending_limit(ceremonies, journals):
    p = proposal()
    one, _, _ = members(ceremonies, ROLE_HOT, journals, p)

    def submit(index):
        req = f.Request(p, b"dlog", MSG, b"", be(index), (1, 2))
        try:
            one.commit(req)
        except ValueError as exc:
            assert "pending session limit" in str(exc)
            return None
        return req

    with ThreadPoolExecutor(16) as pool:
        accepted = [req for req in pool.map(submit, range(250)) if req is not None]
    assert len(accepted) == len(one._pending) == f.MAX_PENDING_SESSIONS == 4
    assert len(journals[0].consumed_x_coords) == 8
    one.abort(accepted[0])
    assert submit(250) is not None


def test_binding_packet(ceremonies):
    group = ceremonies[ROLE_HOT][2][0].group
    rows = (f.Commitment(1, pub(5), pub(6)), f.Commitment(2, pub(7), pub(8)))
    sid = label("sid")
    profile, message, aux = b"cand", b"abc", b"def"
    expected = (b"F2/rho/" + be(4, 4) + profile + sid + group.key + be(3, 4) + message
                + be(3, 4) + aux + b"".join(row.row() for row in rows))
    rho = f.binding_factors(profile, sid, group.key, message, aux, rows)
    for row in rows:
        assert len(row.row()) == 67 and row.nonce_id == H(b"F2/id/" + row.row())
        assert rho[row.id] == int.from_bytes(H(expected + bytes([row.id])), "big") % N
    for bad in [(rows[1], rows[0]), (rows[0], rows[0])]:
        with pytest.raises(ValueError):
            f.binding_factors(profile, sid, group.key, message, aux, bad)
    assert rho != f.binding_factors(profile, sid, group.key, message + b"d", b"ef", rows)


@pytest.mark.parametrize("stage", ["RESERVED", "PUBLISHED", "CONSUMED"])
def test_abrupt_process_exit(tmp_path, stage):
    path = tmp_path / "burn.sqlite"
    p = proposal()
    row = f.Commitment(1, pub(19), pub(20))
    # No cleanup, connection close, Python shutdown, or checkpoint in the child.
    code = f"""
import os
from valun_core.frost_threshold import Proposal, Commitment, NonceJournal
p, row = {p!r}, {row!r}
db = NonceJournal({str(path)!r})
db.initialize_parent(p)
db.lock_parent(p)
db.reserve(bytes(32), row)
if {stage!r} != 'RESERVED':
    db.publish(bytes(32), row)
if {stage!r} == 'CONSUMED':
    db.consume(bytes(32), row, p)
os._exit(17)
"""
    assert subprocess.run([sys.executable, "-B", "-c", code], timeout=30, check=False).returncode == 17
    with f.NonceJournal(path) as db:
        assert db.nonce_state(row) == stage
        assert db.lock_status(p) == "PENDING"
        with pytest.raises(f.NonceReuse):
            db.reserve(label("new sid"), row)
        with pytest.raises(f.NonceReuse):
            db.observe(f.Commitment(1, pub(42), flip(row.hiding)))
        assert db.consumed_x_coords == {row.hiding[1:], row.binding[1:]}


def test_journal_state_machine_and_reflections(journals):
    db, peer, other = journals
    p = proposal()
    db.initialize_parent(p)
    db.lock_parent(p)
    sid = label("sid")
    row = f.Commitment(1, pub(190), pub(200))
    with pytest.raises(ValueError):
        f.Commitment(1, row.hiding, flip(row.hiding))
    with pytest.raises(ValueError):
        db.publish(sid, row)
    db.reserve(sid, row)
    with pytest.raises(ValueError):
        db.consume(sid, row, p)
    db.publish(sid, row)
    with pytest.raises(ValueError):
        db.publish(sid, row)
    with pytest.raises(ValueError):
        db.consume(label("switch"), row, p)
    db.consume(sid, row, p)
    with pytest.raises(ValueError):
        db.consume(sid, row, p)
    with pytest.raises(f.NonceReuse):
        db.reserve(sid, f.Commitment(1, pub(98), pub(99)))
    peer.observe(row)
    other.observe(row)
    for attack in [row, replace(row, hiding=flip(row.hiding), binding=pub(88)),
                   replace(row, hiding=pub(89), binding=flip(row.binding)),
                   f.Commitment(1, row.binding, pub(90)), f.Commitment(1, pub(91), row.hiding)]:
        with pytest.raises(f.NonceReuse):
            db.reserve(label("new"), attack)
        for observer in (peer, other):
            with pytest.raises(f.NonceReuse):
                observer.observe(attack)
        assert all(j.consumed_x_coords == {row.hiding[1:], row.binding[1:]} for j in journals)


def test_abort_and_consume_before_partial(ceremonies, journals, monkeypatch):
    p = proposal()
    first, second, _ = members(ceremonies, ROLE_HOT, journals, p)
    req = f.Request(p, b"dlog", MSG, b"", label("attempt 1"), (1, 2))
    row = first.commit(req)
    first.abort(req)
    with pytest.raises(ValueError, match="no live"):
        first.respond(req, (row, row))
    with pytest.raises(f.NonceReuse):
        journals[0].reserve(label("attempt 2"), row)

    req = replace(req, salt=label("attempt 3"))
    rows = (first.commit(req), second.commit(req))
    first.observe(req, rows[1])
    consume = journals[0].consume

    def crash_after_commit(*args):
        consume(*args)
        raise RuntimeError("injected crash")

    monkeypatch.setattr(journals[0], "consume", crash_after_commit)
    with pytest.raises(RuntimeError, match="crash"):
        first.respond(req, rows)
    assert journals[0].nonce_state(rows[0]) == "CONSUMED"
    with pytest.raises(ValueError, match="no live"):
        first.respond(req, rows)


def test_file_backed_compare_and_swap_races(tmp_path):
    path = tmp_path / "race.sqlite"
    p = proposal()
    row = f.Commitment(1, pub(45), pub(46))
    barrier = Barrier(2)
    with f.NonceJournal(path) as a, f.NonceJournal(path) as b:
        a.initialize_parent(p)

        def compete(j):
            db = (a, b)[j]
            barrier.wait(timeout=10)
            try:
                db.reserve(be(j), row)
                reserved = True
            except f.NonceReuse:
                reserved = False
            barrier.wait(timeout=10)
            try:
                db.lock_parent(replace(p, journal_hash=be(j)))
                locked = True
            except ValueError:
                locked = False
            return reserved, locked

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(compete, (0, 1)))
        assert [sum(column) for column in zip(*results)] == [1, 1]
        assert a.consumed_x_coords == b.consumed_x_coords and len(a.consumed_x_coords) == 2


def test_l1_supersession_cancels_in_flight_response(ceremonies, journals):
    p = proposal()
    one, two, _ = members(ceremonies, ROLE_HOT, journals, p)
    req = f.Request(p, b"dlog", MSG, b"", label("in flight"), (1, 2))
    rows = (one.commit(req), two.commit(req))
    two.observe(req, rows[0])
    winner = f.ConfirmedSpend(proposal(b"competing spend"), label("child"))
    journals[1].reconcile_l1_confirmed_parent(p, lambda *_: winner)
    with pytest.raises(ValueError, match="inactive parent"):
        two.respond(req, rows)
    assert journals[1].lock_status(p) == "SUPERSEDED"
    assert len(journals[1].consumed_x_coords) == 4
    with pytest.raises(f.NonceReuse):
        journals[1].reserve(label("recycle"), rows[1])


def test_changed_request_or_unobserved_peer_cannot_elicit_partial(ceremonies, journals):
    p = proposal()
    one, two, _ = members(ceremonies, ROLE_HOT, journals, p)
    req = f.Request(p, b"dlog", MSG, b"", label("original"), (1, 2))
    rows = (one.commit(req), two.commit(req))
    one.observe(req, rows[1])
    with pytest.raises(ValueError, match="changed signing request"):
        one.respond(replace(req, profile=b"cand", aux=b"other"), rows)
    with pytest.raises(ValueError, match="missing or changed peer"):
        two.respond(req, rows)
    with pytest.raises(ValueError, match="no live"):
        one.respond(req, rows)


def test_receipt_sign_bit_retries(ceremonies, journals, monkeypatch):
    p = proposal()
    coord = f.Coordinator(members(ceremonies, ROLE_RECEIPT, journals, p))
    attempts = []
    original = coord._attempt

    def record(req, siblings):
        result = original(req, siblings)
        attempts.append(result)
        return result

    monkeypatch.setattr(coord, "_attempt", record)
    for _ in range(6):
        signed = coord.sign_receipt(p)
        assert 0 < signed.session.challenge < 2**255
        assert 0 < int.from_bytes(signed.proof[33:], "big") < 2**255
        assert schnorr.schnorr_verify(signed.proof, p.wire(), coord.group.key)
    assert None in attempts and attempts.count(None) == len(attempts) - 6
    assert all(len(db.consumed_x_coords) == 4 * len(attempts) for db in journals)


def ack(i, p):
    return schnorr.schnorr_sign(p.wire(), be(secret(f"A/identity{i}")), aux_rand=be(i))


def test_seam_a_split_quorum_and_persistent_supersession(ceremonies, journals, tmp_path):
    alpha = proposal(b"alpha")
    beta = replace(proposal(b"beta"), next_root=pub(23))
    assert len(alpha.wire()) == len(beta.wire()) == 274
    path = tmp_path / "nitro.sqlite"
    # Two independent TDX snapshots. Honest replicas share gossip but lock
    # only proposals in which they participate.
    with f.NonceJournal(":memory:") as fork, f.NonceJournal(path) as nitro:
        a = [journals[0], journals[1], nitro]
        b = [fork, journals[1], nitro]
        left = f.Coordinator(members(ceremonies, ROLE_RECEIPT, a, alpha))
        right = f.Coordinator(members(ceremonies, ROLE_RECEIPT, b, beta))
        group = left.group
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(left.sign_receipt, alpha, pair=(1, 2)),
                    pool.submit(right.sign_receipt, beta, pair=(1, 3))]
            ra, rb = [job.result().receipt() for job in jobs]
        for r in (ra, rb):
            assert r.finality == f.ReceiptFinality.PROVISIONAL_UNTIL_L1
            assert len(r.signature) == 65 and f.verify_receipt(group.key, r.proposal.wire(), r.signature)
            with pytest.raises(ValueError, match="PROVISIONAL"):
                f.verify_receipt_finality(r, group)
        acks = {i: ack(i, alpha) for i in IDS}
        for bad in ({1: acks[1], 2: acks[2]}, {**acks, 3: ack(3, beta)}):
            with pytest.raises(ValueError, match="PROVISIONAL"):
                f.verify_receipt_finality(ra, group, acks=bad)
        assert f.verify_receipt_finality(ra, group, acks=acks) == f.ReceiptFinality.FINAL_3OF3_UNANIMOUS
        with pytest.raises(ValueError, match="invalid receipt"):
            f.verify_receipt_finality(replace(ra, signature=flip(ra.signature)), group, acks=acks)
        with pytest.raises(ValueError, match="conflicting"):
            nitro.lock_parent(alpha)
        with pytest.raises(ValueError, match="conflicting"):
            journals[1].lock_parent(beta)
        with pytest.raises(ValueError, match="unconfirmed"):
            nitro.reconcile_l1_confirmed_parent(beta, lambda *_: None)
        burns = nitro.consumed_x_coords
        assert burns == journals[1].consumed_x_coords

    winner = f.ConfirmedSpend(alpha, label("B1-alpha"))

    def lookup(network, vault, parent):
        assert (network, vault, parent) == (alpha.network, alpha.vault_nft, alpha.parent_box_id)
        return winner

    assert f.verify_receipt_finality(ra, group, lookup=lookup) == f.ReceiptFinality.FINAL_L1_CONFIRMED
    with pytest.raises(ValueError, match="SUPERSEDED"):
        f.verify_receipt_finality(rb, group, lookup=lookup, acks={i: ack(i, beta) for i in IDS})
    child = replace(proposal(b"child"), slot=1, parent_box_id=winner.successor_box_id,
                    parent_root=alpha.next_root, next_root=pub(24))
    with f.NonceJournal(path) as nitro:
        with pytest.raises(ValueError, match="stale"):
            nitro.lock_parent(child)
        with pytest.raises(ValueError, match="wrong confirmed"):
            nitro.reconcile_l1_confirmed_parent(beta, lambda *_: replace(winner, proposal=child))
        for db in [*journals[:2], nitro]:
            db.reconcile_l1_confirmed_parent(beta, lookup)
    with f.NonceJournal(path) as nitro:
        assert nitro.lock_status(beta) == "SUPERSEDED" and nitro.lock_status(alpha) == "CONFIRMED"
        assert nitro.consumed_x_coords == burns
        for invalid in (alpha, beta, replace(child, parent_root=beta.next_root),
                        replace(child, parent_box_id=label("B1-beta")), replace(child, slot=2)):
            with pytest.raises(ValueError, match="stale"):
                nitro.lock_parent(invalid)
        coord = f.Coordinator(members(ceremonies, ROLE_HOT, [*journals[:2], nitro], child))
        signed = coord.sign_dlog(child, b"child", pair=(2, 3))
        assert f.verify_dlog(coord.group.key, b"child", signed.proof)
        assert burns < nitro.consumed_x_coords
        assert nitro.lock_status(child) == "PENDING"


@pytest.mark.parametrize("fault", ["timeout", "bad-partial", "replay", "bad-dkg"])
@pytest.mark.parametrize("profile", ["receipt", "dlog", "cand", "issue24"])
def test_byzantine_tdx_failover(ceremonies, journals, monkeypatch, fault, profile):
    p = proposal()
    role = ROLE_RECEIPT if profile == "receipt" else ROLE_HOT
    signers = members(ceremonies, role, journals, p)
    coord = f.Coordinator(signers)
    original_key = coord.group.key
    tdx = signers[0]
    respond = tdx.respond
    if fault == "bad-dkg":
        candidate = replace(context(role), ceremony_nonce=label("failed candidate"))
        ceremony, dealers = sealed(candidate, coord.quarantine)
        with pytest.raises(f.DomainFault, match="opening"):
            ceremony.open(1, flip(dealers[1].reveal(ceremony)))
    elif fault == "replay":
        # Previously observed in the other role, before a TDX rollback.
        previous_role = ROLE_RECEIPT if role == ROLE_HOT else ROLE_HOT
        # Keep the non-signing observer's journal across roles.
        with f.NonceJournal(":memory:") as a, f.NonceJournal(":memory:") as b:
            previous = f.Coordinator(members(ceremonies, previous_role, [a, b, journals[2]], p))
            signed = previous.sign_receipt(p) if previous_role == ROLE_RECEIPT else previous.sign_dlog(p, MSG)
        stale = signed.session.rows[0]
        reflected = f.Commitment(1, pub(123), flip(stale.binding))
        monkeypatch.setattr(tdx, "commit", lambda req: signed_row(coord.group, req.sid(coord.group), reflected))
    else:
        def faulty(req, rows):
            if fault == "timeout":
                raise TimeoutError
            z = respond(req, rows)
            return None if z is None else (z + 1) % N

        monkeypatch.setattr(tdx, "respond", faulty)

    if profile == "receipt":
        signed = coord.sign_receipt(p)
        assert len(signed.proof) == 65 and schnorr.schnorr_verify(signed.proof, p.wire(), original_key)
    elif profile == "dlog":
        signed = coord.sign_dlog(p, MSG)
        assert len(signed.proof) == 56 and sigma.verify_dlog_sigma(original_key, MSG, signed.proof)
    elif profile == "cand":
        signed = coord.sign_cand(p, MSG, 1234)
        assert len(signed.proof) == 88
        assert sigma.verify_cand_dlog_sigma([pub(1234), original_key], MSG, signed.proof)
    else:
        batch = f.Issuance.prepare([(UNIT, 910)], allow_below_equilibrium_floor=True)
        signed = coord.sign_issuance(p, MSG, batch)
        assert len(signed.proof) == 2200
        assert f.verify_issuance(batch.statement, original_key, MSG, signed.proof)
    assert coord.quarantined == {1} and signed.signers == (2, 3)
    assert all(signed.session.verify_partial(i, z) for i, z in zip((2, 3), signed.partials))


def test_exact_tee_receipt_and_role_separation(ceremonies, journals):
    p = proposal()
    receipts = f.Coordinator(members(ceremonies, ROLE_RECEIPT, journals, p))
    hot = f.Coordinator(members(ceremonies, ROLE_HOT, journals, p))
    key = receipts.group.key
    p = replace(p, receipt_binding=f.ReceiptBinding(
        "valun-tee-state-receipt/1", hot.group.key.hex(), "urn:valun:phase1:offline", 1))
    msg = build_state_receipt_message(
        caller_nonce_hex=H(p.wire()).hex(), peer_pubkey_hex=hot.group.key.hex(),
        ephemeral_pubkey_hex=key.hex(), state_root_hex=p.next_root.hex(),
        audience="urn:valun:phase1:offline", issued_at=1,
    )
    result = receipts.sign_receipt(p, msg)
    assert result.finality == f.ReceiptFinality.PROVISIONAL_UNTIL_L1
    assert len(result.proof) == 65 and schnorr.schnorr_verify(result.proof, msg, key)
    assert not f.verify_receipt(key, msg + b"!", result.proof)
    assert not f.verify_receipt(key, msg, result.proof[:33] + be(2**255))
    assert not f.verify_receipt(key, msg, result.proof + b"!")
    with pytest.raises(ValueError, match="envelope"):
        receipts.sign_receipt(replace(p, slot=4), msg)
    with pytest.raises(ValueError, match="wrong role"):
        hot.sign_receipt(p)
    with pytest.raises(ValueError, match="wrong role"):
        receipts.sign_dlog(p, MSG)
    with pytest.raises(ValueError, match="transaction mismatch"):
        hot.sign_dlog(p, MSG + b"!")
    with pytest.raises(ValueError, match="foreign proposal"):
        hot.sign_dlog(replace(p, policy_hash=bytes(32)), MSG)


def anchored_binding():
    return f.ReceiptBinding("valun-tee-state-receipt/2", pub(333).hex(), "https://enclave.valun.tech",
                            2_000_000_000, "ab" * 32, 100, "cd" * 32, False)


def test_strict_tee_receipt_and_ack_binding(ceremonies, journals):
    binding = anchored_binding()
    p = replace(proposal(), receipt_binding=binding, profile=b"receipt")
    coord = f.Coordinator(members(ceremonies, ROLE_RECEIPT, journals, p))
    group = coord.group
    expected = build_state_receipt_message(
        **binding.fields(), caller_nonce_hex=H(p.wire()).hex(), ephemeral_pubkey_hex=group.key.hex(),
        state_root_hex=p.next_root.hex(), l1_vault_nft_id=p.vault_nft.hex())
    prefix, raw = expected.split(b":", 1)
    fields = json.loads(raw)

    def wire(obj):
        return prefix + b":" + json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

    unbound = proposal()
    forged = build_state_receipt_message(
        caller_nonce_hex=H(unbound.wire()).hex(), peer_pubkey_hex=pub(444).hex(),
        ephemeral_pubkey_hex=group.key.hex(), state_root_hex=p.next_root.hex(),
        audience=binding.audience, issued_at=binding.issued_at, schema=binding.schema,
        l1_vault_nft_id="de" * 32, l1_vault_r8_hex="ad" * 32, l1_anchor_height=99_999_999,
        l1_anchor_block_hash="be" * 32, l1_anchor_verified=True)
    with pytest.raises(ValueError):
        coord.sign_receipt(unbound, forged)
    changes = dict(schema="valun-tee-state-receipt/1", caller_nonce_hex="00" * 32,
                   ephemeral_pubkey_hex=pub(444).hex(), state_root_hex=pub(445).hex(),
                   peer_pubkey_hex=pub(444).hex(), audience="https://invalid", issued_at=1,
                   l1_vault_nft_id="de" * 32, l1_vault_r8_hex="ad" * 32, l1_anchor_height=99_999_999,
                   l1_anchor_block_hash="be" * 32, l1_anchor_verified=True, extra=True)
    bad = [wire({**fields, k: v}) for k, v in changes.items()]
    bad += [wire({k: v for k, v in fields.items() if k != missing}) for missing in fields]
    bad += [wire({**fields, "l1_anchor_height": v}) for v in (float("nan"), float("inf"),
                                                             float("-inf"), 100.0, True)]
    bad += [p.wire(), forged, expected + b" ", expected.replace(b"{", b'{"issued_at":1,', 1),
            wire({**fields, "l1_anchor_verified": 0})]
    for message in bad:
        with pytest.raises(ValueError):
            coord.sign_receipt(p, message)
    assert all(not db.consumed_x_coords and db.lock_status(p) is None for db in journals)
    receipt = coord.sign_receipt(p).receipt()
    assert receipt.message == expected and f.verify_receipt(group.key, expected, receipt.signature)
    with pytest.raises(ValueError, match="PROVISIONAL"):
        f.verify_receipt_finality(receipt, group, acks={i: ack(i, p) for i in IDS})
    acks = {i: schnorr.schnorr_sign(expected, be(secret(f"A/identity{i}"))) for i in IDS}
    assert f.verify_receipt_finality(receipt, group, acks=acks) == f.ReceiptFinality.FINAL_3OF3_UNANIMOUS
    winner = f.ConfirmedSpend(p, label("child"))
    assert f.verify_receipt_finality(receipt, group, lookup=lambda *_: winner) == f.ReceiptFinality.FINAL_L1_CONFIRMED
    for name in binding.fields():
        if name == "schema":
            continue
        other = replace(p, receipt_binding=replace(binding, **{name: changes[name]}))
        assert other.wire() != p.wire()
        with pytest.raises(ValueError, match="SUPERSEDED"):
            f.verify_receipt_finality(receipt, group, lookup=lambda *_: replace(winner, proposal=other))
    for message in (None, p.wire(), forged):
        with pytest.raises(ValueError):
            f.verify_receipt_finality(replace(receipt, message=message), group, lookup=lambda *_: winner)


@pytest.mark.parametrize("changes", [
    dict(schema="v3"), dict(schema="valun-tee-state-receipt/1"), dict(peer_pubkey_hex="02" + "00" * 32),
    dict(peer_pubkey_hex="ab" * 32), dict(audience=""), dict(issued_at=True), dict(issued_at=0),
    dict(l1_vault_r8_hex=None), dict(l1_anchor_height=-1), dict(l1_anchor_height=False),
    dict(l1_anchor_verified=1), dict(l1_anchor_block_hash="gg" * 32),
])
def test_invalid_receipt_binding(changes):
    with pytest.raises(ValueError):
        replace(anchored_binding(), **changes)


def test_native_proof_malleability_and_key_order(ceremonies, journals):
    p = proposal()
    coord = f.Coordinator(members(ceremonies, ROLE_HOT, journals, p))
    key, other = coord.group.key, pub(4242)
    dlog = coord.sign_dlog(p, MSG).proof
    with pytest.raises(ValueError, match="profile"):
        coord.sign_cand(p, MSG, 4242)
    with ExitStack() as stack:
        fresh = [stack.enter_context(f.NonceJournal(":memory:")) for _ in IDS]
        cand = f.Coordinator(members(ceremonies, ROLE_HOT, fresh, p)).sign_cand(p, MSG, 4242).proof
    assert len(dlog) == 56 and f.verify_dlog(key, MSG, dlog)
    assert len(cand) == 88 and f.verify_cand(other, key, MSG, cand)
    assert not f.verify_cand(key, other, MSG, cand)
    for proof, verify in [(dlog, lambda m, b: f.verify_dlog(key, m, b)),
                          (cand, lambda m, b: f.verify_cand(other, key, m, b))]:
        assert not verify(MSG + b"!", proof)
        for bad in [proof[:-1], proof + b"!", flip(proof), proof[:-32] + be(N), proof[:24] + be(N) + proof[56:]]:
            assert not verify(MSG, bad)


@pytest.mark.parametrize("value", [0, -UNIT, UNIT - 1, UNIT + 1, MAX_VALUE + 1, MAX_VALUE + UNIT])
def test_invalid_issuance_values(value):
    with pytest.raises(ValueError, match="issuance value"):
        f.Issuance.prepare([(value, 123)], allow_below_equilibrium_floor=True)


def test_shifted_boundaries_and_batch_limit():
    assert UNIT == 100_000 and MAX_VALUE == 1_677_721_500_000
    weights = [2**23 - 1] + [2**i for i in reversed(range(23))]
    for units in (1, 2, 2**23 - 1, 2**23, 2**23 + 1, 2**24 - 2, 2**24 - 1):
        bits = f.shifted_digits(units * UNIT)
        assert len(bits) == 24 and set(bits) <= {0, 1}
        assert units == 1 + sum(w * b for w, b in zip(weights, bits))
    for k in (0, 9):
        with pytest.raises(ValueError):
            f.Issuance.prepare([(UNIT, 1)] * k, allow_below_equilibrium_floor=True)


@pytest.mark.parametrize("k,size", [(1, 2200), (8, 16984)])
def test_compact_public_verification(ceremonies, journals, k, size):
    amounts = [MAX_VALUE, UNIT, 2 * UNIT, (2**23 - 1) * UNIT, 2**23 * UNIT,
               (2**23 + 1) * UNIT, MAX_VALUE - UNIT, 99 * UNIT]
    notes = [(v, secret(f"mask{i}")) for i, v in enumerate(amounts[:k])]
    batch = f.Issuance.prepare(notes, allow_below_equilibrium_floor=True)
    st = batch.statement
    assert len(st.digits) == 24 * k
    for i, (value, mask) in enumerate(notes):
        assert st.commitments[i] == zk_privacy.pedersen_commit(value, mask)[0]
        points = [dec(d) for d in st.digits[i * 24:i * 24 + 24]]
        low = points[1]
        for pt in points[2:]:
            low = f.add(f.add(low, low), pt)
        total = f.add(low, f._mul(8388607, points[0]))
        assert enc(f.add(f.add(total, dec(st.reblind)), f._mul(UNIT, zk_privacy.H_POINT))) == st.commitments[i]
    message = b"".join(st.digits) + st.reblind + b"".join(st.commitments)
    p = proposal(message)
    coord = f.Coordinator(members(ceremonies, ROLE_HOT, journals, p))
    proof = coord.sign_issuance(p, message, batch).proof
    key = coord.group.key
    assert len(proof) == size == 88 + 2112 * k
    assert f.verify_issuance(st, key, message, proof)
    if k == 1:
        for bad in [proof[:-1], proof + b"!", flip(proof), proof[:48] + be(N) + proof[80:],
                    proof[:-64] + be(N) + proof[-32:], proof[:-32] + be(N)]:
            assert not f.verify_issuance(st, key, message, bad)
        for wrong in [replace(st, digits=st.digits[:-1]), replace(st, digits=st.digits[::-1]),
                      replace(st, reblind=flip(st.reblind)), replace(st, commitments=(pub(42),))]:
            assert not f.verify_issuance(wrong, key, message, proof)
        assert not f.verify_issuance(st, key, message + b"!", proof)
        assert not f.verify_issuance(st, pub(42), message, proof)


def test_strict_profile_and_aux(ceremonies, tmp_path):
    group = ceremonies[ROLE_HOT][2][0].group
    p = proposal()
    leaf = f._leaf(pub(31), f._mul(32))
    req = f.Request(p, b"cand", MSG, leaf, label("aux"), (1, 2))
    bound = replace(p, profile=b"cand", aux_digest=H(leaf))
    assert len({p.wire(), bound.wire(), replace(bound, profile=None).wire(),
                replace(bound, aux_digest=None).wire()}) == 4
    replace(req, proposal=bound).validate(group)
    with pytest.raises(ValueError, match="digest"):
        replace(req, proposal=bound, aux=f._leaf(pub(31), f._mul(33))).validate(group)
    with pytest.raises(ValueError, match="profile"):
        replace(req, proposal=bound, profile=b"dlog", aux=b"").validate(group)
    shifted = b"valun/v100/shifted-cand/" + pub(4) + pub(5) + pub(6)
    replace(req, aux=shifted).validate(group)
    with pytest.raises(ValueError):
        replace(req, profile=b"dlog").validate(group)
    for bad in (b"\x01\x00\x05HELLO", flip(leaf), leaf[:-33] + bytes(33), leaf + leaf,
                leaf[:7] + bytes(33) + leaf[40:], shifted[:-1], shifted[:-66] + bytes(33) + pub(6)):
        with pytest.raises(ValueError):
            replace(req, aux=bad).validate(group)
    left, right = f._options(pub(34))
    bit = sigma._fs_cor([f._leaf(left, f._mul(1)), f._leaf(right, f._mul(2))])
    tree = f._and([bit] * 24 + [leaf])
    issue = replace(req, profile=b"issue24", aux=tree)
    issue.validate(group)
    for bad in (leaf, tree[:-1], flip(tree), tree.replace(right, pub(41), 1),
                tree.replace(pub(2), bytes(33), 1), tree[:-33] + bytes(33),
                f._and([bit] * 23 + [leaf]), f._and([bit] * 216 + [leaf])):
        with pytest.raises(ValueError):
            replace(issue, aux=bad).validate(group)
    path = tmp_path / "profile.sqlite"
    with f.NonceJournal(path) as db:
        db.initialize_parent(p)
        db.lock_parent(p, profile=b"dlog")
    with f.NonceJournal(path) as db:
        db.lock_parent(p, profile=b"dlog")
        for profile in (b"cand", b"issue24"):
            with pytest.raises(ValueError, match="profile"):
                db.lock_parent(p, profile=profile)


def test_infinite_aggregate_retries(ceremonies, journals, monkeypatch):
    p = proposal()
    signers = members(ceremonies, ROLE_HOT, journals, p)
    coord = f.Coordinator(signers)
    req = f.Request(p, b"dlog", MSG, b"", label("cancel"), (1, 2))
    rows = f.Commitment(1, pub(2), pub(3)), f.Commitment(2, pub(4), pub(N - 9))
    with monkeypatch.context() as patch:
        patch.setattr(f, "binding_factors", lambda *args: {1: 1, 2: 1})
        with pytest.raises(f.DegenerateNonceError):
            f.Session(coord.group, req, rows)
    original = f._sum

    def cancel_once(points):
        monkeypatch.setattr(f, "_sum", original)
        return None

    monkeypatch.setattr(f, "_sum", cancel_once)
    result = coord.sign_dlog(p, MSG)
    assert not coord.quarantined and f.verify_dlog(coord.group.key, MSG, result.proof)
    assert all(len(db.consumed_x_coords) == 8 for db in journals)
    assert all(not s._pending and not s._peers for s in signers)


def test_retry_refreshes_every_sibling(ceremonies, journals, monkeypatch):
    p = proposal()
    coord = f.Coordinator(members(ceremonies, ROLE_HOT, journals, p))
    batch = f.Issuance.prepare([(UNIT * 13, 555)], allow_below_equilibrium_floor=True)
    attempts = []
    original = coord._attempt

    def force_retry(req, siblings):
        result = original(req, siblings)
        attempts.append((req, siblings, result))
        return None if len(attempts) == 1 else result

    monkeypatch.setattr(coord, "_attempt", force_retry)
    signed = coord.sign_issuance(p, MSG, batch)
    (req1, a, first), (req2, b, second) = attempts
    assert req1.aux != req2.aux and req1.salt != req2.salt
    assert a.nonce != b.nonce and len(a.branches) == len(b.branches) == 24
    for left, right in zip(a.branches, b.branches):
        assert all(x != y for x, y in zip(left[2:], right[2:]))
    assert signed is second and first.proof != second.proof
    assert all(len(db.consumed_x_coords) == 8 for db in journals)
    assert f.verify_issuance(batch.statement, coord.group.key, MSG, second.proof)


def test_invalid_private_witness_rejected_before_reservation(ceremonies, journals):
    p = proposal()
    coord = f.Coordinator(members(ceremonies, ROLE_HOT, journals, p))
    batch = f.Issuance.prepare([(UNIT, 555)], allow_below_equilibrium_floor=True)
    bit, mask = batch.witnesses[0]
    wrong = ((bit, mask + 1),) + batch.witnesses[1:]
    for bad in (replace(batch, witnesses=wrong), replace(batch, rho=batch.rho + 1)):
        with pytest.raises(ValueError, match="witness"):
            coord.sign_issuance(p, MSG, bad)
    assert all(not db.consumed_x_coords and db.lock_status(p) is None for db in journals)


def test_v100_final_high01_cross_domain_reflection_quarantines_only_byzantine(ceremonies, journals):
    """Close V100-FINAL-HIGH-01: Byzantine domain 1 reflecting honest domain 2's D_2 must never
    quarantine honest {2, 3}; Round-2 verify_partial quarantines only {1} and (2, 3) completes."""
    p1 = proposal(b"session-1")
    signers = members(ceremonies, ROLE_HOT, journals, p1)
    coord1 = f.Coordinator(signers)
    sp1 = coord1.sign_dlog(p1, b"session-1", pair=(1, 2))
    stolen_d2 = sp1.session.rows[1].hiding
    assert sp1.session.rows[1].id == 2
    assert all(stolen_d2[1:] in db.consumed_x_coords for db in journals)

    winner = f.ConfirmedSpend(p1, label("box-s1"))
    for db in journals:
        db.reconcile_l1_confirmed_parent(p1, lambda *_: winner)

    p2 = replace(proposal(b"session-2"), slot=1, parent_box_id=winner.successor_box_id,
                 parent_root=p1.next_root, next_root=pub(29))
    s1, s2, s3 = members(ceremonies, ROLE_HOT, journals, p2)
    counter = iter(range(700, 720))

    class ReflectingDomain1:
        def __init__(self, inner):
            self._inner, self.group, self.id = inner, inner.group, inner.id

        def commit(self, req):
            sid = req.sid(self.group)
            row = f.Commitment(1, stolen_d2, pub(next(counter)))
            return signed_row(self.group, sid, row)

        def observe(self, req, row):
            # Malicious domain 1 ignores peer validation and waits for Round 2.
            return None

        def respond(self, req, rows):
            # Domain 1 does not know log_G(stolen_d2), so any response fails verify_partial.
            return 1

        def abort(self, req):
            return self._inner.abort(req)

    coord2 = f.Coordinator([ReflectingDomain1(s1), s2, s3])
    sp2 = coord2.sign_dlog(p2, b"session-2", pair=(1, 2))
    assert coord2.quarantined == frozenset({1})
    assert sp2.signers == (2, 3)
    assert f.verify_dlog(coord2.group.key, b"session-2", sp2.proof)


def test_replay_fraud_proof_rejects_cross_domain_framing(ceremonies, journals):
    """Critical invariant: ReplayFraudProof strictly forbids a.id != b.id (no retroactive framing)."""
    p = proposal(b"framing")
    signers = members(ceremonies, ROLE_HOT, journals, p)
    group = signers[0].group
    sid_honest = label("honest-sid")
    sid_fake = label("fake-sid")
    honest_row2 = signed_row(group, sid_honest, f.Commitment(2, pub(801), pub(802)))
    forged_row1 = signed_row(group, sid_fake, f.Commitment(1, pub(801), pub(803)))
    for offender in IDS:
        for proof in (
            f.ReplayFraudProof(offender, sid_fake, forged_row1, sid_honest, honest_row2),
            f.ReplayFraudProof(offender, sid_honest, honest_row2, sid_fake, forged_row1),
        ):
            assert not f.verify_replay_fraud_proof(group, proof)


def test_legacy_unscoped_journal_migrates_cleanly(tmp_path, ceremonies):
    """Pre-patch SQLite journals without domain_id migrate losslessly to per-domain scoping."""
    import sqlite3

    path = tmp_path / "legacy.sqlite"
    group = ceremonies[ROLE_HOT][2][0].group
    sid1 = label("legacy-sid-1")
    row2 = signed_row(group, sid1, f.Commitment(2, pub(811), pub(812)))
    orphan_x = pub(813)[1:]
    with sqlite3.connect(path) as conn:
        conn.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE nonces(id BLOB PRIMARY KEY, sid BLOB UNIQUE, state TEXT NOT NULL);
            CREATE TABLE consumed_x_coords(x BLOB PRIMARY KEY);
            CREATE TABLE observed_signed(
                id BLOB PRIMARY KEY, sid BLOB NOT NULL, row BLOB NOT NULL, sig BLOB NOT NULL,
                hiding_x BLOB UNIQUE, binding_x BLOB UNIQUE, context BLOB);
            CREATE TABLE heads(
                vault BLOB PRIMARY KEY, parent BLOB NOT NULL, root BLOB NOT NULL,
                slot BLOB NOT NULL, epoch BLOB NOT NULL);
            CREATE TABLE locks(lock_key BLOB NOT NULL, body BLOB PRIMARY KEY, state TEXT NOT NULL);
            CREATE TABLE confirmed(
                vault BLOB, parent BLOB, body BLOB NOT NULL, successor BLOB NOT NULL,
                PRIMARY KEY(vault, parent));
        """)
        conn.execute("INSERT INTO nonces VALUES(?,?,?)", (row2.nonce_id, None, "OBSERVED"))
        conn.executemany("INSERT INTO consumed_x_coords VALUES(?)",
                         [(row2.hiding[1:],), (row2.binding[1:],), (orphan_x,)])
        conn.execute("INSERT INTO observed_signed VALUES(?,?,?,?,?,?,?)",
                     (row2.nonce_id, sid1, row2.row(), row2.signature,
                      row2.hiding[1:], row2.binding[1:], group.context.digest))

    with f.NonceJournal(path) as db:
        assert db.consumed_x_coords == {row2.hiding[1:], row2.binding[1:], orphan_x}
        # Cross-domain reflection by Domain 1 no longer collides with Domain 2's migrated row.
        row1_reflect = signed_row(group, label("sid-reflect"), f.Commitment(1, row2.hiding, pub(814)))
        db.observe(label("sid-reflect"), row1_reflect, context=group.context.digest)
        # Same-domain replay by Domain 2 still raises NonceReuse with a valid ReplayFraudProof.
        row2_replay = signed_row(group, label("sid-replay"), f.Commitment(2, row2.hiding, pub(815)))
        with pytest.raises(f.NonceReuse) as exc_info:
            db.observe(label("sid-replay"), row2_replay, context=group.context.digest)
        assert exc_info.value.proof is not None
        assert f.verify_replay_fraud_proof(group, exc_info.value.proof)
        assert exc_info.value.proof.offender_id == 2
