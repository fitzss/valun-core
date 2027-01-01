"""Regression and seeded boundary tests for tracker fault proofs and P2P public keys."""

from __future__ import annotations

import os
import random
import tracemalloc
from dataclasses import replace

import pytest

from valun_core import fault_proofs as fp
from valun_core.avl import NEG_INF_KEY, POS_INF_KEY, ScorexAvlTree
from valun_core.cbor import CborError, cbor_decode, cbor_encode, domain_hash_cbor
from valun_core.node import ValunNode
from valun_core.p2p import P2PError, SignedEnvelope, _normalize_pubkey33
from valun_core.schnorr import CryptoError, KeyPair


@pytest.fixture(scope="module")
def tracker() -> KeyPair:
    return KeyPair.from_seed(b"pr2-fault-proof-tracker")


@pytest.fixture(scope="module")
def node(tracker: KeyPair):
    peer = ValunNode(
        peer_id="pr2-receiver",
        db_path=":memory:",
        owner_pubkey=tracker.pubkey,
        bank_keypair=KeyPair.from_seed(b"pr2-peer"),
        auto_start=False,
    )
    try:
        yield peer
    finally:
        peer.stop()


def _checkpoint(tracker: KeyPair, epoch: int, *, root: bytes | None = None, journal: bytes = bytes(32)):
    cp = fp.SignedCheckpoint(
        b"g" * 32, tracker.pubkey, epoch, "COMMITMENT",
        root if root is not None else ScorexAvlTree().digest(), journal, b"",
    )
    return replace(cp, signature=tracker.sign(cp.signing_digest()))


def _envelope(sender: bytes, recipient: bytes) -> bytes:
    return cbor_encode({
        0: 1, 1: bytes(32), 2: "HELLO", 3: sender, 4: recipient,
        5: 1, 6: bytes(32), 7: 1, 8: {}, 9: bytes(65),
    })


@pytest.mark.parametrize("epoch", [0, (1 << 63) - 1])
def test_checkpoint_signed_long_endpoints(tracker, epoch):
    assert _checkpoint(tracker, epoch).verify() is True


@pytest.mark.parametrize("epoch", [False, True, -1, 1 << 63, (1 << 64) - 1, 1 << 64])
def test_fp01_invalid_epoch(tracker, epoch):
    valid = _checkpoint(tracker, 1)
    # Sign every encodable epoch so an unrelated signature mismatch cannot mask acceptance.
    bad = _checkpoint(tracker, epoch) if epoch < 1 << 64 else replace(valid, epoch=epoch)
    assert bad.verify() is False
    assert fp.verify_fault(fp.FP01EquivocationProof(bad, valid)).verdict is fp.FaultVerdict.INVALID


def test_checkpoint_digest_encoding_failure(tracker):
    cp = replace(_checkpoint(tracker, 1), phase="\ud800")
    with pytest.raises(CborError):
        cp.signing_digest()
    assert cp.verify() is False


def _replay(tracker, parent=(), updates=(), *, root=None):
    journal = domain_hash_cbor("valun/epoch-journal/1", updates)
    cp0 = _checkpoint(tracker, 0, root=root)
    cp1 = _checkpoint(tracker, 1, journal=journal)
    return fp.verify_fault(fp.FP03ReplayMismatchProof(parent, cp0, updates, cp1))


@pytest.mark.parametrize("source", ["parent", "updates"])
@pytest.mark.parametrize("key", [
    NEG_INF_KEY, POS_INF_KEY, bytearray(NEG_INF_KEY), b"k" * 31, b"k" * 33, "k" * 32, None,
])
def test_fp03_bad_replay_key(tracker, source, key):
    result = _replay(tracker, **{source: ((key, b"value"),)})
    assert result.verdict is fp.FaultVerdict.INVALID
    assert result.culpable_pubkeys == ()


@pytest.mark.parametrize("source", ["parent", "updates"])
def test_fp03_tree_value_error(tracker, source, monkeypatch):
    def reject(self, key, value):
        raise ValueError("rejected by AVL")

    monkeypatch.setattr(ScorexAvlTree, "insert_or_update", reject)
    result = _replay(tracker, **{source: ((b"k" * 32, b"value"),)})
    assert result.verdict is fp.FaultVerdict.INVALID
    assert result.culpable_pubkeys == ()


def test_fp03_bytearray_replay_can_still_prove_mismatch(tracker):
    key = bytearray(b"k" * 32)
    tree = ScorexAvlTree()
    tree.insert_or_update(bytes(key), b"old")
    result = _replay(tracker, ((key, b"old"),), ((key, b"new"),), root=tree.digest())
    assert result.verdict is fp.FaultVerdict.VALID_MISCONDUCT
    assert result.culpable_pubkeys == (tracker.pubkey,)


def _redemption(tracker, claim):
    # Sign the raw map independently, even for inputs the public digest API must reject.
    return fp.FP05DeadlineOrRedemptionProof(
        "FALSE_REDEMPTION", tracker.pubkey, claimed_redemption_atoms=int(claim[3]),
        redemption_claim_payload=cbor_encode(claim),
        redemption_claim_sig=tracker.sign(domain_hash_cbor(fp.REDEMPTION_CLAIM_DOMAIN, claim)),
    )


@pytest.mark.parametrize("domain_key,tracker_key,identifier,amount", [
    (False, 1, b"id", 1), (0, True, b"id", 1), (False, True, b"id", 1),
    (0, 1, False, 1), (0, 1, True, 1), (0, 1, 1, 1), (0, 1, b"", 1),
    (0, 1, b"id", False), (0, 1, b"id", True), (0, 1, b"id", -1),
])
def test_fp05_invalid_claim(tracker, domain_key, tracker_key, identifier, amount):
    claim = {domain_key: fp.REDEMPTION_CLAIM_DOMAIN, tracker_key: tracker.pubkey, 2: identifier, 3: amount}
    proof = _redemption(tracker, claim)
    with pytest.raises(ValueError):
        fp.redemption_claim_signing_digest(proof.redemption_claim_payload)
    assert fp.verify_fault(proof).verdict is fp.FaultVerdict.INVALID


def test_fp05_canonical_claim_rejects_outer_bool_alias(tracker):
    claim = {0: fp.REDEMPTION_CLAIM_DOMAIN, 1: tracker.pubkey, 2: b"id", 3: 1}
    proof = _redemption(tracker, claim)
    assert fp.redemption_claim_signing_digest(proof.redemption_claim_payload) == domain_hash_cbor(
        fp.REDEMPTION_CLAIM_DOMAIN, claim
    )
    assert fp.verify_fault(proof).verdict is fp.FaultVerdict.VALID_MISCONDUCT
    assert fp.verify_fault(replace(proof, claimed_redemption_atoms=True)).verdict is fp.FaultVerdict.INVALID


@pytest.mark.parametrize("sender", [True, False])
@pytest.mark.parametrize("bad_key", [
    b"\x02" + bytes(32), b"\x03" + bytes(32), b"\x02" + b"\xff" * 32,
    bytes(33), b"\x04" + bytes(32), b"\xff" * 33, bytes(32), bytes(34),
])
def test_invalid_pubkey_is_a_wire_error(node, tracker, sender, bad_key):
    raw = _envelope(bad_key if sender else tracker.pubkey, node.bank_pubkey33 if sender else bad_key)
    with pytest.raises(P2PError) as caught:
        SignedEnvelope.from_cbor(raw)
    assert isinstance(caught.value.__cause__, CryptoError)
    assert caught.value.error_code == "E_INVALID_PUBKEY"
    status, response = node.receive_envelope_bytes(raw)
    assert status == 400
    assert cbor_decode(response)["error"] == "E_INVALID_PUBKEY"


def test_normalize_pubkey_accepts_valid_encodings(tracker):
    for encoded in (tracker.pubkey, bytearray(tracker.pubkey), tracker.pubkey.hex()):
        assert _normalize_pubkey33(encoded) == tracker.pubkey
    with pytest.raises(P2PError) as caught:
        _normalize_pubkey33("03" + "00" * 32)
    assert caught.value.error_code == "E_INVALID_PUBKEY"


# Seeded boundary tests


def _bad_claim(rng: random.Random, pubkey: bytes) -> tuple[bytes, int]:
    amount = rng.randrange(1, 1 << 63)
    # Construct the keys directly. Assigning False over an existing 0 keeps the int key.
    k0, k1 = rng.choice(((False, 1), (0, True), (False, True), (0, 1)))
    value = rng.choice((False, True)) if type(k0) is type(k1) is int else amount
    return cbor_encode({
        k0: fp.REDEMPTION_CLAIM_DOMAIN, k1: pubkey, 2: rng.randbytes(16), 3: value,
    }), int(value)


def _bad_pubkey(rng: random.Random) -> bytes:
    prefix = rng.choice((b"\x02", b"\x03"))
    return rng.choice((
        prefix + bytes(32),  # x = 0 is off curve
        prefix + b"\xff" * 30 + rng.randbytes(2),
        prefix + rng.randbytes(rng.choice((0, 31, 33))),
        rng.choice((b"\x00", b"\x04", b"\x06", b"\xff")) + rng.randbytes(32),
    ))


def test_seeded_boundaries(tracker: KeyPair, node: ValunNode) -> None:
    """Run with VALUN_FUZZ_SEED=20261229 VALUN_FUZZ_VECTORS=50000 for deep verification."""
    seed = int(os.getenv("VALUN_FUZZ_SEED", "20261229"))
    count = int(os.getenv("VALUN_FUZZ_VECTORS", "80"))
    assert count >= 8
    rng = random.Random(seed)
    cp = _checkpoint(tracker, 0)
    receipt = fp.SignedAdmissionReceipt(cp.genesis_hash, tracker.pubkey, 0, rng.randbytes(32), 1, b"")
    receipt = replace(receipt, signature=tracker.sign(receipt.signing_digest()))
    lookup = ScorexAvlTree().lookup_with_proof(receipt.debt_key)
    # Include real, fully signed replay and admission checks in every block, including CI.
    targets = ("FP03", "FP04") + ("FP01", "FP02", "FP05", "checkpoint", "digest", "p2p") * 85
    counts = dict.fromkeys(targets, 0)
    own_trace = not tracemalloc.is_tracing()
    if own_trace:
        tracemalloc.start()
    start, _ = tracemalloc.get_traced_memory()
    tracemalloc.reset_peak()
    try:
        for i in range(count):
            target = targets[i % len(targets)]
            counts[target] += 1
            if target == "p2p":
                key = _bad_pubkey(rng)
                raw = _envelope(key, node.bank_pubkey33) if rng.getrandbits(1) else _envelope(tracker.pubkey, key)
                status, body = node.receive_envelope_bytes(raw)
                assert status == 400 and cbor_decode(body)["error"] == "E_INVALID_PUBKEY", (seed, i)
                continue
            if target in ("FP05", "digest"):
                payload, amount = _bad_claim(rng, tracker.pubkey)
                if target == "digest":
                    with pytest.raises(ValueError):
                        fp.redemption_claim_signing_digest(payload)
                    continue
                proof = fp.FP05DeadlineOrRedemptionProof(
                    "FALSE_REDEMPTION", tracker.pubkey, claimed_redemption_atoms=amount,
                    redemption_claim_payload=payload, redemption_claim_sig=rng.randbytes(65),
                )
            elif target == "FP03":
                key = rng.choice((NEG_INF_KEY, POS_INF_KEY, rng.randbytes(31), rng.randbytes(33)))
                entries = ((key, rng.randbytes(8)),)
                parent, updates = (entries, ()) if rng.getrandbits(1) else ((), entries)
                journal = domain_hash_cbor("valun/epoch-journal/1", [[k, v] for k, v in updates])
                proof = fp.FP03ReplayMismatchProof(parent, cp, updates, _checkpoint(tracker, 1, journal=journal))
            else:
                n = rng.getrandbits(63)
                epoch = rng.choice((False, True, -1 - n, (1 << 63) + n, (1 << 64) + n))
                bad = replace(cp, epoch=epoch, journal_hash=rng.randbytes(32))
                if target == "checkpoint":
                    assert bad.verify() is False, (seed, i)
                    continue
                if target == "FP01":
                    proof = fp.FP01EquivocationProof(bad, cp)
                elif target == "FP02":
                    proof = fp.FP02RootSubstitutionProof(bad, rng.randbytes(33), epoch, 12)
                else:
                    proof = fp.FP04OmissionProof(receipt, bad, lookup)
            result = fp.verify_fault(proof)
            assert result.verdict is fp.FaultVerdict.INVALID and not result.culpable_pubkeys, (seed, i)
            if target == "FP05":
                # Require rejection by payload validation, before signature verification.
                assert result.reason.startswith("invalid domain-bound RedemptionClaim payload"), (seed, i)
        peak_growth = tracemalloc.get_traced_memory()[1] - start
    finally:
        if own_trace:
            tracemalloc.stop()
    print(f"seed={seed} vectors={count} counts={counts} peak_growth_bytes={peak_growth}")
    assert peak_growth < 8 * 1024 * 1024
