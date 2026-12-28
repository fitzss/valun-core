"""CRITICAL / MANUAL_REVIEW_ONLY — Minimal deterministic failing reproductions for Track 1 codec/parsing bugs in PROTECTED `valun_core/fault_proofs.py`.

NOTE: `valun_core/fault_proofs.py` is a PROTECTED file under the red-team audit rules and was NOT modified.
Each test below asserts the required total/canonical verification behavior and FAILS deterministically on the unpatched protected module:

1. `T1-PROT-FP-01`: `verify_fault(FP03ReplayMismatchProof)` raises an unhandled `ValueError` inside `ScorexAvlTree.insert_or_update` instead of returning a `FaultVerdict` (`VALID_MISCONDUCT` or `INVALID`) when a faulty/malicious tracker signs a consecutive `SignedCheckpoint` whose committed `journal_hash` contains an invalid or sentinel AVL key (`0x00*32`, `0xFF*32`, or `len != 32`).
2. `T1-PROT-FP-02`: `verify_fault(FP01EquivocationProof)` raises an unhandled `CborError` inside `SignedCheckpoint.verify()` -> `signing_digest()` instead of returning `FaultVerdict.INVALID` when an untrusted checkpoint carries an integer outside 64-bit CBOR bounds (e.g. `epoch = 1 << 64`).
3. `T1-PROT-FP-03`: `redemption_claim_signing_digest` and `verify_fault(FP05DeadlineOrRedemptionProof(mode="FALSE_REDEMPTION"))` accept non-canonical CBOR boolean map keys `{False: ..., True: ..., 2: ..., 3: ...}` in place of integer field keys `{0, 1, 2, 3}` because `False == 0` and `True == 1` in Python `set`/`dict`.
"""

from __future__ import annotations

import pytest

from valun_core import fault_proofs as fp
from valun_core.avl import SCOREX_EMPTY_DIGEST_HEX
from valun_core.cbor import cbor_encode, domain_hash_cbor
from valun_core.schnorr import KeyPair


def test_critical_fp03_sentinel_key_in_signed_journal_must_not_crash_verify_fault() -> None:
    """T1-PROT-FP-01: verify_fault(FP03ReplayMismatchProof) is a total stateless verifier and must return a FaultVerdict, never raise unhandled ValueError."""
    kp = KeyPair.from_seed(b"track1-fp03-tracker")
    genesis = b"\xaa" * 32
    empty_digest33 = bytes.fromhex(SCOREX_EMPTY_DIGEST_HEX)
    j0 = b"\xbb" * 32

    cp0_unsigned = fp.SignedCheckpoint(genesis, kp.pubkey, 0, "COMMITMENT", empty_digest33, j0, b"")
    cp0 = fp.SignedCheckpoint(genesis, kp.pubkey, 0, "COMMITMENT", empty_digest33, j0, kp.sign(cp0_unsigned.signing_digest()))

    # Malicious tracker signs epoch 1 journal committing illegal Scorex sentinel key 0x00*32
    sentinel_updates = ((b"\x00" * 32, (500).to_bytes(8, "big")),)
    j1 = domain_hash_cbor("valun/epoch-journal/1", [[k, v] for k, v in sentinel_updates])
    cp1_unsigned = fp.SignedCheckpoint(genesis, kp.pubkey, 1, "COMMITMENT", empty_digest33, j1, b"")
    cp1 = fp.SignedCheckpoint(genesis, kp.pubkey, 1, "COMMITMENT", empty_digest33, j1, kp.sign(cp1_unsigned.signing_digest()))

    proof = fp.FP03ReplayMismatchProof(
        parent_entries=(),
        parent_checkpoint=cp0,
        epoch_updates=sentinel_updates,
        claimed_checkpoint=cp1,
    )
    res = fp.verify_fault(proof)
    assert res.verdict in (fp.FaultVerdict.VALID_MISCONDUCT, fp.FaultVerdict.INVALID)


def test_critical_fp01_untrusted_out_of_range_epoch_must_return_invalid_not_raise_cbor_error() -> None:
    """T1-PROT-FP-02: verify_fault(FP01EquivocationProof) must return FaultVerdict.INVALID on out-of-range untrusted epoch (1 << 64), not crash with unhandled CborError."""
    kp = KeyPair.from_seed(b"track1-fp01-tracker")
    genesis = b"\xaa" * 32
    empty_digest33 = bytes.fromhex(SCOREX_EMPTY_DIGEST_HEX)
    j0 = b"\xbb" * 32

    cp_valid_u = fp.SignedCheckpoint(genesis, kp.pubkey, 1, "COMMITMENT", empty_digest33, j0, b"")
    cp_valid = fp.SignedCheckpoint(genesis, kp.pubkey, 1, "COMMITMENT", empty_digest33, j0, kp.sign(cp_valid_u.signing_digest()))
    cp_malformed = fp.SignedCheckpoint(genesis, kp.pubkey, 1 << 64, "COMMITMENT", empty_digest33, j0, b"\x00" * 65)

    res = fp.verify_fault(fp.FP01EquivocationProof(checkpoint_a=cp_malformed, checkpoint_b=cp_valid))
    assert res.verdict == fp.FaultVerdict.INVALID


def test_critical_fp05_redemption_claim_must_reject_boolean_cbor_map_keys() -> None:
    """T1-PROT-FP-03: redemption_claim_signing_digest must reject non-canonical CBOR boolean keys False/True masquerading as integer keys 0/1."""
    kp = KeyPair.from_seed(b"track1-fp05-tracker")
    noncanonical_bool_key_cbor = cbor_encode(
        {
            False: fp.REDEMPTION_CLAIM_DOMAIN,
            True: kp.pubkey,
            2: b"redemption-1",
            3: 500,
        }
    )
    with pytest.raises(ValueError):
        fp.redemption_claim_signing_digest(noncanonical_bool_key_cbor)
