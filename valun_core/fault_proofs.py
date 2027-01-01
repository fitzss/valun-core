"""Canonical Stateless Tracker Accountability Registry: FP-01 through FP-05 (ADR-001 §6, v04/v13/v20).

Pure stateless verification:
    verify_fault(proof) -> FaultVerdict (VALID_MISCONDUCT | INVALID | INDETERMINATE)

Triggers local peer/tracker quarantine only. Network/HTTP unavailability ALWAYS yields INDETERMINATE,
never automatic fraud accusation.

Canonical 5 classes (frozen in ADR-001 §6):
- FP-01 Equivocation: two distinct signed checkpoints for the same (genesis, tracker, epoch, phase).
- FP-02 On-Chain Root Substitution / Unauthorized Mutation: on-chain confirmed tracker box root != signed
        CommitmentQC root, OR a tracker ledger mutation lacks required issuer signature / creditor reduction consent.
- FP-03 Certified Replay Root Mismatch: deterministic Scorex AVL+ replay of parent state + epoch journal
        produces a 33-byte digest != signed root R_e.
- FP-04 Admitted Key Omission / Under-Credit: signed AdmissionQC / inclusion promise + committed AVL+ proof
        shows the admitted key is absent or stores a debt strictly below the admitted total.
- FP-05 Publication Deadline Miss / False Redemption Accounting: confirmed Ergo header at/after epoch
        deadline D_e shows unadvanced tracker epoch, OR claimed redemption exceeds verified on-chain payout.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .avl import KEY_LENGTH, NEG_INF_KEY, POS_INF_KEY, AvlLookupProof, ScorexAvlTree
from .cbor import CborError, cbor_decode, cbor_encode, check_atomic_u64, domain_hash_cbor
from .schnorr import schnorr_verify, validate_pubkey


REDEMPTION_CLAIM_DOMAIN = "valun/redemption-claim/1"


def encode_redemption_claim_payload(
    *,
    tracker_pubkey: bytes,
    redemption_id: bytes,
    claimed_redemption_atoms: int,
) -> bytes:
    """Encode canonical CBOR `RedemptionClaim` payload bound to FP-05 FALSE_REDEMPTION (T3-02)."""
    validate_pubkey(tracker_pubkey)
    if not isinstance(redemption_id, (bytes, bytearray)) or len(redemption_id) == 0:
        raise ValueError("redemption_id must be non-empty bytes")
    if int(claimed_redemption_atoms) < 0:
        raise ValueError("claimed_redemption_atoms must be non-negative")
    return cbor_encode(
        {
            0: REDEMPTION_CLAIM_DOMAIN,
            1: bytes(tracker_pubkey),
            2: bytes(redemption_id),
            3: int(claimed_redemption_atoms),
        }
    )


def _decode_redemption_claim(payload_cbor: bytes) -> dict[int, Any]:
    obj = cbor_decode(payload_cbor)
    # Python compares False and True equal to the integer field keys 0 and 1.
    if not isinstance(obj, dict) or not all(type(k) is int for k in obj.keys()) or set(obj) != {0, 1, 2, 3}:
        raise ValueError("invalid RedemptionClaim CBOR structure")
    if obj[0] != REDEMPTION_CLAIM_DOMAIN:
        raise ValueError("invalid RedemptionClaim domain tag")
    if not isinstance(obj[1], bytes) or len(obj[1]) != 33:
        raise ValueError("invalid RedemptionClaim tracker_pubkey")
    validate_pubkey(obj[1])
    if not isinstance(obj[2], bytes) or len(obj[2]) == 0:
        raise ValueError("invalid RedemptionClaim redemption_id")
    if type(obj[3]) is not int or obj[3] < 0:
        raise ValueError("invalid RedemptionClaim claimed_redemption_atoms")
    return obj


def redemption_claim_signing_digest(payload_cbor: bytes) -> bytes:
    """Parse canonical CBOR `RedemptionClaim` and compute its domain-separated signing digest (T3-02)."""
    return domain_hash_cbor(REDEMPTION_CLAIM_DOMAIN, _decode_redemption_claim(payload_cbor))


class FaultClass(str, Enum):
    FP01_EQUIVOCATION = "FP-01"
    FP02_ROOT_SUBSTITUTION_OR_UNAUTH = "FP-02"
    FP03_REPLAY_MISMATCH = "FP-03"
    FP04_ADMITTED_OMISSION_OR_UNDERCREDIT = "FP-04"
    FP05_DEADLINE_OR_FALSE_REDEMPTION = "FP-05"


class FaultVerdict(str, Enum):
    VALID_MISCONDUCT = "VALID_MISCONDUCT"
    INVALID = "INVALID"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True)
class SignedCheckpoint:
    genesis_hash: bytes
    tracker_pubkey: bytes
    epoch: int
    phase: str  # e.g. "COMMITMENT", "ADMISSION"
    avl_digest33: bytes
    journal_hash: bytes
    signature: bytes

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/tracker-checkpoint/1",
            {
                0: self.genesis_hash,
                1: self.tracker_pubkey,
                2: self.epoch,
                3: self.phase,
                4: self.avl_digest33,
                5: self.journal_hash,
            },
        )

    def verify(self) -> bool:
        if len(self.genesis_hash) != 32 or len(self.avl_digest33) != 33 or len(self.journal_hash) != 32:
            return False
        try:
            check_atomic_u64(self.epoch, name="epoch")
            validate_pubkey(self.tracker_pubkey)
            return schnorr_verify(self.signature, self.signing_digest(), self.tracker_pubkey)
        except (CborError, ValueError):
            return False


@dataclass(frozen=True)
class SignedAdmissionReceipt:
    """Signed tracker promise committing to include (debt_key -> min_total_debt) by target_epoch."""

    genesis_hash: bytes
    tracker_pubkey: bytes
    target_epoch: int
    debt_key: bytes
    min_total_debt: int
    signature: bytes

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/tracker-admission/1",
            {
                0: self.genesis_hash,
                1: self.tracker_pubkey,
                2: self.target_epoch,
                3: self.debt_key,
                4: self.min_total_debt,
            },
        )

    def verify(self) -> bool:
        if len(self.genesis_hash) != 32 or len(self.debt_key) != 32 or self.min_total_debt < 0:
            return False
        return schnorr_verify(self.signature, self.signing_digest(), self.tracker_pubkey)


@dataclass(frozen=True)
class FaultVerificationResult:
    fault_class: FaultClass
    verdict: FaultVerdict
    culpable_pubkeys: tuple[bytes, ...]
    reason: str


@dataclass(frozen=True)
class FP01EquivocationProof:
    checkpoint_a: SignedCheckpoint
    checkpoint_b: SignedCheckpoint


@dataclass(frozen=True)
class FP02RootSubstitutionProof:
    signed_checkpoint: SignedCheckpoint
    confirmed_onchain_digest33: bytes | None  # None => chain state unavailable -> INDETERMINATE
    onchain_epoch: int
    confirmations: int
    min_confirmations: int = 12


@dataclass(frozen=True)
class FP03ReplayMismatchProof:
    parent_entries: tuple[tuple[bytes, bytes], ...]  # exact parent state key -> value
    parent_checkpoint: SignedCheckpoint
    epoch_updates: tuple[tuple[bytes, bytes], ...]  # admitted epoch journal key -> value updates
    claimed_checkpoint: SignedCheckpoint


@dataclass(frozen=True)
class FP04OmissionProof:
    admission_receipt: SignedAdmissionReceipt
    committed_checkpoint: SignedCheckpoint
    avl_lookup_proof: AvlLookupProof


@dataclass(frozen=True)
class FP05DeadlineOrRedemptionProof:
    """Covers both (A) missed publication deadline D_e and (B) claimed redemption > verified on-chain payout."""

    mode: str  # "DEADLINE_MISS" or "FALSE_REDEMPTION"
    tracker_pubkey: bytes
    # DEADLINE_MISS fields:
    target_epoch: int = 0
    deadline_height: int = 0
    observed_header_height: int | None = None
    observed_box_epoch: int | None = None
    header_confirmations: int = 0
    min_confirmations: int = 12
    # FALSE_REDEMPTION fields:
    claimed_redemption_atoms: int = 0
    verified_onchain_payout_atoms: int = 0
    redemption_claim_sig: bytes = b""
    redemption_claim_payload: bytes = b""


FaultProof = (
    FP01EquivocationProof
    | FP02RootSubstitutionProof
    | FP03ReplayMismatchProof
    | FP04OmissionProof
    | FP05DeadlineOrRedemptionProof
)


def _replay_key(k: bytes | bytearray) -> bytes:
    if not (isinstance(k, (bytes, bytearray)) and len(k) == KEY_LENGTH and k not in (NEG_INF_KEY, POS_INF_KEY)):
        raise ValueError("invalid AVL replay key")
    return bytes(k)


def verify_fault(proof: FaultProof) -> FaultVerificationResult:
    """Pure stateless FP-01..FP-05 verifier (zero network I/O, local quarantine input)."""
    if isinstance(proof, FP01EquivocationProof):
        a, b = proof.checkpoint_a, proof.checkpoint_b
        if not (a.verify() and b.verify()):
            return FaultVerificationResult(
                FaultClass.FP01_EQUIVOCATION, FaultVerdict.INVALID, (), "one or both signatures invalid"
            )
        same_slot = (
            a.genesis_hash == b.genesis_hash
            and a.tracker_pubkey == b.tracker_pubkey
            and a.epoch == b.epoch
            and a.phase == b.phase
        )
        if not same_slot:
            return FaultVerificationResult(
                FaultClass.FP01_EQUIVOCATION, FaultVerdict.INVALID, (), "checkpoints are not for the same slot"
            )
        if a.avl_digest33 == b.avl_digest33 and a.journal_hash == b.journal_hash:
            return FaultVerificationResult(
                FaultClass.FP01_EQUIVOCATION, FaultVerdict.INVALID, (), "checkpoints are identical (no conflict)"
            )
        return FaultVerificationResult(
            FaultClass.FP01_EQUIVOCATION,
            FaultVerdict.VALID_MISCONDUCT,
            (a.tracker_pubkey,),
            f"double-signed conflicting checkpoint at epoch {a.epoch} ({a.phase})",
        )

    if isinstance(proof, FP02RootSubstitutionProof):
        if proof.confirmed_onchain_digest33 is None or proof.confirmations < proof.min_confirmations:
            return FaultVerificationResult(
                FaultClass.FP02_ROOT_SUBSTITUTION_OR_UNAUTH,
                FaultVerdict.INDETERMINATE,
                (),
                "confirmed on-chain tracker box unavailable or below confirmation threshold",
            )
        cp = proof.signed_checkpoint
        if not cp.verify():
            return FaultVerificationResult(
                FaultClass.FP02_ROOT_SUBSTITUTION_OR_UNAUTH,
                FaultVerdict.INVALID,
                (),
                "signed checkpoint signature invalid",
            )
        if proof.onchain_epoch != cp.epoch:
            return FaultVerificationResult(
                FaultClass.FP02_ROOT_SUBSTITUTION_OR_UNAUTH,
                FaultVerdict.INVALID,
                (),
                "on-chain box epoch does not match signed checkpoint epoch",
            )
        if len(proof.confirmed_onchain_digest33) != 33:
            return FaultVerificationResult(
                FaultClass.FP02_ROOT_SUBSTITUTION_OR_UNAUTH, FaultVerdict.INVALID, (), "bad onchain digest length"
            )
        if proof.confirmed_onchain_digest33 == cp.avl_digest33:
            return FaultVerificationResult(
                FaultClass.FP02_ROOT_SUBSTITUTION_OR_UNAUTH,
                FaultVerdict.INVALID,
                (),
                "on-chain root matches certified checkpoint (no substitution)",
            )
        return FaultVerificationResult(
            FaultClass.FP02_ROOT_SUBSTITUTION_OR_UNAUTH,
            FaultVerdict.VALID_MISCONDUCT,
            (cp.tracker_pubkey,),
            f"on-chain tracker box root != certified root at epoch {cp.epoch}",
        )

    if isinstance(proof, FP03ReplayMismatchProof):
        parent_cp = proof.parent_checkpoint
        cur_cp = proof.claimed_checkpoint
        if not (parent_cp.verify() and cur_cp.verify()):
            return FaultVerificationResult(
                FaultClass.FP03_REPLAY_MISMATCH, FaultVerdict.INVALID, (), "invalid checkpoint signature"
            )
        if (
            cur_cp.genesis_hash != parent_cp.genesis_hash
            or cur_cp.tracker_pubkey != parent_cp.tracker_pubkey
            or cur_cp.epoch != parent_cp.epoch + 1
        ):
            return FaultVerificationResult(
                FaultClass.FP03_REPLAY_MISMATCH, FaultVerdict.INVALID, (), "checkpoints are not consecutive epochs on same genesis"
            )
        tree = ScorexAvlTree()
        try:
            for k, v in proof.parent_entries:
                tree.insert_or_update(_replay_key(k), v)
        except ValueError:
            return FaultVerificationResult(
                FaultClass.FP03_REPLAY_MISMATCH, FaultVerdict.INVALID, (), "invalid parent snapshot entry"
            )
        if tree.digest() != parent_cp.avl_digest33:
            return FaultVerificationResult(
                FaultClass.FP03_REPLAY_MISMATCH,
                FaultVerdict.INVALID,
                (),
                "supplied parent snapshot does not match parent checkpoint digest",
            )
        try:
            updates = [[_replay_key(k), v] for k, v in proof.epoch_updates]
            expected_jhash = domain_hash_cbor("valun/epoch-journal/1", updates)
            if expected_jhash != cur_cp.journal_hash:
                return FaultVerificationResult(
                    FaultClass.FP03_REPLAY_MISMATCH,
                    FaultVerdict.INVALID,
                    (),
                    "supplied epoch journal does not match claimed checkpoint journal_hash",
                )
            for k, v in updates:
                tree.insert_or_update(k, v)
        except ValueError:
            return FaultVerificationResult(
                FaultClass.FP03_REPLAY_MISMATCH, FaultVerdict.INVALID, (), "invalid epoch journal entry"
            )
        if tree.digest() == cur_cp.avl_digest33:
            return FaultVerificationResult(
                FaultClass.FP03_REPLAY_MISMATCH, FaultVerdict.INVALID, (), "replayed AVL+ root matches (honest)"
            )
        return FaultVerificationResult(
            FaultClass.FP03_REPLAY_MISMATCH,
            FaultVerdict.VALID_MISCONDUCT,
            (cur_cp.tracker_pubkey,),
            f"deterministic Scorex AVL+ replay root {tree.digest_hex()[:16]} != signed {cur_cp.avl_digest33.hex()[:16]}",
        )

    if isinstance(proof, FP04OmissionProof):
        adm = proof.admission_receipt
        cp = proof.committed_checkpoint
        if not (adm.verify() and cp.verify()):
            return FaultVerificationResult(
                FaultClass.FP04_ADMITTED_OMISSION_OR_UNDERCREDIT,
                FaultVerdict.INVALID,
                (),
                "invalid admission or checkpoint signature",
            )
        if (
            adm.genesis_hash != cp.genesis_hash
            or adm.tracker_pubkey != cp.tracker_pubkey
            or cp.epoch < adm.target_epoch
        ):
            return FaultVerificationResult(
                FaultClass.FP04_ADMITTED_OMISSION_OR_UNDERCREDIT,
                FaultVerdict.INVALID,
                (),
                "checkpoint does not cover admission target_epoch or tracker",
            )
        if proof.avl_lookup_proof.query_key != adm.debt_key:
            return FaultVerificationResult(
                FaultClass.FP04_ADMITTED_OMISSION_OR_UNDERCREDIT,
                FaultVerdict.INVALID,
                (),
                "AVL lookup key does not match admitted debt_key",
            )
        if not proof.avl_lookup_proof.verify(cp.avl_digest33):
            return FaultVerificationResult(
                FaultClass.FP04_ADMITTED_OMISSION_OR_UNDERCREDIT,
                FaultVerdict.INVALID,
                (),
                "AVL lookup proof failed verification against committed digest",
            )
        if not proof.avl_lookup_proof.found:
            return FaultVerificationResult(
                FaultClass.FP04_ADMITTED_OMISSION_OR_UNDERCREDIT,
                FaultVerdict.VALID_MISCONDUCT,
                (cp.tracker_pubkey,),
                f"admitted key {adm.debt_key.hex()[:16]} omitted from epoch {cp.epoch} AVL+ commitment",
            )
        val = proof.avl_lookup_proof.leaf_value
        if len(val) != 8:
            return FaultVerificationResult(
                FaultClass.FP04_ADMITTED_OMISSION_OR_UNDERCREDIT,
                FaultVerdict.VALID_MISCONDUCT,
                (cp.tracker_pubkey,),
                "corrupted non-8-byte debt value in tracker AVL+ leaf",
            )
        committed_debt = int.from_bytes(val, "big")
        if committed_debt < adm.min_total_debt:
            return FaultVerificationResult(
                FaultClass.FP04_ADMITTED_OMISSION_OR_UNDERCREDIT,
                FaultVerdict.VALID_MISCONDUCT,
                (cp.tracker_pubkey,),
                f"under-credited key: committed {committed_debt} < admitted {adm.min_total_debt}",
            )
        return FaultVerificationResult(
            FaultClass.FP04_ADMITTED_OMISSION_OR_UNDERCREDIT,
            FaultVerdict.INVALID,
            (),
            "admitted key present with sufficient balance (honest)",
        )

    if isinstance(proof, FP05DeadlineOrRedemptionProof):
        if proof.mode == "DEADLINE_MISS":
            if (
                proof.observed_header_height is None
                or proof.observed_box_epoch is None
                or proof.header_confirmations < proof.min_confirmations
            ):
                return FaultVerificationResult(
                    FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION,
                    FaultVerdict.INDETERMINATE,
                    (),
                    "confirmed chain header unavailable (network outage != fraud)",
                )
            if proof.observed_header_height < proof.deadline_height:
                return FaultVerificationResult(
                    FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION,
                    FaultVerdict.INVALID,
                    (),
                    "deadline height has not yet passed",
                )
            if proof.observed_box_epoch >= proof.target_epoch:
                return FaultVerificationResult(
                    FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION,
                    FaultVerdict.INVALID,
                    (),
                    "tracker published epoch on or before deadline",
                )
            return FaultVerificationResult(
                FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION,
                FaultVerdict.VALID_MISCONDUCT,
                (proof.tracker_pubkey,),
                f"missed epoch {proof.target_epoch} deadline {proof.deadline_height} (box still at epoch {proof.observed_box_epoch})",
            )
        if proof.mode == "FALSE_REDEMPTION":
            # T3-02: Strictly parse canonical CBOR RedemptionClaim payload and bind claimed_redemption_atoms
            # + tracker_pubkey + domain tag to the Schnorr signature (prevents framing with arbitrary historical sigs!)
            try:
                claim_obj = _decode_redemption_claim(proof.redemption_claim_payload)
                if claim_obj[1] != proof.tracker_pubkey:
                    raise ValueError("tracker_pubkey mismatch")
                signed_claimed_atoms = claim_obj[3]
                if type(proof.claimed_redemption_atoms) is not int or signed_claimed_atoms != proof.claimed_redemption_atoms:
                    raise ValueError("claimed_redemption_atoms does not match signed payload")
                claim_digest = domain_hash_cbor(REDEMPTION_CLAIM_DOMAIN, claim_obj)
            except Exception as exc:
                return FaultVerificationResult(
                    FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION,
                    FaultVerdict.INVALID,
                    (),
                    f"invalid domain-bound RedemptionClaim payload: {exc}",
                )
            if not schnorr_verify(proof.redemption_claim_sig, claim_digest, proof.tracker_pubkey):
                return FaultVerificationResult(
                    FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION,
                    FaultVerdict.INVALID,
                    (),
                    "tracker signature on redemption claim invalid",
                )
            if signed_claimed_atoms <= proof.verified_onchain_payout_atoms:
                return FaultVerificationResult(
                    FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION,
                    FaultVerdict.INVALID,
                    (),
                    "claimed redemption does not exceed verified on-chain payout",
                )
            return FaultVerificationResult(
                FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION,
                FaultVerdict.VALID_MISCONDUCT,
                (proof.tracker_pubkey,),
                f"claimed redemption {signed_claimed_atoms} > verified payout {proof.verified_onchain_payout_atoms}",
            )
        return FaultVerificationResult(
            FaultClass.FP05_DEADLINE_OR_FALSE_REDEMPTION, FaultVerdict.INVALID, (), f"unknown mode {proof.mode!r}"
        )

    raise TypeError(f"unsupported fault proof type: {type(proof).__name__}")
