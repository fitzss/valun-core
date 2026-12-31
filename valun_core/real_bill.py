"""valun-real-bill/1: Cryptographic Real-Bill Delivery Oracle & 30/70 Staged Witness-Gated Credit (v10).

Implements:
- Canonical Facility (FID = H_{valun/facility/1}(facility)) with 30/70 tranches (L0 = floor(3F/10), L1 = F - L0).
- Compact CBOR Receipt (RID = H_{valun/receipt/1}(receipt), <= 768 bytes unsigned; <= 1,536 bytes w/ 3 attestations).
- All 4 commercial delivery classes under one identical signed envelope:
    0: Software patch & counterfactual regression proof (EXEC.X86.V1 / GitBills)
    1: Container compute / Celaut checkpoint & merge
    2: Metered open-weight GPU inference & API completion (INF.<MODEL>)
    3: Data transform & reproducible build conservation
- Draw nullifiers N_i = H_{valun/draw-nullifier/1}([FID, tranche]) preventing replay / witness-rotation double-draws.
- Non-circular valun-guarantee/2 commitment binding (reserve G_max at activation; shift Delta_G Reserved -> Active on draw).
- Honest expected-loss reduction helper (never asserts unconditional 35% without equal early/late hazard proof).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from .cbor import (
    RefKind,
    TypedRef33,
    cbor_encode,
    check_atomic_u64,
    domain_hash_cbor,
)
from .schnorr import schnorr_verify, validate_pubkey

MAX_UNSIGNED_RECEIPT_BYTES = 768
MAX_3_WITNESS_ENVELOPE_BYTES = 1536
MIN_FACILITY_FACE = 4  # v10 §1.2: reject F < 4 atomic units


class DeliveryClass(IntEnum):
    SOFTWARE_PATCH = 0
    CONTAINER_COMPUTE = 1
    INFERENCE_API = 2
    DATA_TRANSFORM = 3


class VerificationProfile(IntEnum):
    V0_SIGNED_EVENT = 0
    V1_DETERMINISTIC_REPLAY = 1
    V2_HARDWARE_TEE = 2
    V3_ZK_PROOF = 3
    V4_BUYER_CONFIRMED = 4


class RealBillError(ValueError):
    """Raised when a facility, receipt, witness quorum, or draw violates valun-real-bill/1."""


def _check_rb_bytes32(val: Any, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)) or len(val) != 32:
        raise RealBillError(f"{name} must be 32 bytes")
    return bytes(val)


def _check_rb_u64(val: Any, *, allow_zero: bool, name: str) -> int:
    try:
        return check_atomic_u64(val, allow_zero=allow_zero, name=name)
    except ValueError as exc:
        raise RealBillError(str(exc)) from exc


def draw_nullifier(facility_id: bytes, tranche: int) -> bytes:
    """N_i = H_{valun/draw-nullifier/1}([FID, tranche]). Prevents double-draws across witness rotations."""
    fid = _check_rb_bytes32(facility_id, "facility_id")
    if isinstance(tranche, bool) or not isinstance(tranche, int) or tranche not in (0, 1):
        raise RealBillError("tranche must be 0 (30% milestone) or 1 (70% final)")
    return domain_hash_cbor("valun/draw-nullifier/1", [fid, tranche])


def compute_30_70_tranches(face_ceiling: int) -> tuple[int, int]:
    """L0 = floor(3F/10), L1 = F - L0. Enforces F >= 4 and L0 + L1 == F."""
    _check_rb_u64(face_ceiling, allow_zero=False, name="face_ceiling")
    if face_ceiling < MIN_FACILITY_FACE:
        raise RealBillError(f"face_ceiling {face_ceiling} < minimum {MIN_FACILITY_FACE}")
    l0 = (3 * face_ceiling) // 10
    l1 = face_ceiling - l0
    assert l0 >= 1 and l1 >= 1 and l0 + l1 == face_ceiling
    return l0, l1


@dataclass(frozen=True)
class WitnessPolicy:
    """Negotiated per-facility witness quorum (no global verifier set)."""

    quorum_m: int
    witness_pubkeys: tuple[bytes, ...]
    witness_domains: tuple[str, ...]
    require_buyer_final: bool = True
    max_clock_skew_sec: int = 120
    attestation_ttl_sec: int = 86_400

    def __post_init__(self) -> None:
        if isinstance(self.quorum_m, bool) or not isinstance(self.quorum_m, int):
            raise RealBillError("quorum_m must be an integer")
        if not isinstance(self.require_buyer_final, bool):
            raise RealBillError("require_buyer_final must be a boolean")
        _check_rb_u64(self.max_clock_skew_sec, allow_zero=True, name="max_clock_skew_sec")
        _check_rb_u64(self.attestation_ttl_sec, allow_zero=False, name="attestation_ttl_sec")
        if len(self.witness_pubkeys) < self.quorum_m or self.quorum_m < 1:
            raise RealBillError("invalid witness quorum M-of-N")
        if len(set(self.witness_pubkeys)) != len(self.witness_pubkeys):
            raise RealBillError("duplicate witness pubkey")
        for pk in self.witness_pubkeys:
            validate_pubkey(pk)
        if len(self.witness_domains) != len(self.witness_pubkeys):
            raise RealBillError("witness_domains must match witness_pubkeys length")
        if self.quorum_m >= 2 and len(set(self.witness_domains)) < 2:
            raise RealBillError("quorum >= 2 requires >= 2 distinct administrative domains")

    def to_cbor_obj(self) -> dict[int, Any]:
        return {
            0: self.quorum_m,
            1: list(self.witness_pubkeys),
            2: list(self.witness_domains),
            3: self.require_buyer_final,
            4: self.max_clock_skew_sec,
            5: self.attestation_ttl_sec,
        }

    def policy_hash(self) -> bytes:
        return domain_hash_cbor("valun/witness-policy/1", self.to_cbor_obj())


@dataclass(frozen=True)
class GuaranteeBinding:
    """Non-circular valun-guarantee/2 commitment bound into a Facility before work starts."""

    house_pubkey: bytes
    facility_pre_hash: bytes  # hash of facility EXCLUDING guarantee_commitment
    coverage_bps: int  # 0..10000
    max_guarantee: int  # ceil(coverage_bps * F / 10000)
    premium_atoms: int
    circuit_ref: TypedRef33
    house_signature: bytes = b""

    def __post_init__(self) -> None:
        validate_pubkey(self.house_pubkey)
        _check_rb_bytes32(self.facility_pre_hash, "facility_pre_hash")
        if (
            isinstance(self.coverage_bps, bool)
            or not isinstance(self.coverage_bps, int)
            or not (0 <= self.coverage_bps <= 10_000)
        ):
            raise RealBillError("coverage_bps must be integer in [0, 10000]")
        _check_rb_u64(self.max_guarantee, allow_zero=True, name="max_guarantee")
        _check_rb_u64(self.premium_atoms, allow_zero=True, name="premium_atoms")
        if not isinstance(self.circuit_ref, TypedRef33) or self.circuit_ref.kind != RefKind.RESERVE:
            raise RealBillError("circuit_ref must be RefKind.RESERVE (0x03)")

    def unsigned_cbor_map(self) -> dict[int, Any]:
        return {
            0: self.house_pubkey,
            1: self.facility_pre_hash,
            2: self.coverage_bps,
            3: self.max_guarantee,
            4: self.premium_atoms,
            5: self.circuit_ref.to_bytes(),
        }

    def signing_digest(self) -> bytes:
        return domain_hash_cbor("valun/guarantee-binding/2", self.unsigned_cbor_map())

    def commitment_hash(self) -> bytes:
        if not self.house_signature or not schnorr_verify(
            self.house_signature, self.signing_digest(), self.house_pubkey
        ):
            raise RealBillError("GuaranteeBinding lacks valid house Schnorr signature")
        m = self.unsigned_cbor_map()
        m[6] = self.house_signature
        return domain_hash_cbor("valun/guarantee-commitment/2", m)


@dataclass(frozen=True)
class Facility:
    """valun-real-bill/1 commercial credit facility with 30/70 staged tranches."""

    nonce: int
    buyer_pubkey: bytes
    supplier_pubkey: bytes
    asset_id: bytes  # 32B asset id (0x00*32 for native ERG, etc.)
    face_ceiling: int
    effective_at: int
    draw_deadline: int
    maturity: int
    contract_root: bytes
    witness_policy_hash: bytes
    guarantee_commitment: bytes | None = None
    buyer_signature: bytes = b""
    supplier_signature: bytes = b""

    def __post_init__(self) -> None:
        _check_rb_u64(self.nonce, allow_zero=True, name="nonce")
        validate_pubkey(self.buyer_pubkey)
        validate_pubkey(self.supplier_pubkey)
        if self.buyer_pubkey == self.supplier_pubkey:
            raise RealBillError("buyer and supplier pubkeys must be distinct")
        _check_rb_bytes32(self.asset_id, "asset_id")
        compute_30_70_tranches(self.face_ceiling)
        _check_rb_u64(self.effective_at, allow_zero=True, name="effective_at")
        _check_rb_u64(self.draw_deadline, allow_zero=True, name="draw_deadline")
        _check_rb_u64(self.maturity, allow_zero=True, name="maturity")
        if not (0 <= self.effective_at < self.draw_deadline <= self.maturity):
            raise RealBillError("must satisfy effective_at < draw_deadline <= maturity")
        _check_rb_bytes32(self.contract_root, "contract_root")
        _check_rb_bytes32(self.witness_policy_hash, "witness_policy_hash")
        if self.guarantee_commitment is not None:
            _check_rb_bytes32(self.guarantee_commitment, "guarantee_commitment")

    @property
    def tranches(self) -> tuple[int, int]:
        return compute_30_70_tranches(self.face_ceiling)

    def _base_map(self, include_guarantee: bool) -> dict[int, Any]:
        l0, l1 = self.tranches
        m: dict[int, Any] = {
            0: 1,  # version
            1: self.nonce,
            2: self.buyer_pubkey,
            3: self.supplier_pubkey,
            4: self.asset_id,
            5: self.face_ceiling,
            6: self.effective_at,
            7: self.draw_deadline,
            8: self.maturity,
            9: self.contract_root,
            10: self.witness_policy_hash,
            12: [l0, l1],
        }
        if include_guarantee and self.guarantee_commitment is not None:
            m[11] = self.guarantee_commitment
        return m

    def pre_guarantee_hash(self) -> bytes:
        """Hash of facility excluding guarantee_commitment (breaks circularity with valun-guarantee/2)."""
        return domain_hash_cbor("valun/facility-pre/1", self._base_map(include_guarantee=False))

    def facility_id(self) -> bytes:
        """FID = H_{valun/facility/1}(facility)."""
        return domain_hash_cbor("valun/facility/1", self._base_map(include_guarantee=True))

    def verify_party_signatures(self) -> bool:
        fid = self.facility_id()
        return (
            schnorr_verify(self.buyer_signature, fid, self.buyer_pubkey)
            and schnorr_verify(self.supplier_signature, fid, self.supplier_pubkey)
        )


@dataclass(frozen=True)
class DeliveryReceipt:
    """Compact valun-real-bill/1 receipt (<= 768 bytes unsigned; <= 1,536 bytes w/ 3 witness sigs)."""

    facility_id: bytes
    tranche: int  # 0 (30% milestone) or 1 (70% final)
    delivery_class: DeliveryClass
    predicate_root: bytes
    input_root: bytes
    environment_root: bytes
    output_root: bytes
    execution_trace_root: bytes
    evidence_manifest_root: bytes
    started_at: int
    completed_at: int
    evidence_expiry: int
    contract_nonce: int
    predecessor_receipt: bytes | None
    verification_profile: VerificationProfile
    passed: bool

    def __post_init__(self) -> None:
        _check_rb_bytes32(self.facility_id, "facility_id")
        if isinstance(self.tranche, bool) or not isinstance(self.tranche, int) or self.tranche not in (0, 1):
            raise RealBillError("tranche must be integer 0 or 1")
        if isinstance(self.delivery_class, bool) or not isinstance(self.delivery_class, int):
            raise RealBillError("delivery_class must be a DeliveryClass integer")
        try:
            DeliveryClass(self.delivery_class)
        except ValueError as exc:
            raise RealBillError(f"unknown delivery_class {self.delivery_class!r}") from exc
        if isinstance(self.verification_profile, bool) or not isinstance(self.verification_profile, int):
            raise RealBillError("verification_profile must be a VerificationProfile integer")
        try:
            VerificationProfile(self.verification_profile)
        except ValueError as exc:
            raise RealBillError(f"unknown verification_profile {self.verification_profile!r}") from exc
        if not isinstance(self.passed, bool):
            raise RealBillError("passed must be a boolean")
        if self.tranche == 1:
            if self.predecessor_receipt is None:
                raise RealBillError("tranche 1 (final) requires 32-byte predecessor_receipt from tranche 0")
            _check_rb_bytes32(self.predecessor_receipt, "predecessor_receipt")
        if self.tranche == 0 and self.predecessor_receipt is not None:
            raise RealBillError("tranche 0 (milestone) must not carry predecessor_receipt")
        for field_name in (
            "predicate_root",
            "input_root",
            "environment_root",
            "output_root",
            "execution_trace_root",
            "evidence_manifest_root",
        ):
            _check_rb_bytes32(getattr(self, field_name), field_name)
        _check_rb_u64(self.started_at, allow_zero=True, name="started_at")
        _check_rb_u64(self.completed_at, allow_zero=True, name="completed_at")
        _check_rb_u64(self.evidence_expiry, allow_zero=True, name="evidence_expiry")
        _check_rb_u64(self.contract_nonce, allow_zero=True, name="contract_nonce")
        if not (0 <= self.started_at <= self.completed_at <= self.evidence_expiry):
            raise RealBillError("must satisfy started_at <= completed_at <= evidence_expiry")

    def to_cbor_map(self) -> dict[int, Any]:
        return {
            0: 1,
            1: self.facility_id,
            2: self.tranche,
            3: int(self.delivery_class),
            4: self.predicate_root,
            5: self.input_root,
            6: self.environment_root,
            7: self.output_root,
            8: self.execution_trace_root,
            9: self.evidence_manifest_root,
            10: self.started_at,
            11: self.completed_at,
            12: self.evidence_expiry,
            13: self.contract_nonce,
            14: self.predecessor_receipt,
            15: int(self.verification_profile),
            16: self.passed,
        }

    def encode_unsigned(self) -> bytes:
        raw = cbor_encode(self.to_cbor_map())
        if len(raw) > MAX_UNSIGNED_RECEIPT_BYTES:
            raise RealBillError(
                f"unsigned receipt size {len(raw)} exceeds {MAX_UNSIGNED_RECEIPT_BYTES}B limit"
            )
        return raw

    def receipt_id(self) -> bytes:
        """RID = H_{valun/receipt/1}(receipt)."""
        return domain_hash_cbor("valun/receipt/1", self.to_cbor_map())

    def typed_ref(self) -> TypedRef33:
        return TypedRef33(RefKind.RECEIPT, self.receipt_id())


@dataclass(frozen=True)
class WitnessAttestation:
    witness_pubkey: bytes
    attested_at: int
    signature: bytes  # Schnorr sig over domain_hash_cbor("valun/attestation/1", [receipt_id, attested_at])

    def __post_init__(self) -> None:
        validate_pubkey(self.witness_pubkey)
        _check_rb_u64(self.attested_at, allow_zero=True, name="attested_at")
        if not isinstance(self.signature, (bytes, bytearray)):
            raise RealBillError("signature must be bytes")

    def verify(self, receipt_id: bytes) -> bool:
        _check_rb_bytes32(receipt_id, "receipt_id")
        digest = domain_hash_cbor("valun/attestation/1", [receipt_id, self.attested_at])
        return schnorr_verify(self.signature, digest, self.witness_pubkey)


@dataclass(frozen=True)
class SignedReceiptEnvelope:
    """Compact receipt + witness attestations + optional buyer acceptance signature (<= 1,536B for 3 witnesses)."""

    receipt: DeliveryReceipt
    attestations: tuple[WitnessAttestation, ...]
    buyer_acceptance_sig: bytes | None = None

    def encode(self) -> bytes:
        obj = {
            0: self.receipt.to_cbor_map(),
            1: [[a.witness_pubkey, a.attested_at, a.signature] for a in self.attestations],
            2: self.buyer_acceptance_sig,
        }
        raw = cbor_encode(obj)
        if len(self.attestations) <= 3 and len(raw) > MAX_3_WITNESS_ENVELOPE_BYTES:
            raise RealBillError(
                f"3-witness envelope size {len(raw)} exceeds {MAX_3_WITNESS_ENVELOPE_BYTES}B ceiling"
            )
        return raw


class FacilityDrawTracker:
    """Enforces ledger invariants 0 <= S + C + W <= D <= L, nullifier uniqueness, and guarantee activation."""

    def __init__(
        self,
        facility: Facility,
        witness_policy: WitnessPolicy,
        guarantee: GuaranteeBinding | None = None,
    ) -> None:
        if not facility.verify_party_signatures():
            raise RealBillError("facility lacks valid buyer and supplier signatures")
        if facility.witness_policy_hash != witness_policy.policy_hash():
            raise RealBillError("witness_policy hash mismatch")
        if guarantee is not None:
            if guarantee.facility_pre_hash != facility.pre_guarantee_hash():
                raise RealBillError("guarantee facility_pre_hash mismatch")
            if facility.guarantee_commitment != guarantee.commitment_hash():
                raise RealBillError("facility guarantee_commitment mismatch")
            expected_gmax = (guarantee.coverage_bps * facility.face_ceiling + 9_999) // 10_000
            if guarantee.max_guarantee < expected_gmax:
                raise RealBillError("guarantee.max_guarantee insufficient for coverage_bps * F")
        self._lock = threading.RLock()
        self.facility = facility
        self.policy = witness_policy
        self.guarantee = guarantee
        self.spent_nullifiers: set[bytes] = set()
        self.tranche_receipt_ids: dict[int, bytes] = {}
        self.drawn_by_tranche: dict[int, int] = {0: 0, 1: 0}
        self.guarantee_reserved: int = guarantee.max_guarantee if guarantee else 0
        self.guarantee_active: int = 0

    @property
    def total_drawn(self) -> int:
        with self._lock:
            return self.drawn_by_tranche[0] + self.drawn_by_tranche[1]

    def execute_draw(self, envelope: SignedReceiptEnvelope, *, now_ts: int) -> tuple[bytes, int, int]:
        """Validate witness quorum + nullifier + tranche ordering; return (nullifier, draw_atoms, delta_guarantee)."""
        _check_rb_u64(now_ts, allow_zero=True, name="now_ts")
        if not isinstance(envelope, SignedReceiptEnvelope):
            raise RealBillError("envelope must be a SignedReceiptEnvelope")
        with self._lock:
            r = envelope.receipt
            fid = self.facility.facility_id()
            if r.facility_id != fid:
                raise RealBillError("receipt facility_id mismatch")
            if not r.passed:
                raise RealBillError("cannot draw on FAIL delivery receipt")
            if now_ts > self.facility.draw_deadline:
                raise RealBillError("facility draw_deadline expired")
            if r.tranche == 1:
                if 0 not in self.tranche_receipt_ids:
                    raise RealBillError("tranche 1 (70% final) requires tranche 0 drawn first")
                if r.predecessor_receipt != self.tranche_receipt_ids[0]:
                    raise RealBillError("tranche 1 predecessor_receipt does not match drawn tranche 0 RID")

            # Check nullifier uniqueness (blocks witness-rotation / replay double-draws)
            nullifier = draw_nullifier(fid, r.tranche)
            if nullifier in self.spent_nullifiers:
                raise RealBillError(f"duplicate draw blocked: nullifier {nullifier.hex()[:16]} already spent")

            # Verify receipt size ceiling
            envelope.encode()

            # Verify M-of-N distinct authorized witnesses within clock skew & TTL
            rid = r.receipt_id()
            allowed = set(self.policy.witness_pubkeys)
            valid_witnesses: set[bytes] = set()
            for att in envelope.attestations:
                if att.witness_pubkey not in allowed:
                    continue
                if att.attested_at < r.completed_at - self.policy.max_clock_skew_sec:
                    continue
                if now_ts - att.attested_at > self.policy.attestation_ttl_sec:
                    continue
                if att.verify(rid):
                    valid_witnesses.add(att.witness_pubkey)
            if len(valid_witnesses) < self.policy.quorum_m:
                raise RealBillError(
                    f"insufficient valid witness attestations: {len(valid_witnesses)} < {self.policy.quorum_m}"
                )

            # Final tranche buyer acceptance check (A0)
            if r.tranche == 1 and self.policy.require_buyer_final:
                if not envelope.buyer_acceptance_sig or not schnorr_verify(
                    envelope.buyer_acceptance_sig,
                    domain_hash_cbor("valun/buyer-accept/1", [fid, rid, 1]),
                    self.facility.buyer_pubkey,
                ):
                    raise RealBillError("tranche 1 requires valid buyer acceptance signature")

            l0, l1 = self.facility.tranches
            draw_amount = l0 if r.tranche == 0 else l1
            prev_total = self.drawn_by_tranche[0] + self.drawn_by_tranche[1]
            next_total = prev_total + draw_amount
            if next_total > self.facility.face_ceiling:
                raise RealBillError("draw exceeds facility face_ceiling")

            delta_g = 0
            if self.guarantee is not None:
                g_bps = self.guarantee.coverage_bps
                prev_active = (g_bps * prev_total + 9_999) // 10_000
                next_active = (g_bps * next_total + 9_999) // 10_000
                delta_g = next_active - prev_active
                if delta_g > self.guarantee_reserved:
                    raise RealBillError("guarantee reserve exhausted")
                self.guarantee_reserved -= delta_g
                self.guarantee_active += delta_g

            self.spent_nullifiers.add(nullifier)
            self.tranche_receipt_ids[r.tranche] = rid
            self.drawn_by_tranche[r.tranche] = draw_amount
            return nullifier, draw_amount, delta_g


def staged_expected_loss_bps(p0_bps: int, p1_bps: int) -> tuple[int, int, int]:
    """Return exact integer-bps (el_immediate_bps, el_staged_bps, reduction_bps) per v10 §1.4.

    Demonstrates honestly that 35% (3500 bps) reduction holds ONLY when early and late default hazards
    are equal: p0 == (1 - p0) * p1.
    """
    if (
        isinstance(p0_bps, bool)
        or isinstance(p1_bps, bool)
        or not isinstance(p0_bps, int)
        or not isinstance(p1_bps, int)
    ):
        raise ValueError("probabilities must be integers in [0, 10000] bps")
    if not (0 <= p0_bps <= 10_000 and 0 <= p1_bps <= 10_000):
        raise ValueError("probabilities must be in [0, 10000] bps")
    # Scale by 10_000^2 for exact integer math
    p_late_scaled = (10_000 - p0_bps) * p1_bps  # in units of 10^-8
    p0_scaled = p0_bps * 10_000
    el_imm = p0_scaled + p_late_scaled
    el_stg = (3 * p0_scaled) // 10 + p_late_scaled
    red_bps = 0 if el_imm == 0 else ((el_imm - el_stg) * 10_000) // el_imm
    return el_imm // 10_000, el_stg // 10_000, red_bps
