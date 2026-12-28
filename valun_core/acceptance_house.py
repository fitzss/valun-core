"""Competing Acceptance Houses (`v09`, `valun-guarantee/2`): FIFO-INTERVAL-1 cap conservation,
covered-first maturity waterfall, isolated reserve circuits, 32-bill circuit breakers, and
specialist endorsement premium quoting.

Zero floating-point arithmetic throughout (exact integers & `fractions.Fraction`).

Implements per Valun V09 & ADR-001:
- Exact `FIFO-INTERVAL-1` acquisition-lot queue (`Lot(owner, seq, lo, hi)` on `[0, F)` with
  guaranteed prefix `[0, C)`): transfers pop FIFO from sender front and append to recipient back
  WITHOUT ever re-sorting by coordinate. Exact cover `c(I) = max(0, min(hi, C) - lo)`.
  Guarantees `U_t + K_t + R_t == C` across arbitrary splits & round-trips (0 cap multiplication).
- Permissionless height-automatic covered-first maturity waterfall:
    issuerPay(I) = |I ∩ [0, P)|
    housePay(I)  = |I ∩ [P, max(P, C))|
    unpaid(I)    = |I ∩ [max(P, C), F)|
  matching the exact V09 `F=1000, C=600, P=180` worked example.
- Isolated `AcceptanceCircuit` with zero cross-circuit recourse, 100% worst-case reserve locked
  per live cap, 0% recovery credit at underwriting, 16-group overlapping correlated exposure
  bitmasks, and unique commercial-origin UTXO tracking.
- 32-bill rolling automatic circuit breakers (`OPEN -> RESTRICTED | HALTED -> RUNOFF -> RETIRED`):
  permanent `HALTED` on single call >= 2% B_0, rolling gross calls >= 3% B_0, or (n >= 8) amount
  claim rate >= 2%, claim frequency >= 12.5%, or issuer default frequency >= 25% (all computed
  with exact integer cross-multiplication).
- Specialist endorsement premium quoter (`50-200 bps` reference band, never suppressing risk)
  and multi-house competitive quote comparison (`Forge` vs `Proof` vs `Atlas`).
"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from fractions import Fraction
from typing import Any, Mapping, Sequence

from .cbor import check_atomic_u64, domain_hash_cbor
from .schnorr import KeyPair, schnorr_verify, validate_pubkey

MAX_CONSENSUS_MONETARY_V09 = (1 << 55) - 1
NUM_RISK_GROUPS = 16
ROLLING_BREAKER_WINDOW = 32
DEFAULT_MAX_ACTIVE_BILLS = 8
DEFAULT_MAX_LOTS_PER_BILL = 24
MIN_QUOTE_BAND_BPS = 50
MAX_QUOTE_BAND_BPS = 200


class AcceptanceHouseError(ValueError):
    """Raised when a V09 lot transfer, bill resolution, circuit admission, or quote violates protocol rules."""


def _check_ah_bytes32(val: Any, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)) or len(val) != 32:
        raise AcceptanceHouseError(f"{name} must be 32 bytes")
    return bytes(val)


def _check_ah_u64(val: Any, *, allow_zero: bool, name: str) -> int:
    try:
        return check_atomic_u64(val, allow_zero=allow_zero, name=name)
    except ValueError as exc:
        raise AcceptanceHouseError(str(exc)) from exc


def _ceil_div(num: int, den: int) -> int:
    if den <= 0:
        raise AcceptanceHouseError("denominator must be strictly positive")
    if num < 0:
        raise AcceptanceHouseError("numerator must be non-negative")
    return (num + den - 1) // den


def _ceil_fraction(val: Fraction) -> int:
    if val < 0:
        raise AcceptanceHouseError("cannot ceil negative fraction")
    return (val.numerator + val.denominator - 1) // val.denominator


def _interval_overlap(a_lo: int, a_hi: int, b_lo: int, b_hi: int) -> int:
    lo = a_lo if a_lo > b_lo else b_lo
    hi = a_hi if a_hi < b_hi else b_hi
    return hi - lo if hi > lo else 0


# ---------------------------------------------------------------------------
# Axiom #5 — FIFO-INTERVAL-1 Acquisition-Lot Queue & Maturity Waterfall
# ---------------------------------------------------------------------------


class BillState(str, Enum):
    LIVE = "LIVE"
    FUNDED_PARTIAL = "FUNDED_PARTIAL"
    FUNDED_FULL = "FUNDED_FULL"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


@dataclass
class Lot:
    """Contiguous principal interval `[lo, hi)` acquired at `seq` by `owner`."""

    owner: bytes
    seq: int
    lo: int
    hi: int

    def __post_init__(self) -> None:
        if not isinstance(self.owner, (bytes, bytearray)) or not self.owner:
            raise AcceptanceHouseError("lot owner must be non-empty bytes")
        _check_ah_u64(self.seq, allow_zero=True, name="seq")
        _check_ah_u64(self.lo, allow_zero=True, name="lo")
        _check_ah_u64(self.hi, allow_zero=False, name="hi")
        if not (0 <= self.lo < self.hi):
            raise AcceptanceHouseError(f"invalid lot interval [{self.lo}, {self.hi})")

    @property
    def face(self) -> int:
        return self.hi - self.lo

    def covered(self, cap: int) -> int:
        """Exact cover c(I) = max(0, min(hi, C) - lo) (v09 §4.1)."""
        return max(0, min(self.hi, cap) - self.lo)

    def copy(self) -> Lot:
        return Lot(owner=self.owner, seq=self.seq, lo=self.lo, hi=self.hi)


@dataclass(frozen=True, slots=True)
class BearerSettlement:
    """Exact per-bearer covered-first maturity waterfall payout (v09 §5.2)."""

    bearer: bytes
    face_held: int
    covered_held: int
    issuer_pay: int
    house_pay: int
    unpaid_residual: int

    @property
    def total_payout(self) -> int:
        return self.issuer_pay + self.house_pay


@dataclass(frozen=True)
class MaturityResolution:
    """Deterministic height-automatic maturity resolution output."""

    bill_id: bytes
    face: int
    cap: int
    issuer_deposited: int
    house_called_k: int
    issuer_discharged_cover_r: int
    unused_house_collateral: int
    total_unpaid_unsecured: int
    house_subrogated_interval: tuple[int, int] | None
    bearer_settlements: dict[bytes, BearerSettlement]


class EndorsedBillVault:
    """Canonical V09 `BillVault` enforcing `FIFO-INTERVAL-1` and `U_t + K_t + R_t == C`."""

    def __init__(
        self,
        *,
        bill_id: bytes,
        asset_id: bytes,
        face: int,
        cap: int,
        issue_height: int,
        maturity_height: int,
        issuer: bytes,
        initial_payee: bytes,
        circuit_id: bytes,
        vault_id: bytes,
        origin_utxo_id: bytes,
        invoice_key: bytes,
        group_mask: int = 0,
        max_lots: int = DEFAULT_MAX_LOTS_PER_BILL,
    ) -> None:
        for name, val in (
            ("bill_id", bill_id),
            ("asset_id", asset_id),
            ("circuit_id", circuit_id),
            ("vault_id", vault_id),
            ("origin_utxo_id", origin_utxo_id),
            ("invoice_key", invoice_key),
        ):
            _check_ah_bytes32(val, name)
        if not isinstance(issuer, (bytes, bytearray)) or not isinstance(initial_payee, (bytes, bytearray)):
            raise AcceptanceHouseError("issuer and initial_payee must be bytes")
        if not issuer or not initial_payee:
            raise AcceptanceHouseError("issuer and initial_payee must be non-empty")
        _check_ah_u64(face, allow_zero=False, name="face")
        _check_ah_u64(cap, allow_zero=False, name="cap")
        if face > MAX_CONSENSUS_MONETARY_V09 or cap > face:
            raise AcceptanceHouseError("require 0 < cap <= face <= 2^55 - 1")
        _check_ah_u64(issue_height, allow_zero=True, name="issue_height")
        _check_ah_u64(maturity_height, allow_zero=False, name="maturity_height")
        if maturity_height <= issue_height:
            raise AcceptanceHouseError("require 0 <= issue_height < maturity_height")
        if isinstance(group_mask, bool) or not isinstance(group_mask, int) or not (0 <= group_mask < (1 << NUM_RISK_GROUPS)):
            raise AcceptanceHouseError("group_mask must fit in 16 bits")
        if isinstance(max_lots, bool) or not isinstance(max_lots, int) or max_lots < 1:
            raise AcceptanceHouseError("max_lots must be >= 1")

        self._lock = threading.RLock()
        self.bill_id = bytes(bill_id)
        self.asset_id = bytes(asset_id)
        self.face = face
        self.cap = cap
        self.issue_height = issue_height
        self.maturity_height = maturity_height
        self.issuer = bytes(issuer)
        self.initial_payee = bytes(initial_payee)
        self.circuit_id = bytes(circuit_id)
        self.vault_id = bytes(vault_id)
        self.origin_utxo_id = bytes(origin_utxo_id)
        self.invoice_key = bytes(invoice_key)
        self.group_mask = group_mask
        self.max_lots = max_lots

        self.queues: dict[bytes, deque[Lot]] = {
            self.initial_payee: deque([Lot(owner=self.initial_payee, seq=0, lo=0, hi=face)])
        }
        self.next_seq: int = 1
        self.state: BillState = BillState.LIVE
        self.deposited_principal: int = 0  # P
        self.called_principal: int = 0  # K_t (monotonically non-decreasing)
        self.discharged_covered: int = 0  # R_t
        self.resolution: MaturityResolution | None = None
        self.claimable_payouts: dict[bytes, int] = {}
        self.assert_invariants()

    def all_lots(self) -> list[Lot]:
        with self._lock:
            lots: list[Lot] = []
            for q in self.queues.values():
                lots.extend(q)
            return lots

    def total_lot_count(self) -> int:
        with self._lock:
            return sum(len(q) for q in self.queues.values())

    def face_owned(self, owner: bytes) -> int:
        with self._lock:
            return sum(lot.face for lot in self.queues.get(owner, ()))

    def cover_owned(self, owner: bytes) -> int:
        with self._lock:
            return sum(lot.covered(self.cap) for lot in self.queues.get(owner, ()))

    def inventory_of(self, owner: bytes) -> list[tuple[int, int]]:
        """Return owner's FIFO-ordered list of `(lo, hi)` intervals."""
        with self._lock:
            return [(lot.lo, lot.hi) for lot in self.queues.get(owner, ())]

    @property
    def live_unclaimed_cover_u(self) -> int:
        with self._lock:
            if self.state in (BillState.RESOLVED, BillState.CLOSED):
                return 0
            return sum(lot.covered(self.cap) for lot in self.all_lots())

    def conservation_tuple(self) -> tuple[int, int, int]:
        """Return `(U_t, K_t, R_t)` satisfying exact Axiom #5 conservation `U_t + K_t + R_t == C`."""
        with self._lock:
            return (self.live_unclaimed_cover_u, self.called_principal, self.discharged_covered)

    def valid_partition(self) -> bool:
        """Verify all lots form a pairwise-disjoint exact partition of `[0, F)`."""
        with self._lock:
            if self.state == BillState.CLOSED and self.discharged_covered == self.cap and self.called_principal == 0:
                # Whole-bill surrendered/cancelled vault has empty lot inventory
                if not self.all_lots():
                    return True
            lots = sorted(self.all_lots(), key=lambda l: (l.lo, l.hi))
            if not lots:
                return False
            cursor = 0
            for lot in lots:
                if lot.lo != cursor or lot.hi <= lot.lo:
                    return False
                cursor = lot.hi
            return cursor == self.face

    def assert_invariants(self) -> None:
        with self._lock:
            if not self.valid_partition():
                raise AcceptanceHouseError("Axiom #5 partition invariant violated")
            u, k, r = self.conservation_tuple()
            if u + k + r != self.cap:
                raise AcceptanceHouseError(f"Axiom #5 conservation violated: U({u})+K({k})+R({r}) != C({self.cap})")
            if u + k > self.cap:
                raise AcceptanceHouseError("cap multiplication detected: U + K > C")

    def transfer(
        self,
        sender: bytes,
        recipient: bytes,
        amount: int,
        *,
        current_height: int,
        merge_adjacent_same_fifo: bool = False,
    ) -> list[tuple[int, int]]:
        """Normative V09 §4.3 `FIFO-INTERVAL-1` transfer (never re-sorts recipient inventory by coordinate)."""
        if not isinstance(sender, (bytes, bytearray)) or not isinstance(recipient, (bytes, bytearray)):
            raise AcceptanceHouseError("sender and recipient must be bytes")
        if not sender or not recipient:
            raise AcceptanceHouseError("sender and recipient must be non-empty")
        _check_ah_u64(amount, allow_zero=False, name="amount")
        _check_ah_u64(current_height, allow_zero=True, name="current_height")
        if not isinstance(merge_adjacent_same_fifo, bool):
            raise AcceptanceHouseError("merge_adjacent_same_fifo must be a boolean")
        sender_b = bytes(sender)
        recipient_b = bytes(recipient)

        with self._lock:
            if self.state not in (BillState.LIVE, BillState.FUNDED_PARTIAL, BillState.FUNDED_FULL):
                raise AcceptanceHouseError(f"cannot transfer bill in state {self.state.value}")
            if current_height >= self.maturity_height:
                raise AcceptanceHouseError("transfers forbidden at or after maturity_height")
            if sender_b == recipient_b:
                raise AcceptanceHouseError("self-transfer forbidden")

            sender_q = self.queues.get(sender_b)
            if not sender_q or self.face_owned(sender_b) < amount:
                raise AcceptanceHouseError("insufficient sender principal balance")

            # Pre-compute moved subintervals & exact post-transfer lot count before mutating (zero full-queue copy)
            remaining = amount
            moved: list[tuple[int, int]] = []
            popped_count = 0
            partial_front_new_lo: int | None = None
            for lot in sender_q:
                if remaining == 0:
                    break
                avail = lot.hi - lot.lo
                if remaining >= avail:
                    moved.append((lot.lo, lot.hi))
                    remaining -= avail
                    popped_count += 1
                else:
                    moved.append((lot.lo, lot.lo + remaining))
                    partial_front_new_lo = lot.lo + remaining
                    remaining = 0

            recip_q = self.queues.get(recipient_b)
            added_count = len(moved)
            if merge_adjacent_same_fifo and moved:
                # Count exact new lots after adjacent tail-to-head merges (strictly preserving FIFO order)
                added_count = 0
                prev_hi = recip_q[-1].hi if recip_q else None
                for lo, hi in moved:
                    if prev_hi is not None and prev_hi == lo:
                        prev_hi = hi
                    else:
                        added_count += 1
                        prev_hi = hi

            projected_lots = self.total_lot_count() - popped_count + added_count
            if projected_lots > self.max_lots:
                raise AcceptanceHouseError(f"transfer exceeds max_lots={self.max_lots}")

            # Apply mutation atomically
            for _ in range(popped_count):
                sender_q.popleft()
            if partial_front_new_lo is not None:
                sender_q[0].lo = partial_front_new_lo
            if not sender_q:
                del self.queues[sender_b]

            recip_q = self.queues.setdefault(recipient_b, deque())
            seq = self.next_seq
            for lo, hi in moved:
                if merge_adjacent_same_fifo and recip_q and recip_q[-1].hi == lo:
                    recip_q[-1].hi = hi
                else:
                    recip_q.append(Lot(owner=recipient_b, seq=seq, lo=lo, hi=hi))

            self.next_seq += 1
            self.assert_invariants()
            return moved

    def deposit_issuer_funds(self, amount: int, *, current_height: int) -> int:
        """Irrevocable pre-maturity issuer deposit monotonically increasing P (v09 §5.1)."""
        _check_ah_u64(amount, allow_zero=False, name="amount")
        _check_ah_u64(current_height, allow_zero=True, name="current_height")
        with self._lock:
            if self.state not in (BillState.LIVE, BillState.FUNDED_PARTIAL):
                raise AcceptanceHouseError(f"cannot deposit issuer funds in state {self.state.value}")
            if current_height >= self.maturity_height:
                raise AcceptanceHouseError("issuer deposits freeze at maturity_height")
            if self.deposited_principal + amount > self.face:
                raise AcceptanceHouseError("issuer deposits cannot exceed face value")
            self.deposited_principal += amount
            self.state = BillState.FUNDED_FULL if self.deposited_principal == self.face else BillState.FUNDED_PARTIAL
            self.assert_invariants()
            return self.deposited_principal

    def resolve_at_maturity(self, *, current_height: int) -> MaturityResolution:
        """Permissionless height-automatic covered-first maturity waterfall (NO house signature required)."""
        _check_ah_u64(current_height, allow_zero=True, name="current_height")
        with self._lock:
            if self.state in (BillState.RESOLVED, BillState.CLOSED):
                raise AcceptanceHouseError("bill already resolved")
            if current_height < self.maturity_height:
                raise AcceptanceHouseError(
                    f"cannot resolve before maturity_height ({current_height} < {self.maturity_height})"
                )

            p = self.deposited_principal
            c = self.cap
            f = self.face
            k = max(0, c - p)
            r = min(p, c)
            t_avail = max(p, c)
            unpaid_total = f - t_avail

            settlements: dict[bytes, BearerSettlement] = {}
            sum_issuer = 0
            sum_house = 0
            sum_unpaid = 0

            for owner in sorted(self.queues.keys()):
                lots = self.queues[owner]
                face_held = sum(l.face for l in lots)
                cov_held = sum(l.covered(c) for l in lots)
                iss_pay = sum(_interval_overlap(l.lo, l.hi, 0, p) for l in lots)
                hse_pay = sum(_interval_overlap(l.lo, l.hi, p, t_avail) for l in lots)
                unp = sum(_interval_overlap(l.lo, l.hi, t_avail, f) for l in lots)
                assert iss_pay + hse_pay + unp == face_held
                settlements[owner] = BearerSettlement(
                    bearer=owner,
                    face_held=face_held,
                    covered_held=cov_held,
                    issuer_pay=iss_pay,
                    house_pay=hse_pay,
                    unpaid_residual=unp,
                )
                sum_issuer += iss_pay
                sum_house += hse_pay
                sum_unpaid += unp
                if iss_pay + hse_pay > 0:
                    self.claimable_payouts[owner] = iss_pay + hse_pay

            assert sum_issuer == p
            assert sum_house == k
            assert sum_unpaid == unpaid_total

            self.called_principal = k
            self.discharged_covered = r
            self.state = BillState.RESOLVED
            self.assert_invariants()

            subrogation = (p, c) if p < c else None
            self.resolution = MaturityResolution(
                bill_id=self.bill_id,
                face=f,
                cap=c,
                issuer_deposited=p,
                house_called_k=k,
                issuer_discharged_cover_r=r,
                unused_house_collateral=c - k,
                total_unpaid_unsecured=unpaid_total,
                house_subrogated_interval=subrogation,
                bearer_settlements=settlements,
            )
            return self.resolution

    def withdraw_bearer_payout(self, bearer: bytes) -> int:
        """Indefinite permissionless beneficiary payout withdrawal after maturity resolution."""
        if not isinstance(bearer, (bytes, bytearray)):
            raise AcceptanceHouseError("bearer must be bytes")
        with self._lock:
            if self.state not in (BillState.RESOLVED, BillState.CLOSED):
                raise AcceptanceHouseError("bill must be resolved before withdrawal")
            amt = self.claimable_payouts.pop(bytes(bearer), 0)
            if amt <= 0:
                raise AcceptanceHouseError("no claimable payout remaining for bearer")
            if not self.claimable_payouts:
                self.state = BillState.CLOSED
            return amt


# ---------------------------------------------------------------------------
# Axiom #6 — Isolated AcceptanceCircuit & 32-Bill Automatic Circuit Breakers
# ---------------------------------------------------------------------------


class CircuitStatus(str, Enum):
    OPEN = "OPEN"
    RESTRICTED = "RESTRICTED"
    HALTED = "HALTED"
    RUNOFF = "RUNOFF"
    RETIRED = "RETIRED"


@dataclass(frozen=True)
class CircuitPolicy:
    """Reference V09 §6.3 underwriting policy (0% recovery credit at underwriting)."""

    capital_floor: int = 100_000  # B_0
    idle_floor: int = 20_000
    aggregate_limit: int = 80_000
    individual_limit: int = 10_000
    issuer_limit: int = 15_000
    group_limits: tuple[int, ...] = (
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        25_000,
        30_000,  # single verifier group
        5_000,  # unknown affiliation group
    )
    max_active_bills: int = DEFAULT_MAX_ACTIVE_BILLS
    max_lots_per_bill: int = DEFAULT_MAX_LOTS_PER_BILL
    min_maturity_blocks: int = 720
    max_maturity_blocks: int = 20_160
    quote_validity_blocks: int = 60
    recovery_credit_bps: int = 0  # Strictly 0% at underwriting

    def __post_init__(self) -> None:
        if len(self.group_limits) != NUM_RISK_GROUPS:
            raise AcceptanceHouseError(f"group_limits must have exactly {NUM_RISK_GROUPS} entries")
        if isinstance(self.recovery_credit_bps, bool) or not isinstance(self.recovery_credit_bps, int) or self.recovery_credit_bps != 0:
            raise AcceptanceHouseError("V09 requires 0% recovery credit at underwriting")
        for fname, allow_z in (
            ("capital_floor", False),
            ("idle_floor", True),
            ("aggregate_limit", False),
            ("individual_limit", False),
            ("issuer_limit", False),
            ("max_active_bills", False),
            ("max_lots_per_bill", False),
            ("min_maturity_blocks", False),
            ("max_maturity_blocks", False),
            ("quote_validity_blocks", True),
        ):
            _check_ah_u64(getattr(self, fname), allow_zero=allow_z, name=fname)
        if self.max_maturity_blocks < self.min_maturity_blocks:
            raise AcceptanceHouseError("max_maturity_blocks cannot be less than min_maturity_blocks")
        for idx, gl in enumerate(self.group_limits):
            _check_ah_u64(gl, allow_zero=True, name=f"group_limits[{idx}]")


@dataclass(frozen=True, slots=True)
class ResolvedBillOutcome:
    """Rolling 32-bill circuit-breaker observation (includes zero-call outcomes)."""

    bill_id: bytes
    face: int
    cap: int
    issuer_paid: int
    house_called: int


class AcceptanceCircuit:
    """Independently capitalized V09 AcceptanceCircuit with zero cross-circuit recourse.

    Enforces:
    - Exact balance-sheet identities: B = Q + E, physical house collateral = Q + E + D.
    - 100% worst-case reserve locked per live cap (`vaultReserve_i == C_i`), 0% recovery credit.
    - 16-group overlapping correlated exposure bitmasks.
    - Unique commercial-origin UTXO & invoice key deduplication.
    - 32-bill rolling integer cross-multiplied automatic circuit breakers.
    - Risk-triggered HALTED is permanent (OPEN -> RESTRICTED | HALTED -> RUNOFF -> RETIRED).
    """

    def __init__(
        self,
        *,
        house_id: bytes,
        circuit_id: bytes,
        asset_id: bytes,
        initial_capital: int,
        policy: CircuitPolicy | None = None,
    ) -> None:
        for name, val in (("house_id", house_id), ("circuit_id", circuit_id), ("asset_id", asset_id)):
            _check_ah_bytes32(val, name)
        _check_ah_u64(initial_capital, allow_zero=False, name="initial_capital")
        self._lock = threading.RLock()
        self.house_id = bytes(house_id)
        self.circuit_id = bytes(circuit_id)
        self.asset_id = bytes(asset_id)
        self.policy = policy or CircuitPolicy()

        self.free_reserve: int = initial_capital  # Q
        self.committed_caps: int = 0  # E
        self.pending_payouts: int = 0  # D (house-originated crystallized unwithdrawn payouts)
        self.cumulative_calls: int = 0
        self.cumulative_recoveries: int = 0
        self.status: CircuitStatus = (
            CircuitStatus.OPEN if initial_capital >= self.policy.capital_floor else CircuitStatus.RESTRICTED
        )
        self.halt_reason: str | None = None
        self.halt_height: int | None = None

        self.active_bills: dict[bytes, EndorsedBillVault] = {}
        self.resolved_bills: dict[bytes, EndorsedBillVault] = {}
        self.group_exposures: list[int] = [0] * NUM_RISK_GROUPS
        self.issuer_exposures: dict[bytes, int] = {}
        self.rolling_outcomes: deque[ResolvedBillOutcome] = deque(maxlen=ROLLING_BREAKER_WINDOW)
        self.admitted_origin_utxos: set[bytes] = set()
        self.admitted_invoice_keys: set[bytes] = set()
        self._house_payout_liability_by_bill: dict[bytes, dict[bytes, int]] = {}
        self.assert_solvency()

    @property
    def capital_b(self) -> int:
        """Available house capital B = Q + E (excluding crystallized payouts D and recoveries)."""
        return self.free_reserve + self.committed_caps

    @property
    def physical_house_collateral(self) -> int:
        """Total physical house-originated collateral across reserve, vaults, and pending payouts: Q + E + D."""
        return self.free_reserve + self.committed_caps + self.pending_payouts

    def assert_solvency(self) -> None:
        with self._lock:
            live_caps = sum(b.cap for b in self.active_bills.values())
            if live_caps != self.committed_caps:
                raise AcceptanceHouseError("committed_caps mismatch with live vaults")
            if self.free_reserve < 0 or self.committed_caps < 0 or self.pending_payouts < 0:
                raise AcceptanceHouseError("negative balance-sheet component")
            # Verify group_exposures exactly matches sum of active bills per group bit
            recomputed = [0] * NUM_RISK_GROUPS
            for bill in self.active_bills.values():
                for g in range(NUM_RISK_GROUPS):
                    if bill.group_mask & (1 << g):
                        recomputed[g] += bill.cap
            if recomputed != self.group_exposures:
                raise AcceptanceHouseError("group_exposures conservation mismatch")

    def has_overdue_active_bill(self, current_height: int) -> bool:
        _check_ah_u64(current_height, allow_zero=True, name="current_height")
        with self._lock:
            return any(current_height >= b.maturity_height for b in self.active_bills.values())

    def admit_bill(
        self,
        *,
        bill_id: bytes,
        vault_id: bytes,
        asset_id: bytes,
        face: int,
        cap: int,
        issuer: bytes,
        initial_payee: bytes,
        origin_utxo_id: bytes,
        invoice_key: bytes,
        group_mask: int,
        current_height: int,
        maturity_height: int,
        quote_expiry_height: int,
        delivery_policy_passed: bool = True,
    ) -> EndorsedBillVault:
        """Enforce full V09 §6.5 admission predicate and atomically lock 100% of `cap` from `free_reserve`."""
        _check_ah_bytes32(bill_id, "bill_id")
        _check_ah_bytes32(vault_id, "vault_id")
        _check_ah_bytes32(asset_id, "asset_id")
        _check_ah_bytes32(origin_utxo_id, "origin_utxo_id")
        _check_ah_bytes32(invoice_key, "invoice_key")
        if not isinstance(issuer, (bytes, bytearray)) or not isinstance(initial_payee, (bytes, bytearray)):
            raise AcceptanceHouseError("issuer and initial_payee must be bytes")
        if not issuer or not initial_payee:
            raise AcceptanceHouseError("issuer and initial_payee must be non-empty")
        _check_ah_u64(face, allow_zero=False, name="face")
        _check_ah_u64(cap, allow_zero=False, name="cap")
        _check_ah_u64(current_height, allow_zero=True, name="current_height")
        _check_ah_u64(maturity_height, allow_zero=False, name="maturity_height")
        _check_ah_u64(quote_expiry_height, allow_zero=True, name="quote_expiry_height")
        if not isinstance(delivery_policy_passed, bool):
            raise AcceptanceHouseError("delivery_policy_passed must be a boolean")
        if isinstance(group_mask, bool) or not isinstance(group_mask, int) or not (0 <= group_mask < (1 << NUM_RISK_GROUPS)):
            raise AcceptanceHouseError("group_mask must be 16-bit integer")

        bill_id_b = bytes(bill_id)
        vault_id_b = bytes(vault_id)
        asset_id_b = bytes(asset_id)
        issuer_b = bytes(issuer)
        payee_b = bytes(initial_payee)
        origin_b = bytes(origin_utxo_id)
        inv_b = bytes(invoice_key)

        with self._lock:
            pol = self.policy
            if self.status != CircuitStatus.OPEN:
                raise AcceptanceHouseError(f"circuit status {self.status.value} blocks new issuance")
            if asset_id_b != self.asset_id:
                raise AcceptanceHouseError("asset_id mismatch with circuit asset")
            if self.capital_b < pol.capital_floor:
                self.status = CircuitStatus.RESTRICTED
                raise AcceptanceHouseError("capital below operating floor B_0")
            if self.has_overdue_active_bill(current_height):
                raise AcceptanceHouseError("unresolved overdue active bill blocks new issuance")
            if len(self.active_bills) >= pol.max_active_bills:
                raise AcceptanceHouseError(f"active bill slots full ({pol.max_active_bills})")
            if not delivery_policy_passed:
                raise AcceptanceHouseError("delivery_policy_passed is False")
            if current_height > quote_expiry_height:
                raise AcceptanceHouseError("endorsement quote expired")
            term_blocks = maturity_height - current_height
            if not (pol.min_maturity_blocks <= term_blocks <= pol.max_maturity_blocks):
                raise AcceptanceHouseError(
                    f"maturity term {term_blocks} outside [{pol.min_maturity_blocks}, {pol.max_maturity_blocks}]"
                )
            if bill_id_b in self.active_bills or bill_id_b in self.resolved_bills:
                raise AcceptanceHouseError("duplicate bill_id")
            if origin_b in self.admitted_origin_utxos:
                raise AcceptanceHouseError("duplicate commercial-origin UTXO rejected")
            if inv_b in self.admitted_invoice_keys:
                raise AcceptanceHouseError("duplicate invoice_key rejected")
            if cap > face:
                raise AcceptanceHouseError("cap cannot exceed face")
            if cap > pol.individual_limit:
                raise AcceptanceHouseError(f"cap {cap} exceeds individual_limit {pol.individual_limit}")
            if self.committed_caps + cap > pol.aggregate_limit:
                raise AcceptanceHouseError("aggregate live cap limit exceeded")
            if self.free_reserve - cap < pol.idle_floor:
                raise AcceptanceHouseError("free_reserve would breach minimum idle_floor")
            cur_issuer_exp = self.issuer_exposures.get(issuer_b, 0)
            if cur_issuer_exp + cap > pol.issuer_limit:
                raise AcceptanceHouseError("maximum issuer exposure exceeded")
            for g in range(NUM_RISK_GROUPS):
                if group_mask & (1 << g):
                    if self.group_exposures[g] + cap > pol.group_limits[g]:
                        raise AcceptanceHouseError(
                            f"correlated group {g} limit exceeded: {self.group_exposures[g] + cap} > {pol.group_limits[g]}"
                        )

            vault = EndorsedBillVault(
                bill_id=bill_id_b,
                asset_id=asset_id_b,
                face=face,
                cap=cap,
                issue_height=current_height,
                maturity_height=maturity_height,
                issuer=issuer_b,
                initial_payee=payee_b,
                circuit_id=self.circuit_id,
                vault_id=vault_id_b,
                origin_utxo_id=origin_b,
                invoice_key=inv_b,
                group_mask=group_mask,
                max_lots=pol.max_lots_per_bill,
            )

            # Atomic state transition: Q' = Q - C_i, E' = E + C_i
            self.free_reserve -= cap
            self.committed_caps += cap
            self.active_bills[bill_id_b] = vault
            self.issuer_exposures[issuer_b] = cur_issuer_exp + cap
            for g in range(NUM_RISK_GROUPS):
                if group_mask & (1 << g):
                    self.group_exposures[g] += cap
            self.admitted_origin_utxos.add(origin_b)
            self.admitted_invoice_keys.add(inv_b)
            self.assert_solvency()
            return vault

    def resolve_bill(self, bill_id: bytes, *, current_height: int) -> MaturityResolution:
        """Permissionless maturity resolution updating circuit balance sheet & 32-bill breakers.

        Executable in EVERY circuit status (OPEN, RESTRICTED, HALTED, RUNOFF).
        """
        _check_ah_bytes32(bill_id, "bill_id")
        _check_ah_u64(current_height, allow_zero=True, name="current_height")
        bill_id_b = bytes(bill_id)
        with self._lock:
            vault = self.active_bills.get(bill_id_b)
            if vault is None:
                raise AcceptanceHouseError("bill_id is not an active bill in this circuit")

            res = vault.resolve_at_maturity(current_height=current_height)
            c_i = vault.cap
            k_i = res.house_called_k

            # Remove from active slot and release group/issuer exposures
            del self.active_bills[bill_id_b]
            self.resolved_bills[bill_id_b] = vault
            self.issuer_exposures[vault.issuer] -= c_i
            if self.issuer_exposures[vault.issuer] == 0:
                del self.issuer_exposures[vault.issuer]
            for g in range(NUM_RISK_GROUPS):
                if vault.group_mask & (1 << g):
                    self.group_exposures[g] -= c_i

            # Balance-sheet identity (v09 §6.2):
            # E' = E - C_i, Q' = Q + C_i - K_i, D' = D + K_i, B' = B - K_i
            self.committed_caps -= c_i
            self.free_reserve += c_i - k_i
            self.pending_payouts += k_i
            self.cumulative_calls += k_i

            self._house_payout_liability_by_bill[bill_id_b] = {
                owner: bs.house_pay
                for owner, bs in res.bearer_settlements.items()
                if bs.house_pay > 0
            }

            # Append outcome to 32-bill rolling breaker window and evaluate breakers
            self.rolling_outcomes.append(
                ResolvedBillOutcome(
                    bill_id=bill_id_b,
                    face=vault.face,
                    cap=c_i,
                    issuer_paid=res.issuer_deposited,
                    house_called=k_i,
                )
            )
            self._evaluate_circuit_breakers(last_call_k=k_i, current_height=current_height)
            self.assert_solvency()
            return res

    def withdraw_from_bill(self, bill_id: bytes, bearer: bytes) -> int:
        """Withdraw bearer payout from resolved vault, decreasing `pending_payouts` by house share."""
        _check_ah_bytes32(bill_id, "bill_id")
        if not isinstance(bearer, (bytes, bytearray)):
            raise AcceptanceHouseError("bearer must be bytes")
        bill_id_b = bytes(bill_id)
        bearer_b = bytes(bearer)
        with self._lock:
            vault = self.resolved_bills.get(bill_id_b)
            if vault is None:
                raise AcceptanceHouseError("bill_id is not a resolved bill in this circuit")
            total_paid = vault.withdraw_bearer_payout(bearer_b)
            house_share = self._house_payout_liability_by_bill.get(bill_id_b, {}).pop(bearer_b, 0)
            self.pending_payouts -= house_share
            self.assert_solvency()
            return total_paid

    def _evaluate_circuit_breakers(self, *, last_call_k: int, current_height: int) -> None:
        """Exact integer cross-multiplied 32-bill circuit breakers (v09 §7.1; equality triggers!)."""
        if self.status in (CircuitStatus.HALTED, CircuitStatus.RUNOFF, CircuitStatus.RETIRED):
            return

        b0 = self.policy.capital_floor
        n = len(self.rolling_outcomes)
        rolling_calls = sum(o.house_called for o in self.rolling_outcomes)
        rolling_caps = sum(o.cap for o in self.rolling_outcomes)
        claim_count = sum(1 for o in self.rolling_outcomes if o.house_called > 0)
        issuer_default_count = sum(1 for o in self.rolling_outcomes if o.issuer_paid < o.face)

        halt_trigger: str | None = None
        if last_call_k * 100 >= 2 * b0:
            halt_trigger = "SINGLE_CALL_GE_2PCT_B0"
        elif rolling_calls * 100 >= 3 * b0:
            halt_trigger = "ROLLING_CALLS_GE_3PCT_B0"
        elif n >= 8:
            if rolling_caps > 0 and rolling_calls * 100 >= 2 * rolling_caps:
                halt_trigger = "AMOUNT_CLAIM_RATE_GE_2PCT"
            elif claim_count * 8 >= n:
                halt_trigger = "CLAIM_FREQUENCY_GE_12_5PCT"
            elif issuer_default_count * 4 >= n:
                halt_trigger = "ISSUER_DEFAULT_FREQUENCY_GE_25PCT"

        if halt_trigger is not None:
            self.status = CircuitStatus.HALTED
            self.halt_reason = halt_trigger
            self.halt_height = current_height
            return

        if self.capital_b < b0:
            self.status = CircuitStatus.RESTRICTED

    def record_late_recovery(self, amount: int) -> None:
        """Record late issuer recovery strictly in separate recovery ledger (0% underwriting credit)."""
        _check_ah_u64(amount, allow_zero=False, name="amount")
        with self._lock:
            self.cumulative_recoveries += amount

    def top_up_capital(self, amount: int) -> int:
        """Inject external reserve capital into `free_reserve` (never revives a risk-HALTED circuit)."""
        _check_ah_u64(amount, allow_zero=False, name="amount")
        with self._lock:
            if self.status == CircuitStatus.RETIRED:
                raise AcceptanceHouseError("cannot top up RETIRED circuit")
            _check_ah_u64(self.free_reserve + amount, allow_zero=False, name="free_reserve_after_top_up")
            self.free_reserve += amount
            self.assert_solvency()
            return self.capital_b

    def reopen_restricted(self, *, current_height: int) -> None:
        """Reopen RESTRICTED circuit once capital >= floor and no overdue bills. HALTED can NEVER reopen!"""
        _check_ah_u64(current_height, allow_zero=True, name="current_height")
        with self._lock:
            if self.status == CircuitStatus.HALTED:
                raise AcceptanceHouseError("risk-triggered HALTED circuit permanently enters runoff and cannot reopen")
            if self.status != CircuitStatus.RESTRICTED:
                raise AcceptanceHouseError(f"cannot reopen circuit from status {self.status.value}")
            if self.capital_b < self.policy.capital_floor:
                raise AcceptanceHouseError("capital still below operating floor")
            if self.has_overdue_active_bill(current_height):
                raise AcceptanceHouseError("cannot reopen while overdue active bill exists")
            self.status = CircuitStatus.OPEN

    def enter_runoff(self) -> None:
        """Transition HALTED -> RUNOFF."""
        with self._lock:
            if self.status != CircuitStatus.HALTED:
                raise AcceptanceHouseError("only HALTED circuit enters RUNOFF")
            self.status = CircuitStatus.RUNOFF

    def retire(self) -> int:
        """Transition RUNOFF -> RETIRED once all active bills are resolved and pending payouts are 0."""
        with self._lock:
            if self.status != CircuitStatus.RUNOFF:
                raise AcceptanceHouseError("circuit must be in RUNOFF before RETIRED")
            if self.active_bills:
                raise AcceptanceHouseError("cannot retire circuit while active liabilities exist")
            if self.pending_payouts != 0:
                raise AcceptanceHouseError("cannot retire circuit while beneficiary payouts remain unwithdrawn")
            returned = self.free_reserve
            self.free_reserve = 0
            self.status = CircuitStatus.RETIRED
            self.assert_solvency()
            return returned


# ---------------------------------------------------------------------------
# Specialist Endorsement Premium Quoter (50-200 bps band) & Multi-House Competition
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PremiumQuoteComputation:
    """Exact rational/integer premium quote breakdown (v09 §10.1)."""

    accepted: bool
    raw_q_bps: int
    quoted_spread_bps: int | None
    premium_atoms: int | None
    decline_reason: str | None


def quote_endorsement_premium(
    *,
    cap: int,
    call_prob_bps: int,
    cond_severity_bps: int,
    annual_capital_cost_bps: int,
    term_days: int,
    verification_expense: int,
    margin_bps: int,
    concentration_surcharge_bps: int = 0,
    min_band_bps: int = MIN_QUOTE_BAND_BPS,
    max_band_bps: int = MAX_QUOTE_BAND_BPS,
) -> PremiumQuoteComputation:
    """Exact V09 §10.1 specialist endorsement premium model:

        q* = p*s + k*(d/365) + v/C + m + a
        q_bps = ceil(10000 * q*)
        premium = ceil(C * q_bps / 10000)

    If required pricing exceeds `max_band_bps` (200 bps), declines rather than suppressing risk.
    """
    _check_ah_u64(cap, allow_zero=False, name="cap")
    _check_ah_u64(verification_expense, allow_zero=True, name="verification_expense")
    if isinstance(term_days, bool) or not isinstance(term_days, int) or term_days <= 0:
        raise AcceptanceHouseError("term_days must be a positive integer")
    for name, bps in (
        ("call_prob_bps", call_prob_bps),
        ("cond_severity_bps", cond_severity_bps),
        ("annual_capital_cost_bps", annual_capital_cost_bps),
        ("margin_bps", margin_bps),
        ("concentration_surcharge_bps", concentration_surcharge_bps),
        ("min_band_bps", min_band_bps),
        ("max_band_bps", max_band_bps),
    ):
        if isinstance(bps, bool) or not isinstance(bps, int) or bps < 0 or bps > 10_000:
            raise AcceptanceHouseError(f"{name} must be integer in [0, 10000]")
    if min_band_bps > max_band_bps:
        raise AcceptanceHouseError("min_band_bps cannot exceed max_band_bps")

    q_star = (
        Fraction(call_prob_bps, 10_000) * Fraction(cond_severity_bps, 10_000)
        + Fraction(annual_capital_cost_bps, 10_000) * Fraction(term_days, 365)
        + Fraction(verification_expense, cap)
        + Fraction(margin_bps, 10_000)
        + Fraction(concentration_surcharge_bps, 10_000)
    )
    raw_q_bps = _ceil_fraction(q_star * 10_000)

    if raw_q_bps > max_band_bps:
        return PremiumQuoteComputation(
            accepted=False,
            raw_q_bps=raw_q_bps,
            quoted_spread_bps=None,
            premium_atoms=None,
            decline_reason=f"REQUIRED_SPREAD_{raw_q_bps}_EXCEEDS_{max_band_bps}_BPS_BAND",
        )

    quoted_bps = max(min_band_bps, raw_q_bps)
    premium = _ceil_div(cap * quoted_bps, 10_000)
    return PremiumQuoteComputation(
        accepted=True,
        raw_q_bps=raw_q_bps,
        quoted_spread_bps=quoted_bps,
        premium_atoms=premium,
        decline_reason=None,
    )


@dataclass(frozen=True)
class EndorsementQuote:
    """Signed competing Acceptance House endorsement quote (v09 §3.2 & §10.3)."""

    house_name: str
    house_pubkey: bytes
    bill_id: bytes
    circuit_id: bytes
    asset_id: bytes
    bill_face: int
    cap: int
    spread_bps: int
    premium_atoms: int
    quote_expiry_height: int
    house_signature: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.house_name, str) or not self.house_name:
            raise AcceptanceHouseError("house_name must be a non-empty string")
        validate_pubkey(self.house_pubkey)
        for name in ("bill_id", "circuit_id", "asset_id"):
            _check_ah_bytes32(getattr(self, name), name)
        _check_ah_u64(self.bill_face, allow_zero=False, name="bill_face")
        _check_ah_u64(self.cap, allow_zero=False, name="cap")
        if self.cap > self.bill_face:
            raise AcceptanceHouseError("cap cannot exceed bill_face")
        if (
            isinstance(self.spread_bps, bool)
            or not isinstance(self.spread_bps, int)
            or not (MIN_QUOTE_BAND_BPS <= self.spread_bps <= MAX_QUOTE_BAND_BPS)
        ):
            raise AcceptanceHouseError(
                f"spread_bps {self.spread_bps} outside reference band [{MIN_QUOTE_BAND_BPS}, {MAX_QUOTE_BAND_BPS}]"
            )
        _check_ah_u64(self.premium_atoms, allow_zero=False, name="premium_atoms")
        _check_ah_u64(self.quote_expiry_height, allow_zero=True, name="quote_expiry_height")
        expected_prem = _ceil_div(self.cap * self.spread_bps, 10_000)
        if self.premium_atoms != expected_prem:
            raise AcceptanceHouseError(
                f"premium_atoms {self.premium_atoms} != expected ceil(cap*spread/10000)={expected_prem}"
            )

    @property
    def unsecured_face(self) -> int:
        return self.bill_face - self.cap

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/v09/endorsement-quote/2",
            {
                0: self.house_name,
                1: self.house_pubkey,
                2: self.bill_id,
                3: self.circuit_id,
                4: self.asset_id,
                5: self.bill_face,
                6: self.cap,
                7: self.spread_bps,
                8: self.premium_atoms,
                9: self.quote_expiry_height,
            },
        )

    def verify_signature(self) -> bool:
        return schnorr_verify(self.house_signature, self.signing_digest(), self.house_pubkey)


@dataclass(frozen=True)
class SpecialistHouseProfile:
    """Illustrative V09 §10.2 specialist Acceptance House profile (Forge / Proof / Atlas)."""

    name: str
    specialization: str  # "GPU_COMPUTE" | "SOFTWARE_DELIVERY" | "DATA_PROCUREMENT"
    preferred_maturity_days: int
    max_coverage_bps: int
    preferred_spread_bps: int
    off_domain_coverage_bps: int
    off_domain_spread_bps: int

    def quote_bill(
        self,
        *,
        house_keypair: KeyPair,
        bill_id: bytes,
        circuit_id: bytes,
        asset_id: bytes,
        bill_face: int,
        delivery_domain: str,
        quote_expiry_height: int,
    ) -> EndorsementQuote:
        is_preferred = delivery_domain == self.specialization
        cov_bps = self.max_coverage_bps if is_preferred else self.off_domain_coverage_bps
        spread_bps = self.preferred_spread_bps if is_preferred else self.off_domain_spread_bps
        cap = (bill_face * cov_bps) // 10_000
        premium = _ceil_div(cap * spread_bps, 10_000)
        unsigned = EndorsementQuote(
            house_name=self.name,
            house_pubkey=house_keypair.pubkey,
            bill_id=bill_id,
            circuit_id=circuit_id,
            asset_id=asset_id,
            bill_face=bill_face,
            cap=cap,
            spread_bps=spread_bps,
            premium_atoms=premium,
            quote_expiry_height=quote_expiry_height,
        )
        return EndorsementQuote(
            house_name=unsigned.house_name,
            house_pubkey=unsigned.house_pubkey,
            bill_id=unsigned.bill_id,
            circuit_id=unsigned.circuit_id,
            asset_id=unsigned.asset_id,
            bill_face=unsigned.bill_face,
            cap=unsigned.cap,
            spread_bps=unsigned.spread_bps,
            premium_atoms=unsigned.premium_atoms,
            quote_expiry_height=unsigned.quote_expiry_height,
            house_signature=house_keypair.sign(unsigned.signing_digest()),
        )


FORGE_ACCEPTANCE = SpecialistHouseProfile(
    name="Forge Acceptance",
    specialization="GPU_COMPUTE",
    preferred_maturity_days=7,
    max_coverage_bps=10_000,
    preferred_spread_bps=65,
    off_domain_coverage_bps=8_000,
    off_domain_spread_bps=125,
)

PROOF_ACCEPTANCE = SpecialistHouseProfile(
    name="Proof Acceptance",
    specialization="SOFTWARE_DELIVERY",
    preferred_maturity_days=14,
    max_coverage_bps=10_000,
    preferred_spread_bps=95,
    off_domain_coverage_bps=8_000,
    off_domain_spread_bps=135,
)

ATLAS_ACCEPTANCE = SpecialistHouseProfile(
    name="Atlas Acceptance",
    specialization="DATA_PROCUREMENT",
    preferred_maturity_days=28,
    max_coverage_bps=8_000,
    preferred_spread_bps=155,
    off_domain_coverage_bps=7_500,
    off_domain_spread_bps=160,
)


def select_best_endorsement_quote(
    quotes: Sequence[EndorsementQuote],
    *,
    current_height: int,
) -> EndorsementQuote:
    """Select winning valid competing house quote (maximum coverage, then minimum premium & spread)."""
    _check_ah_u64(current_height, allow_zero=True, name="current_height")
    valid = [q for q in quotes if current_height <= q.quote_expiry_height and q.verify_signature()]
    if not valid:
        raise AcceptanceHouseError("no valid unexpired endorsement quotes available")
    valid.sort(key=lambda q: (q.unsecured_face, q.premium_atoms, q.spread_bps, q.house_pubkey))
    return valid[0]
