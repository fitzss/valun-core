"""Secondary Par-vs-Wildcat Note Market (`v08`) & Cross-Denomination Collateral Math (`v11`).

Zero floating-point arithmetic throughout (exact integers & `fractions.Fraction`).

Implements per Valun V08, V11 & ADR-001:
1. Exact integer `V08-RISK-1` / `V08-RISK-2` pricing formula (rounding discount UP):
   - Issuer historical on-time clearing rate `p` from completed epochs (counting ONLY on-time
     direct external issuer redemption; zero credit for circular netting, reserve seizure,
     guarantor rescue, self-settlement, or late payment), with strict cold-start & counterparty
     diversity caps (<5 epochs -> p=0; <3 independent external counterparties -> p=0;
     5..19 epochs -> <=8000 bps; denominator < 10x unsecured -> <=8000 bps).
   - `bid_bps = 10000 - ceil(10000 * unsecured * min(den, (due - paid) * (360 + blocks)) / (face * den))`
     where `den = 720 * due_history` (and `0` / NO_BID when `due_history == 0` and `unsecured > 0`).
   - Matches all 7 mandatory V08 vectors (F=100_000_000): 10000, 9950, 9900, 9200, 7800, 6700, 0.
2. Signed `NoteOffer` & `DiscountQuote` with UTXO-deduplicated best executable bid (`NO_MARKET`
   when empty — never implied par — and wash-trade exclusion).
3. Exact `V08-LIMIT-1` quartic mechanical contraction:
   `C_issuer = floor(C_base * (B_eff / 10000)^4)` with hard local gates (<8000 bps suspend
   unsecured, <7000 bps require 100% secured, unresolved default suspends) + working-capital
   financing tax `F_req = ceil(10000 * W / B)`.
4. `V11` Productivity Norm & `ERG`-backing-`USE` Cross-Denom Collateral Math:
   - Exact rational stress factor `k = (60/110) * (92/100) * (98/100) * (95/100) = 64239/137500`
     (`53.2807%` haircut, `CR_min = 137500/64239 ≈ 214.0444%`).
   - `Q_min = ceil(D / (P_eff * k))` in nanoERG, margin states (`>=1.10`, `1.05..1.10`,
     `1.00..1.05`, `<1.00`, unavailable), and permissionless 5-block declining-price Dutch
     auction `A_j = max(A_min, ceil(A_0 * (49/50)^j))`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from typing import Any, Sequence

from .cbor import check_atomic_u64, domain_hash_cbor
from .schnorr import schnorr_verify, validate_pubkey

NANOERG_PER_ERG = 1_000_000_000
MAX_V08_TENOR_BLOCKS = 5_040
EPOCH_LENGTH_BLOCKS = 720
MAX_HISTORY_EPOCHS = 100
V08_MIN_INDEPENDENT_COUNTERPARTIES = 3
V08_MIN_COUNTERPARTY_SHARE_DENOM = 20  # >= 5% of total punctual external volume (blocks 1-atom Sybil dust)

# Exact V11 §7.2 stress factor: k = (1 - 0.40)/(1 + 0.10) * (1 - 0.08) * (1 - 0.02) * (1 - 0.05)
V11_STRESS_K = Fraction(60, 110) * Fraction(92, 100) * Fraction(98, 100) * Fraction(95, 100)
# Exact reduced form: 64239 / 137500
assert V11_STRESS_K == Fraction(64_239, 137_500)
V11_HAIRCUT = Fraction(1, 1) - V11_STRESS_K  # 73261 / 137500 ≈ 53.28072727%
V11_CR_MIN = Fraction(1, 1) / V11_STRESS_K  # 137500 / 64239 ≈ 214.0444278%

DUTCH_AUCTION_STEP_BLOCKS = 5
DUTCH_AUCTION_MAX_STEPS = 240


class DiscountError(ValueError):
    """Raised when a V08 offer, quote, pricing input, or V11 collateral parameter is invalid."""


def _check_disc_bytes32(val: Any, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)) or len(val) != 32:
        raise DiscountError(f"{name} must be 32 bytes")
    return bytes(val)


def _check_disc_u64(val: Any, *, allow_zero: bool, name: str) -> int:
    try:
        return check_atomic_u64(val, allow_zero=allow_zero, name=name)
    except ValueError as exc:
        raise DiscountError(str(exc)) from exc


def _require_exact_fraction(val: Any, name: str) -> Fraction:
    if isinstance(val, Fraction):
        return val
    if not isinstance(val, bool) and isinstance(val, int):
        return Fraction(val, 1)
    raise DiscountError(f"{name} must be an exact Fraction (floats/booleans forbidden)")


def _ceil_div(num: int, den: int) -> int:
    if den <= 0:
        raise DiscountError("denominator must be strictly positive")
    if num < 0:
        raise DiscountError("numerator must be non-negative")
    return (num + den - 1) // den


def _ceil_fraction(val: Fraction) -> int:
    if val < 0:
        raise DiscountError("cannot ceil negative monetary fraction")
    return (val.numerator + val.denominator - 1) // val.denominator


def _floor_fraction(val: Fraction) -> int:
    if val < 0:
        raise DiscountError("cannot floor negative monetary fraction")
    return val.numerator // val.denominator


# ---------------------------------------------------------------------------
# V08-RISK-1 Exact Integer Pricing & Historical Clearing Rate (v08 §6)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ClearingObservation:
    """Single completed-epoch observation for an issuer and asset (v08 §6.2)."""

    issuer_pubkey: bytes
    asset_id: bytes
    epoch_height: int
    note_id: bytes
    face_value: int
    issuer_paid_amount: int
    netting_amount: int = 0  # Circular netting: contributes 0 to punctuality (V08-RISK-2)
    reserve_recovered_amount: int = 0  # Seizure: contributes 0 to punctuality
    guarantor_paid_amount: int = 0  # Guarantor rescue: contributes 0 to punctuality
    late_paid_amount: int = 0  # Late payment: contributes 0 to punctuality
    counterparty_pubkey: bytes | None = None  # External settling counterparty (33B compressed secp256k1)

    def __post_init__(self) -> None:
        validate_pubkey(self.issuer_pubkey)
        if self.counterparty_pubkey is not None:
            validate_pubkey(self.counterparty_pubkey)
        _check_disc_bytes32(self.asset_id, "asset_id")
        _check_disc_bytes32(self.note_id, "note_id")
        _check_disc_u64(self.epoch_height, allow_zero=True, name="epoch_height")
        _check_disc_u64(self.face_value, allow_zero=False, name="face_value")
        for field_name in (
            "issuer_paid_amount",
            "netting_amount",
            "reserve_recovered_amount",
            "guarantor_paid_amount",
            "late_paid_amount",
        ):
            _check_disc_u64(getattr(self, field_name), allow_zero=True, name=field_name)

    @property
    def on_time_punctual_amount(self) -> int:
        """ONLY on-time direct external issuer redemption counts (V08-RISK-2).

        Unattributed (`counterparty_pubkey=None`), circular netting (`netting_amount`),
        self-settlement, reserve seizure, guarantor rescue, and late payment all
        contribute strictly 0.
        """
        if self.counterparty_pubkey is None or self.counterparty_pubkey == self.issuer_pubkey:
            return 0
        return min(self.face_value, self.issuer_paid_amount)


@dataclass(frozen=True, slots=True)
class EffectiveClearingHistory:
    """Exact rational clearing punctuality after V08-RISK-2 cold-start, diversity, and denominator caps."""

    paid_history: int
    due_history: int
    raw_paid: int
    raw_due: int
    distinct_epochs: int
    cold_start_capped: bool
    denominator_capped: bool
    distinct_counterparties: int = 0
    counterparty_diversity_capped: bool = False

    @property
    def effective_rate_bps(self) -> int:
        if self.due_history == 0:
            return 0
        return (10_000 * self.paid_history) // self.due_history


def compute_effective_clearing_history(
    observations: Sequence[ClearingObservation],
    *,
    issuer_pubkey: bytes,
    asset_id: bytes,
    proposed_unsecured: int,
    min_independent_counterparties: int = V08_MIN_INDEPENDENT_COUNTERPARTIES,
) -> EffectiveClearingHistory:
    """Replay completed clearing epochs for (issuer, asset) applying V08-RISK-2 rules.

    - Uses at most the most recent 100 distinct completed epochs.
    - Counts ONLY on-time direct external issuer redemption (zero credit for circular netting,
      self-settlement, collateral seizure, guarantor rescue, or late settlement).
    - Cold-start & counterparty diversity caps:
      - `< 5` distinct epochs -> `p = 0` (`0/1`)
      - `< min_independent_counterparties` (default `3`) distinct non-issuer counterparties
        with `on_time_punctual_amount > 0` -> `p = 0` (`0/1`)
      - `5 <= n_epochs < 20` -> `p = min(p_raw, 8000 bps)`
      - `due_raw < 10 * proposed_unsecured` -> `p = min(p, 8000 bps)`
    """
    validate_pubkey(issuer_pubkey)
    if len(asset_id) != 32:
        raise DiscountError("asset_id must be 32 bytes")
    check_atomic_u64(proposed_unsecured, allow_zero=True, name="proposed_unsecured")
    if (
        isinstance(min_independent_counterparties, bool)
        or not isinstance(min_independent_counterparties, int)
        or min_independent_counterparties < V08_MIN_INDEPENDENT_COUNTERPARTIES
    ):
        raise DiscountError(
            f"min_independent_counterparties must be an integer >= {V08_MIN_INDEPENDENT_COUNTERPARTIES}"
        )

    matching = [
        obs
        for obs in observations
        if obs.issuer_pubkey == issuer_pubkey and obs.asset_id == asset_id
    ]
    distinct_epoch_heights = sorted({obs.epoch_height for obs in matching})
    if len(distinct_epoch_heights) > MAX_HISTORY_EPOCHS:
        kept_epochs = set(distinct_epoch_heights[-MAX_HISTORY_EPOCHS:])
        matching = [obs for obs in matching if obs.epoch_height in kept_epochs]
        distinct_epoch_heights = distinct_epoch_heights[-MAX_HISTORY_EPOCHS:]

    n_epochs = len(distinct_epoch_heights)
    raw_due = sum(obs.face_value for obs in matching)
    # Fail closed: unattributed (counterparty_pubkey=None) and self-settled observations
    # contribute 0 to both raw_paid and independent external counterparty counts, and each
    # counted counterparty must clear a meaningful cumulative punctual volume floor.
    counterparty_volume: dict[bytes, int] = {}
    for obs in matching:
        punctual = obs.on_time_punctual_amount
        if punctual > 0 and obs.counterparty_pubkey is not None and obs.counterparty_pubkey != issuer_pubkey:
            counterparty_volume[obs.counterparty_pubkey] = (
                counterparty_volume.get(obs.counterparty_pubkey, 0) + punctual
            )
    raw_paid = sum(counterparty_volume.values())
    share_denom = max(V08_MIN_COUNTERPARTY_SHARE_DENOM, min_independent_counterparties)
    min_cp_volume = max(
        1,
        _ceil_div(raw_paid, share_denom) if raw_paid > 0 else 1,
        proposed_unsecured // min_independent_counterparties,
    )
    external_counterparties = {
        cp for cp, vol in counterparty_volume.items() if vol >= min_cp_volume
    }
    n_counterparties = len(external_counterparties)
    diversity_cap = n_counterparties < min_independent_counterparties

    if raw_due == 0 or n_epochs < 5 or diversity_cap:
        return EffectiveClearingHistory(
            paid_history=0,
            due_history=1,
            raw_paid=raw_paid,
            raw_due=raw_due,
            distinct_epochs=n_epochs,
            cold_start_capped=True,
            denominator_capped=(raw_due < 10 * proposed_unsecured),
            distinct_counterparties=n_counterparties,
            counterparty_diversity_capped=diversity_cap,
        )

    cold_cap = n_epochs < 20
    den_cap = raw_due < 10 * proposed_unsecured
    paid_eff, due_eff = raw_paid, raw_due

    # Cap at 8000 bps (= 4/5) using exact integer cross-multiplication: paid/due > 4/5 <=> 5*paid > 4*due
    if (cold_cap or den_cap) and (5 * paid_eff > 4 * due_eff):
        paid_eff, due_eff = 4, 5

    return EffectiveClearingHistory(
        paid_history=paid_eff,
        due_history=due_eff,
        raw_paid=raw_paid,
        raw_due=raw_due,
        distinct_epochs=n_epochs,
        cold_start_capped=cold_cap,
        denominator_capped=den_cap,
        distinct_counterparties=n_counterparties,
        counterparty_diversity_capped=False,
    )


def v08_risk_1_bid_bps(
    face: int,
    reserve: int,
    funded_guarantees: int,
    paid_history: int,
    due_history: int,
    blocks: int,
) -> int:
    """Exact integer `V08-RISK-1` competitive bid in basis points (0..10000), rounding discount UP.

    Returns 0 (`NO_BID`) when `due_history == 0` and `unsecured > 0` (or when discount reaches 100%).
    """
    check_atomic_u64(face, allow_zero=False, name="face")
    check_atomic_u64(reserve, allow_zero=True, name="reserve")
    check_atomic_u64(funded_guarantees, allow_zero=True, name="funded_guarantees")
    if reserve > face:
        raise DiscountError("reserve cannot exceed face")
    if funded_guarantees > face - reserve:
        raise DiscountError("reserve + funded_guarantees cannot exceed face")
    if isinstance(blocks, bool) or not isinstance(blocks, int) or not (0 <= blocks <= MAX_V08_TENOR_BLOCKS):
        raise DiscountError(f"blocks must be integer in [0, {MAX_V08_TENOR_BLOCKS}]")
    if isinstance(due_history, bool) or not isinstance(due_history, int) or due_history < 0:
        raise DiscountError("due_history must be non-negative integer")
    if (
        isinstance(paid_history, bool)
        or not isinstance(paid_history, int)
        or not (0 <= paid_history <= due_history)
    ):
        raise DiscountError("paid_history must satisfy 0 <= paid_history <= due_history")

    unsecured = max(0, face - reserve - funded_guarantees)
    if unsecured == 0:
        return 10_000
    if due_history == 0:
        return 0

    den = 720 * due_history
    num = min(den, (due_history - paid_history) * (360 + blocks))
    loss_num = 10_000 * unsecured * num
    loss_den = face * den
    discount_bps = _ceil_div(loss_num, loss_den)
    return 10_000 - discount_bps


def v08_purchase_amount(face: int, bid_bps: int) -> int:
    """Exact V08 §3.4 consideration: P = floor(F * B / 10000)."""
    check_atomic_u64(face, allow_zero=False, name="face")
    if isinstance(bid_bps, bool) or not isinstance(bid_bps, int) or not (0 <= bid_bps <= 10_000):
        raise DiscountError("bid_bps must be integer in [0, 10000]")
    return (face * bid_bps) // 10_000


# ---------------------------------------------------------------------------
# Signed NoteOffer, DiscountQuote & UTXO-Deduplicated Market Observation
# ---------------------------------------------------------------------------


class QuoteKind(str, Enum):
    INDICATIVE = "INDICATIVE"
    FUNDED = "FUNDED"
    FIRM = "FIRM"
    SETTLED = "SETTLED"


@dataclass(frozen=True)
class NoteOffer:
    """Signed secondary-market NoteOffer (v08 §3.3)."""

    network_id: str
    nonce: bytes
    note_id: bytes
    note_terms_hash: bytes
    state_box_id: bytes
    assignment_seq: int
    owner_pubkey: bytes
    issuer_pubkey: bytes
    asset_id: bytes
    face_value: int
    maturity_height: int
    reserve_amount: int
    funded_guarantees: int
    ask_price_bps: int
    valid_from_height: int
    expires_height: int
    owner_signature: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.network_id, str) or not self.network_id:
            raise DiscountError("network_id must be non-empty")
        for field_name in ("nonce", "note_id", "note_terms_hash", "state_box_id", "asset_id"):
            _check_disc_bytes32(getattr(self, field_name), field_name)
        validate_pubkey(self.owner_pubkey)
        validate_pubkey(self.issuer_pubkey)
        _check_disc_u64(self.assignment_seq, allow_zero=True, name="assignment_seq")
        _check_disc_u64(self.face_value, allow_zero=False, name="face_value")
        _check_disc_u64(self.reserve_amount, allow_zero=True, name="reserve_amount")
        _check_disc_u64(self.funded_guarantees, allow_zero=True, name="funded_guarantees")
        if self.reserve_amount + self.funded_guarantees > self.face_value:
            raise DiscountError("reserve_amount + funded_guarantees exceeds face_value")
        if isinstance(self.ask_price_bps, bool) or not isinstance(self.ask_price_bps, int) or not (1 <= self.ask_price_bps <= 10_000):
            raise DiscountError("ask_price_bps must be integer in [1, 10000]")
        _check_disc_u64(self.valid_from_height, allow_zero=True, name="valid_from_height")
        _check_disc_u64(self.expires_height, allow_zero=True, name="expires_height")
        _check_disc_u64(self.maturity_height, allow_zero=True, name="maturity_height")
        if not (0 <= self.valid_from_height <= self.expires_height < self.maturity_height):
            raise DiscountError("must satisfy 0 <= valid_from_height <= expires_height < maturity_height")

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/v08/note-offer/1",
            {
                0: 8,
                1: self.network_id,
                2: self.nonce,
                3: self.note_id,
                4: self.note_terms_hash,
                5: self.state_box_id,
                6: self.assignment_seq,
                7: self.owner_pubkey,
                8: self.issuer_pubkey,
                9: self.asset_id,
                10: self.face_value,
                11: self.maturity_height,
                12: self.reserve_amount,
                13: self.funded_guarantees,
                14: self.ask_price_bps,
                15: self.valid_from_height,
                16: self.expires_height,
            },
        )

    def offer_id(self) -> bytes:
        return self.signing_digest()

    def verify_signature(self) -> bool:
        return schnorr_verify(self.owner_signature, self.signing_digest(), self.owner_pubkey)


@dataclass(frozen=True)
class DiscountQuote:
    """Signed secondary-market DiscountQuote committing exact consideration & funding boxes (v08 §3.4)."""

    network_id: str
    nonce: bytes
    offer_id: bytes
    note_id: bytes
    state_box_id: bytes
    bidder_pubkey: bytes
    asset_id: bytes
    face_value: int
    bid_price_bps: int
    purchase_amount: int
    snapshot_height: int
    funding_box_ids: tuple[bytes, ...]
    quote_kind: QuoteKind
    expires_height: int
    bidder_signature: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.network_id, str) or not self.network_id:
            raise DiscountError("network_id must be non-empty")
        for field_name in ("nonce", "offer_id", "note_id", "state_box_id", "asset_id"):
            _check_disc_bytes32(getattr(self, field_name), field_name)
        validate_pubkey(self.bidder_pubkey)
        _check_disc_u64(self.face_value, allow_zero=False, name="face_value")
        if isinstance(self.bid_price_bps, bool) or not isinstance(self.bid_price_bps, int) or not (1 <= self.bid_price_bps <= 10_000):
            raise DiscountError("bid_price_bps must be integer in [1, 10000]")
        _check_disc_u64(self.purchase_amount, allow_zero=False, name="purchase_amount")
        expected_p = v08_purchase_amount(self.face_value, self.bid_price_bps)
        if expected_p <= 0 or self.purchase_amount != expected_p:
            raise DiscountError(
                f"inconsistent purchase_amount {self.purchase_amount}, expected {expected_p} (>0)"
            )
        _check_disc_u64(self.snapshot_height, allow_zero=True, name="snapshot_height")
        _check_disc_u64(self.expires_height, allow_zero=True, name="expires_height")
        if self.expires_height < self.snapshot_height:
            raise DiscountError("invalid snapshot_height / expires_height")
        if not isinstance(self.quote_kind, QuoteKind):
            raise DiscountError("quote_kind must be a QuoteKind")
        for bid in self.funding_box_ids:
            _check_disc_bytes32(bid, "funding_box_id")
        if len(set(self.funding_box_ids)) != len(self.funding_box_ids):
            raise DiscountError("duplicate funding_box_id inside single DiscountQuote")
        if self.quote_kind in (QuoteKind.FUNDED, QuoteKind.FIRM) and not self.funding_box_ids:
            raise DiscountError(f"{self.quote_kind.value} quote requires >= 1 funding_box_id")

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/v08/discount-quote/1",
            {
                0: 8,
                1: self.network_id,
                2: self.nonce,
                3: self.offer_id,
                4: self.note_id,
                5: self.state_box_id,
                6: self.bidder_pubkey,
                7: self.asset_id,
                8: self.face_value,
                9: self.bid_price_bps,
                10: self.purchase_amount,
                11: self.snapshot_height,
                12: list(self.funding_box_ids),
                13: self.quote_kind.value,
                14: self.expires_height,
            },
        )

    def quote_id(self) -> bytes:
        return self.signing_digest()

    def verify_signature(self) -> bool:
        return schnorr_verify(self.bidder_signature, self.signing_digest(), self.bidder_pubkey)


@dataclass(frozen=True, slots=True)
class MarketObservation:
    """Observable secondary-market state for a note (NO_MARKET if empty; never implied par)."""

    status: str  # "ACTIVE_MARKET" | "NO_MARKET"
    best_bid_bps: int | None
    discount_bps: int | None
    best_quote_id: bytes | None
    executable_quote_count: int
    deduplicated_bid_depth_atoms: int
    phantom_duplicate_quotes: int
    rejected_quotes: int


def evaluate_note_market(
    offer: NoteOffer,
    quotes: Sequence[DiscountQuote],
    *,
    current_height: int,
    max_snapshot_lag: int = 2,
    spent_funding_boxes: set[bytes] | None = None,
) -> MarketObservation:
    """Compute UTXO-deduplicated best executable bid and depth for a NoteOffer (v08 §9.1).

    - Rejects unsigned/invalid offers or quotes, expired quotes, mismatched asset/note/box,
      stale snapshots, spent funding boxes, non-FIRM quotes, and wash-trades (bidder == owner or issuer).
    - Deduplicates shared `funding_box_ids` across competing bids so phantom liquidity sharing one
      funding UTXO is counted AT MOST ONCE.
    - Returns `status="NO_MARKET"` with `best_bid_bps=None` when no executable bid exists.
    """
    _check_disc_u64(current_height, allow_zero=True, name="current_height")
    _check_disc_u64(max_snapshot_lag, allow_zero=True, name="max_snapshot_lag")
    if not offer.verify_signature():
        raise DiscountError("NoteOffer lacks valid owner Schnorr signature")
    if current_height < offer.valid_from_height or current_height > offer.expires_height:
        raise DiscountError("NoteOffer is not active at current_height")
    if current_height >= offer.maturity_height:
        raise DiscountError("assignment impossible at or after maturity")

    spent = spent_funding_boxes or set()
    oid = offer.offer_id()
    executable: list[DiscountQuote] = []
    rejected = 0

    for q in quotes:
        if q.quote_kind != QuoteKind.FIRM:
            rejected += 1
            continue
        if (
            q.network_id != offer.network_id
            or q.offer_id != oid
            or q.note_id != offer.note_id
            or q.state_box_id != offer.state_box_id
            or q.asset_id != offer.asset_id
            or q.face_value != offer.face_value
        ):
            rejected += 1
            continue
        if current_height > q.expires_height or (current_height - q.snapshot_height) > max_snapshot_lag:
            rejected += 1
            continue
        if q.bidder_pubkey == offer.owner_pubkey or q.bidder_pubkey == offer.issuer_pubkey:
            # Wash-trade exclusion (v08 §10)
            rejected += 1
            continue
        if any(bid in spent for bid in q.funding_box_ids):
            rejected += 1
            continue
        if not q.verify_signature():
            rejected += 1
            continue
        executable.append(q)

    if not executable:
        return MarketObservation(
            status="NO_MARKET",
            best_bid_bps=None,
            discount_bps=None,
            best_quote_id=None,
            executable_quote_count=0,
            deduplicated_bid_depth_atoms=0,
            phantom_duplicate_quotes=0,
            rejected_quotes=rejected,
        )

    # Sort descending by bid_price_bps, tie-break deterministically by quote_id ascending
    executable.sort(key=lambda q: (-q.bid_price_bps, q.quote_id()))
    best = executable[0]

    # UTXO-deduplicated bid depth: a funding UTXO can back at most ONE independent quote in aggregate depth
    claimed_boxes: set[bytes] = set()
    dedup_depth = 0
    phantom_dups = 0
    for q in executable:
        if any(bid in claimed_boxes for bid in q.funding_box_ids):
            phantom_dups += 1
            continue
        claimed_boxes.update(q.funding_box_ids)
        dedup_depth += q.purchase_amount

    return MarketObservation(
        status="ACTIVE_MARKET",
        best_bid_bps=best.bid_price_bps,
        discount_bps=10_000 - best.bid_price_bps,
        best_quote_id=best.quote_id(),
        executable_quote_count=len(executable),
        deduplicated_bid_depth_atoms=dedup_depth,
        phantom_duplicate_quotes=phantom_dups,
        rejected_quotes=rejected,
    )


# ---------------------------------------------------------------------------
# V08-LIMIT-1 Quartic Credit Contraction & Working-Capital Financing Tax (§9.2-9.3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LimitContractionResult:
    """Result of `V08-LIMIT-1` mechanical quartic credit contraction and local safety gates."""

    b_effective: int
    quartic_ceiling: int  # Pure floor(C_base * (B_eff / 10000)^4)
    effective_unsecured_ceiling: int  # After hard gates (<8000 / <7000 / unresolved default)
    remaining_unsecured_capacity: int
    unsecured_suspended: bool
    require_full_security: bool


def v08_limit_1_contraction(
    c_base: int,
    b_local: int,
    b_observed: int | None = None,
    *,
    has_unresolved_default: bool = False,
    outstanding_unsecured: int = 0,
) -> LimitContractionResult:
    """Exact integer `V08-LIMIT-1` quartic mechanical contraction with hard local gates.

    - `B_eff = min(B_local, B_observed)` if `B_observed` is present, else `B_local`.
    - `quartic_ceiling = floor(C_base * (B_eff / 10000)^4)`.
    - Hard local gates (v08 §9.2):
      - `B_eff < 8000` -> suspend new unsecured purchases (`effective = 0`).
      - `B_eff < 7000` -> require 100% secured new exposure (`require_full_security = True`).
      - Any unresolved matured default -> suspend new unsecured purchases (`effective = 0`).
    """
    _check_disc_u64(c_base, allow_zero=True, name="c_base")
    _check_disc_u64(outstanding_unsecured, allow_zero=True, name="outstanding_unsecured")
    if not isinstance(has_unresolved_default, bool):
        raise DiscountError("has_unresolved_default must be a boolean")
    if isinstance(b_local, bool) or not isinstance(b_local, int) or not (0 <= b_local <= 10_000):
        raise DiscountError("b_local must be integer in [0, 10000]")
    if b_observed is not None and (
        isinstance(b_observed, bool) or not isinstance(b_observed, int) or not (0 <= b_observed <= 10_000)
    ):
        raise DiscountError("b_observed must be integer in [0, 10000]")

    b_eff = b_local if b_observed is None else min(b_local, b_observed)
    quartic = (c_base * (b_eff**4)) // (10_000**4)

    require_full = b_eff < 7_000
    suspended = has_unresolved_default or (b_eff < 8_000)
    effective = 0 if suspended else quartic
    remaining = max(0, effective - outstanding_unsecured)

    return LimitContractionResult(
        b_effective=b_eff,
        quartic_ceiling=quartic,
        effective_unsecured_ceiling=effective,
        remaining_unsecured_capacity=remaining,
        unsecured_suspended=suspended,
        require_full_security=require_full,
    )


def required_face_for_working_capital(working_capital_atoms: int, bid_bps: int) -> int:
    """Exact V08 §9.3 working-capital financing tax: F_req = ceil(10000 * W / B)."""
    check_atomic_u64(working_capital_atoms, allow_zero=True, name="working_capital_atoms")
    if isinstance(bid_bps, bool) or not isinstance(bid_bps, int) or not (1 <= bid_bps <= 10_000):
        raise DiscountError("bid_bps must be integer in [1, 10000]")
    return _ceil_div(10_000 * working_capital_atoms, bid_bps)


# ---------------------------------------------------------------------------
# V11 Productivity Norm & ERG-backing-USE Cross-Denomination Collateral Math
# ---------------------------------------------------------------------------


class MarginState(str, Enum):
    ELIGIBLE = "ELIGIBLE"  # M >= 1.10
    FREEZE_RELEASES = "FREEZE_RELEASES"  # 1.05 <= M < 1.10
    MARGIN_CALL = "MARGIN_CALL"  # 1.00 <= M < 1.05 (60-minute cure)
    LIQUIDATION_ELIGIBLE = "LIQUIDATION_ELIGIBLE"  # M < 1.00
    VALUATION_UNAVAILABLE = "VALUATION_UNAVAILABLE"  # Missing trustworthy price -> freeze


def v11_effective_use_per_erg(
    *,
    usd_per_erg_bid: Fraction | None,
    usd_per_use_ask: Fraction | None,
    direct_use_per_erg_bid: Fraction | None = None,
) -> Fraction | None:
    """Compute conservative executable P_eff = min(P_direct_bid, S_E_bid / S_U_ask) (v11 §7.1).

    Never substitutes S_U = 1 by convention; returns None if neither executable route is valid.
    """
    candidates: list[Fraction] = []
    if direct_use_per_erg_bid is not None:
        d_bid = _require_exact_fraction(direct_use_per_erg_bid, "direct_use_per_erg_bid")
        if d_bid <= 0:
            raise DiscountError("direct_use_per_erg_bid must be strictly positive")
        candidates.append(d_bid)
    if usd_per_erg_bid is not None and usd_per_use_ask is not None:
        e_bid = _require_exact_fraction(usd_per_erg_bid, "usd_per_erg_bid")
        u_ask = _require_exact_fraction(usd_per_use_ask, "usd_per_use_ask")
        if e_bid <= 0 or u_ask <= 0:
            raise DiscountError("USD/ERG bid and USD/USE ask must be strictly positive")
        candidates.append(e_bid / u_ask)
    elif usd_per_erg_bid is not None:
        e_bid = _require_exact_fraction(usd_per_erg_bid, "usd_per_erg_bid")
        if e_bid <= 0:
            raise DiscountError("USD/ERG bid must be strictly positive")
    elif usd_per_use_ask is not None:
        u_ask = _require_exact_fraction(usd_per_use_ask, "usd_per_use_ask")
        if u_ask <= 0:
            raise DiscountError("USD/USE ask must be strictly positive")
    if not candidates:
        return None
    return min(candidates)


def v11_min_erg_collateral_nanoerg(
    debt_use_atoms: int,
    p_eff_use_per_erg: Fraction,
    *,
    use_decimals: int = 6,
    target_coverage: Fraction = Fraction(1, 1),
    stress_k: Fraction = V11_STRESS_K,
) -> int:
    """Exact V11 §7.2-7.3 minimum ERG collateral in nanoERG: Q_min = ceil(target_coverage * D / (P_eff * k))."""
    _check_disc_u64(debt_use_atoms, allow_zero=True, name="debt_use_atoms")
    if isinstance(use_decimals, bool) or not isinstance(use_decimals, int) or use_decimals < 0 or use_decimals > 18:
        raise DiscountError("use_decimals must be integer in [0, 18]")
    p_eff = _require_exact_fraction(p_eff_use_per_erg, "p_eff_use_per_erg")
    t_cov = _require_exact_fraction(target_coverage, "target_coverage")
    s_k = _require_exact_fraction(stress_k, "stress_k")
    if p_eff <= 0 or s_k <= 0 or t_cov <= 0:
        raise DiscountError("p_eff_use_per_erg, stress_k, and target_coverage must be > 0")
    if debt_use_atoms == 0:
        return 0
    debt_use = Fraction(debt_use_atoms, 10**use_decimals)
    q_erg = (t_cov * debt_use) / (p_eff * s_k)
    return _ceil_fraction(q_erg * NANOERG_PER_ERG)


def v11_margin_state(coverage_ratio: Fraction | None) -> MarginState:
    """Classify V11 §7.4 margin state from exact stress coverage ratio M = Q * P_eff * k / D."""
    if coverage_ratio is None:
        return MarginState.VALUATION_UNAVAILABLE
    cov = _require_exact_fraction(coverage_ratio, "coverage_ratio")
    if cov < 0:
        raise DiscountError("coverage_ratio cannot be negative")
    if cov >= Fraction(11, 10):
        return MarginState.ELIGIBLE
    if cov >= Fraction(21, 20):
        return MarginState.FREEZE_RELEASES
    if cov >= Fraction(1, 1):
        return MarginState.MARGIN_CALL
    return MarginState.LIQUIDATION_ELIGIBLE


@dataclass(frozen=True)
class CollateralAssessment:
    """Exact rational & integer assessment of an ERG-backing-USE reserve box (v11 §7.3-7.4)."""

    debt_use_atoms: int
    posted_nanoerg: int
    p_eff_use_per_erg: Fraction | None
    stress_k: Fraction
    raw_value_use: Fraction | None
    stress_value_use: Fraction | None
    stress_deficiency_use: Fraction | None
    coverage_ratio: Fraction | None
    margin_state: MarginState
    q_min_nanoerg: int | None
    q_target_110_nanoerg: int | None
    topup_to_110_nanoerg: int | None


def evaluate_v11_collateral(
    *,
    debt_use_atoms: int,
    posted_nanoerg: int,
    p_eff_use_per_erg: Fraction | None,
    use_decimals: int = 6,
    stress_k: Fraction = V11_STRESS_K,
) -> CollateralAssessment:
    """Evaluate raw value, stress value, margin state, and 110% top-up requirement for ERG-backing-USE."""
    _check_disc_u64(debt_use_atoms, allow_zero=False, name="debt_use_atoms")
    _check_disc_u64(posted_nanoerg, allow_zero=True, name="posted_nanoerg")
    if isinstance(use_decimals, bool) or not isinstance(use_decimals, int) or not (0 <= use_decimals <= 18):
        raise DiscountError("use_decimals must be integer in [0, 18]")
    s_k = _require_exact_fraction(stress_k, "stress_k")
    if s_k <= 0:
        raise DiscountError("stress_k must be strictly positive")
    if p_eff_use_per_erg is None:
        return CollateralAssessment(
            debt_use_atoms=debt_use_atoms,
            posted_nanoerg=posted_nanoerg,
            p_eff_use_per_erg=None,
            stress_k=s_k,
            raw_value_use=None,
            stress_value_use=None,
            stress_deficiency_use=None,
            coverage_ratio=None,
            margin_state=MarginState.VALUATION_UNAVAILABLE,
            q_min_nanoerg=None,
            q_target_110_nanoerg=None,
            topup_to_110_nanoerg=None,
        )
    p_eff = _require_exact_fraction(p_eff_use_per_erg, "p_eff_use_per_erg")
    if p_eff <= 0:
        raise DiscountError("p_eff_use_per_erg must be strictly positive")

    debt_use = Fraction(debt_use_atoms, 10**use_decimals)
    q_erg = Fraction(posted_nanoerg, NANOERG_PER_ERG)
    raw_val = q_erg * p_eff
    stress_val = raw_val * s_k
    deficiency = max(Fraction(0, 1), debt_use - stress_val)
    cov = stress_val / debt_use
    state = v11_margin_state(cov)

    q_min = v11_min_erg_collateral_nanoerg(
        debt_use_atoms,
        p_eff,
        use_decimals=use_decimals,
        target_coverage=Fraction(1, 1),
        stress_k=s_k,
    )
    q_target_110 = v11_min_erg_collateral_nanoerg(
        debt_use_atoms,
        p_eff,
        use_decimals=use_decimals,
        target_coverage=Fraction(11, 10),
        stress_k=s_k,
    )
    topup = max(0, q_target_110 - posted_nanoerg)

    return CollateralAssessment(
        debt_use_atoms=debt_use_atoms,
        posted_nanoerg=posted_nanoerg,
        p_eff_use_per_erg=p_eff,
        stress_k=s_k,
        raw_value_use=raw_val,
        stress_value_use=stress_val,
        stress_deficiency_use=deficiency,
        coverage_ratio=cov,
        margin_state=state,
        q_min_nanoerg=q_min,
        q_target_110_nanoerg=q_target_110,
        topup_to_110_nanoerg=topup,
    )


def dutch_auction_step(
    blocks_elapsed: int,
    *,
    step_blocks: int = DUTCH_AUCTION_STEP_BLOCKS,
    max_steps: int = DUTCH_AUCTION_MAX_STEPS,
) -> int:
    """Compute auction step index j = min(max_steps, blocks_elapsed // step_blocks) (v11 §8)."""
    if (
        isinstance(blocks_elapsed, bool)
        or isinstance(step_blocks, bool)
        or isinstance(max_steps, bool)
        or not isinstance(blocks_elapsed, int)
        or not isinstance(step_blocks, int)
        or not isinstance(max_steps, int)
    ):
        raise DiscountError("Dutch auction step parameters must be integers")
    if blocks_elapsed < 0 or step_blocks <= 0 or max_steps < 0:
        raise DiscountError("invalid Dutch auction step parameters")
    return min(max_steps, blocks_elapsed // step_blocks)


def dutch_auction_starting_price(
    posted_nanoerg: int,
    p_auction_use_per_erg: Fraction,
    *,
    use_decimals: int = 6,
) -> int:
    """Exact V11 §8 starting ask price A_0 = ceil(1.05 * Q * P_auction) in USE atomic units."""
    _check_disc_u64(posted_nanoerg, allow_zero=False, name="posted_nanoerg")
    if isinstance(use_decimals, bool) or not isinstance(use_decimals, int) or not (0 <= use_decimals <= 18):
        raise DiscountError("use_decimals must be integer in [0, 18]")
    p_auc = _require_exact_fraction(p_auction_use_per_erg, "p_auction_use_per_erg")
    if p_auc <= 0:
        raise DiscountError("p_auction_use_per_erg must be strictly positive")
    q_erg = Fraction(posted_nanoerg, NANOERG_PER_ERG)
    a0_use = Fraction(105, 100) * q_erg * p_auc
    return _ceil_fraction(a0_use * (10**use_decimals))


def dutch_auction_price(a0_atoms: int, a_min_atoms: int, step_j: int) -> int:
    """Exact integer V11 §8 declining-price step: A_j = max(A_min, ceil(A_0 * (98/100)^j))."""
    _check_disc_u64(a0_atoms, allow_zero=False, name="a0_atoms")
    _check_disc_u64(a_min_atoms, allow_zero=True, name="a_min_atoms")
    if isinstance(step_j, bool) or not isinstance(step_j, int) or step_j < 0 or step_j > DUTCH_AUCTION_MAX_STEPS:
        raise DiscountError(f"step_j must be integer in [0, {DUTCH_AUCTION_MAX_STEPS}]")
    # (98/100)^j == (49/50)^j exact integer ceiling
    num = a0_atoms * (49**step_j)
    den = 50**step_j
    decayed = _ceil_div(num, den)
    return max(a_min_atoms, decayed)


def dutch_auction_settlement(clearing_price_atoms: int, debt_due_atoms: int) -> tuple[int, int, int]:
    """Allocate permissionless Dutch auction proceeds: (creditor_payout, debtor_surplus, residual_deficiency)."""
    _check_disc_u64(clearing_price_atoms, allow_zero=True, name="clearing_price_atoms")
    _check_disc_u64(debt_due_atoms, allow_zero=False, name="debt_due_atoms")
    creditor = min(clearing_price_atoms, debt_due_atoms)
    surplus = max(0, clearing_price_atoms - debt_due_atoms)
    deficiency = max(0, debt_due_atoms - clearing_price_atoms)
    assert creditor + surplus == clearing_price_atoms
    assert creditor + deficiency == debt_due_atoms
    return creditor, surplus, deficiency


def productivity_norm_real_output_rate(
    nominal_interest: Fraction,
    output_price_change: Fraction,
) -> Fraction:
    """Exact Selgin productivity-norm output-denominated real interest rate: (1 + i)/(1 + pi) - 1 (v11 §2.1)."""
    nom = _require_exact_fraction(nominal_interest, "nominal_interest")
    pi = _require_exact_fraction(output_price_change, "output_price_change")
    if pi <= Fraction(-1, 1):
        raise DiscountError("output_price_change must be > -1")
    return (Fraction(1, 1) + nom) / (Fraction(1, 1) + pi) - Fraction(1, 1)


def mu_forward_capacity_ceiling(n_verified_devices: int, duration_seconds: int) -> int:
    """Exact V11 §5.3 MU forward capacity solvency bound: floor(0.80 * N_b * delta_t)."""
    _check_disc_u64(n_verified_devices, allow_zero=True, name="n_verified_devices")
    _check_disc_u64(duration_seconds, allow_zero=True, name="duration_seconds")
    return (80 * n_verified_devices * duration_seconds) // 100
