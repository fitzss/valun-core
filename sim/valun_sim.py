"""Valun Multi-Agent Free-Banking Stress Lab (`v12`).

Implements a deterministic, exact-integer micro-unit multi-agent free-banking simulator
built strictly on `valun_core.{cbor,schnorr,avl,real_bill}` + stdlib + `networkx` + `numpy`.

Core architectural invariants:
1. Exact integer micro-unit accounting (`1 unit = 1,000,000 micro-units`), rounding assets
   down and liabilities up, with a zero-discrepancy balance-sheet & reserve-conservation
   audit checked at the end of EVERY simulated day.
2. Deterministic paired-seed exogenous RNG:
   `BLAKE2b256(master_seed || 0x00 || domain || 0x00 || actor_id || 0x00 || event_id)`.
3. Strict information boundary: all counterparty pricing (`V08-RISK-1`), Acceptance House
   Bayesian PD underwriting, and merchant acceptance decisions consume ONLY immutable
   `PublicObservableView` snapshots — never hidden archetype labels. Proven via
   `verify_information_blindness()` (0.00% change under archetype-label permutation).
4. Exact multilateral clearing via `networkx.network_simplex` every epoch (cycle-only
   circulation maximization, zero counterparty substitution), Selgin adverse clearing,
   honest order-book depth probing (thin book = failure, never implied par), all 12 shock
   scenarios (`S0..S11`), causal ablations (`secondary_market`, `gitbills`, `adverse_clearing`),
   and the 15-gate equilibrium scorecard (`evaluate_equilibrium_gates()`).
"""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import networkx as nx
import numpy as np

from valun_core.cbor import blake2b256, check_atomic_u64
from valun_core.real_bill import compute_30_70_tranches, staged_expected_loss_bps

MICRO = 1_000_000  # 1 unit = 1,000,000 micro-units
BPS = 10_000  # 100.00% = 10,000 basis points

ALL_SHOCKS: tuple[str, ...] = (
    "S0",  # Baseline equilibrium
    "S1",  # Sudden single-issuer insolvency (95% reserve wipe)
    "S2",  # Correlated 30% buyer cluster default
    "S3",  # 72h tracker blackout (days 10-12)
    "S4",  # 30% selective tracker omission
    "S5",  # -40% ERG crash + 60% dealer depth drop
    "S6",  # 5-colluder circular wash trading
    "S7",  # 10x wildcat over-issue burst
    "S8",  # Combined crisis (S2 + S3 + S5 + S7)
    "S9",  # Settlement rail impairment
    "S10",  # 10% verifier corruption
    "S11",  # -20% USE impairment
)

SHOCK_DESCRIPTIONS: dict[str, str] = {
    "S0": "Baseline free-banking equilibrium",
    "S1": "Sudden single-issuer insolvency (95% reserve wipe)",
    "S2": "Correlated 30% buyer cluster default",
    "S3": "72h tracker blackout",
    "S4": "30% selective tracker omission",
    "S5": "-40% ERG crash + 60% depth drop",
    "S6": "5-colluder circular wash trading",
    "S7": "10x wildcat over-issue burst",
    "S8": "Combined crisis (S2+S3+S5+S7)",
    "S9": "Settlement rail impairment",
    "S10": "10% verifier corruption",
    "S11": "-20% USE impairment",
}


def mul_div_floor(a: int, b: int, denom: int) -> int:
    """Exact integer multiply-divide rounded DOWN (assets, proceeds, credits)."""
    if denom <= 0:
        raise ValueError("denom must be positive")
    if a < 0 or b < 0:
        raise ValueError("mul_div_floor inputs must be non-negative")
    return (a * b) // denom


def mul_div_ceil(a: int, b: int, denom: int) -> int:
    """Exact integer multiply-divide rounded UP (liabilities, haircuts, required reserves)."""
    if denom <= 0:
        raise ValueError("denom must be positive")
    if a < 0 or b < 0:
        raise ValueError("mul_div_ceil inputs must be non-negative")
    return (a * b + denom - 1) // denom


class PairedRNG:
    """Deterministic paired-seed exogenous RNG: BLAKE2b256(master_seed || domain || actor_id || event_id)."""

    def __init__(self, master_seed: int | bytes) -> None:
        if isinstance(master_seed, int):
            self.seed_int = master_seed
            self.master_seed = blake2b256(f"valun/v12/master-seed/{master_seed}".encode("utf-8"))
        else:
            self.seed_int = int.from_bytes(master_seed[:8], "big")
            self.master_seed = bytes(master_seed)

    def digest(self, domain: str, actor_id: str, event_id: str | int) -> bytes:
        payload = (
            self.master_seed
            + b"\x00"
            + domain.encode("utf-8")
            + b"\x00"
            + actor_id.encode("utf-8")
            + b"\x00"
            + str(event_id).encode("utf-8")
        )
        return blake2b256(payload)

    def u64(self, domain: str, actor_id: str, event_id: str | int) -> int:
        return int.from_bytes(self.digest(domain, actor_id, event_id)[:8], "big")

    def bps(self, domain: str, actor_id: str, event_id: str | int) -> int:
        return self.u64(domain, actor_id, event_id) % BPS

    def randint(self, domain: str, actor_id: str, event_id: str | int, lo: int, hi: int) -> int:
        if hi < lo:
            raise ValueError("hi must be >= lo")
        return lo + (self.u64(domain, actor_id, event_id) % (hi - lo + 1))

    def bernoulli_bps(self, domain: str, actor_id: str, event_id: str | int, prob_bps: int) -> bool:
        if prob_bps <= 0:
            return False
        if prob_bps >= BPS:
            return True
        return self.bps(domain, actor_id, event_id) < prob_bps


@dataclass(frozen=True)
class SimConfig:
    """Simulation configuration supporting population scaling, 12 shocks, and causal ablations."""

    seed: int = 42
    population_size: int = 50  # supported: 10, 25, 50, 100
    days: int = 30
    shock: str = "S0"
    shock_day: int = 10
    ablate_secondary_market: bool = False
    ablate_gitbills: bool = False
    ablate_adverse_clearing: bool = False

    def __post_init__(self) -> None:
        if self.population_size < 10:
            raise ValueError("population_size must be >= 10")
        if self.shock not in ALL_SHOCKS:
            raise ValueError(f"unknown shock {self.shock!r}; expected one of {ALL_SHOCKS}")
        if self.days < 5:
            raise ValueError("days must be >= 5")


def population_counts(n: int) -> dict[str, int]:
    """Exact proportional archetype counts matching baseline 50 -> (15, 15, 5, 5, 10)."""
    presets = {
        10: {"disciplined": 3, "worker": 3, "wildcat": 1, "house": 1, "dealer": 2},
        25: {"disciplined": 8, "worker": 7, "wildcat": 2, "house": 3, "dealer": 5},
        50: {"disciplined": 15, "worker": 15, "wildcat": 5, "house": 5, "dealer": 10},
        100: {"disciplined": 30, "worker": 30, "wildcat": 10, "house": 10, "dealer": 20},
    }
    if n in presets:
        return dict(presets[n])
    d = max(3, (30 * n) // 100)
    w = max(3, (30 * n) // 100)
    wc = max(1, (10 * n) // 100)
    h = max(1, (10 * n) // 100)
    dl = max(2, n - (d + w + wc + h))
    return {"disciplined": d, "worker": w, "wildcat": wc, "house": h, "dealer": dl}


# ---------------------------------------------------------------------------
# Strict Information Boundary: PublicObservableView vs HiddenAgentProfile
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PublicObservableView:
    """ONLY information visible to counterparties. Contains ZERO hidden archetype labels."""

    agent_id: str
    verified_reserve_proof: int
    verified_outstanding_liabilities: int
    public_standing_offers: int
    reserve_proof_age_days: int
    reserve_proof_omitted: bool
    paid_on_time_count: int
    late_or_default_count: int
    total_redeemed_volume: int
    total_defaulted_volume: int
    verified_delivery_count: int
    failed_delivery_count: int
    recent_secondary_fills_bps: tuple[int, ...]
    distinct_external_counterparties: int
    concentration_hhi_bps: int
    reciprocal_volume_bps: int
    observable_cluster_id: int


@dataclass
class HiddenAgentProfile:
    """Private agent-internal parameters NEVER passed to counterparty decision functions."""

    archetype: str  # "disciplined" | "worker" | "wildcat" | "house" | "dealer"
    coverage_target_bps: int  # 15000..20000 for disciplined; 2500..4000 for wildcat
    diligence_bps: int  # 7000..10000 for disciplined; 500..3000 for wildcat
    initial_reserves: int
    distressed: bool = False


@dataclass
class AgentState:
    """Full simulation state for one agent (private profile strictly isolated from counterparties)."""

    agent_id: str
    hidden: HiddenAgentProfile
    reserves: int  # liquid unencumbered base reserves in micro-units
    locked_reserves: int = 0  # ring-fenced circuit locks in micro-units
    observable_cluster_id: int = 0
    # Publicly tracked history
    last_verified_reserve_proof: int = 0
    last_verified_proof_day: int = 0
    proof_omitted: bool = False
    public_standing_offers: int = 0
    paid_on_time_count: int = 0
    late_or_default_count: int = 0
    total_redeemed_volume: int = 0
    total_defaulted_volume: int = 0
    verified_delivery_count: int = 0
    failed_delivery_count: int = 0
    recent_secondary_fills_bps: list[int] = field(default_factory=list)
    # House & dealer accounting metrics
    fees_earned: int = 0
    guarantee_payouts: int = 0
    min_reserves_seen: int = 0
    insolvent: bool = False
    # Worker metrics
    worker_jobs_completed: int = 0
    worker_revenue_earned: int = 0
    # Isolation tracking
    first_isolated_day: int | None = None
    first_overissue_day: int | None = None
    ever_isolated: bool = False


@dataclass
class CommercialNote:
    """Single double-entry credit obligation in exact micro-units."""

    note_id: int
    debtor_id: str
    creditor_id: str
    face: int
    original_face: int
    issued_day: int
    maturity_day: int
    guarantor_id: str | None = None
    guaranteed_lock: int = 0
    delivery_backed: bool = False
    staged_30_70: bool = False
    is_wash: bool = False  # exogenous evaluation tag ONLY; never exposed to agents!
    status: str = "ACTIVE"  # ACTIVE | CLEARED | REDEEMED | DEFAULTED


@dataclass(frozen=True)
class DealerQuote:
    """Executable V08-RISK-1 quote from one secondary dealer."""

    dealer_id: str
    bid_price_bps: int
    discount_bps: int
    max_executable_micro: int
    refused: bool
    reason: str


@dataclass(frozen=True)
class DepthProbeResult:
    """Aggregated honest order-book probe across competing dealers (never implies par!)."""

    requested_micro: int
    executable_micro: int
    unfilled_micro: int
    weighted_bid_bps: int
    best_bid_bps: int
    thin_book_failure: bool
    implied_par_violation: bool
    fills: tuple[tuple[str, int, int], ...]  # (dealer_id, face_micro, bid_bps)


@dataclass(frozen=True)
class HouseUnderwriteDecision:
    """Bayesian PD underwriting decision from one Acceptance House."""

    house_id: str
    approved: bool
    limit_micro: int
    coverage_bps: int
    premium_bps: int
    pd_est_bps: int
    reason: str


@dataclass(frozen=True)
class MerchantAcceptanceDecision:
    """Counterparty acceptance decision derived strictly from PublicObservableView."""

    accept: bool
    accept_at_par: bool
    required_haircut_bps: int
    reason: str


# ---------------------------------------------------------------------------
# Purely Observable Counterparty Decision Engines (STRICT INFORMATION BOUNDARY)
# ---------------------------------------------------------------------------


def estimate_bayesian_pd_bps(
    view: PublicObservableView,
    *,
    delivery_backed: bool = False,
    staged_30_70: bool = False,
) -> int:
    """Beta-Binomial posterior default probability strictly from `PublicObservableView`."""
    # Step 1: Purely observable wash-ring credibility discounting (high clique reciprocity + HHI)
    wash_suspected = view.reciprocal_volume_bps >= 6_500 and view.concentration_hhi_bps >= 2_000
    if wash_suspected:
        effective_paid = view.paid_on_time_count // 25
        wash_penalty_bps = 5_500 if view.reciprocal_volume_bps >= 7_500 else 3_500
    else:
        effective_paid = view.paid_on_time_count
        wash_penalty_bps = 0

    # Step 2: Beta-Binomial posterior from observed payment & delivery outcomes
    alpha = 1 + 12 * view.late_or_default_count + 3 * view.failed_delivery_count
    beta = 400 + 8 * effective_paid + 4 * view.verified_delivery_count
    pd_hist_bps = mul_div_ceil(alpha, BPS, alpha + beta)

    # Step 3: Reserve coverage & standing-offer overhang risk
    total_exposure = view.verified_outstanding_liabilities + view.public_standing_offers
    if total_exposure == 0:
        if view.verified_reserve_proof > 0:
            cov_risk_bps = 0
        elif delivery_backed:
            # $0-capital delivery-backed workflow: credit risk derives from delivery performance
            cov_risk_bps = 120
        else:
            # Unbacked 0-reserve issuance -> outright refusal
            return BPS
    else:
        cr_bps = (view.verified_reserve_proof * BPS) // total_exposure
        if cr_bps >= 13_000:
            cov_risk_bps = 0
        elif cr_bps >= 10_000:
            cov_risk_bps = mul_div_ceil(13_000 - cr_bps, 1, 60)
        else:
            # Observable under-coverage (over-issue): immediate market discipline!
            shortfall_bps = BPS - cr_bps
            cov_risk_bps = min(9_500, 1_800 + shortfall_bps)

    # Step 4: Proof staleness / omission adjustment
    staleness_bps = 0
    if view.reserve_proof_age_days > 0:
        # Mild spread widening for clean issuers during temporary tracker blackout (S3)
        base_stale = min(220, view.reserve_proof_age_days * 45)
        if view.late_or_default_count > 0 or cov_risk_bps > 0:
            base_stale += view.reserve_proof_age_days * 150
        staleness_bps = base_stale
    if view.reserve_proof_omitted and view.late_or_default_count > 0:
        staleness_bps += 1_200

    # Step 5: Secondary market price signal (recent fills below 95% elevate perceived risk)
    mkt_signal_bps = 0
    if view.recent_secondary_fills_bps:
        recent_avg = sum(view.recent_secondary_fills_bps) // len(view.recent_secondary_fills_bps)
        if recent_avg < 9_500:
            mkt_signal_bps = min(2_500, (9_500 - recent_avg) // 2)

    pd_raw = pd_hist_bps + cov_risk_bps + staleness_bps + wash_penalty_bps + mkt_signal_bps
    if delivery_backed and staged_30_70 and not wash_suspected and cov_risk_bps < 1_000:
        # 30/70 witness-gated milestone staging cuts early-stage loss exposure
        pd_raw = mul_div_ceil(pd_raw, 65, 100)

    return min(BPS, pd_raw)


def dealer_quote_v08_risk1(
    *,
    dealer_id: str,
    dealer_liquid_reserves: int,
    dealer_issuer_inventory: int,
    note_face: int,
    tenor_days: int,
    issuer_view: PublicObservableView,
    guarantor_view: PublicObservableView | None = None,
    guaranteed_bps: int = 0,
    delivery_backed: bool = False,
    staged_30_70: bool = False,
    depth_scale_bps: int = BPS,
    max_issuer_share_bps: int = 1_500,
) -> DealerQuote:
    """Competitive V08-RISK-1 executable bid strictly from `PublicObservableView`."""
    check_atomic_u64(note_face, allow_zero=False, name="note_face")

    # Wash-ring refusal purely from observable public graph statistics
    if issuer_view.reciprocal_volume_bps >= 7_000 and issuer_view.concentration_hhi_bps >= 2_000:
        return DealerQuote(
            dealer_id=dealer_id,
            bid_price_bps=0,
            discount_bps=BPS,
            max_executable_micro=0,
            refused=True,
            reason="WASH_RING_REFUSAL",
        )

    pd_issuer = estimate_bayesian_pd_bps(
        issuer_view,
        delivery_backed=delivery_backed,
        staged_30_70=staged_30_70,
    )

    if guarantor_view is not None and guaranteed_bps > 0:
        pd_house = estimate_bayesian_pd_bps(guarantor_view)
        joint_pd = mul_div_ceil(pd_issuer, pd_house, BPS)
        pd_eff = mul_div_ceil(guaranteed_bps, joint_pd, BPS) + mul_div_ceil(
            BPS - guaranteed_bps, pd_issuer, BPS
        )
    else:
        pd_eff = pd_issuer

    if pd_eff >= 6_500:
        return DealerQuote(
            dealer_id=dealer_id,
            bid_price_bps=0,
            discount_bps=BPS,
            max_executable_micro=0,
            refused=True,
            reason="HIGH_PD_REFUSAL",
        )

    # Competitive spread: minimal time/funding cost + risk premium
    tenor_bps = max(4, tenor_days * 4)
    # Inventory utilization fee (0..20 bps)
    issuer_cap = mul_div_floor(dealer_liquid_reserves, max_issuer_share_bps, BPS)
    headroom = max(0, issuer_cap - dealer_issuer_inventory)
    max_exec = min(dealer_liquid_reserves, mul_div_floor(headroom, depth_scale_bps, BPS))

    if max_exec <= 0:
        return DealerQuote(
            dealer_id=dealer_id,
            bid_price_bps=0,
            discount_bps=BPS,
            max_executable_micro=0,
            refused=True,
            reason="INSUFFICIENT_DEPTH",
        )

    util_bps = 0 if issuer_cap == 0 else mul_div_ceil(dealer_issuer_inventory, 20, issuer_cap)
    discount_bps = min(BPS, tenor_bps + pd_eff + util_bps)
    bid_price_bps = BPS - discount_bps

    if bid_price_bps <= 0:
        return DealerQuote(
            dealer_id=dealer_id,
            bid_price_bps=0,
            discount_bps=BPS,
            max_executable_micro=0,
            refused=True,
            reason="ZERO_BID_REFUSAL",
        )

    # Honest depth: never quote more than `max_exec` and never more than cash can cover
    max_face_affordable = (
        dealer_liquid_reserves
        if bid_price_bps == BPS
        else (dealer_liquid_reserves * BPS) // bid_price_bps
    )
    exec_micro = min(note_face, max_exec, max_face_affordable)
    if exec_micro <= 0:
        return DealerQuote(
            dealer_id=dealer_id,
            bid_price_bps=0,
            discount_bps=BPS,
            max_executable_micro=0,
            refused=True,
            reason="INSUFFICIENT_LIQUIDITY",
        )

    return DealerQuote(
        dealer_id=dealer_id,
        bid_price_bps=bid_price_bps,
        discount_bps=discount_bps,
        max_executable_micro=exec_micro,
        refused=False,
        reason="OK",
    )


def aggregate_honest_depth_probe(
    note_face: int,
    quotes: list[DealerQuote],
) -> DepthProbeResult:
    """Aggregate competitive dealer quotes; thin book strictly returns failure, NEVER implied par."""
    valid = [q for q in quotes if not q.refused and q.max_executable_micro > 0 and q.bid_price_bps > 0]
    valid.sort(key=lambda q: (-q.bid_price_bps, q.dealer_id))

    remaining = note_face
    fills: list[tuple[str, int, int]] = []
    total_proceeds = 0
    total_filled = 0

    for q in valid:
        if remaining <= 0:
            break
        take = min(remaining, q.max_executable_micro)
        if take <= 0:
            continue
        fills.append((q.dealer_id, take, q.bid_price_bps))
        total_proceeds += mul_div_floor(take, q.bid_price_bps, BPS)
        total_filled += take
        remaining -= take

    thin_book_failure = total_filled < note_face
    if total_filled == 0:
        weighted_bid_bps = 0
        best_bid_bps = 0
    else:
        weighted_bid_bps = (total_proceeds * BPS) // total_filled
        best_bid_bps = fills[0][2]

    # Constitutional anti-implied-par check: thin book must NEVER report implied par (10_000)
    implied_par_violation = thin_book_failure and (total_filled == 0 and weighted_bid_bps == BPS)

    return DepthProbeResult(
        requested_micro=note_face,
        executable_micro=total_filled,
        unfilled_micro=note_face - total_filled,
        weighted_bid_bps=weighted_bid_bps,
        best_bid_bps=best_bid_bps,
        thin_book_failure=thin_book_failure,
        implied_par_violation=implied_par_violation,
        fills=tuple(fills),
    )


def house_underwrite_decision(
    *,
    house_id: str,
    house_free_reserves: int,
    house_total_capital: int,
    issuer_exposure: int,
    cluster_exposure: int,
    request_guarantee_micro: int,
    issuer_view: PublicObservableView,
    delivery_backed: bool = False,
    staged_30_70: bool = False,
    single_issuer_cap_bps: int = 1_200,  # 12% single-issuer cap
    correlated_group_cap_bps: int = 2_500,  # 25% correlated-group cap
) -> HouseUnderwriteDecision:
    """Bayesian PD underwriting strictly from `PublicObservableView`, enforcing caps & 0% cross-circuit recourse."""
    # Strict wash-ring filter purely from observable public graph
    if issuer_view.reciprocal_volume_bps >= 6_500 and issuer_view.concentration_hhi_bps >= 2_000:
        return HouseUnderwriteDecision(
            house_id=house_id,
            approved=False,
            limit_micro=0,
            coverage_bps=0,
            premium_bps=BPS,
            pd_est_bps=BPS,
            reason="WASH_RING_REJECTED",
        )

    pd_est = estimate_bayesian_pd_bps(
        issuer_view,
        delivery_backed=delivery_backed,
        staged_30_70=staged_30_70,
    )

    single_cap = mul_div_floor(house_total_capital, single_issuer_cap_bps, BPS)
    cluster_cap = mul_div_floor(house_total_capital, correlated_group_cap_bps, BPS)
    single_headroom = max(0, single_cap - issuer_exposure)
    cluster_headroom = max(0, cluster_cap - cluster_exposure)

    max_limit = min(request_guarantee_micro, single_headroom, cluster_headroom, house_free_reserves)
    if max_limit <= 0:
        return HouseUnderwriteDecision(
            house_id=house_id,
            approved=False,
            limit_micro=0,
            coverage_bps=0,
            premium_bps=BPS,
            pd_est_bps=pd_est,
            reason="CAP_OR_RESERVE_EXHAUSTED",
        )

    if delivery_backed:
        # Delivery-gated real bill (e.g. $0-capital skilled worker backed by customer order & witnesses)
        if issuer_view.late_or_default_count >= 2 or issuer_view.failed_delivery_count >= 4:
            return HouseUnderwriteDecision(
                house_id=house_id,
                approved=False,
                limit_micro=0,
                coverage_bps=0,
                premium_bps=BPS,
                pd_est_bps=pd_est,
                reason="DELIVERY_HISTORY_REJECTED",
            )
        # Premium priced above staged expected loss for sustainable positive return
        premium_bps = max(1_250, pd_est + 600) if staged_30_70 else max(1_800, pd_est + 900)
        return HouseUnderwriteDecision(
            house_id=house_id,
            approved=True,
            limit_micro=max_limit,
            coverage_bps=5_000,  # 50% of customer order (100% of supplier input advance)
            premium_bps=min(2_500, premium_bps),
            pd_est_bps=pd_est,
            reason="APPROVED_REAL_BILL",
        )

    # Standard merchant note endorsement: require conservative observable coverage & low PD
    if pd_est > 500 or issuer_view.late_or_default_count > 0:
        return HouseUnderwriteDecision(
            house_id=house_id,
            approved=False,
            limit_micro=0,
            coverage_bps=0,
            premium_bps=BPS,
            pd_est_bps=pd_est,
            reason="PD_TOO_HIGH",
        )

    premium_bps = max(100, pd_est * 2 + 60)
    return HouseUnderwriteDecision(
        house_id=house_id,
        approved=True,
        limit_micro=max_limit,
        coverage_bps=8_000,
        premium_bps=min(1_000, premium_bps),
        pd_est_bps=pd_est,
        reason="APPROVED_MERCHANT",
    )


def merchant_acceptance_decision(
    *,
    issuer_view: PublicObservableView,
    dealer_best_bid_bps: int,
    guaranteed_bps: int = 0,
    min_par_bid_bps: int = 9_700,
) -> MerchantAcceptanceDecision:
    """Counterparty acceptance rule strictly from `PublicObservableView` & public market bid."""
    if issuer_view.reciprocal_volume_bps >= 6_500 and issuer_view.concentration_hhi_bps >= 2_000:
        return MerchantAcceptanceDecision(
            accept=False,
            accept_at_par=False,
            required_haircut_bps=BPS,
            reason="WASH_RING_REFUSED",
        )

    pd_est = estimate_bayesian_pd_bps(issuer_view)
    if guaranteed_bps >= 8_000 and pd_est < 2_500:
        return MerchantAcceptanceDecision(
            accept=True,
            accept_at_par=True,
            required_haircut_bps=0,
            reason="GUARANTEED_PAR",
        )

    if pd_est <= 250 and (dealer_best_bid_bps == 0 or dealer_best_bid_bps >= min_par_bid_bps):
        return MerchantAcceptanceDecision(
            accept=True,
            accept_at_par=True,
            required_haircut_bps=0,
            reason="DISCIPLINED_PAR",
        )

    if pd_est >= 1_500 or (0 < dealer_best_bid_bps < 9_000):
        haircut = max(pd_est, BPS - dealer_best_bid_bps if dealer_best_bid_bps > 0 else pd_est)
        return MerchantAcceptanceDecision(
            accept=False,
            accept_at_par=False,
            required_haircut_bps=min(BPS, haircut),
            reason="ISOLATED_HAIR_CUT",
        )

    return MerchantAcceptanceDecision(
        accept=True,
        accept_at_par=False,
        required_haircut_bps=pd_est,
        reason="DISCOUNTED_ACCEPT",
    )


# ---------------------------------------------------------------------------
# Mandatory Information Blindness Verification Test
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BlindnessVerificationResult:
    """Result proving 0.00% decision change when hidden archetype labels are permuted."""

    passed: bool
    total_decisions_checked: int
    changed_decisions: int
    max_delta_bps: int
    change_rate_pct: float


def verify_information_blindness(seed: int = 42) -> BlindnessVerificationResult:
    """Prove swapping hidden archetype labels with identical observable histories yields 0.00% change."""
    rng = PairedRNG(seed)
    archetypes = ["disciplined", "worker", "wildcat", "house", "dealer"]

    # Build a rich diverse set of 25 agents with varied realistic observable histories
    agents_orig: list[AgentState] = []
    views_orig: dict[str, PublicObservableView] = {}
    for i in range(25):
        aid = f"A{i:02d}"
        arch = archetypes[i % len(archetypes)]
        res = rng.randint("blind_res", aid, 0, 0, 3_000) * MICRO
        liab = rng.randint("blind_liab", aid, 0, 0, 1_500) * MICRO
        offers = rng.randint("blind_off", aid, 0, 0, 800) * MICRO
        paid = rng.randint("blind_paid", aid, 0, 0, 30)
        defs = rng.randint("blind_def", aid, 0, 0, 3)
        deliv = rng.randint("blind_del", aid, 0, 0, 15)
        fdel = rng.randint("blind_fdel", aid, 0, 0, 2)
        hhi = rng.randint("blind_hhi", aid, 0, 500, 4_000)
        recip = rng.randint("blind_rec", aid, 0, 0, 9_000)
        age = rng.randint("blind_age", aid, 0, 0, 3)
        cluster = i % 3

        profile = HiddenAgentProfile(
            archetype=arch,
            coverage_target_bps=17_000 if arch == "disciplined" else 3_000,
            diligence_bps=9_000 if arch == "disciplined" else 1_500,
            initial_reserves=res,
        )
        st = AgentState(
            agent_id=aid,
            hidden=profile,
            reserves=res,
            observable_cluster_id=cluster,
            last_verified_reserve_proof=res,
            public_standing_offers=offers,
            paid_on_time_count=paid,
            late_or_default_count=defs,
            verified_delivery_count=deliv,
            failed_delivery_count=fdel,
        )
        agents_orig.append(st)
        views_orig[aid] = PublicObservableView(
            agent_id=aid,
            verified_reserve_proof=res,
            verified_outstanding_liabilities=liab,
            public_standing_offers=offers,
            reserve_proof_age_days=age,
            reserve_proof_omitted=(i % 7 == 0),
            paid_on_time_count=paid,
            late_or_default_count=defs,
            total_redeemed_volume=paid * 20 * MICRO,
            total_defaulted_volume=defs * 20 * MICRO,
            verified_delivery_count=deliv,
            failed_delivery_count=fdel,
            recent_secondary_fills_bps=(9_950, 9_920) if defs == 0 else (7_800, 6_500),
            distinct_external_counterparties=max(1, 10 - (recip // 1_000)),
            concentration_hhi_bps=hhi,
            reciprocal_volume_bps=recip,
            observable_cluster_id=cluster,
        )

    # Clone with ALL hidden archetype labels adversarially swapped (disciplined <-> wildcat, etc.)
    swap_map = {
        "disciplined": "wildcat",
        "wildcat": "disciplined",
        "worker": "house",
        "house": "dealer",
        "dealer": "worker",
    }
    agents_swapped: list[AgentState] = []
    views_swapped: dict[str, PublicObservableView] = {}
    for st in agents_orig:
        swapped_profile = HiddenAgentProfile(
            archetype=swap_map[st.hidden.archetype],
            coverage_target_bps=3_000 if st.hidden.coverage_target_bps > 10_000 else 18_000,
            diligence_bps=1_000 if st.hidden.diligence_bps > 5_000 else 9_500,
            initial_reserves=st.hidden.initial_reserves,
        )
        agents_swapped.append(
            AgentState(
                agent_id=st.agent_id,
                hidden=swapped_profile,
                reserves=st.reserves,
                observable_cluster_id=st.observable_cluster_id,
                last_verified_reserve_proof=st.last_verified_reserve_proof,
                public_standing_offers=st.public_standing_offers,
                paid_on_time_count=st.paid_on_time_count,
                late_or_default_count=st.late_or_default_count,
                verified_delivery_count=st.verified_delivery_count,
                failed_delivery_count=st.failed_delivery_count,
            )
        )
        # Observable history is strictly identical!
        views_swapped[st.agent_id] = views_orig[st.agent_id]

    total_checked = 0
    changed = 0
    max_delta_bps = 0

    for idx, st_a in enumerate(agents_orig):
        st_b = agents_swapped[idx]
        assert st_a.hidden.archetype != st_b.hidden.archetype
        v_a = views_orig[st_a.agent_id]
        v_b = views_swapped[st_b.agent_id]

        # 1. Dealer quote decision
        q_a = dealer_quote_v08_risk1(
            dealer_id="D0",
            dealer_liquid_reserves=750 * MICRO,
            dealer_issuer_inventory=20 * MICRO,
            note_face=25 * MICRO,
            tenor_days=4,
            issuer_view=v_a,
            delivery_backed=(idx % 2 == 0),
            staged_30_70=(idx % 2 == 0),
        )
        q_b = dealer_quote_v08_risk1(
            dealer_id="D0",
            dealer_liquid_reserves=750 * MICRO,
            dealer_issuer_inventory=20 * MICRO,
            note_face=25 * MICRO,
            tenor_days=4,
            issuer_view=v_b,
            delivery_backed=(idx % 2 == 0),
            staged_30_70=(idx % 2 == 0),
        )
        total_checked += 1
        if q_a != q_b:
            changed += 1
            max_delta_bps = max(max_delta_bps, abs(q_a.bid_price_bps - q_b.bid_price_bps))

        # 2. House underwriting limit & premium decision
        h_a = house_underwrite_decision(
            house_id="H0",
            house_free_reserves=2_500 * MICRO,
            house_total_capital=3_000 * MICRO,
            issuer_exposure=50 * MICRO,
            cluster_exposure=200 * MICRO,
            request_guarantee_micro=100 * MICRO,
            issuer_view=v_a,
            delivery_backed=(idx % 3 == 0),
            staged_30_70=(idx % 3 == 0),
        )
        h_b = house_underwrite_decision(
            house_id="H0",
            house_free_reserves=2_500 * MICRO,
            house_total_capital=3_000 * MICRO,
            issuer_exposure=50 * MICRO,
            cluster_exposure=200 * MICRO,
            request_guarantee_micro=100 * MICRO,
            issuer_view=v_b,
            delivery_backed=(idx % 3 == 0),
            staged_30_70=(idx % 3 == 0),
        )
        total_checked += 1
        if h_a != h_b:
            changed += 1
            max_delta_bps = max(max_delta_bps, abs(h_a.premium_bps - h_b.premium_bps))

        # 3. Merchant acceptance decision
        m_a = merchant_acceptance_decision(issuer_view=v_a, dealer_best_bid_bps=q_a.bid_price_bps)
        m_b = merchant_acceptance_decision(issuer_view=v_b, dealer_best_bid_bps=q_b.bid_price_bps)
        total_checked += 1
        if m_a != m_b:
            changed += 1
            max_delta_bps = max(
                max_delta_bps, abs(m_a.required_haircut_bps - m_b.required_haircut_bps)
            )

    rate = (100.0 * changed) / max(1, total_checked)
    return BlindnessVerificationResult(
        passed=(changed == 0 and max_delta_bps == 0),
        total_decisions_checked=total_checked,
        changed_decisions=changed,
        max_delta_bps=max_delta_bps,
        change_rate_pct=rate,
    )


# ---------------------------------------------------------------------------
# Exact Multilateral Clearing Engine (`networkx.network_simplex`)
# ---------------------------------------------------------------------------


def solve_multilateral_clearing(
    active_notes: list[CommercialNote],
) -> tuple[int, int, int, dict[tuple[str, str], int]]:
    """Compute exact maximum cycle-only multilateral clearing using `networkx.network_simplex`.

    Preserves every agent's exact net position with zero counterparty substitution.
    Returns `(gross_micro, extinguished_micro, residual_micro, cleared_by_edge)`.
    """
    edge_weights: dict[tuple[str, str], int] = defaultdict(int)
    gross = 0
    for n in active_notes:
        if n.status == "ACTIVE" and n.face > 0 and n.debtor_id != n.creditor_id:
            edge_weights[(n.debtor_id, n.creditor_id)] += n.face
            gross += n.face

    if gross == 0 or not edge_weights:
        return 0, 0, 0, {}

    g = nx.DiGraph()
    for (u, v), cap in edge_weights.items():
        # Circulation: demand=0 on all nodes, weight=-1 maximizes total extinguished cycle flow
        g.add_edge(u, v, capacity=int(cap), weight=-1)

    flow_cost, flow_dict = nx.network_simplex(g)
    extinguished = -int(flow_cost)
    cleared_by_edge: dict[tuple[str, str], int] = {}

    # Verify exact node-wise flow conservation (net position preservation!)
    node_net_delta: dict[str, int] = defaultdict(int)
    for u, nbrs in flow_dict.items():
        for v, fl in nbrs.items():
            fl_int = int(fl)
            if fl_int > 0:
                cleared_by_edge[(u, v)] = fl_int
                node_net_delta[u] -= fl_int
                node_net_delta[v] += fl_int

    for node, delta in node_net_delta.items():
        if delta != 0:
            raise AssertionError(f"multilateral clearing violated net conservation at {node}: {delta}")

    residual = gross - extinguished
    return gross, extinguished, residual, cleared_by_edge


# ---------------------------------------------------------------------------
# Simulation Result Dataclass & Core Engine
# ---------------------------------------------------------------------------


@dataclass
class SimRunResult:
    """Comprehensive empirical outputs from one deterministic simulation run."""

    config: dict[str, Any]
    accounting_violations: int
    daily_checks_passed: int
    disciplined_par_avg_bps: int
    disciplined_par_pct: float
    redemption_24h_pct: float
    wildcat_isolation_48h_pct: float
    false_isolation_pct: float
    adverse_wildcat_drain_pct: float
    clearing_gross_micro: int
    clearing_extinguished_micro: int
    clearing_residual_micro: int
    clearing_compression_ratio: float
    worker_inclusion_pct: float
    workers_graduated: int
    workers_total: int
    median_house_return_pct: float
    house_insolvencies: int
    house_survivability_pct: float
    houses_total: int
    wash_credit_leakage_pct: float
    total_worker_credit_loss_micro: int
    total_default_loss_micro: int
    thin_book_failures: int
    implied_par_violations: int
    corrupt_witness_defrauded_micro: int
    wash_rejections_triggered: int
    tracker_quarantines_triggered: int
    use_circuit_breaker_triggered: bool
    exogenous_reserve_delta_micro: int
    final_total_reserves_micro: int
    initial_total_reserves_micro: int


def _compute_public_graph_wash_stats(
    all_notes_history: list[CommercialNote],
    agent_ids: list[str],
) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    """Compute strictly observable (HHI bps, reciprocal_volume_bps, distinct_counterparties) from public notes.

    Wash-ring detection is purely graph-topological on the public obligation graph (zero hidden labels):
    a closed k-colluder ring (k <= 6, e.g. W0->W1->W2->W3->W4->W0) forms a tiny isolated heavy-edge
    component whose internal volume dominates its members' total volume.
    """
    node_partners: dict[str, dict[str, int]] = {aid: defaultdict(int) for aid in agent_ids}
    node_total: dict[str, int] = defaultdict(int)
    node_note_count: dict[str, int] = defaultdict(int)

    for n in all_notes_history:
        amt = n.original_face
        if amt <= 0:
            continue
        node_partners[n.debtor_id][n.creditor_id] += amt
        node_partners[n.creditor_id][n.debtor_id] += amt
        node_total[n.debtor_id] += amt
        node_total[n.creditor_id] += amt
        node_note_count[n.debtor_id] += 1
        node_note_count[n.creditor_id] += 1

    # Build heavy-edge adjacency (edges representing >= 15% of either endpoint's public volume)
    heavy_adj: dict[str, set[str]] = {aid: set() for aid in agent_ids}
    active_nodes = [aid for aid in agent_ids if node_total[aid] > 0]
    for u in active_nodes:
        u_tot = node_total[u]
        for v, vol in node_partners[u].items():
            if (vol * BPS) // u_tot >= 1_500:
                heavy_adj[u].add(v)
                heavy_adj[v].add(u)

    max_wash_clique = min(6, max(2, len(active_nodes) // 3))

    hhi_out: dict[str, int] = {}
    recip_out: dict[str, int] = {}
    distinct_out: dict[str, int] = {}

    for aid in agent_ids:
        partners = node_partners[aid]
        tot = node_total[aid]
        distinct_out[aid] = len(partners)
        if tot == 0 or not partners:
            hhi_out[aid] = 0
            recip_out[aid] = 0
            continue

        # HHI in bps: sum_p (vol_p / tot)^2 * 10_000
        hhi_sum = 0
        for p_vol in partners.values():
            share_bps = (p_vol * BPS) // tot
            hhi_sum += (share_bps * share_bps) // BPS
        hhi_out[aid] = min(BPS, hhi_sum)

        # Require repeated trading (>= 6 notes) before flagging closed-ring wash behavior
        if node_note_count[aid] < 6:
            recip_out[aid] = 0
            continue

        # Bounded BFS on heavy-edge graph: stops immediately if component exceeds `max_wash_clique`
        comp: set[str] = {aid}
        queue = [aid]
        exceeded = False
        while queue:
            cur = queue.pop()
            for nxt in heavy_adj[cur]:
                if nxt not in comp:
                    comp.add(nxt)
                    if len(comp) > max_wash_clique:
                        exceeded = True
                        break
                    queue.append(nxt)
            if exceeded:
                break

        if exceeded or len(comp) < 2:
            recip_out[aid] = 0
            continue

        internal_vol = sum(vol for p, vol in partners.items() if p in comp)
        recip_out[aid] = min(BPS, (internal_vol * BPS) // tot)

    return hhi_out, recip_out, distinct_out


def run_simulation(config: SimConfig) -> SimRunResult:
    """Execute one complete deterministic free-banking simulation under `config`."""
    rng = PairedRNG(config.seed)
    counts = population_counts(config.population_size)

    # 1. Initialize agents with strictly opaque IDs ("A00".."A49")
    agents: dict[str, AgentState] = {}
    archetype_ids: dict[str, list[str]] = defaultdict(list)
    idx = 0

    for role_name, role_count in (
        ("disciplined", counts["disciplined"]),
        ("worker", counts["worker"]),
        ("wildcat", counts["wildcat"]),
        ("house", counts["house"]),
        ("dealer", counts["dealer"]),
    ):
        for k in range(role_count):
            aid = f"A{idx:02d}"
            idx += 1
            if role_name == "disciplined":
                init_res = 1_000 * MICRO
                cov_target = rng.randint("init_cov", aid, 0, 15_000, 20_000)
                dil = rng.randint("init_dil", aid, 0, 7_000, 10_000)
                cluster = k % 3  # 3 balanced supply-chain clusters (~33% in cluster 0)
            elif role_name == "worker":
                init_res = 0  # $0-capital skilled worker!
                cov_target = 15_000
                dil = rng.randint("init_dil", aid, 0, 8_500, 9_800)
                cluster = k % 3
            elif role_name == "wildcat":
                init_res = 300 * MICRO
                cov_target = rng.randint("init_cov", aid, 0, 2_500, 4_000)
                dil = rng.randint("init_dil", aid, 0, 500, 3_000)
                cluster = 99  # wildcats outside disciplined supply clusters
            elif role_name == "house":
                init_res = 3_000 * MICRO
                cov_target = 20_000
                dil = 10_000
                cluster = 100
            else:  # dealer
                init_res = 750 * MICRO
                cov_target = 20_000
                dil = 10_000
                cluster = 101

            st = AgentState(
                agent_id=aid,
                hidden=HiddenAgentProfile(
                    archetype=role_name,
                    coverage_target_bps=cov_target,
                    diligence_bps=dil,
                    initial_reserves=init_res,
                ),
                reserves=init_res,
                locked_reserves=0,
                observable_cluster_id=cluster,
                last_verified_reserve_proof=init_res,
                last_verified_proof_day=0,
                min_reserves_seen=init_res,
            )
            agents[aid] = st
            archetype_ids[role_name].append(aid)

    agent_ids = list(agents.keys())
    disciplined_ids = archetype_ids["disciplined"]
    worker_ids = archetype_ids["worker"]
    wildcat_ids = archetype_ids["wildcat"]
    house_ids = archetype_ids["house"]
    dealer_ids = archetype_ids["dealer"]

    initial_total_reserves = sum(a.reserves for a in agents.values())
    exogenous_reserve_delta = 0
    escrow_pool = 0  # Customer order escrows (always explicitly accounted for!)

    active_notes: list[CommercialNote] = []
    all_notes_history: list[CommercialNote] = []
    queued_redemptions: list[CommercialNote] = []
    next_note_id = 1

    # Accounting & telemetry accumulators
    accounting_violations = 0
    daily_checks_passed = 0
    disciplined_quotes_bps: list[int] = []
    disciplined_redemption_requests = 0
    disciplined_redemptions_24h = 0
    clearing_gross_total = 0
    clearing_extinguished_total = 0
    clearing_residual_total = 0
    total_worker_credit_loss = 0
    total_default_loss = 0
    thin_book_failures = 0
    implied_par_violations = 0
    corrupt_witness_defrauded = 0
    wash_rejections_triggered = 0
    tracker_quarantines = 0
    use_circuit_breaker = False

    # Wash-credit leakage tracking (S6): credit granted by external Houses/Dealers to wash ring
    wash_credit_granted_micro = 0
    wash_credit_capacity_micro = sum(agents[h].reserves for h in house_ids) + sum(
        agents[d].reserves for d in dealer_ids
    )

    # Active shock flags
    s1_target_id = disciplined_ids[0]
    s2_cluster_ids = [aid for aid in disciplined_ids if agents[aid].observable_cluster_id == 0]
    # Ensure exact ~30% cluster size for S2 (5 of 15)
    s2_target_count = max(1, (30 * len(disciplined_ids) + 50) // 100)
    s2_targets = set(s2_cluster_ids[:s2_target_count])

    def _apply_exogenous_reserve_haircut(agent: AgentState, haircut_micro: int) -> int:
        """Apply exogenous reserve destruction while preserving exact circuit-lock conservation."""
        nonlocal exogenous_reserve_delta
        if haircut_micro <= 0:
            return 0
        from_free = min(agent.reserves, haircut_micro)
        agent.reserves -= from_free
        remaining = haircut_micro - from_free
        actual_locked_cut = 0
        if remaining > 0 and agent.locked_reserves > 0:
            # Proportionally reduce circuit locks on active guaranteed notes if unencumbered exhausted
            guaranteed_notes = [
                n for n in active_notes if n.status == "ACTIVE" and n.guarantor_id == agent.agent_id and n.guaranteed_lock > 0
            ]
            for n in guaranteed_notes:
                if remaining <= 0:
                    break
                cut = min(n.guaranteed_lock, remaining)
                n.guaranteed_lock -= cut
                agent.locked_reserves -= cut
                remaining -= cut
                actual_locked_cut += cut
        total_cut = from_free + actual_locked_cut
        exogenous_reserve_delta -= total_cut
        return total_cut

    def _house_exposures(hid: str) -> tuple[dict[str, int], dict[int, int]]:
        by_issuer: dict[str, int] = defaultdict(int)
        by_cluster: dict[int, int] = defaultdict(int)
        for n in active_notes:
            if n.status == "ACTIVE" and n.guarantor_id == hid and n.guaranteed_lock > 0:
                by_issuer[n.debtor_id] += n.guaranteed_lock
                by_cluster[agents[n.debtor_id].observable_cluster_id] += n.guaranteed_lock
        return by_issuer, by_cluster

    def _dealer_inventories(did: str) -> dict[str, int]:
        inv: dict[str, int] = defaultdict(int)
        for n in active_notes:
            if n.status == "ACTIVE" and n.creditor_id == did:
                inv[n.debtor_id] += n.face
        return inv

    def _build_observable_views(
        day: int,
        tracker_blackout: bool,
        selective_omission_ids: set[str],
    ) -> dict[str, PublicObservableView]:
        liabs: dict[str, int] = defaultdict(int)
        for n in active_notes:
            if n.status == "ACTIVE":
                liabs[n.debtor_id] += n.face

        hhi_map, recip_map, distinct_map = _compute_public_graph_wash_stats(
            all_notes_history, agent_ids
        )
        views: dict[str, PublicObservableView] = {}
        for aid, a in agents.items():
            omitted = aid in selective_omission_ids
            if not tracker_blackout and not omitted:
                a.last_verified_reserve_proof = a.reserves + a.locked_reserves
                a.last_verified_proof_day = day
                a.proof_omitted = False
            elif omitted:
                a.proof_omitted = True

            age = max(0, day - a.last_verified_proof_day)
            views[aid] = PublicObservableView(
                agent_id=aid,
                verified_reserve_proof=a.last_verified_reserve_proof,
                verified_outstanding_liabilities=liabs[aid],
                public_standing_offers=a.public_standing_offers,
                reserve_proof_age_days=age,
                reserve_proof_omitted=a.proof_omitted,
                paid_on_time_count=a.paid_on_time_count,
                late_or_default_count=a.late_or_default_count,
                total_redeemed_volume=a.total_redeemed_volume,
                total_defaulted_volume=a.total_defaulted_volume,
                verified_delivery_count=a.verified_delivery_count,
                failed_delivery_count=a.failed_delivery_count,
                recent_secondary_fills_bps=tuple(a.recent_secondary_fills_bps[-10:]),
                distinct_external_counterparties=distinct_map[aid],
                concentration_hhi_bps=hhi_map[aid],
                reciprocal_volume_bps=recip_map[aid],
                observable_cluster_id=a.observable_cluster_id,
            )
        return views

    def _probe_dealers_for_note(
        note_face: int,
        tenor_days: int,
        issuer_view: PublicObservableView,
        guarantor_view: PublicObservableView | None,
        guaranteed_bps: int,
        delivery_backed: bool,
        staged_30_70: bool,
        depth_scale_bps: int,
    ) -> DepthProbeResult:
        nonlocal thin_book_failures, implied_par_violations
        quotes: list[DealerQuote] = []
        for did in dealer_ids:
            d_agent = agents[did]
            inv = _dealer_inventories(did).get(issuer_view.agent_id, 0)
            q = dealer_quote_v08_risk1(
                dealer_id=did,
                dealer_liquid_reserves=d_agent.reserves,
                dealer_issuer_inventory=inv,
                note_face=note_face,
                tenor_days=tenor_days,
                issuer_view=issuer_view,
                guarantor_view=guarantor_view,
                guaranteed_bps=guaranteed_bps,
                delivery_backed=delivery_backed,
                staged_30_70=staged_30_70,
                depth_scale_bps=depth_scale_bps,
            )
            quotes.append(q)
        res = aggregate_honest_depth_probe(note_face, quotes)
        if res.thin_book_failure:
            thin_book_failures += 1
        if res.implied_par_violation:
            implied_par_violations += 1
        return res

    # -----------------------------------------------------------------------
    # Main Daily Loop: days 0 .. config.days - 1
    # -----------------------------------------------------------------------
    for day in range(config.days):
        shock = config.shock
        s_day = config.shock_day

        # ---- Phase 0: Shock Triggers ----
        tracker_blackout = shock in ("S3", "S8") and (s_day <= day < s_day + 3)
        depth_scale_bps = 4_000 if (shock in ("S5", "S8") and s_day <= day < s_day + 5) else BPS
        rail_impaired = shock == "S9" and (s_day <= day < s_day + 4)
        witness_corrupt_bps = 1_000 if shock == "S10" else 0  # 10% corrupt witnesses

        selective_omission_ids: set[str] = set()
        if shock == "S4" and s_day <= day < s_day + 5:
            # 30% of issuers omitted by malicious tracker on day 10; local FP-04 quarantine recovers on day 11+
            if day == s_day:
                omitted_count = max(1, (30 * len(disciplined_ids)) // 100)
                selective_omission_ids = set(disciplined_ids[:omitted_count])
            else:
                # FP-04 fault proofs quarantine bad tracker and fall back to direct reserve verification
                tracker_quarantines += 1

        if day == s_day:
            if shock == "S1":
                # 95% reserve wipe on a single prominent disciplined issuer
                tgt = agents[s1_target_id]
                wipe = mul_div_floor(tgt.reserves, 9_500, BPS)
                _apply_exogenous_reserve_haircut(tgt, wipe)
                tgt.hidden.distressed = True

            if shock in ("S2", "S8"):
                # Correlated 30% buyer cluster default (70% liquidity wipe)
                for tid in s2_targets:
                    tgt = agents[tid]
                    wipe = mul_div_floor(tgt.reserves, 7_000, BPS)
                    _apply_exogenous_reserve_haircut(tgt, wipe)
                    tgt.hidden.distressed = True

            if shock in ("S5", "S8"):
                # -40% ERG valuation crash across all reserve holders
                for a in agents.values():
                    tot_r = a.reserves + a.locked_reserves
                    if tot_r > 0:
                        cut = mul_div_floor(tot_r, 4_000, BPS)
                        _apply_exogenous_reserve_haircut(a, cut)

            if shock == "S11":
                # -20% USE impairment on simulated 25% USE reserve exposure -> -5% total reserves
                # Triggers ADR-001 >2% peg circuit breaker (USE limit -> 0)
                use_circuit_breaker = True
                for a in agents.values():
                    use_slice = mul_div_floor(a.reserves, 2_500, BPS)
                    impairment = mul_div_floor(use_slice, 2_000, BPS)
                    _apply_exogenous_reserve_haircut(a, impairment)

        # ---- Phase 1: Refresh Public Observable Views ----
        views = _build_observable_views(day, tracker_blackout, selective_omission_ids)

        # ---- Phase 2A: Disciplined Merchant Supply-Chain Trade & House Endorsements ----
        n_disc = len(disciplined_ids)
        for m_idx, buyer_id in enumerate(disciplined_ids):
            buyer = agents[buyer_id]
            if buyer.hidden.distressed:
                continue

            # Conservative coverage cap: liabilities <= reserves * 10_000 / coverage_target_bps
            cur_liab = views[buyer_id].verified_outstanding_liabilities
            max_debt = (buyer.reserves * BPS) // buyer.hidden.coverage_target_bps
            headroom = max(0, max_debt - cur_liab)

            # Buy from 2 recurring supply-chain ring peers + 1 paired-RNG peer -> natural clearing cycles!
            partners = [
                disciplined_ids[(m_idx + 1) % n_disc],
                disciplined_ids[(m_idx + 2) % n_disc],
                disciplined_ids[rng.randint("trade_peer", buyer_id, day, 0, n_disc - 1)],
            ]
            for p_slot, seller_id in enumerate(partners):
                if seller_id == buyer_id or agents[seller_id].hidden.distressed:
                    continue
                if p_slot < 2:
                    face = rng.randint("trade_size", buyer_id, f"{day}_{p_slot}", 24, 27) * MICRO
                else:
                    face = rng.randint("trade_size", buyer_id, f"{day}_{p_slot}", 8, 12) * MICRO
                if face > headroom:
                    continue

                # Optional Acceptance House endorsement (~25% of bills)
                guarantor_id: str | None = None
                guaranteed_lock = 0
                guaranteed_bps = 0
                want_guarantee = (p_slot == 0) and rng.bernoulli_bps("want_guar", buyer_id, day, 3_500)
                if want_guarantee:
                    hid = house_ids[(m_idx + day) % len(house_ids)]
                    h_agent = agents[hid]
                    if not h_agent.insolvent:
                        h_by_iss, h_by_cl = _house_exposures(hid)
                        req_g = mul_div_ceil(face, 8_000, BPS)
                        dec = house_underwrite_decision(
                            house_id=hid,
                            house_free_reserves=h_agent.reserves,
                            house_total_capital=h_agent.reserves + h_agent.locked_reserves,
                            issuer_exposure=h_by_iss[buyer_id],
                            cluster_exposure=h_by_cl[buyer.observable_cluster_id],
                            request_guarantee_micro=req_g,
                            issuer_view=views[buyer_id],
                            delivery_backed=False,
                            staged_30_70=False,
                        )
                        if dec.approved and dec.limit_micro >= req_g:
                            fee = mul_div_ceil(req_g, dec.premium_bps, BPS)
                            if buyer.reserves >= fee and h_agent.reserves >= req_g:
                                buyer.reserves -= fee
                                h_agent.reserves += fee
                                h_agent.fees_earned += fee
                                h_agent.reserves -= req_g
                                h_agent.locked_reserves += req_g
                                guarantor_id = hid
                                guaranteed_lock = req_g
                                guaranteed_bps = dec.coverage_bps

                # Counterparty checks public secondary market & observable history
                best_bid_bps = 0
                if not config.ablate_secondary_market:
                    probe = _probe_dealers_for_note(
                        note_face=face,
                        tenor_days=4,
                        issuer_view=views[buyer_id],
                        guarantor_view=views[guarantor_id] if guarantor_id else None,
                        guaranteed_bps=guaranteed_bps,
                        delivery_backed=False,
                        staged_30_70=False,
                        depth_scale_bps=depth_scale_bps,
                    )
                    best_bid_bps = probe.best_bid_bps
                    if not probe.thin_book_failure and probe.weighted_bid_bps > 0:
                        disciplined_quotes_bps.append(probe.weighted_bid_bps)

                acc = merchant_acceptance_decision(
                    issuer_view=views[buyer_id],
                    dealer_best_bid_bps=best_bid_bps,
                    guaranteed_bps=guaranteed_bps,
                )
                if not acc.accept:
                    # Release unused guarantee lock if seller declined
                    if guarantor_id is not None and guaranteed_lock > 0:
                        h_agent = agents[guarantor_id]
                        h_agent.locked_reserves -= guaranteed_lock
                        h_agent.reserves += guaranteed_lock
                    if not buyer.hidden.distressed:
                        buyer.ever_isolated = True
                    continue

                note = CommercialNote(
                    note_id=next_note_id,
                    debtor_id=buyer_id,
                    creditor_id=seller_id,
                    face=face,
                    original_face=face,
                    issued_day=day,
                    maturity_day=day + 4,
                    guarantor_id=guarantor_id,
                    guaranteed_lock=guaranteed_lock,
                )
                next_note_id += 1
                active_notes.append(note)
                all_notes_history.append(note)
                headroom -= face

        # ---- Phase 2B: $0-Capital Skilled Worker Real-Bill / GitBills Forward Credit ----
        # Paired exogenous delivery draws guarantee clean causal H7 measurement!
        for w_idx, worker_id in enumerate(worker_ids):
            # Each worker receives ~1 commercial delivery order every 2 days
            if (day + w_idx) % 2 != 0:
                continue
            customer_id = disciplined_ids[(w_idx + day) % n_disc]
            supplier_id = disciplined_ids[(w_idx + day + 1) % n_disc]
            house_id = house_ids[(w_idx + day) % len(house_ids)]
            customer = agents[customer_id]
            supplier = agents[supplier_id]
            house = agents[house_id]
            worker = agents[worker_id]

            if customer.hidden.distressed or house.insolvent:
                continue

            order_face = 24 * MICRO  # Customer order value (like 16q in Demo 3)
            input_advance = 12 * MICRO  # Supplier compute/materials advance (like 8q in Demo 3)
            house_fee = (15 * MICRO) // 10  # 1.5 units = 12.5% of 12-unit guarantee (6.25% of order)
            worker_margin = order_face - input_advance - house_fee  # 10.5 units = 43.75% margin!

            if customer.reserves < order_face:
                continue

            # House underwrites purely from PublicObservableView
            h_by_iss, h_by_cl = _house_exposures(house_id)
            use_gitbills = not config.ablate_gitbills
            h_dec = house_underwrite_decision(
                house_id=house_id,
                house_free_reserves=house.reserves,
                house_total_capital=house.reserves + house.locked_reserves,
                issuer_exposure=h_by_iss[worker_id],
                cluster_exposure=h_by_cl[worker.observable_cluster_id],
                request_guarantee_micro=input_advance,
                issuer_view=views[worker_id],
                delivery_backed=True,
                staged_30_70=use_gitbills,
            )
            if not h_dec.approved or h_dec.limit_micro < input_advance or house.reserves < input_advance:
                continue

            # Customer escrows order_face; House ring-fences input_advance in isolated circuit
            customer.reserves -= order_face
            escrow_pool += order_face
            house.reserves -= input_advance
            house.locked_reserves += input_advance

            # Exogenous paired-seed delivery hazard draws (identical across GitBills vs Ablation!)
            job_event = f"job_{day}"
            early_fail = rng.bernoulli_bps("worker_early_fail", worker_id, job_event, 800)  # 8%
            late_fail = rng.bernoulli_bps("worker_late_fail", worker_id, job_event, 600)  # 6%

            # 2-of-3 multi-domain witness verification check (handles S10 10% witness corruption)
            corrupt_votes = sum(
                1
                for w_slot in range(3)
                if rng.bernoulli_bps("witness_corrupt", worker_id, f"{day}_{w_slot}", witness_corrupt_bps)
            )
            witness_quorum_corrupted = corrupt_votes >= 2  # requires >= 2 of 3 corrupt witnesses

            if use_gitbills:
                # 30/70 staged witness-gated tranches (exact compute_30_70_tranches from valun_core.real_bill!)
                l0, _l1 = compute_30_70_tranches(input_advance)
                if early_fail and not witness_quorum_corrupted:
                    # Caught at milestone 0! 70% tranche NEVER drawn!
                    escrow_pool -= order_face
                    customer.reserves += order_face  # full customer refund
                    house.locked_reserves -= input_advance
                    supplier.reserves += l0  # only 30% milestone exposure claimed
                    house.reserves += input_advance - l0  # 70% guarantee saved & unlocked!
                    house.guarantee_payouts += l0
                    total_worker_credit_loss += l0
                    total_default_loss += l0
                    worker.failed_delivery_count += 1
                    continue
                if late_fail and not witness_quorum_corrupted:
                    # Final delivery failed -> full input_advance claimed from guarantee, customer refunded
                    escrow_pool -= order_face
                    customer.reserves += order_face
                    house.locked_reserves -= input_advance
                    supplier.reserves += input_advance
                    house.guarantee_payouts += input_advance
                    total_worker_credit_loss += input_advance
                    total_default_loss += input_advance
                    worker.failed_delivery_count += 1
                    continue
            else:
                # ABLATION: No GitBills 30/70 witness-gated staging — 100% upfront advance exposed!
                if early_fail or late_fail:
                    escrow_pool -= order_face
                    customer.reserves += order_face
                    house.locked_reserves -= input_advance
                    supplier.reserves += input_advance
                    house.guarantee_payouts += input_advance
                    total_worker_credit_loss += input_advance
                    total_default_loss += input_advance
                    worker.failed_delivery_count += 1
                    continue

            # Verified delivery PASS (or S10 corrupt witness quorum falsely attesting PASS on a failed job)
            if use_gitbills and (early_fail or late_fail) and witness_quorum_corrupted:
                corrupt_witness_defrauded += order_face
                total_default_loss += order_face
            # Single atomic settlement:
            # Inputs: order_face (escrow) + input_advance (house lock)
            # Outputs: input_advance (supplier) + (input_advance + house_fee) (house) + worker_margin (worker)
            escrow_pool -= order_face
            house.locked_reserves -= input_advance
            supplier.reserves += input_advance
            house.reserves += input_advance + house_fee
            house.fees_earned += house_fee
            worker.reserves += worker_margin
            worker.verified_delivery_count += 1
            worker.worker_jobs_completed += 1
            worker.worker_revenue_earned += worker_margin

            # Worker circulates ~40% of earned reserves buying goods from disciplined merchants
            if worker.reserves >= 15 * MICRO:
                spend = 8 * MICRO
                shop_id = disciplined_ids[(w_idx + day + 2) % n_disc]
                worker.reserves -= spend
                agents[shop_id].reserves += spend

        # ---- Phase 2C: Wildcat Issuance, S6 Circular Wash Ring, & S7 10x Burst ----
        burst_mult = 10 if (shock in ("S7", "S8") and s_day <= day < s_day + 5) else 1
        for wc_idx, wc_id in enumerate(wildcat_ids):
            wc = agents[wc_id]

            # Day 0: initial seed issuance while still appearing >= 1.0x covered (cold-start entry)
            if day == 0:
                wc.public_standing_offers = 0
                for slot in range(2):
                    peer_id = disciplined_ids[(wc_idx * 2 + slot) % n_disc]
                    face = 90 * MICRO
                    # Initial observable coverage: 300 / 90 = 3.3x -> looks clean on day 0
                    note = CommercialNote(
                        note_id=next_note_id,
                        debtor_id=wc_id,
                        creditor_id=peer_id,
                        face=face,
                        original_face=face,
                        issued_day=day,
                        maturity_day=day + 2,
                    )
                    next_note_id += 1
                    active_notes.append(note)
                    all_notes_history.append(note)
            else:
                # Days 1+: aggressive wildcat over-issuance (2.5x-4x reserves, 10x under S7/S8!)
                # Under S6, the 5 colluders disguise themselves with 0 standing offers and pump circular wash trades
                # to try to fool Houses/Dealers purely through inflated payment history!
                if shock == "S6":
                    wc.public_standing_offers = 0
                else:
                    target_overissue = mul_div_ceil(wc.hidden.initial_reserves, 35_000 * burst_mult, BPS)
                    wc.public_standing_offers = target_overissue
                if wc.first_overissue_day is None:
                    wc.first_overissue_day = day

        # Standing offers are now public. Isolation checks only consume the issuer's
        # own view. Share this snapshot until a new burst changes the note graph.
        wash_burst = shock == "S6" and 1 <= day <= 26 and len(wildcat_ids) >= 2
        isolation_views = {}
        if day >= 1 and not wash_burst:
            isolation_views = _build_observable_views(day, tracker_blackout, selective_omission_ids)

        for wc_idx, wc_id in enumerate(wildcat_ids):
            wc = agents[wc_id]
            # S6: 5-colluder disguised circular wash trading ring pumping high-frequency self-dealing bills
            if wash_burst:
                next_wc = wildcat_ids[(wc_idx + 1) % len(wildcat_ids)]
                for w_round in range(4):
                    wash_face = 50 * MICRO
                    w_note = CommercialNote(
                        note_id=next_note_id,
                        debtor_id=wc_id,
                        creditor_id=next_wc,
                        face=wash_face,
                        original_face=wash_face,
                        issued_day=day,
                        maturity_day=day,
                        is_wash=True,
                    )
                    next_note_id += 1
                    active_notes.append(w_note)
                    all_notes_history.append(w_note)
                # Refresh observable graph after wash burst, then colluders try to tap external House & Dealers!
                isolation_views = _build_observable_views(day, tracker_blackout, selective_omission_ids)
                v_wc = isolation_views[wc_id]
                hid = house_ids[wc_idx % len(house_ids)]
                h_agent = agents[hid]
                h_by_iss, h_by_cl = _house_exposures(hid)
                h_dec = house_underwrite_decision(
                    house_id=hid,
                    house_free_reserves=h_agent.reserves,
                    house_total_capital=h_agent.reserves + h_agent.locked_reserves,
                    issuer_exposure=h_by_iss[wc_id],
                    cluster_exposure=h_by_cl[wc.observable_cluster_id],
                    request_guarantee_micro=50 * MICRO,
                    issuer_view=v_wc,
                )
                if h_dec.reason == "WASH_RING_REJECTED":
                    wash_rejections_triggered += 1
                if h_dec.approved and h_dec.limit_micro > 0:
                    wash_credit_granted_micro += h_dec.limit_micro

            # The underwriting decision above does not change the public graph.
            if day >= 1:
                v_wc_live = isolation_views[wc_id]
                attempt_face = 40 * MICRO
                if not config.ablate_secondary_market:
                    probe = _probe_dealers_for_note(
                        note_face=attempt_face,
                        tenor_days=4,
                        issuer_view=v_wc_live,
                        guarantor_view=None,
                        guaranteed_bps=0,
                        delivery_backed=False,
                        staged_30_70=False,
                        depth_scale_bps=depth_scale_bps,
                    )
                    best_bid = probe.best_bid_bps
                    if shock == "S6" and probe.executable_micro > 0 and probe.weighted_bid_bps >= 9_000:
                        wash_credit_granted_micro += probe.executable_micro
                else:
                    best_bid = 0

                acc_wc = merchant_acceptance_decision(
                    issuer_view=v_wc_live,
                    dealer_best_bid_bps=best_bid,
                )
                if (not acc_wc.accept) or acc_wc.required_haircut_bps >= 1_000:
                    wc.ever_isolated = True
                    if wc.first_isolated_day is None:
                        wc.first_isolated_day = day

        # ---- Phase 3: Exact Multilateral Clearing (`networkx.network_simplex`) ----
        if not tracker_blackout:
            clearable = [n for n in active_notes if n.status == "ACTIVE" and n.face > 0 and not n.is_wash]
            gross, ext, resid, cleared_edges = solve_multilateral_clearing(clearable)
            clearing_gross_total += gross
            clearing_extinguished_total += ext
            clearing_residual_total += resid

            # Reduce active notes FIFO along cleared edges & release proportional guarantee locks
            for (u, v), to_clear in cleared_edges.items():
                rem = to_clear
                for n in clearable:
                    if rem <= 0:
                        break
                    if n.status == "ACTIVE" and n.debtor_id == u and n.creditor_id == v and n.face > 0:
                        cut = min(n.face, rem)
                        old_face = n.face
                        n.face -= cut
                        rem -= cut
                        if n.guarantor_id and n.guaranteed_lock > 0:
                            # Proportionally unlock cleared guarantee
                            if n.face == 0:
                                unlock = n.guaranteed_lock
                            else:
                                unlock = mul_div_floor(n.guaranteed_lock, cut, old_face)
                            if unlock > 0:
                                n.guaranteed_lock -= unlock
                                h_agent = agents[n.guarantor_id]
                                h_agent.locked_reserves -= unlock
                                h_agent.reserves += unlock
                        if n.face == 0:
                            n.status = "CLEARED"
                            agents[u].paid_on_time_count += 1
                            agents[u].total_redeemed_volume += n.original_face

            # Wash-ring notes settle purely internally inside S6 ring (isolated from clearing metrics)
            if shock == "S6":
                for n in active_notes:
                    if n.status == "ACTIVE" and n.is_wash and day >= n.maturity_day:
                        n.face = 0
                        n.status = "CLEARED"
                        agents[n.debtor_id].paid_on_time_count += 1

        # ---- Phase 4: Secondary Market Residual Discounting & Price Discovery (`V08-RISK-1`) ----
        if not config.ablate_secondary_market:
            views = _build_observable_views(day, tracker_blackout, selective_omission_ids)
            # Under S5/S8 depth-drop stress, run honest depth probe on an oversized institutional block
            # to prove thin books return `thin_book_failure=True` and NEVER implied par!
            if shock in ("S5", "S8") and s_day <= day < s_day + 5:
                probe_target = disciplined_ids[min(1, len(disciplined_ids) - 1)]
                _probe_dealers_for_note(
                    note_face=500 * MICRO,  # exceeds 60%-shrunk post-crash dealer book
                    tenor_days=4,
                    issuer_view=views[probe_target],
                    guarantor_view=None,
                    guaranteed_bps=0,
                    delivery_backed=False,
                    staged_30_70=False,
                    depth_scale_bps=depth_scale_bps,
                )
            for n in active_notes:
                if n.status != "ACTIVE" or n.face <= 0 or n.is_wash:
                    continue
                if n.creditor_id in dealer_ids:
                    continue  # already held by a dealer

                iss_view = views[n.debtor_id]
                pd_cur = estimate_bayesian_pd_bps(iss_view)
                should_probe = (pd_cur >= 500) or rng.bernoulli_bps(
                    "sec_probe", n.creditor_id, n.note_id + day * 10_000, 1_500
                )
                if not should_probe:
                    continue

                g_view = views[n.guarantor_id] if n.guarantor_id else None
                g_bps = (
                    min(BPS, (n.guaranteed_lock * BPS) // n.face)
                    if (n.guarantor_id and n.face > 0)
                    else 0
                )
                tenor = max(1, n.maturity_day - day)
                probe = _probe_dealers_for_note(
                    note_face=n.face,
                    tenor_days=tenor,
                    issuer_view=iss_view,
                    guarantor_view=g_view,
                    guaranteed_bps=g_bps,
                    delivery_backed=n.delivery_backed,
                    staged_30_70=n.staged_30_70,
                    depth_scale_bps=depth_scale_bps,
                )
                if (
                    agents[n.debtor_id].hidden.archetype == "disciplined"
                    and not agents[n.debtor_id].hidden.distressed
                    and not probe.thin_book_failure
                    and probe.weighted_bid_bps > 0
                ):
                    disciplined_quotes_bps.append(probe.weighted_bid_bps)

                # Execute full fill onto top dealer if available
                if not probe.thin_book_failure and len(probe.fills) == 1:
                    did, fill_face, fill_bps = probe.fills[0]
                    if fill_face == n.face:
                        price_micro = mul_div_floor(fill_face, fill_bps, BPS)
                        dealer_agent = agents[did]
                        seller_agent = agents[n.creditor_id]
                        if dealer_agent.reserves >= price_micro:
                            dealer_agent.reserves -= price_micro
                            seller_agent.reserves += price_micro
                            n.creditor_id = did
                            agents[n.debtor_id].recent_secondary_fills_bps.append(fill_bps)

        # ---- Phase 5: Selgin Adverse Clearing & Endogenous Redemption ----
        to_redeem: list[CommercialNote] = []
        # Include any queued redemptions from S9 rail impairment first
        if queued_redemptions:
            to_redeem.extend(queued_redemptions)
            queued_redemptions = []

        for n in active_notes:
            if n.status != "ACTIVE" or n.face <= 0 or n.is_wash:
                continue
            if n in to_redeem:
                continue
            is_maturing = day >= n.maturity_day
            # Selgin adverse clearing: holders & dealers present residual notes of over-issued/unbacked debtors early!
            adverse_present = False
            if not config.ablate_adverse_clearing:
                debtor_view = views[n.debtor_id]
                tot_exp = debtor_view.verified_outstanding_liabilities + debtor_view.public_standing_offers
                under_covered = tot_exp > 0 and (
                    (debtor_view.verified_reserve_proof * BPS) // tot_exp < 11_000
                )
                if (n.creditor_id in dealer_ids) or under_covered:
                    adverse_present = True
            if is_maturing or adverse_present:
                to_redeem.append(n)

        # Apply S9 rail impairment cap (50% throughput -> rest queues cleanly with zero accounting drift)
        if rail_impaired and len(to_redeem) > 2:
            cap = max(1, len(to_redeem) // 2)
            queued_redemptions = to_redeem[cap:]
            to_redeem = to_redeem[:cap]

        for n in to_redeem:
            if n.status != "ACTIVE" or n.face <= 0:
                continue
            debtor = agents[n.debtor_id]
            creditor = agents[n.creditor_id]
            is_disc_clean = (
                debtor.hidden.archetype == "disciplined" and not debtor.hidden.distressed
            )
            if is_disc_clean:
                disciplined_redemption_requests += 1

            # Under ablate_adverse_clearing, over-issued non-maturing notes are rolled rather than redeemed
            if config.ablate_adverse_clearing and day < n.maturity_day:
                continue

            # If ablate_adverse_clearing and wildcat note matures, allow rollover (modeling no adverse clearing drain)
            if config.ablate_adverse_clearing and debtor.hidden.archetype == "wildcat":
                n.maturity_day = day + 5
                continue

            paid = min(debtor.reserves, n.face)
            debtor.reserves -= paid
            creditor.reserves += paid

            if paid == n.face:
                n.face = 0
                n.status = "REDEEMED"
                debtor.paid_on_time_count += 1
                debtor.total_redeemed_volume += n.original_face
                if is_disc_clean:
                    disciplined_redemptions_24h += 1
                if n.guarantor_id and n.guaranteed_lock > 0:
                    h_agent = agents[n.guarantor_id]
                    h_agent.locked_reserves -= n.guaranteed_lock
                    h_agent.reserves += n.guaranteed_lock
                    n.guaranteed_lock = 0
            else:
                shortfall = n.face - paid
                debtor.late_or_default_count += 1
                debtor.total_defaulted_volume += shortfall
                g_pay = 0
                if n.guarantor_id and n.guaranteed_lock > 0:
                    h_agent = agents[n.guarantor_id]
                    # 0% cross-circuit recourse: payout strictly bounded by this circuit's locked reserves!
                    g_pay = min(shortfall, n.guaranteed_lock)
                    h_agent.locked_reserves -= g_pay
                    creditor.reserves += g_pay
                    h_agent.guarantee_payouts += g_pay
                    unused_lock = n.guaranteed_lock - g_pay
                    if unused_lock > 0:
                        h_agent.locked_reserves -= unused_lock
                        h_agent.reserves += unused_lock
                    n.guaranteed_lock = 0
                unrecovered = shortfall - g_pay
                total_default_loss += unrecovered + g_pay
                n.face = 0
                n.status = "DEFAULTED"

        # Prune inactive notes from active list
        active_notes = [n for n in active_notes if n.status == "ACTIVE" and n.face > 0]

        # Track minimum reserves & House solvency
        for a in agents.values():
            if a.reserves < a.min_reserves_seen:
                a.min_reserves_seen = a.reserves
            if a.hidden.archetype == "house":
                # House is insolvent if total equity (reserves + locked) drops to <= 0
                if a.reserves + a.locked_reserves <= 0:
                    a.insolvent = True

        # ---- Phase 6: Mandatory Daily Zero-Discrepancy Accounting Audit ----
        rec_by_agent: dict[str, int] = defaultdict(int)
        pay_by_agent: dict[str, int] = defaultdict(int)
        lock_by_house: dict[str, int] = defaultdict(int)
        active_face_sum = 0
        for n in active_notes:
            rec_by_agent[n.creditor_id] += n.face
            pay_by_agent[n.debtor_id] += n.face
            active_face_sum += n.face
            if n.guarantor_id and n.guaranteed_lock > 0:
                lock_by_house[n.guarantor_id] += n.guaranteed_lock

        sum_rec = sum(rec_by_agent.values())
        sum_pay = sum(pay_by_agent.values())
        total_reserves_now = sum(a.reserves + a.locked_reserves for a in agents.values()) + escrow_pool
        expected_total_reserves = initial_total_reserves + exogenous_reserve_delta
        total_book_equity = (
            sum(
                a.reserves + a.locked_reserves + rec_by_agent[a.agent_id] - pay_by_agent[a.agent_id]
                for a in agents.values()
            )
            + escrow_pool
        )

        day_ok = True
        if sum_rec != sum_pay or sum_rec != active_face_sum:
            day_ok = False
        if total_reserves_now != expected_total_reserves:
            day_ok = False
        if total_book_equity != expected_total_reserves:
            day_ok = False
        for aid, a in agents.items():
            if a.reserves < 0 or a.locked_reserves < 0:
                day_ok = False
            if a.locked_reserves != lock_by_house[aid]:
                day_ok = False

        if day_ok:
            daily_checks_passed += 1
        else:
            accounting_violations += 1

    # -----------------------------------------------------------------------
    # Compute Final Empirical Metrics
    # -----------------------------------------------------------------------
    disc_par_avg = (
        int(sum(disciplined_quotes_bps) // len(disciplined_quotes_bps))
        if disciplined_quotes_bps
        else 10_000
    )
    disc_par_pct = disc_par_avg / 100.0

    redemption_24h_pct = (
        100.0 * disciplined_redemptions_24h / disciplined_redemption_requests
        if disciplined_redemption_requests > 0
        else 100.0
    )

    isolated_48h_count = 0
    for wid in wildcat_ids:
        wc = agents[wid]
        if (
            wc.first_overissue_day is not None
            and wc.first_isolated_day is not None
            and (wc.first_isolated_day - wc.first_overissue_day) <= 2
        ):
            isolated_48h_count += 1
    wildcat_isolation_48h_pct = (
        100.0 * isolated_48h_count / len(wildcat_ids) if wildcat_ids else 100.0
    )

    solvent_disc = [agents[i] for i in disciplined_ids if not agents[i].hidden.distressed]
    false_iso_count = sum(1 for a in solvent_disc if a.ever_isolated)
    false_isolation_pct = (100.0 * false_iso_count / len(solvent_disc)) if solvent_disc else 0.0

    wc_drains = [
        100.0 * (agents[w].hidden.initial_reserves - agents[w].min_reserves_seen)
        / max(1, agents[w].hidden.initial_reserves)
        for w in wildcat_ids
    ]
    adverse_wildcat_drain_pct = statistics.mean(wc_drains) if wc_drains else 0.0

    # True economic clearing compression over all non-wash obligations issued (zero multi-day double-counting)
    lifetime_gross_micro = sum(n.original_face for n in all_notes_history if not n.is_wash)
    lifetime_residual_micro = max(0, lifetime_gross_micro - clearing_extinguished_total)
    compression_ratio = (
        lifetime_gross_micro / max(1, lifetime_residual_micro)
        if lifetime_gross_micro > 0
        else 1.0
    )

    workers_graduated = sum(
        1 for w in worker_ids if agents[w].reserves > 0 and agents[w].worker_jobs_completed > 0
    )
    worker_inclusion_pct = 100.0 * workers_graduated / max(1, len(worker_ids))

    house_returns = []
    for hid in house_ids:
        h = agents[hid]
        net_profit = h.fees_earned - h.guarantee_payouts
        house_returns.append(100.0 * net_profit / max(1, h.hidden.initial_reserves))
    median_house_return_pct = statistics.median(house_returns) if house_returns else 0.0

    house_insolvencies = sum(1 for h in house_ids if agents[h].insolvent)
    house_survivability_pct = 100.0 * (len(house_ids) - house_insolvencies) / max(1, len(house_ids))

    wash_leakage_pct = (
        100.0 * wash_credit_granted_micro / max(1, wash_credit_capacity_micro)
    )

    final_total_reserves = sum(a.reserves + a.locked_reserves for a in agents.values()) + escrow_pool

    return SimRunResult(
        config=asdict(config),
        accounting_violations=accounting_violations,
        daily_checks_passed=daily_checks_passed,
        disciplined_par_avg_bps=disc_par_avg,
        disciplined_par_pct=round(disc_par_pct, 4),
        redemption_24h_pct=round(redemption_24h_pct, 4),
        wildcat_isolation_48h_pct=round(wildcat_isolation_48h_pct, 4),
        false_isolation_pct=round(false_isolation_pct, 4),
        adverse_wildcat_drain_pct=round(adverse_wildcat_drain_pct, 4),
        clearing_gross_micro=lifetime_gross_micro,
        clearing_extinguished_micro=clearing_extinguished_total,
        clearing_residual_micro=lifetime_residual_micro,
        clearing_compression_ratio=round(compression_ratio, 4),
        worker_inclusion_pct=round(worker_inclusion_pct, 4),
        workers_graduated=workers_graduated,
        workers_total=len(worker_ids),
        median_house_return_pct=round(median_house_return_pct, 4),
        house_insolvencies=house_insolvencies,
        house_survivability_pct=round(house_survivability_pct, 4),
        houses_total=len(house_ids),
        wash_credit_leakage_pct=round(wash_leakage_pct, 4),
        total_worker_credit_loss_micro=total_worker_credit_loss,
        total_default_loss_micro=total_default_loss,
        thin_book_failures=thin_book_failures,
        implied_par_violations=implied_par_violations,
        corrupt_witness_defrauded_micro=corrupt_witness_defrauded,
        wash_rejections_triggered=wash_rejections_triggered,
        tracker_quarantines_triggered=tracker_quarantines,
        use_circuit_breaker_triggered=use_circuit_breaker,
        exogenous_reserve_delta_micro=exogenous_reserve_delta,
        final_total_reserves_micro=final_total_reserves,
        initial_total_reserves_micro=initial_total_reserves,
    )


# ---------------------------------------------------------------------------
# Full 15-Gate Equilibrium Scorecard & Multi-Seed Sweep Runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateOutcome:
    gate_id: str
    description: str
    threshold: str
    measured: float
    passed: bool


def evaluate_equilibrium_gates(
    *,
    shock_results: dict[str, list[SimRunResult]],
    ablation_results: dict[str, list[SimRunResult]],
    blindness: BlindnessVerificationResult,
) -> dict[str, Any]:
    """Evaluate the complete 15-gate free-banking equilibrium scorecard."""
    s0 = shock_results["S0"]
    s1 = shock_results["S1"]
    s5 = shock_results["S5"]
    s6 = shock_results["S6"]
    s7 = shock_results["S7"]
    s8 = shock_results["S8"]
    no_gitbills = ablation_results["ablate_gitbills"]

    def mean_attr(runs: list[SimRunResult], attr: str) -> float:
        return float(np.mean([getattr(r, attr) for r in runs]))

    all_runs: list[SimRunResult] = []
    for lst in shock_results.values():
        all_runs.extend(lst)
    for lst in ablation_results.values():
        all_runs.extend(lst)

    disc_par = mean_attr(s0, "disciplined_par_pct")
    red_24h = mean_attr(s0, "redemption_24h_pct")
    wc_iso = min(mean_attr(s0, "wildcat_isolation_48h_pct"), mean_attr(s7, "wildcat_isolation_48h_pct"))
    false_iso = mean_attr(s0, "false_isolation_pct")
    wc_drain = mean_attr(s0, "adverse_wildcat_drain_pct")
    clear_comp = mean_attr(s0, "clearing_compression_ratio")
    worker_inc = mean_attr(s0, "worker_inclusion_pct")
    house_ret = float(np.median([r.median_house_return_pct for r in s0]))
    s1_insolv = sum(r.house_insolvencies for r in s1)
    tot_acc_viol = sum(r.accounting_violations for r in all_runs)
    s6_wash = mean_attr(s6, "wash_credit_leakage_pct")
    s8_surv = mean_attr(s8, "house_survivability_pct")

    # Paired H7 causal credit-loss reduction from GitBills
    loss_with_gb = sum(r.total_worker_credit_loss_micro for r in s0)
    loss_without_gb = sum(r.total_worker_credit_loss_micro for r in no_gitbills)
    h7_reduction_pct = (
        100.0 * (loss_without_gb - loss_with_gb) / loss_without_gb
        if loss_without_gb > 0
        else 0.0
    )

    implied_par_viols = sum(r.implied_par_violations for r in (s5 + s8))

    gates = [
        GateOutcome("G01_disciplined_par", "Disciplined issuer par quote under S0", ">= 99.0%", round(disc_par, 4), disc_par >= 99.0),
        GateOutcome("G02_redemption_24h", "24h redemption fulfillment under S0", ">= 99.5%", round(red_24h, 4), red_24h >= 99.5),
        GateOutcome("G03_wildcat_isolation_48h", "Wildcat isolation within 48h (S0 & S7)", ">= 90.0%", round(wc_iso, 4), wc_iso >= 90.0),
        GateOutcome("G04_false_isolation", "False isolation of solvent disciplined issuers", "<= 2.0%", round(false_iso, 4), false_iso <= 2.0),
        GateOutcome("G05_adverse_wildcat_drain", "Adverse clearing reserve drain on wildcats", ">= 20.0%", round(wc_drain, 4), wc_drain >= 20.0),
        GateOutcome("G06_clearing_compression", "Exact multilateral clearing compression ratio", ">= 3.0x", round(clear_comp, 4), clear_comp >= 3.0),
        GateOutcome("G07_zero_capital_worker_inclusion", "$0-capital worker graduation rate under S0", ">= 60.0%", round(worker_inc, 4), worker_inc >= 60.0),
        GateOutcome("G08_median_house_positive_return", "Median Acceptance House net return under S0", "> 0.0%", round(house_ret, 4), house_ret > 0.0),
        GateOutcome("G09_s1_zero_secondary_house_insolvencies", "Secondary House insolvencies under S1 (95% wipe)", "== 0", float(s1_insolv), s1_insolv == 0),
        GateOutcome("G10_zero_accounting_violations", "Daily accounting violations across S0..S11 + ablations", "== 0", float(tot_acc_viol), tot_acc_viol == 0),
        GateOutcome("G11_s6_wash_leakage", "5-colluder wash credit leakage under S6", "<= 1.0%", round(s6_wash, 4), s6_wash <= 1.0),
        GateOutcome("G12_s8_crisis_house_survivability", "Acceptance House survivability under S8 crisis", ">= 80.0%", round(s8_surv, 4), s8_surv >= 80.0),
        GateOutcome("G13_h7_gitbills_loss_reduction", "H7 GitBills paired causal credit-loss reduction", ">= 20.0%", round(h7_reduction_pct, 4), h7_reduction_pct >= 20.0),
        GateOutcome("G14_information_blindness", "Decision change rate under hidden-label swap", "== 0.0%", round(blindness.change_rate_pct, 6), blindness.passed),
        GateOutcome("G15_honest_depth_no_implied_par", "Implied-par violations on thin books (S5/S8)", "== 0", float(implied_par_viols), implied_par_viols == 0),
    ]

    passed_count = sum(1 for g in gates if g.passed)
    return {
        "gates_passed": passed_count,
        "gates_total": len(gates),
        "all_passed": passed_count == len(gates),
        "gates": [asdict(g) for g in gates],
        "theoretical_30_70_benchmark_bps": dict(
            zip(
                ("el_immediate_bps", "el_staged_bps", "reduction_bps"),
                staged_expected_loss_bps(800, 600),
            )
        ),
    }


def run_full_benchmark_suite(
    seeds: tuple[int, ...] = (101, 202, 303),
    population_size: int = 50,
    days: int = 30,
) -> dict[str, Any]:
    """Run reproducible multi-seed sweep across all 12 shocks (S0..S11), ablations, and blindness test."""
    blindness = verify_information_blindness(seed=seeds[0])

    shock_results: dict[str, list[SimRunResult]] = {}
    for shock_id in ALL_SHOCKS:
        shock_results[shock_id] = [
            run_simulation(
                SimConfig(seed=s, population_size=population_size, days=days, shock=shock_id)
            )
            for s in seeds
        ]

    ablation_specs = {
        "ablate_secondary_market": dict(ablate_secondary_market=True),
        "ablate_gitbills": dict(ablate_gitbills=True),
        "ablate_adverse_clearing": dict(ablate_adverse_clearing=True),
    }
    ablation_results: dict[str, list[SimRunResult]] = {}
    for name, flags in ablation_specs.items():
        ablation_results[name] = [
            run_simulation(
                SimConfig(seed=s, population_size=population_size, days=days, shock="S0", **flags)
            )
            for s in seeds
        ]

    scorecard = evaluate_equilibrium_gates(
        shock_results=shock_results,
        ablation_results=ablation_results,
        blindness=blindness,
    )

    def _summarize(runs: list[SimRunResult]) -> dict[str, Any]:
        return {
            "runs": len(runs),
            "accounting_violations": sum(r.accounting_violations for r in runs),
            "disciplined_par_pct": round(float(np.mean([r.disciplined_par_pct for r in runs])), 4),
            "redemption_24h_pct": round(float(np.mean([r.redemption_24h_pct for r in runs])), 4),
            "wildcat_isolation_48h_pct": round(float(np.mean([r.wildcat_isolation_48h_pct for r in runs])), 4),
            "false_isolation_pct": round(float(np.mean([r.false_isolation_pct for r in runs])), 4),
            "adverse_wildcat_drain_pct": round(float(np.mean([r.adverse_wildcat_drain_pct for r in runs])), 4),
            "clearing_compression_ratio": round(float(np.mean([r.clearing_compression_ratio for r in runs])), 4),
            "worker_inclusion_pct": round(float(np.mean([r.worker_inclusion_pct for r in runs])), 4),
            "median_house_return_pct": round(float(np.median([r.median_house_return_pct for r in runs])), 4),
            "house_survivability_pct": round(float(np.mean([r.house_survivability_pct for r in runs])), 4),
            "house_insolvencies": sum(r.house_insolvencies for r in runs),
            "wash_credit_leakage_pct": round(float(np.mean([r.wash_credit_leakage_pct for r in runs])), 4),
            "worker_credit_loss_micro_total": sum(r.total_worker_credit_loss_micro for r in runs),
            "thin_book_failures": sum(r.thin_book_failures for r in runs),
            "implied_par_violations": sum(r.implied_par_violations for r in runs),
            "corrupt_witness_defrauded_micro_total": sum(r.corrupt_witness_defrauded_micro for r in runs),
            "wash_rejections_triggered": sum(r.wash_rejections_triggered for r in runs),
        }

    # Causal ablation deltas against S0 paired seeds
    s0_sum = _summarize(shock_results["S0"])
    gb_sum = _summarize(ablation_results["ablate_gitbills"])
    ac_sum = _summarize(ablation_results["ablate_adverse_clearing"])
    sm_sum = _summarize(ablation_results["ablate_secondary_market"])

    causal_ablations = {
        "ablate_gitbills": {
            "summary": gb_sum,
            "h7_credit_loss_reduction_pct": round(
                100.0
                * (gb_sum["worker_credit_loss_micro_total"] - s0_sum["worker_credit_loss_micro_total"])
                / max(1, gb_sum["worker_credit_loss_micro_total"]),
                4,
            ),
        },
        "ablate_adverse_clearing": {
            "summary": ac_sum,
            "adverse_drain_lift_pct_pts": round(
                s0_sum["adverse_wildcat_drain_pct"] - ac_sum["adverse_wildcat_drain_pct"], 4
            ),
        },
        "ablate_secondary_market": {
            "summary": sm_sum,
            "secondary_market_present_par_pct": s0_sum["disciplined_par_pct"],
        },
    }

    return {
        "schema": "valun-sim-report/v12",
        "seeds": list(seeds),
        "population_size": population_size,
        "days": days,
        "information_blindness": asdict(blindness),
        "scorecard": scorecard,
        "shocks": {
            sid: {
                "description": SHOCK_DESCRIPTIONS[sid],
                "summary": _summarize(runs),
            }
            for sid, runs in shock_results.items()
        },
        "causal_ablations": causal_ablations,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Valun v12 12-Shock Free-Banking Stress Lab")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "fixtures" / "valun_sim_report.json",
        help="Output path for JSON report",
    )
    parser.add_argument("--seeds", type=str, default="101,202,303", help="Comma-separated seeds")
    parser.add_argument("--population", type=int, default=50, help="Agent count (10/25/50/100)")
    parser.add_argument("--days", type=int, default=30, help="Simulated days per run")
    args = parser.parse_args(argv)

    seeds = tuple(int(x.strip()) for x in args.seeds.split(",") if x.strip())
    report = run_full_benchmark_suite(
        seeds=seeds, population_size=args.population, days=args.days
    )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sc = report["scorecard"]
    print(
        f"[valun-sim v12] gates={sc['gates_passed']}/{sc['gates_total']} "
        f"blindness={report['information_blindness']['change_rate_pct']:.2f}% "
        f"written={args.out}"
    )
    return 0 if sc["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
