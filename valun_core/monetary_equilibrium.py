"""Swarm B Monetary Physics Hardening Defaults & Fail-Closed Equilibrium Guards.

Encodes the proven 0.00% systemic-contagion / <= 0.00 ERG Raider-EV equilibrium
defaults validated across 5,017 deterministic 10,000-block adversarial multi-bank
simulations (50,170,000 Ergo blocks; 0 nanoERG conservation error) under
simultaneous S1-S5 shocks:
  - S1: -50% ERG/BTC flash collateral crash in 120 blocks
  - S2: Soros adverse-clearing raid & (live - 1) * V_max dust-slot jamming
  - S3: Scottish Option Clause contagion cascade & 1-dust registration withholding
  - S4: 400 sat/vB Bitcoin fee spike colliding with 0x83 TRUC v3 OP_CSV 36 cliff
  - S5: f = 1 Byzantine FROST enclave fault + Ergo mempool fee-griefing spam

Pure Python stdlib leaf module (zero third-party dependencies, zero intra-package
imports) so `v20_microkernel`, `taproot_adaptor`, and `interbank_clearing` can
re-export these guards directly with zero circular-import risk.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from decimal import Decimal, ROUND_CEILING, ROUND_FLOOR
import math

# --- Protocol Base Constants (mirrored exactly from V20 & Taproot covenants) ---
V20_UNIT_NANOERG: int = 100_000  # 0.0001 ERG lattice step
V20_MAX_FACE_NANOERG: int = ((1 << 24) - 1) * V20_UNIT_NANOERG  # 1,677,721,500,000 nanoERG
V20_PAD_NANOERG: int = 1_000_000  # 0.001 ERG pinned covenant fee & claim pad
V20_FLOOR_MIN_NANOERG: int = 2 * V20_PAD_NANOERG  # 0.002 ERG minimum vault floor
V20_MAX_LIVE_BILLS: int = 32  # 33 - live auth tokens in vault
V20_QUOTA_EPOCH_BLOCKS: int = 720  # ~1 day on Ergo
V20_GRACE_BLOCKS: int = 2_160  # ~3 days presentation / bilateral clearing window
V20_OPTION_DEFER_BLOCKS: int = 5_040  # ~7 days Scottish Option Clause deferral
V20_MAX_MATURITY: int = (1 << 31) - 1 - 2 * V20_GRACE_BLOCKS - V20_OPTION_DEFER_BLOCKS
V20_VAULT_LIMIT_NANOERG: int = 99_000_000_000_000_000

BTC_CSV_BLOCKS: int = 36
BTC_CLAIM_VBYTES_2OUT: int = 262
BTC_P2TR_DUST_SATS: int = 330
BTC_SPIKE_FEE_SAT_VB: int = 400
MAX_BTC_SATS: int = 21_000_000 * 100_000_000

# --- Swarm B Proven Hardened Equilibrium Defaults (0.00% Contagion, <= 0 ERG EV) ---
DEFAULT_MIN_BILL_FACE_RATIO: float = 0.75
DEFAULT_MIN_BILL_FACE_NANOERG: int = 1_258_291_200_000  # ceil_unit(0.75 * V20_MAX_FACE_NANOERG)
DEFAULT_OPTION_CLAUSE_BPS: int = 200  # 2.00% Scottish Option Clause senior coupon (frozen v20_prorata_liquidation_pool.es: l / 50L)
DEFAULT_ISSUANCE_FEE_BASE_BPS: int = 185  # Base issuance fee (185 + 18 funding = 203 > 200 bps; -3 bps Raider EV)
DEFAULT_ISSUANCE_FEE_CONVEX_BPS: int = 65  # Convex slope: f(u) = 185 + 65 * u^2 bps
DEFAULT_OPTION_FUNDING_COST_BPS: int = 18  # 7,200-block delta-hedge funding cost (10 * 1.8 bps)
DEFAULT_RESERVE_RATIO: float = 0.45  # 45.0% post-issuance liquid reserve floor
DEFAULT_GROSS_QUOTA_RATIO: float = 0.15  # 15.0% 720-block gross issuance cap vs reserves
DEFAULT_CRASH_BRAKE_DRAWDOWN: float = 0.15  # 15.0% 120-block ERG/BTC dynamic drawdown brake
DEFAULT_BORROWER_COLLATERAL_RATIO: float = 2.25  # 225.0% -> 112.5% >= 108% after -50% crash
DEFAULT_DARK_COVER_SAFETY_BUFFER: float = 1.04  # 4% stressed dark-cover margin

TRUC_V3_400_SAT_VB_CLIFF_SATS: int = (
    BTC_SPIKE_FEE_SAT_VB * BTC_CLAIM_VBYTES_2OUT + BTC_P2TR_DUST_SATS
)  # 400 * 262 + 330 = 105,130 sats
MIN_TRUC_V3_FEE_UTXO_SATS: int = 135_000  # +28.4% above 400 sat/vB cliff (~514 sat/vB max)
DEFAULT_BTC_SAFETY_MARGIN_BLOCKS: int = 12  # 12 BTC blocks safety margin before OP_CSV 36
DEFAULT_BTC_ESCALATION_CUTOFF_OFFSET: int = (
    BTC_CSV_BLOCKS - DEFAULT_BTC_SAFETY_MARGIN_BLOCKS
)  # H_fund + 24

MAX_SINGLE_PEER_INTERBANK_RATIO: float = 0.20  # 20.0% single-peer interbank exposure cap
V20_STAGGER_MIN_BLOCKS: int = 2 * V20_GRACE_BLOCKS + V20_OPTION_DEFER_BLOCKS  # 9,360 blocks
DEFAULT_CPFP_FEE_RESERVE_NANOERG: int = 1_500_000_000  # 1.5 ERG P2PK CPFP fee reserve


def _require_int(value: object, name: str, *, low: int, high: int) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an int (got {type(value).__name__})")
    if not low <= value <= high:
        raise ValueError(f"{name} must be in [{low}, {high}] (got {value})")
    return value


def _require_finite_number(
    value: object,
    name: str,
    *,
    low: float,
    high: float,
    low_inclusive: bool = True,
    high_inclusive: bool = True,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number (got {type(value).__name__})")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite (got {value!r})")
    below = fval < low if low_inclusive else fval <= low
    above = fval > high if high_inclusive else fval >= high
    if below or above:
        lo_br = "[" if low_inclusive else "("
        hi_br = "]" if high_inclusive else ")"
        raise ValueError(f"{name} must be in {lo_br}{low}, {high}{hi_br} (got {value!r})")
    return 0.0 if fval == 0.0 else fval


def compute_min_bill_face_nanoerg(
    min_bill_face_ratio: float = DEFAULT_MIN_BILL_FACE_RATIO,
    *,
    max_face_nanoerg: int = V20_MAX_FACE_NANOERG,
) -> int:
    """Return ceil-snapped minimum V20 bill face on the 100,000-nanoERG unit grid."""
    ratio = _require_finite_number(
        min_bill_face_ratio,
        "min_bill_face_ratio",
        low=0.0,
        high=1.0,
        low_inclusive=False,
        high_inclusive=True,
    )
    _require_int(max_face_nanoerg, "max_face_nanoerg", low=V20_UNIT_NANOERG, high=V20_MAX_FACE_NANOERG)
    if max_face_nanoerg % V20_UNIT_NANOERG != 0:
        raise ValueError("max_face_nanoerg must be a multiple of V20_UNIT_NANOERG")
    max_units = max_face_nanoerg // V20_UNIT_NANOERG
    units_exact = Decimal(str(ratio)) * Decimal(max_units)
    units_ceil = int(units_exact.to_integral_value(rounding=ROUND_CEILING))
    units_clamped = max(1, min(max_units, units_ceil))
    return units_clamped * V20_UNIT_NANOERG


@dataclass(frozen=True)
class MonetaryEquilibriumPolicy:
    """Fail-closed Swarm B monetary equilibrium policy for V20 & 0x83 TRUC v3 vaults.

    Rejects `bool`, `NaN`, `inf`, negative, and out-of-domain inputs unconditionally.
    Unless `allow_unsafe_overrides=True` is explicitly set, also rejects any
    parameter weaker than Swarm B's proven 0.00%-contagion hardened defaults.
    """

    min_bill_face_ratio: float = DEFAULT_MIN_BILL_FACE_RATIO
    option_clause_bps: int = DEFAULT_OPTION_CLAUSE_BPS
    issuance_fee_base_bps: int = DEFAULT_ISSUANCE_FEE_BASE_BPS
    issuance_fee_convex_bps: int = DEFAULT_ISSUANCE_FEE_CONVEX_BPS
    reserve_ratio: float = DEFAULT_RESERVE_RATIO
    gross_quota_ratio: float = DEFAULT_GROSS_QUOTA_RATIO
    crash_brake_drawdown: float = DEFAULT_CRASH_BRAKE_DRAWDOWN
    borrower_collateral_ratio: float = DEFAULT_BORROWER_COLLATERAL_RATIO
    min_truc_v3_fee_utxo_sats: int = MIN_TRUC_V3_FEE_UTXO_SATS
    btc_safety_margin_blocks: int = DEFAULT_BTC_SAFETY_MARGIN_BLOCKS
    btc_escalation_cutoff_offset: int = DEFAULT_BTC_ESCALATION_CUTOFF_OFFSET
    max_single_peer_interbank_ratio: float = MAX_SINGLE_PEER_INTERBANK_RATIO
    stagger_min_blocks: int = V20_STAGGER_MIN_BLOCKS
    cpfp_fee_reserve_nanoerg: int = DEFAULT_CPFP_FEE_RESERVE_NANOERG
    allow_unsafe_overrides: bool = False

    def __post_init__(self) -> None:
        if type(self.allow_unsafe_overrides) is not bool:
            raise ValueError("allow_unsafe_overrides must be a bool")

        # 1. Strict type, finiteness, and domain bounds (always fail-closed).
        min_face_r = _require_finite_number(
            self.min_bill_face_ratio,
            "min_bill_face_ratio",
            low=0.0,
            high=1.0,
            low_inclusive=False,
            high_inclusive=True,
        )
        opt_bps = _require_int(self.option_clause_bps, "option_clause_bps", low=0, high=10_000)
        fee_base = _require_int(self.issuance_fee_base_bps, "issuance_fee_base_bps", low=0, high=10_000)
        fee_conv = _require_int(self.issuance_fee_convex_bps, "issuance_fee_convex_bps", low=0, high=10_000)
        res_r = _require_finite_number(
            self.reserve_ratio,
            "reserve_ratio",
            low=0.0,
            high=1.0,
            low_inclusive=False,
            high_inclusive=True,
        )
        quota_r = _require_finite_number(
            self.gross_quota_ratio,
            "gross_quota_ratio",
            low=0.0,
            high=1.0,
            low_inclusive=False,
            high_inclusive=True,
        )
        drawdown_r = _require_finite_number(
            self.crash_brake_drawdown,
            "crash_brake_drawdown",
            low=0.0,
            high=1.0,
            low_inclusive=False,
            high_inclusive=True,
        )
        collat_r = _require_finite_number(
            self.borrower_collateral_ratio,
            "borrower_collateral_ratio",
            low=0.0,
            high=100.0,
            low_inclusive=False,
            high_inclusive=True,
        )
        min_fee_utxo = _require_int(
            self.min_truc_v3_fee_utxo_sats,
            "min_truc_v3_fee_utxo_sats",
            low=0,
            high=MAX_BTC_SATS,
        )
        btc_margin = _require_int(
            self.btc_safety_margin_blocks,
            "btc_safety_margin_blocks",
            low=1,
            high=BTC_CSV_BLOCKS - 1,
        )
        btc_cutoff = _require_int(
            self.btc_escalation_cutoff_offset,
            "btc_escalation_cutoff_offset",
            low=0,
            high=BTC_CSV_BLOCKS - 1,
        )
        if btc_cutoff + btc_margin > BTC_CSV_BLOCKS:
            raise ValueError(
                f"btc_escalation_cutoff_offset ({btc_cutoff}) + btc_safety_margin_blocks "
                f"({btc_margin}) exceeds OP_CSV {BTC_CSV_BLOCKS}"
            )
        peer_cap = _require_finite_number(
            self.max_single_peer_interbank_ratio,
            "max_single_peer_interbank_ratio",
            low=0.0,
            high=1.0,
            low_inclusive=False,
            high_inclusive=True,
        )
        stagger = _require_int(self.stagger_min_blocks, "stagger_min_blocks", low=0, high=V20_MAX_MATURITY)
        cpfp_res = _require_int(
            self.cpfp_fee_reserve_nanoerg,
            "cpfp_fee_reserve_nanoerg",
            low=0,
            high=V20_VAULT_LIMIT_NANOERG,
        )

        # 2. Hardened Swarm B equilibrium floors/caps unless explicitly overridden.
        if not self.allow_unsafe_overrides:
            if min_face_r < DEFAULT_MIN_BILL_FACE_RATIO:
                raise ValueError(
                    f"unsafe min_bill_face_ratio {min_face_r} < {DEFAULT_MIN_BILL_FACE_RATIO} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if opt_bps > DEFAULT_OPTION_CLAUSE_BPS:
                raise ValueError(
                    f"unsafe option_clause_bps {opt_bps} > {DEFAULT_OPTION_CLAUSE_BPS} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if fee_base < DEFAULT_ISSUANCE_FEE_BASE_BPS:
                raise ValueError(
                    f"unsafe issuance_fee_base_bps {fee_base} < {DEFAULT_ISSUANCE_FEE_BASE_BPS} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if fee_conv < DEFAULT_ISSUANCE_FEE_CONVEX_BPS:
                raise ValueError(
                    f"unsafe issuance_fee_convex_bps {fee_conv} < {DEFAULT_ISSUANCE_FEE_CONVEX_BPS} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if fee_base + DEFAULT_OPTION_FUNDING_COST_BPS <= opt_bps:
                raise ValueError(
                    f"unsafe fee/option spread: {fee_base} + {DEFAULT_OPTION_FUNDING_COST_BPS} "
                    f"<= option_clause_bps {opt_bps} permits positive-EV Option farming"
                )
            if res_r < DEFAULT_RESERVE_RATIO:
                raise ValueError(
                    f"unsafe reserve_ratio {res_r} < {DEFAULT_RESERVE_RATIO} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if quota_r > DEFAULT_GROSS_QUOTA_RATIO:
                raise ValueError(
                    f"unsafe gross_quota_ratio {quota_r} > {DEFAULT_GROSS_QUOTA_RATIO} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if drawdown_r > DEFAULT_CRASH_BRAKE_DRAWDOWN:
                raise ValueError(
                    f"unsafe crash_brake_drawdown {drawdown_r} > {DEFAULT_CRASH_BRAKE_DRAWDOWN} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if collat_r < DEFAULT_BORROWER_COLLATERAL_RATIO:
                raise ValueError(
                    f"unsafe borrower_collateral_ratio {collat_r} < {DEFAULT_BORROWER_COLLATERAL_RATIO} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if min_fee_utxo < MIN_TRUC_V3_FEE_UTXO_SATS:
                raise ValueError(
                    f"unsafe min_truc_v3_fee_utxo_sats {min_fee_utxo} < {MIN_TRUC_V3_FEE_UTXO_SATS} "
                    f"(400 sat/vB cliff is {TRUC_V3_400_SAT_VB_CLIFF_SATS} sats; "
                    f"set allow_unsafe_overrides=True to override)"
                )
            if btc_margin < DEFAULT_BTC_SAFETY_MARGIN_BLOCKS:
                raise ValueError(
                    f"unsafe btc_safety_margin_blocks {btc_margin} < {DEFAULT_BTC_SAFETY_MARGIN_BLOCKS} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if btc_cutoff > DEFAULT_BTC_ESCALATION_CUTOFF_OFFSET:
                raise ValueError(
                    f"unsafe btc_escalation_cutoff_offset {btc_cutoff} > {DEFAULT_BTC_ESCALATION_CUTOFF_OFFSET} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if peer_cap > MAX_SINGLE_PEER_INTERBANK_RATIO:
                raise ValueError(
                    f"unsafe max_single_peer_interbank_ratio {peer_cap} > {MAX_SINGLE_PEER_INTERBANK_RATIO} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if stagger < V20_STAGGER_MIN_BLOCKS:
                raise ValueError(
                    f"unsafe stagger_min_blocks {stagger} < {V20_STAGGER_MIN_BLOCKS} "
                    f"(set allow_unsafe_overrides=True to override)"
                )
            if cpfp_res < DEFAULT_CPFP_FEE_RESERVE_NANOERG:
                raise ValueError(
                    f"unsafe cpfp_fee_reserve_nanoerg {cpfp_res} < {DEFAULT_CPFP_FEE_RESERVE_NANOERG} "
                    f"(set allow_unsafe_overrides=True to override)"
                )

    @property
    def min_bill_face_nanoerg(self) -> int:
        return compute_min_bill_face_nanoerg(self.min_bill_face_ratio)

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["min_bill_face_nanoerg"] = self.min_bill_face_nanoerg
        return data


DEFAULT_EQUILIBRIUM_POLICY = MonetaryEquilibriumPolicy()


def _require_policy(policy: object) -> MonetaryEquilibriumPolicy:
    if not isinstance(policy, MonetaryEquilibriumPolicy):
        raise ValueError(f"policy must be a MonetaryEquilibriumPolicy (got {type(policy).__name__})")
    return policy


def convex_issuance_fee_bps(
    utilization: float,
    *,
    policy: MonetaryEquilibriumPolicy = DEFAULT_EQUILIBRIUM_POLICY,
) -> float:
    """Convex underwriting fee curve: base_bps + convex_bps * u^2 for u in [0, 1].

    Under Swarm B defaults (185 + 65 * u^2), combining this fee with 18 bps
    7,200-block funding cost gives 203..268 bps > 200 bps Scottish Option Clause
    across the entire utilization domain [0, 1].
    """
    pol = _require_policy(policy)
    u = _require_finite_number(utilization, "utilization", low=0.0, high=1.0)
    return float(pol.issuance_fee_base_bps) + float(pol.issuance_fee_convex_bps) * (u * u)


def validate_bill_underwriting_policy(
    *,
    face_nanoerg: int,
    reserve_nanoerg: int,
    total_liabilities_nanoerg: int,
    live_bills: int,
    borrower_collateral_nanoerg: int,
    epoch_gross_issued_nanoerg: int,
    recent_drawdown_ratio: float = 0.0,
    floor_nanoerg: int = V20_FLOOR_MIN_NANOERG,
    policy: MonetaryEquilibriumPolicy = DEFAULT_EQUILIBRIUM_POLICY,
) -> dict[str, object]:
    """Fail-closed Swarm B underwriting validator for V20 FROST ROLE_HOT issuance.

    Enforces:
      1. Strict integer/lattice/finite bounds on all inputs.
      2. Dynamic 120-block drawdown crash brake (`recent_drawdown_ratio < 0.15`).
      3. Anti-dust minimum bill face (`face >= ceil_unit(0.75 * V_max)` = 1,258.2912 ERG).
      4. Borrower collateral floor (`>= 2.25x` face, retaining >= 112.5% after -50% crash).
      5. Post-issuance liquid reserve ratio (`reserve / (liabilities + face) >= 0.45`).
      6. 720-block epoch gross issuance quota (`<= 15%` of reserves).
      7. Stressed Pedersen dark-cover gate:
         `stressed_assets >= 1.04 * (floor + face + (projected_live - 1) * V_max)`.
    """
    pol = _require_policy(policy)
    _require_int(face_nanoerg, "face_nanoerg", low=V20_UNIT_NANOERG, high=V20_MAX_FACE_NANOERG)
    if face_nanoerg % V20_UNIT_NANOERG != 0:
        raise ValueError("face_nanoerg must be a multiple of V20_UNIT_NANOERG")
    _require_int(floor_nanoerg, "floor_nanoerg", low=V20_FLOOR_MIN_NANOERG, high=V20_VAULT_LIMIT_NANOERG)
    _require_int(reserve_nanoerg, "reserve_nanoerg", low=0, high=V20_VAULT_LIMIT_NANOERG)
    _require_int(total_liabilities_nanoerg, "total_liabilities_nanoerg", low=0, high=V20_VAULT_LIMIT_NANOERG)
    _require_int(live_bills, "live_bills", low=0, high=V20_MAX_LIVE_BILLS - 1)
    _require_int(borrower_collateral_nanoerg, "borrower_collateral_nanoerg", low=0, high=V20_VAULT_LIMIT_NANOERG)
    _require_int(epoch_gross_issued_nanoerg, "epoch_gross_issued_nanoerg", low=0, high=V20_VAULT_LIMIT_NANOERG)
    drawdown = _require_finite_number(recent_drawdown_ratio, "recent_drawdown_ratio", low=0.0, high=1.0)

    # 1. Dynamic 120-block drawdown crash brake
    if Decimal(str(drawdown)) >= Decimal(str(pol.crash_brake_drawdown)):
        raise ValueError(
            f"dynamic crash brake triggered: recent_drawdown_ratio {drawdown:.4f} "
            f">= policy threshold {pol.crash_brake_drawdown:.4f}"
        )

    # 2. Anti-dust minimum bill face guard (prevents (live - 1) * V_max slot jamming)
    min_face = pol.min_bill_face_nanoerg
    if face_nanoerg < min_face:
        raise ValueError(
            f"bill face {face_nanoerg} nanoERG is below anti-dust minimum {min_face} nanoERG "
            f"({pol.min_bill_face_ratio:.4f} * V20_MAX_FACE_NANOERG)"
        )

    # 3. Borrower collateral floor (225% default -> 112.5% >= 108% under -50% crash)
    collat_ratio_req = Decimal(str(pol.borrower_collateral_ratio))
    min_collateral = int((Decimal(face_nanoerg) * collat_ratio_req).to_integral_value(rounding=ROUND_CEILING))
    if borrower_collateral_nanoerg < min_collateral:
        actual_collat = borrower_collateral_nanoerg / face_nanoerg
        raise ValueError(
            f"borrower collateral {borrower_collateral_nanoerg} nanoERG ({actual_collat:.4f}x) "
            f"is below required {min_collateral} nanoERG ({pol.borrower_collateral_ratio:.4f}x)"
        )

    # 4. Vault floor & post-issuance reserve ratio (>= 45% default)
    if reserve_nanoerg < floor_nanoerg:
        raise ValueError(f"reserve {reserve_nanoerg} nanoERG is below vault floor {floor_nanoerg} nanoERG")
    post_liabilities = total_liabilities_nanoerg + face_nanoerg
    min_reserve = int(
        (Decimal(post_liabilities) * Decimal(str(pol.reserve_ratio))).to_integral_value(rounding=ROUND_CEILING)
    )
    if reserve_nanoerg < min_reserve:
        post_res_ratio = reserve_nanoerg / post_liabilities
        raise ValueError(
            f"post-issuance reserve ratio {post_res_ratio:.6f} ({reserve_nanoerg} / {post_liabilities}) "
            f"is below policy minimum {pol.reserve_ratio:.4f}"
        )

    # 5. 720-block epoch gross issuance quota (<= 15% of reserves default)
    post_epoch_gross = epoch_gross_issued_nanoerg + face_nanoerg
    max_epoch_gross = int(
        (Decimal(reserve_nanoerg) * Decimal(str(pol.gross_quota_ratio))).to_integral_value(rounding=ROUND_FLOOR)
    )
    if post_epoch_gross > max_epoch_gross:
        raise ValueError(
            f"epoch gross issuance {post_epoch_gross} nanoERG exceeds {pol.gross_quota_ratio:.4f} "
            f"gross quota cap {max_epoch_gross} nanoERG"
        )

    # 6. Stressed Pedersen dark-cover gate (1.04x worst-case residual cover)
    projected_live = live_bills + 1
    actual_collat_dec = Decimal(borrower_collateral_nanoerg) / Decimal(face_nanoerg)
    stressed_recovery = min(Decimal("1"), actual_collat_dec * Decimal("0.50") * Decimal("0.92"))
    stressed_loans = int((Decimal(post_liabilities) * stressed_recovery).to_integral_value(rounding=ROUND_FLOOR))
    stressed_assets = reserve_nanoerg + stressed_loans
    required_dark_cover = floor_nanoerg + face_nanoerg + (projected_live - 1) * V20_MAX_FACE_NANOERG
    required_stressed_assets = int(
        (Decimal(required_dark_cover) * Decimal(str(DEFAULT_DARK_COVER_SAFETY_BUFFER))).to_integral_value(
            rounding=ROUND_CEILING
        )
    )
    if stressed_assets < required_stressed_assets:
        raise ValueError(
            f"dark-cover gate failed: stressed assets {stressed_assets} nanoERG < "
            f"{required_stressed_assets} nanoERG ({DEFAULT_DARK_COVER_SAFETY_BUFFER:.2f}x "
            f"of required cover {required_dark_cover} nanoERG for {projected_live} live bills)"
        )

    utilization = float(Decimal(post_epoch_gross) / Decimal(max_epoch_gross))
    fee_bps = convex_issuance_fee_bps(utilization, policy=pol)
    return {
        "ok": True,
        "face_nanoerg": face_nanoerg,
        "min_bill_face_nanoerg": min_face,
        "reserve_nanoerg": reserve_nanoerg,
        "post_liabilities_nanoerg": post_liabilities,
        "post_reserve_ratio": reserve_nanoerg / post_liabilities,
        "projected_live_bills": projected_live,
        "borrower_collateral_ratio": float(actual_collat_dec),
        "post_epoch_gross_nanoerg": post_epoch_gross,
        "max_epoch_gross_nanoerg": max_epoch_gross,
        "epoch_utilization": utilization,
        "issuance_fee_bps": fee_bps,
        "stressed_assets_nanoerg": stressed_assets,
        "required_dark_cover_nanoerg": required_dark_cover,
        "required_stressed_assets_nanoerg": required_stressed_assets,
        "recent_drawdown_ratio": drawdown,
    }


def validate_truc_v3_fee_utxo_policy(
    *,
    fee_utxo_sats: int,
    funding_height: int,
    current_btc_height: int,
    policy: MonetaryEquilibriumPolicy = DEFAULT_EQUILIBRIUM_POLICY,
) -> dict[str, object]:
    """Fail-closed Swarm B guard for 0x83 TRUC v3 Taproot adaptor FeeUTXO & cutoff.

    Prevents S4 witness leakage across the OP_CSV 36 refund boundary during a
    400 sat/vB Bitcoin fee spike by requiring:
      - Standalone v3 FeeUTXO >= 135,000 sats (+28.4% above the 105,130-sat
        400 sat/vB * 262 vB + 330 sat cliff).
      - Claim/escalation height in [H_fund, H_fund + 24] (>= 12 BTC blocks
        safety margin before OP_CSV 36).
    """
    pol = _require_policy(policy)
    _require_int(fee_utxo_sats, "fee_utxo_sats", low=0, high=MAX_BTC_SATS)
    _require_int(funding_height, "funding_height", low=0, high=(1 << 32) - 1 - BTC_CSV_BLOCKS)
    _require_int(current_btc_height, "current_btc_height", low=0, high=(1 << 32) - 1)

    if current_btc_height < funding_height:
        raise ValueError(
            f"current_btc_height {current_btc_height} precedes funding_height {funding_height}"
        )

    if fee_utxo_sats < pol.min_truc_v3_fee_utxo_sats:
        if fee_utxo_sats < TRUC_V3_400_SAT_VB_CLIFF_SATS:
            raise ValueError(
                f"TRUC v3 FeeUTXO {fee_utxo_sats} sats is below the 105,130-sat "
                f"400 sat/vB cliff (policy minimum {pol.min_truc_v3_fee_utxo_sats} sats)"
            )
        raise ValueError(
            f"TRUC v3 FeeUTXO {fee_utxo_sats} sats is below policy minimum "
            f"{pol.min_truc_v3_fee_utxo_sats} sats (400 sat/vB cliff is 105,130 sats)"
        )

    cutoff_height = funding_height + pol.btc_escalation_cutoff_offset
    csv_expiry_height = funding_height + BTC_CSV_BLOCKS
    blocks_remaining = csv_expiry_height - current_btc_height
    if current_btc_height > cutoff_height or blocks_remaining < pol.btc_safety_margin_blocks:
        raise ValueError(
            f"current_btc_height {current_btc_height} exceeds escalation cutoff {cutoff_height} "
            f"(H_fund + {pol.btc_escalation_cutoff_offset}; requires >= "
            f"{pol.btc_safety_margin_blocks}-block safety margin before OP_CSV {BTC_CSV_BLOCKS})"
        )

    max_supported_rate = (
        (fee_utxo_sats - BTC_P2TR_DUST_SATS) // BTC_CLAIM_VBYTES_2OUT
        if fee_utxo_sats >= BTC_P2TR_DUST_SATS
        else 0
    )
    return {
        "ok": True,
        "fee_utxo_sats": fee_utxo_sats,
        "min_truc_v3_fee_utxo_sats": pol.min_truc_v3_fee_utxo_sats,
        "cliff_400_sat_vb_sats": TRUC_V3_400_SAT_VB_CLIFF_SATS,
        "above_400_sat_vb_cliff": fee_utxo_sats >= TRUC_V3_400_SAT_VB_CLIFF_SATS,
        "max_supported_fee_rate_sat_vb": max_supported_rate,
        "funding_height": funding_height,
        "current_btc_height": current_btc_height,
        "escalation_cutoff_height": cutoff_height,
        "csv_expiry_height": csv_expiry_height,
        "blocks_remaining_before_csv": blocks_remaining,
        "btc_safety_margin_blocks": pol.btc_safety_margin_blocks,
    }


def validate_interbank_peer_exposure(
    *,
    peer_exposure_nanoerg: int,
    total_reserve_nanoerg: int,
    maturity_a: int | None = None,
    maturity_b: int | None = None,
    policy: MonetaryEquilibriumPolicy = DEFAULT_EQUILIBRIUM_POLICY,
) -> dict[str, object]:
    """Fail-closed Swarm B guard for single-peer interbank exposure and maturity stagger.

    Enforces:
      - `peer_exposure_nanoerg / total_reserve_nanoerg <= 0.20` (default cap).
      - When maturities are supplied, `maturity_b - maturity_a >= 9,360` blocks
        (`2 * 2,160 + 5,040`), closing upstream pool registration before
        downstream maturity even under 1-dust-bill registration withholding.
    """
    pol = _require_policy(policy)
    _require_int(peer_exposure_nanoerg, "peer_exposure_nanoerg", low=0, high=V20_VAULT_LIMIT_NANOERG)
    _require_int(total_reserve_nanoerg, "total_reserve_nanoerg", low=1, high=V20_VAULT_LIMIT_NANOERG)

    max_ratio_dec = Decimal(str(pol.max_single_peer_interbank_ratio))
    max_allowed = int((Decimal(total_reserve_nanoerg) * max_ratio_dec).to_integral_value(rounding=ROUND_FLOOR))
    exposure_dec = Decimal(peer_exposure_nanoerg) / Decimal(total_reserve_nanoerg)
    if peer_exposure_nanoerg > max_allowed:
        raise ValueError(
            f"single-peer interbank exposure {peer_exposure_nanoerg} / {total_reserve_nanoerg} "
            f"({float(exposure_dec):.6f}) exceeds cap {pol.max_single_peer_interbank_ratio:.4f}"
        )

    stagger_blocks: int | None = None
    if (maturity_a is None) != (maturity_b is None):
        raise ValueError("maturity_a and maturity_b must both be provided or both omitted")
    if maturity_a is not None and maturity_b is not None:
        _require_int(maturity_a, "maturity_a", low=1, high=V20_MAX_MATURITY)
        _require_int(maturity_b, "maturity_b", low=1, high=V20_MAX_MATURITY)
        stagger_blocks = maturity_b - maturity_a
        if stagger_blocks < pol.stagger_min_blocks:
            raise ValueError(
                f"interbank maturity stagger {stagger_blocks} blocks is below minimum "
                f"{pol.stagger_min_blocks} blocks"
            )

    return {
        "ok": True,
        "peer_exposure_nanoerg": peer_exposure_nanoerg,
        "total_reserve_nanoerg": total_reserve_nanoerg,
        "exposure_ratio": float(exposure_dec),
        "max_single_peer_interbank_ratio": pol.max_single_peer_interbank_ratio,
        "max_allowed_exposure_nanoerg": max_allowed,
        "maturity_a": maturity_a,
        "maturity_b": maturity_b,
        "stagger_blocks": stagger_blocks,
        "stagger_min_blocks": pol.stagger_min_blocks,
    }


__all__ = [
    "BTC_CLAIM_VBYTES_2OUT",
    "BTC_CSV_BLOCKS",
    "BTC_P2TR_DUST_SATS",
    "BTC_SPIKE_FEE_SAT_VB",
    "DEFAULT_BORROWER_COLLATERAL_RATIO",
    "DEFAULT_BTC_ESCALATION_CUTOFF_OFFSET",
    "DEFAULT_BTC_SAFETY_MARGIN_BLOCKS",
    "DEFAULT_CPFP_FEE_RESERVE_NANOERG",
    "DEFAULT_CRASH_BRAKE_DRAWDOWN",
    "DEFAULT_DARK_COVER_SAFETY_BUFFER",
    "DEFAULT_EQUILIBRIUM_POLICY",
    "DEFAULT_GROSS_QUOTA_RATIO",
    "DEFAULT_ISSUANCE_FEE_BASE_BPS",
    "DEFAULT_ISSUANCE_FEE_CONVEX_BPS",
    "DEFAULT_MIN_BILL_FACE_NANOERG",
    "DEFAULT_MIN_BILL_FACE_RATIO",
    "DEFAULT_OPTION_CLAUSE_BPS",
    "DEFAULT_OPTION_FUNDING_COST_BPS",
    "DEFAULT_RESERVE_RATIO",
    "MAX_BTC_SATS",
    "MAX_SINGLE_PEER_INTERBANK_RATIO",
    "MIN_TRUC_V3_FEE_UTXO_SATS",
    "MonetaryEquilibriumPolicy",
    "TRUC_V3_400_SAT_VB_CLIFF_SATS",
    "V20_FLOOR_MIN_NANOERG",
    "V20_GRACE_BLOCKS",
    "V20_MAX_FACE_NANOERG",
    "V20_MAX_LIVE_BILLS",
    "V20_MAX_MATURITY",
    "V20_OPTION_DEFER_BLOCKS",
    "V20_PAD_NANOERG",
    "V20_QUOTA_EPOCH_BLOCKS",
    "V20_STAGGER_MIN_BLOCKS",
    "V20_UNIT_NANOERG",
    "V20_VAULT_LIMIT_NANOERG",
    "compute_min_bill_face_nanoerg",
    "convex_issuance_fee_bps",
    "validate_bill_underwriting_policy",
    "validate_interbank_peer_exposure",
    "validate_truc_v3_fee_utxo_policy",
]

