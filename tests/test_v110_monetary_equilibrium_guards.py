"""Tests for Swarm B Monetary Physics Hardening Defaults & Fail-Closed Equilibrium Guards."""

from __future__ import annotations

import ast
import math
from pathlib import Path
import sys

import pytest

from valun_core import interbank_clearing as pair
from valun_core import monetary_equilibrium as eq
from valun_core import taproot_adaptor as adaptor
from valun_core import v20_microkernel as kernel

REPO_ROOT = Path(__file__).resolve().parents[1]
ERG = 1_000_000_000
FLOOR = eq.V20_FLOOR_MIN_NANOERG
V_MAX = eq.V20_MAX_FACE_NANOERG
MIN_FACE = eq.DEFAULT_MIN_BILL_FACE_NANOERG


def _valid_underwriting_kwargs(**overrides) -> dict:
    # Realistic hardened bank: 10 existing 1,500 ERG bills, issuing 11th at MIN_FACE (~1,258.29 ERG),
    # 12,000 ERG reserve (ratio = 12,000 / 16,258.29 = 73.8% >= 45%, 15% quota = 1,800 ERG >= MIN_FACE).
    face = overrides.get("face_nanoerg", MIN_FACE)
    base = {
        "face_nanoerg": MIN_FACE,
        "reserve_nanoerg": 12_000 * ERG,
        "total_liabilities_nanoerg": 10 * 1_500 * ERG,
        "live_bills": 10,
        "borrower_collateral_nanoerg": (
            (face * 9 + 3) // 4 if type(face) is int and face > 0 else (MIN_FACE * 9) // 4
        ),
        "epoch_gross_issued_nanoerg": 0,
        "recent_drawdown_ratio": 0.0,
        "floor_nanoerg": FLOOR,
    }
    base.update(overrides)
    return base


def test_canonical_swarm_b_defaults_and_protocol_alignment():
    assert eq.DEFAULT_MIN_BILL_FACE_RATIO == 0.75
    assert eq.DEFAULT_MIN_BILL_FACE_NANOERG == 1_258_291_200_000
    assert eq.compute_min_bill_face_nanoerg(0.75) == 1_258_291_200_000
    assert eq.DEFAULT_MIN_BILL_FACE_NANOERG % eq.V20_UNIT_NANOERG == 0
    # Verify strict unit-grid ceiling: >= 0.75 * V_max, and 1 lattice unit below is < 0.75 * V_max.
    assert eq.DEFAULT_MIN_BILL_FACE_NANOERG * 4 >= 3 * eq.V20_MAX_FACE_NANOERG
    assert (eq.DEFAULT_MIN_BILL_FACE_NANOERG - eq.V20_UNIT_NANOERG) * 4 < 3 * eq.V20_MAX_FACE_NANOERG

    assert eq.DEFAULT_OPTION_CLAUSE_BPS == 200
    assert eq.DEFAULT_ISSUANCE_FEE_BASE_BPS == 185
    assert eq.DEFAULT_ISSUANCE_FEE_CONVEX_BPS == 65
    assert eq.DEFAULT_OPTION_FUNDING_COST_BPS == 18
    assert eq.DEFAULT_RESERVE_RATIO == 0.45
    assert eq.DEFAULT_GROSS_QUOTA_RATIO == 0.15
    assert eq.DEFAULT_CRASH_BRAKE_DRAWDOWN == 0.15
    assert eq.DEFAULT_BORROWER_COLLATERAL_RATIO == 2.25
    assert eq.TRUC_V3_400_SAT_VB_CLIFF_SATS == 105_130
    assert eq.TRUC_V3_400_SAT_VB_CLIFF_SATS == 400 * adaptor.CLAIM_VBYTES_2OUT + adaptor.P2TR_DUST_SATS
    assert eq.MIN_TRUC_V3_FEE_UTXO_SATS == 135_000
    assert eq.DEFAULT_BTC_SAFETY_MARGIN_BLOCKS == 12
    assert eq.DEFAULT_BTC_ESCALATION_CUTOFF_OFFSET == 24
    assert eq.MAX_SINGLE_PEER_INTERBANK_RATIO == 0.20
    assert eq.V20_STAGGER_MIN_BLOCKS == 9_360
    assert eq.DEFAULT_CPFP_FEE_RESERVE_NANOERG == 1_500_000_000

    # Cross-check exact alignment with existing protocol modules.
    assert eq.V20_UNIT_NANOERG == kernel.V20_UNIT_NANOERG
    assert eq.V20_MAX_FACE_NANOERG == kernel.V20_MAX_FACE_NANOERG
    assert eq.V20_PAD_NANOERG == kernel.V20_PAD
    assert eq.V20_GRACE_BLOCKS == kernel.V20_GRACE_BLOCKS
    assert eq.V20_OPTION_DEFER_BLOCKS == kernel.V20_OPTION_DEFER_BLOCKS
    assert eq.V20_QUOTA_EPOCH_BLOCKS == kernel.V20_QUOTA_EPOCH_BLOCKS
    assert eq.V20_MAX_MATURITY == kernel.V20_MAX_MATURITY
    assert eq.V20_VAULT_LIMIT_NANOERG == kernel.V20_VAULT_LIMIT
    assert eq.BTC_CSV_BLOCKS == adaptor.CSV_BLOCKS
    assert eq.BTC_CLAIM_VBYTES_2OUT == adaptor.CLAIM_VBYTES_2OUT
    assert eq.BTC_P2TR_DUST_SATS == adaptor.P2TR_DUST_SATS
    assert eq.MAX_BTC_SATS == adaptor.MAX_MONEY
    assert eq.V20_STAGGER_MIN_BLOCKS == pair.V20_STAGGER_MIN_BLOCKS
    assert pair.MAX_SINGLE_PEER_INTERBANK_RATIO == 0.20
    assert pair.validate_interbank_peer_exposure is eq.validate_interbank_peer_exposure

    pol = eq.DEFAULT_EQUILIBRIUM_POLICY
    assert pol.min_bill_face_nanoerg == 1_258_291_200_000
    assert pol.to_dict()["min_bill_face_nanoerg"] == 1_258_291_200_000


def test_dust_bill_issuance_blocked_and_valid_large_bills_pass():
    # Dust attempts below 0.75 * V_max must fail closed by default.
    dust_074 = (int(0.74 * V_MAX) // eq.V20_UNIT_NANOERG) * eq.V20_UNIT_NANOERG
    for dust_face in (
        eq.V20_UNIT_NANOERG,  # 0.0001 ERG
        100 * ERG,  # 100 ERG
        dust_074,  # 0.74 * V_max
        MIN_FACE - eq.V20_UNIT_NANOERG,  # 1 lattice step below 0.75 * V_max
    ):
        with pytest.raises(ValueError, match="anti-dust"):
            eq.validate_bill_underwriting_policy(**_valid_underwriting_kwargs(face_nanoerg=dust_face))

    # Off-grid face fails closed.
    with pytest.raises(ValueError, match="multiple of V20_UNIT_NANOERG"):
        eq.validate_bill_underwriting_policy(**_valid_underwriting_kwargs(face_nanoerg=MIN_FACE + 1))

    # Exact minimum (0.75 * V_max ceiling) and full V_max pass with adequate reserve/collateral/quota.
    res_min = eq.validate_bill_underwriting_policy(**_valid_underwriting_kwargs(face_nanoerg=MIN_FACE))
    assert res_min["ok"] is True
    assert res_min["face_nanoerg"] == MIN_FACE
    assert res_min["projected_live_bills"] == 11
    assert res_min["issuance_fee_bps"] > eq.DEFAULT_ISSUANCE_FEE_BASE_BPS

    res_max = eq.validate_bill_underwriting_policy(
        **_valid_underwriting_kwargs(face_nanoerg=V_MAX, reserve_nanoerg=15_000 * ERG)
    )
    assert res_max["ok"] is True
    assert res_max["face_nanoerg"] == V_MAX

    # Fresh vault (live_bills=0) issuing first bill at MIN_FACE passes cleanly.
    res_first = eq.validate_bill_underwriting_policy(
        face_nanoerg=MIN_FACE,
        reserve_nanoerg=10_000 * ERG,
        total_liabilities_nanoerg=0,
        live_bills=0,
        borrower_collateral_nanoerg=(MIN_FACE * 9) // 4,
        epoch_gross_issued_nanoerg=0,
    )
    assert res_first["ok"] is True
    assert res_first["projected_live_bills"] == 1

    # Full 32-slot V20 vault (live_bills=31 -> 32) at 0.75 * V_max and 45% reserve passes dark-cover gate!
    res_full = eq.validate_bill_underwriting_policy(
        face_nanoerg=MIN_FACE,
        reserve_nanoerg=18_120 * ERG,
        total_liabilities_nanoerg=31 * MIN_FACE,
        live_bills=31,
        borrower_collateral_nanoerg=(MIN_FACE * 9) // 4,
        epoch_gross_issued_nanoerg=0,
    )
    assert res_full["ok"] is True
    assert res_full["projected_live_bills"] == 32
    assert res_full["post_reserve_ratio"] >= 0.45

    # Unit-grid ceiling edge cases on compute_min_bill_face_nanoerg.
    assert eq.compute_min_bill_face_nanoerg(1.0) == V_MAX
    assert eq.compute_min_bill_face_nanoerg(1e-9) == eq.V20_UNIT_NANOERG
    for bad_ratio in (0.0, 1.0001):
        with pytest.raises(ValueError):
            eq.compute_min_bill_face_nanoerg(bad_ratio)
    with pytest.raises(ValueError, match="multiple of V20_UNIT_NANOERG"):
        eq.compute_min_bill_face_nanoerg(0.75, max_face_nanoerg=V_MAX - 1)


def test_underwriting_collateral_reserve_quota_brake_and_dark_cover_guards():
    # 1. Borrower collateral < 2.25x fails closed; exact 2.25x passes (2.25 * 0.50 = 1.125 >= 1.08).
    exact_collat = (MIN_FACE * 9) // 4
    assert exact_collat * 4 == MIN_FACE * 9
    assert (exact_collat / MIN_FACE) * 0.50 == pytest.approx(1.125)
    assert eq.validate_bill_underwriting_policy(
        **_valid_underwriting_kwargs(borrower_collateral_nanoerg=exact_collat)
    )["ok"] is True

    for bad_collat in (exact_collat - 1, int(MIN_FACE * 2.00), int(MIN_FACE * 1.35), 0):
        with pytest.raises(ValueError, match="borrower collateral"):
            eq.validate_bill_underwriting_policy(
                **_valid_underwriting_kwargs(borrower_collateral_nanoerg=bad_collat)
            )

    # 2. Post-issuance reserve ratio < 45% fails closed; exact 45% passes.
    # 14 existing 1,500 ERG bills + 1,500 ERG new = 22,500 ERG liabilities -> exact 45% reserve = 10,125 ERG.
    # 15% epoch gross quota of 10,125 ERG = 1,518.75 ERG >= 1,500 ERG.
    exact_res_kwargs = dict(
        face_nanoerg=1_500 * ERG,
        reserve_nanoerg=10_125 * ERG,
        total_liabilities_nanoerg=21_000 * ERG,
        live_bills=14,
        borrower_collateral_nanoerg=int(1_500 * ERG * 2.25),
        epoch_gross_issued_nanoerg=0,
        recent_drawdown_ratio=0.0,
    )
    res_exact = eq.validate_bill_underwriting_policy(**exact_res_kwargs)
    assert res_exact["ok"] is True
    assert res_exact["post_reserve_ratio"] == pytest.approx(0.45)

    with pytest.raises(ValueError, match="post-issuance reserve ratio"):
        eq.validate_bill_underwriting_policy(**{**exact_res_kwargs, "reserve_nanoerg": 10_125 * ERG - 1})

    # Reserve below vault floor fails closed.
    with pytest.raises(ValueError, match="vault floor"):
        eq.validate_bill_underwriting_policy(
            **_valid_underwriting_kwargs(reserve_nanoerg=FLOOR - 1, floor_nanoerg=FLOOR)
        )

    # 3. 15% dynamic drawdown crash brake fails closed at >= 0.15, passes at 0.1499.
    assert eq.validate_bill_underwriting_policy(
        **_valid_underwriting_kwargs(recent_drawdown_ratio=0.1499)
    )["ok"] is True
    for bad_dd in (0.15, 0.1501, 0.50, 1.0):
        with pytest.raises(ValueError, match="crash brake"):
            eq.validate_bill_underwriting_policy(
                **_valid_underwriting_kwargs(recent_drawdown_ratio=bad_dd)
            )

    # 4. 720-block epoch gross quota (15% of reserves) fails closed when exceeded.
    # reserve = 10,125 ERG -> 15% cap = 1,518.75 ERG; face = 1,500 ERG -> remaining room = 18.75 ERG.
    room = int(18.75 * ERG)
    assert eq.validate_bill_underwriting_policy(
        **{**exact_res_kwargs, "epoch_gross_issued_nanoerg": room}
    )["ok"] is True
    with pytest.raises(ValueError, match="gross quota"):
        eq.validate_bill_underwriting_policy(
            **{**exact_res_kwargs, "epoch_gross_issued_nanoerg": room + 1}
        )

    # 5. Dark-cover gate catches vaults pre-jammed with low-face slots even at >= 45% reserve!
    with pytest.raises(ValueError, match="dark-cover gate"):
        eq.validate_bill_underwriting_policy(
            **{
                **exact_res_kwargs,
                "live_bills": 24,  # 24 existing slots -> req_cover ~= 41,765 ERG, 1.04x ~= 43,436 ERG > 32,625 ERG
            }
        )

    # 6. Max 32 live bills slot cap fails closed at live_bills == 32.
    with pytest.raises(ValueError, match="live_bills"):
        eq.validate_bill_underwriting_policy(**_valid_underwriting_kwargs(live_bills=32))


def test_convex_issuance_fee_beats_option_clause_across_all_utilizations():
    assert eq.convex_issuance_fee_bps(0.0) == pytest.approx(185.0)
    assert eq.convex_issuance_fee_bps(0.5) == pytest.approx(201.25)
    assert eq.convex_issuance_fee_bps(1.0) == pytest.approx(250.0)

    prev = -1.0
    for step in range(1001):
        u = step / 1000.0
        fee = eq.convex_issuance_fee_bps(u)
        assert fee == pytest.approx(185.0 + 65.0 * u * u)
        assert fee >= prev
        # Fee + 18 bps delta-hedge funding cost strictly beats 200 bps Option Clause for all u in [0, 1].
        assert fee + eq.DEFAULT_OPTION_FUNDING_COST_BPS > eq.DEFAULT_OPTION_CLAUSE_BPS
        prev = fee

    # Midpoint strict convexity check: f((a+b)/2) < (f(a) + f(b)) / 2
    assert eq.convex_issuance_fee_bps(0.5) < 0.5 * (
        eq.convex_issuance_fee_bps(0.0) + eq.convex_issuance_fee_bps(1.0)
    )


def test_truc_v3_fee_utxo_cliff_and_escalation_cutoff():
    h_fund = 900_000

    # Underfunded UTXOs below 105,130 explicitly report the 105,130-sat 400 sat/vB cliff.
    for sats in (0, 25_000, 105_129):
        with pytest.raises(ValueError, match="105,130"):
            eq.validate_truc_v3_fee_utxo_policy(
                fee_utxo_sats=sats, funding_height=h_fund, current_btc_height=h_fund + 10
            )

    # Between 105,130 and 134,999 still fails closed under the hardened 135,000-sat default.
    for sats in (105_130, 134_999):
        with pytest.raises(ValueError, match="135000"):
            eq.validate_truc_v3_fee_utxo_policy(
                fee_utxo_sats=sats, funding_height=h_fund, current_btc_height=h_fund + 10
            )

    # >= 135,000 sats passes at heights [H_fund, H_fund + 24].
    for h in (h_fund, h_fund + 12, h_fund + 24):
        res = eq.validate_truc_v3_fee_utxo_policy(
            fee_utxo_sats=135_000, funding_height=h_fund, current_btc_height=h
        )
        assert res["ok"] is True
        assert res["above_400_sat_vb_cliff"] is True
        assert res["escalation_cutoff_height"] == h_fund + 24
        assert res["blocks_remaining_before_csv"] >= 12
        assert res["max_supported_fee_rate_sat_vb"] >= 514

    # Height >= H_fund + 25 fails closed (violates 12-block safety margin before OP_CSV 36).
    for bad_h in (h_fund + 25, h_fund + 35, h_fund + 36, h_fund + 100):
        with pytest.raises(ValueError, match="escalation cutoff"):
            eq.validate_truc_v3_fee_utxo_policy(
                fee_utxo_sats=135_000, funding_height=h_fund, current_btc_height=bad_h
            )

    # Current height preceding funding height fails closed.
    with pytest.raises(ValueError, match="precedes funding_height"):
        eq.validate_truc_v3_fee_utxo_policy(
            fee_utxo_sats=135_000, funding_height=h_fund, current_btc_height=h_fund - 1
        )

    # Exact 1-sat cliff check (105,130 sats = 400 sat/vB * 262 vB + 330 sat) under explicit cliff-level policy.
    cliff_policy = eq.MonetaryEquilibriumPolicy(
        min_truc_v3_fee_utxo_sats=eq.TRUC_V3_400_SAT_VB_CLIFF_SATS,
        allow_unsafe_overrides=True,
    )
    cliff_ok = eq.validate_truc_v3_fee_utxo_policy(
        fee_utxo_sats=105_130, funding_height=0, current_btc_height=0, policy=cliff_policy
    )
    assert cliff_ok["ok"] is True
    assert cliff_ok["max_supported_fee_rate_sat_vb"] == 400
    assert cliff_ok["above_400_sat_vb_cliff"] is True
    with pytest.raises(ValueError, match="105,130"):
        eq.validate_truc_v3_fee_utxo_policy(
            fee_utxo_sats=105_129, funding_height=0, current_btc_height=0, policy=cliff_policy
        )


def test_interbank_peer_exposure_and_stagger_in_both_modules():
    reserve = 10_000 * ERG
    cap_exact = 2_000 * ERG  # exact 20.0%
    m_a = 1_944_000

    # <= 20% exposure + 9,360-block stagger passes in both modules.
    for fn in (eq.validate_interbank_peer_exposure, pair.validate_interbank_peer_exposure):
        res = fn(
            peer_exposure_nanoerg=cap_exact,
            total_reserve_nanoerg=reserve,
            maturity_a=m_a,
            maturity_b=m_a + 9_360,
        )
        assert res["ok"] is True
        assert res["exposure_ratio"] == pytest.approx(0.20)
        assert res["stagger_blocks"] == 9_360

    cap_res = pair.check_interbank_peer_exposure_cap(
        peer_exposure_nanoerg=cap_exact,
        total_reserve_nanoerg=reserve,
        maturity_a=m_a,
        maturity_b=m_a + 9_360,
    )
    assert cap_res["ok"] is True

    # > 20% fails closed in both modules (even by 1 nanoERG).
    for fn in (
        eq.validate_interbank_peer_exposure,
        pair.validate_interbank_peer_exposure,
        pair.check_interbank_peer_exposure_cap,
    ):
        with pytest.raises(ValueError, match="exceeds cap"):
            fn(
                peer_exposure_nanoerg=cap_exact + 1,
                total_reserve_nanoerg=reserve,
                maturity_a=m_a,
                maturity_b=m_a + 9_360,
            )

    # Stagger < 9,360 blocks fails closed (including 0, 7,200, 7,560, and 9,359).
    for bad_stagger in (-10, 0, 7_200, 7_560, 9_359):
        with pytest.raises(ValueError, match="stagger"):
            pair.check_interbank_peer_exposure_cap(
                peer_exposure_nanoerg=cap_exact,
                total_reserve_nanoerg=reserve,
                maturity_a=m_a,
                maturity_b=m_a + bad_stagger,
            )

    # Zero exposure passes cleanly; invalid maturities fail closed.
    zero_res = eq.validate_interbank_peer_exposure(peer_exposure_nanoerg=0, total_reserve_nanoerg=reserve)
    assert zero_res["ok"] is True and zero_res["exposure_ratio"] == 0.0
    for bad_a, bad_b in ((0, 9_360), (True, 10_000), (1, eq.V20_MAX_MATURITY + 1)):
        with pytest.raises(ValueError):
            eq.validate_interbank_peer_exposure(
                peer_exposure_nanoerg=0,
                total_reserve_nanoerg=reserve,
                maturity_a=bad_a,  # type: ignore[arg-type]
                maturity_b=bad_b,
            )

    # Partial maturity arguments fail closed.
    with pytest.raises(ValueError, match="both be provided"):
        eq.validate_interbank_peer_exposure(
            peer_exposure_nanoerg=cap_exact, total_reserve_nanoerg=reserve, maturity_a=m_a
        )
    with pytest.raises(ValueError, match="both be provided"):
        eq.validate_interbank_peer_exposure(
            peer_exposure_nanoerg=cap_exact, total_reserve_nanoerg=reserve, maturity_b=m_a + 9_360
        )

    # Tighter max_peer_exposure_ratio works; looser cap fails closed under default policy.
    assert pair.check_interbank_peer_exposure_cap(
        peer_exposure_nanoerg=1_500 * ERG,
        total_reserve_nanoerg=reserve,
        max_peer_exposure_ratio=0.15,
    )["ok"] is True
    with pytest.raises(ValueError, match="exceeds cap"):
        pair.check_interbank_peer_exposure_cap(
            peer_exposure_nanoerg=1_500 * ERG + 1,
            total_reserve_nanoerg=reserve,
            max_peer_exposure_ratio=0.15,
        )
    with pytest.raises(ValueError, match="unsafe max_single_peer_interbank_ratio"):
        pair.check_interbank_peer_exposure_cap(
            peer_exposure_nanoerg=2_500 * ERG,
            total_reserve_nanoerg=reserve,
            max_peer_exposure_ratio=0.25,
        )

    # Optional enforcement integrated into check_zero_contagion_reserve_bridge without breaking legacy callers.
    bridge = {
        "maturity_b": m_a,
        "value_b": FLOOR + 1_600 * ERG,
        "floor_b": FLOOR,
        "face_b": 400 * ERG,
        "live_b": 2,
        "sponsor_value": eq.V20_PAD_NANOERG + V_MAX - 1_200 * ERG,
        "height": m_a + eq.V20_GRACE_BLOCKS - 1,
    }
    assert pair.check_zero_contagion_reserve_bridge(**bridge) == FLOOR + V_MAX
    assert (
        pair.check_zero_contagion_reserve_bridge(
            **bridge, peer_exposure_nanoerg=cap_exact, total_reserve_nanoerg=reserve
        )
        == FLOOR + V_MAX
    )
    with pytest.raises(ValueError, match="exceeds cap"):
        pair.check_zero_contagion_reserve_bridge(
            **bridge, peer_exposure_nanoerg=cap_exact + 1, total_reserve_nanoerg=reserve
        )
    with pytest.raises(ValueError, match="both required"):
        pair.check_zero_contagion_reserve_bridge(**bridge, max_peer_exposure_ratio=0.15)


def test_policy_rejects_unsafe_overrides_unless_explicitly_enabled():
    # Stricter-than-default policies succeed cleanly.
    stricter = eq.MonetaryEquilibriumPolicy(
        min_bill_face_ratio=0.80,
        option_clause_bps=175,
        issuance_fee_base_bps=195,
        issuance_fee_convex_bps=75,
        reserve_ratio=0.55,
        gross_quota_ratio=0.10,
        crash_brake_drawdown=0.10,
        borrower_collateral_ratio=2.50,
        min_truc_v3_fee_utxo_sats=150_000,
        btc_safety_margin_blocks=14,
        btc_escalation_cutoff_offset=22,
        max_single_peer_interbank_ratio=0.15,
        stagger_min_blocks=10_080,
        cpfp_fee_reserve_nanoerg=2 * ERG,
    )
    assert stricter.min_bill_face_nanoerg > MIN_FACE

    # Weakening any single Swarm B parameter without allow_unsafe_overrides=True fails closed.
    unsafe_cases = [
        {"min_bill_face_ratio": 0.74},
        {"option_clause_bps": 201},
        {"issuance_fee_base_bps": 184},
        {"issuance_fee_base_bps": 182},
        {"issuance_fee_base_bps": 85},
        {"issuance_fee_convex_bps": 64},
        {"reserve_ratio": 0.44},
        {"gross_quota_ratio": 0.16},
        {"crash_brake_drawdown": 0.16},
        {"borrower_collateral_ratio": 2.24},
        {"min_truc_v3_fee_utxo_sats": 134_999},
        {"btc_safety_margin_blocks": 11},
        {"btc_escalation_cutoff_offset": 25},
        {"max_single_peer_interbank_ratio": 0.21},
        {"stagger_min_blocks": 9_359},
        {"cpfp_fee_reserve_nanoerg": eq.DEFAULT_CPFP_FEE_RESERVE_NANOERG - 1},
    ]
    for kwargs in unsafe_cases:
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(**kwargs)

    # Explicit allow_unsafe_overrides=True permits weaker simulation baselines while keeping domain bounds.
    unhardened = eq.MonetaryEquilibriumPolicy(
        min_bill_face_ratio=0.0001,
        option_clause_bps=200,
        issuance_fee_base_bps=35,
        issuance_fee_convex_bps=0,
        reserve_ratio=0.25,
        gross_quota_ratio=0.35,
        borrower_collateral_ratio=1.35,
        min_truc_v3_fee_utxo_sats=25_000,
        btc_safety_margin_blocks=1,
        btc_escalation_cutoff_offset=35,
        max_single_peer_interbank_ratio=1.0,
        stagger_min_blocks=0,
        cpfp_fee_reserve_nanoerg=0,
        allow_unsafe_overrides=True,
    )
    assert unhardened.reserve_ratio == 0.25
    # Even with allow_unsafe_overrides=True, cutoff + margin > OP_CSV 36 is forbidden.
    with pytest.raises(ValueError, match="OP_CSV 36"):
        eq.MonetaryEquilibriumPolicy(
            btc_safety_margin_blocks=12,
            btc_escalation_cutoff_offset=25,
            allow_unsafe_overrides=True,
        )


def test_bool_nan_inf_and_negative_inputs_fail_closed_everywhere():
    bad_floats = (True, False, float("nan"), float("inf"), float("-inf"), -0.01, -1, "0.5", None)
    bad_ints = (True, False, -1, -100_000, 1.0, float("nan"), float("inf"), "1", None)

    for bad in bad_floats:
        with pytest.raises(ValueError):
            eq.convex_issuance_fee_bps(bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.compute_min_bill_face_nanoerg(bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.validate_bill_underwriting_policy(
                **_valid_underwriting_kwargs(recent_drawdown_ratio=bad)
            )
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(reserve_ratio=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(min_bill_face_ratio=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(gross_quota_ratio=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(crash_brake_drawdown=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(borrower_collateral_ratio=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(max_single_peer_interbank_ratio=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]

    # Utilization > 1.0 fails closed.
    with pytest.raises(ValueError):
        eq.convex_issuance_fee_bps(1.0001)

    for bad in bad_ints:
        for field in (
            "face_nanoerg",
            "reserve_nanoerg",
            "total_liabilities_nanoerg",
            "live_bills",
            "borrower_collateral_nanoerg",
            "epoch_gross_issued_nanoerg",
            "floor_nanoerg",
        ):
            with pytest.raises(ValueError):
                eq.validate_bill_underwriting_policy(**_valid_underwriting_kwargs(**{field: bad}))
        for field in ("fee_utxo_sats", "funding_height", "current_btc_height"):
            kw = {"fee_utxo_sats": 135_000, "funding_height": 900_000, "current_btc_height": 900_010}
            kw[field] = bad  # type: ignore[assignment]
            with pytest.raises(ValueError):
                eq.validate_truc_v3_fee_utxo_policy(**kw)
        for field in ("peer_exposure_nanoerg", "total_reserve_nanoerg"):
            kw = {"peer_exposure_nanoerg": 1_000 * ERG, "total_reserve_nanoerg": 10_000 * ERG}
            kw[field] = bad  # type: ignore[assignment]
            with pytest.raises(ValueError):
                eq.validate_interbank_peer_exposure(**kw)
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(option_clause_bps=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(min_truc_v3_fee_utxo_sats=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eq.MonetaryEquilibriumPolicy(stagger_min_blocks=bad, allow_unsafe_overrides=True)  # type: ignore[arg-type]

    # Zero total_reserve_nanoerg fails closed (no division by zero).
    with pytest.raises(ValueError):
        eq.validate_interbank_peer_exposure(peer_exposure_nanoerg=0, total_reserve_nanoerg=0)

    # Non-bool allow_unsafe_overrides fails closed.
    with pytest.raises(ValueError, match="bool"):
        eq.MonetaryEquilibriumPolicy(allow_unsafe_overrides=1)  # type: ignore[arg-type]

    # Policy dataclass is frozen (immutable against runtime tampering).
    with pytest.raises(AttributeError):
        eq.DEFAULT_EQUILIBRIUM_POLICY.reserve_ratio = 0.10  # type: ignore[misc]

    # Non-policy objects fail closed.
    with pytest.raises(ValueError, match="MonetaryEquilibriumPolicy"):
        eq.convex_issuance_fee_bps(0.5, policy="invalid")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="MonetaryEquilibriumPolicy"):
        pair.check_interbank_peer_exposure_cap(
            peer_exposure_nanoerg=100, total_reserve_nanoerg=1000, policy=None  # type: ignore[arg-type]
        )


def test_valun_core_zero_third_party_dependencies_ast():
    first_party = {"valun_core", "enclave"}
    allowed = set(sys.stdlib_module_names) | first_party
    pkg_dir = REPO_ROOT / "valun_core"
    checked = 0
    for py_file in sorted(pkg_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        checked += 1
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in allowed, f"Third-party import {top!r} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    assert top in allowed, f"Third-party import {top!r} in {py_file.name}"
    assert checked >= 30
    # Verify monetary_equilibrium.py is a pure stdlib leaf module (zero third-party AND zero intra-package imports).
    me_tree = ast.parse((pkg_dir / "monetary_equilibrium.py").read_text(encoding="utf-8"))
    for node in ast.walk(me_tree):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            assert node.module.split(".")[0] in sys.stdlib_module_names
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] in sys.stdlib_module_names


def test_production_module_reexports():
    from valun_core import interbank_clearing, taproot_adaptor, v20_microkernel

    assert v20_microkernel.DEFAULT_MIN_BILL_FACE_RATIO == 0.75
    assert v20_microkernel.DEFAULT_OPTION_CLAUSE_BPS == 200
    assert v20_microkernel.DEFAULT_RESERVE_RATIO == 0.45
    assert v20_microkernel.DEFAULT_GROSS_QUOTA_RATIO == 0.15
    assert v20_microkernel.DEFAULT_BORROWER_COLLATERAL_RATIO == 2.25
    assert v20_microkernel.validate_bill_underwriting_policy is eq.validate_bill_underwriting_policy

    assert taproot_adaptor.MIN_TRUC_V3_FEE_UTXO_SATS == 135_000
    assert taproot_adaptor.TRUC_V3_400_SAT_VB_CLIFF_SATS == 105_130
    assert taproot_adaptor.DEFAULT_BTC_ESCALATION_CUTOFF_OFFSET == 24
    assert taproot_adaptor.validate_truc_v3_fee_utxo_policy is eq.validate_truc_v3_fee_utxo_policy

    assert interbank_clearing.MAX_SINGLE_PEER_INTERBANK_RATIO == 0.20
    assert interbank_clearing.V20_STAGGER_MIN_BLOCKS == 9_360
    assert interbank_clearing.validate_interbank_peer_exposure is eq.validate_interbank_peer_exposure


def test_b1_option_clause_matches_frozen_pool_and_flips_raider_ev_negative():
    """B1 regression: frozen v20_prorata_liquidation_pool.es pays l / 50L (200 bps); Raider EV < 0."""
    pool_src = (REPO_ROOT / "contracts" / "v20_prorata_liquidation_pool.es").read_text(encoding="utf-8")
    assert "(l / 50L)" in pool_src
    frozen_coupon_bps = 10_000 // 50
    assert eq.DEFAULT_OPTION_CLAUSE_BPS == frozen_coupon_bps == 200
    raider_ev_bps = frozen_coupon_bps - (eq.convex_issuance_fee_bps(0.0) + eq.DEFAULT_OPTION_FUNDING_COST_BPS)
    assert raider_ev_bps == pytest.approx(-3.0)
    # Legacy 85 bps (+97 bps EV) and break-even 182 bps (0 bps EV) fail closed without override.
    for weak_base in (85, 182, 184):
        with pytest.raises(ValueError, match="unsafe issuance_fee_base_bps"):
            eq.MonetaryEquilibriumPolicy(issuance_fee_base_bps=weak_base)


def test_v110_wa_med03_live_entrypoints_fail_closed_by_default():
    """Close V110-WA-MED-03: live Issuance.prepare, validate_claim_fee_and_cutoff, and build_claim
    enforce Swarm B monetary equilibrium floors fail-closed by default."""
    from hashlib import sha256
    from valun_core import frost_threshold as frost
    from valun_core import taproot as btc

    # 1. `frost_threshold.Issuance.prepare` rejects dust bills (< 1,258,291,200,000 nanoERG) by default!
    for dust_face in (100_000, 100 * ERG, MIN_FACE - eq.V20_UNIT_NANOERG):
        with pytest.raises(ValueError, match="anti-dust equilibrium floor"):
            frost.Issuance.prepare([(dust_face, 7)])

    # Attempting to lower min_face_nanoerg without explicit allow_below_equilibrium_floor=True fails closed!
    with pytest.raises(ValueError, match="anti-dust equilibrium floor"):
        frost.Issuance.prepare([(100_000, 7)], min_face_nanoerg=100_000)

    # Non-bool override fails closed!
    with pytest.raises(ValueError, match="bool"):
        frost.Issuance.prepare([(MIN_FACE, 7)], allow_below_equilibrium_floor=1)  # type: ignore[arg-type]

    # Hardened faces (>= 0.75 * V_max) PASS by default; explicit override permits low-level dust unit tests.
    batch_ok = frost.Issuance.prepare([(MIN_FACE, 7)])
    assert len(batch_ok.statement.commitments) == 1
    batch_max = frost.Issuance.prepare([(V_MAX, 9)])
    assert len(batch_max.statement.commitments) == 1
    batch_override = frost.Issuance.prepare([(100_000, 7)], allow_below_equilibrium_floor=True)
    assert len(batch_override.statement.commitments) == 1

    # 2. `taproot_adaptor.validate_claim_fee_and_cutoff` & `build_claim` enforce TRUC v3 equilibrium by default!
    h_fund = 900_000
    x_sk = (11).to_bytes(32, "big")
    y_sk = (12).to_bytes(32, "big")
    z_sk = (13).to_bytes(32, "big")
    fee_sk = (14).to_bytes(32, "big")
    fee_pk = btc.bip340_pubkey(fee_sk)
    vault = adaptor.TaprootVault(
        btc.bip340_pubkey(x_sk),
        btc.bip340_pubkey(y_sk),
        btc.bip340_pubkey(z_sk),
        sha256(b"med03-vault").digest() + b"\x00\x00\x00\x00",
        100_000,
    )
    msg = vault.claim_sighash()
    t_secret = 6
    t_point = adaptor.encode_point(adaptor._mul(t_secret))
    pre = adaptor.btc_pre_sign(x_sk, msg, t_point)
    x_witness = adaptor.btc_complete(vault.x, msg, t_point, pre, t_secret)

    def make_coin(sats: int) -> adaptor.FeeUTXO:
        return adaptor.FeeUTXO(
            sha256(f"med03-fee-{sats}".encode()).digest() + b"\x01\x00\x00\x00",
            sats,
            fee_pk,
            2,
            True,
            3,
        )

    # Underfunded FeeUTXOs (< 135,000 sats, incl. 5,000 and 105,129) FAIL CLOSED by default in BOTH entrypoints!
    for bad_sats in (5_000, 105_129, 105_130, 134_999):
        bad_coin = make_coin(bad_sats)
        watcher = adaptor.FeeEscalationWatcher(True, h_fund + 10, 10)
        with pytest.raises(ValueError, match="105,130|135000"):
            adaptor.validate_claim_fee_and_cutoff(
                rate_sat_vb=10,
                principal_sats=vault.principal_sats,
                max_fee_sats=66_000,
                min_net_sats=34_000,
                btc_height=h_fund + 10,
                funding_height=h_fund,
                safety_margin=6,
                fee_utxo=bad_coin,
                watcher=watcher,
            )
        with pytest.raises(ValueError, match="105,130|135000"):
            adaptor.build_claim(
                vault,
                x_witness,
                y_sk,
                bad_coin,
                fee_sk,
                rate_sat_vb=10,
                btc_height=h_fund + 10,
                funding_height=h_fund,
                safety_margin=6,
                max_fee_sats=66_000,
                min_net_sats=34_000,
                watcher=watcher,
                network="offline",
            )

    # Late height H_fund + 25 (even with >= 135,000 sats & safety_margin=6) FAILS CLOSED by default!
    good_coin = make_coin(135_000)
    late_watcher = adaptor.FeeEscalationWatcher(True, h_fund + 25, 10)
    with pytest.raises(ValueError, match="escalation cutoff"):
        adaptor.validate_claim_fee_and_cutoff(
            rate_sat_vb=10,
            principal_sats=vault.principal_sats,
            max_fee_sats=66_000,
            min_net_sats=34_000,
            btc_height=h_fund + 25,
            funding_height=h_fund,
            safety_margin=6,
            fee_utxo=good_coin,
            watcher=late_watcher,
        )
    with pytest.raises(ValueError, match="escalation cutoff"):
        adaptor.build_claim(
            vault,
            x_witness,
            y_sk,
            good_coin,
            fee_sk,
            rate_sat_vb=10,
            btc_height=h_fund + 25,
            funding_height=h_fund,
            safety_margin=6,
            max_fee_sats=66_000,
            min_net_sats=34_000,
            watcher=late_watcher,
            network="offline",
        )

    # Hardened 135,000-sat FeeUTXO at H_fund + 24 (cutoff = H_fund + 35 - 11 = H_fund + 24) PASSES by default!
    ok_watcher = adaptor.FeeEscalationWatcher(True, h_fund + 24, 10)
    fee_ok = adaptor.validate_claim_fee_and_cutoff(
        rate_sat_vb=10,
        principal_sats=vault.principal_sats,
        max_fee_sats=66_000,
        min_net_sats=34_000,
        btc_height=h_fund + 24,
        funding_height=h_fund,
        safety_margin=11,
        fee_utxo=good_coin,
        watcher=ok_watcher,
    )
    assert fee_ok == 2_620
    spend_ok = adaptor.build_claim(
        vault,
        x_witness,
        y_sk,
        good_coin,
        fee_sk,
        rate_sat_vb=10,
        btc_height=h_fund + 24,
        funding_height=h_fund,
        safety_margin=11,
        max_fee_sats=66_000,
        min_net_sats=34_000,
        watcher=ok_watcher,
        network="offline",
    )
    assert spend_ok.vbytes == 262 and spend_ok.fee_sats == 2_620
