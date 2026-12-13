"""Comprehensive test suite for `valun-sim` (v12 12-shock stress lab) and `v19` offline mainnet proofs dry-run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sim.v19_mainnet_proofs_dryrun import (
    AVL_ANCHOR_BOX_NANOERG,
    EXPECTED_NEGATIVE_TESTS,
    Q_NANOERG,
    TX_FEE_NANOERG,
    OfflineErgoChain,
    build_demo1,
    build_demo2,
    build_demo3,
    main as v19_main,
    run_all_12_negative_tests,
    run_int8_knn_workload,
    run_v19_dryrun_suite,
    verify_demo1,
    verify_demo2,
    verify_demo3,
    verify_int8_knn_workload,
)
from sim.valun_sim import (
    ALL_SHOCKS,
    MICRO,
    CommercialNote,
    DealerQuote,
    PairedRNG,
    SimConfig,
    aggregate_honest_depth_probe,
    main as sim_main,
    run_full_benchmark_suite,
    run_simulation,
    solve_multilateral_clearing,
    verify_information_blindness,
)


# ---------------------------------------------------------------------------
# 1. Information Blindness & Core Primitives (`v12`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("seed", [42, 101, 202])
def test_mandatory_information_blindness_zero_change(seed: int) -> None:
    """Swapping hidden archetype labels with identical observable histories must cause 0.00% decision change."""
    res = verify_information_blindness(seed=seed)
    assert res.passed is True
    assert res.total_decisions_checked == 75
    assert res.changed_decisions == 0
    assert res.max_delta_bps == 0
    assert res.change_rate_pct == 0.0


def test_paired_rng_determinism_and_domain_separation() -> None:
    rng_a = PairedRNG(777)
    rng_b = PairedRNG(777)
    assert rng_a.u64("trade", "A01", 5) == rng_b.u64("trade", "A01", 5)
    assert rng_a.u64("trade", "A01", 5) != rng_a.u64("trade", "A02", 5)
    assert rng_a.u64("trade", "A01", 5) != rng_a.u64("delivery", "A01", 5)
    assert rng_a.u64("trade", "A01", 5) != rng_a.u64("trade", "A01", 6)


def test_honest_depth_probe_thin_book_never_implies_par() -> None:
    # Empty/refused book -> thin_book_failure=True, weighted_bid=0 (never 10_000!)
    empty_probe = aggregate_honest_depth_probe(
        100 * MICRO,
        [
            DealerQuote("D0", 0, 10_000, 0, True, "INSUFFICIENT_DEPTH"),
            DealerQuote("D1", 0, 10_000, 0, True, "HIGH_PD_REFUSAL"),
        ],
    )
    assert empty_probe.thin_book_failure is True
    assert empty_probe.executable_micro == 0
    assert empty_probe.unfilled_micro == 100 * MICRO
    assert empty_probe.weighted_bid_bps == 0
    assert empty_probe.implied_par_violation is False

    # Partially fillable thin book -> reports exact unfilled shortfall
    partial_probe = aggregate_honest_depth_probe(
        100 * MICRO,
        [
            DealerQuote("D0", 9_950, 50, 30 * MICRO, False, "OK"),
            DealerQuote("D1", 9_900, 100, 20 * MICRO, False, "OK"),
        ],
    )
    assert partial_probe.thin_book_failure is True
    assert partial_probe.executable_micro == 50 * MICRO
    assert partial_probe.unfilled_micro == 50 * MICRO
    assert partial_probe.weighted_bid_bps == 9_930
    assert partial_probe.implied_par_violation is False


def test_exact_multilateral_clearing_network_simplex() -> None:
    notes = [
        CommercialNote(1, "A", "B", 10 * MICRO, 10 * MICRO, 0, 5),
        CommercialNote(2, "B", "C", 9 * MICRO, 9 * MICRO, 0, 5),
        CommercialNote(3, "C", "A", 9 * MICRO, 9 * MICRO, 0, 5),
    ]
    gross, ext, resid, edges = solve_multilateral_clearing(notes)
    assert gross == 28 * MICRO
    assert ext == 27 * MICRO
    assert resid == 1 * MICRO
    assert edges == {("A", "B"): 9 * MICRO, ("B", "C"): 9 * MICRO, ("C", "A"): 9 * MICRO}


@pytest.mark.parametrize("pop_size", [10, 25, 50, 100])
def test_configurable_population_zero_accounting_violations(pop_size: int) -> None:
    res = run_simulation(SimConfig(seed=101, population_size=pop_size, days=15, shock="S0"))
    assert res.accounting_violations == 0
    assert res.daily_checks_passed == 15
    assert res.final_total_reserves_micro == (
        res.initial_total_reserves_micro + res.exogenous_reserve_delta_micro
    )


def test_simulation_bit_for_bit_reproducibility() -> None:
    r1 = run_simulation(SimConfig(seed=303, population_size=50, days=30, shock="S8"))
    r2 = run_simulation(SimConfig(seed=303, population_size=50, days=30, shock="S8"))
    assert r1 == r2


# ---------------------------------------------------------------------------
# 2. All 12 Shocks (S0..S11), Causal Ablations, & 15-Gate Scorecard (`v12`)
# ---------------------------------------------------------------------------


def test_all_12_shocks_ablations_and_15_equilibrium_gates() -> None:
    report = run_full_benchmark_suite(seeds=(101, 202, 303), population_size=50, days=30)

    # Information blindness
    assert report["information_blindness"]["passed"] is True
    assert report["information_blindness"]["change_rate_pct"] == 0.0

    # All 12 shocks present & zero accounting violations everywhere
    assert tuple(report["shocks"].keys()) == ALL_SHOCKS
    for sid in ALL_SHOCKS:
        s = report["shocks"][sid]["summary"]
        assert s["accounting_violations"] == 0, f"accounting violation in {sid}"
        assert s["implied_par_violations"] == 0, f"implied-par violation in {sid}"

    # Specific shock-mechanism sanity assertions
    assert report["shocks"]["S1"]["summary"]["house_insolvencies"] == 0
    assert report["shocks"]["S5"]["summary"]["thin_book_failures"] > report["shocks"]["S0"]["summary"]["thin_book_failures"]
    assert report["shocks"]["S6"]["summary"]["wash_rejections_triggered"] > 0
    assert report["shocks"]["S6"]["summary"]["wash_credit_leakage_pct"] <= 1.0
    assert report["shocks"]["S8"]["summary"]["house_survivability_pct"] >= 80.0
    assert report["shocks"]["S10"]["summary"]["corrupt_witness_defrauded_micro_total"] > 0

    # Specific single-run checks for S4 quarantine & S11 USE circuit breaker
    s4_run = run_simulation(SimConfig(seed=101, shock="S4"))
    assert s4_run.tracker_quarantines_triggered >= 1
    s11_run = run_simulation(SimConfig(seed=101, shock="S11"))
    assert s11_run.use_circuit_breaker_triggered is True
    assert s11_run.exogenous_reserve_delta_micro < 0

    # Causal ablations prove H7 GitBills loss reduction >= 20% and adverse clearing drain lift > 0
    assert report["causal_ablations"]["ablate_gitbills"]["h7_credit_loss_reduction_pct"] >= 20.0
    assert report["causal_ablations"]["ablate_adverse_clearing"]["adverse_drain_lift_pct_pts"] >= 20.0

    # All 15/15 equilibrium gates pass!
    sc = report["scorecard"]
    assert sc["gates_total"] == 15
    failed = [g for g in sc["gates"] if not g["passed"]]
    assert sc["all_passed"] is True, f"failed gates: {failed}"
    assert sc["gates_passed"] == 15


# ---------------------------------------------------------------------------
# 3. `v19` Offline Mainnet Proofs Dry-Run & 12/12 Negative Tests
# ---------------------------------------------------------------------------


def test_v19_int8_knn_workload_exact_determinism() -> None:
    seed_block = bytes.fromhex("ab" * 32)
    w1 = run_int8_knn_workload(seed_block, n_queries=512, m_corpus=512, dim=128)
    w2 = run_int8_knn_workload(seed_block, n_queries=512, m_corpus=512, dim=128)
    assert w1.output_bytes == w2.output_bytes
    assert w1.output_digest == w2.output_digest
    assert len(w1.output_bytes) == 512 * 4 * 2  # N int32 indices + N int32 min dist_sq
    assert verify_int8_knn_workload(w1) is True


def test_v19_demo1_demo2_demo3_offline_verification() -> None:
    chain = OfflineErgoChain()

    # Demo 1: Par (0 bp = 8q) vs Wildcat Refusal (10,000 bp = 0) + Int8 KNN
    d1 = verify_demo1(build_demo1(chain, knn_n=512, knn_m=512), chain)
    assert d1["verified"] is True
    assert d1["backed_I_discount_bps"] == 0
    assert d1["backed_I_bid_nanoerg"] == 8 * Q_NANOERG
    assert d1["wildcat_X_discount_bps"] == 10_000
    assert d1["wildcat_X_bid_nanoerg"] == 0

    # Demo 2: 96.428571% clearing + 0.001 ERG 33B Scorex AVL+ anchor + 50/50 BOLT11/Ergo residual
    d2 = verify_demo2(build_demo2(chain), chain)
    assert d2["verified"] is True
    assert d2["gross_nanoerg"] == 28 * Q_NANOERG
    assert d2["extinguished_nanoerg"] == 27 * Q_NANOERG
    assert d2["residual_nanoerg"] == 1 * Q_NANOERG
    assert d2["compression_pct"] == "96.428571%"
    assert len(bytes.fromhex(d2["avl_digest33"])) == 33
    assert d2["anchor_box_value_nanoerg"] == AVL_ANCHOR_BOX_NANOERG
    assert d2["lookup_proofs_verified"] == 6
    assert d2["erg_residual_nanoerg"] == Q_NANOERG // 2
    assert d2["ln_residual_sats"] == 2_500

    # Demo 3: $0-capital borrower D financed via atomic 4-signer tx (K,V,H,M) + default waterfall
    d3 = verify_demo3(build_demo3(chain), chain)
    assert d3["verified"] is True
    assert d3["borrower_D_input_nanoerg"] == 0
    assert d3["inputs_total_nanoerg"] == 24 * Q_NANOERG + TX_FEE_NANOERG
    assert d3["outputs_plus_fee_nanoerg"] == 24 * Q_NANOERG + TX_FEE_NANOERG
    assert d3["supplier_M_paid_nanoerg"] == 8 * Q_NANOERG
    assert d3["house_H_returned_nanoerg"] == 9 * Q_NANOERG
    assert d3["borrower_D_earned_nanoerg"] == 7 * Q_NANOERG
    assert d3["borrower_D_margin_pct"] == 43.75
    assert d3["default_waterfall_verified"] is True
    assert d3["default_house_max_loss_nanoerg"] == 8 * Q_NANOERG


def test_v19_all_12_mandatory_negative_tests() -> None:
    neg = run_all_12_negative_tests(knn_n=512, knn_m=512)
    assert neg["negative_tests_total"] == 12
    assert neg["negative_tests_passed"] == 12
    assert neg["all_rejected_as_expected"] is True
    ids = tuple(case["test_id"] for case in neg["cases"])
    assert ids == EXPECTED_NEGATIVE_TESTS
    for case in neg["cases"]:
        assert case["rejected_as_expected"] is True, case


def test_v19_full_dryrun_suite_strictly_offline() -> None:
    bundle = run_v19_dryrun_suite(knn_n=512, knn_m=512)
    assert bundle["mainnet_broadcast"] is False
    assert bundle["sats_broadcast"] == 0
    assert bundle["erg_broadcast_nanoerg"] == 0
    assert bundle["all_verified"] is True
    assert bundle["demo2_adverse_clearing_avl"]["compression_pct"] == "96.428571%"
    assert bundle["demo3_zero_capital_atomic"]["borrower_D_margin_pct"] == 43.75
    assert bundle["negative_tests"]["negative_tests_passed"] == 12


def test_cli_entrypoints_write_valid_json_reports(tmp_path: Path) -> None:
    sim_out = tmp_path / "sim_report.json"
    v19_out = tmp_path / "v19_bundle.json"

    assert sim_main(["--out", str(sim_out), "--seeds", "101,202", "--population", "50", "--days", "25"]) == 0
    assert v19_main(["--out", str(v19_out), "--knn-n", "128", "--knn-m", "128"]) == 0

    sim_data = json.loads(sim_out.read_text(encoding="utf-8"))
    v19_data = json.loads(v19_out.read_text(encoding="utf-8"))
    assert sim_data["scorecard"]["all_passed"] is True
    assert v19_data["all_verified"] is True
    assert v19_data["negative_tests"]["negative_tests_passed"] == 12
