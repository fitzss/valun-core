"""Regression checks for public offer snapshots and mid-phase graph changes."""

from sim.valun_sim import SimConfig, run_simulation


def test_isolation_rechecks_each_wash_burst_and_tracks_omissions() -> None:
    # Seeded reference values from the original per-issuer view builder.
    wash = run_simulation(SimConfig(seed=808, population_size=25, days=29, shock="S6"))
    assert wash.wash_rejections_triggered == 12
    assert wash.wash_credit_leakage_pct == 0
    assert wash.thin_book_failures == 16
    assert wash.wildcat_isolation_48h_pct == 100

    omission = run_simulation(SimConfig(seed=808, population_size=25, days=29, shock="S4"))
    assert omission.tracker_quarantines_triggered == 4
    assert omission.thin_book_failures == 59
    assert omission.wildcat_isolation_48h_pct == 100
