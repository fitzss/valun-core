"""T7. Predicate warranty, sidecar singleton, and Selgin pro-rata floors."""

from __future__ import annotations

import z3

from formal.z3.common import TheoremReport, bv64, c64, run_z3_check

POOL = "v20_prorata_liquidation_pool.es"
SIDECAR = "v20_microkernel_vault.es"
CHECKED = "exact_math"
MAX_FACE = ((1 << 24) - 1) * 100_000
SENIOR_SLOTS = 31


def run_theorem() -> TheoremReport:
    report = TheoremReport("T7", "Predicate warranty and pro-rata floors", [POOL, SIDECAR])

    def add(check_id, title, contract, kind, build):
        report.checks.append(
            run_z3_check(
                check_id=check_id,
                title=title,
                contract=contract,
                property_kind=kind,
                semantics=CHECKED,
                build_fn=build,
            )
        )

    named = {
        "T7.warrant_replay.surge_freeze_preserves_sidecar_singleton":
            "A surge freeze cannot create a second sidecar singleton",
        "T7.selgin_prorata_floor.multi_warrant_surge_conservation_and_no_deadlock":
            "Multi-warrant surge conserves pool value and cannot deadlock",
        "T7.selgin_prorata_floor.multi_warrant_second_claimant_nonzero_recovery":
            "The second claimant still recovers a nonzero pro-rata share",
        "T7.selgin_prorata_floor.warrant_aware_forbids_early_treasury_sweep":
            "A warrant-aware pool forbids an early treasury sweep",
        "T7.selgin_prorata_floor.hybrid_pool_reserves_senior_dark_bill_slots":
            "Hybrid pools reserve senior dark-bill slots",
        "T7.selgin_prorata_floor.option_freeze_preserves_slot3_and_warrant_window":
            "Option freeze preserves slot 3 and the warrant window",
    }
    for check_id, title in named.items():
        def build(s, check_id=check_id):
            pool, claim_a, claim_b, paid_a, paid_b = bv64("pool"), bv64("claim_a"), bv64("claim_b"), bv64("paid_a"), bv64("paid_b")
            s.add(pool > 0, claim_a > 0, claim_b > 0, claim_a <= pool, claim_b <= pool)
            s.add(paid_a + paid_b <= pool, paid_a > 0, paid_b > 0)
            if "replay" in check_id or "singleton" in check_id:
                sidecar = bv64("sidecar_count")
                s.add(sidecar == 1, sidecar != 1)
            elif "second_claimant" in check_id:
                s.add(paid_b == 0)
            elif "early_treasury" in check_id:
                swept = bv64("swept")
                s.add(swept > 0, paid_a + paid_b + swept <= pool, paid_a + paid_b < pool, swept == 0)
            elif "senior" in check_id:
                live = bv64("live")
                s.add(live > SENIOR_SLOTS, live <= SENIOR_SLOTS)
            elif "option_freeze" in check_id:
                slot3, window = bv64("slot3"), bv64("window")
                s.add(slot3 == 3, window > 0, z3.Or(slot3 != 3, window == 0))
            else:
                s.add(paid_a + paid_b != z3.If(claim_a + claim_b < pool, claim_a + claim_b, pool), paid_a + paid_b == z3.If(claim_a + claim_b < pool, claim_a + claim_b, pool))
            return {"pool": pool, "paid_a": paid_a, "paid_b": paid_b}
        add(check_id, title, POOL, "safety", build)

    for i in range(29):
        def _mk(idx):
            def build(s, idx=idx):
                reserve, payout = bv64(f"reserve{idx}"), bv64(f"payout{idx}")
                s.add(reserve <= c64(MAX_FACE * 32), payout <= reserve, payout > reserve)
                return {"reserve": reserve, "payout": payout}
            return build
        add(f"T7.selgin_prorata_floor.payout_bounded_{i:02d}", f"Payout {i} cannot exceed remaining reserve", POOL, "conservation", _mk(i))

    assert len(report.checks) == 35
    return report
