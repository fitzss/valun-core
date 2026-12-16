"""Unified Z3 SMT Formal Verification Suite for Valun Core L1 Covenants.

Executes Theorems 1-9 directly against exact Ergo 6.0.8 bit-vector & AGM models of:
  - Theorem 1: Reserve Conservation & Cold-Sweep Invariant
               (`v15_zk_solvency_vault.es`, `v15_zk_dark_pool_bill.es`,
                `v16_dark_pool_clearing_bank.es`, `v17_btc_spv_batch_dark_bank.es`,
                `v17_batchable_dark_pool_bill.es`, `v03r_anti_omission_reserve.es`)
  - Theorem 2: V14 Bitcoin Header Relay Fork & Cumulative Work Monotonicity
               (`v14_bitcoin_header_relay.es`, `v14_btc_settled_real_bill.es`)
  - Theorem 3: V18 Blind Multilateral Cycle Netting Conservation & Dust Bounds
               (`v18_zk_cycle_netting.es`, all K in [2, 16])
  - Theorem 4: V14B Gasless Relay Tip-Bounty Conservation
               (`v14b_relay_tip_bounty.es` + `v14_bitcoin_header_relay.es`)
  - Theorem 5: V20 micro-kernel, gross quota, bilateral adverse clearing and pro-rata settlement
  - Theorem 6: V18.2 constant-shape K=8 base-16 ZK-shuffle, cover-lot padding & escrow subordination
  - Theorem 7: Universal Cryptographic Surety Kernel (Sidecar Slot 3 + 4 Pluggable Failure Predicates)
  - Theorem 8: V20 Zero-Knowledge Blind Credit Bureau, Non-Transferability & AVL+ Slash Revocation (Sidecar Slot 4)
  - Theorem 9: zkTLS Proxy-Mode Web2/Wire Bridge & Bitcoin Ark/BitVM2 Equivocation Surety

Optional `--vm` flag invokes the VM replay (`vm_counterexample_runner.py`), compiling every
real-semantics Z3 SAT counterexample into concrete Ergo boxes/contexts and executing
them against unmodified `ergo-6.0.8.jar` (`/script/executeWithContext`).

Usage:
    python verify_all_invariants.py              # Run Z3 SMT suite (Theorems 1-6)
    python verify_all_invariants.py --vm         # Also run Ergo 6.0.8 VM counterexample loop
    python verify_all_invariants.py --json out.json
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time
from typing import Any

# Support execution both as `python formal/z3/verify_all_invariants.py` and `python -m formal.z3.verify_all_invariants`
_THIS_DIR = pathlib.Path(__file__).resolve().parent
_REPO_ROOT = _THIS_DIR.parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import z3

from formal.z3.common import TheoremReport
from formal.z3 import (
    theorem1_reserve_conservation,
    theorem2_v14_header_relay,
    theorem3_v18_cycle_netting,
    theorem4_v14b_tip_bounty,
    theorem5_v20_microkernel,
    theorem6_v182_zk_shuffle,
    theorem7_predicate_warranty,
    theorem8_credit_revocation,
    theorem9_zktls_and_ark,
)

# Classification of real-semantics SAT checks vs non-exploit behavioral boundaries
# (Synced to RC2 774b4c2 and confirmed by VM replay against unmodified ergo-6.0.8.jar):
CONFIRMED_0DAY_IDS = {
    # RC2 Brand-New 0-Day #1: mode-0 append preserves R9 (line 274), desyncing stagedDigest keys from tipHeight on resume!
    "T2.3.e.append_desync",
    # RC2 Brand-New 0-Day #2: stalled >=7-block R9 stage blocks fresh 6-header mode-2 challenges indefinitely (no expiry)!
    "T2.3.f.stalled_lockout",
    # Remaining RC1 0-Day: V14B 6-header solo relay advance permanently deadlocks both Action 0 and Action 3!
    "T4.2a",
}

SECONDARY_L1_FINDING_IDS = {
    # Legacy V15 Action 0 (R5.size==3) permits draining down to minFloor and unranged issuance
    "T1.2.v15.a0.reserve",
    "T1.2.v15.a0.range",
    # V14B Action 3 self-funded dust-lock bands (<= 1,000,000 nanoERG; < 51,000,000 nanoERG at 0.001 ERG fee)
    "T4.3e3",
    "T4.3f3",
}

ORIGINATION_HYGIENE_IDS = {
    # V18 hasShape omits maturity > 0 check (origination hygiene; does not break netting conservation/dust/wipeout)
    "T3.4.minusOne",
    "T3.4.minLong",
}


def run_all_theorems() -> tuple[list[TheoremReport], float]:
    t0 = time.perf_counter()
    reports = [
        theorem1_reserve_conservation.run_theorem(),
        theorem2_v14_header_relay.run_theorem(),
        theorem3_v18_cycle_netting.run_theorem(),
        theorem4_v14b_tip_bounty.run_theorem(),
        theorem5_v20_microkernel.run_theorem(),
        theorem6_v182_zk_shuffle.run_theorem(),
        theorem7_predicate_warranty.run_theorem(),
        theorem8_credit_revocation.run_theorem(),
        theorem9_zktls_and_ark.run_theorem(),
    ]
    total_ms = (time.perf_counter() - t0) * 1000.0
    return reports, total_ms


def summarize_theorem(rep: TheoremReport) -> dict[str, Any]:
    zero_days = [c.check_id for c in rep.checks if c.status == "SAT" and c.check_id in CONFIRMED_0DAY_IDS]
    secondary = [c.check_id for c in rep.checks if c.status == "SAT" and c.check_id in SECONDARY_L1_FINDING_IDS]
    traps = [c.check_id for c in rep.checks if c.status == "SAT" and c.property_kind == "overflow_trap"]
    wraps = [c.check_id for c in rep.checks if c.status == "SAT" and c.semantics == "twos_complement_wrap"]
    behavioral = [
        c.check_id
        for c in rep.checks
        if c.status == "SAT"
        and c.check_id not in CONFIRMED_0DAY_IDS
        and c.check_id not in SECONDARY_L1_FINDING_IDS
        and c.property_kind != "overflow_trap"
        and c.semantics != "twos_complement_wrap"
    ]
    unknowns = [c.check_id for c in rep.checks if c.status == "UNKNOWN"]
    if unknowns:
        verdict = "UNKNOWN"
    elif zero_days or secondary or (rep.theorem_id in ("T5", "T6", "T7", "T8", "T9") and rep.sat_count):
        verdict = "SAT (CONCRETE EXPLOIT)"
    else:
        verdict = "UNSAT (PROVEN)"
    return {
        "theorem_id": rep.theorem_id,
        "title": rep.title,
        "verdict": verdict,
        "total_checks": len(rep.checks),
        "unsat": rep.unsat_count,
        "sat": rep.sat_count,
        "unknown": len(unknowns),
        "zero_day_sat_ids": zero_days,
        "secondary_finding_sat_ids": secondary,
        "overflow_trap_sat_ids": traps,
        "wrap_counterfactual_sat_ids": wraps,
        "behavioral_boundary_sat_ids": behavioral,
        "vm_targets": sum(1 for c in rep.checks if c.status == "SAT" and c.vm_target),
        "elapsed_ms": round(rep.elapsed_ms, 2),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Valun Core Z3 SMT Formal Verification Suite")
    parser.add_argument("--vm", action="store_true", help="Run Ergo 6.0.8 VM counterexample loop")
    parser.add_argument("--json", type=pathlib.Path, default=None, help="Write machine-readable JSON summary")
    parser.add_argument("--verbose", action="store_true", help="Print every individual check")
    args = parser.parse_args(argv)

    reports, total_ms = run_all_theorems()
    summaries = [summarize_theorem(r) for r in reports]

    total_checks = sum(s["total_checks"] for s in summaries)
    total_unsat = sum(s["unsat"] for s in summaries)
    total_sat = sum(s["sat"] for s in summaries)
    total_unknown = sum(s["unknown"] for s in summaries)
    total_vm_targets = sum(s["vm_targets"] for s in summaries)
    theorems_unsat = sum(1 for s in summaries if s["verdict"] == "UNSAT (PROVEN)")
    theorems_sat = sum(1 for s in summaries if s["verdict"] == "SAT (CONCRETE EXPLOIT)")

    print("=" * 92)
    print(f"VALUN CORE Z3 SMT FORMAL VERIFICATION SUITE (z3-solver {z3.get_version_string()})")
    print("=" * 92)
    print(f"{'ID':<4} {'VERDICT':<24} {'CHECKS':>6} {'UNSAT':>6} {'SAT':>5} {'0-DAY':>6} {'TRAPS':>6} {'TIME(ms)':>10}")
    print("-" * 92)
    for s in summaries:
        print(
            f"{s['theorem_id']:<4} {s['verdict']:<24} {s['total_checks']:>6} "
            f"{s['unsat']:>6} {s['sat']:>5} {len(s['zero_day_sat_ids']):>6} "
            f"{len(s['overflow_trap_sat_ids']):>6} {s['elapsed_ms']:>10.2f}"
        )
    print("-" * 92)
    print(
        f"ALL  {theorems_unsat} UNSAT / {theorems_sat} SAT         {total_checks:>6} "
        f"{total_unsat:>6} {total_sat:>5} "
        f"{sum(len(s['zero_day_sat_ids']) for s in summaries):>6} "
        f"{sum(len(s['overflow_trap_sat_ids']) for s in summaries):>6} {total_ms:>10.2f}"
    )
    print("=" * 92)
    print(f"Total Z3 wall-clock runtime : {total_ms:.2f} ms ({total_ms / 1000.0:.3f} s)")
    print(f"Unknown results             : {total_unknown}")
    print(f"Real-semantics VM targets   : {total_vm_targets}")

    if args.verbose:
        for rep in reports:
            print(f"\n--- {rep.theorem_id}: {rep.title} ---")
            for c in rep.checks:
                tag = " [VM]" if (c.status == "SAT" and c.vm_target) else ""
                print(f"  {c.status:<6} {c.check_id:<28} ({c.property_kind}, {c.semantics}){tag} {c.title}")
                if c.model:
                    print(f"         witness: {c.model}")
    else:
        print("\nConfirmed 0-Day / Secondary L1 Finding SAT Witnesses:")
        for rep in reports:
            for c in rep.checks:
                if c.status == "SAT" and (c.check_id in CONFIRMED_0DAY_IDS or c.check_id in SECONDARY_L1_FINDING_IDS):
                    sev = "0-DAY" if c.check_id in CONFIRMED_0DAY_IDS else "FINDING"
                    print(f"  [{sev:<7}] {c.check_id:<24} {c.title} -> {c.model}")

    vm_summary = None
    if args.vm:
        from formal.z3.vm_counterexample_runner import run_vm_counterexample_loop

        print("\n" + "=" * 92)
        print("SMT-TO-REAL-VM COUNTEREXAMPLE LOOP (UNMODIFIED ergo-6.0.8.jar)")
        print("=" * 92)
        vm_summary = run_vm_counterexample_loop(reports)

    if args.json is not None:
        payload = {
            "z3_version": z3.get_version_string(),
            "total_elapsed_ms": round(total_ms, 2),
            "totals": {
                "theorems_unsat": theorems_unsat,
                "theorems_sat": theorems_sat,
                "checks_total": total_checks,
                "checks_unsat": total_unsat,
                "checks_sat": total_sat,
                "checks_unknown": total_unknown,
                "vm_targets": total_vm_targets,
            },
            "summaries": summaries,
            "theorems": [r.to_dict() for r in reports],
            "vm_validation": vm_summary,
        }
        args.json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote JSON report: {args.json}")

    return 1 if total_unknown or theorems_sat else 0


if __name__ == "__main__":
    raise SystemExit(main())
