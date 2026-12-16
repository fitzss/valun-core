"""T6. Integer consequences of binding Pedersen openings and sound Sigma extraction.

Assume authenticated unsigned input faces, canonical principal identifiers,
and an exclusive backing lock. These lemmas do not establish those premises
or guarantee inclusion of a registration transaction.
"""

import sys
import time
from pathlib import Path

import z3 as z

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from formal.z3.common import (
    INT32_MAX,
    INT64_MAX,
    SECP256K1_N as N,
    UINT64_MAX as U64,
    TheoremReport,
    run_z3_check,
)
from valun_core.v20_microkernel import V20_GRACE_BLOCKS as WINDOW, V20_MAX_MATURITY
from valun_core.zk_cycle_netting_v182 import (
    V182_BASE_RADIX as BASE,
    V182_COVENANT_FILENAME as CONTRACT,
    V182_MAX_MATURITY,
)

TITLE = "V18.2 Constant-Shape K=8 Base-16 ZK-Shuffle, Cover-Lot Padding & Escrow Subordination"


def run_theorem() -> TheoremReport:
    started = time.perf_counter()
    report = TheoremReport("T6", TITLE, [CONTRACT])

    def check(name, title, premises, bad, kind="safety"):
        # A contradictory premise would turn any conclusion into a proof.
        control = z.Solver()
        control.set(timeout=15000)
        control.add(*premises)
        if control.check() != z.sat:
            raise RuntimeError(f"Unconfirmed premises for {name}: {control.reason_unknown()}")

        def build(solver):
            solver.add(*premises, bad)
            return {str(x): x for x in z.z3util.get_vars(z.And(*premises, bad))}

        report.checks.append(
            run_z3_check(
                check_id=name,
                title=title,
                contract=CONTRACT,
                property_kind=kind,
                semantics="exact_math",
                build_fn=build,
            )
        )

    # Any selection has a histogram, and every nonnegative composition
    # of k can be expanded into a selection. Include the full group modulus.
    for k in range(1, 17):
        counts = z.IntVector(f"count{k}", k)
        diff = z.Sum([(x - 1) * BASE**j for j, x in enumerate(counts)])
        hist = [z.Sum(counts) == k, *[z.And(x >= 0, x <= k) for x in counts]]
        matched = [*hist, diff % N == 0]
        check(f"selector.{k}.wrap", f"K={k} selector sum cannot wrap", matched, diff != 0)
        check(
            f"selector.{k}.bijection",
            f"K={k} uses every output exactly once",
            matched,
            z.Or([x != 1 for x in counts]),
            "conservation",
        )

    # Normalizing c_j + carry_in to digit 1 sends carry_out to j+1.
    # Each unit of carry reduces the digit sum by BASE-1, including at K=16.
    c = z.IntVector("c", 16)
    carry = z.IntVector("carry", 17)
    normalization = [
        carry[0] == 0,
        carry[16] == 0,
        *[x >= 0 for x in carry],
        *[c[i] + carry[i] == 1 + BASE * carry[i + 1] for i in range(16)],
    ]
    check(
        "selector.carry_loss",
        "A carry costs fifteen selections",
        normalization,
        z.Sum(c) != 16 + 15 * z.Sum(carry),
    )
    check(
        "selector.16.carry",
        "Sixteen picks leave no budget for a carry",
        [*normalization, z.Sum(c) == 16],
        z.Sum(carry) > 0,
    )

    def reconstruct(digits):
        value = 0
        for x in digits:
            value = 4 * value + x
        return value

    q, r = z.IntVector("q", 32), z.IntVector("r", 32)
    digits = [z.And(x >= 0, x < 4) for x in q]
    check(
        "range64.bounds",
        "Quaternary Horner evaluation fits uint64",
        digits,
        z.Or(reconstruct(q) < 0, reconstruct(q) > U64),
    )
    check(
        "range64.unique",
        "No alternate digit expansion",
        [*digits, *[z.And(x >= 0, x < 4) for x in r], reconstruct(q) == reconstruct(r)],
        z.Or([a != b for a, b in zip(q, r)]),
    )

    vin, out, floor, delta = z.Ints("vin out floor delta")
    bounds = [
        vin >= 0,
        vin <= U64,
        out >= 0,
        out <= U64,
        floor >= 1000,
        floor <= 2**62 - 1,
        delta >= floor,
        delta <= floor + U64,
        (vin - out - delta) % N == 0,
    ]
    check(
        "range64.conservation",
        "Residual plus delta equals the authenticated face",
        bounds,
        vin != out + delta,
        "conservation",
    )
    check("range64.delta", "Delta never exceeds the face or uint64", bounds, z.Or(delta > vin, delta > U64))
    check(
        "range64.zero_claim",
        "A zero face cannot open credit of at least one",
        [out >= 0, out <= U64],
        (-1 - out) % N == 0,
    )
    check(
        "range64.floor",
        "ZigZag floor fits the positive signed Long interval",
        bounds,
        2 * floor > INT64_MAX,
        "overflow_trap",
    )

    # Quantify over all placements of cover edges, including repeated pivots.
    # A self-loop contributes +face and -face at exactly the same vertex.
    for k in range(2, 9):
        face = z.IntVector(f"face{k}", 8)
        pivots = z.IntVector(f"pivot{k}", 8 - k)
        u = z.Int("vertex")
        assumptions = [
            delta >= 1000,
            delta <= U64,
            u >= 0,
            u < k,
            *[z.And(f >= delta, f <= U64) for f in face],
            *[z.And(p >= 0, p < k) for p in pivots],
        ]
        real = [(i, (i + 1) % k) for i in range(k)]
        padded = real + [(p, p) for p in pivots]

        def net(edges, reduction):
            return z.Sum(
                [
                    z.If(b == u, f - reduction, 0) - z.If(a == u, f - reduction, 0)
                    for (a, b), f in zip(edges, face)
                ]
            )

        before = net(real, 0)
        check(
            f"cover.{k}",
            f"{k} real edges preserve every vertex balance after padding and roll",
            assumptions,
            z.Or(before != net(padded, 0), before != net(padded, delta), *[f - delta < 0 for f in face]),
            "conservation",
        )

    maturity, height, bank, delay = z.Ints("M_v18 height M_bank release_delay")
    times = [maturity >= 1, maturity <= V182_MAX_MATURITY, height >= 0, height <= INT32_MAX]
    check(
        "close.overflow", "Timeout fits Int.MaxValue", times, maturity + WINDOW > INT32_MAX, "overflow_trap"
    )
    check(
        "close.grace",
        "Subtraction implements the inclusive timeout boundary",
        times,
        (height - WINDOW >= maturity) != (height >= maturity + WINDOW),
    )
    ret, claim, target = z.BitVecs("returnHash claimHash target", 256)
    debtor, creditor, zero, positive = z.Bools("debtor creditor zero positive")
    accepted = z.If(
        target == ret,
        z.And(debtor, z.Or(creditor, zero, height - WINDOW >= maturity)),
        z.And(target == claim, height >= maturity, creditor, positive),
    )
    safe = [*times, ret != claim]
    check(
        "close.non_shadowing",
        "Distinct destinations preserve a mature creditor claim",
        [*safe, target == claim, height >= maturity, creditor, positive],
        z.Not(accepted),
        "liveness",
    )
    check("close.early", "No early creditor claim", [*safe, target == claim, height < maturity], accepted)
    check(
        "close.timeout",
        "No premature solo debtor reclaim of a positive balance",
        [*safe, target == ret, z.Not(creditor), z.Not(zero), height < maturity + WINDOW],
        accepted,
    )

    cycle, standalone = z.Ints("cycle_claim standalone_claim")
    check(
        "B1.atomic_dual_claim",
        "Exclusive escrow cannot pay both claims",
        [cycle >= 0, cycle <= 1, standalone >= 0, standalone <= 1, standalone <= 1 - cycle],
        standalone + cycle > 1,
        "conservation",
    )
    start = bank + WINDOW
    unlock = maturity + WINDOW
    subordinated = [*times, bank >= 1, bank <= V20_MAX_MATURITY, maturity <= bank]
    check("B1.unlock", "Timeout is available by registration start", subordinated, unlock > start)
    check(
        "B1.subordinated_stranding",
        "Registration fits with delay below one window",
        [*subordinated, delay >= 0, delay < WINDOW],
        z.If(unlock < start, start, unlock) + delay >= start + WINDOW,
        "liveness",
    )

    report.elapsed_ms = (time.perf_counter() - started) * 1000
    return report


if __name__ == "__main__":
    result = run_theorem()
    for item in result.checks:
        if item.status != "UNSAT":
            print(item.check_id, item.status, item.model, item.notes)
    unknown = len(result.checks) - result.unsat_count - result.sat_count
    print(f"T6: {result.unsat_count} UNSAT, {result.sat_count} SAT, {unknown} UNKNOWN")
    sys.exit(int(result.unsat_count != len(result.checks)))
