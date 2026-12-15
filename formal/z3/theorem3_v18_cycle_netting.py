"""T3. V18 blind multilateral cycle netting, conservation and dust bounds.

Each query projects the contract onto the guards relevant to that property.
UNSAT on these weaker premises suffices for the corresponding full execution.
SAT witnesses describe the indicated branch or arithmetic only. They do not
establish origination, signature availability or an executable transaction.

Assume binding Pedersen openings, sound DLog proofs and the unsigned range64
semantics. Scalars use canonical integers modulo N. Monetary differences and
totals are mathematical integers, never signed VM Long computations.
"""

from __future__ import annotations

from collections import defaultdict
import time

import z3

from formal.z3.common import (
    INT64_MAX, INT64_MIN, SECP256K1_N as N, UINT64_MAX,
    TheoremReport, bv32, bv64, bv_sadd_ok, bv_ssub_ok, c64, run_z3_check, sext64,
)

CONTRACT = "v18_zk_cycle_netting.es"
FLOOR = 1_000
FEE_CAP = 2_000_000
DELAY = 2_160


def _check(report, check_id, title, *conditions, kind="safety", semantics="exact_math",
           witness=None, notes=""):
    """Use common's solver and keep existential examples distinct from violations."""
    def build(solver):
        solver.add(*conditions)
        return witness or {}

    result = run_z3_check(
        check_id=check_id, title=title, contract=CONTRACT, property_kind=kind,
        semantics=semantics, build_fn=build, notes=notes, timeout_ms=1_000,
    )
    if result.status == "SAT":
        result.vm_target = semantics != "twos_complement_wrap"
        if witness is not None:
            result.verdict = "SAT (WITNESS)"
    report.checks.append(result)
    return result.status == "UNSAT"


def _cycle_size(k):
    return z3.And(k >= 3, k <= 16)


def _sizes(report):
    k = bv32("script_input_count")
    net = _cycle_size(k)
    _check(report, "T3.1.reject2", "Action 0 accepts K=2", net, k == 2)
    _check(report, "T3.1.bounds", "Action 0 accepts K outside 3..16",
           net, z3.Or(k < 3, k > 16))
    # Lines 62-63, 113, 180. Context action bytes may differ between inputs.
    # Only the count filtered by the same propositionBytes is shared here.
    _check(report, "T3.4.actions", "Action 0 and Action 1 share a script input set",
           net, k == 1)


def _topology(report, k):
    # Equality-only names for full 33-byte tags and the 32-byte R6 prefix.
    debtors = z3.IntVector("debtor", k)
    creditors = z3.IntVector("creditor", k)
    bills = z3.IntVector("bill_id", k)
    edges = []
    for i in range(k):
        edges.extend([debtors[i] != creditors[i], creditors[i] == debtors[(i + 1) % k]])
        # indexOf(xs(i), 0) == i iff no earlier element equals xs(i).
        for xs in (debtors, bills):
            edges.extend(xs[j] != xs[i] for j in range(i))
    self_loop = z3.Or([d == c for d, c in zip(debtors, creditors)])
    open_chain = z3.Or([creditors[i - 1] != debtors[i] for i in range(k)])
    _check(report, f"T3.1.topology.K{k}", "Self-loop, repeated party, open chain or duplicate bill ID",
           *edges, z3.Or(self_loop, z3.Not(z3.Distinct(debtors)), open_chain,
                         z3.Not(z3.Distinct(bills))))


def _u64(x):
    return z3.And(x >= 0, x <= UINT64_MAX)


def _delta_range(delta, floor):
    # Lines 170-174 constrain the difference. Delta itself has no u64 guard.
    return z3.And(0 <= delta, delta < N, _u64((delta - floor) % N))


def _scalar_bounds(report):
    floor, delta, v, residual = z3.Ints("minFloor Delta v residual")
    d64 = (delta - floor) % N
    proof = z3.And(floor >= FLOOR, floor <= INT64_MAX, _delta_range(delta, floor))
    _check(report, "T3.2.lift", "Delta differs from minFloor + d64",
           proof, delta != floor + d64)
    _check(report, "T3.2.wrap", "Delta + residual reaches 2^66 or the group order",
           proof, _u64(residual), z3.Or(delta + residual >= 2**66,
                                       delta + residual >= N, z3.IntVal(2**66) >= N),
           notes="Independent of the input opening. Even Long.MaxValue + 2*UINT64_MAX < 2^66.")
    edge = z3.And(proof, _u64(residual), (v - delta - residual) % N == 0)
    _check(report, "T3.2.largeDelta", "A u64 input clears Delta >= 2^64",
           edge, _u64(v), delta > UINT64_MAX)
    _check(report, "T3.2.edge", "A canonical input scalar differs from Delta + residual",
           edge, v >= 0, v < N, v != delta + residual, kind="conservation")


def _tokens(report, k, active):
    # Lines 84-86, 106, 132-135, 148, 155, 158-159. Aggregate every matching
    # token beyond the first k slots. Nonnegative contributions make the final
    # Long bound equivalent to checking each addition in a successful fold.
    extra_in, extra_out = z3.Ints("extra_auth_in extra_auth_out")
    inputs = z3.IntVector("auth_in", k)
    outputs = z3.IntVector("auth_out", k)
    auth_in = z3.Sum(inputs) + extra_in
    auth_out = z3.Sum(outputs) + extra_out
    survivors = z3.Sum([z3.If(a, 1, 0) for a in active])
    guards = z3.And(
        extra_in >= 0, extra_out >= 0, auth_in <= INT64_MAX, auth_out <= INT64_MAX,
        *[x == 1 for x in inputs], auth_in == k,
        *[z3.If(a, x == 1, x == 0) for a, x in zip(active, outputs)],
        auth_out == survivors,
    )
    leaks = [z3.And(z3.Not(a), x != 0) for a, x in zip(active, outputs)]
    _check(report, f"T3.3.auth.K{k}", "Auth escapes a burn or the burn count is wrong",
           guards, z3.Or(*leaks, extra_in != 0, extra_out != 0,
                         auth_in - auth_out != k - survivors), kind="conservation")
    _check(report, f"T3.3.wipe.K{k}", "Full wipeout leaves auth on any output",
           guards, *[z3.Not(a) for a in active], auth_out != 0, kind="conservation")
    return guards, outputs


def _netting(report, k, active):
    # hasShape (77-78) and max fold (170-173). Long comparisons are exact
    # over this signed interval. No floor addition takes place in ErgoScript.
    floors = z3.IntVector("minDelta", k)
    floor = z3.IntVal(FLOOR)
    shape = []
    for f in floors:
        shape.append(z3.And(z3.Or(f == 0, f >= FLOOR), f <= INT64_MAX))
        floor = z3.If(f > floor, f, floor)
    delta = z3.Int("Delta")
    proof = z3.And(*shape, _delta_range(delta, floor))
    bounded = _check(
        report, f"T3.3.dust.K{k}", "Delta below 1000, below an input floor or at least 2^65",
        proof, z3.Or(delta < FLOOR, *[delta < f for f in floors], delta >= 2**65),
        notes="Independent of the survival mask and input range assumptions.",
    )

    v = z3.IntVector("face", k)
    r = z3.IntVector("residual", k)
    # Each input's ownProof (123-129) supplies its survivor range. With r=0
    # on extinction the same congruence gives both branches of lines 162-169.
    edges = [
        z3.And(_u64(y), z3.Implies(z3.Not(a), y == 0), (x - delta - y) % N == 0)
        for a, x, y in zip(active, v, r)
    ]
    guards = [proof, *edges, *[_u64(x) for x in v]]
    if bounded:
        # Reuse the proved bound to limit the quotients in Z3's mod equations.
        guards.append(delta < 2**65)
    # By T3.1 party i receives edge i-1 and owes edge i, including i=0.
    drift = [v[i - 1] - v[i] != r[i - 1] - r[i] for i in range(k)]
    _check(report, f"T3.2.balance.K{k}", "Any party's incoming minus outgoing changes",
           *guards, z3.Or(drift), kind="conservation")
    _check(report, f"T3.2.underflow.K{k}", "Negative residual or input below Delta",
           *guards, z3.Or([z3.Or(y < 0, x < delta) for x, y in zip(v, r)]))
    _check(report, f"T3.2.total.K{k}", "Total reduction differs from K * Delta",
           *guards, z3.Sum(v) - z3.Sum(r) != k * delta, kind="conservation")

    tokens, auth = _tokens(report, k, active)
    if k == 3:
        # Concrete projections for the requested range boundaries.
        example = {"minFloor": floor, "d64": (delta - floor) % N, "Delta": delta,
                   "face_0": v[0], "active_0": active[0], "residual_0": r[0], "auth_0": auth[0]}
        _check(report, "T3.2.zero", "A survivor has zero residual and retains one auth",
               *guards, tokens, active[0], r[0] == 0, delta == FLOOR,
               kind="liveness", witness=example,
               notes="The unsigned proof includes zero. Script equality determines survival.")
        _check(report, "T3.2.unchecked", "An input without an origination range proof can exceed u64",
               proof, *edges, tokens, v[0] >= 2**64, v[0] < N, *[_u64(x) for x in v[1:]],
               delta == FLOOR, active[0], kind="liveness", witness=example,
               notes="Only the first input's origination bound is relaxed. No modular wrap.")
        _check(report, "T3.2.wide", "The shifted range alone allows Delta >= 2^64",
               proof, *edges, tokens, *[z3.And(x >= 0, x < N) for x in v],
               floor == INT64_MAX, delta > UINT64_MAX, kind="liveness", witness=example,
               notes="All origination bounds relaxed. T3.2.largeDelta rules this out with any u64 input.")


def _collateral(report, k, active):
    # Lines 103-108, 147-156. Sum the matching first k outputs plus all
    # matching fee outputs in the tail. A successful nonnegative fold fits Long.
    ins = z3.IntVector("erg_in", k)
    outs = z3.IntVector("erg_out", k)
    minima = z3.IntVector("min_box", k)
    miner = z3.BoolVector("miner_fee_hash", k)
    tail = z3.Int("other_fees")
    fee = tail + z3.Sum([z3.If(m, o, 0) for m, o in zip(miner, outs)])
    guards = [tail >= 0, fee <= INT64_MAX, fee <= FEE_CAP]
    bad = [fee > FEE_CAP, tail > FEE_CAP]
    for a, b, o, minimum, m in zip(active, ins, outs, minima, miner):
        guards.extend([b >= 0, b <= INT64_MAX, o <= INT64_MAX,
                       minimum >= 1_000_000, minimum <= INT64_MAX,
                       o >= b, z3.Implies(a, o >= minimum)])
        bad.extend([o < b, z3.And(a, o < minimum), z3.And(m, o > FEE_CAP)])
    _check(report, f"T3.4.erg.K{k}", "Collateral loss, underfunded survivor or fee over cap",
           *guards, z3.Or(bad), kind="conservation", semantics="ergo6_checked")


def _counter(report):
    count = bv64("cycleCount")
    ok = bv_sadd_ok(count, c64(1))
    _check(report, "T3.4.increment", "Checked +1 trap differs from cycleCount == Long.MaxValue",
           count >= 0, ok != (count < INT64_MAX), kind="overflow_trap", semantics="ergo6_checked",
           notes="Line 152 is evaluated only for survivors. At Long.MaxValue the VM throws long overflow.")
    _check(report, "T3.4.wrap", "Counterfactual unchecked increment becomes negative",
           count >= 0, count + 1 < 0, kind="wrap_counterfactual", semantics="twos_complement_wrap",
           witness={"cycleCount": count, "checked_add_ok": ok, "wrapped": count + 1},
           notes="The checked VM cannot write this wrapped value.")


def _redemption(report):
    height32 = bv32("HEIGHT")
    h = sext64(height32)
    maturity = bv64("maturity")
    delayed = h - c64(DELAY)
    _check(report, "T3.4.subtract", "HEIGHT.toLong - 2160 overflows",
           z3.Not(bv_ssub_ok(h, c64(DELAY))), kind="overflow_trap", semantics="ergo6_checked")

    # Lines 65-82 impose no sign restriction on info(0). Hash equality is the
    # only operation on destinations. A legacy 32-byte return has one slice.
    size = bv32("ret_size")
    first, second, dest, script = z3.Ints("first second dest script_hash")
    last = z3.If(size == 64, second, first)
    shape = z3.And(z3.Or(size == 32, size == 64), first != script, last != script)
    value, out = bv64("self_value"), bv64("out_value")
    empty, deb, cred = z3.Bools("empty debtor_signed creditor_signed")
    funded = z3.And(out >= value, empty)
    claim = z3.And(funded, h >= maturity, dest == last)
    rescue = z3.And(funded, size == 64, delayed >= maturity, dest == first)
    accepted = z3.If(claim, z3.If(rescue, z3.Or(deb, cred), cred),
                     z3.If(rescue, deb, z3.And(deb, cred)))
    # Project onto the post-180 branch. Keep the time check independent of k.
    base = z3.And(shape, value > 0, out > 0, bv_ssub_ok(h, c64(DELAY)))
    required = z3.Or(z3.And(claim, cred), z3.And(rescue, deb), z3.And(deb, cred))
    _check(report, "T3.4.signers", "Claim, rescue or bilateral fallback has wrong signer logic",
           base, accepted != required, semantics="ergo6_checked")
    _check(report, "T3.4.legacy", "Legacy 32-byte R8 permits unilateral debtor rescue",
           base, size == 32, accepted, deb, z3.Not(cred), semantics="ergo6_checked")
    # The specification's maturity + 2160 uses a widened sum even at Long.MaxValue.
    early = z3.SignExt(1, h) < z3.SignExt(1, maturity) + DELAY
    _check(report, "T3.4.deadline", "Rescue timing disagrees with the mathematical 2160-block delay",
           (delayed >= maturity) != z3.Not(early), semantics="ergo6_checked")
    _check(report, "T3.4.early", "Debtor alone redeems to a distinct first destination too early",
           base, size == 64, first != last, dest == first, deb, z3.Not(cred), accepted, early,
           semantics="ergo6_checked")
    _check(report, "T3.4.temporal", "An unmatured Action 0 input also qualifies for claim or rescue",
           base, maturity > h, z3.Or(claim, rescue), semantics="ergo6_checked")
    _check(report, "T3.4.negative", "Negative maturity delays claim or Long.MinValue delays rescue",
           base, h >= 0, maturity < 0, funded,
           z3.Or(z3.And(dest == last, z3.Not(claim)),
                 z3.And(maturity == INT64_MIN, size == 64, dest == first, z3.Not(rescue))),
           semantics="ergo6_checked")

    example = {"HEIGHT": height32, "maturity": maturity, "ret_size": size,
               "same_dest": first == last, "claim": claim, "rescue": rescue,
               "deb": deb, "cred": cred, "accepted": accepted}
    for name, signer in (("deb", deb), ("cred", cred)):
        _check(report, f"T3.4.shared.{name}", f"Shared destination accepts {name} alone at the deadline",
               base, size == 64, first == last, h == DELAY + 1, maturity == 1,
               claim, rescue, signer, deb != cred, accepted, kind="liveness", witness=example,
               notes="Both branches apply. Either signature satisfies line 189.")
    _check(report, "T3.4.minusOne", "Negative maturity permits claim before rescue opens",
           base, h == 0, maturity == -1, size == 64, first == last, claim, z3.Not(rescue),
           cred, z3.Not(deb), accepted, kind="liveness", witness=example,
           notes="Claim is available at nonnegative heights. Rescue still needs HEIGHT >= maturity + 2160.")
    _check(report, "T3.4.minLong", "Long.MinValue satisfies the rescue time gate at height zero",
           base, h == 0, maturity == INT64_MIN, first != last, rescue, deb, z3.Not(cred),
           accepted, kind="liveness", witness=example,
           notes="hasShape leaves maturity unconstrained. Both time gates have elapsed.")


def run_theorem() -> TheoremReport:
    start = time.perf_counter()
    report = TheoremReport("T3", "V18 blind multilateral cycle netting conservation and dust bounds",
                           [CONTRACT])
    _sizes(report)
    _scalar_bounds(report)
    for k in range(3, 17):
        active = z3.BoolVector("active", k)
        _topology(report, k)
        _netting(report, k, active)
        _collateral(report, k, active)
    _counter(report)
    _redemption(report)
    report.elapsed_ms = (time.perf_counter() - start) * 1000
    return report


def _main() -> int:
    report = run_theorem()
    print(f"{report.theorem_id}  {report.title}")
    groups = defaultdict(list)
    failed = False
    for check in report.checks:
        family, _, suffix = check.check_id.partition(".K")
        sizes = groups[family, check.title, check.status]
        if suffix:
            sizes.append(int(suffix))
        expected = "SAT" if check.property_kind in ("liveness", "wrap_counterfactual") else "UNSAT"
        if check.status != expected:
            failed = True
            print(f"Unexpected result for {check.check_id}  {check.status}  {check.notes}")
    for (name, title, status), sizes in sorted(groups.items()):
        span = " K=3..16" if sizes == list(range(3, 17)) else (f" K={sizes}" if sizes else "")
        print(f"{status:7} {name}{span}  {title}")
    for check in report.checks:
        if check.status == "SAT":
            label = "VM target" if check.vm_target else "counterfactual"
            print(f"{check.check_id} ({label})  {check.model}")
    print(f"{len(report.checks)} checks, {report.unsat_count} UNSAT, {report.sat_count} SAT, "
          f"{sum(c.status == 'UNKNOWN' for c in report.checks)} UNKNOWN in {report.elapsed_ms:.1f} ms")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(_main())
