"""T1. Reserve conservation and cold custody, projected onto contract arithmetic.

Each query looks for a violation, or for a specified boundary condition. SAT is
a model of that arithmetic, not proof of an executable transaction. Assume
correct script pins, register types, signatures, openings and group equations.
Shared box fields use the same symbol on both sides of a co-spend. Independent
context variables have separate symbols. Unrelated predicates are projected out
of safety queries. Trap queries stop at the operation, before its result is used.

The token induction starts with all units of a distinct, fixed billAuthId in
one vault. It uses ledger non-creation of that asset, allowing burns. Genesis
metadata, issuance of the asset itself and cryptographic soundness are outside
the proof. The height tests use the supplied Ergo 6.0.8 arithmetic semantics.
"""

from __future__ import annotations

from dataclasses import dataclass
import time

import z3
from z3 import And, If, Implies, Not, Or

from formal.z3.common import (
    ERGO_MAX_SUPPLY_NANOERG, INT32_MAX, INT64_MAX, SECP256K1_N, TheoremReport,
    bv32, bv64, bv_sadd_ok, bv_smul_ok, bv_ssub_ok, c32, c64, c256,
    run_z3_check, sext64,
)

BANK = {
    15: "v15_zk_solvency_vault.es",
    16: "v16_dark_pool_clearing_bank.es",
    17: "v17_btc_spv_batch_dark_bank.es",
}
BILL15 = "v15_zk_dark_pool_bill.es"
BILL17 = "v17_batchable_dark_pool_bill.es"
RESERVE = "v03r_anti_omission_reserve.es"
BANKS = ", ".join(BANK.values())
CLEARING = ", ".join((BANK[16], BANK[17]))
CHECKED = "ergo6_checked"
WRAP = "twos_complement_wrap"
DELAY = 2160
LAST_MATURITY = INT32_MAX - DELAY
UNIT = 100_000
MAX_BILL = ((1 << 24) - 1) * UNIT
FEE_CAP = 1_500_000
ONE = c64(1)
MAX_ERG = ERGO_MAX_SUPPLY_NANOERG


def _check(report, key, contract, title, query, *, kind="safety", sem=CHECKED,
           notes="", **values):
    """Keep VM candidates separate from counterfactuals and rejected paths."""
    def build(solver):
        solver.add(query)
        return values

    result = run_z3_check(
        check_id=f"T1.{key}", title=title, contract=contract, semantics=sem,
        property_kind="wrap_counterfactual" if sem == WRAP else kind,
        build_fn=build, notes=notes, timeout_ms=3000,
    )
    result.vm_target = result.status == "SAT" and sem == CHECKED
    report.checks.append(result)


def _ok(sem, *guards):
    return And(*guards) if sem == CHECKED else z3.BoolVal(True)


def _wide(x):
    """Reference expressions only. 80 signed bits also fit fee cross-products."""
    return z3.SignExt(80 - x.size(), x)


def _box(x):
    return And(x > 0, x <= MAX_ERG)


@dataclass(frozen=True)
class _Book:
    active: z3.BitVecRef
    auth: z3.BitVecRef
    settled: z3.BitVecRef

    @classmethod
    def named(cls, prefix):
        return cls(*(bv64(prefix + name) for name in ("Active", "Auth", "Settled")))


def _count(version, action):
    # V17:127,200. Only issuance has an eight-bill cap.
    if version == 17 and action in (0, 3):
        return sext64(bv32("batchSize"))
    return ONE


def _digits_ok(n, sem):
    # V17:138. The per-index slice bounds at 141 are proved separately.
    return And(n >= 1, n <= 8, _ok(sem, bv_smul_ok(n, c32(24))),
               bv32("rangeBitsSize") == n * 24)


def _step(version, action, src, dst, limit, sem=CHECKED, *, counter_trap=False):
    """Counter and auth-token projection. Static R5 fields use shared symbols.

    V15:88-114,163-176. V16:98-119,136-151,186-201,244-258,283-292,313-327.
    V17:100-122,147-162,206-219,309-323,348-358,379-393.
    """
    k = _count(version, action)
    a, s, t = src.active, src.auth, src.settled
    guards = [s >= 1, dst.auth >= 1]
    if version == 17 and action == 0:
        guards.append(_digits_ok(bv32("batchSize"), sem))

    if action == 7 or (action == 3 and version != 15):
        # One token per retiring bill. V17:210 counts all pinned inputs.
        return And(*guards, k >= 1, a >= k,
                   _ok(sem, bv_sadd_ok(s, k), bv_ssub_ok(a, k), bv_sadd_ok(t, k)),
                   dst.auth == s + k, dst.active == a - k, dst.settled == t + k)

    if (version, action) == (15, 3):
        guards.append(s > 1)
    if action == 6:
        # Fold the successor, two unit children and any matching quantity
        # in optional output 3. Absence contributes zero. Distinct NFT assumed.
        extra = bv64("optionalAuth")
        first = dst.auth + ONE
        both = first + ONE
        guards.extend([
            extra >= 0,
            _ok(sem, bv_sadd_ok(c64(0), dst.auth), bv_sadd_ok(dst.auth, ONE),
                bv_sadd_ok(first, ONE), bv_sadd_ok(both, extra), bv_sadd_ok(s, ONE)),
            both + extra == s + ONE,
        ])
    # A split is one input and two outputs, hence a net issue of one.
    guards.extend([_ok(sem, bv_ssub_ok(s, k)), dst.auth == s - k])
    test_sum = action == 6 or version == 17
    if not test_sum:
        guards.append(a < limit)
    if counter_trap:
        return And(*guards, Not(bv_sadd_ok(a, k)))
    return And(*guards, _ok(sem, bv_sadd_ok(a, k)),
               a + k <= limit if test_sum else True,
               dst.active == a + k, dst.settled == t)


def _cold_and_induction(report):
    # V15:42-46, V16:58-61, V17:67-70. Layout is a case split, NOT a
    # length check on the cold branch. That branch reads only the given slot.
    for v, length, slot in ((15, 3, 2), (15, 4, 2), (16, 6, 3), (17, 7, 3)):
        meta = tuple(bv64(f"R5_{i}") for i in range(length))
        active = meta[slot]
        cold = And(z3.Bool("uniqueVaultInput"), z3.Bool("ownerSigned"),
                   True if v == 15 else bv32("keysSize") == 99, meta[slot] == 0)
        _check(report, f"1.v{v}.r5_{length}", BANK[v],
               f"V{v} action 2 with nonzero counter (R5 length {length})",
               And(cold, active != 0), activeBills=active)

    n, out = bv32("metaSize"), bv32("outMetaSize")
    legacy = And(n == 3, out == 3)
    tokenized = And(n == 4, out == 4)
    _check(report, "1.v15.layout", BANK[15], "V15 non-cold layout change",
           And(Or(legacy, tokenized), n != out), kind="conservation",
           notes="Lines 72-96. Legacy actions 0/1 preserve tokens. Only 3/7 use the pool.",
           metaSize=n, outMetaSize=out)

    # Induction on the length of an arbitrary non-cold history. The base
    # A=0, S=initial supply gives A+S=initial supply. A1/A4 and V17 A5
    # preserve both fields verbatim. Check every nontrivial step separately.
    src, dst = _Book.named("in"), _Book.named("out")
    cap = bv64("maxBills")
    before = _wide(src.active) + _wide(src.auth)
    after = _wide(dst.active) + _wide(dst.auth)
    for v, actions in ((15, (3, 7)), (16, (0, 3, 6, 7)), (17, (0, 3, 6, 7))):
        for action in actions:
            _check(report, f"1.v{v}.a{action}.step", BANK[v],
                   f"V{v} action {action} breaks active + auth or makes active negative",
                   And(src.active >= 0, _step(v, action, src, dst, cap),
                       Or(dst.active < 0, before != after)), kind="conservation",
                   notes="Inductive step over accepted transitions. Sums use widened integers.",
                   activeBills=src.active, authSupplyIn=src.auth, k=_count(v, action),
                   activeOut=dst.active, authSupplyOut=dst.auth)

    initial, bills = bv64("initialSupply"), bv64("outstanding")
    _check(report, "1.cold.induction", BANKS, "Zero counter with an outstanding unit bill",
           And(initial >= 1, src.auth >= 1, before == _wide(initial),
               bills > 0, _wide(bills) + _wide(src.auth) <= _wide(initial),
               src.active == 0), kind="conservation",
           notes="Initial active = 0, all auth in this vault, no later mint. Each bill needs one unit.",
           initialSupply=initial, activeBills=src.active, authSupplyIn=src.auth, outstanding=bills)


def _window(h, m, sem=CHECKED):
    return And(m > 0, _ok(sem, bv_ssub_ok(sext64(h), c64(DELAY))),
               m <= sext64(h) - DELAY)


def _early(h, m):
    # Reference time must accommodate Long.MaxValue + 2160.
    return _wide(h) < _wide(m) + DELAY


def _escapes(report):
    # V15:152-185, V16:302-336, V17:368-402. Bill Path 4 reads the very
    # same R8[0:8] signed big-endian Long and the same input/output pair.
    # Bill V15:34-38,89-114 and V17:34-38,45-68.
    h, m = bv32("HEIGHT"), bv64("maturity")
    amount, opened = bv64("var2Long"), bv64("billVar2Long")
    value, out, floor = bv64("SELF"), bv64("selfOut"), bv64("minFloor")
    payout, fee = bv64("payout"), bv64("fee")
    src, dst = _Book.named("in"), _Book.named("out")
    inputs, outputs = bv32("nInputs"), bv32("nOutputs")
    terms = bv32("termsSize")
    _check(report, "2.a7.delta.trap", ", ".join((BANKS, BILL15, BILL17)),
           "Action 7 or Path 4 reserve subtraction traps for valid box values",
           And(_box(value), _box(out), Not(bv_ssub_ok(value, out))),
           kind="overflow_trap", SELF=value, selfOut=out)
    io = And(Or(inputs == 2, inputs == 3), Or(outputs == 3, outputs == 4),
             _box(value), _box(out), _box(payout), fee > 0, fee <= FEE_CAP,
             bv64("billTokenAmount") == 1, bv32("payoutTokenCount") == 0)
    shape = And(bv32("ephemSize") == 33, bv32("ringSize") == 4,
                terms == 32, bv32("noteSize") >= 72)
    path4 = And(shape, _window(h, m), src.auth >= 1,
                bv_sadd_ok(src.auth, ONE), dst.auth == src.auth + ONE,
                opened > 0, bv_ssub_ok(value, out), value - out == opened,
                payout == opened)
    for v in BANK:
        pair = BANK[v] + ", " + (BILL17 if v == 17 else BILL15)
        action7 = And(_step(v, 7, src, dst, bv64("maxBills")),
                      out >= floor, _window(h, If(terms == 32, m, c64(0))),
                      amount > 0, bv_ssub_ok(value, out), value - out == amount,
                      out >= 2_000_000, payout == amount)
        accepted = And(io, action7, path4)
        key = f"2.v{v}.a7"
        _check(report, key + ".floor", pair, f"V{v} action 7 + Path 4 below either floor",
               And(accepted, Or(out < floor, out < 2_000_000)),
               minFloor=floor, selfOut=out)
        _check(report, key + ".amount", pair, f"V{v} reserve delta or payout differs from opening",
               And(accepted, Or(_wide(value) - _wide(out) != _wide(amount),
                                amount != opened, payout != amount)), kind="conservation",
               SELF=value, selfOut=out, var2Long=amount, billVar2Long=opened, payout=payout)
        _check(report, key + ".early", pair, f"V{v} action 7 + Path 4 before maturity + 2160",
               And(accepted, _early(h, m)), HEIGHT=h, maturity=m)


def _issuance(report):
    h, m = bv32("HEIGHT"), bv64("maturity")
    value, out, floor = bv64("SELF"), bv64("selfOut"), bv64("minFloor")
    src, dst = _Book.named("in"), _Book.named("out")
    cap = bv64("maxBills")
    common = And(_box(value), _box(out), out >= floor)
    # RC3 (Z3 Patch 2): V15 unifies legacy Action 0 and tokenized Action 3 under BOTH
    # selfOut.value >= SELF.value AND 24-bit var #3 range proof (0 <= quanta < 2^24).
    legacy_quanta = z3.ZeroExt(40, z3.BitVec("legacyQuanta", 24))
    opening = bv64("newBillValue")
    legacy = And(common, bv32("metaSize") == 3, bv32("outMetaSize") == 3,
                 out >= value,
                 opening == legacy_quanta * UNIT,
                 src.active < cap, bv_sadd_ok(src.active, ONE),
                 dst.active == src.active + ONE)
    legacy_sample = And(legacy, floor == 2_000_000, value == 10_000_000,
                        src.active == 0, cap == 1)
    _check(report, "2.v15.a0.reserve", BANK[15], "V15 legacy issuance reduces reserve to floor",
           And(legacy_sample, out == floor, out < value), kind="conservation",
           notes="RC3 Patch 2 enforces selfOut.value >= SELF.value on unified Action 0 / Action 3 -> UNSAT.",
           SELF=value, selfOut=out, minFloor=floor, activeOut=dst.active)
    _check(report, "2.v15.a0.range", BANK[15], "V15 legacy issuance outside the 24-bit range",
           And(legacy_sample, out == value, opening == MAX_BILL + UNIT, opening > MAX_BILL),
           notes="RC3 Patch 2 enforces 24-bit var #3 COR range proof on unified Action 0 / Action 3 -> UNSAT.",
           newBillValue=opening)

    # RC2 (774b4c2): V15:125-130, V16:158-170, and V17:154-181 all require
    # 32-byte terms with HEIGHT < maturity <= 2,147,481,487 on authenticated issuance.
    quanta = z3.ZeroExt(40, z3.BitVec("quanta", 24))
    terms_size = bv32("termsSize")
    decoded = If(terms_size == 32, m, c64(0))
    for v in BANK:
        action = 3 if v == 15 else 0
        k = _count(v, action)
        issue = And(common, h >= 0, out >= value, _step(v, action, src, dst, cap),
                    bv_smul_ok(quanta, c64(UNIT)), opening == quanta * UNIT,
                    terms_size == 32, decoded > sext64(h), decoded <= LAST_MATURITY)
        _check(report, f"2.v{v}.a{action}.reserve", BANK[v],
               f"V{v} authenticated issuance decreases reserve",
               And(issue, out < value), kind="conservation", SELF=value, selfOut=out)
        for suffix, label, bad in (
            ("zero", "zero maturity", m == 0),
            ("late", "maturity beyond last usable height", m > LAST_MATURITY),
            ("immediate", "escape window open at issuance", _window(h, m)),
        ):
            _check(report, f"2.v{v}.a{action}.{suffix}", BANK[v],
                   f"V{v} action {action} with {label}", And(issue, bad), kind="liveness",
                   notes="RC2 universal check: V15 Action 3 and V16/V17 Action 0 enforce HEIGHT < mat <= 2147481487.",
                   HEIGHT=h, maturity=m, k=k, activeOut=dst.active, authOut=dst.auth,
                   newBillValue=opening)


def _timing(report):
    h, m = bv32("HEIGHT"), bv64("maturity")
    scripts = ", ".join((BANKS, BILL15, BILL17))
    # Identical expression at V15:171, V16:321, V17:387 and bill lines 100/54.
    for sem, label in ((CHECKED, "checked"), (WRAP, "wrap")):
        subtraction = sext64(h) - DELAY
        fault = (Not(bv_ssub_ok(sext64(h), c64(DELAY))) if sem == CHECKED
                 else _wide(subtraction) != _wide(h) - DELAY)
        _check(report, f"3.{label}.height", scripts,
               f"HEIGHT.toLong - 2160 {label} arithmetic failure",
               fault, sem=sem, kind="overflow_trap", HEIGHT=h)
        # Deliberately drop m > 0 here. This proves the stronger implication.
        _check(report, f"3.{label}.early", scripts,
               f"Early window for any signed Long maturity ({label})",
               And(_ok(sem, bv_ssub_ok(sext64(h), c64(DELAY))),
                   m <= subtraction, _early(h, m)), sem=sem, HEIGHT=h, maturity=m)
    _check(report, "3.window", scripts, "Nonpositive or too-late maturity ever eligible",
           And(Or(m <= 0, m > LAST_MATURITY), _window(h, m)), kind="liveness",
           HEIGHT=h, maturity=m)
    _check(report, "3.last", scripts, "Usable maturity fails at Int.MaxValue",
           And(m > 0, m <= LAST_MATURITY, Not(_window(c32(INT32_MAX), m))),
           kind="liveness", maturity=m)


def _v03r(report):
    # Lines 29-40, 53-62, 71-83, 116-156. Specialize to action 0,
    # outIdx = slotIdx = 0 and one valid slot. Assume the issuer proof,
    # preserved descriptors, signatures and the creditor recipient.
    h, m, refund = bv32("HEIGHT"), bv32("maturityHeight"), bv32("refundHeight")
    disabled = z3.Bool("trackerDisabled")
    add_ok = bv_sadd_ok(m, c32(DELAY))
    threshold = m + DELAY
    direct = Or(disabled, h >= threshold)
    evaluated_ok = Or(disabled, add_ok)
    in_range = And(m > LAST_MATURITY, m <= INT32_MAX)
    zero, count, stride = c32(0), c32(1), c32(41)
    off = zero * stride
    slot_ok = And(bv_smul_ok(count, stride), bv_smul_ok(zero, stride),
                  bv_sadd_ok(off, c32(33)), bv_sadd_ok(off, stride))
    # Restrict both witnesses to heights in the claim interval (lines 134-135).
    # The remaining claim arithmetic is only executed in the wrap witness.
    value, out = c64(3_000_000), c64(2_000_000)
    debt, paid, limit = c64(1_000_000), c64(0), c64(1_000_000)
    redeemed = value - out
    payout = c64(1_000_000)
    claim = And(out >= 2_000_000, debt <= limit, paid < debt,
                redeemed > 0, redeemed <= debt - paid,
                bv64("outCounter") == paid + redeemed,
                zero + 1 == 1, payout >= redeemed)
    fixture = And(m == LAST_MATURITY + 1, h == m, refund == INT32_MAX)
    reached = And(count * stride == 41, h >= m, h < refund, in_range, Not(disabled))
    witness = dict(HEIGHT=h, maturityHeight=m, refundHeight=refund,
                   trackerDisabled=disabled, exactThreshold=sext64(m) + DELAY)
    note = ("Line 118. Independent stored R8 heights. The documented refund = "
            "maturity + 6480 is incompatible with this boundary.")
    _check(report, "3.v03r.wrap", RESERVE, "V03R early direct window after Int wrap",
           And(reached, fixture, claim, threshold < 0, direct,
               sext64(h) < sext64(m) + DELAY), sem=WRAP, notes=note,
           wrappedThreshold=threshold, **witness)
    _check(report, "3.v03r.trap", RESERVE, "V03R tracked claim traps at line 118",
           And(reached, fixture, slot_ok, Not(add_ok)), kind="overflow_trap",
           notes=note + " Integer overflow rejects the claim before the AVL branch.",
           **witness)
    # Prove the line-118 gate for the whole interval, without the witness
    # restrictions, refund schedule, claim size or a particular tracker proof.
    _check(report, "3.v03r.blocked", RESERVE, "Tracked claim survives line 118 in overflow interval",
           And(in_range, evaluated_ok, Not(disabled)), kind="liveness",
           notes="Applies at every height irrespective of the tracker lookup.", **witness)
    _check(report, "3.v03r.disabled", RESERVE, "Tracker-free claim fails at line 118",
           And(in_range, disabled, Not(And(evaluated_ok, direct))), kind="liveness", **witness)
    _check(report, "3.v03r.refund", RESERVE, "Int overflow with documented refund schedule",
           And(_wide(refund) == _wide(m) + 6480, Not(add_ok)), kind="overflow_trap",
           notes="R8 layout comment at line 19. Line 61 preserves the supplied heights.",
           maturityHeight=m, refundHeight=refund)


def _solvency_and_sweep(report):
    # V15:139-149 (legacy), V16:163-176 and V17:174-188 share the A1 sum.
    value, out = bv64("SELF"), bv64("selfOut")
    floor, buffer, debt = bv64("minFloor"), bv64("sweepBuffer"), bv64("var2Long")
    base = And(_box(value), _box(out), out >= floor, debt >= 0)
    add = bv_sadd_ok(debt, floor)
    exact = _wide(debt) + _wide(floor)
    attest = And(base, out >= value)
    edge = And(floor == 2_000_000, debt == INT64_MAX, value == 3_000_000, out == value)
    fields = dict(SELF=value, selfOut=out, minFloor=floor, var2Long=debt)
    _check(report, "4.a1.cover", BANKS, "Action 1 below exact liabilities + floor or reserve loss",
           And(attest, add, value >= debt + floor, Or(_wide(value) < exact, out < value)),
           **fields)
    _check(report, "4.a1.trap", BANKS, "Action 1 liability + floor overflow",
           And(attest, edge, Not(add)), kind="overflow_trap",
           notes="Arithmetic limit of a disclosed Long. A matching opening is assumed.", **fields)
    _check(report, "4.a1.wrap", BANKS, "Action 1 coverage after signed wrap",
           And(attest, edge, value >= debt + floor, _wide(value) < exact),
           sem=WRAP, wrappedSum=debt + floor, **fields)

    # V16:204-235 / V17:222-258. The optional fee is OUTPUTS(2) only
    # when present. The denominator for both fee claims is treasury + fee.
    treasury, fee = bv64("out1"), bv64("out2")
    count = bv32("outputsSize")
    h, last = bv32("HEIGHT"), bv64("lastSweepHeight")
    has_fee = count >= 3
    fee_domain = And(fee > 0, fee <= FEE_CAP)
    mul = bv_smul_ok(fee, c64(50))
    _check(report, "4.a4.fee.trap", CLEARING, "Fee times 50 overflows within cap",
           And(fee_domain, Not(mul)), kind="overflow_trap", fee=fee)

    def prefix(sem):
        return And(base, h >= 0, count >= 2, count <= 3, _box(treasury),
                   treasury >= 1_000_000,
                   Implies(has_fee, And(fee_domain, _ok(sem, mul), treasury >= fee * 50)))

    subtotal = floor + buffer
    required = subtotal + debt
    cooldown = last + 30
    first_ok = bv_sadd_ok(floor, buffer)
    second_ok = bv_sadd_ok(subtotal, debt)
    time_ok = bv_sadd_ok(last, c64(30))
    exact_floor = _wide(floor) + _wide(buffer) + _wide(debt)
    low = _wide(out) < exact_floor
    early = _wide(h) < _wide(last) + 30

    def sweep(sem):
        return And(prefix(sem), _ok(sem, first_ok, second_ok, time_ok),
                   out >= required, sext64(h) >= cooldown)

    checked = sweep(CHECKED)
    fields.update(sweepBuffer=buffer, HEIGHT=h, lastSweepHeight=last)
    _check(report, "4.a4.cover", CLEARING, "Sweep below exact configured sum or minimum floor",
           And(checked, Or(low, out < floor)), **fields)
    _check(report, "4.a4.cooldown", CLEARING, "Sweep before 30 blocks",
           And(checked, early), **fields)
    _check(report, "4.a4.time.recorded", CLEARING, "Cooldown overflows after a prior sweep",
           And(last == sext64(bv32("previousHeight")), Not(time_ok)), kind="overflow_trap",
           lastSweepHeight=last)
    _check(report, "4.a4.floor.domain", CLEARING, "Long.MaxValue floor passes selfPreserved",
           And(prefix(CHECKED), floor == INT64_MAX), minFloor=floor, selfOut=out)

    # Fixed boundary cases keep the actual reserve and fee values small.
    # Extreme R5 values are independent inputs, not derived from prior sweeps.
    sample = And(floor == 2_000_000, out == 4_000_000, count == 3,
                 treasury == 50_000_000, fee == 1_000_000, value == 55_000_000, h == 100)
    cases = (
        ("subtotal", "floor + buffer", And(buffer == INT64_MAX, debt == 0, last == 0),
         Not(first_ok), low),
        ("sum", "subtotal + liabilities",
         And(buffer == INT64_MAX - 2_000_000, debt == 1_000_000, last == 0),
         And(first_ok, Not(second_ok)), low),
        ("time", "last height + 30", And(buffer == 0, debt == 0, last == INT64_MAX),
         And(first_ok, second_ok, out >= required, Not(time_ok)), early),
    )
    for key, name, boundary, trap, bypass in cases:
        _check(report, f"4.a4.{key}.trap", CLEARING, f"Sweep overflow in {name}",
               And(prefix(CHECKED), sample, boundary, trap), kind="overflow_trap",
               notes="Arbitrary initial R5. A trap rejects this branch.", **fields)
        _check(report, f"4.a4.{key}.wrap", CLEARING, f"Sweep after wrap in {name}",
               And(sweep(WRAP), sample, boundary, bypass), sem=WRAP,
               wrappedResult=cooldown if key == "time" else required, **fields)

    # 1/51 = 1.960784...%, whereas 1.96% is exactly 49/2500.
    # Cancel one fee from both sides of 51 * fee > gross before bit-blasting.
    gross = _wide(treasury) + _wide(fee)
    for sem, label in ((CHECKED, "checked"), (WRAP, "wrap")):
        _check(report, f"4.a4.fee.{label}", CLEARING, f"Fee exceeds 1/51 or cap ({label})",
               And(sweep(sem), has_fee, Or(fee > FEE_CAP, _wide(fee) * 50 > _wide(treasury))),
               sem=sem, out1=treasury, out2=fee)
        _check(report, f"4.a4.fee.percent.{label}", CLEARING,
               f"Fee exceeds literal 1.96% of gross outflow ({label})",
               And(sweep(sem), sample, last == 0, buffer == 0, debt == 0, has_fee,
                   _wide(fee) * 2500 > 49 * gross), sem=sem,
               notes="The implemented inclusive ratio permits exactly 1/51. The comment rounds it.",
               out1=treasury, out2=fee, gross=gross)


def _counter_limits(report):
    src, dst = _Book.named("in"), _Book.named("out")
    a, s, limit = src.active, src.auth, bv64("maxBills")
    for v, action in ((15, 3), (16, 0), (16, 6), (17, 0), (17, 6)):
        key = f"4.v{v}.a{action}"
        label = f"V{v} action {action}"
        k = _count(v, action)
        fields = dict(activeBills=a, authSupplyIn=s, maxBills=limit, k=k)
        prefix = _step(v, action, src, dst, limit, counter_trap=True)
        if (v, action) in ((15, 3), (16, 0)):
            _check(report, key + ".trap", BANK[v], label + " overflow after strict pre-check",
                   prefix, kind="overflow_trap", **fields)
            continue
        excess = _wide(a) + _wide(k) > _wide(limit)
        _check(report, key + ".cap", BANK[v], label + " accepts excess count",
               And(_step(v, action, src, dst, limit), excess), **fields)
        # V17:156 and V16:288/V17:353 evaluate the sum inside the test.
        # Exercise the boundary locally, then check consistency with genesis.
        batch = 8 if action == 0 else 1
        edge = And(a == INT64_MAX, limit == INT64_MAX, k == batch, s == batch + 1)
        _check(report, key + ".trap", BANK[v], label + " active counter overflow",
               And(edge, prefix), kind="overflow_trap",
               notes="Local R5 boundary. Inconsistent with an initially complete Long pool.",
               **fields)
        _check(report, key + ".wrap", BANK[v], label + " wrapped count passes limit",
               And(edge, _step(v, action, src, dst, limit, WRAP), excess, dst.active < 0),
               sem=WRAP, activeOut=dst.active, **fields)

    # A healthy pool has a positive sentinel. An issue leaves at least one
    # unit, and a return consumes k actual bills. Include the split fold's
    # s + 1 as a special case of the return bound (split consumes one bill).
    k = sext64(bv32("size"))
    healthy = And(a >= 0, s >= 1, _wide(a) + _wide(s) <= INT64_MAX, k >= 1)
    _check(report, "4.pool.issue", BANKS, "Counter or token arithmetic traps with available supply",
           And(healthy, k <= 8, s > k, Not(And(bv_sadd_ok(a, k), bv_ssub_ok(s, k)))),
           kind="overflow_trap", activeBills=a, authSupplyIn=s, k=k)
    _check(report, "4.pool.return", BANKS, "Token return or active decrement traps in a balanced pool",
           And(healthy, a >= k, Not(And(bv_sadd_ok(s, k), bv_ssub_ok(a, k)))),
           kind="overflow_trap", activeBills=a, authSupplyIn=s, k=k)
    _check(report, "4.pool.split", CLEARING, "Action 6 fold accepts an extra matching output unit",
           And(_step(17, 6, src, dst, limit), bv64("optionalAuth") > 0),
           kind="conservation", authSupplyIn=s, optionalAuth=bv64("optionalAuth"))


def _ranges(report):
    # V17:138-143. All collection operations here use signed Int.
    n, i = bv32("batchSize"), bv32("index")
    stride = c32(24)
    _check(report, "4.v17.indices", BANK[17], "Range proof slice overflows or exceeds batch",
           And(n >= 1, n <= 8, i >= 0, i < n,
               Or(Not(bv_smul_ok(n, stride)), Not(bv_smul_ok(i, stride)),
                  Not(bv_sadd_ok(i, c32(1))), Not(bv_smul_ok(i + 1, stride)),
                  i * stride < 0, (i + 1) * stride > n * stride)),
           kind="overflow_trap", batchSize=n, index=i)

    # V15:113-119, V16:37-39,123-157,263-298, V17:46-48,136-168,328-364.
    # Assuming sound bit OR proofs, the coefficient of H is 0 or UNIT.
    # Doubling and appending a bit is concatenation, MSB first. The scripts
    # operate on points, so Long arithmetic here checks representability of
    # their scalar interpretation. N must be compared UNSIGNED.
    digits = [z3.BitVec(f"bit{i}", 1) for i in range(24)]
    units = z3.ZeroExt(40, z3.Concat(*digits))
    single = units * UNIT

    def outside(x, maximum):
        return Or(x < 0, x > maximum,
                  z3.UGE(z3.ZeroExt(192, x), c256(SECP256K1_N)))

    _check(report, "4.range.single", BANKS, "24-bit amount exceeds Long, N or 1,677,721,500,000",
           Or(Not(bv_smul_ok(units, c64(UNIT))), outside(single, MAX_BILL)),
           kind="conservation", quanta=units, value=single)
    # Induct over independent values, allowing every integer in the proven
    # single-bill interval. This also covers both children on action 6.
    for length in (2, 8):
        total = c64(0)
        bounds, bad = [], []
        for j in range(length):
            amount = bv64(f"amount{j}")
            bounds.extend([amount >= 0, amount <= MAX_BILL])
            bad.append(Not(bv_sadd_ok(total, amount)))
            total = total + amount
        _check(report, f"4.range.sum{length}", CLEARING if length == 2 else BANK[17],
               f"Sum of {length} amounts exceeds Long, N or {length * MAX_BILL:,}",
               And(*bounds, Or(*bad, outside(total, length * MAX_BILL))),
               kind="conservation", total=total)


def _action8_and_v15_a1(report):
    # RC2 (774b4c2): Action 8 ownerColdPk hot-key rotation/pause (V15:53-69, V16:68-87, V17:77-96)
    # and V095-MED-02 tokenized V15 Action 1 solvency attestation (V15:162-180).
    cold_sig = z3.Bool("ownerColdSigned")
    hot_sig = z3.Bool("bankHotSigned")
    unique = z3.Bool("uniqueVaultInput")
    val_in, val_out = bv64("SELF"), bv64("outValue")
    act_in, act_out = bv64("activeIn"), bv64("activeOut")
    auth_in, auth_out = bv64("authIn"), bv64("authOut")
    keys_len, out_keys_len = bv32("keysSize"), bv32("outKeysSize")
    nh0 = bv32("newHotPrefix")
    nh_valid_curve = z3.Bool("newHotCanonicalPoint")
    cold_eq, treas_eq, prop_eq, tok_eq = z3.Bools("coldEq treasEq propEq tokEq")
    r5_eq, r6_eq, r7_eq, r8_eq = z3.Bools("r5Eq r6Eq r7Eq r8Eq")

    for v in BANK:
        expected_len = 66 if v == 15 else 99
        new_hot_ok = And(out_keys_len == keys_len, Or(nh0 == 2, nh0 == 3), nh_valid_curve)
        rotate_ok = And(
            unique, act_in >= 0, keys_len == expected_len, out_keys_len == keys_len,
            cold_eq, True if v == 15 else treas_eq, new_hot_ok,
            prop_eq, _box(val_in), _box(val_out), val_out >= val_in,
            tok_eq, r5_eq, r6_eq, r7_eq, True if v == 15 else r8_eq,
            Implies(r5_eq, act_out == act_in),
            Implies(tok_eq, auth_out == auth_in),
        )
        accepted_a8 = And(rotate_ok, cold_sig)
        _check(report, f"5.v{v}.a8.auth", BANK[v],
               f"V{v} action 8 executes without ownerColdPk signature",
               And(accepted_a8, Not(cold_sig)),
               notes="Only ownerColdPk can rotate/pause bankHotPk; bankHotPk alone is insufficient.",
               ownerColdSigned=cold_sig, bankHotSigned=hot_sig)
        mutated = Or(
            val_out < val_in, Not(tok_eq), Not(prop_eq), Not(cold_eq),
            False if v == 15 else Not(treas_eq),
            Not(r5_eq), Not(r6_eq), Not(r7_eq), False if v == 15 else Not(r8_eq),
            act_out != act_in, auth_out != auth_in, act_in < 0,
            And(nh0 != 2, nh0 != 3), Not(nh_valid_curve),
        )
        _check(report, f"5.v{v}.a8.preserve", BANK[v],
               f"V{v} action 8 drains reserves, mutates state/keys, or sets invalid hot point",
               And(accepted_a8, mutated), kind="conservation",
               SELF=val_in, outValue=val_out, activeIn=act_in, activeOut=act_out,
               authIn=auth_in, authOut=auth_out, newHotPrefix=nh0)

    # Co-spending Action 8 with ANY bill path (Paths 0/1/4 change authSupply; Paths 2/3 own OUTPUTS(0))
    bill_path = bv32("billPath")
    out0_is_vault = z3.Bool("out0IsVaultProp")
    out0_is_bill = z3.Bool("out0IsBillProp")
    a8_constraints = And(auth_in >= 1, auth_out == auth_in, out0_is_vault, Not(And(out0_is_vault, out0_is_bill)))
    bill_req = Or(
        And(bill_path == 0, bv_ssub_ok(auth_in, ONE), auth_out == auth_in - ONE),
        And(bill_path == 1, auth_out > auth_in),
        And(bill_path == 2, out0_is_bill),
        And(bill_path == 3, out0_is_bill),
        And(bill_path == 4, bv_sadd_ok(auth_in, ONE), auth_out == auth_in + ONE),
    )
    _check(report, "5.a8.cospend", ", ".join((BANKS, BILL15, BILL17)),
           "Action 8 co-spends with any bill path (0..4)",
           And(a8_constraints, bill_req),
           billPath=bill_path, authIn=auth_in, authOut=auth_out)

    # Action 8 with activeBills > 0 preserves Action 7 bearer escape eligibility verbatim
    h, m = bv32("HEIGHT"), bv64("maturity")
    face, floor = bv64("face"), bv64("minFloor")
    val_post = bv64("valAfterA8")
    act_post, auth_post = bv64("activeAfterA8"), bv64("authAfterA8")
    escape_before = And(act_in > 0, _window(h, m), face > 0, _box(val_in),
                        bv_ssub_ok(val_in, face), val_in - face >= floor, val_in - face >= 2_000_000)
    a8_step = And(val_post >= val_in, _box(val_post), act_post == act_in, auth_post == auth_in)
    escape_after = And(act_post > 0, _window(h, m), face > 0,
                       bv_ssub_ok(val_post, face), val_post - face >= floor, val_post - face >= 2_000_000)
    _check(report, "5.a8.escape_preserved", BANKS,
           "Action 8 hot-key rotation/pause disables a valid Action 7 bearer exit",
           And(escape_before, a8_step, Not(escape_after)), kind="liveness",
           SELF=val_in, valAfterA8=val_post, face=face, minFloor=floor, activeIn=act_in)

    # RC2 V095-MED-02: Tokenized V15 Action 1 (meta.size == 4, tokens.size == 2)
    liab = bv64("var2Long")
    meta_len, tok_len = bv32("v15MetaSize"), bv32("v15TokSize")
    v15_a1_tok = And(
        meta_len == 4, tok_len == 2, _box(val_in), _box(val_out),
        liab >= 0, bv_sadd_ok(liab, floor), val_in >= liab + floor, val_out >= val_in,
    )
    _check(report, "4.v15.a1.tokenized", BANK[15],
           "Tokenized V15 action 1 passes below liabilities + floor or drops reserve",
           And(v15_a1_tok, Or(_wide(val_in) < _wide(liab) + _wide(floor), val_out < val_in, val_out < floor)),
           kind="conservation", SELF=val_in, outValue=val_out, minFloor=floor, var2Long=liab)


def run_theorem() -> TheoremReport:
    started = time.perf_counter()
    report = TheoremReport(
        theorem_id="T1", title="Reserve Conservation & Cold-Sweep Invariant",
        contracts=[BANK[15], BILL15, BANK[16], BANK[17], BILL17, RESERVE],
    )
    _cold_and_induction(report)
    _escapes(report)
    _issuance(report)
    _timing(report)
    _v03r(report)
    _solvency_and_sweep(report)
    _counter_limits(report)
    _ranges(report)
    _action8_and_v15_a1(report)
    report.elapsed_ms = (time.perf_counter() - started) * 1000
    return report


if __name__ == "__main__":
    result = run_theorem()
    print(f"{result.theorem_id}  {result.title}  ({result.elapsed_ms:.0f} ms)")
    for check in result.checks:
        print(f"{check.status:7} {check.check_id:28} {check.title}")
        if check.model:
            print("        " + ", ".join(f"{k}={v}" for k, v in check.model.items()))
    unknown = len(result.checks) - result.unsat_count - result.sat_count
    traps = sum(c.status == "SAT" and c.property_kind == "overflow_trap" for c in result.checks)
    print(f"{len(result.checks)} checks | {result.unsat_count} UNSAT | {result.sat_count} SAT "
          f"({result.real_exploit_sat_count} checked including {traps} traps, "
          f"{result.sat_count - result.real_exploit_sat_count} hypothetical wrap) | {unknown} UNKNOWN")
    print("SAT models are arithmetic witnesses. Traps reject execution. VM validation is separate.")
    if unknown:
        raise SystemExit(1)
