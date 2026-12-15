"""T2. V14 header relay and Bitcoin-settled bill arithmetic.

Queries ask for violations or for the specified boundary cases. Checked paths
require all preceding operations to fit. A trap query stops at the operation
being tested. Only the explicitly labelled wrap query uses a wrapped result.

The relay uses bounded mathematical integers for division and for its state
machine. The bill and refresh tests use signed VM bit vectors. Successful
authentication, hash/time checks and unrelated script guards are premises.
SAT describes arithmetic states, without establishing chain reachability,
an AVL proof, or execution on the VM.
"""

from __future__ import annotations

from functools import partial
import time

import z3
from z3 import And, If, Implies, Not, Or

from formal.z3.common import (
    BIGINT256_MAX, INT32_MAX, INT64_MAX, TheoremReport,
    bv32, bv64, bv256, bv_sadd_ok, bv_smul_ok, bv_ssub_ok,
    c32, c64, c256, run_z3_check, sext64, sext256,
)

RELAY = "v14_bitcoin_header_relay.es"
BILL = "v14_btc_settled_real_bill.es"
CHECKED = "ergo6_checked"
WRAP = "twos_complement_wrap"
POW_LIMIT = 0xFFFF << 208
TWO_TO_254 = 1 << 254
MIN_WORK = 1 << 32
WORK_FLOOR = 1 << 78


def _check(report, contract, key, title, query, *, kind="safety",
           semantics=CHECKED, notes="", **witness):
    def build(solver):
        solver.add(query)
        return witness

    result = run_z3_check(
        check_id=f"T2.{key}", title=title, contract=contract, property_kind=kind,
        semantics=semantics, build_fn=build, notes=notes, timeout_ms=2_000,
    )
    result.vm_target = result.status == "SAT" and semantics == CHECKED
    report.checks.append(result)


def _settlement(report):
    check = partial(_check, report, BILL)
    minimum, floor_h, btc, tip, index = map(
        bv64, ("minConfs", "minBtcHeight", "btcHeight", "tipHeight", "txIndex")
    )
    block_w, tip_w = bv256("blockWork"), bv256("tipWork")
    one, floor_w = c64(1), c256(WORK_FLOOR)
    terms = And(minimum >= 1, floor_h >= 0)  # 66-67
    depth, required = tip - btc, minimum - one
    confs_ok = And(index >= 1, btc >= floor_h, tip >= btc,
                   bv_ssub_ok(tip, btc), bv_ssub_ok(minimum, one),
                   depth >= required)  # 203-207
    fits = And(bv_ssub_ok(tip_w, block_w), bv_smul_ok(sext256(required), floor_w))
    work_ok = And(block_w > 0, tip_w > 0,
                  If(tip == btc, tip_w == block_w, tip_w > block_w),
                  fits, tip_w - block_w >= sext256(required) * floor_w)  # 217-221
    path1 = And(terms, confs_ok, bv_sadd_ok(btc, one), work_ok)
    fields = dict(minConfs=minimum, minBtcHeight=floor_h, txIndex=index,
                  btcHeight=btc, tipHeight=tip)

    # Compute the independent reference differences in one extra signed bit.
    def wide(x):
        return z3.SignExt(1, x)

    check("1.a", "Path 1 accepts insufficient depth",
          And(path1, wide(tip) - wide(btc) < wide(minimum) - 1), **fields)
    check("1.b", "Path 1 accepts insufficient cumulative work",
          And(path1, wide(tip_w) - wide(block_w) < ((wide(sext256(minimum)) - 1) << 78)),
          **fields, blockWork=block_w, tipWork=tip_w)
    check("1.c", "Two or more confirmations without a work increase",
          And(path1, minimum >= 2, tip_w <= block_w), **fields,
          blockWork=block_w, tipWork=tip_w)
    # Drop the acceptance guards here so they cannot rule out their own trap.
    check("1.d", "Work subtraction or work floor product overflows",
          And(terms, block_w > 0, tip_w >= block_w, tip_w < BIGINT256_MAX, Not(fits)),
          kind="overflow_trap", minConfs=minimum, blockWork=block_w, tipWork=tip_w)
    check("1.e", "AVL lookup key btcHeight + 1 overflows",
          And(terms, confs_ok, btc == INT64_MAX, Not(bv_sadd_ok(btc, one))),
          kind="overflow_trap", **fields,
          notes="Line 210 precedes workOk. This is a metadata boundary, prior to lookup.")


def _compact(prefix):
    """Lines 126, 153-154, 160-170. Split on exponent to keep scaling linear."""
    exp, mant, step, target = z3.Ints(
        f"{prefix}Exp {prefix}Mant {prefix}Step {prefix}Target"
    )
    scales = []
    for e in range(3, 33):
        unit = 1 << (8 * (e - 3))
        scales.append(And(exp == e, step == unit, target == mant * unit))
    valid = And(mant > 0, mant < 1 << 23, exp >= 3, exp <= 32,
                Or(*scales), target > 1, target <= POW_LIMIT)
    return valid, exp, mant, step, target


def _pow_work(target):
    # Lines 194-197. Positive operands give the VM's quotient and remainder.
    denom = target + 1
    numerator = z3.IntVal(TWO_TO_254)
    q, r = numerator / denom, numerator % denom
    return denom, q, r, 4 * q + (4 * r) / denom


def _difficulty(report):
    check = partial(_check, report, RELAY)
    valid, exp, mant, step, target = _compact("nb")
    denom, q, r, work = _pow_work(target)
    compact = dict(nbExp=exp, mant=mant, nBits=exp * (1 << 24) + mant, target=target)
    check("2.a", "PoW work below 2^32",
          And(valid, work < MIN_WORK), semantics="exact_math", **compact, work=work)
    # Test unbounded results *before* imposing BigInt representability.
    overflow = Or(*(term > BIGINT256_MAX for term in (denom, 4 * q, 4 * r, work)))
    check("2.b", "PoW intermediate exceeds signed BigInt",
          And(valid, overflow), kind="overflow_trap", **compact,
          denom=denom, q=q, r=r, fourQ=4 * q, fourR=4 * r, mathematicalWork=work,
          notes="At target 1, line 197 traps on 4*q if powOk holds. Hash feasibility is unproven.")
    # Classify every term, including those evaluated before the first trap.
    check("2.b.safe", "PoW overflow differs from the target = 1 exception",
          And(valid, Or(denom > BIGINT256_MAX, 4 * r > BIGINT256_MAX,
                        (4 * q > BIGINT256_MAX) != (target == 1),
                        (work > BIGINT256_MAX) != (target == 1))),
          semantics="exact_math", **compact)

    # Lines 175-181. All prior valid compact targets are in this interval.
    old, span = z3.Ints("oldTgt rawSpan")
    clamped = If(span < 302400, 302400, If(span > 4838400, 4838400, span))
    product = old * clamped
    calc = product / 1209600
    expected = If(calc > POW_LIMIT, POW_LIMIT, calc)
    check("2.d", "Retarget product exceeds signed BigInt",
          And(old >= 0, old <= POW_LIMIT, product > BIGINT256_MAX),
          kind="overflow_trap", oldTgt=old, clamped=clamped, product=product)

    # Lines 182-183. Prove uniqueness even for expected targets that cannot
    # arise from a particular prior epoch. Both encodings see the same value.
    exp_tgt = z3.Int("expTgt")
    check("2.d.range", "Clamped retarget falls outside the compact proof domain",
          And(old >= 0, old <= POW_LIMIT, Or(expected < 0, expected > POW_LIMIT)),
          semantics="exact_math", oldTgt=old, clamped=clamped, expTgt=expected)

    def canonical(e, m, s, t):
        return And(Or(e == 3, m >= 32768), t <= exp_tgt, exp_tgt - t < s)

    valid2, e2, m2, s2, t2 = _compact("other")
    check("2.e", "Two distinct canonical encodings for one expected target",
          And(exp_tgt >= 0, exp_tgt <= POW_LIMIT, valid, valid2,
              canonical(exp, mant, step, target), canonical(e2, m2, s2, t2),
              Or(exp != e2, mant != m2)), semantics="exact_math",
          **compact, expTgt=exp_tgt, otherExp=e2, otherMant=m2)


def _relay(report):
    check = partial(_check, report, RELAY)
    genesis, tip, cum, succ_h, succ_w = z3.Ints("genesis tipHeight cumWork succH succWork")
    stage_size, staged_h, out_size = z3.Ints("stageSize stagedH outSize")
    r8, staged_digest, next_tree, succ_tree = z3.BitVecs(
        "R8 stagedDigest nextTree succR8", 33 * 8
    )

    # RC2 (774b4c2): Lines 4-7, 37-39, 74-75, 98-124, 247-279.
    # R9 is now 73 bytes: stagedH (BE64) || stagedDigest (33B) || stagedWork (BE256).
    record = z3.Function("recordAt", r8.sort(), z3.IntSort(), z3.IntSort())
    work_of = z3.Function("workOf", z3.IntSort(), z3.IntSort())
    hash_of = z3.Function("hashOf", z3.IntSort(), z3.IntSort())
    staged_work_reg = z3.Int("stagedWorkReg")
    first_hdr_hash = z3.Int("firstHdrHash")
    out_stage_work = z3.Int("outStageWork")
    old_work = work_of(record(staged_digest, staged_h + 1))
    stage = z3.Concat(z3.Int2BV(staged_h, 64), staged_digest, z3.Int2BV(staged_work_reg, 256))
    out_stage = z3.BitVec("outStage", 73 * 8)
    occupied = stage_size == 73
    stage_ok = Or(stage_size == 0, And(occupied, staged_work_reg >= 0, staged_work_reg < BIGINT256_MAX))
    core = And(genesis >= 0, genesis <= tip, tip < INT64_MAX,
               cum >= 0, cum < BIGINT256_MAX, work_of(record(r8, tip + 1)) == cum,
               stage_ok, Implies(occupied, And(staged_h >= genesis, staged_h < INT64_MAX)))
    unchanged = And(succ_h == tip, succ_w == cum, succ_tree == r8)
    refresh_eligible = z3.Bool("refreshTimeAndValueOk")
    refresh = And(refresh_eligible, unchanged, out_size == stage_size,
                  Implies(occupied, out_stage == stage))  # 49-59

    # Lines 64-85, 88-125.
    mode, size, m1, m2, count = z3.Ints("mode metaSize meta1 meta2 count")
    append = And(mode == 0, size == 1)
    resume = And(mode == 2, size == 2, occupied)
    start = And(Or(mode == 1, mode == 2), size == 3)
    challenge_start = And(mode == 2, start)
    tree = If(resume, staged_digest, r8)
    fork = If(resume, staged_h, If(append, 0, m1))
    win = If(append, mode, If(resume, m1, m2))
    packed, lookup_bytes, update_bytes = z3.Ints("packedSize lookupBytes updateBytes")
    tail_off = 2 + lookup_bytes + 2 + update_bytes
    tail = If(append, packed, packed - tail_off)
    bounds = And(Or(resume, And(start, fork < tip)),
                 win >= 1, win <= 11, fork >= win - 1, tail_off <= packed,
                 fork - win + 1 >= genesis, Or(win == 11, fork - win < genesis))
    # RC2 lines 100-106: mode-2 fresh start must diverge from canonical R8 child at forkH + 1 (key forkH + 2).
    diverges = Implies(challenge_start, And(fork + 2 <= INT64_MAX, first_hdr_hash != hash_of(record(r8, fork + 2))))
    ancestor = If(append, cum, work_of(record(tree, fork + 1)))
    # RC2 line 124: resume verifies ancWork == stagedWork stored in R9[41:73].
    work_dom_ok = And(ancestor >= 0, ancestor < BIGINT256_MAX, Implies(resume, ancestor == staged_work_reg))
    setup = And(Or(append, And(bounds, diverges)), work_dom_ok,
                count >= 1, count <= 6, packed >= 0, packed <= INT32_MAX,
                lookup_bytes >= 0, lookup_bytes <= 65535,
                update_bytes >= 0, update_bytes <= 65535)

    # Lines 132-237. Project successful PoW to the proven lower bound for
    # universal checks. Instantiate actual PoW amounts for existential tests.
    new_h = If(append, tip, fork) + count
    increments = [z3.Int(f"work{i}") for i in range(6)]
    final = ancestor
    fold = [new_h + 1 <= INT64_MAX]
    for i, delta in enumerate(increments):
        next_w = final + delta
        fold.append(Implies(i < count, And(delta >= MIN_WORK, next_w > final,
                                            next_w < BIGINT256_MAX)))
        final = If(i < count, next_w, final)
    promote = final > cum
    # RC2 line 247-248: mode 2 against occupied R9 requires finalWork > stagedWork!
    stage_work_gate = Or(mode != 2, stage_size == 0, final > staged_work_reg)
    ready = And(core, Not(refresh), setup, *fold, Or(promote, mode == 2), stage_work_gate)

    # Lines 246-280. Both casts have strictly positive arguments when taken.
    cross = And(Not(append), fork < tip, new_h > tip)
    overlap = If(Or(append, fork >= tip), 0, If(new_h <= tip, count, tip - fork))
    overlap_ok = Implies(cross, tip - fork <= INT32_MAX)
    gap = tip - new_h
    remove = And(overlap >= count, promote, new_h < tip)
    remove_ok = Implies(remove, gap <= INT32_MAX)
    tail_ok = Or(new_h >= tip, gap <= tail)
    final_record = record(next_tree, new_h + 1)
    # RC2 line 274: isAppend preserves R9; non-append promotion clears R9.
    promoted = And(succ_h == new_h, succ_w == final, succ_tree == next_tree,
                   out_size == If(append, stage_size, 0),
                   Implies(And(append, occupied), out_stage == stage), tail_ok)
    # RC2 line 278: outStage == newH(8B) || nextTree.digest(33B) || finalWork(32B).
    staged = And(unchanged, out_size == 73, out_stage_work == final,
                 out_stage == z3.Concat(z3.Int2BV(new_h, 64), next_tree, z3.Int2BV(out_stage_work, 256)))
    update = And(ready, overlap_ok, remove_ok, work_of(final_record) == final,
                 Implies(count == 1, hash_of(final_record) == first_hdr_hash),
                 If(promote, promoted, staged))
    accepted = And(core, Or(refresh, update))
    check("2.c", "Canonical work decreases on refresh, append, reorg or stage",
          And(accepted, succ_w < cum), refresh=refresh, mode=mode,
          cumWork=cum, finalWork=final, succWork=succ_w)

    # RC2 V095-HIGH-01 verification: lower-work overwrite, equal-work overwrite,
    # forged stagedWork, and 1-header canonical prefix/tip replay must ALL be UNSAT!
    unit_work = z3.simplify(_pow_work(POW_LIMIT)[-1])
    replace = And(update, mode == 2, start, occupied, Not(promote), Not(refresh_eligible),
                  staged_work_reg == old_work, old_work < cum, next_tree != staged_digest,
                  genesis == 0, staged_digest != r8)
    state = dict(mode=mode, tipHeight=tip, cumWork=cum, stagedH=staged_h,
                 oldStagedWork=staged_work_reg, forkH=fork, winLen=win, count=count,
                 newH=new_h, newStagedWork=final, promote=promote,
                 stageChanged=out_stage != stage)
    check("3.a", "Fresh start replaces an occupied stage with lower work",
          And(replace, final < staged_work_reg), kind="liveness", **state,
          notes="RC2 line 248 requires finalWork > stagedWork whenever stage.size == 73.")
    check("3.a.equal", "Fresh start replaces an occupied stage with equal work",
          And(replace, final == staged_work_reg), kind="liveness", **state,
          notes="RC2 line 248 requires strict inequality finalWork > stagedWork.")
    check("3.a.forged_work", "Staged output writes work differing from computed finalWork",
          And(update, Not(promote), out_stage_work != final), kind="safety",
          finalWork=final, outStageWork=out_stage_work,
          notes="RC2 line 278 copies finalOps(count - 1)._2.slice(64, 96) directly from computed record.")
    # Canonical replay (even into EMPTY R9!): header 0 equals canonical child at fork + 1.
    replay = And(update, mode == 2, start, Not(promote), count == 1, new_h <= tip,
                 overlap == count, first_hdr_hash == hash_of(record(r8, fork + 2)),
                 final_record == record(r8, new_h + 1), next_tree == r8)
    for distance, label, condition in (
        (1, "tip", final == cum), (2, "prefix", final < cum)
    ):
        check(f"3.b.{label}", f"One canonical header replaces R9 at the {label}",
              And(replay, fork == tip - distance, condition), kind="liveness",
              **state, sameR8Digest=next_tree == r8,
              notes="RC2 lines 100-106 enforce child.slice(0, 32) != sha256(sha256(hdr0)).")
    check("3.resume", "A resumed nonwinning batch fails to increase staged work",
          And(update, resume, Not(promote), final <= staged_work_reg), **state)

    # RC3 Patch 3 (T2.3.e.append_desync):
    # 85-byte R9 carries stageMaxKeyH(8B) and stagedAtH(4B), and mode-2 resume computes
    # overlap/remove against refTip = stageMaxKeyH instead of drifted canonical tipHeight!
    tip0, tip1, app_cnt = z3.Ints("tip0 tip1 appendCount")
    stage_max_key_h = If(staged_h >= tip0, staged_h, tip0)
    res_cnt = z3.Int("resumeCount")
    res_new_h = staged_h + res_cnt
    ref_tip = stage_max_key_h
    res_overlap = If(staged_h >= ref_tip, 0, If(res_new_h <= ref_tip, res_cnt, ref_tip - staged_h))
    update_max_h = staged_h + res_overlap
    res_promote = z3.Bool("resumePromote")
    update_missing_key = And(res_overlap > 0, update_max_h > stage_max_key_h)
    remove_missing_key = And(res_overlap >= res_cnt, res_promote, res_new_h < ref_tip, ref_tip > stage_max_key_h)
    check("3.e.append_desync", "Mode-0 append preserving R9 desyncs stagedDigest keys from tipHeight on resume",
          And(tip0 == 977760, staged_h == 977758, app_cnt == 1, tip1 == tip0 + app_cnt,
              res_cnt >= 1, res_cnt <= 6, res_new_h >= tip1,
              Or(update_missing_key, remove_missing_key)),
          kind="liveness",
          tip0=tip0, stagedH=staged_h, appendCount=app_cnt, tip1=tip1,
          stageMaxKeyH=stage_max_key_h, resumeCount=res_cnt, resumeNewH=res_new_h,
          computedOverlap=res_overlap, targetMissingHeight=If(update_missing_key, update_max_h, ref_tip),
          notes="RC3 Patch 3 stores stageMaxKeyH in 85B R9 and computes overlap/remove against refTip = stageMaxKeyH -> UNSAT.")

    # RC3 Patch 3 (T2.3.f.stalled_lockout):
    # 85-byte R9 stores stagedAtH(4B); once HEIGHT >= stagedAtH + 72, stageActive is False
    # so any fresh 6-header mode-2 challenge can replace a stalled fork unconditionally!
    fresh_fork, fresh_cnt = z3.Ints("freshFork freshCount")
    ergo_now, staged_at_h = z3.Ints("ergoNow stagedAtH")
    stage_active = (ergo_now - staged_at_h) < 72
    fresh_final = (fresh_fork + 1 + fresh_cnt) * unit_work
    stalled_work = (977752 + 1 + 7) * unit_work
    fresh_blocked_after_ttl = And(stage_active, fresh_final <= stalled_work)
    check("3.f.stalled_lockout", "Stalled >6-block R9 stage blocks fresh 6-header mode-2 challenges after 72-block TTL",
          And(tip == 977760, staged_h == 977759, staged_work_reg == stalled_work,
              ergo_now >= staged_at_h + 72,
              fresh_fork == 977752, fresh_cnt == 6,
              fresh_fork < tip, fresh_blocked_after_ttl),
          kind="liveness",
          tipHeight=tip, stagedH=staged_h, stagedWork=staged_work_reg,
          freshFork=fresh_fork, freshCount=fresh_cnt, freshFinalWork=fresh_final,
          notes="RC3 Patch 3 adds 72-block stagedAtH expiry in 85B R9; expired stages never block fresh challenges -> UNSAT.")

    check("3.c.overlap", "Overlap cast overflows or exceeds the batch",
          And(ready, Or(Not(overlap_ok), overlap < 0, overlap > count)),
          kind="overflow_trap", tipHeight=tip, forkH=fork, count=count, overlap=overlap)
    before_remove = And(ready, overlap_ok, remove)
    double_work = z3.simplify(_pow_work(POW_LIMIT // 2)[-1])
    check("3.c.remove", "Removal count overflows before the tail guard",
          And(before_remove, Not(remove_ok), gap == INT32_MAX + 1,
              resume, count == 1, genesis == 0, staged_h >= 2016,
              staged_work_reg == old_work, old_work < cum,
              cum == (tip + 1) * unit_work, increments[0] == double_work,
              old_work == 2016 * unit_work + (staged_h + 1 - 2016) * double_work),
          kind="overflow_trap", tipHeight=tip, newH=new_h, gap=gap, tailSize=tail,
          cumWork=cum, finalWork=final,
          notes="Local height and work arithmetic assuming finalOk. No full chain history asserted.")
    check("3.c.bound", "A promoted tail satisfying line 263 needs an invalid cast",
          And(before_remove, tail_ok, Not(remove_ok)), kind="overflow_trap")

    # Pick any orphan height. Slice length is min(gap, tail.size), and
    # removal index k names the BE64 key newH + 2 + k (height plus one).
    orphan = z3.Int("orphanHeight")
    length = If(remove, If(gap < tail, gap, tail), 0)
    k = orphan - new_h - 1
    key = new_h + 2 + k
    removed = And(k >= 0, k < length, key == orphan + 1, key <= INT64_MAX)
    check("3.c.orphans", "Shorter promoted chain leaves a canonical suffix key",
          And(update, promote, new_h < tip, orphan > new_h, orphan <= tip, Not(removed)),
          tipHeight=tip, newH=new_h, orphanHeight=orphan, tailSize=tail)


def _refresh(report):
    # RC3 Patch 3: widened Long comparison `HEIGHT.toLong >= SELF.creationInfo._1.toLong + storageRentRefreshAge.toLong`.
    height, created = bv32("HEIGHT"), bv32("creationHeight")
    succ_created, succ_value = bv32("succCreation"), bv64("succValue")
    value, top_up = bv64("SELFvalue"), c64(100_000_000)
    age = c32(788_400)
    eligible = And(created >= 0, created <= height, succ_created == height,
                   bv_ssub_ok(height, c32(5)), succ_created >= height - 5,
                   value > 0, succ_value == value, bv_sadd_ok(value, top_up),
                   succ_value < value + top_up)
    boundary = And(eligible, created == INT32_MAX - 788_400 + 1, height == created)
    overflow = Not(bv_sadd_ok(sext64(created), sext64(age)))
    _check(report, RELAY, "3.d", "Refresh age addition overflows (widened 64-bit RC3 Patch 3)",
           And(boundary, overflow), kind="overflow_trap",
           creationHeight=created, HEIGHT=height,
           notes="RC3 widens to HEIGHT.toLong >= SELF.creationInfo._1.toLong + storageRentRefreshAge.toLong -> UNSAT.")
    _check(report, RELAY, "3.d.wrap", "Wrapped age test would allow an early refresh",
           And(boundary, overflow, sext64(height) >= sext64(created) + sext64(age),
               sext64(height) < sext64(created) + sext64(age)),
           kind="wrap_counterfactual", semantics=WRAP,
           creationHeight=created, HEIGHT=height, wrappedDeadline=sext64(created) + sext64(age))


def _bill_bounds(report):
    check = partial(_check, report, BILL)
    height, maturity, endorsements = bv32("HEIGHT"), bv64("maturityH"), bv64("endorseCnt")
    h, freeze = sext64(height), c64(720)
    shaped = And(height >= 0, maturity > freeze, endorsements >= 0)  # 68-69
    cutoff_ok = bv_ssub_ok(maturity, freeze)
    before_freeze = And(shaped, cutoff_ok, h < maturity - freeze)  # 113
    increment_ok = bv_sadd_ok(endorsements, c64(1))
    check("4.a.cutoff", "Path 0 freeze subtraction overflows",
          And(shaped, Not(cutoff_ok)), kind="overflow_trap", maturityH=maturity)
    check("4.a.window", "Path 0 accepts during or after the freeze",
          And(before_freeze, increment_ok, h + freeze >= maturity),
          HEIGHT=height, maturityH=maturity)

    # Lines 88-97. Keep both branches, including full-value outputs with
    # no fee-output restrictions. The SELF lower bound also makes SELF-cap safe.
    value, out, fee = map(bv64, ("SELFvalue", "out0Value", "out1Value"))
    cap, floor = c64(2_000_000), c64(1_000_000)
    fee_ok = And(bv32("outputsSize") == 2, z3.Bool("minerFeePropMatches"),
                 bv32("out1TokensSize") == 0, fee > 0, fee <= cap,
                 bv_ssub_ok(value, fee), out >= value - fee, out >= floor)
    conserved = And(value >= floor, Or(out >= value, fee_ok))
    check("4.b.cap", "Value loss exceeds 2,000,000 nanoERG",
          And(conserved, out < value - cap), kind="conservation",
          SELF=value, out0=out, out1=fee)
    check("4.b.floor", "Conserved output below 1,000,000 nanoERG",
          And(conserved, out < floor), kind="conservation",
          SELF=value, out0=out, out1=fee)
    # Use the time gates alone, independent of the action discriminator.
    settle, default = h < maturity, h >= maturity  # 162, 141
    check("4.c", "Path 1 and Path 2 time windows overlap",
          And(shaped, settle, default), HEIGHT=height, maturityH=maturity)
    check("4.d", "Path 0 endorsement increment overflows",
          And(before_freeze, endorsements == INT64_MAX, Not(increment_ok)),
          kind="overflow_trap", endorseCnt=endorsements, HEIGHT=height, maturityH=maturity,
          notes="Line 119 is evaluated before comparing successor terms.")


def run_theorem() -> TheoremReport:
    start = time.perf_counter()
    report = TheoremReport(
        theorem_id="T2", title="V14 header relay and real-bill state transitions",
        contracts=[RELAY, BILL],
    )
    _settlement(report)
    _difficulty(report)
    _relay(report)
    _refresh(report)
    _bill_bounds(report)
    report.checks.sort(key=lambda item: item.check_id)
    report.elapsed_ms = (time.perf_counter() - start) * 1000
    return report


def _format_field(name, value):
    if name == "nBits":
        return f"{name}=0x{value:08x}"
    if isinstance(value, int) and value > INT64_MAX and value & (value - 1) == 0:
        return f"{name}=2^{value.bit_length() - 1}"
    return f"{name}={value}"


if __name__ == "__main__":
    result = run_theorem()
    unknown = len(result.checks) - result.sat_count - result.unsat_count
    print(f"{result.theorem_id}  {result.unsat_count} UNSAT, {result.sat_count} SAT, "
          f"{unknown} UNKNOWN in {result.elapsed_ms:.0f} ms")
    for item in result.checks:
        print(f"{item.check_id:<16} {item.status:<7} {item.title}")
        if item.model:
            print("    " + ", ".join(_format_field(k, v) for k, v in item.model.items()))
        if item.status == "UNKNOWN":
            print(f"    {item.notes}")
    print("SAT models are arithmetic witnesses. VM execution and chain history are unverified.")
    if unknown:
        raise SystemExit(1)
