"""T4. V14B bounty accounting and V14 canonical relay composition.

Safety is checked on the V14B predicates themselves, allowing *any* relay
metadata, including higher-work reorgs. This covers all successful V14 spends.
V14 refresh and unpromoted staging preserve R7 and cannot satisfy progressOk.
For reachability we instantiate V14's append branch with local PoW headers.
AVL proof validity, point decoding and the DLog proof are external predicates.
The liveness result assumes strictly increasing future canonical heights.

Run with python -m formal_z3.theorem4_v14b_tip_bounty.
"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter
from typing import NamedTuple

import z3

from formal.z3.common import (
    BIGINT256_MAX, ERGO_MAX_SUPPLY_NANOERG, INT64_MAX, TheoremReport,
    bv32, bv64, bv256, bv_sadd_ok, bv_smul_ok, bv_ssub_ok,
    c32, c64, c256, run_z3_check, sext64,
)

BOUNTY = "v14b_relay_tip_bounty.es"
RELAY = "v14_bitcoin_header_relay.es"
CHECKED = "ergo6_checked"
WRAP = "twos_complement_wrap"
MIN = 1_000_000
FEE_MAX = 1_500_000
FEE_HASH = int("e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375", 16)


def _min(a, b):
    return z3.If(a > b, b, a)


def _wide(x):
    """Exact property arithmetic, including sums of outputs and 51 * fee."""
    return z3.SignExt(64, x)


class Reserve:
    """Typed R4/R5 payloads plus lengths so absent/malformed registers fail."""

    def __init__(self, name):
        self.value = bv64(name + ".value")
        # Equality labels for opaque byte strings and token collections.
        self.script, self.tokens = bv256(name + ".script"), bv256(name + ".tokens")
        self.r4 = z3.BitVec(name + ".R4", 98 * 8)
        self.r4_len, self.r5_len = bv32(name + ".R4.size"), bv32(name + ".R5.size")
        self.r5 = tuple(bv64(f"{name}.R5[{i}]") for i in range(6))
        self.rate, self.cap, self.floor, self.target, self.high, self.total = self.r5
        self.nft = z3.Extract(783, 528, self.r4)
        self.cold = z3.Extract(527, 264, self.r4)
        self.treasury = z3.Extract(263, 0, self.r4)
        self.shape = z3.And(self.r4_len == 98, self.r5_len == 6)
        self.params = z3.And(
            self.shape, self.rate > 0, self.cap >= self.rate, self.floor >= MIN,
            self.target > 0, self.high >= 0, self.total >= 0,
        )

    def successor(self, out, high, total):
        expected = (*self.r5[:4], high, total)
        return z3.And(
            out.shape, out.script == self.script, out.tokens == self.tokens,
            out.r4 == self.r4, *(a == b for a, b in zip(out.r5, expected)),
        )


class Relay:
    """A relay at index zero. V14B observes only the identity, height and work."""

    def __init__(self, name):
        self.value, self.work = bv64(name + ".value"), bv256(name + ".R7")
        self.height, self.meta_len = bv64(name + ".R5[0]"), bv32(name + ".R5.size")
        self.script = bv256(name + ".script")
        self.size, self.nft, self.units = (
            bv32(name + ".tokens.size"), bv256(name + ".id"), bv64(name + ".units")
        )
        # Equality of single-entry token collections includes id AND quantity.
        self.tokens = z3.Concat(self.size, self.nft, self.units)
        self.tip_hash = bv256(name + ".R4")
        self.bits, self.epoch = bv64(name + ".R5[1]"), bv64(name + ".R5[2]")
        self.time_count = bv32(name + ".R6.size")
        self.times = tuple(bv64(f"{name}.R6[{i}]") for i in range(11))
        self.tree_defined = z3.Bool(name + ".R8.isDefined")
        self.stage_size = bv32(name + ".R9.size")

    def continuity(self, out):
        return z3.And(
            self.size == 1, self.units == 1, out.tokens == self.tokens,
            out.script == self.script, self.value >= 0, out.value >= self.value,
            self.meta_len == 3, out.meta_len == 3,
        )

    def at_tip(self, tip):
        return z3.And(
            self.tip_hash == tip.digest, self.height == tip.height, self.meta_len == 3,
            self.bits == tip.bits, self.epoch == tip.epoch, self.time_count == len(tip.times),
            *(self.times[i] == t for i, t in enumerate(tip.times)),
            self.work == tip.work, self.tree_defined,
        )


def _sweep_amounts(value, floor, out0, out1, fee):
    """V14B 148-162, including both checked subtractions in source order."""
    balance = value - out0
    swept = balance - fee
    return z3.And(
        bv_ssub_ok(value, out0), bv_ssub_ok(balance, fee),
        out0 == floor, out1 >= swept, out1 >= MIN, fee > 0, fee <= FEE_MAX,
        bv_smul_ok(fee, c64(50)), out1 >= fee * 50,
    )


class Spend:
    """One V14B reduction. The selected input index represents the SELF.id test."""

    def __init__(self, name, box, out, old, new):
        self.action = z3.BitVec(name + ".action", 8)  # resolved, default 0
        self.index = bv32(name + ".selfIndex")
        self.inputs, self.outputs = bv32(name + ".inputs"), bv32(name + ".outputs")
        base = z3.And(box.value >= 0, self.index >= 0, self.inputs > self.index)
        public = z3.And(base, box.params, out.value >= 0)
        unchanged = box.successor(out, box.high, box.total)

        # Action 0 (RC3 Patch 1): clamp paidHeaders = min(capped - highWater, 6L),
        # overflow-safe allowedPayout = if (rate > cap / paid) cap else paid * rate!
        self.capped = _min(new.height, box.target)
        self.raw_delta = self.capped - box.high
        self.paid = _min(self.raw_delta, c64(6))
        self.progress = z3.And(
            public, self.action == 0, self.index == 1, self.inputs >= 2, self.outputs >= 2,
            old.continuity(new), old.nft == box.nft,
            bv_ssub_ok(self.capped, box.high), new.work > old.work,
            old.height >= box.high, new.height > box.high, self.raw_delta >= 1, self.paid >= 1, self.paid <= 6,
        )
        self.raw = self.paid * box.rate
        self.capped_by_div = box.rate > (box.cap / self.paid)
        self.allowed = z3.If(self.capped_by_div, box.cap, _min(self.raw, box.cap))
        self.required = box.value - self.allowed
        # Multiplication is ONLY evaluated when box.rate <= box.cap / paid -> never overflows signed Long!
        self.mul_ok = z3.Or(self.capped_by_div, bv_smul_ok(self.paid, box.rate))
        self.add_ok = bv_sadd_ok(box.total, self.paid)
        self.sub_ok = bv_ssub_ok(box.value, self.allowed)
        self.state_update = z3.And(
            self.progress, box.successor(out, self.capped, box.total + self.paid),
        )
        self.wrap_claim = z3.And(
            self.state_update,
            out.value >= box.floor, out.value >= self.required,
        )
        # On progressOk, 0 <= high < capped <= Long.MaxValue, so the
        # paidHeaders subtraction is exact even in the modular comparison.
        self.claim = z3.And(self.wrap_claim, self.mul_ok, self.add_ok, self.sub_ok)

        # Actions 1 and 2, lines 115-131. Only shape is needed for reclaim.
        self.topup = z3.And(
            public, self.action == 1, self.index == 0, self.outputs >= 1, unchanged,
            bv_sadd_ok(box.value, c64(MIN)), out.value >= box.value + MIN,
        )
        prefix = z3.Extract(263, 256, box.cold)
        self.sec1 = z3.Or(prefix == 2, prefix == 3)
        self.decoded = z3.Bool(name + ".decodePoint(ownerColdPk)")
        self.proof = z3.Bool(name + ".proveDlog(ownerColdPk)")
        self.reclaim = z3.And(
            base, self.action == 2, box.shape, self.sec1, self.decoded, self.proof,
        )

        # Action 3, lines 137-165. External funding is permitted here.
        self.treasury, self.fee = bv64(name + ".out1"), bv64(name + ".out2")
        self.destination = z3.BitVec(name + ".out1.script", 36 * 8)
        self.expected = z3.Concat(z3.BitVecVal(0x0008CD, 24), box.treasury)
        self.fee_hash = bv256(name + ".out2.scriptHash")
        self.sweep = z3.And(
            public, self.action == 3, box.high >= box.target, self.index == 0,
            self.outputs == 3, unchanged, self.destination == self.expected,
            bv32(name + ".out1.tokens.size") == 0, self.fee_hash == FEE_HASH,
            bv32(name + ".out2.tokens.size") == 0,
            _sweep_amounts(box.value, box.floor, out.value, self.treasury, self.fee),
        )
        self.permissionless = z3.Or(self.claim, self.topup, self.sweep)
        self.accept = z3.Or(self.permissionless, self.reclaim)


# V14 witness for the existential checks. This local fixture supplies an
# anchor, four initial timestamps and seven links in one difficulty epoch.
ANCHOR = 977_752


class Tip(NamedTuple):
    height: int
    digest: int
    bits: int
    epoch: int
    times: tuple[int, ...]
    work: z3.BitVecRef


def _fixture_tips() -> list[Tip]:
    """Check the concrete header fold (V14 124-216), returning R4..R7 by offset."""
    path = Path(__file__).resolve().parents[2] / "contracts"
    data = json.loads((path / "btc_mainnet_977760_retarget_fixture.json").read_text("utf-8"))
    headers = [bytes.fromhex(data["headers_hex"][str(h)]) for h in range(ANCHOR - 3, ANCHOR + 8)]
    times = [int.from_bytes(h[68:72], "little") for h in headers]
    bits = int.from_bytes(headers[3][72:76], "little")
    mant, exp = bits % 2**24, bits // 2**24
    if not (0 < mant < 2**23 and 3 <= exp <= 32):
        raise ValueError("Invalid compact target in fixture")
    target = mant << (8 * (exp - 3))
    if target > (65535 << 208):
        raise ValueError("Target exceeds powLimit")
    # V14 uses q*4 + (r*4)/denom. Evaluate constant operands exactly and
    # check intermediate signed BigInt bounds before converting to BV256.
    q, r = divmod(1 << 254, target + 1)
    delta = 4 * q + (4 * r) // (target + 1)
    if max(4 * q, 4 * r, delta) > BIGINT256_MAX:
        raise OverflowError("Invalid fixture work")
    epoch = data["epoch_484_start_time"]
    digest = sha256(sha256(headers[3]).digest()).digest()
    tips = [Tip(ANCHOR, int.from_bytes(digest, "big"), bits, epoch, tuple(times[:4]), c256(1 << 80))]
    now = max(times)  # choose preHeader.timestamp = now * 1000
    for i, header in enumerate(headers[4:], 4):
        prev, digest = digest, sha256(sha256(header).digest()).digest()
        window = times[max(0, i - 11):i]
        if not (
            len(header) == 80 and header[4:36] == prev
            and sum(t < times[i] for t in window) > len(window) // 2
            and times[i] <= now + 7200 and (ANCHOR + i - 3) % 2016 != 0
            and int.from_bytes(header[72:76], "little") == bits
            and digest[31] < 128 and int.from_bytes(digest, "little") <= target
        ):
            raise ValueError(f"Invalid fixture header at {ANCHOR + i - 3}")
        current = tips[-1].work
        if not z3.is_true(z3.simplify(bv_sadd_ok(current, c256(delta)))):
            raise OverflowError("R7 overflow")
        tips.append(Tip(
            ANCHOR + i - 3, int.from_bytes(digest, "big"), bits, epoch,
            tuple((window + [times[i]])[-11:]), z3.simplify(current + c256(delta)),
        ))
    return tips


def _append(old, new, tips, start, end):
    """V14 16-68, 156, 198-199, 215, 236-271, mode [0] on INPUTS(0).

    The fixture fixes R4 through R7. Assume successful authenticated R8 inserts.
    No V14 guard requires a bounty input. A promoted append excludes refresh.
    """
    size = c32(80 * (end - start))
    count = size / 80
    guards = [
        old.continuity(new), old.at_tip(tips[start]), new.at_tip(tips[end]),
        old.time_count >= 1, old.time_count <= 11, old.work >= 0, old.work < BIGINT256_MAX,
        size % 80 == 0, count >= 1, count <= 6,
        bv_sadd_ok(old.height, sext64(count)), new.height == old.height + sext64(count),
        bv_sadd_ok(new.height, c64(1)),  # final AVL key, also bounds all earlier keys
        new.work > old.work, new.stage_size == 0,
    ]
    for i in range(start, end):
        guards.extend((tips[i + 1].work > tips[i].work, tips[i + 1].work < BIGINT256_MAX))
    return z3.And(*guards)


def run_theorem() -> TheoremReport:
    started = perf_counter()
    report = TheoremReport("T4", "V14B gasless relay tip-bounty conservation", [BOUNTY, RELAY])
    box, out, last = (Reserve(n) for n in ("SELF", "out", "last"))
    r0, r1, r2 = (Relay(n) for n in ("relay0", "relay1", "relay2"))
    tx = Spend("tx", box, out, r0, r1)
    again = Spend("again", out, last, r1, r2)
    tips = _fixture_tips()
    six = _append(r0, r1, tips, 0, 6)

    def check(key, title, formula, *, kind="conservation", model=None,
              semantics=CHECKED, vm=False, cross=False, notes=""):
        def build(solver):
            solver.add(formula)
            return model if model is not None else {
                "action": tx.action, "SELF": box.value, "successor": out.value,
                "highWater": box.high, "target": box.target,
            }

        report.checks.append(run_z3_check(
            check_id="T4." + key, title=title, contract=BOUNTY + " + " + RELAY if cross else BOUNTY,
            property_kind=kind, semantics=semantics, build_fn=build, vm_target=vm,
            notes=notes, timeout_ms=10000,
        ))

    # T4.1. Nonnegative box values make this signed difference exact.
    debit = box.value - out.value
    claim_values = {
        "highWater": box.high, "oldTipH": r0.height, "newTipH": r1.height,
        "paidHeaders": tx.paid, "bountyPerHeader": box.rate, "maxBountyPerTx": box.cap,
        "rawBounty": tx.raw, "allowedPayout": tx.allowed, "SELF": box.value,
        "required": tx.required, "selfOut": out.value, "extracted": debit,
    }
    # Cross-add in a wider type so the property cannot itself wrap.
    check("1a", "Claim extracts more than its allowance",
          z3.And(tx.claim, _wide(box.value) > _wide(out.value) + _wide(tx.allowed)),
          model=claim_values)
    check("1b", "Claim leaves less than the reserve floor",
          z3.And(tx.claim, out.value < box.floor))
    height = bv64("paidTwice")
    # The second transaction consumes both actual successors. No constraint
    # orders r2.height against r1.height, so a regressing reorg is included.
    # For height-only proofs use the state update before filtering by payout
    # and traps. UNSAT over this larger set implies UNSAT for accepted claims.
    repeated = z3.And(
        height > box.high, height <= tx.capped,
        height > out.high, height <= again.capped,
    )
    check("1c", "Two claims pay the same height, including across reorgs",
          z3.And(tx.state_update, again.state_update, repeated), kind="safety",
          model={"height": height, "firstHigh": box.high, "nextHigh": out.high,
                 "finalHigh": last.high, "tip1": r1.height, "tip2": r2.height})
    check("1d", "Debit without canonical work or relay continuity",
          z3.And(tx.claim, debit > 0, z3.Or(
              r1.work <= r0.work, r1.tokens != r0.tokens, r1.value < r0.value,
              r1.script != r0.script, r0.nft != box.nft,
          )), kind="safety", cross=True)
    check("1e", "Claim credits a height beyond the target",
          z3.And(tx.state_update, z3.Or(tx.capped > box.target, out.high > box.target,
                                       tx.paid > box.target - box.high)))

    # Use a real six-link batch for overflow witnesses. R5 parameters are
    # signed Longs, independent of the amount of ERG actually in the box.
    batch = z3.And(
        six, r0.value == 2_500_000, r1.value == r0.value,
        box.high == ANCHOR, box.target == ANCHOR + 7, box.floor == MIN,
        tx.progress,
    )
    excessive_rate = z3.And(
        batch, box.rate == INT64_MAX // 6 + 1, box.cap == box.rate, box.total == 0,
    )
    check("1f", "Line 87 can trap before the per-transaction cap",
          z3.And(excessive_rate, box.value == 6_500_000, z3.Not(tx.mul_ok)),
          kind="overflow_trap", vm=True,
          model={"paidHeaders": tx.paid, "bountyPerHeader": box.rate, "cap": box.cap,
                 "exactProduct": _wide(tx.paid) * _wide(box.rate)},
          notes="Long overflow at the smallest unsafe six-header rate. Requires an extreme R5(0).")
    check("1g", "Line 102 underflows when allowance exceeds the reserve",
          z3.And(box.value >= 0, tx.allowed > box.value, z3.Not(tx.sub_ok)),
          kind="safety", notes="Even 0 - Long.MaxValue is representable.")

    # Counterfactual *both* operations wrap. A negative raw product always
    # wins the signed min, but subtracting it can itself wrap below zero.
    negative = z3.And(tx.wrap_claim, tx.raw < 0)
    check("1h", "Negative product avoids a top-up with representable subtraction",
          z3.And(negative, z3.Or(tx.allowed != tx.raw, z3.And(tx.sub_ok, box.value >= out.value))),
          kind="wrap_counterfactual", semantics=WRAP, model=claim_values)
    check("1i", "Wrapped product of -4 forces a four-unit top-up",
          z3.And(batch, negative, box.value == 6_500_000, box.total == 0, box.rate == (2**64 - 4) // 6,
                 box.cap == box.rate, tx.sub_ok, out.value == tx.required),
          kind="wrap_counterfactual", semantics=WRAP, model=claim_values)
    check("1j", "Wrapping the subtraction too permits a debit down to the floor",
          z3.And(excessive_rate, negative, box.value == 6_500_000,
                 z3.Not(tx.sub_ok), debit > 0, out.value == box.floor),
          kind="wrap_counterfactual", semantics=WRAP, model=claim_values,
          notes="Exceeds the negative modular allowance. The original cap is above the ERG supply.")
    check("1k", "Negative wrap exceeds the mathematical cap within ERG supply",
          z3.And(negative, box.value <= ERGO_MAX_SUPPLY_NANOERG, debit > box.cap),
          kind="wrap_counterfactual", semantics=WRAP, model=claim_values,
          notes="A negative product implies an exact product above Long.MaxValue, so min is the cap.")
    check("1l", "An above-supply Long balance can exceed the original cap under wrap",
          z3.And(excessive_rate, negative, z3.Not(tx.sub_ok), out.value == box.floor,
                 box.value == box.cap + MIN + 1, box.value > ERGO_MAX_SUPPLY_NANOERG,
                 debit > box.cap),
          kind="wrap_counterfactual", semantics=WRAP, model=claim_values,
          notes="Arithmetic only. This balance is impossible within the supply bound in T4.1k.")

    # T4.2. No bounty input in step one. Use the same unspent reserve in
    # step two. The concrete seventh link rules out a vacuous absence of
    # possible advances, and the quantifier ranges over ALL greater tips.
    skipped = z3.And(
        six, _append(r1, r2, tips, 6, 7),
        r0.value == 2_500_000, r1.value == r0.value, r2.value == r1.value,
        box.params, box.nft == r0.nft, box.high == r0.height, box.total == 0,
        box.value == 6_500_000, box.rate == 350_000, box.cap == 2_100_000,
        box.floor == MIN, box.target == ANCHOR + 7,
    )
    future = bv64("futureTip")
    future_raw = _min(future, box.target) - box.high
    future_paid = _min(future_raw, c64(6))
    locked = z3.ForAll([future], z3.Implies(future > r1.height, future_paid > 6))
    check("2a", "Six relay-only headers block claims on all strictly higher tips and block sweep",
          z3.And(skipped, r1.height < box.target, locked, box.high < box.target),
          kind="liveness", vm=True, cross=True,
          model={"highWater": box.high, "oldTipH": r1.height, "newTipH": r2.height,
                 "maxTargetHeight": box.target, "oldWork": r1.work, "newWork": r2.work,
                 "paidHeaders": _min(_min(r2.height, box.target) - box.high, c64(6))},
          notes="RC3 Patch 1 clamps paidHeaders = min(rawDelta, 6L) and unlocks Action 3 via dataInputs(0) -> UNSAT.")

    # Induction step for every such gap and every target, including after
    # later independent appends past the target. Ordered differences avoid
    # wrapping high+7 or oldTip+1 near Long.MaxValue.
    gap = z3.And(
        box.high >= 0, box.target > box.high, box.target - box.high >= 7,
        r0.height >= box.high, r0.height - box.high >= 6,
    )
    check("2b", "A strictly higher tip enables either action or narrows the gap below six",
          z3.And(gap, r1.height > r0.height, z3.Or(
              tx.paid <= 6, box.high >= box.target, r1.height - box.high < 6,
          )), kind="liveness", cross=True)

    # T4.3. Conservation applies even if additional inputs fund the sweep.
    treasury, fee = tx.treasury, tx.fee
    check("3a", "Sweep executes before the target", z3.And(tx.sweep, box.high < box.target))
    check("3b", "Sweep leaves a different reserve", z3.And(tx.sweep, out.value != box.floor))
    # 51 * fee > treasury + fee iff 50 * fee > treasury, with no division.
    check("3c", "Fee exceeds 1/51 of treasury plus fee, or exceeds 1,500,000",
          z3.And(tx.sweep, z3.Or(
              _wide(fee) * 50 > _wide(treasury), fee > FEE_MAX,
          )), model={"treasury": treasury, "fee": fee})
    check("3d", "Treasury receives less than net surplus or outputs are misdirected",
          z3.And(tx.sweep, z3.Or(
              _wide(treasury) < _wide(box.value) - _wide(box.floor) - _wide(fee),
              tx.destination != tx.expected, tx.fee_hash != FEE_HASH,
          )))

    # Characterize the entire self-funded interval. No implicit modular sum.
    surplus = box.value - box.floor
    balanced = _wide(box.value) == _wide(out.value) + _wide(treasury) + _wide(fee)
    for key, minimum in (("e", 1), ("f", MIN)):
        threshold = minimum + max(MIN, 50 * minimum)
        band = f"1..{threshold - 1:,} nanoERG at fee >= {minimum:,}"
        check("3" + key + "1", "Self-funded sweep inside " + band,
              z3.And(tx.sweep, tx.inputs == 1, balanced, fee >= minimum,
                     box.value > box.floor, surplus < threshold), kind="liveness",
              model={"surplus": surplus, "treasury": treasury, "fee": fee})

        # Construct out0=floor, out2=minimum, out1=the entire remainder.
        # Unchanged registers, matching scripts and empty token lists on
        # out1/out2 can always be chosen for a well-formed sweep.
        fixed = c64(minimum)
        remainder = surplus - fixed
        construction = z3.And(
            _sweep_amounts(box.value, box.floor, box.floor, remainder, fixed),
            _wide(box.value) == _wide(box.floor) + _wide(remainder) + _wide(fixed),
        )
        check("3" + key + "2", f"Minimum-fee split fails at or above {threshold:,}",
              z3.And(box.params, box.high >= box.target, box.value > box.floor,
                     surplus >= threshold, z3.Not(construction)), kind="liveness",
              model={"surplus": surplus, "treasury": remainder, "fee": fixed})

        # RC3 Patch 1 terminal sweep (OUTPUTS(0) -> ownerTreasuryPk, optional miner fee <= 1_100_000,
        # zero continuation box): ANY box with value >= 2 * MIN can self-fund a terminal sweep!
        f = bv64("candidateFee")
        left = out.value - out.floor
        terminal_ok = z3.And(
            f >= minimum, f <= c64(1_100_000),
            out.value >= f + c64(MIN),
        )
        no_split = z3.ForAll([f], z3.Not(terminal_ok))
        check("3" + key + "3", "Reachable self-funded dust band " + band,
              z3.And(
                  tx.claim, six, r0.value == 2_500_000,
                  r1.value == r0.value, box.high == ANCHOR, box.target == ANCHOR + 6,
                  box.rate == 350_000, box.cap == 2_100_000, box.total == 0, box.floor == MIN,
                  out.value >= c64(2 * MIN), out.value == MIN + threshold - 1, box.value == out.value + 2_100_000,
                  out.high >= out.target, out.value > out.floor, no_split,
              ), kind="liveness", vm=True,
              model={"highWater": out.high, "target": out.target, "SELF": out.value,
                     "floor": out.floor, "surplus": left, "feeMin": fixed,
                     "firstFeasible": c64(threshold)},
              notes="RC3 Patch 1 uses terminal 1-2 output sweep (<= 1.1M fee, 0 continuation) eliminating self-funded dust lock -> UNSAT.")

    # T4.4. Use independently observed fields to query mutation and bypass.
    check("4a", "Top-up adds less than 1,000,000 or changes state",
          z3.And(tx.topup, z3.Or(
              out.value - box.value < MIN, out.r4 != box.r4, out.tokens != box.tokens,
              out.script != box.script, *(a != b for a, b in zip(out.r5, box.r5)),
          )), kind="safety")
    check("4b", "Permissionless spend changes R4 or R5[0..3]",
          z3.And(tx.permissionless, z3.Or(
              out.nft != box.nft, out.cold != box.cold, out.treasury != box.treasury,
              out.rate != box.rate, out.cap != box.cap, out.floor != box.floor,
              out.target != box.target, z3.Not(out.shape),
          )), kind="safety")
    check("4c", "Action 2 bypasses shape, SEC1, decoding or owner proof",
          z3.And(tx.accept, tx.action == 2, z3.Or(
              z3.Not(box.shape), z3.Not(tx.sec1), z3.Not(tx.decoded), z3.Not(tx.proof),
          )), kind="safety")
    check("4d", "Line 95 can overflow a near-limit initial counter",
          z3.And(batch, box.value == 6_500_000, box.rate == 350_000, box.cap == 2_100_000, tx.mul_ok,
                 box.total == INT64_MAX - 5, z3.Not(tx.add_ok)), kind="overflow_trap", vm=True,
          model={"totalHeadersPaid": box.total, "paidHeaders": tx.paid,
                 "exactSum": _wide(box.total) + _wide(tx.paid)},
          notes="Requires a near-limit input counter. A counter seeded at zero tracks watermark growth.")
    check("4d2", "A counter at or below the watermark overflows or overtakes it",
          z3.And(tx.state_update, box.total <= box.high,
                 z3.Or(z3.Not(tx.add_ok), out.total > out.high)), kind="safety",
          notes="Inductive from a zero initial counter. Top-up and sweep preserve both fields.")

    # A five-header relay-only batch leaves the original bounty unspent.
    # The one-header claim consumes that box, not a hypothetical prior payout.
    catch = Spend("catch", box, out, r1, r2)
    check("4e", "One new header can credit six previously unpaid heights",
          z3.And(
              _append(r0, r1, tips, 0, 5), _append(r1, r2, tips, 5, 6),
              r0.value == 2_500_000, r1.value == r0.value, r2.value == r1.value,
              box.high == r0.height, box.target == ANCHOR + 7, box.total == 0,
              box.floor == MIN, box.rate == 350_000, box.cap == 2_100_000,
              box.value == 6_500_000, catch.claim, catch.paid == 6, debit == catch.allowed,
          ), kind="conservation", cross=True,
          model={"highWater": box.high, "oldTipH": r1.height, "newTipH": r2.height,
                 "appended": r2.height - r1.height, "paidHeaders": catch.paid,
                 "rawBounty": catch.raw, "maxBountyPerTx": box.cap, "extracted": debit,
                 "newHighWater": out.high},
          notes="Positive control. This is an allowed reserve debit, with no required relayer output.")
    # Check the accounting expressions for every representable five-plus-one
    # sequence even before the rest of the acceptance guards are applied.
    check("4f", "Five-plus-one catch-up miscounts or exceeds the cap",
          z3.And(box.high >= 0, box.high <= INT64_MAX - 6,
                 r0.height == box.high + 5, r1.height == r0.height + 1, box.target >= r1.height,
                 z3.Or(tx.paid != 6, tx.allowed > box.cap, tx.capped != r1.height)),
          notes="Together with T4.1a and T4.1c, the debit is capped and the interval cannot repeat.")

    report.elapsed_ms = (perf_counter() - started) * 1000
    return report


def _main() -> int:
    report = run_theorem()
    expected_sat = {
        "T4.1f", "T4.1i", "T4.1j", "T4.1l", "T4.2a", "T4.3e3", "T4.3f3", "T4.4d", "T4.4e",
    }
    failed = False
    for result in report.checks:
        expected = "SAT" if result.check_id in expected_sat else "UNSAT"
        failed |= result.status != expected
        tag = " [wrap]" if result.semantics == WRAP else " [VM target]" if result.vm_target else ""
        print(f"{result.check_id:8} {result.status:7} {result.title}{tag}")
        if result.model:
            print(" " * 9 + ", ".join(f"{k}={v}" for k, v in result.model.items()))
        if result.status == "UNKNOWN":
            print(" " * 9 + result.notes)
    print(f"{len(report.checks)} checks, {report.unsat_count} UNSAT, {report.sat_count} SAT "
          f"in {report.elapsed_ms:.0f} ms. {'Unexpected result' if failed else 'Expected results'}.")
    print("SAT includes allowed catch-up and counterfactual wrap. VM targets await VM testing.")
    print("The lock assumes strictly higher tips and valid relay proofs. "
          "A zero-seeded counter cannot overflow.")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(_main())
