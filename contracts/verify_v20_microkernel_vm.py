"""V20 offline VM receipts. Run with Python and the unmodified Ergo 6.0.8 jar.

Deterministic synthetic witnesses only. Uses the V18 Scala test driver and its
pinned compiler (set VALUN_SCALA_DIR for a completely offline run).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("VALUN_ERGO_API_PORT", "19075")
os.environ.setdefault("VALUN_ERGO_P2P_PORT", "19055")
from contracts import verify_v18_cycle_netting_vm as driver
from contracts.verify_v18_cycle_netting_vm import (
    ERGO_JAR,
    compile_script,
    http_json,
    offline_node,
    sign_and_verify,
)
from valun_core.cbor import blake2b256 as digest
from valun_core.ergo_sigma_prover import compute_tx_id, tx_bytes_to_sign
from valun_core.ergo_tx import ERGO_MINER_FEE_TREE_HEX as FEE
from valun_core.ergo_tx import (
    make_ergo_box,
    make_ergo_like_context,
    vlq_encode,
    worst_case_covenant_box_bytes,
)
from valun_core.ergo_tx import p2pk_ergo_tree_hex as pk
from valun_core.ergo_tx import sigma_byte as sb
from valun_core.ergo_tx import sigma_coll_byte as cb
from valun_core.ergo_tx import sigma_coll_group_element as cg
from valun_core.ergo_tx import sigma_coll_long as cl
from valun_core.ergo_tx import sigma_group_element as ge
from valun_core.ergo_tx import sigma_long as sl
from valun_core.schnorr import N, P
from valun_core.schnorr import _point_add as add
from valun_core.schnorr import _point_mul as mul
from valun_core.schnorr import decode_point as dec
from valun_core.schnorr import encode_point as enc
from valun_core.v20_microkernel import (
    V20_CONTRACTS,
    RedemptionSolvencyWitness,
    build_redemption_solvency_witness,
    compute_selgin_prorata_payouts,
    decompose_shifted_24,
    load_v20_covenant_metadata,
    verify_shifted_commitment,
)
from valun_core.zk_privacy import H_POINT as H

if not __debug__:
    raise RuntimeError("Assertions required")

JAR_SHA256 = "e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346"
K, U, FZ, POO, B = V20_CONTRACTS
M, W = 1_944_000, 2160
D, S, WIN = M + W, M + W + 5040, M - 1
EP = WIN
PAIR = "v20_pair_clear.es"
SLOT3 = "v20_mod_predicate_claim.es"
SLOT4 = "v20_credit_tier_verifier.es"
E, PAD, FLOOR, MAX, STEP, BOND = 10**9, 10**6, 2 * 10**6, 1677721500000, 10**8, 33554430000
LIMIT = 99000000000000000
YES, NO = {"op": -45, "condition": True}, {"op": -46, "condition": False}

src, compiled, by_tree, cases, requests, measures = {}, {}, {}, {}, {}, {}
RHO = 917
R = "additionalRegisters"


def sha(data):
    return hashlib.sha256(data).hexdigest()


secrets = {}


@cache
def point(i):
    p = enc(mul(i))
    secrets[p] = i
    return p


COLD, HOT, TREAS, HOT2, SPONSOR = map(point, range(21, 26))
KEYS = [COLD, HOT, TREAS]
AID, BID = ("31" * 32, "32" * 32), ("71" * 32, "72" * 32)
HU = mul(100000, H)
NEG = (HU[0], P - HU[1])


@dataclass(frozen=True)
class Note:
    v: int
    r: int
    owner: bytes

    @property
    def c(self):
        return commit(self.v, self.r)


@cache
def commit(v, r):
    return enc(add(mul(v, H), mul(r)))


A = Note(400 * E, 555, point(10))
Z = Note(500 * E, 556, point(11))


@cache
def digit_witnesses(x):
    # Synthetic only. Solve for the last mask so their weighted sum + rho is r.
    masks = [int.from_bytes(digest(f"{x.r}/{i}".encode())[:3], "big") + 1 for i in range(23)]
    weights = [8388607] + [1 << i for i in range(22, 0, -1)]
    masks.append((x.r - RHO - sum(a * b for a, b in zip(masks, weights, strict=True))) % N)
    return masks


@cache
def digits(x):
    ds = [
        enc(add(mul(r), HU if bit else None))
        for r, bit in zip(digit_witnesses(x), decompose_shifted_24(x.v), strict=True)
    ]
    assert verify_shifted_commitment(x.c, ds, point(RHO))
    return ds


def dl(p):
    return {"op": -51, "h": p.hex()}


def flat(node, op):
    return [e for child in node["args"] for e in flat(child, op)] if node["op"] == op else [node]


def expected(node, want):
    if isinstance(want, dict):
        return node == want
    if isinstance(want, (tuple, RedemptionSolvencyWitness)):
        if isinstance(want, RedemptionSolvencyWitness):
            ds, rho = want.bits, want.rho
        else:
            ds, rho = [p for x in want[1] for p in digits(x)], point(RHO)
        ones = [enc(add(dec(p), NEG)) for p in ds]
        clauses = flat(node, -106)

        return (
            len(clauses) == len(ds) + 2
            and clauses[-2:] == [dl(rho), dl(HOT)]
            and all(flat(clauses[i], -105) == [dl(p), dl(ones[i])] for i, p in enumerate(ds))
        )
    return flat(node, -106) == list(map(dl, want))


def witnesses(want):
    if want == YES:
        return []
    if isinstance(want, dict):
        assert want == either_key()
        return [22]
    if isinstance(want, RedemptionSolvencyWitness):
        return [*want.bit_scalars, want.rho_scalar, 22]
    if isinstance(want, tuple):
        return [r for x in want[1] for r in digit_witnesses(x)] + [RHO, 22]
    return [secrets[p] for p in want]


def either_key():
    return {"op": -105, "args": [dl(HOT), dl(COLD)]}


def tree(n):
    return compiled[n]["ergo_tree_hex"]


def pin(n):
    return digest(bytes.fromhex(tree(n)))


def table():
    return pin(U) + pin(FZ) + pin(PAIR) + pin(SLOT3) + pin(SLOT4)


def size(b):
    length = lambda n: len(vlq_encode(n))
    return (
        length(b["value"])
        + len(b["ergoTree"]) // 2
        + length(b["creationHeight"])
        + 2
        + sum(32 + length(t["amount"]) for t in b["assets"])
        + sum(len(s) // 2 for s in b[R].values())
        + 32
        + length(b["index"])
    )


def box(t, v, regs=None, tokens=None, h=M - 2000, idx=0, tid="11" * 32):
    return make_ergo_box(
        value=v,
        ergo_tree_hex=tree(t) if t in compiled else t,
        creation_height=h,
        assets=tokens,
        registers=regs,
        tx_id_hex=tid,
        index=idx,
    )


def stamp(b, tid=None, i=None, h=None):
    return box(
        b["ergoTree"],
        b["value"],
        b[R],
        b["assets"],
        b["creationHeight"] if h is None else h,
        b["index"] if i is None else i,
        tid or b["transactionId"],
    )


def token(t, n):
    return {"tokenId": t, "amount": n}


def inventory(bs):
    z = Counter()
    for b in bs:
        for t in b["assets"]:
            z[t["tokenId"]] += t["amount"]
    return z


def assets(ids, live):
    return [token(ids[0], 1), token(ids[1], 33 - live)]


def vault(xs, cap=500 * E, ids=AID, hot=HOT, gross=None, win_start=WIN, quota=32):
    c = mul(73)
    for x in xs:
        c = add(c, dec(x.c))
    m = [FLOOR, M, len(xs), win_start, len(xs) if gross is None else gross, quota]
    return box(
        K,
        cap + FLOOR,
        {
            "R4": cg([COLD, hot, TREAS]),
            "R5": cl(m),
            "R6": ge(enc(c)),
            "R7": cb(table()),
            "R8": cb(pin(B)),
            "R9": cb(pin(POO)),
        },
        assets(ids, len(xs)),
    )


def bill(x, ids=AID):
    return box(
        B,
        2 * PAD,
        {
            "R4": sl(M),
            "R5": ge(x.owner),
            "R6": ge(x.c),
            "R7": ge(point(81)),
            "R8": cb(bytes.fromhex(ids[0])),
            "R9": cb(bytes(72)),
        },
        [token(ids[1], 1)],
    )


def pool(xs=(), cap=500 * E, live=2, opt=0, start=None):
    start = (S if opt else D) if start is None else start
    m = [start, live, sum(x.v for x in xs), FLOOR, opt]
    regs = {
        "R4": ge(TREAS),
        "R5": cl(m),
        "R6": cg([x.owner for x in xs]),
        "R7": cb(pin(B) + pin(SLOT3)),
        "R8": cl([x.v for x in xs]),
    }
    return box(POO, cap + FLOOR + live * opt * BOND + len(xs) * PAD, regs, assets(AID, live - len(xs)))


def mod(n):
    return box(n, 2 * PAD)


def fund(v=PAD):
    return box(pk(SPONSOR), v)


def fee():
    return box(FEE, PAD)


def act(a):
    return {"0": sb(a)}


def opening(a, x):
    return {"0": sb(a), "1": ge(point(x.r)), "2": sl(x.v)}


@dataclass
class Tx:
    h: int
    ins: list
    outs: list
    ext: list
    want: list
    burn: bool = False


def execute(code, ctx):
    status, res = http_json(
        "POST",
        "/script/executeWithContext",
        {"script": code, "treeVersion": 1, "namedConstants": {}, "context": ctx},
    )
    if status != 200:
        raise RuntimeError(str(res)[:600])
    return res


def check(label, t, negative=False, hot_only=False):
    ins = [
        stamp(b, sha((label + "/" + str(i)).encode())) if b["ergoTree"] == pk(SPONSOR) else stamp(b)
        for i, b in enumerate(t.ins)
    ]
    exts = t.ext + [{} for _ in ins[len(t.ext) :]]
    refs = [{"boxId": b["boxId"], "extension": e} for b, e in zip(ins, exts, strict=True)]
    tx = {"inputs": refs, "dataInputs": [], "outputs": [dict(o, creationHeight=t.h) for o in t.outs]}
    tid = compute_tx_id(tx)
    outs = [stamp(b, tid, i, t.h) for i, b in enumerate(t.outs)]
    assert len({b["boxId"] for b in ins}) == len(ins)
    balanced = sum(b["value"] for b in ins) == sum(b["value"] for b in outs)
    auth = inventory(ins) == inventory(outs) or (t.burn and not inventory(outs))
    if not negative:
        assert balanced and auth and all(b["creationHeight"] <= t.h for b in ins), label
        assert all(b["value"] >= 360 * size(b) for b in ins + outs), label
        assert all(b["ergoTree"] == pk(SPONSOR) for b in ins[len(t.want) :]), label

    # Also reduce an oversized R9 continuation to exercise the covenant itself.
    assert all(size(b) <= 4096 for b in ins + outs) or label == "top.R9_2923"
    rows = []
    for i, b in enumerate(ins):
        name = by_tree.get(b["ergoTree"])
        if not name:
            assert negative or b["ergoTree"] == pk(SPONSOR)
            continue
        ctx = make_ergo_like_context(
            height=t.h, boxes_to_spend=ins, outputs=outs, self_index=i, extension=exts[i]
        )
        spend = ctx["spendingTransaction"]
        spend["id"] = tid
        for inp, e in zip(spend["inputs"], exts, strict=True):
            inp["spendingProof"]["extension"] = e
        try:
            res = execute(src[name], ctx)
        except Exception as exc:
            raise AssertionError((label, i, str(exc))) from exc
        node = res["value"]
        if not negative:
            assert expected(node, t.want[i]), (label, i, str(node)[:400], str(node)[-400:], t.want[i])

        if i == 0:
            first = ctx
        rows.append(
            {
                "index": i,
                "script": name,
                "cost": res["cost"],
                "context_sha256": sha(json.dumps(ctx, sort_keys=True).encode()),
                "result": node
                if len(str(node)) < 1500
                else {
                    "sigma_sha256": sha(json.dumps(node, sort_keys=True).encode()),
                    "cor2_count": len(flat(node, -106)) - 2,
                },
            }
        )
    failures = [r for r in rows if r["result"] == NO]
    assert bool(failures) == negative, label
    assert label not in cases
    if not negative:
        keys = [witnesses(w) for w in t.want] + [[25] for _ in ins[len(t.want) :]]
        if hot_only:
            assert t.want == [[COLD]]
            keys[0] = [22]
        requests[label] = {
            "context": first,
            "keys": [[format(k, "x") for k in ks] for ks in keys],
            "creditors": [],
            "v20": True,
            "reject_hot_only": hot_only,
        }
        if hot_only:
            requests[label]["cold_control"] = format(secrets[COLD], "x")
    cases[label] = {
        "case": label,
        "tx_id": tid,
        "height": t.h,
        "reductions": rows,
        "unsigned_bytes": len(tx_bytes_to_sign(tx)),
        "cost": sum(r["cost"] for r in rows),
        "expected": "reject" if negative or hot_only else "accept",
        "sigma_result": (failures or rows)[0]["result"],
        "passed": True,
    }
    if label.startswith("top.R9_"):
        cases[label]["r9_bytes"] = len(bytes.fromhex(outs[0][R]["R9"]))
        cases[label]["output_bytes"] = size(outs[0])
    if label == "full.stress_settle":
        cases[label]["pool_input_bytes"] = size(ins[0])
    return outs


def issue(xs=(A, Z), prior=(), gross=None, quota=32, win_start=WIN, cap=500 * E, h=WIN):
    prev = len(prior) if gross is None else gross
    cur = (0 if h >= win_start + 720 else prev) + len(xs)
    d = [p for x in xs for p in digits(x)]
    bank = vault(prior, cap, gross=prev, quota=quota, win_start=win_start)
    ins = [bank, mod(U), fund((2 * len(xs) + 1) * PAD)]
    return Tx(
        h,
        [stamp(b, h=min(h, b["creationHeight"])) for b in ins],
        [vault([*prior, *xs], cap, gross=cur, quota=quota, win_start=h), mod(U), *map(bill, xs), fee()],
        [act(0), {"0": sb(0), "3": cg(d), "4": ge(point(RHO))}],
        [YES, ("bits", xs)],
    )


def redeem(extra=(), cap=600 * E, x=A):
    return Tx(
        M,
        [vault((x, *extra), cap), mod(U), bill(x)],
        [vault(extra, cap - x.v, gross=1 + len(extra)), mod(U), box(pk(x.owner), x.v + PAD), fee()],
        [act(0), act(0), opening(0, x)],
        [YES, [HOT], [x.owner, point(x.r)]],
    )


def custody(close=False):
    a = vault([] if close else [A])
    dest = box(pk(COLD), a["value"]) if close else vault([A], hot=HOT2)
    return Tx(D if close else M, [a, fund()], [dest, fee()], [act(9 if close else 8)], [[COLD]], close)


def freeze(opt=0, xs=(A, Z), cap=500 * E):
    want = {"op": -105, "args": [dl(HOT), dl(COLD)]} if opt else YES
    return Tx(
        M if opt else D,
        [vault(xs, cap), mod(FZ), fund(PAD + opt * len(xs) * BOND)],
        [pool([], cap, len(xs), opt), mod(FZ), fee()],
        [act(1), act(1)],
        [YES, want],
    )


def top(step=STEP):
    live = 2
    return Tx(
        S - 1,
        [pool(opt=1, live=live), fund(PAD + step)],
        [pool(cap=500 * E + step, opt=1, live=live), fee()],
        [{}],
        [YES],
    )


def reg(xs=(), x=A, opt=0, cap=500 * E, live=2):
    return Tx(
        S if opt else D,
        [pool(xs, cap, live, opt), bill(x)],
        [pool([*xs, x], cap, live, opt), fee()],
        [{}, opening(3, x)],
        [YES, [x.owner, point(x.r)]],
    )


def close(xs=(A, Z), cap=500 * E, live=2, opt=0):
    src = pool(xs, cap, live, opt)
    amounts = compute_selgin_prorata_payouts([x.v for x in xs], src["value"], FLOOR, opt)
    pays = [box(pk(x.owner), amount) for x, amount in zip(xs, amounts, strict=True)]
    t = box(pk(TREAS), src["value"] - sum(p["value"] for p in pays))
    return Tx(
        (S if opt else D) + W, [src, fund()], [t, *pays, fee()], [{}], [YES], True
    )


def lifecycle():
    start = check("issue.two", issue())
    check("issue.cooldown_reset", issue([A], gross=1, quota=1, win_start=WIN - 720))
    check("issue.eight", issue([Note(MAX, 100 + i, point(i + 1)) for i in range(8)]))
    check("redeem.single", redeem())
    check("rotate.cold_approved", custody())
    check("cold.empty", custody(True))
    # Spend a real prior output, redeem a note early and try to reuse its auth.
    first = issue(quota=2, cap=2500 * E, win_start=0, h=M - 721)
    issued = check("quota.exhaust", first)
    early = redeem([Z], cap=2500 * E)
    early.h = M - 721
    early.ins = issued[:3]
    early.outs[0] = vault([Z], cap=2100 * E, gross=2, quota=2, win_start=first.h)
    redeemed = check("quota.early_redeem", early)
    again = issue([A], prior=[Z], gross=2, quota=2, win_start=first.h, cap=2100 * E)
    again.ins[:2] = redeemed[:2]
    again.h = M - 721
    check("quota.same_block_reset", again, negative=True)
    again.h = M - 720
    check("quota.next_block_reset", again, negative=True)
    again.h = WIN
    check("quota.after_cooldown", again)
    for opt in (0, 1):
        f = freeze(opt)
        f.ins[0] = start[0]
        p = check("option.elect" if opt else "freeze.at_due", f)[0]
        cap = 500 * E
        if opt:
            t = top()
            t.ins[0] = p
            p = check("option.minimum", t)[0]
            cap += STEP
        awards = []
        for xs in ((A, Z), (Z, A)):
            q = p
            name = ("option." if opt else "ordinary.") + ("AZ" if xs[0] == A else "ZA")
            for i, x in enumerate(xs):
                r = reg(xs[:i], x, opt, cap)
                r.ins = [q, start[2 if x == A else 3]]
                q = check(name + ".register" + str(i + 1), r)[0]
            c = close(xs, cap, opt=opt)
            c.ins[0] = q
            out = check(name + ".pay", c)
            awards.append({o["ergoTree"]: o["value"] for o in out[1:-1]})
        assert awards[0] == awards[1]
        if not opt:
            assert awards[0] == {pk(A.owner): 222223222222, pk(Z.owner): 277778777777}
        for order in ("AZ", "ZA"):
            cases[("option." if opt else "ordinary.") + order + ".pay"]["payouts"] = awards[
                0 if order == "AZ" else 1
            ]
    for label, t in [
        ("empty", close([])),
        ("partial", close([A])),
        ("solvent", close(cap=1200 * E)),
        ("zero_reserve", close(cap=0)),
        ("option_solvent", close(cap=1200 * E, opt=1)),
        ("issue.minimum", issue([Note(100000, 601, point(12))])),
        ("issue.maximum", issue([Note(MAX, 602, point(13))])),
    ]:
        check(label, t)

    check("rotate.hot_only", custody(), hot_only=True)
    check("retire.hot_only", custody(True), hot_only=True)
    for step in (0, 1, STEP):
        t = custody()
        t.ins[1] = fund(PAD + step)
        t.outs[0] = vault([A], cap=500 * E + step)
        t.want = [either_key()]
        check("vault.hot_topup." + str(step), t)
    check("option.above_minimum", top(STEP + 1))
    late = freeze(1)
    late.h = D - 1
    check("option.last_block", late)
    for k in range(3, 8):
        check(
            "issue.batch" + str(k), issue([Note((i + 1) * 100000, 620 + i, point(100 + i)) for i in range(k)])
        )


def cooldown_cases():
    def attempt(prior, spent, h, label, reject):
        # Propose a fresh gross of one, spending the exact prior continuation.
        t = issue([A], prior=prior, quota=2, win_start=0, gross=0, h=h)
        t.ins[:2] = spent[:2]
        check("quota." + label, t, negative=reject)
        if reject:
            assert cases["quota." + label]["reductions"][1]["result"] == NO

    spent = check("quota.issue_719", issue(quota=2, win_start=0, h=719))
    attempt([A, Z], spent, 720, "burst_720", True)
    attempt([A, Z], spent, 1438, "one_block_short", True)
    attempt([A, Z], spent, 1439, "reset_1439", False)
    # The first-issue anchor would allow a refill at 721 after this split batch.
    first = check("quota.partial_1", issue([A], quota=2, win_start=0, h=1))
    second = issue([Z], prior=[A], quota=2, win_start=1, h=719)
    second.ins[:2] = first[:2]
    spent = check("quota.partial_719", second)
    attempt([A, Z], spent, 721, "split_burst_721", True)


def solvency_cases():
    def notes(face):
        return [Note(face, 800 + i, point(40 + i)) for i in range(10)]

    def witness(xs, cap):
        return build_redemption_solvency_witness(
            sum(x.v for x in xs[1:]), 73 + sum(x.r for x in xs[1:]), cap - xs[0].v,
            aux_rand=bytes(32),
        )

    def vector(label, xs, cap, proof, reject=False, **changes):
        t = redeem(xs[1:], cap, xs[0])
        ext = {**act(0), "3": cg(proof.bits), "4": ge(proof.rho), **changes}
        t.ext[1] = {k: v for k, v in ext.items() if v is not None}
        t.want[1] = proof
        check(label, t, negative=reject)
        row = cases[label]
        row.update(reserve=cap, live=len(xs), face=xs[0].v, debt=sum(x.v for x in xs))
        if reject:
            assert [r["index"] for r in row["reductions"] if r["result"] == NO] == [1]

    xs = notes(10 * E)
    proof = witness(xs, 1000 * E)
    vector("redeem.solvent_10x", xs, 1000 * E, proof)
    vector("redeem.zero_surplus", xs, 100 * E, witness(xs, 100 * E))
    vector("redeem.short_one_nano", xs, 100 * E - 1, witness(xs, 100 * E), True)
    # The same aggregate mask and a valid zero surplus cannot cover the shortfall.
    insolvent = notes(150 * E)
    zero = witness(insolvent, 1500 * E)
    vector("redeem.insolvent", insolvent, 1000 * E, zero, True)
    vector("redeem.too_few_units", insolvent, 150 * E + 8 * 100000, zero, True)
    for name, batch, valid in [("solvent", xs, proof), ("insolvent", insolvent, zero)]:
        for kind, changes in [
            ("wrong_bits", {"3": cg([point(77), *valid.bits[1:]])}),
            ("wrong_rho", {"4": ge(point(77))}),
            ("28_bits", {"3": cg(valid.bits[:-1])}),
            ("30_bits", {"3": cg([*valid.bits, point(77)])}),
            ("missing_bits", {"3": None}),
            ("missing_rho", {"4": None}),
        ]:
            vector(f"redeem.{name}.{kind}", batch, 1000 * E, valid, True, **changes)


def probe(label, b):
    n = size(b)
    length = len(b["ergoTree"]) // 2
    code = (
        "{ sigmaProp(SELF.bytes.size == "
        + str(n)
        + " && SELF.propositionBytes.size == "
        + str(length)
        + ") }"
    )
    ctx = make_ergo_like_context(height=max(S + W, b["creationHeight"]), boxes_to_spend=[b], outputs=[b])
    result = execute(code, ctx)
    assert result["value"] == YES, (label, result)
    measures[label] = {
        "full_box_bytes": n,
        "tree_bytes": length,
        "box_id": b["boxId"],
        "check_script": code,
        "result": result,
        "headroom": 4096 - n,
    }
    return n


def stress():
    # Alternate history. All 31 live vault notes originate in accepted batches (8+8+8+7 = 31),
    # reserving slot 32 in v20_prorata_liquidation_pool.es for Sidecar Slot 3 surge claimants.
    xs = [Note(MAX, 1110 + i, point(300 + i)) for i in range(32)]
    xs31 = xs[:31]
    notes = []
    bank = module = None
    for j in range(0, 31, 8):
        t = issue(xs31[j : j + 8], xs31[:j], cap=LIMIT - FLOOR)
        if bank:
            t.ins[0:2] = [bank, module]
        out = check("full.issue" + str(j // 8 + 1), t)
        bank, module = out[:2]
        notes.extend(out[2:-1])
    t = freeze(1, xs31, LIMIT - FLOOR)
    t.ins[0] = bank
    p = check("full.option", t)[0]
    for i, x in enumerate(xs31):
        r = reg(xs31[:i], x, 1, LIMIT - FLOOR, 31)
        r.ins = [p, notes[i]]
        p = check("full.append" + str(i + 1), r)[0]
        assert size(p) <= 1800 + (i + 1) * 45
    c = close(xs31, LIMIT - FLOOR, 31, 1)
    c.ins[0] = p
    check("full.settle", c)
    assert probe("31_slot_chain", p) <= 4096
    # Longest allowed fields, including a 5-byte height and 3-byte input reference index.
    # These synthetic standalone boxes stress the encoding, independent of reachability.
    high = 2147474287
    v = vault(xs31, LIMIT - FLOOR)
    v[R]["R5"] = cl([LIMIT, high, 31, high - 1, 31, 31])
    note = bill(xs[0])
    note[R]["R4"] = sl(high)
    for name, b in [(K, v), (U, mod(U)), (FZ, mod(FZ)), (B, note)]:
        assert probe(name, stamp(b, i=32767, h=high)) <= 4096
    # True worst-case warrant-aware pool box (32 max-size 99M-ERG warrant faces + 64B R7)
    wc_pool = pool(xs, LIMIT - FLOOR, 32, 1, high + 7200)
    wc_pool["value"] = 10**17 + 32 * PAD
    wc_pool["assets"] = assets(AID, 0)
    wc_pool[R]["R5"] = cl([high + 7200, 32, 32 * LIMIT, LIMIT, 1])
    wc_pool[R]["R8"] = cl([LIMIT] * 32)
    wc_pool = stamp(wc_pool, i=32767, h=high + 7200)
    assert probe(POO, wc_pool) <= 1800 + 32 * 45
    # Spend the actual maximum-width 32-dark-bill pool input with the entire reserve at floor.
    b = pool(xs, LIMIT - FLOOR, 32, 1, high + 7200)
    b[R]["R5"] = cl([high + 7200, 32, 32 * MAX, LIMIT, 1])
    b = stamp(b, i=32767, h=high + 7200)
    settlement = close(xs, 0, 32, 1)
    settlement.h = high + 7200 + W
    settlement.ins[0] = b
    settlement.outs[0] = box(pk(TREAS), LIMIT)
    check("full.stress_settle", settlement)
    for name in V20_CONTRACTS:
        assert measures[name]["full_box_bytes"] == worst_case_covenant_box_bytes(name, tree(name)) <= 4096
    v[R]["R5"] = cl([LIMIT, high, 31, high - 1, 31, 31])
    assert probe("vault_max_height", stamp(v, i=32767, h=high)) <= 4096


def negatives():
    def bad(name, t, *changes):
        t = deepcopy(t)
        for path, v in changes:
            obj = t
            for part in path[:-1]:
                obj = getattr(obj, part) if isinstance(obj, Tx) else obj[part]
            if isinstance(obj, Tx):
                setattr(obj, path[-1], v)
            else:
                obj[path[-1]] = v
        check(name, t, negative=True)

    def regfield(i, k, v, side="outs"):
        return ((side, i, R, "R" + str(k)), v)

    def sf(i, k, v):
        return regfield(i, k, v, "ins")

    def ext(i, key, v):
        return (("ext", i, str(key)), v)

    def tokenfield(i, j, v, side="outs", field="amount"):
        return ((side, i, "assets", j, field), v)

    def val(t, i, delta, side="outs"):
        return ((side, i, "value"), getattr(t, side)[i]["value"] + delta)

    def shift(t, i, j, d):
        return (val(t, i, d), val(t, j, -d))

    def time(h):
        return (("h",), h)

    def script(i, code, side="outs"):
        return ((side, i, "ergoTree"), code)

    def extra(name, t):
        z = deepcopy(t)
        z.ins.append(fund(PAD))
        z.outs.append(box(pk(COLD), PAD))
        bad(name + ".extra_io", z)

    for name, t in [("issue", issue()), ("freeze", freeze())]:
        extra(name, t)
        bad(name + ".missing_action", t, (("ext", 0), {}))
        bad(name + ".module_tag", t, ext(1, 0, sb(7)))
        bad(name + ".module_value", t, *shift(t, 1, 0, 1))
        bad(name + ".module_code", t, script(1, pk(COLD)))
        bad(name + ".module_register", t, regfield(1, 4, sl(0)))
        bad(name + ".bad_table", t, sf(0, 7, cb(bytes(160))))
        bad(name + ".fee_script", t, script(-1, pk(COLD)))
        bad(name + ".sponsor_script", t, script(-1, FEE, "ins"))
    t = issue()
    bad("issue.vault_wrong_action", t, ext(0, 0, sb(1)))
    bad("issue.zero_quota", issue(quota=0))
    bad("issue.recycle", issue([A], gross=1, quota=1))
    bad("issue.quota_increase", t, regfield(0, 5, cl([FLOOR, M, 2, WIN, 2, 33])))
    bad("issue.reset_too_soon", t, regfield(0, 5, cl([FLOOR, M, 2, WIN, 1, 32])))
    bad("issue.at_maturity", t, time(M))
    bad("issue.missing_digits", t, ext(1, 3, cg([])))
    bad("issue.misordered_digits", t, ext(1, 3, cg(digits(Z) + digits(A))))
    bad("issue.payment_short", t, *shift(t, 2, 3, -1))
    bad("issue.reserve_leak", t, *shift(t, 0, -1, -1))
    bad("issue.liability", t, regfield(0, 6, ge(point(73))))
    bad("issue.pin_replace", t, regfield(0, 8, cb(bytes(32))))
    bad("issue.pool_replace", t, regfield(0, 9, cb(bytes(32))))
    bad("issue.module_replace", t, regfield(0, 7, cb(table()[::-1])))
    bad("issue.auth_supply", t, tokenfield(0, 1, 32))
    bad("issue.wrong_nft", t, regfield(2, 8, cb(bytes.fromhex(BID[0]))))
    bad("issue.bill_code", t, script(2, pk(COLD)))
    bad("issue.wrong_maturity", t, regfield(3, 4, sl(M + 1)))
    bad("issue.envelope", t, regfield(2, 9, cb(bytes(71))))
    t = redeem()
    bad("redeem.late", t, time(D))
    bad("redeem.fake_opening", t, ext(2, 1, ge(point(777))))
    bad("redeem.owner", t, script(2, pk(COLD)))
    bad("redeem.wrong_vault", t, sf(2, 8, cb(bytes.fromhex(BID[0]))))
    bad("redeem.gross_replenish", t, regfield(0, 5, cl([FLOOR, M, 0, WIN, 0, 32])))
    bad("redeem.face_tilt", t, *shift(t, 0, 2, -1))
    bad("redeem.residual_priority", redeem([Z]))
    bad("redeem.wrong_bill_tag", t, ext(2, 0, sb(3)))
    t = custody()
    bad("rotate.cold", t, regfield(0, 4, cg([SPONSOR, HOT2, TREAS])))
    bad("rotate.treasury", t, regfield(0, 4, cg([COLD, HOT2, SPONSOR])))
    bad("rotate.after_due", t, time(D))
    bad("rotate.quota", t, regfield(0, 5, cl([FLOOR, M, 1, WIN, 0, 32])))
    bad("cold.live", custody(True), (("ins", 0), vault([A])))
    bad("cold.premature_retire", custody(True), time(D - 1))
    bad("cold.divert", custody(True), script(0, pk(HOT)))
    t = freeze()
    bad("freeze.before_grace", t, time(D - 1))
    bad("freeze.empty", freeze(xs=()))
    bad("freeze.future_open", t, regfield(0, 5, cl([D + 1, 2, 0, FLOOR, 0])))
    bad("freeze.changed_pool", t, script(0, pk(COLD)))
    bad("freeze.preload", t, regfield(0, 8, cl([A.v])))
    bad("freeze.R9", t, regfield(0, 9, sl(1)))
    bad("freeze.issuer", t, regfield(0, 4, ge(HOT)))
    bad("freeze.bill_digest", t, regfield(0, 7, cb(bytes(32))))
    t = freeze(1)
    bad("option.pre_maturity", t, time(M - 1))
    bad("option.expired", t, time(D))
    bad("option.bond_short", t, val(t, 0, -1), val(t, 2, -1, "ins"))
    bad("option.waive_coupon", t, regfield(0, 5, cl([S, 2, 0, FLOOR, 0])))
    bad("option.deadline", t, regfield(0, 5, cl([S - 1, 2, 0, FLOOR, 1])))
    t = top()
    bad("top.one_nano", top(1))
    bad("top.just_short", top(STEP - 1))
    bad("top.at_open", t, time(S))
    bad("top.fat_R9", t, regfield(0, 9, cb(bytes(2200))))
    bad("top.tiny_bytes_R9", t, regfield(0, 9, cb(b"a")))
    bad("top.shift_floor", t, regfield(0, 5, cl([S, 2, 0, FLOOR + 1, 1])))
    bad("top.auth", t, tokenfield(0, 1, 30))
    bad("top.treasury", t, regfield(0, 4, ge(HOT)))
    extra("top", t)
    t = reg([A], Z)
    bad(
        "reg.early_grace",
        t,
        time(D - 1),
        sf(0, 5, cl([D - 1, 2, A.v, FLOOR, 0])),
        regfield(0, 5, cl([D - 1, 2, A.v + Z.v, FLOOR, 0])),
    )
    bad("reg.option_not_open", reg(opt=1), time(S - 1))
    bad("reg.at_close", t, time(D + W))
    bad("reg.forged_opening", t, ext(1, 1, ge(point(99))))
    bad("reg.foreign_vault", t, sf(1, 8, cb(bytes.fromhex(BID[0]))))
    bad("reg.wrong_auth", t, tokenfield(1, 0, BID[1], "ins", "tokenId"))
    bad(
        "reg.face", t, regfield(0, 8, cl([A.v, Z.v + 1])), regfield(0, 5, cl([D, 2, A.v + Z.v + 1, FLOOR, 0]))
    )
    bad("reg.wrong_sum", t, regfield(0, 5, cl([D, 2, A.v + Z.v - 1, FLOOR, 0])))
    bad("reg.payee", t, regfield(0, 6, cg([A.owner, COLD])))
    bad("reg.history", t, regfield(0, 6, cg([COLD, Z.owner])))
    bad("reg.previous_face", t, regfield(0, 8, cl([A.v + 1, Z.v])))
    bad("reg.no_append", t, regfield(0, 8, cl([A.v])))
    bad("reg.pad", t, *shift(t, 0, 1, -1))
    bad("reg.fat_R9", t, regfield(0, 9, cb(bytes(2200))))
    bad("reg.tiny_group_R9", t, regfield(0, 9, ge(HOT)))
    bad("reg.wrong_action", t, ext(1, 0, sb(5)))
    extra("reg", t)
    t = close()
    bad("pay.early", close([A]), time(D + W - 1))
    bad("pay.empty_early", close([]), time(D + W - 1))
    bad("pay.tilt", t, *shift(t, 1, 2, 1))
    bad("pay.redirect", t, script(1, pk(COLD)))
    bad("pay.treasury", t, script(0, pk(HOT)))
    bad("pay.excess", close(cap=1000 * E), *shift(close(cap=1000 * E), 0, 1, -1))
    bad("pay.dust", t, *shift(t, 0, 1, -1))
    bad("pay.interest", close(opt=1), *shift(close(opt=1), 0, 1, A.v // 50))
    bad("pay.fee", t, script(-1, pk(HOT)))
    bad("pay.reissue_nft", t, (("outs", 0, "assets"), [token(AID[0], 1)]))
    extra("pay", t)

    bad("top.R9_long", top(), regfield(0, 9, sl(1)))
    bad("top.R9_2923", top(), regfield(0, 9, cb(bytes(2920))))
    bad("reg.R9_long", reg(), regfield(0, 9, sl(1)))
    bad("redeem.wrong_kernel_digest", redeem(), script(0, pk(TREAS), "ins"))
    bad("reg.wrong_pool_digest", reg(), script(0, pk(TREAS), "ins"), script(0, pk(TREAS)))
    for v in (0, 1, MAX + 100000):
        bad("reg.invalid_face." + str(v), reg(x=Note(v, 555, A.owner)))
    t = issue([A])
    zero = Note(0, A.r, A.owner)
    bad("issue.zero", t, (("outs", 2), bill(zero)), (("outs", 0), vault([zero])))
    bad("issue.wrong_rho", t, ext(1, 4, ge(point(RHO + 1))))
    bad("issue.slot_2", t, ext(0, 0, sb(2)))
    bad("issue.slot_3", t, ext(0, 0, sb(3)))
    bad("issue.short_table", t, sf(0, 7, cb(table()[:-1])))
    bad("issue.future_window", issue(win_start=WIN + 1))
    bad("issue.over_capacity", issue(prior=[Z] * 31, gross=0), tokenfield(0, 1, 1))
    bad("issue.over_capacity_32", issue([A], prior=[Z] * 31, gross=0))
    bad("issue.nine", issue([Note(MAX, 700 + i, point(50 + i)) for i in range(9)]))
    for i in range(24):
        ds = digits(A).copy()
        ds[i] = point(177)
        bad("issue.digit_tamper." + str(i), t, ext(1, 3, cg(ds)))
    t = custody()
    bad("vault.unfunded_topup", t, regfield(0, 4, cg(KEYS)), val(t, 0, 1))
    bad("vault.withdraw", t, regfield(0, 4, cg(KEYS)), *shift(t, 0, 1, -1))
    bad("vault.hot_topup_late", t, regfield(0, 4, cg(KEYS)), time(D))
    bad("option.post_deadline", freeze(1), time(D + 1))


def main():
    assert sha(ERGO_JAR.read_bytes()) == JAR_SHA256
    manifest = json.loads((HERE / "COMPILED_MANIFEST.json").read_bytes())["contracts"]
    with patch.object(driver, "ROOT", Path(tempfile.gettempdir())), offline_node() as (version, tmp):
        for name in (*V20_CONTRACTS, PAIR, SLOT3, SLOT4):
            src[name] = (HERE / name).read_text("ascii")
            compiled[name] = compile_script(src[name])
            assert (ROOT / "valun_core" / "package_data" / name).read_bytes() == src[name].encode()
            if name != U or manifest[name]["source_sha256"] == compiled[name]["source_sha256"]:
                assert all(manifest[name][k] == v for k, v in compiled[name].items())
            by_tree[tree(name)] = name
        assert all(pin(n).hex() in src[B] for n in (K, POO))
        cooldown_cases()
        solvency_cases()
        lifecycle()
        stress()
        negatives()
        print(f"Signing controls for {len(requests)} cases", flush=True)
        _, signed = sign_and_verify(tmp, requests)
    for label, result in signed.items():
        row = cases[label]
        row["verification"] = result
        if row["expected"] == "reject":
            assert result == {"hot_only_rejected": True}
            continue
        assert result["transaction_bytes"] <= result["max_tx_bytes"]
        assert result["stateful_cost"] <= result["max_tx_cost"]
        for reduction in row["reductions"]:
            if "cor2_count" in reduction["result"]:
                count = reduction["result"]["cor2_count"]
                assert count == 29 if label.startswith("redeem.") else count % 24 == 0 and 24 <= count <= 192
                assert result["proof_bytes"][1] == 88 + 88 * count
    negative = sum(r["expected"] == "reject" for r in cases.values())
    positive = len(cases) - negative
    assert positive >= 71 and negative >= 131
    assert len({(r["height"], r["tx_id"]) for r in cases.values()}) == len(cases)
    receipt = {
        "engine": f"ergo-{version} offline /script/executeWithContext",
        "jar_sha256": JAR_SHA256,
        "contracts": {n: dict(measures[n], file=n, **compiled[n]) for n in V20_CONTRACTS},
        "vault_max_height": measures["vault_max_height"],
        "module_table": table().hex(),
        "cases_passed": len(cases),
        "cases_total": len(cases),
        "positive_cases": positive,
        "adversarial_rejections": negative,
        "input_reductions": sum(len(r["reductions"]) for r in cases.values()),
        "cases": list(cases.values()),
    }
    path = HERE / "V20_MICROKERNEL_VM_PROOFS.json"
    path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="ascii")
    shutil.copyfile(path, ROOT / "valun_core" / "package_data" / path.name)
    print(f"{positive} positive, {negative} hostile, {receipt['input_reductions']} reductions")


if __name__ == "__main__":
    main()
