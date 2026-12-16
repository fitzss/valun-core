"""Rebuild the sidecar 2 receipt on stock Ergo 6.0.8, with disposable witnesses.

The V20 harness checks each exact Sigma reduction. V18Signed.scala then signs
and wire-roundtrips all six inputs of every positive transaction offline.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
os.environ["VALUN_ERGO_API_PORT"] = "19071"
os.environ["VALUN_ERGO_P2P_PORT"] = "19051"

from contracts import verify_v18_cycle_netting_vm as driver
from contracts import verify_v20_microkernel_vm as vm
from contracts.verify_v20_microkernel_vm import (
    AID,
    BID,
    COLD,
    EP,
    FLOOR,
    HOT,
    HOT2,
    MAX,
    NO,
    PAD,
    YES,
    D,
    E,
    M,
    Note,
    R,
    Tx,
    act,
    bill,
    box,
    cb,
    cl,
    fee,
    fund,
    ge,
    mod,
    pin,
    pk,
    point,
    sb,
    sl,
    vault,
)

PAIR = "v20_pair_clear.es"


def pair(u=700 * E, v=400 * E, a=350 * E, b=350 * E, ids=BID, hot=HOT2, left=(), right=()):
    x, y = Note(u, 901, hot), Note(v, 902, HOT)
    rx, ry = point(x.r), point(y.r)
    table = cb(pin(vm.U) + pin(vm.FZ) + pin(PAIR) + pin(vm.SLOT3) + pin(vm.SLOT4))

    def bank(notes, reserve, tokens, key, gross=None):
        result = vault(notes, reserve, tokens, key, gross)
        result[R]["R7"] = table
        return result  # vm.check reserializes all inputs and outputs after edits.

    return Tx(
        M,
        [
            bank([x, *left], a, AID, HOT),
            mod(PAIR),
            bank([y, *right], b, ids, hot),
            bill(x),
            bill(y, ids),
            fund(),
        ],
        [
            bank(left, a + v - u, AID, HOT, 1 + len(left)),
            mod(PAIR),
            bank(right, b + u - v, ids, hot, 1 + len(right)),
            box(pk(hot), 2 * PAD),
            box(pk(HOT), 2 * PAD),
            fee(),
        ],
        [
            act(2),
            {**act(2), "1": sl(u), "2": sl(v), "3": ge(rx), "4": ge(ry)},
            act(2),
            act(2),
            act(2),
        ],
        [YES, [rx, ry, HOT, hot], YES, [hot], [HOT]],
    )


def check(label, t, reject_at=None):
    # execute() raises on any non-200 response. Require false on the intended
    # input, even if a different covenant also rejects the transaction.
    vm.check(label, t, negative=reject_at is not None)
    row = vm.cases[label]
    reductions = {r["index"]: r for r in row["reductions"]}
    assert set(reductions) == set(range(5)), label
    if reject_at is not None:
        assert reductions[reject_at]["result"] == NO, label
    row["http_status"] = 200
    row["sidecar_extension"] = t.ext[1]
    if label == "pair.frozen_pool":
        row["peer_r4"] = t.ins[2][R]["R4"]
        assert row["peer_r4"] == ge(vm.TREAS)
    row["vault_deltas"] = [t.outs[i]["value"] - t.ins[i]["value"] for i in (0, 2)]


def vectors():
    check("pair.a_debit", pair())
    check("pair.b_debit", pair(400 * E, 700 * E))
    check("pair.flat", pair(400 * E, 400 * E, 0, 0, left=(vm.A,), right=(vm.Z,)))
    check("pair.at_floor", pair(a=300 * E))
    check("pair.exact_residual", pair(a=MAX + 300 * E, left=(vm.A,)))
    check("pair.face_limits", pair(MAX, 100000, a=MAX, ids=("91" * 32, "92" * 32)))
    t = pair()
    t.h = D - 1
    check("pair.last_block", t)

    def reject(name, tx, index=1):
        check("pair." + name, tx, index)

    # Same value, NFT and auth inventory, but the pool has R4[GroupElement].
    t = pair()
    frozen = vm.pool(cap=350 * E - vm.BOND, live=1, opt=1)
    frozen["assets"] = vm.assets(BID, 1)
    t.ins[2] = frozen
    reject("frozen_pool", t)
    for name, ids in [
        ("same_nft", (AID[0], BID[1])),
        ("same_auth", (BID[0], AID[1])),
        ("a_nft_b_auth", (BID[0], AID[0])),
        ("b_nft_a_auth", (AID[1], BID[1])),
        ("same_bank", AID),
        ("local_alias", (BID[0], BID[0])),
    ]:
        reject(name, pair(ids=ids))
    reject("same_hot", pair(hot=HOT))
    reject("below_floor", pair(a=300 * E - 1))
    reject("residual_short_one", pair(a=MAX + 300 * E - 1, left=(vm.A,)))
    reject("reverse_short_one", pair(400 * E, 700 * E, b=MAX + 300 * E - 1, right=(vm.Z,)))
    for name, h in [("early", M - 1), ("late", D)]:
        t = pair()
        t.h = h
        reject(name, t)
    for name, u in [
        ("zero", 0),
        ("negative", -100000),
        ("too_large", MAX + 100000),
        ("off_grid", 1),
    ]:
        # Rebuild both commitment and settlement to isolate the face bounds.
        reject(name, pair(u=u, a=2 * MAX, b=2 * MAX))
    for name, i, key, val in [
        ("wrong_opening", 1, "4", ge(point(5))),
        ("module_tag", 1, "0", sb(1)),
        ("wrong_b_tag", 2, "0", sb(0)),
        ("wrong_note_tag", 4, "0", sb(7)),
    ]:
        t = pair()
        t.ext[i][key] = val
        reject(name, t, i)

    for name, i, reg, val in [
        ("x_foreign", 3, "R8", cb(bytes.fromhex(BID[0]))),
        ("y_foreign", 4, "R8", cb(bytes.fromhex(AID[0]))),
        ("cross_holder", 3, "R5", ge(COLD)),
        ("cross_holder_b", 4, "R5", ge(COLD)),
        ("wrong_maturity", 3, "R4", sl(M - 1)),
        ("stuffed_input", 1, "R4", sl(0)),
    ]:
        t = pair()
        t.ins[i][R][reg] = val
        reject(name, t)
    for reg, val in [
        ("R7", cb(bytes(64) + pin(PAIR) + bytes(64))),
        ("R8", cb(bytes(32))),
        ("R9", cb(bytes(32))),
    ]:
        t = pair()
        t.ins[2][R][reg] = t.outs[2][R][reg] = val
        reject("mismatch_" + reg, t)
    t = pair()
    for i in (0, 2):
        t.ins[i][R]["R7"] = t.outs[i][R]["R7"] = cb(bytes(160))
    reject("unauthorized_digest", t)
    for name, i, reg, val in [
        ("gross", 0, "R5", cl([FLOOR, M, 0, EP, 0, 32])),
        ("live", 2, "R5", cl([FLOOR, M, 1, EP, 1, 32])),
        ("liability", 2, "R6", ge(HOT)),
        ("changed_policy", 2, "R7", cb(bytes(160))),
        ("stuffed_continuation", 1, "R4", sl(0)),
    ]:
        t = pair()
        t.outs[i][R][reg] = val
        reject(name, t)
    for name, i, j in [
        ("net_tilt", 0, 2),
        ("pad_value", 3, 4),
        ("module_value", 1, 0),
        ("fee", 5, 0),
    ]:
        t = pair()
        t.outs[i]["value"] += 1
        t.outs[j]["value"] -= 1
        reject(name, t)
    for name, i in [("pad_owner", 4), ("module_code", 1), ("fee_code", 5)]:
        t = pair()
        t.outs[i]["ergoTree"] = pk(COLD)
        reject(name, t)
    t = pair()
    t.ins[5]["ergoTree"] = vm.FEE
    reject("sponsor_script", t)
    t = pair()
    t.outs[2]["assets"][1]["amount"] -= 1
    reject("wrong_auth_count", t)
    t = pair()
    t.outs[2]["assets"][0]["tokenId"] = AID[0]
    reject("change_nft", t)
    t = pair()
    t.ins.append(box(pk(COLD), PAD))
    reject("extra_input", t)
    t = pair()
    t.outs.append(box(pk(COLD), PAD))
    reject("extra_output", t)


def main():
    assert vm.sha(vm.ERGO_JAR.read_bytes()) == vm.JAR_SHA256
    assert (driver.API_PORT, driver.P2P_PORT) == (19071, 19051)
    manifest = vm.load_v20_covenant_metadata()
    # Keep node data, compiler jars and driver classes outside the checkout.
    with (
        patch.object(driver, "ROOT", Path(tempfile.gettempdir())),
        driver.offline_node() as (version, tmp),
    ):
        for name in (*manifest, PAIR, vm.SLOT3, vm.SLOT4):
            vm.src[name] = (HERE / name).read_text("ascii")
            vm.compiled[name] = driver.compile_script(vm.src[name])
            if name in manifest:
                assert all(manifest[name][k] == v for k, v in vm.compiled[name].items())
            vm.by_tree[vm.tree(name)] = name
        meta = vm.compiled[PAIR]
        assert meta["ergo_tree_bytes"] <= 1600
        size = vm.probe(PAIR, vm.stamp(mod(PAIR), i=32767, h=2147474287))
        assert size == meta["ergo_tree_bytes"] + 45 <= 4096
        vectors()
        _, signed = driver.sign_and_verify(tmp, vm.requests)
    for label, result in signed.items():
        assert result["proof_bytes"] == [0, 152, 0, 56, 56, 56]
        assert result["transaction_bytes"] <= result["max_tx_bytes"]
        assert result["stateful_cost"] <= result["max_tx_cost"]
        vm.cases[label]["verification"] = result
    cases = list(vm.cases.values())
    assert len({(r["height"], r["tx_id"]) for r in cases}) == len(cases)
    positive = sum(r["expected"] == "accept" for r in cases)
    hostile = len(cases) - positive
    assert positive == len(signed) and hostile >= 28 and len(cases) >= 35
    receipt = {
        "file": PAIR,
        **meta,
        "worst_case_serialized_box_bytes": size,
        "probe": vm.measures[PAIR],
        "engine": f"ergo-{version} offline /script/executeWithContext",
        "jar_sha256": vm.JAR_SHA256,
        "cases_passed": len(cases),
        "cases_total": len(cases),
        "positive_cases": positive,
        "adversarial_rejections": hostile,
        "input_reductions": sum(len(r["reductions"]) for r in cases),
        "cases": cases,
    }
    path = HERE / "V20_PAIR_CLEAR_VM_PROOFS.json"
    path.write_bytes((json.dumps(receipt, indent=2) + "\n").encode("ascii"))
    shutil.copyfile(path, vm.ROOT / "valun_core" / "package_data" / path.name)
    print(meta["ergo_tree_bytes"], size, meta["ergo_tree_blake2b256"])
    print(f"{positive} positive, {hostile} hostile, {receipt['input_reductions']} reductions")


if __name__ == "__main__":
    main()
