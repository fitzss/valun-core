"""Rebuild the Phase 5 receipts using synthetic boxes and the offline Ergo 6.0.8 VM.

Run with Python 3.12. VALUN_SCALA_DIR can supply the pinned Scala compiler
jars for V18Signed. The existing driver otherwise fetches and checks them.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

if not __debug__:
    raise RuntimeError("VM receipt generation requires assertions")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
os.environ["VALUN_ERGO_API_PORT"] = "19073"
os.environ["VALUN_ERGO_P2P_PORT"] = "19053"

from contracts import verify_v18_cycle_netting_vm as vm
from contracts._vm_proof_helpers import assert_fixture_balanced
from valun_core import ergo_tx as tx
from valun_core.cbor import blake2b256
from valun_core.schnorr import encode_point, _point_mul
from valun_core.taproot_adaptor import adaptor_lock_registers

JAR_SHA256 = "e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346"
TREE_DIGEST = "3dd272d93833a64a8254b930a5650299a9b4161883a5b25bce5ca15ee96250c7"
SOURCE = (HERE / "v100_adaptor_lock.es").read_text("ascii")
DEADLINE, VALUE, PAD = 1_944_300, 300_000_000_000, 1_000_000
# Public test scalars only, shared with the local Scala proof driver.
P0, P1, REFUND, SPONSOR = (encode_point(_point_mul(i)) for i in (11, 12, 13, 14))
CLAIM, RETURN, FUND = map(tx.p2pk_ergo_tree_hex, (P0, REFUND, SPONSOR))
TARGETS = b"".join(blake2b256(bytes.fromhex(script)) for script in (CLAIM, RETURN))
cb = tx.sigma_coll_byte


def registers(deadline, assets):
    return adaptor_lock_registers(
        (P0, P1), REFUND, deadline, bytes.fromhex(CLAIM), bytes.fromhex(RETURN),
        blake2b256(b"offline terms"), blake2b256(b"offline swap"),
        tokens=[(bytes.fromhex(t["tokenId"]), t["amount"]) for t in assets],
    )


def tokens(count, amount=42):
    return [{"tokenId": blake2b256(bytes([i])).hex(), "amount": amount} for i in range(count)]


def box(tree, value, assets=(), regs=None, *, height=DEADLINE - 20, index=0):
    return tx.make_ergo_box(value=value, ergo_tree_hex=tree, creation_height=height,
                            assets=list(assets), registers=regs, index=index)


def context(ins, outs, height, *, index=0, action=None, data=None):
    ctx = tx.make_ergo_like_context(
        height=height, boxes_to_spend=ins, outputs=outs, self_index=index,
        extension={} if action is None else {"0": tx.sigma_byte(action)}, data_boxes=data,
    )
    ctx["preHeader"]["version"], ctx["scriptVersion"] = 4, 3
    return ctx


def execute(ctx, script=SOURCE):
    status, result = vm.http_json("POST", "/script/executeWithContext", {
        "script": script, "treeVersion": 1, "namedConstants": {}, "context": ctx,
    })
    # A transport error or a broken fixture must never count as a rejection.
    if status != 200:
        raise RuntimeError((status, str(result)[:600]))
    return result


def probe(tree, count, size):
    # The JAR sign-extends the ZigZag representation of Int.MaxValue to 64 bits.
    high, maximum = 2_147_474_287, 2**63 - 1
    assets = tokens(count, maximum)
    # Bypass the writer's token cap only for the explicit 32-token overflow probe.
    regs = registers(2**31 - 1, assets[:31])
    assert regs["R6"] == "04" + tx.vlq_encode(2**64 - 2).hex()
    lock = box(tree, maximum, assets, regs, height=high, index=32767)
    code = ("{ sigmaProp(SELF.bytes.size == %d && SELF.propositionBytes.size == 475) }" % size)
    result = execute(context([lock], [lock], high), code)
    assert result["value"] == {"op": -45, "condition": True}, (count, result)
    assert (size <= 2048) == (count <= 31) and size <= 4096
    return dict(tokens=count, full_box_bytes=size, check_script=code, result=result,
                box_id=lock["boxId"], within_budget=size <= 2048)


def fixtures(tree):
    cases, sign = [], {}

    def check(name, *, accept=False, action=0, height=DEADLINE - 1, dest=CLAIM, regs=None,
              locked=(), paid=None, pay_value=VALUE, fee_tree=tx.ERGO_MINER_FEE_TREE_HEX,
              fee=PAD, sponsor=FUND, funding=PAD, fee_tokens=(), sponsor_tokens=(),
              extra_in=False, extra_out=False, data=False, swap=False):
        lock = box(tree, VALUE, locked, {**registers(DEADLINE, locked), **(regs or {})})
        ins = [lock, box(sponsor, funding, sponsor_tokens, index=1)]
        outs = [box(dest, pay_value, locked if paid is None else paid, height=height),
                box(fee_tree, fee, fee_tokens, height=height, index=1)]
        other = box(FUND, PAD, index=2)
        if swap:
            ins.reverse()
        if extra_in:
            ins.append(other)
        if extra_out:
            outs.append(other)
        ctx = context(ins, outs, height, index=int(swap), action=action, data=[other] if data else [])
        expected = {"op": -46, "condition": False}
        if accept:
            assert_fixture_balanced(ctx)
            assert lock["assets"] == outs[0]["assets"]
            if action == 0:
                expected = {"op": -106, "args": [{"op": -51, "h": p.hex()} for p in (P0, P1)]}
                secrets = ["b", "c"]
            else:
                expected = {"op": -51, "h": REFUND.hex()}
                secrets = ["d"]
            sign[name] = dict(context=ctx, keys=[secrets, ["e"]], creditors=[], v20=True)
        result = execute(ctx)
        assert result["value"] == expected, (name, result)
        cases.append(dict(name=name, height=height, action=action, tokens=len(locked),
                          expected="accept" if accept else "reject", result=result["value"],
                          cost=result["cost"], context_sha256=hashlib.sha256(
                              json.dumps(ctx, sort_keys=True).encode()).hexdigest()))

    refund = dict(action=1, height=DEADLINE, dest=RETURN)
    assets = tokens(31)
    check("claim_before", accept=True)
    check("refund_at", accept=True, **refund)
    check("refund_after", accept=True, action=1, height=DEADLINE + 1, dest=RETURN)
    check("claim_31", accept=True, locked=assets)
    check("refund_31", accept=True, locked=assets, **refund)
    check("claim_at", height=DEADLINE)
    check("claim_after", height=DEADLINE + 1)
    check("refund_before", action=1, dest=RETURN)
    check("wrong_claim_destination", dest=RETURN)
    check("wrong_refund_destination", action=1, height=DEADLINE)
    check("equal_keys", regs={"R4": cb(P0 * 2)})
    check("zero_first", regs={"R4": cb(bytes(33) + P1)})
    check("zero_second", regs={"R4": cb(P0 + bytes(33))})
    check("identity_refund", regs={"R5": "07" + "00" * 33}, **refund)
    check("noncanonical_point", regs={"R4": cb(b"\0" + P0[1:] + P1)})
    check("short_keys", regs={"R4": cb(P0 + P1[:-1])})
    check("bad_targets", regs={"R7": cb(TARGETS + b"x")})
    check("zero_deadline", regs={"R6": tx.sigma_int(0)}, **refund)
    for register in ("R8", "R9"):
        for n in (31, 33):
            check(f"{register}_{n}", regs={register: cb(bytes(n))})
    check("drop_token", locked=assets, paid=assets[:-1])
    check("skim_token", locked=assets, paid=tokens(31, 41))
    check("reorder_tokens", locked=assets, paid=assets[::-1])
    check("refund_token_theft", locked=assets, paid=(), **refund)
    check("skim_value", pay_value=VALUE - 1)
    check("refund_skim", pay_value=VALUE - 1, **refund)
    check("wrong_fee_tree", fee_tree=FUND)
    check("wrong_fee_amount", fee=PAD + 1)
    check("wrong_funding", funding=PAD - 1, fee=PAD - 1)
    check("token_fee", fee_tokens=assets)
    check("token_sponsor", sponsor_tokens=assets)
    check("wrong_sponsor", sponsor=tx.ERGO_MINER_FEE_TREE_HEX)
    check("wrong_input_slot", swap=True)
    check("extra_input", extra_in=True)
    check("extra_output", extra_out=True)
    check("data_input", data=True)
    check("missing_action", action=None)
    check("unknown_action", action=2, height=DEADLINE, dest=RETURN)
    return cases, sign


def main():
    assert (vm.API_PORT, vm.P2P_PORT) == (19073, 19053)
    assert hashlib.sha256(vm.ERGO_JAR.read_bytes()).hexdigest() == JAR_SHA256
    with vm.offline_node() as (version, _):
        compiled = vm.compile_script(SOURCE)
        assert compiled["ergo_tree_bytes"] == 475 and compiled["ergo_tree_blake2b256"] == TREE_DIGEST
        tree = compiled["ergo_tree_hex"]
        stress = [probe(tree, n, size) for n, size in ((0, 773), (31, 2044), (32, 2085))]
        cases, requests = fixtures(tree)
    with tempfile.TemporaryDirectory(prefix="valun-adaptor-") as temp:
        _, signed = vm.sign_and_verify(Path(temp), requests)
    for row in cases:
        if row["expected"] == "accept":
            metrics = signed[row["name"]]
            claim = row["action"] == 0
            assert metrics["proof_bytes"] == [88 if claim else 56, 56]
            assert metrics["transaction_bytes"] <= min(98304, metrics["max_tx_bytes"])
            assert metrics["stateful_cost"] <= min(metrics["max_tx_cost"], metrics["max_block_cost"])
            if not row["tokens"]:
                assert metrics["transaction_bytes"] == (379 if claim else 347), metrics
            row["verification"] = metrics
    assert len(cases) == len({r["name"] for r in cases}) >= 25
    receipt = dict(engine=f"ergo-{version} offline /script/executeWithContext", jar_sha256=JAR_SHA256,
                   compiled=compiled, stress=stress, cases_total=len(cases), cases_passed=len(cases),
                   positive_cases=len(signed), adversarial_rejections=len(cases) - len(signed), cases=cases)
    path = HERE / "V100_ADAPTOR_LOCK_VM_PROOFS.json"
    path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="ascii", newline="\n")
    shutil.copyfile(path, ROOT / "valun_core" / "package_data" / path.name)
    print(f"{len(signed)} positive, {len(cases) - len(signed)} hostile, all passed")


if __name__ == "__main__":
    main()
