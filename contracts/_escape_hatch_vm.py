"""Additional Ergo 6.0.8 reductions. Legacy receipt counters stay versioned separately.

Action 7 / Path 4 uses outLiab = cLiab * (-commitment), hence
cLiab == outLiab.multiply(commitment) without knowing the operator's r_liab.
Only the bearer secret and that bill's opening blinding are witnesses.
Neither bankHotPk nor ownerColdPk signs a unilateral exit.
"""

from copy import deepcopy
import hashlib
import json
from pathlib import Path

from contracts._vm_proof_helpers import (
    assert_fixture_balanced, assert_sigma_prop_exact, build_l1_range24_bit_commitments,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import decode_sigma_coll_long
from valun_core.ergo_sigma_prover import compute_tx_id
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX, make_ergo_box, make_ergo_like_context, p2pk_ergo_tree_hex, sigma_byte,
    sigma_coll_byte, sigma_coll_group_element, sigma_coll_long, sigma_group_element,
    sigma_int, sigma_long,
)
from valun_core.escape_hatch_l1 import (
    BANKS, BILLS, MAX_FEE, build_unilateral_settlement, verify_v18_creditor_cover,
)
from valun_core.schnorr import KeyPair, _point_add, decode_point, encode_point
from valun_core.zk_privacy import ESCAPE_GRACE_BLOCKS, H_POINT, pedersen_commit, timed_spec_hash

DIR = Path(__file__).resolve().parent
MATURITY = 1_940_000
HEIGHT = MATURITY + ESCAPE_GRACE_BLOCKS
FACE = 5_000_000
BLIND = 71
NFT = "ab" * 32
AUTH = "cd" * 32
BEARER = KeyPair.from_seed(b"escape-bearer")
COLD = KeyPair.from_seed(b"escape-cold").pubkey
HOT = KeyPair.from_seed(b"escape-hot").pubkey
RG = pedersen_commit(0, BLIND)[0]
RECEIPTS = {
    15: "V15_ZK_PRIVACY_VM_PROOFS.json", 16: "V16_DARK_BANK_VM_PROOFS.json",
    17: "V17_BATCH_BTC_VM_PROOFS.json", 18: "V18_CYCLE_NETTING_VM_PROOFS.json",
}


def replay_recovery_suite(version, http_json):
    """Replay the recorded contexts without regenerating fixtures or writing receipts."""
    report = json.loads((DIR / RECEIPTS[version]).read_text())["recovery"]
    manifest = json.loads((DIR / "COMPILED_MANIFEST.json").read_text())["contracts"]
    jar = Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
    if hashlib.sha256(jar.read_bytes()).hexdigest() != report["ergo_jar_sha256"]:
        raise AssertionError("replay JAR differs from recorded JAR")
    for row in report["results"]:
        source = (DIR / row["script"]).read_text(encoding="utf-8")
        if (hashlib.sha256(source.encode()).hexdigest() != row["source_sha256"] or
                manifest[row["script"]]["ergo_tree_blake2b256"] != row["ergo_tree_blake2b256"] or
                hashlib.sha256(json.dumps(row["context"], sort_keys=True).encode()).hexdigest() != row["context_sha256"]):
            raise AssertionError(f"{row['name']}: stale or altered receipt")
        status, response = http_json("POST", "/script/executeWithContext", {
            "script": source, "treeVersion": 1, "context": row["context"], "env": {}, "namedConstants": {},
        })
        if status != 200 or response.get("value") != row["sigma_result"] or response.get("cost") != row["cost"]:
            raise AssertionError(f"{row['name']}: replay result/cost mismatch: {response}")
    print(f"V{version} REPLAY: {len(report['results'])}/{report['cases_total']} exact AST/cost matches")
    return 0


def fixture(version):
    trees = json.loads((DIR / "COMPILED_MANIFEST.json").read_text())["contracts"]
    bill_tree = trees[BILLS[version]]["ergo_tree_hex"]
    pins = blake2b256(bytes.fromhex(bill_tree))
    keys = COLD + HOT
    meta = [3_000_000, 100, 1, 7]
    if version != 15:
        meta.insert(1, 2_000_000)
        keys += KeyPair.from_seed(b"escape-treasury").pubkey
        if version == 17:
            pins += bytes.fromhex(trees["v14_btc_settled_real_bill.es"]["ergo_tree_blake2b256"]) + b"R" * 32
            meta.append(2)
        meta.append(MATURITY - 50)
    regs = {
        "R4": sigma_coll_byte(keys), "R5": sigma_coll_long(meta),
        "R6": sigma_group_element(pedersen_commit(FACE, BLIND + 19)[0]),
        "R7": sigma_coll_byte(pins),
    }
    if version != 15:
        regs["R8"] = sigma_coll_byte(b"A" * 32)
    vault = make_ergo_box(
        value=FACE + meta[0], ergo_tree_hex=trees[BANKS[version]]["ergo_tree_hex"],
        creation_height=MATURITY - 10, registers=regs,
        assets=[{"tokenId": NFT, "amount": 1}, {"tokenId": AUTH, "amount": 99}],
    )
    bill = make_ergo_box(
        value=2_500_000, ergo_tree_hex=bill_tree, creation_height=MATURITY - 10, index=1,
        assets=[{"tokenId": AUTH, "amount": 1}], registers={
            "R4": sigma_coll_byte(HOT), "R5": sigma_group_element(BEARER.pubkey),
            "R6": sigma_group_element(pedersen_commit(FACE, BLIND)[0]),
            "R7": sigma_coll_group_element([KeyPair.from_seed(bytes([i])).pubkey for i in range(4)]),
            "R8": sigma_coll_byte(timed_spec_hash(MATURITY, blake2b256(b"terms"))),
            "R9": sigma_coll_byte(bytes(72)),
        },
    )
    return dict(vault=vault, bill=bill, vault_nft_id=NFT, auth_id=AUTH, bearer_pk=BEARER.pubkey,
                value=FACE, blinding=BLIND, height=HEIGHT, fee=MAX_FEE)


def dlog(pk):
    return {"op": -51, "h": pk.hex()}


def cand(*pks):
    return {"op": -106, "args": [dlog(pk) for pk in pks]}


def _box(candidate, tx_id, index):
    return make_ergo_box(
        value=candidate["value"], ergo_tree_hex=candidate["ergoTree"],
        assets=candidate["assets"], registers=candidate["additionalRegisters"],
        tx_id_hex=tx_id, creation_height=candidate["creationHeight"], index=index,
    )


def run_recovery_suite(version, http_json, *, owner_cold_counts=(), rc2_hardening=False):
    results = []
    manifest = json.loads((DIR / "COMPILED_MANIFEST.json").read_text())["contracts"]
    status, info = http_json("GET", "/info")
    if status != 200 or info.get("appVersion") != "6.0.8":
        raise AssertionError("recovery proofs require Ergo 6.0.8")

    def check(name, source, boxes, tx, index=0, expected=None, height=HEIGHT, *, bilateral=False, outcome=None):
        # Recompute IDs even for adversarial mutations. Supply the same transaction
        # and both extensions when reducing either side of a co-spend.
        boxes = [_box(b, b["transactionId"], b["index"]) for b in boxes]
        tx = deepcopy(tx)
        for inp, box in zip(tx["inputs"], boxes, strict=True):
            inp["boxId"] = box["boxId"]
        tx_id = compute_tx_id(tx)
        outputs = [_box(b, tx_id, i) for i, b in enumerate(tx["outputs"])]
        ctx = make_ergo_like_context(height=height, boxes_to_spend=boxes, outputs=outputs,
                                     self_index=index, extension=tx["inputs"][index]["extension"])
        spending = ctx["spendingTransaction"]
        spending["id"] = tx_id
        for inp, ref in zip(spending["inputs"], tx["inputs"], strict=True):
            inp["spendingProof"]["extension"] = ref["extension"]
        positive = expected is not None and not bilateral
        if expected is not None:
            assert_fixture_balanced(ctx)
        source_text = (DIR / source).read_text(encoding="utf-8")
        source_hash = hashlib.sha256(source_text.encode()).hexdigest()
        if source_hash != manifest[source]["source_sha256"]:
            raise AssertionError(f"{source}: recompile changed source before proving")
        payload = {"script": source_text, "treeVersion": 1,
                   "context": ctx, "env": {}, "namedConstants": {}}
        status, resp = http_json("POST", "/script/executeWithContext", payload)
        if status != 200 or not isinstance(resp, dict):
            raise AssertionError(f"{name}: HTTP {status} {str(resp)[:900]}")
        ast = resp["value"]
        if expected in ("issue", "batch_issue"):
            ok = assert_sigma_prop_exact(ast, required_dlogs={HOT.hex(), pedersen_commit(0, 11)[0].hex()},
                                         min_cor_count=48 if expected == "batch_issue" else 24)
        elif expected is None:
            ok = ast == {"op": -46, "condition": False}
        else:
            ok = ast == expected
        if not ok:
            raise AssertionError(f"{name}: unexpected Sigma tree {str(ast)[:500]}")
        print(f"[PASS] {name} cost={resp['cost']}")
        results.append(dict(name=name, expect_ok=positive, passed=True, cost=resp["cost"],
                            outcome=outcome or ("authorized_issuance" if expected in ("issue", "batch_issue") else "owner_cold" if expected == dlog(COLD) else "unilateral" if positive else "bilateral_required" if bilateral else "rejected"),
                            script=source, source_sha256=source_hash,
                            ergo_tree_blake2b256=manifest[source]["ergo_tree_blake2b256"],
                            context_sha256=hashlib.sha256(json.dumps(ctx, sort_keys=True).encode()).hexdigest(),
                            context=ctx, sigma_result=ast))

    if version == 18:
        _check_v18(check)
    else:
        _check_reserves(version, check)
        _check_owner_cold(version, owner_cold_counts, check)
        if rc2_hardening:
            _check_hot_rotation(version, check)
            _check_issue_maturity(version, check)
            if version == 15:
                _check_tokenized_attestation(check)
    positives = sum(r["expect_ok"] for r in results)
    print(f"V{version} RECOVERY: {len(results)}/{len(results)} passed "
          f"({positives} positive, {len(results) - positives} negative)")
    return dict(schema="valun-unilateral-recovery-vm-proofs/1", version=version,
                engine="ergo-6.0.8 /script/executeWithContext treeVersion=1 (Sigma reductions)",
                ergo_jar_sha256=hashlib.sha256(Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar").read_bytes()).hexdigest(),
                cases_total=len(results), cases_passed=len(results), positive_cases=positives,
                adversarial_rejections=len(results) - positives,
                bilateral_required=sum(r["outcome"] == "bilateral_required" for r in results), results=results)


def _check_reserves(version, check):
    args = fixture(version)
    bank, bill = BANKS[version], BILLS[version]
    inputs = [args["vault"], args["bill"]]
    tx = build_unilateral_settlement(**args)
    required = cand(BEARER.pubkey, RG)
    # H is the NUMS Pedersen generator: this fixture has no known G-discrete
    # logarithm for the aggregate blinding. The builder receives only the bill
    # opening BLIND, never an aggregate r_liab or either operator key.
    opaque_args = deepcopy(args)
    commitment = decode_point(bytes.fromhex(inputs[1]["additionalRegisters"]["R6"][2:]))
    opaque_args["vault"]["additionalRegisters"]["R6"] = sigma_group_element(
        encode_point(_point_add(commitment, H_POINT)),
    )
    opaque_tx = build_unilateral_settlement(**opaque_args)
    assert opaque_tx["outputs"][0]["additionalRegisters"]["R6"] == sigma_group_element(encode_point(H_POINT))
    for i, source in enumerate((bank, bill)):
        check(("bank" if not i else "bill") + "_unknown_operator_r_liab", source,
              [opaque_args["vault"], opaque_args["bill"]], opaque_tx, i, required)
    for i, source in enumerate((bank, bill)):
        label = "bank" if not i else "bill"
        check(label + "_at_grace", source, inputs, tx, i, required)
        check(label + "_after_grace", source, inputs, tx, i, required, HEIGHT + 1)
        recreated = deepcopy(inputs)
        recreated[1]["creationHeight"] = HEIGHT
        check(label + "_recreation_keeps_maturity", source, recreated, tx, i, required)
        funded_args = deepcopy(args)
        funded_args["funding"] = make_ergo_box(
            value=2_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(BEARER.pubkey),
            creation_height=MATURITY, tx_id_hex="31" * 32,
        )
        funded = build_unilateral_settlement(**funded_args)
        check(label + "_bearer_fee_funding", source, inputs + [funded_args["funding"]], funded, i, required)
        exact_args = deepcopy(args)
        exact_args["bill"]["value"] = MAX_FEE
        exact = build_unilateral_settlement(**exact_args)
        check(label + "_no_change", source, [inputs[0], exact_args["bill"]], exact, i, required)
        last_args = deepcopy(args)
        last_args["vault"]["additionalRegisters"]["R6"] = inputs[1]["additionalRegisters"]["R6"]
        last = build_unilateral_settlement(**last_args)
        check(label + "_last_liability_identity", source, [last_args["vault"], inputs[1]], last, i, required)
        early = deepcopy(tx)
        for o in early["outputs"]:
            o["creationHeight"] = HEIGHT - 1
        check(label + "_one_block_early", source, inputs, early, i, height=HEIGHT - 1)
        wrong = deepcopy(tx)
        wrong["outputs"][0]["value"] -= 1
        wrong["outputs"][1]["value"] += 1
        for inp in wrong["inputs"]:
            inp["extension"]["2"] = sigma_long(FACE + 1)
        # Keep the reserve above its floor so only the opening is inconsistent.
        richer = dict(inputs[0], value=inputs[0]["value"] + 1)
        wrong["outputs"][0]["value"] += 1
        check(label + "_v_plus_one", source, [richer, inputs[1]], wrong, i)
        check(label + "_missing_auth", source, [inputs[0], dict(inputs[1], assets=[])], tx, i)
        wrong = deepcopy(tx)
        wrong["outputs"][1]["ergoTree"] = p2pk_ergo_tree_hex(HOT)
        check(label + "_wrong_recipient", source, inputs, wrong, i)
        wrong = deepcopy(tx)
        wrong["inputs"][i]["extension"]["1"] = sigma_group_element(HOT)
        check(label + "_wrong_blinding", source, inputs, wrong, i)
        wrong = deepcopy(tx)
        wrong["outputs"][0]["assets"][1]["amount"] -= 1
        check(label + "_token_burn", source, inputs, wrong, i)
        for maturity, name in ((0, "zero_maturity"), (HEIGHT, "reset_maturity")):
            altered = deepcopy(inputs)
            altered[1]["additionalRegisters"]["R8"] = sigma_coll_byte(maturity.to_bytes(8, "big") + bytes(24))
            check(label + "_" + name, source, altered, tx, i)

    def reject(name, *, successor=None, regs=None, boxes=inputs):
        bad = deepcopy(tx)
        out = bad["outputs"][0]
        out.update(successor or {})
        out["additionalRegisters"].update(regs or {})
        check(name, bank, boxes, bad)

    vr = inputs[0]["additionalRegisters"]
    reject("missing_subtraction", regs={"R6": vr["R6"]})
    reject("wrong_authority", boxes=[inputs[0], dict(inputs[1], assets=[{"tokenId": "ae"*32, "amount": 1}])])
    reject("untrusted_bill_script", boxes=[inputs[0], dict(inputs[1], ergoTree=p2pk_ergo_tree_hex(HOT))])
    reject("changed_vault_tree", successor={"ergoTree": p2pk_ergo_tree_hex(HOT)})
    reject("changed_bill_pin", regs={"R7": sigma_coll_byte(bytes(96 if version == 17 else 32))})
    reject("changed_keys", regs={"R4": sigma_coll_byte(bytes(66 if version == 15 else 99))})
    for j in range(2 if version == 15 else 3):
        altered = decode_sigma_coll_long(vr["R5"])
        altered[j] += 1
        reject(f"changed_policy_{j}", regs={"R5": sigma_coll_long(altered)})
    if version != 15:
        reject("changed_book", regs={"R8": sigma_coll_byte(bytes(32))})
    meta = decode_sigma_coll_long(tx["outputs"][0]["additionalRegisters"]["R5"])
    for j in range(2 if version == 15 else 3, len(meta)):
        altered = meta.copy()
        altered[j] += 1
        reject(f"changed_counter_{j}", regs={"R5": sigma_coll_long(altered)})
    poor = dict(inputs[0], value=inputs[0]["value"] - 1)
    reject("below_floor", boxes=[poor, inputs[1]], successor={"value": meta[0] - 1})
    bad = deepcopy(tx)
    bad["outputs"][3]["value"] += 1
    check("reserve_siphon", bank, [richer, inputs[1]], bad)
    bad = deepcopy(tx)
    bad["outputs"][2]["value"] += 1
    bad["outputs"][3]["value"] -= 1
    check("excess_fee", bank, inputs, bad)
    bad = deepcopy(tx)
    bad["outputs"][2]["ergoTree"] = p2pk_ergo_tree_hex(HOT)
    check("fake_fee", bank, inputs, bad)
    bad = deepcopy(tx)
    bad["outputs"][3]["ergoTree"] = p2pk_ergo_tree_hex(HOT)
    check("redirect_change", bank, inputs, bad)
    bad = deepcopy(tx)
    bad["outputs"].append(deepcopy(bad["outputs"][3]))
    check("extra_output", bank, inputs, bad)
    funded_args["funding"]["ergoTree"] = p2pk_ergo_tree_hex(HOT)
    check("foreign_fee_input", bank, inputs + [funded_args["funding"]], funded)
    bad = deepcopy(tx)
    bad["outputs"][1]["additionalRegisters"]["R4"] = sigma_coll_byte(bytes.fromhex(inputs[1]["boxId"]))
    check("legacy_payout_tag", bank, inputs, bad)
    bad = deepcopy(tx)
    bad["inputs"][1]["extension"].update({"0": sigma_byte(1), "3": sigma_int(1)})
    if version != 17:
        del bad["inputs"][1]["extension"]["3"]
    check("legacy_open_with_action7", bill, inputs, bad, 1)
    bad = deepcopy(tx)
    bad["inputs"][1]["extension"]["0"] = sigma_byte(0)
    check("split_with_action7", bill, inputs, bad, 1)
    bad = deepcopy(tx)
    bad["outputs"][0]["assets"][1]["amount"] -= 2
    check("path4_with_split_token_delta", bill, inputs, bad, 1)
    _check_issue(version, inputs, check)


def _check_owner_cold(version, active_counts, check):
    """Balanced full-reserve sweeps: a cold key never overrides active bills.

    Initial auth supply is not a separate register. Count/token conservation
    from accepted issuance tracks outstanding bills; maxActiveBills is a cap,
    not an immutable token-supply declaration.
    """
    args = fixture(version)

    def sweep(name, vault, active):
        payout = make_ergo_box(
            value=vault["value"] - MAX_FEE, ergo_tree_hex=p2pk_ergo_tree_hex(COLD),
            creation_height=HEIGHT, assets=deepcopy(vault["assets"]),
        )
        fee = make_ergo_box(value=MAX_FEE, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
                            creation_height=HEIGHT, index=1)
        tx = {"inputs": [{"extension": {"0": sigma_byte(2)}}], "outputs": [payout, fee]}
        check(name, BANKS[version], [vault], tx, expected=dlog(COLD) if active == 0 else None)

    for layout in (("legacy", "tokenized") if version == 15 else ("tokenized",)):
        for active in active_counts:
            vault = deepcopy(args["vault"])
            meta = decode_sigma_coll_long(vault["additionalRegisters"]["R5"])
            meta[2 if version == 15 else 3] = active
            if layout == "legacy":
                meta = meta[:3]
                vault["assets"] = vault["assets"][:1]
            else:
                vault["assets"][1]["amount"] = 100 - active if 0 <= active < 100 else 1
            vault["additionalRegisters"]["R5"] = sigma_coll_long(meta)
            if active == 0:
                vault["additionalRegisters"]["R6"] = sigma_group_element(pedersen_commit(0, 19)[0])
            sweep(f"owner_cold_{layout}_active_{active}", vault, active)

    # Once the last bearer exits, the reclaimed pool and zero active count
    # permit custody even though the zero-liability commitment is blinded.
    successor = build_unilateral_settlement(**args)["outputs"][0]
    successor = _box(successor, "41" * 32, 0)
    sweep("owner_cold_after_last_bearer_exit", successor, 0)


def _check_issue(version, outputs, check):
    # Reach the exact active state used above from a blinded zero balance.
    vault, bill = outputs
    regs = vault["additionalRegisters"]
    meta = decode_sigma_coll_long(regs["R5"])
    meta[2 if version == 15 else 3] -= 1
    before = dict(vault, transactionId="21"*32, creationHeight=MATURITY-20,
                  assets=[vault["assets"][0], {"tokenId": AUTH, "amount": 100}],
                  additionalRegisters=dict(regs, R5=sigma_coll_long(meta),
                                           R6=sigma_group_element(pedersen_commit(0, 8)[0])))
    sponsor = make_ergo_box(value=bill["value"], ergo_tree_hex=p2pk_ergo_tree_hex(HOT),
                           creation_height=MATURITY-20, tx_id_hex="22"*32)
    ext = {"0": sigma_byte(3 if version == 15 else 0),
           "1": sigma_group_element(pedersen_commit(0, 11)[0]),
           "3": sigma_coll_group_element(build_l1_range24_bit_commitments(FACE, BLIND))}
    tx = {"inputs": [{"extension": ext}, {"extension": {}}], "outputs": outputs}
    check("authenticated_issue", BANKS[version], [before, sponsor], tx, expected="issue", height=MATURITY-10)
    if version == 15:
        bad = deepcopy(tx)
        bad["outputs"][1]["assets"] = []
        check("issue_missing_auth", BANKS[version], [before, sponsor], bad, height=MATURITY-10)
        bad = deepcopy(tx)
        del bad["inputs"][0]["extension"]["3"]
        check("issue_missing_range", BANKS[version], [before, sponsor], bad, height=MATURITY-10)


def _check_hot_rotation(version, check):
    """Only the cold witness may rotate the packed R4 hot-key slice."""
    args = fixture(version)
    fresh = KeyPair.from_seed(b"escape-fresh-hot").pubkey
    bank = BANKS[version]
    active_index = 2 if version == 15 else 3
    sponsor = make_ergo_box(value=MAX_FEE, ergo_tree_hex=p2pk_ergo_tree_hex(COLD),
                           creation_height=MATURITY, tx_id_hex="51" * 32)
    fee = make_ergo_box(value=MAX_FEE, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
                       creation_height=HEIGHT, index=1)
    for layout in (("legacy", "tokenized") if version == 15 else ("tokenized",)):
        vault = deepcopy(args["vault"])
        meta = decode_sigma_coll_long(vault["additionalRegisters"]["R5"])
        if layout == "legacy":
            meta = meta[:3]
            vault["assets"] = vault["assets"][:1]
        vault["additionalRegisters"]["R5"] = sigma_coll_long(meta)
        successor = deepcopy(vault)
        successor["creationHeight"] = HEIGHT
        tail = b"" if version == 15 else KeyPair.from_seed(b"escape-treasury").pubkey
        successor["additionalRegisters"]["R4"] = sigma_coll_byte(COLD + fresh + tail)
        tx = {"inputs": [{"extension": {"0": sigma_byte(8)}}, {"extension": {}}],
              "outputs": [successor, deepcopy(fee)]}
        prefix = "rotate_" + layout + "_"
        for active in (0, 1, 2, (1 << 63) - 1):
            before, valid = deepcopy(vault), deepcopy(tx)
            active_meta = meta.copy()
            active_meta[active_index] = active
            for box in (before, valid["outputs"][0]):
                box["additionalRegisters"]["R5"] = sigma_coll_long(active_meta)
            check(prefix + f"active_{active}", bank, [before, sponsor], valid, expected=dlog(COLD))
        paused = deepcopy(tx)
        paused["outputs"][0]["additionalRegisters"]["R4"] = sigma_coll_byte(COLD + COLD + tail)
        check(prefix + "pause", bank, [vault, sponsor], paused, expected=dlog(COLD))
        topped = deepcopy(tx)
        topped["outputs"][0]["value"] += MAX_FEE
        topped["outputs"] = topped["outputs"][:1]
        check(prefix + "topup", bank, [vault, sponsor], topped, expected=dlog(COLD))

        def reject(label, mutate, before=vault):
            bad = deepcopy(tx)
            mutate(bad)
            check(prefix + label, bank, [before, sponsor], bad)

        def siphon(bad):
            bad["outputs"][0]["value"] -= 1
            bad["outputs"][1]["value"] += 1
        reject("siphon_one_nanoerg", siphon)
        for j in range(len(meta)):
            altered = meta.copy()
            altered[j] += 1
            reject(f"changed_R5_{j}", lambda bad, value=sigma_coll_long(altered):
                   bad["outputs"][0]["additionalRegisters"].update(R5=value))
        changes = {"R6": sigma_group_element(HOT), "R7": sigma_coll_byte(bytes(96 if version == 17 else 32)),
                   "R4_cold": sigma_coll_byte(fresh + HOT + tail),
                   "R4_short": sigma_coll_byte(COLD + fresh[:-1] + tail),
                   "R4_zero_hot": sigma_coll_byte(COLD + bytes(33) + tail)}
        if version != 15:
            changes.update(R8=sigma_coll_byte(bytes(32)), R4_treasury=sigma_coll_byte(COLD + fresh + fresh))
        for label, value in changes.items():
            reg = label.split("_")[0]
            reject("changed_" + label, lambda bad, reg=reg, value=value:
                   bad["outputs"][0]["additionalRegisters"].update({reg: value}))
        reject("changed_tree", lambda bad: bad["outputs"][0].update(ergoTree=p2pk_ergo_tree_hex(COLD)))
        reject("swapped_output0", lambda bad: bad.update(outputs=list(reversed(bad["outputs"]))))
        reject("dropped_nft", lambda bad: bad["outputs"][0].update(assets=[]))
        if layout == "tokenized":
            reject("dropped_auth", lambda bad: bad["outputs"][0].update(assets=vault["assets"][:1]))
            reject("reduced_auth", lambda bad: bad["outputs"][0]["assets"][1].update(amount=98))
        negative = deepcopy(vault)
        bad_meta = meta.copy()
        bad_meta[active_index] = -1
        negative["additionalRegisters"]["R5"] = sigma_coll_long(bad_meta)
        bad = deepcopy(tx)
        bad["outputs"][0]["additionalRegisters"]["R5"] = sigma_coll_long(bad_meta)
        check(prefix + "negative_active", bank, [negative, sponsor], bad)
        duplicate = deepcopy(vault)
        duplicate["transactionId"] = "52" * 32
        bad = deepcopy(tx)
        bad["inputs"].append({"extension": {}})
        check(prefix + "duplicate_vault", bank, [vault, sponsor, duplicate], bad)
        if layout == "tokenized":
            # Neither a fresh key nor a cold-key pause changes bearer Path 4 authorization.
            for label, rotation in (("fresh", tx), ("paused", paused)):
                after = deepcopy(args)
                after["vault"] = _box(rotation["outputs"][0], "53" * 32, 0)
                exit_tx = build_unilateral_settlement(**after)
                for i, source in enumerate((bank, BILLS[version])):
                    check(f"rotate_{label}_then_" + ("bank_exit" if i == 0 else "bill_exit"), source,
                          [after["vault"], after["bill"]], exit_tx, i, cand(BEARER.pubkey, RG))


def _check_issue_maturity(version, check):
    """Reach valid issuance, then independently corrupt each minted bill's terms."""
    args = fixture(version)
    vault, bill = args["vault"], args["bill"]
    issuance_height = MATURITY - 10
    before = deepcopy(vault)
    meta = decode_sigma_coll_long(before["additionalRegisters"]["R5"])
    meta[2 if version == 15 else 3] = 0
    before["additionalRegisters"].update(R5=sigma_coll_long(meta),
                                         R6=sigma_group_element(pedersen_commit(0, 8)[0]))
    before["assets"][1]["amount"] = 100
    outputs = [deepcopy(vault), deepcopy(bill)]
    bits = build_l1_range24_bit_commitments(FACE, BLIND)
    if version == 17:
        second = deepcopy(bill)
        second["additionalRegisters"]["R6"] = sigma_group_element(pedersen_commit(FACE + 100_000, BLIND + 1)[0])
        outputs.append(second)
        after_meta = meta.copy()
        after_meta[3] = 2
        outputs[0]["additionalRegisters"].update(R5=sigma_coll_long(after_meta),
            R6=sigma_group_element(pedersen_commit(2 * FACE + 100_000, 2 * BLIND + 20)[0]))
        outputs[0]["assets"][1]["amount"] = 98
        bits += build_l1_range24_bit_commitments(FACE + 100_000, BLIND + 1)
    sponsor = make_ergo_box(value=sum(b["value"] for b in outputs[1:]),
                           ergo_tree_hex=p2pk_ergo_tree_hex(HOT), creation_height=MATURITY - 20,
                           tx_id_hex="61" * 32)
    ext = {"0": sigma_byte(3 if version == 15 else 0),
           "1": sigma_group_element(pedersen_commit(0, 11)[0]), "3": sigma_coll_group_element(bits)}
    tx = {"inputs": [{"extension": ext}, {"extension": {}}], "outputs": outputs}
    expected = "batch_issue" if version == 17 else "issue"
    if version == 17:
        check("authenticated_batch2_issue", BANKS[version], [before, sponsor], tx,
              expected=expected, height=issuance_height)
    for i in range(1, len(outputs)):
        for maturity, label in ((1, "backdated"), (issuance_height, "at_height"),
                                 (2147481488, "overflow"), (bytes(16), "short"),
                                 (None, "missing"), (bytes(40), "long")):
            bad = deepcopy(tx)
            regs = bad["outputs"][i]["additionalRegisters"]
            if maturity is None:
                # Optional registers are dense: removing R8 also removes R9.
                del regs["R8"]
                del regs["R9"]
            else:
                terms = maturity if isinstance(maturity, bytes) else maturity.to_bytes(8, "big") + bytes(24)
                regs["R8"] = sigma_coll_byte(terms)
            check(f"issue_bill_{i}_{label}_maturity", BANKS[version], [before, sponsor], bad,
                  height=issuance_height)
        for maturity, label in ((issuance_height + 1, "next_height"), (2147481487, "max_safe")):
            valid = deepcopy(tx)
            valid["outputs"][i]["additionalRegisters"]["R8"] = sigma_coll_byte(maturity.to_bytes(8, "big") + bytes(24))
            check(f"issue_bill_{i}_{label}_maturity", BANKS[version], [before, sponsor], valid,
                  expected=expected, height=issuance_height)


def _check_tokenized_attestation(check):
    args = fixture(15)
    vault = args["vault"]
    sponsor = make_ergo_box(value=MAX_FEE, ergo_tree_hex=p2pk_ergo_tree_hex(HOT),
                           creation_height=MATURITY, tx_id_hex="71" * 32)
    fee = make_ergo_box(value=MAX_FEE, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
                       creation_height=HEIGHT, index=1)
    point = pedersen_commit(0, BLIND + 19)[0]
    ext = {"0": sigma_byte(1), "1": sigma_group_element(point), "2": sigma_long(FACE)}
    tx = {"inputs": [{"extension": ext}, {"extension": {}}], "outputs": [deepcopy(vault), fee]}
    bank = BANKS[15]
    check("tokenized_action1_solvent", bank, [vault, sponsor], tx,
          expected=cand(point, HOT), outcome="solvency_attestation")
    topped = deepcopy(tx)
    topped["outputs"][0]["value"] += MAX_FEE
    topped["outputs"] = topped["outputs"][:1]
    check("tokenized_action1_topup", bank, [vault, sponsor], topped,
          expected=cand(point, HOT), outcome="solvency_attestation")
    poor, insolvent = deepcopy(vault), deepcopy(tx)
    poor["value"] -= 1
    insolvent["outputs"][0]["value"] -= 1
    check("tokenized_action1_insolvent", bank, [poor, sponsor], insolvent)
    for reg, value in (("R4", sigma_coll_byte(HOT + COLD)), ("R6", sigma_group_element(HOT)),
                       ("R7", sigma_coll_byte(bytes(32)))):
        bad = deepcopy(tx)
        bad["outputs"][0]["additionalRegisters"][reg] = value
        check("tokenized_action1_changed_" + reg, bank, [vault, sponsor], bad)
    for j in range(4):
        bad = deepcopy(tx)
        meta = decode_sigma_coll_long(vault["additionalRegisters"]["R5"])
        meta[j] += 1
        bad["outputs"][0]["additionalRegisters"]["R5"] = sigma_coll_long(meta)
        check(f"tokenized_action1_changed_R5_{j}", bank, [vault, sponsor], bad)
    for label in ("reduced_auth", "dropped_auth", "siphon_one_nanoerg", "changed_tree", "wrong_opening"):
        bad = deepcopy(tx)
        out = bad["outputs"][0]
        if label == "reduced_auth":
            out["assets"][1]["amount"] -= 1
        elif label == "dropped_auth":
            out["assets"] = out["assets"][:1]
        elif label == "siphon_one_nanoerg":
            out["value"] -= 1
            bad["outputs"][1]["value"] += 1
        elif label == "changed_tree":
            out["ergoTree"] = p2pk_ergo_tree_hex(HOT)
        else:
            bad["inputs"][0]["extension"]["1"] = sigma_group_element(RG)
        check("tokenized_action1_" + label, bank, [vault, sponsor], bad)


def _check_v18(check):
    script = "v18_zk_cycle_netting.es"
    tree = json.loads((DIR / "COMPILED_MANIFEST.json").read_text())["contracts"][script]["ergo_tree_hex"]
    recipient = p2pk_ergo_tree_hex(BEARER.pubkey)
    box = make_ergo_box(
        value=FACE, ergo_tree_hex=tree, creation_height=MATURITY-10,
        assets=[{"tokenId": AUTH, "amount": 1}], registers={
            "R4": sigma_coll_byte(COLD + BEARER.pubkey),
            "R5": sigma_group_element(pedersen_commit(FACE, BLIND)[0]),
            "R6": sigma_coll_byte(b"i"*64), "R7": sigma_coll_long([MATURITY, 1_000_000, 0, 0]),
            "R8": sigma_coll_byte(blake2b256(bytes.fromhex(recipient))),
        })
    assert verify_v18_creditor_cover(obligation=box, creditor_pk=BEARER.pubkey, auth_id=AUTH,
                                     value=FACE, blinding=BLIND, height=MATURITY)
    payout = make_ergo_box(value=FACE, ergo_tree_hex=recipient, creation_height=MATURITY-1)
    tx = {"inputs": [{"extension": {"0": sigma_byte(1)}}], "outputs": [payout]}
    check("funded_creditor_at_maturity", script, [box], tx, expected=dlog(BEARER.pubkey), height=MATURITY)
    check("funded_creditor_after_maturity", script, [box], tx, expected=dlog(BEARER.pubkey))
    funding = make_ergo_box(value=MAX_FEE, ergo_tree_hex=recipient, creation_height=MATURITY-1, tx_id_hex="34"*32)
    fee = make_ergo_box(value=MAX_FEE, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=MATURITY-1)
    funded = deepcopy(tx)
    funded["inputs"].append({"extension": {}})
    funded["outputs"].append(fee)
    check("creditor_funds_fee", script, [box, funding], funded, expected=dlog(BEARER.pubkey))
    both = cand(COLD, BEARER.pubkey)
    check("early_requires_both", script, [box], tx, expected=both, height=MATURITY-1, bilateral=True)
    payout["ergoTree"] = p2pk_ergo_tree_hex(HOT)
    check("redirect_requires_both", script, [box], tx, expected=both, bilateral=True)
    payout["ergoTree"] = recipient
    underpaid = deepcopy(funded)
    underpaid["outputs"][0]["value"] -= 1
    underpaid["outputs"][1]["value"] += 1
    check("underpay_requires_both", script, [box, funding], underpaid, expected=both, bilateral=True)
    unauthenticated = deepcopy(box)
    unauthenticated["assets"] = []
    check("missing_auth", script, [unauthenticated], tx)
    loop = deepcopy(box)
    loop["additionalRegisters"]["R4"] = sigma_coll_byte(BEARER.pubkey * 2)
    check("self_loop", script, [loop], tx)
    excessive = deepcopy(funded)
    excessive["outputs"][1]["value"] = 2_000_001
    check("excess_fee", script, [box, funding], excessive)
    payout["assets"] = box["assets"]
    check("auth_escape", script, [box], tx)
