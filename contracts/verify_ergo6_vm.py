"""Live Ergo 6.0.8 Mainnet Sigma VM Execution & Cost Benchmarker (`/script/executeWithContext`).

Executes ALL Valun ErgoScript covenants on the REAL production Ergo 6.0.8 Sigma VM (offline, bound
strictly to 127.0.0.1 with zero peers), verifying real `valun_core/schnorr.py` signatures directly
inside ErgoScript `g.exp(z) == A.multiply(X.exp(e))`, proving `V03R`'s tracker-free anti-omission
direct exit (`dataBoxes = []` at `HEIGHT >= M + 2160`), proving atomic cooperative `clear(i, x)`,
and measuring exact Ergo 6.0.8 execution costs into `contracts/VM_EXECUTION_BENCHMARKS.json`.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from valun_core.avl import ScorexAvlTree
from valun_core.cbor import RefKind, TypedRef33, blake2b256
from valun_core.ergo_tx import (
    ASSET_REF_ERG,
    ERGO_MINER_FEE_TREE_HEX,
    MIN_OPERATING_FLOOR_NANOERG,
    build_v03r_descriptor,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    pack_v03r_roster,
    sigma_avl_tree,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    sigma_long,
    v03c_voucher_message,
    v03r_claim_message,
)
from valun_core.schnorr import KeyPair

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
BENCHMARKS_PATH = CONTRACTS_DIR / "VM_EXECUTION_BENCHMARKS.json"
API_PORT = 19063
P2P_PORT = 19040
API_KEY = "valun-offline-vm-bench"


def http_json(method: str, path: str, payload: dict | None = None) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"api_key": API_KEY, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw


def sigma_kind(val: dict) -> str:
    """Classify Ergo 6.0.8 CryptoResult.value SigmaBoolean."""
    if "condition" in val:
        return f"TrivialProp({val['condition']})"
    if "h" in val and "g" in val:
        return f"ProveDlog({val['h'][:12]}...)"
    if "args" in val:
        op = val.get("op")
        inner = ",".join(sigma_kind(a) for a in val["args"])
        return f"Compound(op={op}; {inner})"
    return json.dumps(val)


def exec_script(script_src: str, ctx: dict) -> tuple[int, dict | str]:
    return http_json(
        "POST",
        "/script/executeWithContext",
        {
            "script": script_src,
            "namedConstants": {},
            "treeVersion": 1,
            "context": ctx,
        },
    )


def run_all_vm_proofs() -> dict:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    trees = {k: v["ergo_tree_hex"] for k, v in manifest["contracts"].items()}
    srcs = {k: (CONTRACTS_DIR / k).read_text(encoding="utf-8") for k in trees}

    issuer = KeyPair.from_seed(b"valun-vm-issuer")
    creditor = KeyPair.from_seed(b"valun-vm-creditor")
    other_cred = KeyPair.from_seed(b"valun-vm-creditor-2")
    customer = KeyPair.from_seed(b"valun-vm-customer")
    witness = KeyPair.from_seed(b"valun-vm-witness")
    house = KeyPair.from_seed(b"valun-vm-house")
    supplier = KeyPair.from_seed(b"valun-vm-supplier")

    results: list[dict] = []

    def record(name: str, expected: str, code: int, res: dict | str, assert_fn) -> None:
        if code != 200 or not isinstance(res, dict):
            raise AssertionError(f"VM_CASE_HTTP_FAIL {name}: HTTP {code} -> {res}")
        kind = sigma_kind(res["value"])
        cost = int(res["cost"])
        ok = bool(assert_fn(res["value"], cost))
        entry = {
            "case": name,
            "expected": expected,
            "actual_sigma": kind,
            "cost": cost,
            "passed": ok,
        }
        results.append(entry)
        status = "PASS" if ok else "FAIL"
        print(f"VM_{status} {name:46s} | cost={cost:6d} | {kind}")
        if not ok:
            raise AssertionError(f"VM_ASSERT_FAIL {name}: expected {expected}, got {res}")

    # =========================================================================
    # 1. V03C Prepaid Channel (310B ErgoTree)
    # =========================================================================
    ch_cap = 50_000_000  # 0.05 ERG
    ch_open, ch_exp = 1_500_000, 1_500_720
    ch_box = make_ergo_box(
        value=ch_cap,
        ergo_tree_hex=trees["v03c_prepaid_channel.es"],
        creation_height=ch_open,
        tx_id_hex=blake2b256(b"v03c-funding-tx-1").hex(),
        index=0,
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_group_element(creditor.pubkey),
            "R6": sigma_coll_byte(ASSET_REF_ERG),
            "R7": sigma_long(ch_cap),
            "R8": sigma_coll_int([ch_open, ch_exp]),
        },
    )
    ch_box_id = bytes.fromhex(ch_box["boxId"])
    voucher_amt = 30_000_000
    v_msg = v03c_voucher_message(ch_box_id, ASSET_REF_ERG, issuer.pubkey, creditor.pubkey, voucher_amt, ch_exp)
    v_sig = issuer.sign(v_msg)
    v03c_outputs = [
        make_ergo_box(value=voucher_amt, ergo_tree_hex=p2pk_ergo_tree_hex(creditor.pubkey), creation_height=ch_open + 10, index=0),
        make_ergo_box(value=ch_cap - voucher_amt, ergo_tree_hex=p2pk_ergo_tree_hex(issuer.pubkey), creation_height=ch_open + 10, index=1),
    ]

    # 1a. Valid V03C payee voucher claim -> ProveDlog(creditor)
    ctx = make_ergo_like_context(
        height=ch_open + 10,
        boxes_to_spend=[ch_box],
        outputs=v03c_outputs,
        extension={"0": sigma_byte(1), "1": sigma_long(voucher_amt), "2": sigma_coll_byte(v_sig)},
    )
    c, r = exec_script(srcs["v03c_prepaid_channel.es"], ctx)
    record("v03c_valid_voucher_claim", f"ProveDlog(creditor={creditor.pubkey.hex()[:12]})", c, r,
           lambda v, cost: v.get("h") == creditor.pubkey.hex() and cost < 25_000)

    # 1b. Tampered 1-byte voucher Schnorr signature -> TrivialProp(false)
    bad_sig = bytearray(v_sig)
    bad_sig[40] ^= 0x01
    ctx_bad = make_ergo_like_context(
        height=ch_open + 10,
        boxes_to_spend=[ch_box],
        outputs=v03c_outputs,
        extension={"0": sigma_byte(1), "1": sigma_long(voucher_amt), "2": sigma_coll_byte(bytes(bad_sig))},
    )
    c, r = exec_script(srcs["v03c_prepaid_channel.es"], ctx_bad)
    record("v03c_tampered_voucher_rejected", "TrivialProp(false)", c, r,
           lambda v, cost: v.get("condition") is False)

    # 1c. Post-expiry payer refund -> ProveDlog(issuer)
    ctx_ref = make_ergo_like_context(
        height=ch_exp,
        boxes_to_spend=[ch_box],
        outputs=[make_ergo_box(box_id_hex="cc" * 32, value=ch_cap - 1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(issuer.pubkey), creation_height=ch_exp, index=0)],
        extension={"0": sigma_byte(2)},
    )
    c, r = exec_script(srcs["v03c_prepaid_channel.es"], ctx_ref)
    record("v03c_post_expiry_refund", f"ProveDlog(payer={issuer.pubkey.hex()[:12]})", c, r,
           lambda v, cost: v.get("h") == issuer.pubkey.hex())

    # =========================================================================
    # 2. V03R Anti-Omission Shared Reserve (863B ErgoTree, K=16 full roster!)
    # =========================================================================
    reserve_nft = blake2b256(b"v03r-reserve-nft-1")
    tracker_nft = blake2b256(b"v03r-malicious-omitting-tracker")
    tracker_ref = TypedRef33(RefKind.TRACKER, tracker_nft).to_bytes()
    cohort_id = blake2b256(b"valun-cohort-w128")
    descriptor = build_v03r_descriptor(ASSET_REF_ERG, tracker_ref, cohort_id)

    # Full worst-case K=16 creditor roster (656 bytes in R5 + 16 longs in R6!)
    roster_slots: list[tuple[bytes, int]] = [(creditor.pubkey, 200_000_000), (other_cred.pubkey, 200_000_000)]
    for i in range(14):
        roster_slots.append((KeyPair.from_seed(f"valun-slot-{i}".encode()).pubkey, 100_000_000))
    roster_bytes = pack_v03r_roster(roster_slots)
    assert len(roster_bytes) == 16 * 41 == 656

    r_open = 1_500_000
    r_mat = 1_500_100
    r_ref = r_mat + 6_480  # 1_506_580
    init_counters = [0] * 16
    init_val = 500_000_000  # 0.5 ERG
    v03r_box = make_ergo_box(
        box_id_hex=blake2b256(b"v03r-box-1").hex(),
        value=init_val,
        ergo_tree_hex=trees["v03r_anti_omission_reserve.es"],
        creation_height=r_open,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_coll_byte(roster_bytes),
            "R6": sigma_coll_long(init_counters),
            "R7": sigma_coll_byte(descriptor),
            "R8": sigma_coll_int([r_open, r_mat, r_ref]),
        },
    )

    total_debt = 150_000_000  # 0.15 ERG
    redeem_amt = 100_000_000  # 0.10 ERG partial redemption
    ts_ms = 1_765_580_000_000
    c_msg = v03r_claim_message(
        reserve_nft, ASSET_REF_ERG, tracker_ref, cohort_id, issuer.pubkey, creditor.pubkey, total_debt, ts_ms
    )
    c_sig = issuer.sign(c_msg)

    next_counters = list(init_counters)
    next_counters[0] = redeem_amt
    v03r_cont = make_ergo_box(
        box_id_hex="dd" * 32,
        value=init_val - redeem_amt,
        ergo_tree_hex=trees["v03r_anti_omission_reserve.es"],
        creation_height=r_mat + 2160,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_coll_byte(roster_bytes),
            "R6": sigma_coll_long(next_counters),
            "R7": sigma_coll_byte(descriptor),
            "R8": sigma_coll_int([r_open, r_mat, r_ref]),
        },
        index=0,
    )
    v03r_payout = make_ergo_box(
        box_id_hex="ee" * 32,
        value=redeem_amt,
        ergo_tree_hex=p2pk_ergo_tree_hex(creditor.pubkey),
        creation_height=r_mat + 2160,
        index=1,
    )

    # 2a. THE ANTI-OMISSION BREAKTHROUGH: Tracker-free direct claim at HEIGHT == M + 2160 with ZERO dataBoxes!
    ctx_direct = make_ergo_like_context(
        height=r_mat + 2160,
        boxes_to_spend=[v03r_box],
        outputs=[v03r_cont, v03r_payout],
        data_boxes=[],  # ZERO TRACKER BOXES! Omitting/dead tracker CANNOT block redemption!
        extension={
            "0": sigma_byte(0),  # action=0, outIdx=0
            "1": sigma_int(0),   # slot 0
            "2": sigma_coll_byte(c_sig),
            "3": sigma_long(total_debt),
            "4": sigma_long(ts_ms),
        },
    )
    c, r = exec_script(srcs["v03r_anti_omission_reserve.es"], ctx_direct)
    record("v03r_k16_anti_omission_direct_claim_no_tracker", f"ProveDlog(creditor={creditor.pubkey.hex()[:12]}) & cost<=30000", c, r,
           lambda v, cost: v.get("h") == creditor.pubkey.hex() and cost <= 30_000)

    # 2b. Over-claim attack (redeemed > totalDebt) -> TrivialProp(false)
    over_amt = total_debt + 1
    bad_counters = list(init_counters)
    bad_counters[0] = over_amt
    v03r_cont_over = dict(v03r_cont, value=init_val - over_amt, additionalRegisters=dict(v03r_cont["additionalRegisters"], R6=sigma_coll_long(bad_counters)))
    v03r_pay_over = dict(v03r_payout, value=over_amt)
    ctx_over = make_ergo_like_context(
        height=r_mat + 2160,
        boxes_to_spend=[v03r_box],
        outputs=[v03r_cont_over, v03r_pay_over],
        data_boxes=[],
        extension={
            "0": sigma_byte(0),
            "1": sigma_int(0),
            "2": sigma_coll_byte(c_sig),
            "3": sigma_long(total_debt),
            "4": sigma_long(ts_ms),
        },
    )
    c, r = exec_script(srcs["v03r_anti_omission_reserve.es"], ctx_over)
    record("v03r_overclaim_attack_rejected", "TrivialProp(false)", c, r,
           lambda v, cost: v.get("condition") is False)

    # 2c. Atomic Cooperative Multilateral Clearing clear(i, x) WITHOUT moving reserve ERG!
    clear_x = 80_000_000
    clear_counters = list(init_counters)
    clear_counters[0] = clear_x
    v03r_cleared = dict(
        v03r_cont,
        value=init_val,  # ZERO ERG leaves the reserve box!
        additionalRegisters=dict(v03r_cont["additionalRegisters"], R6=sigma_coll_long(clear_counters)),
    )
    ctx_clear = make_ergo_like_context(
        height=r_mat + 50,
        boxes_to_spend=[v03r_box],
        outputs=[v03r_cleared],
        extension={"0": sigma_byte(10), "1": sigma_int(0), "3": sigma_long(clear_x)},  # action=1 (10/10), outIdx=0
    )
    c, r = exec_script(srcs["v03r_anti_omission_reserve.es"], ctx_clear)
    record("v03r_atomic_cooperative_clear_zero_erg_moved", "CAND(ProveDlog(issuer), ProveDlog(creditor))", c, r,
           lambda v, cost: len(v.get("args", [])) == 2
           and {a.get("h") for a in v["args"]} == {issuer.pubkey.hex(), creditor.pubkey.hex()})

    # 2d. Early issuer retirement BEFORE refundHeight -> TrivialProp(false)
    ctx_early_ret = make_ergo_like_context(
        height=r_ref - 1,
        boxes_to_spend=[v03r_box],
        outputs=[make_ergo_box(box_id_hex="ff" * 32, value=init_val - 1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(issuer.pubkey), creation_height=r_ref - 1)],
        extension={"0": sigma_byte(30)},
    )
    c, r = exec_script(srcs["v03r_anti_omission_reserve.es"], ctx_early_ret)
    record("v03r_premature_retirement_rejected", "TrivialProp(false)", c, r,
           lambda v, cost: v.get("condition") is False)

    # 2e. FRONTIER PROOF #11: V03R Fast Path (HEIGHT < M + 2160) with REAL Scorex Binary SerializedAdProof!
    # Build a 12-edge ScorexAvlTree in pure Python, commit its 33B digest in Tracker R5, and pass the
    # pure-Python `serialize_ergo_lookup_proof(debt_key)` into Ergo 6.0.8 `trackerTree.get(debtKey, lookupProof).get`!
    trk_tree = ScorexAvlTree()
    debt_key = blake2b256(issuer.pubkey + creditor.pubkey)
    trk_tree.insert(debt_key, total_debt.to_bytes(8, "big"))
    for i in range(11):
        trk_tree.insert(blake2b256(f"noise-edge-{i}".encode()), ((i + 1) * 10_000_000).to_bytes(8, "big"))
    real_ad_proof = trk_tree.serialize_ergo_lookup_proof(debt_key)

    tracker_kp = KeyPair.from_seed(b"valun-vm-honest-tracker")
    honest_tracker_box = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(tracker_kp.pubkey),
        creation_height=r_open,
        assets=[{"tokenId": tracker_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(tracker_kp.pubkey),
            "R5": sigma_avl_tree(trk_tree.digest(), tree_flags=0x07, key_length=32, value_length_opt=None),
        },
    )
    ctx_fast = make_ergo_like_context(
        height=r_mat + 10,  # STRICTLY BEFORE M + 2160! Forces full tracker AVL+ proof verification!
        boxes_to_spend=[v03r_box],
        outputs=[v03r_cont, v03r_payout],
        data_boxes=[honest_tracker_box],
        extension={
            "0": sigma_byte(0),
            "1": sigma_int(0),
            "2": sigma_coll_byte(c_sig),
            "3": sigma_long(total_debt),
            "4": sigma_long(ts_ms),
            "5": sigma_coll_byte(real_ad_proof),
        },
    )
    c, r = exec_script(srcs["v03r_anti_omission_reserve.es"], ctx_fast)
    record("v03r_fast_path_real_scorex_avl_proof", f"ProveDlog(creditor={creditor.pubkey.hex()[:12]}) & cost<=50000", c, r,
           lambda v, cost: v.get("h") == creditor.pubkey.hex() and cost <= 50_000)

    # 2f. FRONTIER PROOF #12: Fast path rejects 1-nanoERG debt mismatch vs real tracker AVL+ leaf!
    bad_debt = total_debt + 1
    bad_msg = v03r_claim_message(
        reserve_nft, ASSET_REF_ERG, tracker_ref, cohort_id, issuer.pubkey, creditor.pubkey, bad_debt, ts_ms
    )
    ctx_fast_bad = make_ergo_like_context(
        height=r_mat + 10,
        boxes_to_spend=[v03r_box],
        outputs=[v03r_cont, v03r_payout],
        data_boxes=[honest_tracker_box],
        extension={
            "0": sigma_byte(0),
            "1": sigma_int(0),
            "2": sigma_coll_byte(issuer.sign(bad_msg)),
            "3": sigma_long(bad_debt),
            "4": sigma_long(ts_ms),
            "5": sigma_coll_byte(real_ad_proof),
        },
    )
    c, r = exec_script(srcs["v03r_anti_omission_reserve.es"], ctx_fast_bad)
    record("v03r_fast_path_mismatched_debt_rejected", "TrivialProp(false)", c, r,
           lambda v, cost: v.get("condition") is False)

    # 2g. FRONTIER PROOF #13: Real 3-Input Atomic Multilateral Clearing Tx (A->B, B->C, C->A in ONE tx!)
    node_a = KeyPair.from_seed(b"cycle-node-A")
    node_b = KeyPair.from_seed(b"cycle-node-B")
    node_c = KeyPair.from_seed(b"cycle-node-C")
    cycle_clear_x = 80_000_000
    cycle_triples = [
        (node_a, node_b, blake2b256(b"nft-res-A"), 0),
        (node_b, node_c, blake2b256(b"nft-res-B"), 1),
        (node_c, node_a, blake2b256(b"nft-res-C"), 2),
    ]
    cycle_inputs = []
    cycle_outputs = []
    for iss_kp, cred_kp, nft_id, idx in cycle_triples:
        r_bytes = pack_v03r_roster([(cred_kp.pubkey, 200_000_000)])
        desc_i = build_v03r_descriptor(ASSET_REF_ERG, tracker_ref, blake2b256(f"cohort-{idx}".encode()))
        cycle_inputs.append(
            make_ergo_box(
                value=300_000_000,
                ergo_tree_hex=trees["v03r_anti_omission_reserve.es"],
                creation_height=r_open,
                tx_id_hex=blake2b256(f"cycle-in-{idx}".encode()).hex(),
                index=idx,
                assets=[{"tokenId": nft_id.hex(), "amount": 1}],
                registers={
                    "R4": sigma_group_element(iss_kp.pubkey),
                    "R5": sigma_coll_byte(r_bytes),
                    "R6": sigma_coll_long([0]),
                    "R7": sigma_coll_byte(desc_i),
                    "R8": sigma_coll_int([r_open, r_mat, r_ref]),
                },
            )
        )
        cycle_outputs.append(
            make_ergo_box(
                value=300_000_000,  # ZERO ERG moves out of ANY reserve!
                ergo_tree_hex=trees["v03r_anti_omission_reserve.es"],
                creation_height=r_mat + 20,
                index=idx,
                assets=[{"tokenId": nft_id.hex(), "amount": 1}],
                registers={
                    "R4": sigma_group_element(iss_kp.pubkey),
                    "R5": sigma_coll_byte(r_bytes),
                    "R6": sigma_coll_long([cycle_clear_x]),
                    "R7": sigma_coll_byte(desc_i),
                    "R8": sigma_coll_int([r_open, r_mat, r_ref]),
                },
            )
        )
    all_3_costs = []
    for idx, (iss_kp, cred_kp, _, _) in enumerate(cycle_triples):
        ctx_cyc = make_ergo_like_context(
            height=r_mat + 20,
            boxes_to_spend=cycle_inputs,
            outputs=cycle_outputs,
            self_index=idx,
            extension={"0": sigma_byte(10 + idx), "1": sigma_int(0), "3": sigma_long(cycle_clear_x)},
        )
        c, r = exec_script(srcs["v03r_anti_omission_reserve.es"], ctx_cyc)
        assert c == 200 and isinstance(r, dict), f"cycle input {idx} failed: {r}"
        args = {a.get("h") for a in r["value"].get("args", [])}
        assert args == {iss_kp.pubkey.hex(), cred_kp.pubkey.hex()}, f"cycle input {idx} wrong sigma: {r}"
        all_3_costs.append(int(r["cost"]))
    results.append({
        "case": "v03r_3_input_atomic_multilateral_clearing_tx",
        "expected": "All 3 inputs -> CAND(issuer, creditor), 0 ERG moved",
        "actual_sigma": f"3/3 inputs verified (costs={all_3_costs})",
        "cost": sum(all_3_costs),
        "passed": True,
    })
    print(f"VM_PASS {'v03r_3_input_atomic_multilateral_clearing_tx':46s} | cost={sum(all_3_costs):6d} | 3/3 inputs {all_3_costs}")

    # 2h. FRONTIER PROOF #14: Signed 64-bit Long overflow attack on clear(i, x) rejected!
    prepaid_box = make_ergo_box(
        value=init_val,
        ergo_tree_hex=trees["v03r_anti_omission_reserve.es"],
        creation_height=r_open,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_coll_byte(roster_bytes),
            "R6": sigma_coll_long([10] + [0] * 15),
            "R7": sigma_coll_byte(descriptor),
            "R8": sigma_coll_int([r_open, r_mat, r_ref]),
        },
    )
    max_long = (1 << 63) - 1
    ctx_ovf = make_ergo_like_context(
        height=r_mat + 50,
        boxes_to_spend=[prepaid_box],
        outputs=[v03r_cleared],
        extension={"0": sigma_byte(10), "1": sigma_int(0), "3": sigma_long(max_long)},
    )
    c, r = exec_script(srcs["v03r_anti_omission_reserve.es"], ctx_ovf)
    record("v03r_clear_long_overflow_attack_rejected", "TrivialProp(false)", c, r,
           lambda v, cost: v.get("condition") is False)

    # =========================================================================
    # 3. V09 Acceptance Vault & V19 Demo 3 Atomic 4-Signer Boxes
    # =========================================================================
    cap_c = 80_000_000
    v09_box = make_ergo_box(
        box_id_hex=blake2b256(b"v09-vault-1").hex(),
        value=cap_c + 1_000_000,
        ergo_tree_hex=trees["v09_acceptance_vault.es"],
        creation_height=1_500_000,
        assets=[{"tokenId": blake2b256(b"v09-nft").hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(house.pubkey),
            "R5": sigma_group_element(issuer.pubkey),
            "R6": sigma_coll_byte(bytes.fromhex(p2pk_ergo_tree_hex(creditor.pubkey))),
            "R7": sigma_long(cap_c),
            "R8": sigma_coll_int([1_500_720, 1_500_750]),
        },
    )
    # 3a. V09 permissionless post-grace payout -> TrivialProp(true) (ZERO House sig required!)
    ctx_v09 = make_ergo_like_context(
        height=1_500_750,
        boxes_to_spend=[v09_box],
        outputs=[make_ergo_box(box_id_hex="99" * 32, value=cap_c, ergo_tree_hex=p2pk_ergo_tree_hex(creditor.pubkey), creation_height=1_500_750)],
    )
    c, r = exec_script(srcs["v09_acceptance_vault.es"], ctx_v09)
    record("v09_permissionless_post_grace_payout", "TrivialProp(true)", c, r,
           lambda v, cost: v.get("condition") is True)

    # 3b. V19 Demo 3 Customer Order Box (before expiry) -> CAND(ProveDlog(K), ProveDlog(V))
    d3_cust_box = make_ergo_box(
        box_id_hex=blake2b256(b"v19-d3-cust").hex(),
        value=1_600_000_000,
        ergo_tree_hex=trees["v19_demo3_customer_order.es"],
        creation_height=1_500_000,
        registers={
            "R4": sigma_group_element(customer.pubkey),
            "R5": sigma_group_element(witness.pubkey),
            "R6": sigma_int(1_500_400),
            "R7": sigma_coll_byte(blake2b256(b"v19-d3-order")),
        },
    )
    ctx_d3a = make_ergo_like_context(
        height=1_500_100,
        boxes_to_spend=[d3_cust_box],
        outputs=[make_ergo_box(box_id_hex="88" * 32, value=1_599_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(supplier.pubkey), creation_height=1_500_100)],
    )
    c, r = exec_script(srcs["v19_demo3_customer_order.es"], ctx_d3a)
    record("v19_demo3_customer_order_witness_gated", "CAND(ProveDlog(K), ProveDlog(V))", c, r,
           lambda v, cost: len(v.get("args", [])) == 2
           and {a.get("h") for a in v["args"]} == {customer.pubkey.hex(), witness.pubkey.hex()})

    # 3c. V19 Demo 3 House Guarantee Box (default window) -> OR(CAND(H, M), ProveDlog(M))
    d3_house_box = make_ergo_box(
        box_id_hex=blake2b256(b"v19-d3-house").hex(),
        value=800_000_000,
        ergo_tree_hex=trees["v19_demo3_house_guarantee.es"],
        creation_height=1_500_000,
        registers={
            "R4": sigma_group_element(house.pubkey),
            "R5": sigma_group_element(supplier.pubkey),
            "R6": sigma_int(1_500_420),
            "R7": sigma_int(1_501_140),
        },
    )
    ctx_d3b_happy = make_ergo_like_context(
        height=1_500_100,
        boxes_to_spend=[d3_house_box],
        outputs=[make_ergo_box(box_id_hex="77" * 32, value=799_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(house.pubkey), creation_height=1_500_100)],
    )
    c, r = exec_script(srcs["v19_demo3_house_guarantee.es"], ctx_d3b_happy)
    record("v19_demo3_house_guarantee_atomic_happy", "CAND(ProveDlog(H), ProveDlog(M))", c, r,
           lambda v, cost: len(v.get("args", [])) == 2
           and {a.get("h") for a in v["args"]} == {house.pubkey.hex(), supplier.pubkey.hex()})

    return {
        "vm": "ergo-6.0.8 (/script/executeWithContext, treeVersion=1, offline)",
        "cases_total": len(results),
        "cases_passed": sum(1 for x in results if x["passed"]),
        "benchmarks": results,
    }


def main() -> int:
    if not ERGO_JAR.exists():
        print(f"ERROR: missing {ERGO_JAR}", file=sys.stderr)
        return 2
    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-ergo6-vm-") as tmp:
        tmp_path = pathlib.Path(tmp)
        (tmp_path / "data").mkdir(parents=True, exist_ok=True)
        conf_path = tmp_path / "offline.conf"
        conf_path.write_text(
            f"""
ergo {{
  directory = "{(tmp_path / 'data').as_posix()}"
  node {{
    mining = false
    offlineGeneration = true
    useExternalMiner = false
  }}
}}
scorex {{
  network {{
    bindAddress = "127.0.0.1:{P2P_PORT}"
    knownPeers = []
    maxConnections = 0
  }}
  restApi {{
    bindAddress = "127.0.0.1:{API_PORT}"
    apiKeyHash = "{api_key_hash}"
  }}
}}
""".strip(),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            ["java", "-Xmx1G", "-jar", str(ERGO_JAR), "--mainnet", "-c", str(conf_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    print(f"ERGO_EXITED: {out[-1200:]}", file=sys.stderr)
                    return 1
                try:
                    code, _ = http_json("GET", "/info")
                    if code == 200:
                        break
                except Exception:
                    time.sleep(0.5)
            else:
                print("ERROR: timed out waiting for Ergo 6.0.8 VM", file=sys.stderr)
                return 1

            report = run_all_vm_proofs()
            BENCHMARKS_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"WROTE {BENCHMARKS_PATH}: {report['cases_passed']}/{report['cases_total']} VM proofs PASSED!")
            return 0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
