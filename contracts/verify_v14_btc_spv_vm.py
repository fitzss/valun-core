"""Formal & Adversarial Ergo 6.0.8 Sigma v6 (`treeVersion = 3`) VM Verification for Hardened V14 Bitcoin-Settled
Free-Banking Real Bill (`v14_btc_settled_real_bill.es`) AND Hardened Cross-Epoch `BitcoinHeaderRelay`
(`v14_bitcoin_header_relay.es`)!

Operation Ironclad Coverage (Unmodified `ergo-6.0.8.jar` `/script/executeWithContext`):
  - T1-01: Path 0 factoring freeze window (`HEIGHT < maturityH - 720L`) + debtor & beneficiary co-sig
  - T1-02: Lazy `decodePoint` (corrupted `benefPk` NEVER bricks Path 1/2!) + Path 0 `decodePoint(nextBenefPk)` validation
  - T2-01: Mandatory per-bill `OP_RETURN` (`0x6a20 || blake2b256(SELF.id || workPredHash)`) blocking multi-bill replay
  - T2-02: REAL Bitcoin Mainnet `#977,760` (`485 * 2016`) cross-epoch difficulty retarget reorg on 108B AVL records!
  - T2-03: Fully AVL-authenticated reorg `forkWin` timestamps (`headersTree.getMany`) rejecting truncation & tampering!
  - Multi-transaction R9 staging replaces eight orphan records with nine recorded PoW headers in 6+3 batches.
  - Shared parser boundary cases preserve CompactSize, stripped transactions and all five coinbase predicates.
  - T1-07: Strict `assert_fixture_balanced` ERG/token conservation + exact `SigmaProp` AST verification!

Writes `contracts/V14_BTC_SPV_VM_PROOFS.json` and syncs into `valun_core/package_data/`.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from contracts._vm_proof_helpers import (
    assert_fixture_balanced,
    assert_sigma_prop_exact,
    build_op_return_btc_tx_and_merkle,
)
from valun_core.btc_spv import V14_WORK_PER_SUCCESSOR, ScorexBatchAVLProver, header_work, parse_btc_header
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_avl_tree,
    sigma_big_int,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_long,
    vlq_encode,
)
from valun_core.schnorr import KeyPair
from valun_core.taproot import Settlement

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
FIXTURE_PATH = CONTRACTS_DIR / "btc_mainnet_980061_spv_fixture.json"
RETARGET_FIXTURE_PATH = CONTRACTS_DIR / "btc_mainnet_977760_retarget_fixture.json"
PROOFS_OUT = CONTRACTS_DIR / "V14_BTC_SPV_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = int(os.environ.get("VALUN_ERGO_API_PORT", "19140"))
P2P_PORT = int(os.environ.get("VALUN_ERGO_P2P_PORT", "19141"))
API_KEY = "valun-v14-btc-spv-vm"

RSBTC_TOKEN_ID = "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0"
USE_TOKEN_ID = "a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669"


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def build_single_entry_scorex_avl(key8: bytes, val_bytes: bytes) -> tuple[bytes, bytes]:
    prover = ScorexBatchAVLProver(key_length=8, value_length_opt=len(val_bytes))
    prover.insert(key8, val_bytes)
    prover.generate_proof()
    digest33 = prover.digest()
    assert prover.lookup(key8) == val_bytes
    proof = prover.generate_proof()
    return digest33, proof


def http_json(method: str, path: str, payload: dict | None = None) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"api_key": API_KEY, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw


def sigma_kind(val: dict) -> str:
    if "condition" in val:
        return f"TrivialProp({val['condition']})"
    if "h" in val and "g" in val:
        return f"ProveDlog({val['h'][:16]}...)"
    if "args" in val:
        return f"Compound({val.get('op')}; {','.join(sigma_kind(a) for a in val['args'])})"
    return json.dumps(val)[:120]


def fmt_res(st: int, r: dict | str) -> tuple[dict, int | None, str]:
    if st == 200 and isinstance(r, dict) and "value" in r:
        return r["value"], r.get("cost"), sigma_kind(r["value"])
    return {}, None, f"HTTP_{st}:{str(r)[:220]}"


def exec_v6(script_src: str, ctx: dict) -> tuple[int, dict | str]:
    return http_json(
        "POST",
        "/script/executeWithContext",
        {"script": script_src, "namedConstants": {}, "treeVersion": 3, "context": ctx},
    )


def run_suite() -> dict:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    rfx = json.loads(RETARGET_FIXTURE_PATH.read_text(encoding="utf-8"))

    v14_meta = manifest["contracts"]["v14_btc_settled_real_bill.es"]
    v14_tree = v14_meta["ergo_tree_hex"]
    v14_src = (CONTRACTS_DIR / "v14_btc_settled_real_bill.es").read_text(encoding="utf-8")

    relay_meta = manifest["contracts"]["v14_bitcoin_header_relay.es"]
    relay_tree = relay_meta["ergo_tree_hex"]
    relay_src = (CONTRACTS_DIR / "v14_bitcoin_header_relay.es").read_text(encoding="utf-8")
    for src, meta in ((v14_src, v14_meta), (relay_src, relay_meta)):
        if len(bytes.fromhex(meta["ergo_tree_hex"])) != meta["ergo_tree_bytes"] or meta["ergo_tree_bytes"] > 4096:
            raise ValueError("invalid ErgoTree size")
        if hashlib.sha256(src.encode()).hexdigest() != meta["source_sha256"]:
            raise ValueError("stale manifest, recompile before running VM proofs")

    btc_height = int(fx["btc_height"])
    paid_sats = int(fx["value_sats"])
    expected_spk = bytes.fromhex(fx["scriptpubkey_hex"])
    raw_header = bytes.fromhex(fx["header_hex"])
    block_hash_internal = dsha256(raw_header)

    debtor_bank = KeyPair.from_seed(b"v14-debtor-bank")
    agent_benef = KeyPair.from_seed(b"v14-zero-erg-agent")
    factor_house = KeyPair.from_seed(b"v14-factoring-house")
    attacker = KeyPair.from_seed(b"v14-attacker")

    debtor_tree = p2pk_ergo_tree_hex(debtor_bank.pubkey)
    agent_tree = p2pk_ergo_tree_hex(agent_benef.pubkey)
    factor_tree = p2pk_ergo_tree_hex(factor_house.pubkey)
    attacker_tree = p2pk_ergo_tree_hex(attacker.pubkey)

    debtor_prop_hash = blake2b256(bytes.fromhex(debtor_tree))
    agent_prop_hash = blake2b256(bytes.fromhex(agent_tree))
    factor_prop_hash = blake2b256(bytes.fromhex(factor_tree))

    relay_nft = blake2b256(b"valun-bitcoin-header-relay-nft-mainnet").hex()
    fake_relay_nft = blake2b256(b"fake-attacker-relay-nft").hex()
    work_pred_hash = blake2b256(b"valun/v14/exec-x86-bugfix-real-bill-1")

    collateral_tokens = [
        {"tokenId": RSBTC_TOKEN_ID, "amount": paid_sats},
        {"tokenId": USE_TOKEN_ID, "amount": 25_000},
    ]
    maturity_h = 1_940_000

    def make_v14_box(
        *,
        spk: bytes = expected_spk,
        min_sats: int = paid_sats,
        min_confs: int = 6,
        min_btc_h: int = btc_height - 1,
        maturity: int = maturity_h,
        endorse_cnt: int = 0,
        benef_pk: bytes = agent_benef.pubkey,
        benef_prop_hash: bytes = agent_prop_hash,
        erg_val: int = 5_000_000,
        tokens: list | None = None,
        tx_id_hex: str = "e1" * 32,
        index: int = 0,
    ) -> dict:
        return make_ergo_box(
            value=erg_val,
            ergo_tree_hex=v14_tree,
            creation_height=1_937_700,
            assets=collateral_tokens if tokens is None else tokens,
            registers={
                "R4": sigma_coll_byte(spk),
                "R5": sigma_coll_long([min_sats, min_confs, min_btc_h, maturity, endorse_cnt]),
                "R6": sigma_coll_byte(debtor_bank.pubkey + benef_pk),
                "R7": sigma_coll_byte(debtor_prop_hash + benef_prop_hash),
                "R8": sigma_coll_byte(bytes.fromhex(relay_nft)),
                "R9": sigma_coll_byte(work_pred_hash),
            },
            tx_id_hex=tx_id_hex,
            index=index,
        )

    v14_in = make_v14_box()
    v14_in_id32 = bytes.fromhex(v14_in["boxId"])

    # Synthetic settlement and paired coinbase with a real Scorex proof. The
    # historical block supplies example fields only. Its Merkle root differs.
    spv_pkg = build_op_return_btc_tx_and_merkle(
        expected_spk=expected_spk,
        paid_sats=paid_sats,
        bill_box_id32=v14_in_id32,
        work_pred_hash32=work_pred_hash,
    )
    key8 = struct.pack(">Q", btc_height + 1)
    cum_work32 = (1 << 80).to_bytes(32, "big")
    val108 = (
        block_hash_internal
        + spv_pkg["merkle_root_internal"]
        + cum_work32
        + struct.pack(">III", 1797200000, 0x1702D0A3, 1796000000)
    )
    avl_digest33, avl_lookup_proof = build_single_entry_scorex_avl(key8, val108)
    meta_and_avl = struct.pack(">QQQ", btc_height, spv_pkg["tx_index"], spv_pkg["target_vout"]) + avl_lookup_proof
    spv_ext = {
        "0": sigma_coll_byte(spv_pkg["stripped_tx"]),
        "1": sigma_coll_byte(spv_pkg["tx_sibs"]),
        "2": sigma_coll_byte(spv_pkg["cb_packed"]),
        "3": sigma_coll_byte(meta_and_avl),
        "4": sigma_byte(1),
    }

    def make_relay_box(
        *, tip_height: int = btc_height + 5, nft_id: str = relay_nft, digest33: bytes = avl_digest33,
        tip_work: int = (1 << 80) + 5 * header_work(0x1702D0A3), record_size: int = 108,
    ) -> dict:
        return make_ergo_box(
            value=10_000_000,
            ergo_tree_hex=relay_tree,
            creation_height=1_937_700,
            assets=[{"tokenId": nft_id, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(block_hash_internal),
                "R5": sigma_coll_long([tip_height, 0x1702D0A3, 1796000000]),
                "R6": sigma_coll_long([1797200000]),
                "R7": sigma_big_int(tip_work),
                "R8": sigma_avl_tree(digest33, tree_flags=0x07, key_length=8, value_length_opt=record_size),
            },
            tx_id_hex="d1" * 32,
            index=0,
        )

    fee_box = make_ergo_box(value=1_100_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=1_937_800, index=1)
    sponsor_in = make_ergo_box(value=1_100_000, ergo_tree_hex=debtor_tree, creation_height=1_937_700, tx_id_hex="f9" * 32, index=1)
    cases: list[dict] = []
    # Keep the pinned v0.9.4 receipt intact and report additional proofs separately.
    finality_cases: list[dict] = []

    def run_case(name: str, script_src: str, adversarial: bool, ctx: dict, check_fn, *, allow_error: bool = False,
                 results: list[dict] = cases) -> None:
        if not adversarial:
            assert_fixture_balanced(ctx)
        st, r = exec_v6(script_src, ctx)
        val, cost, summary = fmt_res(st, r)
        if adversarial and allow_error and st == 400:
            ok = True
        else:
            ok = bool(st == 200 and val and check_fn(val))
        results.append({"case": name, "adversarial": adversarial, "passed": ok, "cost": cost, "result": summary,
                        "context_sha256": hashlib.sha256(json.dumps(ctx, sort_keys=True).encode()).hexdigest()})
        print(f"[{'PASS' if ok else 'FAIL'}] {name:56s} | cost={str(cost):>6s} | {summary}")

    relay_ok = make_relay_box(tip_height=btc_height + 5)

    # 1. Happy Path 1a: Per-bill OP_RETURN-bound BTC SPV settlement (0B proof!) unlocks rsBTC+USE to Bank
    debtor_full = make_ergo_box(value=5_000_000, ergo_tree_hex=debtor_tree, creation_height=1_937_800, assets=collateral_tokens)
    run_case("v14_path1_opreturn_bound_btc_spv_settle_0B", v14_src, False, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in, sponsor_in], data_boxes=[relay_ok], outputs=[debtor_full, fee_box], extension=spv_ext,
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=True))

    # 2. Happy Path 1b: 0.000 ERG self-funded Bitcoin SPV settlement (0B proof!)
    debtor_net = make_ergo_box(value=3_900_000, ergo_tree_hex=debtor_tree, creation_height=1_937_800, assets=collateral_tokens)
    run_case("v14_path1_zero_erg_self_funded_btc_spv_settle_0B", v14_src, False, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in], data_boxes=[relay_ok], outputs=[debtor_net, fee_box], extension=spv_ext,
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=True))

    # 3. Happy Path 2: 0.000 ERG Gasless AI Agent Default Claim (0B proof!)
    agent_seize = make_ergo_box(value=3_900_000, ergo_tree_hex=agent_tree, creation_height=maturity_h, assets=collateral_tokens)
    run_case("v14_path2_zero_erg_agent_default_claim_0B", v14_src, False, make_ergo_like_context(
        height=maturity_h, boxes_to_spend=[v14_in], outputs=[agent_seize, fee_box], extension={"4": sigma_byte(2)},
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=True))

    # 4. Happy Path 0 (T1-01 + T1-02): Factoring before freeze window -> requires BOTH benefPk && debtorPk!
    new_btc_spk = bytes.fromhex("0014" + ("aa" * 20))
    v14_factored = make_v14_box(spk=new_btc_spk, endorse_cnt=1, benef_pk=factor_house.pubkey, benef_prop_hash=factor_prop_hash)
    run_case("v14_path0_cosigned_factoring_before_freeze", v14_src, False, make_ergo_like_context(
        height=1_937_850, boxes_to_spend=[v14_in, sponsor_in], outputs=[v14_factored, fee_box], extension={"4": sigma_byte(0)},
    ), lambda v: assert_sigma_prop_exact(v, required_dlogs={agent_benef.pubkey.hex(), debtor_bank.pubkey.hex()}))

    # 5. Happy Path 3: Multilateral clearing / cooperative early release
    run_case("v14_path3_multilateral_clearing_coop_release", v14_src, False, make_ergo_like_context(
        height=1_937_860, boxes_to_spend=[v14_in], outputs=[debtor_net, fee_box], extension={"4": sigma_byte(3)},
    ), lambda v: assert_sigma_prop_exact(v, exact_single_dlog=agent_benef.pubkey.hex()))

    # 6. T1-02 Positive Safety Proof: Box with corrupted non-curve benefPk STILL allows Path 2 default claim (lazy decodePoint!)
    v14_corrupt_pk = make_v14_box(benef_pk=b"\x00" * 33, tx_id_hex="e9" * 32)
    run_case("v14_t1_02_lazy_decodepoint_path2_survives_bad_pk", v14_src, False, make_ergo_like_context(
        height=maturity_h, boxes_to_spend=[v14_corrupt_pk], outputs=[agent_seize, fee_box], extension={"4": sigma_byte(2)},
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=True))

    # 7. T1-01 Adversarial: Path 0 factoring inside 720-block freeze window -> REJECTED!
    run_case("v14_t1_01_reject_factoring_inside_freeze_window", v14_src, True, make_ergo_like_context(
        height=maturity_h - 720, boxes_to_spend=[v14_in, sponsor_in], outputs=[v14_factored, fee_box], extension={"4": sigma_byte(0)},
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    # 8. T1-02 Adversarial: Path 0 rotating benefPk to invalid 33B non-curve bytes -> REJECTED!
    v14_bad_next = make_v14_box(spk=new_btc_spk, endorse_cnt=1, benef_pk=b"\x00" * 33, benef_prop_hash=factor_prop_hash)
    run_case("v14_t1_02_reject_invalid_next_benef_pubkey", v14_src, True, make_ergo_like_context(
        height=1_937_850, boxes_to_spend=[v14_in, sponsor_in], outputs=[v14_bad_next, fee_box], extension={"4": sigma_byte(0)},
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False), allow_error=True)

    # 9. T1-02 Adversarial: Path 0 nextBenefPropHash mismatch -> REJECTED!
    v14_bad_hash = make_v14_box(spk=new_btc_spk, endorse_cnt=1, benef_pk=factor_house.pubkey, benef_prop_hash=blake2b256(bytes.fromhex(attacker_tree)))
    run_case("v14_t1_02_reject_mismatched_next_benef_prophash", v14_src, True, make_ergo_like_context(
        height=1_937_850, boxes_to_spend=[v14_in, sponsor_in], outputs=[v14_bad_hash, fee_box], extension={"4": sigma_byte(0)},
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    # 10. T2-01 Adversarial: Multi-bill replay of Bill A's valid BTC TX against Bill B (distinct SELF.id) -> REJECTED!
    v14_bill_b = make_v14_box(tx_id_hex="e2" * 32, index=1)
    assert v14_bill_b["boxId"] != v14_in["boxId"]
    run_case("v14_t2_01_reject_multi_bill_btc_tx_replay", v14_src, True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_bill_b, sponsor_in], data_boxes=[relay_ok], outputs=[debtor_full, fee_box], extension=spv_ext,
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    # 11. T2-01 Adversarial: Valid BTC payment WITHOUT per-bill OP_RETURN tag -> REJECTED!
    spv_no_tag = build_op_return_btc_tx_and_merkle(
        expected_spk=expected_spk, paid_sats=paid_sats, bill_box_id32=v14_in_id32, work_pred_hash32=work_pred_hash, include_op_return=False,
    )
    val108_nt = block_hash_internal + spv_no_tag["merkle_root_internal"] + cum_work32 + struct.pack(">III", 1797200000, 0x1702D0A3, 1796000000)
    dig_nt, prf_nt = build_single_entry_scorex_avl(key8, val108_nt)
    ext_nt = {
        "0": sigma_coll_byte(spv_no_tag["stripped_tx"]),
        "1": sigma_coll_byte(spv_no_tag["tx_sibs"]),
        "2": sigma_coll_byte(spv_no_tag["cb_packed"]),
        "3": sigma_coll_byte(struct.pack(">QQQ", btc_height, 1, 0) + prf_nt),
        "4": sigma_byte(1),
    }
    run_case("v14_t2_01_reject_btc_tx_missing_op_return_tag", v14_src, True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in, sponsor_in], data_boxes=[make_relay_box(digest33=dig_nt)], outputs=[debtor_full, fee_box], extension=ext_nt,
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    # 11b. T2-01 (v0.9.4 CRITICAL): Multi-OP_RETURN 15x replay BTC TX (1 payment + Bill A tag + Bill B tag) -> REJECTED (`opRetCount == 2 != 1`)!
    tag_bill_b = blake2b256(bytes.fromhex(v14_bill_b["boxId"]) + work_pred_hash)
    spv_multi_opret = build_op_return_btc_tx_and_merkle(
        expected_spk=expected_spk,
        paid_sats=paid_sats,
        bill_box_id32=v14_in_id32,
        work_pred_hash32=work_pred_hash,
        include_op_return=True,
        extra_op_returns=[tag_bill_b],
    )
    val108_mo = block_hash_internal + spv_multi_opret["merkle_root_internal"] + cum_work32 + struct.pack(">III", 1797200000, 0x1702D0A3, 1796000000)
    dig_mo, prf_mo = build_single_entry_scorex_avl(key8, val108_mo)
    ext_mo = {
        "0": sigma_coll_byte(spv_multi_opret["stripped_tx"]),
        "1": sigma_coll_byte(spv_multi_opret["tx_sibs"]),
        "2": sigma_coll_byte(spv_multi_opret["cb_packed"]),
        "3": sigma_coll_byte(struct.pack(">QQQ", btc_height, 1, 0) + prf_mo),
        "4": sigma_byte(1),
    }
    run_case("v14_t2_01_reject_multi_op_return_15x_replay", v14_src, True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in, sponsor_in], data_boxes=[make_relay_box(digest33=dig_mo)], outputs=[debtor_full, fee_box], extension=ext_mo,
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    # 12..16: Original V14 SPV & default adversarial rejections
    v14_1sat = make_v14_box(min_sats=paid_sats + 1)
    spv_1sat = build_op_return_btc_tx_and_merkle(expected_spk=expected_spk, paid_sats=paid_sats, bill_box_id32=bytes.fromhex(v14_1sat["boxId"]), work_pred_hash32=work_pred_hash)
    dig_1s, prf_1s = build_single_entry_scorex_avl(key8, block_hash_internal + spv_1sat["merkle_root_internal"] + cum_work32 + struct.pack(">III", 1797200000, 0x1702D0A3, 1796000000))
    run_case("v14_reject_btc_underpaid_by_1_satoshi", v14_src, True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_1sat], data_boxes=[make_relay_box(digest33=dig_1s)], outputs=[debtor_full],
        extension={"0": sigma_coll_byte(spv_1sat["stripped_tx"]), "1": sigma_coll_byte(spv_1sat["tx_sibs"]), "2": sigma_coll_byte(spv_1sat["cb_packed"]), "3": sigma_coll_byte(struct.pack(">QQQ", btc_height, 1, 0) + prf_1s), "4": sigma_byte(1)},
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    run_case("v14_reject_insufficient_btc_confirmations", v14_src, True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in], data_boxes=[make_relay_box(tip_height=btc_height + 4)], outputs=[debtor_full], extension=spv_ext,
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    run_case("v14_reject_fake_relay_nft_spoof", v14_src, True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in], data_boxes=[make_relay_box(nft_id=fake_relay_nft)], outputs=[debtor_full], extension=spv_ext,
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    run_case("v14_reject_early_zero_erg_default_claim", v14_src, True, make_ergo_like_context(
        height=maturity_h - 1, boxes_to_spend=[v14_in], outputs=[agent_seize, fee_box], extension={"4": sigma_byte(2)},
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    fake_fee = make_ergo_box(value=1_100_000, ergo_tree_hex=attacker_tree, creation_height=maturity_h, index=1)
    run_case("v14_reject_diverted_self_funded_fee_output", v14_src, True, make_ergo_like_context(
        height=maturity_h, boxes_to_spend=[v14_in], outputs=[agent_seize, fake_fee], extension={"4": sigma_byte(2)},
    ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    # Regenerate the matching tag and AVL proof for each changed box/record.
    # All failures below must yield TrivialProp(False), never HTTP errors.
    base = 1 << 80
    floor = 5 * V14_WORK_PER_SUCCESSOR
    obligation = Settlement(blake2b256(b"fixture issuance"), blake2b256(b"fixture vault"),
                            work_pred_hash, paid_sats, maturity_h)
    p2tr = obligation.scriptpubkey(agent_benef.pubkey[1:])

    def check_finality(
        name: str, accept: bool, *, block_work: int = base, tip_work: int = base + floor,
        successors: int = 5, min_confs: int = 6, size: int = 108, spk: bytes = expected_spk,
    ) -> None:
        bill = make_v14_box(spk=spk, min_confs=min_confs)
        payment = build_op_return_btc_tx_and_merkle(
            expected_spk=spk, paid_sats=paid_sats, bill_box_id32=bytes.fromhex(bill["boxId"]),
            work_pred_hash32=work_pred_hash,
        )
        record = (block_hash_internal + payment["merkle_root_internal"] +
                  block_work.to_bytes(32, "big") + val108[96:size])
        digest, proof = build_single_entry_scorex_avl(key8, record)
        relay = make_relay_box(tip_height=btc_height + successors, digest33=digest,
                               tip_work=tip_work, record_size=size)
        ctx = make_ergo_like_context(
            height=1_937_800, boxes_to_spend=[bill], data_boxes=[relay], outputs=[debtor_full],
            extension={
                "0": sigma_coll_byte(payment["stripped_tx"]),
                "1": sigma_coll_byte(payment["tx_sibs"]),
                "2": sigma_coll_byte(payment["cb_packed"]),
                "3": sigma_coll_byte(struct.pack(">QQQ", btc_height, 1, 0) + proof),
                "4": sigma_byte(1),
            },
        )
        assert_fixture_balanced(ctx)
        run_case("v14_finality_" + name, v14_src, not accept, ctx,
                 lambda v: assert_sigma_prop_exact(v, expect_trivial=accept), results=finality_cases)

    check_finality("p2tr_exact_floor", True, spk=p2tr)
    check_finality("legacy96_exact_floor", True, size=96)
    check_finality("payment_at_tip", True, successors=0, min_confs=1, tip_work=base)
    check_finality("extra_depth_reaches_floor", True, successors=10)
    check_finality("reject_one_unit_short", False, tip_work=base + floor - 1, spk=p2tr)
    check_finality("reject_legacy96_one_unit_short", False, size=96, tip_work=base + floor - 1)
    check_finality("reject_low_difficulty", False, successors=10, tip_work=base + 10 * header_work(0x1D00FFFF))
    check_finality("reject_frozen", False, tip_work=base)
    check_finality("reject_regression", False, tip_work=base - 1)
    check_finality("reject_zero_block_work", False, block_work=0)
    check_finality("reject_signed_block_work", False, block_work=(1 << 256) - 1)
    check_finality("reject_inconsistent_tip", False, successors=0, min_confs=1, tip_work=base + 1)
    check_finality("reject_p2tr_short", False, spk=p2tr[:-1])
    check_finality("reject_p2tr_bad_push", False, spk=b"\x51\x1f" + p2tr[2:])

    # Exercise the shared CompactSize and Merkle helpers against independently
    # rebuilt roots. Malformed transactions must reach False, not fail lookup.
    encoding_cases: list[dict] = []
    payment = spv_pkg["stripped_tx"]
    cb_size = int.from_bytes(spv_pkg["cb_packed"][:2], "big")
    coinbase = spv_pkg["cb_packed"][2:2 + cb_size]

    def encoding(name: str, accept: bool, tx: bytes = payment, cb: bytes = coinbase) -> None:
        cb_hash, tx_hash = dsha256(cb), dsha256(tx)
        right = spv_pkg["tx_sibs"][32:]
        root = dsha256(dsha256(cb_hash + tx_hash) + right)
        digest, proof = build_single_entry_scorex_avl(key8, val108[:32] + root + val108[64:])
        ctx = make_ergo_like_context(
            height=1_937_800, boxes_to_spend=[v14_in, sponsor_in],
            data_boxes=[make_relay_box(digest33=digest)], outputs=[debtor_full, fee_box],
            extension={"0": sigma_coll_byte(tx), "1": sigma_coll_byte(cb_hash + right),
                       "2": sigma_coll_byte(struct.pack(">H", len(cb)) + cb + tx_hash + right),
                       "3": sigma_coll_byte(struct.pack(">QQQ", btc_height, 1, 0) + proof),
                       "4": sigma_byte(1)},
        )
        run_case("v14_encoding_" + name, v14_src, not accept, ctx,
                 lambda v: assert_sigma_prop_exact(v, expect_trivial=accept), results=encoding_cases)

    # Original fixture: empty scriptSig at byte 41, output count at byte 46.
    encoding("input_script_252", True, payment[:41] + b"\xfc" + b"\x61" * 252 + payment[42:])
    encoding("input_script_253", True, payment[:41] + b"\xfd\xfd\x00" + b"\x61" * 253 + payment[42:])
    extra_output = struct.pack("<Q", 0) + b"\xfd\xfd\x00" + b"\x61" * 253
    encoding("output_script_253", True, payment[:46] + b"\x03" + payment[47:-4] + extra_output + payment[-4:])
    extra_outputs = (struct.pack("<Q", 0) + b"\x00") * 14
    many_inputs = b"".join(bytes([i]) * 32 + payment[37:46] for i in range(16))
    encoding("sixteen_inputs_and_outputs", True,
             payment[:4] + b"\x10" + many_inputs + b"\x10" + payment[47:-4] + extra_outputs + payment[-4:])
    encoding("reject_nonminimal_input", False, payment[:41] + b"\xfd\x00\x00" + payment[42:])
    encoding("reject_u32_input_length", False, payment[:41] + b"\xfe\x00\x00\x00\x00" + payment[42:])
    encoding("reject_nonminimal_output", False, payment[:55] + b"\xfd\x16\x00" + payment[56:])
    encoding("reject_u32_output_length", False, payment[:55] + b"\xfe\x16\x00\x00\x00" + payment[56:])
    encoding("reject_unstripped_segwit", False, payment[:4] + b"\x00\x01" + payment[4:])
    encoding("reject_signed_satoshis", False, payment[:47] + struct.pack("<Q", 1 << 63) + payment[55:])
    encoding("reject_above_supply", False, payment[:47] + struct.pack("<Q", 2100000000000001) + payment[55:])
    encoding("reject_truncated_locktime", False, payment[:-1])
    encoding("reject_64_byte_payment", False, payment[:64])
    encoding("reject_short_coinbase", False, cb=coinbase[:41])
    encoding("reject_64_byte_coinbase", False, cb=coinbase[:64])
    encoding("reject_coinbase_input_count", False, cb=coinbase[:4] + b"\x02" + coinbase[5:])
    encoding("reject_coinbase_prevout_hash", False, cb=coinbase[:5] + b"\x01" + coinbase[6:])
    encoding("reject_coinbase_prevout_index", False, cb=coinbase[:37] + b"\x00" + coinbase[38:])

    # ------------------------------------------------------------------
    # T2-02 & T2-03: REAL BITCOIN MAINNET RETARGET #977,760 (485 * 2016)
    # CROSS-EPOCH REORG & AUTHENTICATED `forkWin` PROOFS ON `v14_bitcoin_header_relay.es`!
    # ------------------------------------------------------------------
    ep484_start_time = int(rfx["epoch_484_start_time"])
    hdrs_raw = {int(k): bytes.fromhex(v) for k, v in rfx["headers_hex"].items()}
    prover_r = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
    cur_work = 1 << 70
    r_win_977759: list[int] = []
    for h in range(977749, 977760):
        info = parse_btc_header(hdrs_raw[h])
        cur_work += int(info["work"])
        r_win_977759.append(int(info["n_time"]))
        rec108 = (
            info["hash_internal"]
            + info["merkle_root_internal"]
            + cur_work.to_bytes(32, "big")
            + struct.pack(">III", int(info["n_time"]), int(info["n_bits"]), ep484_start_time)
        )
        prover_r.insert(struct.pack(">Q", h + 1), rec108)
    prover_r.generate_proof()

    # Now insert block #977,760 (crossing 2016*485 into epoch 485!) as the current tip of the relay box
    info_60 = parse_btc_header(hdrs_raw[977760])
    work_60 = cur_work + int(info_60["work"])
    rec108_60 = (
        info_60["hash_internal"]
        + info_60["merkle_root_internal"]
        + work_60.to_bytes(32, "big")
        + struct.pack(">III", int(info_60["n_time"]), int(info_60["n_bits"]), int(info_60["n_time"]))
    )
    prover_r.insert(struct.pack(">Q", 977760 + 1), rec108_60)
    prover_r.generate_proof()
    r_win_977760 = r_win_977759[1:] + [int(info_60["n_time"])]
    digest_at_60 = prover_r.digest()

    relay_at_60 = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=relay_tree,
        creation_height=1_937_700,
        assets=[{"tokenId": relay_nft, "amount": 1}],
        registers={
            "R4": sigma_coll_byte(info_60["hash_internal"]),
            "R5": sigma_coll_long([977760, int(info_60["n_bits"]), int(info_60["n_time"])]),
            "R6": sigma_coll_long(r_win_977760),
            "R7": sigma_big_int(work_60),
            "R8": sigma_avl_tree(digest_at_60, tree_flags=0x07, key_length=8, value_length_opt=108),
        },
        tx_id_hex="c0" * 32,
        index=0,
    )

    # Build CROSS-EPOCH reorg from forkH = 977,759 (epoch 484!) with [977,760, 977,761] (epoch 485!)
    # 1) Lookup all 11 keys [977,749..977,759] in one batch proof!
    for h in range(977749, 977760):
        assert prover_r.lookup(struct.pack(">Q", h + 1)) is not None
    lookup_proof_11 = prover_r.generate_proof()

    # 2) Update overlap key 977,760 and insert new tip 977,761!
    info_61 = parse_btc_header(hdrs_raw[977761])
    work_61 = work_60 + int(info_61["work"])
    rec108_61 = (
        info_61["hash_internal"]
        + info_61["merkle_root_internal"]
        + work_61.to_bytes(32, "big")
        + struct.pack(">III", int(info_61["n_time"]), int(info_61["n_bits"]), int(info_60["n_time"]))
    )
    prover_r.update(struct.pack(">Q", 977760 + 1), rec108_60)
    up_proof = prover_r.generate_proof()
    prover_r.insert(struct.pack(">Q", 977761 + 1), rec108_61)
    in_proof = prover_r.generate_proof()
    digest_at_61 = prover_r.digest()
    r_win_977761 = r_win_977760[1:] + [int(info_61["n_time"])]

    avl_packed_reorg = struct.pack(">H", len(lookup_proof_11)) + lookup_proof_11 + struct.pack(">H", len(up_proof)) + up_proof + in_proof
    relay_at_61 = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=relay_tree,
        creation_height=1_937_800,
        assets=[{"tokenId": relay_nft, "amount": 1}],
        registers={
            "R4": sigma_coll_byte(info_61["hash_internal"]),
            "R5": sigma_coll_long([977761, int(info_61["n_bits"]), int(info_60["n_time"])]),
            "R6": sigma_coll_long(r_win_977761),
            "R7": sigma_big_int(work_61),
            "R8": sigma_avl_tree(digest_at_61, tree_flags=0x07, key_length=8, value_length_opt=108),
        },
        tx_id_hex="c1" * 32,
        index=0,
    )
    reorg_ctx = make_ergo_like_context(
        height=1_937_800,
        boxes_to_spend=[relay_at_60, sponsor_in],
        outputs=[relay_at_61, fee_box],
        extension={
            "0": sigma_coll_byte(hdrs_raw[977760] + hdrs_raw[977761]),
            "1": sigma_coll_byte(avl_packed_reorg),
            "2": sigma_coll_long([1, 977759, 11]),
        },
    )
    # Set preHeader timestamp >= 977,761 nTime (real BTC timestamp in ms)
    reorg_ctx["preHeader"]["timestamp"] = (int(info_61["n_time"]) + 600) * 1000
    run_case("v14_relay_t2_02_cross_epoch_retarget_977760_reorg_0B", relay_src, False, reorg_ctx, lambda v: assert_sigma_prop_exact(v, expect_trivial=True))

    # T2-03 Adversarial #1: Truncating forkWin (winLen = 3 when 977,756 exists in headersTree) -> REJECTED!
    prover_trunc = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
    cw2 = 1 << 70
    for h in range(977749, 977760):
        ii = parse_btc_header(hdrs_raw[h])
        cw2 += int(ii["work"])
        prover_trunc.insert(struct.pack(">Q", h + 1), ii["hash_internal"] + ii["merkle_root_internal"] + cw2.to_bytes(32, "big") + struct.pack(">III", int(ii["n_time"]), int(ii["n_bits"]), ep484_start_time))
    prover_trunc.generate_proof()
    prover_trunc.insert(struct.pack(">Q", 977760 + 1), rec108_60)
    prover_trunc.generate_proof()
    for h in (977757, 977758, 977759, 977756):
        prover_trunc.lookup(struct.pack(">Q", h + 1))
    trunc_lp = prover_trunc.generate_proof()
    avl_packed_trunc = struct.pack(">H", len(trunc_lp)) + trunc_lp + struct.pack(">H", len(up_proof)) + up_proof + in_proof
    trunc_ctx = make_ergo_like_context(
        height=1_937_800,
        boxes_to_spend=[relay_at_60, sponsor_in],
        outputs=[relay_at_61, fee_box],
        extension={
            "0": sigma_coll_byte(hdrs_raw[977760] + hdrs_raw[977761]),
            "1": sigma_coll_byte(avl_packed_trunc),
            "2": sigma_coll_long([1, 977759, 3]),
        },
    )
    trunc_ctx["preHeader"]["timestamp"] = (int(info_61["n_time"]) + 600) * 1000
    run_case("v14_relay_t2_03_reject_truncated_forkwin_mtp_drop", relay_src, True, trunc_ctx, lambda v: assert_sigma_prop_exact(v, expect_trivial=False))

    # T2-03 Adversarial #2: Forged / tampered AVL lookup proof in reorg -> REJECTED!
    bad_lp = bytearray(lookup_proof_11)
    bad_lp[-1] ^= 0xFF
    avl_packed_bad = struct.pack(">H", len(bad_lp)) + bytes(bad_lp) + struct.pack(">H", len(up_proof)) + up_proof + in_proof
    bad_ctx = make_ergo_like_context(
        height=1_937_800,
        boxes_to_spend=[relay_at_60, sponsor_in],
        outputs=[relay_at_61, fee_box],
        extension={
            "0": sigma_coll_byte(hdrs_raw[977760] + hdrs_raw[977761]),
            "1": sigma_coll_byte(avl_packed_bad),
            "2": sigma_coll_long([1, 977759, 11]),
        },
    )
    bad_ctx["preHeader"]["timestamp"] = (int(info_61["n_time"]) + 600) * 1000
    run_case("v14_relay_t2_03_reject_tampered_reorg_avl_proof", relay_src, True, bad_ctx, lambda v: assert_sigma_prop_exact(v, expect_trivial=False), allow_error=True)

    # Replace eight distinct orphan records. Only the incumbent suffix is synthetic.
    # The challenger uses all nine linked mainnet headers, including the retarget.
    staged_cases: list[dict] = []
    first, fork, split, old_tip, winner = 977749, 977752, 977758, 977760, 977761
    history = {h: parse_btc_header(raw) for h, raw in hdrs_raw.items()}
    records = {}
    work = 1 << 70
    for h in range(first, winner + 1):
        header = history[h]
        assert header["pow_ok"]
        if h > first:
            assert header["prev_hash_internal"] == history[h - 1]["hash_internal"]
        work += header["work"]
        epoch = ep484_start_time if h < old_tip else info_60["n_time"]
        records[h] = (header["hash_internal"] + header["merkle_root_internal"] +
                      work.to_bytes(32, "big") + struct.pack(">III", header["n_time"], header["n_bits"], epoch))
    assert records[winner] == rec108_61

    def key(h: int) -> bytes:
        return struct.pack(">Q", h + 1)

    def incumbent(*, forged_parent: bool = False, absent_parent: bool = False,
                  canonical_real_tip: bool = False) -> ScorexBatchAVLProver:
        tree = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
        for h in range(first, old_tip + 1):
            if absent_parent and h == fork:
                continue
            rec = records[h]
            if canonical_real_tip:
                pass
            elif h > fork or (forged_parent and h == fork):
                rec = dsha256(b"orphan" + key(h)) + rec[32:]
            tree.insert(key(h), rec)
        tree.generate_proof()
        return tree

    stage_height = 1_937_800

    def stage_box(digest: bytes, pending: bytes = b"", *, height: int = old_tip,
                  canonical: bool = True, work_delta: int = 0) -> dict:
        rec = records[height]
        tip = dsha256(b"orphan" + key(height)) if canonical else rec[:32]
        return make_ergo_box(
            value=10_000_000, ergo_tree_hex=relay_tree, creation_height=1_937_800,
            assets=[{"tokenId": relay_nft, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(tip),
                "R5": sigma_coll_long([height, *struct.unpack(">II", rec[100:])]),
                "R6": sigma_coll_long([history[h]["n_time"] for h in range(max(first, height - 10), height + 1)]),
                "R7": sigma_big_int(int.from_bytes(rec[64:96], "big") + work_delta),
                "R8": sigma_avl_tree(digest, tree_flags=7, key_length=8, value_length_opt=108),
                "R9": sigma_coll_byte(pending),
            },
            tx_id_hex=blake2b256(digest + pending + tip).hex(),
        )

    def batch(tree: ScorexBatchAVLProver, parent: int, last: int, *, bad_nonce: bool = False,
              window: int = 11, allow_absent: bool = False, force_start: bool = False) -> dict:
        is_start = force_start or (parent == fork)
        oldest = max(first, parent - window + 1)
        length = parent - oldest + 1
        for h in range(oldest, parent + 1):
            value = tree.lookup(key(h))
            assert value is not None or allow_absent
        if length < 11:
            tree.lookup(key(oldest - 1))
        if is_start:
            tree.lookup(key(parent + 1))
        lookup = tree.generate_proof()
        raw = bytearray(b"".join(hdrs_raw[h] for h in range(parent + 1, last + 1)))
        if bad_nonce:
            raw[-1] ^= 1
            assert not parse_btc_header(bytes(raw[-80:]))["pow_ok"]
        for h in range(parent + 1, min(old_tip, last) + 1):
            rec = records[h]
            if bad_nonce and h == last:
                # Supply the matching digest even for the invalid header.
                rec = dsha256(bytes(raw[-80:])) + rec[32:]
            tree.update(key(h), rec)
        update = tree.generate_proof() if parent < old_tip else b""
        for h in range(max(old_tip, parent) + 1, last + 1):
            tree.insert(key(h), records[h])
        insert = tree.generate_proof() if last > old_tip else b""
        packed = struct.pack(">H", len(lookup)) + lookup + struct.pack(">H", len(update)) + update + insert
        return {"0": sigma_coll_byte(bytes(raw)), "1": sigma_coll_byte(packed),
                "2": sigma_coll_long([2, parent, length] if is_start else [2, length])}

    def staged(name: str, accept: bool, before: dict, after: dict, extension: dict,
               now: int = info_61["n_time"], *, ergo_height: int = stage_height) -> None:
        ctx = make_ergo_like_context(
            height=ergo_height, timestamp_ms=now * 1000, boxes_to_spend=[before, sponsor_in],
            outputs=[after, fee_box], extension=extension,
        )
        assert_fixture_balanced(ctx)
        run_case("v14_relay_" + name, relay_src, not accept, ctx,
                 lambda v: assert_sigma_prop_exact(v, expect_trivial=accept), results=staged_cases)

    def pending_at(h: int, tree: ScorexBatchAVLProver, *, work_override: bytes | None = None,
                   max_key_h: int = old_tip, at_height: int = stage_height) -> bytes:
        work32 = records[h][64:96] if work_override is None else work_override
        pending = struct.pack(">Q", h) + tree.digest() + work32 + struct.pack(">QI", max_key_h, at_height)
        assert len(pending) == 85
        return pending

    challenge = incumbent()
    original = challenge.digest()
    before = stage_box(original)
    tx1 = batch(challenge, fork, split)
    staged_digest = challenge.digest()
    assert staged_digest != original
    staged_box = stage_box(original, pending_at(split, challenge))
    limit = max(history[h]["n_time"] for h in range(fork + 1, split + 1)) - 7200
    staged("stage_six_of_eight_at_time_limit", True, before, staged_box, tx1, limit)
    tx2 = batch(challenge, split, winner)
    assert challenge.digest() == digest_at_61
    promoted = stage_box(digest_at_61, height=winner, canonical=False)
    staged("promote_nine_over_eight_retarget", True, staged_box, promoted, tx2)
    staged("reject_early_promotion", False, before,
           stage_box(staged_digest, height=split, canonical=False), tx1)
    staged("reject_time_plus_7201", False, before, staged_box, tx1, limit - 1)
    bad_pow = incumbent()
    invalid = batch(bad_pow, fork, split, bad_nonce=True)
    staged("reject_staged_bad_pow", False, before, stage_box(original, pending_at(split, bad_pow)), invalid)
    # A valid proof authenticates a different parent hash. All PoW and proposed
    # successor fields are consistent with the supplied headers except linkage.
    forged = incumbent(forged_parent=True)
    wrong = forged.digest()
    wrong_tx = batch(forged, fork, split)
    staged("reject_forged_ancestor", False, stage_box(wrong), stage_box(wrong, pending_at(split, forged)), wrong_tx)
    absent = incumbent(absent_parent=True)
    absent_digest = absent.digest()
    absent_tx = batch(absent, fork, split, allow_absent=True)
    staged("reject_ancestor_absent_from_r8", False, stage_box(absent_digest),
           stage_box(absent_digest, pending_at(split, absent)), absent_tx)
    staged("reject_unverified_stage_digest", False, before,
           stage_box(original, pending_at(split, incumbent())), tx1)
    staged("reject_wrong_promoted_avl", False, staged_box, stage_box(original, height=winner, canonical=False), tx2)
    staged("reject_uncleared_stage", False, staged_box,
           stage_box(digest_at_61, pending_at(split, challenge), height=winner, canonical=False), tx2)
    truncated = incumbent()
    batch(truncated, fork, split)
    truncated_tx = batch(truncated, split, winner, window=3)
    staged("reject_truncated_staged_mtp", False, staged_box, promoted, truncated_tx)

    # Each canonical register must remain unchanged while accumulating work.
    for reg in ("R4", "R5", "R6", "R7", "R8"):
        altered = dict(staged_box, additionalRegisters=dict(staged_box["additionalRegisters"]))
        altered["additionalRegisters"][reg] = promoted["additionalRegisters"][reg]
        staged("reject_stage_mutates_" + reg.lower(), False, before, altered, tx1)

    # V095-HIGH-01: Reject canonical-header replay (even into empty R9) and lower/equal-work R9 overwrites.
    real_inc = incumbent(canonical_real_tip=True)
    real_orig = real_inc.digest()
    replay_tx = batch(real_inc, old_tip - 1, old_tip, force_start=True)
    replay_empty_before = stage_box(real_orig, canonical=False)
    replay_after = stage_box(real_orig, pending_at(old_tip, real_inc), canonical=False)
    staged("reject_canonical_replay_empty_stage", False, replay_empty_before, replay_after, replay_tx)
    replay_occ_before = stage_box(real_orig, pending_at(split, challenge), canonical=False)
    staged("reject_canonical_replay_occupied_stage", False, replay_occ_before, replay_after, replay_tx)

    # Reject forged / inflated stagedWork written to out.R9
    inflated_work = (int.from_bytes(records[split][64:96], "big") + 1).to_bytes(32, "big")
    staged("reject_forged_staged_work", False, before,
           stage_box(original, pending_at(split, challenge, work_override=inflated_work)), tx1)

    # Reject lower-work and equal-work overwrites of an occupied stage; allow strictly higher-work replacement.
    lower_tree = incumbent()
    shorter = batch(lower_tree, fork, split - 1)
    lower_staged = stage_box(original, pending_at(split - 1, lower_tree))
    staged("reject_lower_work_stage_overwrite", False, staged_box, lower_staged, shorter)
    equal_tree = incumbent()
    equal_tx = batch(equal_tree, fork, split)
    staged("reject_equal_work_stage_overwrite", False, staged_box,
           stage_box(original, pending_at(split, equal_tree)), equal_tx)
    heavier_tree = incumbent()
    heavier_tx = batch(heavier_tree, fork, split)
    replaced_heavier = stage_box(original, pending_at(split, heavier_tree))
    staged("replace_occupied_stage_higher_work", True, lower_staged, replaced_heavier, heavier_tx)

    # Continue from the lower stage through an exact work tie, then promote past old_tip.
    alt = incumbent()
    batch(alt, fork, split - 1)
    tie_tx = batch(alt, split - 1, old_tip)
    tied = stage_box(original, pending_at(old_tip, alt))
    assert alt.digest() == digest_at_60
    staged("continue_to_equal_work", True, lower_staged, tied, tie_tx)
    staged("reject_tied_promotion", False, lower_staged, stage_box(digest_at_60, canonical=False), tie_tx)
    beyond = batch(alt, old_tip, winner)
    staged("promote_after_tie", True, tied, promoted, beyond)

    # RC3: expiry is inclusive at 72 Ergo blocks and renews the stage timestamp.
    staged("reject_stage_expiry_at_71_blocks", False, staged_box,
           stage_box(original, pending_at(split - 1, lower_tree, at_height=stage_height + 71)),
           shorter, ergo_height=stage_height + 71)
    staged("allow_stage_expiry_at_72_blocks", True, staged_box,
           stage_box(original, pending_at(split - 1, lower_tree, at_height=stage_height + 72)),
           shorter, ergo_height=stage_height + 72)

    # RC3: stage six headers, append canonically while preserving R9, then
    # resume using the staged tree's max key (two updates and one insertion).
    # The incumbent has one less cumulative work unit, making the resume win.
    import copy

    canonical_tree = incumbent()
    def less_work_record(h: int) -> bytes:
        rec = records[h]
        return rec[:64] + (int.from_bytes(rec[64:96], "big") - 1).to_bytes(32, "big") + rec[96:]

    canonical_tree.update(key(old_tip), less_work_record(old_tip))
    canonical_tree.generate_proof()
    canonical_digest = canonical_tree.digest()
    resumed_tree = copy.deepcopy(canonical_tree)
    start_tx = batch(resumed_tree, fork, split)
    pending = pending_at(split, resumed_tree)
    staged_input = stage_box(canonical_digest, pending, canonical=False, work_delta=-1)
    staged("start_before_append_resume", True,
           stage_box(canonical_digest, canonical=False, work_delta=-1), staged_input, start_tx)
    canonical_tree.insert(key(winner), less_work_record(winner))
    append_proof = canonical_tree.generate_proof()
    appended = stage_box(canonical_tree.digest(), pending, height=winner, canonical=False, work_delta=-1)
    append_tx = {"0": sigma_coll_byte(hdrs_raw[winner]), "1": sigma_coll_byte(append_proof),
                 "2": sigma_coll_long([0])}
    staged("append_preserves_85_byte_stage", True, staged_input, appended, append_tx)
    resume_tx = batch(resumed_tree, split, winner)
    staged("start_append_resume_across_new_tip", True, appended,
           stage_box(resumed_tree.digest(), height=winner, canonical=False), resume_tx)

    # A target of one must return False without evaluating overflowing chainwork.
    target_one = 0x03000001
    target_input = stage_box(original)
    target_input["additionalRegisters"]["R5"] = sigma_coll_long([old_tip, target_one, info_60["n_time"]])
    target_header = bytearray(hdrs_raw[winner])
    target_header[4:36] = dsha256(b"orphan" + key(old_tip))
    target_header[72:76] = struct.pack("<I", target_one)
    # Keep the hash positive so rejection exercises the compact target guard.
    for nonce in range(100):
        target_header[76:80] = struct.pack("<I", nonce)
        if dsha256(target_header)[31] < 128:
            break
    staged("reject_target_eq_1_0x03000001", False, target_input, stage_box(original),
           {"0": sigma_coll_byte(target_header), "1": sigma_coll_byte(b""), "2": sigma_coll_long([0])})

    # Reject legacy stage encoding and invalid signed domains at the input boundary.
    for name, pending_bad in (
        ("legacy_73_byte_stage", pending[:73]),
        ("negative_stage_max_key", pending[:73] + struct.pack(">qI", -1, stage_height)),
        ("negative_stage_work", pending[:41] + b"\xff" * 32 + pending[73:]),
    ):
        staged("reject_" + name, False, stage_box(original, pending_bad), staged_box, tx1)

    def box_bytes(box: dict) -> int:
        # Exact ErgoBox serialization, including the transaction reference.
        tokens = box["assets"]
        registers = box["additionalRegisters"]
        return (len(vlq_encode(box["value"])) + len(bytes.fromhex(box["ergoTree"])) +
                len(vlq_encode(box["creationHeight"])) + len(vlq_encode(len(tokens))) +
                sum(32 + len(vlq_encode(t["amount"])) for t in tokens) +
                len(vlq_encode(len(registers))) + sum(len(bytes.fromhex(v)) for v in registers.values()) +
                32 + len(vlq_encode(box["index"])))

    sample_sizes = {"bill_two_collateral_tokens": box_bytes(v14_in),
                    "bill_67_byte_destination": box_bytes(make_v14_box(spk=b"\x00" * 67)),
                    "relay_canonical": box_bytes(before), "relay_staged": box_bytes(staged_box)}
    # Upper bound all variable-width canonical registers, ERG, height and index.
    worst = copy.deepcopy(staged_box)
    worst.update(value=(1 << 63) - 1, creationHeight=(1 << 31) - 1, index=32767)
    worst["additionalRegisters"].update({
        "R5": sigma_coll_long([(1 << 63) - 1] * 3),
        "R6": sigma_coll_long([(1 << 63) - 1] * 11),
        "R7": sigma_big_int((1 << 255) - 2),
    })
    sample_sizes["relay_staged_worst_case"] = box_bytes(worst)
    assert sample_sizes["relay_staged_worst_case"] <= 4096, sample_sizes
    assert max(sample_sizes.values()) <= 4096, sample_sizes
    serialized_checks = {}
    for label, box in (("relay_staged", staged_box), ("relay_staged_worst_case", worst)):
        ctx = make_ergo_like_context(height=stage_height, boxes_to_spend=[box], outputs=[box])
        status, response = exec_v6("{ sigmaProp(SELF.bytes.size == " + str(sample_sizes[label]) + ") }", ctx)
        value, cost, result = fmt_res(status, response)
        assert status == 200, response
        assert_sigma_prop_exact(value, expect_trivial=True)
        serialized_checks[label] = {"bytes": sample_sizes[label], "http_status": status,
                                    "result": result, "cost": cost}

    def counts(rows: list[dict]) -> dict:
        return {
            "cases_total": len(rows),
            "cases_passed": sum(c["passed"] for c in rows),
            "adversarial_rejections": sum(c["adversarial"] and c["passed"] for c in rows),
        }

    return {
        "schema": "valun-v14-btc-spv-vm-proofs/2",
        "compiler": manifest["compiler"],
        "ergo_jar_sha256": hashlib.sha256(ERGO_JAR.read_bytes()).hexdigest(),
        "tree_version": 3,
        "max_proposition_bytes": 4096,
        "sample_serialized_box_bytes": sample_sizes,
        "serialized_box_vm_checks": serialized_checks,
        "relay_staged_under_3100_bytes": sample_sizes["relay_staged_worst_case"] <= 3100,
        "settlement_fixture": "Synthetic tagged payments and relay states using historical block fields",
        "min_work_per_required_successor": str(V14_WORK_PER_SUCCESSOR),
        "relay_abi_credit": "Composes with MIT a-shannon/ergo-bitcoin-spv BitcoinHeaderRelay (108B cross-epoch authenticated AvlTree 0x07)",
        "real_bitcoin_mainnet_proof_fixture": {
            "btc_height": btc_height,
            "btc_block_hash": fx["block_hash"],
            "btc_txid": fx["txid"],
            "btc_vout": spv_pkg["target_vout"],
            "btc_value_sats": paid_sats,
            "btc_recipient_address": fx["scriptpubkey_address"],
            "retarget_cross_epoch_height": 977760,
        },
        "v14_contract": {
            "file": "v14_btc_settled_real_bill.es",
            "ergo_tree_bytes": v14_meta["ergo_tree_bytes"],
            "ergo_tree_blake2b256": v14_meta["ergo_tree_blake2b256"],
            "p2s_address": v14_meta["p2s_address"],
        },
        "v14_relay_contract": {
            "file": "v14_bitcoin_header_relay.es",
            "ergo_tree_bytes": relay_meta["ergo_tree_bytes"],
            "ergo_tree_blake2b256": relay_meta["ergo_tree_blake2b256"],
            "p2s_address": relay_meta["p2s_address"],
        },
        **counts(cases),
        "cases": cases,
        "finality": {**counts(finality_cases), "cases": finality_cases},
        "encoding": {**counts(encoding_cases), "cases": encoding_cases},
        "combined": counts(cases + finality_cases),  # Pinned original 34.
        "staged": {
            "fixture": "Synthetic eight-block incumbent suffix, recorded nine-header challenger",
            "fork_height": fork, "incumbent_height": old_tip, "promoted_height": winner,
            "batch_sizes": [split - fork, winner - split],
            "canonical_digest": original.hex(), "staged_digest": staged_digest.hex(),
            "promoted_digest": challenge.digest().hex(),
            **counts(staged_cases), "cases": staged_cases,
        },
        "all_cases": counts(cases + finality_cases + staged_cases + encoding_cases),
    }


def verify_v17_compatibility() -> int:
    """Run the unchanged V17 main; retain its receipt inside the allowed V14 file.

    The V17 verifier normally overwrites its own historical receipt. Capture only
    that output and require its package copies to be identical, keeping this task
    scoped to V14 files without changing any V17 scenario or validation.
    """
    from contracts import verify_v17_batch_btc_vm as vm

    class Capture:
        report: dict

        def write_text(self, text: str, **kwargs) -> None:
            self.report = json.loads(text)

    capture = Capture()
    original_output, original_copy = vm.PROOFS_OUT, shutil.copy2

    def identical_copy(source, destination):
        if pathlib.Path(source).read_bytes() != pathlib.Path(destination).read_bytes():
            raise ValueError(f"out-of-scope V17 package copy would change: {destination}")
        return destination

    vm.PROOFS_OUT = capture
    shutil.copy2 = identical_copy
    try:
        status = vm.main()
    finally:
        vm.PROOFS_OUT, shutil.copy2 = original_output, original_copy
    if status != 0:
        return status
    report = capture.report
    if report["cases_total"] != 33 or report["cases_passed"] != 33:
        raise ValueError("expected all 33 unchanged V17 VM scenarios")
    result = json.loads(PROOFS_OUT.read_text(encoding="utf-8"))
    result["v17_compatibility"] = {
        "verifier": "contracts/verify_v17_batch_btc_vm.py (unmodified main)",
        "verifier_sha256": hashlib.sha256(pathlib.Path(vm.__file__).read_bytes()).hexdigest(),
        "v14_ergo_tree_blake2b256": result["v14_contract"]["ergo_tree_blake2b256"],
        "ergo_jar_sha256": hashlib.sha256(ERGO_JAR.read_bytes()).hexdigest(),
        **{k: report[k] for k in ("cases_total", "cases_passed", "adversarial_rejections", "results")},
        "recovery": {k: v for k, v in report["recovery"].items() if k != "results"},
    }
    PROOFS_OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    shutil.copy2(PROOFS_OUT, PKG_DATA / PROOFS_OUT.name)
    return 0


def main() -> int:
    if "--v17-compatibility" in sys.argv:
        return verify_v17_compatibility()
    api_key_hash = blake2b256(API_KEY.encode("utf-8")).hex()
    with tempfile.TemporaryDirectory(prefix="valun-v14-vm-") as tmp:
        tmp_path = pathlib.Path(tmp)
        (tmp_path / "data").mkdir(parents=True, exist_ok=True)
        conf = tmp_path / "offline.conf"
        conf.write_text(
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
    upnpEnabled = false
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
            ["java", "-Xmx1G", "-jar", str(ERGO_JAR), "--mainnet", "-c", str(conf)],
            cwd=tmp,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 45.0
            ready = False
            while time.monotonic() < deadline:
                try:
                    code, info = http_json("GET", "/info")
                    if code == 200 and isinstance(info, dict) and info.get("appVersion") == "6.0.8":
                        ready = True
                        break
                except Exception:
                    time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo 6.0.8 offline VM failed to start", file=sys.stderr)
                return 1
            result = run_suite()
            if PROOFS_OUT.exists():
                prior = json.loads(PROOFS_OUT.read_text(encoding="utf-8")).get("v17_compatibility", {})
                # Retain prior compatibility evidence only for the same bill tree and VM.
                if (prior.get("v14_ergo_tree_blake2b256") == result["v14_contract"]["ergo_tree_blake2b256"]
                        and prior.get("ergo_jar_sha256") == result["ergo_jar_sha256"]):
                    result["v17_compatibility"] = prior
            PROOFS_OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            for fn in (
                "COMPILED_MANIFEST.json",
                "v14_btc_settled_real_bill.es",
                "v14_bitcoin_header_relay.es",
                "V14_BTC_SPV_VM_PROOFS.json",
            ):
                shutil.copy2(CONTRACTS_DIR / fn, PKG_DATA / fn)
            total = result["all_cases"]
            print(f"\nSUMMARY: {total['cases_passed']}/{total['cases_total']} V14 VM proofs passed "
                  f"({total['adversarial_rejections']} adversarial rejections)")
            return 0 if total["cases_passed"] == total["cases_total"] else 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
