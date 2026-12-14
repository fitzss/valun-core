"""Formal & Adversarial Ergo 6.0.8 Sigma v6 (`treeVersion = 3`) VM Verification for V14 Bitcoin-Settled Free-Banking Real Bill.

Boots real unmodified `ergo-6.0.8.jar` offline (127.0.0.1, zero peers), loads REAL confirmed
Bitcoin Mainnet Block #980,061 TX `e6e78b761482471dec8db1cfebae108be4aace8217cf99bd7ae408bac73db923`
(Merkle depth 13, 18,856 sats paid to `1EMn43edopBG6837YwqQ21m4jcjKJDGnaK`, paired with Block #980,061
coinbase `77a768cba3aca3eaa01db65033e5a594996efccf677d87fea6a3fd24080ee235`), constructs a real
bit-exact Scorex AvlTree(0x07, keyLen=8, valLen=96) `BitcoinHeaderRelay` dataInput (MIT ABI matching
`a-shannon/ergo-bitcoin-spv`), and executes 12 happy-path + adversarial scenarios directly inside
`/script/executeWithContext` (`treeVersion = 3`):
  1. Path 1a: REAL Bitcoin Mainnet SPV settlement (0 B proof!) unlocking rsBTC collateral
  2. Path 1b: 0.000 ERG self-funded Bitcoin SPV settlement (0 B proof!)
  3. Path 2 : 0.000 ERG gasless AI agent default claim (0 B proof!) seizing rsBTC + USE collateral
  4. Path 0 : Atomic commercial paper factoring rotating native BTC payout scriptPubKey (R4)
  5. Path 3 : Multilateral clearing / cooperative early collateral release (0 BTC L1 fee)
  6..12    : 7 adversarial exploit rejections (underpay by 1 sat, wrong BTC recipient, < minConfs,
             historical BTC replay below minBtcHeight, fake relay NFT spoof, early 0-ERG default claim,
             diverted self-funded miner fee / token burn)

Writes `contracts/V14_BTC_SPV_VM_PROOFS.json` and syncs into `valun_core/package_data/`.
"""

from __future__ import annotations

import hashlib
import json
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

from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_avl_tree,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_long,
)
from valun_core.schnorr import KeyPair

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
FIXTURE_PATH = CONTRACTS_DIR / "btc_mainnet_980061_spv_fixture.json"
PROOFS_OUT = CONTRACTS_DIR / "V14_BTC_SPV_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = 19071
P2P_PORT = 19048
API_KEY = "valun-v14-btc-spv-vm"

# Real Ergo Mainnet Collateral Token IDs
RSBTC_TOKEN_ID = "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0"
USE_TOKEN_ID = "a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669"


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def build_single_entry_scorex_avl(key8: bytes, val96: bytes) -> tuple[bytes, bytes]:
    """Build exact Scorex BatchAVL+(keyLen=8, valLen=96) 33-byte digest + serialized lookup proof for `key8`."""
    assert len(key8) == 8 and len(val96) == 96
    neg_inf = b"\x00" * 8
    pos_inf = b"\xff" * 8
    left_label = blake2b256(b"\x00" + neg_inf + (b"\x00" * 96) + key8)
    right_label = blake2b256(b"\x00" + key8 + val96 + pos_inf)
    root_label = blake2b256(b"\x01\x00" + left_label + right_label)
    digest33 = root_label + b"\x01"
    # PackTree: LABEL_PACK(3) || left_label(32) || LEAF_PACK(2) || key8 || pos_inf(8) || val96 || bal(0) || END_PACK(4) || dirs(0x00)
    proof = bytes([3]) + left_label + bytes([2]) + key8 + pos_inf + val96 + bytes([0, 4, 0])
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
    return json.dumps(val)


def fmt_res(st: int, r: dict | str) -> tuple[dict, int | None, str]:
    if st == 200 and isinstance(r, dict) and "value" in r:
        return r["value"], r.get("cost"), sigma_kind(r["value"])
    return {}, None, f"HTTP_{st}:{str(r)[:240]}"


def exec_v6(script_src: str, ctx: dict) -> tuple[int, dict | str]:
    return http_json(
        "POST",
        "/script/executeWithContext",
        {"script": script_src, "namedConstants": {}, "treeVersion": 3, "context": ctx},
    )


def run_suite() -> dict:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    fx = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    v14_meta = manifest["contracts"]["v14_btc_settled_real_bill.es"]
    v14_tree = v14_meta["ergo_tree_hex"]
    v14_src = (CONTRACTS_DIR / "v14_btc_settled_real_bill.es").read_text(encoding="utf-8")

    # Verify real Bitcoin Mainnet #980,061 Merkle proofs locally before hitting Ergo 6.0.8 VM
    btc_height = int(fx["btc_height"])
    tx_index = int(fx["tx_index"])
    target_vout = int(fx["target_vout"])
    paid_sats = int(fx["value_sats"])
    expected_spk = bytes.fromhex(fx["scriptpubkey_hex"])
    raw_header = bytes.fromhex(fx["header_hex"])
    block_hash_internal = dsha256(raw_header)
    assert block_hash_internal[::-1].hex() == fx["block_hash"]
    merkle_root_internal = raw_header[36:68]
    assert merkle_root_internal.hex() == fx["merkle_root_internal_hex"]

    stripped_tx = bytes.fromhex(fx["stripped_tx_hex"])
    cb_stripped = bytes.fromhex(fx["coinbase_stripped_hex"])
    tx_sibs_list = [bytes.fromhex(h)[::-1] for h in fx["tx_merkle_branch"]]
    cb_sibs_list = [bytes.fromhex(h)[::-1] for h in fx["coinbase_merkle_branch"]]
    assert len(tx_sibs_list) == len(cb_sibs_list) == 13

    cur_tx = dsha256(stripped_tx)
    idx_tmp = tx_index
    for sib in tx_sibs_list:
        cur_tx = dsha256(sib + cur_tx) if (idx_tmp % 2 == 1) else dsha256(cur_tx + sib)
        idx_tmp //= 2
    assert cur_tx == merkle_root_internal, "local tx Merkle verification failed"

    cur_cb = dsha256(cb_stripped)
    for sib in cb_sibs_list:
        cur_cb = dsha256(cur_cb + sib)
    assert cur_cb == merkle_root_internal, "local coinbase Merkle verification failed"

    tx_sibs_bytes = b"".join(tx_sibs_list)
    cb_packed = struct.pack(">H", len(cb_stripped)) + cb_stripped + b"".join(cb_sibs_list)

    # Build real Scorex AvlTree(0x07, keyLen=8, valLen=96) for BitcoinHeaderRelay dataInput
    key8 = struct.pack(">Q", btc_height + 1)
    cum_work32 = (1 << 80).to_bytes(32, "big")
    val96 = block_hash_internal + merkle_root_internal + cum_work32
    avl_digest33, avl_lookup_proof = build_single_entry_scorex_avl(key8, val96)
    meta_and_avl = struct.pack(">QQQ", btc_height, tx_index, target_vout) + avl_lookup_proof

    # Actors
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

    def make_relay_box(*, tip_height: int = btc_height + 5, nft_id: str = relay_nft) -> dict:
        return make_ergo_box(
            value=10_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(debtor_bank.pubkey),
            creation_height=1_937_700,
            assets=[{"tokenId": nft_id, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(block_hash_internal),
                "R5": sigma_coll_long([tip_height, 0x1702D0A3, 1796000000]),
                "R6": sigma_coll_long([1797200000]),
                "R7": sigma_coll_byte(cum_work32),
                "R8": sigma_avl_tree(avl_digest33, tree_flags=0x07, key_length=8, value_length_opt=96),
            },
            tx_id_hex="d1" * 32,
            index=0,
        )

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
            tx_id_hex="e1" * 32,
            index=0,
        )

    spv_ext = {
        "0": sigma_coll_byte(stripped_tx),
        "1": sigma_coll_byte(tx_sibs_bytes),
        "2": sigma_coll_byte(cb_packed),
        "3": sigma_coll_byte(meta_and_avl),
        "4": sigma_byte(1),
    }

    fee_box = make_ergo_box(value=1_100_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=1_937_800, index=1)
    cases: list[dict] = []

    def run_case(name: str, adversarial: bool, ctx: dict, check_fn) -> None:
        st, r = exec_v6(v14_src, ctx)
        val, cost, summary = fmt_res(st, r)
        ok = bool(st == 200 and val and check_fn(val))
        cases.append({"case": name, "adversarial": adversarial, "passed": ok, "cost": cost, "result": summary})
        print(f"[{'PASS' if ok else 'FAIL'}] {name:52s} | cost={str(cost):>6s} | {summary}")

    v14_in = make_v14_box()
    relay_ok = make_relay_box(tip_height=btc_height + 5)  # 6 confirmations!

    # 1. Happy Path 1a: REAL Bitcoin Mainnet #980,061 SPV settlement (0 B signature proof!) unlocks rsBTC+USE to Bank
    debtor_full = make_ergo_box(value=5_000_000, ergo_tree_hex=debtor_tree, creation_height=1_937_800, assets=collateral_tokens)
    run_case("v14_path1_real_btc_mainnet_980061_spv_settle_0B", False, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in], data_boxes=[relay_ok], outputs=[debtor_full], extension=spv_ext,
    ), lambda v: v.get("condition") is True)

    # 2. Happy Path 1b: 0.000 ERG self-funded Bitcoin SPV settlement (fee carved from box buffer!)
    debtor_net = make_ergo_box(value=3_900_000, ergo_tree_hex=debtor_tree, creation_height=1_937_800, assets=collateral_tokens)
    run_case("v14_path1_zero_erg_self_funded_btc_spv_settle_0B", False, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in], data_boxes=[relay_ok], outputs=[debtor_net, fee_box], extension=spv_ext,
    ), lambda v: v.get("condition") is True)

    # 3. Happy Path 2: 0.000 ERG Gasless AI Agent Default Claim (0 B proof!) seizes 100% rsBTC + USE collateral
    agent_seize = make_ergo_box(value=3_900_000, ergo_tree_hex=agent_tree, creation_height=maturity_h, assets=collateral_tokens)
    run_case("v14_path2_zero_erg_agent_default_claim_0B", False, make_ergo_like_context(
        height=maturity_h, boxes_to_spend=[v14_in], outputs=[agent_seize, fee_box], extension={"4": sigma_byte(2)},
    ), lambda v: v.get("condition") is True)

    # 4. Happy Path 0: Atomic Commercial Paper Factoring (rotates R4 BTC payout scriptPubKey to Factoring House!)
    new_btc_spk = bytes.fromhex("0014" + ("aa" * 20))  # bc1q P2WPKH 22B
    v14_factored = make_v14_box(spk=new_btc_spk, endorse_cnt=1, benef_pk=factor_house.pubkey, benef_prop_hash=factor_prop_hash)
    run_case("v14_path0_atomic_btc_real_bill_factoring", False, make_ergo_like_context(
        height=1_937_850, boxes_to_spend=[v14_in], outputs=[v14_factored], extension={"4": sigma_byte(0)},
    ), lambda v: v.get("h") == agent_benef.pubkey.hex())

    # 5. Happy Path 3: Off-Chain Multilateral Clearing / Cooperative Release (0 BTC L1 fee!)
    run_case("v14_path3_multilateral_clearing_coop_release", False, make_ergo_like_context(
        height=1_937_860, boxes_to_spend=[v14_in], outputs=[debtor_net, fee_box], extension={"4": sigma_byte(3)},
    ), lambda v: v.get("h") == agent_benef.pubkey.hex())

    # 6. Adversarial #1: Underpaid by 1 satoshi (18,856 paid vs 18,857 required) -> REJECTED
    v14_1sat_more = make_v14_box(min_sats=paid_sats + 1)
    run_case("v14_reject_btc_underpaid_by_1_satoshi", True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_1sat_more], data_boxes=[relay_ok], outputs=[debtor_full], extension=spv_ext,
    ), lambda v: v.get("condition") is False)

    # 7. Adversarial #2: Wrong Bitcoin recipient scriptPubKey -> REJECTED
    v14_wrong_spk = make_v14_box(spk=new_btc_spk)
    run_case("v14_reject_wrong_btc_recipient_spk", True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_wrong_spk], data_boxes=[relay_ok], outputs=[debtor_full], extension=spv_ext,
    ), lambda v: v.get("condition") is False)

    # 8. Adversarial #3: Insufficient Bitcoin PoW confirmations (5 < 6) -> REJECTED
    relay_5conf = make_relay_box(tip_height=btc_height + 4)
    run_case("v14_reject_insufficient_btc_confirmations", True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in], data_boxes=[relay_5conf], outputs=[debtor_full], extension=spv_ext,
    ), lambda v: v.get("condition") is False)

    # 9. Adversarial #4: Historical Bitcoin TX replay below minBtcHeight -> REJECTED
    v14_newer_floor = make_v14_box(min_btc_h=btc_height + 1)
    run_case("v14_reject_historical_btc_replay", True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_newer_floor], data_boxes=[relay_ok], outputs=[debtor_full], extension=spv_ext,
    ), lambda v: v.get("condition") is False)

    # 10. Adversarial #5: Fake BitcoinHeaderRelay NFT spoof -> REJECTED
    relay_fake = make_relay_box(tip_height=btc_height + 5, nft_id=fake_relay_nft)
    run_case("v14_reject_fake_relay_nft_spoof", True, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[v14_in], data_boxes=[relay_fake], outputs=[debtor_full], extension=spv_ext,
    ), lambda v: v.get("condition") is False)

    # 11. Adversarial #6: Early 0.000 ERG default claim before maturityH -> REJECTED
    run_case("v14_reject_early_zero_erg_default_claim", True, make_ergo_like_context(
        height=maturity_h - 1, boxes_to_spend=[v14_in], outputs=[agent_seize, fee_box], extension={"4": sigma_byte(2)},
    ), lambda v: v.get("condition") is False)

    # 12. Adversarial #7: Divert self-funded miner fee to attacker P2PK (non-canonical fee tree) -> REJECTED
    fake_fee = make_ergo_box(value=1_100_000, ergo_tree_hex=attacker_tree, creation_height=maturity_h, index=1)
    run_case("v14_reject_diverted_self_funded_fee_output", True, make_ergo_like_context(
        height=maturity_h, boxes_to_spend=[v14_in], outputs=[agent_seize, fake_fee], extension={"4": sigma_byte(2)},
    ), lambda v: v.get("condition") is False)

    passed = sum(1 for c in cases if c["passed"])
    adv_passed = sum(1 for c in cases if c["adversarial"] and c["passed"])
    return {
        "schema": "valun-v14-btc-spv-vm-proofs/1",
        "compiler": manifest["compiler"],
        "tree_version": 3,
        "relay_abi_credit": "Composes with MIT a-shannon/ergo-bitcoin-spv BitcoinHeaderRelay (CONTEXT.dataInputs(0), AvlTree 0x07)",
        "real_bitcoin_mainnet_proof_fixture": {
            "btc_height": btc_height,
            "btc_block_hash": fx["block_hash"],
            "btc_txid": fx["txid"],
            "btc_tx_index": tx_index,
            "btc_merkle_depth": len(tx_sibs_list),
            "btc_vout": target_vout,
            "btc_value_sats": paid_sats,
            "btc_recipient_address": fx["scriptpubkey_address"],
            "paired_coinbase_txid": fx["coinbase_txid"],
        },
        "v14_contract": {
            "file": "v14_btc_settled_real_bill.es",
            "ergo_tree_bytes": v14_meta["ergo_tree_bytes"],
            "ergo_tree_blake2b256": v14_meta["ergo_tree_blake2b256"],
            "p2s_address": v14_meta["p2s_address"],
        },
        "cases_total": len(cases),
        "cases_passed": passed,
        "adversarial_rejections": adv_passed,
        "cases": cases,
    }


def main() -> int:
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
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            deadline = time.monotonic() + 45.0
            ready = False
            while time.monotonic() < deadline:
                try:
                    code, _ = http_json("GET", "/info")
                    if code == 200:
                        ready = True
                        break
                except Exception:
                    time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo 6.0.8 offline VM failed to start", file=sys.stderr)
                return 1
            result = run_suite()
            PROOFS_OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            for fn in (
                "COMPILED_MANIFEST.json",
                "v14_btc_settled_real_bill.es",
                "V14_BTC_SPV_VM_PROOFS.json",
                "btc_mainnet_980061_spv_fixture.json",
            ):
                shutil.copy2(CONTRACTS_DIR / fn, PKG_DATA / fn)
            print(f"\nSUMMARY: {result['cases_passed']}/{result['cases_total']} V14 REAL BITCOIN MAINNET SPV VM proofs PASSED ({result['adversarial_rejections']} adversarial exploits rejected)")
            return 0 if result["cases_passed"] == result["cases_total"] else 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
