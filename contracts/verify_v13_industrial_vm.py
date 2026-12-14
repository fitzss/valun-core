"""Formal & Adversarial Ergo 6.0.8 Sigma VM Verification for V13 Industrial Real-Bills & Clearing Syndicate.

Boots real production `ergo-6.0.8.jar` offline (127.0.0.1, zero peers), executes 15 happy-path
and adversarial attack scenarios inside `/script/executeWithContext` on:
  - `contracts/v13_work_escrow_bill.es` (Negotiable Proof-Gated Industrial Real Bill)
  - `contracts/v13_clearing_syndicate_pool.es` (Permissionless Multi-Agent Clearing Syndicate Pool)
and writes `contracts/V13_INDUSTRIAL_VM_PROOFS.json` + syncs `valun_core/package_data/`.
"""

from __future__ import annotations

import json
import pathlib
import shutil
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
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_long,
    sigma_long,
)
from valun_core.schnorr import KeyPair

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PROOFS_OUT = CONTRACTS_DIR / "V13_INDUSTRIAL_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = 19069
P2P_PORT = 19046
API_KEY = "valun-v13-industrial-vm"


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
    if "condition" in val:
        return f"TrivialProp({val['condition']})"
    if "h" in val and "g" in val:
        return f"ProveDlog({val['h'][:16]}...)"
    if "args" in val:
        op = val.get("op")
        k = val.get("k")
        head = f"{op}(k={k})" if k is not None else str(op)
        return f"Compound({head}; {','.join(sigma_kind(a) for a in val['args'])})"
    return json.dumps(val)


def is_false_prop(val: dict) -> bool:
    return val.get("condition") is False


def is_true_prop(val: dict) -> bool:
    return val.get("condition") is True


def has_dlog(val: dict, pk_hex: str) -> bool:
    if val.get("h") == pk_hex:
        return True
    if "args" in val:
        return any(has_dlog(a, pk_hex) for a in val["args"])
    return False


def has_threshold_3w(val: dict, w_pks: list[str]) -> bool:
    if val.get("op") == -104:
        args = val.get("args", [])
        return len(args) == len(w_pks) and all(has_dlog(val, pk) for pk in w_pks)
    if "args" in val:
        return any(has_threshold_3w(a, w_pks) for a in val["args"])
    return False


def exec_script(script_src: str, ctx: dict) -> tuple[int, dict | str]:
    return http_json(
        "POST",
        "/script/executeWithContext",
        {"script": script_src, "namedConstants": {}, "treeVersion": 1, "context": ctx},
    )


def run_suite() -> dict:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    contracts = manifest["contracts"]

    bill_tree = contracts["v13_work_escrow_bill.es"]["ergo_tree_hex"]
    pool_tree = contracts["v13_clearing_syndicate_pool.es"]["ergo_tree_hex"]
    bill_tree_hash = blake2b256(bytes.fromhex(bill_tree))
    assert bill_tree_hash.hex() == contracts["v13_work_escrow_bill.es"]["ergo_tree_blake2b256"]

    bill_src = (CONTRACTS_DIR / "v13_work_escrow_bill.es").read_text(encoding="utf-8")
    pool_src = (CONTRACTS_DIR / "v13_clearing_syndicate_pool.es").read_text(encoding="utf-8")

    buyer = KeyPair.from_seed(b"v13-buyer")
    worker = KeyPair.from_seed(b"v13-worker")
    bank = KeyPair.from_seed(b"v13-bank-hot")
    attacker = KeyPair.from_seed(b"v13-attacker")
    w1 = KeyPair.from_seed(b"v13-witness-1")
    w2 = KeyPair.from_seed(b"v13-witness-2")
    w3 = KeyPair.from_seed(b"v13-witness-3")
    witnesses99 = w1.pubkey + w2.pubkey + w3.pubkey
    pred_hash = blake2b256(b"repo:fitzss/valun-core@base:test_clamp")
    bill_id = blake2b256(b"valun-v13-real-bill-001")

    maturity = 1_940_000
    floor = 950_000_000
    face = 1_000_000_000

    def make_bill(beneficiary_pk: bytes, *, endorse_count: int = 0, value: int = face, pred: bytes = pred_hash, buyer_pk: bytes = buyer.pubkey) -> dict:
        return make_ergo_box(
            value=value,
            ergo_tree_hex=bill_tree,
            creation_height=1_937_700,
            assets=[],
            registers={
                "R4": sigma_coll_byte(buyer_pk + beneficiary_pk),
                "R5": sigma_coll_byte(witnesses99),
                "R6": sigma_coll_byte(pred),
                "R7": sigma_coll_long([maturity, floor, endorse_count]),
                "R8": sigma_coll_byte(bill_id),
            },
            tx_id_hex="a1" * 32,
            index=0,
        )

    cases: list[dict] = []

    def record(name: str, contract: str, adversarial: bool, ok: bool, cost: int | None, summary: str) -> None:
        cases.append({"case": name, "contract": contract, "adversarial": adversarial, "passed": ok, "cost": cost, "result": summary})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: cost={cost} | {summary}")

    # --- V13 WORK ESCROW BILL (8 CASES) ---
    b_in = make_bill(worker.pubkey, endorse_count=0)

    # 1. Happy Action 0: Worker factors 1.0 ERG bill to Bank for 0.985 ERG instant cash
    b_endorsed = make_bill(bank.pubkey, endorse_count=1)
    cash_out = make_ergo_box(value=985_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(worker.pubkey), creation_height=1_937_800)
    st, r = exec_script(bill_src, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[b_in], outputs=[b_endorsed, cash_out],
        extension={"0": sigma_byte(0)},
    ))
    ok = st == 200 and has_dlog(r["value"], worker.pubkey.hex())
    record("v13_bill_action0_atomic_factor_endorse", "v13_work_escrow_bill.es", False, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 2. Adversarial: Fire-sale below anti-fire-sale floor (0.50 ERG < 0.95 ERG) -> REJECTED
    low_cash = make_ergo_box(value=500_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(worker.pubkey), creation_height=1_937_800)
    st, r = exec_script(bill_src, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[b_in], outputs=[b_endorsed, low_cash],
        extension={"0": sigma_byte(0)},
    ))
    ok = st == 200 and is_false_prop(r["value"])
    record("v13_bill_reject_fire_sale_below_floor", "v13_work_escrow_bill.es", True, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 3. Adversarial: Mutate predicateHash or buyerPk during factoring -> REJECTED
    b_mutated = make_bill(bank.pubkey, endorse_count=1, pred=blake2b256(b"fake-spec"))
    st, r = exec_script(bill_src, make_ergo_like_context(
        height=1_937_800, boxes_to_spend=[b_in], outputs=[b_mutated, cash_out],
        extension={"0": sigma_byte(0)},
    ))
    ok = st == 200 and is_false_prop(r["value"])
    record("v13_bill_reject_predicate_mutation", "v13_work_escrow_bill.es", True, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 4. Happy Action 1: Permissionless 2-of-3 Sigma Threshold Settlement to current beneficiary P2PK
    w_pks = [w1.pubkey.hex(), w2.pubkey.hex(), w3.pubkey.hex()]
    payout = make_ergo_box(value=998_900_000, ergo_tree_hex=p2pk_ergo_tree_hex(bank.pubkey), creation_height=1_938_000)
    st, r = exec_script(bill_src, make_ergo_like_context(
        height=1_938_000, boxes_to_spend=[b_endorsed], outputs=[payout],
        extension={"0": sigma_byte(1)},
    ))
    ok = st == 200 and has_threshold_3w(r["value"], w_pks) and not has_dlog(r["value"], bank.pubkey.hex())
    record("v13_bill_action1_permissionless_2of3_sigma_settle", "v13_work_escrow_bill.es", False, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 5. Adversarial: Rogue witnesses try to divert payout to attacker -> MUST require beneficiary sig (cannot bypass!)
    stolen_out = make_ergo_box(value=998_900_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker.pubkey), creation_height=1_938_000)
    st, r = exec_script(bill_src, make_ergo_like_context(
        height=1_938_000, boxes_to_spend=[b_endorsed], outputs=[stolen_out],
        extension={"0": sigma_byte(1)},
    ))
    ok = st == 200 and has_threshold_3w(r["value"], w_pks) and has_dlog(r["value"], bank.pubkey.hex())
    record("v13_bill_block_witness_diversion_without_beneficiary_sig", "v13_work_escrow_bill.es", True, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 6. Happy Action 2: Unilateral buyer maturity reclaim at HEIGHT >= maturity
    reclaim_out = make_ergo_box(value=998_900_000, ergo_tree_hex=p2pk_ergo_tree_hex(buyer.pubkey), creation_height=maturity)
    st, r = exec_script(bill_src, make_ergo_like_context(
        height=maturity, boxes_to_spend=[b_in], outputs=[reclaim_out],
        extension={"0": sigma_byte(2)},
    ))
    ok = st == 200 and has_dlog(r["value"], buyer.pubkey.hex())
    record("v13_bill_action2_buyer_maturity_reclaim", "v13_work_escrow_bill.es", False, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 7. Adversarial: Buyer tries early reclaim before maturity -> REJECTED
    st, r = exec_script(bill_src, make_ergo_like_context(
        height=maturity - 1, boxes_to_spend=[b_in], outputs=[reclaim_out],
        extension={"0": sigma_byte(2)},
    ))
    ok = st == 200 and is_false_prop(r["value"])
    record("v13_bill_reject_early_buyer_rug", "v13_work_escrow_bill.es", True, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 8. Happy Action 3: Cooperative 2-of-2 close (Buyer && Beneficiary)
    st, r = exec_script(bill_src, make_ergo_like_context(
        height=1_938_000, boxes_to_spend=[b_in], outputs=[reclaim_out],
        extension={"0": sigma_byte(3)},
    ))
    ok = st == 200 and has_dlog(r["value"], buyer.pubkey.hex()) and has_dlog(r["value"], worker.pubkey.hex())
    record("v13_bill_action3_cooperative_close", "v13_work_escrow_bill.es", False, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # --- V13 CLEARING SYNDICATE POOL (7 CASES) ---
    pool_nft = blake2b256(b"valun-v13-syndicate-nft").hex()
    share_tok = blake2b256(b"valun-v13-syndicate-shares").hex()
    total_supply = 1_000_000_000_000

    def make_pool(*, erg: int, unissued: int, deployed: int, profit: int) -> dict:
        return make_ergo_box(
            value=erg,
            ergo_tree_hex=pool_tree,
            creation_height=1_937_800,
            assets=[{"tokenId": pool_nft, "amount": 1}, {"tokenId": share_tok, "amount": unissued}],
            registers={
                "R4": sigma_coll_byte(bank.pubkey),
                "R5": sigma_coll_long([total_supply, deployed, profit]),
                "R6": sigma_coll_byte(bill_tree_hash),
            },
            tx_id_hex="b2" * 32,
            index=0,
        )

    # Pool has 10.0 ERG liquid, 0 deployed, 10,000,000 shares circulating (1 share = 1,000 nanoERG)
    p_in = make_pool(erg=10_000_000_000, unissued=total_supply - 10_000_000, deployed=0, profit=0)

    # 9. Happy Action 0: Permissionless LP deposits 2.0 ERG -> receives 2,000,000 shares (zero manager sig!)
    p_dep = make_pool(erg=12_000_000_000, unissued=total_supply - 12_000_000, deployed=0, profit=0)
    st, r = exec_script(pool_src, make_ergo_like_context(
        height=1_937_900, boxes_to_spend=[p_in], outputs=[p_dep], extension={"0": sigma_byte(0)},
    ))
    ok = st == 200 and is_true_prop(r["value"])
    record("v13_pool_action0_permissionless_lp_deposit", "v13_clearing_syndicate_pool.es", False, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 10. Adversarial: LP tries to mint +1 excess share (2,000,001 shares for 2.0 ERG) -> REJECTED
    p_dep_cheat = make_pool(erg=12_000_000_000, unissued=total_supply - 12_000_001, deployed=0, profit=0)
    st, r = exec_script(pool_src, make_ergo_like_context(
        height=1_937_900, boxes_to_spend=[p_in], outputs=[p_dep_cheat], extension={"0": sigma_byte(0)},
    ))
    ok = st == 200 and is_false_prop(r["value"])
    record("v13_pool_reject_share_inflation_attack", "v13_clearing_syndicate_pool.es", True, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 11. Happy Action 1: After +1.0 ERG profit (NAV=11.0 ERG, 10M shares), LP redeems 1M shares for 1.10 ERG!
    p_prof = make_pool(erg=11_000_000_000, unissued=total_supply - 10_000_000, deployed=0, profit=1_000_000_000)
    p_red = make_pool(erg=9_900_000_000, unissued=total_supply - 9_000_000, deployed=0, profit=1_000_000_000)
    st, r = exec_script(pool_src, make_ergo_like_context(
        height=1_937_950, boxes_to_spend=[p_prof], outputs=[p_red], extension={"0": sigma_byte(1)},
    ))
    ok = st == 200 and is_true_prop(r["value"])
    record("v13_pool_action1_permissionless_profit_inclusive_redeem", "v13_clearing_syndicate_pool.es", False, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 12. Adversarial: LP tries to over-withdraw by +1 nanoERG -> REJECTED
    p_red_cheat = make_pool(erg=9_899_999_999, unissued=total_supply - 9_000_000, deployed=0, profit=1_000_000_000)
    st, r = exec_script(pool_src, make_ergo_like_context(
        height=1_937_950, boxes_to_spend=[p_prof], outputs=[p_red_cheat], extension={"0": sigma_byte(1)},
    ))
    ok = st == 200 and is_false_prop(r["value"])
    record("v13_pool_reject_over_redemption_drain", "v13_clearing_syndicate_pool.es", True, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 13. Happy Action 2: Manager deploys 0.985 ERG into pinned 1.000 ERG V13 Real Bill (150 bps positive spread!)
    p_fac = make_pool(erg=9_015_000_000, unissued=total_supply - 10_000_000, deployed=985_000_000, profit=0)
    st, r = exec_script(pool_src, make_ergo_like_context(
        height=1_937_960, boxes_to_spend=[p_in], outputs=[p_fac, b_endorsed],
        extension={"0": sigma_byte(2), "1": sigma_long(985_000_000)},
    ))
    ok = st == 200 and has_dlog(r["value"], bank.pubkey.hex())
    record("v13_pool_action2_syndicated_v13_bill_factoring", "v13_clearing_syndicate_pool.es", False, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 14. Adversarial: Compromised manager tries to deploy syndicate ERG into attacker P2PK (not pinned V13!) -> REJECTED
    fake_bill = make_ergo_box(
        value=1_000_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker.pubkey), creation_height=1_937_960,
        registers={"R4": sigma_coll_byte(buyer.pubkey + bank.pubkey)},
    )
    st, r = exec_script(pool_src, make_ergo_like_context(
        height=1_937_960, boxes_to_spend=[p_in], outputs=[p_fac, fake_bill],
        extension={"0": sigma_byte(2), "1": sigma_long(985_000_000)},
    ))
    ok = st == 200 and is_false_prop(r["value"])
    record("v13_pool_reject_rogue_manager_non_v13_drain", "v13_clearing_syndicate_pool.es", True, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    # 15. Happy Action 3: Settlement compounds 0.985 ERG principal + 0.015 ERG profit straight into pool NAV!
    p_comp = make_pool(erg=10_015_000_000, unissued=total_supply - 10_000_000, deployed=0, profit=15_000_000)
    st, r = exec_script(pool_src, make_ergo_like_context(
        height=1_938_050, boxes_to_spend=[p_fac], outputs=[p_comp],
        extension={"0": sigma_byte(3), "1": sigma_long(985_000_000), "2": sigma_long(15_000_000)},
    ))
    ok = st == 200 and has_dlog(r["value"], bank.pubkey.hex())
    record("v13_pool_action3_settlement_nav_compounding", "v13_clearing_syndicate_pool.es", False, ok, r.get("cost") if isinstance(r, dict) else None, sigma_kind(r["value"]) if isinstance(r, dict) else str(r))

    passed = sum(1 for c in cases if c["passed"])
    adv_passed = sum(1 for c in cases if c["adversarial"] and c["passed"])
    return {
        "schema": "valun-v13-industrial-vm-proofs/1",
        "compiler": manifest["compiler"],
        "cases_total": len(cases),
        "cases_passed": passed,
        "adversarial_rejections": adv_passed,
        "contracts": {
            "v13_work_escrow_bill": {
                "ergo_tree_bytes": contracts["v13_work_escrow_bill.es"]["ergo_tree_bytes"],
                "ergo_tree_blake2b256": contracts["v13_work_escrow_bill.es"]["ergo_tree_blake2b256"],
                "p2s_address": contracts["v13_work_escrow_bill.es"]["p2s_address"],
            },
            "v13_clearing_syndicate_pool": {
                "ergo_tree_bytes": contracts["v13_clearing_syndicate_pool.es"]["ergo_tree_bytes"],
                "ergo_tree_blake2b256": contracts["v13_clearing_syndicate_pool.es"]["ergo_tree_blake2b256"],
                "p2s_address": contracts["v13_clearing_syndicate_pool.es"]["p2s_address"],
            },
        },
        "cases": cases,
    }


def main() -> int:
    api_key_hash = blake2b256(API_KEY.encode("utf-8")).hex()
    with tempfile.TemporaryDirectory(prefix="valun-v13-vm-") as tmp:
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
            # Sync updated manifest, V13 sources & proof receipts into package_data
            for fn in (
                "COMPILED_MANIFEST.json",
                "v13_work_escrow_bill.es",
                "v13_clearing_syndicate_pool.es",
                "V13_INDUSTRIAL_VM_PROOFS.json",
            ):
                shutil.copy2(CONTRACTS_DIR / fn, PKG_DATA / fn)
            print(f"\nSUMMARY: {result['cases_passed']}/{result['cases_total']} V13 VM proofs PASSED ({result['adversarial_rejections']} adversarial exploits rejected)")
            return 0 if result["cases_passed"] == result["cases_total"] else 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
