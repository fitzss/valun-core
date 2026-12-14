"""Formal & Adversarial Ergo 6.0.8 Sigma VM Verification for V12 Autonomous Clearing Bank.

Boots real production `ergo-6.0.8.jar` offline (bound strictly to 127.0.0.1, zero peers),
executes 12 happy-path + adversarial attack scenarios directly inside `/script/executeWithContext`
on `v12_autonomous_bank_vault.es` and `v12_discount_claim.es`, and writes:
  - `contracts/V12_BANK_VM_PROOFS.json` (and copies to `valun_core/package_data/`)
  - `contracts/V12_MAINNET_BANK_GENESIS.json` (deterministic zero-spend genesis blueprint)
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

from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_long,
)
from valun_core.schnorr import KeyPair

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PROOFS_OUT = CONTRACTS_DIR / "V12_BANK_VM_PROOFS.json"
GENESIS_OUT = CONTRACTS_DIR / "V12_MAINNET_BANK_GENESIS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = 19067
P2P_PORT = 19044
API_KEY = "valun-v12-bank-vm"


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
        return f"Compound(op={op}; {','.join(sigma_kind(a) for a in val['args'])})"
    return json.dumps(val)


def is_false_prop(val: dict) -> bool:
    return val.get("condition") is False


def requires_dlog(val: dict, expected_pubkey_hex: str) -> bool:
    if val.get("h") == expected_pubkey_hex:
        return True
    if "args" in val:
        return any(requires_dlog(a, expected_pubkey_hex) for a in val["args"])
    return False


def exec_script(script_src: str, ctx: dict) -> tuple[int, dict | str]:
    return http_json(
        "POST",
        "/script/executeWithContext",
        {"script": script_src, "namedConstants": {}, "treeVersion": 1, "context": ctx},
    )


def run_v12_suite() -> dict:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    contracts = manifest["contracts"]

    v12_tree = contracts["v12_autonomous_bank_vault.es"]["ergo_tree_hex"]
    v12_claim_tree = contracts["v12_discount_claim.es"]["ergo_tree_hex"]
    v09_tree = contracts["v09_acceptance_vault.es"]["ergo_tree_hex"]

    v12_src = (CONTRACTS_DIR / "v12_autonomous_bank_vault.es").read_text(encoding="utf-8")
    v12_claim_src = (CONTRACTS_DIR / "v12_discount_claim.es").read_text(encoding="utf-8")

    v09_hash = blake2b256(bytes.fromhex(v09_tree))
    v12_claim_hash = blake2b256(bytes.fromhex(v12_claim_tree))
    assert v09_hash.hex() == contracts["v09_acceptance_vault.es"]["ergo_tree_blake2b256"]
    assert v12_claim_hash.hex() == contracts["v12_discount_claim.es"]["ergo_tree_blake2b256"]

    owner_cold = KeyPair.from_seed(b"valun-v12-owner-cold-hardware-key")
    bank_hot = KeyPair.from_seed(b"valun-v12-bank-hot-operational-key")
    issuer = KeyPair.from_seed(b"valun-v12-bill-issuer")
    bearer = KeyPair.from_seed(b"valun-v12-bill-bearer")
    attacker = KeyPair.from_seed(b"valun-v12-external-attacker")

    bank_nft = blake2b256(b"valun-v12-bank-singleton-nft").hex()
    bill_nft = blake2b256(b"valun-v09-bill-singleton-nft").hex()
    bill_id = blake2b256(b"valun-v12-discount-bill-1")
    avl_digest_0 = blake2b256(b"valun-avl-epoch-0")
    avl_digest_1 = blake2b256(b"valun-avl-epoch-1")

    keys66 = owner_cold.pubkey + bank_hot.pubkey
    tree_hashes64 = v09_hash + v12_claim_hash

    # Risk parameters: floor=1.0 ERG, singleCap=2.0 ERG, aggCap=5.0 ERG, minFee=50 bps, maxDrawdown=0.5 ERG
    min_floor = 1_000_000_000
    max_single = 2_000_000_000
    max_agg = 5_000_000_000
    min_fee_bps = 50
    max_drawdown = 500_000_000
    params = [min_floor, max_single, max_agg, min_fee_bps, max_drawdown]

    def make_vault_box(
        *,
        value: int,
        acct: list[int],
        digest: bytes = avl_digest_0,
        height: int = 1_500_000,
        tx_id: str = "11" * 32,
        index: int = 0,
    ) -> dict:
        return make_ergo_box(
            value=value,
            ergo_tree_hex=v12_tree,
            creation_height=height,
            assets=[{"tokenId": bank_nft, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(keys66),
                "R5": sigma_coll_byte(tree_hashes64),
                "R6": sigma_coll_long(params),
                "R7": sigma_coll_long(acct),
                "R8": sigma_coll_byte(digest),
            },
            tx_id_hex=tx_id,
            index=index,
        )

    def make_v09_box(cap_c: int, *, house_pk: bytes = bank_hot.pubkey, tree_hex: str = v09_tree) -> dict:
        return make_ergo_box(
            value=cap_c,
            ergo_tree_hex=tree_hex,
            creation_height=1_500_010,
            assets=[{"tokenId": bill_nft, "amount": 1}],
            registers={
                "R4": sigma_group_element(house_pk),
                "R5": sigma_group_element(issuer.pubkey),
                "R6": sigma_coll_byte(bytes.fromhex(p2pk_ergo_tree_hex(bearer.pubkey))),
                "R7": sigma_long(cap_c),
                "R8": sigma_coll_int([1_500_720, 1_500_800]),
            },
            tx_id_hex="22" * 32,
            index=1,
        )

    def make_discount_claim_box(face_f: int, price_p: int, maturity: int = 1_500_720, *, bank_pk: bytes = bank_hot.pubkey) -> dict:
        return make_ergo_box(
            value=1_000_000,
            ergo_tree_hex=v12_claim_tree,
            creation_height=1_500_010,
            assets=[],
            registers={
                "R4": sigma_group_element(bank_pk),
                "R5": sigma_group_element(issuer.pubkey),
                "R6": sigma_coll_long([face_f, price_p, maturity]),
                "R7": sigma_coll_byte(bill_id),
            },
            tx_id_hex="33" * 32,
            index=1,
        )

    fee_box = make_ergo_box(value=1_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=1_500_010, index=2)
    cases: list[dict] = []

    def check(name: str, category: str, script: str, ctx: dict, assert_fn, desc: str) -> None:
        code, res = exec_script(script, ctx)
        if code != 200 or not isinstance(res, dict):
            raise AssertionError(f"VM_HTTP_FAIL {name}: HTTP {code} -> {res}")
        val = res["value"]
        cost = int(res["cost"])
        ok = bool(assert_fn(val, cost))
        cases.append({
            "case": name,
            "category": category,
            "passed": ok,
            "cost": cost,
            "sigma_result": sigma_kind(val),
            "description": desc,
        })
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] {name:46s} | cost={cost:6d} | {sigma_kind(val)}")
        if not ok:
            raise AssertionError(f"V12 VM assertion failed for {name}: {res}")

    # ── CASE 1: Action 0 Happy Path — Underwrite 1.0 ERG V09 BillVault + collect 95 bps fee (9,500,000 nanoERG)
    vault_start = make_vault_box(value=10_000_000_000, acct=[0, 0, 0, 0])
    cap_c = 1_000_000_000
    fee_95bps = 9_500_000
    vault_after_a0 = make_vault_box(
        value=10_000_000_000 - cap_c + fee_95bps,
        acct=[cap_c, fee_95bps, 0, 0],
        digest=avl_digest_1,
        height=1_500_010,
    )
    check(
        "v12_action0_underwrite_v09_and_collect_fee",
        "happy_path",
        v12_src,
        make_ergo_like_context(
            height=1_500_010,
            boxes_to_spend=[vault_start],
            outputs=[vault_after_a0, make_v09_box(cap_c), fee_box],
            extension={"0": sigma_byte(0), "1": sigma_long(fee_95bps)},
        ),
        lambda v, c: requires_dlog(v, bank_hot.pubkey.hex()),
        "Underwrites 1.0 ERG V09 BillVault and enforces 95 bps fee compounding into R7(1).",
    )

    # ── CASE 2: Adversarial Attack — Compromised bankHotPk tries to divert 1.0 ERG to its own P2PK instead of V09
    steal_out = make_ergo_box(
        value=cap_c,
        ergo_tree_hex=p2pk_ergo_tree_hex(attacker.pubkey),
        creation_height=1_500_010,
        registers={
            "R4": sigma_group_element(bank_hot.pubkey),
            "R5": sigma_group_element(issuer.pubkey),
            "R6": sigma_coll_byte(bytes.fromhex(p2pk_ergo_tree_hex(attacker.pubkey))),
            "R7": sigma_long(cap_c),
        },
        index=1,
    )
    check(
        "v12_attack_hot_key_divert_to_p2pk_rejected",
        "adversarial_rejection",
        v12_src,
        make_ergo_like_context(
            height=1_500_010,
            boxes_to_spend=[vault_start],
            outputs=[vault_after_a0, steal_out, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_long(fee_95bps)},
        ),
        lambda v, c: is_false_prop(v),
        "Compromised hot key cannot divert vault ERG to non-V09 P2PK output (R5 tree hash check rejects).",
    )

    # ── CASE 3: Adversarial Attack — Compromised bankHotPk tries to exceed maxSingleBillCap (2.5 ERG > 2.0 ERG)
    oversize_cap = 2_500_000_000
    oversize_fee = 25_000_000
    vault_oversize = make_vault_box(
        value=10_000_000_000 - oversize_cap + oversize_fee,
        acct=[oversize_cap, oversize_fee, 0, 0],
        height=1_500_010,
    )
    check(
        "v12_attack_exceed_single_bill_cap_rejected",
        "adversarial_rejection",
        v12_src,
        make_ergo_like_context(
            height=1_500_010,
            boxes_to_spend=[vault_start],
            outputs=[vault_oversize, make_v09_box(oversize_cap), fee_box],
            extension={"0": sigma_byte(0), "1": sigma_long(oversize_fee)},
        ),
        lambda v, c: is_false_prop(v),
        "L1 consensus rejects single bill cap above R6(1) maxSingleBillCap.",
    )

    # ── CASE 4: Adversarial Attack — Compromised bankHotPk tries to waive underwriting fee (< 50 bps floor)
    zero_fee = 1_000_000  # 10 bps < 50 bps minFeeBps (5,000,000)
    vault_lowfee = make_vault_box(
        value=10_000_000_000 - cap_c + zero_fee,
        acct=[cap_c, zero_fee, 0, 0],
        height=1_500_010,
    )
    check(
        "v12_attack_sub_floor_fee_waiver_rejected",
        "adversarial_rejection",
        v12_src,
        make_ergo_like_context(
            height=1_500_010,
            boxes_to_spend=[vault_start],
            outputs=[vault_lowfee, make_v09_box(cap_c), fee_box],
            extension={"0": sigma_byte(0), "1": sigma_long(zero_fee)},
        ),
        lambda v, c: is_false_prop(v),
        "L1 consensus rejects fee below ceil(C * minFeeBps / 10000).",
    )

    # ── CASE 5: Adversarial Attack — Compromised bankHotPk tries to drain vault below minReserveFloor
    vault_thin = make_vault_box(value=1_500_000_000, acct=[0, 0, 0, 0])
    vault_below_floor = make_vault_box(
        value=1_500_000_000 - cap_c + fee_95bps,  # 0.5095 ERG < 1.0 ERG minReserveFloor
        acct=[cap_c, fee_95bps, 0, 0],
        height=1_500_010,
    )
    check(
        "v12_attack_breach_min_reserve_floor_rejected",
        "adversarial_rejection",
        v12_src,
        make_ergo_like_context(
            height=1_500_010,
            boxes_to_spend=[vault_thin],
            outputs=[vault_below_floor, make_v09_box(cap_c), fee_box],
            extension={"0": sigma_byte(0), "1": sigma_long(fee_95bps)},
        ),
        lambda v, c: is_false_prop(v),
        "L1 consensus rejects transition breaching R6(0) minReserveFloor.",
    )

    # ── CASE 6: Action 1 Happy Path — Settle & Compound (V09 returns 1.0 ERG + 25M discount profit -> vault grows!)
    settling_box = make_v09_box(cap_c)
    vault_before_settle = make_vault_box(value=9_009_500_000, acct=[cap_c, fee_95bps, 0, 0])
    profit_25m = 25_000_000
    vault_after_settle = make_vault_box(
        value=9_009_500_000 + cap_c + profit_25m,
        acct=[0, fee_95bps + profit_25m, 0, 1],
        digest=avl_digest_1,
        height=1_500_020,
    )
    check(
        "v12_action1_settle_and_compound_profit",
        "happy_path",
        v12_src,
        make_ergo_like_context(
            height=1_500_020,
            boxes_to_spend=[vault_before_settle, settling_box],
            outputs=[vault_after_settle, fee_box],
            extension={"0": sigma_byte(1), "1": sigma_long(cap_c), "2": sigma_long(profit_25m), "3": sigma_long(0)},
        ),
        lambda v, c: requires_dlog(v, bank_hot.pubkey.hex()),
        "Recycles 1.0 ERG principal + compounds 25M profit into Bank Vault and increments totalDealsSettled.",
    )

    # ── CASE 7: Action 2 Happy Path — Secondary Discount Desk buys 1.0 ERG bill for 0.975 ERG (250 bps spread!)
    face_f = 1_000_000_000
    price_p = 975_000_000
    vault_after_a2 = make_vault_box(
        value=10_000_000_000 - price_p,
        acct=[price_p, 0, 0, 0],
        digest=avl_digest_1,
        height=1_500_015,
    )
    seller_payout = make_ergo_box(value=price_p - 1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(bearer.pubkey), creation_height=1_500_015, index=2)
    check(
        "v12_action2_secondary_discount_desk_purchase",
        "happy_path",
        v12_src,
        make_ergo_like_context(
            height=1_500_015,
            boxes_to_spend=[vault_start],
            outputs=[vault_after_a2, make_discount_claim_box(face_f, price_p), seller_payout, fee_box],
            extension={"0": sigma_byte(2), "1": sigma_long(price_p), "2": sigma_long(face_f)},
        ),
        lambda v, c: requires_dlog(v, bank_hot.pubkey.hex()),
        "Secondary discount purchase locks V12 DiscountClaim bound to bankHotPk with 250 bps spread >= 50 bps floor.",
    )

    # ── CASE 8: Adversarial Attack — Circuit Breaker Tripped (cumulativeLosses == maxDrawdownCap) halts Action 0 & 2!
    vault_halted = make_vault_box(value=9_500_000_000, acct=[0, fee_95bps, max_drawdown, 3])
    vault_halted_next = make_vault_box(
        value=9_500_000_000 - price_p,
        acct=[price_p, fee_95bps, max_drawdown, 3],
        height=1_500_030,
    )
    check(
        "v12_attack_circuit_breaker_halts_new_risk",
        "adversarial_rejection",
        v12_src,
        make_ergo_like_context(
            height=1_500_030,
            boxes_to_spend=[vault_halted],
            outputs=[vault_halted_next, make_discount_claim_box(face_f, price_p), fee_box],
            extension={"0": sigma_byte(2), "1": sigma_long(price_p), "2": sigma_long(face_f)},
        ),
        lambda v, c: is_false_prop(v),
        "On-chain drawdown circuit breaker (R7(2) >= R6(4)) cryptographically halts new underwriting/discounting.",
    )

    # ── CASE 9: Action 1 Runoff Still Works While Circuit Breaker Is Halted!
    vault_halted_active = make_vault_box(value=8_500_000_000, acct=[cap_c, fee_95bps, max_drawdown, 3])
    vault_halted_runoff = make_vault_box(
        value=9_500_000_000,
        acct=[0, fee_95bps, max_drawdown, 4],
        height=1_500_035,
    )
    check(
        "v12_action1_runoff_allowed_when_breaker_halted",
        "happy_path",
        v12_src,
        make_ergo_like_context(
            height=1_500_035,
            boxes_to_spend=[vault_halted_active, settling_box],
            outputs=[vault_halted_runoff, fee_box],
            extension={"0": sigma_byte(1), "1": sigma_long(cap_c), "2": sigma_long(0), "3": sigma_long(0)},
        ),
        lambda v, c: requires_dlog(v, bank_hot.pubkey.hex()),
        "Existing bills still settle cleanly back into reserves during circuit-breaker runoff.",
    )

    # ── CASE 10: Action 3 Happy Path — Multilateral Clearing Toll (600,000 nanoERG = 10 bps on 60M) + AVL Anchor
    toll = 600_000
    vault_after_a3 = make_vault_box(
        value=10_000_000_000 + toll,
        acct=[0, toll, 0, 3],
        digest=avl_digest_1,
        height=1_500_040,
    )
    check(
        "v12_action3_clearing_toll_and_avl_anchor",
        "happy_path",
        v12_src,
        make_ergo_like_context(
            height=1_500_040,
            boxes_to_spend=[vault_start],
            outputs=[vault_after_a3, fee_box],
            extension={"0": sigma_byte(3), "1": sigma_long(toll), "2": sigma_long(3)},
        ),
        lambda v, c: requires_dlog(v, bank_hot.pubkey.hex()),
        "Deposits 10 bps multilateral clearing toll directly into Bank Vault and commits fresh 32B AVL+ digest in R8.",
    )

    # ── CASE 11: Action 4 Sovereign Cold-Key Control — Strictly Requires Owner Cold Key (NEVER bankHotPk!)
    owner_sweep = make_ergo_box(value=9_999_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(owner_cold.pubkey), creation_height=1_500_050, index=0)
    check(
        "v12_action4_owner_cold_key_only_control",
        "happy_path",
        v12_src,
        make_ergo_like_context(
            height=1_500_050,
            boxes_to_spend=[vault_start],
            outputs=[owner_sweep, fee_box],
            extension={"0": sigma_byte(4)},
        ),
        lambda v, c: requires_dlog(v, owner_cold.pubkey.hex()) and not requires_dlog(v, bank_hot.pubkey.hex()),
        "Action 4 treasury sweep resolves exclusively to ProveDlog(ownerColdPk); bankHotPk cannot execute it.",
    )

    # ── CASE 12: V12 DiscountClaim Permissionless Issuer Maturity Repayment (>= faceF to bankHotPk)
    claim_in = make_discount_claim_box(face_f, price_p, maturity=1_500_720)
    repay_out = make_ergo_box(value=face_f, ergo_tree_hex=p2pk_ergo_tree_hex(bank_hot.pubkey), creation_height=1_500_700, index=0)
    check(
        "v12_discount_claim_permissionless_maturity_repay",
        "happy_path",
        v12_claim_src,
        make_ergo_like_context(
            height=1_500_700,
            boxes_to_spend=[claim_in],
            outputs=[repay_out, fee_box],
        ),
        lambda v, c: v.get("condition") is True or requires_dlog(v, bank_hot.pubkey.hex()),
        "Issuer can permissionlessly repay full faceF directly to bankHotPk at/before maturityHeight.",
    )

    # Build deterministic zero-spend Mainnet Genesis staging bundle (requires explicit ownerColdPk funding)
    genesis_bundle = {
        "schema": "valun-v12-mainnet-bank-genesis/1",
        "status": "STAGED_AWAITING_OWNER_COLD_KEY_FUNDING",
        "mainnet_funds_spent_nanoerg": 0,
        "compiler": manifest["compiler"],
        "contracts": {
            "v12_autonomous_bank_vault": {
                "p2s_address": contracts["v12_autonomous_bank_vault.es"]["p2s_address"],
                "ergo_tree_bytes": contracts["v12_autonomous_bank_vault.es"]["ergo_tree_bytes"],
                "ergo_tree_blake2b256": contracts["v12_autonomous_bank_vault.es"]["ergo_tree_blake2b256"],
            },
            "v12_discount_claim": {
                "p2s_address": contracts["v12_discount_claim.es"]["p2s_address"],
                "ergo_tree_bytes": contracts["v12_discount_claim.es"]["ergo_tree_bytes"],
                "ergo_tree_blake2b256": contracts["v12_discount_claim.es"]["ergo_tree_blake2b256"],
            },
            "v09_acceptance_vault": {
                "p2s_address": contracts["v09_acceptance_vault.es"]["p2s_address"],
                "ergo_tree_bytes": contracts["v09_acceptance_vault.es"]["ergo_tree_bytes"],
                "ergo_tree_blake2b256": contracts["v09_acceptance_vault.es"]["ergo_tree_blake2b256"],
            },
        },
        "recommended_genesis_risk_params": {
            "min_reserve_floor_nanoerg": min_floor,
            "max_single_bill_cap_nanoerg": max_single,
            "max_aggregate_exposure_nanoerg": max_agg,
            "min_fee_bps": min_fee_bps,
            "max_drawdown_cap_nanoerg": max_drawdown,
        },
        "pinned_r5_tree_hashes_hex": tree_hashes64.hex(),
        "security_guarantees": [
            "Two-key separation: hot bank server key CANNOT withdraw principal or sweep profits (Action 4 = ownerColdPk only).",
            "R5 blake2b256 covenant pinning: hot key can ONLY move reserve into canonical V09 BillVault or V12 DiscountClaim.",
            "On-chain revenue floor: L1 consensus rejects any underwriting or discount purchase below minFeeBps.",
            "On-chain drawdown circuit breaker: cumulativeLosses >= maxDrawdownCap cryptographically halts new exposure while keeping runoff open.",
        ],
    }

    return {
        "schema": "valun-v12-bank-vm-proofs/1",
        "compiler": manifest["compiler"],
        "cases_total": len(cases),
        "cases_passed": sum(1 for c in cases if c["passed"]),
        "adversarial_rejections": sum(1 for c in cases if c["category"] == "adversarial_rejection" and c["passed"]),
        "v12_vault_ergo_tree_bytes": contracts["v12_autonomous_bank_vault.es"]["ergo_tree_bytes"],
        "v12_claim_ergo_tree_bytes": contracts["v12_discount_claim.es"]["ergo_tree_bytes"],
        "cases": cases,
        "genesis_bundle": genesis_bundle,
    }


def main() -> int:
    if not ERGO_JAR.exists():
        print(f"ERROR: Ergo jar not found at {ERGO_JAR}", file=sys.stderr)
        return 2

    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-v12-vm-") as tmp:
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
                if proc.poll() is not None:
                    print(proc.stdout.read()[-1500:] if proc.stdout else "", file=sys.stderr)
                    return 1
                try:
                    code, info = http_json("GET", "/info")
                    if code == 200 and isinstance(info, dict):
                        ready = True
                        print(f"Ergo {info.get('appVersion', '6.0.8')} offline Sigma VM ready. Running 12 V12 Bank proofs...")
                        break
                except Exception:
                    time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo VM timed out", file=sys.stderr)
                return 1

            report = run_v12_suite()
            genesis = report.pop("genesis_bundle")
            PROOFS_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            GENESIS_OUT.write_text(json.dumps(genesis, indent=2) + "\n", encoding="utf-8")
            PKG_DATA.mkdir(parents=True, exist_ok=True)
            (PKG_DATA / "COMPILED_MANIFEST.json").write_bytes(MANIFEST_PATH.read_bytes())
            (PKG_DATA / "V12_BANK_VM_PROOFS.json").write_bytes(PROOFS_OUT.read_bytes())
            (PKG_DATA / "v12_autonomous_bank_vault.es").write_bytes((CONTRACTS_DIR / "v12_autonomous_bank_vault.es").read_bytes())
            (PKG_DATA / "v12_discount_claim.es").write_bytes((CONTRACTS_DIR / "v12_discount_claim.es").read_bytes())
            print(
                f"\n✓ V12 Autonomous Clearing Bank VM Verification: {report['cases_passed']}/{report['cases_total']} PASSED "
                f"({report['adversarial_rejections']} adversarial exploits rejected by Ergo 6.0.8 L1 consensus!)"
            )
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
