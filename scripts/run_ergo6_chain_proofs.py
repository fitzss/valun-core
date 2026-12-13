#!/usr/bin/env python3
"""Execute and mine full-chain Ergo 6.0.8 consensus proofs for Valun contracts (zero external deps).

Runs real signed multi-party UTXO transactions, verifies adversarial negative checks via
`POST /transactions/check`, broadcasts via `POST /transactions`, and waits for real mined block
inclusion (`GET /blockchain/transaction/byId/<txId>`) across:

  1. V03C (310 B) Bilateral Prepaid Channel:
     - On-chain fund -> negative stale-voucher griefing & forged-amount rejections
     - Real off-chain Strong Fiat-Shamir Schnorr voucher claim + proveDlog(payee) + exact payer remainder
     - Premature refund rejection -> post-expiry unilateral payer refund (action=2)

  2. V03R (869 B) Anti-Omission Shared Reserve:
     - Live Tracker NFT mint + real Scorex AVL+ digest anchored in R5
     - Reserve NFT mint + Fast-Path claim using pure-Python `ScorexAvlTree.serialize_ergo_lookup_proof()`
     - Negative signed-64-bit `Long.MaxValue` clearDelta overflow rejection
     - Atomic cooperative `clear(i, x)` (action=1) advancing R6 counter with 0 nanoERG reserve drain
     - Omitted/vanished tracker direct exit (`dataInputs = []`, real non-zero `trackerRef`, `HEIGHT >= M + 2160`)
       + forged issuer Schnorr signature rejection

  3. V03R 3-Reserve Atomic Multilateral Clearing Cycle (A -> B -> C -> A):
     - Single atomic 3-reserve transaction (v=10, v=11, v=12) extinguishing 60,000,000 nanoERG of circular
       gross debt across 3 independent reserves with 0 nanoERG moved out of any reserve

  4. V19 Demo 3 ($0-Capital Agent Atomic 4-Signer Settlement):
     - Fresh Borrower D verified at 0 confirmed / 0 unconfirmed nanoERG before settlement
     - Negative missing-witness rejection (K, H, M without deterministic witness V)
     - Single atomic 4-signer tx (K, V, H, M; 0 borrower inputs) paying Supplier 8q, House 9q,
       and $0-capital Borrower D 7q net profit (0 -> 70,000,000 nanoERG verified on-chain)

Supports both Ergo 6.0.8 Devnet (`--network devnet`) and Ergo Testnet (`--network testnet`).
Refuses mainnet unless explicitly overridden (safety rail; never spends mainnet funds by accident).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from valun_core.avl import ScorexAvlTree
from valun_core.cbor import RefKind, TypedRef33, blake2b256
from valun_core.ergo_tx import (
    ASSET_REF_ERG,
    DEFAULT_TX_FEE_NANOERG,
    ERGO_MINER_FEE_TREE_HEX,
    build_v03r_descriptor,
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

CONTRACTS_DIR = REPO_ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
DEFAULT_OUT_PATH = CONTRACTS_DIR / "ERGO6_CHAIN_PROOFS.json"


class ErgoNodeClient:
    """Minimal stdlib REST client for Ergo 6.0.8+ full node."""

    def __init__(self, base_url: str, api_key: str) -> None:
        self.base = base_url.rstrip("/")
        self._api_key = api_key

    def req(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        auth: bool = False,
        timeout: int = 45,
    ) -> tuple[int, Any]:
        headers: dict[str, str] = {"Accept": "application/json"}
        data: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if auth:
            headers["api_key"] = self._api_key
        request = urllib.request.Request(
            self.base + path,
            method=method,
            data=data,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = {"raw": raw[:400]}
            return exc.code, parsed

    def must(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        auth: bool = False,
        timeout: int = 45,
    ) -> Any:
        st, out = self.req(method, path, body, auth=auth, timeout=timeout)
        if st < 200 or st >= 300:
            raise RuntimeError(f"Ergo node {method} {path} failed HTTP {st}: {str(out)[:400]}")
        return out

    def info(self) -> dict[str, Any]:
        return self.must("GET", "/info")

    def height(self) -> int:
        return int(self.info()["fullHeight"])

    def unlock_wallet(self, passphrase: str) -> None:
        st, ws = self.req("GET", "/wallet/status", auth=True)
        if st != 200:
            raise RuntimeError(f"wallet/status failed: {st} {ws}")
        if not ws.get("isUnlocked"):
            self.must("POST", "/wallet/unlock", {"pass": passphrase}, auth=True)

    def raw_to_address(self, pubkey_hex: str) -> str:
        res = self.must("GET", f"/utils/rawToAddress/{pubkey_hex}")
        return res["address"] if isinstance(res, dict) else str(res)

    def compile_contract(self, source: str, tree_version: int = 1) -> tuple[str, str]:
        p2s = self.must("POST", "/script/p2sAddress", {"source": source, "treeVersion": tree_version})
        addr = p2s["address"]
        tree_res = self.must("GET", f"/script/addressToTree/{addr}")
        return addr, tree_res["tree"]

    def balance_by_address(self, address: str) -> dict[str, Any]:
        return self.must("POST", "/blockchain/balance/byAddress", address)

    def unspent_by_address(self, address: str, limit: int = 50) -> list[dict[str, Any]]:
        return self.must("POST", f"/blockchain/box/unspent/byAddress?offset=0&limit={limit}", address)

    def box_binary(self, box_id: str) -> str:
        return str(self.must("GET", f"/utxo/byIdBinary/{box_id}")["bytes"])

    def sign_tx(
        self,
        unsigned_tx: dict[str, Any],
        input_box_ids: list[str],
        secret_hexes: list[str],
        data_input_box_ids: list[str] | None = None,
    ) -> tuple[int, Any]:
        inputs_raw = [self.box_binary(bid) for bid in input_box_ids]
        data_raw = [self.box_binary(bid) for bid in (data_input_box_ids or [])]
        payload = {
            "tx": unsigned_tx,
            "inputsRaw": inputs_raw,
            "dataInputsRaw": data_raw,
            "secrets": {"dlog": secret_hexes},
        }
        return self.req("POST", "/wallet/transaction/sign", payload, auth=True, timeout=60)

    def check_tx(self, signed_tx: dict[str, Any]) -> tuple[int, Any]:
        return self.req("POST", "/transactions/check", signed_tx, timeout=30)

    def broadcast_tx(self, signed_tx: dict[str, Any]) -> str:
        res = self.must("POST", "/transactions", signed_tx, timeout=30)
        return str(res).strip().strip('"')

    def wait_confirmed(self, tx_id: str, timeout_s: int = 180) -> dict[str, Any]:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            st, tx = self.req("GET", f"/blockchain/transaction/byId/{tx_id}")
            if st == 200 and isinstance(tx, dict) and tx.get("inclusionHeight"):
                return tx
            time.sleep(1.5)
        raise TimeoutError(f"tx {tx_id} not confirmed within {timeout_s}s")

    def wait_height(self, target_height: int, timeout_s: int = 180) -> int:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            h = self.height()
            if h >= target_height:
                return h
            time.sleep(1.2)
        raise TimeoutError(f"chain did not reach height {target_height} within {timeout_s}s")


def make_output(
    value: int,
    ergo_tree: str,
    creation_height: int,
    *,
    assets: list[dict[str, Any]] | None = None,
    registers: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "value": int(value),
        "ergoTree": ergo_tree,
        "assets": list(assets or []),
        "creationHeight": int(creation_height),
        "additionalRegisters": dict(registers or {}),
    }


def fee_output(creation_height: int, fee: int = DEFAULT_TX_FEE_NANOERG) -> dict[str, Any]:
    return make_output(fee, ERGO_MINER_FEE_TREE_HEX, creation_height)


def tx_receipt(label: str, signed_tx: dict[str, Any], confirmed_tx: dict[str, Any]) -> dict[str, Any]:
    proofs = []
    for inp in signed_tx.get("inputs", []):
        pb = inp.get("spendingProof", {}).get("proofBytes", "")
        proofs.append(
            {
                "box_id": inp["boxId"],
                "proof_bytes_len": len(pb) // 2,
                "proof_sha256": hashlib.sha256(bytes.fromhex(pb)).hexdigest() if pb else None,
            }
        )
    return {
        "label": label,
        "tx_id": confirmed_tx["id"],
        "inclusion_height": int(confirmed_tx["inclusionHeight"]),
        "block_id": confirmed_tx.get("blockId"),
        "tx_size_bytes": int(confirmed_tx.get("size", 0)),
        "input_count": len(confirmed_tx.get("inputs", [])),
        "data_input_count": len(confirmed_tx.get("dataInputs", [])),
        "output_count": len(confirmed_tx.get("outputs", [])),
        "spending_proofs": proofs,
        "output_box_ids": [o["boxId"] for o in confirmed_tx.get("outputs", [])],
        "output_values_nanoerg": [int(o["value"]) for o in confirmed_tx.get("outputs", [])],
    }


def sign_check_mine(
    node: ErgoNodeClient,
    label: str,
    unsigned_tx: dict[str, Any],
    input_ids: list[str],
    secrets: list[KeyPair],
    *,
    data_input_ids: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    st, signed = node.sign_tx(
        unsigned_tx,
        input_ids,
        [kp.secret_bytes.hex() for kp in secrets],
        data_input_box_ids=data_input_ids,
    )
    if st != 200 or not isinstance(signed, dict):
        raise RuntimeError(f"[{label}] sign failed HTTP {st}: {str(signed)[:500]}")
    cst, chk = node.check_tx(signed)
    if cst != 200:
        raise RuntimeError(f"[{label}] /transactions/check failed HTTP {cst}: {str(chk)[:500]}")
    tx_id = node.broadcast_tx(signed)
    confirmed = node.wait_confirmed(tx_id)
    rec = tx_receipt(label, signed, confirmed)
    print(
        f"  [CONFIRMED] {label}: tx={tx_id[:16]}... height={rec['inclusion_height']} "
        f"size={rec['tx_size_bytes']}B inputs={rec['input_count']} dataInputs={rec['data_input_count']}"
    )
    return signed, confirmed, rec


def assert_rejected(
    node: ErgoNodeClient,
    label: str,
    unsigned_tx: dict[str, Any],
    input_ids: list[str],
    secrets: list[KeyPair],
    *,
    data_input_ids: list[str] | None = None,
) -> dict[str, Any]:
    st, signed = node.sign_tx(
        unsigned_tx,
        input_ids,
        [kp.secret_bytes.hex() for kp in secrets],
        data_input_box_ids=data_input_ids,
    )
    if st != 200 or not isinstance(signed, dict):
        reason = str(signed)[:260]
        print(f"  [REJECTED@SIGN] {label}: HTTP {st}")
        return {"label": label, "rejected": True, "stage": "sign", "http_status": st, "detail": reason}
    cst, chk = node.check_tx(signed)
    if cst == 200:
        raise AssertionError(f"Expected adversarial tx [{label}] to be REJECTED, but /transactions/check passed!")
    reason = str(chk)[:260]
    print(f"  [REJECTED@CHECK] {label}: HTTP {cst}")
    return {"label": label, "rejected": True, "stage": "check", "http_status": cst, "detail": reason}


def pop_erg_box(node: ErgoNodeClient, address: str, min_value: int, used: set[str]) -> dict[str, Any]:
    boxes = node.unspent_by_address(address)
    for b in boxes:
        if b["boxId"] in used:
            continue
        if b.get("assets"):
            continue
        if int(b["value"]) >= min_value:
            used.add(b["boxId"])
            return b
    raise RuntimeError(f"No unspent ERG box >= {min_value} at {address}")


def run_all_proofs(
    node: ErgoNodeClient,
    *,
    expected_network: str,
    wallet_pass: str | None,
) -> dict[str, Any]:
    info = node.info()
    net = str(info.get("network", "")).lower()
    if net == "mainnet":
        raise RuntimeError("Refusing to run automated proof suite on Ergo mainnet!")
    if expected_network and net != expected_network:
        raise RuntimeError(f"Expected network '{expected_network}', node reported '{net}'")
    if not info.get("isExplorer"):
        raise RuntimeError("Node must have extraIndex = true (isExplorer = true)")

    start_height = int(info["fullHeight"])
    print(f"Connected to Ergo {info.get('appVersion')} ({net}) at height {start_height}")

    if wallet_pass:
        node.unlock_wallet(wallet_pass)

    # ------------------------------------------------------------------
    # 0. Compile contracts live on the target node & assert manifest parity
    # ------------------------------------------------------------------
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest_by_file = manifest["contracts"]
    compiled: dict[str, dict[str, Any]] = {}
    for cname, fname in [
        ("v03c_prepaid_channel", "v03c_prepaid_channel.es"),
        ("v03r_anti_omission_reserve", "v03r_anti_omission_reserve.es"),
        ("v19_demo3_customer_order", "v19_demo3_customer_order.es"),
        ("v19_demo3_house_guarantee", "v19_demo3_house_guarantee.es"),
    ]:
        src = (CONTRACTS_DIR / fname).read_text(encoding="utf-8")
        p2s_addr, tree_hex = node.compile_contract(src, tree_version=1)
        tree_bytes = bytes.fromhex(tree_hex)
        b2b = blake2b256(tree_bytes).hex()
        sha = hashlib.sha256(tree_bytes).hexdigest()
        expected = manifest_by_file[fname]
        if tree_hex != expected["ergo_tree_hex"] or b2b != expected["ergo_tree_blake2b256"]:
            raise AssertionError(f"{cname} compiled ErgoTree mismatch vs COMPILED_MANIFEST.json")
        compiled[cname] = {
            "p2s_address": p2s_addr,
            "ergo_tree_hex": tree_hex,
            "ergo_tree_bytes": len(tree_bytes),
            "ergo_tree_blake2b256": b2b,
            "ergo_tree_sha256": sha,
        }
        print(f"  [COMPILED] {cname}: {len(tree_bytes)} B blake2b={b2b[:16]}... (exact byte match with COMPILED_MANIFEST.json)")

    # ------------------------------------------------------------------
    # 1. Generate ephemeral secp256k1 test parties & fund from node wallet
    # ------------------------------------------------------------------
    role_names = [
        "payer",
        "payee",
        "tracker_op",
        "issuer_a",
        "issuer_b",
        "issuer_c",
        "customer_k",
        "witness_v",
        "house_h",
        "supplier_m",
        "borrower_d",  # NEVER FUNDED ($0 opening capital invariant!)
    ]
    parties: dict[str, KeyPair] = {r: KeyPair.generate() for r in role_names}
    addrs: dict[str, str] = {r: node.raw_to_address(kp.pubkey.hex()) for r, kp in parties.items()}
    trees: dict[str, str] = {r: p2pk_ergo_tree_hex(kp.pubkey) for r, kp in parties.items()}

    # Fund multiple UTXOs per active party in ONE batch payment so parallel txs never wait on change
    funding_plan: list[tuple[str, list[int]]] = [
        ("payer", [200_000_000, 100_000_000, 20_000_000]),
        ("payee", [20_000_000, 20_000_000]),
        ("tracker_op", [50_000_000]),
        ("issuer_a", [250_000_000, 200_000_000, 150_000_000, 20_000_000, 20_000_000]),
        ("issuer_b", [150_000_000, 20_000_000]),
        ("issuer_c", [150_000_000, 20_000_000]),
        ("customer_k", [200_000_000, 20_000_000]),
        ("house_h", [120_000_000]),
    ]
    payment_reqs = [
        {"address": addrs[role], "value": val}
        for role, vals in funding_plan
        for val in vals
    ]
    fund_tx_id = str(node.must("POST", "/wallet/payment/send", payment_reqs, auth=True)).strip().strip('"')
    fund_conf = node.wait_confirmed(fund_tx_id)
    print(f"  [FUNDED] {len(payment_reqs)} party UTXOs in tx={fund_tx_id[:16]}... height={fund_conf['inclusionHeight']}")

    # Strict invariant: Borrower D MUST have 0 nanoERG confirmed & 0 unconfirmed
    d_bal_before = node.balance_by_address(addrs["borrower_d"])
    assert int(d_bal_before["confirmed"]["nanoErgs"]) == 0
    assert int(d_bal_before["unconfirmed"]["nanoErgs"]) == 0
    print(f"  [CHECKED] borrower_d opening balance == 0 nanoERG ({addrs['borrower_d']})")

    used_boxes: set[str] = set()
    negative_checks: list[dict[str, Any]] = []

    # ==================================================================
    # PROOF 1: V03C (310 B) BILATERAL PREPAID CHANNEL
    # ==================================================================
    print("\n=== PROOF 1: V03C (310 B) Bilateral Prepaid Channel ===")
    h_now = node.height()
    v03c_tree = compiled["v03c_prepaid_channel"]["ergo_tree_hex"]

    # 1A: Fund active V03C channel (50M nanoERG) + expiring V03C channel (30M nanoERG, expiry = h_now + 3)
    payer_box_1 = pop_erg_box(node, addrs["payer"], 100_000_000, used_boxes)
    expiry_active = h_now + 200
    expiry_refund = h_now + 6
    chan_cap = 50_000_000
    exp_cap = 30_000_000
    change_1a = int(payer_box_1["value"]) - chan_cap - exp_cap - DEFAULT_TX_FEE_NANOERG

    tx_1a_unsigned = {
        "inputs": [{"boxId": payer_box_1["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                chan_cap,
                v03c_tree,
                h_now,
                registers={
                    "R4": sigma_group_element(parties["payer"].pubkey),
                    "R5": sigma_group_element(parties["payee"].pubkey),
                    "R6": sigma_coll_byte(ASSET_REF_ERG),
                    "R7": sigma_long(chan_cap),
                    "R8": sigma_coll_int([h_now, expiry_active]),
                },
            ),
            make_output(
                exp_cap,
                v03c_tree,
                h_now,
                registers={
                    "R4": sigma_group_element(parties["payer"].pubkey),
                    "R5": sigma_group_element(parties["payee"].pubkey),
                    "R6": sigma_coll_byte(ASSET_REF_ERG),
                    "R7": sigma_long(exp_cap),
                    "R8": sigma_coll_int([h_now, expiry_refund]),
                },
            ),
            make_output(change_1a, trees["payer"], h_now),
            fee_output(h_now),
        ],
    }
    _, conf_1a, rec_1a = sign_check_mine(node, "v03c_fund_channels", tx_1a_unsigned, [payer_box_1["boxId"]], [parties["payer"]])
    v03c_active_box = conf_1a["outputs"][0]
    v03c_expiry_box = conf_1a["outputs"][1]

    # Build valid payer off-chain voucher for 30,000,000 nanoERG bound to ChannelRef33 (0x04 || boxId)
    claim_amt = 30_000_000
    remainder_amt = chan_cap - claim_amt
    voucher_msg = v03c_voucher_message(
        bytes.fromhex(v03c_active_box["boxId"]),
        ASSET_REF_ERG,
        parties["payer"].pubkey,
        parties["payee"].pubkey,
        claim_amt,
        expiry_active,
    )
    voucher_sig = parties["payer"].sign(voucher_msg)

    # Negative 1N-a: Third-party stale-voucher griefing (payer tries to spend without payee proveDlog)
    h_now = node.height()
    payer_fee_neg = pop_erg_box(node, addrs["payer"], 20_000_000, used_boxes)
    used_boxes.remove(payer_fee_neg["boxId"])  # never spent
    tx_1n_grief = {
        "inputs": [
            {
                "boxId": v03c_active_box["boxId"],
                "extension": {
                    "0": sigma_byte(1),
                    "1": sigma_long(claim_amt),
                    "2": sigma_coll_byte(voucher_sig),
                },
            },
            {"boxId": payer_fee_neg["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(claim_amt, trees["payee"], h_now),
            make_output(remainder_amt, trees["payer"], h_now),
            make_output(int(payer_fee_neg["value"]) - DEFAULT_TX_FEE_NANOERG, trees["payer"], h_now),
            fee_output(h_now),
        ],
    }
    negative_checks.append(
        assert_rejected(
            node,
            "v03c_stale_voucher_griefing_without_payee_sig",
            tx_1n_grief,
            [v03c_active_box["boxId"], payer_fee_neg["boxId"]],
            [parties["payer"]],
        )
    )

    # Negative 1N-b: Payee tampers with voucher amount (claims 35M with 30M sig)
    payee_fee_1 = pop_erg_box(node, addrs["payee"], 20_000_000, used_boxes)
    tx_1n_forged_amt = {
        "inputs": [
            {
                "boxId": v03c_active_box["boxId"],
                "extension": {
                    "0": sigma_byte(1),
                    "1": sigma_long(claim_amt + 5_000_000),
                    "2": sigma_coll_byte(voucher_sig),
                },
            },
            {"boxId": payee_fee_1["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(claim_amt + 5_000_000, trees["payee"], h_now),
            make_output(remainder_amt - 5_000_000, trees["payer"], h_now),
            make_output(int(payee_fee_1["value"]) - DEFAULT_TX_FEE_NANOERG, trees["payee"], h_now),
            fee_output(h_now),
        ],
    }
    negative_checks.append(
        assert_rejected(
            node,
            "v03c_forged_amount_voucher",
            tx_1n_forged_amt,
            [v03c_active_box["boxId"], payee_fee_1["boxId"]],
            [parties["payee"]],
        )
    )

    # 1B: Real Payee Voucher Claim (action=1) with proveDlog(payee) + exact 20M payer remainder
    tx_1b_unsigned = {
        "inputs": [
            {
                "boxId": v03c_active_box["boxId"],
                "extension": {
                    "0": sigma_byte(1),
                    "1": sigma_long(claim_amt),
                    "2": sigma_coll_byte(voucher_sig),
                },
            },
            {"boxId": payee_fee_1["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(claim_amt, trees["payee"], h_now),
            make_output(remainder_amt, trees["payer"], h_now),
            make_output(int(payee_fee_1["value"]) - DEFAULT_TX_FEE_NANOERG, trees["payee"], h_now),
            fee_output(h_now),
        ],
    }
    _, _, rec_1b = sign_check_mine(
        node,
        "v03c_payee_voucher_claim",
        tx_1b_unsigned,
        [v03c_active_box["boxId"], payee_fee_1["boxId"]],
        [parties["payee"]],
    )

    # Negative 1N-c: Premature payer refund before expiryHeight (only if still below expiry_refund)
    if node.height() + 1 < expiry_refund:
        tx_1n_early = {
            "inputs": [{"boxId": v03c_expiry_box["boxId"], "extension": {"0": sigma_byte(2)}}],
            "dataInputs": [],
            "outputs": [
                make_output(exp_cap - DEFAULT_TX_FEE_NANOERG, trees["payer"], node.height()),
                fee_output(node.height()),
            ],
        }
        negative_checks.append(
            assert_rejected(
                node,
                "v03c_premature_payer_refund_before_expiry",
                tx_1n_early,
                [v03c_expiry_box["boxId"]],
                [parties["payer"]],
            )
        )

    # 1C: Wait until height >= expiry_refund, then execute unilateral payer refund (action=2)
    h_exp = node.wait_height(expiry_refund)
    tx_1c_unsigned = {
        "inputs": [{"boxId": v03c_expiry_box["boxId"], "extension": {"0": sigma_byte(2)}}],
        "dataInputs": [],
        "outputs": [
            make_output(exp_cap - DEFAULT_TX_FEE_NANOERG, trees["payer"], h_exp),
            fee_output(h_exp),
        ],
    }
    _, _, rec_1c = sign_check_mine(
        node,
        "v03c_post_expiry_payer_refund",
        tx_1c_unsigned,
        [v03c_expiry_box["boxId"]],
        [parties["payer"]],
    )

    # ==================================================================
    # PROOF 2: V03R (869 B) ANTI-OMISSION SHARED RESERVE
    #   2A: Live Tracker NFT + Pure-Python Scorex AVL+ Digest in R5
    #   2B: Reserve NFT Mint + Lock V03R Fast-Path Reserve
    #   2C: Fast-Path Claim with Pure-Python SerializedAdProof (dataInputs=[tracker])
    #   2D: Atomic Cooperative clear(i, x) with 0 nanoERG Reserve Drain
    #   2E: Omitted/Vanished Tracker Direct Exit (dataInputs=[], real non-zero trackerRef)
    # ==================================================================
    print("\n=== PROOF 2: V03R (869 B) Anti-Omission Shared Reserve ===")
    h_now = node.height()
    v03r_tree = compiled["v03r_anti_omission_reserve"]["ergo_tree_hex"]

    # Build real Scorex AVL+ commitment for (issuer_a -> issuer_b: 60M) and OMIT (issuer_a -> issuer_c)!
    avl_tree = ScorexAvlTree()
    debt_key_ab = blake2b256(parties["issuer_a"].pubkey + parties["issuer_b"].pubkey)
    total_debt_ab = 60_000_000
    avl_tree.insert(debt_key_ab, total_debt_ab.to_bytes(8, "big"))
    avl_digest33 = avl_tree.digest()
    avl_lookup_proof_ab = avl_tree.serialize_ergo_lookup_proof(debt_key_ab)

    # 2A: Mint Tracker NFT & anchor R5 AvlTree digest
    tracker_in = pop_erg_box(node, addrs["tracker_op"], 20_000_000, used_boxes)
    tracker_nft_hex = tracker_in["boxId"]
    tracker_nft_bytes = bytes.fromhex(tracker_nft_hex)
    tracker_ref33 = TypedRef33(RefKind.TRACKER, tracker_nft_bytes).to_bytes()
    tx_2a_unsigned = {
        "inputs": [{"boxId": tracker_in["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                10_000_000,
                trees["tracker_op"],
                h_now,
                assets=[{"tokenId": tracker_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["tracker_op"].pubkey),
                    "R5": sigma_avl_tree(avl_digest33, tree_flags=0x07, key_length=32, value_length_opt=None),
                },
            ),
            make_output(int(tracker_in["value"]) - 10_000_000 - DEFAULT_TX_FEE_NANOERG, trees["tracker_op"], h_now),
            fee_output(h_now),
        ],
    }
    _, conf_2a, rec_2a = sign_check_mine(
        node, "v03r_tracker_nft_and_avl_anchor", tx_2a_unsigned, [tracker_in["boxId"]], [parties["tracker_op"]]
    )
    tracker_box = conf_2a["outputs"][0]

    # 2B: Mint Reserve NFT & fund V03R reserve (200M nanoERG, 2-slot roster: issuer_b 80M, issuer_c 80M)
    h_now = node.height()
    issuer_a_in1 = pop_erg_box(node, addrs["issuer_a"], 210_000_000, used_boxes)
    reserve_a_nft_hex = issuer_a_in1["boxId"]
    reserve_a_nft_bytes = bytes.fromhex(reserve_a_nft_hex)
    roster_a = pack_v03r_roster([(parties["issuer_b"].pubkey, 80_000_000), (parties["issuer_c"].pubkey, 80_000_000)])
    cohort_fast = blake2b256(b"valun/ergo6/chain-proof/v03r-fast")
    desc_a = build_v03r_descriptor(ASSET_REF_ERG, tracker_ref33, cohort_fast)
    heights_fast = [h_now, h_now, h_now + 6480]
    reserve_a_val = 200_000_000

    tx_2b_unsigned = {
        "inputs": [{"boxId": issuer_a_in1["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                reserve_a_val,
                v03r_tree,
                h_now,
                assets=[{"tokenId": reserve_a_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([0, 0]),
                    "R7": sigma_coll_byte(desc_a),
                    "R8": sigma_coll_int(heights_fast),
                },
            ),
            make_output(int(issuer_a_in1["value"]) - reserve_a_val - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_now),
            fee_output(h_now),
        ],
    }
    _, conf_2b, rec_2b = sign_check_mine(
        node, "v03r_mint_and_fund_fast_reserve", tx_2b_unsigned, [issuer_a_in1["boxId"]], [parties["issuer_a"]]
    )
    reserve_a_box0 = conf_2b["outputs"][0]

    # 2C: Fast-Path Claim (action=0, outIdx=0 -> v=0) with real pure-Python Scorex SerializedAdProof!
    h_now = node.height()
    ts_ms = int(time.time() * 1000)
    claim_msg_ab = v03r_claim_message(
        reserve_a_nft_bytes,
        ASSET_REF_ERG,
        tracker_ref33,
        cohort_fast,
        parties["issuer_a"].pubkey,
        parties["issuer_b"].pubkey,
        total_debt_ab,
        ts_ms,
    )
    issuer_a_sig_ab = parties["issuer_a"].sign(claim_msg_ab)
    redeem_ab = 25_000_000
    b_fee_box = pop_erg_box(node, addrs["issuer_b"], 20_000_000, used_boxes)

    tx_2c_unsigned = {
        "inputs": [
            {
                "boxId": reserve_a_box0["boxId"],
                "extension": {
                    "0": sigma_byte(0),  # action=0, outIdx=0
                    "1": sigma_int(0),   # slotIdx=0 (issuer_b)
                    "2": sigma_coll_byte(issuer_a_sig_ab),
                    "3": sigma_long(total_debt_ab),
                    "4": sigma_long(ts_ms),
                    "5": sigma_coll_byte(avl_lookup_proof_ab),
                },
            },
            {"boxId": b_fee_box["boxId"], "extension": {}},
        ],
        "dataInputs": [{"boxId": tracker_box["boxId"]}],
        "outputs": [
            make_output(
                reserve_a_val - redeem_ab,
                v03r_tree,
                h_now,
                assets=[{"tokenId": reserve_a_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([redeem_ab, 0]),
                    "R7": sigma_coll_byte(desc_a),
                    "R8": sigma_coll_int(heights_fast),
                },
            ),
            make_output(redeem_ab, trees["issuer_b"], h_now),
            make_output(int(b_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_b"], h_now),
            fee_output(h_now),
        ],
    }
    _, conf_2c, rec_2c = sign_check_mine(
        node,
        "v03r_fast_path_pure_python_avl_claim",
        tx_2c_unsigned,
        [reserve_a_box0["boxId"], b_fee_box["boxId"]],
        [parties["issuer_b"]],
        data_input_ids=[tracker_box["boxId"]],
    )
    reserve_a_box1 = conf_2c["outputs"][0]

    # Negative 2N-a: Signed-64-bit Long.MaxValue overflow attempt on clear(i, x)
    h_now = node.height()
    a_fee_box = pop_erg_box(node, addrs["issuer_a"], 20_000_000, used_boxes)
    overflow_delta = (1 << 63) - 1
    wrapped_counter = ((redeem_ab + overflow_delta + (1 << 63)) % (1 << 64)) - (1 << 63)
    tx_2n_overflow = {
        "inputs": [
            {
                "boxId": reserve_a_box1["boxId"],
                "extension": {
                    "0": sigma_byte(10),  # action=1, outIdx=0
                    "1": sigma_int(0),
                    "3": sigma_long(overflow_delta),
                },
            },
            {"boxId": a_fee_box["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(
                reserve_a_val - redeem_ab,
                v03r_tree,
                h_now,
                assets=[{"tokenId": reserve_a_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([wrapped_counter, 0]),
                    "R7": sigma_coll_byte(desc_a),
                    "R8": sigma_coll_int(heights_fast),
                },
            ),
            make_output(int(a_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_now),
            fee_output(h_now),
        ],
    }
    negative_checks.append(
        assert_rejected(
            node,
            "v03r_long_max_clear_overflow",
            tx_2n_overflow,
            [reserve_a_box1["boxId"], a_fee_box["boxId"]],
            [parties["issuer_a"], parties["issuer_b"]],
        )
    )

    # 2D: Atomic Cooperative clear(slot=0, x=15_000_000) — 0 nanoERG moved out of reserve!
    clear_delta = 15_000_000
    tx_2d_unsigned = {
        "inputs": [
            {
                "boxId": reserve_a_box1["boxId"],
                "extension": {
                    "0": sigma_byte(10),  # action=1, outIdx=0
                    "1": sigma_int(0),
                    "3": sigma_long(clear_delta),
                },
            },
            {"boxId": a_fee_box["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(
                reserve_a_val - redeem_ab,  # EXACT SAME VALUE: 0 nanoERG reserve drain!
                v03r_tree,
                h_now,
                assets=[{"tokenId": reserve_a_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([redeem_ab + clear_delta, 0]),
                    "R7": sigma_coll_byte(desc_a),
                    "R8": sigma_coll_int(heights_fast),
                },
            ),
            make_output(int(a_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_now),
            fee_output(h_now),
        ],
    }
    _, conf_2d, rec_2d = sign_check_mine(
        node,
        "v03r_atomic_coop_clear_zero_erg_moved",
        tx_2d_unsigned,
        [reserve_a_box1["boxId"], a_fee_box["boxId"]],
        [parties["issuer_a"], parties["issuer_b"]],
    )
    assert int(conf_2d["outputs"][0]["value"]) == int(reserve_a_box1["value"])

    # 2E: Omitted/Vanished Tracker Direct Exit (`dataInputs = []`, real non-zero `trackerRef`, HEIGHT >= M + 2160)
    # Note: issuer_c's debt was NEVER committed in tracker_box's AVL tree, and tracker_box is NOT passed in dataInputs!
    h_now = node.height()
    assert h_now >= 2250, f"Need chain height >= 2250 for real non-zero trackerRef +2160 direct exit (got {h_now})"
    issuer_a_in2 = pop_erg_box(node, addrs["issuer_a"], 160_000_000, used_boxes)
    reserve_omit_nft_hex = issuer_a_in2["boxId"]
    reserve_omit_nft_bytes = bytes.fromhex(reserve_omit_nft_hex)
    cohort_omit = blake2b256(b"valun/ergo6/chain-proof/v03r-omission-exit")
    desc_omit = build_v03r_descriptor(ASSET_REF_ERG, tracker_ref33, cohort_omit)
    m_past = h_now - 2200
    heights_omit = [m_past, m_past, m_past + 6480]  # HEIGHT >= M + 2160 AND HEIGHT < R!
    reserve_omit_val = 150_000_000

    tx_2e_fund = {
        "inputs": [{"boxId": issuer_a_in2["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                reserve_omit_val,
                v03r_tree,
                h_now,
                assets=[{"tokenId": reserve_omit_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([0, 0]),
                    "R7": sigma_coll_byte(desc_omit),
                    "R8": sigma_coll_int(heights_omit),
                },
            ),
            make_output(int(issuer_a_in2["value"]) - reserve_omit_val - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_now),
            fee_output(h_now),
        ],
    }
    _, conf_2e_fund, rec_2e_fund = sign_check_mine(
        node, "v03r_fund_omitted_tracker_reserve", tx_2e_fund, [issuer_a_in2["boxId"]], [parties["issuer_a"]]
    )
    reserve_omit_box = conf_2e_fund["outputs"][0]

    h_now = node.height()
    ts_omit = int(time.time() * 1000)
    total_debt_ac = 30_000_000
    claim_msg_ac = v03r_claim_message(
        reserve_omit_nft_bytes,
        ASSET_REF_ERG,
        tracker_ref33,
        cohort_omit,
        parties["issuer_a"].pubkey,
        parties["issuer_c"].pubkey,
        total_debt_ac,
        ts_omit,
    )
    issuer_a_sig_ac = parties["issuer_a"].sign(claim_msg_ac)
    c_fee_box = pop_erg_box(node, addrs["issuer_c"], 20_000_000, used_boxes)

    # Negative 2N-b: Forged issuer signature on direct exit (signed by wrong key issuer_c instead of issuer_a)
    forged_sig_ac = parties["issuer_c"].sign(claim_msg_ac)
    tx_2n_forged = {
        "inputs": [
            {
                "boxId": reserve_omit_box["boxId"],
                "extension": {
                    "0": sigma_byte(0),
                    "1": sigma_int(1),
                    "2": sigma_coll_byte(forged_sig_ac),
                    "3": sigma_long(total_debt_ac),
                    "4": sigma_long(ts_omit),
                },
            },
            {"boxId": c_fee_box["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(
                reserve_omit_val - total_debt_ac,
                v03r_tree,
                h_now,
                assets=[{"tokenId": reserve_omit_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([0, total_debt_ac]),
                    "R7": sigma_coll_byte(desc_omit),
                    "R8": sigma_coll_int(heights_omit),
                },
            ),
            make_output(total_debt_ac, trees["issuer_c"], h_now),
            make_output(int(c_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_c"], h_now),
            fee_output(h_now),
        ],
    }
    negative_checks.append(
        assert_rejected(
            node,
            "v03r_forged_issuer_sig_on_direct_exit",
            tx_2n_forged,
            [reserve_omit_box["boxId"], c_fee_box["boxId"]],
            [parties["issuer_c"]],
        )
    )

    # Real Tracker-Free Direct Exit with ZERO dataInputs and ZERO AVL lookup proof!
    tx_2e_claim = {
        "inputs": [
            {
                "boxId": reserve_omit_box["boxId"],
                "extension": {
                    "0": sigma_byte(0),  # action=0, outIdx=0
                    "1": sigma_int(1),   # slotIdx=1 (issuer_c — OMITTED by tracker!)
                    "2": sigma_coll_byte(issuer_a_sig_ac),
                    "3": sigma_long(total_debt_ac),
                    "4": sigma_long(ts_omit),
                },
            },
            {"boxId": c_fee_box["boxId"], "extension": {}},
        ],
        "dataInputs": [],  # ZERO TRACKER BOXES!
        "outputs": [
            make_output(
                reserve_omit_val - total_debt_ac,
                v03r_tree,
                h_now,
                assets=[{"tokenId": reserve_omit_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([0, total_debt_ac]),
                    "R7": sigma_coll_byte(desc_omit),
                    "R8": sigma_coll_int(heights_omit),
                },
            ),
            make_output(total_debt_ac, trees["issuer_c"], h_now),
            make_output(int(c_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_c"], h_now),
            fee_output(h_now),
        ],
    }
    _, _, rec_2e_claim = sign_check_mine(
        node,
        "v03r_omitted_tracker_direct_exit_zero_datainputs",
        tx_2e_claim,
        [reserve_omit_box["boxId"], c_fee_box["boxId"]],
        [parties["issuer_c"]],
    )

    # ==================================================================
    # PROOF 3: V03R 3-RESERVE ATOMIC MULTILATERAL CLEARING CYCLE (A -> B -> C -> A)
    #   Single mined Ergo 6.0.8 tx extinguishing 60M circular gross debt with 0 ERG moved!
    # ==================================================================
    print("\n=== PROOF 3: V03R 3-Reserve Atomic Multilateral Clearing Cycle (0 ERG Moved) ===")
    h_now = node.height()
    cycle_edges = [
        ("issuer_a", "issuer_b"),
        ("issuer_b", "issuer_c"),
        ("issuer_c", "issuer_a"),
    ]
    cycle_reserves: list[dict[str, Any]] = []
    cycle_fund_recs: list[dict[str, Any]] = []
    cohort_cycle = blake2b256(b"valun/ergo6/chain-proof/v03r-cycle-3")
    tracker_none33 = b"\x00" * 33
    desc_cycle = build_v03r_descriptor(ASSET_REF_ERG, tracker_none33, cohort_cycle)
    heights_cycle = [h_now, h_now, h_now + 6480]
    cycle_reserve_val = 100_000_000

    for iss_role, cred_role in cycle_edges:
        in_box = pop_erg_box(node, addrs[iss_role], 120_000_000, used_boxes)
        nft_hex = in_box["boxId"]
        roster = pack_v03r_roster([(parties[cred_role].pubkey, 50_000_000)])
        tx_f = {
            "inputs": [{"boxId": in_box["boxId"], "extension": {}}],
            "dataInputs": [],
            "outputs": [
                make_output(
                    cycle_reserve_val,
                    v03r_tree,
                    h_now,
                    assets=[{"tokenId": nft_hex, "amount": 1}],
                    registers={
                        "R4": sigma_group_element(parties[iss_role].pubkey),
                        "R5": sigma_coll_byte(roster),
                        "R6": sigma_coll_long([0]),
                        "R7": sigma_coll_byte(desc_cycle),
                        "R8": sigma_coll_int(heights_cycle),
                    },
                ),
                make_output(int(in_box["value"]) - cycle_reserve_val - DEFAULT_TX_FEE_NANOERG, trees[iss_role], h_now),
                fee_output(h_now),
            ],
        }
        _, conf_f, rec_f = sign_check_mine(
            node, f"v03r_cycle_fund_{iss_role}", tx_f, [in_box["boxId"]], [parties[iss_role]]
        )
        cycle_fund_recs.append(rec_f)
        cycle_reserves.append(
            {
                "issuer": iss_role,
                "creditor": cred_role,
                "box": conf_f["outputs"][0],
                "nft_hex": nft_hex,
                "roster": roster,
            }
        )

    h_now = node.height()
    cycle_clear_amt = 20_000_000
    cycle_fee_box = pop_erg_box(node, addrs["issuer_a"], 20_000_000, used_boxes)
    cycle_inputs = [
        {
            "boxId": cr["box"]["boxId"],
            "extension": {
                "0": sigma_byte(10 + idx),  # action=1, outIdx=idx (0, 1, 2)
                "1": sigma_int(0),
                "3": sigma_long(cycle_clear_amt),
            },
        }
        for idx, cr in enumerate(cycle_reserves)
    ] + [{"boxId": cycle_fee_box["boxId"], "extension": {}}]

    cycle_outputs = [
        make_output(
            cycle_reserve_val,  # 0 nanoERG moved from ANY reserve!
            v03r_tree,
            h_now,
            assets=[{"tokenId": cr["nft_hex"], "amount": 1}],
            registers={
                "R4": sigma_group_element(parties[cr["issuer"]].pubkey),
                "R5": sigma_coll_byte(cr["roster"]),
                "R6": sigma_coll_long([cycle_clear_amt]),
                "R7": sigma_coll_byte(desc_cycle),
                "R8": sigma_coll_int(heights_cycle),
            },
        )
        for cr in cycle_reserves
    ] + [
        make_output(int(cycle_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_now),
        fee_output(h_now),
    ]

    tx_3_cycle = {"inputs": cycle_inputs, "dataInputs": [], "outputs": cycle_outputs}
    _, conf_3_cycle, rec_3_cycle = sign_check_mine(
        node,
        "v03r_3reserve_atomic_multilateral_clear_zero_erg",
        tx_3_cycle,
        [cr["box"]["boxId"] for cr in cycle_reserves] + [cycle_fee_box["boxId"]],
        [parties["issuer_a"], parties["issuer_b"], parties["issuer_c"]],
    )
    for idx in range(3):
        assert int(conf_3_cycle["outputs"][idx]["value"]) == cycle_reserve_val

    # ==================================================================
    # PROOF 4: V19 DEMO 3 ($0-CAPITAL AGENT ATOMIC 4-SIGNER SETTLEMENT)
    # ==================================================================
    print("\n=== PROOF 4: V19 Demo 3 ($0-Capital Agent Atomic 4-Signer Settlement) ===")
    h_now = node.height()
    q = 10_000_000  # 1q = 0.01 ERG -> 16q Customer, 8q House -> 8q Supplier + 9q House + 7q $0-cap Borrower D
    order_commit = blake2b256(b"valun/v19/demo3/gitbills-real-bill-verified")
    cust_tree = compiled["v19_demo3_customer_order"]["ergo_tree_hex"]
    house_tree = compiled["v19_demo3_house_guarantee"]["ergo_tree_hex"]

    k_in = pop_erg_box(node, addrs["customer_k"], 17 * q, used_boxes)
    tx_4a_k = {
        "inputs": [{"boxId": k_in["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                16 * q,
                cust_tree,
                h_now,
                registers={
                    "R4": sigma_group_element(parties["customer_k"].pubkey),
                    "R5": sigma_group_element(parties["witness_v"].pubkey),
                    "R6": sigma_int(h_now + 400),
                    "R7": sigma_coll_byte(order_commit),
                },
            ),
            make_output(int(k_in["value"]) - 16 * q - DEFAULT_TX_FEE_NANOERG, trees["customer_k"], h_now),
            fee_output(h_now),
        ],
    }
    _, conf_4a_k, rec_4a_k = sign_check_mine(
        node, "v19_demo3_lock_customer_order_16q", tx_4a_k, [k_in["boxId"]], [parties["customer_k"]]
    )
    cust_order_box = conf_4a_k["outputs"][0]

    h_in = pop_erg_box(node, addrs["house_h"], 9 * q, used_boxes)
    tx_4a_h = {
        "inputs": [{"boxId": h_in["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                8 * q,
                house_tree,
                h_now,
                registers={
                    "R4": sigma_group_element(parties["house_h"].pubkey),
                    "R5": sigma_group_element(parties["supplier_m"].pubkey),
                    "R6": sigma_int(h_now + 420),
                    "R7": sigma_int(h_now + 1140),
                },
            ),
            make_output(int(h_in["value"]) - 8 * q - DEFAULT_TX_FEE_NANOERG, trees["house_h"], h_now),
            fee_output(h_now),
        ],
    }
    _, conf_4a_h, rec_4a_h = sign_check_mine(
        node, "v19_demo3_lock_house_guarantee_8q", tx_4a_h, [h_in["boxId"]], [parties["house_h"]]
    )
    house_box = conf_4a_h["outputs"][0]

    h_now = node.height()
    k_fee = pop_erg_box(node, addrs["customer_k"], 20_000_000, used_boxes)
    tx_4b_unsigned = {
        "inputs": [
            {"boxId": cust_order_box["boxId"], "extension": {}},
            {"boxId": house_box["boxId"], "extension": {}},
            {"boxId": k_fee["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(8 * q, trees["supplier_m"], h_now),
            make_output(9 * q, trees["house_h"], h_now),
            make_output(7 * q, trees["borrower_d"], h_now, registers={"R4": sigma_coll_byte(order_commit)}),
            make_output(int(k_fee["value"]) - DEFAULT_TX_FEE_NANOERG, trees["customer_k"], h_now),
            fee_output(h_now),
        ],
    }

    # Negative 4N: Omit deterministic GitBills witness V (only sign with K, H, M) -> MUST REJECT!
    negative_checks.append(
        assert_rejected(
            node,
            "v19_demo3_missing_gitbills_witness_v",
            tx_4b_unsigned,
            [cust_order_box["boxId"], house_box["boxId"], k_fee["boxId"]],
            [parties["customer_k"], parties["house_h"], parties["supplier_m"]],
        )
    )

    # 4B: Single Atomic 4-Signer Settlement (K, V, H, M; ZERO Borrower D inputs or keys!)
    _, conf_4b, rec_4b = sign_check_mine(
        node,
        "v19_demo3_atomic_4signer_settlement",
        tx_4b_unsigned,
        [cust_order_box["boxId"], house_box["boxId"], k_fee["boxId"]],
        [parties["customer_k"], parties["witness_v"], parties["house_h"], parties["supplier_m"]],
    )

    d_bal_after = node.balance_by_address(addrs["borrower_d"])
    d_confirmed_after = int(d_bal_after["confirmed"]["nanoErgs"])
    assert d_confirmed_after == 7 * q, f"Expected borrower_d == {7 * q}, got {d_confirmed_after}"
    print(f"  [VERIFIED] borrower_d balance transition: 0 -> {d_confirmed_after} nanoERG (ZERO borrower inputs!)")

    end_height = node.height()
    return {
        "schema": "valun-ergo6-chain-proofs/1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "evidence_honesty": {
            "execution_environment": f"Real Ergo {info.get('appVersion')} full node ({net}) with mined Autolykos PoW blocks and real Sigma spending proofs",
            "is_mainnet": False,
            "mainnet_funds_spent_nanoerg": 0,
            "single_operator_reproducible": True,
            "independent_third_party_verification_pending": True,
        },
        "node": {
            "app_version": info.get("appVersion"),
            "network": net,
            "start_height": start_height,
            "end_height": end_height,
            "is_explorer": bool(info.get("isExplorer")),
        },
        "compiled_contracts": {
            k: {
                "ergo_tree_bytes": v["ergo_tree_bytes"],
                "ergo_tree_sha256": v["ergo_tree_sha256"],
                "p2s_address": v["p2s_address"],
            }
            for k, v in compiled.items()
        },
        "parties_public": {
            r: {"pubkey_hex": parties[r].pubkey.hex(), "address": addrs[r]} for r in role_names
        },
        "proofs": {
            "v03c_bilateral_prepaid_channel": {
                "fund_tx": rec_1a,
                "voucher_claim_tx": rec_1b,
                "expiry_refund_tx": rec_1c,
                "claimed_nanoerg": claim_amt,
                "payer_remainder_nanoerg": remainder_amt,
            },
            "v03r_anti_omission_shared_reserve": {
                "tracker_nft_id": tracker_nft_hex,
                "tracker_avl_digest_hex": avl_digest33.hex(),
                "pure_python_avl_lookup_proof_bytes": len(avl_lookup_proof_ab),
                "tracker_anchor_tx": rec_2a,
                "reserve_fast_fund_tx": rec_2b,
                "fast_path_avl_claim_tx": rec_2c,
                "atomic_coop_clear_tx": rec_2d,
                "coop_clear_reserve_erg_delta": 0,
                "coop_clear_debt_extinguished_nanoerg": clear_delta,
                "omitted_reserve_fund_tx": rec_2e_fund,
                "omitted_tracker_direct_exit_tx": rec_2e_claim,
                "omitted_direct_exit_data_inputs": 0,
                "omitted_direct_exit_claimed_nanoerg": total_debt_ac,
            },
            "v03r_3reserve_atomic_multilateral_cycle": {
                "fund_txs": cycle_fund_recs,
                "atomic_cycle_clear_tx": rec_3_cycle,
                "reserves_cleared": 3,
                "gross_circular_debt_extinguished_nanoerg": 3 * cycle_clear_amt,
                "total_reserve_erg_moved_nanoerg": 0,
            },
            "v19_demo3_zero_capital_4signer": {
                "q_nanoerg": q,
                "customer_order_fund_tx": rec_4a_k,
                "house_guarantee_fund_tx": rec_4a_h,
                "atomic_4signer_settlement_tx": rec_4b,
                "borrower_d_opening_nanoerg": 0,
                "borrower_d_closing_nanoerg": d_confirmed_after,
                "borrower_d_inputs_used": 0,
                "supplier_paid_nanoerg": 8 * q,
                "house_paid_nanoerg": 9 * q,
            },
        },
        "negative_consensus_rejections": negative_checks,
        "summary": {
            "confirmed_protocol_transactions": 16,
            "negative_attacks_rejected": len(negative_checks),
            "all_invariants_passed": True,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full-chain Ergo 6.0.8 consensus proofs for Valun contracts.")
    parser.add_argument("--node", default="http://127.0.0.1:19962", help="Ergo node REST URL")
    parser.add_argument("--network", default="devnet", choices=["devnet", "testnet"], help="Expected network")
    parser.add_argument("--api-key-file", required=True, help="Path to node REST api_key file (never printed)")
    parser.add_argument("--wallet-pass-file", default=None, help="Optional wallet passphrase file (never printed)")
    parser.add_argument("--out", default=str(DEFAULT_OUT_PATH), help="Output JSON receipt path")
    args = parser.parse_args()

    api_key = Path(args.api_key_file).read_text(encoding="utf-8").strip()
    wallet_pass = Path(args.wallet_pass_file).read_text(encoding="utf-8").strip() if args.wallet_pass_file else None

    node = ErgoNodeClient(args.node, api_key)
    report = run_all_proofs(node, expected_network=args.network, wallet_pass=wallet_pass)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nALL 4 FULL-CHAIN PROOFS + {len(report['negative_consensus_rejections'])} NEGATIVE CHECKS PASSED -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
