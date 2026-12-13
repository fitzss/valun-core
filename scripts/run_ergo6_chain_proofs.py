#!/usr/bin/env python3
"""Execute and confirm full-chain Ergo consensus proofs for Valun contracts (zero external deps).

Batches all 16 protocol transactions + 5 adversarial consensus rejections into 4 block rounds so the
entire suite completes in ~4 blocks (~4-8 minutes on live public Ergo Testnet, ~25 seconds on devnet),
and optionally cross-verifies every confirmed txId on an independent third-party public Ergo node.

Proofs confirmed on-chain:
  1. V03C (310 B) Bilateral Prepaid Channel:
     - Fund active & expiring channels -> reject stale-voucher griefing & forged amount
     - Payee Strong Fiat-Shamir Schnorr voucher claim + proveDlog(payee) + exact payer remainder
     - Post-expiry unilateral payer refund (action=2)
  2. V03R (869 B) Anti-Omission Shared Reserve:
     - Tracker NFT mint + real pure-Python Scorex AVL+ digest anchored in R5
     - Reserve NFT mint + Fast-Path claim using pure-Python `ScorexAvlTree.serialize_ergo_lookup_proof()`
     - Signed-64-bit `Long.MaxValue` clearDelta overflow rejection
     - Atomic cooperative `clear(i, x)` (action=1) with 0 nanoERG reserve drain
     - Omitted/vanished tracker direct exit (`dataInputs = []`, real non-zero `trackerRef`, `HEIGHT >= M + 2160`)
       + forged issuer Schnorr signature rejection
  3. V03R 3-Reserve Atomic Multilateral Clearing Cycle (A -> B -> C -> A):
     - Single atomic 3-reserve transaction (v=10, 11, 12) extinguishing 60,000,000 nanoERG circular gross
       debt across 3 independent reserves with 0 nanoERG moved out of any reserve
  4. V19 Demo 3 ($0-Capital Agent Atomic 4-Signer Settlement):
     - Fresh Borrower D verified at 0 nanoERG before settlement
     - Missing GitBills witness V rejection
     - Single atomic 4-signer tx (K, V, H, M; 0 borrower inputs) paying Supplier 8q, House 9q,
       and $0-capital Borrower D 7q (0 -> 70,000,000 nanoERG verified on-chain)

Refuses Ergo mainnet unconditionally (safety rail).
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
    """Minimal stdlib REST client for Ergo 6.x full node."""

    def __init__(self, base_url: str, api_key: str = "") -> None:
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
        if auth and self._api_key:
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

    def wait_confirmed_batch(
        self,
        pending: list[tuple[str, str, dict[str, Any]]],
        *,
        timeout_s: int = 900,
        poll_s: float = 3.0,
    ) -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
        """Wait for a batch of (label, tx_id, signed_tx) to confirm on-chain."""
        remaining = {label: (tx_id, signed_tx) for label, tx_id, signed_tx in pending}
        done: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        deadline = time.time() + timeout_s
        last_log = 0.0
        while remaining and time.time() < deadline:
            for label in list(remaining.keys()):
                tx_id, signed_tx = remaining[label]
                st, tx = self.req("GET", f"/blockchain/transaction/byId/{tx_id}")
                if st == 200 and isinstance(tx, dict) and tx.get("inclusionHeight"):
                    done[label] = (signed_tx, tx)
                    del remaining[label]
                    print(
                        f"  [CONFIRMED] {label}: tx={tx_id} height={tx['inclusionHeight']} "
                        f"size={tx.get('size', 0)}B",
                        flush=True,
                    )
            if remaining:
                now = time.time()
                if now - last_log >= 20.0:
                    print(
                        f"  ... waiting for {len(remaining)} tx(s) at tip height {self.height()} "
                        f"({', '.join(remaining.keys())})",
                        flush=True,
                    )
                    last_log = now
                time.sleep(poll_s)
        if remaining:
            raise TimeoutError(f"Timed out waiting for txs: {list(remaining.keys())}")
        return done

    def wait_height(self, target_height: int, *, timeout_s: int = 900, poll_s: float = 3.0) -> int:
        deadline = time.time() + timeout_s
        last_log = 0.0
        while time.time() < deadline:
            h = self.height()
            if h >= target_height:
                return h
            now = time.time()
            if now - last_log >= 20.0:
                print(f"  ... waiting for height >= {target_height} (current {h})", flush=True)
                last_log = now
            time.sleep(poll_s)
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


def tx_receipt(
    label: str,
    signed_tx: dict[str, Any],
    confirmed_tx: dict[str, Any],
    *,
    explorer_ui_base: str | None = None,
    peer_verify_base: str | None = None,
) -> dict[str, Any]:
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
    tx_id = confirmed_tx["id"]
    rec: dict[str, Any] = {
        "label": label,
        "tx_id": tx_id,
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
    if explorer_ui_base:
        rec["explorer_url"] = f"{explorer_ui_base.rstrip('/')}/en/transactions/{tx_id}"
    if peer_verify_base:
        rec["public_node_tx_url"] = f"{peer_verify_base.rstrip('/')}/blockchain/transaction/byId/{tx_id}"
    return rec


def sign_check_broadcast(
    node: ErgoNodeClient,
    label: str,
    unsigned_tx: dict[str, Any],
    input_ids: list[str],
    secrets: list[KeyPair],
    *,
    data_input_ids: list[str] | None = None,
    relay_peer: ErgoNodeClient | None = None,
) -> tuple[str, str, dict[str, Any]]:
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
    if relay_peer is not None:
        # Best-effort relay to public peer node for fast network-wide mempool propagation
        relay_peer.req("POST", "/transactions", signed, timeout=15)
    print(f"  [BROADCAST] {label}: tx={tx_id}", flush=True)
    return (label, tx_id, signed)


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
        print(f"  [REJECTED@SIGN] {label}: HTTP {st}", flush=True)
        return {"label": label, "rejected": True, "stage": "sign", "http_status": st, "detail": reason}
    cst, chk = node.check_tx(signed)
    if cst == 200:
        raise AssertionError(f"Expected adversarial tx [{label}] to be REJECTED, but /transactions/check passed!")
    reason = str(chk)[:260]
    print(f"  [REJECTED@CHECK] {label}: HTTP {cst}", flush=True)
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
    verify_peer_url: str | None = None,
    timeout_s: int = 900,
) -> dict[str, Any]:
    info = node.info()
    net = str(info.get("network", "")).lower()
    if net == "mainnet":
        raise RuntimeError("Refusing to run automated proof suite on Ergo mainnet!")
    if expected_network and net != expected_network:
        raise RuntimeError(f"Expected network '{expected_network}', node reported '{net}'")
    if not info.get("isExplorer"):
        raise RuntimeError("Node must have extraIndex = true (isExplorer = true)")

    peer_node = ErgoNodeClient(verify_peer_url) if verify_peer_url else None
    explorer_ui = "https://testnet.ergoplatform.com" if net == "testnet" else None
    poll_s = 4.0 if net == "testnet" else 1.5

    start_height = int(info["fullHeight"])
    print(f"Connected to Ergo {info.get('appVersion')} ({net}) at height {start_height}", flush=True)

    if wallet_pass:
        node.unlock_wallet(wallet_pass)

    # 0. Compile contracts live & verify exact parity with COMPILED_MANIFEST.json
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
        print(f"  [COMPILED] {cname}: {len(tree_bytes)} B blake2b={b2b[:16]}... (exact byte match)", flush=True)

    # 1. Generate fresh ephemeral parties & fund disjoint UTXOs in Round 1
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

    print("\n=== ROUND 1 / 4: Funding Fresh Ephemeral Party UTXOs ===", flush=True)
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
    payment_reqs = [{"address": addrs[role], "value": val} for role, vals in funding_plan for val in vals]
    fund_tx_id = str(node.must("POST", "/wallet/payment/send", payment_reqs, auth=True)).strip().strip('"')
    print(f"  [BROADCAST] party_funding ({len(payment_reqs)} UTXOs): tx={fund_tx_id}", flush=True)
    node.wait_confirmed_batch([("party_funding", fund_tx_id, {})], timeout_s=timeout_s, poll_s=poll_s)

    d_bal_before = node.balance_by_address(addrs["borrower_d"])
    assert int(d_bal_before["confirmed"]["nanoErgs"]) == 0
    assert int(d_bal_before["unconfirmed"]["nanoErgs"]) == 0
    print(f"  [CHECKED] borrower_d opening balance == 0 nanoERG ({addrs['borrower_d']})", flush=True)

    used_boxes: set[str] = set()
    negative_checks: list[dict[str, Any]] = []

    # ==================================================================
    # ROUND 2 / 4: Broadcast ALL 9 Setup/Funding Covenant Txs in Parallel!
    # ==================================================================
    print("\n=== ROUND 2 / 4: Broadcasting All 9 Covenant Setup Txs in Parallel ===", flush=True)
    h_r2 = node.height()
    assert h_r2 >= 2250, f"Need chain height >= 2250 for real non-zero trackerRef +2160 direct exit (got {h_r2})"

    v03c_tree = compiled["v03c_prepaid_channel"]["ergo_tree_hex"]
    v03r_tree = compiled["v03r_anti_omission_reserve"]["ergo_tree_hex"]
    cust_tree = compiled["v19_demo3_customer_order"]["ergo_tree_hex"]
    house_tree = compiled["v19_demo3_house_guarantee"]["ergo_tree_hex"]

    r2_pending: list[tuple[str, str, dict[str, Any]]] = []

    # 1A: V03C active (50M) + expiring (30M, expiry = h_r2 + 3)
    payer_box_1 = pop_erg_box(node, addrs["payer"], 100_000_000, used_boxes)
    expiry_active = h_r2 + 200
    expiry_refund = h_r2 + 3
    chan_cap = 50_000_000
    exp_cap = 30_000_000
    tx_1a = {
        "inputs": [{"boxId": payer_box_1["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                chan_cap,
                v03c_tree,
                h_r2,
                registers={
                    "R4": sigma_group_element(parties["payer"].pubkey),
                    "R5": sigma_group_element(parties["payee"].pubkey),
                    "R6": sigma_coll_byte(ASSET_REF_ERG),
                    "R7": sigma_long(chan_cap),
                    "R8": sigma_coll_int([h_r2, expiry_active]),
                },
            ),
            make_output(
                exp_cap,
                v03c_tree,
                h_r2,
                registers={
                    "R4": sigma_group_element(parties["payer"].pubkey),
                    "R5": sigma_group_element(parties["payee"].pubkey),
                    "R6": sigma_coll_byte(ASSET_REF_ERG),
                    "R7": sigma_long(exp_cap),
                    "R8": sigma_coll_int([h_r2, expiry_refund]),
                },
            ),
            make_output(int(payer_box_1["value"]) - chan_cap - exp_cap - DEFAULT_TX_FEE_NANOERG, trees["payer"], h_r2),
            fee_output(h_r2),
        ],
    }
    r2_pending.append(
        sign_check_broadcast(node, "v03c_fund_channels", tx_1a, [payer_box_1["boxId"]], [parties["payer"]], relay_peer=peer_node)
    )

    # 2A: Tracker NFT + Pure-Python Scorex AVL+ digest (commits issuer_a->issuer_b: 60M, OMITS issuer_a->issuer_c!)
    avl_tree = ScorexAvlTree()
    debt_key_ab = blake2b256(parties["issuer_a"].pubkey + parties["issuer_b"].pubkey)
    total_debt_ab = 60_000_000
    avl_tree.insert(debt_key_ab, total_debt_ab.to_bytes(8, "big"))
    avl_digest33 = avl_tree.digest()
    avl_lookup_proof_ab = avl_tree.serialize_ergo_lookup_proof(debt_key_ab)

    tracker_in = pop_erg_box(node, addrs["tracker_op"], 20_000_000, used_boxes)
    tracker_nft_hex = tracker_in["boxId"]
    tracker_nft_bytes = bytes.fromhex(tracker_nft_hex)
    tracker_ref33 = TypedRef33(RefKind.TRACKER, tracker_nft_bytes).to_bytes()
    tx_2a = {
        "inputs": [{"boxId": tracker_in["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                10_000_000,
                trees["tracker_op"],
                h_r2,
                assets=[{"tokenId": tracker_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["tracker_op"].pubkey),
                    "R5": sigma_avl_tree(avl_digest33, tree_flags=0x07, key_length=32, value_length_opt=None),
                },
            ),
            make_output(int(tracker_in["value"]) - 10_000_000 - DEFAULT_TX_FEE_NANOERG, trees["tracker_op"], h_r2),
            fee_output(h_r2),
        ],
    }
    r2_pending.append(
        sign_check_broadcast(
            node, "v03r_tracker_nft_and_avl_anchor", tx_2a, [tracker_in["boxId"]], [parties["tracker_op"]], relay_peer=peer_node
        )
    )

    # 2B: Fast-Path V03R reserve (uses tracker_nft_hex already known from tracker_in.boxId!)
    issuer_a_in1 = pop_erg_box(node, addrs["issuer_a"], 210_000_000, used_boxes)
    reserve_a_nft_hex = issuer_a_in1["boxId"]
    reserve_a_nft_bytes = bytes.fromhex(reserve_a_nft_hex)
    roster_a = pack_v03r_roster([(parties["issuer_b"].pubkey, 80_000_000), (parties["issuer_c"].pubkey, 80_000_000)])
    cohort_fast = blake2b256(b"valun/ergo6/chain-proof/v03r-fast")
    desc_a = build_v03r_descriptor(ASSET_REF_ERG, tracker_ref33, cohort_fast)
    heights_fast = [h_r2, h_r2, h_r2 + 6480]
    reserve_a_val = 200_000_000
    tx_2b = {
        "inputs": [{"boxId": issuer_a_in1["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                reserve_a_val,
                v03r_tree,
                h_r2,
                assets=[{"tokenId": reserve_a_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([0, 0]),
                    "R7": sigma_coll_byte(desc_a),
                    "R8": sigma_coll_int(heights_fast),
                },
            ),
            make_output(int(issuer_a_in1["value"]) - reserve_a_val - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_r2),
            fee_output(h_r2),
        ],
    }
    r2_pending.append(
        sign_check_broadcast(
            node, "v03r_mint_and_fund_fast_reserve", tx_2b, [issuer_a_in1["boxId"]], [parties["issuer_a"]], relay_peer=peer_node
        )
    )

    # 2E-fund: Omitted-Tracker V03R reserve (real non-zero trackerRef, M = h_r2 - 2200 -> HEIGHT >= M + 2160)
    issuer_a_in2 = pop_erg_box(node, addrs["issuer_a"], 160_000_000, used_boxes)
    reserve_omit_nft_hex = issuer_a_in2["boxId"]
    reserve_omit_nft_bytes = bytes.fromhex(reserve_omit_nft_hex)
    cohort_omit = blake2b256(b"valun/ergo6/chain-proof/v03r-omission-exit")
    desc_omit = build_v03r_descriptor(ASSET_REF_ERG, tracker_ref33, cohort_omit)
    m_past = h_r2 - 2200
    heights_omit = [m_past, m_past, m_past + 6480]
    reserve_omit_val = 150_000_000
    tx_2e_fund = {
        "inputs": [{"boxId": issuer_a_in2["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                reserve_omit_val,
                v03r_tree,
                h_r2,
                assets=[{"tokenId": reserve_omit_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([0, 0]),
                    "R7": sigma_coll_byte(desc_omit),
                    "R8": sigma_coll_int(heights_omit),
                },
            ),
            make_output(int(issuer_a_in2["value"]) - reserve_omit_val - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_r2),
            fee_output(h_r2),
        ],
    }
    r2_pending.append(
        sign_check_broadcast(
            node, "v03r_fund_omitted_tracker_reserve", tx_2e_fund, [issuer_a_in2["boxId"]], [parties["issuer_a"]], relay_peer=peer_node
        )
    )

    # 3-fund (A, B, C): 3 reserves for 3-reserve atomic multilateral clearing cycle
    cycle_edges = [("issuer_a", "issuer_b"), ("issuer_b", "issuer_c"), ("issuer_c", "issuer_a")]
    cohort_cycle = blake2b256(b"valun/ergo6/chain-proof/v03r-cycle-3")
    desc_cycle = build_v03r_descriptor(ASSET_REF_ERG, b"\x00" * 33, cohort_cycle)
    heights_cycle = [h_r2, h_r2, h_r2 + 6480]
    cycle_reserve_val = 100_000_000
    cycle_meta: list[dict[str, Any]] = []
    for iss_role, cred_role in cycle_edges:
        in_box = pop_erg_box(node, addrs[iss_role], 120_000_000, used_boxes)
        nft_hex = in_box["boxId"]
        roster = pack_v03r_roster([(parties[cred_role].pubkey, 50_000_000)])
        lbl = f"v03r_cycle_fund_{iss_role}"
        tx_f = {
            "inputs": [{"boxId": in_box["boxId"], "extension": {}}],
            "dataInputs": [],
            "outputs": [
                make_output(
                    cycle_reserve_val,
                    v03r_tree,
                    h_r2,
                    assets=[{"tokenId": nft_hex, "amount": 1}],
                    registers={
                        "R4": sigma_group_element(parties[iss_role].pubkey),
                        "R5": sigma_coll_byte(roster),
                        "R6": sigma_coll_long([0]),
                        "R7": sigma_coll_byte(desc_cycle),
                        "R8": sigma_coll_int(heights_cycle),
                    },
                ),
                make_output(int(in_box["value"]) - cycle_reserve_val - DEFAULT_TX_FEE_NANOERG, trees[iss_role], h_r2),
                fee_output(h_r2),
            ],
        }
        r2_pending.append(
            sign_check_broadcast(node, lbl, tx_f, [in_box["boxId"]], [parties[iss_role]], relay_peer=peer_node)
        )
        cycle_meta.append({"label": lbl, "issuer": iss_role, "creditor": cred_role, "nft_hex": nft_hex, "roster": roster})

    # 4A-k & 4A-h: V19 Demo 3 Customer Order (16q) + House Guarantee (8q)
    q = 10_000_000
    order_commit = blake2b256(b"valun/v19/demo3/gitbills-real-bill-verified")
    k_in = pop_erg_box(node, addrs["customer_k"], 17 * q, used_boxes)
    tx_4a_k = {
        "inputs": [{"boxId": k_in["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                16 * q,
                cust_tree,
                h_r2,
                registers={
                    "R4": sigma_group_element(parties["customer_k"].pubkey),
                    "R5": sigma_group_element(parties["witness_v"].pubkey),
                    "R6": sigma_int(h_r2 + 400),
                    "R7": sigma_coll_byte(order_commit),
                },
            ),
            make_output(int(k_in["value"]) - 16 * q - DEFAULT_TX_FEE_NANOERG, trees["customer_k"], h_r2),
            fee_output(h_r2),
        ],
    }
    r2_pending.append(
        sign_check_broadcast(
            node, "v19_demo3_lock_customer_order_16q", tx_4a_k, [k_in["boxId"]], [parties["customer_k"]], relay_peer=peer_node
        )
    )

    h_in = pop_erg_box(node, addrs["house_h"], 9 * q, used_boxes)
    tx_4a_h = {
        "inputs": [{"boxId": h_in["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                8 * q,
                house_tree,
                h_r2,
                registers={
                    "R4": sigma_group_element(parties["house_h"].pubkey),
                    "R5": sigma_group_element(parties["supplier_m"].pubkey),
                    "R6": sigma_int(h_r2 + 420),
                    "R7": sigma_int(h_r2 + 1140),
                },
            ),
            make_output(int(h_in["value"]) - 8 * q - DEFAULT_TX_FEE_NANOERG, trees["house_h"], h_r2),
            fee_output(h_r2),
        ],
    }
    r2_pending.append(
        sign_check_broadcast(
            node, "v19_demo3_lock_house_guarantee_8q", tx_4a_h, [h_in["boxId"]], [parties["house_h"]], relay_peer=peer_node
        )
    )

    r2_done = node.wait_confirmed_batch(r2_pending, timeout_s=timeout_s, poll_s=poll_s)
    v03c_active_box = r2_done["v03c_fund_channels"][1]["outputs"][0]
    v03c_expiry_box = r2_done["v03c_fund_channels"][1]["outputs"][1]
    tracker_box = r2_done["v03r_tracker_nft_and_avl_anchor"][1]["outputs"][0]
    reserve_a_box0 = r2_done["v03r_mint_and_fund_fast_reserve"][1]["outputs"][0]
    reserve_omit_box = r2_done["v03r_fund_omitted_tracker_reserve"][1]["outputs"][0]
    for cm in cycle_meta:
        cm["box"] = r2_done[cm["label"]][1]["outputs"][0]
    cust_order_box = r2_done["v19_demo3_lock_customer_order_16q"][1]["outputs"][0]
    house_box = r2_done["v19_demo3_lock_house_guarantee_8q"][1]["outputs"][0]

    # ==================================================================
    # ROUND 3 / 4: Adversarial Checks + ALL 5 Core Spend Proofs in Parallel!
    # ==================================================================
    print("\n=== ROUND 3 / 4: Adversarial Checks + Broadcasting 5 Core Spend Proofs ===", flush=True)
    h_r3 = node.height()
    r3_pending: list[tuple[str, str, dict[str, Any]]] = []

    # --- V03C voucher claim + 2 negative checks ---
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

    payer_fee_neg = pop_erg_box(node, addrs["payer"], 20_000_000, used_boxes)
    used_boxes.remove(payer_fee_neg["boxId"])
    negative_checks.append(
        assert_rejected(
            node,
            "v03c_stale_voucher_griefing_without_payee_sig",
            {
                "inputs": [
                    {
                        "boxId": v03c_active_box["boxId"],
                        "extension": {"0": sigma_byte(1), "1": sigma_long(claim_amt), "2": sigma_coll_byte(voucher_sig)},
                    },
                    {"boxId": payer_fee_neg["boxId"], "extension": {}},
                ],
                "dataInputs": [],
                "outputs": [
                    make_output(claim_amt, trees["payee"], h_r3),
                    make_output(remainder_amt, trees["payer"], h_r3),
                    make_output(int(payer_fee_neg["value"]) - DEFAULT_TX_FEE_NANOERG, trees["payer"], h_r3),
                    fee_output(h_r3),
                ],
            },
            [v03c_active_box["boxId"], payer_fee_neg["boxId"]],
            [parties["payer"]],
        )
    )

    payee_fee_1 = pop_erg_box(node, addrs["payee"], 20_000_000, used_boxes)
    negative_checks.append(
        assert_rejected(
            node,
            "v03c_forged_amount_voucher",
            {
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
                    make_output(claim_amt + 5_000_000, trees["payee"], h_r3),
                    make_output(remainder_amt - 5_000_000, trees["payer"], h_r3),
                    make_output(int(payee_fee_1["value"]) - DEFAULT_TX_FEE_NANOERG, trees["payee"], h_r3),
                    fee_output(h_r3),
                ],
            },
            [v03c_active_box["boxId"], payee_fee_1["boxId"]],
            [parties["payee"]],
        )
    )

    tx_1b = {
        "inputs": [
            {
                "boxId": v03c_active_box["boxId"],
                "extension": {"0": sigma_byte(1), "1": sigma_long(claim_amt), "2": sigma_coll_byte(voucher_sig)},
            },
            {"boxId": payee_fee_1["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(claim_amt, trees["payee"], h_r3),
            make_output(remainder_amt, trees["payer"], h_r3),
            make_output(int(payee_fee_1["value"]) - DEFAULT_TX_FEE_NANOERG, trees["payee"], h_r3),
            fee_output(h_r3),
        ],
    }
    r3_pending.append(
        sign_check_broadcast(
            node,
            "v03c_payee_voucher_claim",
            tx_1b,
            [v03c_active_box["boxId"], payee_fee_1["boxId"]],
            [parties["payee"]],
            relay_peer=peer_node,
        )
    )

    # --- V03R Fast-Path Claim w/ Pure-Python Scorex SerializedAdProof ---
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
    tx_2c = {
        "inputs": [
            {
                "boxId": reserve_a_box0["boxId"],
                "extension": {
                    "0": sigma_byte(0),
                    "1": sigma_int(0),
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
                h_r3,
                assets=[{"tokenId": reserve_a_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([redeem_ab, 0]),
                    "R7": sigma_coll_byte(desc_a),
                    "R8": sigma_coll_int(heights_fast),
                },
            ),
            make_output(redeem_ab, trees["issuer_b"], h_r3),
            make_output(int(b_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_b"], h_r3),
            fee_output(h_r3),
        ],
    }
    r3_pending.append(
        sign_check_broadcast(
            node,
            "v03r_fast_path_pure_python_avl_claim",
            tx_2c,
            [reserve_a_box0["boxId"], b_fee_box["boxId"]],
            [parties["issuer_b"]],
            data_input_ids=[tracker_box["boxId"]],
            relay_peer=peer_node,
        )
    )

    # --- V03R Omitted-Tracker Direct Exit (dataInputs = []) + forged sig negative check ---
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

    negative_checks.append(
        assert_rejected(
            node,
            "v03r_forged_issuer_sig_on_direct_exit",
            {
                "inputs": [
                    {
                        "boxId": reserve_omit_box["boxId"],
                        "extension": {
                            "0": sigma_byte(0),
                            "1": sigma_int(1),
                            "2": sigma_coll_byte(parties["issuer_c"].sign(claim_msg_ac)),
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
                        h_r3,
                        assets=[{"tokenId": reserve_omit_nft_hex, "amount": 1}],
                        registers={
                            "R4": sigma_group_element(parties["issuer_a"].pubkey),
                            "R5": sigma_coll_byte(roster_a),
                            "R6": sigma_coll_long([0, total_debt_ac]),
                            "R7": sigma_coll_byte(desc_omit),
                            "R8": sigma_coll_int(heights_omit),
                        },
                    ),
                    make_output(total_debt_ac, trees["issuer_c"], h_r3),
                    make_output(int(c_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_c"], h_r3),
                    fee_output(h_r3),
                ],
            },
            [reserve_omit_box["boxId"], c_fee_box["boxId"]],
            [parties["issuer_c"]],
        )
    )

    tx_2e_claim = {
        "inputs": [
            {
                "boxId": reserve_omit_box["boxId"],
                "extension": {
                    "0": sigma_byte(0),
                    "1": sigma_int(1),
                    "2": sigma_coll_byte(issuer_a_sig_ac),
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
                h_r3,
                assets=[{"tokenId": reserve_omit_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([0, total_debt_ac]),
                    "R7": sigma_coll_byte(desc_omit),
                    "R8": sigma_coll_int(heights_omit),
                },
            ),
            make_output(total_debt_ac, trees["issuer_c"], h_r3),
            make_output(int(c_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_c"], h_r3),
            fee_output(h_r3),
        ],
    }
    r3_pending.append(
        sign_check_broadcast(
            node,
            "v03r_omitted_tracker_direct_exit_zero_datainputs",
            tx_2e_claim,
            [reserve_omit_box["boxId"], c_fee_box["boxId"]],
            [parties["issuer_c"]],
            relay_peer=peer_node,
        )
    )

    # --- V03R 3-Reserve Atomic Multilateral Clearing Cycle (0 ERG Moved!) ---
    cycle_clear_amt = 20_000_000
    cycle_fee_box = pop_erg_box(node, addrs["issuer_a"], 20_000_000, used_boxes)
    tx_3_cycle = {
        "inputs": [
            {
                "boxId": cm["box"]["boxId"],
                "extension": {
                    "0": sigma_byte(10 + idx),
                    "1": sigma_int(0),
                    "3": sigma_long(cycle_clear_amt),
                },
            }
            for idx, cm in enumerate(cycle_meta)
        ]
        + [{"boxId": cycle_fee_box["boxId"], "extension": {}}],
        "dataInputs": [],
        "outputs": [
            make_output(
                cycle_reserve_val,
                v03r_tree,
                h_r3,
                assets=[{"tokenId": cm["nft_hex"], "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties[cm["issuer"]].pubkey),
                    "R5": sigma_coll_byte(cm["roster"]),
                    "R6": sigma_coll_long([cycle_clear_amt]),
                    "R7": sigma_coll_byte(desc_cycle),
                    "R8": sigma_coll_int(heights_cycle),
                },
            )
            for cm in cycle_meta
        ]
        + [
            make_output(int(cycle_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_r3),
            fee_output(h_r3),
        ],
    }
    r3_pending.append(
        sign_check_broadcast(
            node,
            "v03r_3reserve_atomic_multilateral_clear_zero_erg",
            tx_3_cycle,
            [cm["box"]["boxId"] for cm in cycle_meta] + [cycle_fee_box["boxId"]],
            [parties["issuer_a"], parties["issuer_b"], parties["issuer_c"]],
            relay_peer=peer_node,
        )
    )

    # --- V19 Demo 3 Atomic 4-Signer Settlement + missing-witness negative check ---
    k_fee = pop_erg_box(node, addrs["customer_k"], 20_000_000, used_boxes)
    tx_4b = {
        "inputs": [
            {"boxId": cust_order_box["boxId"], "extension": {}},
            {"boxId": house_box["boxId"], "extension": {}},
            {"boxId": k_fee["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(8 * q, trees["supplier_m"], h_r3),
            make_output(9 * q, trees["house_h"], h_r3),
            make_output(7 * q, trees["borrower_d"], h_r3, registers={"R4": sigma_coll_byte(order_commit)}),
            make_output(int(k_fee["value"]) - DEFAULT_TX_FEE_NANOERG, trees["customer_k"], h_r3),
            fee_output(h_r3),
        ],
    }
    negative_checks.append(
        assert_rejected(
            node,
            "v19_demo3_missing_gitbills_witness_v",
            tx_4b,
            [cust_order_box["boxId"], house_box["boxId"], k_fee["boxId"]],
            [parties["customer_k"], parties["house_h"], parties["supplier_m"]],
        )
    )
    r3_pending.append(
        sign_check_broadcast(
            node,
            "v19_demo3_atomic_4signer_settlement",
            tx_4b,
            [cust_order_box["boxId"], house_box["boxId"], k_fee["boxId"]],
            [parties["customer_k"], parties["witness_v"], parties["house_h"], parties["supplier_m"]],
            relay_peer=peer_node,
        )
    )

    r3_done = node.wait_confirmed_batch(r3_pending, timeout_s=timeout_s, poll_s=poll_s)
    reserve_a_box1 = r3_done["v03r_fast_path_pure_python_avl_claim"][1]["outputs"][0]
    for idx in range(3):
        assert int(r3_done["v03r_3reserve_atomic_multilateral_clear_zero_erg"][1]["outputs"][idx]["value"]) == cycle_reserve_val

    # ==================================================================
    # ROUND 4 / 4: V03R Atomic clear(i, x) + V03C Post-Expiry Refund
    # ==================================================================
    print("\n=== ROUND 4 / 4: Overflow Rejection + Atomic clear(i, x) + Post-Expiry Refund ===", flush=True)
    h_r4 = node.height()
    r4_pending: list[tuple[str, str, dict[str, Any]]] = []

    a_fee_box = pop_erg_box(node, addrs["issuer_a"], 20_000_000, used_boxes)
    overflow_delta = (1 << 63) - 1
    wrapped_counter = ((redeem_ab + overflow_delta + (1 << 63)) % (1 << 64)) - (1 << 63)
    negative_checks.append(
        assert_rejected(
            node,
            "v03r_long_max_clear_overflow",
            {
                "inputs": [
                    {
                        "boxId": reserve_a_box1["boxId"],
                        "extension": {"0": sigma_byte(10), "1": sigma_int(0), "3": sigma_long(overflow_delta)},
                    },
                    {"boxId": a_fee_box["boxId"], "extension": {}},
                ],
                "dataInputs": [],
                "outputs": [
                    make_output(
                        reserve_a_val - redeem_ab,
                        v03r_tree,
                        h_r4,
                        assets=[{"tokenId": reserve_a_nft_hex, "amount": 1}],
                        registers={
                            "R4": sigma_group_element(parties["issuer_a"].pubkey),
                            "R5": sigma_coll_byte(roster_a),
                            "R6": sigma_coll_long([wrapped_counter, 0]),
                            "R7": sigma_coll_byte(desc_a),
                            "R8": sigma_coll_int(heights_fast),
                        },
                    ),
                    make_output(int(a_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_r4),
                    fee_output(h_r4),
                ],
            },
            [reserve_a_box1["boxId"], a_fee_box["boxId"]],
            [parties["issuer_a"], parties["issuer_b"]],
        )
    )

    clear_delta = 15_000_000
    tx_2d = {
        "inputs": [
            {
                "boxId": reserve_a_box1["boxId"],
                "extension": {"0": sigma_byte(10), "1": sigma_int(0), "3": sigma_long(clear_delta)},
            },
            {"boxId": a_fee_box["boxId"], "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [
            make_output(
                reserve_a_val - redeem_ab,
                v03r_tree,
                h_r4,
                assets=[{"tokenId": reserve_a_nft_hex, "amount": 1}],
                registers={
                    "R4": sigma_group_element(parties["issuer_a"].pubkey),
                    "R5": sigma_coll_byte(roster_a),
                    "R6": sigma_coll_long([redeem_ab + clear_delta, 0]),
                    "R7": sigma_coll_byte(desc_a),
                    "R8": sigma_coll_int(heights_fast),
                },
            ),
            make_output(int(a_fee_box["value"]) - DEFAULT_TX_FEE_NANOERG, trees["issuer_a"], h_r4),
            fee_output(h_r4),
        ],
    }
    r4_pending.append(
        sign_check_broadcast(
            node,
            "v03r_atomic_coop_clear_zero_erg_moved",
            tx_2d,
            [reserve_a_box1["boxId"], a_fee_box["boxId"]],
            [parties["issuer_a"], parties["issuer_b"]],
            relay_peer=peer_node,
        )
    )

    if node.height() + 1 < expiry_refund:
        negative_checks.append(
            assert_rejected(
                node,
                "v03c_premature_payer_refund_before_expiry",
                {
                    "inputs": [{"boxId": v03c_expiry_box["boxId"], "extension": {"0": sigma_byte(2)}}],
                    "dataInputs": [],
                    "outputs": [
                        make_output(exp_cap - DEFAULT_TX_FEE_NANOERG, trees["payer"], node.height()),
                        fee_output(node.height()),
                    ],
                },
                [v03c_expiry_box["boxId"]],
                [parties["payer"]],
            )
        )

    h_exp = node.wait_height(expiry_refund, timeout_s=timeout_s, poll_s=poll_s)
    tx_1c = {
        "inputs": [{"boxId": v03c_expiry_box["boxId"], "extension": {"0": sigma_byte(2)}}],
        "dataInputs": [],
        "outputs": [
            make_output(exp_cap - DEFAULT_TX_FEE_NANOERG, trees["payer"], h_exp),
            fee_output(h_exp),
        ],
    }
    r4_pending.append(
        sign_check_broadcast(
            node,
            "v03c_post_expiry_payer_refund",
            tx_1c,
            [v03c_expiry_box["boxId"]],
            [parties["payer"]],
            relay_peer=peer_node,
        )
    )

    r4_done = node.wait_confirmed_batch(r4_pending, timeout_s=timeout_s, poll_s=poll_s)
    assert int(r4_done["v03r_atomic_coop_clear_zero_erg_moved"][1]["outputs"][0]["value"]) == int(reserve_a_box1["value"])

    d_bal_after = node.balance_by_address(addrs["borrower_d"])
    d_confirmed_after = int(d_bal_after["confirmed"]["nanoErgs"])
    assert d_confirmed_after == 7 * q, f"Expected borrower_d == {7 * q}, got {d_confirmed_after}"
    print(f"  [VERIFIED] borrower_d balance transition: 0 -> {d_confirmed_after} nanoERG (ZERO borrower inputs!)", flush=True)

    # Combine all 16 confirmed protocol transactions
    all_confirmed = {**r2_done, **r3_done, **r4_done}
    recs = {
        lbl: tx_receipt(lbl, s_tx, c_tx, explorer_ui_base=explorer_ui, peer_verify_base=verify_peer_url)
        for lbl, (s_tx, c_tx) in all_confirmed.items()
    }

    # Optional independent third-party public node cross-verification
    peer_check: dict[str, Any] | None = None
    if peer_node is not None:
        print(f"\n=== INDEPENDENT PUBLIC PEER CROSS-CHECK ({verify_peer_url}) ===", flush=True)
        matched = 0
        peer_info = peer_node.info()
        for lbl, rec in recs.items():
            tx_id = rec["tx_id"]
            ok = False
            for _ in range(25):
                st_p, ptx = peer_node.req("GET", f"/blockchain/transaction/byId/{tx_id}")
                if st_p == 200 and isinstance(ptx, dict) and int(ptx.get("inclusionHeight", 0)) == rec["inclusion_height"]:
                    ok = True
                    break
                time.sleep(2.0)
            if not ok:
                raise RuntimeError(f"Independent peer {verify_peer_url} did not confirm {lbl} ({tx_id})")
            matched += 1
        peer_d_bal = peer_node.balance_by_address(addrs["borrower_d"])
        assert int(peer_d_bal["confirmed"]["nanoErgs"]) == 7 * q
        peer_check = {
            "peer_url": verify_peer_url,
            "peer_app_version": peer_info.get("appVersion"),
            "peer_peers_count": peer_info.get("peersCount"),
            "transactions_independently_confirmed": matched,
            "transactions_total": len(recs),
            "borrower_d_confirmed_nanoerg_on_peer": int(peer_d_bal["confirmed"]["nanoErgs"]),
            "all_match": matched == len(recs),
        }
        print(f"  [PEER VERIFIED] {matched}/{len(recs)} txs + borrower_d={7 * q} matched on {verify_peer_url}!", flush=True)

    end_height = node.height()
    return {
        "schema": "valun-ergo6-chain-proofs/1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "evidence_honesty": {
            "execution_environment": f"Real Ergo {info.get('appVersion')} full node ({net}) with mined Autolykos PoW blocks and real Sigma spending proofs",
            "is_mainnet": False,
            "is_public_testnet": (net == "testnet"),
            "mainnet_funds_spent_nanoerg": 0,
            "single_operator_reproducible": True,
            "independent_third_party_node_verified": bool(peer_check and peer_check["all_match"]),
            "independent_external_operator_adoption_pending": True,
        },
        "node": {
            "app_version": info.get("appVersion"),
            "network": net,
            "start_height": start_height,
            "end_height": end_height,
            "is_explorer": bool(info.get("isExplorer")),
        },
        "independent_public_peer_verification": peer_check,
        "compiled_contracts": {
            k: {
                "ergo_tree_bytes": v["ergo_tree_bytes"],
                "ergo_tree_sha256": v["ergo_tree_sha256"],
                "p2s_address": v["p2s_address"],
            }
            for k, v in compiled.items()
        },
        "parties_public": {r: {"pubkey_hex": parties[r].pubkey.hex(), "address": addrs[r]} for r in role_names},
        "proofs": {
            "v03c_bilateral_prepaid_channel": {
                "fund_tx": recs["v03c_fund_channels"],
                "voucher_claim_tx": recs["v03c_payee_voucher_claim"],
                "expiry_refund_tx": recs["v03c_post_expiry_payer_refund"],
                "claimed_nanoerg": claim_amt,
                "payer_remainder_nanoerg": remainder_amt,
            },
            "v03r_anti_omission_shared_reserve": {
                "tracker_nft_id": tracker_nft_hex,
                "tracker_avl_digest_hex": avl_digest33.hex(),
                "pure_python_avl_lookup_proof_bytes": len(avl_lookup_proof_ab),
                "tracker_anchor_tx": recs["v03r_tracker_nft_and_avl_anchor"],
                "reserve_fast_fund_tx": recs["v03r_mint_and_fund_fast_reserve"],
                "fast_path_avl_claim_tx": recs["v03r_fast_path_pure_python_avl_claim"],
                "atomic_coop_clear_tx": recs["v03r_atomic_coop_clear_zero_erg_moved"],
                "coop_clear_reserve_erg_delta": 0,
                "coop_clear_debt_extinguished_nanoerg": clear_delta,
                "omitted_reserve_fund_tx": recs["v03r_fund_omitted_tracker_reserve"],
                "omitted_tracker_direct_exit_tx": recs["v03r_omitted_tracker_direct_exit_zero_datainputs"],
                "omitted_direct_exit_data_inputs": 0,
                "omitted_direct_exit_claimed_nanoerg": total_debt_ac,
            },
            "v03r_3reserve_atomic_multilateral_cycle": {
                "fund_txs": [recs[cm["label"]] for cm in cycle_meta],
                "atomic_cycle_clear_tx": recs["v03r_3reserve_atomic_multilateral_clear_zero_erg"],
                "reserves_cleared": 3,
                "gross_circular_debt_extinguished_nanoerg": 3 * cycle_clear_amt,
                "total_reserve_erg_moved_nanoerg": 0,
            },
            "v19_demo3_zero_capital_4signer": {
                "q_nanoerg": q,
                "customer_order_fund_tx": recs["v19_demo3_lock_customer_order_16q"],
                "house_guarantee_fund_tx": recs["v19_demo3_lock_house_guarantee_8q"],
                "atomic_4signer_settlement_tx": recs["v19_demo3_atomic_4signer_settlement"],
                "borrower_d_opening_nanoerg": 0,
                "borrower_d_closing_nanoerg": d_confirmed_after,
                "borrower_d_inputs_used": 0,
                "supplier_paid_nanoerg": 8 * q,
                "house_paid_nanoerg": 9 * q,
            },
        },
        "negative_consensus_rejections": negative_checks,
        "summary": {
            "confirmed_protocol_transactions": len(recs),
            "negative_attacks_rejected": len(negative_checks),
            "all_invariants_passed": True,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 4-round batched full-chain Ergo consensus proofs for Valun.")
    parser.add_argument("--node", default="http://127.0.0.1:9052", help="Ergo node REST URL")
    parser.add_argument("--network", default="testnet", choices=["devnet", "testnet"], help="Expected network")
    parser.add_argument("--api-key-file", required=True, help="Path to node REST api_key file (never printed)")
    parser.add_argument("--wallet-pass-file", default=None, help="Optional wallet passphrase file (never printed)")
    parser.add_argument("--verify-peer", default=None, help="Optional independent public peer node for cross-verification")
    parser.add_argument("--timeout", type=int, default=900, help="Per-round confirmation timeout in seconds")
    parser.add_argument("--out", default=str(DEFAULT_OUT_PATH), help="Output JSON receipt path")
    args = parser.parse_args()

    api_key = Path(args.api_key_file).read_text(encoding="utf-8").strip()
    wallet_pass = Path(args.wallet_pass_file).read_text(encoding="utf-8").strip() if args.wallet_pass_file else None

    node = ErgoNodeClient(args.node, api_key)
    report = run_all_proofs(
        node,
        expected_network=args.network,
        wallet_pass=wallet_pass,
        verify_peer_url=args.verify_peer,
        timeout_s=args.timeout,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"\nALL 4 FULL-CHAIN PROOFS ({report['summary']['confirmed_protocol_transactions']} TXS) + "
        f"{len(report['negative_consensus_rejections'])} NEGATIVE CHECKS PASSED -> {out_path}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
