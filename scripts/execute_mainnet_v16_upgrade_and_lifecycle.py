"""Execute 4 Live Ergo Mainnet Transactions Upgrading V15 -> V16 Unified Dark-Pool Clearing Bank:

  TX #13 — Sovereign Upgrade `V15 -> V16` + Restored Hot Operating Float (V15 Action 2, WSL cold key):
    Spends live V15 Solvency Vault (`22,500,000 nanoERG`, singleton NFT `df41443f...`) ->
      OUT(0): Live Mainnet V16 Unified Dark-Pool Clearing Bank (`17,500,000 nanoERG`, 1,084B ErgoTree,
              R4 = coldPk || hotPk || ownerTreasuryPk, R5 = [5M floor, 10M sweepBuffer, 100 max, 0 active, 0 settled],
              R6 = C_liab_0 from Fly.io public KDF, R7 = blake2b256(V15 Bill), R8 = Scorex AVL+ root)
      OUT(1): Restored Hot Operating Float (`4,000,000 nanoERG` = `0.004 ERG` to `9gFVo...`, untouched Tracker NFT!)
      OUT(2): `1,000,000 nanoERG` Ergo miner fee.

  TX #14 — V16 Action 4: 100% Autonomous L1-Enforced Surplus Sweep to Immutable `OWNER_TREASURY_ADDRESS`:
    100% autonomously signed by Fly.io `bankHotPk` (`88B CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))`, ZERO cold key!):
      OUT(0): V16 Vault (`15,000,000 nanoERG` = `5M floor + 10M sweepBuffer`, proven 100%+ ZK solvent)
      OUT(1): `1,500,000 nanoERG` (`0.0015 ERG`) DIRECTLY to Fitz's `9gbECjw7...R2Ghe4` enforced by Ergo L1 consensus!
      OUT(2): `1,000,000 nanoERG` Ergo miner fee.

  TX #15 — V16 Action 0: Autonomous Blinded Underwrite (`0 -> 1` active hidden bills, ZERO Vault ERG Outflow):
    Distributed 2-party co-signing: Fly.io signs INPUTS(0) (`88B CAND` + V16 64-bit ZK Range Proof); WSL co-signs INPUTS(1) (Hot Float).
      OUT(0): V16 Vault (`15,000,000 nanoERG`, `active = 1`, `settled = 0`, `R6 = C_liab_1`)
      OUT(1): V15 Shielded Dark-Pool Bill #4 (`1,500,000 nanoERG` collateral hiding `5,000,000 nanoERG` face)
      OUT(2): Hot Float Change (`1,500,000 nanoERG` back to `9gFVo...`)
      OUT(3): `1,000,000 nanoERG` Ergo miner fee.

  TX #16 — ATOMIC V15 Path 1 + V16 Action 3: Blinded Settlement & Homomorphic Capital Recycling (`1 -> 0` active, `0 -> 1` settled):
    Bearer decrypts Bill #4 `R9` via Zcash-style viewing key -> opens Bill #4 via Path 1 (`88B CAND` on INPUTS(0)) while
    Fly.io autonomously executes V16 Action 3 (`88B CAND` on INPUTS(1)), homomorphically subtracting `C_bill` from `R6`!
      OUT(0): Compounded V16 Vault (`15,500,000 nanoERG` = `+0.0005 ERG` net gain!, `active = 0`, `settled = 1`)
      OUT(1): `1,000,000 nanoERG` Ergo miner fee.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import ERGO_EXPLORER_WEB, ErgoMainnetClient, decode_mainnet_p2pk_address
from valun_core.ergo_sigma_prover import compute_tx_id, prove_cand_dlog_sigma, tx_bytes_to_sign
from valun_core.ergo_tx import (
    DEFAULT_TX_FEE_NANOERG,
    ERGO_MINER_FEE_TREE_HEX,
    compute_ergo_box_id,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_long,
    sigma_group_element,
)
from valun_core.schnorr import N, _point_mul, decode_point, encode_point
from valun_core.treasury import (
    OPERATING_HOT_WALLET_ADDRESS,
    OPERATING_HOT_WALLET_PUBKEY_HEX,
    OWNER_TREASURY_ADDRESS,
    OWNER_TREASURY_PUBKEY_HEX,
    append_payout_log_entry,
)
from valun_core.zk_privacy import StealthIdentity, _hash_to_scalar, decrypt_with_viewing_key

WSL_COSIGN_P2PK_JS = r"""
const fs = require('fs');
const wasm = require('/home/fitzd/vlergo/app/ergo/node_modules/ergo-lib-wasm-nodejs');
const req = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const hotKeyObj = JSON.parse(fs.readFileSync('/home/fitzd/valun-ergo-mainnet-pilot/tracker-key.json', 'utf8'));
const skHex = hotKeyObj.secret_hex || hotKeyObj.secret_key_hex;
if (!skHex || skHex.length !== 64) throw new Error('missing secret_hex');
const s = wasm.SecretKey.dlog_from_bytes(Buffer.from(skHex, 'hex'));
const secrets = new wasm.SecretKeys();
secrets.add(s);
const wallet = wasm.Wallet.from_secrets(secrets);
const msg = Buffer.from(req.bytes_to_sign_hex, 'hex');
const proof = Buffer.from(wallet.sign_message_using_p2pk(s.get_address(), msg)).toString('hex');
fs.writeFileSync(process.argv[3], JSON.stringify({ proof_bytes_hex: proof }));
"""


def _win_to_wsl(p: pathlib.Path) -> str:
    s = str(p.resolve())
    return f"/mnt/{s[0].lower()}{s[2:].replace(chr(92), '/')}"


def _cosign_p2pk_via_wsl(tx: dict[str, Any]) -> str:
    """Sign ONLY tx_bytes_to_sign with Fitz's isolated WSL key (`tracker-key.json` never leaves WSL!)."""
    msg_hex = tx_bytes_to_sign(tx).hex()
    with tempfile.TemporaryDirectory(prefix="valun-v16-cosign-") as td:
        tp = pathlib.Path(td)
        jp = tp / "cosign.cjs"
        rp = tp / "req.json"
        op = tp / "out.json"
        jp.write_text(WSL_COSIGN_P2PK_JS, encoding="utf-8")
        rp.write_text(json.dumps({"bytes_to_sign_hex": msg_hex}), encoding="utf-8")
        proc = subprocess.run(
            ["wsl.exe", "-d", "Ubuntu", "--", "/home/fitzd/.local/opt/node/bin/node", _win_to_wsl(jp), _win_to_wsl(rp), _win_to_wsl(op)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"WSL P2PK co-signer failed: {proc.stderr.strip()}")
        return str(json.loads(op.read_text(encoding="utf-8"))["proof_bytes_hex"])


def _get_json(url: str) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "valun-v16-ops/1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, body: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "valun-v16-ops/1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"POST {url} -> HTTP {exc.code}: {detail}") from exc


def _wait_confirmed(tx_ids: list[str], timeout_sec: int = 900) -> dict[str, dict[str, Any]]:
    deadline = time.time() + timeout_sec
    confirmed: dict[str, dict[str, Any]] = {}
    while time.time() < deadline and len(confirmed) < len(tx_ids):
        for tid in tx_ids:
            if tid in confirmed:
                continue
            for url in (
                f"http://213.239.193.208:9053/blockchain/transaction/byId/{tid}",
                f"http://159.65.11.55:9053/blockchain/transaction/byId/{tid}",
                f"https://api.ergoplatform.com/api/v1/transactions/{tid}",
            ):
                try:
                    tx = _get_json(url)
                    inc = int(tx.get("inclusionHeight") or 0)
                    if inc > 0:
                        confirmed[tid] = {
                            "inclusion_height": inc,
                            "block_id": str(tx.get("blockId") or ""),
                            "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{tid}",
                        }
                        print(json.dumps({"event": "confirmed", "tx_id": tid, "height": inc}), flush=True)
                        break
                except Exception:
                    continue
        if len(confirmed) < len(tx_ids):
            time.sleep(12.0)
    if len(confirmed) < len(tx_ids):
        raise TimeoutError(f"only {len(confirmed)}/{len(tx_ids)} TXs confirmed within {timeout_sec}s")
    return confirmed


def _check_tx_mainnet(client: ErgoMainnetClient, signed_tx: dict[str, Any], label: str) -> tuple[bool, str]:
    """Run Ergo Mainnet `/transactions/check` across primary/secondary nodes."""
    raw = json.dumps(signed_tx).encode("utf-8")
    last_err = ""
    for node_url in (client.primary_url, client.secondary_url):
        if not node_url:
            continue
        req = urllib.request.Request(
            f"{node_url}/transactions/check",
            data=raw,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                body = resp.read().decode("utf-8", errors="replace").strip()
                return True, f"{node_url} -> {body}"
        except urllib.error.HTTPError as exc:
            last_err = f"{node_url} HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}"
        except Exception as exc:
            last_err = f"{node_url} {exc}"
    return False, f"{label}: {last_err}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Execute live Ergo Mainnet V15->V16 upgrade + Action 4 sweep + Action 0 underwrite + Action 3 atomic settlement")
    ap.add_argument("--bank-url", default="https://valun-peer.fly.dev")
    ap.add_argument("--operator-token", default=os.environ.get("VALUN_OPERATOR_TOKEN", ""))
    ap.add_argument("--broadcast", action="store_true")
    ap.add_argument("--confirm-timeout-sec", type=int, default=900)
    args = ap.parse_args(argv)

    base = args.bank_url.rstrip("/")
    op_tok = str(args.operator_token or "").strip()
    if not op_tok:
        p_tok = subprocess.run(
            ["wsl.exe", "-d", "Ubuntu", "--", "cat", "/home/fitzd/valun-ergo-mainnet-pilot/operator-token.txt"],
            capture_output=True,
            text=True,
            check=False,
        )
        if p_tok.returncode == 0:
            op_tok = p_tok.stdout.strip()

    client = ErgoMainnetClient()
    bank_status = _get_json(f"{base}/bank/status")
    bank_hot_pk_hex = str(bank_status["keys"]["bank_hot_pubkey"])
    avl_hex = str(bank_status["avl_digest_hex"])
    raw_avl32 = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
    height = client._resolve_live_height()

    # Locate live V15 Solvency Vault UTXO (22.5M, NFT df41443f...)
    v15_boxes = client.fetch_unspent_boxes(client.v15_solvency_vault_meta["p2s_address"], limit=25)
    v15_vault = next(
        (b for b in v15_boxes if b.get("assets") and int(b["value"]) >= 22_000_000),
        None,
    )
    if v15_vault is None:
        raise RuntimeError("Live Mainnet V15 Solvency Vault box (>= 22M nanoERG) not found unspent")

    nft_id_hex = str(v15_vault["assets"][0]["tokenId"])
    v15_val = int(v15_vault["value"])
    cold_pk33 = decode_mainnet_p2pk_address(OPERATING_HOT_WALLET_ADDRESS)
    hot_pk33 = bytes.fromhex(bank_hot_pk_hex)
    treas_pk33 = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    v15_bill_hash32 = bytes.fromhex(client.v15_dark_bill_meta["ergo_tree_blake2b256"])

    # Fetch public deterministic C_liab_0 from Fly.io (ZERO secret crosses network!)
    gen_c = _post_json(f"{base}/bank/mainnet/hot-sign/v16-genesis-commitment", {"vault_nft_id": nft_id_hex})
    c_liab_0_hex = str(gen_c["c_liab_0_hex"])
    v16_tree_hex = str(client.v16_dark_bank_meta["ergo_tree_hex"])
    assert str(gen_c["v16_ergo_tree_hex"]).lower() == v16_tree_hex.lower(), "Fly.io V16 ErgoTree mismatch with local manifest!"

    # =========================================================================
    # TX #13: V15 Action 2 Sovereign Upgrade -> V16 Dark-Pool Clearing Bank (17.5M) + Restored Float (4.0M)
    # =========================================================================
    v16_init_val = 17_500_000
    float_restore_val = v15_val - v16_init_val - DEFAULT_TX_FEE_NANOERG
    if float_restore_val < 3_500_000:
        raise RuntimeError(f"Insufficient V15 reserve for upgrade + float restore: {v15_val}")

    v16_init_regs = {
        "R4": sigma_coll_byte(cold_pk33 + hot_pk33 + treas_pk33),
        "R5": sigma_coll_long([5_000_000, 10_000_000, 100, 0, 0]),
        "R6": sigma_group_element(bytes.fromhex(c_liab_0_hex)),
        "R7": sigma_coll_byte(v15_bill_hash32),
        "R8": sigma_coll_byte(raw_avl32),
    }
    tx13_out0 = {
        "value": v16_init_val,
        "ergoTree": v16_tree_hex,
        "assets": [{"tokenId": nft_id_hex, "amount": 1}],
        "creationHeight": height,
        "additionalRegisters": v16_init_regs,
    }
    tx13_out1 = {
        "value": float_restore_val,
        "ergoTree": p2pk_ergo_tree_hex(cold_pk33),
        "assets": [],
        "creationHeight": height,
        "additionalRegisters": {},
    }
    tx13_fee = {
        "value": DEFAULT_TX_FEE_NANOERG,
        "ergoTree": ERGO_MINER_FEE_TREE_HEX,
        "assets": [],
        "creationHeight": height,
        "additionalRegisters": {},
    }
    tx13_ext0 = {"0": sigma_byte(2)}
    tx13_unsigned = {
        "inputs": [{"boxId": str(v15_vault["boxId"]), "extension": tx13_ext0}],
        "dataInputs": [],
        "outputs": [tx13_out0, tx13_out1, tx13_fee],
    }
    tx13_id = compute_tx_id(tx13_unsigned)
    tx13_proof = _cosign_p2pk_via_wsl(tx13_unsigned)
    tx13_signed = {
        "id": tx13_id,
        "inputs": [{"boxId": str(v15_vault["boxId"]), "spendingProof": {"proofBytes": tx13_proof, "extension": tx13_ext0}}],
        "dataInputs": [],
        "outputs": [tx13_out0, tx13_out1, tx13_fee],
    }
    tx13_v16_box_id = compute_ergo_box_id(
        value=v16_init_val, ergo_tree_hex=v16_tree_hex, creation_height=height,
        assets=tx13_out0["assets"], registers=v16_init_regs, tx_id_hex=tx13_id, index=0,
    ).hex()
    tx13_v16_box = {**tx13_out0, "boxId": tx13_v16_box_id, "transactionId": tx13_id, "index": 0}
    tx13_float_box_id = compute_ergo_box_id(
        value=float_restore_val, ergo_tree_hex=tx13_out1["ergoTree"], creation_height=height,
        assets=[], registers={}, tx_id_hex=tx13_id, index=1,
    ).hex()
    tx13_float_box = {**tx13_out1, "boxId": tx13_float_box_id, "transactionId": tx13_id, "index": 1}

    ok13, msg13 = _check_tx_mainnet(client, tx13_signed, "TX13")
    print(json.dumps({"tx": "TX13_V15_TO_V16_UPGRADE", "tx_id": tx13_id, "check_ok": ok13, "check_detail": msg13}), flush=True)
    if not ok13:
        raise RuntimeError(f"TX #13 failed Mainnet /transactions/check: {msg13}")

    # =========================================================================
    # TX #14: V16 Action 4 — 100% Autonomous Fly.io L1-Enforced Surplus Sweep (1.5M -> Fitz!)
    # =========================================================================
    tx14_res = _post_json(
        f"{base}/bank/mainnet/hot-sign/v16-treasury-sweep",
        {
            "vault_box": tx13_v16_box,
            "operator_token": op_tok,
            "creation_height": height,
            "auto_broadcast": False,
        },
    )
    tx14_signed = tx14_res["signed_tx"]
    tx14_id = str(tx14_res["tx_id"])
    tx14_v16_box = tx14_res["new_vault_box"]
    print(json.dumps({
        "tx": "TX14_V16_ACTION4_L1_TREASURY_SWEEP",
        "tx_id": tx14_id,
        "swept_to_owner_nanoerg": tx14_res["swept_to_owner_treasury_nanoerg"],
        "post_sweep_vault_nanoerg": tx14_res["post_sweep_vault_reserve_nanoerg"],
        "owner_treasury_address": OWNER_TREASURY_ADDRESS,
    }), flush=True)

    # =========================================================================
    # TX #15: V16 Action 0 — Blinded Underwrite (0 -> 1 active hidden bills, 0 vault outflow!)
    # =========================================================================
    bearer = StealthIdentity.generate()
    tx15_res = _post_json(
        f"{base}/bank/mainnet/hot-sign/v16-underwrite",
        {
            "vault_box": tx14_v16_box,
            "sponsor_utxos": [tx13_float_box],
            "hidden_face_nanoerg": 5_000_000,
            "bill_collateral_nanoerg": 1_500_000,
            "recipient_spend_pubkey_hex": bearer.spend_kp.pubkey.hex(),
            "recipient_view_pubkey_hex": bearer.view_kp.pubkey.hex(),
            "work_spec": "valun-v16-mainnet-dark-pool-bill-4-atomic-recycle",
            "creation_height": height,
        },
    )
    tx15_signed = tx15_res["partially_signed_tx"]
    tx15_id = str(tx15_res["tx_id"])
    tx15_signed["inputs"][1]["spendingProof"]["proofBytes"] = _cosign_p2pk_via_wsl(tx15_res["unsigned_tx"])
    tx15_v16_box = tx15_res["new_vault_box"]
    tx15_bill4_box = tx15_res["new_bill_box"]
    print(json.dumps({
        "tx": "TX15_V16_ACTION0_BLINDED_UNDERWRITE",
        "tx_id": tx15_id,
        "active_bills_after": tx15_res["active_bills_after"],
        "v16_range64_root": tx15_res["v16_range64_bill_root_hex"],
        "bill4_box_id": tx15_res["new_bill_box_id"],
    }), flush=True)

    # =========================================================================
    # TX #16: ATOMIC V15 Path 1 (INPUTS 0) + V16 Action 3 (INPUTS 1) Settlement & Capital Recycling!
    # =========================================================================
    b4_regs = tx15_bill4_box["additionalRegisters"]
    pub_bill_regs = {
        "R4_ephemeral_pubkey_hex": bytes.fromhex(b4_regs["R4"])[2:].hex(),
        "R5_stealth_one_time_pubkey_hex": bytes.fromhex(b4_regs["R5"])[1:].hex(),
        "R6_pedersen_commitment_hex": bytes.fromhex(b4_regs["R6"])[1:].hex(),
        "R8_salted_spec_hash_hex": bytes.fromhex(b4_regs["R8"])[2:].hex(),
        "R9_encrypted_viewing_note_hex": bytes.fromhex(b4_regs["R9"])[2:].hex(),
    }
    decrypted = decrypt_with_viewing_key(
        view_secret_bytes=bearer.view_kp.secret_bytes,
        spend_pubkey33=bearer.spend_kp.pubkey,
        public_registers=pub_bill_regs,
    )
    if not decrypted.get("belongs_to_viewing_key"):
        raise RuntimeError("Bearer viewing key failed to decrypt Bill #4 R9!")
    r_bill_int = int(decrypted["blinding_r_hex"], 16)
    ephem_pub33 = bytes.fromhex(pub_bill_regs["R4_ephemeral_pubkey_hex"])
    shared_s33 = encode_point(_point_mul(int.from_bytes(bearer.view_kp.secret_bytes, "big"), decode_point(ephem_pub33)))
    tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
    x_stealth = (int.from_bytes(bearer.spend_kp.secret_bytes, "big") + tweak) % N

    tx16_res = _post_json(
        f"{base}/bank/mainnet/hot-sign/v16-settle",
        {
            "vault_box": tx15_v16_box,
            "settled_bill_box": tx15_bill4_box,
            "settled_face_nanoerg": int(decrypted["amount_nanoerg"]),
            "bill_blinding_r_hex": str(decrypted["blinding_r_hex"]),
            "creation_height": height,
        },
    )
    tx16_signed = tx16_res["partially_signed_tx"]
    tx16_id = str(tx16_res["tx_id"])
    tx16_msg = tx_bytes_to_sign(tx16_res["unsigned_tx"])
    # V15 Path 1: sigmaProp(openedOk) && proveDlog(var1Pt=r_bill_pt) && proveDlog(stealthBenefPk) -> [r_bill, x_stealth]!
    bill4_path1_proof88 = prove_cand_dlog_sigma([r_bill_int.to_bytes(32, "big"), x_stealth.to_bytes(32, "big")], tx16_msg)
    tx16_signed["inputs"][0]["spendingProof"]["proofBytes"] = bill4_path1_proof88.hex()
    print(json.dumps({
        "tx": "TX16_ATOMIC_V15_PATH1_PLUS_V16_ACTION3_SETTLE",
        "tx_id": tx16_id,
        "compounded_net_gain_nanoerg": tx16_res["compounded_net_gain_nanoerg"],
        "final_vault_reserve_nanoerg": tx16_res["new_vault_box"]["value"],
        "active_bills_after": tx16_res["active_bills_after"],
        "total_bills_settled_after": tx16_res["total_bills_settled_after"],
    }), flush=True)

    if not args.broadcast:
        print("DRY_RUN_COMPLETE: TX #13 validated against Mainnet /transactions/check; TX #14-#16 signed cleanly. Pass --broadcast to execute live!")
        return 0

    # Broadcast sequentially, waiting for parent confirmation only if mempool chaining is rejected by nodes
    chain_specs = [
        ("tx13_v15_to_v16_sovereign_upgrade", tx13_id, tx13_signed),
        ("tx14_v16_action4_autonomous_l1_treasury_sweep", tx14_id, tx14_signed),
        ("tx15_v16_action0_blinded_underwrite", tx15_id, tx15_signed),
        ("tx16_atomic_v15_path1_plus_v16_action3_settle_recycle", tx16_id, tx16_signed),
    ]
    broadcast_info: dict[str, Any] = {}
    prev_tid: str | None = None
    for name, tid, stx in chain_specs:
        try:
            b_res = client.broadcast_signed_tx(stx)
        except Exception as exc:
            if prev_tid is None:
                raise
            print(json.dumps({"event": "waiting_parent_confirm_before_child", "parent_tx_id": prev_tid, "child": name, "reason": str(exc)[:180]}), flush=True)
            _wait_confirmed([prev_tid], timeout_sec=args.confirm_timeout_sec)
            b_res = client.broadcast_signed_tx(stx)
        broadcast_info[name] = b_res
        prev_tid = tid
        print(json.dumps({"event": "broadcast_ok", "name": name, "tx_id": tid}), flush=True)

    confirmed = _wait_confirmed([tid for _, tid, _ in chain_specs], timeout_sec=args.confirm_timeout_sec)

    # Record verified autonomous L1-enforced TX #14 payout in append-only TREASURY_PAYOUT_LOG.jsonl!
    tx14_conf = confirmed[tx14_id]
    append_payout_log_entry(
        {
            "tx_id": tx14_id,
            "kind": "v16_l1_enforced_sweep",
            "from_address": client.v16_dark_bank_meta["p2s_address"],
            "to_address": OWNER_TREASURY_ADDRESS,
            "amount_nanoerg": int(tx14_res["swept_to_owner_treasury_nanoerg"]),
            "fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
            "remaining_float_nanoerg": int(tx14_res["post_sweep_vault_reserve_nanoerg"]),
            "inclusion_height": tx14_conf["inclusion_height"],
            "block_id": tx14_conf["block_id"],
            "verified_onchain": True,
        }
    )

    proof_bundle = {
        "schema": "valun-v16-mainnet-lifecycle-proofs/1",
        "network": "ergo-mainnet",
        "v16_contract_p2s_address": client.v16_dark_bank_meta["p2s_address"],
        "v16_ergo_tree_bytes": client.v16_dark_bank_meta["ergo_tree_bytes"],
        "v16_ergo_tree_blake2b256": client.v16_dark_bank_meta["ergo_tree_blake2b256"],
        "vault_nft_id": nft_id_hex,
        "bank_hot_pubkey": bank_hot_pk_hex,
        "owner_treasury_address": OWNER_TREASURY_ADDRESS,
        "inclusion_height": max(v["inclusion_height"] for v in confirmed.values()),
        "final_live_v16_vault_box_id": tx16_res["new_vault_box_id"],
        "final_live_v16_vault_reserve_nanoerg": int(tx16_res["new_vault_box"]["value"]),
        "final_active_hidden_bills": int(tx16_res["active_bills_after"]),
        "final_total_bills_settled": int(tx16_res["total_bills_settled_after"]),
        "confirmed_v16_lifecycle_txs": {
            "tx13_v15_to_v16_sovereign_upgrade": {
                "tx_id": tx13_id,
                **confirmed[tx13_id],
                "v16_genesis_box_id": tx13_v16_box_id,
                "v16_initial_reserve_nanoerg": v16_init_val,
                "restored_hot_float_nanoerg": float_restore_val,
            },
            "tx14_v16_action4_autonomous_l1_treasury_sweep": {
                "tx_id": tx14_id,
                **confirmed[tx14_id],
                "signed_by": "Fly.io bankHotPk pure-Python 88B CAND (ZERO cold key!)",
                "owner_treasury_address": OWNER_TREASURY_ADDRESS,
                "swept_to_owner_nanoerg": int(tx14_res["swept_to_owner_treasury_nanoerg"]),
                "post_sweep_vault_nanoerg": int(tx14_res["post_sweep_vault_reserve_nanoerg"]),
            },
            "tx15_v16_action0_blinded_underwrite": {
                "tx_id": tx15_id,
                **confirmed[tx15_id],
                "signed_by": "Fly.io bankHotPk 88B CAND (IN0, 0 vault outflow) + WSL Hot Float P2PK (IN1)",
                "spawned_v15_bill4_box_id": tx15_res["new_bill_box_id"],
                "v16_range64_bill_root_hex": tx15_res["v16_range64_bill_root_hex"],
                "active_bills_after": 1,
            },
            "tx16_atomic_v15_path1_plus_v16_action3_settle_recycle": {
                "tx_id": tx16_id,
                **confirmed[tx16_id],
                "signed_by": "Bearer V15 Path 1 88B CAND (IN0) + Fly.io V16 Action 3 88B CAND (IN1)",
                "compounded_net_gain_nanoerg": int(tx16_res["compounded_net_gain_nanoerg"]),
                "final_vault_reserve_nanoerg": int(tx16_res["new_vault_box"]["value"]),
                "active_bills_after": 0,
                "total_bills_settled_after": 1,
            },
        },
        "recorded_at": int(time.time()),
    }
    out_path = REPO_ROOT / "contracts" / "V16_MAINNET_LIFECYCLE_PROOFS.json"
    out_path.write_text(json.dumps(proof_bundle, indent=2) + "\n", encoding="utf-8")
    shutil.copy2(out_path, REPO_ROOT / "valun_core" / "package_data" / out_path.name)
    print(f"\nALL 4 LIVE ERGO MAINNET V16 TXS CONFIRMED & PERSISTED -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
