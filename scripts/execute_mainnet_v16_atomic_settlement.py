"""Execute Live Ergo Mainnet TXs #16-#18 Completing Full V16.1 Atomic Blinded Settlement & Capital Recycling:

  Preserves confirmed Block #1,938,149 V16 transactions (TX #13 upgrade, TX #14 100% autonomous Fly.io L1-enforced
  0.0015 ERG Owner Treasury sweep, TX #15 V16 Action 0 blinded underwrite), then executes:

  TX #16 — V16 -> V16.1 Cross-VM Composable Upgrade (V16 Action 2, WSL cold key):
    Upgrades live V16 Vault (`15.0M`) + Hot Float (`1.5M`) -> V16.1 Vault (`11.0M`, `OUTPUTS(0)` plain-P2PK
    settlement + `OUTPUTS(1)` Vault continuation for Scala ergo-6.0.8 V15 Path 1 composability!) + Hot Float (`4.5M`).

  TX #17 — V16.1 Action 0 Blinded Underwrite (`0 -> 1` active hidden bills, ZERO Vault ERG Outflow):
    Fly.io signs INPUTS(0) (`88B CAND` + V16 64-bit ZK Range Proof) + WSL co-signs INPUTS(1) (`4.5M` Float) ->
      OUT(0): V16.1 Vault (`11.0M`, `active=1`, `settled=0`)
      OUT(1): V15 Shielded Bill #5 (`1.5M` collateral hiding `1.0M` face value)
      OUT(2): Hot Float change (`2.0M`) + OUT(3): `1.0M` fee.

  TX #18 — WORLD'S FIRST LIVE ERGO MAINNET ATOMIC V15 PATH 1 + V16.1 ACTION 3 BLINDED SETTLEMENT & CAPITAL RECYCLING!
    3-party atomic co-signed transaction:
      - INPUTS(0): V15 Bill #5 (`1.5M`, Path 1 Selective Opening `88B CAND` by Bearer after Zcash viewing-key decrypt!)
      - INPUTS(1): V16.1 Vault (`11.0M`, Action 3 Homomorphic Subtraction `88B CAND` by Fly.io `bankHotPk`!)
      - INPUTS(2): Hot Float (`2.0M`, P2PK co-signed in isolated WSL!)
      -> OUT(0): `1.0M` (`0.001 ERG`) Plain-P2PK Settlement Payout DIRECTLY to Fitz's `9gbECjw7...R2Ghe4`!
      -> OUT(1): Compounded V16.1 Vault (`11.5M` = `+0.0005 ERG` net gain!, `active=0`, `settled=1`, `R6` hiding `0`!)
      -> OUT(2): Hot Float change (`1.0M` preserved on `9gFVo...`) + OUT(3): `1.0M` miner fee!
"""

from __future__ import annotations

import argparse
import json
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
    OWNER_TREASURY_ADDRESS,
    OWNER_TREASURY_ERGO_TREE_HEX,
    OWNER_TREASURY_PUBKEY_HEX,
    PROTECTED_TOKEN_IDS,
    append_payout_log_entry,
)
from valun_core.zk_privacy import StealthIdentity, _hash_to_scalar, decrypt_with_viewing_key

# Confirmed Block #1,938,149 V16 transactions
BLOCK_1938149_ID = "ffb3d9d39baf7ec97ffed379563a18bdc74edb19c9e68ff02ec7cd8310b9df1c"
TX13_ID = "d6959c14e58e19a962daacd7ed9d110b6f0f91275f53f948ee1e546b2244374c"
TX14_ID = "91249517fe7fc638d6515df43d85ea36bf3e3275956679380700cdc26180ea82"
TX15_ID = "0382f3b54676cdc80eb80ff89c355ca236d6e56f4a9c1ad70e2d76b1065153a9"
OLD_V16_P2S_PREFIX = "2bTWzdCUCL3kREBEc2WCQJrw"
VAULT_NFT_ID = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16"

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
    msg_hex = tx_bytes_to_sign(tx).hex()
    with tempfile.TemporaryDirectory(prefix="valun-v161-cosign-") as td:
        tp = pathlib.Path(td)
        jp, rp, op = tp / "c.cjs", tp / "r.json", tp / "o.json"
        jp.write_text(WSL_COSIGN_P2PK_JS, encoding="utf-8")
        rp.write_text(json.dumps({"bytes_to_sign_hex": msg_hex}), encoding="utf-8")
        proc = subprocess.run(
            ["wsl.exe", "-d", "Ubuntu", "--", "/home/fitzd/.local/opt/node/bin/node", _win_to_wsl(jp), _win_to_wsl(rp), _win_to_wsl(op)],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"WSL P2PK co-signer failed: {proc.stderr.strip()}")
        return str(json.loads(op.read_text(encoding="utf-8"))["proof_bytes_hex"])


def _get_json(url: str) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "valun-v161-ops/1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, body: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "valun-v161-ops/1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"POST {url} -> HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}") from exc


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
    raw = json.dumps(signed_tx).encode("utf-8")
    last_err = ""
    for node_url in (client.primary_url, client.secondary_url):
        if not node_url:
            continue
        req = urllib.request.Request(
            f"{node_url}/transactions/check", data=raw,
            headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return True, f"{node_url} -> {resp.read().decode('utf-8', errors='replace').strip()}"
        except urllib.error.HTTPError as exc:
            last_err = f"{node_url} HTTP {exc.code}: {exc.read().decode('utf-8', errors='replace')}"
        except Exception as exc:
            last_err = f"{node_url} {exc}"
    return False, f"{label}: {last_err}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Execute live Ergo Mainnet V16.1 upgrade + atomic V15 Path 1 + V16.1 Action 3 settlement")
    ap.add_argument("--bank-url", default="https://valun-peer.fly.dev")
    ap.add_argument("--broadcast", action="store_true")
    ap.add_argument("--confirm-timeout-sec", type=int, default=900)
    args = ap.parse_args(argv)

    base = args.bank_url.rstrip("/")
    client = ErgoMainnetClient()
    bank_status = _get_json(f"{base}/bank/status")
    bank_hot_pk_hex = str(bank_status["keys"]["bank_hot_pubkey"])
    avl_hex = str(bank_status["avl_digest_hex"])
    raw_avl32 = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
    height = client._resolve_live_height()

    # Fetch live TX #15 outputs (old V16 Vault at index 0, Hot Float 1.5M at index 2)
    tx15_onchain = _get_json(f"http://213.239.193.208:9053/blockchain/transaction/byId/{TX15_ID}")
    old_v16_vault = tx15_onchain["outputs"][0]
    if str(old_v16_vault["assets"][0]["tokenId"]) != VAULT_NFT_ID:
        raise RuntimeError("Unexpected vault NFT on TX #15 output 0")

    hot_boxes = client.fetch_unspent_boxes(OPERATING_HOT_WALLET_ADDRESS, limit=25)
    pure_hot = [
        b for b in hot_boxes
        if not (b.get("assets") or []) and all(str(a.get("tokenId")) not in PROTECTED_TOKEN_IDS for a in (b.get("assets") or []))
    ]
    pure_hot.sort(key=lambda b: int(b["value"]), reverse=True)
    if not pure_hot or int(pure_hot[0]["value"]) < 1_500_000:
        raise RuntimeError("Missing 1.5M liquid Hot Float box on 9gFVo...")
    hot_float_box = pure_hot[0]

    cold_pk33 = decode_mainnet_p2pk_address(OPERATING_HOT_WALLET_ADDRESS)
    hot_pk33 = bytes.fromhex(bank_hot_pk_hex)
    treas_pk33 = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    v15_bill_hash32 = bytes.fromhex(client.v15_dark_bill_meta["ergo_tree_blake2b256"])

    gen_c = _post_json(f"{base}/bank/mainnet/hot-sign/v16-genesis-commitment", {"vault_nft_id": VAULT_NFT_ID})
    c_liab_0_hex = str(gen_c["c_liab_0_hex"])
    v161_tree_hex = str(client.v16_dark_bank_meta["ergo_tree_hex"])
    assert str(gen_c["v16_ergo_tree_hex"]).lower() == v161_tree_hex.lower(), "Fly.io V16.1 ErgoTree mismatch!"

    # =========================================================================
    # TX #16: V16 -> V16.1 Cross-VM Upgrade (15.0M Vault + 1.5M Float -> 11.0M V16.1 Vault + 4.5M Float + 1.0M Fee)
    # =========================================================================
    v161_init_val = 11_000_000
    restored_float_val = int(old_v16_vault["value"]) + int(hot_float_box["value"]) - v161_init_val - DEFAULT_TX_FEE_NANOERG
    v161_init_regs = {
        "R4": sigma_coll_byte(cold_pk33 + hot_pk33 + treas_pk33),
        "R5": sigma_coll_long([5_000_000, 5_000_000, 100, 0, 0]),
        "R6": sigma_group_element(bytes.fromhex(c_liab_0_hex)),
        "R7": sigma_coll_byte(v15_bill_hash32),
        "R8": sigma_coll_byte(raw_avl32),
    }
    tx16_out0 = {
        "value": v161_init_val,
        "ergoTree": v161_tree_hex,
        "assets": [{"tokenId": VAULT_NFT_ID, "amount": 1}],
        "creationHeight": height,
        "additionalRegisters": v161_init_regs,
    }
    tx16_out1 = {
        "value": restored_float_val,
        "ergoTree": p2pk_ergo_tree_hex(cold_pk33),
        "assets": [],
        "creationHeight": height,
        "additionalRegisters": {},
    }
    tx16_fee = {"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}}
    tx16_unsigned = {
        "inputs": [
            {"boxId": str(old_v16_vault["boxId"]), "extension": {"0": sigma_byte(2)}},
            {"boxId": str(hot_float_box["boxId"]), "extension": {}},
        ],
        "dataInputs": [],
        "outputs": [tx16_out0, tx16_out1, tx16_fee],
    }
    tx16_id = compute_tx_id(tx16_unsigned)
    tx16_p2pk = _cosign_p2pk_via_wsl(tx16_unsigned)
    tx16_signed = {
        "id": tx16_id,
        "inputs": [
            {"boxId": str(old_v16_vault["boxId"]), "spendingProof": {"proofBytes": tx16_p2pk, "extension": {"0": sigma_byte(2)}}},
            {"boxId": str(hot_float_box["boxId"]), "spendingProof": {"proofBytes": tx16_p2pk, "extension": {}}},
        ],
        "dataInputs": [],
        "outputs": [tx16_out0, tx16_out1, tx16_fee],
    }
    tx16_v161_id = compute_ergo_box_id(
        value=v161_init_val, ergo_tree_hex=v161_tree_hex, creation_height=height,
        assets=tx16_out0["assets"], registers=v161_init_regs, tx_id_hex=tx16_id, index=0,
    ).hex()
    tx16_v161_box = {**tx16_out0, "boxId": tx16_v161_id, "transactionId": tx16_id, "index": 0}
    tx16_float_id = compute_ergo_box_id(
        value=restored_float_val, ergo_tree_hex=tx16_out1["ergoTree"], creation_height=height,
        assets=[], registers={}, tx_id_hex=tx16_id, index=1,
    ).hex()
    tx16_float_box = {**tx16_out1, "boxId": tx16_float_id, "transactionId": tx16_id, "index": 1}

    ok16, msg16 = _check_tx_mainnet(client, tx16_signed, "TX16")
    print(json.dumps({"tx": "TX16_V161_CROSS_VM_UPGRADE", "tx_id": tx16_id, "check_ok": ok16, "detail": msg16}), flush=True)
    if not ok16:
        raise RuntimeError(f"TX #16 failed Mainnet /transactions/check: {msg16}")

    # =========================================================================
    # TX #17: V16.1 Action 0 Blinded Underwrite (`0 -> 1`, Bill #5 hiding 1.0M face, 2.0M Float Change)
    # =========================================================================
    bearer = StealthIdentity.generate()
    tx17_res = _post_json(
        f"{base}/bank/mainnet/hot-sign/v16-underwrite",
        {
            "vault_box": tx16_v161_box,
            "sponsor_utxos": [tx16_float_box],
            "hidden_face_nanoerg": 1_000_000,
            "bill_collateral_nanoerg": 1_500_000,
            "recipient_spend_pubkey_hex": bearer.spend_kp.pubkey.hex(),
            "recipient_view_pubkey_hex": bearer.view_kp.pubkey.hex(),
            "work_spec": "valun-v161-mainnet-bill5-atomic-settlement",
            "creation_height": height,
        },
    )
    tx17_signed = tx17_res["partially_signed_tx"]
    tx17_id = str(tx17_res["tx_id"])
    tx17_signed["inputs"][1]["spendingProof"]["proofBytes"] = _cosign_p2pk_via_wsl(tx17_res["unsigned_tx"])
    tx17_v161_box = tx17_res["new_vault_box"]
    tx17_bill5_box = tx17_res["new_bill_box"]
    tx17_change_out = tx17_res["unsigned_tx"]["outputs"][2]
    tx17_change_id = compute_ergo_box_id(
        value=int(tx17_change_out["value"]), ergo_tree_hex=tx17_change_out["ergoTree"], creation_height=height,
        assets=[], registers={}, tx_id_hex=tx17_id, index=2,
    ).hex()
    tx17_float_change_box = {**tx17_change_out, "boxId": tx17_change_id, "transactionId": tx17_id, "index": 2}
    print(json.dumps({
        "tx": "TX17_V161_ACTION0_BLINDED_UNDERWRITE",
        "tx_id": tx17_id,
        "bill5_box_id": tx17_res["new_bill_box_id"],
        "v16_range64_root": tx17_res["v16_range64_bill_root_hex"],
        "float_change_nanoerg": tx17_change_out["value"],
    }), flush=True)

    # =========================================================================
    # TX #18: ATOMIC V15 PATH 1 (INPUTS 0) + V16.1 ACTION 3 (INPUTS 1) + FLOAT (INPUTS 2)
    #   -> OUT(0): 1.0M Plain-P2PK Settlement to Fitz's 9gbECjw7...R2Ghe4!
    #   -> OUT(1): Compounded V16.1 Vault (11.5M = +0.5M gain!, active=0, settled=1!)
    #   -> OUT(2): Hot Float Change (1.0M preserved!) + OUT(3): 1.0M Fee!
    # =========================================================================
    b5_regs = tx17_bill5_box["additionalRegisters"]
    pub_bill_regs = {
        "R4_ephemeral_pubkey_hex": bytes.fromhex(b5_regs["R4"])[2:].hex(),
        "R5_stealth_one_time_pubkey_hex": bytes.fromhex(b5_regs["R5"])[1:].hex(),
        "R6_pedersen_commitment_hex": bytes.fromhex(b5_regs["R6"])[1:].hex(),
        "R8_salted_spec_hash_hex": bytes.fromhex(b5_regs["R8"])[2:].hex(),
        "R9_encrypted_viewing_note_hex": bytes.fromhex(b5_regs["R9"])[2:].hex(),
    }
    decrypted = decrypt_with_viewing_key(
        view_secret_bytes=bearer.view_kp.secret_bytes,
        spend_pubkey33=bearer.spend_kp.pubkey,
        public_registers=pub_bill_regs,
    )
    if not decrypted.get("belongs_to_viewing_key"):
        raise RuntimeError("Bearer viewing key failed to decrypt Bill #5 R9!")
    r_bill_int = int(decrypted["blinding_r_hex"], 16)
    ephem_pub33 = bytes.fromhex(pub_bill_regs["R4_ephemeral_pubkey_hex"])
    shared_s33 = encode_point(_point_mul(int.from_bytes(bearer.view_kp.secret_bytes, "big"), decode_point(ephem_pub33)))
    tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
    x_stealth = (int.from_bytes(bearer.spend_kp.secret_bytes, "big") + tweak) % N

    tx18_res = _post_json(
        f"{base}/bank/mainnet/hot-sign/v16-settle",
        {
            "vault_box": tx17_v161_box,
            "settled_bill_box": tx17_bill5_box,
            "settled_face_nanoerg": int(decrypted["amount_nanoerg"]),
            "bill_blinding_r_hex": str(decrypted["blinding_r_hex"]),
            "sponsor_utxos": [tx17_float_change_box],
            "settlement_ergo_tree_hex": OWNER_TREASURY_ERGO_TREE_HEX,
            "vault_compound_gain_nanoerg": 500_000,
            "creation_height": height,
        },
    )
    tx18_signed = tx18_res["partially_signed_tx"]
    tx18_id = str(tx18_res["tx_id"])
    tx18_msg = tx_bytes_to_sign(tx18_res["unsigned_tx"])
    tx18_signed["inputs"][0]["spendingProof"]["proofBytes"] = prove_cand_dlog_sigma(
        [r_bill_int.to_bytes(32, "big"), x_stealth.to_bytes(32, "big")], tx18_msg
    ).hex()
    tx18_signed["inputs"][2]["spendingProof"]["proofBytes"] = _cosign_p2pk_via_wsl(tx18_res["unsigned_tx"])
    print(json.dumps({
        "tx": "TX18_ATOMIC_V15_PATH1_PLUS_V161_ACTION3_SETTLE",
        "tx_id": tx18_id,
        "settlement_to_owner_nanoerg": tx18_res["settlement_payout_nanoerg"],
        "compounded_net_gain_nanoerg": tx18_res["compounded_net_gain_nanoerg"],
        "final_vault_reserve_nanoerg": tx18_res["new_vault_box"]["value"],
        "active_bills_after": tx18_res["active_bills_after"],
        "total_bills_settled_after": tx18_res["total_bills_settled_after"],
    }), flush=True)

    if not args.broadcast:
        print("DRY_RUN_COMPLETE: TX #16 validated on Mainnet /transactions/check; TX #17-#18 signed cleanly. Pass --broadcast to execute live!")
        return 0

    chain_specs = [
        ("tx16_v161_cross_vm_upgrade", tx16_id, tx16_signed),
        ("tx17_v161_action0_blinded_underwrite", tx17_id, tx17_signed),
        ("tx18_atomic_v15_path1_plus_v161_action3_settle_recycle", tx18_id, tx18_signed),
    ]
    prev_tid: str | None = None
    for name, tid, stx in chain_specs:
        try:
            client.broadcast_signed_tx(stx)
        except Exception as exc:
            if prev_tid is None:
                raise
            print(json.dumps({"event": "waiting_parent_confirm", "parent": prev_tid, "child": name, "reason": str(exc)[:180]}), flush=True)
            _wait_confirmed([prev_tid], timeout_sec=args.confirm_timeout_sec)
            client.broadcast_signed_tx(stx)
        prev_tid = tid
        print(json.dumps({"event": "broadcast_ok", "name": name, "tx_id": tid}), flush=True)

    confirmed = _wait_confirmed([tid for _, tid, _ in chain_specs], timeout_sec=args.confirm_timeout_sec)

    # Append BOTH verified autonomous treasury payouts (TX #14 Action 4 L1 sweep + TX #18 Atomic Settlement payout) to TREASURY_PAYOUT_LOG.jsonl!
    append_payout_log_entry(
        {
            "tx_id": TX14_ID,
            "kind": "v16_l1_enforced_sweep",
            "from_address": OLD_V16_P2S_PREFIX,
            "to_address": OWNER_TREASURY_ADDRESS,
            "amount_nanoerg": 1_500_000,
            "fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
            "remaining_float_nanoerg": 15_000_000,
            "inclusion_height": 1_938_149,
            "block_id": BLOCK_1938149_ID,
            "verified_onchain": True,
        }
    )
    append_payout_log_entry(
        {
            "tx_id": tx18_id,
            "kind": "fee_split",
            "from_address": client.v16_dark_bank_meta["p2s_address"],
            "to_address": OWNER_TREASURY_ADDRESS,
            "amount_nanoerg": int(tx18_res["settlement_payout_nanoerg"]),
            "fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
            "remaining_float_nanoerg": int(tx18_res["new_vault_box"]["value"]),
            "inclusion_height": confirmed[tx18_id]["inclusion_height"],
            "block_id": confirmed[tx18_id]["block_id"],
            "verified_onchain": True,
        }
    )

    proof_bundle = {
        "schema": "valun-v16-mainnet-lifecycle-proofs/1",
        "network": "ergo-mainnet",
        "v16_contract_p2s_address": client.v16_dark_bank_meta["p2s_address"],
        "v16_ergo_tree_bytes": client.v16_dark_bank_meta["ergo_tree_bytes"],
        "v16_ergo_tree_blake2b256": client.v16_dark_bank_meta["ergo_tree_blake2b256"],
        "vault_nft_id": VAULT_NFT_ID,
        "bank_hot_pubkey": bank_hot_pk_hex,
        "owner_treasury_address": OWNER_TREASURY_ADDRESS,
        "inclusion_height": max(v["inclusion_height"] for v in confirmed.values()),
        "final_live_v16_vault_box_id": tx18_res["new_vault_box_id"],
        "final_live_v16_vault_reserve_nanoerg": int(tx18_res["new_vault_box"]["value"]),
        "final_active_hidden_bills": int(tx18_res["active_bills_after"]),
        "final_total_bills_settled": int(tx18_res["total_bills_settled_after"]),
        "confirmed_v16_lifecycle_txs": {
            "tx13_v15_to_v16_sovereign_upgrade": {
                "tx_id": TX13_ID,
                "inclusion_height": 1_938_149,
                "block_id": BLOCK_1938149_ID,
                "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{TX13_ID}",
                "v16_initial_reserve_nanoerg": 17_500_000,
                "restored_hot_float_nanoerg": 4_000_000,
            },
            "tx14_v16_action4_autonomous_l1_treasury_sweep": {
                "tx_id": TX14_ID,
                "inclusion_height": 1_938_149,
                "block_id": BLOCK_1938149_ID,
                "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{TX14_ID}",
                "signed_by": "Fly.io bankHotPk pure-Python 88B CAND (ZERO cold key!)",
                "owner_treasury_address": OWNER_TREASURY_ADDRESS,
                "swept_to_owner_nanoerg": 1_500_000,
                "post_sweep_vault_nanoerg": 15_000_000,
            },
            "tx15_v16_action0_blinded_underwrite": {
                "tx_id": TX15_ID,
                "inclusion_height": 1_938_149,
                "block_id": BLOCK_1938149_ID,
                "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{TX15_ID}",
                "signed_by": "Fly.io bankHotPk 88B CAND (IN0, 0 vault outflow) + WSL Hot Float P2PK (IN1)",
                "spawned_v15_bill4_box_id": "63878ed6ca2236a8203741e59e7eb1ea402763907774022bb04643cd6093e06b",
                "v16_range64_bill_root_hex": "b7c004ba95f9a016b4fd824e05b9acee9f295e5ecd547eccdc31a1e1fbe2294e",
                "active_bills_after": 1,
            },
            "tx16_v161_cross_vm_composable_upgrade": {
                "tx_id": tx16_id,
                **confirmed[tx16_id],
                "v161_genesis_box_id": tx16_v161_id,
                "v161_initial_reserve_nanoerg": v161_init_val,
                "restored_hot_float_nanoerg": restored_float_val,
                "cross_vm_fix": "Action 3 puts plain-P2PK settlement at OUTPUTS(0) and V16.1 Vault at OUTPUTS(1) for Scala ergo-6.0.8 V15 Path 1 composability",
            },
            "tx17_v161_action0_blinded_underwrite": {
                "tx_id": tx17_id,
                **confirmed[tx17_id],
                "signed_by": "Fly.io bankHotPk 88B CAND (IN0, 0 vault outflow) + WSL Hot Float P2PK (IN1)",
                "spawned_v15_bill5_box_id": tx17_res["new_bill_box_id"],
                "v16_range64_bill_root_hex": tx17_res["v16_range64_bill_root_hex"],
                "active_bills_after": 1,
            },
            "tx18_atomic_v15_path1_plus_v161_action3_settle_recycle": {
                "tx_id": tx18_id,
                **confirmed[tx18_id],
                "signed_by": "Bearer V15 Path 1 88B CAND (IN0) + Fly.io V16.1 Action 3 88B CAND (IN1) + WSL Sponsor P2PK (IN2)",
                "atomic_owner_settlement_payout_nanoerg": int(tx18_res["settlement_payout_nanoerg"]),
                "compounded_net_gain_nanoerg": int(tx18_res["compounded_net_gain_nanoerg"]),
                "final_vault_reserve_nanoerg": int(tx18_res["new_vault_box"]["value"]),
                "active_bills_after": 0,
                "total_bills_settled_after": 1,
            },
        },
        "recorded_at": int(time.time()),
    }
    out_path = REPO_ROOT / "contracts" / "V16_MAINNET_LIFECYCLE_PROOFS.json"
    out_path.write_text(json.dumps(proof_bundle, indent=2) + "\n", encoding="utf-8")
    shutil.copy2(out_path, REPO_ROOT / "valun_core" / "package_data" / out_path.name)
    print(f"\nALL 6 V16 ERGO MAINNET TXS (#13-#18) CONFIRMED & PERSISTED -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
