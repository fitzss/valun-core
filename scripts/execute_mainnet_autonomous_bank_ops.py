"""Execute 3 Live Autonomous Ergo Mainnet Vault Operations Signed by Fly.io `bankHotPk` Pure-Python Sigma Prover:

  TX #10 — V15 ZK Solvency Vault Action 0 (`BLINDED UNDERWRITE`):
    100% autonomously signed & broadcast by Fly.io `valun-peer` (88-byte `CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))`
    proof computed in pure Python with ZERO Rust/WASM!), transitioning live V15 Vault `0c480f6d...` from
    `activeBills = 0 -> 1` and spawning a live V15 Shielded Dark-Pool Bill hiding `0.010 ERG` + V16 64-bit Range Proof!

  TX #11 — V15 ZK Solvency Vault Action 1 (`PUBLIC ZERO-KNOWLEDGE SOLVENCY ATTESTATION`):
    Multi-party distributed atomic co-signing across 2 isolated security boundaries (ZERO key ever crosses network!):
      - INPUTS(0) (Live V15 Vault): signed on Fly.io `valun-peer` (`CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))`),
        proving in Ergo L1 consensus `22.5M >= 10M hidden liability + 5M floor` without revealing any individual bill!
      - INPUTS(1) (Sponsor fee UTXO on `9gFVo...`): co-signed locally inside isolated Ubuntu WSL (`tracker-key.json`)!

  TX #12 — V12 Autonomous Bank Vault Action 3 (`MULTILATERAL CLEARING & SCOREX AVL+ BOOK ANCHOR`):
    Multi-party distributed atomic co-signing:
      - INPUTS(0) (Live V12 Bank Vault `f43b0a2e...`): signed on Fly.io `valun-peer` (56-byte `ProveDlog(bankHotPk)`),
        incrementing on-chain `totalDealsSettled: 0 -> 3` and anchoring live 32-byte Scorex AVL+ digest in `R8`!
      - INPUTS(1) (Sponsor fee UTXO): co-signed locally inside isolated Ubuntu WSL!
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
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

from valun_core.ergo_mainnet import ERGO_EXPLORER_WEB, ErgoMainnetClient
from valun_core.ergo_sigma_prover import compute_tx_id, tx_bytes_to_sign
from valun_core.ergo_tx import compute_ergo_box_id
from valun_core.treasury import OPERATING_HOT_WALLET_ADDRESS, PROTECTED_TOKEN_IDS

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
    with tempfile.TemporaryDirectory(prefix="valun-cosign-") as td:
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


def _post_json(url: str, body: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"POST {url} -> HTTP {exc.code}: {detail}") from exc


def _wait_confirmed(tx_ids: list[str], timeout_sec: int = 600) -> dict[str, dict[str, Any]]:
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
                    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "valun-hot-ops/1"})
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        tx = json.loads(resp.read().decode("utf-8"))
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Execute live autonomous Fly.io bankHotPk Mainnet vault operations")
    ap.add_argument("--bank-url", default="https://valun-peer.fly.dev")
    ap.add_argument("--operator-token", default=os.environ.get("VALUN_OPERATOR_TOKEN", ""))
    ap.add_argument("--broadcast", action="store_true")
    ap.add_argument("--confirm-timeout-sec", type=int, default=600)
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

    # Fetch sponsor pure-ERG box on 9gFVo... (never touches Tracker Singleton NFT!)
    hot_boxes = client.fetch_unspent_boxes(OPERATING_HOT_WALLET_ADDRESS, limit=25)
    pure_hot = [
        b for b in hot_boxes
        if not (b.get("assets") or [])
        and all(str(a.get("tokenId", "")).lower() not in PROTECTED_TOKEN_IDS for a in (b.get("assets") or []))
    ]
    pure_hot.sort(key=lambda b: int(b["value"]), reverse=True)
    if not pure_hot or int(pure_hot[0]["value"]) < 2_000_000:
        raise RuntimeError(f"need >= 2,000,000 nanoERG pure-ERG sponsor box on {OPERATING_HOT_WALLET_ADDRESS}")
    sponsor_box = pure_hot[0]

    # 1. TX #10: Fly.io autonomously signs V15 Solvency Vault Action 0 (`BLINDED UNDERWRITE`, 0 -> 1 active hidden bill)
    a0 = _post_json(
        f"{base}/bank/mainnet/hot-sign/v15-underwrite",
        {
            "hidden_face_nanoerg": 10_000_000,
            "bill_collateral_nanoerg": 1_500_000,
            "work_spec": "valun-v15-autonomous-bank-hot-pk-mainnet-bill-3",
            "operator_token": op_tok,
            "auto_broadcast": False,
        },
    )
    tx10 = a0["signed_tx"]
    assert compute_tx_id(tx10) == a0["tx_id"]
    chk10 = client.check_signed_tx(tx10)
    print(json.dumps({"event": "tx10_check", "valid": chk10.get("valid"), "tx_id": a0["tx_id"], "detail": chk10.get("detail")}), flush=True)
    if not chk10.get("valid"):
        raise RuntimeError(f"TX #10 (V15 Action 0 signed by Fly.io) rejected by Mainnet /transactions/check: {chk10}")

    # 2. TX #11: Fly.io autonomously signs V15 Solvency Vault Action 1 (`PUBLIC ZK SOLVENCY ATTESTATION` on activeBills=1!)
    a1 = _post_json(
        f"{base}/bank/mainnet/hot-sign/v15-solvency",
        {
            "vault_box": a0["new_vault_box"],
            "sponsor_utxos": [sponsor_box],
        },
    )
    tx11 = a1["partially_signed_tx"]
    assert compute_tx_id(tx11) == a1["tx_id"]
    tx11["inputs"][1]["spendingProof"]["proofBytes"] = _cosign_p2pk_via_wsl(tx11)

    # Derive exact sponsor change box output from TX #11 for chaining into TX #12!
    change_out11 = tx11["outputs"][1]
    assert int(change_out11["value"]) >= 1_000_000
    change_box11_id = compute_ergo_box_id(
        value=int(change_out11["value"]),
        ergo_tree_hex=str(change_out11["ergoTree"]),
        creation_height=int(change_out11["creationHeight"]),
        assets=[],
        registers={},
        tx_id_hex=a1["tx_id"],
        index=1,
    ).hex()
    sponsor_box_for_tx12 = {
        "boxId": change_box11_id,
        "transactionId": a1["tx_id"],
        "index": 1,
        "value": int(change_out11["value"]),
        "ergoTree": str(change_out11["ergoTree"]),
        "assets": [],
        "creationHeight": int(change_out11["creationHeight"]),
        "additionalRegisters": {},
    }

    # 3. TX #12: Fly.io autonomously signs V12 Bank Vault Action 3 (`MULTILATERAL CLEARING & SCOREX AVL+ ANCHOR`)
    a3 = _post_json(
        f"{base}/bank/mainnet/hot-sign/v12-toll-anchor",
        {
            "toll_collected_nanoerg": 0,
            "cleared_count": 3,
            "sponsor_utxos": [sponsor_box_for_tx12],
        },
    )
    tx12 = a3["partially_signed_tx"]
    assert compute_tx_id(tx12) == a3["tx_id"]
    tx12["inputs"][1]["spendingProof"]["proofBytes"] = _cosign_p2pk_via_wsl(tx12)

    if not args.broadcast:
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "tx10_v15_action0_check_valid": True,
                    "tx10_id": a0["tx_id"],
                    "tx11_id": a1["tx_id"],
                    "tx12_id": a3["tx_id"],
                },
                indent=2,
            ),
            flush=True,
        )
        return 0

    for label, tx in (("tx10_v15_action0", tx10), ("tx11_v15_action1", tx11), ("tx12_v12_action3", tx12)):
        bcast = client.broadcast_signed_tx(tx)
        print(json.dumps({"event": "broadcast_accepted", "label": label, "tx_id": bcast["tx_id"]}), flush=True)
        time.sleep(2.0)

    confs = _wait_confirmed([a0["tx_id"], a1["tx_id"], a3["tx_id"]], timeout_sec=args.confirm_timeout_sec)

    receipt = {
        "schema": "valun-autonomous-bank-hot-mainnet-ops/1",
        "executed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "network": "ergo-mainnet",
        "signer_engine": "valun_core.ergo_sigma_prover.ProtocolBoundedBankSigner (pure-Python Ergo 6.0.8 L1 Sigma Prover on Fly.io)",
        "bank_hot_pubkey": "033d1c517e718c20f6492cf6e33812fb4dc5fb360cbdfc28ef3e5b768c75098eb8",
        "owner_cold_key_exposed_to_server": False,
        "inclusion_height": max(c["inclusion_height"] for c in confs.values()),
        "confirmed_autonomous_ops": {
            "tx10_v15_vault_action0_blinded_underwrite": {
                "contract": "v15_zk_solvency_vault.es (582B)",
                "action": "Action 0 — Homomorphic Blinded Underwrite (0 -> 1 active hidden bills)",
                "sigma_proof": a0["sigma_proof"]["sigma_tree"],
                "proof_bytes_len": len(bytes.fromhex(a0["sigma_proof"]["proof_bytes_hex"])),
                "tx_id": a0["tx_id"],
                "explorer_url": confs[a0["tx_id"]]["explorer_url"],
                "inclusion_height": confs[a0["tx_id"]]["inclusion_height"],
                "block_id": confs[a0["tx_id"]]["block_id"],
                "new_vault_box_id": a0["new_vault_box_id"],
                "spawned_shielded_bill_box_id": a0["new_bill_box_id"],
                "hidden_face_committed_nanoerg": a0["hidden_face_nanoerg"],
                "c_liab_out_hex": a0["c_liab_out_hex"],
                "v16_range64_bill_root_hex": a0["v16_range64_bill_root_hex"],
                "self_funded_100pct_autonomous_fly_io_tx": True,
            },
            "tx11_v15_vault_action1_public_zk_solvency": {
                "contract": "v15_zk_solvency_vault.es (582B)",
                "action": "Action 1 — Public Zero-Knowledge Aggregate Solvency Attestation (0 ERG outflow)",
                "sigma_proof": a1["sigma_proof"]["sigma_tree"],
                "proof_bytes_len": len(bytes.fromhex(a1["sigma_proof"]["proof_bytes_hex"])),
                "tx_id": a1["tx_id"],
                "explorer_url": confs[a1["tx_id"]]["explorer_url"],
                "inclusion_height": confs[a1["tx_id"]]["inclusion_height"],
                "block_id": confs[a1["tx_id"]]["block_id"],
                "refreshed_vault_box_id": a1["refreshed_vault_box_id"],
                "vault_reserve_nanoerg": a1["vault_reserve_nanoerg"],
                "disclosed_total_liabilities_nanoerg": a1["disclosed_total_liabilities_nanoerg"],
                "min_reserve_floor_nanoerg": a1["min_reserve_floor_nanoerg"],
                "excess_solvency_buffer_nanoerg": a1["excess_solvency_buffer_nanoerg"],
                "individual_clients_or_amounts_disclosed": 0,
            },
            "tx12_v12_vault_action3_clearing_avl_anchor": {
                "contract": "v12_autonomous_bank_vault.es (1,041B)",
                "action": "Action 3 — Multilateral Clearing Accounting & Scorex AVL+ Book Anchor",
                "sigma_proof": a3["sigma_proof"]["sigma_tree"],
                "proof_bytes_len": len(bytes.fromhex(a3["sigma_proof"]["proof_bytes_hex"])),
                "tx_id": a3["tx_id"],
                "explorer_url": confs[a3["tx_id"]]["explorer_url"],
                "inclusion_height": confs[a3["tx_id"]]["inclusion_height"],
                "block_id": confs[a3["tx_id"]]["block_id"],
                "cleared_count_added": a3["cleared_count_added"],
                "total_deals_settled_after": a3["total_deals_settled_after"],
                "avl_digest_anchored_hex": a3["avl_digest_anchored_hex"],
                "owner_treasury_address": a3["owner_treasury_address"],
            },
        },
    }

    for target in (
        REPO_ROOT / "contracts" / "BANK_HOT_MAINNET_OPS.json",
        REPO_ROOT / "valun_core" / "package_data" / "BANK_HOT_MAINNET_OPS.json",
    ):
        target.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({"event": "all_3_autonomous_bank_hot_ops_confirmed", "receipt": receipt}, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
