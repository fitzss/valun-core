"""Autonomous Ergo Mainnet Operating Float & Owner Treasury Sweep Daemon.

Safety & Key-Isolation Architecture:
  - Strictly routes payouts ONLY to immutable `OWNER_TREASURY_ADDRESS`
    (`9gbECjw7whGSfskdZyaHN42Qh7JMs3muXUozg6BW4kNXGR2Ghe4`).
  - Never prints, reads, or logs private key material in Python memory or stdout.
  - When `--execute-wsl` is passed, signing runs inside an isolated Ubuntu WSL Node.js subprocess
    using `ergo-lib-wasm-nodejs` against `/home/fitzd/valun-ergo-mainnet-pilot/tracker-key.json`
    (`0600`), pre-validates via Mainnet `/transactions/check`, broadcasts to dual Ergo Mainnet
    full nodes, verifies block inclusion on-chain, and appends an immutable JSONL audit record.
  - Defaults to dry-run (`--once` without `--execute-wsl`).
"""

from __future__ import annotations

import argparse
import json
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
from valun_core.treasury import (
    OPERATING_FLOAT_FLOOR_NANOERG,
    OPERATING_HOT_WALLET_ADDRESS,
    OWNER_TREASURY_ADDRESS,
    OWNER_TREASURY_ERGO_TREE_HEX,
    append_payout_log_entry,
    build_mainnet_treasury_sweep_tx,
    get_live_treasury_status,
    validate_owner_treasury_address,
)

WSL_SIGNER_JS = r"""
const fs = require('fs');
const wasm = require('/home/fitzd/vlergo/app/ergo/node_modules/ergo-lib-wasm-nodejs');

const reqPath = process.argv[2];
const outPath = process.argv[3];
const req = JSON.parse(fs.readFileSync(reqPath, 'utf8'));
const keyObj = JSON.parse(fs.readFileSync('/home/fitzd/valun-ergo-mainnet-pilot/tracker-key.json', 'utf8'));
const skHex = keyObj.secret_hex || keyObj.secret_key_hex || keyObj.secretHex || keyObj.private_key_hex;
if (!skHex || skHex.length !== 64) {
  throw new Error('tracker-key.json missing 64-hex secret key');
}

const dlogSecret = wasm.SecretKey.dlog_from_bytes(Buffer.from(skHex, 'hex'));
const secrets = new wasm.SecretKeys();
secrets.add(dlogSecret);
const wallet = wasm.Wallet.from_secrets(secrets);

const blockHeaders = wasm.BlockHeaders.from_json(req.headers);
const preHeader = wasm.PreHeader.from_block_header(blockHeaders.get(0));
const params = wasm.Parameters.default_parameters();
const ctx = new wasm.ErgoStateContext(preHeader, blockHeaders, params);

const unsignedTx = wasm.UnsignedTransaction.from_json(JSON.stringify(req.unsigned_tx));
const inputBoxes = wasm.ErgoBoxes.from_boxes_json(req.input_boxes);
const dataInputs = wasm.ErgoBoxes.empty();

const signedTx = wallet.sign_transaction(ctx, unsignedTx, inputBoxes, dataInputs);
fs.writeFileSync(outPath, JSON.stringify({
  tx_id: signedTx.id().to_str(),
  signed_tx: JSON.parse(signedTx.to_json()),
}));
"""


def _win_to_wsl_path(p: pathlib.Path) -> str:
    s = str(p.resolve())
    drive = s[0].lower()
    rest = s[2:].replace("\\", "/")
    return f"/mnt/{drive}{rest}"


def _fetch_last_headers(client: ErgoMainnetClient, count: int = 10) -> list[dict[str, Any]]:
    for url in (client.secondary_url, client.primary_url):
        if not url:
            continue
        try:
            req = urllib.request.Request(f"{url}/blocks/lastHeaders/{count}", headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if isinstance(data, list) and len(data) >= count:
                    return data
        except Exception:
            continue
    raise RuntimeError("failed to fetch last 10 Ergo Mainnet block headers from dual nodes")


def _sign_via_wsl(
    unsigned_bundle: dict[str, Any],
    headers: list[dict[str, Any]],
    *,
    wsl_distro: str = "Ubuntu",
) -> dict[str, Any]:
    """Sign an unsigned EIP-12/Ergo-Node TX inside isolated Ubuntu WSL using tracker-key.json (0600)."""
    eip12 = unsigned_bundle["eip12_unsigned_tx"]
    # Verify output[0] strictly targets immutable OWNER_TREASURY_ERGO_TREE_HEX BEFORE signing!
    outs = eip12["outputs"]
    if not outs or outs[0].get("ergoTree") != OWNER_TREASURY_ERGO_TREE_HEX:
        raise RuntimeError("SECURITY ABORT: output[0].ergoTree does not match immutable OWNER_TREASURY_ERGO_TREE_HEX")

    with tempfile.TemporaryDirectory(prefix="valun-treasury-sign-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        js_file = tmp / "sign_treasury.cjs"
        req_file = tmp / "req.json"
        out_file = tmp / "signed.json"

        js_file.write_text(WSL_SIGNER_JS, encoding="utf-8")
        req_payload = {
            "headers": headers,
            "unsigned_tx": unsigned_bundle["ergo_node_unsigned_tx"],
            "input_boxes": [
                {
                    "boxId": inp["boxId"],
                    "transactionId": inp["transactionId"],
                    "index": inp["index"],
                    "ergoTree": inp["ergoTree"],
                    "creationHeight": inp["creationHeight"],
                    "value": int(inp["value"]),
                    "assets": [{"tokenId": a["tokenId"], "amount": int(a["amount"])} for a in inp["assets"]],
                    "additionalRegisters": inp["additionalRegisters"],
                }
                for inp in eip12["inputs"]
            ],
        }
        req_file.write_text(json.dumps(req_payload), encoding="utf-8")

        cmd = [
            "wsl.exe",
            "-d",
            wsl_distro,
            "--",
            "/home/fitzd/.local/opt/node/bin/node",
            _win_to_wsl_path(js_file),
            _win_to_wsl_path(req_file),
            _win_to_wsl_path(out_file),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"WSL signer failed (rc={proc.returncode}): {proc.stderr.strip()}")
        return json.loads(out_file.read_text(encoding="utf-8"))


def _wait_for_mainnet_confirmation(
    tx_id: str,
    *,
    expected_amount_nanoerg: int,
    timeout_sec: int = 600,
    poll_sec: float = 12.0,
) -> dict[str, Any]:
    """Wait until tx_id confirms on Ergo Mainnet Explorer and verify output[0] reached OWNER_TREASURY_ADDRESS."""
    deadline = time.time() + timeout_sec
    url = f"https://api.ergoplatform.com/api/v1/transactions/{tx_id}"
    last_err = ""
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "valun-treasury/1"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                tx = json.loads(resp.read().decode("utf-8"))
            inc_h = int(tx.get("inclusionHeight") or 0)
            if inc_h > 0:
                matched_out = None
                for o in tx.get("outputs") or []:
                    if (
                        str(o.get("address") or "") == OWNER_TREASURY_ADDRESS
                        and str(o.get("ergoTree") or "") == OWNER_TREASURY_ERGO_TREE_HEX
                        and int(o.get("value") or 0) == int(expected_amount_nanoerg)
                    ):
                        matched_out = o
                        break
                if matched_out is None:
                    raise RuntimeError(
                        f"confirmed TX {tx_id} did not contain expected {expected_amount_nanoerg} nanoERG output to {OWNER_TREASURY_ADDRESS}"
                    )
                return {
                    "confirmed": True,
                    "tx_id": tx_id,
                    "inclusion_height": inc_h,
                    "block_id": str(tx.get("blockId") or ""),
                    "output_box_id": str(matched_out.get("boxId") or ""),
                    "amount_nanoerg": int(matched_out["value"]),
                    "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{tx_id}",
                }
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(poll_sec)
    raise TimeoutError(f"timed out after {timeout_sec}s waiting for Mainnet confirmation of {tx_id} (last={last_err})")


def run_cycle(args: argparse.Namespace) -> int:
    validate_owner_treasury_address(OWNER_TREASURY_ADDRESS)
    client = ErgoMainnetClient()

    if args.dust_test:
        bundle = build_mainnet_treasury_sweep_tx(
            client=client,
            from_address=OPERATING_HOT_WALLET_ADDRESS,
            destination_address=OWNER_TREASURY_ADDRESS,
            dust_test_mode=True,
            dust_amount_nanoerg=int(args.dust_amount_nanoerg),
        )
    else:
        status = get_live_treasury_status(client=client)
        plan = status["current_sweep_plan"]
        if not plan["should_sweep"] or not plan["auto_sweep_armed"]:
            print(
                json.dumps(
                    {
                        "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "action": "hold_operating_float",
                        "owner_treasury_address": OWNER_TREASURY_ADDRESS,
                        "auto_sweep_armed": plan["auto_sweep_armed"],
                        "reason": plan["reason"],
                        "liquid_erg_nanoerg": plan["liquid_erg_nanoerg"],
                        "operating_float_floor_nanoerg": OPERATING_FLOAT_FLOOR_NANOERG,
                        "high_water_trigger_nanoerg": plan["high_water_trigger_nanoerg"],
                        "headroom_to_trigger_nanoerg": plan["headroom_to_trigger_nanoerg"],
                    }
                ),
                flush=True,
            )
            return 0
        bundle = build_mainnet_treasury_sweep_tx(
            client=client,
            from_address=OPERATING_HOT_WALLET_ADDRESS,
            destination_address=OWNER_TREASURY_ADDRESS,
            dust_test_mode=False,
        )

    summary = bundle["summary"]
    if not args.execute_wsl:
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "kind": bundle["kind"],
                    "owner_treasury_address": OWNER_TREASURY_ADDRESS,
                    "summary": summary,
                },
                indent=2,
            ),
            flush=True,
        )
        return 0

    headers = _fetch_last_headers(client, count=10)
    signed_res = _sign_via_wsl(bundle, headers, wsl_distro=args.wsl_distro)
    signed_tx = signed_res["signed_tx"]
    bcast = client.broadcast_signed_tx(signed_tx)
    tx_id = str(bcast["tx_id"])
    print(
        json.dumps(
            {
                "event": "broadcast_accepted",
                "kind": bundle["kind"],
                "tx_id": tx_id,
                "payout_nanoerg": summary["payout_nanoerg"],
                "retained_float_nanoerg": summary["retained_float_nanoerg"],
                "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{tx_id}",
            }
        ),
        flush=True,
    )

    conf = _wait_for_mainnet_confirmation(
        tx_id,
        expected_amount_nanoerg=int(summary["payout_nanoerg"]),
        timeout_sec=int(args.confirm_timeout_sec),
    )
    logged = append_payout_log_entry(
        {
            "kind": bundle["kind"],
            "tx_id": tx_id,
            "inclusion_height": conf["inclusion_height"],
            "block_id": conf["block_id"],
            "from_address": OPERATING_HOT_WALLET_ADDRESS,
            "to_address": OWNER_TREASURY_ADDRESS,
            "amount_nanoerg": summary["payout_nanoerg"],
            "tokens_swept": summary["tokens_swept"],
            "fee_nanoerg": summary["miner_fee_nanoerg"],
            "remaining_float_nanoerg": summary["retained_float_nanoerg"],
            "verified_onchain": True,
        }
    )
    print(json.dumps({"event": "confirmed_and_logged", "confirmation": conf, "log_entry": logged}, indent=2), flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Valun Ergo Mainnet Operating Float + Owner Treasury Sweep Daemon")
    p.add_argument("--dust-test", action="store_true", help="Run single bounded live dust test to OWNER_TREASURY_ADDRESS")
    p.add_argument("--dust-amount-nanoerg", type=int, default=2_000_000, help="Dust test nanoERG (default 2_000_000 = 0.002 ERG)")
    p.add_argument("--execute-wsl", action="store_true", help="Sign via isolated Ubuntu WSL signer and broadcast to Ergo Mainnet")
    p.add_argument("--wsl-distro", default="Ubuntu", help="WSL distro holding tracker-key.json (default Ubuntu)")
    p.add_argument("--confirm-timeout-sec", type=int, default=600, help="Seconds to wait for Mainnet block confirmation")
    p.add_argument("--interval", type=float, default=120.0, help="Polling interval in seconds when running continuously")
    p.add_argument("--once", action="store_true", help="Run a single sweep evaluation / execution cycle and exit")
    args = p.parse_args(argv)

    if args.once or args.dust_test:
        return run_cycle(args)
    while True:
        try:
            run_cycle(args)
        except Exception as exc:
            print(json.dumps({"event": "cycle_error", "error": str(exc)}), flush=True)
        time.sleep(max(15.0, float(args.interval)))


if __name__ == "__main__":
    raise SystemExit(main())
