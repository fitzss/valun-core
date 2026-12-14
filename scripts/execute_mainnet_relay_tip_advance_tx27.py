"""Execute LIVE Ergo Mainnet TX #27: Permissionless 0B-Proof 6-Header `BitcoinHeaderRelay` Tip Advance.

Advances our live Ergo Mainnet `BitcoinHeaderRelay` singleton NFT (`18ebfc4778bddb89...`,
live box `72193ea3...` @ BTC `#978,290`) by the maximum 6-header batch (`#978,291..#978,296`)
using pure-Python `ScorexBatchAVLProver` + `build_relay_tip_advance_tx` (0 B proof on `IN(0)`!),
pre-validates via live Ergo Mainnet `/transactions/check`, broadcasts, waits for on-chain
confirmation, and updates `contracts/V14_V17_BTC_SPV_MAINNET_PROOFS.json` + `package_data`.

Zero secrets ever printed, logged, or written to disk.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import time
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from valun_core.btc_spv import (
    CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
    CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
    CANONICAL_MAINNET_RELAY_NFT_ID,
    build_relay_tip_advance_tx,
    fetch_btc_headers_range,
    reconstruct_relay_avl_prover,
)
from valun_core.ergo_mainnet import ERGO_EXPLORER_WEB, ErgoMainnetClient
from valun_core.ergo_sigma_prover import prove_dlog_sigma, tx_bytes_to_sign
from valun_core.schnorr import KeyPair
from valun_core.treasury import OPERATING_HOT_WALLET_ADDRESS


def _load_wsl_sponsor_secret32() -> bytes:
    """Read hot-float sponsor key directly from WSL 0600 file into memory only (never printed/persisted)."""
    out = subprocess.check_output(
        ["wsl.exe", "-d", "Ubuntu", "--", "cat", "/home/fitzd/valun-ergo-mainnet-pilot/tracker-key.json"],
        text=True,
    )
    obj = json.loads(out)
    for k in ("secret_hex", "secretKeyHex", "privateKeyHex", "privkey_hex", "secret"):
        if isinstance(obj.get(k), str) and len(obj[k].strip()) == 64:
            return bytes.fromhex(obj[k].strip())
    raise RuntimeError("could not locate 64-hex secret key in WSL tracker-key.json")


def _wait_for_confirmation(client: ErgoMainnetClient, tx_id: str, timeout_sec: int = 420) -> dict[str, Any]:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_sec:
        try:
            data = client._http_req(f"{client.explorer_api_url}/transactions/{tx_id}")
            if isinstance(data, dict) and data.get("inclusionHeight"):
                return {
                    "tx_id": tx_id,
                    "inclusion_height": int(data["inclusionHeight"]),
                    "block_id": str(data.get("blockId", "")),
                    "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{tx_id}",
                }
        except Exception:
            pass
        time.sleep(8)
    raise TimeoutError(f"TX {tx_id} not confirmed within {timeout_sec}s")


def main() -> int:
    client = ErgoMainnetClient()
    relays = client.fetch_unspent_boxes(client.v14_btc_relay_meta["p2s_address"], limit=10)
    relay_box = next(
        (b for b in relays if any(a.get("tokenId") == CANONICAL_MAINNET_RELAY_NFT_ID for a in b.get("assets", []))),
        None,
    )
    if relay_box is None:
        raise RuntimeError("live BitcoinHeaderRelay box not found on Ergo Mainnet")

    # Seed #978,287..#978,290 from bundled fixture
    fix_path = ROOT / "contracts" / "btc_mainnet_978288_fitz_taproot_spv.json"
    fix = json.loads(fix_path.read_text(encoding="utf-8"))
    cached = {int(fix["anchor_height"]): bytes.fromhex(fix["anchor_header_hex"])}
    for idx, hh in enumerate(fix["append_headers_hex"]):
        cached[int(fix["anchor_height"]) + 1 + idx] = bytes.fromhex(hh)

    regs = relay_box["additionalRegisters"]
    r8 = regs["R8"]["serializedValue"] if isinstance(regs["R8"], dict) else regs["R8"]
    expected_digest33 = bytes.fromhex(r8)[1:34]

    # Decode current relay tip height
    from valun_core.ergo_mainnet import decode_btc_header_relay_box

    dec = decode_btc_header_relay_box(relay_box)
    cur_tip = int(dec["btc_tip_height"])
    print(f"Live BitcoinHeaderRelay: box={relay_box['boxId']} value={relay_box['value']} tip=#{cur_tip}")

    prover, _, cached = reconstruct_relay_avl_prover(
        anchor_height=CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
        tip_height=cur_tip,
        init_cum_work=CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
        expected_r8_digest33=expected_digest33,
        cached_headers=cached,
        allow_network=True,
    )
    print(f"Verified bit-exact R8 AVL+ digest at #{cur_tip}: {prover.digest_hex()}")

    target_start = cur_tip + 1
    target_end = cur_tip + 6
    next6 = fetch_btc_headers_range(target_start, target_end)
    raw6 = [next6[h] for h in range(target_start, target_end + 1)]
    print(f"Fetched & PoW-verified 6 real Bitcoin Mainnet headers: #{target_start}..#{target_end}")

    utxos = client.fetch_unspent_boxes(OPERATING_HOT_WALLET_ADDRESS, limit=10)
    pure = [b for b in utxos if not (b.get("assets") or [])]
    if not pure:
        raise RuntimeError(f"no pure-ERG sponsor UTXOs on {OPERATING_HOT_WALLET_ADDRESS}")

    height = client._resolve_live_height()
    tx_pkg = build_relay_tip_advance_tx(
        relay_box=relay_box,
        next_headers_raw80=raw6,
        prover=prover,
        creation_height=height,
        sponsor_utxos=pure,
    )

    # Sign ONLY IN(1) sponsor P2PK input; IN(0) BitcoinHeaderRelay has 0 B permissionless proof!
    sponsor_sk32 = _load_wsl_sponsor_secret32()
    msg_bytes = tx_bytes_to_sign(tx_pkg["unsigned_tx"])
    sig_proof = prove_dlog_sigma(sponsor_sk32, msg_bytes)

    signed_tx = json.loads(json.dumps(tx_pkg["partially_signed_tx"]))
    assert signed_tx["inputs"][0]["spendingProof"]["proofBytes"] == ""
    signed_tx["inputs"][1]["spendingProof"]["proofBytes"] = sig_proof.hex()

    # Pre-validate on live Ergo Mainnet full node before broadcasting!
    chk = client.check_signed_tx(signed_tx)
    print("Mainnet /transactions/check:", chk)
    if not chk.get("valid"):
        raise RuntimeError(f"/transactions/check rejected TX #27: {chk}")

    br = client.broadcast_signed_tx(signed_tx)
    print("BROADCAST LIVE ERGO MAINNET TX #27:", br["tx_id"], br["explorer_url"])
    conf = _wait_for_confirmation(client, br["tx_id"])
    print("CONFIRMED ON ERGO MAINNET:", conf)

    # Persist receipt into V14_V17_BTC_SPV_MAINNET_PROOFS.json + package_data mirror
    proofs_path = ROOT / "contracts" / "V14_V17_BTC_SPV_MAINNET_PROOFS.json"
    pkg_proofs_path = ROOT / "valun_core" / "package_data" / "V14_V17_BTC_SPV_MAINNET_PROOFS.json"
    proofs = json.loads(proofs_path.read_text(encoding="utf-8"))
    proofs["bitcoin_header_relay"]["live_tip_box_id"] = tx_pkg["new_relay_box_id"]
    proofs["bitcoin_header_relay"]["live_tip_btc_height"] = tx_pkg["to_btc_height"]
    proofs["bitcoin_header_relay"]["live_tip_value_nanoerg"] = int(tx_pkg["new_relay_box"]["value"])
    proofs["bitcoin_header_relay"]["avl_tip_digest_hex"] = tx_pkg["new_avl_digest_hex"]
    proofs["bitcoin_header_relay"]["total_real_btc_blocks_verified_on_ergo_l1"] = tx_pkg["to_btc_height"] - CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT
    proofs["restored_liquid_hot_float_nanoerg"] = 0
    proofs["confirmed_btc_spv_bridge_txs"]["tx27_permissionless_0b_6header_relay_tip_advance_978291_978296"] = {
        "tx_id": conf["tx_id"],
        "inclusion_height": conf["inclusion_height"],
        "block_id": conf["block_id"],
        "explorer_url": conf["explorer_url"],
        "proof_bytes_on_relay_input": 0,
        "btc_blocks_verified_on_ergo_l1": list(range(target_start, target_end + 1)),
        "appended_block_hashes": tx_pkg["appended_block_hashes"],
        "appended_headers_raw80_hex": [raw.hex() for raw in raw6],
        "avl_proof_bytes": tx_pkg["avl_proof_bytes"],
        "new_avl_digest_hex": tx_pkg["new_avl_digest_hex"],
        "relay_tip_box_id": tx_pkg["new_relay_box_id"],
        "relay_box_value_nanoerg": int(tx_pkg["new_relay_box"]["value"]),
    }
    proofs["recorded_at"] = int(time.time())
    rendered = json.dumps(proofs, indent=2) + "\n"
    proofs_path.write_text(rendered, encoding="utf-8")
    pkg_proofs_path.write_text(rendered, encoding="utf-8")
    print("Updated V14_V17_BTC_SPV_MAINNET_PROOFS.json + package_data mirror!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
