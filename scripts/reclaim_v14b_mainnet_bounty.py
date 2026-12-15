"""Dry-Run-First Operator Reclaim / Upgrade Tool for Live Legacy V14B Mainnet Tip-Bounty Box (`NEW-01`).

Context (`REDTEAM_REVERIFY_v093.md` -> `NEW-01` CRITICAL):
  The live Ergo Mainnet V14B Relay Tip-Bounty box `de4cddb11b2df3a793104c9f7e6b0a0d32e645bc23239878f5ec051d6e353dbf`
  (`4,400,000` nanoERG, `0.0044 ERG`) currently runs the pre-v0.9.4 `934 B` ErgoTree (`0abc81f2...`), whose Action 3
  post-target treasury sweep lacks an explicit `out2` miner-fee script/ratio bound once Bitcoin tip reaches `#980,500`.

Safety Guarantees:
  - STRICTLY DRY-RUN BY DEFAULT: NEVER broadcasts to Ergo Mainnet automatically.
  - ZERO PRIVATE KEYS: Never accepts, reads, or touches cold keys or mnemonics. Emits standard unsigned EIP-12
    JSON for offline cold-wallet / Nautilus signing under Action 2 (`ProveDlog(ownerColdPk)`).
  - Broadcast requires explicit `--broadcast --confirm-mainnet-spend --signed-tx <signed.json>`.

Two Action 2 Unsigned TX Plans Generated:
  1. `reclaim`: Sweeps `box.value - 1,000,000` nanoERG cleanly to immutable `OWNER_TREASURY_ADDRESS`
     (`9gbECjw7whGSfskdZyaHN42Qh7JMs3muXUozg6BW4kNXGR2Ghe4`) + `1,000,000` nanoERG miner fee.
  2. `upgrade`: Atomically migrates `box.value - 1,000,000` nanoERG to the `NEW-01`-hardened `1,087 B` `v0.9.4`
     `v14b_relay_tip_bounty.es` P2S (`47ebe5af...`) preserving exact `R4` & `R5` state (`high_water=978,302`, `paid=6`)
     + `1,000,000` nanoERG miner fee.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import (
    CANONICAL_MAINNET_RELAY_NFT_ID,
    LEGACY_V092_V14B_BOUNTY_P2S,
    LEGACY_V092_V14B_BOUNTY_TREE_HASH,
    ErgoMainnetClient,
    decode_v14b_bounty_box,
    encode_mainnet_p2pk_address,
)
from valun_core.ergo_sigma_prover import compute_tx_id
from valun_core.ergo_tx import (
    DEFAULT_TX_FEE_NANOERG,
    ERGO_MINER_FEE_TREE_HEX,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_long,
)
from valun_core.treasury import (
    OWNER_TREASURY_ADDRESS,
    OWNER_TREASURY_ERGO_TREE_HEX,
    OWNER_TREASURY_PUBKEY_HEX,
    validate_owner_treasury_address,
)

LIVE_LEGACY_V14B_BOX_ID = "de4cddb11b2df3a793104c9f7e6b0a0d32e645bc23239878f5ec051d6e353dbf"
LIVE_LEGACY_V14B_TX_ID = "e68e2477f36cf9223f7d78f6b6aceb8dcea5684c667e7d2a84912f36821953ca"


def _normalize_regs(raw_regs: Any) -> dict[str, str]:
    if not isinstance(raw_regs, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in raw_regs.items():
        if isinstance(v, dict) and "serializedValue" in v:
            out[str(k)] = str(v["serializedValue"])
        elif isinstance(v, str):
            out[str(k)] = v
    return out


def _eip12_input(box: dict[str, Any], ext: dict[str, str]) -> dict[str, Any]:
    return {
        "boxId": str(box["boxId"]),
        "transactionId": str(box.get("transactionId") or ""),
        "index": int(box.get("index", 0)),
        "ergoTree": str(box["ergoTree"]),
        "creationHeight": int(box.get("creationHeight", 0)),
        "value": str(int(box["value"])),
        "assets": [{"tokenId": str(a["tokenId"]), "amount": str(int(a["amount"]))} for a in (box.get("assets") or [])],
        "additionalRegisters": _normalize_regs(box.get("additionalRegisters")),
        "extension": dict(ext),
    }


def _eip12_output(out: dict[str, Any]) -> dict[str, Any]:
    return {
        "value": str(int(out["value"])),
        "ergoTree": str(out["ergoTree"]),
        "assets": [{"tokenId": str(a["tokenId"]), "amount": str(int(a["amount"]))} for a in (out.get("assets") or [])],
        "creationHeight": int(out["creationHeight"]),
        "additionalRegisters": dict(out.get("additionalRegisters") or {}),
    }


def build_offline_synthetic_legacy_box(
    *,
    owner_cold_pubkey_hex: str,
    creation_height: int = 1_938_300,
) -> dict[str, Any]:
    """Build an offline reference legacy V14B box matching the live 4.4M nanoERG Mainnet box shape for dry-run CI."""
    manifest = json.loads((ROOT / "contracts" / "COMPILED_MANIFEST.json").read_text(encoding="utf-8"))
    _ = manifest
    # Load legacy 934B ergoTree bytes via base58 decode of LEGACY_V092_V14B_BOUNTY_P2S (strip 1B prefix + 4B checksum)
    from valun_core.ergo_mainnet import b58decode

    raw_p2s = b58decode(LEGACY_V092_V14B_BOUNTY_P2S)
    legacy_tree_bytes = raw_p2s[1:-4]
    assert blake2b256(legacy_tree_bytes).hex() == LEGACY_V092_V14B_BOUNTY_TREE_HASH

    r4_bytes = (
        bytes.fromhex(CANONICAL_MAINNET_RELAY_NFT_ID)
        + bytes.fromhex(owner_cold_pubkey_hex)
        + bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    )
    return {
        "boxId": LIVE_LEGACY_V14B_BOX_ID,
        "transactionId": LIVE_LEGACY_V14B_TX_ID,
        "index": 1,
        "value": 4_400_000,
        "ergoTree": legacy_tree_bytes.hex(),
        "creationHeight": creation_height,
        "assets": [],
        "additionalRegisters": {
            "R4": sigma_coll_byte(r4_bytes),
            "R5": sigma_coll_long([350_000, 2_100_000, 1_000_000, 980_500, 978_302, 6]),
        },
    }


def build_v14b_action2_plans(
    *,
    live_box: dict[str, Any],
    creation_height: int,
    new_v14b_ergo_tree_hex: str,
    new_v14b_p2s_address: str,
    fee_nanoerg: int = DEFAULT_TX_FEE_NANOERG,
) -> dict[str, Any]:
    """Construct verified unsigned Action 2 (`reclaim` + `upgrade`) EIP-12 transaction plans with zero side effects."""
    validate_owner_treasury_address()
    dec = decode_v14b_bounty_box(live_box)
    if not dec.get("valid_v14b_bounty"):
        raise ValueError(f"box {live_box.get('boxId')} is not a valid V14B bounty box: {dec.get('error')}")
    if not dec.get("owner_treasury_pinned"):
        raise ValueError("V14B box R4 ownerTreasuryPk does not match immutable OWNER_TREASURY_ADDRESS")
    if str(dec.get("relay_nft_id", "")).lower() != CANONICAL_MAINNET_RELAY_NFT_ID:
        raise ValueError("V14B box R4 relayNftId does not match CANONICAL_MAINNET_RELAY_NFT_ID")

    box_val = int(live_box["value"])
    net_out = box_val - int(fee_nanoerg)
    if net_out < 1_000_000:
        raise ValueError(f"V14B box value ({box_val}) too low to cover fee ({fee_nanoerg}) + 1M dust floor")

    old_tree_bytes = bytes.fromhex(str(live_box["ergoTree"]))
    new_tree_bytes = bytes.fromhex(new_v14b_ergo_tree_hex)
    old_hash = blake2b256(old_tree_bytes).hex()
    new_hash = blake2b256(new_tree_bytes).hex()
    regs = _normalize_regs(live_box.get("additionalRegisters"))
    action2_ext = {"0": sigma_byte(2)}
    cold_pk_hex = str(dec["owner_cold_pubkey"])
    cold_addr = encode_mainnet_p2pk_address(bytes.fromhex(cold_pk_hex))

    fee_out = {
        "value": int(fee_nanoerg),
        "ergoTree": ERGO_MINER_FEE_TREE_HEX,
        "assets": [],
        "creationHeight": int(creation_height),
        "additionalRegisters": {},
    }

    # Plan A: Action 2 Cold-Key Reclaim directly to immutable OWNER_TREASURY_ADDRESS
    reclaim_out0 = {
        "value": net_out,
        "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX,
        "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in (live_box.get("assets") or [])],
        "creationHeight": int(creation_height),
        "additionalRegisters": {},
    }
    reclaim_unsigned = {
        "inputs": [{"boxId": str(live_box["boxId"]), "extension": action2_ext}],
        "dataInputs": [],
        "outputs": [reclaim_out0, fee_out],
    }
    assert sum(int(o["value"]) for o in reclaim_unsigned["outputs"]) == box_val
    reclaim_tx_id = compute_tx_id(reclaim_unsigned)

    # Plan B: Action 2 Atomic Upgrade into NEW-01-hardened 1,087B v0.9.4 V14B P2S preserving exact R4 & R5
    upgrade_out0 = {
        "value": net_out,
        "ergoTree": new_v14b_ergo_tree_hex,
        "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in (live_box.get("assets") or [])],
        "creationHeight": int(creation_height),
        "additionalRegisters": {"R4": regs["R4"], "R5": regs["R5"]},
    }
    upgrade_unsigned = {
        "inputs": [{"boxId": str(live_box["boxId"]), "extension": action2_ext}],
        "dataInputs": [],
        "outputs": [upgrade_out0, fee_out],
    }
    assert sum(int(o["value"]) for o in upgrade_unsigned["outputs"]) == box_val
    upgrade_tx_id = compute_tx_id(upgrade_unsigned)

    return {
        "ok": True,
        "dry_run": True,
        "broadcast_executed": False,
        "finding": "NEW-01 (V14B Action 3 out2 miner-fee script/ratio hardening)",
        "source_box": {
            "box_id": str(live_box["boxId"]),
            "tx_id": str(live_box.get("transactionId") or ""),
            "value_nanoerg": box_val,
            "legacy_ergo_tree_bytes": len(old_tree_bytes),
            "legacy_ergo_tree_blake2b256": old_hash,
            "is_vulnerable_legacy_v092": old_hash == LEGACY_V092_V14B_BOUNTY_TREE_HASH,
            "required_cold_signer_pubkey": cold_pk_hex,
            "required_cold_signer_address": cold_addr,
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "high_water_tip_height": int(dec["high_water_tip_height"]),
            "max_target_height": int(dec["max_target_height"]),
            "total_headers_paid": int(dec["total_headers_paid"]),
        },
        "target_v094_v14b_covenant": {
            "ergo_tree_bytes": len(new_tree_bytes),
            "ergo_tree_blake2b256": new_hash,
            "p2s_address": new_v14b_p2s_address,
        },
        "plan_reclaim_to_treasury": {
            "action": 2,
            "required_signer": f"ProveDlog({cold_addr})",
            "tx_id": reclaim_tx_id,
            "treasury_payout_nanoerg": net_out,
            "miner_fee_nanoerg": int(fee_nanoerg),
            "unsigned_tx": reclaim_unsigned,
            "eip12_unsigned_tx": {
                "inputs": [_eip12_input(live_box, action2_ext)],
                "dataInputs": [],
                "outputs": [_eip12_output(reclaim_out0), _eip12_output(fee_out)],
            },
        },
        "plan_upgrade_to_hardened_v14b": {
            "action": 2,
            "required_signer": f"ProveDlog({cold_addr})",
            "tx_id": upgrade_tx_id,
            "hardened_v14b_reserve_nanoerg": net_out,
            "miner_fee_nanoerg": int(fee_nanoerg),
            "preserves_registers": ["R4", "R5"],
            "unsigned_tx": upgrade_unsigned,
            "eip12_unsigned_tx": {
                "inputs": [_eip12_input(live_box, action2_ext)],
                "dataInputs": [],
                "outputs": [_eip12_output(upgrade_out0), _eip12_output(fee_out)],
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Dry-run-first Action 2 reclaim/upgrade tool for live legacy V14B Mainnet bounty box (NEW-01)."
    )
    parser.add_argument("--box-id", default="", help=f"Optional explicit legacy V14B boxId (defaults to canonical live box {LIVE_LEGACY_V14B_BOX_ID[:12]}...)")
    parser.add_argument("--mode", choices=("both", "reclaim", "upgrade"), default="both")
    parser.add_argument("--offline-box-json", default="", help="Load box JSON from file instead of querying live Mainnet")
    parser.add_argument(
        "--offline-synthetic",
        action="store_true",
        help="Run dry-run offline verification against synthetic replica of live 4.4M box (zero network calls)",
    )
    parser.add_argument("--out", default="", help="Optional path to write dry-run JSON plan")
    parser.add_argument("--broadcast", action="store_true", help="Broadcast a pre-signed TX JSON (requires --confirm-mainnet-spend & --signed-tx)")
    parser.add_argument("--confirm-mainnet-spend", action="store_true", help="Explicit human safety interlock for live Mainnet broadcast")
    parser.add_argument("--signed-tx", default="", help="Path to offline-signed Ergo TX JSON for --broadcast")
    args = parser.parse_args(argv)

    client = ErgoMainnetClient()
    new_meta = client.v14b_bounty_meta

    if args.broadcast:
        if not args.confirm_mainnet_spend or not args.signed_tx:
            print(
                "REFUSED: --broadcast requires BOTH --confirm-mainnet-spend AND --signed-tx <offline_signed_tx.json>.",
                file=sys.stderr,
            )
            return 2
        signed_tx = json.loads(pathlib.Path(args.signed_tx).read_text(encoding="utf-8"))
        res = client.broadcast_signed_tx(signed_tx)
        print(json.dumps({"ok": True, "broadcast": res}, indent=2))
        return 0

    if args.offline_box_json:
        live_box = json.loads(pathlib.Path(args.offline_box_json).read_text(encoding="utf-8"))
        height = int(live_box.get("creationHeight", 1_938_300)) + 10
    elif args.offline_synthetic:
        live_box = build_offline_synthetic_legacy_box(owner_cold_pubkey_hex=OWNER_TREASURY_PUBKEY_HEX)
        height = 1_938_400
    else:
        raw_boxes = client.fetch_unspent_boxes(LEGACY_V092_V14B_BOUNTY_P2S, limit=20)
        want_box_id = args.box_id.strip() or LIVE_LEGACY_V14B_BOX_ID
        live_box = next((b for b in raw_boxes if str(b.get("boxId")) == want_box_id), None)
        if live_box is None and not args.box_id.strip() and raw_boxes:
            live_box = raw_boxes[0]
        if live_box is None:
            if args.box_id.strip():
                print(f"ERROR: explicit --box-id {args.box_id.strip()} not found unspent at legacy V14B P2S.", file=sys.stderr)
                return 1
            print(f"NO LIVE LEGACY V14B BOX FOUND at {LEGACY_V092_V14B_BOUNTY_P2S[:20]}... (already spent/upgraded!).")
            return 0
        height = client._resolve_live_height()

    plans = build_v14b_action2_plans(
        live_box=live_box,
        creation_height=height,
        new_v14b_ergo_tree_hex=str(new_meta["ergo_tree_hex"]),
        new_v14b_p2s_address=str(new_meta["p2s_address"]),
    )
    if args.mode == "reclaim":
        plans.pop("plan_upgrade_to_hardened_v14b", None)
    elif args.mode == "upgrade":
        plans.pop("plan_reclaim_to_treasury", None)

    if args.out:
        out_path = pathlib.Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(plans, indent=2) + "\n", encoding="utf-8")

    summary = {
        "dry_run": plans["dry_run"],
        "broadcast_executed": plans["broadcast_executed"],
        "source_box_id": plans["source_box"]["box_id"],
        "source_value_nanoerg": plans["source_box"]["value_nanoerg"],
        "legacy_hash": plans["source_box"]["legacy_ergo_tree_blake2b256"][:16],
        "hardened_v094_hash": plans["target_v094_v14b_covenant"]["ergo_tree_blake2b256"][:16],
        "hardened_v094_bytes": plans["target_v094_v14b_covenant"]["ergo_tree_bytes"],
        "cold_signer": plans["source_box"]["required_cold_signer_address"],
        "reclaim_tx_id": plans.get("plan_reclaim_to_treasury", {}).get("tx_id"),
        "upgrade_tx_id": plans.get("plan_upgrade_to_hardened_v14b", {}).get("tx_id"),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
