"""Offline `valun-audit` CLI (zero external dependencies, pure Python stdlib argparse).

Subcommands:
- `verify-ledger <db_path>`: Read-only cryptographic & accounting audit of a SQLite WAL Valun ledger.
- `verify-avl <json_path>`:  Stateless Scorex AVL+ tree replay and/or inclusion/non-membership proof verifier.
- `cold-start-check`:        Full 60-second zero-fund cold-start verification in a temp SQLite WAL DB.
- `manifest [--db <path>]`:  Prints active vs. disabled denominations, confirming `USE` is disabled by default.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

from .avl import AvlLookupProof, ScorexAvlTree
from .cbor import jcs_encode
from .ledger import (
    BTC_SATS_ASSET_ID,
    DEFAULT_ASSET_MANIFEST,
    ERG_ASSET_ID,
    GENESIS_JOURNAL_HASH,
    USE_ASSET_ID,
    MandateGuard,
    ValunLedger,
    _deserialize_mandate_row,
)
from .mcp_server import CANONICAL_TOOL_NAMES, ValunBankMcpServer
from .schnorr import KeyPair


def _print_json(obj: dict[str, Any]) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def verify_ledger_readonly(db_path: Path) -> dict[str, Any]:
    """Perform a non-mutating, read-only integrity audit of a SQLite Valun ledger file."""
    if not db_path.exists():
        return {"ok": False, "db_path": str(db_path), "errors": [f"database file not found: {db_path}"]}

    uri = f"file:{urllib.parse.quote(db_path.resolve().as_posix(), safe='/:')}?mode=ro"
    errors: list[str] = []
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        ic = conn.execute("PRAGMA integrity_check;").fetchone()
        if not ic or str(ic[0]).lower() != "ok":
            errors.append(f"sqlite integrity_check failed: {ic[0] if ic else 'none'}")

        jm_row = conn.execute("PRAGMA journal_mode;").fetchone()
        journal_mode = str(jm_row[0]).lower() if jm_row else ""

        required_tables = {
            "objects",
            "notes",
            "operations",
            "locks",
            "accounts",
            "journal",
            "postings",
            "settlements",
            "signer_intents",
            "mandates",
            "asset_manifest",
        }
        present = {
            r["name"]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
        missing = sorted(required_tables - present)
        if missing:
            errors.append(f"missing required tables: {missing}")
            return {
                "ok": False,
                "db_path": str(db_path),
                "journal_mode": journal_mode,
                "errors": errors,
            }

        # Verify hash-chained append-only double-entry journal
        journal_rows = conn.execute("SELECT * FROM journal ORDER BY journal_id ASC").fetchall()
        expected_prev = GENESIS_JOURNAL_HASH
        expected_jid = 1
        total_postings = 0
        for j in journal_rows:
            jid = int(j["journal_id"])
            if jid != expected_jid:
                errors.append(f"journal_id gap/mismatch: expected {expected_jid}, got {jid}")
            expected_jid = jid + 1
            if int(j["sealed"]) != 1:
                errors.append(f"journal {jid} is unsealed (sealed={j['sealed']})")
            if j["prev_hash"] != expected_prev:
                errors.append(
                    f"journal {jid} prev_hash broken: expected {expected_prev[:16]}, got {j['prev_hash'][:16]}"
                )

            p_rows = conn.execute(
                """
                SELECT p.posting_id, p.account_id, p.asset_id, p.amount, a.asset_id AS acc_asset_id
                FROM postings p
                LEFT JOIN accounts a ON a.account_id = p.account_id
                WHERE p.journal_id = ?
                ORDER BY p.posting_id ASC
                """,
                (jid,),
            ).fetchall()
            total_postings += len(p_rows)
            if len(p_rows) < 2:
                errors.append(f"journal {jid} has fewer than 2 postings ({len(p_rows)})")

            sums_by_asset: dict[str, int] = {}
            ordered_postings: list[tuple[str, str, int]] = []
            for pr in p_rows:
                if pr["acc_asset_id"] != pr["asset_id"]:
                    errors.append(
                        f"posting {pr['posting_id']} cross-asset mismatch with account {pr['account_id']}"
                    )
                amt = int(pr["amount"])
                if amt == 0:
                    errors.append(f"posting {pr['posting_id']} has zero amount")
                sums_by_asset[pr["asset_id"]] = sums_by_asset.get(pr["asset_id"], 0) + amt
                ordered_postings.append((pr["account_id"], pr["asset_id"], amt))

            for aid, s in sums_by_asset.items():
                if s != 0:
                    errors.append(f"journal {jid} unbalanced for asset {aid}: SUM(amount)={s}")

            recomputed_pdigest = ValunLedger._compute_postings_digest(ordered_postings)
            if recomputed_pdigest != j["postings_digest"]:
                errors.append(f"journal {jid} postings_digest mismatch (tampered postings)")

            recomputed_ehash = ValunLedger._compute_entry_hash(
                jid,
                j["prev_hash"],
                j["event_type"],
                j["ref_id"],
                j["memo"],
                j["postings_digest"],
                int(j["created_at"]),
            )
            if recomputed_ehash != j["entry_hash"]:
                errors.append(f"journal {jid} entry_hash mismatch (tampered journal header)")

            expected_prev = j["entry_hash"]

        # Non-timeout signed lock invariant check
        bad_locks = conn.execute(
            "SELECT lock_id, release_reason FROM locks WHERE authorization_released = 1 AND status = 'RELEASED'"
        ).fetchall()
        for bl in bad_locks:
            errors.append(f"signed lock {bl['lock_id']} illegally released by timeout ({bl['release_reason']})")

        # Mandate K_owner Schnorr verification
        mandate_rows = conn.execute("SELECT * FROM mandates ORDER BY mandate_seq ASC").fetchall()
        prev_seq = -1
        for mrow in mandate_rows:
            seq = int(mrow["mandate_seq"])
            if seq <= prev_seq:
                errors.append(f"non-monotonic mandate_seq {seq}")
            prev_seq = seq
            if seq >= 1:
                try:
                    mandate = _deserialize_mandate_row(mrow)
                    if not mandate.verify_signature():
                        errors.append(f"mandate_seq {seq} failed K_owner Schnorr verification")
                except Exception as exc:
                    errors.append(f"mandate_seq {seq} decode error: {exc}")

        asset_rows = conn.execute("SELECT symbol, status FROM asset_manifest ORDER BY stage ASC").fetchall()
        return {
            "ok": len(errors) == 0,
            "db_path": str(db_path),
            "journal_mode": journal_mode,
            "journal_entries": len(journal_rows),
            "postings_count": total_postings,
            "head_hash": expected_prev,
            "mandates_count": len(mandate_rows),
            "active_assets": [r["symbol"] for r in asset_rows if r["status"] == "ACTIVE"],
            "disabled_assets": [r["symbol"] for r in asset_rows if r["status"] == "DISABLED"],
            "errors": errors,
        }
    finally:
        conn.close()


def _strict_hex_bytes(val: Any, name: str, *, exact_hex_len: int | None = None) -> bytes:
    if not isinstance(val, str):
        raise ValueError(f"{name} must be a hex string")
    if exact_hex_len is not None and len(val) != exact_hex_len:
        raise ValueError(f"{name} must be {exact_hex_len} hex chars")
    if len(val) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]*", val):
        raise ValueError(f"{name} contains non-hex characters or odd length")
    return bytes.fromhex(val)


def verify_avl_file(json_path: Path) -> dict[str, Any]:
    """Statelessly verify a Scorex AVL+ tree replay and/or Merkle lookup proof JSON file."""
    if not json_path.exists() or not json_path.is_file():
        return {"ok": False, "path": str(json_path), "errors": [f"file not found: {json_path}"]}

    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        return {"ok": False, "path": str(json_path), "errors": [f"JSON parse error: {exc}"]}

    if not isinstance(data, dict):
        return {"ok": False, "path": str(json_path), "errors": ["AVL+ JSON root must be an object"]}

    errors: list[str] = []
    expected_hex = data.get("expected_digest33")
    if not isinstance(expected_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{66}", expected_hex):
        return {
            "ok": False,
            "path": str(json_path),
            "errors": ["missing or invalid 66-hex 'expected_digest33'"],
        }
    expected_digest = bytes.fromhex(expected_hex)

    checked_any = False
    replayed_digest: str | None = None
    proof_verified: bool | None = None

    if "entries" in data:
        checked_any = True
        try:
            entries = data["entries"]
            if not isinstance(entries, list):
                raise ValueError("'entries' must be a JSON array")
            tree = ScorexAvlTree()
            for idx, item in enumerate(entries):
                if isinstance(item, dict):
                    k = _strict_hex_bytes(item["key"], f"entries[{idx}].key")
                    v = _strict_hex_bytes(item["value"], f"entries[{idx}].value")
                elif isinstance(item, list) and len(item) == 2:
                    k = _strict_hex_bytes(item[0], f"entries[{idx}][0]")
                    v = _strict_hex_bytes(item[1], f"entries[{idx}][1]")
                else:
                    raise ValueError(f"entries[{idx}] must be {{key, value}} or [key, value]")
                tree.insert_or_update(k, v)
            replayed_digest = tree.digest_hex()
            if replayed_digest != expected_hex.lower():
                errors.append(
                    f"replayed Scorex AVL+ digest {replayed_digest} != expected {expected_hex.lower()}"
                )
        except Exception as exc:
            errors.append(f"AVL+ replay failed: {exc}")

    if "proof" in data:
        checked_any = True
        try:
            p = data["proof"]
            if not isinstance(p, dict):
                raise ValueError("'proof' must be a JSON object")
            if not isinstance(p.get("path"), list):
                raise ValueError("proof.path must be a JSON array")
            if not isinstance(p.get("found"), bool):
                raise ValueError("proof.found must be a boolean")
            if type(p.get("tree_height")) is not int:
                raise ValueError("proof.tree_height must be an integer")
            path_steps_list: list[tuple[str, int, bytes]] = []
            for s_idx, step in enumerate(p["path"]):
                if not isinstance(step, list) or len(step) != 3:
                    raise ValueError(f"proof.path[{s_idx}] must be [side, balance, sibling_hex]")
                if not isinstance(step[0], str) or type(step[1]) is not int:
                    raise ValueError(f"proof.path[{s_idx}] has invalid side or balance type")
                sib = _strict_hex_bytes(step[2], f"proof.path[{s_idx}][2]", exact_hex_len=64)
                path_steps_list.append((step[0], step[1], sib))
            proof = AvlLookupProof(
                query_key=_strict_hex_bytes(p["query_key"], "proof.query_key", exact_hex_len=64),
                found=p["found"],
                leaf_key=_strict_hex_bytes(p["leaf_key"], "proof.leaf_key", exact_hex_len=64),
                leaf_value=_strict_hex_bytes(p["leaf_value"], "proof.leaf_value"),
                leaf_next_key=_strict_hex_bytes(p["leaf_next_key"], "proof.leaf_next_key", exact_hex_len=64),
                path=tuple(path_steps_list),
                tree_height=p["tree_height"],
            )
            proof_verified = proof.verify(expected_digest)
            if not proof_verified:
                errors.append("AVL+ lookup proof failed verification against expected_digest33")
        except Exception as exc:
            proof_verified = False
            errors.append(f"AVL+ proof decode/verify error: {exc}")

    if not checked_any:
        errors.append("JSON file must contain 'entries' and/or 'proof'")

    return {
        "ok": len(errors) == 0,
        "path": str(json_path),
        "expected_digest33": expected_hex.lower(),
        "replayed_digest33": replayed_digest,
        "proof_verified": proof_verified,
        "errors": errors,
    }


def run_cold_start_check() -> dict[str, Any]:
    """Execute the full 60-second zero-fund cold-start check in a temporary SQLite WAL DB."""
    t0 = time.monotonic()
    checks: dict[str, bool] = {}
    errors: list[str] = []

    with tempfile.TemporaryDirectory(prefix="valun-cold-start-") as tmpdir:
        db_path = Path(tmpdir) / "cold-start.sqlite3"
        owner_kp = KeyPair.from_seed(b"cold-start-owner", domain="valun/cold-start/owner")
        bank_kp = KeyPair.from_seed(b"cold-start-bank", domain="valun/cold-start/bank")
        ledger = ValunLedger(db_path)
        try:
            guard = MandateGuard(ledger, owner_pubkey=owner_kp.pubkey, bank_keypair=bank_kp, now_ts=1_765_500_000)
            server = ValunBankMcpServer(ledger, guard, clock=lambda: 1_765_500_000)

            checks["wal_mode"] = ledger.journal_mode() == "wal"

            # 1. MCP initialize
            init_resp = server.handle_jsonrpc(
                jcs_encode({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            )
            checks["mcp_initialize"] = init_resp.get("result", {}).get("serverInfo", {}).get("name") == "valun-bank/1"

            # 2. Exact 6 tools exposed
            list_resp = server.handle_jsonrpc(
                jcs_encode({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            )
            tool_names = tuple(t["name"] for t in list_resp.get("result", {}).get("tools", []))
            checks["exact_6_tools"] = tool_names == CANONICAL_TOOL_NAMES

            # 3. Zero-fund bank_account(status)
            status_resp = server.handle_jsonrpc(
                jcs_encode(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "bank_account", "arguments": {"op": "status"}},
                    }
                )
            )
            status_sc = status_resp["result"]["structuredContent"]
            checks["receive_and_inspect_mode"] = (
                status_sc.get("ok") is True
                and status_sc.get("mode") == "RECEIVE_AND_INSPECT_ONLY"
                and status_sc.get("mandate_seq") == 0
                and status_sc.get("frozen") is False
            )

            # 4. Read-only bank_quote on ERG & BTC_SATS
            quote_erg = server.handle_jsonrpc(
                jcs_encode(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {
                            "name": "bank_quote",
                            "arguments": {
                                "asset_id": ERG_ASSET_ID,
                                "face_atoms": "1000000000",
                                "tenor_days": 30,
                            },
                        },
                    }
                )
            )["result"]["structuredContent"]
            quote_sats = server.handle_jsonrpc(
                jcs_encode(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {
                            "name": "bank_quote",
                            "arguments": {
                                "asset_id": BTC_SATS_ASSET_ID,
                                "face_atoms": "100000",
                                "tenor_days": 14,
                            },
                        },
                    }
                )
            )["result"]["structuredContent"]
            checks["readonly_quotes_ok"] = (
                quote_erg.get("ok") is True
                and quote_erg.get("mutated") is False
                and quote_erg.get("reserved") is False
                and quote_erg.get("quote_ttl_sec") == 60
                and quote_sats.get("ok") is True
                and quote_sats.get("mutated") is False
            )

            # 5. USE disabled by default
            quote_use = server.handle_jsonrpc(
                jcs_encode(
                    {
                        "jsonrpc": "2.0",
                        "id": 6,
                        "method": "tools/call",
                        "params": {
                            "name": "bank_quote",
                            "arguments": {
                                "asset_id": USE_ASSET_ID,
                                "face_atoms": "1000",
                                "tenor_days": 30,
                            },
                        },
                    }
                )
            )["result"]["structuredContent"]
            checks["use_disabled_by_default"] = (
                quote_use.get("ok") is False and quote_use.get("error_code") == "E_ASSET_DISABLED"
            )

            # 6. Zero-spend mandate blocks liability issuance
            obj_id = ledger.register_object(
                "NOTE_TERMS",
                {"principal": 1000, "asset": ERG_ASSET_ID},
                asset_id=ERG_ASSET_ID,
                metadata={
                    "principal_atoms": "1000",
                    "issuer_pubkey": bank_kp.pubkey.hex(),
                    "holder_pubkey": owner_kp.pubkey.hex(),
                    "maturity_ts": 1_766_000_000,
                },
                now_ts=1_765_500_000,
            )
            blocked_issue = server.handle_jsonrpc(
                jcs_encode(
                    {
                        "jsonrpc": "2.0",
                        "id": 7,
                        "method": "tools/call",
                        "params": {
                            "name": "bank_bill",
                            "arguments": {"op": "issue", "object_id": obj_id, "request_id": "cold-1"},
                        },
                    }
                )
            )["result"]["structuredContent"]
            checks["zero_spend_blocks_issue"] = (
                blocked_issue.get("ok") is False
                and blocked_issue.get("error_code") == "E_OP_NOT_ALLOWED"
            )

            # 7. Ledger integrity & zero mutations from read-only calls
            integrity = ledger.verify_integrity()
            checks["ledger_integrity_ok"] = integrity["ok"] is True and integrity["journal_entries"] == 0
        finally:
            ledger.close()

        # 8. Read-only audit on persisted WAL DB
        ro_audit = verify_ledger_readonly(db_path)
        checks["readonly_audit_ok"] = ro_audit["ok"] is True

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    checks["under_60s_target"] = elapsed_ms < 60_000
    for k, passed in checks.items():
        if not passed:
            errors.append(f"check failed: {k}")

    return {
        "ok": len(errors) == 0,
        "elapsed_ms": elapsed_ms,
        "mode": "RECEIVE_AND_INSPECT_ONLY",
        "tools": list(CANONICAL_TOOL_NAMES),
        "checks": checks,
        "errors": errors,
    }


def get_manifest_summary(db_path: Path | None = None) -> dict[str, Any]:
    if db_path is not None:
        if not db_path.exists():
            return {"ok": False, "errors": [f"database file not found: {db_path}"]}
        uri = f"file:{urllib.parse.quote(db_path.resolve().as_posix(), safe='/:')}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT * FROM asset_manifest ORDER BY stage ASC, asset_id ASC").fetchall()
            assets = [
                {
                    "asset_id": r["asset_id"],
                    "symbol": r["symbol"],
                    "network": r["network"],
                    "decimals": int(r["decimals"]),
                    "stage": int(r["stage"]),
                    "status": r["status"],
                    "delivery_gated": bool(r["delivery_gated"]),
                    "issuance_txid": r["issuance_txid"],
                    "max_peg_dev_bps": int(r["max_peg_dev_bps"]) if r["max_peg_dev_bps"] is not None else None,
                    "activation_note": r["activation_note"],
                }
                for r in rows
            ]
        finally:
            conn.close()
    else:
        assets = [a.to_dict() for a in DEFAULT_ASSET_MANIFEST]

    active = [a for a in assets if a["status"] == "ACTIVE"]
    disabled = [a for a in assets if a["status"] == "DISABLED"]
    use_disabled = any(a["asset_id"] == USE_ASSET_ID and a["status"] == "DISABLED" for a in assets)
    return {
        "ok": True,
        "use_asset_id": USE_ASSET_ID,
        "use_disabled_by_default": use_disabled,
        "active": active,
        "disabled": disabled,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="valun-audit",
        description="Founder-offline audit & verification CLI for valun-core.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_led = sub.add_parser("verify-ledger", help="Read-only cryptographic & accounting audit of a SQLite WAL ledger")
    p_led.add_argument("db_path", type=Path, help="Path to SQLite WAL ledger file")

    p_avl = sub.add_parser("verify-avl", help="Verify a Scorex AVL+ replay and/or lookup proof JSON file")
    p_avl.add_argument("json_path", type=Path, help="Path to AVL+ JSON file")

    sub.add_parser("cold-start-check", help="Run full 0-fund 60s cold-start verification in a temp WAL DB")

    p_man = sub.add_parser("manifest", help="Print active vs. disabled denominations (confirming USE disabled)")
    p_man.add_argument("--db", type=Path, default=None, help="Optional ledger DB path to inspect")

    args = parser.parse_args(argv)

    if args.command == "verify-ledger":
        res = verify_ledger_readonly(args.db_path)
        _print_json(res)
        return 0 if res["ok"] else 1

    if args.command == "verify-avl":
        res = verify_avl_file(args.json_path)
        _print_json(res)
        return 0 if res["ok"] else 1

    if args.command == "cold-start-check":
        res = run_cold_start_check()
        _print_json(res)
        return 0 if res["ok"] else 1

    if args.command == "manifest":
        res = get_manifest_summary(args.db)
        _print_json(res)
        return 0 if res["ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
