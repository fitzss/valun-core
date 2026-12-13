"""Strictly READ-ONLY Valun `v19` Mainnet Preflight & Unsigned Transaction Stager.

HARD SAFETY GUARANTEES:
- Strictly READ-ONLY: ZERO transactions signed, ZERO transactions broadcast (`0` sats, `0` ERG).
- NEVER reads, accesses, or prints any private key, mnemonic, wallet file, `api-key.txt`, or macaroon.
- `--offline-preview` is enabled by default (zero network calls).
- Optional `--ergo-node http://127.0.0.1:9053` performs ONLY an unauthenticated read-only `GET /info`
  request to inspect chain height and sync state (never sends POST, never calls `/wallet/*`, never sends
  any API key header).
- Loads and cryptographically verifies all 3 compiled `v19` Demo contracts from
  `contracts/COMPILED_MANIFEST.json` against on-disk ErgoScript sources.
- Enforces the hard `<= $30.00` (`3,000` USD cents) budget ceiling across the exact `v19` budget table
  (`8q` Demo 1 / `28q` gross -> `1q` residual Demo 2 / `16q + 8q` Demo 3) using exact integer arithmetic.
- Verifies `USE` stablecoin remains strictly `DISABLED` (`limit_atoms = 0`) per ADR-001 §4.
- Emits a clean, deterministic JSON human-approval staging checklist.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
CONTRACTS_DIR = REPO_ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"

# Exact integer constants (zero floats anywhere in budget or Ergo accounting)
NANOERG_PER_ERG = 1_000_000_000
DEFAULT_Q_NANOERG = 100_000_000  # 1q = 0.1 ERG
TX_FEE_NANOERG = 1_000_000  # 0.001 ERG standard Ergo minimum tx fee
AVL_ANCHOR_BOX_NANOERG = 1_000_000  # 0.001 ERG Scorex AVL+ anchor box
DEFAULT_ERG_USD_CENTS = 100  # $1.00 / ERG fallback for offline preview
HARD_CAP_USD_CENTS = 3_000  # Strict <= $30.00 mainnet demo budget ceiling

V19_DEMO_CONTRACTS: tuple[str, ...] = (
    "v19_demo1_backed_redemption.es",
    "v19_demo3_customer_order.es",
    "v19_demo3_house_guarantee.es",
)

# ADR-001 §4 Stage 4 `USE` Stablecoin Hard Disable Policy
USE_STABLECOIN_POLICY: dict[str, Any] = {
    "asset_label": "USE",
    "candidate_token_id_prefix": "a55b8735...92669",
    "enabled": False,
    "status": "DISABLED",
    "limit_atoms": 0,
    "blockers": [
        "Local full-node EIP-4 R6 decimals check unresolved (3- vs 6-decimal 1,000x discrepancy).",
        "Dexy/USE protocol liveness and 30-day TWAP deviation <= 1% (max <= 3%) not yet verified.",
        ">2% / 30-minute peg circuit breaker gate required prior to enabling Stage 4.",
    ],
}

# Explicit secret-hygiene guard: forbidden substrings that must NEVER appear in output
FORBIDDEN_SECRET_MARKERS: tuple[str, ...] = (
    "api-key.txt",
    "secret_bytes",
    "xprv",
    "mnemonic",
    "macaroon",
    "BEGIN PRIVATE KEY",
)


def ceil_usd_cents(nanoerg: int, erg_usd_cents: int) -> int:
    """Exact integer ceiling USD cents: `ceil(nanoerg * erg_usd_cents / 1_000_000_000)`."""
    if nanoerg < 0 or erg_usd_cents <= 0:
        raise ValueError("nanoerg must be >= 0 and erg_usd_cents must be > 0")
    if nanoerg == 0:
        return 0
    return (nanoerg * erg_usd_cents + NANOERG_PER_ERG - 1) // NANOERG_PER_ERG


def format_usd_cents(cents: int) -> str:
    return f"${cents // 100}.{cents % 100:02d}"


def format_erg(nanoerg: int) -> str:
    whole = nanoerg // NANOERG_PER_ERG
    frac = nanoerg % NANOERG_PER_ERG
    return f"{whole}.{frac:09d} ERG"


def verify_v19_contracts(
    manifest_path: Path = MANIFEST_PATH,
    contracts_dir: Path = CONTRACTS_DIR,
) -> tuple[bool, dict[str, Any]]:
    """Cryptographically verify all 3 `v19` Demo contracts in `COMPILED_MANIFEST.json` against disk."""
    if not manifest_path.exists():
        return False, {"error": f"manifest not found: {manifest_path}", "contracts": {}}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    compiler = str(manifest.get("compiler", ""))
    network = str(manifest.get("network", ""))
    entries = manifest.get("contracts", {})

    all_ok = ("6.0.8" in compiler) and (network == "mainnet")
    verified_contracts: dict[str, Any] = {}

    for name in V19_DEMO_CONTRACTS:
        src_path = contracts_dir / name
        entry = entries.get(name)
        if not entry or not src_path.exists():
            all_ok = False
            verified_contracts[name] = {"verified": False, "error": "missing manifest entry or source file"}
            continue

        src_bytes = src_path.read_bytes()
        actual_src_sha256 = hashlib.sha256(src_bytes).hexdigest()
        tree_hex = str(entry.get("ergo_tree_hex", ""))
        try:
            tree_bytes = bytes.fromhex(tree_hex)
        except ValueError:
            tree_bytes = b""

        actual_tree_blake2b = hashlib.blake2b(tree_bytes, digest_size=32).hexdigest() if tree_bytes else ""
        p2s = str(entry.get("p2s_address", ""))

        checks = {
            "source_sha256_match": actual_src_sha256 == entry.get("source_sha256"),
            "ergo_tree_bytes_match": len(tree_bytes) > 0 and len(tree_bytes) == entry.get("ergo_tree_bytes"),
            "ergo_tree_blake2b256_match": actual_tree_blake2b == entry.get("ergo_tree_blake2b256"),
            "p2s_address_nonempty": bool(p2s),
        }
        entry_ok = all(checks.values())
        if not entry_ok:
            all_ok = False

        verified_contracts[name] = {
            "verified": entry_ok,
            "file": name,
            "source_sha256": actual_src_sha256,
            "ergo_tree_bytes": len(tree_bytes),
            "ergo_tree_blake2b256": actual_tree_blake2b,
            "ergo_tree_hex": tree_hex,
            "p2s_address": p2s,
            "checks": checks,
        }

    try:
        rel_manifest = manifest_path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        rel_manifest = manifest_path.name

    return all_ok, {
        "compiler": compiler,
        "network": network,
        "manifest_path": rel_manifest,
        "all_3_v19_contracts_verified": all_ok,
        "contracts": verified_contracts,
    }


def fetch_readonly_ergo_node_info(node_url: str, *, timeout_sec: int = 5) -> dict[str, Any]:
    """Perform a strictly unauthenticated, read-only `GET /info` probe against a local Ergo node."""
    parsed = urllib.parse.urlparse(node_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"invalid --ergo-node URL: {node_url!r}")

    info_url = f"{parsed.scheme}://{parsed.netloc}/info"
    req = urllib.request.Request(
        info_url,
        method="GET",
        headers={"Accept": "application/json", "User-Agent": "valun-v19-readonly-stager/1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read(256 * 1024)
            data = json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {
            "reachable": False,
            "endpoint": info_url,
            "error": str(exc),
            "read_only_get_only": True,
        }

    full_height = data.get("fullHeight")
    headers_height = data.get("headersHeight")
    is_synced = (
        isinstance(full_height, int)
        and isinstance(headers_height, int)
        and full_height > 0
        and abs(headers_height - full_height) <= 2
    )
    return {
        "reachable": True,
        "endpoint": info_url,
        "read_only_get_only": True,
        "network": data.get("network"),
        "app_version": data.get("appVersion"),
        "full_height": full_height,
        "headers_height": headers_height,
        "synced": is_synced,
    }


def build_budget_table(q_nanoerg: int, erg_usd_cents: int) -> dict[str, Any]:
    """Compute exact integer `v19` budget table (`8q / 28q / 16q+8q`) & enforce `<= $30.00` cap."""
    if q_nanoerg < TX_FEE_NANOERG:
        raise ValueError("q_nanoerg must be >= 1_000_000 (0.001 ERG)")
    if erg_usd_cents <= 0:
        raise ValueError("erg_usd_cents must be > 0")

    # Demo 1: 8q dedicated backed redemption box (refundable after proof) + 2 tx fees
    d1_principal = 8 * q_nanoerg
    d1_fees = 2 * TX_FEE_NANOERG
    d1_committed = d1_principal + d1_fees

    # Demo 2: 28q gross off-chain bilateral volume (10q + 9q + 9q), 27q extinguished (96.428571%),
    # 1q residual (0.5q Ergo + 0.5q LN equivalent) + 0.001 ERG Scorex AVL+ anchor box + 2 tx fees
    d2_gross_offchain = 28 * q_nanoerg
    d2_extinguished = 27 * q_nanoerg
    d2_residual = 1 * q_nanoerg
    d2_anchor = AVL_ANCHOR_BOX_NANOERG
    d2_fees = 2 * TX_FEE_NANOERG
    d2_committed = d2_residual + d2_anchor + d2_fees

    # Demo 3: Customer Order Box 16q + Acceptance House Guarantee Box 8q = 24q + 3 tx fees
    # Borrower D strictly contributes 0 ERG / 0 sats
    d3_order = 16 * q_nanoerg
    d3_guarantee = 8 * q_nanoerg
    d3_principal = d3_order + d3_guarantee
    d3_fees = 3 * TX_FEE_NANOERG
    d3_committed = d3_principal + d3_fees

    total_fees = d1_fees + d2_fees + d3_fees
    total_committed_nanoerg = d1_committed + d2_committed + d3_committed
    total_gross_notional_nanoerg = d1_principal + d2_gross_offchain + d3_principal + d2_anchor + total_fees

    committed_usd_cents = ceil_usd_cents(total_committed_nanoerg, erg_usd_cents)
    gross_usd_cents = ceil_usd_cents(total_gross_notional_nanoerg, erg_usd_cents)
    fee_burn_usd_cents = ceil_usd_cents(total_fees + d2_anchor, erg_usd_cents)

    within_hard_cap = committed_usd_cents <= HARD_CAP_USD_CENTS
    gross_within_hard_cap = gross_usd_cents <= HARD_CAP_USD_CENTS

    # Max q_nanoerg keeping total_committed (33q + anchor + fees) strictly <= $30.00
    fixed_overhead = d2_anchor + total_fees
    max_total_nanoerg_at_cap = (HARD_CAP_USD_CENTS * NANOERG_PER_ERG) // erg_usd_cents
    recommended_max_q = max(0, (max_total_nanoerg_at_cap - fixed_overhead) // 33)

    return {
        "q_unit_nanoerg": q_nanoerg,
        "q_unit_erg": format_erg(q_nanoerg),
        "erg_usd_cents": erg_usd_cents,
        "erg_usd_display": format_usd_cents(erg_usd_cents),
        "hard_cap_usd_cents": HARD_CAP_USD_CENTS,
        "hard_cap_usd_display": format_usd_cents(HARD_CAP_USD_CENTS),
        "demos": {
            "demo1_par_vs_wildcat": {
                "allocation_label": "8q",
                "principal_nanoerg": d1_principal,
                "fees_nanoerg": d1_fees,
                "committed_nanoerg": d1_committed,
                "committed_usd_cents": ceil_usd_cents(d1_committed, erg_usd_cents),
                "committed_usd_display": format_usd_cents(ceil_usd_cents(d1_committed, erg_usd_cents)),
            },
            "demo2_adverse_clearing_avl": {
                "allocation_label": "28q gross -> 27q extinguished (96.428571%) -> 1q residual + 0.001 ERG AVL anchor",
                "gross_offchain_nanoerg": d2_gross_offchain,
                "extinguished_offchain_nanoerg": d2_extinguished,
                "residual_settlement_nanoerg": d2_residual,
                "avl_anchor_nanoerg": d2_anchor,
                "fees_nanoerg": d2_fees,
                "committed_nanoerg": d2_committed,
                "gross_usd_cents": ceil_usd_cents(d2_gross_offchain, erg_usd_cents),
                "committed_usd_cents": ceil_usd_cents(d2_committed, erg_usd_cents),
                "committed_usd_display": format_usd_cents(ceil_usd_cents(d2_committed, erg_usd_cents)),
            },
            "demo3_zero_capital_atomic": {
                "allocation_label": "16q (Customer K Order) + 8q (House H Guarantee); Borrower D = 0 ERG / 0 sats",
                "customer_order_nanoerg": d3_order,
                "house_guarantee_nanoerg": d3_guarantee,
                "borrower_input_nanoerg": 0,
                "borrower_input_sats": 0,
                "fees_nanoerg": d3_fees,
                "committed_nanoerg": d3_committed,
                "committed_usd_cents": ceil_usd_cents(d3_committed, erg_usd_cents),
                "committed_usd_display": format_usd_cents(ceil_usd_cents(d3_committed, erg_usd_cents)),
            },
        },
        "totals": {
            "committed_capital_nanoerg": total_committed_nanoerg,
            "committed_capital_erg": format_erg(total_committed_nanoerg),
            "committed_capital_usd_cents": committed_usd_cents,
            "committed_capital_usd_display": format_usd_cents(committed_usd_cents),
            "gross_notional_nanoerg": total_gross_notional_nanoerg,
            "gross_notional_usd_cents": gross_usd_cents,
            "gross_notional_usd_display": format_usd_cents(gross_usd_cents),
            "max_non_recoverable_fee_burn_nanoerg": total_fees + d2_anchor,
            "max_non_recoverable_fee_burn_usd_cents": fee_burn_usd_cents,
            "within_hard_cap": within_hard_cap,
            "gross_within_hard_cap": gross_within_hard_cap,
            "recommended_max_q_nanoerg_for_30_usd": recommended_max_q,
        },
    }


def build_unsigned_tx_templates(
    contracts: dict[str, Any],
    *,
    q_nanoerg: int,
    base_height: int,
) -> list[dict[str, Any]]:
    """Construct strictly unsigned Ergo transaction staging blueprints (zero signing, zero broadcast)."""
    d1 = contracts.get("v19_demo1_backed_redemption.es", {})
    d3_order = contracts.get("v19_demo3_customer_order.es", {})
    d3_house = contracts.get("v19_demo3_house_guarantee.es", {})

    return [
        {
            "template_id": "tx_demo1_backed_redemption_fund",
            "demo": "Demo 1 (8q Backed Issuer Par vs Wildcat Refusal)",
            "contract": "v19_demo1_backed_redemption.es",
            "signed": False,
            "broadcast": False,
            "requires_explicit_human_approval": True,
            "output_box": {
                "value_nanoerg": 8 * q_nanoerg,
                "ergo_tree_hex": d1.get("ergo_tree_hex", ""),
                "p2s_address": d1.get("p2s_address", ""),
                "registers_schema": {
                    "R4": "Coll[Byte] (32-byte note/order commitment)",
                    "R5": "GroupElement (merchant pubkey M)",
                    "R6": "GroupElement (issuer pubkey I)",
                    "R7": f"Int (expiryHeight = {base_height + 60})",
                    "R8": f"Int (recoveryHeight = {base_height + 780})",
                },
            },
            "miner_fee_nanoerg": TX_FEE_NANOERG,
        },
        {
            "template_id": "tx_demo2_avl_anchor_and_erg_residual",
            "demo": "Demo 2 (96.428571% Adverse Clearing + 0.001 ERG Scorex AVL+ Anchor)",
            "contract": "P2PK anchor + residual discharge (no custom spend covenant)",
            "signed": False,
            "broadcast": False,
            "requires_explicit_human_approval": True,
            "outputs": [
                {
                    "role": "scorex_avl_anchor_box",
                    "value_nanoerg": AVL_ANCHOR_BOX_NANOERG,
                    "registers_schema": {
                        "R4": "Coll[Byte] (33-byte Scorex AVL+ root digest)",
                        "R5": "Coll[Byte] (32-byte ClearingRound round_id)",
                        "R6": "Coll[Long] ([28q gross, 27q extinguished, 1q residual])",
                        "R7": "Coll[Byte] (32-byte sorted participants commitment)",
                        "R8": "Coll[Byte] (32-byte BOLT11 SHA256 payment_hash)",
                        "R9": "Coll[Long] ([epoch, anchorHeight, ergResidualNanoErg, lnResidualSats])",
                    },
                },
                {
                    "role": "ergo_50pct_residual_discharge",
                    "value_nanoerg": q_nanoerg // 2,
                    "recipient": "Creditor B P2PK (paired with 0.5q Lightning BOLT11 preimage)",
                },
            ],
            "miner_fee_nanoerg": TX_FEE_NANOERG,
        },
        {
            "template_id": "tx_demo3_order_and_guarantee_funding",
            "demo": "Demo 3 ($0-Capital Borrower D: 16q Customer Order + 8q House Guarantee)",
            "contracts": ["v19_demo3_customer_order.es", "v19_demo3_house_guarantee.es"],
            "signed": False,
            "broadcast": False,
            "requires_explicit_human_approval": True,
            "funding_boxes": [
                {
                    "role": "customer_K_order_box",
                    "value_nanoerg": 16 * q_nanoerg,
                    "ergo_tree_hex": d3_order.get("ergo_tree_hex", ""),
                    "p2s_address": d3_order.get("p2s_address", ""),
                    "registers_schema": {
                        "R4": "GroupElement (customer pubkey K)",
                        "R5": "GroupElement (deterministic GitBills witness pubkey V)",
                        "R6": f"Int (expiryHeight = {base_height + 400})",
                        "R7": "Coll[Byte] (32-byte facility/order commitment)",
                    },
                },
                {
                    "role": "house_H_guarantee_box",
                    "value_nanoerg": 8 * q_nanoerg,
                    "ergo_tree_hex": d3_house.get("ergo_tree_hex", ""),
                    "p2s_address": d3_house.get("p2s_address", ""),
                    "registers_schema": {
                        "R4": "GroupElement (Acceptance House pubkey H)",
                        "R5": "GroupElement (Compute Supplier pubkey M)",
                        "R6": f"Int (claimStartHeight = {base_height + 420})",
                        "R7": f"Int (recoveryHeight = {base_height + 1140})",
                    },
                },
            ],
            "atomic_4_signer_settlement_preview": {
                "signers_required": ["K (Customer)", "V (Witness)", "H (Acceptance House)", "M (Supplier)"],
                "borrower_D_inputs_nanoerg": 0,
                "inputs_nanoerg": 16 * q_nanoerg + 8 * q_nanoerg + TX_FEE_NANOERG,
                "outputs": {
                    "M_supplier_nanoerg": 8 * q_nanoerg,
                    "H_house_principal_plus_commission_nanoerg": 9 * q_nanoerg,
                    "D_borrower_net_profit_nanoerg": 7 * q_nanoerg,
                    "miner_fee_nanoerg": TX_FEE_NANOERG,
                },
            },
        },
    ]


def build_staging_plan(
    *,
    offline_preview: bool = True,
    ergo_node_url: str | None = None,
    erg_usd_cents: int = DEFAULT_ERG_USD_CENTS,
    q_nanoerg: int = DEFAULT_Q_NANOERG,
    preview_height: int = 1_500_000,
    manifest_path: Path = MANIFEST_PATH,
    contracts_dir: Path = CONTRACTS_DIR,
) -> dict[str, Any]:
    """Run read-only preflight checks and produce the full `v19` human-approval staging plan."""
    contracts_ok, contracts_report = verify_v19_contracts(
        manifest_path=manifest_path,
        contracts_dir=contracts_dir,
    )
    budget = build_budget_table(q_nanoerg=q_nanoerg, erg_usd_cents=erg_usd_cents)

    node_status: dict[str, Any]
    effective_height = preview_height
    node_ok = True
    if ergo_node_url and not offline_preview:
        node_status = fetch_readonly_ergo_node_info(ergo_node_url)
        node_ok = bool(node_status.get("reachable")) and bool(node_status.get("synced"))
        if isinstance(node_status.get("full_height"), int):
            effective_height = node_status["full_height"]
    else:
        node_status = {
            "mode": "OFFLINE_PREVIEW",
            "reachable": None,
            "network_calls_made": 0,
            "preview_height": preview_height,
        }

    use_disabled_ok = (
        USE_STABLECOIN_POLICY["enabled"] is False
        and USE_STABLECOIN_POLICY["status"] == "DISABLED"
        and USE_STABLECOIN_POLICY["limit_atoms"] == 0
    )
    budget_ok = bool(budget["totals"]["within_hard_cap"])
    preflight_ok = contracts_ok and budget_ok and use_disabled_ok and node_ok

    unsigned_templates = build_unsigned_tx_templates(
        contracts_report.get("contracts", {}),
        q_nanoerg=q_nanoerg,
        base_height=effective_height,
    )

    checklist = [
        {
            "gate": "G1_CONTRACTS_VERIFIED",
            "status": "PASS" if contracts_ok else "FAIL",
            "description": "All 3 v19 Demo ErgoTrees and P2S addresses verified against ergo-6.0.8 COMPILED_MANIFEST.json.",
        },
        {
            "gate": "G2_BUDGET_UNDER_30_USD",
            "status": "PASS" if budget_ok else "FAIL",
            "description": (
                f"Committed mainnet capital {budget['totals']['committed_capital_usd_display']} "
                f"must remain <= {budget['hard_cap_usd_display']} at live ERG/USD quote."
            ),
        },
        {
            "gate": "G3_USE_STABLECOIN_DISABLED",
            "status": "PASS" if use_disabled_ok else "FAIL",
            "description": "Stage 4 USE stablecoin strictly DISABLED (limit_atoms=0) per ADR-001 §4.",
        },
        {
            "gate": "G4_NODE_SYNC_READONLY",
            "status": "PREVIEW_SKIPPED" if (offline_preview or not ergo_node_url) else ("PASS" if node_ok else "FAIL"),
            "description": "Local Ergo mainnet full node synced (unauthenticated GET /info only).",
        },
        {
            "gate": "G5_HUMAN_APPROVAL_AND_EXTERNAL_SIGNING",
            "status": "PENDING_HUMAN_SIGNOFF",
            "description": "Explicit human operator sign-off required before external offline signing and mainnet broadcast.",
        },
    ]

    plan = {
        "schema": "valun-v19-mainnet-staging-plan/1",
        "mode": "OFFLINE_PREVIEW" if (offline_preview or not ergo_node_url) else "READONLY_NODE_PREFLIGHT",
        "read_only": True,
        "unsigned_transactions_only": True,
        "mainnet_broadcast": False,
        "sats_broadcast": 0,
        "erg_broadcast_nanoerg": 0,
        "secrets_accessed": [],
        "preflight_ok": preflight_ok,
        "ergo_node": node_status,
        "use_stablecoin_policy": USE_STABLECOIN_POLICY,
        "contracts_verification": contracts_report,
        "budget": budget,
        "unsigned_tx_templates": unsigned_templates,
        "human_approval_checklist": checklist,
    }

    # Self-audit output JSON for forbidden secret markers before returning
    serialized = json.dumps(plan, sort_keys=True)
    for marker in FORBIDDEN_SECRET_MARKERS:
        if marker in serialized:
            raise RuntimeError(f"safety abort: forbidden secret marker {marker!r} detected in staging output")

    return plan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Strictly READ-ONLY Valun v19 Mainnet Preflight & Unsigned Tx Stager (0 broadcast, 0 secrets)."
    )
    parser.add_argument(
        "--offline-preview",
        action="store_true",
        default=False,
        help="Run strictly offline preview with zero network requests (default when --ergo-node is omitted).",
    )
    parser.add_argument(
        "--ergo-node",
        type=str,
        default=None,
        help="Optional read-only Ergo node base URL (e.g., http://127.0.0.1:9053) for unauthenticated GET /info.",
    )
    parser.add_argument(
        "--erg-usd-cents",
        type=int,
        default=DEFAULT_ERG_USD_CENTS,
        help="ERG/USD quote in exact integer cents (default: 100 = $1.00/ERG).",
    )
    parser.add_argument(
        "--q-nanoerg",
        type=int,
        default=DEFAULT_Q_NANOERG,
        help="Base unit 1q in exact nanoERG (default: 100000000 = 0.1 ERG).",
    )
    parser.add_argument(
        "--preview-height",
        type=int,
        default=1_500_000,
        help="Placeholder Ergo mainnet height for offline preview templates.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output path to write staging checklist JSON.",
    )
    args = parser.parse_args(argv)

    use_offline = args.offline_preview or (args.ergo_node is None)
    plan = build_staging_plan(
        offline_preview=use_offline,
        ergo_node_url=args.ergo_node,
        erg_usd_cents=args.erg_usd_cents,
        q_nanoerg=args.q_nanoerg,
        preview_height=args.preview_height,
    )

    rendered = json.dumps(plan, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if plan["preflight_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
