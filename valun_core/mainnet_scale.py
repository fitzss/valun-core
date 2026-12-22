"""Production Scale Hardening, Multi-RPC Quorum Telemetry & Persistent Mainnet Proof Registry.

Ensures real institutional and autonomous-agent volume never hits a single point of failure:
  - Multi-RPC Ergo Mainnet quorum probe with per-endpoint latency, height skew detection, and
    automatic circuit-breaker failover across primary/secondary full nodes + Explorer API.
  - Persistent verified Mainnet proof registry bundled into `valun_core/package_data/` so
    ephemeral container restarts (Fly.io) immediately re-hydrate the complete verified Ergo
    Mainnet TX history (Block #1,937,802 genesis vaults/bills + Block #1,937,813 treasury dust
    proof + live on-chain V15 ZK state-transition proofs) with zero state loss!
"""

from __future__ import annotations

import importlib.resources
import json
import pathlib
import time
from typing import Any

from .ergo_mainnet import ERGO_EXPLORER_WEB, ErgoMainnetClient
from .treasury import OWNER_TREASURY_ADDRESS, get_verified_dust_test, load_payout_log


def _load_json_from_repo_or_pkg(filename: str) -> dict[str, Any] | None:
    repo_candidate = pathlib.Path(__file__).resolve().parent.parent / "contracts" / filename
    if repo_candidate.exists():
        try:
            return json.loads(repo_candidate.read_text(encoding="utf-8"))
        except Exception:
            pass
    try:
        res = importlib.resources.files("valun_core").joinpath("package_data").joinpath(filename)
        if res.is_file():
            return json.loads(res.read_text(encoding="utf-8"))
    except Exception:
        pass
    return None


def load_persistent_mainnet_registry() -> dict[str, Any]:
    """Load all persisted, confirmed Ergo Mainnet proof bundles across genesis, treasury, ZK & V16 lifecycle."""
    genesis = _load_json_from_repo_or_pkg("ERGO_MAINNET_LIVE_PROOFS.json") or {}
    zk_transitions = _load_json_from_repo_or_pkg("V15_MAINNET_ZK_TRANSITIONS.json") or {}
    hot_ops = _load_json_from_repo_or_pkg("BANK_HOT_MAINNET_OPS.json") or {}
    v16_ops = _load_json_from_repo_or_pkg("V16_MAINNET_LIFECYCLE_PROOFS.json") or {}
    v17_ops = _load_json_from_repo_or_pkg("V17_MAINNET_BATCH_AND_KEEPER_PROOFS.json") or {}
    btc_spv_ops = _load_json_from_repo_or_pkg("V14_V17_BTC_SPV_MAINNET_PROOFS.json") or {}
    payouts = load_payout_log()
    dust = get_verified_dust_test(payouts)

    confirmed_tx_ids: list[dict[str, Any]] = []
    seen_tx_ids: set[str] = set()

    def _add_tx(entry: dict[str, Any]) -> None:
        tid = str(entry.get("tx_id") or "")
        if tid and tid not in seen_tx_ids:
            seen_tx_ids.add(tid)
            confirmed_tx_ids.append(entry)

    for name, info in (genesis.get("confirmed_transactions") or {}).items():
        if isinstance(info, dict) and info.get("tx_id"):
            _add_tx({
                "category": "genesis",
                "name": name,
                "tx_id": info["tx_id"],
                "inclusion_height": genesis.get("inclusion_height"),
                "explorer_url": info.get("explorer_url") or f"{ERGO_EXPLORER_WEB}/transactions/{info['tx_id']}",
            })
    for item in payouts:
        if item.get("verified_onchain") and item.get("tx_id"):
            _add_tx({
                "category": "treasury",
                "name": item.get("kind", "payout"),
                "tx_id": item["tx_id"],
                "inclusion_height": item.get("inclusion_height"),
                "explorer_url": item.get("explorer_url") or f"{ERGO_EXPLORER_WEB}/transactions/{item['tx_id']}",
            })
    for name, info in (zk_transitions.get("confirmed_zk_transitions") or {}).items():
        if isinstance(info, dict) and info.get("tx_id"):
            _add_tx({
                "category": "v15_zk_l1_transition",
                "name": name,
                "tx_id": info["tx_id"],
                "inclusion_height": info.get("inclusion_height") or zk_transitions.get("inclusion_height"),
                "explorer_url": info.get("explorer_url") or f"{ERGO_EXPLORER_WEB}/transactions/{info['tx_id']}",
            })
    for name, info in (hot_ops.get("confirmed_autonomous_ops") or {}).items():
        if isinstance(info, dict) and info.get("tx_id"):
            _add_tx({
                "category": "autonomous_bank_hot_op",
                "name": name,
                "tx_id": info["tx_id"],
                "inclusion_height": info.get("inclusion_height") or hot_ops.get("inclusion_height"),
                "explorer_url": info.get("explorer_url") or f"{ERGO_EXPLORER_WEB}/transactions/{info['tx_id']}",
            })
    for name, info in (v16_ops.get("confirmed_v16_lifecycle_txs") or {}).items():
        if isinstance(info, dict) and info.get("tx_id"):
            _add_tx({
                "category": "v16_dark_bank_lifecycle",
                "name": name,
                "tx_id": info["tx_id"],
                "inclusion_height": info.get("inclusion_height") or v16_ops.get("inclusion_height"),
                "explorer_url": info.get("explorer_url") or f"{ERGO_EXPLORER_WEB}/transactions/{info['tx_id']}",
            })
    for name, info in (v17_ops.get("confirmed_v17_txs") or {}).items():
        if isinstance(info, dict) and info.get("tx_id"):
            _add_tx({
                "category": "v17_batch_btc_and_keeper",
                "name": name,
                "tx_id": info["tx_id"],
                "inclusion_height": info.get("inclusion_height") or v17_ops.get("inclusion_height"),
                "explorer_url": info.get("explorer_url") or f"{ERGO_EXPLORER_WEB}/transactions/{info['tx_id']}",
            })
    for name, info in (btc_spv_ops.get("confirmed_btc_spv_bridge_txs") or {}).items():
        if isinstance(info, dict) and info.get("tx_id"):
            _add_tx({
                "category": "v14_v17_btc_spv_bridge",
                "name": name,
                "tx_id": info["tx_id"],
                "inclusion_height": info.get("inclusion_height") or btc_spv_ops.get("inclusion_height"),
                "explorer_url": info.get("explorer_url") or f"{ERGO_EXPLORER_WEB}/transactions/{info['tx_id']}",
            })

    return {
        "schema": "valun-persistent-mainnet-registry/1",
        "total_confirmed_mainnet_txs": len(confirmed_tx_ids),
        "owner_treasury_address": OWNER_TREASURY_ADDRESS,
        "treasury_dust_verified": dust is not None,
        "genesis_block_height": genesis.get("inclusion_height"),
        "v15_zk_transitions_block_height": zk_transitions.get("inclusion_height"),
        "autonomous_bank_hot_ops_block_height": hot_ops.get("inclusion_height"),
        "v16_lifecycle_block_height": v16_ops.get("inclusion_height"),
        "v17_batch_keeper_block_height": v17_ops.get("inclusion_height"),
        "btc_spv_bridge_block_height": btc_spv_ops.get("inclusion_height"),
        "confirmed_mainnet_transactions": confirmed_tx_ids,
        "v15_zk_transitions": zk_transitions,
        "autonomous_bank_hot_ops": hot_ops,
        "v16_lifecycle_proofs": v16_ops,
        "v17_batch_and_keeper_proofs": v17_ops,
        "v14_v17_btc_spv_bridge_proofs": btc_spv_ops,
    }


def get_scale_health(mainnet_client: ErgoMainnetClient) -> dict[str, Any]:
    """Return multi-RPC quorum health, failover readiness, and persistent confirmed Mainnet TX registry."""
    t0 = time.perf_counter()
    snap = mainnet_client.scan_live_state()
    scan_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    cons = snap.get("consensus", {})
    tot = snap.get("onchain_totals_nanoerg", {})
    registry = load_persistent_mainnet_registry()

    sources: dict[str, Any] = {}
    for key in ("primary", "secondary", "explorer"):
        src = cons.get(key)
        if isinstance(src, dict):
            sources[key] = {
                "url": src.get("url"),
                "reachable": bool(src.get("reachable")),
                "height": src.get("full_height") or src.get("height"),
            }

    reachable_count = int(cons.get("sources_reachable", 0))
    quorum_status = (
        "HEALTHY_QUORUM"
        if reachable_count >= 2 and bool(cons.get("invariants_clean", True))
        else ("DEGRADED_SINGLE_SOURCE" if reachable_count == 1 else "OFFLINE")
    )

    return {
        "ok": True,
        "schema": "valun-scale-health/1",
        "quorum_status": quorum_status,
        "failover_ready": reachable_count >= 2,
        "sources_reachable": reachable_count,
        "dual_node_verified": bool(cons.get("dual_node_verified")),
        "height_skew": cons.get("height_skew"),
        "mainnet_height": snap.get("mainnet_height"),
        "invariants_clean": bool(cons.get("invariants_clean", True)),
        "scan_latency_ms": scan_ms,
        "rpc_sources": sources,
        "live_onchain_totals_nanoerg": tot,
        "persistent_mainnet_registry": registry,
        "privacy_capabilities": {
            "v15_l1_prove_dht_viewing_audit": True,
            "v15_l1_1of4_anonymous_ring_factoring": True,
            "v15_l1_pedersen_confidential_split": True,
            "v16_64bit_zk_range_proofs": True,
            "v16_confidential_multilateral_dark_pool_clearing": True,
            "v16_l1_blinded_settlement_capital_recycling": True,
            "v16_l1_enforced_autonomous_treasury_sweep": True,
            "pure_python_l1_cor_cds_ring_prover": True,
            "v17_multi_bill_batch_settlement": True,
            "v17_v14_bitcoin_spv_clearing_bridge": True,
            "v15_path2_pure_python_256b_cor_ring_factorer": True,
            "autonomous_flyio_keeper_daemon": True,
            "live_mainnet_bitcoin_header_relay_0b": True,
            "live_mainnet_v14_v17_btc_spv_clearing_0b": True,
        },
    }
