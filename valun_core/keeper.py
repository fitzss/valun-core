"""Autonomous Ergo Mainnet Watchdog & Dual Keeper Daemon (`V17Action4SweepKeeper` + `V15Path2CORRingFactorer`).

Runs continuously inside `ValunNode` (and live on Fly.io `https://valun-peer.fly.dev`) with zero external deps:
  1. **Continuous Mainnet Invariant Watchdog:** Polls 3-source Ergo Mainnet quorum (`213.239.193.208:9053`,
     `159.65.11.55:9053`, `api.ergoplatform.com/api/v1`), verifies `invariants_clean`, `dual_node_verified`,
     and immutable `ownerTreasuryPk` L1 covenant pins across live V17/V16/V12/V14/V15 boxes.
  2. **`V17Action4SweepKeeper` (Autonomous L1-Enforced Profit Sweep Engine):** Whenever a live V17 (or V16)
     Dark-Pool Clearing Bank vault's reserve exceeds `minFloor + sweepBuffer + disclosedLiab + cushion + fee`
     by `>= 1,000,000 nanoERG` (`0.001 ERG`), autonomously signs an 88-byte pure-Python Ergo L1 `CAND` Action 4
     transaction and broadcasts it directly to Ergo Mainnet — routing realized surplus STRICTLY to immutable
     `OWNER_TREASURY_ADDRESS` (`9gbECjw7...R2Ghe4`) with ZERO cold key and ZERO human click!
  3. **`V15Path2CORRingFactorer` (Anonymous 1-of-4 CDS Ring Endorsement Monitor):** Scans live unspent V15/V17
     dark-pool bills whose `R7` 4-member Acceptance House ring contains this node's `bankHotPk`, exposing
     ready-to-factor bills and consensus-exact 256-byte `CAND(COR(4), ProveDlog)` ring endorsements via
     `POST /bank/mainnet/hot-sign/v15-ring-factor`.

Hard Safety Circuit Breakers:
  - Fails closed if `invariants_clean != True`, `sources_reachable < 2`, or `owner_treasury_pinned != True`.
  - Per-box UTXO deduplication (never double-spends a pending mempool vault box).
  - Hard cooldown (`min_sweep_cooldown_sec`, default 300s) and single-sweep ceiling (`5 ERG`).
  - Zero secrets logged or persisted; every tick audited in SQLite `keeper_audit_log`.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Callable

from .ergo_mainnet import ERGO_EXPLORER_WEB
from .ergo_tx import DEFAULT_TX_FEE_NANOERG
from .treasury import OWNER_TREASURY_ADDRESS

KEEPER_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS keeper_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tick_at INTEGER NOT NULL,
    mainnet_height INTEGER,
    quorum_sources INTEGER NOT NULL,
    invariants_clean INTEGER NOT NULL,
    v17_vaults_observed INTEGER NOT NULL,
    v16_vaults_observed INTEGER NOT NULL,
    ring_factorable_bills INTEGER NOT NULL,
    action_taken TEXT NOT NULL,
    tx_id TEXT,
    swept_nanoerg INTEGER NOT NULL DEFAULT 0,
    detail_json TEXT NOT NULL
) STRICT;
"""


class AutonomousBankKeeper:
    """Background Ergo Mainnet watchdog, L1 Action 4 profit sweep keeper, and 1-of-4 COR ring monitor."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        db_lock: threading.RLock,
        bank_engine: Any,
        interval_sec: float | None = None,
        auto_sweep_enabled: bool | None = None,
        cushion_nanoerg: int | None = None,
        min_sweep_cooldown_sec: float = 300.0,
        max_single_sweep_nanoerg: int = 5_000_000_000,
    ) -> None:
        self._conn = conn
        self._db_lock = db_lock
        self._bank = bank_engine
        self.interval_sec = float(
            interval_sec
            if interval_sec is not None
            else os.environ.get("VALUN_KEEPER_INTERVAL_SEC", "120")
        )
        self.auto_sweep_enabled = (
            bool(auto_sweep_enabled)
            if auto_sweep_enabled is not None
            else os.environ.get("VALUN_KEEPER_AUTOSWEEP", "0").strip() == "1"
        )
        self.cushion_nanoerg = int(
            cushion_nanoerg
            if cushion_nanoerg is not None
            else os.environ.get("VALUN_KEEPER_CUSHION_NANOERG", "2000000")
        )
        self.min_sweep_cooldown_sec = float(min_sweep_cooldown_sec)
        self.max_single_sweep_nanoerg = int(max_single_sweep_nanoerg)

        self._lock = threading.RLock()
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._ticks_completed = 0
        self._sweeps_broadcast = 0
        self._last_sweep_monotonic = -1e9
        self._last_swept_box_ids: set[str] = set()
        self._last_tick_result: dict[str, Any] | None = None

        with self._db_lock:
            self._conn.executescript(KEEPER_SCHEMA_SQL)
            self._conn.commit()

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            # Only spawn background network loop if Mainnet RPC is configured
            mn = self._bank.mainnet_client
            if not (mn.primary_url or mn.secondary_url or mn.explorer_api_url):
                return
            self._stop_evt.clear()
            self._running = True
            self._thread = threading.Thread(target=self._run_loop, name="valun-mainnet-keeper", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._stop_evt.set()
            th = self._thread
            self._thread = None
        if th is not None and th.is_alive():
            th.join(timeout=3.0)

    def _run_loop(self) -> None:
        # Initial 8s grace delay so HTTP server passes Fly.io health checks cleanly before first scan
        if self._stop_evt.wait(8.0):
            return
        while not self._stop_evt.is_set():
            try:
                self.run_tick(force_scan=True)
            except Exception as exc:
                with self._lock:
                    self._last_tick_result = {
                        "ok": False,
                        "tick_at": int(time.time()),
                        "action_taken": "TICK_ERROR",
                        "error": str(exc),
                    }
            if self._stop_evt.wait(max(15.0, self.interval_sec)):
                break

    def _record_audit(self, entry: dict[str, Any]) -> None:
        with self._db_lock:
            self._conn.execute(
                """
                INSERT INTO keeper_audit_log (
                    tick_at, mainnet_height, quorum_sources, invariants_clean,
                    v17_vaults_observed, v16_vaults_observed, ring_factorable_bills,
                    action_taken, tx_id, swept_nanoerg, detail_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(entry["tick_at"]),
                    entry.get("mainnet_height"),
                    int(entry.get("quorum_sources", 0)),
                    1 if entry.get("invariants_clean") else 0,
                    int(entry.get("v17_vaults_observed", 0)),
                    int(entry.get("v16_vaults_observed", 0)),
                    int(entry.get("ring_factorable_bills", 0)),
                    str(entry.get("action_taken", "OBSERVED")),
                    entry.get("tx_id"),
                    int(entry.get("swept_nanoerg", 0)),
                    json.dumps(entry, sort_keys=True),
                ),
            )
            self._conn.commit()

    def run_tick(
        self,
        *,
        force_scan: bool = True,
        allow_broadcast: bool | None = None,
        bypass_cooldown: bool = False,
        override_cushion_nanoerg: int | None = None,
        snapshot_override: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run one deterministic Watchdog + `V17Action4SweepKeeper` + `V15Path2CORRingFactorer` cycle."""
        now_ts = int(time.time())
        snap = snapshot_override if snapshot_override is not None else self._bank.mainnet_client.scan_live_state(force=force_scan)
        cons = snap.get("consensus", {})
        sources_ok = int(cons.get("sources_reachable", 0))
        invariants_clean = bool(cons.get("invariants_clean", False))
        mainnet_height = snap.get("mainnet_height")

        my_hot_hex = self._bank.bank_hot_pubkey33.hex()
        v17_banks = [v for v in (snap.get("live_v17_dark_banks") or []) if v.get("valid_v17_dark_bank")]
        v16_banks = [v for v in (snap.get("live_v16_dark_banks") or []) if v.get("valid_v16_dark_bank")]
        all_dark_bills = list(snap.get("live_v15_dark_bills") or []) + list(snap.get("live_v17_dark_bills") or [])

        # V15Path2CORRingFactorer: discover live dark-pool bills whose 1-of-4 R7 ring includes our bankHotPk
        ring_factorable: list[dict[str, Any]] = []
        for b in all_dark_bills:
            pub = b.get("public_onchain_box_registers") or {}
            ring_hex = pub.get("R7_acceptance_ring_pubkeys_hex") or []
            if my_hot_hex in ring_hex:
                ring_factorable.append({
                    "box_id": b.get("box_id"),
                    "value_nanoerg": int(b.get("value_nanoerg", 0)),
                    "ring_size": len(ring_hex),
                    "explorer_tx_url": b.get("explorer_tx_url"),
                })

        should_broadcast = self.auto_sweep_enabled if allow_broadcast is None else bool(allow_broadcast)
        cushion = self.cushion_nanoerg if override_cushion_nanoerg is None else int(override_cushion_nanoerg)
        action_taken = "WATCHDOG_HEALTHY_NO_SURPLUS"
        tx_id: str | None = None
        swept_nano = 0
        sweep_detail: dict[str, Any] = {}

        if not invariants_clean or sources_ok < 2:
            action_taken = "CIRCUIT_BREAKER_HOLD_QUORUM_OR_INVARIANT"
        else:
            # Prefer live V17 Dark-Pool Clearing Bank vaults first, then V16 vaults
            candidates: list[tuple[str, dict[str, Any]]] = [
                ("v17", v) for v in v17_banks if v.get("bank_hot_pubkey") == my_hot_hex
            ] + [
                ("v16", v) for v in v16_banks if v.get("bank_hot_pubkey") == my_hot_hex
            ]
            for kind, vault_dec in candidates:
                box_id = str(vault_dec.get("box_id") or "")
                if not vault_dec.get("invariants_ok") or not vault_dec.get("owner_treasury_pinned"):
                    action_taken = "CIRCUIT_BREAKER_VAULT_INVARIANT_HOLD"
                    continue
                if box_id in self._last_swept_box_ids:
                    action_taken = "WAITING_PENDING_SWEEP_CONFIRMATION"
                    continue
                val = int(vault_dec["value_nanoerg"])
                min_floor = int(vault_dec["min_reserve_floor_nanoerg"])
                sweep_buf = int(vault_dec["sweep_buffer_floor_nanoerg"])
                active_bills = int(vault_dec["active_bill_count"])
                nft_hex = str(vault_dec["vault_nft_id"])
                c_liab33 = bytes.fromhex(str(vault_dec["c_liab_hex"]))

                try:
                    total_liab, _ = self._bank._resolve_v15_vault_blinding(
                        vault_box_id=box_id,
                        vault_nft_id32=bytes.fromhex(nft_hex),
                        c_liab33=c_liab33,
                        active_bills=active_bills,
                    )
                except Exception:
                    continue

                required_with_cushion = min_floor + sweep_buf + total_liab + cushion + DEFAULT_TX_FEE_NANOERG
                surplus = val - required_with_cushion
                if surplus < 1_000_000:
                    continue
                sweep_amt = min(surplus, self.max_single_sweep_nanoerg)
                now_mono = time.monotonic()
                if not bypass_cooldown and (now_mono - self._last_sweep_monotonic) < self.min_sweep_cooldown_sec:
                    action_taken = "SWEEP_READY_COOLDOWN_ACTIVE"
                    sweep_detail = {"vault_kind": kind, "vault_box_id": box_id, "eligible_sweep_nanoerg": sweep_amt}
                    break

                if not should_broadcast:
                    action_taken = "SWEEP_READY_DRY_RUN"
                    sweep_detail = {"vault_kind": kind, "vault_box_id": box_id, "eligible_sweep_nanoerg": sweep_amt}
                    break

                # Execute 100% autonomous pure-Python Ergo L1 Action 4 sweep directly to OWNER_TREASURY_ADDRESS!
                op_tok = os.environ.get("VALUN_OPERATOR_TOKEN", "").strip()
                sweep_req: dict[str, Any] = {
                    "vault_box_id": box_id,
                    "sweep_nanoerg": sweep_amt,
                    "operator_token": op_tok,
                    "auto_broadcast": True,
                }
                if kind == "v17":
                    res = self._bank.hot_sign_v17_treasury_sweep(sweep_req)
                else:
                    res = self._bank.hot_sign_v16_treasury_sweep(sweep_req)
                tx_id = str(res["tx_id"])
                swept_nano = int(res["swept_to_owner_treasury_nanoerg"])
                action_taken = f"AUTONOMOUS_{kind.upper()}_ACTION4_SWEEP_BROADCAST"
                sweep_detail = {
                    "vault_kind": kind,
                    "source_vault_box_id": box_id,
                    "new_vault_box_id": res["new_vault_box_id"],
                    "post_sweep_vault_nanoerg": res["post_sweep_vault_reserve_nanoerg"],
                    "owner_treasury_address": OWNER_TREASURY_ADDRESS,
                    "explorer_url": f"{ERGO_EXPLORER_WEB}/transactions/{tx_id}",
                }
                with self._lock:
                    self._last_swept_box_ids.add(box_id)
                    self._last_sweep_monotonic = time.monotonic()
                    self._sweeps_broadcast += 1
                break

        result = {
            "ok": True,
            "tick_at": now_ts,
            "mainnet_height": mainnet_height,
            "quorum_sources": sources_ok,
            "invariants_clean": invariants_clean,
            "v17_vaults_observed": len(v17_banks),
            "v16_vaults_observed": len(v16_banks),
            "ring_factorable_bills": len(ring_factorable),
            "ring_factorable_preview": ring_factorable[:10],
            "action_taken": action_taken,
            "tx_id": tx_id,
            "swept_nanoerg": swept_nano,
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "sweep_detail": sweep_detail,
        }
        with self._lock:
            self._ticks_completed += 1
            self._last_tick_result = result
        self._record_audit(result)
        return result

    def status(self) -> dict[str, Any]:
        """Public zero-secret telemetry for `GET /bank/keeper`."""
        with self._db_lock:
            rows = self._conn.execute(
                """
                SELECT tick_at, mainnet_height, quorum_sources, invariants_clean,
                       v17_vaults_observed, v16_vaults_observed, ring_factorable_bills,
                       action_taken, tx_id, swept_nanoerg
                FROM keeper_audit_log
                ORDER BY id DESC
                LIMIT 10
                """
            ).fetchall()
        recent = [dict(r) for r in rows]
        with self._lock:
            return {
                "ok": True,
                "schema": "valun-autonomous-bank-keeper/1",
                "daemon_running": self._running,
                "auto_sweep_enabled": self.auto_sweep_enabled,
                "interval_sec": self.interval_sec,
                "cushion_nanoerg": self.cushion_nanoerg,
                "min_sweep_cooldown_sec": self.min_sweep_cooldown_sec,
                "max_single_sweep_nanoerg": self.max_single_sweep_nanoerg,
                "owner_treasury_address": OWNER_TREASURY_ADDRESS,
                "engines": {
                    "v17_action4_sweep_keeper": "ARMED" if self.auto_sweep_enabled else "MONITOR_ONLY",
                    "v15_path2_cor_ring_factorer": "ACTIVE (256B pure-Python CAND(COR(4), ProveDlog))",
                    "mainnet_invariant_watchdog": "ACTIVE (3-source quorum fail-closed)",
                },
                "ticks_completed": self._ticks_completed,
                "autonomous_sweeps_broadcast": self._sweeps_broadcast,
                "last_tick": self._last_tick_result,
                "recent_audit_log": recent,
            }
