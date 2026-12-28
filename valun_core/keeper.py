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
import math
import os
import sqlite3
import threading
import time
from typing import Any, Callable

from .cbor import check_atomic_u64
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

CREATE TABLE IF NOT EXISTS btc_relay_headers_cache (
    relay_nft_id TEXT NOT NULL,
    btc_height INTEGER NOT NULL,
    header_hex TEXT NOT NULL,
    PRIMARY KEY (relay_nft_id, btc_height)
) STRICT;
"""


class AutonomousBankKeeper:
    """Background Ergo Mainnet watchdog, L1 Action 4 profit sweep keeper, 1-of-4 COR ring monitor,
    and permissionless `BitcoinHeaderRelayTipAdvancer` (0 B PoW batch appends).
    """

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        db_lock: threading.RLock,
        bank_engine: Any,
        interval_sec: float | None = None,
        auto_sweep_enabled: bool | None = None,
        auto_relay_advance_enabled: bool | None = None,
        cushion_nanoerg: int | None = None,
        min_sweep_cooldown_sec: float = 300.0,
        max_single_sweep_nanoerg: int = 5_000_000_000,
    ) -> None:
        self._conn = conn
        self._db_lock = db_lock
        self._bank = bank_engine
        if isinstance(interval_sec, bool):
            raise ValueError("interval_sec cannot be a boolean")
        raw_interval = float(
            interval_sec
            if interval_sec is not None
            else os.environ.get("VALUN_KEEPER_INTERVAL_SEC", "120")
        )
        if not math.isfinite(raw_interval) or raw_interval <= 0.0:
            raise ValueError("interval_sec must be a finite positive number")
        self.interval_sec = raw_interval
        if auto_sweep_enabled is not None and not isinstance(auto_sweep_enabled, bool):
            raise ValueError("auto_sweep_enabled must be a boolean")
        self.auto_sweep_enabled = (
            auto_sweep_enabled
            if auto_sweep_enabled is not None
            else os.environ.get("VALUN_KEEPER_AUTOSWEEP", "0").strip() == "1"
        )
        if auto_relay_advance_enabled is not None and not isinstance(auto_relay_advance_enabled, bool):
            raise ValueError("auto_relay_advance_enabled must be a boolean")
        self.auto_relay_advance_enabled = (
            auto_relay_advance_enabled
            if auto_relay_advance_enabled is not None
            else os.environ.get("VALUN_KEEPER_RELAY_ADVANCE", "0").strip() == "1"
        )
        if cushion_nanoerg is not None:
            self.cushion_nanoerg = check_atomic_u64(cushion_nanoerg, allow_zero=True, name="cushion_nanoerg")
        else:
            self.cushion_nanoerg = check_atomic_u64(
                int(os.environ.get("VALUN_KEEPER_CUSHION_NANOERG", "2000000")),
                allow_zero=True,
                name="cushion_nanoerg",
            )
        if isinstance(min_sweep_cooldown_sec, bool):
            raise ValueError("min_sweep_cooldown_sec cannot be a boolean")
        raw_cd = float(min_sweep_cooldown_sec)
        if not math.isfinite(raw_cd) or raw_cd < 0.0:
            raise ValueError("min_sweep_cooldown_sec must be finite and non-negative")
        self.min_sweep_cooldown_sec = raw_cd
        self.max_single_sweep_nanoerg = check_atomic_u64(
            max_single_sweep_nanoerg, allow_zero=False, name="max_single_sweep_nanoerg"
        )
        if self.max_single_sweep_nanoerg < DEFAULT_TX_FEE_NANOERG:
            raise ValueError(f"max_single_sweep_nanoerg must be >= {DEFAULT_TX_FEE_NANOERG}")

        self._lock = threading.RLock()
        self._tick_lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._ticks_completed = 0
        self._sweeps_broadcast = 0
        self._relays_advanced_broadcast = 0
        self._last_sweep_monotonic = -1e9
        self._last_swept_box_ids: set[str] = set()
        self._last_advanced_relay_box_ids: set[str] = set()
        self._last_tick_result: dict[str, Any] | None = None
        self._last_relay_status: dict[str, Any] | None = None

        with self._db_lock:
            self._conn.executescript(KEEPER_SCHEMA_SQL)
            self._conn.commit()
        self._seed_relay_header_cache()

    def _seed_relay_header_cache(self) -> None:
        """Pre-seed verified canonical Bitcoin Mainnet headers (#978,287..#978,296) from bundled package_data."""
        import importlib.resources
        from .btc_spv import CANONICAL_MAINNET_RELAY_NFT_ID

        rows: list[tuple[str, int, str]] = []
        try:
            pkg = importlib.resources.files("valun_core").joinpath("package_data")
            fix = json.loads(pkg.joinpath("btc_mainnet_978288_fitz_taproot_spv.json").read_text(encoding="utf-8"))
            ah = int(fix["anchor_height"])
            rows.append((CANONICAL_MAINNET_RELAY_NFT_ID, ah, str(fix["anchor_header_hex"]).lower()))
            for i, hh in enumerate(fix.get("append_headers_hex") or []):
                rows.append((CANONICAL_MAINNET_RELAY_NFT_ID, ah + 1 + i, str(hh).lower()))
            spv_p = pkg.joinpath("V14_V17_BTC_SPV_MAINNET_PROOFS.json")
            if spv_p.is_file():
                spv_doc = json.loads(spv_p.read_text(encoding="utf-8"))
                for tx_entry in (spv_doc.get("confirmed_btc_spv_bridge_txs") or {}).values():
                    hs = tx_entry.get("btc_blocks_verified_on_ergo_l1") or []
                    raws = tx_entry.get("appended_headers_raw80_hex") or []
                    if len(hs) == len(raws):
                        for h, rh in zip(hs, raws):
                            rows.append((CANONICAL_MAINNET_RELAY_NFT_ID, int(h), str(rh).lower()))
        except Exception:
            return
        if rows:
            with self._db_lock:
                self._conn.executemany(
                    "INSERT OR IGNORE INTO btc_relay_headers_cache (relay_nft_id, btc_height, header_hex) VALUES (?, ?, ?)",
                    rows,
                )
                self._conn.commit()

    def get_cached_relay_headers(self, relay_nft_id: str) -> dict[int, bytes]:
        with self._db_lock:
            rows = self._conn.execute(
                "SELECT btc_height, header_hex FROM btc_relay_headers_cache WHERE relay_nft_id = ? ORDER BY btc_height ASC",
                (str(relay_nft_id),),
            ).fetchall()
        return {int(r[0]): bytes.fromhex(str(r[1])) for r in rows}

    def put_cached_relay_headers(self, relay_nft_id: str, headers_by_height: dict[int, bytes]) -> None:
        if not isinstance(relay_nft_id, str) or len(relay_nft_id) != 64:
            raise ValueError("relay_nft_id must be a 64-char hex string")
        bytes.fromhex(relay_nft_id)
        if not headers_by_height:
            return
        rows_to_insert: list[tuple[str, int, str]] = []
        for h, raw in headers_by_height.items():
            check_atomic_u64(h, allow_zero=True, name="btc_height")
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != 80:
                raise ValueError("cached Bitcoin header must be 80 bytes")
            rows_to_insert.append((relay_nft_id.lower(), h, bytes(raw).hex()))
        with self._db_lock:
            self._conn.executemany(
                "INSERT OR IGNORE INTO btc_relay_headers_cache (relay_nft_id, btc_height, header_hex) VALUES (?, ?, ?)",
                rows_to_insert,
            )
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
        btc_tip_override: int | None = None,
    ) -> dict[str, Any]:
        """Run one deterministic Watchdog + `V17Action4SweepKeeper` + `V15Path2CORRingFactorer` + `BitcoinHeaderRelayTipAdvancer` cycle."""
        if not isinstance(bypass_cooldown, bool):
            raise ValueError("bypass_cooldown must be a boolean")
        if allow_broadcast is not None and not isinstance(allow_broadcast, bool):
            raise ValueError("allow_broadcast must be a boolean")
        if override_cushion_nanoerg is not None:
            check_atomic_u64(override_cushion_nanoerg, allow_zero=True, name="override_cushion_nanoerg")
        if btc_tip_override is not None:
            check_atomic_u64(btc_tip_override, allow_zero=True, name="btc_tip_override")
        if not self._tick_lock.acquire(blocking=False):
            return {
                "ok": True,
                "tick_at": int(time.time()),
                "action_taken": "TICK_ALREADY_IN_PROGRESS",
                "invariants_clean": True,
            }
        try:
            return self._run_tick_locked(
                force_scan=force_scan,
                allow_broadcast=allow_broadcast,
                bypass_cooldown=bypass_cooldown,
                override_cushion_nanoerg=override_cushion_nanoerg,
                snapshot_override=snapshot_override,
                btc_tip_override=btc_tip_override,
            )
        finally:
            self._tick_lock.release()

    def _run_tick_locked(
        self,
        *,
        force_scan: bool = True,
        allow_broadcast: bool | None = None,
        bypass_cooldown: bool = False,
        override_cushion_nanoerg: int | None = None,
        snapshot_override: dict[str, Any] | None = None,
        btc_tip_override: int | None = None,
    ) -> dict[str, Any]:
        now_ts = int(time.time())
        snap = snapshot_override if snapshot_override is not None else self._bank.mainnet_client.scan_live_state(force=force_scan)
        cons = snap.get("consensus", {})
        sources_ok = int(cons.get("sources_reachable", 0))
        invariants_clean = bool(cons.get("invariants_clean", False))
        mainnet_height = snap.get("mainnet_height")

        my_hot_hex = self._bank.bank_hot_pubkey33.hex()
        v17_banks = [v for v in (snap.get("live_v17_dark_banks") or []) if v.get("valid_v17_dark_bank")]
        v16_banks = [v for v in (snap.get("live_v16_dark_banks") or []) if v.get("valid_v16_dark_bank")]
        btc_relays = [r for r in (snap.get("live_btc_header_relays") or []) if r.get("valid_btc_header_relay")]
        v14b_bounties = [b for b in (snap.get("live_v14b_bounty_vaults") or []) if b.get("valid_v14b_bounty")]
        all_dark_bills = list(snap.get("live_v15_dark_bills") or []) + list(snap.get("live_v17_dark_bills") or [])

        # BitcoinHeaderRelayTipAdvancer: track real-time Bitcoin tip vs live Ergo BitcoinHeaderRelay box
        relay_status: dict[str, Any] = {
            "relays_observed": len(btc_relays),
            "bounty_vaults_observed": len(v14b_bounties),
            "permissionless_advance_endpoint": "POST /bank/mainnet/relay/advance",
            "zero_sig_bounty_claim_endpoint": "POST /bank/mainnet/bounty/claim",
            "mode": "AUTO_ADVANCE_ARMED" if self.auto_relay_advance_enabled else "PERMISSIONLESS_STAGING_AND_MONITOR",
        }
        if v14b_bounties:
            b0 = v14b_bounties[0]
            claimable = max(0, int(b0.get("value_nanoerg", 0)) - int(b0.get("min_reserve_floor_nanoerg", 0)))
            bph = max(1, int(b0.get("bounty_per_header_nanoerg", 1)))
            relay_status["v14b_tip_bounty"] = {
                "live_bounty_box_id": b0.get("box_id"),
                "live_bounty_reserve_nanoerg": int(b0.get("value_nanoerg", 0)),
                "claimable_above_floor_nanoerg": claimable,
                "bounty_per_header_nanoerg": int(b0.get("bounty_per_header_nanoerg", 0)),
                "max_bounty_per_tx_nanoerg": int(b0.get("max_bounty_per_tx_nanoerg", 0)),
                "high_water_tip_height": int(b0.get("high_water_tip_height", 0)),
                "total_headers_paid": int(b0.get("total_headers_paid", 0)),
                "remaining_paid_capacity_headers": claimable // bph,
                "zero_signature_gasless_claim": True,
            }
        if btc_relays:
            r0 = btc_relays[0]
            relay_tip = int(r0["btc_tip_height"])
            live_btc_tip = btc_tip_override
            if live_btc_tip is None and snapshot_override is None:
                try:
                    from .btc_spv import fetch_btc_tip_height
                    live_btc_tip = fetch_btc_tip_height()
                except Exception:
                    live_btc_tip = None
            lag = max(0, int(live_btc_tip) - relay_tip) if live_btc_tip is not None else None
            relay_status.update(
                {
                    "live_relay_box_id": r0.get("box_id"),
                    "relay_nft_id": r0.get("relay_nft_id"),
                    "relay_value_nanoerg": int(r0.get("value_nanoerg", 0)),
                    "relay_btc_tip_height": relay_tip,
                    "relay_btc_tip_hash": r0.get("btc_tip_hash"),
                    "relay_avl_digest_hex": r0.get("avl_digest_hex"),
                    "live_btc_tip_height": live_btc_tip,
                    "btc_blocks_behind": lag,
                    "ready_batch_size": min(6, lag) if lag is not None else 0,
                    "cached_headers_count": len(self.get_cached_relay_headers(str(r0.get("relay_nft_id", "")))),
                    "advance_proof_bytes": 0,
                }
            )
            # Optional autonomous 0B-proof tip advance if explicitly armed with sponsor secret env (honors allow_broadcast!)
            relay_allow_bcast = self.auto_relay_advance_enabled if allow_broadcast is None else bool(allow_broadcast)
            sponsor_sk_hex = os.environ.get("VALUN_RELAY_SPONSOR_SECRET_HEX", "").strip()
            if (
                self.auto_relay_advance_enabled
                and relay_allow_bcast
                and invariants_clean
                and sources_ok >= 2
                and lag is not None
                and lag >= 1
                and len(sponsor_sk_hex) == 64
                and str(r0.get("box_id")) not in self._last_advanced_relay_box_ids
            ):
                try:
                    from .ergo_mainnet import encode_mainnet_p2pk_address
                    from .schnorr import KeyPair

                    sponsor_kp = KeyPair.from_secret(bytes.fromhex(sponsor_sk_hex))
                    sponsor_addr = encode_mainnet_p2pk_address(sponsor_kp.pubkey)
                    adv = self._bank.prepare_mainnet_relay_advance(
                        {
                            "batch_size": min(6, lag),
                            "relay_nft_id": r0.get("relay_nft_id"),
                            "sponsor_address": sponsor_addr,
                            "auto_sponsor_secret_hex": sponsor_sk_hex,
                            "operator_token": os.environ.get("VALUN_OPERATOR_TOKEN", "").strip(),
                            "auto_broadcast": True,
                        }
                    )
                    if adv.get("broadcast", {}).get("ok"):
                        self._last_advanced_relay_box_ids.add(str(r0.get("box_id")))
                        with self._lock:
                            self._relays_advanced_broadcast += 1
                        relay_status["autonomous_advance_tx_id"] = adv["tx_id"]
                        relay_status["autonomous_advanced_to_btc_height"] = adv["to_btc_height"]
                except Exception as exc:
                    relay_status["autonomous_advance_note"] = type(exc).__name__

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
            "bitcoin_header_relay_status": relay_status,
        }
        with self._lock:
            self._ticks_completed += 1
            self._last_tick_result = result
            self._last_relay_status = relay_status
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
                "auto_relay_advance_enabled": self.auto_relay_advance_enabled,
                "interval_sec": self.interval_sec,
                "cushion_nanoerg": self.cushion_nanoerg,
                "min_sweep_cooldown_sec": self.min_sweep_cooldown_sec,
                "max_single_sweep_nanoerg": self.max_single_sweep_nanoerg,
                "owner_treasury_address": OWNER_TREASURY_ADDRESS,
                "engines": {
                    "v17_action4_sweep_keeper": "ARMED" if self.auto_sweep_enabled else "MONITOR_ONLY",
                    "v15_path2_cor_ring_factorer": "ACTIVE (256B pure-Python CAND(COR(4), ProveDlog))",
                    "bitcoin_header_relay_advancer": (
                        "ARMED (0B-proof batch PoW appends)"
                        if self.auto_relay_advance_enabled
                        else "ACTIVE (0B-proof permissionless tip monitor + POST /bank/mainnet/relay/advance)"
                    ),
                    "mainnet_invariant_watchdog": "ACTIVE (3-source quorum fail-closed)",
                },
                "ticks_completed": self._ticks_completed,
                "autonomous_sweeps_broadcast": self._sweeps_broadcast,
                "autonomous_relays_advanced": self._relays_advanced_broadcast,
                "bitcoin_header_relay_status": self._last_relay_status,
                "last_tick": self._last_tick_result,
                "recent_audit_log": recent,
            }
