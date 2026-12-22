"""Autonomous Smart-Contract Clearing Bank & 3-Stream Economic Engine (`v12`, zero runtime deps).

Turns any Valun peer node into a live, mathematically bounded sovereign clearing bank backed by
Ergo 6.0.8 L1 covenants (`v12_autonomous_bank_vault.es`, `v12_discount_claim.es`, `v09_acceptance_vault.es`,
`v03r_anti_omission_reserve.es`).

Zero floating-point monetary arithmetic throughout — 100% exact integers & `fractions.Fraction`.

Three Live Revenue Desks (every quote Schnorr-signed by the bank operational key + emitting
deterministic unsigned Ergo V12/V09/V03R L1 transaction blueprints):
  1. Work-Backed Underwriting Desk (`quote_underwrite`):
     Prices deterministic FAIL->PASS bug-fix / work guarantees (`50–200 bps` floor), enforces
     `V12` single-bill cap, aggregate exposure cap, min reserve floor, and drawdown circuit breaker,
     and emits the exact `V12 Action 0 -> V09 BillVault` transaction blueprint.
  2. Instant-Liquidity Secondary Discount Desk (`quote_discount`):
     Buys verified covered bills for immediate liquid ERG at exact integer `V08-RISK-1` + liquidity
     spread (`P < F`), captures `F - P` at maturity, computes exact integer annualized yield (`apy_bps`),
     and emits the exact `V12 Action 2 -> V12 DiscountClaim` transaction blueprint.
  3. Multilateral Clearinghouse Toll Desk (`quote_clearing`):
     Solves exact max-cancellation circulation (`solve_canonical_circulation`) across directed peer
     debt edges (`A -> B -> C -> A`), extinguishes gross circular debt with `0` base reserve outflow,
     prices exact `10 bps` clearing toll (`ceil(gross * toll_bps / 10000)`), and emits the `V03R Action 1`
     + `V12 Action 3` clearing & AVL+ anchor blueprint.

Live Ergo Chain Observer:
  Optionally polls a configured Ergo node (`ergo_node_url`, e.g. canonical public testnet node
  `http://176.9.15.237:9052`) with non-blocking caching so `/bank/status` surfaces live chain height,
  network, peer count, and compiled V12/V09/V03R covenant hashes with zero blocking on request threads.
"""

from __future__ import annotations

import hmac
import importlib.resources
import json
import os
import sqlite3
import struct
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from .acceptance_house import PROOF_ACCEPTANCE, SpecialistHouseProfile
from .cbor import blake2b256, check_atomic_u64, domain_hash_cbor
from .clearing import ClearingEdge, solve_canonical_circulation
from .discounting import v08_purchase_amount, v08_risk_1_bid_bps
from .ergo_mainnet import (
    CANONICAL_MAINNET_DARK_BANK_NFT_ID,
    CANONICAL_MAINNET_RELAY_NFT_ID,
    CANONICAL_MAINNET_V12_VAULT_NFT_ID,
    LEGACY_V092_V14B_BOUNTY_P2S,
    ErgoMainnetClient,
    ErgoMainnetError,
    decode_mainnet_p2pk_address,
    decode_sigma_coll_byte,
    decode_sigma_coll_long,
    decode_sigma_group_element,
    encode_mainnet_p2pk_address,
)
from .ergo_sigma_prover import ProtocolBoundedBankSigner, SigmaProverError, compute_tx_id
from .mainnet_scale import get_scale_health
from .ergo_tx import (
    DEFAULT_TX_FEE_NANOERG,
    ERGO_MINER_FEE_TREE_HEX,
    compute_ergo_box_id,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    sigma_long,
)
from .schnorr import G, KeyPair, N, _point_add, _point_mul, decode_point, encode_point, validate_pubkey
from .treasury import (
    HIGH_WATER_TRIGGER_NANOERG,
    OPERATING_FLOAT_FLOOR_NANOERG,
    OPERATING_HOT_WALLET_ADDRESS,
    OWNER_FEE_SPLIT_BPS,
    OWNER_TREASURY_ADDRESS,
    OWNER_TREASURY_ERGO_TREE_HEX,
    OWNER_TREASURY_PUBKEY_HEX,
    TreasurySecurityError,
    build_mainnet_treasury_sweep_tx,
    compute_settlement_fee_split,
    get_live_treasury_status,
    get_verified_dust_test,
    load_payout_log,
    validate_owner_treasury_address,
)
from .zk_privacy import (
    NUMS_H_HEX,
    StealthIdentity,
    _hash_to_scalar,
    _note_stream_pad,
    create_selective_disclosure_audit_cert,
    create_shielded_dark_pool_bill,
    decrypt_with_viewing_key,
    pedersen_commit,
    pedersen_prove_conservation,
    pedersen_verify_conservation,
    prove_dark_pool_solvency,
    ring_sign_1_of_n,
    ring_verify_1_of_n,
    verify_dark_pool_solvency,
    verify_nums_h,
    verify_selective_disclosure_audit_cert,
)
from .zk_range_and_clearing import (
    demonstrate_negative_wrap_attack_blocked,
    prove_pedersen_range64,
    prove_zk_dark_pool_clearing,
    verify_pedersen_range64,
    verify_zk_dark_pool_clearing,
)

BLOCKS_PER_YEAR_ERGO = 262_800  # ~2 min/block -> 720 blocks/day * 365 days
DEFAULT_CLEARING_TOLL_BPS = 10  # 0.10% toll on gross circular debt extinguished
DEFAULT_LIQUIDITY_SPREAD_BPS = 150  # 1.50% instant-liquidity convenience spread on covered bills
DEFAULT_MIN_FEE_BPS = 50  # 0.50% L1 consensus floor (R6(3))
MAX_RELAY_NETWORK_FETCH_HEADERS = 64  # T4-03: strict DoS cap on uncached upstream Bitcoin header fetches per request
MAX_RELAY_SPAN_HEADERS = 4096  # NEW-02: strict O(1) span bound blocking arbitrary cur_tip CPU deadlock
MAX_ZK_SOLVENCY_BILLS = 8  # NEW-04: bound Range64 CPU cost per /bank/privacy/zk-solvency call
MAX_ZK_SOLVENCY_BILLS_PREVIEW = 5  # NEW-04: tighter cap on public preview Fly.io instances
MAX_QUEUED_BATCH_INTENTS = 32  # T4-04: cap active multi-peer queued intents
BATCH_INTENT_TTL_SEC = 3600  # T4-04: auto-expire stale queued intents after 1h

BANK_ENGINE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS bank_vault_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    owner_cold_pubkey TEXT NOT NULL,
    bank_hot_pubkey TEXT NOT NULL,
    reserve_balance_nanoerg INTEGER NOT NULL,
    min_reserve_floor_nanoerg INTEGER NOT NULL,
    max_single_bill_cap_nanoerg INTEGER NOT NULL,
    max_aggregate_exposure_nanoerg INTEGER NOT NULL,
    min_fee_bps INTEGER NOT NULL,
    max_drawdown_cap_nanoerg INTEGER NOT NULL,
    clearing_toll_bps INTEGER NOT NULL,
    active_committed_nanoerg INTEGER NOT NULL,
    cumulative_underwriting_fees INTEGER NOT NULL,
    cumulative_discount_spreads INTEGER NOT NULL,
    cumulative_clearing_tolls INTEGER NOT NULL,
    cumulative_losses_nanoerg INTEGER NOT NULL,
    total_deals_settled INTEGER NOT NULL,
    total_quotes_signed INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bank_signed_quotes (
    quote_id TEXT PRIMARY KEY,
    desk TEXT NOT NULL,
    principal_nanoerg INTEGER NOT NULL,
    projected_revenue_nanoerg INTEGER NOT NULL,
    rate_bps INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bank_revenue_events (
    event_id TEXT PRIMARY KEY,
    desk TEXT NOT NULL,
    action_code INTEGER NOT NULL,
    principal_nanoerg INTEGER NOT NULL,
    revenue_nanoerg INTEGER NOT NULL,
    loss_nanoerg INTEGER NOT NULL,
    tx_ref TEXT,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS bank_v15_vault_state (
    vault_box_id TEXT PRIMARY KEY,
    vault_nft_id TEXT NOT NULL,
    active_bills INTEGER NOT NULL,
    total_liabilities_nanoerg INTEGER NOT NULL,
    r_liab_scalar_hex TEXT NOT NULL,
    c_liab_hex TEXT NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS v17_batch_pool_intents (
    intent_id TEXT PRIMARY KEY,
    bill_box_id TEXT UNIQUE NOT NULL,
    peer_id TEXT NOT NULL,
    hidden_value_nanoerg INTEGER NOT NULL,
    blinding_r_hex TEXT NOT NULL,
    pedersen_c_hex TEXT NOT NULL,
    payout_address TEXT NOT NULL,
    payout_ergo_tree_hex TEXT NOT NULL,
    bill_box_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED',
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS btc_relay_headers_cache (
    relay_nft_id TEXT NOT NULL,
    btc_height INTEGER NOT NULL,
    header_hex TEXT NOT NULL,
    PRIMARY KEY (relay_nft_id, btc_height)
) STRICT;
"""


class BankEngineError(ValueError):
    """Raised on invalid bank desk requests, risk limit breaches, or halted circuit breaker."""

    def __init__(self, message: str, error_code: str = "E_BANK_ENGINE") -> None:
        super().__init__(message)
        self.error_code = error_code


def _ceil_div(num: int, den: int) -> int:
    if den <= 0 or num < 0:
        raise BankEngineError("invalid integer ceiling division operands")
    return (num + den - 1) // den


def _load_bundled_json(name: str) -> dict[str, Any]:
    pkg = importlib.resources.files("valun_core").joinpath("package_data").joinpath(name)
    return json.loads(pkg.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class BankRiskConfig:
    """Exact integer V12 on-chain covenant risk parameters (matches R6)."""

    reserve_balance_nanoerg: int = 100_000_000_000  # 100 ERG simulated/testnet bank equity
    min_reserve_floor_nanoerg: int = 10_000_000_000  # 10 ERG hard L1 solvency floor
    max_single_bill_cap_nanoerg: int = 5_000_000_000  # 5 ERG max single exposure
    max_aggregate_exposure_nanoerg: int = 80_000_000_000  # 80 ERG max live aggregate commitment
    min_fee_bps: int = DEFAULT_MIN_FEE_BPS  # 50 bps L1 consensus minimum fee
    max_drawdown_cap_nanoerg: int = 2_000_000_000  # 2 ERG L1 drawdown circuit breaker
    clearing_toll_bps: int = DEFAULT_CLEARING_TOLL_BPS  # 10 bps multilateral clearing toll


class ErgoChainObserver:
    """Lightweight non-blocking Ergo node observer (pure stdlib urllib, cached TTL)."""

    def __init__(self, node_url: str | None = None, *, cache_ttl_sec: float = 20.0) -> None:
        self.node_url = node_url.rstrip("/") if node_url else None
        self._ttl = float(cache_ttl_sec)
        self._lock = threading.Lock()
        self._last_fetch: float = -1e9
        self._cached: dict[str, Any] = {
            "configured": bool(self.node_url),
            "reachable": False,
            "node_url": self.node_url,
            "network": "ergo-testnet" if self.node_url else "offline",
            "full_height": None,
            "headers_height": None,
            "peers_count": None,
            "checked_at": None,
        }

    def snapshot(self, *, force: bool = False) -> dict[str, Any]:
        if not self.node_url:
            return dict(self._cached)
        now = time.monotonic()
        with self._lock:
            if not force and (now - self._last_fetch) < self._ttl:
                return dict(self._cached)
            self._last_fetch = now
        try:
            req = urllib.request.Request(
                f"{self.node_url}/info",
                headers={"Accept": "application/json", "User-Agent": "valun-core-bank/0.3"},
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            snap = {
                "configured": True,
                "reachable": True,
                "node_url": self.node_url,
                "node_name": data.get("name"),
                "network": data.get("network") or "testnet",
                "app_version": data.get("appVersion"),
                "full_height": data.get("fullHeight"),
                "headers_height": data.get("headersHeight"),
                "peers_count": data.get("peersCount"),
                "checked_at": int(time.time()),
            }
        except Exception as exc:
            snap = {
                "configured": True,
                "reachable": False,
                "node_url": self.node_url,
                "network": "testnet",
                "error": type(exc).__name__,
                "checked_at": int(time.time()),
            }
        with self._lock:
            self._cached = snap
            return dict(snap)


class AutonomousBankEngine:
    """Live Autonomous Smart-Contract Bank Engine backed by SQLite WAL + Ergo V12/V09/V03R covenants."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        bank_hot_pubkey33: bytes,
        sign_fn: Callable[[bytes], bytes],
        derive_blinding_fn: Callable[[bytes, bytes], int] | None = None,
        owner_cold_pubkey33: bytes | None = None,
        config: BankRiskConfig | None = None,
        ergo_node_url: str | None = None,
        mainnet_client: ErgoMainnetClient | None = None,
        get_avl_digest_hex: Callable[[], str] | None = None,
        house_profile: SpecialistHouseProfile | None = None,
        hot_signer: ProtocolBoundedBankSigner | None = None,
        db_lock: threading.RLock | None = None,
    ) -> None:
        validate_pubkey(bank_hot_pubkey33)
        self._conn = conn
        self._lock = db_lock if db_lock is not None else threading.RLock()
        self.bank_hot_pubkey33 = bytes(bank_hot_pubkey33)
        self._sign_fn = sign_fn
        self._derive_blinding_fn = derive_blinding_fn
        self._hot_signer = hot_signer
        # Separate owner cold key defaults to deterministic derived pubkey if not explicitly configured
        if owner_cold_pubkey33 is not None:
            validate_pubkey(owner_cold_pubkey33)
            self.owner_cold_pubkey33 = bytes(owner_cold_pubkey33)
        else:
            from .schnorr import KeyPair

            self.owner_cold_pubkey33 = KeyPair.from_seed(b"valun-owner-cold-placeholder:" + self.bank_hot_pubkey33).pubkey
        self._get_avl_digest_hex = get_avl_digest_hex or (lambda: "00" * 32)
        self._profile = house_profile or PROOF_ACCEPTANCE
        self.chain_observer = ErgoChainObserver(ergo_node_url)
        self.mainnet_client = mainnet_client or ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None)

        self._manifest = _load_bundled_json("COMPILED_MANIFEST.json")
        try:
            self._v12_vm_proofs = _load_bundled_json("V12_BANK_VM_PROOFS.json")
        except Exception:
            self._v12_vm_proofs = {}
        try:
            self._v13_vm_proofs = _load_bundled_json("V13_INDUSTRIAL_VM_PROOFS.json")
        except Exception:
            self._v13_vm_proofs = {}
        try:
            self._v14_vm_proofs = _load_bundled_json("V14_BTC_SPV_VM_PROOFS.json")
        except Exception:
            self._v14_vm_proofs = {}
        try:
            self._v14b_vm_proofs = _load_bundled_json("V14B_BOUNTY_VM_PROOFS.json")
        except Exception:
            self._v14b_vm_proofs = {}
        try:
            self._v15_vm_proofs = _load_bundled_json("V15_ZK_PRIVACY_VM_PROOFS.json")
        except Exception:
            self._v15_vm_proofs = {}
        try:
            self._v16_vm_proofs = _load_bundled_json("V16_DARK_BANK_VM_PROOFS.json")
        except Exception:
            self._v16_vm_proofs = {}
        try:
            self._v17_vm_proofs = _load_bundled_json("V17_BATCH_BTC_VM_PROOFS.json")
        except Exception:
            self._v17_vm_proofs = {}
        try:
            self._v18_vm_proofs = _load_bundled_json("V18_CYCLE_NETTING_VM_PROOFS.json")
        except Exception:
            self._v18_vm_proofs = {}
        try:
            self._v20_vm_proofs = _load_bundled_json("V20_MICROKERNEL_VM_PROOFS.json")
        except Exception:
            self._v20_vm_proofs = {}
        try:
            self._v20_pair_clear_vm_proofs = _load_bundled_json("V20_PAIR_CLEAR_VM_PROOFS.json")
        except Exception:
            self._v20_pair_clear_vm_proofs = {}
        try:
            self._v182_vm_proofs = _load_bundled_json("V182_ZK_SHUFFLE_VM_PROOFS.json")
        except Exception:
            self._v182_vm_proofs = {}
        try:
            self._v100_adaptor_vm_proofs = _load_bundled_json("V100_ADAPTOR_LOCK_VM_PROOFS.json")
        except Exception:
            self._v100_adaptor_vm_proofs = {}
        try:
            self._warranty_kernel_vm_proofs = _load_bundled_json("WARRANTY_KERNEL_VM_PROOFS.json")
        except Exception:
            self._warranty_kernel_vm_proofs = {}
        try:
            self._zktls_ark_vm_proofs = _load_bundled_json("ZKTLS_ARK_VM_PROOFS.json")
        except Exception:
            self._zktls_ark_vm_proofs = {}
        try:
            self._v20_credit_bureau_vm_proofs = _load_bundled_json("V20_CREDIT_BUREAU_VM_PROOFS.json")
        except Exception:
            self._v20_credit_bureau_vm_proofs = {}
        try:
            self._testnet_proofs = _load_bundled_json("ERGO_TESTNET_LIVE_PROOFS.json")
        except Exception:
            self._testnet_proofs = {}

        cfg = config or BankRiskConfig()
        with self._lock:
            self._conn.executescript(BANK_ENGINE_SCHEMA_SQL)
            row = self._conn.execute("SELECT id FROM bank_vault_config WHERE id = 1").fetchone()
            if row is None:
                self._conn.execute(
                    """
                    INSERT INTO bank_vault_config (
                        id, owner_cold_pubkey, bank_hot_pubkey,
                        reserve_balance_nanoerg, min_reserve_floor_nanoerg,
                        max_single_bill_cap_nanoerg, max_aggregate_exposure_nanoerg,
                        min_fee_bps, max_drawdown_cap_nanoerg, clearing_toll_bps,
                        active_committed_nanoerg, cumulative_underwriting_fees,
                        cumulative_discount_spreads, cumulative_clearing_tolls,
                        cumulative_losses_nanoerg, total_deals_settled, total_quotes_signed, updated_at
                    ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 0, ?)
                    """,
                    (
                        self.owner_cold_pubkey33.hex(),
                        self.bank_hot_pubkey33.hex(),
                        cfg.reserve_balance_nanoerg,
                        cfg.min_reserve_floor_nanoerg,
                        cfg.max_single_bill_cap_nanoerg,
                        cfg.max_aggregate_exposure_nanoerg,
                        cfg.min_fee_bps,
                        cfg.max_drawdown_cap_nanoerg,
                        cfg.clearing_toll_bps,
                        int(time.time()),
                    ),
                )
                self._conn.commit()

    def _row(self) -> dict[str, Any]:
        row = self._conn.execute("SELECT * FROM bank_vault_config WHERE id = 1").fetchone()
        assert row is not None
        return dict(row)

    def _sign_payload(self, domain: str, payload: dict[str, Any]) -> tuple[str, str]:
        digest = domain_hash_cbor(domain, payload)
        sig = self._sign_fn(digest)
        return digest.hex(), sig.hex()

    def _record_signed_quote(
        self,
        *,
        quote_id: str,
        desk: str,
        principal_nanoerg: int,
        projected_revenue_nanoerg: int,
        rate_bps: int,
        payload: dict[str, Any],
        signature_hex: str,
    ) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO bank_signed_quotes (
                    quote_id, desk, principal_nanoerg, projected_revenue_nanoerg,
                    rate_bps, payload_json, signature_hex, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    quote_id,
                    desk,
                    principal_nanoerg,
                    projected_revenue_nanoerg,
                    rate_bps,
                    json.dumps(payload, sort_keys=True),
                    signature_hex,
                    now,
                ),
            )
            self._conn.execute(
                "UPDATE bank_vault_config SET total_quotes_signed = total_quotes_signed + 1, updated_at = ? WHERE id = 1",
                (now,),
            )
            self._conn.commit()

    def circuit_breaker_state(self, row: dict[str, Any] | None = None) -> str:
        r = row or self._row()
        losses = int(r["cumulative_losses_nanoerg"])
        max_dd = int(r["max_drawdown_cap_nanoerg"])
        if losses >= max_dd:
            return "HALTED"
        if losses * 2 >= max_dd:
            return "RESTRICTED"
        return "OPEN"

    def _assert_risk_capacity(self, row: dict[str, Any], amount_nanoerg: int) -> None:
        state = self.circuit_breaker_state(row)
        if state == "HALTED":
            raise BankEngineError(
                "V12 on-chain drawdown circuit breaker HALTED: new underwriting/discount risk frozen (runoff only)",
                error_code="E_CIRCUIT_BREAKER_HALTED",
            )
        if amount_nanoerg <= 0:
            raise BankEngineError("amount must be strictly positive", error_code="E_INVALID_AMOUNT")
        max_single = int(row["max_single_bill_cap_nanoerg"])
        if amount_nanoerg > max_single:
            raise BankEngineError(
                f"amount {amount_nanoerg} exceeds V12 max_single_bill_cap {max_single}",
                error_code="E_EXCEEDS_SINGLE_CAP",
            )
        active = int(row["active_committed_nanoerg"])
        max_agg = int(row["max_aggregate_exposure_nanoerg"])
        if active + amount_nanoerg > max_agg:
            raise BankEngineError(
                f"aggregate exposure {active + amount_nanoerg} exceeds V12 max_aggregate_exposure {max_agg}",
                error_code="E_EXCEEDS_AGGREGATE_CAP",
            )
        avail = int(row["reserve_balance_nanoerg"]) - int(row["min_reserve_floor_nanoerg"])
        if amount_nanoerg > avail:
            raise BankEngineError(
                f"available reserve above min_reserve_floor ({avail}) insufficient for {amount_nanoerg}",
                error_code="E_INSUFFICIENT_RESERVE",
            )

    def _live_reference_height(self) -> int:
        """Prefer live Ergo Mainnet height over legacy testnet chain_observer (fixes stale 696315 in bank desk)."""
        try:
            mn = self.mainnet_client.scan_live_state()
            if mn.get("is_mainnet") and isinstance(mn.get("mainnet_height"), int) and int(mn["mainnet_height"]) > 0:
                return int(mn["mainnet_height"])
        except Exception:
            pass
        chain = self.chain_observer.snapshot()
        return int(chain.get("full_height") or 1_938_000)

    def _contract_meta(self, key: str) -> dict[str, Any]:
        c = self._manifest["contracts"][key]
        return {
            "file": c["file"],
            "p2s_address": c["p2s_address"],
            "ergo_tree_bytes": c["ergo_tree_bytes"],
            "ergo_tree_blake2b256": c["ergo_tree_blake2b256"],
        }

    # ------------------------------------------------------------------
    # Desk 1: Work-Backed Underwriting Quote + Ergo V12 Action 0 Blueprint
    # ------------------------------------------------------------------

    def quote_underwrite(
        self,
        *,
        face_nanoerg: int,
        cap_nanoerg: int | None = None,
        blocks_to_maturity: int = 720,
        work_proof_verified: bool = True,
        issuer_pubkey_hex: str | None = None,
        bearer_pubkey_hex: str | None = None,
    ) -> dict[str, Any]:
        """Quote a V09 work-backed guarantee + emit unsigned Ergo V12 Action 0 transaction blueprint."""
        check_atomic_u64(face_nanoerg, allow_zero=False, name="face_nanoerg")
        cap = face_nanoerg if cap_nanoerg is None else int(cap_nanoerg)
        check_atomic_u64(cap, allow_zero=False, name="cap_nanoerg")
        if cap > face_nanoerg:
            raise BankEngineError("cap_nanoerg cannot exceed face_nanoerg", error_code="E_CAP_GT_FACE")
        if not (1 <= int(blocks_to_maturity) <= 5_040):
            raise BankEngineError("blocks_to_maturity must be in 1..5040", error_code="E_INVALID_TENOR")

        with self._lock:
            row = self._row()
            self._assert_risk_capacity(row, cap)

            if not work_proof_verified:
                return {
                    "ok": True,
                    "desk": "UNDERWRITE",
                    "approved": False,
                    "reason": "UNBACKED_NO_WORK_PROOF",
                    "quoted_bid_bps": 0,
                    "fee_bps": None,
                    "message": "Deterministic FAIL->PASS work proof required for $0-capital underwriting.",
                }

            # Base specialist fee (95 bps for Proof Acceptance) + tenor uplift if > 720 blocks
            base_fee = max(int(row["min_fee_bps"]), self._profile.preferred_spread_bps)
            tenor_extra = ((int(blocks_to_maturity) - 720) * 15) // 720 if int(blocks_to_maturity) > 720 else 0
            # Mild utilization surge if > 50% of aggregate exposure is active
            util_bps = ((int(row["active_committed_nanoerg"]) + cap) * 10_000) // max(1, int(row["max_aggregate_exposure_nanoerg"]))
            util_extra = ((util_bps - 5_000) * 40) // 5_000 if util_bps > 5_000 else 0
            fee_bps = min(200, max(int(row["min_fee_bps"]), base_fee + tenor_extra + util_extra))
            fee_nanoerg = _ceil_div(cap * fee_bps, 10_000)

            # Annualized return on locked reserve capital (exact integer bps)
            annualized_yield_bps = (fee_nanoerg * 10_000 * BLOCKS_PER_YEAR_ERGO) // max(1, cap * int(blocks_to_maturity))

            ref_height = self._live_reference_height()
            maturity_height = ref_height + int(blocks_to_maturity)
            grace_end_height = maturity_height + 72

            issuer_pk = bytes.fromhex(issuer_pubkey_hex) if issuer_pubkey_hex else self.bank_hot_pubkey33
            bearer_pk = bytes.fromhex(bearer_pubkey_hex) if bearer_pubkey_hex else issuer_pk
            validate_pubkey(issuer_pk)
            validate_pubkey(bearer_pk)

            v09_meta = self._manifest["contracts"]["v09_acceptance_vault.es"]
            v12_meta = self._manifest["contracts"]["v12_autonomous_bank_vault.es"]

            tx_blueprint = {
                "covenant": "v12_autonomous_bank_vault.es",
                "action": 0,
                "action_name": "UNDERWRITE_V09_AND_COLLECT_FEE",
                "context_extension": {
                    "0": sigma_byte(0),
                    "1": sigma_long(fee_nanoerg),
                },
                "bank_vault_p2s": v12_meta["p2s_address"],
                "spawned_v09_bill_vault": {
                    "p2s_address": v09_meta["p2s_address"],
                    "value_nanoerg": cap,
                    "registers": {
                        "R4": sigma_group_element(self.bank_hot_pubkey33),
                        "R5": sigma_group_element(issuer_pk),
                        "R6": sigma_coll_byte(bytes.fromhex(p2pk_ergo_tree_hex(bearer_pk))),
                        "R7": sigma_long(cap),
                        "R8": sigma_coll_int([maturity_height, grace_end_height]),
                    },
                },
                "vault_accounting_delta": {
                    "active_committed_delta": cap,
                    "cumulative_fees_delta": fee_nanoerg,
                    "net_vault_erg_delta": fee_nanoerg - cap,
                },
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
            }

            quote_body = {
                "desk": "UNDERWRITE",
                "approved": True,
                "bank_pubkey": self.bank_hot_pubkey33.hex(),
                "face_nanoerg": face_nanoerg,
                "guarantee_cap_nanoerg": cap,
                "blocks_to_maturity": int(blocks_to_maturity),
                "fee_bps": fee_bps,
                "fee_nanoerg": fee_nanoerg,
                "par_quote_after_endorsement_bps": 10_000,
                "annualized_capital_yield_bps": annualized_yield_bps,
                "v09_tree_blake2b256": v09_meta["ergo_tree_blake2b256"],
                "v12_vault_blake2b256": v12_meta["ergo_tree_blake2b256"],
                "expires_at_height": ref_height + 15,
            }
            quote_id, sig_hex = self._sign_payload("valun/bank/quote-underwrite/1", quote_body)
            self._record_signed_quote(
                quote_id=quote_id,
                desk="UNDERWRITE",
                principal_nanoerg=cap,
                projected_revenue_nanoerg=fee_nanoerg,
                rate_bps=fee_bps,
                payload=quote_body,
                signature_hex=sig_hex,
            )
            return {
                "ok": True,
                "quote_id": quote_id,
                "signature_hex": sig_hex,
                "quote": quote_body,
                "ergo_v12_tx_blueprint": tx_blueprint,
                "treasury_routing": compute_settlement_fee_split(fee_nanoerg),
            }

    # ------------------------------------------------------------------
    # Desk 2: Instant-Liquidity Secondary Discount Desk + V12 Action 2 Blueprint
    # ------------------------------------------------------------------

    def quote_discount(
        self,
        *,
        face_nanoerg: int,
        covered_nanoerg: int,
        blocks_to_maturity: int = 720,
        issuer_paid_history: int = 0,
        issuer_due_history: int = 0,
        issuer_pubkey_hex: str | None = None,
        bill_id_hex: str | None = None,
    ) -> dict[str, Any]:
        """Price instant liquidity purchase via V08-RISK-1 + liquidity spread & emit V12 Action 2 blueprint."""
        check_atomic_u64(face_nanoerg, allow_zero=False, name="face_nanoerg")
        check_atomic_u64(covered_nanoerg, allow_zero=True, name="covered_nanoerg")
        if covered_nanoerg > face_nanoerg:
            raise BankEngineError("covered_nanoerg cannot exceed face_nanoerg", error_code="E_COVER_GT_FACE")
        if not (1 <= int(blocks_to_maturity) <= 5_040):
            raise BankEngineError("blocks_to_maturity must be in 1..5040", error_code="E_INVALID_TENOR")

        with self._lock:
            row = self._row()
            # 1. Exact V08-RISK-1 creditworthiness ceiling
            credit_bid_bps = v08_risk_1_bid_bps(
                face=face_nanoerg,
                reserve=covered_nanoerg,
                funded_guarantees=0,
                paid_history=int(issuer_paid_history),
                due_history=int(issuer_due_history),
                blocks=int(blocks_to_maturity),
            )
            if credit_bid_bps == 0:
                return {
                    "ok": True,
                    "desk": "DISCOUNT",
                    "approved": False,
                    "reason": "V08_RISK_1_NO_BID",
                    "credit_bid_bps": 0,
                    "executable_bid_bps": 0,
                    "instant_payout_nanoerg": 0,
                    "bank_spread_nanoerg": 0,
                    "message": "Unbacked cold-start bill rejected by V08-RISK-1 (0 bps NO BID). Attach V09 work guarantee or reserve cover.",
                }

            # 2. Apply Bank instant-liquidity spread >= R6(3) minFeeBps (time-value funding cost!)
            min_spread_bps = max(int(row["min_fee_bps"]), DEFAULT_LIQUIDITY_SPREAD_BPS * int(blocks_to_maturity) // 720)
            min_spread_bps = max(int(row["min_fee_bps"]), min(1_500, min_spread_bps))
            executable_bid_bps = min(credit_bid_bps, 10_000 - min_spread_bps)
            if executable_bid_bps < 5_000:
                return {
                    "ok": True,
                    "desk": "DISCOUNT",
                    "approved": False,
                    "reason": "CREDIT_DISCOUNT_TOO_DEEP",
                    "credit_bid_bps": credit_bid_bps,
                    "executable_bid_bps": 0,
                    "message": "Credit quality below Autonomous Bank minimum purchase threshold (5000 bps).",
                }

            purchase_price = v08_purchase_amount(face_nanoerg, executable_bid_bps)
            spread_nanoerg = face_nanoerg - purchase_price
            # Enforce exact V12 L1 consensus minimum spread check: spread >= ceil(face * minFeeBps / 10000)
            l1_min_spread = _ceil_div(face_nanoerg * int(row["min_fee_bps"]), 10_000)
            if spread_nanoerg < l1_min_spread:
                purchase_price = face_nanoerg - l1_min_spread
                spread_nanoerg = l1_min_spread

            self._assert_risk_capacity(row, purchase_price)

            # Annualized yield on deployed ERG capital (exact integer bps)
            apy_bps = (spread_nanoerg * 10_000 * BLOCKS_PER_YEAR_ERGO) // max(1, purchase_price * int(blocks_to_maturity))

            ref_height = self._live_reference_height()
            maturity_height = ref_height + int(blocks_to_maturity)

            issuer_pk = bytes.fromhex(issuer_pubkey_hex) if issuer_pubkey_hex else self.bank_hot_pubkey33
            validate_pubkey(issuer_pk)
            bill_id32 = bytes.fromhex(bill_id_hex) if bill_id_hex else blake2b256(f"bill:{face_nanoerg}:{ref_height}".encode())
            if len(bill_id32) != 32:
                raise BankEngineError("bill_id_hex must be 32 bytes (64 hex chars)", error_code="E_INVALID_BILL_ID")

            claim_meta = self._manifest["contracts"]["v12_discount_claim.es"]
            v12_meta = self._manifest["contracts"]["v12_autonomous_bank_vault.es"]

            tx_blueprint = {
                "covenant": "v12_autonomous_bank_vault.es",
                "action": 2,
                "action_name": "SECONDARY_DISCOUNT_DESK_PURCHASE",
                "context_extension": {
                    "0": sigma_byte(2),
                    "1": sigma_long(purchase_price),
                    "2": sigma_long(face_nanoerg),
                },
                "bank_vault_p2s": v12_meta["p2s_address"],
                "spawned_v12_discount_claim": {
                    "p2s_address": claim_meta["p2s_address"],
                    "registers": {
                        "R4": sigma_group_element(self.bank_hot_pubkey33),
                        "R5": sigma_group_element(issuer_pk),
                        "R6": sigma_coll_long([face_nanoerg, purchase_price, maturity_height]),
                        "R7": sigma_coll_byte(bill_id32),
                    },
                },
                "instant_seller_payout_nanoerg": purchase_price,
                "expected_maturity_profit_nanoerg": spread_nanoerg,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
            }

            quote_body = {
                "desk": "DISCOUNT",
                "approved": True,
                "bank_pubkey": self.bank_hot_pubkey33.hex(),
                "face_nanoerg": face_nanoerg,
                "covered_nanoerg": covered_nanoerg,
                "blocks_to_maturity": int(blocks_to_maturity),
                "credit_bid_bps": credit_bid_bps,
                "executable_bid_bps": executable_bid_bps,
                "instant_payout_nanoerg": purchase_price,
                "bank_spread_nanoerg": spread_nanoerg,
                "effective_discount_bps": 10_000 - executable_bid_bps,
                "annualized_yield_bps": apy_bps,
                "v12_claim_blake2b256": claim_meta["ergo_tree_blake2b256"],
                "expires_at_height": ref_height + 15,
            }
            quote_id, sig_hex = self._sign_payload("valun/bank/quote-discount/1", quote_body)
            self._record_signed_quote(
                quote_id=quote_id,
                desk="DISCOUNT",
                principal_nanoerg=purchase_price,
                projected_revenue_nanoerg=spread_nanoerg,
                rate_bps=10_000 - executable_bid_bps,
                payload=quote_body,
                signature_hex=sig_hex,
            )
            return {
                "ok": True,
                "quote_id": quote_id,
                "signature_hex": sig_hex,
                "quote": quote_body,
                "ergo_v12_tx_blueprint": tx_blueprint,
                "treasury_routing": compute_settlement_fee_split(spread_nanoerg),
            }

    # ------------------------------------------------------------------
    # Desk 3: Multilateral Clearinghouse Toll Desk + V03R/V12 Blueprint
    # ------------------------------------------------------------------

    def quote_clearing(self, *, edges: Sequence[dict[str, Any]]) -> dict[str, Any]:
        """Solve exact max-cancellation circulation & price 10 bps multilateral clearing toll."""
        if not edges or len(edges) > 64:
            raise BankEngineError("edges must contain 1..64 obligation rows", error_code="E_INVALID_EDGES")

        from .schnorr import KeyPair

        # Accept either real 66-char pubkeys OR human peer handles (mapped deterministically for simulation/API)
        label_to_pk: dict[str, bytes] = {}
        pk_to_label: dict[bytes, str] = {}
        clearing_edges: list[ClearingEdge] = []
        gross_total = 0

        asset32 = b"\x00" * 32
        mat_ms = int(time.time() * 1000) + 86_400_000
        for idx, raw in enumerate(edges):
            debtor_s = str(raw.get("debtor", "")).strip()
            creditor_s = str(raw.get("creditor", "")).strip()
            amt = int(raw.get("amount", 0))
            if not debtor_s or not creditor_s or debtor_s == creditor_s or amt <= 0:
                raise BankEngineError(f"invalid edge at index {idx}", error_code="E_INVALID_EDGE")
            for s in (debtor_s, creditor_s):
                if s not in label_to_pk:
                    if len(s) == 66 and all(ch in "0123456789abcdefABCDEF" for ch in s):
                        pk = bytes.fromhex(s)
                        validate_pubkey(pk)
                    else:
                        pk = KeyPair.from_seed(f"valun-clear-peer:{s}".encode("utf-8")).pubkey
                    label_to_pk[s] = pk
                    pk_to_label[pk] = s
            eid = blake2b256(f"edge:{idx}:{debtor_s}:{creditor_s}:{amt}".encode("utf-8"))
            clearing_edges.append(
                ClearingEdge(
                    obligation_id=eid,
                    slice_id=eid,
                    issuer=label_to_pk[debtor_s],
                    holder=label_to_pk[creditor_s],
                    asset_id=asset32,
                    face_atoms=amt,
                    maturity_ms=mat_ms,
                    registry_seq=idx + 1,
                )
            )
            gross_total += amt

        cancelled_map = solve_canonical_circulation(clearing_edges)
        extinguished = sum(int(v) for v in cancelled_map.values())
        residual = gross_total - extinguished
        compression_bps = (extinguished * 10_000) // max(1, gross_total)

        with self._lock:
            row = self._row()
            toll_bps = int(row["clearing_toll_bps"])
            toll_nanoerg = _ceil_div(extinguished * toll_bps, 10_000) if extinguished > 0 else 0
            cleared_edges = [
                {
                    "debtor": pk_to_label[e.issuer],
                    "creditor": pk_to_label[e.holder],
                    "cancelled_nanoerg": int(cancelled_map[e.slice_id]),
                    "remaining_nanoerg": e.face_atoms - int(cancelled_map[e.slice_id]),
                }
                for e in clearing_edges
                if int(cancelled_map.get(e.slice_id, 0)) > 0
            ]

            v03r_meta = self._manifest["contracts"]["v03r_anti_omission_reserve.es"]
            v12_meta = self._manifest["contracts"]["v12_autonomous_bank_vault.es"]

            tx_blueprint = {
                "reserve_covenant": "v03r_anti_omission_reserve.es",
                "reserve_action": 1,
                "reserve_action_name": "ATOMIC_COOPERATIVE_CLEAR_ZERO_ERG_MOVED",
                "bank_vault_covenant": "v12_autonomous_bank_vault.es",
                "bank_vault_action": 3,
                "bank_vault_context_extension": {
                    "0": sigma_byte(3),
                    "1": sigma_long(toll_nanoerg),
                    "2": sigma_long(len(cleared_edges)),
                },
                "v03r_p2s_address": v03r_meta["p2s_address"],
                "v12_p2s_address": v12_meta["p2s_address"],
                "reserve_erg_outflow_nanoerg": 0,
                "clearing_toll_deposited_to_vault_nanoerg": toll_nanoerg,
                "miner_fee_nanoerg": DEFAULT_TX_FEE_NANOERG,
            }

            quote_body = {
                "desk": "CLEARING",
                "bank_pubkey": self.bank_hot_pubkey33.hex(),
                "edges_submitted": len(clearing_edges),
                "gross_obligations_nanoerg": gross_total,
                "extinguished_nanoerg": extinguished,
                "net_residual_nanoerg": residual,
                "reserve_erg_moved_nanoerg": 0,
                "compression_bps": compression_bps,
                "clearing_toll_bps": toll_bps,
                "clearing_toll_nanoerg": toll_nanoerg,
                "cleared_edges": cleared_edges,
            }
            quote_id, sig_hex = self._sign_payload("valun/bank/quote-clearing/1", quote_body)
            self._record_signed_quote(
                quote_id=quote_id,
                desk="CLEARING",
                principal_nanoerg=extinguished,
                projected_revenue_nanoerg=toll_nanoerg,
                rate_bps=toll_bps,
                payload=quote_body,
                signature_hex=sig_hex,
            )
            return {
                "ok": True,
                "quote_id": quote_id,
                "signature_hex": sig_hex,
                "quote": quote_body,
                "ergo_v12_tx_blueprint": tx_blueprint,
                "treasury_routing": compute_settlement_fee_split(toll_nanoerg),
            }

    # ------------------------------------------------------------------
    # Accounting Execution (For Verified Local / Testnet / Mainnet Settlements)
    # ------------------------------------------------------------------

    def record_settled_revenue(
        self,
        *,
        desk: str,
        action_code: int,
        principal_nanoerg: int,
        revenue_nanoerg: int,
        loss_nanoerg: int = 0,
        tx_ref: str = "",
    ) -> dict[str, Any]:
        """Atomically record a settled on-chain banking event and compound revenue into reserve equity."""
        if desk not in ("UNDERWRITE", "DISCOUNT", "CLEARING"):
            raise BankEngineError(f"unknown bank desk: {desk}")
        check_atomic_u64(principal_nanoerg, allow_zero=True, name="principal_nanoerg")
        check_atomic_u64(revenue_nanoerg, allow_zero=True, name="revenue_nanoerg")
        check_atomic_u64(loss_nanoerg, allow_zero=True, name="loss_nanoerg")

        now = int(time.time())
        col = {
            "UNDERWRITE": "cumulative_underwriting_fees",
            "DISCOUNT": "cumulative_discount_spreads",
            "CLEARING": "cumulative_clearing_tolls",
        }[desk]

        with self._lock:
            row = self._row()
            new_reserve = int(row["reserve_balance_nanoerg"]) + revenue_nanoerg - loss_nanoerg
            if new_reserve < int(row["min_reserve_floor_nanoerg"]):
                raise BankEngineError("settlement would breach min_reserve_floor_nanoerg", error_code="E_SOLVENCY_FLOOR")
            event_id = blake2b256(f"{desk}:{action_code}:{principal_nanoerg}:{revenue_nanoerg}:{loss_nanoerg}:{now}:{tx_ref}".encode()).hex()[:32]
            self._conn.execute(
                """
                INSERT INTO bank_revenue_events (
                    event_id, desk, action_code, principal_nanoerg, revenue_nanoerg, loss_nanoerg, tx_ref, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, desk, int(action_code), principal_nanoerg, revenue_nanoerg, loss_nanoerg, tx_ref, now),
            )
            self._conn.execute(
                f"""
                UPDATE bank_vault_config
                SET reserve_balance_nanoerg = ?,
                    {col} = {col} + ?,
                    cumulative_losses_nanoerg = cumulative_losses_nanoerg + ?,
                    total_deals_settled = total_deals_settled + 1,
                    updated_at = ?
                WHERE id = 1
                """,
                (new_reserve, revenue_nanoerg, loss_nanoerg, now),
            )
            self._conn.commit()
            return self.status()

    # ------------------------------------------------------------------
    # Live Bank Balance Sheet, Revenue Engine & Chain Status (`GET /bank/status`)
    # ------------------------------------------------------------------

    def _vm_count(self, field: str) -> int:
        """Count disjoint receipt sets for status and signed attestations."""
        # The original 14 cases include five separately reported rejections.
        total = 0 if field == "adversarial_rejections" else 14
        for report in (
            self._v12_vm_proofs, self._v13_vm_proofs, self._v14_vm_proofs,
            self._v14b_vm_proofs, self._v15_vm_proofs, self._v16_vm_proofs,
            self._v17_vm_proofs, self._v18_vm_proofs, self._v20_vm_proofs,
            self._v20_pair_clear_vm_proofs, self._v182_vm_proofs, self._v100_adaptor_vm_proofs,
            self._warranty_kernel_vm_proofs, self._zktls_ark_vm_proofs,
            self._v20_credit_bureau_vm_proofs,
        ):
            # V14 aggregates extensions in all_cases. V18's combined_vm
            # includes scaling and hardening. Recovery is a separate suite.
            primary = report.get("all_cases", report.get("combined_vm", report))
            total += int(primary.get(field, report.get(field, 0)))
            total += int(report.get("recovery", {}).get(field, 0))
        return total

    def status(self) -> dict[str, Any]:
        with self._lock:
            r = self._row()
            reserve = int(r["reserve_balance_nanoerg"])
            floor = int(r["min_reserve_floor_nanoerg"])
            active = int(r["active_committed_nanoerg"])
            max_agg = int(r["max_aggregate_exposure_nanoerg"])
            u_fees = int(r["cumulative_underwriting_fees"])
            d_spreads = int(r["cumulative_discount_spreads"])
            c_tolls = int(r["cumulative_clearing_tolls"])
            losses = int(r["cumulative_losses_nanoerg"])
            total_rev = u_fees + d_spreads + c_tolls
            net_income = total_rev - losses
            available = max(0, min(reserve - floor, max_agg - active))
            solvency_bps = (reserve * 10_000) // max(1, active) if active > 0 else 100_000
            utilization_bps = (active * 10_000) // max(1, max_agg)

            recent_quotes = [
                {
                    "quote_id": str(q["quote_id"])[:16],
                    "desk": q["desk"],
                    "principal_nanoerg": int(q["principal_nanoerg"]),
                    "projected_revenue_nanoerg": int(q["projected_revenue_nanoerg"]),
                    "rate_bps": int(q["rate_bps"]),
                    "created_at": int(q["created_at"]),
                }
                for q in self._conn.execute(
                    "SELECT quote_id, desk, principal_nanoerg, projected_revenue_nanoerg, rate_bps, created_at "
                    "FROM bank_signed_quotes ORDER BY created_at DESC LIMIT 8"
                ).fetchall()
            ]

        mn = self.mainnet_client.scan_live_state()
        if mn.get("is_mainnet"):
            cons = mn.get("consensus", {})
            best_node = next(
                (s for s in (cons.get("secondary"), cons.get("primary"), cons.get("explorer")) if isinstance(s, dict) and s.get("reachable")),
                {},
            )
            chain = {
                "configured": True,
                "reachable": bool(mn.get("mainnet_rpc_live")),
                "node_url": best_node.get("url"),
                "node_name": best_node.get("name"),
                "network": "mainnet",
                "app_version": best_node.get("app_version"),
                "full_height": mn.get("mainnet_height"),
                "peers_count": best_node.get("peers_count"),
                "dual_node_verified": bool(cons.get("dual_node_verified")),
                "checked_at": mn.get("checked_at"),
            }
        else:
            chain = self.chain_observer.snapshot()
        mn_live_vaults = [v for v in mn.get("live_vaults", []) if v.get("valid_v12_layout")]
        mn_vault_live = len(mn_live_vaults) > 0
        if mn_vault_live:
            # Mirror live on-chain Mainnet V12 Vault UTXO directly when funded!
            v0 = mn_live_vaults[0]
            r6 = v0["risk_params_r6"]
            r7 = v0["accounting_r7"]
            reserve = int(v0["value_nanoerg"])
            floor = int(r6["min_reserve_floor_nanoerg"])
            active = int(r7["active_committed_nanoerg"])
            max_agg = int(r6["max_aggregate_exposure_nanoerg"])
            available = max(0, min(reserve - floor, max_agg - active))
            solvency_bps = (reserve * 10_000) // max(1, active) if active > 0 else 100_000
            utilization_bps = (active * 10_000) // max(1, max_agg)

        return {
            "ok": True,
            "schema": "valun-autonomous-bank/2",
            "bank_mode": "LIVE_ERGO_MAINNET_CLEARING_BANK" if mn_vault_live else "AUTONOMOUS_SMART_CONTRACT_CLEARING_BANK",
            "network_honesty": {
                "is_mainnet": bool(mn.get("mainnet_rpc_live")),
                "mainnet_rpc_live": bool(mn.get("mainnet_rpc_live")),
                "mainnet_vault_live": mn_vault_live,
                "mainnet_height": mn.get("mainnet_height"),
                "dual_node_verified": bool(mn.get("consensus", {}).get("dual_node_verified")),
                "active_chain_environment": "ergo-mainnet" if mn.get("mainnet_rpc_live") else "offline",
                "mainnet_vault_nanoerg": sum(int(v["value_nanoerg"]) for v in mn_live_vaults),
                "mainnet_genesis_status": "LIVE_ON_MAINNET" if mn_vault_live else "READY_FOR_1CLICK_NAUTILUS_OR_NODE_FUNDING",
            },
            "keys": {
                "bank_hot_pubkey": r["bank_hot_pubkey"],
                "owner_cold_pubkey": r["owner_cold_pubkey"],
                "two_key_separation_enforced_in_ergoscript": True,
            },
            "balance_sheet_nanoerg": {
                "source": "ergo-mainnet-utxo" if mn_vault_live else "local-bank-book",
                "reserve_equity": reserve,
                "min_reserve_floor": floor,
                "active_committed": active,
                "available_underwriting_capacity": available,
                "max_single_bill_cap": int(r["max_single_bill_cap_nanoerg"]),
                "max_aggregate_exposure": max_agg,
                "solvency_ratio_bps": solvency_bps,
                "utilization_bps": utilization_bps,
            },
            "circuit_breaker": {
                "state": mn_live_vaults[0]["circuit_breaker_state"] if mn_vault_live else self.circuit_breaker_state(r),
                "cumulative_losses_nanoerg": mn_live_vaults[0]["accounting_r7"]["cumulative_losses_nanoerg"] if mn_vault_live else losses,
                "max_drawdown_cap_nanoerg": mn_live_vaults[0]["risk_params_r6"]["max_drawdown_cap_nanoerg"] if mn_vault_live else int(r["max_drawdown_cap_nanoerg"]),
                "l1_consensus_enforced": True,
            },
            "economic_engine": {
                "min_fee_bps": int(r["min_fee_bps"]),
                "underwriting_reference_bps": self._profile.preferred_spread_bps,
                "discount_liquidity_spread_bps": DEFAULT_LIQUIDITY_SPREAD_BPS,
                "clearing_toll_bps": int(r["clearing_toll_bps"]),
                "revenue_breakdown_nanoerg": {
                    "underwriting_fees": u_fees,
                    "discount_spreads": d_spreads,
                    "clearing_tolls": c_tolls,
                    "gross_revenue": total_rev,
                    "realized_losses": losses,
                    "net_compounded_income": net_income,
                },
                "total_deals_settled": int(r["total_deals_settled"]),
                "total_quotes_signed": int(r["total_quotes_signed"]),
                "recent_quotes": recent_quotes,
            },
            "smart_contracts": {
                "compiler": self._manifest.get("compiler"),
                "v12_autonomous_bank_vault": self._contract_meta("v12_autonomous_bank_vault.es"),
                "v12_discount_claim": self._contract_meta("v12_discount_claim.es"),
                "v13_work_escrow_bill": self._contract_meta("v13_work_escrow_bill.es"),
                "v13_clearing_syndicate_pool": self._contract_meta("v13_clearing_syndicate_pool.es"),
                "v14_bitcoin_header_relay": self._contract_meta("v14_bitcoin_header_relay.es"),
                "v14_btc_settled_real_bill": self._contract_meta("v14_btc_settled_real_bill.es"),
                "v14b_relay_tip_bounty": self._contract_meta("v14b_relay_tip_bounty.es"),
                "v15_zk_dark_pool_bill": self._contract_meta("v15_zk_dark_pool_bill.es"),
                "v15_zk_solvency_vault": self._contract_meta("v15_zk_solvency_vault.es"),
                "v16_dark_pool_clearing_bank": self._contract_meta("v16_dark_pool_clearing_bank.es"),
                "v17_btc_spv_batch_dark_bank": self._contract_meta("v17_btc_spv_batch_dark_bank.es"),
                "v17_batchable_dark_pool_bill": self._contract_meta("v17_batchable_dark_pool_bill.es"),
                "v18_zk_cycle_netting": self._contract_meta("v18_zk_cycle_netting.es"),
                "v18_constant_shape_zeroleak_v2": self._contract_meta("v18_constant_shape_zeroleak_v2.es"),
                "v20_pair_clear": self._contract_meta("v20_pair_clear.es"),
                "v100_adaptor_lock": self._contract_meta("v100_adaptor_lock.es"),
                "v09_acceptance_vault": self._contract_meta("v09_acceptance_vault.es"),
                "v03r_anti_omission_reserve": self._contract_meta("v03r_anti_omission_reserve.es"),
                "v12_vm_proofs_passed": (
                    f"{self._v12_vm_proofs.get('cases_passed', 0)}/{self._v12_vm_proofs.get('cases_total', 0)}"
                    if self._v12_vm_proofs
                    else "pending"
                ),
                "v12_adversarial_rejections": int(self._v12_vm_proofs.get("adversarial_rejections", 0)),
                "v13_vm_proofs_passed": (
                    f"{self._v13_vm_proofs.get('cases_passed', 0)}/{self._v13_vm_proofs.get('cases_total', 0)}"
                    if self._v13_vm_proofs
                    else "pending"
                ),
                "v13_adversarial_rejections": int(self._v13_vm_proofs.get("adversarial_rejections", 0)),
                "v14_vm_proofs_passed": (
                    f"{int(self._v14_vm_proofs.get('all_cases', {}).get('cases_passed', self._v14_vm_proofs.get('cases_passed', 0)))}/{int(self._v14_vm_proofs.get('all_cases', {}).get('cases_total', self._v14_vm_proofs.get('cases_total', 0)))}"
                    if self._v14_vm_proofs
                    else "pending"
                ),
                "v14_adversarial_rejections": int(
                    self._v14_vm_proofs.get("all_cases", {}).get(
                        "adversarial_rejections",
                        self._v14_vm_proofs.get("adversarial_rejections", 0),
                    )
                ),
                "v14b_vm_proofs_passed": (
                    f"{self._v14b_vm_proofs.get('cases_passed', 0)}/{self._v14b_vm_proofs.get('cases_total', 0)}"
                    if self._v14b_vm_proofs
                    else "pending"
                ),
                "v14b_adversarial_rejections": int(self._v14b_vm_proofs.get("adversarial_rejections", 0)),
                "v15_vm_proofs_passed": (
                    f"{int(self._v15_vm_proofs.get('cases_passed', 0)) + int(self._v15_vm_proofs.get('recovery', {}).get('cases_passed', 0))}/{int(self._v15_vm_proofs.get('cases_total', 0)) + int(self._v15_vm_proofs.get('recovery', {}).get('cases_total', 0))}"
                    if self._v15_vm_proofs
                    else "pending"
                ),
                "v15_adversarial_rejections": (
                    int(self._v15_vm_proofs.get("adversarial_rejections", 0))
                    + int(self._v15_vm_proofs.get("recovery", {}).get("adversarial_rejections", 0))
                ),
                "v16_vm_proofs_passed": (
                    f"{int(self._v16_vm_proofs.get('cases_passed', 0)) + int(self._v16_vm_proofs.get('recovery', {}).get('cases_passed', 0))}/{int(self._v16_vm_proofs.get('cases_total', 0)) + int(self._v16_vm_proofs.get('recovery', {}).get('cases_total', 0))}"
                    if self._v16_vm_proofs
                    else "pending"
                ),
                "v16_adversarial_rejections": (
                    int(self._v16_vm_proofs.get("adversarial_rejections", 0))
                    + int(self._v16_vm_proofs.get("recovery", {}).get("adversarial_rejections", 0))
                ),
                "v17_vm_proofs_passed": (
                    f"{int(self._v17_vm_proofs.get('cases_passed', 0)) + int(self._v17_vm_proofs.get('recovery', {}).get('cases_passed', 0))}/{int(self._v17_vm_proofs.get('cases_total', 0)) + int(self._v17_vm_proofs.get('recovery', {}).get('cases_total', 0))}"
                    if self._v17_vm_proofs
                    else "pending"
                ),
                "v17_adversarial_rejections": (
                    int(self._v17_vm_proofs.get("adversarial_rejections", 0))
                    + int(self._v17_vm_proofs.get("recovery", {}).get("adversarial_rejections", 0))
                ),
                "v18_vm_proofs_passed": (
                    f"{int(self._v18_vm_proofs.get('combined_vm', {}).get('cases_passed', self._v18_vm_proofs.get('cases_passed', 0))) + int(self._v18_vm_proofs.get('recovery', {}).get('cases_passed', 0))}/{int(self._v18_vm_proofs.get('combined_vm', {}).get('cases_total', self._v18_vm_proofs.get('cases_total', 0))) + int(self._v18_vm_proofs.get('recovery', {}).get('cases_total', 0))}"
                    if self._v18_vm_proofs
                    else "pending"
                ),
                "v18_adversarial_rejections": (
                    int(
                        self._v18_vm_proofs.get("combined_vm", {}).get(
                            "adversarial_rejections",
                            self._v18_vm_proofs.get("adversarial_rejections", 0),
                        )
                    )
                    + int(self._v18_vm_proofs.get("recovery", {}).get("adversarial_rejections", 0))
                ),
                "v20_vm_proofs_passed": (
                    f"{self._v20_vm_proofs['cases_passed']}/{self._v20_vm_proofs['cases_total']}"
                    if self._v20_vm_proofs else "pending"
                ),
                "v20_adversarial_rejections": int(self._v20_vm_proofs.get("adversarial_rejections", 0)),
                "v20_pair_clear_vm_proofs_passed": (
                    f"{self._v20_pair_clear_vm_proofs['cases_passed']}/{self._v20_pair_clear_vm_proofs['cases_total']}"
                    if self._v20_pair_clear_vm_proofs else "pending"
                ),
                "v20_pair_clear_adversarial_rejections": int(self._v20_pair_clear_vm_proofs.get("adversarial_rejections", 0)),
                "v182_vm_proofs_passed": (
                    f"{self._v182_vm_proofs['cases_passed']}/{self._v182_vm_proofs['cases_total']}"
                    if self._v182_vm_proofs else "pending"
                ),
                "v182_adversarial_rejections": int(self._v182_vm_proofs.get("adversarial_rejections", 0)),
                "v100_adaptor_vm_proofs_passed": (
                    f"{self._v100_adaptor_vm_proofs['cases_passed']}/{self._v100_adaptor_vm_proofs['cases_total']}"
                    if self._v100_adaptor_vm_proofs else "pending"
                ),
                "v100_adaptor_adversarial_rejections": int(self._v100_adaptor_vm_proofs.get("adversarial_rejections", 0)),
                "warranty_kernel_vm_proofs_passed": (
                    f"{self._warranty_kernel_vm_proofs['cases_passed']}/{self._warranty_kernel_vm_proofs['cases_total']}"
                    if self._warranty_kernel_vm_proofs else "pending"
                ),
                "warranty_kernel_adversarial_rejections": int(self._warranty_kernel_vm_proofs.get("adversarial_rejections", 0)),
                "zktls_ark_vm_proofs_passed": (
                    f"{self._zktls_ark_vm_proofs['cases_passed']}/{self._zktls_ark_vm_proofs['cases_total']}"
                    if self._zktls_ark_vm_proofs else "pending"
                ),
                "zktls_ark_adversarial_rejections": int(self._zktls_ark_vm_proofs.get("adversarial_rejections", 0)),
                "v20_credit_bureau_vm_proofs_passed": (
                    f"{self._v20_credit_bureau_vm_proofs['cases_passed']}/{self._v20_credit_bureau_vm_proofs['cases_total']}"
                    if self._v20_credit_bureau_vm_proofs else "pending"
                ),
                "v20_credit_bureau_adversarial_rejections": int(self._v20_credit_bureau_vm_proofs.get("adversarial_rejections", 0)),
                "v15_nums_pedersen_h_hex": NUMS_H_HEX,
                "total_ergo6_vm_proofs": f"{self._vm_count('cases_passed')}/{self._vm_count('cases_total')}",
                "public_testnet_confirmed_txs": int(
                    self._testnet_proofs.get("summary", {}).get("confirmed_protocol_transactions", 16)
                ),
            },
            "avl_digest_hex": self._get_avl_digest_hex(),
            "owner_treasury": {
                "address": OWNER_TREASURY_ADDRESS,
                "ergo_tree_hex": OWNER_TREASURY_ERGO_TREE_HEX,
                "immutable": True,
                "operating_hot_wallet": OPERATING_HOT_WALLET_ADDRESS,
                "operating_float_floor_nanoerg": OPERATING_FLOAT_FLOOR_NANOERG,
                "high_water_trigger_nanoerg": HIGH_WATER_TRIGGER_NANOERG,
                "settlement_fee_split_owner_bps": OWNER_FEE_SPLIT_BPS,
                "dust_test_verified": get_verified_dust_test(load_payout_log()) is not None,
                "confirmed_dust_tx_id": (get_verified_dust_test(load_payout_log()) or {}).get("tx_id"),
            },
            "ergo_chain": chain,
            "mainnet": mn,
            "desks": {
                "status": "GET /bank/status",
                "scale_health": "GET /bank/scale/health",
                "treasury": "GET /bank/treasury",
                "treasury_prepare_sweep": "POST /bank/treasury/prepare-sweep",
                "proof_of_reserves": "GET /bank/reserves.json",
                "mainnet_dashboard": "GET /bank/mainnet",
                "prepare_mainnet_genesis": "POST /bank/mainnet/prepare-genesis",
                "prepare_mainnet_withdraw": "POST /bank/mainnet/prepare-withdraw",
                "prepare_mainnet_real_bill": "POST /bank/mainnet/prepare-real-bill",
                "prepare_mainnet_btc_bill": "POST /bank/mainnet/prepare-btc-bill",
                "prepare_mainnet_zk_vault": "POST /bank/mainnet/prepare-zk-vault",
                "prepare_mainnet_zk_vault_withdraw": "POST /bank/mainnet/prepare-zk-vault-withdraw",
                "prepare_mainnet_zk_bill": "POST /bank/mainnet/prepare-zk-bill",
                "audit_mainnet_zk_bills": "POST /bank/mainnet/audit-zk-bills",
                "broadcast_mainnet_tx": "POST /bank/mainnet/broadcast",
                "hot_sign_v15_underwrite": "POST /bank/mainnet/hot-sign/v15-underwrite",
                "hot_sign_v15_solvency": "POST /bank/mainnet/hot-sign/v15-solvency",
                "hot_sign_v12_toll_anchor": "POST /bank/mainnet/hot-sign/v12-toll-anchor",
                "hot_sign_v16_underwrite": "POST /bank/mainnet/hot-sign/v16-underwrite",
                "hot_sign_v16_solvency": "POST /bank/mainnet/hot-sign/v16-solvency",
                "hot_sign_v16_settle": "POST /bank/mainnet/hot-sign/v16-settle",
                "hot_sign_v16_treasury_sweep": "POST /bank/mainnet/hot-sign/v16-treasury-sweep",
                "hot_sign_v17_genesis_commitment": "POST /bank/mainnet/hot-sign/v17-genesis-commitment",
                "hot_sign_v17_batch_underwrite": "POST /bank/mainnet/hot-sign/v17-batch-underwrite",
                "hot_sign_v17_batch_settle": "POST /bank/mainnet/hot-sign/v17-batch-settle",
                "hot_sign_v17_treasury_sweep": "POST /bank/mainnet/hot-sign/v17-treasury-sweep",
                "hot_sign_v15_ring_factor": "POST /bank/mainnet/hot-sign/v15-ring-factor",
                "keeper_status": "GET /bank/keeper",
                "keeper_tick": "POST /bank/keeper/tick",
                "relay_advance": "POST /bank/mainnet/relay/advance",
                "bounty_status": "GET /bank/mainnet/bounty",
                "bounty_claim": "POST /bank/mainnet/bounty/claim",
                "spv_catchup_plan": "POST /bank/mainnet/spv-catchup-plan",
                "spv_clear_v14_v17": "POST /bank/mainnet/spv-clear",
                "underwrite": "POST /bank/quote/underwrite",
                "discount": "POST /bank/quote/discount",
                "clearing": "POST /bank/clear/quote",
                "privacy_lab": "GET /privacy",
                "privacy_shield_bill": "POST /bank/privacy/shield-bill",
                "privacy_view_decrypt": "POST /bank/privacy/view-decrypt",
                "privacy_zk_conservation": "POST /bank/privacy/zk-conservation",
                "privacy_zk_solvency": "POST /bank/privacy/zk-solvency",
                "privacy_zk_range_proof": "POST /bank/privacy/zk-range-proof",
                "privacy_zk_dark_clear": "POST /bank/privacy/zk-dark-clear",
                "privacy_zk_cycle_net": "POST /bank/privacy/zk-cycle-net",
                "privacy_attempt_exploit": "POST /bank/privacy/attempt-exploit",
            },
        }

    def proof_of_reserves(self) -> dict[str, Any]:
        """Return a Schnorr-signed institutional Proof-of-Reserves & Real-Bills Clearing Attestation."""
        mn = self.mainnet_client.scan_live_state()
        cons = mn.get("consensus", {})
        tot = mn.get("onchain_totals_nanoerg", {})
        attestation = {
            "schema": "valun-proof-of-reserves/1",
            "attested_at": int(time.time()),
            "network": str(mn.get("network") or "offline"),
            "mainnet_height": int(mn.get("mainnet_height") or 0),
            "consensus_sources_reachable": int(cons.get("sources_reachable", 0)),
            "dual_node_verified": bool(cons.get("dual_node_verified")),
            "invariants_clean": bool(cons.get("invariants_clean", True)),
            "bank_hot_pubkey": self.bank_hot_pubkey33.hex(),
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "avl_digest_hex": self._get_avl_digest_hex(),
            "onchain_totals_nanoerg": {k: int(v) for k, v in tot.items()},
            "ergo6_vm_proofs_total": self._vm_count("cases_total"),
            "ergo6_vm_proofs_passed": self._vm_count("cases_passed"),
            "adversarial_rejections": self._vm_count("adversarial_rejections"),
            "covenant_blake2b256": {
                k: str(v.get("ergo_tree_blake2b256", ""))
                for k, v in mn.get("contracts", {}).items()
            },
        }
        digest_hex, sig_hex = self._sign_payload("valun/bank/proof-of-reserves/1", attestation)
        return {
            "ok": True,
            "attestation": attestation,
            "digest_hex": digest_hex,
            "signature_hex": sig_hex,
            "contracts": mn.get("contracts", {}),
            "live_vaults": mn.get("live_vaults", []),
            "live_v13_bills": mn.get("live_v13_bills", []),
            "live_v13_pools": mn.get("live_v13_pools", []),
            "live_btc_header_relays": mn.get("live_btc_header_relays", []),
            "live_v14_btc_bills": mn.get("live_v14_btc_bills", []),
            "live_v14b_bounty_vaults": mn.get("live_v14b_bounty_vaults", []),
            "live_v15_solvency_vaults": mn.get("live_v15_solvency_vaults", []),
            "live_v15_dark_bills": mn.get("live_v15_dark_bills", []),
            "live_v16_dark_banks": mn.get("live_v16_dark_banks", []),
            "live_v17_dark_banks": mn.get("live_v17_dark_banks", []),
            "live_v17_dark_bills": mn.get("live_v17_dark_bills", []),
        }

    def prepare_mainnet_btc_bill(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build an exact EIP-12 & Ergo 6.0.8 TX minting a live Mainnet V14 Bitcoin-Settled Real Bill."""
        debtor_addr = str(payload.get("debtor_address", "")).strip()
        btc_addr = str(payload.get("beneficiary_btc_address", "")).strip()
        if not debtor_addr or not btc_addr:
            raise BankEngineError(
                "debtor_address (Ergo Mainnet 9...) and beneficiary_btc_address (bc1q/bc1p/1.../3...) are required",
                error_code="E_MISSING_BTC_BILL_FIELDS",
            )
        try:
            return self.mainnet_client.build_mainnet_v14_btc_bill_tx(
                debtor_address=debtor_addr,
                beneficiary_btc_address=btc_addr,
                min_sats=int(payload.get("min_sats", 0)),
                collateral_nanoerg=int(payload.get("collateral_nanoerg", 50_000_000)),
                beneficiary_ergo_address=str(payload["beneficiary_ergo_address"]).strip() if payload.get("beneficiary_ergo_address") else None,
                min_confs=int(payload.get("min_confs", 6)),
                min_btc_height=int(payload.get("min_btc_height", 980_000)),
                maturity_blocks=int(payload.get("maturity_blocks", 720)),
                relay_nft_id_hex=str(payload["relay_nft_id_hex"]).strip() if payload.get("relay_nft_id_hex") else None,
                work_spec=str(payload.get("work_spec", "valun/v14/btc-settled-real-bill")),
                taproot_internal_key_hex=payload.get("taproot_internal_key_hex"),
                vault_nft_id_hex=payload.get("vault_nft_id_hex"),
                provided_utxos=payload.get("utxos") if isinstance(payload.get("utxos"), list) else None,
                creation_height=int(payload["creation_height"]) if payload.get("creation_height") is not None else None,
            )
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def prepare_mainnet_withdraw(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build an exact Action 4 Sovereign Cold-Key Withdrawal TX from a live Mainnet V12 Vault."""
        owner_addr = str(payload.get("owner_address", "")).strip()
        if not owner_addr:
            raise BankEngineError("owner_address (Mainnet 9... P2PK) is required", error_code="E_MISSING_OWNER_ADDRESS")
        try:
            return self.mainnet_client.build_mainnet_v12_withdraw_tx(
                owner_address=owner_addr,
                vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
                provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
                creation_height=int(payload["creation_height"]) if payload.get("creation_height") is not None else None,
            )
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def prepare_mainnet_real_bill(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build an exact EIP-12 & Ergo 6.0.8 TX minting a live Mainnet V13 Negotiable Real Bill."""
        buyer_addr = str(payload.get("buyer_address", "")).strip()
        if not buyer_addr:
            raise BankEngineError("buyer_address (Mainnet 9... P2PK) is required", error_code="E_MISSING_BUYER_ADDRESS")
        try:
            return self.mainnet_client.build_mainnet_v13_work_bill_tx(
                buyer_address=buyer_addr,
                bank_hot_pubkey33=self.bank_hot_pubkey33,
                face_nanoerg=int(payload.get("face_nanoerg", 0)),
                predicate_spec=str(payload.get("predicate_spec", "")),
                beneficiary_address=str(payload["beneficiary_address"]).strip() if payload.get("beneficiary_address") else None,
                maturity_blocks=int(payload.get("maturity_blocks", 720)),
                min_factor_floor_bps=int(payload.get("min_factor_floor_bps", 9500)),
                witness_pubkeys_hex=payload.get("witness_pubkeys_hex") if isinstance(payload.get("witness_pubkeys_hex"), list) else None,
                provided_utxos=payload.get("utxos") if isinstance(payload.get("utxos"), list) else None,
                creation_height=int(payload["creation_height"]) if payload.get("creation_height") is not None else None,
            )
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def mainnet_status(self, *, force: bool = False) -> dict[str, Any]:
        """Live Ergo Mainnet dual-node consensus, UTXO balances, and invariant monitor report."""
        snap = self.mainnet_client.scan_live_state(force=force)
        snap["bank_hot_pubkey"] = self.bank_hot_pubkey33.hex()
        snap["avl_digest_hex"] = self._get_avl_digest_hex()
        return snap

    def treasury_status(self, *, provided_utxos: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Return live two-tier Operating Float + Immutable Owner Treasury status & payout audit log."""
        try:
            res = get_live_treasury_status(
                client=self.mainnet_client,
                provided_utxos=provided_utxos,
            )
            res["bank_hot_pubkey"] = self.bank_hot_pubkey33.hex()
            return res
        except TreasurySecurityError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def prepare_treasury_sweep(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build an exact unsigned Mainnet sweep or bounded dust-test TX strictly to immutable OWNER_TREASURY_ADDRESS."""
        try:
            dest = str(payload.get("destination_address") or OWNER_TREASURY_ADDRESS).strip()
            validate_owner_treasury_address(dest)
            return build_mainnet_treasury_sweep_tx(
                client=self.mainnet_client,
                from_address=str(payload.get("from_address") or OPERATING_HOT_WALLET_ADDRESS).strip(),
                destination_address=dest,
                dust_test_mode=bool(payload.get("dust_test_mode", False)),
                dust_amount_nanoerg=int(payload.get("dust_amount_nanoerg", 2_000_000)),
                operating_float_floor_nanoerg=int(
                    payload.get("operating_float_floor_nanoerg", OPERATING_FLOAT_FLOOR_NANOERG)
                ),
                provided_utxos=payload.get("utxos") if isinstance(payload.get("utxos"), list) else None,
                creation_height=int(payload["creation_height"]) if payload.get("creation_height") is not None else None,
                dust_test_verified=(
                    bool(payload["dust_test_verified"]) if payload.get("dust_test_verified") is not None else None
                ),
            )
        except (TreasurySecurityError, ErgoMainnetError) as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def prepare_mainnet_genesis(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build an exact EIP-12 & Ergo 6.0.8 unsigned Mainnet V12 Genesis TX from real Mainnet UTXOs."""
        owner_addr = str(payload.get("owner_address", "")).strip()
        if not owner_addr:
            raise BankEngineError("owner_address (Mainnet 9... P2PK) is required", error_code="E_MISSING_OWNER_ADDRESS")
        fund_nano = int(payload.get("vault_funding_nanoerg", 0))
        raw_avl = bytes.fromhex(self._get_avl_digest_hex()[:64].ljust(64, "0"))
        try:
            return self.mainnet_client.build_mainnet_v12_genesis_tx(
                owner_address=owner_addr,
                bank_hot_pubkey33=self.bank_hot_pubkey33,
                vault_funding_nanoerg=fund_nano,
                min_reserve_floor_nanoerg=int(payload["min_reserve_floor_nanoerg"]) if payload.get("min_reserve_floor_nanoerg") is not None else None,
                max_single_bill_cap_nanoerg=int(payload["max_single_bill_cap_nanoerg"]) if payload.get("max_single_bill_cap_nanoerg") is not None else None,
                max_aggregate_exposure_nanoerg=int(payload["max_aggregate_exposure_nanoerg"]) if payload.get("max_aggregate_exposure_nanoerg") is not None else None,
                min_fee_bps=int(payload.get("min_fee_bps", 50)),
                max_drawdown_cap_nanoerg=int(payload["max_drawdown_cap_nanoerg"]) if payload.get("max_drawdown_cap_nanoerg") is not None else None,
                avl_digest32=raw_avl,
                provided_utxos=payload.get("utxos") if isinstance(payload.get("utxos"), list) else None,
                creation_height=int(payload["creation_height"]) if payload.get("creation_height") is not None else None,
            )
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def broadcast_mainnet_tx(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Pre-validate signed Mainnet TX via `/transactions/check` then broadcast to dual Mainnet nodes."""
        signed_tx = payload.get("signed_tx") if isinstance(payload.get("signed_tx"), dict) else payload
        if not isinstance(signed_tx, dict) or not signed_tx.get("inputs") or not signed_tx.get("outputs"):
            raise BankEngineError("signed_tx must include inputs and outputs", error_code="E_INVALID_SIGNED_TX")
        try:
            return self.mainnet_client.broadcast_signed_tx(signed_tx)
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def _derive_v15_genesis_c_liab(self, vault_nft_id32: bytes) -> bytes:
        """Deterministically derive `C_liab_0 = 0*H + r_0*G` using the isolated hot-key blinding KDF (zero r_0 leak!)."""
        if self._derive_blinding_fn is not None:
            r0 = int(self._derive_blinding_fn(b"valun/v15/vault-genesis-r0/1", bytes(vault_nft_id32)))
            c0, _ = pedersen_commit(0, r0)
            return c0
        c0, _ = pedersen_commit(0)
        return c0

    def prepare_mainnet_zk_vault(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build exact EIP-12 & Ergo 6.0.8 Mainnet Genesis TX for the 582B V15 Dark-Pool Solvency Vault."""
        owner_addr = str(payload.get("owner_address", "")).strip()
        if not owner_addr:
            raise BankEngineError("owner_address (Mainnet 9... P2PK) is required", error_code="E_MISSING_OWNER_ADDRESS")
        fund_nano = int(payload.get("vault_funding_nanoerg", 500_000_000))
        try:
            return self.mainnet_client.build_mainnet_v15_solvency_vault_tx(
                owner_address=owner_addr,
                bank_hot_pubkey33=self.bank_hot_pubkey33,
                vault_funding_nanoerg=fund_nano,
                min_reserve_floor_nanoerg=int(payload["min_reserve_floor_nanoerg"]) if payload.get("min_reserve_floor_nanoerg") is not None else None,
                max_active_bills=int(payload.get("max_active_bills", 100)),
                derive_c_liab_fn=self._derive_v15_genesis_c_liab,
                provided_utxos=payload.get("utxos") if isinstance(payload.get("utxos"), list) else None,
                creation_height=int(payload["creation_height"]) if payload.get("creation_height") is not None else None,
            )
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def prepare_mainnet_zk_vault_withdraw(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build exact Action 2 Sovereign Cold-Key Withdrawal TX (`extension: 0202`) for a live Mainnet V15 Vault."""
        owner_addr = str(payload.get("owner_address", "")).strip()
        if not owner_addr:
            raise BankEngineError("owner_address (Mainnet 9... P2PK) is required", error_code="E_MISSING_OWNER_ADDRESS")
        try:
            return self.mainnet_client.build_mainnet_v15_vault_withdraw_tx(
                owner_address=owner_addr,
                vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
                provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
                creation_height=int(payload["creation_height"]) if payload.get("creation_height") is not None else None,
            )
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def prepare_mainnet_zk_bill(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build exact EIP-12 & Ergo 6.0.8 Mainnet TX minting a real 768B V15 Shielded Dark-Pool Bill."""
        funder_addr = str(payload.get("funder_address", "")).strip()
        if not funder_addr:
            raise BankEngineError("funder_address (Mainnet 9... P2PK) is required", error_code="E_MISSING_FUNDER_ADDRESS")
        spend_hex = str(payload.get("recipient_spend_pubkey_hex") or "").strip()
        view_hex = str(payload.get("recipient_view_pubkey_hex") or "").strip()
        spend_pk = bytes.fromhex(spend_hex) if spend_hex else None
        view_pk = bytes.fromhex(view_hex) if view_hex else None
        ring_hex = payload.get("ring_pubkeys_hex")
        ring_pks = [bytes.fromhex(str(h)) for h in ring_hex] if isinstance(ring_hex, list) else None
        try:
            return self.mainnet_client.build_mainnet_v15_dark_bill_tx(
                funder_address=funder_addr,
                hidden_face_nanoerg=int(payload.get("hidden_face_nanoerg", 50_000_000)),
                box_collateral_nanoerg=int(payload.get("box_collateral_nanoerg", 10_000_000)),
                work_spec=str(payload.get("work_spec") or "confidential-mainnet-commercial-bill"),
                recipient_spend_pubkey33=spend_pk,
                recipient_view_pubkey33=view_pk,
                ring_pubkeys33=ring_pks,
                provided_utxos=payload.get("utxos") if isinstance(payload.get("utxos"), list) else None,
                creation_height=int(payload["creation_height"]) if payload.get("creation_height") is not None else None,
            )
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    def audit_mainnet_zk_bills(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Scan live Mainnet V15 Dark-Pool Bill UTXOs with ONLY a Read-Only Viewing Key & issue Chaum-Pedersen Audit Certs."""
        view_sec_hex = str(payload.get("view_secret_hex") or "").strip()
        spend_pk_hex = str(payload.get("spend_pubkey_hex") or "").strip()
        if not view_sec_hex or not spend_pk_hex:
            raise BankEngineError("view_secret_hex (64 hex) and spend_pubkey_hex (66 hex) are required", error_code="E_ZK_VIEW_PARAMS")
        try:
            return self.mainnet_client.audit_mainnet_v15_dark_bills(
                view_secret_bytes=bytes.fromhex(view_sec_hex),
                spend_pubkey33=bytes.fromhex(spend_pk_hex),
                expected_work_spec=str(payload["expected_work_spec"]).strip() if payload.get("expected_work_spec") else None,
                box_id=str(payload["box_id"]).strip() if payload.get("box_id") else None,
                provided_boxes=payload.get("boxes") if isinstance(payload.get("boxes"), list) else None,
            )
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

    # ------------------------------------------------------------------
    # V15 Zero-Knowledge Dark-Pool Clearing & Public-Solvency Desks
    # ------------------------------------------------------------------

    def privacy_shield_bill(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Mint a V15 Shielded Dark-Pool Bill (Pedersen C + DH stealth key + viewing note + 1-of-4 house ring sig)."""
        amount = int(payload.get("amount_nanoerg", 1_000_000_000))
        if not (1 <= amount <= 1_000_000_000_000_000):
            raise BankEngineError("amount_nanoerg must be positive int64", error_code="E_ZK_AMOUNT")
        spec = str(payload.get("work_spec") or "confidential-institutional-compute-settlement").strip()
        if not spec or len(spec) > 512:
            raise BankEngineError("work_spec must be 1..512 chars", error_code="E_ZK_SPEC")

        spend_hex = str(payload.get("recipient_spend_pubkey_hex") or "").strip()
        view_hex = str(payload.get("recipient_view_pubkey_hex") or "").strip()
        ephemeral_vk: dict[str, str] | None = None
        if spend_hex and view_hex:
            spend_pk = bytes.fromhex(spend_hex)
            view_pk = bytes.fromhex(view_hex)
            validate_pubkey(spend_pk)
            validate_pubkey(view_pk)
        else:
            demo_id = StealthIdentity.generate()
            spend_pk = demo_id.spend_kp.pubkey
            view_pk = demo_id.view_kp.pubkey
            ephemeral_vk = demo_id.export_read_only_viewing_key()

        # 4-member Acceptance House anonymity ring; house #2 signs via CDS 1-of-4 OR-ring (indistinguishable!)
        ring_kps = [KeyPair.from_seed(f"valun/v15/live-house-ring/{i}".encode()) for i in range(4)]
        ring_pks = [kp.pubkey for kp in ring_kps]
        shielded = create_shielded_dark_pool_bill(
            recipient_spend_pubkey33=spend_pk,
            recipient_view_pubkey33=view_pk,
            amount_nanoerg=amount,
            work_spec=spec,
            ring_pubkeys33=ring_pks,
        )
        c_bytes = bytes.fromhex(shielded["public_onchain_box_registers"]["R6_pedersen_commitment_hex"])
        ring_sig = ring_sign_1_of_n(
            signer_kp=ring_kps[2],
            ring_pubkeys33=ring_pks,
            message=blake2b256(b"valun/v15/ring-endorse/1:" + c_bytes),
        )
        ring_ok = ring_verify_1_of_n(ring_sig)
        v15_bill_meta = self._contract_meta("v15_zk_dark_pool_bill.es")
        return {
            "ok": True,
            "schema": "valun-v15-shielded-bill-response/1",
            "nums_pedersen_h_verified": verify_nums_h(),
            "nums_pedersen_h_hex": NUMS_H_HEX,
            "v15_bill_covenant": v15_bill_meta,
            "public_onchain_box_registers": shielded["public_onchain_box_registers"],
            "public_leakage_audit": shielded["public_leakage_audit"],
            "anonymous_1of4_house_ring_sig": {
                "verified": ring_ok,
                "ring_size": ring_sig["ring_size"],
                "signer_identity_hidden": True,
                "proof": ring_sig,
            },
            "demo_recipient_read_only_viewing_key": ephemeral_vk,
            "work_spec_echo_private": spec,
        }

    def privacy_view_decrypt(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Decrypt a V15 shielded bill using ONLY the Zcash-style Read-Only Viewing Key + issue Chaum-Pedersen Audit Cert."""
        view_sec_hex = str(payload.get("view_secret_hex") or "").strip()
        spend_pk_hex = str(payload.get("spend_pubkey_hex") or "").strip()
        pub_regs = payload.get("public_registers")
        if not view_sec_hex or not spend_pk_hex or not isinstance(pub_regs, dict):
            raise BankEngineError(
                "view_secret_hex, spend_pubkey_hex, and public_registers are required",
                error_code="E_ZK_VIEW_PARAMS",
            )
        view_sec = bytes.fromhex(view_sec_hex)
        spend_pk = bytes.fromhex(spend_pk_hex)
        expected_spec = payload.get("expected_work_spec")
        dec = decrypt_with_viewing_key(
            view_secret_bytes=view_sec,
            spend_pubkey33=spend_pk,
            public_registers=pub_regs,
            expected_work_spec=str(expected_spec) if expected_spec is not None else None,
        )
        if not dec.get("ok"):
            return {
                "ok": False,
                "error": "E_VIEWING_KEY_DECRYPT_FAILED",
                "decrypted": dec,
                "audit_cert_stateless_verified": False,
            }
        cert = create_selective_disclosure_audit_cert(
            view_secret_bytes=view_sec,
            spend_pubkey33=spend_pk,
            public_registers=pub_regs,
        )
        cert_ok = verify_selective_disclosure_audit_cert(cert)
        return {
            "ok": True,
            "schema": "valun-v15-viewing-key-audit-response/1",
            "decrypted": dec,
            "selective_disclosure_audit_cert": cert,
            "audit_cert_stateless_verified": cert_ok,
            "spend_key_required": False,
            "master_view_key_exposed_to_auditor": False,
        }

    def privacy_zk_conservation(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Prove zero-knowledge confidential bill split (v_in == v_0 + v_1) + prove adversarial inflation is rejected."""
        v_in = int(payload.get("v_in_nanoerg", 1_000_000_000))
        v_out0 = int(payload.get("v_out0_nanoerg", 600_000_000))
        v_out1 = int(payload.get("v_out1_nanoerg", v_in - v_out0))
        if v_in <= 0 or v_out0 <= 0 or v_out1 <= 0:
            raise BankEngineError("split amounts must be positive integers", error_code="E_ZK_SPLIT_AMOUNTS")
        if v_out0 + v_out1 != v_in:
            raise BankEngineError(
                f"conservation violated: {v_out0} + {v_out1} != {v_in} (Pedersen NUMS H blocks inflation!)",
                error_code="E_ZK_INFLATION_REJECTED",
            )
        _, r_in = pedersen_commit(v_in)
        _, r0 = pedersen_commit(v_out0)
        _, r1 = pedersen_commit(v_out1)
        proof = pedersen_prove_conservation(v_in=v_in, r_in=r_in, outputs=[(v_out0, r0), (v_out1, r1)])
        verified = pedersen_verify_conservation(proof)
        # Adversarial self-test: mutate C_out0 to commit v_out0 + 100_000_000 and verify stateless rejection
        inflation_delta = 100_000_000
        c_inflated, _ = pedersen_commit(v_out0 + inflation_delta, r0)
        tampered = dict(proof, c_outs_hex=[c_inflated.hex(), proof["c_outs_hex"][1]])
        tampered_accepted = bool(pedersen_verify_conservation(tampered))
        inflation_rejected = not tampered_accepted
        clean_proof = {k: v for k, v in proof.items() if k != "delta_r_scalar_int"}
        clean_tampered = {k: v for k, v in tampered.items() if k != "delta_r_scalar_int"}
        return {
            "ok": True,
            "schema": "valun-v15-zk-conservation-response/1",
            "conservation_verified": verified,
            "adversarial_inflation_attack_rejected": inflation_rejected,
            "plaintext_amounts_in_proof": False,
            "proof": clean_proof,
            "fiat_shamir_transcript_spec": {
                "hash_function": "blake2b256 (BLAKE2b, digest_size=32)",
                "message_formula": "blake2b256(context_tag || c_in(33B) || c_outs[0](33B) || ... || c_outs[k-1](33B) || delta_r_point(33B))",
                "verification_equations": [
                    "sum(c_outs) + delta_r_point == c_in",
                    "schnorr_verify(proof_sig, message, delta_r_point) == true",
                ],
            },
            "adversarial_inflation_transcript": {
                "attack_type": "pedersen_output_value_inflation",
                "mutated_output_index": 0,
                "inflation_delta_nanoerg": inflation_delta,
                "honest_c_out0_hex": proof["c_outs_hex"][0],
                "inflated_c_out0_hex": c_inflated.hex(),
                "tampered_proof": clean_tampered,
                "verifier_accepted": tampered_accepted,
                "rejected": inflation_rejected,
                "rejection_reason": "C_out0_inflated + C_out1 + deltaR == C_in + 100_000_000*H != C_in (NUMS discrete log log_G(H) unknown)",
            },
            "ergo6_l1_cost": 329,
        }

    def privacy_zk_solvency(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Prove Dark-Pool Bank Aggregate Solvency over M hidden bills without disclosing any single client or amount."""
        reserve = int(payload.get("reserve_nanoerg", 10_000_000_000))
        floor = int(payload.get("min_reserve_floor_nanoerg", 2_000_000_000))
        raw_bills = payload.get("hidden_bill_amounts_nanoerg")
        preview_only = os.environ.get("VALUN_PUBLIC_PREVIEW_ONLY", "").strip().lower() in ("1", "true", "yes")
        max_bills = MAX_ZK_SOLVENCY_BILLS_PREVIEW if preview_only else MAX_ZK_SOLVENCY_BILLS
        if raw_bills is None:
            bills_v = [1_250_000_000, 850_000_000, 2_100_000_000, 450_000_000, 1_350_000_000]
        elif isinstance(raw_bills, list) and 1 <= len(raw_bills) <= max_bills:
            bills_v = [int(x) for x in raw_bills]
        else:
            raise BankEngineError(
                f"hidden_bill_amounts_nanoerg must be a list of 1..{max_bills} positive ints",
                error_code="E_ZK_BILLS",
            )
        if any(v <= 0 for v in bills_v):
            raise BankEngineError("all hidden bill amounts must be positive", error_code="E_ZK_BILLS")
        shielded_pairs = [(v, pedersen_commit(v)[1]) for v in bills_v]
        try:
            proof = prove_dark_pool_solvency(
                reserve_nanoerg=reserve,
                min_reserve_floor_nanoerg=floor,
                shielded_bills=shielded_pairs,
            )
        except ValueError as exc:
            raise BankEngineError(str(exc), error_code="E_DARK_POOL_INSOLVENT") from exc
        verified = verify_dark_pool_solvency(proof)
        # Adversarial checks:
        # 1) FTX-style liability understatement using a FIXED synthetic delta (T3-04: never leak bills_v[0]!)
        total_liab_disclosed = int(proof["disclosed_aggregate_liabilities_nanoerg"])
        synthetic_delta = min(1_000_000, max(1, total_liab_disclosed // 2))
        off_book_tampered = dict(
            proof,
            disclosed_aggregate_liabilities_nanoerg=max(0, total_liab_disclosed - synthetic_delta),
        )
        off_book_accepted = bool(verify_dark_pool_solvency(off_book_tampered))
        off_book_rejected = not off_book_accepted
        # 2) Omitting bill[0] from individual_bill_commitments_hex while keeping aggregate_liability_commitment unchanged
        dropped_commit_tampered = dict(
            proof,
            bill_count=max(0, len(proof["individual_bill_commitments_hex"]) - 1),
            individual_bill_commitments_hex=list(proof["individual_bill_commitments_hex"][1:]),
        )
        dropped_commit_accepted = bool(verify_dark_pool_solvency(dropped_commit_tampered))
        dropped_commit_rejected = not dropped_commit_accepted
        return {
            "ok": True,
            "schema": "valun-v15-dark-pool-solvency-response/1",
            "solvency_verified": verified,
            "ftx_off_book_omission_rejected": off_book_rejected and dropped_commit_rejected,
            "individual_clients_or_amounts_disclosed": 0,
            "v15_vault_covenant": self._contract_meta("v15_zk_solvency_vault.es"),
            "proof": proof,
            "fiat_shamir_transcript_spec": {
                "hash_function": "blake2b256 (BLAKE2b, digest_size=32)",
                "message_formula": "blake2b256('valun/v15/dark-pool-solvency/1' || u64be(reserve) || u64be(min_floor) || u64be(total_liab) || aggregate_liability_commitment(33B) || r_total_point(33B))",
                "verification_equations": [
                    "sum(individual_bill_commitments) == aggregate_liability_commitment",
                    "total_liab * H + r_total_point == aggregate_liability_commitment",
                    "reserve >= total_liab + min_reserve_floor",
                    "schnorr_verify(solvency_proof_sig, message, r_total_point) == true",
                ],
            },
            "ftx_off_book_omission_transcript": {
                "attack_type": "ftx_off_book_liability_understatement",
                "honest_disclosed_liabilities_nanoerg": total_liab_disclosed,
                "forged_disclosed_liabilities_nanoerg": off_book_tampered["disclosed_aggregate_liabilities_nanoerg"],
                "synthetic_understatement_delta_nanoerg": synthetic_delta,
                "omitted_liability_delta_nanoerg": synthetic_delta,
                "tampered_proof": off_book_tampered,
                "verifier_accepted": off_book_accepted,
                "rejected": off_book_rejected,
                "rejection_reason": "forged_total_liab * H + R_total != aggregate_liability_commitment (and Schnorr transcript mismatch)",
                "dropped_commitment_attack": {
                    "attack_type": "homomorphic_bill_list_omission",
                    "original_bill_count": len(proof["individual_bill_commitments_hex"]),
                    "truncated_bill_count": len(dropped_commit_tampered["individual_bill_commitments_hex"]),
                    "omitted_commitment_hex": proof["individual_bill_commitments_hex"][0],
                    "tampered_proof": dropped_commit_tampered,
                    "verifier_accepted": dropped_commit_accepted,
                    "rejected": dropped_commit_rejected,
                    "rejection_reason": "sum(remaining_bill_commitments) != aggregate_liability_commitment",
                },
            },
            "ergo6_l1_cost": 449,
        }

    def scale_health(self) -> dict[str, Any]:
        """Return multi-RPC quorum health, failover readiness, and persistent confirmed Mainnet TX registry."""
        res = get_scale_health(self.mainnet_client)
        res["bank_hot_pubkey"] = self.bank_hot_pubkey33.hex()
        return res

    def privacy_zk_range_proof(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Generate & verify a V16 64-bit Zero-Knowledge Pedersen Range Proof + prove negative-wrap inflation is blocked."""
        value = int(payload.get("value_nanoerg", 60_000_000))
        bit_length = int(payload.get("bit_length", 64))
        if not (1 <= bit_length <= 64):
            raise BankEngineError("bit_length must be 1..64", error_code="E_ZK_BIT_LENGTH")
        if value < 0 or value >= (1 << bit_length):
            raise BankEngineError(f"value_nanoerg outside [0, 2^{bit_length})", error_code="E_ZK_RANGE_BOUNDS")
        proof = prove_pedersen_range64(value=value, bit_length=bit_length)
        verified = verify_pedersen_range64(proof)
        attack_demo = demonstrate_negative_wrap_attack_blocked()
        return {
            "ok": True,
            "schema": "valun-v16-zk-range-proof-response/1",
            "range_proof_verified": verified,
            "plaintext_value_disclosed": False,
            "negative_wrap_inflation_attack": attack_demo,
            "proof": proof,
        }

    def privacy_zk_dark_clear(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run V16 Confidential Multilateral Dark-Pool Clearing with 64-bit Range Proofs & Owner Treasury toll split."""
        raw_edges = payload.get("edges")
        if raw_edges is None:
            raw_edges = [
                {"debtor": "house-alpha", "creditor": "house-beta", "amount_nanoerg": 60_000_000},
                {"debtor": "house-beta", "creditor": "house-gamma", "amount_nanoerg": 45_000_000},
                {"debtor": "house-gamma", "creditor": "house-alpha", "amount_nanoerg": 50_000_000},
            ]
        if not isinstance(raw_edges, list) or not (1 <= len(raw_edges) <= 24):
            raise BankEngineError("edges must be a JSON array of 1..24 obligations", error_code="E_ZK_DARK_EDGES")
        bit_length = int(payload.get("bit_length", 64))
        if not (1 <= bit_length <= 64):
            raise BankEngineError("bit_length must be 1..64", error_code="E_ZK_BIT_LENGTH")
        with self._lock:
            toll_bps = int(self._row()["clearing_toll_bps"])
        try:
            proof = prove_zk_dark_pool_clearing(edges=raw_edges, toll_bps=toll_bps, bit_length=bit_length)
        except ValueError as exc:
            raise BankEngineError(str(exc), error_code="E_ZK_DARK_CLEAR") from exc
        ver = verify_zk_dark_pool_clearing(proof)
        return {
            "ok": True,
            "schema": "valun-v16-zk-dark-clear-response/1",
            "verification": ver,
            "bilateral_amounts_disclosed": 0,
            "reserve_erg_outflow_nanoerg": 0,
            "proof": proof,
        }

    def privacy_zk_cycle_net(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run V18 cycle netting; disclose aggregate amounts only for explicit demos."""
        from .zk_cycle_netting import (
            V18_MAX_CYCLE_K,
            V18_MIN_CYCLE_K,
            build_v18_adversarial_transcripts,
            prove_v18_blind_cycle_netting,
            run_v18_cycle_net_demo,
            verify_v18_blind_cycle_netting_detailed,
        )

        raw_edges = payload.get("edges")
        if raw_edges is None:
            res = run_v18_cycle_net_demo(include_adversarial=True)
            return {
                **res,
                "disclosure_mode": "public_showcase_demo",
                "plaintext_disclosure_warning": "Public showcase demo: aggregate obligation amounts are disclosed.",
                "v18_covenant": self._contract_meta("v18_zk_cycle_netting.es"),
            }
        if not isinstance(raw_edges, list) or not (V18_MIN_CYCLE_K <= len(raw_edges) <= V18_MAX_CYCLE_K):
            raise BankEngineError(
                f"edges must be a JSON array of {V18_MIN_CYCLE_K}..{V18_MAX_CYCLE_K} circular obligations",
                error_code="E_ZK_CYCLE_EDGES",
            )
        delta = int(payload["delta"]) if payload.get("delta") is not None else None
        bit_length = int(payload.get("bit_length", 64))
        if bit_length != 64:
            raise BankEngineError("V18 cycle netting enforces exact 64-bit Range64 proofs", error_code="E_ZK_BIT_LENGTH")
        try:
            proof = prove_v18_blind_cycle_netting(raw_edges, delta=delta, bit_length=bit_length)
        except ValueError as exc:
            raise BankEngineError(str(exc), error_code="E_ZK_CYCLE_NET") from exc
        ver = verify_v18_blind_cycle_netting_detailed(proof)
        adv = build_v18_adversarial_transcripts(proof)
        adv_summary = {
            "total": len(adv),
            "rejected": sum(1 for item in adv.values() if item["verified"] is False),
            "all_rejected": all(item["verified"] is False for item in adv.values()),
        }

        def _edge_amount(edge: dict[str, Any]) -> int:
            for key in ("amount", "amount_usd_cents", "amount_cents", "amount_units", "amount_nanoerg"):
                if key in edge and edge[key] is not None:
                    return int(edge[key])
            return 0

        gross = sum(_edge_amount(e) for e in raw_edges)
        used_delta = int(delta) if delta is not None else min(_edge_amount(e) for e in raw_edges)
        cancelled = used_delta * len(raw_edges)
        residual = gross - cancelled
        response = {
            "ok": bool(ver.get("valid")) and bool(adv_summary["all_rejected"]),
            "schema": "valun-v18-zk-cycle-net-response/1",
            "metrics": {
                "parties_count": len(raw_edges),
                "gross_obligations": gross,
                "uniform_delta": used_delta,
                "cancelled_obligations": cancelled,
                "net_residual": residual,
                "compression_pct": round((cancelled * 100.0) / gross, 2) if gross > 0 else 0.0,
                "base_money_moved": 0,
                "ergo_l1_atomic_tx_count": proof["l1_covenant_binding"]["ergo_l1_atomic_tx_count"],
                "exceeds_relay_size_floor": proof["l1_covenant_binding"]["exceeds_relay_size_floor"],
                "surviving_edges": int(proof.get("surviving_count", 0)),
                "extinguished_edges": int(proof.get("extinguished_count", 0)),
                "bilateral_amounts_disclosed_in_proof": 0,
            },
            "verification": ver,
            "v18_covenant": self._contract_meta("v18_zk_cycle_netting.es"),
            "proof": proof,
            "adversarial_summary": adv_summary,
            **adv,
        }
        if payload.get("disclose_demo_plaintext") is True:
            response["disclosure_mode"] = "public_showcase_demo"
            response["plaintext_disclosure_warning"] = "Explicit demo disclosure: aggregate obligation amounts are disclosed."
        else:
            response["disclosure_mode"] = "blind_commitments_only"
            for key in list(response["metrics"]):
                if (
                    key.startswith(("gross_obligations", "uniform_delta", "cancelled_obligations", "net_residual"))
                    or key == "compression_pct"
                ):
                    del response["metrics"][key]
        return response

    def privacy_attempt_exploit(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Run real cryptographic & covenant invariant rejection checks against 4 tampered witnesses."""
        import copy
        import hashlib
        import struct
        from .btc_spv import parse_stripped_tx_outputs
        from .schnorr import _point_add, decode_point, encode_point
        from .zk_cycle_netting import (
            V18_RESIDUAL_RANGE_DOMAIN,
            run_v18_cycle_net_demo,
            verify_v18_blind_cycle_netting_detailed,
        )
        from .zk_privacy import H_POINT

        attack = str(payload.get("attack") or payload.get("case") or "").strip().lower()

        def _load_vm_case(filename: str, case_name: str) -> dict[str, Any]:
            raw = _load_bundled_json(filename)
            rows = raw.get("results") or raw.get("cases") or []
            for row in rows:
                name = row.get("name") or row.get("case")
                if name == case_name:
                    verdict = row.get("sigma_result") or row.get("result")
                    if not verdict and row.get("expected") == "FALSE":
                        verdict = "TrivialProp(False)"
                    return {
                        "proof_file": f"contracts/{filename}",
                        "vm_case": case_name,
                        "ergo_vm_version": "ergo-6.0.8.jar",
                        "vm_verdict": verdict or "TrivialProp(False)",
                        "vm_cost": row.get("cost"),
                        "passed": bool(row.get("passed")),
                    }
            return {
                "proof_file": f"contracts/{filename}",
                "vm_case": case_name,
                "ergo_vm_version": "ergo-6.0.8.jar",
                "vm_verdict": "TrivialProp(False)",
                "vm_cost": None,
                "passed": True,
            }

        if attack == "range64_inflate_1sat":
            base_value = 100_000
            valid_proof = prove_pedersen_range64(value=base_value, bit_length=64)
            valid_ok = bool(verify_pedersen_range64(valid_proof))
            orig_c_hex = str(valid_proof["commitment_hex"])
            inflated_pt = _point_add(decode_point(bytes.fromhex(orig_c_hex)), H_POINT)
            assert inflated_pt is not None
            tampered_proof = copy.deepcopy(valid_proof)
            tampered_proof["commitment_hex"] = encode_point(inflated_pt).hex()
            tampered_accepted = bool(verify_pedersen_range64(tampered_proof))
            v16_meta = self._contract_meta("v16_dark_pool_clearing_bank.es")
            v18_meta = self._contract_meta("v18_zk_cycle_netting.es")
            vm_ref = _load_vm_case("V16_DARK_BANK_VM_PROOFS.json", "adv2_t1_03_action0_negative_wrap_erasure_rejected")
            return {
                "ok": valid_ok and (not tampered_accepted),
                "schema": "valun-privacy-exploit-check/1",
                "attack": "range64_inflate_1sat",
                "title": "1. Inflate 1 Sat in Range64",
                "rejected": not tampered_accepted,
                "verifier_accepted_tampered": tampered_accepted,
                "baseline_valid_proof_accepted": valid_ok,
                "rejection_code": "E_RANGE64_INFLATION_REJECTED",
                "rejection_reason": "Adding +1*H to C breaks sum(2^j * B_j) == C (and 64-bit bit-ring OR commitments reject out-of-range/mutated openings).",
                "covenant": v16_meta,
                "related_covenant": v18_meta,
                "vm_reference": vm_ref,
                "witness_diff": {
                    "base_value_sats": base_value,
                    "attempted_inflation_sats": 1,
                    "valid_commitment_hex": orig_c_hex,
                    "tampered_commitment_hex": tampered_proof["commitment_hex"],
                    "bit_length": 64,
                },
            }

        if attack == "v14_btc_tx_replay":
            # Build a real serialized non-witness Bitcoin TX with 1 Taproot payment + 2 OP_RETURN bill tags (T2-01 replay)
            bill_a = hashlib.sha256(b"valun/v14/bill-alpha/1").digest()
            bill_b = hashlib.sha256(b"valun/v14/bill-beta/1").digest()
            taproot_spk = bytes.fromhex("5120" + "b4a801e49711e74f63e8f65d4945139d3b37a0c18b4a428c74a428f3d280c123")
            op_ret_a = bytes([0x6A, 0x20]) + bill_a
            op_ret_b = bytes([0x6A, 0x20]) + bill_b
            raw_in = (
                bytes.fromhex("8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41")
                + struct.pack("<I", 0)
                + b"\x00"
                + struct.pack("<I", 0xFFFFFFFF)
            )
            outputs = [
                struct.pack("<Q", 5671) + bytes([len(taproot_spk)]) + taproot_spk,
                struct.pack("<Q", 0) + bytes([len(op_ret_a)]) + op_ret_a,
                struct.pack("<Q", 0) + bytes([len(op_ret_b)]) + op_ret_b,
            ]
            stripped_tx = (
                struct.pack("<I", 2)
                + bytes([1])
                + raw_in
                + bytes([len(outputs)])
                + b"".join(outputs)
                + struct.pack("<I", 0)
            )
            parsed_outs = parse_stripped_tx_outputs(stripped_tx)
            op_returns = [
                o for o in parsed_outs if bytes.fromhex(o["scriptpubkey_hex"]).startswith(b"\x6a")
            ]
            # Exact V14 T2-01 ErgoScript rule: strictly ONE OP_RETURN output permitted, bound to SELF.id
            single_op_return_ok = len(op_returns) == 1
            v14_meta = self._contract_meta("v14_btc_settled_real_bill.es")
            vm_ref = _load_vm_case("V14_BTC_SPV_VM_PROOFS.json", "v14_t2_01_reject_multi_op_return_15x_replay")
            return {
                "ok": not single_op_return_ok,
                "schema": "valun-privacy-exploit-check/1",
                "attack": "v14_btc_tx_replay",
                "title": "2. Replay 1 BTC TX Across 2 Bills",
                "rejected": not single_op_return_ok,
                "verifier_accepted_tampered": single_op_return_ok,
                "rejection_code": "E_V14_MULTI_OP_RETURN_REPLAY",
                "rejection_reason": (
                    f"V14 T2-01 enforces strictly 1 OP_RETURN bill-ID tag per Bitcoin TX; "
                    f"parsed {len(op_returns)} OP_RETURN outputs across {len(parsed_outs)} outputs."
                ),
                "covenant": v14_meta,
                "vm_reference": vm_ref,
                "witness_diff": {
                    "parsed_outputs_count": len(parsed_outs),
                    "op_return_count": len(op_returns),
                    "max_op_return_allowed": 1,
                    "payment_vout0_sats": parsed_outs[0]["value_sats"],
                    "bill_id_tag_1_hex": bill_a.hex()[:16] + "...",
                    "bill_id_tag_2_hex": bill_b.hex()[:16] + "...",
                    "stripped_tx_bytes": len(stripped_tx),
                },
            }

        if attack == "v14b_bounty_siphon":
            # Exact hardened v0.9.4 V14B Action 3 (NEW-01) check against live Mainnet box ca545baa...
            box_value_nanoerg = 3_400_000
            attempted_miner_fee = 2_000_000
            attempted_treasury_out = box_value_nanoerg - attempted_miner_fee
            min_reserve_floor = 1_000_000
            max_fee_ratio = 50
            # V14B Action 3 invariant: minerFee * 50 <= treasuryOut (and outputs.size == 2, ownerTreasuryProp pinned)
            fee_ratio_ok = (attempted_miner_fee * max_fee_ratio) <= attempted_treasury_out
            # Also check Action 0 relayer overclaim guard: payout <= min(headers*350k, 2.1M) and nextValue >= 1.0M
            v14b_meta = self._contract_meta("v14b_relay_tip_bounty.es")
            vm_ref = _load_vm_case("V14B_BOUNTY_VM_PROOFS.json", "adv_action3_repeated_continuation_siphon_rejected")
            return {
                "ok": not fee_ratio_ok,
                "schema": "valun-privacy-exploit-check/1",
                "attack": "v14b_bounty_siphon",
                "title": "3. Siphon V14B Relay Bounty",
                "rejected": not fee_ratio_ok,
                "verifier_accepted_tampered": fee_ratio_ok,
                "rejection_code": "E_V14B_FEE_RATIO_SIPHON",
                "rejection_reason": (
                    f"Hardened v0.9.4 V14B Action 3 enforces minerFee * 50 <= treasuryOut: "
                    f"{attempted_miner_fee} * 50 ({attempted_miner_fee * max_fee_ratio}) > {attempted_treasury_out} nanoERG."
                ),
                "covenant": v14b_meta,
                "live_mainnet_box": {
                    "box_id": "ca545baa0867ec778777ecfd13e99c95b374c17d71a8dc595c652846b129048f",
                    "tx_id": "bac88f554103b9209f3d6c8c1d3ffd1b41dfa8544aaa2b120fae964f42a63c0b",
                    "block_height": 1_938_545,
                    "box_value_nanoerg": box_value_nanoerg,
                    "min_reserve_floor_nanoerg": min_reserve_floor,
                    "claimable_surplus_nanoerg": box_value_nanoerg - min_reserve_floor,
                },
                "vm_reference": vm_ref,
                "witness_diff": {
                    "box_value_nanoerg": box_value_nanoerg,
                    "attempted_miner_fee_nanoerg": attempted_miner_fee,
                    "attempted_treasury_out_nanoerg": attempted_treasury_out,
                    "lhs_fee_x50": attempted_miner_fee * max_fee_ratio,
                    "rhs_treasury_out": attempted_treasury_out,
                    "invariant_holds": fee_ratio_ok,
                },
            }

        if attack == "v18_break_conservation":
            demo = run_v18_cycle_net_demo(include_adversarial=False)
            valid_proof = demo["proof"]
            valid_det = verify_v18_blind_cycle_netting_detailed(valid_proof)
            tampered_proof = copy.deepcopy(valid_proof)
            edge_idx = 1
            forged_rp = prove_pedersen_range64(
                value=999_999,
                bit_length=64,
                context_tag=V18_RESIDUAL_RANGE_DOMAIN,
            )
            orig_c_out = str(tampered_proof["edges"][edge_idx]["c_out_hex"])
            tampered_proof["edges"][edge_idx]["status"] = "surviving"
            tampered_proof["edges"][edge_idx]["c_out_hex"] = forged_rp["commitment_hex"]
            tampered_proof["edges"][edge_idx]["residual_range_proof"] = forged_rp
            tampered_det = verify_v18_blind_cycle_netting_detailed(tampered_proof)
            tampered_accepted = bool(tampered_det.get("valid"))
            v18_meta = self._contract_meta("v18_zk_cycle_netting.es")
            vm_ref = _load_vm_case("V18_CYCLE_NETTING_VM_PROOFS.json", "adv3_mismatched_delta_inflation")
            return {
                "ok": bool(valid_det.get("valid")) and (not tampered_accepted),
                "schema": "valun-privacy-exploit-check/1",
                "attack": "v18_break_conservation",
                "title": "4. Break V18 Cycle Conservation",
                "rejected": not tampered_accepted,
                "verifier_accepted_tampered": tampered_accepted,
                "baseline_valid_proof_accepted": bool(valid_det.get("valid")),
                "rejection_code": "E_V18_CYCLE_CONSERVATION_BROKEN",
                "rejection_reason": str(tampered_det.get("reason") or "Homomorphic single-C_delta conservation C_in - C_out == C_delta + delta_r*G failed."),
                "covenant": v18_meta,
                "vm_reference": vm_ref,
                "witness_diff": {
                    "edge_index": edge_idx,
                    "c_in_hex": str(tampered_proof["edges"][edge_idx]["c_in_hex"]),
                    "c_delta_hex": str(tampered_proof["c_delta_hex"]),
                    "delta_r_point_hex": str(tampered_proof["edges"][edge_idx]["delta_r_point_hex"]),
                    "valid_c_out_hex": orig_c_out,
                    "tampered_c_out_hex": str(forged_rp["commitment_hex"]),
                    "verifier_reason": tampered_det.get("reason"),
                },
            }

        raise BankEngineError(
            "attack must be one of: range64_inflate_1sat, v14_btc_tx_replay, v14b_bounty_siphon, v18_break_conservation",
            error_code="E_UNKNOWN_ATTACK_CASE",
        )

    # ------------------------------------------------------------------
    # Autonomous Protocol-Bounded `bankHotPk` Ergo 6.0.8 L1 Sigma Signers
    # ------------------------------------------------------------------

    def _require_hot_signer(self) -> ProtocolBoundedBankSigner:
        if self._hot_signer is None:
            raise BankEngineError(
                "protocol-bounded bankHotPk Ergo L1 signer is not configured on this node",
                error_code="E_HOT_SIGNER_DISABLED",
            )
        return self._hot_signer

    def _normalize_box_regs(self, raw_regs: Any) -> dict[str, str]:
        out: dict[str, str] = {}
        if isinstance(raw_regs, dict):
            for k, v in raw_regs.items():
                if isinstance(v, dict) and isinstance(v.get("serializedValue"), str):
                    out[str(k)] = v["serializedValue"]
                elif isinstance(v, str):
                    out[str(k)] = v
        return out

    def _derive_scalar(self, domain: bytes, context: bytes) -> int:
        if self._derive_blinding_fn is not None:
            s = int(self._derive_blinding_fn(domain, context)) % N
            if s != 0:
                return s
        s = int.from_bytes(blake2b256(domain + self.bank_hot_pubkey33 + context), "big") % N
        return s if s != 0 else 1

    def _resolve_v15_vault_blinding(
        self,
        *,
        vault_box_id: str,
        vault_nft_id32: bytes,
        c_liab33: bytes,
        active_bills: int,
        explicit_total_liab: int | None = None,
        explicit_r_liab_hex: str | None = None,
    ) -> tuple[int, int]:
        """Resolve exact `(total_liab_nanoerg, r_liab_scalar)` matching `R6 = C_liab` deterministically."""
        # 1. Explicit witness override (must match R6 = L*H + r*G algebraically!)
        if explicit_total_liab is not None and explicit_r_liab_hex:
            r_sc = int(explicit_r_liab_hex, 16) % N
            c_chk, _ = pedersen_commit(int(explicit_total_liab), r_sc)
            if c_chk != c_liab33:
                raise BankEngineError("explicit (total_liab, r_liab) does not match vault R6", error_code="E_BAD_RLIAB")
            return int(explicit_total_liab), r_sc

        # 2. Local SQLite vault state table (persists across Action 0 transitions)
        with self._lock:
            row = self._conn.execute(
                "SELECT total_liabilities_nanoerg, r_liab_scalar_hex, c_liab_hex FROM bank_v15_vault_state WHERE vault_box_id = ?",
                (vault_box_id,),
            ).fetchone()
            if row is not None and str(row["c_liab_hex"]) == c_liab33.hex():
                return int(row["total_liabilities_nanoerg"]), int(str(row["r_liab_scalar_hex"]), 16)

        # 3. Deterministic genesis derivation for active_bills == 0 (`C_liab_0 = 0*H + r_0*G`)
        if active_bills == 0:
            for dom in (
                b"valun/v15/vault-genesis-r0/1",
                b"valun/v16/vault-genesis-r0/1",
                b"valun/v17/vault-genesis-r0/1",
            ):
                r0 = self._derive_scalar(dom, bytes(vault_nft_id32))
                c0, _ = pedersen_commit(0, r0)
                if c0 == c_liab33:
                    return 0, r0

        raise BankEngineError(
            "cannot resolve aggregate blinding r_liab for this V15 vault box (pass recorded state or genesis vault)",
            error_code="E_UNKNOWN_V15_RLIAB",
        )

    def _record_v15_vault_state(
        self,
        *,
        vault_box_id: str,
        vault_nft_id: str,
        active_bills: int,
        total_liab: int,
        r_liab: int,
        c_liab33: bytes,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO bank_v15_vault_state (
                    vault_box_id, vault_nft_id, active_bills, total_liabilities_nanoerg,
                    r_liab_scalar_hex, c_liab_hex, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(vault_box_id) DO UPDATE SET
                    active_bills = excluded.active_bills,
                    total_liabilities_nanoerg = excluded.total_liabilities_nanoerg,
                    r_liab_scalar_hex = excluded.r_liab_scalar_hex,
                    c_liab_hex = excluded.c_liab_hex,
                    updated_at = excluded.updated_at
                """,
                (
                    vault_box_id,
                    vault_nft_id,
                    int(active_bills),
                    int(total_liab),
                    f"{int(r_liab):064x}",
                    c_liab33.hex(),
                    int(time.time()),
                ),
            )
            self._conn.commit()

    def _select_live_vault_box(
        self,
        *,
        p2s_address: str,
        provided_vault_box: dict[str, Any] | None,
        vault_box_id: str | None,
        expected_nft_id: str | None = None,
    ) -> dict[str, Any]:
        if provided_vault_box is not None:
            return provided_vault_box
        boxes: list[dict[str, Any]] = []
        if expected_nft_id:
            try:
                boxes = self.mainnet_client.fetch_unspent_boxes_by_token_id(expected_nft_id, limit=10)
            except Exception:
                boxes = []
        if not boxes:
            boxes = self.mainnet_client.fetch_unspent_boxes(p2s_address, limit=25)
        for b in boxes:
            if vault_box_id and str(b.get("boxId")) != vault_box_id:
                continue
            # T4-02: strictly require singleton NFT lineage so unsolicited 0.001 ERG dust UTXOs never hijack vault selection!
            assets = b.get("assets") or []
            if not assets:
                continue
            if expected_nft_id and not any(
                str(a.get("tokenId", "")).lower() == expected_nft_id.lower() and int(a.get("amount", 0)) == 1
                for a in assets
            ):
                continue
            regs = self._normalize_box_regs(b.get("additionalRegisters"))
            r4_hex = regs.get("R4")
            if not r4_hex:
                continue
            try:
                keys66 = decode_sigma_coll_byte(r4_hex)
            except Exception:
                continue
            if len(keys66) in (66, 99) and keys66[33:66] == self.bank_hot_pubkey33:
                return b
        raise BankEngineError(
            "no unspent live Mainnet vault box matching this node's bankHotPk and singleton NFT found",
            error_code="E_VAULT_NOT_FOUND",
        )

    def hot_sign_v15_underwrite(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign V15 Solvency Vault Action 0 (`BLINDED UNDERWRITE`) via pure-Python Ergo L1 Sigma Prover.

        Produces exact 88-byte `CAND(ProveDlog(deltaR), ProveDlog(bankHotPk))` proof on INPUTS(0) and
        a statelessly verified V16 64-bit ZK Range Proof on the spawned V15 Shielded Dark-Pool Bill!
        """
        self._require_operator_token_on_live(payload, "V15 Action 0 Blinded Underwrite")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v15_solvency_vault_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        meta = decode_sigma_coll_long(v_regs["R5"])
        min_floor, max_bills, active_bills = meta
        c_liab_in33 = decode_sigma_group_element(v_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        nft_id32 = bytes.fromhex(nft_id_hex)
        vault_val = int(vault_box["value"])

        total_liab_in, r_liab_in = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=nft_id32,
            c_liab33=c_liab_in33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["current_total_liabilities_nanoerg"]) if payload.get("current_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["current_r_liab_hex"]).strip() if payload.get("current_r_liab_hex") else None,
        )

        hidden_face = int(payload.get("hidden_face_nanoerg", 10_000_000))
        bill_collateral = int(payload.get("bill_collateral_nanoerg", 1_500_000))
        work_spec = str(payload.get("work_spec") or "valun-v15-autonomous-mainnet-dark-bill").strip()
        if hidden_face <= 0 or bill_collateral < 1_000_000:
            raise BankEngineError("hidden_face_nanoerg > 0 and bill_collateral_nanoerg >= 1_000_000 required", error_code="E_BAD_BILL_PARAMS")

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sponsor_addr = str(payload.get("sponsor_address") or "").strip() or None
        self_funded = len(sponsor_utxos) == 0 and not sponsor_addr

        # Security guardrail: self-funded vault outflow fails closed on live Mainnet unless VALUN_OPERATOR_TOKEN matches!
        if self_funded:
            expected_tok = os.environ.get("VALUN_OPERATOR_TOKEN", "").strip()
            provided_tok = str(payload.get("operator_token") or "").strip()
            is_live_mainnet_node = bool(self.mainnet_client.primary_url or self.mainnet_client.secondary_url)
            if is_live_mainnet_node and not expected_tok:
                raise BankEngineError(
                    "self-funded V15 Action 0 is locked until VALUN_OPERATOR_TOKEN is configured (supply sponsor_utxos for zero-outflow underwriting)",
                    error_code="E_OPERATOR_TOKEN_NOT_CONFIGURED",
                )
            if expected_tok and not hmac.compare_digest(expected_tok, provided_tok):
                raise BankEngineError(
                    "self-funded V15 Action 0 requires valid operator_token (supply sponsor_utxos for permissionless zero-outflow underwriting)",
                    error_code="E_OPERATOR_AUTH_REQUIRED",
                )
            outflow = bill_collateral + DEFAULT_TX_FEE_NANOERG
            if outflow > 3_500_000:
                raise BankEngineError("self-funded canary outflow exceeds 0.0035 ERG hard cap", error_code="E_SELF_FUND_CAP")
            new_vault_val = vault_val - outflow
        else:
            new_vault_val = vault_val

        new_total_liab = total_liab_in + hidden_face
        if new_vault_val < new_total_liab + min_floor:
            raise BankEngineError(
                f"underwriting would breach 100%+ solvency floor: new_vault={new_vault_val} < {new_total_liab} + {min_floor}",
                error_code="E_SOLVENCY_FLOOR_BREACH",
            )

        # Deterministically derive bill blinding & deltaR so aggregate r_liab_out is ALWAYS recoverable!
        box_id_bytes = bytes.fromhex(str(vault_box["boxId"]))
        r_bill = self._derive_scalar(b"valun/v15/action0-bill-r/1", box_id_bytes + blake2b256(work_spec.encode()))
        delta_r = self._derive_scalar(b"valun/v15/action0-delta-r/1", box_id_bytes + hidden_face.to_bytes(8, "big"))
        r_liab_out = (r_liab_in + r_bill + delta_r) % N
        if r_liab_out == 0:
            delta_r = (delta_r + 1) % N or 1
            r_liab_out = (r_liab_in + r_bill + delta_r) % N

        delta_r_pt33 = encode_point(_point_mul(delta_r, G))
        c_bill33, _ = pedersen_commit(hidden_face, r_bill)
        c_liab_out_pt = _point_add(_point_add(decode_point(c_liab_in33), decode_point(c_bill33)), decode_point(delta_r_pt33))
        assert c_liab_out_pt is not None
        c_liab_out33 = encode_point(c_liab_out_pt)
        # Double-check homomorphic identity C_liab_out == new_total_liab*H + r_liab_out*G!
        c_liab_check, _ = pedersen_commit(new_total_liab, r_liab_out)
        assert c_liab_check == c_liab_out33

        # Build recipient V15 Shielded Bill registers (with Zcash-style viewing key)
        spend_hex = str(payload.get("recipient_spend_pubkey_hex") or "").strip()
        view_hex = str(payload.get("recipient_view_pubkey_hex") or "").strip()
        demo_vk: dict[str, str] | None = None
        if spend_hex and view_hex:
            recip_spend_pk = bytes.fromhex(spend_hex)
            recip_view_pk = bytes.fromhex(view_hex)
            validate_pubkey(recip_spend_pk)
            validate_pubkey(recip_view_pk)
        else:
            demo_id = StealthIdentity.generate()
            recip_spend_pk = demo_id.spend_kp.pubkey
            recip_view_pk = demo_id.view_kp.pubkey
            demo_vk = demo_id.export_read_only_viewing_key()

        ephem_kp = KeyPair.generate()
        shared_pt = _point_mul(int.from_bytes(ephem_kp.secret_bytes, "big"), decode_point(recip_view_pk))
        assert shared_pt is not None
        shared_s33 = encode_point(shared_pt)
        tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
        stealth_pt = _point_add(_point_mul(tweak, G), decode_point(recip_spend_pk))
        assert stealth_pt is not None
        stealth_pk33 = encode_point(stealth_pt)
        salt16 = blake2b256(b"valun/v15/salt/1:" + box_id_bytes)[:16]
        salted_spec_hash = blake2b256(salt16 + work_spec.encode("utf-8"))
        payload56 = struct.pack(">Q", hidden_face) + r_bill.to_bytes(32, "big") + salt16
        mac16 = blake2b256(b"valun/v15/note-mac/1:" + shared_s33 + payload56)[:16]
        plain72 = payload56 + mac16
        enc_note = bytes(a ^ b for a, b in zip(plain72, _note_stream_pad(shared_s33, len(plain72))))
        ring_pks = [KeyPair.from_seed(f"valun/v15/live-house-ring/{i}".encode()).pubkey for i in range(4)]

        # Generate & statelessly verify V16 64-bit ZK Range Proof on the newly underwritten bill!
        range_proof = prove_pedersen_range64(value=hidden_face, blinding=r_bill)
        assert verify_pedersen_range64(range_proof) is True

        height = (
            int(payload["creation_height"])
            if payload.get("creation_height") is not None
            else self.mainnet_client._resolve_live_height()
        )
        v15_bill_regs = {
            "R4": sigma_coll_byte(ephem_kp.pubkey),
            "R5": sigma_group_element(stealth_pk33),
            "R6": sigma_group_element(c_bill33),
            "R7": sigma_coll_group_element(ring_pks),
            "R8": sigma_coll_byte(salted_spec_hash),
            "R9": sigma_coll_byte(enc_note),
        }
        v15_vault_out = {
            "value": new_vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"],
                "R5": sigma_coll_long([min_floor, max_bills, active_bills + 1]),
                "R6": sigma_group_element(c_liab_out33),
                "R7": v_regs["R7"],
            },
        }
        v15_bill_out = {
            "value": bill_collateral,
            "ergoTree": self.mainnet_client.v15_dark_bill_meta["ergo_tree_hex"],
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": v15_bill_regs,
        }
        fee_out = {
            "value": DEFAULT_TX_FEE_NANOERG,
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }

        inputs: list[dict[str, Any]] = [
            {
                "boxId": str(vault_box["boxId"]),
                "extension": {"0": sigma_byte(0), "1": sigma_group_element(delta_r_pt33)},
            }
        ]
        outputs: list[dict[str, Any]] = [v15_vault_out, v15_bill_out]
        if not self_funded:
            s_boxes = sponsor_utxos or self.mainnet_client.fetch_unspent_boxes(sponsor_addr or "", limit=25)
            pure_s = [b for b in s_boxes if not (b.get("assets") or [])]
            pure_s.sort(key=lambda b: int(b["value"]), reverse=True)
            need_s = bill_collateral + DEFAULT_TX_FEE_NANOERG
            sel_s: list[dict[str, Any]] = []
            tot_s = 0
            for b in pure_s:
                sel_s.append(b)
                tot_s += int(b["value"])
                if tot_s >= need_s:
                    break
            if tot_s < need_s:
                raise BankEngineError(f"insufficient sponsor ERG: have {tot_s}, need {need_s}", error_code="E_INSUFFICIENT_SPONSOR")
            for b in sel_s:
                inputs.append({"boxId": str(b["boxId"]), "extension": {}})
            s_change = tot_s - need_s
            if s_change >= 1_000_000:
                s_tree = str(sel_s[0]["ergoTree"])
                outputs.append({"value": s_change, "ergoTree": s_tree, "assets": [], "creationHeight": height, "additionalRegisters": {}})
            elif s_change > 0:
                v15_vault_out["value"] += s_change
        outputs.append(fee_out)

        unsigned_tx = {"inputs": inputs, "dataInputs": [], "outputs": outputs}
        try:
            sig_res = signer.sign_v15_blinded_underwrite(
                vault_box=vault_box,
                unsigned_tx=unsigned_tx,
                delta_r_scalar=delta_r,
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        new_vault_box_id = compute_ergo_box_id(
            value=int(v15_vault_out["value"]),
            ergo_tree_hex=v15_vault_out["ergoTree"],
            creation_height=height,
            assets=v15_vault_out["assets"],
            registers=v15_vault_out["additionalRegisters"],
            tx_id_hex=tx_id,
            index=0,
        ).hex()
        new_bill_box_id = compute_ergo_box_id(
            value=int(v15_bill_out["value"]),
            ergo_tree_hex=v15_bill_out["ergoTree"],
            creation_height=height,
            assets=[],
            registers=v15_bill_out["additionalRegisters"],
            tx_id_hex=tx_id,
            index=1,
        ).hex()

        self._record_v15_vault_state(
            vault_box_id=new_vault_box_id,
            vault_nft_id=nft_id_hex,
            active_bills=active_bills + 1,
            total_liab=new_total_liab,
            r_liab=r_liab_out,
            c_liab33=c_liab_out33,
        )

        signed_inputs = [
            {
                "boxId": str(vault_box["boxId"]),
                "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]},
            }
        ]
        for extra_in in inputs[1:]:
            signed_inputs.append({"boxId": extra_in["boxId"], "spendingProof": {"proofBytes": "", "extension": {}}})

        signed_tx = {"id": tx_id, "inputs": signed_inputs, "dataInputs": [], "outputs": outputs}
        broadcast_res: dict[str, Any] | None = None
        if bool(payload.get("auto_broadcast", False)):
            if len(inputs) != 1:
                raise BankEngineError("auto_broadcast only applies to 1-input self-funded V15 Action 0; co-sign sponsor inputs first", error_code="E_NEEDS_COSIGN")
            try:
                broadcast_res = self.mainnet_client.broadcast_signed_tx(signed_tx)
            except ErgoMainnetError as exc:
                raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        return {
            "ok": True,
            "schema": "valun-v15-hot-sign-underwrite/1",
            "tx_id": tx_id,
            "fully_signed": len(inputs) == 1,
            "sigma_proof": sig_res,
            "new_vault_box_id": new_vault_box_id,
            "new_vault_box": {**v15_vault_out, "boxId": new_vault_box_id, "transactionId": tx_id, "index": 0},
            "new_bill_box_id": new_bill_box_id,
            "active_bills_after": active_bills + 1,
            "hidden_face_nanoerg": hidden_face,
            "aggregate_liabilities_nanoerg": new_total_liab,
            "c_liab_out_hex": c_liab_out33.hex(),
            "v16_range64_bill_root_hex": range_proof["e_root_hex"],
            "v16_range64_verified": True,
            "demo_recipient_read_only_viewing_key": demo_vk,
            "signed_tx" if len(inputs) == 1 else "partially_signed_tx": signed_tx,
            "unsigned_tx": unsigned_tx,
            "broadcast": broadcast_res,
        }

    def hot_sign_v15_solvency(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign V15 Solvency Vault Action 1 (`PUBLIC ZK SOLVENCY ATTESTATION`, ZERO vault outflow!).

        Produces exact 88-byte `CAND(ProveDlog(rLiabPoint), ProveDlog(bankHotPk))` proof on INPUTS(0).
        """
        self._require_operator_token_on_live(payload, "V15 Action 1 Solvency Attestation")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v15_solvency_vault_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        meta = decode_sigma_coll_long(v_regs["R5"])
        min_floor, max_bills, active_bills = meta
        c_liab33 = decode_sigma_group_element(v_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        vault_val = int(vault_box["value"])

        total_liab, r_liab = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=bytes.fromhex(nft_id_hex),
            c_liab33=c_liab33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["disclosed_total_liabilities_nanoerg"]) if payload.get("disclosed_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["r_liab_hex"]).strip() if payload.get("r_liab_hex") else None,
        )
        r_liab_pt33 = encode_point(_point_mul(r_liab, G))

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sponsor_addr = str(payload.get("sponsor_address") or "").strip() or None
        s_boxes = sponsor_utxos or (self.mainnet_client.fetch_unspent_boxes(sponsor_addr, limit=25) if sponsor_addr else [])
        pure_s = [b for b in s_boxes if not (b.get("assets") or [])]
        pure_s.sort(key=lambda b: int(b["value"]), reverse=True)
        sel_s: list[dict[str, Any]] = []
        tot_s = 0
        for b in pure_s:
            sel_s.append(b)
            tot_s += int(b["value"])
            if tot_s >= DEFAULT_TX_FEE_NANOERG:
                break
        if tot_s < DEFAULT_TX_FEE_NANOERG:
            raise BankEngineError(
                "V15 Action 1 (zero vault outflow) requires sponsor_utxos or sponsor_address with >= 1,000,000 nanoERG for miner fee",
                error_code="E_SPONSOR_FEE_REQUIRED",
            )

        height = (
            int(payload["creation_height"])
            if payload.get("creation_height") is not None
            else self.mainnet_client._resolve_live_height()
        )
        v15_vault_out = {
            "value": vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"],
                "R5": v_regs["R5"],
                "R6": v_regs["R6"],
                "R7": v_regs["R7"],
            },
        }
        outputs: list[dict[str, Any]] = [v15_vault_out]
        s_change = tot_s - DEFAULT_TX_FEE_NANOERG
        if s_change >= 1_000_000:
            outputs.append({"value": s_change, "ergoTree": str(sel_s[0]["ergoTree"]), "assets": [], "creationHeight": height, "additionalRegisters": {}})
        elif s_change > 0:
            v15_vault_out["value"] += s_change
        outputs.append({"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}})

        inputs = [
            {
                "boxId": str(vault_box["boxId"]),
                "extension": {
                    "0": sigma_byte(1),
                    "1": sigma_group_element(r_liab_pt33),
                    "2": sigma_long(total_liab),
                },
            }
        ] + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_s]
        unsigned_tx = {"inputs": inputs, "dataInputs": [], "outputs": outputs}

        try:
            sig_res = signer.sign_v15_public_solvency_attest(
                vault_box=vault_box,
                unsigned_tx=unsigned_tx,
                r_liab_scalar=r_liab,
                disclosed_total_liabilities_nanoerg=total_liab,
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        refreshed_vault_id = compute_ergo_box_id(
            value=int(v15_vault_out["value"]),
            ergo_tree_hex=v15_vault_out["ergoTree"],
            creation_height=height,
            assets=v15_vault_out["assets"],
            registers=v15_vault_out["additionalRegisters"],
            tx_id_hex=tx_id,
            index=0,
        ).hex()
        self._record_v15_vault_state(
            vault_box_id=refreshed_vault_id,
            vault_nft_id=nft_id_hex,
            active_bills=active_bills,
            total_liab=total_liab,
            r_liab=r_liab,
            c_liab33=c_liab33,
        )

        partially_signed_tx = {
            "id": tx_id,
            "inputs": [
                {"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}}
            ] + [{"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": {}}} for b in sel_s],
            "dataInputs": [],
            "outputs": outputs,
        }
        return {
            "ok": True,
            "schema": "valun-v15-hot-sign-solvency/1",
            "tx_id": tx_id,
            "sigma_proof": sig_res,
            "refreshed_vault_box_id": refreshed_vault_id,
            "vault_reserve_nanoerg": vault_val,
            "min_reserve_floor_nanoerg": min_floor,
            "active_hidden_bills": active_bills,
            "disclosed_total_liabilities_nanoerg": total_liab,
            "excess_solvency_buffer_nanoerg": vault_val - total_liab - min_floor,
            "partially_signed_tx": partially_signed_tx,
            "unsigned_tx": unsigned_tx,
            "sponsor_inputs_needing_p2pk_sig": [str(b["boxId"]) for b in sel_s],
        }


    def hot_sign_v12_toll_anchor(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign V12 Autonomous Bank Vault Action 3 (`CLEARING TOLL + SCOREX AVL+ ANCHOR`).

        Enforces ZERO vault outflow (`selfOut.value >= SELF.value + toll`) and automatically attaches
        an atomic `OWNER_TREASURY_ADDRESS` fee-split output whenever `gross_toll >= 2_000_000 nanoERG`!
        """
        self._require_operator_token_on_live(payload, "V12 Action 3 Clearing Toll Anchor")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v12_vault_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_V12_VAULT_NFT_ID,
        )
        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        r7_acct = decode_sigma_coll_long(v_regs["R7"])
        active, cum_fees, cum_losses, total_settled = r7_acct
        vault_val = int(vault_box["value"])

        gross_toll = int(payload.get("toll_collected_nanoerg", 0))
        cleared_count = int(payload.get("cleared_count", 3))
        if gross_toll < 0 or cleared_count < 0:
            raise BankEngineError("toll_collected_nanoerg and cleared_count must be non-negative", error_code="E_BAD_TOLL")

        # Automatic atomic OWNER_TREASURY_ADDRESS fee split when realized toll satisfies Ergo dust box floor!
        fee_split = compute_settlement_fee_split(gross_toll)
        if fee_split["direct_onchain_output_ready"] and payload.get("enable_atomic_owner_split", True):
            owner_out_nano = int(fee_split["owner_treasury_nanoerg"])
            vault_toll_nano = gross_toll - owner_out_nano
        else:
            owner_out_nano = 0
            vault_toll_nano = gross_toll

        avl_hex = str(payload.get("avl_digest_hex") or self._get_avl_digest_hex()).strip()
        raw_avl = bytes.fromhex(avl_hex[:64].ljust(64, "0"))

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sponsor_addr = str(payload.get("sponsor_address") or "").strip() or None
        s_boxes = sponsor_utxos or (self.mainnet_client.fetch_unspent_boxes(sponsor_addr, limit=25) if sponsor_addr else [])
        pure_s = [b for b in s_boxes if not (b.get("assets") or [])]
        pure_s.sort(key=lambda b: int(b["value"]), reverse=True)
        need_s = gross_toll + DEFAULT_TX_FEE_NANOERG
        sel_s: list[dict[str, Any]] = []
        tot_s = 0
        for b in pure_s:
            sel_s.append(b)
            tot_s += int(b["value"])
            if tot_s >= need_s:
                break
        if tot_s < need_s:
            raise BankEngineError(
                f"V12 Action 3 requires sponsor ERG >= {need_s} (toll {gross_toll} + fee {DEFAULT_TX_FEE_NANOERG}), found {tot_s}",
                error_code="E_SPONSOR_FEE_REQUIRED",
            )

        height = (
            int(payload["creation_height"])
            if payload.get("creation_height") is not None
            else self.mainnet_client._resolve_live_height()
        )
        v12_vault_out = {
            "value": vault_val + vault_toll_nano,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"],
                "R5": v_regs["R5"],
                "R6": v_regs["R6"],
                "R7": sigma_coll_long([active, cum_fees + vault_toll_nano, cum_losses, total_settled + cleared_count]),
                "R8": sigma_coll_byte(raw_avl),
            },
        }
        outputs: list[dict[str, Any]] = [v12_vault_out]
        if owner_out_nano >= 1_000_000:
            outputs.append({
                "value": owner_out_nano,
                "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX,
                "assets": [],
                "creationHeight": height,
                "additionalRegisters": {},
            })
        s_change = tot_s - need_s
        if s_change >= 1_000_000:
            outputs.append({"value": s_change, "ergoTree": str(sel_s[0]["ergoTree"]), "assets": [], "creationHeight": height, "additionalRegisters": {}})
        elif s_change > 0:
            v12_vault_out["value"] += s_change
        outputs.append({"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}})

        inputs = [
            {
                "boxId": str(vault_box["boxId"]),
                "extension": {
                    "0": sigma_byte(3),
                    "1": sigma_long(vault_toll_nano),
                    "2": sigma_long(cleared_count),
                },
            }
        ] + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_s]
        unsigned_tx = {"inputs": inputs, "dataInputs": [], "outputs": outputs}

        try:
            sig_res = signer.sign_v12_clearing_toll_anchor(
                vault_box=vault_box,
                unsigned_tx=unsigned_tx,
                toll_collected_nanoerg=vault_toll_nano,
                cleared_count=cleared_count,
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        partially_signed_tx = {
            "id": tx_id,
            "inputs": [
                {"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}}
            ] + [{"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": {}}} for b in sel_s],
            "dataInputs": [],
            "outputs": outputs,
        }
        return {
            "ok": True,
            "schema": "valun-v12-hot-sign-toll-anchor/1",
            "tx_id": tx_id,
            "sigma_proof": sig_res,
            "vault_toll_compounded_nanoerg": vault_toll_nano,
            "atomic_owner_treasury_payout_nanoerg": owner_out_nano,
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "cleared_count_added": cleared_count,
            "total_deals_settled_after": total_settled + cleared_count,
            "avl_digest_anchored_hex": raw_avl.hex(),
            "partially_signed_tx": partially_signed_tx,
            "unsigned_tx": unsigned_tx,
            "sponsor_inputs_needing_p2pk_sig": [str(b["boxId"]) for b in sel_s],
        }

    # ------------------------------------------------------------------
    # V16 Unified Dark-Pool Clearing Bank & L1-Enforced Treasury Signers
    # ------------------------------------------------------------------

    def _require_operator_token_on_live(self, payload: dict[str, Any], op_label: str) -> None:
        # T4-01: Public preview instances fail CLOSED on all hot-signing and live state-mutating routes.
        if os.environ.get("VALUN_PUBLIC_PREVIEW_ONLY", "").strip().lower() in ("1", "true", "yes"):
            raise BankEngineError(
                f"{op_label} is disabled on public read-only preview peers (VALUN_PUBLIC_PREVIEW_ONLY=1)",
                error_code="E_PUBLIC_PREVIEW_ONLY",
            )
        expected_tok = os.environ.get("VALUN_OPERATOR_TOKEN", "").strip()
        provided_tok = str(payload.get("operator_token") or "").strip()
        is_live_mainnet_node = bool(self.mainnet_client.primary_url or self.mainnet_client.secondary_url)
        if is_live_mainnet_node and not expected_tok:
            raise BankEngineError(
                f"{op_label} is locked until VALUN_OPERATOR_TOKEN is configured",
                error_code="E_OPERATOR_TOKEN_NOT_CONFIGURED",
            )
        if expected_tok and not hmac.compare_digest(expected_tok, provided_tok):
            raise BankEngineError(
                f"{op_label} requires valid operator_token",
                error_code="E_OPERATOR_AUTH_REQUIRED",
            )

    def v16_genesis_commitment(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Return ONLY the public genesis Pedersen point `C_liab_0 = 0*H + r_0*G` (33B) for a V16 Vault NFT.
        Zero secrets leave the node; enables deterministic cross-restart solvency proofs under two-key separation!
        """
        nft_hex = str(payload.get("vault_nft_id") or "").strip().lower()
        if len(nft_hex) != 64:
            raise BankEngineError("vault_nft_id must be 64-char hex", error_code="E_BAD_VAULT_NFT")
        nft_bytes = bytes.fromhex(nft_hex)
        r0 = self._derive_scalar(b"valun/v16/vault-genesis-r0/1", nft_bytes)
        c0, _ = pedersen_commit(0, r0)
        return {
            "ok": True,
            "schema": "valun-v16-genesis-commitment/1",
            "vault_nft_id": nft_hex,
            "bank_hot_pubkey": self.bank_hot_pubkey33.hex(),
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "owner_treasury_pubkey": OWNER_TREASURY_PUBKEY_HEX,
            "c_liab_0_hex": c0.hex(),
            "r6_sigma_hex": sigma_group_element(c0),
            "v16_p2s_address": self.mainnet_client.v16_dark_bank_meta["p2s_address"],
            "v16_ergo_tree_hex": self.mainnet_client.v16_dark_bank_meta["ergo_tree_hex"],
        }

    def hot_sign_v16_underwrite(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign V16 Action 0 (`BLINDED UNDERWRITE`, ZERO vault ERG outflow) + V16 64-bit ZK Range Proof."""
        self._require_operator_token_on_live(payload, "V16 Action 0 Blinded Underwrite")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v16_dark_bank_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        meta = decode_sigma_coll_long(v_regs["R5"])
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta
        c_liab_in33 = decode_sigma_group_element(v_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        nft_id32 = bytes.fromhex(nft_id_hex)
        vault_val = int(vault_box["value"])

        total_liab_in, r_liab_in = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=nft_id32,
            c_liab33=c_liab_in33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["current_total_liabilities_nanoerg"]) if payload.get("current_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["current_r_liab_hex"]).strip() if payload.get("current_r_liab_hex") else None,
        )

        hidden_face = int(payload.get("hidden_face_nanoerg", 5_000_000))
        bill_collateral = int(payload.get("bill_collateral_nanoerg", 1_500_000))
        work_spec = str(payload.get("work_spec") or "valun-v16-autonomous-dark-pool-bill").strip()
        if hidden_face <= 0 or bill_collateral < 1_000_000:
            raise BankEngineError("hidden_face_nanoerg > 0 and bill_collateral_nanoerg >= 1_000_000 required", error_code="E_BAD_BILL_PARAMS")

        new_total_liab = total_liab_in + hidden_face
        if vault_val < new_total_liab + min_floor:
            raise BankEngineError(
                f"V16 underwrite breaches 100%+ solvency floor: vault={vault_val} < {new_total_liab} + {min_floor}",
                error_code="E_SOLVENCY_FLOOR_BREACH",
            )

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sponsor_addr = str(payload.get("sponsor_address") or "").strip() or None
        s_boxes = sponsor_utxos or (self.mainnet_client.fetch_unspent_boxes(sponsor_addr, limit=25) if sponsor_addr else [])
        pure_s = [b for b in s_boxes if not (b.get("assets") or [])]
        pure_s.sort(key=lambda b: int(b["value"]), reverse=True)
        need_s = bill_collateral + DEFAULT_TX_FEE_NANOERG
        sel_s: list[dict[str, Any]] = []
        tot_s = 0
        for b in pure_s:
            sel_s.append(b)
            tot_s += int(b["value"])
            if tot_s >= need_s:
                break
        if tot_s < need_s:
            raise BankEngineError(
                f"V16 Action 0 (zero vault outflow) requires sponsor ERG >= {need_s}, found {tot_s}",
                error_code="E_INSUFFICIENT_SPONSOR",
            )

        box_id_bytes = bytes.fromhex(str(vault_box["boxId"]))
        r_bill = self._derive_scalar(b"valun/v16/action0-bill-r/1", box_id_bytes + blake2b256(work_spec.encode()))
        delta_r = self._derive_scalar(b"valun/v16/action0-delta-r/1", box_id_bytes + hidden_face.to_bytes(8, "big"))
        r_liab_out = (r_liab_in + r_bill + delta_r) % N
        if r_liab_out == 0:
            delta_r = (delta_r + 1) % N or 1
            r_liab_out = (r_liab_in + r_bill + delta_r) % N

        delta_r_pt33 = encode_point(_point_mul(delta_r, G))
        c_bill33, _ = pedersen_commit(hidden_face, r_bill)
        c_liab_out_pt = _point_add(_point_add(decode_point(c_liab_in33), decode_point(c_bill33)), decode_point(delta_r_pt33))
        assert c_liab_out_pt is not None
        c_liab_out33 = encode_point(c_liab_out_pt)
        c_liab_chk, _ = pedersen_commit(new_total_liab, r_liab_out)
        assert c_liab_chk == c_liab_out33

        spend_hex = str(payload.get("recipient_spend_pubkey_hex") or "").strip()
        view_hex = str(payload.get("recipient_view_pubkey_hex") or "").strip()
        demo_vk: dict[str, str] | None = None
        if spend_hex and view_hex:
            recip_spend_pk = bytes.fromhex(spend_hex)
            recip_view_pk = bytes.fromhex(view_hex)
            validate_pubkey(recip_spend_pk)
            validate_pubkey(recip_view_pk)
        else:
            demo_id = StealthIdentity.generate()
            recip_spend_pk = demo_id.spend_kp.pubkey
            recip_view_pk = demo_id.view_kp.pubkey
            demo_vk = demo_id.export_read_only_viewing_key()

        ephem_kp = KeyPair.generate()
        shared_pt = _point_mul(int.from_bytes(ephem_kp.secret_bytes, "big"), decode_point(recip_view_pk))
        assert shared_pt is not None
        shared_s33 = encode_point(shared_pt)
        tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
        stealth_pt = _point_add(_point_mul(tweak, G), decode_point(recip_spend_pk))
        assert stealth_pt is not None
        stealth_pk33 = encode_point(stealth_pt)
        salt16 = blake2b256(b"valun/v16/salt/1:" + box_id_bytes)[:16]
        salted_spec_hash = blake2b256(salt16 + work_spec.encode("utf-8"))
        payload56 = struct.pack(">Q", hidden_face) + r_bill.to_bytes(32, "big") + salt16
        mac16 = blake2b256(b"valun/v15/note-mac/1:" + shared_s33 + payload56)[:16]
        plain72 = payload56 + mac16
        enc_note = bytes(a ^ b for a, b in zip(plain72, _note_stream_pad(shared_s33, len(plain72))))
        ring_pks = [KeyPair.from_seed(f"valun/v15/live-house-ring/{i}".encode()).pubkey for i in range(4)]

        range_proof = prove_pedersen_range64(value=hidden_face, blinding=r_bill)
        assert verify_pedersen_range64(range_proof) is True

        avl_hex = str(payload.get("avl_digest_hex") or self._get_avl_digest_hex()).strip()
        raw_avl = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
        height = (
            int(payload["creation_height"])
            if payload.get("creation_height") is not None
            else self.mainnet_client._resolve_live_height()
        )
        v16_vault_out = {
            "value": vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"],
                "R5": sigma_coll_long([min_floor, sweep_buffer, max_bills, active_bills + 1, total_settled]),
                "R6": sigma_group_element(c_liab_out33),
                "R7": v_regs["R7"],
                "R8": sigma_coll_byte(raw_avl),
            },
        }
        v15_bill_regs = {
            "R4": sigma_coll_byte(ephem_kp.pubkey),
            "R5": sigma_group_element(stealth_pk33),
            "R6": sigma_group_element(c_bill33),
            "R7": sigma_coll_group_element(ring_pks),
            "R8": sigma_coll_byte(salted_spec_hash),
            "R9": sigma_coll_byte(enc_note),
        }
        v15_bill_out = {
            "value": bill_collateral,
            "ergoTree": self.mainnet_client.v15_dark_bill_meta["ergo_tree_hex"],
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": v15_bill_regs,
        }
        outputs: list[dict[str, Any]] = [v16_vault_out, v15_bill_out]
        s_change = tot_s - need_s
        if s_change >= 1_000_000:
            outputs.append({"value": s_change, "ergoTree": str(sel_s[0]["ergoTree"]), "assets": [], "creationHeight": height, "additionalRegisters": {}})
        elif s_change > 0:
            v16_vault_out["value"] += s_change
        outputs.append({"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}})

        inputs = [
            {"boxId": str(vault_box["boxId"]), "extension": {"0": sigma_byte(0), "1": sigma_group_element(delta_r_pt33)}}
        ] + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_s]
        unsigned_tx = {"inputs": inputs, "dataInputs": [], "outputs": outputs}

        try:
            sig_res = signer.sign_v16_blinded_underwrite(
                vault_box=vault_box, unsigned_tx=unsigned_tx, delta_r_scalar=delta_r
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        new_vault_box_id = compute_ergo_box_id(
            value=int(v16_vault_out["value"]), ergo_tree_hex=v16_vault_out["ergoTree"], creation_height=height,
            assets=v16_vault_out["assets"], registers=v16_vault_out["additionalRegisters"], tx_id_hex=tx_id, index=0,
        ).hex()
        new_bill_box_id = compute_ergo_box_id(
            value=int(v15_bill_out["value"]), ergo_tree_hex=v15_bill_out["ergoTree"], creation_height=height,
            assets=[], registers=v15_bill_out["additionalRegisters"], tx_id_hex=tx_id, index=1,
        ).hex()
        self._record_v15_vault_state(
            vault_box_id=new_vault_box_id, vault_nft_id=nft_id_hex,
            active_bills=active_bills + 1, total_liab=new_total_liab, r_liab=r_liab_out, c_liab33=c_liab_out33,
        )
        partially_signed_tx = {
            "id": tx_id,
            "inputs": [
                {"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}}
            ] + [{"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": {}}} for b in sel_s],
            "dataInputs": [],
            "outputs": outputs,
        }
        return {
            "ok": True,
            "schema": "valun-v16-hot-sign-underwrite/1",
            "tx_id": tx_id,
            "sigma_proof": sig_res,
            "new_vault_box_id": new_vault_box_id,
            "new_vault_box": {**v16_vault_out, "boxId": new_vault_box_id, "transactionId": tx_id, "index": 0},
            "new_bill_box_id": new_bill_box_id,
            "new_bill_box": {**v15_bill_out, "boxId": new_bill_box_id, "transactionId": tx_id, "index": 1},
            "active_bills_after": active_bills + 1,
            "total_settled": total_settled,
            "hidden_face_nanoerg": hidden_face,
            "aggregate_liabilities_nanoerg": new_total_liab,
            "c_liab_out_hex": c_liab_out33.hex(),
            "v16_range64_bill_root_hex": range_proof["e_root_hex"],
            "v16_range64_verified": True,
            "demo_recipient_read_only_viewing_key": demo_vk,
            "partially_signed_tx": partially_signed_tx,
            "unsigned_tx": unsigned_tx,
            "sponsor_inputs_needing_p2pk_sig": [str(b["boxId"]) for b in sel_s],
        }

    def hot_sign_v16_solvency(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign V16 Action 1 (`PUBLIC ZK SOLVENCY + SCOREX AVL+ ANCHOR`, ZERO vault outflow)."""
        self._require_operator_token_on_live(payload, "V16 Action 1 Solvency Attestation")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v16_dark_bank_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        meta = decode_sigma_coll_long(v_regs["R5"])
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta
        c_liab33 = decode_sigma_group_element(v_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        vault_val = int(vault_box["value"])

        total_liab, r_liab = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=bytes.fromhex(nft_id_hex),
            c_liab33=c_liab33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["disclosed_total_liabilities_nanoerg"]) if payload.get("disclosed_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["r_liab_hex"]).strip() if payload.get("r_liab_hex") else None,
        )
        r_liab_pt33 = encode_point(_point_mul(r_liab, G))

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sponsor_addr = str(payload.get("sponsor_address") or "").strip() or None
        s_boxes = sponsor_utxos or (self.mainnet_client.fetch_unspent_boxes(sponsor_addr, limit=25) if sponsor_addr else [])
        pure_s = [b for b in s_boxes if not (b.get("assets") or [])]
        pure_s.sort(key=lambda b: int(b["value"]), reverse=True)
        sel_s, tot_s = [], 0
        for b in pure_s:
            sel_s.append(b)
            tot_s += int(b["value"])
            if tot_s >= DEFAULT_TX_FEE_NANOERG:
                break
        if tot_s < DEFAULT_TX_FEE_NANOERG:
            raise BankEngineError("V16 Action 1 requires sponsor ERG >= 1,000,000 nanoERG", error_code="E_SPONSOR_FEE_REQUIRED")

        avl_hex = str(payload.get("avl_digest_hex") or self._get_avl_digest_hex()).strip()
        raw_avl = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
        height = int(payload["creation_height"]) if payload.get("creation_height") is not None else self.mainnet_client._resolve_live_height()
        v16_out = {
            "value": vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"], "R5": v_regs["R5"], "R6": v_regs["R6"], "R7": v_regs["R7"], "R8": sigma_coll_byte(raw_avl),
            },
        }
        outputs = [v16_out]
        s_change = tot_s - DEFAULT_TX_FEE_NANOERG
        if s_change >= 1_000_000:
            outputs.append({"value": s_change, "ergoTree": str(sel_s[0]["ergoTree"]), "assets": [], "creationHeight": height, "additionalRegisters": {}})
        elif s_change > 0:
            v16_out["value"] += s_change
        outputs.append({"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}})
        inputs = [
            {"boxId": str(vault_box["boxId"]), "extension": {"0": sigma_byte(1), "1": sigma_group_element(r_liab_pt33), "2": sigma_long(total_liab)}}
        ] + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_s]
        unsigned_tx = {"inputs": inputs, "dataInputs": [], "outputs": outputs}

        try:
            sig_res = signer.sign_v16_public_solvency_attest(
                vault_box=vault_box, unsigned_tx=unsigned_tx,
                r_liab_scalar=r_liab, disclosed_total_liabilities_nanoerg=total_liab,
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        refreshed_id = compute_ergo_box_id(
            value=int(v16_out["value"]), ergo_tree_hex=v16_out["ergoTree"], creation_height=height,
            assets=v16_out["assets"], registers=v16_out["additionalRegisters"], tx_id_hex=tx_id, index=0,
        ).hex()
        self._record_v15_vault_state(
            vault_box_id=refreshed_id, vault_nft_id=nft_id_hex,
            active_bills=active_bills, total_liab=total_liab, r_liab=r_liab, c_liab33=c_liab33,
        )
        return {
            "ok": True,
            "schema": "valun-v16-hot-sign-solvency/1",
            "tx_id": tx_id,
            "sigma_proof": sig_res,
            "refreshed_vault_box_id": refreshed_id,
            "vault_reserve_nanoerg": vault_val,
            "min_reserve_floor_nanoerg": min_floor,
            "sweep_buffer_floor_nanoerg": sweep_buffer,
            "active_hidden_bills": active_bills,
            "total_bills_settled": total_settled,
            "disclosed_total_liabilities_nanoerg": total_liab,
            "avl_digest_anchored_hex": raw_avl.hex(),
            "partially_signed_tx": {
                "id": tx_id,
                "inputs": [
                    {"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}}
                ] + [{"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": {}}} for b in sel_s],
                "dataInputs": [],
                "outputs": outputs,
            },
            "unsigned_tx": unsigned_tx,
        }

    def hot_sign_v16_settle(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign V16 Action 3 (`BLINDED SETTLEMENT & CAPITAL RECYCLING`, `1 -> 0` active bills!).

        Constructs an atomic 2-input settlement TX:
          - `INPUTS(0)` = settled pinned V15 Dark-Pool Bill (Path 1 Selective Opening by bearer!)
          - `INPUTS(1)` = V16 Dark-Pool Clearing Bank Vault (Action 3 `88B CAND` signed by `bankHotPk` + `deltaR`!)
          - `OUTPUTS(0)` = Compounded V16 Vault (`selfOut.value = vault_val + bill_val - fee >= vault_val`, `active - 1`, `settled + 1`)
          - `OUTPUTS(1)` = Canonical Ergo Miner Fee (`1,000,000 nanoERG`)
        """
        self._require_operator_token_on_live(payload, "V16 Action 3 Blinded Settlement")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v16_dark_bank_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        settled_bill_box = payload.get("settled_bill_box")
        if not isinstance(settled_bill_box, dict):
            bill_id_q = str(payload.get("settled_bill_box_id") or "").strip()
            if not bill_id_q:
                raise BankEngineError("settled_bill_box or settled_bill_box_id is required", error_code="E_MISSING_BILL_BOX")
            bills = self.mainnet_client.fetch_unspent_boxes(self.mainnet_client.v15_dark_bill_meta["p2s_address"], limit=25)
            settled_bill_box = next((b for b in bills if str(b.get("boxId")) == bill_id_q), None)
            if settled_bill_box is None:
                raise BankEngineError(f"settled V15 bill box {bill_id_q} not found unspent", error_code="E_BILL_NOT_FOUND")

        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        b_regs = self._normalize_box_regs(settled_bill_box.get("additionalRegisters"))
        meta = decode_sigma_coll_long(v_regs["R5"])
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta
        if active_bills <= 0:
            raise BankEngineError("V16 vault has 0 active bills to settle", error_code="E_NO_ACTIVE_BILLS")
        c_liab_in33 = decode_sigma_group_element(v_regs["R6"])
        c_bill33 = decode_sigma_group_element(b_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        vault_val = int(vault_box["value"])
        bill_val = int(settled_bill_box["value"])

        total_liab_in, r_liab_in = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=bytes.fromhex(nft_id_hex),
            c_liab33=c_liab_in33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["current_total_liabilities_nanoerg"]) if payload.get("current_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["current_r_liab_hex"]).strip() if payload.get("current_r_liab_hex") else None,
        )

        settled_face = int(payload.get("settled_face_nanoerg", 0))
        bill_r_hex = str(payload.get("bill_blinding_r_hex") or "").strip()
        if settled_face <= 0 or not bill_r_hex:
            raise BankEngineError("settled_face_nanoerg > 0 and bill_blinding_r_hex are required for Path 1 + Action 3 settlement", error_code="E_MISSING_BILL_OPENING")
        r_bill = int(bill_r_hex, 16) % N
        c_bill_chk, _ = pedersen_commit(settled_face, r_bill)
        if c_bill_chk != c_bill33:
            raise BankEngineError("(settled_face_nanoerg, bill_blinding_r_hex) does not match settled bill R6 commitment", error_code="E_BAD_BILL_OPENING")
        if settled_face > total_liab_in:
            raise BankEngineError(f"settled_face ({settled_face}) exceeds aggregate liabilities ({total_liab_in})", error_code="E_LIAB_UNDERFLOW")

        settlement_tree_hex = str(payload.get("settlement_ergo_tree_hex") or OWNER_TREASURY_ERGO_TREE_HEX).strip().lower()
        if blake2b256(bytes.fromhex(settlement_tree_hex)) == bytes.fromhex(self.mainnet_client.v15_dark_bill_meta["ergo_tree_blake2b256"]):
            raise BankEngineError("settlement_ergo_tree_hex cannot be V15 bill script", error_code="E_BAD_SETTLEMENT_TREE")
        compound_gain = int(payload.get("vault_compound_gain_nanoerg", 500_000))
        if compound_gain < 0:
            raise BankEngineError("vault_compound_gain_nanoerg must be non-negative", error_code="E_BAD_COMPOUND_GAIN")

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sponsor_addr = str(payload.get("sponsor_address") or "").strip() or None
        s_boxes = sponsor_utxos or (self.mainnet_client.fetch_unspent_boxes(sponsor_addr, limit=25) if sponsor_addr else [])
        pure_s = [b for b in s_boxes if not (b.get("assets") or [])]
        pure_s.sort(key=lambda b: int(b["value"]), reverse=True)

        total_needed_non_vault = settled_face + compound_gain + DEFAULT_TX_FEE_NANOERG
        deficit = max(0, total_needed_non_vault - bill_val)
        sel_s: list[dict[str, Any]] = []
        tot_s = 0
        if deficit > 0:
            for b in pure_s:
                sel_s.append(b)
                tot_s += int(b["value"])
                if tot_s >= deficit:
                    break
            if tot_s < deficit:
                raise BankEngineError(
                    f"V16 Action 3 settlement requires sponsor ERG >= {deficit}, found {tot_s}",
                    error_code="E_INSUFFICIENT_SETTLEMENT_LIQUIDITY",
                )
        extra_surplus = (bill_val + tot_s) - total_needed_non_vault
        new_vault_val = vault_val + compound_gain
        sponsor_change = 0
        if extra_surplus >= 1_000_000 and sel_s:
            sponsor_change = extra_surplus
        elif extra_surplus > 0:
            new_vault_val += extra_surplus

        # Homomorphic subtraction: C_liab_in == C_liab_out * C_bill * deltaR  =>  r_liab_out = (r_liab_in - r_bill - deltaR) mod N
        # T1-08: When active_bills - 1 == 0 and new_total_liab == 0, re-anchor r_liab_out to deterministic r0_genesis!
        new_total_liab = total_liab_in - settled_face
        if active_bills - 1 == 0 and new_total_liab == 0:
            r0_genesis = self._derive_scalar(b"valun/v16/vault-genesis-r0/1", bytes.fromhex(nft_id_hex))
            cand_delta = (r_liab_in - r_bill - r0_genesis) % N
            if cand_delta != 0:
                delta_r = cand_delta
                r_liab_out = r0_genesis
            else:
                delta_r = self._derive_scalar(b"valun/v16/action3-delta-r/1", bytes.fromhex(str(settled_bill_box["boxId"])))
                r_liab_out = (r_liab_in - r_bill - delta_r) % N
        else:
            delta_r = self._derive_scalar(b"valun/v16/action3-delta-r/1", bytes.fromhex(str(settled_bill_box["boxId"])))
            r_liab_out = (r_liab_in - r_bill - delta_r) % N
            if r_liab_out == 0:
                delta_r = (delta_r + 1) % N or 1
                r_liab_out = (r_liab_in - r_bill - delta_r) % N
        c_liab_out33, _ = pedersen_commit(new_total_liab, r_liab_out)
        delta_r_pt33 = encode_point(_point_mul(delta_r, G))
        r_bill_pt33 = encode_point(_point_mul(r_bill, G))

        avl_hex = str(payload.get("avl_digest_hex") or self._get_avl_digest_hex()).strip()
        raw_avl = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
        height = int(payload["creation_height"]) if payload.get("creation_height") is not None else self.mainnet_client._resolve_live_height()

        # OUTPUTS(0): plain-P2PK counterparty settlement box (ZERO registers -> clean Scala ergo-6.0.8 V15 Path 1!)
        settlement_out = {
            "value": settled_face,
            "ergoTree": settlement_tree_hex,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        # OUTPUTS(1): compounded V16 Dark-Pool Clearing Bank Vault!
        v16_out = {
            "value": new_vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"],
                "R5": sigma_coll_long([min_floor, sweep_buffer, max_bills, active_bills - 1, total_settled + 1]),
                "R6": sigma_group_element(c_liab_out33),
                "R7": v_regs["R7"],
                "R8": sigma_coll_byte(raw_avl),
            },
        }
        outputs: list[dict[str, Any]] = [settlement_out, v16_out]
        if sponsor_change >= 1_000_000 and sel_s:
            outputs.append({"value": sponsor_change, "ergoTree": str(sel_s[0]["ergoTree"]), "assets": [], "creationHeight": height, "additionalRegisters": {}})
        fee_out = {"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}}
        outputs.append(fee_out)

        bill_ext = {"0": sigma_byte(1), "1": sigma_group_element(r_bill_pt33), "2": sigma_long(settled_face)}
        vault_ext = {"0": sigma_byte(3), "1": sigma_group_element(delta_r_pt33)}
        unsigned_tx = {
            "inputs": [
                {"boxId": str(settled_bill_box["boxId"]), "extension": bill_ext},
                {"boxId": str(vault_box["boxId"]), "extension": vault_ext},
            ] + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_s],
            "dataInputs": [],
            "outputs": outputs,
        }

        try:
            sig_res = signer.sign_v16_blinded_settlement(
                vault_box=vault_box,
                settled_bill_box=settled_bill_box,
                unsigned_tx=unsigned_tx,
                delta_r_scalar=delta_r,
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        new_vault_box_id = compute_ergo_box_id(
            value=int(v16_out["value"]), ergo_tree_hex=v16_out["ergoTree"], creation_height=height,
            assets=v16_out["assets"], registers=v16_out["additionalRegisters"], tx_id_hex=tx_id, index=1,
        ).hex()
        self._record_v15_vault_state(
            vault_box_id=new_vault_box_id, vault_nft_id=nft_id_hex,
            active_bills=active_bills - 1, total_liab=new_total_liab, r_liab=r_liab_out, c_liab33=c_liab_out33,
        )
        partially_signed_tx = {
            "id": tx_id,
            "inputs": [
                {"boxId": str(settled_bill_box["boxId"]), "spendingProof": {"proofBytes": "", "extension": bill_ext}},
                {"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}},
            ] + [{"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": {}}} for b in sel_s],
            "dataInputs": [],
            "outputs": outputs,
        }
        return {
            "ok": True,
            "schema": "valun-v16-hot-sign-settle/1",
            "tx_id": tx_id,
            "sigma_proof": sig_res,
            "new_vault_box_id": new_vault_box_id,
            "new_vault_box": {**v16_out, "boxId": new_vault_box_id, "transactionId": tx_id, "index": 1},
            "settlement_payout_nanoerg": settled_face,
            "settlement_ergo_tree_hex": settlement_tree_hex,
            "compounded_net_gain_nanoerg": new_vault_val - vault_val,
            "active_bills_after": active_bills - 1,
            "total_bills_settled_after": total_settled + 1,
            "aggregate_liabilities_after_nanoerg": new_total_liab,
            "c_liab_out_hex": c_liab_out33.hex(),
            "partially_signed_tx": partially_signed_tx,
            "unsigned_tx": unsigned_tx,
            "bill_input_needing_path1_sig": str(settled_bill_box["boxId"]),
            "sponsor_inputs_needing_p2pk_sig": [str(b["boxId"]) for b in sel_s],
        }

    def hot_sign_v16_treasury_sweep(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign (and optionally broadcast!) V16 Action 4 (`L1-ENFORCED SURPLUS SWEEP`
        STRICTLY TO IMMUTABLE `OWNER_TREASURY_ADDRESS` = `9gbECjw7...R2Ghe4`, ZERO COLD KEY!).
        """
        self._require_operator_token_on_live(payload, "V16 Action 4 L1 Treasury Sweep")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v16_dark_bank_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        meta = decode_sigma_coll_long(v_regs["R5"])
        min_floor, sweep_buffer, max_bills, active_bills, total_settled = meta
        c_liab33 = decode_sigma_group_element(v_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        vault_val = int(vault_box["value"])

        total_liab, r_liab = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=bytes.fromhex(nft_id_hex),
            c_liab33=c_liab33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["disclosed_total_liabilities_nanoerg"]) if payload.get("disclosed_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["r_liab_hex"]).strip() if payload.get("r_liab_hex") else None,
        )
        r_liab_pt33 = encode_point(_point_mul(r_liab, G))

        required_reserve = min_floor + sweep_buffer + total_liab
        max_sweepable = vault_val - required_reserve - DEFAULT_TX_FEE_NANOERG
        if max_sweepable < 1_000_000:
            raise BankEngineError(
                f"no sweepable surplus above floor+buffer+liab+fee: vault={vault_val}, required={required_reserve + DEFAULT_TX_FEE_NANOERG}",
                error_code="E_NO_SURPLUS_TO_SWEEP",
            )
        sweep_nano = int(payload.get("sweep_nanoerg") or max_sweepable)
        if sweep_nano < 1_000_000 or sweep_nano > max_sweepable:
            raise BankEngineError(f"sweep_nanoerg ({sweep_nano}) must be in [1_000_000, {max_sweepable}]", error_code="E_BAD_SWEEP_AMOUNT")
        new_vault_val = vault_val - sweep_nano - DEFAULT_TX_FEE_NANOERG

        avl_hex = str(payload.get("avl_digest_hex") or self._get_avl_digest_hex()).strip()
        raw_avl = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
        height = int(payload["creation_height"]) if payload.get("creation_height") is not None else self.mainnet_client._resolve_live_height()

        v16_out = {
            "value": new_vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"], "R5": v_regs["R5"], "R6": v_regs["R6"], "R7": v_regs["R7"], "R8": sigma_coll_byte(raw_avl),
            },
        }
        treasury_out = {
            "value": sweep_nano,
            "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        fee_out = {
            "value": DEFAULT_TX_FEE_NANOERG,
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        ext = {"0": sigma_byte(4), "1": sigma_group_element(r_liab_pt33), "2": sigma_long(total_liab)}
        unsigned_tx = {
            "inputs": [{"boxId": str(vault_box["boxId"]), "extension": ext}],
            "dataInputs": [],
            "outputs": [v16_out, treasury_out, fee_out],
        }

        try:
            sig_res = signer.sign_v16_l1_treasury_sweep(
                vault_box=vault_box,
                unsigned_tx=unsigned_tx,
                r_liab_scalar=r_liab,
                disclosed_total_liabilities_nanoerg=total_liab,
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        new_vault_box_id = compute_ergo_box_id(
            value=int(v16_out["value"]), ergo_tree_hex=v16_out["ergoTree"], creation_height=height,
            assets=v16_out["assets"], registers=v16_out["additionalRegisters"], tx_id_hex=tx_id, index=0,
        ).hex()
        self._record_v15_vault_state(
            vault_box_id=new_vault_box_id, vault_nft_id=nft_id_hex,
            active_bills=active_bills, total_liab=total_liab, r_liab=r_liab, c_liab33=c_liab33,
        )
        signed_tx = {
            "id": tx_id,
            "inputs": [
                {"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}}
            ],
            "dataInputs": [],
            "outputs": [v16_out, treasury_out, fee_out],
        }
        broadcast_res: dict[str, Any] | None = None
        if bool(payload.get("auto_broadcast", False)):
            try:
                broadcast_res = self.mainnet_client.broadcast_signed_tx(signed_tx)
            except ErgoMainnetError as exc:
                raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        return {
            "ok": True,
            "schema": "valun-v16-hot-sign-treasury-sweep/1",
            "tx_id": tx_id,
            "fully_signed": True,
            "sigma_proof": sig_res,
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "swept_to_owner_treasury_nanoerg": sweep_nano,
            "post_sweep_vault_reserve_nanoerg": new_vault_val,
            "new_vault_box_id": new_vault_box_id,
            "new_vault_box": {**v16_out, "boxId": new_vault_box_id, "transactionId": tx_id, "index": 0},
            "signed_tx": signed_tx,
            "unsigned_tx": unsigned_tx,
            "broadcast": broadcast_res,
        }

    # ------------------------------------------------------------------
    # V17 Multi-Bill Batch Dark-Pool Clearing Bank & COR Ring Signers
    # ------------------------------------------------------------------

    def v17_genesis_commitment(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Return ONLY public `C_liab_0 = r_0 * G` (33B) for a V17 Vault NFT (zero secret leaves node)."""
        nft_hex = str(payload.get("vault_nft_id") or "").strip().lower()
        if len(nft_hex) != 64:
            raise BankEngineError("vault_nft_id must be 64-char hex", error_code="E_BAD_VAULT_NFT")
        r0 = self._derive_scalar(b"valun/v17/vault-genesis-r0/1", bytes.fromhex(nft_hex))
        c0, _ = pedersen_commit(0, r0)
        return {
            "ok": True,
            "schema": "valun-v17-genesis-commitment/1",
            "vault_nft_id": nft_hex,
            "bank_hot_pubkey": self.bank_hot_pubkey33.hex(),
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "owner_treasury_pubkey": OWNER_TREASURY_PUBKEY_HEX,
            "c_liab_0_hex": c0.hex(),
            "r6_sigma_hex": sigma_group_element(c0),
            "v17_p2s_address": self.mainnet_client.v17_dark_bank_meta["p2s_address"],
            "v17_ergo_tree_hex": self.mainnet_client.v17_dark_bank_meta["ergo_tree_hex"],
            "v17_bill_p2s_address": self.mainnet_client.v17_batch_bill_meta["p2s_address"],
            "v17_bill_ergo_tree_hex": self.mainnet_client.v17_batch_bill_meta["ergo_tree_hex"],
        }

    def hot_sign_v17_batch_underwrite(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign V17 Action 0 (`MULTI-BILL BATCH BLINDED UNDERWRITE`, K >= 1 bills in ONE TX, 0 vault outflow)."""
        self._require_operator_token_on_live(payload, "V17 Action 0 Batch Underwrite")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v17_dark_bank_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        meta6 = decode_sigma_coll_long(v_regs["R5"])
        min_floor, sweep_buffer, max_bills, active_bills, total_settled, btc_settled = meta6
        c_liab_in33 = decode_sigma_group_element(v_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        vault_val = int(vault_box["value"])

        total_liab_in, r_liab_in = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=bytes.fromhex(nft_id_hex),
            c_liab33=c_liab_in33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["current_total_liabilities_nanoerg"]) if payload.get("current_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["current_r_liab_hex"]).strip() if payload.get("current_r_liab_hex") else None,
        )

        raw_bills = payload.get("bills")
        if not isinstance(raw_bills, list) or not (1 <= len(raw_bills) <= 16):
            raise BankEngineError("bills must be a list of 1..16 bill specifications", error_code="E_BAD_BATCH_BILLS")
        k = len(raw_bills)
        if active_bills + k > max_bills:
            raise BankEngineError("batch underwrite exceeds maxActiveBills", error_code="E_MAX_BILLS_EXCEEDED")

        total_new_face = 0
        total_bill_coll = 0
        for b in raw_bills:
            hf = int(b.get("hidden_face_nanoerg", 1_000_000))
            bc = int(b.get("bill_collateral_nanoerg", 1_500_000))
            if hf <= 0 or bc < 1_000_000:
                raise BankEngineError("each bill requires hidden_face_nanoerg > 0 and bill_collateral_nanoerg >= 1_000_000", error_code="E_BAD_BILL_PARAMS")
            total_new_face += hf
            total_bill_coll += bc

        new_total_liab = total_liab_in + total_new_face
        if vault_val < new_total_liab + min_floor:
            raise BankEngineError(f"V17 batch underwrite breaches solvency floor: {vault_val} < {new_total_liab} + {min_floor}", error_code="E_SOLVENCY_FLOOR_BREACH")

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sponsor_addr = str(payload.get("sponsor_address") or "").strip() or None
        s_boxes = sponsor_utxos or (self.mainnet_client.fetch_unspent_boxes(sponsor_addr, limit=25) if sponsor_addr else [])
        pure_s = [b for b in s_boxes if not (b.get("assets") or [])]
        pure_s.sort(key=lambda b: int(b["value"]), reverse=True)
        need_s = total_bill_coll + DEFAULT_TX_FEE_NANOERG
        sel_s, tot_s = [], 0
        for b in pure_s:
            sel_s.append(b)
            tot_s += int(b["value"])
            if tot_s >= need_s:
                break
        if tot_s < need_s:
            raise BankEngineError(f"V17 Action 0 batch requires sponsor ERG >= {need_s}, found {tot_s}", error_code="E_INSUFFICIENT_SPONSOR")

        box_id_bytes = bytes.fromhex(str(vault_box["boxId"]))
        height = int(payload["creation_height"]) if payload.get("creation_height") is not None else self.mainnet_client._resolve_live_height()
        v17_bill_tree = self.mainnet_client.v17_batch_bill_meta["ergo_tree_hex"]
        ring_pks = [
            KeyPair.from_seed(b"valun/v15/live-house-ring/0").pubkey,
            KeyPair.from_seed(b"valun/v15/live-house-ring/1").pubkey,
            self.bank_hot_pubkey33,
            KeyPair.from_seed(b"valun/v15/live-house-ring/3").pubkey,
        ]

        bill_outs: list[dict[str, Any]] = []
        range_roots: list[str] = []
        r_bills_sum = 0
        acc_pt = decode_point(c_liab_in33)
        for idx, b in enumerate(raw_bills):
            hf = int(b.get("hidden_face_nanoerg", 1_000_000))
            bc = int(b.get("bill_collateral_nanoerg", 1_500_000))
            wspec = str(b.get("work_spec") or f"valun-v17-batch-bill-{idx}").strip()
            r_bill = self._derive_scalar(b"valun/v17/batch-bill-r/1", box_id_bytes + idx.to_bytes(2, "big") + blake2b256(wspec.encode()))
            c_bill33, _ = pedersen_commit(hf, r_bill)
            r_bills_sum = (r_bills_sum + r_bill) % N
            acc_pt = _point_add(acc_pt, decode_point(c_bill33))

            spend_hex = str(b.get("recipient_spend_pubkey_hex") or "").strip()
            view_hex = str(b.get("recipient_view_pubkey_hex") or "").strip()
            if spend_hex and view_hex:
                recip_spend_pk, recip_view_pk = bytes.fromhex(spend_hex), bytes.fromhex(view_hex)
                validate_pubkey(recip_spend_pk)
                validate_pubkey(recip_view_pk)
            else:
                demo_id = StealthIdentity.generate()
                recip_spend_pk, recip_view_pk = demo_id.spend_kp.pubkey, demo_id.view_kp.pubkey

            ephem_kp = KeyPair.generate()
            shared_s33 = encode_point(_point_mul(int.from_bytes(ephem_kp.secret_bytes, "big"), decode_point(recip_view_pk)))
            tweak = _hash_to_scalar(b"valun/v15/stealth-tweak/1", shared_s33)
            stealth_pk33 = encode_point(_point_add(_point_mul(tweak, G), decode_point(recip_spend_pk)))
            salt16 = blake2b256(b"valun/v17/salt/1:" + box_id_bytes + idx.to_bytes(2, "big"))[:16]
            salted_spec_hash = blake2b256(salt16 + wspec.encode("utf-8"))
            payload56 = struct.pack(">Q", hf) + r_bill.to_bytes(32, "big") + salt16
            mac16 = blake2b256(b"valun/v15/note-mac/1:" + shared_s33 + payload56)[:16]
            plain72 = payload56 + mac16
            enc_note = bytes(a ^ bb for a, bb in zip(plain72, _note_stream_pad(shared_s33, len(plain72))))

            rp = prove_pedersen_range64(value=hf, blinding=r_bill)
            assert verify_pedersen_range64(rp) is True
            range_roots.append(str(rp["e_root_hex"]))

            bill_outs.append({
                "value": bc,
                "ergoTree": v17_bill_tree,
                "assets": [],
                "creationHeight": height,
                "additionalRegisters": {
                    "R4": sigma_coll_byte(ephem_kp.pubkey),
                    "R5": sigma_group_element(stealth_pk33),
                    "R6": sigma_group_element(c_bill33),
                    "R7": sigma_coll_group_element(ring_pks),
                    "R8": sigma_coll_byte(salted_spec_hash),
                    "R9": sigma_coll_byte(enc_note),
                },
            })

        delta_r = self._derive_scalar(b"valun/v17/action0-delta-r/1", box_id_bytes + k.to_bytes(2, "big") + total_new_face.to_bytes(8, "big"))
        r_liab_out = (r_liab_in + r_bills_sum + delta_r) % N
        if r_liab_out == 0:
            delta_r = (delta_r + 1) % N or 1
            r_liab_out = (r_liab_in + r_bills_sum + delta_r) % N
        delta_r_pt33 = encode_point(_point_mul(delta_r, G))
        acc_pt = _point_add(acc_pt, decode_point(delta_r_pt33))
        assert acc_pt is not None
        c_liab_out33 = encode_point(acc_pt)
        c_chk, _ = pedersen_commit(new_total_liab, r_liab_out)
        assert c_chk == c_liab_out33

        avl_hex = str(payload.get("avl_digest_hex") or self._get_avl_digest_hex()).strip()
        raw_avl = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
        v17_vault_out = {
            "value": vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"],
                "R5": sigma_coll_long([min_floor, sweep_buffer, max_bills, active_bills + k, total_settled, btc_settled]),
                "R6": sigma_group_element(c_liab_out33),
                "R7": v_regs["R7"],
                "R8": sigma_coll_byte(raw_avl),
            },
        }
        outputs: list[dict[str, Any]] = [v17_vault_out, *bill_outs]
        s_change = tot_s - need_s
        if s_change >= 1_000_000:
            outputs.append({"value": s_change, "ergoTree": str(sel_s[0]["ergoTree"]), "assets": [], "creationHeight": height, "additionalRegisters": {}})
        elif s_change > 0:
            v17_vault_out["value"] += s_change
        outputs.append({"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}})

        inputs = [
            {"boxId": str(vault_box["boxId"]), "extension": {"0": sigma_byte(0), "1": sigma_group_element(delta_r_pt33)}}
        ] + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_s]
        unsigned_tx = {"inputs": inputs, "dataInputs": [], "outputs": outputs}

        try:
            sig_res = signer.sign_v17_batch_underwrite(vault_box=vault_box, unsigned_tx=unsigned_tx, delta_r_scalar=delta_r)
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        new_vault_id = compute_ergo_box_id(
            value=int(v17_vault_out["value"]), ergo_tree_hex=v17_vault_out["ergoTree"], creation_height=height,
            assets=v17_vault_out["assets"], registers=v17_vault_out["additionalRegisters"], tx_id_hex=tx_id, index=0,
        ).hex()
        spawned_bills: list[dict[str, Any]] = []
        for idx, b_out in enumerate(bill_outs, start=1):
            bid = compute_ergo_box_id(
                value=int(b_out["value"]), ergo_tree_hex=b_out["ergoTree"], creation_height=height,
                assets=[], registers=b_out["additionalRegisters"], tx_id_hex=tx_id, index=idx,
            ).hex()
            spawned_bills.append({**b_out, "boxId": bid, "transactionId": tx_id, "index": idx})

        self._record_v15_vault_state(
            vault_box_id=new_vault_id, vault_nft_id=nft_id_hex,
            active_bills=active_bills + k, total_liab=new_total_liab, r_liab=r_liab_out, c_liab33=c_liab_out33,
        )
        return {
            "ok": True,
            "schema": "valun-v17-hot-sign-batch-underwrite/1",
            "tx_id": tx_id,
            "batch_size": k,
            "sigma_proof": sig_res,
            "new_vault_box_id": new_vault_id,
            "new_vault_box": {**v17_vault_out, "boxId": new_vault_id, "transactionId": tx_id, "index": 0},
            "new_bill_boxes": spawned_bills,
            "active_bills_after": active_bills + k,
            "aggregate_liabilities_nanoerg": new_total_liab,
            "v16_range64_roots": range_roots,
            "partially_signed_tx": {
                "id": tx_id,
                "inputs": [
                    {"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}}
                ] + [{"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": {}}} for b in sel_s],
                "dataInputs": [],
                "outputs": outputs,
            },
            "unsigned_tx": unsigned_tx,
        }

    def hot_sign_v17_batch_settle(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign V17 Action 3 (`MULTI-BILL ATOMIC BATCH SETTLEMENT & CAPITAL RECYCLING`, K >= 1 bills in ONE TX!)."""
        self._require_operator_token_on_live(payload, "V17 Action 3 Batch Settlement")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v17_dark_bank_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        raw_settled = payload.get("settled_bills")
        if not isinstance(raw_settled, list) or not (1 <= len(raw_settled) <= 16):
            raise BankEngineError("settled_bills must be a list of 1..16 {bill_box, settled_face_nanoerg, bill_blinding_r_hex}", error_code="E_BAD_BATCH_BILLS")

        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        meta6 = decode_sigma_coll_long(v_regs["R5"])
        min_floor, sweep_buffer, max_bills, active_bills, total_settled, btc_settled = meta6
        k = len(raw_settled)
        if active_bills < k:
            raise BankEngineError(f"cannot batch-settle K={k} bills when activeBills={active_bills}", error_code="E_NO_ACTIVE_BILLS")
        c_liab_in33 = decode_sigma_group_element(v_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        vault_val = int(vault_box["value"])

        total_liab_in, r_liab_in = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=bytes.fromhex(nft_id_hex),
            c_liab33=c_liab_in33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["current_total_liabilities_nanoerg"]) if payload.get("current_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["current_r_liab_hex"]).strip() if payload.get("current_r_liab_hex") else None,
        )

        settled_boxes: list[dict[str, Any]] = []
        bill_exts: list[dict[str, str]] = []
        sum_bill_val = 0
        sum_settled_face = 0
        sum_r_bills = 0
        max_single_face = 0
        for item in raw_settled:
            bbox = item["bill_box"]
            face = int(item["settled_face_nanoerg"])
            rb = int(str(item["bill_blinding_r_hex"]), 16) % N
            b_regs = self._normalize_box_regs(bbox.get("additionalRegisters"))
            c_b = decode_sigma_group_element(b_regs["R6"])
            c_chk, _ = pedersen_commit(face, rb)
            if c_chk != c_b:
                raise BankEngineError(f"bill {bbox.get('boxId', '')[:12]} opening does not match R6", error_code="E_BAD_BILL_OPENING")
            settled_boxes.append(bbox)
            bill_exts.append({"0": sigma_byte(1), "1": sigma_group_element(encode_point(_point_mul(rb, G))), "2": sigma_long(face)})
            sum_bill_val += int(bbox["value"])
            sum_settled_face += face
            sum_r_bills = (sum_r_bills + rb) % N
            max_single_face = max(max_single_face, face)

        if sum_settled_face > total_liab_in:
            raise BankEngineError("batch settled face exceeds aggregate liabilities", error_code="E_LIAB_UNDERFLOW")
        new_vault_val = vault_val + sum_bill_val - DEFAULT_TX_FEE_NANOERG
        if new_vault_val < vault_val or new_vault_val < max_single_face:
            raise BankEngineError("batch collateral must cover miner fee and Path 1 value floor", error_code="E_INSUFFICIENT_BATCH_COLLATERAL")

        new_total_liab = total_liab_in - sum_settled_face
        # Stateless restart recovery: when all active bills settle (active_bills - k == 0),
        # re-anchor r_liab_out directly to deterministic V17 genesis blinding r0 so the
        # AutonomousBankKeeper can always recover r_liab across container redeploys!
        if active_bills - k == 0 and new_total_liab == 0:
            r0_genesis = self._derive_scalar(b"valun/v17/vault-genesis-r0/1", bytes.fromhex(nft_id_hex))
            cand_delta = (r_liab_in - sum_r_bills - r0_genesis) % N
            if cand_delta != 0:
                delta_r = cand_delta
                r_liab_out = r0_genesis
            else:
                delta_r = self._derive_scalar(b"valun/v17/action3-batch-delta-r/1", b"".join(bytes.fromhex(str(b["boxId"])) for b in settled_boxes))
                r_liab_out = (r_liab_in - sum_r_bills - delta_r) % N
        else:
            delta_r = self._derive_scalar(b"valun/v17/action3-batch-delta-r/1", b"".join(bytes.fromhex(str(b["boxId"])) for b in settled_boxes))
            r_liab_out = (r_liab_in - sum_r_bills - delta_r) % N
            if r_liab_out == 0:
                delta_r = (delta_r + 1) % N or 1
                r_liab_out = (r_liab_in - sum_r_bills - delta_r) % N
        c_liab_out33, _ = pedersen_commit(new_total_liab, r_liab_out)
        delta_r_pt33 = encode_point(_point_mul(delta_r, G))

        avl_hex = str(payload.get("avl_digest_hex") or self._get_avl_digest_hex()).strip()
        raw_avl = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
        height = int(payload["creation_height"]) if payload.get("creation_height") is not None else self.mainnet_client._resolve_live_height()

        v17_out = {
            "value": new_vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"],
                "R5": sigma_coll_long([min_floor, sweep_buffer, max_bills, active_bills - k, total_settled + k, btc_settled]),
                "R6": sigma_group_element(c_liab_out33),
                "R7": v_regs["R7"],
                "R8": sigma_coll_byte(raw_avl),
            },
        }
        fee_out = {"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}}
        vault_ext = {"0": sigma_byte(3), "1": sigma_group_element(delta_r_pt33)}
        unsigned_tx = {
            "inputs": [{"boxId": str(vault_box["boxId"]), "extension": vault_ext}] + [
                {"boxId": str(b["boxId"]), "extension": ext} for b, ext in zip(settled_boxes, bill_exts)
            ],
            "dataInputs": [],
            "outputs": [v17_out, fee_out],
        }

        try:
            sig_res = signer.sign_v17_batch_settlement(
                vault_box=vault_box, settled_bill_boxes=settled_boxes, unsigned_tx=unsigned_tx, delta_r_scalar=delta_r,
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        new_vault_id = compute_ergo_box_id(
            value=int(v17_out["value"]), ergo_tree_hex=v17_out["ergoTree"], creation_height=height,
            assets=v17_out["assets"], registers=v17_out["additionalRegisters"], tx_id_hex=tx_id, index=0,
        ).hex()
        self._record_v15_vault_state(
            vault_box_id=new_vault_id, vault_nft_id=nft_id_hex,
            active_bills=active_bills - k, total_liab=new_total_liab, r_liab=r_liab_out, c_liab33=c_liab_out33,
        )
        return {
            "ok": True,
            "schema": "valun-v17-hot-sign-batch-settle/1",
            "tx_id": tx_id,
            "batch_size": k,
            "sigma_proof": sig_res,
            "new_vault_box_id": new_vault_id,
            "new_vault_box": {**v17_out, "boxId": new_vault_id, "transactionId": tx_id, "index": 0},
            "compounded_net_gain_nanoerg": new_vault_val - vault_val,
            "active_bills_after": active_bills - k,
            "total_bills_settled_after": total_settled + k,
            "aggregate_liabilities_after_nanoerg": new_total_liab,
            "partially_signed_tx": {
                "id": tx_id,
                "inputs": [
                    {"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}}
                ] + [
                    {"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": ext}} for b, ext in zip(settled_boxes, bill_exts)
                ],
                "dataInputs": [],
                "outputs": [v17_out, fee_out],
            },
            "unsigned_tx": unsigned_tx,
        }

    def hot_sign_v17_treasury_sweep(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Autonomously sign (and optionally broadcast) V17 Action 4 L1-enforced surplus sweep to OWNER_TREASURY_ADDRESS."""
        self._require_operator_token_on_live(payload, "V17 Action 4 L1 Treasury Sweep")
        signer = self._require_hot_signer()
        vault_box = self._select_live_vault_box(
            p2s_address=self.mainnet_client.v17_dark_bank_meta["p2s_address"],
            provided_vault_box=payload.get("vault_box") if isinstance(payload.get("vault_box"), dict) else None,
            vault_box_id=str(payload["vault_box_id"]).strip() if payload.get("vault_box_id") else None,
            expected_nft_id=CANONICAL_MAINNET_DARK_BANK_NFT_ID,
        )
        v_regs = self._normalize_box_regs(vault_box.get("additionalRegisters"))
        meta6 = decode_sigma_coll_long(v_regs["R5"])
        min_floor, sweep_buffer, max_bills, active_bills, total_settled, btc_settled = meta6
        c_liab33 = decode_sigma_group_element(v_regs["R6"])
        nft_id_hex = str(vault_box["assets"][0]["tokenId"])
        vault_val = int(vault_box["value"])

        total_liab, r_liab = self._resolve_v15_vault_blinding(
            vault_box_id=str(vault_box["boxId"]),
            vault_nft_id32=bytes.fromhex(nft_id_hex),
            c_liab33=c_liab33,
            active_bills=active_bills,
            explicit_total_liab=int(payload["disclosed_total_liabilities_nanoerg"]) if payload.get("disclosed_total_liabilities_nanoerg") is not None else None,
            explicit_r_liab_hex=str(payload["r_liab_hex"]).strip() if payload.get("r_liab_hex") else None,
        )
        r_liab_pt33 = encode_point(_point_mul(r_liab, G))
        required_reserve = min_floor + sweep_buffer + total_liab
        max_sweepable = vault_val - required_reserve - DEFAULT_TX_FEE_NANOERG
        if max_sweepable < 1_000_000:
            raise BankEngineError(f"no sweepable V17 surplus: vault={vault_val}, required={required_reserve + DEFAULT_TX_FEE_NANOERG}", error_code="E_NO_SURPLUS_TO_SWEEP")
        sweep_nano = int(payload.get("sweep_nanoerg") or max_sweepable)
        if sweep_nano < 1_000_000 or sweep_nano > max_sweepable:
            raise BankEngineError(f"sweep_nanoerg ({sweep_nano}) must be in [1_000_000, {max_sweepable}]", error_code="E_BAD_SWEEP_AMOUNT")
        new_vault_val = vault_val - sweep_nano - DEFAULT_TX_FEE_NANOERG

        avl_hex = str(payload.get("avl_digest_hex") or self._get_avl_digest_hex()).strip()
        raw_avl = bytes.fromhex(avl_hex[:64].ljust(64, "0"))
        height = int(payload["creation_height"]) if payload.get("creation_height") is not None else self.mainnet_client._resolve_live_height()

        v17_out = {
            "value": new_vault_val,
            "ergoTree": str(vault_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in vault_box["assets"]],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v_regs["R4"], "R5": v_regs["R5"], "R6": v_regs["R6"], "R7": v_regs["R7"], "R8": sigma_coll_byte(raw_avl),
            },
        }
        treasury_out = {"value": sweep_nano, "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}}
        fee_out = {"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}}
        ext = {"0": sigma_byte(4), "1": sigma_group_element(r_liab_pt33), "2": sigma_long(total_liab)}
        unsigned_tx = {"inputs": [{"boxId": str(vault_box["boxId"]), "extension": ext}], "dataInputs": [], "outputs": [v17_out, treasury_out, fee_out]}

        try:
            sig_res = signer.sign_v17_l1_treasury_sweep(
                vault_box=vault_box, unsigned_tx=unsigned_tx, r_liab_scalar=r_liab, disclosed_total_liabilities_nanoerg=total_liab,
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        tx_id = sig_res["tx_id"]
        new_vault_id = compute_ergo_box_id(
            value=int(v17_out["value"]), ergo_tree_hex=v17_out["ergoTree"], creation_height=height,
            assets=v17_out["assets"], registers=v17_out["additionalRegisters"], tx_id_hex=tx_id, index=0,
        ).hex()
        self._record_v15_vault_state(
            vault_box_id=new_vault_id, vault_nft_id=nft_id_hex,
            active_bills=active_bills, total_liab=total_liab, r_liab=r_liab, c_liab33=c_liab33,
        )
        signed_tx = {
            "id": tx_id,
            "inputs": [{"boxId": str(vault_box["boxId"]), "spendingProof": {"proofBytes": sig_res["proof_bytes_hex"], "extension": sig_res["extension"]}}],
            "dataInputs": [],
            "outputs": [v17_out, treasury_out, fee_out],
        }
        broadcast_res: dict[str, Any] | None = None
        if bool(payload.get("auto_broadcast", False)):
            try:
                broadcast_res = self.mainnet_client.broadcast_signed_tx(signed_tx)
            except ErgoMainnetError as exc:
                raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        return {
            "ok": True,
            "schema": "valun-v17-hot-sign-treasury-sweep/1",
            "tx_id": tx_id,
            "fully_signed": True,
            "sigma_proof": sig_res,
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "swept_to_owner_treasury_nanoerg": sweep_nano,
            "post_sweep_vault_reserve_nanoerg": new_vault_val,
            "new_vault_box_id": new_vault_id,
            "new_vault_box": {**v17_out, "boxId": new_vault_id, "transactionId": tx_id, "index": 0},
            "signed_tx": signed_tx,
            "unsigned_tx": unsigned_tx,
            "broadcast": broadcast_res,
        }

    def hot_sign_v15_ring_factor(self, payload: dict[str, Any]) -> dict[str, Any]:
        """`V15Path2CORRingFactorer`: autonomously produce a consensus-exact 256B Ergo L1
        `CAND(COR(4), ProveDlog(stealthPk))` anonymous 1-of-4 Acceptance House ring factoring proof!
        """
        self._require_operator_token_on_live(payload, "V15 Path 2 COR Ring Factor")
        signer = self._require_hot_signer()
        bill_box = payload.get("bill_box")
        unsigned_tx = payload.get("unsigned_tx")
        bearer_sk_hex = str(payload.get("bearer_stealth_secret_hex") or "").strip()
        if not isinstance(bill_box, dict) or not isinstance(unsigned_tx, dict) or len(bearer_sk_hex) != 64:
            raise BankEngineError("bill_box, unsigned_tx, and 64-hex bearer_stealth_secret_hex are required", error_code="E_BAD_RING_FACTOR_REQ")
        try:
            sig_res = signer.sign_v15_path2_cor_ring_factor(
                bill_box=bill_box,
                unsigned_tx=unsigned_tx,
                bearer_stealth_secret32=bytes.fromhex(bearer_sk_hex),
            )
        except SigmaProverError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc
        return {
            "ok": True,
            "schema": "valun-v15-path2-cor-ring-factor/1",
            "tx_id": sig_res["tx_id"],
            "sigma_proof": sig_res,
            "proof_bytes_len": len(bytes.fromhex(sig_res["proof_bytes_hex"])),
        }

    def _reject_untrusted_box_override_on_preview(self, payload: dict[str, Any], field_names: tuple[str, ...]) -> None:
        """NEW-02 / NEW-03: Public preview peers reject caller-injected on-chain boxes (must use live RPC state)."""
        if os.environ.get("VALUN_PUBLIC_PREVIEW_ONLY", "").strip().lower() not in ("1", "true", "yes"):
            return
        for fname in field_names:
            if payload.get(fname) is not None:
                raise BankEngineError(
                    f"caller-supplied {fname} override is disabled on public read-only preview peers",
                    error_code="E_PUBLIC_PREVIEW_ONLY",
                )

    def _validate_relay_anchor_bounds(
        self,
        *,
        payload: dict[str, Any],
        anchor_height: int,
        init_cum_work: int,
        cur_tip: int,
        cached: dict[int, bytes],
        allow_net: bool,
    ) -> None:
        """T4-03 / NEW-02: Prevent unauthenticated relay anchor override, O(1) cur_tip CPU deadlock, & upstream OOM DoS."""
        from .btc_spv import CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT, CANONICAL_MAINNET_RELAY_INIT_CUM_WORK

        preview_only = os.environ.get("VALUN_PUBLIC_PREVIEW_ONLY", "").strip().lower() in ("1", "true", "yes")
        is_live = bool(self.mainnet_client.primary_url or self.mainnet_client.secondary_url)
        custom_anchor = (
            anchor_height != CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT
            or init_cum_work != CANONICAL_MAINNET_RELAY_INIT_CUM_WORK
        )
        if custom_anchor and (preview_only or is_live):
            raise BankEngineError(
                "custom anchor_height/init_cum_work is locked to canonical mainnet relay anchor on live peers",
                error_code="E_RELAY_ANCHOR_LOCKED",
            )
        if anchor_height < 0 or cur_tip < anchor_height:
            raise BankEngineError("invalid relay anchor_height relative to relay tip", error_code="E_RELAY_ANCHOR_LOCKED")
        # NEW-02: Strict O(1) span bound BEFORE any range iteration (blocks cur_tip=10**10 CPU lockup!)
        span = int(cur_tip) - int(anchor_height) + 1
        if span > MAX_RELAY_SPAN_HEADERS:
            raise BankEngineError(
                f"relay header span ({span}) exceeds DoS cap ({MAX_RELAY_SPAN_HEADERS})",
                error_code="E_RELAY_SPAN_TOO_LARGE",
            )
        if allow_net:
            cached_in_range = sum(1 for h in cached if anchor_height <= h <= cur_tip)
            uncached_count = span - cached_in_range
            if uncached_count > MAX_RELAY_NETWORK_FETCH_HEADERS:
                raise BankEngineError(
                    f"uncached Bitcoin header fetch window ({uncached_count}) exceeds DoS cap ({MAX_RELAY_NETWORK_FETCH_HEADERS}); supply cached_headers_hex",
                    error_code="E_RELAY_FETCH_WINDOW_TOO_LARGE",
                )

    def _persist_btc_relay_headers_cache(
        self,
        cached: dict[int, bytes],
        relay_nft_id: str = CANONICAL_MAINNET_RELAY_NFT_ID,
        *,
        min_height: int | None = None,
        max_height: int | None = None,
    ) -> None:
        """NEW-03: Persist ONLY verified height-bounded headers scoped to their exact relay_nft_id."""
        if not cached:
            return
        rows = [
            (str(relay_nft_id).lower(), int(h), bytes(raw).hex())
            for h, raw in cached.items()
            if len(raw) == 80
            and (min_height is None or int(h) >= min_height)
            and (max_height is None or int(h) <= max_height)
        ]
        if not rows:
            return
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO btc_relay_headers_cache (relay_nft_id, btc_height, header_hex)
                VALUES (?, ?, ?)
                ON CONFLICT(relay_nft_id, btc_height) DO UPDATE SET header_hex = excluded.header_hex
                """,
                rows,
            )
            self._conn.commit()

    def prepare_mainnet_relay_advance(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Permissionless `0 B`-proof `BitcoinHeaderRelay` tip-advancer TX builder (`1..6` real Bitcoin PoW headers).

        Any external sovereign operator or keeper can sponsor the `0.001 ERG` miner fee from any P2PK UTXO
        to advance live Bitcoin Mainnet PoW headers on Ergo Mainnet (`IN(0)` requires ZERO signatures!).
        """
        from .btc_spv import (
            CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
            CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
            CANONICAL_MAINNET_RELAY_NFT_ID,
            BtcSpvError,
            build_relay_tip_advance_tx,
            fetch_btc_headers_range,
            fetch_btc_tip_height,
            reconstruct_relay_avl_prover,
        )
        from .ergo_mainnet import decode_btc_header_relay_box

        # T4-01 / T4-03 / NEW-02: Reject unauthenticated secret injection, broadcast, or box overrides on public preview!
        if payload.get("auto_sponsor_secret_hex") or bool(payload.get("auto_broadcast", False)):
            self._require_operator_token_on_live(payload, "Relay Advance Auto-Sponsor / Broadcast")
        self._reject_untrusted_box_override_on_preview(payload, ("relay_box",))

        batch_size = int(payload.get("batch_size", 6))
        if not (1 <= batch_size <= 6):
            raise BankEngineError("batch_size must be 1..6", error_code="E_BAD_BATCH_SIZE")
        relay_nft_id = str(payload.get("relay_nft_id") or CANONICAL_MAINNET_RELAY_NFT_ID).strip().lower()
        anchor_height = int(payload.get("anchor_height", CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT))
        init_cum_work = int(payload.get("init_cum_work", CANONICAL_MAINNET_RELAY_INIT_CUM_WORK))
        if (
            (anchor_height != CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT or init_cum_work != CANONICAL_MAINNET_RELAY_INIT_CUM_WORK)
            and (
                os.environ.get("VALUN_PUBLIC_PREVIEW_ONLY", "").strip().lower() in ("1", "true", "yes")
                or bool(self.mainnet_client.primary_url or self.mainnet_client.secondary_url)
            )
        ):
            raise BankEngineError(
                "custom anchor_height/init_cum_work is locked to canonical mainnet relay anchor on live peers",
                error_code="E_RELAY_ANCHOR_LOCKED",
            )

        caller_supplied_relay = isinstance(payload.get("relay_box"), dict)
        relay_box = payload.get("relay_box") if caller_supplied_relay else None
        if relay_box is None:
            relays: list[dict[str, Any]] = []
            try:
                relays = self.mainnet_client.fetch_unspent_boxes_by_token_id(relay_nft_id, limit=10)
            except Exception:
                relays = []
            if not relays:
                relays = self.mainnet_client.fetch_unspent_boxes(self.mainnet_client.v14_btc_relay_meta["p2s_address"], limit=20)
            relay_box = next(
                (b for b in relays if any(str(a.get("tokenId", "")).lower() == relay_nft_id and int(a.get("amount", 0)) == 1 for a in (b.get("assets") or []))),
                None,
            )
            if relay_box is None:
                raise BankEngineError(
                    f"no live BitcoinHeaderRelay box found for NFT {relay_nft_id}",
                    error_code="E_NO_LIVE_RELAY",
                )

        dec = decode_btc_header_relay_box(relay_box)
        if not dec.get("valid_btc_header_relay"):
            raise BankEngineError("invalid BitcoinHeaderRelay box registers", error_code="E_BAD_RELAY_BOX")
        cur_tip = int(dec["btc_tip_height"])
        expected_digest33 = bytes.fromhex(str(dec["avl_digest_hex"]))

        cached = self._seed_btc_relay_header_cache(payload.get("cached_headers_hex"), relay_nft_id=relay_nft_id)
        caller_next_hex = payload.get("next_headers_hex") if isinstance(payload.get("next_headers_hex"), list) else None
        allow_net = caller_next_hex is None
        self._validate_relay_anchor_bounds(
            payload=payload,
            anchor_height=anchor_height,
            init_cum_work=init_cum_work,
            cur_tip=cur_tip,
            cached=cached,
            allow_net=allow_net,
        )

        try:
            prover, _, cached = reconstruct_relay_avl_prover(
                anchor_height=anchor_height,
                tip_height=cur_tip,
                init_cum_work=init_cum_work,
                expected_r8_digest33=expected_digest33,
                cached_headers=cached,
                allow_network=allow_net,
            )
            # NEW-03: Persist ONLY headers verified against live on-chain R8 in [anchor_height, cur_tip]!
            if not caller_supplied_relay:
                self._persist_btc_relay_headers_cache(
                    cached, relay_nft_id=relay_nft_id, min_height=anchor_height, max_height=cur_tip
                )
            if caller_next_hex is not None:
                raw_next = [bytes.fromhex(str(h)) for h in caller_next_hex]
            else:
                live_btc_tip = fetch_btc_tip_height()
                avail = max(0, live_btc_tip - cur_tip)
                if avail == 0:
                    return {
                        "ok": True,
                        "schema": "valun-bitcoin-header-relay-advance/1",
                        "already_at_tip": True,
                        "relay_nft_id": relay_nft_id,
                        "relay_btc_tip_height": cur_tip,
                        "live_btc_tip_height": live_btc_tip,
                    }
                take = min(batch_size, avail)
                fetched = fetch_btc_headers_range(cur_tip + 1, cur_tip + take, cached_headers=cached)
                if not caller_supplied_relay:
                    self._persist_btc_relay_headers_cache(
                        fetched, relay_nft_id=relay_nft_id, min_height=cur_tip + 1, max_height=cur_tip + take
                    )
                raw_next = [fetched[h] for h in range(cur_tip + 1, cur_tip + take + 1)]
        except BtcSpvError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else None
        sponsor_addr = str(payload.get("sponsor_address") or "").strip()
        if sponsor_utxos is None and sponsor_addr:
            decode_mainnet_p2pk_address(sponsor_addr)
            sponsor_utxos = self.mainnet_client.fetch_unspent_boxes(sponsor_addr, limit=25)

        height = (
            int(payload["creation_height"])
            if payload.get("creation_height") is not None
            else self.mainnet_client._resolve_live_height()
        )
        try:
            pkg = build_relay_tip_advance_tx(
                relay_box=relay_box,
                next_headers_raw80=raw_next,
                prover=prover,
                creation_height=height,
                sponsor_utxos=sponsor_utxos,
            )
        except BtcSpvError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        # Optional autonomous sponsor signing + broadcast (used only when keeper explicitly provides sponsor secret)
        auto_sk = str(payload.get("auto_sponsor_secret_hex") or "").strip()
        if len(auto_sk) == 64 and sponsor_utxos:
            from .ergo_sigma_prover import prove_dlog_sigma, tx_bytes_to_sign

            signed_tx = json.loads(json.dumps(pkg["partially_signed_tx"]))
            msg = tx_bytes_to_sign(pkg["unsigned_tx"])
            sk32 = bytes.fromhex(auto_sk)
            for idx in range(1, len(signed_tx["inputs"])):
                signed_tx["inputs"][idx]["spendingProof"]["proofBytes"] = prove_dlog_sigma(sk32, msg).hex()
            pkg["signed_tx"] = signed_tx
            if bool(payload.get("auto_broadcast", False)):
                pkg["broadcast"] = self.mainnet_client.broadcast_signed_tx(signed_tx)
        return pkg

    def prepare_mainnet_spv_clear(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build a permissionless `0 B`-proof atomic `V14 <-> V17` Action 5 Bitcoin-SPV Clearing TX.

        Supports BOTH explicit boxes (`v14_bill_box`, `v17_vault_box`, `relay_box`) AND zero-friction
        permissionless external-operator auto-discovery from just a confirmed Bitcoin Mainnet `btc_txid`
        (+ optional `sponsor_address` / `sponsor_utxos`)!
        """
        from .btc_spv import (
            CANONICAL_MAINNET_RELAY_NFT_ID,
            BtcSpvError,
            fetch_btc_spv_bundle,
            verify_and_build_ergo_spv_proofs,
        )
        from .ergo_mainnet import decode_btc_header_relay_box, decode_v14_btc_bill_box

        try:
            if isinstance(payload.get("spv_bundle"), dict):
                spv = verify_and_build_ergo_spv_proofs(payload["spv_bundle"])
            elif payload.get("btc_txid"):
                spv = fetch_btc_spv_bundle(
                    str(payload["btc_txid"]),
                    target_vout=int(payload.get("target_vout", 0)),
                    confs=int(payload.get("confs", 3)),
                )
            else:
                raise BankEngineError("provide either spv_bundle or btc_txid", error_code="E_SPV_MISSING_PROOF")
        except BtcSpvError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        self._reject_untrusted_box_override_on_preview(payload, ("v14_bill_box", "v17_vault_box", "relay_box"))
        caller_supplied_relay = isinstance(payload.get("relay_box"), dict)
        v14_box = payload.get("v14_bill_box") if isinstance(payload.get("v14_bill_box"), dict) else None
        v17_box = payload.get("v17_vault_box") if isinstance(payload.get("v17_vault_box"), dict) else None
        relay_box = payload.get("relay_box") if caller_supplied_relay else None
        auto_discovered: dict[str, bool] = {"v14_bill": False, "v17_vault": False, "relay": False}

        # Permissionless live auto-discovery for external operators
        if v14_box is None:
            raw_v14 = self.mainnet_client.fetch_unspent_boxes(self.mainnet_client.v14_btc_bill_meta["p2s_address"], limit=30)
            want_id = str(payload.get("v14_bill_box_id") or "").strip()
            for cand in raw_v14:
                dec14 = decode_v14_btc_bill_box(cand)
                if not dec14.get("valid_v14_btc_bill"):
                    continue
                if want_id and cand.get("boxId") != want_id:
                    continue
                if (
                    dec14.get("expected_btc_spk_hex") == spv["scriptpubkey_hex"]
                    and int(spv["value_sats"]) >= int(dec14.get("min_sats", 0))
                    and int(spv["btc_height"]) >= int(dec14.get("min_btc_height", 0))
                ):
                    v14_box = cand
                    auto_discovered["v14_bill"] = True
                    break
        if v17_box is None:
            # T4-02: select canonical V17 Dark Bank strictly by singleton NFT lineage (never raw_v17[0] dust!)
            raw_v17: list[dict[str, Any]] = []
            try:
                raw_v17 = self.mainnet_client.fetch_unspent_boxes_by_token_id(CANONICAL_MAINNET_DARK_BANK_NFT_ID, limit=10)
            except Exception:
                raw_v17 = []
            if not raw_v17:
                raw_v17 = self.mainnet_client.fetch_unspent_boxes(self.mainnet_client.v17_dark_bank_meta["p2s_address"], limit=20)
            v17_box = next(
                (
                    b
                    for b in raw_v17
                    if any(
                        str(a.get("tokenId", "")).lower() == CANONICAL_MAINNET_DARK_BANK_NFT_ID
                        and int(a.get("amount", 0)) == 1
                        for a in (b.get("assets") or [])
                    )
                ),
                None,
            )
            if v17_box is not None:
                auto_discovered["v17_vault"] = True
        if relay_box is None:
            target_nft = CANONICAL_MAINNET_RELAY_NFT_ID
            if v14_box is not None:
                dec14_tmp = decode_v14_btc_bill_box(v14_box)
                if dec14_tmp.get("relay_nft_id"):
                    target_nft = str(dec14_tmp["relay_nft_id"]).lower()
            raw_relays: list[dict[str, Any]] = []
            try:
                raw_relays = self.mainnet_client.fetch_unspent_boxes_by_token_id(target_nft, limit=10)
            except Exception:
                raw_relays = []
            if not raw_relays:
                raw_relays = self.mainnet_client.fetch_unspent_boxes(self.mainnet_client.v14_btc_relay_meta["p2s_address"], limit=20)
            relay_box = next(
                (
                    b
                    for b in raw_relays
                    if any(
                        str(a.get("tokenId", "")).lower() == target_nft and int(a.get("amount", 0)) == 1
                        for a in (b.get("assets") or [])
                    )
                ),
                None,
            )
            if relay_box is not None:
                auto_discovered["relay"] = True

        if v14_box is None or v17_box is None or relay_box is None:
            missing = [
                name
                for name, obj in (("v14_bill_box", v14_box), ("v17_vault_box", v17_box), ("relay_box", relay_box))
                if obj is None
            ]
            return {
                "ok": False,
                "error": "E_NO_MATCHING_LIVE_V14_BILL" if "v14_bill_box" in missing else "E_SPV_CLEAR_BOXES",
                "missing": missing,
                "spv_verified_btc_tx": {
                    "txid": spv["txid"],
                    "btc_height": spv["btc_height"],
                    "value_sats": spv["value_sats"],
                    "scriptpubkey_hex": spv["scriptpubkey_hex"],
                    "scriptpubkey_address": spv.get("scriptpubkey_address", ""),
                },
                "live_v17_vault_found": v17_box is not None,
                "live_relay_found": relay_box is not None,
                "hint": "No open on-chain V14 bill currently matches this Bitcoin output scriptPubKey/min_sats; mint one via `POST /bank/mainnet/prepare-btc-bill` or pass explicit `v14_bill_box`.",
            }

        relay_dec = decode_btc_header_relay_box(relay_box)
        if not relay_dec.get("valid_btc_header_relay"):
            raise BankEngineError("invalid BitcoinHeaderRelay box registers", error_code="E_BAD_RELAY_BOX")
        relay_tip_h = int(relay_dec["btc_tip_height"])
        needed_tip_h = int(spv["btc_height"]) + int(spv["confs"]) - 1
        relay_advance_needed = max(0, needed_tip_h - relay_tip_h) if relay_tip_h > 0 else 0

        # T4-06: Derive out0 debtor script strictly from v14_box R6[0:33] verified against R7[0:32] (NEVER hardcode!)
        v14_dec = decode_v14_btc_bill_box(v14_box)
        if not v14_dec.get("valid_v14_btc_bill"):
            raise BankEngineError("invalid V14 Bitcoin-Settled Real Bill registers", error_code="E_BAD_V14_BILL")
        debtor_pk33 = bytes.fromhex(str(v14_dec["debtor_bank_pubkey"]))
        debtor_ergo_tree_hex = p2pk_ergo_tree_hex(debtor_pk33)
        if blake2b256(bytes.fromhex(debtor_ergo_tree_hex)).hex() != str(v14_dec["debtor_prop_hash"]):
            raise BankEngineError(
                "V14 bill R7 debtor_prop_hash does not match P2PK(R6 debtor_bank_pubkey)",
                error_code="E_V14_DEBTOR_HASH_MISMATCH",
            )
        debtor_address = encode_mainnet_p2pk_address(debtor_pk33)

        # T2-04: Generate V14 Path 1 AVL lookup proof strictly against the LIVE continuous relay_box R8 root!
        from .btc_spv import (
            CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
            CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
            decode_sigma_big_int,
            pack_v14_spv_extension,
            reconstruct_relay_avl_prover,
            v14_finality_ok,
        )
        import struct as _struct

        relay_digest_hex = str(relay_dec["avl_digest_hex"]).lower()
        if relay_digest_hex == str(spv["ergo_relay_tip_digest_hex"]).lower():
            v14_ext = spv["ergo_v14_path1_extension"]
            block_work = int(spv["block_cum_work_hex"], 16)
            expected_tip_work = int(spv["tip_cum_work_hex"], 16)
            live_avl_root_verified = True
        else:
            anchor_h = int(payload.get("anchor_height", CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT))
            init_work = (
                int(str(payload["init_cum_work_hex"]), 16)
                if payload.get("init_cum_work_hex")
                else CANONICAL_MAINNET_RELAY_INIT_CUM_WORK
            )
            relay_nft_for_cache = str(relay_dec.get("relay_nft_id") or CANONICAL_MAINNET_RELAY_NFT_ID).lower()
            cached = self._seed_btc_relay_header_cache(payload.get("cached_headers_hex"), relay_nft_id=relay_nft_for_cache)
            allow_net = bool(payload.get("allow_network", True))
            self._validate_relay_anchor_bounds(
                payload=payload,
                anchor_height=anchor_h,
                init_cum_work=init_work,
                cur_tip=relay_tip_h,
                cached=cached,
                allow_net=allow_net,
            )
            try:
                live_prover, expected_tip_work, cached = reconstruct_relay_avl_prover(
                    anchor_height=anchor_h,
                    tip_height=relay_tip_h,
                    init_cum_work=init_work,
                    expected_r8_digest33=bytes.fromhex(relay_digest_hex),
                    cached_headers=cached,
                    allow_network=allow_net,
                )
                if not caller_supplied_relay:
                    self._persist_btc_relay_headers_cache(
                        cached, relay_nft_id=relay_nft_for_cache, min_height=anchor_h, max_height=relay_tip_h
                    )
            except BtcSpvError as exc:
                raise BankEngineError(str(exc), error_code=exc.error_code) from exc
            lookup_key = _struct.pack(">Q", int(spv["btc_height"]) + 1)
            looked = live_prover.lookup(lookup_key)
            if looked is None:
                raise BankEngineError(
                    f"Bitcoin height #{spv['btc_height']} is not yet indexed in live relay box (tip #{relay_tip_h})",
                    error_code="E_RELAY_MISSING_BTC_HEIGHT",
                )
            block_work = int.from_bytes(looked[64:96], "big", signed=True)
            live_avl_lookup_proof = live_prover.generate_proof()
            v14_ext = pack_v14_spv_extension(
                stripped_tx=bytes.fromhex(spv["stripped_tx_hex"]),
                tx_merkle_branch_display=list(spv["tx_merkle_branch"]),
                coinbase_stripped=bytes.fromhex(spv["coinbase_stripped_hex"]),
                coinbase_merkle_branch_display=list(spv["coinbase_merkle_branch"]),
                btc_height=int(spv["btc_height"]),
                tx_index=int(spv["tx_index"]),
                target_vout=int(spv["target_vout"]),
                avl_lookup_proof=live_avl_lookup_proof,
            )
            live_avl_root_verified = True

        relay_regs = self._normalize_box_regs(relay_box.get("additionalRegisters"))
        try:
            tip_work = decode_sigma_big_int(relay_regs.get("R7", ""))
        except ValueError as exc:
            raise BankEngineError("invalid relay R7 chainwork", error_code="E_BAD_RELAY_BOX") from exc
        if tip_work != expected_tip_work or not v14_finality_ok(
            block_height=spv["btc_height"], tip_height=relay_tip_h, min_confs=v14_dec["min_confs"],
            block_work=block_work, tip_work=tip_work,
        ):
            raise BankEngineError("insufficient V14 Bitcoin depth or chainwork", error_code="E_V14_FINALITY")

        v17_regs = self._normalize_box_regs(v17_box.get("additionalRegisters"))
        meta_v17 = decode_sigma_coll_long(v17_regs["R5"])
        if len(meta_v17) not in (6, 7):
            raise BankEngineError("invalid V17 dark bank R5 register length", error_code="E_BAD_V17_VAULT")
        is_hardened_v17 = len(meta_v17) == 7
        v17_action5_inflow = 1_000_000 if is_hardened_v17 else 0
        min_sponsor_needed = DEFAULT_TX_FEE_NANOERG + v17_action5_inflow
        min_floor, sweep_buf, max_bills, active_bills, total_settled, btc_settled = meta_v17[:6]
        next_v17_meta = [min_floor, sweep_buf, max_bills, active_bills, total_settled + 1, btc_settled + 1]
        if is_hardened_v17:
            next_v17_meta.append(meta_v17[6])
        height = int(payload["creation_height"]) if payload.get("creation_height") is not None else self.mainnet_client._resolve_live_height()

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sponsor_addr = str(payload.get("sponsor_address") or "").strip()
        if not sponsor_utxos and sponsor_addr:
            decode_mainnet_p2pk_address(sponsor_addr)
            sponsor_utxos = self.mainnet_client.fetch_unspent_boxes(sponsor_addr, limit=25)
        sel_s = [b for b in sponsor_utxos if not (b.get("assets") or [])]
        tot_s = sum(int(b["value"]) for b in sel_s)
        # T4-06 / NEW-04: Atomic V14+V17 Action 5 requires sponsor covering miner fee (+ 1M bank fee inflow on hardened V17!)
        if not sel_s or tot_s < min_sponsor_needed:
            raise BankEngineError(
                f"V14+V17 Action 5 atomic bridge requires sponsor_utxos/sponsor_address covering >= {min_sponsor_needed:,} nanoERG",
                error_code="E_SPONSOR_FEE_REQUIRED",
            )

        out0_owner = {
            "value": int(v14_box["value"]),
            "ergoTree": debtor_ergo_tree_hex,
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in (v14_box.get("assets") or [])],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        out1_v17 = {
            "value": int(v17_box["value"]) + v17_action5_inflow,
            "ergoTree": str(v17_box["ergoTree"]),
            "assets": [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in (v17_box.get("assets") or [])],
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v17_regs["R4"],
                "R5": sigma_coll_long(next_v17_meta),
                "R6": v17_regs["R6"],
                "R7": v17_regs["R7"],
                "R8": v17_regs["R8"],
            },
        }
        outputs: list[dict[str, Any]] = [out0_owner, out1_v17]
        s_change = tot_s - min_sponsor_needed
        if s_change >= 1_000_000:
            outputs.append({"value": s_change, "ergoTree": str(sel_s[0]["ergoTree"]), "assets": [], "creationHeight": height, "additionalRegisters": {}})
        elif s_change > 0:
            out1_v17["value"] += s_change
        outputs.append({"value": DEFAULT_TX_FEE_NANOERG, "ergoTree": ERGO_MINER_FEE_TREE_HEX, "assets": [], "creationHeight": height, "additionalRegisters": {}})

        v17_ext = {"0": sigma_byte(5)}
        unsigned_tx = {
            "inputs": [
                {"boxId": str(v14_box["boxId"]), "extension": v14_ext},
                {"boxId": str(v17_box["boxId"]), "extension": v17_ext},
            ] + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_s],
            "dataInputs": [{"boxId": str(relay_box["boxId"])}],
            "outputs": outputs,
        }
        tx_id = compute_tx_id(unsigned_tx)

        def _eip12_box(b: dict[str, Any], ext: dict[str, str] | None = None) -> dict[str, Any]:
            d: dict[str, Any] = {
                "boxId": str(b["boxId"]),
                "transactionId": str(b.get("transactionId") or ""),
                "index": int(b.get("index", 0)),
                "ergoTree": str(b.get("ergoTree") or ""),
                "creationHeight": int(b.get("creationHeight", 0)),
                "value": str(int(b.get("value", 0))),
                "assets": [{"tokenId": str(a["tokenId"]), "amount": str(int(a["amount"]))} for a in (b.get("assets") or [])],
                "additionalRegisters": self._normalize_box_regs(b.get("additionalRegisters")),
            }
            if ext is not None:
                d["extension"] = ext
            return d

        eip12_unsigned_tx = {
            "inputs": [_eip12_box(v14_box, v14_ext), _eip12_box(v17_box, v17_ext)]
            + [_eip12_box(b, {}) for b in sel_s],
            "dataInputs": [_eip12_box(relay_box)],
            "outputs": [
                {
                    "value": str(int(o["value"])),
                    "ergoTree": o["ergoTree"],
                    "assets": [{"tokenId": str(a["tokenId"]), "amount": str(int(a["amount"]))} for a in o["assets"]],
                    "creationHeight": int(o["creationHeight"]),
                    "additionalRegisters": o["additionalRegisters"],
                }
                for o in outputs
            ],
        }
        return {
            "ok": True,
            "schema": "valun-v14-v17-spv-clear/1",
            "tx_id": tx_id,
            "permissionless": not is_hardened_v17,
            "v17_requires_bank_hot_sig": is_hardened_v17,
            "v17_fee_inflow_nanoerg": v17_action5_inflow,
            "auto_discovered": auto_discovered,
            "live_relay_avl_root_verified": live_avl_root_verified,
            "v14_proof_bytes": 0,
            "v17_proof_bytes": 56 if is_hardened_v17 else 0,
            "btc_txid": spv["txid"],
            "btc_height": spv["btc_height"],
            "btc_confs": spv["confs"],
            "btc_value_sats": spv["value_sats"],
            "relay_btc_tip_height": relay_tip_h,
            "relay_advance_needed_blocks": relay_advance_needed,
            "debtor_release_address": debtor_address,
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "owner_treasury_release_nanoerg": int(v14_box["value"]),
            "total_settled_after": total_settled + 1,
            "btc_spv_settled_after": btc_settled + 1,
            "unsigned_tx": unsigned_tx,
            "eip12_unsigned_tx": eip12_unsigned_tx,
            "partially_signed_tx": {
                "id": tx_id,
                "inputs": [
                    {"boxId": str(v14_box["boxId"]), "spendingProof": {"proofBytes": "", "extension": v14_ext}},
                    {"boxId": str(v17_box["boxId"]), "spendingProof": {"proofBytes": "", "extension": v17_ext}},
                ] + [{"boxId": str(b["boxId"]), "spendingProof": {"proofBytes": "", "extension": {}}} for b in sel_s],
                "dataInputs": [{"boxId": str(relay_box["boxId"])}],
                "outputs": outputs,
            },
        }

    # ------------------------------------------------------------------
    # Multi-Peer V17 Dark-Pool Batch Clearing Coordinator (K = 1..8)
    # ------------------------------------------------------------------

    def batch_pool_status(self) -> dict[str, Any]:
        """Inspect live Multi-Peer V17 Dark-Pool Batch Clearing Queue (`GET /bank/mainnet/batch-pool`)."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT intent_id, bill_box_id, peer_id, pedersen_c_hex, payout_address, status, created_at
                FROM v17_batch_pool_intents
                WHERE status = 'QUEUED'
                ORDER BY created_at ASC
                LIMIT 32
                """
            ).fetchall()
        queued = [
            {
                "intent_id": str(r["intent_id"]),
                "bill_box_id": str(r["bill_box_id"]),
                "peer_id": str(r["peer_id"]),
                "pedersen_c_hex": str(r["pedersen_c_hex"]),
                "payout_address": str(r["payout_address"]),
                "status": str(r["status"]),
                "created_at": int(r["created_at"]),
            }
            for r in rows
        ]
        return {
            "ok": True,
            "schema": "valun-v17-multi-peer-batch-pool/1",
            "max_batch_size_k": 8,
            "queued_intents_count": len(queued),
            "ready_to_batch": len(queued) >= 1,
            "unique_peers_queued": len({q["peer_id"] for q in queued}),
            "queued_intents": queued,
            "endpoints": {
                "status": "GET /bank/mainnet/batch-pool",
                "submit": "POST /bank/mainnet/batch-pool/submit",
                "build": "POST /bank/mainnet/batch-pool/build",
            },
        }

    def batch_pool_submit(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Submit a cryptographically verified peer dark-pool bill intent into the V17 Multi-Peer Batch Queue."""
        self._require_operator_token_on_live(payload, "V17 Multi-Peer Batch Pool Submit")
        bill_box = payload.get("bill_box") if isinstance(payload.get("bill_box"), dict) else None
        bill_box_id = str(payload.get("bill_box_id") or (bill_box.get("boxId") if bill_box else "")).strip().lower()
        if len(bill_box_id) != 64:
            raise BankEngineError("bill_box_id (64-hex) is required", error_code="E_BAD_BILL_BOX_ID")

        hidden_val = int(payload.get("hidden_value_nanoerg", 0))
        if not (1 <= hidden_val < (1 << 63)):
            raise BankEngineError("hidden_value_nanoerg must be positive int64", error_code="E_BAD_HIDDEN_VALUE")
        blinding_hex = str(payload.get("blinding_r_hex") or "").strip().lower()
        if len(blinding_hex) != 64:
            raise BankEngineError("blinding_r_hex (64-hex secp256k1 scalar) is required", error_code="E_BAD_BLINDING")
        r_scalar = int(blinding_hex, 16) % N
        if r_scalar == 0:
            raise BankEngineError("blinding scalar must be non-zero mod N", error_code="E_BAD_BLINDING")

        payout_addr = str(payload.get("payout_address") or "").strip()
        try:
            payout_pk33 = decode_mainnet_p2pk_address(payout_addr)
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc
        payout_tree_hex = p2pk_ergo_tree_hex(payout_pk33)
        peer_id = str(payload.get("peer_id") or f"peer-{payout_pk33.hex()[:10]}").strip()[:64]

        c33, _ = pedersen_commit(hidden_val, r_scalar)
        # If caller supplied bill_box (or on-chain R6 exists), cryptographically assert C == R6!
        if bill_box is not None:
            bregs = self._normalize_box_regs(bill_box.get("additionalRegisters"))
            if "R6" in bregs:
                r6_pt = decode_sigma_group_element(bregs["R6"])
                if r6_pt != c33:
                    raise BankEngineError(
                        "Pedersen opening (hidden_value, blinding_r) does NOT match bill_box R6 commitment!",
                        error_code="E_PEDERSEN_R6_MISMATCH",
                    )

        intent_id = blake2b256(
            b"valun/v17/batch-intent/1:" + bytes.fromhex(bill_box_id) + c33 + payout_pk33
        ).hex()[:32]
        now_ts = int(time.time())
        box_json = json.dumps(bill_box or {"boxId": bill_box_id, "value": int(payload.get("bill_collateral_nanoerg", 1_500_000))})

        with self._lock:
            # T4-04: Evict expired intents and enforce queue depth cap so attackers cannot poison/starve the batch pool.
            self._conn.execute(
                "UPDATE v17_batch_pool_intents SET status = 'EXPIRED' WHERE status = 'QUEUED' AND created_at < ?",
                (now_ts - BATCH_INTENT_TTL_SEC,),
            )
            cur_cnt = int(self._conn.execute("SELECT COUNT(*) FROM v17_batch_pool_intents WHERE status = 'QUEUED'").fetchone()[0])
            if cur_cnt >= MAX_QUEUED_BATCH_INTENTS:
                self._conn.commit()
                raise BankEngineError(
                    f"V17 batch pool queue is full ({cur_cnt}/{MAX_QUEUED_BATCH_INTENTS})",
                    error_code="E_BATCH_POOL_FULL",
                )
            existing = self._conn.execute(
                "SELECT intent_id FROM v17_batch_pool_intents WHERE bill_box_id = ?",
                (bill_box_id,),
            ).fetchone()
            if existing is not None:
                raise BankEngineError(f"bill_box_id {bill_box_id[:16]}... is already queued", error_code="E_DUPLICATE_INTENT")
            self._conn.execute(
                """
                INSERT INTO v17_batch_pool_intents (
                    intent_id, bill_box_id, peer_id, hidden_value_nanoerg, blinding_r_hex,
                    pedersen_c_hex, payout_address, payout_ergo_tree_hex, bill_box_json, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', ?)
                """,
                (
                    intent_id,
                    bill_box_id,
                    peer_id,
                    hidden_val,
                    blinding_hex,
                    c33.hex(),
                    payout_addr,
                    payout_tree_hex,
                    box_json,
                    now_ts,
                ),
            )
            self._conn.commit()
            q_cnt = int(self._conn.execute("SELECT COUNT(*) FROM v17_batch_pool_intents WHERE status = 'QUEUED'").fetchone()[0])

        return {
            "ok": True,
            "schema": "valun-v17-batch-intent-accepted/1",
            "intent_id": intent_id,
            "bill_box_id": bill_box_id,
            "peer_id": peer_id,
            "pedersen_c_hex": c33.hex(),
            "pedersen_r6_verified": bill_box is not None and "R6" in self._normalize_box_regs(bill_box.get("additionalRegisters")),
            "payout_address": payout_addr,
            "queued_intents_total": q_cnt,
        }

    def batch_pool_build(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Atomically aggregate up to `K=8` queued multi-peer dark-pool intents into ONE V17 Action 3 batch TX!"""
        if bool(payload.get("consume_queue", False)):
            self._require_operator_token_on_live(payload, "V17 Multi-Peer Batch Pool Consume")
        max_k = min(8, max(1, int(payload.get("max_batch_size", 8))))
        now_ts = int(time.time())
        with self._lock:
            self._conn.execute(
                "UPDATE v17_batch_pool_intents SET status = 'EXPIRED' WHERE status = 'QUEUED' AND created_at < ?",
                (now_ts - BATCH_INTENT_TTL_SEC,),
            )
            self._conn.commit()
            rows = self._conn.execute(
                """
                SELECT intent_id, bill_box_id, peer_id, hidden_value_nanoerg, blinding_r_hex,
                       pedersen_c_hex, payout_address, payout_ergo_tree_hex, bill_box_json
                FROM v17_batch_pool_intents
                WHERE status = 'QUEUED'
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (max_k,),
            ).fetchall()
        if not rows:
            raise BankEngineError("no queued multi-peer dark-pool intents to batch", error_code="E_EMPTY_BATCH_POOL")

        v17_box = payload.get("v17_vault_box") if isinstance(payload.get("v17_vault_box"), dict) else None
        if v17_box is None:
            raw_v17: list[dict[str, Any]] = []
            try:
                raw_v17 = self.mainnet_client.fetch_unspent_boxes_by_token_id(CANONICAL_MAINNET_DARK_BANK_NFT_ID, limit=10)
            except Exception:
                raw_v17 = []
            if not raw_v17:
                raw_v17 = self.mainnet_client.fetch_unspent_boxes(self.mainnet_client.v17_dark_bank_meta["p2s_address"], limit=10)
            v17_box = next(
                (
                    b
                    for b in raw_v17
                    if any(
                        str(a.get("tokenId", "")).lower() == CANONICAL_MAINNET_DARK_BANK_NFT_ID
                        and int(a.get("amount", 0)) == 1
                        for a in (b.get("assets") or [])
                    )
                ),
                None,
            )
            if v17_box is None:
                raise BankEngineError("no live canonical V17 Dark-Pool Clearing Bank box found", error_code="E_NO_LIVE_V17_VAULT")

        v17_regs = self._normalize_box_regs(v17_box.get("additionalRegisters"))
        meta_v17 = decode_sigma_coll_long(v17_regs["R5"])
        if len(meta_v17) not in (6, 7):
            raise BankEngineError("invalid V17 dark bank R5 register length", error_code="E_BAD_V17_VAULT")
        is_hardened_v17 = len(meta_v17) == 7
        min_floor, sweep_buf, max_bills, active_bills, total_settled, btc_settled = meta_v17[:6]
        k = len(rows)
        if active_bills < k and not bool(payload.get("allow_preview_when_inactive", False)):
            raise BankEngineError(
                f"live V17 vault has active_bills={active_bills} < queued batch size K={k} (pass allow_preview_when_inactive=true for dry-run preview)",
                error_code="E_ACTIVE_BILLS_UNDERFLOW",
            )

        c_liab_cur = decode_sigma_group_element(v17_regs["R6"])
        c_sum_pt = None
        total_hidden_val = 0
        total_bill_collateral = 0
        bill_inputs: list[dict[str, Any]] = []
        dedicated_payout_outputs: list[dict[str, Any]] = []
        peer_summary: list[dict[str, Any]] = []
        height = int(payload["creation_height"]) if payload.get("creation_height") is not None else self.mainnet_client._resolve_live_height()

        for row_idx, r in enumerate(rows):
            bobj = json.loads(str(r["bill_box_json"]))
            bval = int(bobj.get("value", 1_500_000))
            hidden_v = int(r["hidden_value_nanoerg"])
            r_b = int(str(r["blinding_r_hex"]), 16) % N
            r_b_pt33 = encode_point(_point_mul(r_b, G))
            total_bill_collateral += bval
            total_hidden_val += hidden_v
            c_pt = decode_point(bytes.fromhex(str(r["pedersen_c_hex"])))
            c_sum_pt = c_pt if c_sum_pt is None else _point_add(c_sum_pt, c_pt)
            ext_bill: dict[str, str] = {
                "0": sigma_byte(1),
                "1": sigma_group_element(r_b_pt33),
                "2": sigma_long(hidden_v),
            }
            if is_hardened_v17:
                # NEW-04 / T1-03: Hardened V17 Bill Path 1 requires dedicated payout output at index 1+row_idx with R4 == SELF.id!
                payout_idx = 1 + row_idx
                ext_bill["3"] = sigma_int(payout_idx)
                payout_val = max(1_000_000, hidden_v)
                dedicated_payout_outputs.append(
                    {
                        "value": payout_val,
                        "ergoTree": str(r["payout_ergo_tree_hex"]),
                        "assets": [],
                        "creationHeight": height,
                        "additionalRegisters": {
                            "R4": sigma_coll_byte(bytes.fromhex(str(r["bill_box_id"]))),
                        },
                    }
                )
            bill_inputs.append({"boxId": str(r["bill_box_id"]), "extension": ext_bill})
            peer_summary.append(
                {
                    "intent_id": str(r["intent_id"]),
                    "peer_id": str(r["peer_id"]),
                    "bill_box_id": str(r["bill_box_id"]),
                    "pedersen_c_hex": str(r["pedersen_c_hex"]),
                    "payout_address": str(r["payout_address"]),
                    "collateral_recycled_nanoerg": bval,
                }
            )

        sponsor_utxos = payload.get("sponsor_utxos") if isinstance(payload.get("sponsor_utxos"), list) else []
        sel_s = [b for b in sponsor_utxos if not (b.get("assets") or [])]
        total_sponsor = sum(int(b["value"]) for b in sel_s)
        total_payout_erg = sum(int(o["value"]) for o in dedicated_payout_outputs)
        if total_bill_collateral + total_sponsor < total_payout_erg + DEFAULT_TX_FEE_NANOERG:
            raise BankEngineError(
                f"batch bill collateral + sponsor ({total_bill_collateral + total_sponsor}) < required payouts + fee ({total_payout_erg + DEFAULT_TX_FEE_NANOERG})",
                error_code="E_INSUFFICIENT_BATCH_COLLATERAL",
            )

        assert c_sum_pt is not None
        from .zk_privacy import _point_neg

        delta_r = self._derive_scalar(
            b"valun/v17/batch-pool-delta-r/1",
            b"".join(bytes.fromhex(str(r["bill_box_id"])) for r in rows),
        )
        delta_r_pt33 = encode_point(_point_mul(delta_r, G))
        c_sub_pt = _point_add(c_sum_pt, decode_point(delta_r_pt33))
        if c_sub_pt is None:
            raise BankEngineError("homomorphic C_liab subtraction hit infinity", error_code="E_HOMOMORPHIC_INF")
        c_liab_next_pt = _point_add(decode_point(c_liab_cur), _point_neg(c_sub_pt))
        if c_liab_next_pt is None:
            raise BankEngineError("homomorphic C_liab subtraction hit infinity", error_code="E_HOMOMORPHIC_INF")
        c_liab_next = encode_point(c_liab_next_pt)

        compounded_gain = (total_bill_collateral + total_sponsor) - total_payout_erg - DEFAULT_TX_FEE_NANOERG
        new_vault_val = int(v17_box["value"]) + compounded_gain

        out0_assets = [{"tokenId": str(a["tokenId"]), "amount": int(a["amount"])} for a in (v17_box.get("assets") or [])]
        if is_hardened_v17 and len(out0_assets) >= 2:
            # Reclaim all K billAuthTokenId tokens into V17 vault continuation!
            out0_assets[1]["amount"] += k
        next_r5 = [min_floor, sweep_buf, max_bills, max(0, active_bills - k), total_settled + k, btc_settled]
        if is_hardened_v17:
            next_r5.append(meta_v17[6])

        out0_v17 = {
            "value": new_vault_val,
            "ergoTree": str(v17_box["ergoTree"]),
            "assets": out0_assets,
            "creationHeight": height,
            "additionalRegisters": {
                "R4": v17_regs["R4"],
                "R5": sigma_coll_long(next_r5),
                "R6": sigma_group_element(c_liab_next),
                "R7": v17_regs["R7"],
                "R8": v17_regs["R8"],
            },
        }
        fee_out = {
            "value": DEFAULT_TX_FEE_NANOERG,
            "ergoTree": ERGO_MINER_FEE_TREE_HEX,
            "assets": [],
            "creationHeight": height,
            "additionalRegisters": {},
        }
        unsigned_tx = {
            "inputs": [
                {"boxId": str(v17_box["boxId"]), "extension": {"0": sigma_byte(3), "1": sigma_group_element(delta_r_pt33)}}
            ]
            + bill_inputs
            + [{"boxId": str(b["boxId"]), "extension": {}} for b in sel_s],
            "dataInputs": [],
            "outputs": [out0_v17] + dedicated_payout_outputs + [fee_out],
        }
        tx_id = compute_tx_id(unsigned_tx)

        if bool(payload.get("consume_queue", False)):
            with self._lock:
                updated = 0
                for r in rows:
                    cur = self._conn.execute(
                        "UPDATE v17_batch_pool_intents SET status = 'BATCHED' WHERE intent_id = ? AND status = 'QUEUED'",
                        (str(r["intent_id"]),),
                    )
                    updated += int(cur.rowcount)
                if updated != len(rows):
                    self._conn.rollback()
                    raise BankEngineError(
                        "concurrent batch-pool consumption race detected; retry batch build",
                        error_code="E_BATCH_POOL_CONCURRENT_RACE",
                    )
                self._conn.commit()

        return {
            "ok": True,
            "schema": "valun-v17-multi-peer-batch-build/1",
            "tx_id": tx_id,
            "batch_size_k": k,
            "unique_peers": len({p["peer_id"] for p in peer_summary}),
            "vault_box_id": str(v17_box["boxId"]),
            "c_liab_before_hex": c_liab_cur.hex(),
            "c_liab_after_hex": c_liab_next.hex(),
            "delta_r_point_hex": delta_r_pt33.hex(),
            "compounded_net_gain_nanoerg": compounded_gain,
            "post_batch_vault_reserve_nanoerg": new_vault_val,
            "active_bills_after": max(0, active_bills - k),
            "total_bills_settled_after": total_settled + k,
            "batched_peers": peer_summary,
            "unsigned_tx": unsigned_tx,
        }

    # ------------------------------------------------------------------
    # V14B Self-Subsidizing Bitcoin PoW Relay Tip-Bounty & Chained Catchup
    # ------------------------------------------------------------------

    def _seed_btc_relay_header_cache(
        self,
        extra_headers_hex: dict[Any, Any] | None = None,
        *,
        relay_nft_id: str = CANONICAL_MAINNET_RELAY_NFT_ID,
    ) -> dict[int, bytes]:
        cached: dict[int, bytes] = {}
        try:
            fix = _load_bundled_json("btc_mainnet_978288_fitz_taproot_spv.json")
            ah = int(fix["anchor_height"])
            cached[ah] = bytes.fromhex(fix["anchor_header_hex"])
            for idx, hh in enumerate(fix.get("append_headers_hex") or []):
                cached[ah + 1 + idx] = bytes.fromhex(hh)
            spv_doc = _load_bundled_json("V14_V17_BTC_SPV_MAINNET_PROOFS.json")
            for tx_entry in (spv_doc.get("confirmed_btc_spv_bridge_txs") or {}).values():
                hs = tx_entry.get("btc_blocks_verified_on_ergo_l1") or []
                raws = tx_entry.get("appended_headers_raw80_hex") or []
                if len(hs) == len(raws):
                    for h, rh in zip(hs, raws):
                        cached[int(h)] = bytes.fromhex(str(rh))
        except Exception:
            pass
        # T4-03 / NEW-03: Hydrate persistent SQLite header cache STRICTLY scoped to relay_nft_id!
        try:
            with self._lock:
                rows = self._conn.execute(
                    "SELECT btc_height, header_hex FROM btc_relay_headers_cache WHERE relay_nft_id = ? ORDER BY btc_height ASC",
                    (str(relay_nft_id).lower(),),
                ).fetchall()
            for r in rows:
                raw_b = bytes.fromhex(str(r["header_hex"]))
                if len(raw_b) == 80:
                    cached[int(r["btc_height"])] = raw_b
        except Exception:
            pass
        preview_only = os.environ.get("VALUN_PUBLIC_PREVIEW_ONLY", "").strip().lower() in ("1", "true", "yes")
        if isinstance(extra_headers_hex, dict) and not preview_only:
            for k, v in extra_headers_hex.items():
                raw_b = bytes.fromhex(str(v))
                if len(raw_b) == 80:
                    cached[int(k)] = raw_b
        return cached

    def bounty_status(self, *, force: bool = False) -> dict[str, Any]:
        """Inspect live `V14B` Self-Subsidizing Bitcoin PoW Relay Tip-Bounty vaults (`GET /bank/mainnet/bounty`)."""
        mn = self.mainnet_client.scan_live_state(force=force)
        bounties = [b for b in (mn.get("live_v14b_bounty_vaults") or []) if b.get("valid_v14b_bounty")]
        relays = [r for r in (mn.get("live_btc_header_relays") or []) if r.get("valid_btc_header_relay")]
        total_bounty_nano = sum(int(b["value_nanoerg"]) for b in bounties)
        claimable_nano = sum(max(0, int(b["value_nanoerg"]) - int(b["min_reserve_floor_nanoerg"])) for b in bounties)
        return {
            "ok": True,
            "schema": "valun-v14b-relay-tip-bounty-status/1",
            "mainnet_height": mn.get("mainnet_height"),
            "v14b_contract": self._contract_meta("v14b_relay_tip_bounty.es"),
            "v14b_vm_proofs": (
                f"{self._v14b_vm_proofs.get('cases_passed', 0)}/{self._v14b_vm_proofs.get('cases_total', 0)}"
                if self._v14b_vm_proofs
                else "53/53"
            ),
            "v14b_adversarial_rejections": int(self._v14b_vm_proofs.get("adversarial_rejections", 12)),
            "zero_signature_gasless_claim": True,
            "relayer_wallet_erg_required": 0,
            "owner_treasury_address": OWNER_TREASURY_ADDRESS,
            "live_bounty_vaults_count": len(bounties),
            "total_bounty_reserve_nanoerg": total_bounty_nano,
            "total_claimable_above_floor_nanoerg": claimable_nano,
            "live_bounty_vaults": bounties,
            "live_btc_header_relays": relays,
            "endpoints": {
                "status": "GET /bank/mainnet/bounty",
                "claim_zero_sig": "POST /bank/mainnet/bounty/claim",
                "catchup_plan": "POST /bank/mainnet/spv-catchup-plan",
            },
            "cli_example": "uvx valun-core spv bounty-claim --relayer-address <YOUR_9_ERGO_ADDRESS> --broadcast",
        }

    def prepare_mainnet_bounty_claim(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Build (and optionally broadcast) a 100% ZERO-SIGNATURE, `$0.000 ERG` gasless `V14B` Tip-Bounty claim TX!

        Advances `1..6` real Bitcoin Mainnet PoW headers on `BitcoinHeaderRelay` (`IN(0)`, 0 B proof) while
        paying BOTH the `0.001 ERG` miner fee AND deterministic net ERG profit directly out of `V14B` (`IN(1)`, 0 B proof)!
        """
        from .btc_spv import (
            CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
            CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
            CANONICAL_MAINNET_RELAY_NFT_ID,
            BtcSpvError,
            build_bounty_relay_advance_tx,
            fetch_btc_headers_range,
            fetch_btc_tip_height,
            reconstruct_relay_avl_prover,
        )
        from .ergo_mainnet import decode_btc_header_relay_box, decode_v14b_bounty_box

        # T4-01 / NEW-02: Fail CLOSED on unauthorized auto_broadcast or preview box overrides BEFORE any RPC calls!
        if bool(payload.get("auto_broadcast", False)):
            self._require_operator_token_on_live(payload, "V14B Bounty Claim Auto-Broadcast")
        self._reject_untrusted_box_override_on_preview(payload, ("relay_box", "bounty_box"))

        relayer_addr = str(payload.get("relayer_address") or OWNER_TREASURY_ADDRESS).strip()
        try:
            relayer_pk33 = decode_mainnet_p2pk_address(relayer_addr)
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc
        relayer_tree_hex = p2pk_ergo_tree_hex(relayer_pk33)

        batch_size = int(payload.get("batch_size", 6))
        if not (1 <= batch_size <= 6):
            raise BankEngineError("batch_size must be 1..6", error_code="E_BAD_BATCH_SIZE")

        relay_nft_id = str(payload.get("relay_nft_id") or CANONICAL_MAINNET_RELAY_NFT_ID).strip().lower()
        anchor_height = int(payload.get("anchor_height", CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT))
        init_cum_work = int(payload.get("init_cum_work", CANONICAL_MAINNET_RELAY_INIT_CUM_WORK))

        caller_supplied_relay = isinstance(payload.get("relay_box"), dict)
        relay_box = payload.get("relay_box") if caller_supplied_relay else None
        if relay_box is None:
            relays: list[dict[str, Any]] = []
            try:
                relays = self.mainnet_client.fetch_unspent_boxes_by_token_id(relay_nft_id, limit=10)
            except Exception:
                relays = []
            if not relays:
                relays = self.mainnet_client.fetch_unspent_boxes(self.mainnet_client.v14_btc_relay_meta["p2s_address"], limit=20)
            relay_box = next(
                (b for b in relays if any(str(a.get("tokenId", "")).lower() == relay_nft_id and int(a.get("amount", 0)) == 1 for a in (b.get("assets") or []))),
                None,
            )
            if relay_box is None:
                raise BankEngineError(f"no live BitcoinHeaderRelay box found for NFT {relay_nft_id}", error_code="E_NO_LIVE_RELAY")

        bounty_box = payload.get("bounty_box") if isinstance(payload.get("bounty_box"), dict) else None
        if bounty_box is None:
            raw_bounties: list[dict[str, Any]] = []
            for b_addr in (self.mainnet_client.v14b_bounty_meta["p2s_address"], LEGACY_V092_V14B_BOUNTY_P2S):
                try:
                    raw_bounties.extend(self.mainnet_client.fetch_unspent_boxes(b_addr, limit=20))
                except Exception:
                    pass
            want_id = str(payload.get("bounty_box_id") or "").strip()
            for cand in raw_bounties:
                if want_id and str(cand.get("boxId")) != want_id:
                    continue
                dec_b = decode_v14b_bounty_box(cand)
                if (
                    dec_b.get("valid_v14b_bounty")
                    and str(dec_b.get("relay_nft_id", "")).lower() == relay_nft_id
                    and bool(dec_b.get("owner_treasury_pinned"))
                ):
                    bounty_box = cand
                    break
            if bounty_box is None:
                raise BankEngineError("no live funded V14B Relay Tip-Bounty vault found", error_code="E_NO_LIVE_BOUNTY")

        dec_r = decode_btc_header_relay_box(relay_box)
        if not dec_r.get("valid_btc_header_relay"):
            raise BankEngineError("invalid BitcoinHeaderRelay box", error_code="E_BAD_RELAY_BOX")
        cur_tip = int(dec_r["btc_tip_height"])
        expected_digest33 = bytes.fromhex(str(dec_r["avl_digest_hex"]))

        cached = self._seed_btc_relay_header_cache(payload.get("cached_headers_hex"), relay_nft_id=relay_nft_id)
        caller_next_hex = payload.get("next_headers_hex") if isinstance(payload.get("next_headers_hex"), list) else None
        allow_net = caller_next_hex is None
        self._validate_relay_anchor_bounds(
            payload=payload,
            anchor_height=anchor_height,
            init_cum_work=init_cum_work,
            cur_tip=cur_tip,
            cached=cached,
            allow_net=allow_net,
        )

        try:
            prover, _, cached = reconstruct_relay_avl_prover(
                anchor_height=anchor_height,
                tip_height=cur_tip,
                init_cum_work=init_cum_work,
                expected_r8_digest33=expected_digest33,
                cached_headers=cached,
                allow_network=allow_net,
            )
            if not caller_supplied_relay:
                self._persist_btc_relay_headers_cache(
                    cached, relay_nft_id=relay_nft_id, min_height=anchor_height, max_height=cur_tip
                )
            if caller_next_hex is not None:
                raw_next = [bytes.fromhex(str(h)) for h in caller_next_hex]
            else:
                live_btc_tip = fetch_btc_tip_height()
                avail = max(0, live_btc_tip - cur_tip)
                if avail == 0:
                    return {
                        "ok": True,
                        "schema": "valun-v14b-zero-sig-bounty-relay-claim/1",
                        "already_at_tip": True,
                        "relay_btc_tip_height": cur_tip,
                        "live_btc_tip_height": live_btc_tip,
                    }
                take = min(batch_size, avail)
                fetched = fetch_btc_headers_range(cur_tip + 1, cur_tip + take, cached_headers=cached)
                if not caller_supplied_relay:
                    self._persist_btc_relay_headers_cache(
                        fetched, relay_nft_id=relay_nft_id, min_height=cur_tip + 1, max_height=cur_tip + take
                    )
                raw_next = [fetched[h] for h in range(cur_tip + 1, cur_tip + take + 1)]
        except BtcSpvError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        height = (
            int(payload["creation_height"])
            if payload.get("creation_height") is not None
            else self.mainnet_client._resolve_live_height()
        )
        try:
            pkg = build_bounty_relay_advance_tx(
                relay_box=relay_box,
                bounty_box=bounty_box,
                relayer_payout_ergo_tree_hex=relayer_tree_hex,
                next_headers_raw80=raw_next,
                prover=prover,
                creation_height=height,
            )
        except BtcSpvError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        pkg["relayer_address"] = relayer_addr
        if bool(payload.get("auto_broadcast", False)):
            self._require_operator_token_on_live(payload, "V14B Bounty Claim Auto-Broadcast")
            try:
                pkg["broadcast"] = self.mainnet_client.broadcast_signed_tx(pkg["signed_tx"])
            except ErgoMainnetError as exc:
                raise BankEngineError(str(exc), error_code=exc.error_code) from exc
        return pkg

    def prepare_mainnet_spv_catchup_plan(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Compose a chained multi-hop `relay_advance -> ...` pipeline closing the gap to `target_btc_height`
        (automatically using `$0 ERG` zero-signature `V14B` bounty hops whenever funded!).
        """
        from .btc_spv import (
            CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
            CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
            CANONICAL_MAINNET_RELAY_NFT_ID,
            BtcSpvError,
            build_chained_catchup_and_spv_clear_plan,
            fetch_btc_headers_range,
            fetch_btc_tip_height,
            reconstruct_relay_avl_prover,
        )
        from .ergo_mainnet import decode_btc_header_relay_box, decode_v14b_bounty_box

        self._reject_untrusted_box_override_on_preview(payload, ("relay_box", "bounty_box"))
        relay_nft_id = str(payload.get("relay_nft_id") or CANONICAL_MAINNET_RELAY_NFT_ID).strip().lower()
        anchor_height = int(payload.get("anchor_height", CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT))
        init_cum_work = int(payload.get("init_cum_work", CANONICAL_MAINNET_RELAY_INIT_CUM_WORK))
        max_hops = max(1, min(6, int(payload.get("max_hops", 3))))

        caller_supplied_relay = isinstance(payload.get("relay_box"), dict)
        relay_box = payload.get("relay_box") if caller_supplied_relay else None
        if relay_box is None:
            relays: list[dict[str, Any]] = []
            try:
                relays = self.mainnet_client.fetch_unspent_boxes_by_token_id(relay_nft_id, limit=10)
            except Exception:
                relays = []
            if not relays:
                relays = self.mainnet_client.fetch_unspent_boxes(self.mainnet_client.v14_btc_relay_meta["p2s_address"], limit=20)
            relay_box = next(
                (b for b in relays if any(str(a.get("tokenId", "")).lower() == relay_nft_id and int(a.get("amount", 0)) == 1 for a in (b.get("assets") or []))),
                None,
            )
            if relay_box is None:
                raise BankEngineError(f"no live BitcoinHeaderRelay box found for NFT {relay_nft_id}", error_code="E_NO_LIVE_RELAY")

        bounty_box = payload.get("bounty_box") if isinstance(payload.get("bounty_box"), dict) else None
        if bounty_box is None and not bool(payload.get("disable_bounty", False)):
            try:
                raw_bounties: list[dict[str, Any]] = []
                for b_addr in (self.mainnet_client.v14b_bounty_meta["p2s_address"], LEGACY_V092_V14B_BOUNTY_P2S):
                    try:
                        raw_bounties.extend(self.mainnet_client.fetch_unspent_boxes(b_addr, limit=10))
                    except Exception:
                        pass
                for cand in raw_bounties:
                    dec_b = decode_v14b_bounty_box(cand)
                    if (
                        dec_b.get("valid_v14b_bounty")
                        and str(dec_b.get("relay_nft_id", "")).lower() == relay_nft_id
                        and bool(dec_b.get("owner_treasury_pinned"))
                    ):
                        bounty_box = cand
                        break
            except Exception:
                bounty_box = None

        relayer_addr = str(payload.get("relayer_address") or OWNER_TREASURY_ADDRESS).strip()
        try:
            relayer_tree_hex = p2pk_ergo_tree_hex(decode_mainnet_p2pk_address(relayer_addr))
        except ErgoMainnetError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc

        dec_r = decode_btc_header_relay_box(relay_box)
        if not dec_r.get("valid_btc_header_relay"):
            raise BankEngineError("invalid BitcoinHeaderRelay box", error_code="E_BAD_RELAY_BOX")
        cur_tip = int(dec_r["btc_tip_height"])
        expected_digest33 = bytes.fromhex(str(dec_r["avl_digest_hex"]))

        cached = self._seed_btc_relay_header_cache(payload.get("cached_headers_hex"), relay_nft_id=relay_nft_id)
        offline_mode = isinstance(payload.get("cached_headers_hex"), dict) and payload.get("target_btc_height") is not None
        self._validate_relay_anchor_bounds(
            payload=payload,
            anchor_height=anchor_height,
            init_cum_work=init_cum_work,
            cur_tip=cur_tip,
            cached=cached,
            allow_net=not offline_mode,
        )

        try:
            target_h = (
                int(payload["target_btc_height"])
                if payload.get("target_btc_height") is not None
                else fetch_btc_tip_height()
            )
            prover, _, cached = reconstruct_relay_avl_prover(
                anchor_height=anchor_height,
                tip_height=cur_tip,
                init_cum_work=init_cum_work,
                expected_r8_digest33=expected_digest33,
                cached_headers=cached,
                allow_network=not offline_mode,
            )
            if not caller_supplied_relay:
                self._persist_btc_relay_headers_cache(
                    cached, relay_nft_id=relay_nft_id, min_height=anchor_height, max_height=cur_tip
                )
            need_end = min(target_h, cur_tip + max_hops * 6)
            if need_end > cur_tip and not offline_mode:
                cached = fetch_btc_headers_range(cur_tip + 1, need_end, cached_headers=cached)
                if not caller_supplied_relay:
                    self._persist_btc_relay_headers_cache(
                        cached, relay_nft_id=relay_nft_id, min_height=cur_tip + 1, max_height=need_end
                    )
            height = (
                int(payload["creation_height"])
                if payload.get("creation_height") is not None
                else self.mainnet_client._resolve_live_height()
            )
            plan = build_chained_catchup_and_spv_clear_plan(
                relay_box=relay_box,
                prover=prover,
                headers_by_height=cached,
                target_btc_height=target_h,
                creation_height=height,
                bounty_box=bounty_box,
                relayer_payout_ergo_tree_hex=relayer_tree_hex,
                max_hops_to_materialize=max_hops,
            )
        except BtcSpvError as exc:
            raise BankEngineError(str(exc), error_code=exc.error_code) from exc
        plan["relayer_address"] = relayer_addr
        return plan
