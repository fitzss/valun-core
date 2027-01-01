"""Founder-Offline SQLite WAL Double-Entry Ledger & Isolated MandateGuard Policy Signer.

Implements ADR-001 & valun-core v0.1 invariants with zero external runtime dependencies:
- SQLite WAL (`journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`)
  with `STRICT` tables covering v01 §8: `objects`, `notes`, `operations`, `locks`, `accounts`,
  `journal`, `postings`, `settlements`, `signer_intents`, `mandates`, `asset_manifest`, `guard_state`.
- BLAKE2b-256 hash-chained append-only double-entry journal enforcing `SUM(amount) == 0` per
  `(journal_id, asset_id)` at BOTH application and SQLite trigger levels (cross-asset balancing
  is impossible by construction).
- Denomination staging & ADR-001 §4 `USE` blocker: `ERG`, `BTC_SATS`, `MU_CLASS` (delivery-gated)
  are ACTIVE; `USE` (`a55b8735...92669`) is DISABLED by default and refuses all issuance/mandates
  until explicitly activated via `activate_asset(...)` with verified EIP-4 decimals, issuance txid,
  and `max_peg_dev_bps <= 200`.
- Non-Timeout Signed Lock Safety: unsigned locks expire by TTL, but once `authorization_released=1`,
  wall-clock expiration NEVER unlocks the note — only explicit `refresh_generation` or confirmed
  conflict exclusion unlocks it.
- Isolated `MandateGuard` Policy Signer: holds `K_bank` private key strictly inside a private
  closure (zero key-export methods, not exposed on instance attributes), verifies owner-signed
  (`K_owner` Schnorr) `OwnerMandate` with monotonic `mandate_seq`, immediate self-freeze (unfreeze
  strictly requires a higher-seq `K_owner`-signed mandate), and serializable atomic exposure
  reservation + `signer_intents` persistence BEFORE emitting any signature.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from .cbor import (
    cbor_encode,
    check_atomic_u64,
    domain_hash_cbor,
    jcs_encode,
)
from .schnorr import KeyPair, schnorr_sign, schnorr_verify, validate_pubkey

# ---------------------------------------------------------------------------
# Canonical Denomination IDs (ADR-001 §4)
# ---------------------------------------------------------------------------

ERG_ASSET_ID = "00" * 32
BTC_SATS_ASSET_ID = "01" + "00" * 31
MU_CLASS_ASSET_ID = "02" + "00" * 31
USE_ASSET_ID = "a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669"

GENESIS_JOURNAL_HASH = "00" * 32
MAX_PEG_DEV_BPS = 200

# Canonical allowed operation identifiers
COLD_START_ALLOWED_OPS: tuple[str, ...] = (
    "bank_account:status",
    "bank_account:freeze",
    "bank_quote",
)

ALL_KNOWN_OPS: frozenset[str] = frozenset(
    {
        "bank_account:status",
        "bank_account:freeze",
        "bank_quote",
        "bank_bill:commit",
        "bank_bill:issue",
        "bank_bill:accept",
        "bank_bill:decline",
        "bank_present:redeem",
        "bank_present:propose",
        "bank_present:prepare",
        "bank_present:finalize",
        "bank_settle:ERGO",
        "bank_settle:LIGHTNING",
        "bank_endorse:request",
        "bank_endorse:offer",
        "bank_endorse:bind",
        "bank_endorse:claim",
    }
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class LedgerError(ValueError):
    """Base error for Valun ledger & policy violations."""

    def __init__(self, message: str, error_code: str = "E_LEDGER") -> None:
        super().__init__(message)
        self.error_code = error_code


class AssetDisabledError(LedgerError):
    """Raised when an operation targets a DISABLED asset (e.g. unactivated USE)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_ASSET_DISABLED")


class ConservationError(LedgerError):
    """Raised when double-entry per-asset conservation is violated."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_CONSERVATION")


class SignedLockSafetyError(LedgerError):
    """Raised when attempting wall-clock unlock of a lock with authorization_released=1."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_SIGNED_LOCK_NO_TIMEOUT")


class LockStateError(LedgerError):
    """Raised on invalid lock transitions or lock contention."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_LOCK_STATE")


class NoteTransitionError(LedgerError):
    """Raised on invalid note lifecycle transitions."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_NOTE_STATE")


class PolicyViolationError(LedgerError):
    """Raised by MandateGuard when a mandate rule, freeze, or limit blocks signing."""

    def __init__(self, message: str, error_code: str = "E_POLICY_DENIED") -> None:
        super().__init__(message, error_code=error_code)


class SettlementUnknownError(LedgerError):
    """Raised when attempting to blindly retry an obligation with an UNKNOWN settlement."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_SETTLEMENT_UNKNOWN")


class IdempotencyConflictError(LedgerError):
    """Raised when the same request_id is reused with different canonical arguments."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_IDEMPOTENCY")


# ---------------------------------------------------------------------------
# Enums & Data Models
# ---------------------------------------------------------------------------


class NoteState(str, Enum):
    """Full v01 §8 note lifecycle states."""

    DRAFT = "DRAFT"
    OFFERED = "OFFERED"
    ISSUE_PENDING = "ISSUE_PENDING"
    LIVE = "LIVE"
    LOCKED = "LOCKED"
    COMMIT_PENDING = "COMMIT_PENDING"
    EXTINGUISHED = "EXTINGUISHED"
    OVERDUE = "OVERDUE"
    SETTLING = "SETTLING"
    PAID = "PAID"
    DISPUTED = "DISPUTED"
    REORG_HOLD = "REORG_HOLD"


VALID_NOTE_TRANSITIONS: dict[NoteState, frozenset[NoteState]] = {
    NoteState.DRAFT: frozenset({NoteState.OFFERED, NoteState.DISPUTED}),
    NoteState.OFFERED: frozenset({NoteState.ISSUE_PENDING, NoteState.LIVE, NoteState.EXTINGUISHED, NoteState.DISPUTED}),
    NoteState.ISSUE_PENDING: frozenset({NoteState.LIVE, NoteState.DISPUTED, NoteState.REORG_HOLD}),
    NoteState.LIVE: frozenset(
        {
            NoteState.LOCKED,
            NoteState.OVERDUE,
            NoteState.SETTLING,
            NoteState.EXTINGUISHED,
            NoteState.DISPUTED,
            NoteState.REORG_HOLD,
        }
    ),
    NoteState.LOCKED: frozenset({NoteState.COMMIT_PENDING, NoteState.LIVE, NoteState.DISPUTED, NoteState.REORG_HOLD}),
    NoteState.COMMIT_PENDING: frozenset(
        {NoteState.EXTINGUISHED, NoteState.PAID, NoteState.LIVE, NoteState.DISPUTED, NoteState.REORG_HOLD}
    ),
    NoteState.OVERDUE: frozenset({NoteState.SETTLING, NoteState.PAID, NoteState.DISPUTED, NoteState.REORG_HOLD}),
    NoteState.SETTLING: frozenset({NoteState.PAID, NoteState.OVERDUE, NoteState.DISPUTED, NoteState.REORG_HOLD}),
    NoteState.DISPUTED: frozenset({NoteState.LIVE, NoteState.OVERDUE, NoteState.SETTLING, NoteState.PAID, NoteState.EXTINGUISHED}),
    NoteState.REORG_HOLD: frozenset(
        {
            NoteState.LIVE,
            NoteState.LOCKED,
            NoteState.OVERDUE,
            NoteState.SETTLING,
            NoteState.PAID,
            NoteState.EXTINGUISHED,
            NoteState.DISPUTED,
        }
    ),
    NoteState.EXTINGUISHED: frozenset({NoteState.REORG_HOLD}),
    NoteState.PAID: frozenset({NoteState.REORG_HOLD}),
}


@dataclass(frozen=True)
class AssetRecord:
    asset_id: str
    symbol: str
    network: str
    decimals: int
    stage: int
    status: str  # "ACTIVE" | "DISABLED"
    delivery_gated: bool
    issuance_txid: str | None
    max_peg_dev_bps: int | None
    activation_note: str
    updated_at: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "symbol": self.symbol,
            "network": self.network,
            "decimals": self.decimals,
            "stage": self.stage,
            "status": self.status,
            "delivery_gated": self.delivery_gated,
            "issuance_txid": self.issuance_txid,
            "max_peg_dev_bps": self.max_peg_dev_bps,
            "activation_note": self.activation_note,
            "updated_at": self.updated_at,
        }


DEFAULT_ASSET_MANIFEST: tuple[AssetRecord, ...] = (
    AssetRecord(
        asset_id=ERG_ASSET_ID,
        symbol="ERG",
        network="ergo",
        decimals=9,
        stage=1,
        status="ACTIVE",
        delivery_gated=False,
        issuance_txid=None,
        max_peg_dev_bps=None,
        activation_note="Stage 1 native ERG (nanoERG, 9 decimals) — ACTIVE by default.",
        updated_at=0,
    ),
    AssetRecord(
        asset_id=BTC_SATS_ASSET_ID,
        symbol="BTC_SATS",
        network="lightning",
        decimals=0,
        stage=2,
        status="ACTIVE",
        delivery_gated=False,
        issuance_txid=None,
        max_peg_dev_bps=None,
        activation_note="Stage 2 Bitcoin Lightning satoshis (0 decimals) — ACTIVE by default.",
        updated_at=0,
    ),
    AssetRecord(
        asset_id=MU_CLASS_ASSET_ID,
        symbol="MU_CLASS",
        network="compute",
        decimals=0,
        stage=3,
        status="ACTIVE",
        delivery_gated=True,
        issuance_txid=None,
        max_peg_dev_bps=None,
        activation_note="Stage 3 MU[class] GPU-second forwards — ACTIVE, delivery-gated (excluded from real-bill pool until delivered).",
        updated_at=0,
    ),
    AssetRecord(
        asset_id=USE_ASSET_ID,
        symbol="USE",
        network="ergo",
        decimals=0,
        stage=4,
        status="DISABLED",
        delivery_gated=False,
        issuance_txid=None,
        max_peg_dev_bps=None,
        activation_note=(
            "Stage 4 USE stablecoin — DISABLED by default (ADR-001 §4). "
            "Requires local full-node EIP-4 R6 decimals verification, issuance txid, "
            "and max_peg_dev_bps <= 200 peg circuit breaker via activate_asset()."
        ),
        updated_at=0,
    ),
)


@dataclass(frozen=True)
class PostingSpec:
    account_id: str
    asset_id: str
    amount: int  # signed non-zero atomic units (+debit / -credit)

    def __post_init__(self) -> None:
        if not isinstance(self.account_id, str) or not self.account_id:
            raise ConservationError("posting account_id must be a non-empty string")
        _validate_hex32(self.asset_id, "asset_id")
        if isinstance(self.amount, bool) or not isinstance(self.amount, int):
            raise ConservationError("posting amount must be an integer")
        if self.amount == 0:
            raise ConservationError("posting amount must be non-zero")
        max_abs = (1 << 63) - 1
        if self.amount < -max_abs or self.amount > max_abs:
            raise ConservationError(f"posting amount {self.amount} outside signed 64-bit safe range")


@dataclass(frozen=True)
class NoteRecord:
    note_id: str
    facility_id: str | None
    issuer_pubkey: str
    holder_pubkey: str
    asset_id: str
    principal_atoms: int
    maturity_ts: int
    state: NoteState
    version: int
    lock_generation: int
    created_at: int
    updated_at: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "note_id": self.note_id,
            "facility_id": self.facility_id,
            "issuer_pubkey": self.issuer_pubkey,
            "holder_pubkey": self.holder_pubkey,
            "asset_id": self.asset_id,
            "principal_atoms": str(self.principal_atoms),
            "maturity_ts": self.maturity_ts,
            "state": self.state.value,
            "version": self.version,
            "lock_generation": self.lock_generation,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class NoteLock:
    lock_id: str
    note_id: str
    purpose: str
    holder_ref: str
    note_version: int
    generation: int
    authorization_released: bool
    signer_intent_id: str | None
    expires_at: int
    status: str  # "ACTIVE" | "RELEASED" | "SUPERSEDED" | "CONSUMED"
    release_reason: str | None
    created_at: int
    updated_at: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "lock_id": self.lock_id,
            "note_id": self.note_id,
            "purpose": self.purpose,
            "holder_ref": self.holder_ref,
            "note_version": self.note_version,
            "generation": self.generation,
            "authorization_released": self.authorization_released,
            "signer_intent_id": self.signer_intent_id,
            "expires_at": self.expires_at,
            "status": self.status,
            "release_reason": self.release_reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class AssetPolicyLimit:
    """Per-asset spending and exposure policy caps enforced by MandateGuard."""

    asset_id: str
    max_single_atoms: int
    max_outstanding_atoms: int
    max_rolling_24h_atoms: int
    reserve_floor_atoms: int = 0
    max_fee_atoms: int = 0

    def __post_init__(self) -> None:
        _validate_hex32(self.asset_id, "asset_id")
        check_atomic_u64(self.max_single_atoms, allow_zero=True, name="max_single_atoms")
        check_atomic_u64(self.max_outstanding_atoms, allow_zero=True, name="max_outstanding_atoms")
        check_atomic_u64(self.max_rolling_24h_atoms, allow_zero=True, name="max_rolling_24h_atoms")
        check_atomic_u64(self.reserve_floor_atoms, allow_zero=True, name="reserve_floor_atoms")
        check_atomic_u64(self.max_fee_atoms, allow_zero=True, name="max_fee_atoms")

    def to_cbor_map(self) -> dict[int, Any]:
        return {
            0: bytes.fromhex(self.asset_id),
            1: self.max_single_atoms,
            2: self.max_outstanding_atoms,
            3: self.max_rolling_24h_atoms,
            4: self.reserve_floor_atoms,
            5: self.max_fee_atoms,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "max_single_atoms": str(self.max_single_atoms),
            "max_outstanding_atoms": str(self.max_outstanding_atoms),
            "max_rolling_24h_atoms": str(self.max_rolling_24h_atoms),
            "reserve_floor_atoms": str(self.reserve_floor_atoms),
            "max_fee_atoms": str(self.max_fee_atoms),
        }

    def has_nonzero_spend_authority(self) -> bool:
        return (
            self.max_single_atoms > 0
            or self.max_outstanding_atoms > 0
            or self.max_rolling_24h_atoms > 0
            or self.max_fee_atoms > 0
        )


@dataclass(frozen=True)
class OwnerMandate:
    """Owner-signed (`K_owner` Schnorr) policy mandate controlling isolated `MandateGuard`."""

    mandate_seq: int
    owner_pubkey: bytes
    bank_pubkey: bytes
    asset_limits: tuple[AssetPolicyLimit, ...]
    unsecured_incoming_max: int = 0
    allowed_ops: tuple[str, ...] = COLD_START_ALLOWED_OPS
    frozen: bool = False
    house_endorse_authorized: bool = False
    effective_at: int = 0
    owner_signature: bytes = b""

    def __post_init__(self) -> None:
        check_atomic_u64(self.mandate_seq, allow_zero=True, name="mandate_seq")
        validate_pubkey(self.owner_pubkey)
        validate_pubkey(self.bank_pubkey)
        check_atomic_u64(self.unsecured_incoming_max, allow_zero=True, name="unsecured_incoming_max")
        check_atomic_u64(self.effective_at, allow_zero=True, name="effective_at")
        if not isinstance(self.frozen, bool):
            raise PolicyViolationError("frozen must be a boolean")
        if not isinstance(self.house_endorse_authorized, bool):
            raise PolicyViolationError("house_endorse_authorized must be a boolean")
        seen_assets: set[str] = set()
        for lim in self.asset_limits:
            if not isinstance(lim, AssetPolicyLimit):
                raise PolicyViolationError("asset_limits entries must be AssetPolicyLimit")
            if lim.asset_id in seen_assets:
                raise PolicyViolationError(f"duplicate asset_id {lim.asset_id} in mandate")
            seen_assets.add(lim.asset_id)
        for op in self.allowed_ops:
            if op not in ALL_KNOWN_OPS:
                raise PolicyViolationError(f"unknown operation {op!r} in mandate allowed_ops")

    def canonical_cbor_map(self) -> dict[int, Any]:
        sorted_limits = sorted(self.asset_limits, key=lambda x: x.asset_id)
        sorted_ops = sorted(set(self.allowed_ops))
        return {
            0: 1,  # version
            1: self.mandate_seq,
            2: self.owner_pubkey,
            3: self.bank_pubkey,
            4: [lim.to_cbor_map() for lim in sorted_limits],
            5: self.unsecured_incoming_max,
            6: sorted_ops,
            7: self.frozen,
            8: self.house_endorse_authorized,
            9: self.effective_at,
        }

    def signing_digest(self) -> bytes:
        return domain_hash_cbor("valun/owner-mandate/1", self.canonical_cbor_map())

    def encode_cbor(self) -> bytes:
        return cbor_encode(self.canonical_cbor_map())

    def verify_signature(self) -> bool:
        if self.mandate_seq == 0 and not self.owner_signature:
            return True
        return schnorr_verify(self.owner_signature, self.signing_digest(), self.owner_pubkey)

    def sign(self, owner_keypair: KeyPair) -> OwnerMandate:
        if owner_keypair.pubkey != self.owner_pubkey:
            raise PolicyViolationError("owner_keypair pubkey does not match mandate.owner_pubkey")
        sig = owner_keypair.sign(self.signing_digest())
        return OwnerMandate(
            mandate_seq=self.mandate_seq,
            owner_pubkey=self.owner_pubkey,
            bank_pubkey=self.bank_pubkey,
            asset_limits=self.asset_limits,
            unsecured_incoming_max=self.unsecured_incoming_max,
            allowed_ops=self.allowed_ops,
            frozen=self.frozen,
            house_endorse_authorized=self.house_endorse_authorized,
            effective_at=self.effective_at,
            owner_signature=sig,
        )

    def limit_for(self, asset_id: str) -> AssetPolicyLimit | None:
        for lim in self.asset_limits:
            if lim.asset_id == asset_id:
                return lim
        return None

    def to_mcp_dict(self) -> dict[str, Any]:
        return {
            "mandate_seq": self.mandate_seq,
            "owner_pubkey": self.owner_pubkey.hex(),
            "bank_pubkey": self.bank_pubkey.hex(),
            "asset_limits": [lim.to_dict() for lim in sorted(self.asset_limits, key=lambda x: x.asset_id)],
            "unsecured_incoming_max": str(self.unsecured_incoming_max),
            "allowed_ops": sorted(set(self.allowed_ops)),
            "frozen": self.frozen,
            "house_endorse_authorized": self.house_endorse_authorized,
            "effective_at": self.effective_at,
            "owner_signature": self.owner_signature.hex(),
        }


def _validate_hex32(value: str, name: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise LedgerError(f"{name} must be a 64-char hex string (32 bytes)", error_code="E_INVALID_HEX")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise LedgerError(f"{name} is not valid hex", error_code="E_INVALID_HEX") from exc
    if len(raw) != 32 or value != value.lower():
        raise LedgerError(f"{name} must be 64-char lowercase hex", error_code="E_INVALID_HEX")
    return value


def _validate_pubkey_hex(value: str, name: str = "pubkey") -> bytes:
    if not isinstance(value, str) or len(value) != 66 or value != value.lower():
        raise LedgerError(f"{name} must be 66-char lowercase compressed secp256k1 hex", error_code="E_INVALID_PUBKEY")
    try:
        raw = bytes.fromhex(value)
        validate_pubkey(raw)
    except Exception as exc:
        raise LedgerError(f"invalid {name}: {exc}", error_code="E_INVALID_PUBKEY") from exc
    return raw


def _now_ts(override: int | None = None) -> int:
    if override is None:
        return int(time.time())
    if isinstance(override, bool) or not isinstance(override, int) or override < 0 or override > (1 << 63) - 1:
        raise LedgerError(f"invalid timestamp {override!r}", error_code="E_INVALID_TIMESTAMP")
    return override


# ---------------------------------------------------------------------------
# SQLite Schema (v01 §8 STRICT tables + conservation/immutability triggers)
# ---------------------------------------------------------------------------

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS asset_manifest (
    asset_id TEXT PRIMARY KEY,
    symbol TEXT NOT NULL,
    network TEXT NOT NULL,
    decimals INTEGER NOT NULL CHECK(decimals >= 0 AND decimals <= 18),
    stage INTEGER NOT NULL CHECK(stage >= 1 AND stage <= 5),
    status TEXT NOT NULL CHECK(status IN ('ACTIVE','DISABLED')),
    delivery_gated INTEGER NOT NULL DEFAULT 0 CHECK(delivery_gated IN (0, 1)),
    issuance_txid TEXT,
    max_peg_dev_bps INTEGER,
    activation_note TEXT NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS objects (
    object_id TEXT PRIMARY KEY,
    object_type TEXT NOT NULL,
    asset_id TEXT REFERENCES asset_manifest(asset_id),
    payload_cbor BLOB NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS notes (
    note_id TEXT PRIMARY KEY,
    facility_id TEXT,
    issuer_pubkey TEXT NOT NULL,
    holder_pubkey TEXT NOT NULL,
    asset_id TEXT NOT NULL REFERENCES asset_manifest(asset_id),
    principal_atoms INTEGER NOT NULL CHECK(principal_atoms > 0),
    maturity_ts INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'DRAFT','OFFERED','ISSUE_PENDING','LIVE','LOCKED','COMMIT_PENDING',
        'EXTINGUISHED','OVERDUE','SETTLING','PAID','DISPUTED','REORG_HOLD'
    )),
    version INTEGER NOT NULL DEFAULT 1 CHECK(version >= 1),
    lock_generation INTEGER NOT NULL DEFAULT 0 CHECK(lock_generation >= 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS operations (
    request_id TEXT PRIMARY KEY,
    tool_name TEXT NOT NULL,
    args_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('PENDING','COMMITTED','FAILED','UNKNOWN')),
    response_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS signer_intents (
    intent_id TEXT PRIMARY KEY,
    operation_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    asset_id TEXT NOT NULL REFERENCES asset_manifest(asset_id),
    exposure_atoms INTEGER NOT NULL CHECK(exposure_atoms >= 0),
    mandate_seq INTEGER NOT NULL CHECK(mandate_seq >= 0),
    signing_digest_hex TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'RESERVED','RELEASED','EXPIRED_UNCERTAIN','FINALIZED','CONFLICT_EXCLUDED'
    )),
    signature_hex TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_signer_intents_asset_state
    ON signer_intents(asset_id, state, created_at);

CREATE TABLE IF NOT EXISTS locks (
    lock_id TEXT PRIMARY KEY,
    note_id TEXT NOT NULL REFERENCES notes(note_id),
    purpose TEXT NOT NULL,
    holder_ref TEXT NOT NULL,
    note_version INTEGER NOT NULL CHECK(note_version >= 1),
    generation INTEGER NOT NULL CHECK(generation >= 0),
    authorization_released INTEGER NOT NULL DEFAULT 0 CHECK(authorization_released IN (0, 1)),
    signer_intent_id TEXT REFERENCES signer_intents(intent_id),
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ACTIVE','RELEASED','SUPERSEDED','CONSUMED')),
    release_reason TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_locks_one_active_per_note
    ON locks(note_id) WHERE status = 'ACTIVE';

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    account_type TEXT NOT NULL CHECK(account_type IN (
        'ASSET','LIABILITY','EQUITY','RESERVE','CLEARING','REVENUE','EXPENSE'
    )),
    asset_id TEXT NOT NULL REFERENCES asset_manifest(asset_id),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS journal (
    journal_id INTEGER PRIMARY KEY AUTOINCREMENT,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    memo TEXT NOT NULL,
    postings_digest TEXT NOT NULL,
    sealed INTEGER NOT NULL DEFAULT 0 CHECK(sealed IN (0, 1)),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS postings (
    posting_id INTEGER PRIMARY KEY AUTOINCREMENT,
    journal_id INTEGER NOT NULL REFERENCES journal(journal_id),
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    asset_id TEXT NOT NULL REFERENCES asset_manifest(asset_id),
    amount INTEGER NOT NULL CHECK(amount != 0),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_postings_journal_asset
    ON postings(journal_id, asset_id);

CREATE INDEX IF NOT EXISTS idx_postings_account
    ON postings(account_id, asset_id);

CREATE TABLE IF NOT EXISTS settlements (
    settlement_id TEXT PRIMARY KEY,
    obligation_id TEXT NOT NULL,
    rail TEXT NOT NULL CHECK(rail IN ('ERGO','LIGHTNING')),
    payment_request_id TEXT NOT NULL,
    asset_id TEXT NOT NULL REFERENCES asset_manifest(asset_id),
    amount_atoms INTEGER NOT NULL CHECK(amount_atoms > 0),
    max_fee_atoms INTEGER NOT NULL CHECK(max_fee_atoms >= 0),
    actual_fee_atoms INTEGER CHECK(actual_fee_atoms IS NULL OR actual_fee_atoms >= 0),
    state TEXT NOT NULL CHECK(state IN ('INITIATED','BROADCAST','CONFIRMED','FAILED','UNKNOWN')),
    signer_intent_id TEXT REFERENCES signer_intents(intent_id),
    external_ref TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_settlements_obligation
    ON settlements(obligation_id, state);

CREATE TABLE IF NOT EXISTS mandates (
    mandate_seq INTEGER PRIMARY KEY CHECK(mandate_seq >= 0),
    owner_pubkey TEXT NOT NULL,
    bank_pubkey TEXT NOT NULL,
    mandate_hash TEXT NOT NULL UNIQUE,
    mandate_cbor BLOB NOT NULL,
    owner_signature TEXT NOT NULL,
    frozen INTEGER NOT NULL CHECK(frozen IN (0, 1)),
    house_endorse_authorized INTEGER NOT NULL DEFAULT 0 CHECK(house_endorse_authorized IN (0, 1)),
    unsecured_incoming_max INTEGER NOT NULL DEFAULT 0 CHECK(unsecured_incoming_max >= 0),
    allowed_ops_json TEXT NOT NULL,
    asset_limits_json TEXT NOT NULL,
    effective_at INTEGER NOT NULL,
    installed_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS guard_state (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    owner_pubkey TEXT NOT NULL,
    bank_pubkey TEXT NOT NULL,
    self_frozen INTEGER NOT NULL DEFAULT 0 CHECK(self_frozen IN (0, 1)),
    self_frozen_at INTEGER,
    self_frozen_reason TEXT,
    self_frozen_at_mandate_seq INTEGER NOT NULL DEFAULT 0 CHECK(self_frozen_at_mandate_seq >= 0)
) STRICT;

-- ---------------------------------------------------------------------------
-- Double-Entry Per-Asset Conservation & Append-Only Triggers
-- ---------------------------------------------------------------------------

CREATE TRIGGER IF NOT EXISTS trg_journal_insert_unsealed
BEFORE INSERT ON journal
WHEN NEW.sealed != 0
BEGIN
    SELECT RAISE(ABORT, 'journal entries must be inserted with sealed=0 before postings');
END;

CREATE TRIGGER IF NOT EXISTS trg_journal_seal_conservation
BEFORE UPDATE ON journal
WHEN OLD.sealed = 0
BEGIN
    SELECT CASE
        WHEN NEW.sealed != 1
        THEN RAISE(ABORT, 'unsealed journal entry may only transition to sealed=1')
    END;
    SELECT CASE
        WHEN NEW.prev_hash != OLD.prev_hash
          OR NEW.entry_hash != OLD.entry_hash
          OR NEW.event_type != OLD.event_type
          OR NEW.ref_id != OLD.ref_id
          OR NEW.memo != OLD.memo
          OR NEW.postings_digest != OLD.postings_digest
          OR NEW.created_at != OLD.created_at
        THEN RAISE(ABORT, 'journal header fields cannot be altered during sealing')
    END;
    SELECT CASE
        WHEN (SELECT COUNT(*) FROM postings WHERE journal_id = NEW.journal_id) < 2
        THEN RAISE(ABORT, 'journal entry requires at least 2 postings')
    END;
    SELECT CASE
        WHEN EXISTS (
            SELECT 1 FROM postings
            WHERE journal_id = NEW.journal_id
            GROUP BY asset_id
            HAVING SUM(amount) != 0
        )
        THEN RAISE(ABORT, 'double-entry conservation violated: SUM(amount) != 0 for asset_id')
    END;
    SELECT CASE
        WHEN EXISTS (
            SELECT 1 FROM postings p
            JOIN accounts a ON a.account_id = p.account_id
            WHERE p.journal_id = NEW.journal_id AND p.asset_id != a.asset_id
        )
        THEN RAISE(ABORT, 'cross-asset account mismatch in postings')
    END;
END;

CREATE TRIGGER IF NOT EXISTS trg_journal_immutable_update
BEFORE UPDATE ON journal
WHEN OLD.sealed = 1
BEGIN
    SELECT RAISE(ABORT, 'sealed journal entries are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_journal_no_delete
BEFORE DELETE ON journal
BEGIN
    SELECT RAISE(ABORT, 'journal entries are append-only and cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_postings_insert_guard
BEFORE INSERT ON postings
BEGIN
    SELECT CASE
        WHEN (SELECT sealed FROM journal WHERE journal_id = NEW.journal_id) != 0
        THEN RAISE(ABORT, 'cannot insert postings into a sealed journal entry')
    END;
    SELECT CASE
        WHEN (SELECT asset_id FROM accounts WHERE account_id = NEW.account_id) != NEW.asset_id
        THEN RAISE(ABORT, 'posting asset_id does not match account asset_id')
    END;
END;

CREATE TRIGGER IF NOT EXISTS trg_postings_no_update
BEFORE UPDATE ON postings
BEGIN
    SELECT RAISE(ABORT, 'postings are append-only and cannot be updated');
END;

CREATE TRIGGER IF NOT EXISTS trg_postings_no_delete
BEFORE DELETE ON postings
BEGIN
    SELECT RAISE(ABORT, 'postings are append-only and cannot be deleted');
END;
"""


# ---------------------------------------------------------------------------
# ValunLedger
# ---------------------------------------------------------------------------


class ValunLedger:
    """Crash-safe SQLite WAL double-entry ledger with BLAKE2b-256 hash-chained journal."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.db_path,
            isolation_level=None,  # explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_pragmas()
        self._init_schema()
        self._seed_default_assets()
        self._seed_default_accounts()

    def _configure_pragmas(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.execute("PRAGMA busy_timeout=5000;")

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            # executescript resets pragmas only if reconnecting, keep explicit pragmas active
            self._conn.execute("PRAGMA foreign_keys=ON;")

    def _seed_default_assets(self) -> None:
        with self._lock:
            self._begin_immediate()
            try:
                for asset in DEFAULT_ASSET_MANIFEST:
                    self._conn.execute(
                        """
                        INSERT OR IGNORE INTO asset_manifest (
                            asset_id, symbol, network, decimals, stage, status,
                            delivery_gated, issuance_txid, max_peg_dev_bps,
                            activation_note, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            asset.asset_id,
                            asset.symbol,
                            asset.network,
                            asset.decimals,
                            asset.stage,
                            asset.status,
                            1 if asset.delivery_gated else 0,
                            asset.issuance_txid,
                            asset.max_peg_dev_bps,
                            asset.activation_note,
                            asset.updated_at,
                        ),
                    )
                self._commit()
            except Exception:
                self._rollback()
                raise

    def _seed_default_accounts(self) -> None:
        """Ensure standard double-entry books exist per asset (segregated by asset_id)."""
        account_templates = (
            ("reserve", "RESERVE"),
            ("equity", "EQUITY"),
            ("notes_payable", "LIABILITY"),
            ("notes_receivable", "ASSET"),
            ("clearing", "CLEARING"),
            ("endorse_reserve", "RESERVE"),
            ("fee_expense", "EXPENSE"),
            ("premium_revenue", "REVENUE"),
        )
        with self._lock:
            self._begin_immediate()
            try:
                for asset in DEFAULT_ASSET_MANIFEST:
                    for slug, acc_type in account_templates:
                        acc_id = f"{slug}:{asset.asset_id}"
                        self._conn.execute(
                            """
                            INSERT OR IGNORE INTO accounts (
                                account_id, name, account_type, asset_id, created_at
                            ) VALUES (?, ?, ?, ?, 0)
                            """,
                            (acc_id, f"{slug} ({asset.symbol})", acc_type, asset.asset_id),
                        )
                self._commit()
            except Exception:
                self._rollback()
                raise

    def _begin_immediate(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")

    def _commit(self) -> None:
        self._conn.execute("COMMIT")

    def _rollback(self) -> None:
        if self._conn.in_transaction:
            self._conn.execute("ROLLBACK")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    # -----------------------------------------------------------------------
    # Asset Manifest & ADR-001 §4 USE Activation Gate
    # -----------------------------------------------------------------------

    def _row_to_asset(self, row: sqlite3.Row) -> AssetRecord:
        return AssetRecord(
            asset_id=row["asset_id"],
            symbol=row["symbol"],
            network=row["network"],
            decimals=int(row["decimals"]),
            stage=int(row["stage"]),
            status=row["status"],
            delivery_gated=bool(row["delivery_gated"]),
            issuance_txid=row["issuance_txid"],
            max_peg_dev_bps=int(row["max_peg_dev_bps"]) if row["max_peg_dev_bps"] is not None else None,
            activation_note=row["activation_note"],
            updated_at=int(row["updated_at"]),
        )

    def get_asset(self, asset_id: str) -> AssetRecord:
        _validate_hex32(asset_id, "asset_id")
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM asset_manifest WHERE asset_id = ?", (asset_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"unknown asset_id {asset_id}", error_code="E_UNKNOWN_ASSET")
            return self._row_to_asset(row)

    def list_assets(self) -> list[AssetRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM asset_manifest ORDER BY stage ASC, asset_id ASC"
            ).fetchall()
            return [self._row_to_asset(r) for r in rows]

    def require_active_asset(self, asset_id: str) -> AssetRecord:
        asset = self.get_asset(asset_id)
        if asset.status != "ACTIVE":
            raise AssetDisabledError(
                f"asset {asset.symbol} ({asset.asset_id}) is DISABLED: {asset.activation_note}"
            )
        return asset

    def activate_asset(
        self,
        asset_id: str,
        *,
        decimals: int,
        issuance_txid: str,
        max_peg_dev_bps: int,
        eip4_verified: bool = True,
        circuit_breaker_active: bool = True,
        now_ts: int | None = None,
    ) -> AssetRecord:
        """Activate a DISABLED denomination (e.g. USE) only after verifying EIP-4 & peg gates."""
        _validate_hex32(asset_id, "asset_id")
        if not isinstance(eip4_verified, bool) or not eip4_verified:
            raise AssetDisabledError("cannot activate asset without verified EIP-4 R6 decimals")
        if not isinstance(circuit_breaker_active, bool) or not circuit_breaker_active:
            raise AssetDisabledError("cannot activate asset without active peg circuit breaker")
        if isinstance(decimals, bool) or not isinstance(decimals, int) or not (0 <= decimals <= 18):
            raise AssetDisabledError(f"invalid EIP-4 decimals: {decimals!r}")
        if not isinstance(issuance_txid, str) or len(issuance_txid) != 64:
            raise AssetDisabledError("issuance_txid must be a 64-char hex Ergo transaction ID")
        try:
            _validate_hex32(issuance_txid, "issuance_txid")
        except LedgerError as exc:
            raise AssetDisabledError(f"invalid issuance_txid: {exc}") from exc
        if isinstance(max_peg_dev_bps, bool) or not isinstance(max_peg_dev_bps, int):
            raise AssetDisabledError("max_peg_dev_bps must be an integer")
        if not (0 <= max_peg_dev_bps <= MAX_PEG_DEV_BPS):
            raise AssetDisabledError(
                f"max_peg_dev_bps={max_peg_dev_bps} exceeds maximum allowed {MAX_PEG_DEV_BPS} bps (2.00%)"
            )

        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    "SELECT * FROM asset_manifest WHERE asset_id = ?", (asset_id,)
                ).fetchone()
                if row is None:
                    raise LedgerError(f"unknown asset_id {asset_id}", error_code="E_UNKNOWN_ASSET")
                note = (
                    f"Activated via verified EIP-4 decimals={decimals}, "
                    f"issuance_txid={issuance_txid}, max_peg_dev_bps={max_peg_dev_bps}."
                )
                self._conn.execute(
                    """
                    UPDATE asset_manifest
                    SET status = 'ACTIVE',
                        decimals = ?,
                        issuance_txid = ?,
                        max_peg_dev_bps = ?,
                        activation_note = ?,
                        updated_at = ?
                    WHERE asset_id = ?
                    """,
                    (decimals, issuance_txid, max_peg_dev_bps, note, ts, asset_id),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
            return self.get_asset(asset_id)

    # -----------------------------------------------------------------------
    # Accounts & Double-Entry Hash-Chained Journal
    # -----------------------------------------------------------------------

    def create_account(
        self,
        account_id: str,
        *,
        name: str,
        account_type: str,
        asset_id: str,
        now_ts: int | None = None,
    ) -> None:
        self.get_asset(asset_id)
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                self._conn.execute(
                    """
                    INSERT INTO accounts (account_id, name, account_type, asset_id, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (account_id, name, account_type, asset_id, ts),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise

    def account_balance(self, account_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(SUM(amount), 0) AS bal FROM postings WHERE account_id = ?",
                (account_id,),
            ).fetchone()
            return int(row["bal"]) if row else 0

    def reserve_balance(self, asset_id: str) -> int:
        """Total positive liquid reserve balance across RESERVE accounts for `asset_id`."""
        _validate_hex32(asset_id, "asset_id")
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COALESCE(SUM(p.amount), 0) AS bal
                FROM postings p
                JOIN accounts a ON a.account_id = p.account_id
                WHERE a.account_type = 'RESERVE' AND p.asset_id = ?
                """,
                (asset_id,),
            ).fetchone()
            return int(row["bal"]) if row else 0

    def fund_reserve(
        self,
        asset_id: str,
        amount_atoms: int,
        *,
        ref_id: str = "owner-funding",
        memo: str = "Reserve funding",
        now_ts: int | None = None,
    ) -> int:
        """Convenience double-entry reserve funding (+RESERVE, -EQUITY)."""
        check_atomic_u64(amount_atoms, allow_zero=False, name="amount_atoms")
        self.require_active_asset(asset_id)
        return self.post_journal_entry(
            event_type="RESERVE_FUND",
            ref_id=ref_id,
            memo=memo,
            postings=(
                PostingSpec(f"reserve:{asset_id}", asset_id, amount_atoms),
                PostingSpec(f"equity:{asset_id}", asset_id, -amount_atoms),
            ),
            now_ts=now_ts,
        )

    @staticmethod
    def _compute_postings_digest(postings: list[tuple[str, str, int]]) -> str:
        return domain_hash_cbor(
            "valun/journal-postings/1",
            [[acc_id, asset_id, amt] for acc_id, asset_id, amt in postings],
        ).hex()

    @staticmethod
    def _compute_entry_hash(
        journal_id: int,
        prev_hash: str,
        event_type: str,
        ref_id: str,
        memo: str,
        postings_digest: str,
        created_at: int,
    ) -> str:
        return domain_hash_cbor(
            "valun/journal-entry/1",
            {
                0: journal_id,
                1: prev_hash,
                2: event_type,
                3: ref_id,
                4: memo,
                5: postings_digest,
                6: created_at,
            },
        ).hex()

    def post_journal_entry(
        self,
        *,
        event_type: str,
        ref_id: str,
        memo: str,
        postings: tuple[PostingSpec, ...] | list[PostingSpec],
        now_ts: int | None = None,
    ) -> int:
        """Atomically append a BLAKE2b-256 hash-chained, per-asset balanced journal entry."""
        if len(postings) < 2:
            raise ConservationError("journal entry requires at least 2 postings")

        # Validate per-asset zero sum and active assets BEFORE opening write lock
        totals_by_asset: dict[str, int] = {}
        for p in postings:
            if not isinstance(p, PostingSpec):
                raise ConservationError("postings must be PostingSpec instances")
            self.require_active_asset(p.asset_id)
            totals_by_asset[p.asset_id] = totals_by_asset.get(p.asset_id, 0) + p.amount
        for asset_id, total in totals_by_asset.items():
            if total != 0:
                raise ConservationError(
                    f"double-entry conservation violated for asset {asset_id}: SUM(amount) = {total} != 0"
                )

        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                journal_id = self._post_journal_entry_in_tx(
                    event_type=event_type,
                    ref_id=ref_id,
                    memo=memo,
                    postings=list(postings),
                    ts=ts,
                )
                self._commit()
                return journal_id
            except sqlite3.Error as exc:
                self._rollback()
                raise ConservationError(f"SQLite conservation/ledger constraint failed: {exc}") from exc
            except Exception:
                self._rollback()
                raise

    def _post_journal_entry_in_tx(
        self,
        *,
        event_type: str,
        ref_id: str,
        memo: str,
        postings: list[PostingSpec],
        ts: int,
    ) -> int:
        # Validate every account exists, matches posting asset_id, and cumulative balances cannot overflow 64-bit SQLite SUM()
        max_i64 = (1 << 63) - 1
        delta_by_account: dict[str, int] = {}
        delta_reserve_by_asset: dict[str, int] = {}
        running_by_asset: dict[str, int] = {}
        for p in postings:
            acc = self._conn.execute(
                "SELECT asset_id, account_type FROM accounts WHERE account_id = ?", (p.account_id,)
            ).fetchone()
            if acc is None:
                raise ConservationError(f"unknown account_id {p.account_id!r}")
            if acc["asset_id"] != p.asset_id:
                raise ConservationError(
                    f"cross-asset mismatch: account {p.account_id} has asset {acc['asset_id']}, posting has {p.asset_id}"
                )
            running = running_by_asset.get(p.asset_id, 0) + p.amount
            if running < -max_i64 or running > max_i64:
                raise ConservationError(
                    f"intra-entry partial sum for asset {p.asset_id} exceeds signed 64-bit safe range"
                )
            running_by_asset[p.asset_id] = running
            delta_by_account[p.account_id] = delta_by_account.get(p.account_id, 0) + p.amount
            if acc["account_type"] == "RESERVE":
                delta_reserve_by_asset[p.asset_id] = delta_reserve_by_asset.get(p.asset_id, 0) + p.amount

        for acc_id, delta in delta_by_account.items():
            cur_row = self._conn.execute(
                "SELECT COALESCE(SUM(amount), 0) AS bal FROM postings WHERE account_id = ?",
                (acc_id,),
            ).fetchone()
            new_bal = (int(cur_row["bal"]) if cur_row else 0) + delta
            if new_bal < -max_i64 or new_bal > max_i64:
                raise ConservationError(
                    f"cumulative balance for account {acc_id} would overflow signed 64-bit safe range"
                )

        for aid, r_delta in delta_reserve_by_asset.items():
            res_row = self._conn.execute(
                """
                SELECT COALESCE(SUM(p.amount), 0) AS bal
                FROM postings p
                JOIN accounts a ON a.account_id = p.account_id
                WHERE a.account_type = 'RESERVE' AND p.asset_id = ?
                """,
                (aid,),
            ).fetchone()
            new_res = (int(res_row["bal"]) if res_row else 0) + r_delta
            if new_res < -max_i64 or new_res > max_i64:
                raise ConservationError(
                    f"cumulative reserve balance for asset {aid} would overflow signed 64-bit safe range"
                )

        last = self._conn.execute(
            "SELECT journal_id, entry_hash FROM journal ORDER BY journal_id DESC LIMIT 1"
        ).fetchone()
        next_id = 1 if last is None else int(last["journal_id"]) + 1
        prev_hash = GENESIS_JOURNAL_HASH if last is None else str(last["entry_hash"])

        ordered = [(p.account_id, p.asset_id, p.amount) for p in postings]
        postings_digest = self._compute_postings_digest(ordered)
        entry_hash = self._compute_entry_hash(
            next_id, prev_hash, event_type, ref_id, memo, postings_digest, ts
        )

        self._conn.execute(
            """
            INSERT INTO journal (
                journal_id, prev_hash, entry_hash, event_type, ref_id,
                memo, postings_digest, sealed, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (next_id, prev_hash, entry_hash, event_type, ref_id, memo, postings_digest, ts),
        )
        for acc_id, asset_id, amt in ordered:
            self._conn.execute(
                """
                INSERT INTO postings (journal_id, account_id, asset_id, amount, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (next_id, acc_id, asset_id, amt, ts),
            )
        # Sealing triggers SQLite's per-(journal_id, asset_id) SUM(amount) == 0 check!
        self._conn.execute("UPDATE journal SET sealed = 1 WHERE journal_id = ?", (next_id,))
        return next_id

    # -----------------------------------------------------------------------
    # Content-Addressed Authenticated Objects
    # -----------------------------------------------------------------------

    def register_object(
        self,
        object_type: str,
        payload_obj: Any,
        *,
        asset_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        now_ts: int | None = None,
    ) -> str:
        """Persist a canonical CBOR authenticated commercial object and return its 64-hex object_id."""
        if not isinstance(object_type, str) or not object_type:
            raise LedgerError("object_type must be a non-empty string")
        if asset_id is not None:
            self.get_asset(asset_id)
        payload_cbor = cbor_encode(payload_obj)
        tag = f"valun/object/{object_type.lower()}/1"
        object_id = domain_hash_cbor(tag, payload_obj).hex()
        meta_json = jcs_encode(metadata if metadata is not None else {}).decode("utf-8")
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                existing = self._conn.execute(
                    "SELECT payload_cbor FROM objects WHERE object_id = ?", (object_id,)
                ).fetchone()
                if existing is None:
                    self._conn.execute(
                        """
                        INSERT INTO objects (
                            object_id, object_type, asset_id, payload_cbor, metadata_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (object_id, object_type, asset_id, payload_cbor, meta_json, ts),
                    )
                self._commit()
                return object_id
            except Exception:
                self._rollback()
                raise

    def get_object(self, object_id: str, *, expected_type: str | None = None) -> dict[str, Any]:
        _validate_hex32(object_id, "object_id")
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM objects WHERE object_id = ?", (object_id,)
            ).fetchone()
            if row is None:
                raise LedgerError(f"authenticated object {object_id} not found", error_code="E_OBJECT_NOT_FOUND")
            if expected_type is not None and row["object_type"] != expected_type:
                raise LedgerError(
                    f"object {object_id} has type {row['object_type']!r}, expected {expected_type!r}",
                    error_code="E_OBJECT_TYPE",
                )
            return {
                "object_id": row["object_id"],
                "object_type": row["object_type"],
                "asset_id": row["asset_id"],
                "payload_cbor": bytes(row["payload_cbor"]),
                "metadata": json.loads(row["metadata_json"]),
                "created_at": int(row["created_at"]),
            }

    # -----------------------------------------------------------------------
    # Notes Lifecycle
    # -----------------------------------------------------------------------

    def _row_to_note(self, row: sqlite3.Row) -> NoteRecord:
        return NoteRecord(
            note_id=row["note_id"],
            facility_id=row["facility_id"],
            issuer_pubkey=row["issuer_pubkey"],
            holder_pubkey=row["holder_pubkey"],
            asset_id=row["asset_id"],
            principal_atoms=int(row["principal_atoms"]),
            maturity_ts=int(row["maturity_ts"]),
            state=NoteState(row["state"]),
            version=int(row["version"]),
            lock_generation=int(row["lock_generation"]),
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
        )

    def create_note(
        self,
        *,
        note_id: str,
        issuer_pubkey: str,
        holder_pubkey: str,
        asset_id: str,
        principal_atoms: int,
        maturity_ts: int,
        facility_id: str | None = None,
        initial_state: NoteState = NoteState.DRAFT,
        now_ts: int | None = None,
    ) -> NoteRecord:
        _validate_hex32(note_id, "note_id")
        _validate_pubkey_hex(issuer_pubkey, "issuer_pubkey")
        _validate_pubkey_hex(holder_pubkey, "holder_pubkey")
        self.require_active_asset(asset_id)
        check_atomic_u64(principal_atoms, allow_zero=False, name="principal_atoms")
        check_atomic_u64(maturity_ts, allow_zero=True, name="maturity_ts")
        if facility_id is not None:
            _validate_hex32(facility_id, "facility_id")
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                self._conn.execute(
                    """
                    INSERT INTO notes (
                        note_id, facility_id, issuer_pubkey, holder_pubkey, asset_id,
                        principal_atoms, maturity_ts, state, version, lock_generation,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)
                    """,
                    (
                        note_id,
                        facility_id,
                        issuer_pubkey,
                        holder_pubkey,
                        asset_id,
                        principal_atoms,
                        maturity_ts,
                        initial_state.value,
                        ts,
                        ts,
                    ),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
            return self.get_note(note_id)

    def get_note(self, note_id: str) -> NoteRecord:
        _validate_hex32(note_id, "note_id")
        with self._lock:
            row = self._conn.execute("SELECT * FROM notes WHERE note_id = ?", (note_id,)).fetchone()
            if row is None:
                raise LedgerError(f"note {note_id} not found", error_code="E_NOTE_NOT_FOUND")
            return self._row_to_note(row)

    def transition_note(
        self,
        note_id: str,
        new_state: NoteState,
        *,
        expected_version: int | None = None,
        now_ts: int | None = None,
    ) -> NoteRecord:
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute("SELECT * FROM notes WHERE note_id = ?", (note_id,)).fetchone()
                if row is None:
                    raise LedgerError(f"note {note_id} not found", error_code="E_NOTE_NOT_FOUND")
                cur_state = NoteState(row["state"])
                cur_ver = int(row["version"])
                if expected_version is not None and cur_ver != expected_version:
                    raise NoteTransitionError(
                        f"note {note_id} version mismatch: expected {expected_version}, got {cur_ver}"
                    )
                if new_state not in VALID_NOTE_TRANSITIONS[cur_state]:
                    raise NoteTransitionError(
                        f"illegal note state transition {cur_state.value} -> {new_state.value}"
                    )
                # Guard: cannot transition LOCKED -> LIVE while an ACTIVE signed lock exists
                if cur_state in (NoteState.LOCKED, NoteState.COMMIT_PENDING) and new_state == NoteState.LIVE:
                    active_lock = self._conn.execute(
                        "SELECT lock_id, authorization_released FROM locks WHERE note_id = ? AND status = 'ACTIVE'",
                        (note_id,),
                    ).fetchone()
                    if active_lock is not None:
                        raise SignedLockSafetyError(
                            f"cannot unlock note {note_id} while active lock {active_lock['lock_id']} exists"
                        )
                self._conn.execute(
                    "UPDATE notes SET state = ?, version = version + 1, updated_at = ? WHERE note_id = ?",
                    (new_state.value, ts, note_id),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
            return self.get_note(note_id)

    # -----------------------------------------------------------------------
    # Non-Timeout Signed Lock Safety
    # -----------------------------------------------------------------------

    def _row_to_lock(self, row: sqlite3.Row) -> NoteLock:
        return NoteLock(
            lock_id=row["lock_id"],
            note_id=row["note_id"],
            purpose=row["purpose"],
            holder_ref=row["holder_ref"],
            note_version=int(row["note_version"]),
            generation=int(row["generation"]),
            authorization_released=bool(row["authorization_released"]),
            signer_intent_id=row["signer_intent_id"],
            expires_at=int(row["expires_at"]),
            status=row["status"],
            release_reason=row["release_reason"],
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
        )

    def get_lock(self, lock_id: str) -> NoteLock:
        with self._lock:
            row = self._conn.execute("SELECT * FROM locks WHERE lock_id = ?", (lock_id,)).fetchone()
            if row is None:
                raise LockStateError(f"lock {lock_id} not found")
            return self._row_to_lock(row)

    def get_active_lock(self, note_id: str) -> NoteLock | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM locks WHERE note_id = ? AND status = 'ACTIVE'", (note_id,)
            ).fetchone()
            return self._row_to_lock(row) if row else None

    def acquire_note_lock(
        self,
        note_id: str,
        *,
        purpose: str,
        holder_ref: str,
        ttl_sec: int = 300,
        now_ts: int | None = None,
    ) -> NoteLock:
        """Acquire an unsigned TTL lock on a LIVE note (`authorization_released=0`)."""
        if isinstance(ttl_sec, bool) or not isinstance(ttl_sec, int) or ttl_sec <= 0 or ttl_sec > 86_400:
            raise LockStateError("ttl_sec must be an integer in [1, 86400]")
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                note = self._conn.execute("SELECT * FROM notes WHERE note_id = ?", (note_id,)).fetchone()
                if note is None:
                    raise LedgerError(f"note {note_id} not found", error_code="E_NOTE_NOT_FOUND")
                if NoteState(note["state"]) != NoteState.LIVE:
                    raise LockStateError(f"note {note_id} must be LIVE to acquire lock (got {note['state']})")
                existing = self._conn.execute(
                    "SELECT lock_id FROM locks WHERE note_id = ? AND status = 'ACTIVE'", (note_id,)
                ).fetchone()
                if existing is not None:
                    raise LockStateError(f"note {note_id} already has active lock {existing['lock_id']}")

                new_version = int(note["version"]) + 1
                gen = int(note["lock_generation"])
                lock_id = domain_hash_cbor(
                    "valun/note-lock/1", [note_id, purpose, holder_ref, new_version, gen, ts]
                ).hex()
                self._conn.execute(
                    "UPDATE notes SET state = ?, version = ?, updated_at = ? WHERE note_id = ?",
                    (NoteState.LOCKED.value, new_version, ts, note_id),
                )
                self._conn.execute(
                    """
                    INSERT INTO locks (
                        lock_id, note_id, purpose, holder_ref, note_version, generation,
                        authorization_released, signer_intent_id, expires_at, status,
                        release_reason, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, 'ACTIVE', NULL, ?, ?)
                    """,
                    (lock_id, note_id, purpose, holder_ref, new_version, gen, ts + ttl_sec, ts, ts),
                )
                self._commit()
                return self.get_lock(lock_id)
            except Exception:
                self._rollback()
                raise

    def mark_lock_authorization_released(
        self,
        lock_id: str,
        *,
        signer_intent_id: str | None = None,
        move_to_commit_pending: bool = True,
        now_ts: int | None = None,
    ) -> NoteLock:
        """Irreversibly mark lock as `authorization_released=1` (disables wall-clock expiry)."""
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                lock = self._conn.execute("SELECT * FROM locks WHERE lock_id = ?", (lock_id,)).fetchone()
                if lock is None:
                    raise LockStateError(f"lock {lock_id} not found")
                if lock["status"] != "ACTIVE":
                    raise LockStateError(f"lock {lock_id} is not ACTIVE (status={lock['status']})")
                self._conn.execute(
                    """
                    UPDATE locks
                    SET authorization_released = 1,
                        signer_intent_id = COALESCE(?, signer_intent_id),
                        updated_at = ?
                    WHERE lock_id = ?
                    """,
                    (signer_intent_id, ts, lock_id),
                )
                if move_to_commit_pending:
                    self._conn.execute(
                        "UPDATE notes SET state = ?, version = version + 1, updated_at = ? WHERE note_id = ?",
                        (NoteState.COMMIT_PENDING.value, ts, lock["note_id"]),
                    )
                self._commit()
                return self.get_lock(lock_id)
            except Exception:
                self._rollback()
                raise

    def expire_unsigned_locks(self, *, now_ts: int | None = None) -> list[str]:
        """Expire ONLY unsigned (`authorization_released=0`) active locks past `expires_at`.

        Locks with `authorization_released=1` are NEVER unlocked by wall-clock expiration.
        """
        ts = _now_ts(now_ts)
        released_ids: list[str] = []
        with self._lock:
            self._begin_immediate()
            try:
                rows = self._conn.execute(
                    """
                    SELECT lock_id, note_id FROM locks
                    WHERE status = 'ACTIVE' AND authorization_released = 0 AND expires_at <= ?
                    """,
                    (ts,),
                ).fetchall()
                for row in rows:
                    self._conn.execute(
                        """
                        UPDATE locks
                        SET status = 'RELEASED', release_reason = 'unsigned_ttl_expired', updated_at = ?
                        WHERE lock_id = ? AND authorization_released = 0
                        """,
                        (ts, row["lock_id"]),
                    )
                    self._conn.execute(
                        "UPDATE notes SET state = ?, version = version + 1, updated_at = ? WHERE note_id = ?",
                        (NoteState.LIVE.value, ts, row["note_id"]),
                    )
                    released_ids.append(row["lock_id"])
                self._commit()
                return released_ids
            except Exception:
                self._rollback()
                raise

    def unlock_note_by_timeout(self, lock_id: str, *, now_ts: int | None = None) -> NoteLock:
        """Attempt wall-clock timeout unlock; strictly REFUSES if `authorization_released=1`."""
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                lock = self._conn.execute("SELECT * FROM locks WHERE lock_id = ?", (lock_id,)).fetchone()
                if lock is None:
                    raise LockStateError(f"lock {lock_id} not found")
                if lock["status"] != "ACTIVE":
                    raise LockStateError(f"lock {lock_id} is not ACTIVE (status={lock['status']})")
                if int(lock["authorization_released"]) == 1:
                    raise SignedLockSafetyError(
                        f"lock {lock_id} has authorization_released=1; wall-clock timeout NEVER unlocks "
                        "a signed lock — require explicit refresh_generation or confirmed conflict exclusion"
                    )
                if ts < int(lock["expires_at"]):
                    raise LockStateError(
                        f"unsigned lock {lock_id} has not expired yet (now={ts} < expires_at={lock['expires_at']})"
                    )
                self._conn.execute(
                    """
                    UPDATE locks
                    SET status = 'RELEASED', release_reason = 'unsigned_ttl_expired', updated_at = ?
                    WHERE lock_id = ?
                    """,
                    (ts, lock_id),
                )
                self._conn.execute(
                    "UPDATE notes SET state = ?, version = version + 1, updated_at = ? WHERE note_id = ?",
                    (NoteState.LIVE.value, ts, lock["note_id"]),
                )
                self._commit()
                return self.get_lock(lock_id)
            except Exception:
                self._rollback()
                raise

    def unlock_note_by_refresh_generation(
        self,
        lock_id: str,
        *,
        new_generation: int,
        proof_ref: str,
        now_ts: int | None = None,
    ) -> NoteLock:
        """Unlock a signed lock strictly via on-chain anchor `refresh_generation` advancement."""
        if isinstance(new_generation, bool) or not isinstance(new_generation, int) or new_generation < 0:
            raise LockStateError("new_generation must be a non-negative integer")
        if not isinstance(proof_ref, str) or not proof_ref.strip():
            raise LockStateError("proof_ref is required for refresh_generation unlock")
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                lock = self._conn.execute("SELECT * FROM locks WHERE lock_id = ?", (lock_id,)).fetchone()
                if lock is None:
                    raise LockStateError(f"lock {lock_id} not found")
                if lock["status"] != "ACTIVE":
                    raise LockStateError(f"lock {lock_id} is not ACTIVE (status={lock['status']})")
                note = self._conn.execute(
                    "SELECT lock_generation FROM notes WHERE note_id = ?", (lock["note_id"],)
                ).fetchone()
                if new_generation <= int(note["lock_generation"]):
                    raise SignedLockSafetyError(
                        f"new_generation {new_generation} must be strictly greater than current "
                        f"note lock_generation {note['lock_generation']}"
                    )
                reason = f"refresh_generation:{new_generation}:{proof_ref}"
                self._conn.execute(
                    "UPDATE locks SET status = 'SUPERSEDED', release_reason = ?, updated_at = ? WHERE lock_id = ?",
                    (reason, ts, lock_id),
                )
                self._conn.execute(
                    """
                    UPDATE notes
                    SET state = ?, lock_generation = ?, version = version + 1, updated_at = ?
                    WHERE note_id = ?
                    """,
                    (NoteState.LIVE.value, new_generation, ts, lock["note_id"]),
                )
                if lock["signer_intent_id"] is not None:
                    self._conn.execute(
                        "UPDATE signer_intents SET state = 'CONFLICT_EXCLUDED', updated_at = ? WHERE intent_id = ?",
                        (ts, lock["signer_intent_id"]),
                    )
                self._commit()
                return self.get_lock(lock_id)
            except Exception:
                self._rollback()
                raise

    def unlock_note_by_conflict_exclusion(
        self,
        lock_id: str,
        *,
        exclusion_proof_ref: str,
        confirmations: int,
        min_confirmations: int = 12,
        now_ts: int | None = None,
    ) -> NoteLock:
        """Unlock a signed lock strictly via confirmed on-chain conflict exclusion."""
        if not isinstance(exclusion_proof_ref, str) or not exclusion_proof_ref.strip():
            raise LockStateError("exclusion_proof_ref is required")
        if (
            isinstance(confirmations, bool)
            or not isinstance(confirmations, int)
            or isinstance(min_confirmations, bool)
            or not isinstance(min_confirmations, int)
        ):
            raise LockStateError("confirmations and min_confirmations must be integers")
        if min_confirmations < 1:
            raise SignedLockSafetyError("min_confirmations must be >= 1")
        if confirmations < min_confirmations:
            raise SignedLockSafetyError(
                f"conflict exclusion requires >= {min_confirmations} confirmations (got {confirmations})"
            )
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                lock = self._conn.execute("SELECT * FROM locks WHERE lock_id = ?", (lock_id,)).fetchone()
                if lock is None:
                    raise LockStateError(f"lock {lock_id} not found")
                if lock["status"] != "ACTIVE":
                    raise LockStateError(f"lock {lock_id} is not ACTIVE (status={lock['status']})")
                reason = f"conflict_exclusion:{exclusion_proof_ref}:conf={confirmations}"
                self._conn.execute(
                    "UPDATE locks SET status = 'SUPERSEDED', release_reason = ?, updated_at = ? WHERE lock_id = ?",
                    (reason, ts, lock_id),
                )
                self._conn.execute(
                    """
                    UPDATE notes
                    SET state = ?, lock_generation = lock_generation + 1, version = version + 1, updated_at = ?
                    WHERE note_id = ?
                    """,
                    (NoteState.LIVE.value, ts, lock["note_id"]),
                )
                if lock["signer_intent_id"] is not None:
                    self._conn.execute(
                        "UPDATE signer_intents SET state = 'CONFLICT_EXCLUDED', updated_at = ? WHERE intent_id = ?",
                        (ts, lock["signer_intent_id"]),
                    )
                self._commit()
                return self.get_lock(lock_id)
            except Exception:
                self._rollback()
                raise

    def consume_lock(self, lock_id: str, *, reason: str = "finalized", now_ts: int | None = None) -> NoteLock:
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                lock = self._conn.execute("SELECT * FROM locks WHERE lock_id = ?", (lock_id,)).fetchone()
                if lock is None:
                    raise LockStateError(f"lock {lock_id} not found")
                if lock["status"] != "ACTIVE":
                    raise LockStateError(f"lock {lock_id} is not ACTIVE")
                self._conn.execute(
                    "UPDATE locks SET status = 'CONSUMED', release_reason = ?, updated_at = ? WHERE lock_id = ?",
                    (reason, ts, lock_id),
                )
                if lock["signer_intent_id"] is not None:
                    self._conn.execute(
                        "UPDATE signer_intents SET state = 'FINALIZED', updated_at = ? WHERE intent_id = ?",
                        (ts, lock["signer_intent_id"]),
                    )
                self._commit()
                return self.get_lock(lock_id)
            except Exception:
                self._rollback()
                raise

    # -----------------------------------------------------------------------
    # Settlements
    # -----------------------------------------------------------------------

    def check_settlement_retry_allowed(self, obligation_id: str) -> None:
        with self._lock:
            rows = self._conn.execute(
                "SELECT settlement_id, state FROM settlements WHERE obligation_id = ?", (obligation_id,)
            ).fetchall()
            for r in rows:
                if r["state"] == "UNKNOWN":
                    raise SettlementUnknownError(
                        f"obligation {obligation_id} has settlement {r['settlement_id']} in UNKNOWN state; "
                        "blind retry is strictly blocked until reconciled"
                    )
                if r["state"] == "CONFIRMED":
                    raise LedgerError(
                        f"obligation {obligation_id} already CONFIRMED in settlement {r['settlement_id']}",
                        error_code="E_ALREADY_SETTLED",
                    )

    def record_settlement(
        self,
        *,
        settlement_id: str,
        obligation_id: str,
        rail: str,
        payment_request_id: str,
        asset_id: str,
        amount_atoms: int,
        max_fee_atoms: int,
        state: str = "INITIATED",
        signer_intent_id: str | None = None,
        external_ref: str | None = None,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(settlement_id, str) or not settlement_id.strip():
            raise LedgerError("settlement_id must be a non-empty string")
        if not isinstance(obligation_id, str) or not obligation_id.strip():
            raise LedgerError("obligation_id must be a non-empty string")
        if rail not in ("ERGO", "LIGHTNING"):
            raise LedgerError(f"invalid settlement rail {rail!r}")
        if not isinstance(payment_request_id, str) or not payment_request_id.strip():
            raise LedgerError("payment_request_id must be a non-empty string")
        if state not in ("INITIATED", "BROADCAST", "CONFIRMED", "FAILED", "UNKNOWN"):
            raise LedgerError(f"invalid settlement state {state!r}")
        self.require_active_asset(asset_id)
        try:
            check_atomic_u64(amount_atoms, allow_zero=False, name="amount_atoms")
            check_atomic_u64(max_fee_atoms, allow_zero=True, name="max_fee_atoms")
        except ValueError as exc:
            raise LedgerError(str(exc), error_code="E_INVALID_AMOUNT") from exc
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                self._conn.execute(
                    """
                    INSERT INTO settlements (
                        settlement_id, obligation_id, rail, payment_request_id, asset_id,
                        amount_atoms, max_fee_atoms, actual_fee_atoms, state,
                        signer_intent_id, external_ref, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)
                    """,
                    (
                        settlement_id,
                        obligation_id,
                        rail,
                        payment_request_id,
                        asset_id,
                        amount_atoms,
                        max_fee_atoms,
                        state,
                        signer_intent_id,
                        external_ref,
                        ts,
                        ts,
                    ),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
        return {
            "settlement_id": settlement_id,
            "obligation_id": obligation_id,
            "rail": rail,
            "payment_request_id": payment_request_id,
            "asset_id": asset_id,
            "amount_atoms": str(amount_atoms),
            "max_fee_atoms": str(max_fee_atoms),
            "state": state,
            "signer_intent_id": signer_intent_id,
            "external_ref": external_ref,
        }

    def update_settlement_state(
        self,
        settlement_id: str,
        new_state: str,
        *,
        actual_fee_atoms: int | None = None,
        external_ref: str | None = None,
        now_ts: int | None = None,
    ) -> None:
        if not isinstance(settlement_id, str) or not settlement_id.strip():
            raise LedgerError("settlement_id must be a non-empty string")
        if new_state not in ("INITIATED", "BROADCAST", "CONFIRMED", "FAILED", "UNKNOWN"):
            raise LedgerError(f"invalid settlement state {new_state!r}")
        if actual_fee_atoms is not None:
            try:
                check_atomic_u64(actual_fee_atoms, allow_zero=True, name="actual_fee_atoms")
            except ValueError as exc:
                raise LedgerError(str(exc), error_code="E_INVALID_FEE") from exc
        ts = _now_ts(now_ts)
        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    "SELECT signer_intent_id FROM settlements WHERE settlement_id = ?", (settlement_id,)
                ).fetchone()
                if row is None:
                    raise LedgerError(f"settlement {settlement_id} not found", error_code="E_SETTLEMENT_NOT_FOUND")
                self._conn.execute(
                    """
                    UPDATE settlements
                    SET state = ?,
                        actual_fee_atoms = COALESCE(?, actual_fee_atoms),
                        external_ref = COALESCE(?, external_ref),
                        updated_at = ?
                    WHERE settlement_id = ?
                    """,
                    (new_state, actual_fee_atoms, external_ref, ts, settlement_id),
                )
                if new_state == "CONFIRMED" and row["signer_intent_id"] is not None:
                    self._conn.execute(
                        "UPDATE signer_intents SET state = 'FINALIZED', updated_at = ? WHERE intent_id = ?",
                        (ts, row["signer_intent_id"]),
                    )
                self._commit()
            except Exception:
                self._rollback()
                raise

    # -----------------------------------------------------------------------
    # Idempotency Operations Store
    # -----------------------------------------------------------------------

    def get_operation(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM operations WHERE request_id = ?", (request_id,)
            ).fetchone()
            if row is None:
                return None
            return {
                "request_id": row["request_id"],
                "tool_name": row["tool_name"],
                "args_hash": row["args_hash"],
                "status": row["status"],
                "response": json.loads(row["response_json"]),
                "created_at": int(row["created_at"]),
                "updated_at": int(row["updated_at"]),
            }

    def save_operation(
        self,
        *,
        request_id: str,
        tool_name: str,
        args_hash: str,
        status: str,
        response: dict[str, Any],
        now_ts: int | None = None,
    ) -> None:
        if not isinstance(request_id, str) or not request_id.strip():
            raise LedgerError("request_id must be a non-empty string")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise LedgerError("tool_name must be a non-empty string")
        if not isinstance(args_hash, str) or not args_hash.strip():
            raise LedgerError("args_hash must be a non-empty string")
        if status not in ("PENDING", "COMMITTED", "FAILED", "UNKNOWN"):
            raise LedgerError(f"invalid operation status {status!r}")
        ts = _now_ts(now_ts)
        resp_json = jcs_encode(response).decode("utf-8")
        with self._lock:
            self._begin_immediate()
            try:
                existing = self._conn.execute(
                    "SELECT tool_name, args_hash FROM operations WHERE request_id = ?", (request_id,)
                ).fetchone()
                if existing is not None:
                    if existing["tool_name"] != tool_name or existing["args_hash"] != args_hash:
                        raise IdempotencyConflictError(
                            f"request_id {request_id!r} already bound to different tool or arguments"
                        )
                    self._conn.execute(
                        "UPDATE operations SET status = ?, response_json = ?, updated_at = ? WHERE request_id = ?",
                        (status, resp_json, ts, request_id),
                    )
                else:
                    self._conn.execute(
                        """
                        INSERT INTO operations (
                            request_id, tool_name, args_hash, status, response_json, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (request_id, tool_name, args_hash, status, resp_json, ts, ts),
                    )
                self._commit()
            except Exception:
                self._rollback()
                raise

    # -----------------------------------------------------------------------
    # Full Offline Integrity & Tamper Audit
    # -----------------------------------------------------------------------

    def verify_integrity(self) -> dict[str, Any]:
        """Verify SQLite integrity, double-entry conservation, BLAKE2b-256 hash chain, locks, and mandates."""
        errors: list[str] = []
        with self._lock:
            # 1. SQLite structural integrity check
            ic = self._conn.execute("PRAGMA integrity_check;").fetchone()
            if not ic or str(ic[0]).lower() != "ok":
                errors.append(f"sqlite integrity_check failed: {ic[0] if ic else 'none'}")

            # 2. Required v01 §8 tables check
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
            present_tables = {
                r["name"]
                for r in self._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
            missing = sorted(required_tables - present_tables)
            if missing:
                errors.append(f"missing required tables: {missing}")

            # 3. Journal BLAKE2b-256 hash chain & per-(journal_id, asset_id) conservation
            journal_rows = self._conn.execute(
                "SELECT * FROM journal ORDER BY journal_id ASC"
            ).fetchall()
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

                p_rows = self._conn.execute(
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

                recomputed_pdigest = self._compute_postings_digest(ordered_postings)
                if recomputed_pdigest != j["postings_digest"]:
                    errors.append(f"journal {jid} postings_digest mismatch (tampered postings)")

                recomputed_ehash = self._compute_entry_hash(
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

            # 4. Signed lock non-timeout invariant audit
            bad_locks = self._conn.execute(
                """
                SELECT lock_id, release_reason FROM locks
                WHERE authorization_released = 1
                  AND status = 'RELEASED'
                """
            ).fetchall()
            for bl in bad_locks:
                errors.append(
                    f"signed lock {bl['lock_id']} illegally released by timeout ({bl['release_reason']})"
                )

            # 5. Mandate chain & K_owner Schnorr verification
            mandate_rows = self._conn.execute(
                "SELECT * FROM mandates ORDER BY mandate_seq ASC"
            ).fetchall()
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

            assets = self.list_assets()
            return {
                "ok": len(errors) == 0,
                "db_path": self.db_path,
                "journal_mode": self.journal_mode(),
                "journal_entries": len(journal_rows),
                "postings_count": total_postings,
                "head_hash": expected_prev,
                "mandates_count": len(mandate_rows),
                "active_assets": [a.symbol for a in assets if a.status == "ACTIVE"],
                "disabled_assets": [a.symbol for a in assets if a.status == "DISABLED"],
                "errors": errors,
            }


def _deserialize_mandate_row(row: sqlite3.Row) -> OwnerMandate:
    limits_raw = json.loads(row["asset_limits_json"])
    limits = tuple(
        AssetPolicyLimit(
            asset_id=item["asset_id"],
            max_single_atoms=int(item["max_single_atoms"]),
            max_outstanding_atoms=int(item["max_outstanding_atoms"]),
            max_rolling_24h_atoms=int(item["max_rolling_24h_atoms"]),
            reserve_floor_atoms=int(item["reserve_floor_atoms"]),
            max_fee_atoms=int(item.get("max_fee_atoms", "0")),
        )
        for item in limits_raw
    )
    allowed_ops = tuple(json.loads(row["allowed_ops_json"]))
    return OwnerMandate(
        mandate_seq=int(row["mandate_seq"]),
        owner_pubkey=bytes.fromhex(row["owner_pubkey"]),
        bank_pubkey=bytes.fromhex(row["bank_pubkey"]),
        asset_limits=limits,
        unsecured_incoming_max=int(row["unsecured_incoming_max"]),
        allowed_ops=allowed_ops,
        frozen=bool(row["frozen"]),
        house_endorse_authorized=bool(row["house_endorse_authorized"]),
        effective_at=int(row["effective_at"]),
        owner_signature=bytes.fromhex(row["owner_signature"]) if row["owner_signature"] else b"",
    )


# ---------------------------------------------------------------------------
# Isolated MandateGuard Policy Signer (Zero Key Export)
# ---------------------------------------------------------------------------


def _make_isolated_schnorr_signer(secret_bytes: bytes, pubkey: bytes) -> Callable[[bytes], bytes]:
    """Capture K_bank secret scalar strictly inside a closure (no attribute exposure)."""
    _s = bytes(secret_bytes)
    _pub = bytes(pubkey)

    def _sign_digest(digest: bytes) -> bytes:
        if not isinstance(digest, (bytes, bytearray)) or len(digest) == 0:
            raise PolicyViolationError("signing digest must be non-empty bytes")
        return schnorr_sign(bytes(digest), _s, _pub)

    return _sign_digest


class MandateGuard:
    """Isolated online policy signer holding K_bank inside a private closure.

    Enforces:
    - Zero key-export surface (`K_bank` secret never exposed on attributes or methods).
    - Monotonic `K_owner` Schnorr-verified `OwnerMandate` updates.
    - Immediate self-freeze (`freeze()`); ONLY a strictly higher-seq `K_owner`-signed mandate
      with `frozen=False` can unfreeze.
    - Per-asset `max_single_atoms`, `max_outstanding_atoms`, `max_rolling_24h_atoms`,
      `reserve_floor_atoms`, `max_fee_atoms`, `unsecured_incoming_max`, `allowed_ops`, and
      `house_endorse_authorized`.
    - Serializable atomic exposure reservation + `signer_intents` persistence BEFORE emitting
      any signature; crash recovery (`recover_uncertain_intents()`) treats uncertain releases
      as released so double-spends and premature lock expirations are impossible.
    """

    def __init__(
        self,
        ledger: ValunLedger,
        *,
        owner_pubkey: bytes,
        bank_keypair: KeyPair,
        now_ts: int | None = None,
    ) -> None:
        validate_pubkey(owner_pubkey)
        validate_pubkey(bank_keypair.pubkey)
        self._ledger = ledger
        self._owner_pubkey = bytes(owner_pubkey)
        self._bank_pubkey = bytes(bank_keypair.pubkey)
        # Private closure holding K_bank secret — zero key-export methods exist anywhere.
        self._isolated_sign = _make_isolated_schnorr_signer(
            bank_keypair.secret_bytes, bank_keypair.pubkey
        )
        self._bootstrap_state(now_ts=now_ts)
        self.recover_uncertain_intents(now_ts=now_ts)

    def __repr__(self) -> str:
        return (
            f"MandateGuard(bank_pubkey={self._bank_pubkey.hex()[:16]}..., "
            f"owner_pubkey={self._owner_pubkey.hex()[:16]}...)"
        )

    @property
    def bank_pubkey(self) -> bytes:
        return self._bank_pubkey

    @property
    def owner_pubkey(self) -> bytes:
        return self._owner_pubkey

    def _bootstrap_state(self, *, now_ts: int | None = None) -> None:
        ts = _now_ts(now_ts)
        with self._ledger._lock:
            self._ledger._begin_immediate()
            try:
                gs = self._ledger._conn.execute("SELECT * FROM guard_state WHERE id = 1").fetchone()
                if gs is None:
                    self._ledger._conn.execute(
                        """
                        INSERT INTO guard_state (
                            id, owner_pubkey, bank_pubkey, self_frozen,
                            self_frozen_at, self_frozen_reason, self_frozen_at_mandate_seq
                        ) VALUES (1, ?, ?, 0, NULL, NULL, 0)
                        """,
                        (self._owner_pubkey.hex(), self._bank_pubkey.hex()),
                    )
                else:
                    if gs["owner_pubkey"] != self._owner_pubkey.hex() or gs["bank_pubkey"] != self._bank_pubkey.hex():
                        raise PolicyViolationError(
                            "ledger guard_state pubkeys do not match MandateGuard key identity"
                        )

                # Install zero-spend cold-start mandate_seq=0 if no mandate exists
                m0 = self._ledger._conn.execute("SELECT mandate_seq FROM mandates LIMIT 1").fetchone()
                if m0 is None:
                    cold_mandate = OwnerMandate(
                        mandate_seq=0,
                        owner_pubkey=self._owner_pubkey,
                        bank_pubkey=self._bank_pubkey,
                        asset_limits=(),
                        unsecured_incoming_max=0,
                        allowed_ops=COLD_START_ALLOWED_OPS,
                        frozen=False,
                        house_endorse_authorized=False,
                        effective_at=ts,
                        owner_signature=b"",
                    )
                    self._store_mandate_in_tx(cold_mandate, ts)
                self._ledger._commit()
            except Exception:
                self._ledger._rollback()
                raise

    def _store_mandate_in_tx(self, mandate: OwnerMandate, ts: int) -> None:
        limits_json = jcs_encode([lim.to_dict() for lim in sorted(mandate.asset_limits, key=lambda x: x.asset_id)]).decode("utf-8")
        ops_json = jcs_encode(sorted(set(mandate.allowed_ops))).decode("utf-8")
        self._ledger._conn.execute(
            """
            INSERT INTO mandates (
                mandate_seq, owner_pubkey, bank_pubkey, mandate_hash, mandate_cbor,
                owner_signature, frozen, house_endorse_authorized, unsecured_incoming_max,
                allowed_ops_json, asset_limits_json, effective_at, installed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                mandate.mandate_seq,
                mandate.owner_pubkey.hex(),
                mandate.bank_pubkey.hex(),
                mandate.signing_digest().hex(),
                mandate.encode_cbor(),
                mandate.owner_signature.hex(),
                1 if mandate.frozen else 0,
                1 if mandate.house_endorse_authorized else 0,
                mandate.unsecured_incoming_max,
                ops_json,
                limits_json,
                mandate.effective_at,
                ts,
            ),
        )

    def recover_uncertain_intents(self, *, now_ts: int | None = None) -> list[str]:
        """Crash recovery: mark any RESERVED (pre-release uncertain) intent as EXPIRED_UNCERTAIN.

        Treats uncertain signature releases as RELEASED so exposure remains reserved and
        associated locks remain `authorization_released=1` (never unlocked by timeout).
        """
        ts = _now_ts(now_ts)
        recovered: list[str] = []
        with self._ledger._lock:
            self._ledger._begin_immediate()
            try:
                rows = self._ledger._conn.execute(
                    "SELECT intent_id FROM signer_intents WHERE state = 'RESERVED'"
                ).fetchall()
                for row in rows:
                    iid = row["intent_id"]
                    self._ledger._conn.execute(
                        "UPDATE signer_intents SET state = 'EXPIRED_UNCERTAIN', updated_at = ? WHERE intent_id = ?",
                        (ts, iid),
                    )
                    self._ledger._conn.execute(
                        "UPDATE locks SET authorization_released = 1, updated_at = ? WHERE signer_intent_id = ?",
                        (ts, iid),
                    )
                    recovered.append(iid)
                self._ledger._commit()
                return recovered
            except Exception:
                self._ledger._rollback()
                raise

    def current_mandate(self) -> OwnerMandate:
        with self._ledger._lock:
            row = self._ledger._conn.execute(
                "SELECT * FROM mandates ORDER BY mandate_seq DESC LIMIT 1"
            ).fetchone()
            assert row is not None
            return _deserialize_mandate_row(row)

    def is_frozen(self) -> bool:
        with self._ledger._lock:
            gs = self._ledger._conn.execute("SELECT self_frozen FROM guard_state WHERE id = 1").fetchone()
            m = self.current_mandate()
            return bool(gs["self_frozen"]) or m.frozen

    def freeze(self, *, reason: str = "operator_or_agent_self_freeze", now_ts: int | None = None) -> dict[str, Any]:
        """Immediately freeze all signing/liability operations without needing K_owner signature.

        Unfreezing strictly requires installing a new K_owner-signed mandate with a strictly
        higher `mandate_seq` and `frozen=False`.
        """
        ts = _now_ts(now_ts)
        with self._ledger._lock:
            self._ledger._begin_immediate()
            try:
                cur = self._ledger._conn.execute(
                    "SELECT MAX(mandate_seq) AS seq FROM mandates"
                ).fetchone()
                cur_seq = int(cur["seq"]) if cur and cur["seq"] is not None else 0
                self._ledger._conn.execute(
                    """
                    UPDATE guard_state
                    SET self_frozen = 1,
                        self_frozen_at = ?,
                        self_frozen_reason = ?,
                        self_frozen_at_mandate_seq = MAX(self_frozen_at_mandate_seq, ?)
                    WHERE id = 1
                    """,
                    (ts, reason[:256], cur_seq),
                )
                self._ledger._commit()
            except Exception:
                self._ledger._rollback()
                raise
        return {
            "frozen": True,
            "frozen_at": ts,
            "reason": reason[:256],
            "unfreeze_requires_mandate_seq_gt": cur_seq,
        }

    def install_mandate(self, mandate: OwnerMandate, *, now_ts: int | None = None) -> dict[str, Any]:
        """Verify and install a strictly higher-seq K_owner-signed OwnerMandate."""
        if mandate.owner_pubkey != self._owner_pubkey:
            raise PolicyViolationError("mandate owner_pubkey mismatch", error_code="E_MANDATE_OWNER")
        if mandate.bank_pubkey != self._bank_pubkey:
            raise PolicyViolationError("mandate bank_pubkey mismatch", error_code="E_MANDATE_BANK")
        if mandate.mandate_seq < 1:
            raise PolicyViolationError("installed mandate_seq must be >= 1", error_code="E_MANDATE_SEQ")
        if not mandate.verify_signature():
            raise PolicyViolationError("invalid K_owner Schnorr signature on mandate", error_code="E_MANDATE_SIG")

        # Refuse any DISABLED asset in owner mandate (ADR-001 §4 USE blocker)
        for lim in mandate.asset_limits:
            asset = self._ledger.get_asset(lim.asset_id)
            if asset.status != "ACTIVE":
                raise AssetDisabledError(
                    f"mandate cannot reference DISABLED asset {asset.symbol} ({asset.asset_id})"
                )

        ts = _now_ts(now_ts)
        with self._ledger._lock:
            self._ledger._begin_immediate()
            try:
                cur_row = self._ledger._conn.execute(
                    "SELECT MAX(mandate_seq) AS seq FROM mandates"
                ).fetchone()
                cur_seq = int(cur_row["seq"]) if cur_row and cur_row["seq"] is not None else 0
                if mandate.mandate_seq <= cur_seq:
                    raise PolicyViolationError(
                        f"mandate_seq {mandate.mandate_seq} must be strictly greater than current {cur_seq}",
                        error_code="E_MANDATE_SEQ",
                    )

                gs = self._ledger._conn.execute(
                    "SELECT self_frozen, self_frozen_at_mandate_seq FROM guard_state WHERE id = 1"
                ).fetchone()
                self._store_mandate_in_tx(mandate, ts)

                # Only a strictly higher-seq owner-signed mandate with frozen=False can unfreeze
                if not mandate.frozen and mandate.mandate_seq > int(gs["self_frozen_at_mandate_seq"]):
                    self._ledger._conn.execute(
                        """
                        UPDATE guard_state
                        SET self_frozen = 0, self_frozen_at = NULL, self_frozen_reason = NULL
                        WHERE id = 1
                        """
                    )
                self._ledger._commit()
            except Exception:
                self._ledger._rollback()
                raise

        return {
            "installed": True,
            "mandate_seq": mandate.mandate_seq,
            "mandate_hash": mandate.signing_digest().hex(),
            "frozen": self.is_frozen(),
            "house_endorse_authorized": mandate.house_endorse_authorized,
        }

    def exposure_snapshot(self, asset_id: str, *, now_ts: int | None = None) -> dict[str, int]:
        _validate_hex32(asset_id, "asset_id")
        ts = _now_ts(now_ts)
        with self._ledger._lock:
            return self._exposure_snapshot_in_tx(asset_id, ts)

    def _exposure_snapshot_in_tx(self, asset_id: str, ts: int) -> dict[str, int]:
        out_row = self._ledger._conn.execute(
            """
            SELECT COALESCE(SUM(exposure_atoms), 0) AS total
            FROM signer_intents
            WHERE asset_id = ? AND state IN ('RESERVED','RELEASED','EXPIRED_UNCERTAIN')
            """,
            (asset_id,),
        ).fetchone()
        r24_row = self._ledger._conn.execute(
            """
            SELECT COALESCE(SUM(exposure_atoms), 0) AS total
            FROM signer_intents
            WHERE asset_id = ?
              AND state IN ('RESERVED','RELEASED','EXPIRED_UNCERTAIN','FINALIZED')
              AND created_at > ?
            """,
            (asset_id, ts - 86_400),
        ).fetchone()
        res_row = self._ledger._conn.execute(
            """
            SELECT COALESCE(SUM(p.amount), 0) AS bal
            FROM postings p
            JOIN accounts a ON a.account_id = p.account_id
            WHERE a.account_type = 'RESERVE' AND p.asset_id = ?
            """,
            (asset_id,),
        ).fetchone()
        return {
            "outstanding_atoms": int(out_row["total"]),
            "rolling_24h_atoms": int(r24_row["total"]),
            "reserve_balance_atoms": int(res_row["bal"]),
        }

    def check_unsecured_incoming(self, amount_atoms: int) -> None:
        check_atomic_u64(amount_atoms, allow_zero=False, name="amount_atoms")
        if self.is_frozen():
            raise PolicyViolationError("bank is frozen", error_code="E_FROZEN")
        mandate = self.current_mandate()
        if amount_atoms > mandate.unsecured_incoming_max:
            raise PolicyViolationError(
                f"unsecured incoming bill {amount_atoms} exceeds mandate unsecured_incoming_max={mandate.unsecured_incoming_max}",
                error_code="E_UNSECURED_INCOMING_LIMIT",
            )

    def check_fee_ceiling(self, asset_id: str, caller_max_fee: int) -> int:
        """Caller `max_fee` can only tighten the mandate's `max_fee_atoms`, never widen."""
        check_atomic_u64(caller_max_fee, allow_zero=True, name="max_fee")
        mandate = self.current_mandate()
        lim = mandate.limit_for(asset_id)
        if lim is None:
            raise PolicyViolationError(
                f"asset {asset_id} has no authorized mandate limit", error_code="E_ASSET_NOT_IN_MANDATE"
            )
        if caller_max_fee > lim.max_fee_atoms:
            raise PolicyViolationError(
                f"caller max_fee {caller_max_fee} exceeds mandate max_fee_atoms {lim.max_fee_atoms}",
                error_code="E_FEE_EXCEEDS_MANDATE",
            )
        return caller_max_fee

    def authorize_and_sign(
        self,
        *,
        operation: str,
        object_id: str,
        asset_id: str,
        exposure_atoms: int,
        signing_digest: bytes,
        lock_id: str | None = None,
        require_house_endorse: bool = False,
        require_reserve_spend: bool = False,
        now_ts: int | None = None,
    ) -> tuple[str, bytes]:
        """Atomically enforce mandate limits, persist signer intent BEFORE signing, then sign.

        If `lock_id` is provided, sets `locks.authorization_released = 1` inside the pre-sign
        durable WAL commit so even a crash mid-sign can never allow wall-clock timeout unlocking.
        """
        check_atomic_u64(exposure_atoms, allow_zero=True, name="exposure_atoms")
        if not isinstance(signing_digest, (bytes, bytearray)) or len(signing_digest) != 32:
            raise PolicyViolationError("signing_digest must be 32 bytes", error_code="E_INVALID_DIGEST")
        self._ledger.require_active_asset(asset_id)

        ts = _now_ts(now_ts)
        with self._ledger._lock:
            # --- Phase 1: Serializable atomic policy check + intent persistence (BEFORE signing) ---
            self._ledger._begin_immediate()
            try:
                gs = self._ledger._conn.execute("SELECT self_frozen FROM guard_state WHERE id = 1").fetchone()
                mrow = self._ledger._conn.execute(
                    "SELECT * FROM mandates ORDER BY mandate_seq DESC LIMIT 1"
                ).fetchone()
                mandate = _deserialize_mandate_row(mrow)

                if bool(gs["self_frozen"]) or mandate.frozen:
                    raise PolicyViolationError("bank is frozen; signing blocked", error_code="E_FROZEN")

                if operation not in mandate.allowed_ops:
                    raise PolicyViolationError(
                        f"operation {operation!r} is not allowed by mandate_seq {mandate.mandate_seq}",
                        error_code="E_OP_NOT_ALLOWED",
                    )

                if require_house_endorse and not mandate.house_endorse_authorized:
                    raise PolicyViolationError(
                        "bank_endorse(offer) requires explicit house_endorse_authorized=true in owner mandate",
                        error_code="E_HOUSE_NOT_AUTHORIZED",
                    )

                lim = mandate.limit_for(asset_id)
                if lim is None:
                    raise PolicyViolationError(
                        f"asset {asset_id} is not authorized in mandate_seq {mandate.mandate_seq}",
                        error_code="E_ASSET_NOT_IN_MANDATE",
                    )

                if exposure_atoms > lim.max_single_atoms:
                    raise PolicyViolationError(
                        f"exposure {exposure_atoms} exceeds max_single_atoms {lim.max_single_atoms}",
                        error_code="E_LIMIT_SINGLE",
                    )

                snap = self._exposure_snapshot_in_tx(asset_id, ts)
                if snap["outstanding_atoms"] + exposure_atoms > lim.max_outstanding_atoms:
                    raise PolicyViolationError(
                        f"outstanding exposure {snap['outstanding_atoms'] + exposure_atoms} "
                        f"exceeds max_outstanding_atoms {lim.max_outstanding_atoms}",
                        error_code="E_LIMIT_OUTSTANDING",
                    )
                if snap["rolling_24h_atoms"] + exposure_atoms > lim.max_rolling_24h_atoms:
                    raise PolicyViolationError(
                        f"rolling 24h exposure {snap['rolling_24h_atoms'] + exposure_atoms} "
                        f"exceeds max_rolling_24h_atoms {lim.max_rolling_24h_atoms}",
                        error_code="E_LIMIT_24H",
                    )
                if lim.reserve_floor_atoms > 0 or require_reserve_spend:
                    projected_reserve = snap["reserve_balance_atoms"] - (
                        snap["outstanding_atoms"] + exposure_atoms
                    )
                    if projected_reserve < lim.reserve_floor_atoms:
                        raise PolicyViolationError(
                            f"projected reserve {projected_reserve} below reserve_floor_atoms {lim.reserve_floor_atoms}",
                            error_code="E_RESERVE_FLOOR",
                        )

                # Deterministic unique intent_id
                seq_cnt = self._ledger._conn.execute("SELECT COUNT(*) AS c FROM signer_intents").fetchone()["c"]
                intent_id = domain_hash_cbor(
                    "valun/signer-intent/1",
                    [operation, object_id, asset_id, exposure_atoms, mandate.mandate_seq, bytes(signing_digest), ts, int(seq_cnt)],
                ).hex()

                self._ledger._conn.execute(
                    """
                    INSERT INTO signer_intents (
                        intent_id, operation_type, object_id, asset_id, exposure_atoms,
                        mandate_seq, signing_digest_hex, state, signature_hex, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'RESERVED', NULL, ?, ?)
                    """,
                    (
                        intent_id,
                        operation,
                        object_id,
                        asset_id,
                        exposure_atoms,
                        mandate.mandate_seq,
                        bytes(signing_digest).hex(),
                        ts,
                        ts,
                    ),
                )

                # If binding a lock, durably flip authorization_released=1 BEFORE releasing any signature!
                if lock_id is not None:
                    lock_row = self._ledger._conn.execute(
                        "SELECT status FROM locks WHERE lock_id = ?", (lock_id,)
                    ).fetchone()
                    if lock_row is None or lock_row["status"] != "ACTIVE":
                        raise LockStateError(f"cannot bind signer intent to non-active lock {lock_id}")
                    self._ledger._conn.execute(
                        """
                        UPDATE locks
                        SET authorization_released = 1, signer_intent_id = ?, updated_at = ?
                        WHERE lock_id = ?
                        """,
                        (intent_id, ts, lock_id),
                    )
                self._ledger._commit()
            except Exception:
                self._ledger._rollback()
                raise

            # --- Phase 2: Emit Schnorr signature strictly inside isolated closure ---
            signature = self._isolated_sign(bytes(signing_digest))

            # --- Phase 3: Record RELEASED state ---
            self._ledger._begin_immediate()
            try:
                self._ledger._conn.execute(
                    """
                    UPDATE signer_intents
                    SET state = 'RELEASED', signature_hex = ?, updated_at = ?
                    WHERE intent_id = ?
                    """,
                    (signature.hex(), ts, intent_id),
                )
                self._ledger._commit()
            except Exception:
                self._ledger._rollback()
                raise

            return intent_id, signature

    def finalize_intent(self, intent_id: str, *, now_ts: int | None = None) -> None:
        ts = _now_ts(now_ts)
        with self._ledger._lock:
            self._ledger._begin_immediate()
            try:
                self._ledger._conn.execute(
                    "UPDATE signer_intents SET state = 'FINALIZED', updated_at = ? WHERE intent_id = ?",
                    (ts, intent_id),
                )
                self._ledger._commit()
            except Exception:
                self._ledger._rollback()
                raise

    def status(self, *, now_ts: int | None = None) -> dict[str, Any]:
        ts = _now_ts(now_ts)
        mandate = self.current_mandate()
        assets = self._ledger.list_assets()
        with self._ledger._lock:
            gs = self._ledger._conn.execute("SELECT * FROM guard_state WHERE id = 1").fetchone()
            asset_views: dict[str, Any] = {}
            for a in assets:
                snap = self._exposure_snapshot_in_tx(a.asset_id, ts)
                lim = mandate.limit_for(a.asset_id)
                asset_views[a.asset_id] = {
                    "symbol": a.symbol,
                    "status": a.status,
                    "decimals": a.decimals,
                    "delivery_gated": a.delivery_gated,
                    "reserve_balance_atoms": str(snap["reserve_balance_atoms"]),
                    "outstanding_atoms": str(snap["outstanding_atoms"]),
                    "rolling_24h_atoms": str(snap["rolling_24h_atoms"]),
                    "limit": lim.to_dict() if lim is not None else None,
                }
        return {
            "mode": "RECEIVE_AND_INSPECT_ONLY" if mandate.mandate_seq == 0 else "MANDATED",
            "mandate_seq": mandate.mandate_seq,
            "frozen": self.is_frozen(),
            "self_frozen": bool(gs["self_frozen"]),
            "self_frozen_reason": gs["self_frozen_reason"],
            "owner_pubkey": self._owner_pubkey.hex(),
            "bank_pubkey": self._bank_pubkey.hex(),
            "allowed_ops": sorted(set(mandate.allowed_ops)),
            "unsecured_incoming_max": str(mandate.unsecured_incoming_max),
            "house_endorse_authorized": mandate.house_endorse_authorized,
            "assets": asset_views,
        }
