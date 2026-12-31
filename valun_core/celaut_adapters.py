"""Celaut `#265` (`basis_credit_v1`) & `#711` (`ergo_prepaid_v1`) Reference Adapters (`v13` & `v03`).

Strictly separates tracker-based circulating Basis credit (#265) from single-spend bilateral
Ergo prepaid channels (#711) using:
- 33-byte typed references (`TypedRef33`):
    `RefKind.TRACKER` (`0x02 || tracker_nft_id`) for `basis_credit_v1`
    `RefKind.CHANNEL` (`0x04 || opening_box_id`) for `ergo_prepaid_v1`
- Disjoint CBOR domain tags:
    `"valun/celaut/basis-credit/v1"`
    `"valun/celaut/ergo-prepaid/v1"`
    `"valun/celaut/ergo-prepaid-redeem/v1"`
    `"valun/celaut/ergo-prepaid-refund/v1"`

Even when raw `tracker_nft_id == opening_box_id` (possible on Ergo via EIP-4 token issuance),
a prepaid channel voucher is ALWAYS rejected by `BasisCreditAdapter` and a Basis credit note
is ALWAYS rejected by `ErgoPrepaidChannelAdapter`.

Both adapters share exact integer rational MU compute metering (`v13 §6.1`):
    charge(M) = (M * price_num) // price_den
    increment = charge(M_new) - charge(M_old)
with monotonic cumulative MU, cumulative charge, and session epoch enforcement.
"""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .cbor import RefKind, TypedRef33, check_atomic_u64, domain_hash_cbor
from .schnorr import (
    KeyPair,
    basis_signing_message,
    schnorr_verify,
    validate_pubkey,
)

BASIS_ADAPTER_KIND = "basis_credit_v1"
PREPAID_ADAPTER_KIND = "ergo_prepaid_v1"
MAX_CHANNEL_LIFETIME_BLOCKS = 64_800  # v03 §4.2


class CelautAdapterError(ValueError):
    """Raised on any metering violation, capacity/limit breach, expiry error, or cross-adapter mismatch."""


def _check_adapter_str(val: Any, name: str) -> str:
    if not isinstance(val, str) or not val:
        raise CelautAdapterError(f"{name} must be a non-empty string")
    try:
        val.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CelautAdapterError(f"{name} contains unpaired UTF-16 surrogate") from exc
    return val


def _check_adapter_bytes32(val: Any, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)) or len(val) != 32:
        raise CelautAdapterError(f"{name} must be 32 bytes")
    return bytes(val)


def _check_adapter_bytes(val: Any, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)):
        raise CelautAdapterError(f"{name} must be bytes")
    return bytes(val)


# ---------------------------------------------------------------------------
# Shared Exact Rational MU Compute Metering (v13 §6.1)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MuMeterSchedule:
    """Signed rational conversion rate p/q atomic settlement units per MU (v13 §6.1)."""

    price_num: int
    price_den: int

    def __post_init__(self) -> None:
        check_atomic_u64(self.price_num, allow_zero=False, name="price_num")
        check_atomic_u64(self.price_den, allow_zero=False, name="price_den")

    def charge(self, cumulative_mu: int) -> int:
        """Exact integer floor metering: charge(M) = (M * p) // q."""
        check_atomic_u64(cumulative_mu, allow_zero=True, name="cumulative_mu")
        return (cumulative_mu * self.price_num) // self.price_den


@dataclass(frozen=True, slots=True)
class MeterSnapshot:
    """Durable restart-recovery checkpoint persisting session epoch, cumulative MU, and charge together."""

    session_epoch: int
    cumulative_mu: int
    cumulative_charge: int

    def __post_init__(self) -> None:
        check_atomic_u64(self.session_epoch, allow_zero=True, name="session_epoch")
        check_atomic_u64(self.cumulative_mu, allow_zero=True, name="cumulative_mu")
        check_atomic_u64(self.cumulative_charge, allow_zero=True, name="cumulative_charge")


# ---------------------------------------------------------------------------
# Celaut #265 — BasisCreditAdapter (`basis_credit_v1`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BasisCreditNote:
    """Signed cumulative Basis credit note bound to `TypedRef33(RefKind.TRACKER, ...)` (Celaut #265)."""

    network_id: str
    tracker_ref: TypedRef33
    issuer_pubkey: bytes
    creditor_pubkey: bytes
    asset_id: bytes
    session_epoch: int
    cumulative_mu: int
    cumulative_debt: int
    timestamp_ms: int
    issuer_signature: bytes = b""
    token_id: bytes | None = None
    upstream_basis_signature: bytes | None = None
    adapter_kind: str = BASIS_ADAPTER_KIND

    def __post_init__(self) -> None:
        if self.adapter_kind != BASIS_ADAPTER_KIND:
            raise CelautAdapterError(f"BasisCreditNote requires adapter_kind={BASIS_ADAPTER_KIND}")
        _check_adapter_str(self.network_id, "network_id")
        if not isinstance(self.tracker_ref, TypedRef33) or self.tracker_ref.kind != RefKind.TRACKER:
            raise CelautAdapterError("BasisCreditNote must bind TypedRef33(RefKind.TRACKER, ...)")
        validate_pubkey(self.issuer_pubkey)
        validate_pubkey(self.creditor_pubkey)
        if self.issuer_pubkey == self.creditor_pubkey:
            raise CelautAdapterError("issuer and creditor pubkeys must be distinct")
        object.__setattr__(self, "asset_id", _check_adapter_bytes32(self.asset_id, "asset_id"))
        if self.token_id is not None:
            object.__setattr__(self, "token_id", _check_adapter_bytes32(self.token_id, "token_id"))
        object.__setattr__(self, "issuer_signature", _check_adapter_bytes(self.issuer_signature, "issuer_signature"))
        if self.upstream_basis_signature is not None:
            object.__setattr__(
                self,
                "upstream_basis_signature",
                _check_adapter_bytes(self.upstream_basis_signature, "upstream_basis_signature"),
            )
        check_atomic_u64(self.session_epoch, allow_zero=True, name="session_epoch")
        check_atomic_u64(self.cumulative_mu, allow_zero=True, name="cumulative_mu")
        check_atomic_u64(self.cumulative_debt, allow_zero=True, name="cumulative_debt")
        check_atomic_u64(self.timestamp_ms, allow_zero=True, name="timestamp_ms")

    @property
    def binding_ref(self) -> TypedRef33:
        return self.tracker_ref

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/celaut/basis-credit/v1",
            {
                0: self.adapter_kind,
                1: self.network_id,
                2: self.tracker_ref.to_bytes(),
                3: self.issuer_pubkey,
                4: self.creditor_pubkey,
                5: self.asset_id,
                6: self.session_epoch,
                7: self.cumulative_mu,
                8: self.cumulative_debt,
                9: self.timestamp_ms,
                10: self.token_id,
            },
        )

    def upstream_basis_message(self) -> bytes:
        """Exact 80-byte upstream `basis-tracker` signing message bound to `tracker_ref.raw_id`."""
        return basis_signing_message(
            owner_pubkey=self.issuer_pubkey,
            receiver_pubkey=self.creditor_pubkey,
            total_debt=self.cumulative_debt,
            timestamp_ms=self.timestamp_ms,
            tracker_nft_id=self.tracker_ref.raw_id,
            token_id=self.token_id,
        )

    def verify_signature(self) -> bool:
        if not schnorr_verify(self.issuer_signature, self.signing_digest(), self.issuer_pubkey):
            return False
        if self.upstream_basis_signature is not None:
            if not schnorr_verify(
                self.upstream_basis_signature,
                self.upstream_basis_message(),
                self.issuer_pubkey,
            ):
                return False
        return True


class BasisCreditAdapter:
    """Celaut `#265` (`basis_credit_v1`) tracker-based credit payment adapter."""

    ADAPTER_KIND = BASIS_ADAPTER_KIND
    REQUIRED_REF_KIND = RefKind.TRACKER

    def __init__(
        self,
        *,
        network_id: str,
        tracker_ref: TypedRef33,
        issuer_pubkey: bytes,
        creditor_pubkey: bytes,
        asset_id: bytes,
        credit_limit: int,
        schedule: MuMeterSchedule,
        session_epoch: int = 0,
        token_id: bytes | None = None,
    ) -> None:
        _check_adapter_str(network_id, "network_id")
        if not isinstance(tracker_ref, TypedRef33) or tracker_ref.kind != RefKind.TRACKER:
            raise CelautAdapterError("BasisCreditAdapter requires TypedRef33(RefKind.TRACKER, ...)")
        validate_pubkey(issuer_pubkey)
        validate_pubkey(creditor_pubkey)
        if issuer_pubkey == creditor_pubkey:
            raise CelautAdapterError("issuer and creditor must be distinct")
        asset_id = _check_adapter_bytes32(asset_id, "asset_id")
        if token_id is not None:
            token_id = _check_adapter_bytes32(token_id, "token_id")
        if not isinstance(schedule, MuMeterSchedule):
            raise CelautAdapterError("schedule must be MuMeterSchedule")
        check_atomic_u64(credit_limit, allow_zero=True, name="credit_limit")
        check_atomic_u64(session_epoch, allow_zero=True, name="session_epoch")

        self.network_id = network_id
        self.tracker_ref = tracker_ref
        self.issuer_pubkey = issuer_pubkey
        self.creditor_pubkey = creditor_pubkey
        self.asset_id = asset_id
        self.credit_limit = credit_limit
        self.schedule = schedule
        self.token_id = token_id

        self.session_epoch: int = session_epoch
        self.cumulative_mu: int = 0
        self.cumulative_debt: int = 0
        self.last_timestamp_ms: int = 0
        self.accepted_notes: list[BasisCreditNote] = []

    def export_snapshot(self) -> MeterSnapshot:
        """Persist `(session_epoch, cumulative_mu, cumulative_debt)` atomically for restart recovery."""
        return MeterSnapshot(
            session_epoch=self.session_epoch,
            cumulative_mu=self.cumulative_mu,
            cumulative_charge=self.cumulative_debt,
        )

    def restore_snapshot(self, snapshot: MeterSnapshot) -> None:
        """Restore persisted metering state after Nodo restart."""
        if not isinstance(snapshot, MeterSnapshot):
            raise CelautAdapterError("snapshot must be a MeterSnapshot")
        if snapshot.cumulative_charge != self.schedule.charge(snapshot.cumulative_mu):
            raise CelautAdapterError("corrupted snapshot: cumulative_charge != charge(cumulative_mu)")
        if snapshot.cumulative_charge > self.credit_limit:
            raise CelautAdapterError("snapshot charge exceeds credit_limit")
        self.session_epoch = snapshot.session_epoch
        self.cumulative_mu = snapshot.cumulative_mu
        self.cumulative_debt = snapshot.cumulative_charge

    def create_signed_note(
        self,
        issuer_keypair: KeyPair,
        *,
        cumulative_mu: int,
        timestamp_ms: int,
        session_epoch: int | None = None,
        include_upstream_basis_sig: bool = True,
    ) -> BasisCreditNote:
        """Create and sign a cumulative `BasisCreditNote` matching rational MU metering."""
        if issuer_keypair.pubkey != self.issuer_pubkey:
            raise CelautAdapterError("issuer_keypair pubkey mismatch")
        epoch = self.session_epoch if session_epoch is None else session_epoch
        debt = self.schedule.charge(cumulative_mu)
        unsigned = BasisCreditNote(
            network_id=self.network_id,
            tracker_ref=self.tracker_ref,
            issuer_pubkey=self.issuer_pubkey,
            creditor_pubkey=self.creditor_pubkey,
            asset_id=self.asset_id,
            session_epoch=epoch,
            cumulative_mu=cumulative_mu,
            cumulative_debt=debt,
            timestamp_ms=timestamp_ms,
            token_id=self.token_id,
        )
        sig = issuer_keypair.sign(unsigned.signing_digest())
        upstream_sig = (
            issuer_keypair.sign(unsigned.upstream_basis_message()) if include_upstream_basis_sig else None
        )
        return BasisCreditNote(
            network_id=unsigned.network_id,
            tracker_ref=unsigned.tracker_ref,
            issuer_pubkey=unsigned.issuer_pubkey,
            creditor_pubkey=unsigned.creditor_pubkey,
            asset_id=unsigned.asset_id,
            session_epoch=unsigned.session_epoch,
            cumulative_mu=unsigned.cumulative_mu,
            cumulative_debt=unsigned.cumulative_debt,
            timestamp_ms=unsigned.timestamp_ms,
            issuer_signature=sig,
            token_id=unsigned.token_id,
            upstream_basis_signature=upstream_sig,
        )

    def verify_instrument(self, instrument: Any) -> int:
        """Validate a `BasisCreditNote` strictly rejecting channel vouchers and any boundary violation.

        Returns exact incremental debt (`0` for idempotent duplicate meter reading).
        """
        if not isinstance(instrument, BasisCreditNote):
            raise CelautAdapterError(
                f"cross-adapter rejection: BasisCreditAdapter rejects {type(instrument).__name__}"
            )
        if instrument.adapter_kind != BASIS_ADAPTER_KIND:
            raise CelautAdapterError("cross-adapter rejection: invalid adapter_kind")
        if instrument.tracker_ref.kind != RefKind.TRACKER or instrument.tracker_ref != self.tracker_ref:
            raise CelautAdapterError("tracker_ref mismatch or wrong RefKind")
        if instrument.network_id != self.network_id:
            raise CelautAdapterError("network_id mismatch")
        if instrument.asset_id != self.asset_id or instrument.token_id != self.token_id:
            raise CelautAdapterError("asset_id / token_id mismatch")
        if (
            instrument.issuer_pubkey != self.issuer_pubkey
            or instrument.creditor_pubkey != self.creditor_pubkey
        ):
            raise CelautAdapterError("issuer / creditor pubkey mismatch")
        if instrument.session_epoch < self.session_epoch:
            raise CelautAdapterError(
                f"stale session_epoch {instrument.session_epoch} < {self.session_epoch}"
            )
        if instrument.cumulative_mu < self.cumulative_mu:
            raise CelautAdapterError(
                f"decreasing cumulative_mu rejected: {instrument.cumulative_mu} < {self.cumulative_mu}"
            )
        if instrument.cumulative_debt < self.cumulative_debt:
            raise CelautAdapterError(
                f"decreasing cumulative_debt rejected: {instrument.cumulative_debt} < {self.cumulative_debt}"
            )
        expected_charge = self.schedule.charge(instrument.cumulative_mu)
        if instrument.cumulative_debt != expected_charge:
            raise CelautAdapterError(
                f"metering mismatch: cumulative_debt {instrument.cumulative_debt} != charge({instrument.cumulative_mu})={expected_charge}"
            )
        if instrument.cumulative_debt > self.credit_limit:
            raise CelautAdapterError(
                f"peer credit limit exceeded: {instrument.cumulative_debt} > {self.credit_limit}"
            )
        if not instrument.verify_signature():
            raise CelautAdapterError("invalid issuer Schnorr signature on BasisCreditNote")
        return instrument.cumulative_debt - self.cumulative_debt

    def accept_instrument(self, instrument: Any) -> int:
        """Verify and persist cumulative Basis credit state; return incremental debt (>= 0)."""
        delta = self.verify_instrument(instrument)
        assert isinstance(instrument, BasisCreditNote)
        self.session_epoch = instrument.session_epoch
        self.cumulative_mu = instrument.cumulative_mu
        self.cumulative_debt = instrument.cumulative_debt
        self.last_timestamp_ms = max(self.last_timestamp_ms, instrument.timestamp_ms)
        self.accepted_notes.append(instrument)
        return delta


# ---------------------------------------------------------------------------
# Celaut #711 — ErgoPrepaidChannelAdapter (`ergo_prepaid_v1`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PrepaidChannelVoucher:
    """Bilateral prepaid channel voucher bound to `TypedRef33(RefKind.CHANNEL, box_id)` (Celaut #711)."""

    network_id: str
    channel_ref: TypedRef33
    payer_pubkey: bytes
    payee_pubkey: bytes
    asset_id: bytes
    session_epoch: int
    cumulative_mu: int
    cumulative_amount: int
    expiry_height: int
    payer_signature: bytes = b""
    adapter_kind: str = PREPAID_ADAPTER_KIND

    def __post_init__(self) -> None:
        if self.adapter_kind != PREPAID_ADAPTER_KIND:
            raise CelautAdapterError(f"PrepaidChannelVoucher requires adapter_kind={PREPAID_ADAPTER_KIND}")
        _check_adapter_str(self.network_id, "network_id")
        if not isinstance(self.channel_ref, TypedRef33) or self.channel_ref.kind != RefKind.CHANNEL:
            raise CelautAdapterError("PrepaidChannelVoucher must bind TypedRef33(RefKind.CHANNEL, ...)")
        validate_pubkey(self.payer_pubkey)
        validate_pubkey(self.payee_pubkey)
        if self.payer_pubkey == self.payee_pubkey:
            raise CelautAdapterError("payer and payee pubkeys must be distinct")
        object.__setattr__(self, "asset_id", _check_adapter_bytes32(self.asset_id, "asset_id"))
        object.__setattr__(self, "payer_signature", _check_adapter_bytes(self.payer_signature, "payer_signature"))
        check_atomic_u64(self.session_epoch, allow_zero=True, name="session_epoch")
        check_atomic_u64(self.cumulative_mu, allow_zero=True, name="cumulative_mu")
        check_atomic_u64(self.cumulative_amount, allow_zero=False, name="cumulative_amount")
        check_atomic_u64(self.expiry_height, allow_zero=False, name="expiry_height")

    @property
    def binding_ref(self) -> TypedRef33:
        return self.channel_ref

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/celaut/ergo-prepaid/v1",
            {
                0: self.adapter_kind,
                1: self.network_id,
                2: self.channel_ref.to_bytes(),
                3: self.payer_pubkey,
                4: self.payee_pubkey,
                5: self.asset_id,
                6: self.session_epoch,
                7: self.cumulative_mu,
                8: self.cumulative_amount,
                9: self.expiry_height,
            },
        )

    def verify_payer_signature(self) -> bool:
        return schnorr_verify(self.payer_signature, self.signing_digest(), self.payer_pubkey)


@dataclass(frozen=True)
class ChannelRedemptionClaim:
    """V03C single-spend redemption claim requiring BOTH valid payer voucher AND `proveDlog(payee)`.

    Requiring `payee_signature` eliminates third-party / payer stale-voucher griefing (ADR-001 §5).
    """

    voucher: PrepaidChannelVoucher
    claim_height: int
    payee_signature: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.voucher, PrepaidChannelVoucher):
            raise CelautAdapterError("voucher must be a PrepaidChannelVoucher")
        check_atomic_u64(self.claim_height, allow_zero=True, name="claim_height")
        object.__setattr__(self, "payee_signature", _check_adapter_bytes(self.payee_signature, "payee_signature"))

    def redemption_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/celaut/ergo-prepaid-redeem/v1",
            [self.voucher.signing_digest(), self.claim_height],
        )

    def verify_payee_signature(self) -> bool:
        return schnorr_verify(self.payee_signature, self.redemption_digest(), self.voucher.payee_pubkey)


class ErgoPrepaidChannelAdapter:
    """Celaut `#711` (`ergo_prepaid_v1`) bilateral prepaid collateral channel adapter (V03C)."""

    ADAPTER_KIND = PREPAID_ADAPTER_KIND
    REQUIRED_REF_KIND = RefKind.CHANNEL

    def __init__(
        self,
        *,
        network_id: str,
        channel_ref: TypedRef33,
        payer_pubkey: bytes,
        payee_pubkey: bytes,
        asset_id: bytes,
        capacity: int,
        opening_height: int,
        expiry_height: int,
        schedule: MuMeterSchedule,
        session_epoch: int = 0,
        state_db: Path | str | None = None,
    ) -> None:
        _check_adapter_str(network_id, "network_id")
        if not isinstance(channel_ref, TypedRef33) or channel_ref.kind != RefKind.CHANNEL:
            raise CelautAdapterError("ErgoPrepaidChannelAdapter requires TypedRef33(RefKind.CHANNEL, ...)")
        validate_pubkey(payer_pubkey)
        validate_pubkey(payee_pubkey)
        if payer_pubkey == payee_pubkey:
            raise CelautAdapterError("payer and payee must be distinct")
        asset_id = _check_adapter_bytes32(asset_id, "asset_id")
        if not isinstance(schedule, MuMeterSchedule):
            raise CelautAdapterError("schedule must be MuMeterSchedule")
        check_atomic_u64(capacity, allow_zero=False, name="capacity")
        check_atomic_u64(opening_height, allow_zero=True, name="opening_height")
        check_atomic_u64(expiry_height, allow_zero=False, name="expiry_height")
        if not (1 <= expiry_height - opening_height <= MAX_CHANNEL_LIFETIME_BLOCKS):
            raise CelautAdapterError(
                f"channel lifetime must be in [1, {MAX_CHANNEL_LIFETIME_BLOCKS}] blocks"
            )
        check_atomic_u64(session_epoch, allow_zero=True, name="session_epoch")

        self.network_id = network_id
        self.channel_ref = channel_ref
        self.payer_pubkey = payer_pubkey
        self.payee_pubkey = payee_pubkey
        self.asset_id = asset_id
        self.capacity = capacity
        self.opening_height = opening_height
        self.expiry_height = expiry_height
        self.schedule = schedule

        self.session_epoch: int = session_epoch
        self.cumulative_mu: int = 0
        self.cumulative_amount: int = 0
        self.highest_voucher: PrepaidChannelVoucher | None = None
        self.closed: bool = False
        self.close_mode: str | None = None  # "PAYEE_REDEEMED" | "PAYER_REFUNDED"
        self.settled_payee_amount: int = 0
        self.refunded_payer_amount: int = 0
        self._lock = threading.RLock()
        self._state_db_path = str(state_db) if state_db is not None else None
        self._db: sqlite3.Connection | None = None
        self._db_closed: bool = False
        if self._state_db_path is not None:
            self._open_wal_store()
            self._load_persisted_counters()

    def close(self) -> None:
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None
            if self._state_db_path is not None:
                self._db_closed = True

    def _channel_key(self) -> str:
        return self.channel_ref.to_bytes().hex()

    def _open_wal_store(self) -> None:
        assert self._state_db_path is not None
        if self._state_db_path != ":memory:":
            Path(self._state_db_path).parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(
            self._state_db_path,
            isolation_level=None,
            check_same_thread=False,
            timeout=30.0,
        )
        mode = db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        if str(mode).lower() != "wal" and self._state_db_path != ":memory:":
            db.close()
            raise CelautAdapterError(f"SQLite WAL mode unavailable (got {mode!r})")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA busy_timeout=30000")
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS prepaid_channel_hwm (
                channel_ref TEXT PRIMARY KEY,
                session_epoch INTEGER NOT NULL,
                cumulative_mu INTEGER NOT NULL,
                cumulative_amount INTEGER NOT NULL,
                closed INTEGER NOT NULL,
                close_mode TEXT,
                settled_payee_amount INTEGER NOT NULL,
                refunded_payer_amount INTEGER NOT NULL
            )
            """
        )
        self._db = db

    def _load_persisted_counters(self) -> None:
        if self._db is None:
            return
        row = self._db.execute(
            """
            SELECT session_epoch, cumulative_mu, cumulative_amount, closed, close_mode,
                   settled_payee_amount, refunded_payer_amount
            FROM prepaid_channel_hwm WHERE channel_ref = ?
            """,
            (self._channel_key(),),
        ).fetchone()
        if row is None:
            return
        self.session_epoch = int(row[0])
        self.cumulative_mu = int(row[1])
        self.cumulative_amount = int(row[2])
        self.closed = bool(row[3])
        self.close_mode = row[4]
        self.settled_payee_amount = int(row[5])
        self.refunded_payer_amount = int(row[6])

    def _persist_counters_locked(self) -> None:
        if self._db_closed:
            raise CelautAdapterError("prepaid channel WAL store is closed")
        if self._db is None:
            if self._state_db_path is not None:
                raise CelautAdapterError("prepaid channel WAL store is closed")
            return
        db = self._db
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute(
                """
                INSERT INTO prepaid_channel_hwm (
                    channel_ref, session_epoch, cumulative_mu, cumulative_amount,
                    closed, close_mode, settled_payee_amount, refunded_payer_amount
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(channel_ref) DO UPDATE SET
                    session_epoch = excluded.session_epoch,
                    cumulative_mu = excluded.cumulative_mu,
                    cumulative_amount = excluded.cumulative_amount,
                    closed = excluded.closed,
                    close_mode = excluded.close_mode,
                    settled_payee_amount = excluded.settled_payee_amount,
                    refunded_payer_amount = excluded.refunded_payer_amount
                """,
                (
                    self._channel_key(),
                    int(self.session_epoch),
                    int(self.cumulative_mu),
                    int(self.cumulative_amount),
                    1 if self.closed else 0,
                    self.close_mode,
                    int(self.settled_payee_amount),
                    int(self.refunded_payer_amount),
                ),
            )
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def create_signed_voucher(
        self,
        payer_keypair: KeyPair,
        *,
        cumulative_mu: int,
        session_epoch: int | None = None,
    ) -> PrepaidChannelVoucher:
        """Create and sign a cumulative `PrepaidChannelVoucher` matching rational MU metering."""
        if payer_keypair.pubkey != self.payer_pubkey:
            raise CelautAdapterError("payer_keypair pubkey mismatch")
        with self._lock:
            epoch = self.session_epoch if session_epoch is None else session_epoch
            amount = self.schedule.charge(cumulative_mu)
            unsigned = PrepaidChannelVoucher(
                network_id=self.network_id,
                channel_ref=self.channel_ref,
                payer_pubkey=self.payer_pubkey,
                payee_pubkey=self.payee_pubkey,
                asset_id=self.asset_id,
                session_epoch=epoch,
                cumulative_mu=cumulative_mu,
                cumulative_amount=amount,
                expiry_height=self.expiry_height,
            )
            return PrepaidChannelVoucher(
                network_id=unsigned.network_id,
                channel_ref=unsigned.channel_ref,
                payer_pubkey=unsigned.payer_pubkey,
                payee_pubkey=unsigned.payee_pubkey,
                asset_id=unsigned.asset_id,
                session_epoch=unsigned.session_epoch,
                cumulative_mu=unsigned.cumulative_mu,
                cumulative_amount=unsigned.cumulative_amount,
                expiry_height=unsigned.expiry_height,
                payer_signature=payer_keypair.sign(unsigned.signing_digest()),
            )

    def create_redemption_claim(
        self,
        payee_keypair: KeyPair,
        voucher: PrepaidChannelVoucher,
        *,
        claim_height: int,
    ) -> ChannelRedemptionClaim:
        """Sign a `ChannelRedemptionClaim` authorizing unilateral channel spend (`proveDlog(payee)`)."""
        if payee_keypair.pubkey != self.payee_pubkey:
            raise CelautAdapterError("payee_keypair pubkey mismatch")
        unsigned = ChannelRedemptionClaim(voucher=voucher, claim_height=claim_height)
        return ChannelRedemptionClaim(
            voucher=voucher,
            claim_height=claim_height,
            payee_signature=payee_keypair.sign(unsigned.redemption_digest()),
        )

    def verify_instrument(self, instrument: Any, *, current_height: int) -> int:
        """Validate a `PrepaidChannelVoucher`, strictly rejecting Basis credit notes & boundary breaches."""
        with self._lock:
            return self._verify_instrument_locked(instrument, current_height=current_height)

    def _verify_instrument_locked(self, instrument: Any, *, current_height: int) -> int:
        check_atomic_u64(current_height, allow_zero=True, name="current_height")
        if self.closed:
            raise CelautAdapterError("prepaid channel is already terminally closed")
        if not isinstance(instrument, PrepaidChannelVoucher):
            raise CelautAdapterError(
                f"cross-adapter rejection: ErgoPrepaidChannelAdapter rejects {type(instrument).__name__}"
            )
        if instrument.adapter_kind != PREPAID_ADAPTER_KIND:
            raise CelautAdapterError("cross-adapter rejection: invalid adapter_kind")
        if instrument.channel_ref.kind != RefKind.CHANNEL or instrument.channel_ref != self.channel_ref:
            raise CelautAdapterError("channel_ref mismatch or wrong RefKind")
        if instrument.network_id != self.network_id:
            raise CelautAdapterError("network_id mismatch")
        if instrument.asset_id != self.asset_id:
            raise CelautAdapterError("asset_id mismatch")
        if (
            instrument.payer_pubkey != self.payer_pubkey
            or instrument.payee_pubkey != self.payee_pubkey
        ):
            raise CelautAdapterError("payer / payee pubkey mismatch")
        if instrument.expiry_height != self.expiry_height:
            raise CelautAdapterError("voucher expiry_height mismatch with channel box")
        if current_height < self.opening_height or current_height >= self.expiry_height:
            raise CelautAdapterError(
                f"current_height {current_height} outside active channel window [{self.opening_height}, {self.expiry_height})"
            )
        if instrument.session_epoch < self.session_epoch:
            raise CelautAdapterError(
                f"stale session_epoch {instrument.session_epoch} < {self.session_epoch}"
            )
        if instrument.cumulative_mu < self.cumulative_mu:
            raise CelautAdapterError(
                f"decreasing cumulative_mu rejected: {instrument.cumulative_mu} < {self.cumulative_mu}"
            )
        if instrument.cumulative_amount < self.cumulative_amount:
            raise CelautAdapterError(
                f"stale lower voucher rejected: {instrument.cumulative_amount} < {self.cumulative_amount}"
            )
        expected_amt = self.schedule.charge(instrument.cumulative_mu)
        if instrument.cumulative_amount != expected_amt:
            raise CelautAdapterError(
                f"metering mismatch: cumulative_amount {instrument.cumulative_amount} != charge({instrument.cumulative_mu})={expected_amt}"
            )
        if instrument.cumulative_amount > self.capacity:
            raise CelautAdapterError(
                f"prepaid channel capacity exceeded: {instrument.cumulative_amount} > {self.capacity}"
            )
        if not instrument.verify_payer_signature():
            raise CelautAdapterError("invalid payer Schnorr signature on PrepaidChannelVoucher")
        return instrument.cumulative_amount - self.cumulative_amount

    def accept_instrument(self, instrument: Any, *, current_height: int) -> int:
        """Accept cumulative prepaid channel voucher and return incremental amount (>= 0)."""
        with self._lock:
            delta = self._verify_instrument_locked(instrument, current_height=current_height)
            assert isinstance(instrument, PrepaidChannelVoucher)
            prev = (
                self.session_epoch,
                self.cumulative_mu,
                self.cumulative_amount,
                self.highest_voucher,
            )
            self.session_epoch = instrument.session_epoch
            self.cumulative_mu = instrument.cumulative_mu
            self.cumulative_amount = instrument.cumulative_amount
            self.highest_voucher = instrument
            try:
                self._persist_counters_locked()
            except BaseException:
                (
                    self.session_epoch,
                    self.cumulative_mu,
                    self.cumulative_amount,
                    self.highest_voucher,
                ) = prev
                raise
            return delta

    def increment_cumulative_mu(
        self,
        payer_keypair: KeyPair,
        *,
        delta_mu: int = 1,
        current_height: int,
    ) -> PrepaidChannelVoucher:
        """Atomically advance the cumulative MU counter and accept the signed voucher."""
        if delta_mu <= 0:
            raise CelautAdapterError("delta_mu must be positive")
        with self._lock:
            voucher = self.create_signed_voucher(
                payer_keypair, cumulative_mu=self.cumulative_mu + int(delta_mu)
            )
            self.accept_instrument(voucher, current_height=current_height)
            return voucher

    def redeem_channel(self, claim: Any, *, current_height: int) -> tuple[int, int]:
        """Execute terminal single-spend channel redemption requiring valid `payee_signature` (V03C).

        Stops third-party / payer stale-voucher griefing: returns `(payee_payout, payer_change)`.
        """
        check_atomic_u64(current_height, allow_zero=True, name="current_height")
        with self._lock:
            if self.closed:
                raise CelautAdapterError("channel already closed (single-spend invariant)")
            if not isinstance(claim, ChannelRedemptionClaim):
                raise CelautAdapterError("redeem_channel requires signed ChannelRedemptionClaim (payee sig mandatory)")
            if claim.claim_height != current_height:
                raise CelautAdapterError("claim_height mismatch with current_height")
            if current_height >= self.expiry_height:
                raise CelautAdapterError(
                    f"voucher redemption forbidden at/after expiry_height ({current_height} >= {self.expiry_height})"
                )
            # Validate voucher against channel bounds, monotonicity, and payer signature
            self._verify_instrument_locked(claim.voucher, current_height=current_height)
            # Mandatory payee signature (`proveDlog(payee)`) blocks third-party stale-voucher griefing!
            if not claim.payee_signature or not claim.verify_payee_signature():
                raise CelautAdapterError(
                    "missing or invalid payee signature (V03C blocks third-party stale-voucher griefing)"
                )

            payout = claim.voucher.cumulative_amount
            change = self.capacity - payout
            assert payout + change == self.capacity
            prev = (
                self.closed,
                self.close_mode,
                self.settled_payee_amount,
                self.refunded_payer_amount,
            )
            self.closed = True
            self.close_mode = "PAYEE_REDEEMED"
            self.settled_payee_amount = payout
            self.refunded_payer_amount = change
            try:
                self._persist_counters_locked()
            except BaseException:
                (
                    self.closed,
                    self.close_mode,
                    self.settled_payee_amount,
                    self.refunded_payer_amount,
                ) = prev
                raise
            return payout, change

    def refund_expired_channel(self, *, current_height: int, payer_refund_signature: bytes) -> int:
        """Execute post-expiry payer collateral recovery (`current_height >= expiry_height`)."""
        check_atomic_u64(current_height, allow_zero=True, name="current_height")
        payer_refund_signature = _check_adapter_bytes(payer_refund_signature, "payer_refund_signature")
        with self._lock:
            if self.closed:
                raise CelautAdapterError("channel already closed")
            if current_height < self.expiry_height:
                raise CelautAdapterError(
                    f"payer refund forbidden before expiry_height ({current_height} < {self.expiry_height})"
                )
            digest = domain_hash_cbor(
                "valun/celaut/ergo-prepaid-refund/v1",
                [self.network_id, self.channel_ref.to_bytes(), self.expiry_height, current_height],
            )
            if not schnorr_verify(payer_refund_signature, digest, self.payer_pubkey):
                raise CelautAdapterError("invalid payer Schnorr signature for post-expiry channel refund")
            prev = (
                self.closed,
                self.close_mode,
                self.settled_payee_amount,
                self.refunded_payer_amount,
            )
            self.closed = True
            self.close_mode = "PAYER_REFUNDED"
            self.settled_payee_amount = 0
            self.refunded_payer_amount = self.capacity
            try:
                self._persist_counters_locked()
            except BaseException:
                (
                    self.closed,
                    self.close_mode,
                    self.settled_payee_amount,
                    self.refunded_payer_amount,
                ) = prev
                raise
            return self.capacity
