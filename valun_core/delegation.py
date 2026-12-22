"""Recursive Sub-Agent Delegated Sub-Warrants & Slot 3 Breach Bridge (`valun_core/delegation.py`).

Pure Python 3.12+ standard library only. Built strictly above `v1.1.0-surety-verified`:

- Implements `valun-subwarrant/1`: deterministic RFC 8785 JCS JSON + hedged Schnorr
  delegation chains (`owner -> root_agent -> sub_agent -> ...`, configurable `max_depth`,
  default `3`, hard ceiling `8`).
- Enforces strictly monotonic narrowing at every hop (`child.cap <= parent.remaining`,
  `child.expires_at <= parent.expires_at`, `child.domains <= parent.domains`,
  `child.schemes <= parent.schemes`, `child.max_depth <= parent.max_depth`).
- Preserves exact atomic budget conservation via reservation at mint time and
  automatic bottom-up reclamation on expiry or cascading revocation.
- Enforces per-`domain_id` (`{1, 2, 3}`) anti-replay backed by
  `valun_core.frost_threshold.NonceJournal` (SQLite WAL, `synchronous=FULL`).
- Bridges sub-agent mandate breaches (delegated nonce/seq equivocation or cumulative
  cap overflow) directly into `valun_core.surety_kernel` (`X-Valun-Warranty`
  `ValunBearerWarrant` + `pred_agent_mandate_breach.es` + `Sidecar Slot 3` L1 slash TX)
  and verifies execution on unmodified `ergo-6.0.8.jar` via `OfflineErgo6VM`.
"""

from __future__ import annotations

import copy
import hmac
import secrets
import socket
import sqlite3
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import surety_kernel as S
from . import v20_microkernel as v20
from .cbor import blake2b256
from .frost_threshold import IDS as FROST_DOMAIN_IDS
from .frost_threshold import Commitment, NonceJournal, NonceReuse
from .passport import (
    ALLOWED_UNITS,
    MAX_DELEGATION_DEPTH,
    MAX_I63,
    IsolatedSigner,
    OwnerPolicy,
    PassportAuthError,
    PassportError,
    PassportState,
    PassportValidationError,
    domain_digest,
    get_fair_writer_lock,
    normalize_domain,
    normalize_domain_list,
    normalize_scheme,
    normalize_scheme_list,
    require_closed_keys,
    validate_hex,
    validate_pubkey_hex,
    validate_sig_hex,
    validate_u63,
)
from .schnorr import KeyPair, N

SUBWARRANT_SCHEMA = "valun-subwarrant/1"
STATUS_ACTIVE = "ACTIVE"
STATUS_EXPIRED = "EXPIRED"
STATUS_REVOKED = "REVOKED"
VALID_STATUSES = (STATUS_ACTIVE, STATUS_EXPIRED, STATUS_REVOKED)

_AVL_NEG_INF_HEX = "00" * 32
_AVL_POS_INF_HEX = "ff" * 32
DEFAULT_SUBWARRANT_TTL_SEC = 60
WORKER_HEARTBEAT_LEASE_SEC = 30
MAX_SUBWARRANT_TTL_SEC = 300
_MAX_TTL_SEC = 31_536_000

SLOT3_REQUIRED_CONTRACTS: tuple[str, ...] = (
    "v20_microkernel_vault.es",
    "v20_mod_underwrite_quota.es",
    "v20_mod_freeze_option.es",
    "v20_pair_clear.es",
    "v20_mod_predicate_claim.es",
    "v20_credit_tier_verifier.es",
    "v20_prorata_liquidation_pool.es",
    "v20_dark_bill.es",
    "pred_agent_mandate_breach.es",
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class DelegationError(PassportError):
    """Base error for recursive sub-warrant delegation and spending."""

    def __init__(self, message: str, error_code: str = "E_DELEGATION") -> None:
        super().__init__(message, error_code=error_code)


class DelegationAttenuationError(DelegationError):
    """Raised when a child sub-warrant violates monotonic narrowing or depth rules."""

    def __init__(self, message: str, error_code: str = "E_ATTENUATION_VIOLATION") -> None:
        super().__init__(message, error_code=error_code)


class DelegationBudgetError(DelegationError):
    """Raised when a mint or spend exceeds available cap, per-tx cap, or daily cap."""

    def __init__(self, message: str, error_code: str = "E_CAP_EXCEEDED") -> None:
        super().__init__(message, error_code=error_code)


class DelegationPolicyError(DelegationError):
    """Raised on domain/scheme/kill-switch/freeze/expiry policy refusal."""

    def __init__(self, message: str, error_code: str = "E_POLICY_DENIED") -> None:
        super().__init__(message, error_code=error_code)


class WarrantNonceReplayError(DelegationError):
    """Raised when a delegated warrant nonce or spend receipt is replayed."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_NONCE_REPLAY")


_MAX_BREACH_RECEIPT_AMOUNT_NANOERG = 9_900_000_000_000_000


class WarrantBreachDetectedError(DelegationError):
    """Raised when signed delegated spend receipts prove equivocation or cap overflow."""

    def __init__(
        self,
        message: str,
        *,
        breach_kind: str,
        receipts: tuple[DelegatedSpendReceipt, ...],
        spend_cap_nanoerg: int | None = None,
    ) -> None:
        super().__init__(message, error_code="E_WARRANT_BREACH")
        self.breach_kind = breach_kind
        self.receipts = receipts
        cap_ok = isinstance(spend_cap_nanoerg, int) and not isinstance(spend_cap_nanoerg, bool) and 0 <= spend_cap_nanoerg <= _MAX_BREACH_RECEIPT_AMOUNT_NANOERG * 10
        amts_ok = all(1 <= r.amount_nanoerg <= _MAX_BREACH_RECEIPT_AMOUNT_NANOERG and r.seq >= 0 for r in receipts)
        if breach_kind == "equivocation" and cap_ok and len(receipts) == 2 and receipts[0].seq == receipts[1].seq and (
            receipts[0].amount_nanoerg != receipts[1].amount_nanoerg or receipts[0].merchant_id16 != receipts[1].merchant_id16
        ):
            raw_payout = max(receipts[0].amount_nanoerg, receipts[1].amount_nanoerg)
        elif breach_kind == "cap_overflow" and cap_ok and spend_cap_nanoerg is not None and 2 <= len(receipts) <= 4 and (
            all(receipts[i - 1].seq < receipts[i].seq for i in range(1, len(receipts)))
        ):
            raw_payout = sum(r.amount_nanoerg for r in receipts) - spend_cap_nanoerg
        else:
            raw_payout = 0
        self.onchain_witness_ready = 2 <= len(receipts) <= 4 and amts_ok and raw_payout >= S.UNIT_NANOERG


# ---------------------------------------------------------------------------
# Sub-Warrant Wire Model & Record
# ---------------------------------------------------------------------------


def _validate_domain_id(domain_id: Any) -> int:
    val = validate_u63(domain_id, "domain_id", lo=1, hi=3)
    if val not in FROST_DOMAIN_IDS:
        raise PassportValidationError(f"domain_id must be in {FROST_DOMAIN_IDS}")
    return val


def _validate_non_sentinel_id(value: Any, name: str = "warrant_id") -> str:
    hex_str = validate_hex(value, 32, name)
    if hex_str in (_AVL_NEG_INF_HEX, _AVL_POS_INF_HEX):
        raise PassportValidationError(f"{name} cannot be AVL sentinel")
    return hex_str


@dataclass(frozen=True)
class SubWarrant:
    """Single signed link in a `valun-subwarrant/1` recursive delegation chain."""

    warrant_id: str
    passport_id: str
    parent_warrant_id: str | None
    depth: int
    max_depth: int
    domain_id: int
    issuer_pubkey: str
    delegate_pubkey: str
    unit: str
    cap: int
    issued_at: int
    expires_at: int
    domains: tuple[str, ...]
    schemes: tuple[str, ...]
    nonce: str
    parent_policy_seq: int
    mandate_id_hex: str
    signature: str

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema": SUBWARRANT_SCHEMA,
            "warrant_id": self.warrant_id,
            "passport_id": self.passport_id,
            "parent_warrant_id": self.parent_warrant_id,
            "depth": self.depth,
            "max_depth": self.max_depth,
            "domain_id": self.domain_id,
            "issuer_pubkey": self.issuer_pubkey,
            "delegate_pubkey": self.delegate_pubkey,
            "unit": self.unit,
            "cap": self.cap,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "domains": list(self.domains),
            "schemes": list(self.schemes),
            "nonce": self.nonce,
            "parent_policy_seq": self.parent_policy_seq,
            "mandate_id_hex": self.mandate_id_hex,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.unsigned_dict()
        out["signature"] = self.signature
        return out

    def signing_digest(self) -> bytes:
        return domain_digest(SUBWARRANT_SCHEMA, self.unsigned_dict())

    def nonce_key(self) -> str:
        return f"mint:{self.domain_id}:{self.nonce}"

    def verify_signature(self, expected_issuer_pubkey: str | None = None) -> None:
        if expected_issuer_pubkey is not None and not hmac.compare_digest(self.issuer_pubkey, expected_issuer_pubkey):
            raise PassportAuthError("sub-warrant issuer_pubkey mismatch", error_code="E_WARRANT_SIG")
        sig = bytes.fromhex(self.signature)
        pk = bytes.fromhex(self.issuer_pubkey)
        if not S.schnorr_verify_ergo(sig, self.signing_digest(), pk):
            raise PassportAuthError("invalid Schnorr signature on sub-warrant", error_code="E_WARRANT_SIG")

    @classmethod
    def from_dict(cls, raw: Any, *, verify: bool = True, expected_issuer_pubkey: str | None = None) -> SubWarrant:
        allowed = {
            "schema",
            "warrant_id",
            "passport_id",
            "parent_warrant_id",
            "depth",
            "max_depth",
            "domain_id",
            "issuer_pubkey",
            "delegate_pubkey",
            "unit",
            "cap",
            "issued_at",
            "expires_at",
            "domains",
            "schemes",
            "nonce",
            "parent_policy_seq",
            "mandate_id_hex",
            "signature",
        }
        obj = require_closed_keys(raw, allowed=allowed, required=allowed, context="sub_warrant")
        if obj["schema"] != SUBWARRANT_SCHEMA:
            raise PassportValidationError(f"sub-warrant schema must be {SUBWARRANT_SCHEMA!r}")
        wid = _validate_non_sentinel_id(obj["warrant_id"], "warrant_id")
        pid = validate_hex(obj["passport_id"], 32, "passport_id")
        pwid = obj["parent_warrant_id"]
        if pwid is not None:
            pwid = _validate_non_sentinel_id(pwid, "parent_warrant_id")
        max_depth = validate_u63(obj["max_depth"], "max_depth", lo=1, hi=MAX_DELEGATION_DEPTH)
        depth = validate_u63(obj["depth"], "depth", lo=1, hi=min(max_depth, MAX_DELEGATION_DEPTH))
        if depth == 1 and pwid is not None:
            raise PassportValidationError("depth=1 sub-warrant must have parent_warrant_id=null")
        if depth > 1 and pwid is None:
            raise PassportValidationError("depth>1 sub-warrant must set parent_warrant_id")
        domain_id = _validate_domain_id(obj["domain_id"])
        ipk = validate_pubkey_hex(obj["issuer_pubkey"], "issuer_pubkey")
        dpk = validate_pubkey_hex(obj["delegate_pubkey"], "delegate_pubkey")
        unit = obj["unit"]
        if unit not in ALLOWED_UNITS:
            raise PassportValidationError(f"unsupported unit {unit!r}")
        cap = validate_u63(obj["cap"], "cap")
        iat = validate_u63(obj["issued_at"], "issued_at")
        exp = validate_u63(obj["expires_at"], "expires_at", lo=iat + 1)
        if not isinstance(obj["domains"], list):
            raise PassportValidationError("domains must be a list")
        doms = normalize_domain_list(obj["domains"], name="domains")
        if list(doms) != obj["domains"]:
            raise PassportValidationError("domains must be strictly sorted unique normalized FQDNs")
        if not isinstance(obj["schemes"], list):
            raise PassportValidationError("schemes must be a list")
        schs = normalize_scheme_list(obj["schemes"], name="schemes")
        if list(schs) != obj["schemes"]:
            raise PassportValidationError("schemes must be strictly sorted unique normalized schemes")
        nonce = validate_hex(obj["nonce"], 32, "nonce")
        pseq = validate_u63(obj["parent_policy_seq"], "parent_policy_seq")
        mid = validate_hex(obj["mandate_id_hex"], 16, "mandate_id_hex")
        sig = validate_sig_hex(obj["signature"], "signature")
        sw = cls(
            warrant_id=wid,
            passport_id=pid,
            parent_warrant_id=pwid,
            depth=depth,
            max_depth=max_depth,
            domain_id=domain_id,
            issuer_pubkey=ipk,
            delegate_pubkey=dpk,
            unit=unit,
            cap=cap,
            issued_at=iat,
            expires_at=exp,
            domains=doms,
            schemes=schs,
            nonce=nonce,
            parent_policy_seq=pseq,
            mandate_id_hex=mid,
            signature=sig,
        )
        if verify:
            sw.verify_signature(expected_issuer_pubkey=expected_issuer_pubkey)
        return sw


@dataclass
class SubWarrantRecord:
    """Tracked runtime accounting entry for a `SubWarrant` inside `PassportState.warrants`."""

    warrant: SubWarrant
    status: str = STATUS_ACTIVE
    spent: int = 0
    children_spent: int = 0
    reserved: int = 0
    reclaimed: int = 0
    revoked_reason: str | None = None
    updated_at: int = 0
    last_heartbeat_at: int | None = None
    heartbeat_lease_sec: int | None = None

    @property
    def remaining(self) -> int:
        return self.warrant.cap - self.spent - self.children_spent - self.reserved - self.reclaimed

    def assert_conserved(self) -> None:
        rem = self.remaining
        if (
            self.spent < 0
            or self.children_spent < 0
            or self.reserved < 0
            or self.reclaimed < 0
            or rem < 0
        ):
            raise DelegationError(f"sub-warrant {self.warrant.warrant_id} conservation violated")
        if self.status != STATUS_ACTIVE and (rem != 0 or self.reserved != 0):
            raise DelegationError(f"closed sub-warrant {self.warrant.warrant_id} has unreclaimed balance")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "warrant": self.warrant.to_dict(),
            "status": self.status,
            "spent": self.spent,
            "children_spent": self.children_spent,
            "reserved": self.reserved,
            "reclaimed": self.reclaimed,
            "revoked_reason": self.revoked_reason,
            "updated_at": self.updated_at,
        }
        if self.last_heartbeat_at is not None:
            out["last_heartbeat_at"] = self.last_heartbeat_at
        if self.heartbeat_lease_sec is not None:
            out["heartbeat_lease_sec"] = self.heartbeat_lease_sec
        return out

    @classmethod
    def from_dict(cls, raw: Any, *, verify_sig: bool = False) -> SubWarrantRecord:
        required = {
            "warrant",
            "status",
            "spent",
            "children_spent",
            "reserved",
            "reclaimed",
            "revoked_reason",
            "updated_at",
        }
        allowed = required | {"last_heartbeat_at", "heartbeat_lease_sec"}
        obj = require_closed_keys(raw, allowed=allowed, required=required, context="warrant_record")
        sw = SubWarrant.from_dict(obj["warrant"], verify=verify_sig)
        status = obj["status"]
        if status not in VALID_STATUSES:
            raise PassportValidationError(f"invalid warrant status {status!r}")
        reason = obj["revoked_reason"]
        if reason is not None and (not isinstance(reason, str) or len(reason) > 256):
            raise PassportValidationError("invalid revoked_reason")
        rec = cls(
            warrant=sw,
            status=status,
            spent=validate_u63(obj["spent"], "spent"),
            children_spent=validate_u63(obj["children_spent"], "children_spent"),
            reserved=validate_u63(obj["reserved"], "reserved"),
            reclaimed=validate_u63(obj["reclaimed"], "reclaimed"),
            revoked_reason=reason,
            updated_at=validate_u63(obj["updated_at"], "updated_at"),
            last_heartbeat_at=(
                None if obj.get("last_heartbeat_at") is None else validate_u63(obj["last_heartbeat_at"], "last_heartbeat_at")
            ),
            heartbeat_lease_sec=(
                None
                if obj.get("heartbeat_lease_sec") is None
                else validate_u63(obj["heartbeat_lease_sec"], "heartbeat_lease_sec", lo=1, hi=_MAX_TTL_SEC)
            ),
        )
        rec.assert_conserved()
        return rec


# ---------------------------------------------------------------------------
# Signed Delegated Spend Receipt (pred_agent_mandate_breach.es ABI)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DelegatedSpendReceipt:
    """97-byte spend receipt matching `contracts/pred_agent_mandate_breach.es` byte-for-byte."""

    seq: int
    amount_nanoerg: int
    merchant_id16: bytes
    signature65: bytes

    def __post_init__(self) -> None:
        validate_u63(self.seq, "seq")
        validate_u63(self.amount_nanoerg, "amount_nanoerg", lo=1)
        if not isinstance(self.merchant_id16, (bytes, bytearray)) or len(self.merchant_id16) != 16:
            raise PassportValidationError("merchant_id16 must be 16 bytes")
        if not isinstance(self.signature65, (bytes, bytearray)) or len(self.signature65) != 65:
            raise PassportValidationError("signature65 must be 65 bytes")

    @staticmethod
    def signing_message(
        *,
        vault_nft_id: bytes,
        agent_pk33: bytes,
        mandate_id16: bytes,
        seq: int,
        amount_nanoerg: int,
        merchant_id16: bytes,
    ) -> bytes:
        if len(vault_nft_id) != 32 or len(agent_pk33) != 33 or len(mandate_id16) != 16 or len(merchant_id16) != 16:
            raise PassportValidationError("invalid spend receipt field lengths")
        S.decode_point(agent_pk33)
        return S.blake2b256(
            b"\x01"
            + vault_nft_id
            + agent_pk33
            + mandate_id16
            + struct.pack(">QQ", seq, amount_nanoerg)
            + merchant_id16
        )

    @classmethod
    def sign(
        cls,
        agent_sk: KeyPair | bytes | int,
        *,
        vault_nft_id: bytes,
        mandate_id16: bytes,
        seq: int,
        amount_nanoerg: int,
        merchant_id16: bytes,
    ) -> DelegatedSpendReceipt:
        sk_int, agent_pk33 = _resolve_signing_key(agent_sk)
        validate_u63(seq, "seq")
        validate_u63(amount_nanoerg, "amount_nanoerg", lo=1)
        msg = cls.signing_message(
            vault_nft_id=bytes(vault_nft_id),
            agent_pk33=agent_pk33,
            mandate_id16=bytes(mandate_id16),
            seq=seq,
            amount_nanoerg=amount_nanoerg,
            merchant_id16=bytes(merchant_id16),
        )
        sig65 = S.schnorr_sign_ergo(sk_int, msg, aux_seed=bytes(merchant_id16))
        return cls(
            seq=seq,
            amount_nanoerg=amount_nanoerg,
            merchant_id16=bytes(merchant_id16),
            signature65=sig65,
        )

    def verify(self, *, vault_nft_id: bytes, agent_pk33: bytes, mandate_id16: bytes) -> bool:
        try:
            msg = self.signing_message(
                vault_nft_id=bytes(vault_nft_id),
                agent_pk33=bytes(agent_pk33),
                mandate_id16=bytes(mandate_id16),
                seq=self.seq,
                amount_nanoerg=self.amount_nanoerg,
                merchant_id16=bytes(self.merchant_id16),
            )
            return S.schnorr_verify_ergo(bytes(self.signature65), msg, bytes(agent_pk33))
        except Exception:
            return False

    def packed81(self) -> bytes:
        return bytes(self.merchant_id16) + bytes(self.signature65)

    def to_bytes97(self) -> bytes:
        return struct.pack(">QQ", self.seq, self.amount_nanoerg) + self.packed81()

    @classmethod
    def from_bytes97(cls, raw: bytes) -> DelegatedSpendReceipt:
        if not isinstance(raw, (bytes, bytearray)) or len(raw) != 97:
            raise PassportValidationError("expected 97-byte delegated spend receipt")
        b = bytes(raw)
        seq, amt = struct.unpack(">QQ", b[:16])
        return cls(seq=seq, amount_nanoerg=amt, merchant_id16=b[16:32], signature65=b[32:97])


# ---------------------------------------------------------------------------
# Per-domain_id NonceJournal Wrapper (Backed by frost_threshold.NonceJournal)
# ---------------------------------------------------------------------------


def _commitment_from_tag(domain_id: int, tag: bytes) -> Commitment:
    """Derive a valid `frost_threshold.Commitment` for an observed nonce/mint digest."""
    ctr = 0
    while True:
        ctr_b = ctr.to_bytes(4, "big")
        s1 = S.det_scalar(b"valun/delegation/hiding/1:" + bytes([domain_id]) + tag + ctr_b)
        s2 = S.det_scalar(b"valun/delegation/binding/1:" + bytes([domain_id]) + tag + ctr_b)
        hiding = S.encode_point(S.point_mul(s1, S.G))
        binding = S.encode_point(S.point_mul(s2, S.G))
        if hiding[1:] != binding[1:]:
            return Commitment(domain_id, hiding, binding)
        ctr += 1


_WARRANT_JOURNAL_DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS warrant_mint_nonces (
        domain_id INTEGER NOT NULL,
        nonce_hex TEXT NOT NULL,
        warrant_id TEXT NOT NULL,
        recorded_at INTEGER NOT NULL,
        PRIMARY KEY (domain_id, nonce_hex)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS warrant_spend_receipts (
        domain_id INTEGER NOT NULL,
        agent_pubkey TEXT NOT NULL,
        mandate_id_hex TEXT NOT NULL,
        seq INTEGER NOT NULL,
        amount_nanoerg INTEGER NOT NULL,
        merchant_id_hex TEXT NOT NULL,
        signature_hex TEXT NOT NULL,
        recorded_at INTEGER NOT NULL,
        PRIMARY KEY (domain_id, agent_pubkey, mandate_id_hex, seq)
    )
    """,
)

_FROST_OBSERVE_DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS nonces (
        id BLOB PRIMARY KEY,
        sid BLOB UNIQUE,
        state TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS consumed_x_coords (
        domain_id INTEGER NOT NULL,
        x BLOB NOT NULL,
        PRIMARY KEY (domain_id, x)
    )
    """,
)


class WarrantNonceJournal:
    """Per-`domain_id` SQLite WAL anti-replay journal wrapping `frost_threshold.NonceJournal`."""

    def __init__(
        self,
        path: Path | str,
        *,
        _shared_db: sqlite3.Connection | None = None,
        _shared_lock: Any | None = None,
    ) -> None:
        self.path = str(path)
        if _shared_db is not None:
            self._owns_db = False
            self._lock = _shared_lock if _shared_lock is not None else get_fair_writer_lock(self.path)
            self._db = _shared_db
            self._frost: NonceJournal | None = None
            with self._lock:
                existing_tables = {
                    str(r[0])
                    for r in self._db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                }
                needed = {"warrant_mint_nonces", "warrant_spend_receipts", "nonces", "consumed_x_coords"}
                if not needed.issubset(existing_tables):
                    for stmt in (*_FROST_OBSERVE_DDL, *_WARRANT_JOURNAL_DDL):
                        self._db.execute(stmt)
            return

        self._owns_db = True
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = get_fair_writer_lock(self.path)
        self._frost = NonceJournal(self.path)
        meta_path = ":memory:" if self.path == ":memory:" else self.path
        self._db = sqlite3.connect(meta_path, isolation_level=None, check_same_thread=False, timeout=30.0)
        try:
            mode = self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(mode).lower() != "wal" and meta_path != ":memory:":
                raise DelegationError(f"SQLite WAL unavailable for WarrantNonceJournal ({mode!r})")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA busy_timeout=30000")
            ddl = (*_FROST_OBSERVE_DDL, *_WARRANT_JOURNAL_DDL) if meta_path == ":memory:" else _WARRANT_JOURNAL_DDL
            for stmt in ddl:
                self._db.execute(stmt)
        except BaseException:
            self.close()
            raise

    @classmethod
    def attach_connection(
        cls,
        db: sqlite3.Connection,
        *,
        lock: Any | None = None,
        path: Path | str = ":shared:",
    ) -> WarrantNonceJournal:
        """Attach journal tables to an existing `sqlite3.Connection` for single-transaction atomicity."""
        return cls(path, _shared_db=db, _shared_lock=lock)

    def shares_connection(self, db: sqlite3.Connection) -> bool:
        """Return True when `db` is the exact SQLite connection backing this journal."""
        return db is self._db

    @property
    def frost_journal(self) -> NonceJournal:
        if self._frost is None:
            if self.path in (":memory:", ":shared:"):
                raise DelegationError("shared WarrantNonceJournal has no standalone NonceJournal handle")
            self._frost = NonceJournal(self.path)
        return self._frost

    def close(self) -> None:
        if not self._owns_db:
            with self._lock:
                if self._frost is not None:
                    self._frost.close()
                    self._frost = None
            return
        with self._lock:
            try:
                self._db.close()
            finally:
                if self._frost is not None:
                    self._frost.close()

    def __enter__(self) -> WarrantNonceJournal:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def seed_mint_nonce_in_tx(
        self,
        db: sqlite3.Connection,
        domain_id: int,
        nonce_hex: str,
        warrant_id: str,
        *,
        now: int = 0,
    ) -> None:
        """Idempotently seed a committed snapshot nonce inside an active SQLite transaction."""
        did = _validate_domain_id(domain_id)
        nhex = validate_hex(nonce_hex, 32, "nonce")
        wid = _validate_non_sentinel_id(warrant_id, "warrant_id")
        row = db.execute(
            "SELECT 1 FROM warrant_mint_nonces WHERE domain_id = ? AND nonce_hex = ?",
            (did, nhex),
        ).fetchone()
        if row is not None:
            return
        comm = _commitment_from_tag(did, b"mint:" + bytes.fromhex(nhex))
        db.execute("INSERT OR IGNORE INTO nonces VALUES (?, ?, ?)", (comm.nonce_id, None, "OBSERVED"))
        db.executemany(
            "INSERT OR IGNORE INTO consumed_x_coords VALUES (?, ?)",
            [(comm.id, comm.hiding[1:]), (comm.id, comm.binding[1:])],
        )
        db.execute(
            "INSERT OR IGNORE INTO warrant_mint_nonces VALUES (?, ?, ?, ?)",
            (did, nhex, wid, int(now)),
        )

    def seed_mint_nonce(self, domain_id: int, nonce_hex: str, warrant_id: str, *, now: int = 0) -> None:
        """Idempotently seed a previously committed snapshot nonce (never raises on already-present)."""
        did = _validate_domain_id(domain_id)
        nhex = validate_hex(nonce_hex, 32, "nonce")
        wid = _validate_non_sentinel_id(warrant_id, "warrant_id")
        with self._lock:
            if not self._owns_db:
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    self.seed_mint_nonce_in_tx(self._db, did, nhex, wid, now=now)
                    self._db.execute("COMMIT")
                except BaseException:
                    self._db.execute("ROLLBACK")
                    raise
                return
            row = self._db.execute(
                "SELECT 1 FROM warrant_mint_nonces WHERE domain_id = ? AND nonce_hex = ?",
                (did, nhex),
            ).fetchone()
            if row is not None:
                return
            comm = _commitment_from_tag(did, b"mint:" + bytes.fromhex(nhex))
            try:
                assert self._frost is not None
                self._frost.observe(comm)
            except NonceReuse:
                pass
            self._db.execute(
                "INSERT OR IGNORE INTO warrant_mint_nonces VALUES (?, ?, ?, ?)",
                (did, nhex, wid, int(now)),
            )

    def record_mint_nonce_in_tx(
        self,
        db: sqlite3.Connection,
        domain_id: int,
        nonce_hex: str,
        warrant_id: str,
        *,
        now: int | None = None,
    ) -> None:
        """Atomically record `(domain_id, nonce)` inside a caller-owned SQLite transaction."""
        did = _validate_domain_id(domain_id)
        nhex = validate_hex(nonce_hex, 32, "nonce")
        wid = _validate_non_sentinel_id(warrant_id, "warrant_id")
        ts = int(time.time()) if now is None else int(now)
        comm = _commitment_from_tag(did, b"mint:" + bytes.fromhex(nhex))
        db.execute("SAVEPOINT valun_warrant_mint_nonce")
        try:
            existing = db.execute(
                "SELECT warrant_id FROM warrant_mint_nonces WHERE domain_id = ? AND nonce_hex = ?",
                (did, nhex),
            ).fetchone()
            if existing is not None:
                raise WarrantNonceReplayError(
                    f"replayed sub-warrant mint nonce in domain_id={did} (prior warrant {existing[0]})"
                )
            try:
                db.execute("INSERT INTO nonces VALUES (?, ?, ?)", (comm.nonce_id, None, "OBSERVED"))
                db.executemany(
                    "INSERT INTO consumed_x_coords VALUES (?, ?)",
                    [(comm.id, comm.hiding[1:]), (comm.id, comm.binding[1:])],
                )
            except sqlite3.IntegrityError as exc:
                raise WarrantNonceReplayError(
                    f"FROST NonceJournal rejected replayed commitment in domain_id={did}"
                ) from exc
            db.execute(
                "INSERT INTO warrant_mint_nonces VALUES (?, ?, ?, ?)",
                (did, nhex, wid, ts),
            )
        except BaseException:
            db.execute("ROLLBACK TO SAVEPOINT valun_warrant_mint_nonce")
            db.execute("RELEASE SAVEPOINT valun_warrant_mint_nonce")
            raise
        else:
            db.execute("RELEASE SAVEPOINT valun_warrant_mint_nonce")

    def record_mint_nonce(
        self,
        domain_id: int,
        nonce_hex: str,
        warrant_id: str,
        *,
        now: int | None = None,
        db: sqlite3.Connection | None = None,
    ) -> None:
        """Atomically record `(domain_id, nonce)` or raise `WarrantNonceReplayError`."""
        if db is not None and self.shares_connection(db):
            self.record_mint_nonce_in_tx(db, domain_id, nonce_hex, warrant_id, now=now)
            return
        did = _validate_domain_id(domain_id)
        nhex = validate_hex(nonce_hex, 32, "nonce")
        wid = _validate_non_sentinel_id(warrant_id, "warrant_id")
        ts = int(time.time()) if now is None else int(now)
        comm = _commitment_from_tag(did, b"mint:" + bytes.fromhex(nhex))
        with self._lock:
            if not self._owns_db:
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    self.record_mint_nonce_in_tx(self._db, did, nhex, wid, now=ts)
                    self._db.execute("COMMIT")
                except BaseException:
                    self._db.execute("ROLLBACK")
                    raise
                return
            existing = self._db.execute(
                "SELECT warrant_id FROM warrant_mint_nonces WHERE domain_id = ? AND nonce_hex = ?",
                (did, nhex),
            ).fetchone()
            if existing is not None:
                raise WarrantNonceReplayError(
                    f"replayed sub-warrant mint nonce in domain_id={did} (prior warrant {existing[0]})"
                )
            try:
                assert self._frost is not None
                self._frost.observe(comm)
            except NonceReuse as exc:
                raise WarrantNonceReplayError(
                    f"FROST NonceJournal rejected replayed commitment in domain_id={did}"
                ) from exc
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "INSERT INTO warrant_mint_nonces VALUES (?, ?, ?, ?)",
                    (did, nhex, wid, ts),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    @staticmethod
    def _spend_commitment(did: int, mandate_id16: bytes, receipt: DelegatedSpendReceipt) -> Commitment:
        sig_a = bytes(receipt.signature65[:33])
        ctr = 0
        while True:
            b_scalar = S.det_scalar(
                b"valun/delegation/spend-b/1:"
                + bytes([did])
                + bytes(mandate_id16)
                + receipt.seq.to_bytes(8, "big")
                + ctr.to_bytes(4, "big")
            )
            b_pt = S.encode_point(S.point_mul(b_scalar, S.G))
            if b_pt[1:] != sig_a[1:]:
                break
            ctr += 1
        return Commitment(did, sig_a, b_pt)

    @staticmethod
    def _cap_overflow_breach(
        all_rows: list[tuple[Any, ...]], spend_cap_nanoerg: int | None
    ) -> WarrantBreachDetectedError | None:
        if spend_cap_nanoerg is None or not all_rows:
            return None
        recs = tuple(
            DelegatedSpendReceipt(
                seq=int(r[0]),
                amount_nanoerg=int(r[1]),
                merchant_id16=bytes.fromhex(str(r[2])),
                signature65=bytes.fromhex(str(r[3])),
            )
            for r in all_rows
        )
        total = sum(r.amount_nanoerg for r in recs)
        if total <= spend_cap_nanoerg:
            return None
        # pred_agent_mandate_breach.es accepts k in 2..4; prefer the largest-sum subset of size <= 4
        # when it alone exceeds the cap, otherwise retain all sorted receipts so overflow past 4 is never dropped.
        chosen = (
            recs
            if len(recs) <= 4
            else tuple(sorted(sorted(recs, key=lambda r: r.amount_nanoerg, reverse=True)[:4], key=lambda r: r.seq))
        )
        chosen_total = sum(r.amount_nanoerg for r in chosen)
        evidence = chosen if chosen_total > spend_cap_nanoerg else recs
        evidence_total = chosen_total if chosen_total > spend_cap_nanoerg else total
        return WarrantBreachDetectedError(
            f"cumulative delegated spend {evidence_total} exceeds cap {spend_cap_nanoerg}",
            breach_kind="cap_overflow",
            receipts=evidence,
            spend_cap_nanoerg=spend_cap_nanoerg,
        )

    def record_spend_receipt_in_tx(
        self,
        db: sqlite3.Connection,
        domain_id: int,
        receipt: DelegatedSpendReceipt,
        *,
        vault_nft_id: bytes,
        agent_pk33: bytes,
        mandate_id16: bytes,
        spend_cap_nanoerg: int | None = None,
        now: int | None = None,
    ) -> WarrantBreachDetectedError | None:
        """Atomically record a signed 97B spend receipt and its commitment x-coords inside a caller tx.

        Raises `WarrantNonceReplayError` on replay or reused commitment x-coord, and
        `WarrantBreachDetectedError(breach_kind="equivocation")` on same-seq conflict (rolling back
        the savepoint). Returns `WarrantBreachDetectedError(breach_kind="cap_overflow")` when
        committed cumulative receipts exceed `spend_cap_nanoerg` so callers can commit breach
        evidence before raising.
        """
        did = _validate_domain_id(domain_id)
        if not receipt.verify(vault_nft_id=vault_nft_id, agent_pk33=agent_pk33, mandate_id16=mandate_id16):
            raise PassportAuthError("invalid agent Schnorr signature on delegated spend receipt", error_code="E_RECEIPT_SIG")
        apk_hex = bytes(agent_pk33).hex()
        mid_hex = bytes(mandate_id16).hex()
        m_hex = bytes(receipt.merchant_id16).hex()
        s_hex = bytes(receipt.signature65).hex()
        ts = int(time.time()) if now is None else int(now)
        comm = self._spend_commitment(did, bytes(mandate_id16), receipt)

        db.execute("SAVEPOINT valun_warrant_spend_receipt")
        try:
            prior = db.execute(
                """
                SELECT amount_nanoerg, merchant_id_hex, signature_hex
                FROM warrant_spend_receipts
                WHERE domain_id = ? AND agent_pubkey = ? AND mandate_id_hex = ? AND seq = ?
                """,
                (did, apk_hex, mid_hex, receipt.seq),
            ).fetchone()
            if prior is not None:
                prior_amt, prior_merch_hex, prior_sig_hex = int(prior[0]), str(prior[1]), str(prior[2])
                if prior_amt == receipt.amount_nanoerg and prior_merch_hex == m_hex:
                    raise WarrantNonceReplayError(
                        f"duplicate spend receipt replay for domain_id={did} seq={receipt.seq}"
                    )
                prior_rec = DelegatedSpendReceipt(
                    seq=receipt.seq,
                    amount_nanoerg=prior_amt,
                    merchant_id16=bytes.fromhex(prior_merch_hex),
                    signature65=bytes.fromhex(prior_sig_hex),
                )
                raise WarrantBreachDetectedError(
                    f"delegated warrant nonce/seq equivocation detected at seq={receipt.seq}",
                    breach_kind="equivocation",
                    receipts=(prior_rec, receipt),
                    spend_cap_nanoerg=spend_cap_nanoerg,
                )

            try:
                db.execute("INSERT INTO nonces VALUES (?, ?, ?)", (comm.nonce_id, None, "OBSERVED"))
                db.executemany(
                    "INSERT INTO consumed_x_coords VALUES (?, ?)",
                    [(comm.id, comm.hiding[1:]), (comm.id, comm.binding[1:])],
                )
            except sqlite3.IntegrityError as exc:
                raise WarrantNonceReplayError(
                    f"replayed signature commitment x-coord in domain_id={did}"
                ) from exc

            db.execute(
                "INSERT INTO warrant_spend_receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (did, apk_hex, mid_hex, receipt.seq, receipt.amount_nanoerg, m_hex, s_hex, ts),
            )
            all_rows: list[tuple[Any, ...]] = []
            if spend_cap_nanoerg is not None:
                all_rows = db.execute(
                    """
                    SELECT seq, amount_nanoerg, merchant_id_hex, signature_hex
                    FROM warrant_spend_receipts
                    WHERE domain_id = ? AND agent_pubkey = ? AND mandate_id_hex = ?
                    ORDER BY seq ASC
                    """,
                    (did, apk_hex, mid_hex),
                ).fetchall()
        except BaseException:
            db.execute("ROLLBACK TO SAVEPOINT valun_warrant_spend_receipt")
            db.execute("RELEASE SAVEPOINT valun_warrant_spend_receipt")
            raise
        else:
            db.execute("RELEASE SAVEPOINT valun_warrant_spend_receipt")

        return self._cap_overflow_breach(all_rows, spend_cap_nanoerg)

    def record_spend_receipt(
        self,
        domain_id: int,
        receipt: DelegatedSpendReceipt,
        *,
        vault_nft_id: bytes,
        agent_pk33: bytes,
        mandate_id16: bytes,
        spend_cap_nanoerg: int | None = None,
        now: int | None = None,
        db: sqlite3.Connection | None = None,
    ) -> None:
        """Record a signed 97B delegated spend receipt; detect replay, equivocation, or cap overflow."""
        if db is not None and self.shares_connection(db):
            breach = self.record_spend_receipt_in_tx(
                db,
                domain_id,
                receipt,
                vault_nft_id=vault_nft_id,
                agent_pk33=agent_pk33,
                mandate_id16=mandate_id16,
                spend_cap_nanoerg=spend_cap_nanoerg,
                now=now,
            )
            if breach is not None:
                raise breach
            return
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                breach = self.record_spend_receipt_in_tx(
                    self._db,
                    domain_id,
                    receipt,
                    vault_nft_id=vault_nft_id,
                    agent_pk33=agent_pk33,
                    mandate_id16=mandate_id16,
                    spend_cap_nanoerg=spend_cap_nanoerg,
                    now=now,
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        if breach is not None:
            raise breach


# ---------------------------------------------------------------------------
# Minting, Chain Verification, Spend & Automatic Reclamation
# ---------------------------------------------------------------------------


def _resolve_signing_key(key: KeyPair | bytes | int) -> tuple[int, bytes]:
    if isinstance(key, KeyPair):
        return int.from_bytes(key.secret_bytes, "big"), key.pubkey
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        kp = KeyPair.from_secret(bytes(key))
        return int.from_bytes(kp.secret_bytes, "big"), kp.pubkey
    if isinstance(key, int) and not isinstance(key, bool) and 1 <= key < N:
        kp = KeyPair.from_secret(key.to_bytes(32, "big"))
        return key, kp.pubkey
    raise PassportValidationError("invalid issuer signing key")


def _random_non_sentinel_id() -> str:
    while True:
        cand = secrets.token_hex(32)
        if cand not in (_AVL_NEG_INF_HEX, _AVL_POS_INF_HEX):
            return cand


def mint_subwarrant(
    *,
    issuer_signer: IsolatedSigner | KeyPair | bytes | int,
    policy: OwnerPolicy,
    delegate_pubkey: str,
    cap: int,
    ttl_sec: int | None = None,
    domains: list[str] | tuple[str, ...],
    schemes: list[str] | tuple[str, ...] | None = None,
    parent: SubWarrant | None = None,
    parent_remaining: int | None = None,
    max_depth: int | None = None,
    domain_id: int = 1,
    nonce: str | None = None,
    warrant_id: str | None = None,
    mandate_id_hex: str | None = None,
    now: int | None = None,
) -> SubWarrant:
    """Create and sign a `valun-subwarrant/1` link with hedged Schnorr and strict narrowing."""
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    did = _validate_domain_id(domain_id)
    dpk = validate_pubkey_hex(delegate_pubkey, "delegate_pubkey")
    cap_val = validate_u63(cap, "cap")
    raw_ttl = DEFAULT_SUBWARRANT_TTL_SEC if ttl_sec is None else ttl_sec
    ttl_val = validate_u63(raw_ttl, "ttl_sec", lo=1, hi=_MAX_TTL_SEC)
    if ttl_val > MAX_SUBWARRANT_TTL_SEC and not policy.allow_batch_ttl_override:
        raise DelegationAttenuationError(
            f"sub-warrant ttl_sec {ttl_val} exceeds MAX_SUBWARRANT_TTL_SEC ({MAX_SUBWARRANT_TTL_SEC}) "
            "without owner-signed allow_batch_ttl_override",
            error_code="E_TTL_EXCEEDED",
        )
    expires_at = ts + ttl_val
    if expires_at > MAX_I63:
        raise DelegationAttenuationError("expires_at overflow")

    if isinstance(issuer_signer, IsolatedSigner):
        issuer_pk_hex = issuer_signer.pubkey_hex
    else:
        _, ipk_bytes = _resolve_signing_key(issuer_signer)
        issuer_pk_hex = ipk_bytes.hex()

    if parent is None:
        depth = 1
        if policy.max_delegation_depth < 1:
            raise DelegationAttenuationError("policy.max_delegation_depth is 0; delegation disabled")
        if not hmac.compare_digest(issuer_pk_hex, policy.root_agent_pubkey):
            raise PassportAuthError("depth=1 sub-warrant must be signed by root_agent_pubkey", error_code="E_WARRANT_SIG")
        parent_max_depth = policy.max_delegation_depth
        parent_domains = set(policy.allowed_domains)
        parent_schemes = set(policy.allowed_schemes)
        parent_exp = policy.expires_at
        avail_cap = policy.root_cap if parent_remaining is None else validate_u63(parent_remaining, "parent_remaining")
        unit = policy.unit
        parent_wid: str | None = None
    else:
        depth = parent.depth + 1
        if not hmac.compare_digest(issuer_pk_hex, parent.delegate_pubkey):
            raise PassportAuthError("child sub-warrant must be signed by parent delegate_pubkey", error_code="E_WARRANT_SIG")
        if depth > MAX_DELEGATION_DEPTH or depth > parent.max_depth or depth > policy.max_delegation_depth:
            raise DelegationAttenuationError(
                f"delegation depth {depth} exceeds max_depth {min(MAX_DELEGATION_DEPTH, parent.max_depth, policy.max_delegation_depth)}",
                error_code="ERR_MAX_DEPTH",
            )
        parent_max_depth = parent.max_depth
        parent_domains = set(parent.domains)
        parent_schemes = set(parent.schemes)
        parent_exp = parent.expires_at
        avail_cap = parent.cap if parent_remaining is None else validate_u63(parent_remaining, "parent_remaining")
        unit = parent.unit
        parent_wid = parent.warrant_id

    eff_max_depth = parent_max_depth if max_depth is None else validate_u63(max_depth, "max_depth", lo=depth, hi=parent_max_depth)
    if eff_max_depth > parent_max_depth:
        raise DelegationAttenuationError("child.max_depth exceeds parent.max_depth")
    if cap_val > avail_cap:
        raise DelegationBudgetError(f"child.cap {cap_val} exceeds parent remaining {avail_cap}")
    if parent_exp is not None and expires_at > parent_exp:
        raise DelegationAttenuationError(f"child.expires_at {expires_at} exceeds parent.expires_at {parent_exp}")

    dom_tuple = normalize_domain_list(list(domains), name="domains")
    if not set(dom_tuple).issubset(parent_domains):
        extra = sorted(set(dom_tuple) - parent_domains)
        raise DelegationAttenuationError(f"child domains {extra} not in parent allowlist")
    sch_tuple = (
        tuple(sorted(parent_schemes))
        if schemes is None
        else normalize_scheme_list(list(schemes), name="schemes")
    )
    if not set(sch_tuple).issubset(parent_schemes):
        extra_s = sorted(set(sch_tuple) - parent_schemes)
        raise DelegationAttenuationError(f"child schemes {extra_s} not in parent allowlist")

    wid = _random_non_sentinel_id() if warrant_id is None else _validate_non_sentinel_id(warrant_id, "warrant_id")
    nonce_hex = secrets.token_hex(32) if nonce is None else validate_hex(nonce, 32, "nonce")
    mid_hex = (
        blake2b256(b"valun-subwarrant-mandate/1:" + bytes.fromhex(wid))[:16].hex()
        if mandate_id_hex is None
        else validate_hex(mandate_id_hex, 16, "mandate_id_hex")
    )

    draft = SubWarrant(
        warrant_id=wid,
        passport_id=policy.passport_id,
        parent_warrant_id=parent_wid,
        depth=depth,
        max_depth=eff_max_depth,
        domain_id=did,
        issuer_pubkey=issuer_pk_hex,
        delegate_pubkey=dpk,
        unit=unit,
        cap=cap_val,
        issued_at=ts,
        expires_at=expires_at,
        domains=dom_tuple,
        schemes=sch_tuple,
        nonce=nonce_hex,
        parent_policy_seq=policy.policy_seq,
        mandate_id_hex=mid_hex,
        signature="00" * 65,
    )
    if isinstance(issuer_signer, IsolatedSigner):
        sig_hex = issuer_signer.sign_object(SUBWARRANT_SCHEMA, draft.unsigned_dict())
    else:
        sk_int, _ = _resolve_signing_key(issuer_signer)
        sig_hex = S.schnorr_sign_ergo(sk_int, draft.signing_digest(), aux_seed=SUBWARRANT_SCHEMA.encode("utf-8")).hex()
    return SubWarrant(
        warrant_id=wid,
        passport_id=policy.passport_id,
        parent_warrant_id=parent_wid,
        depth=depth,
        max_depth=eff_max_depth,
        domain_id=did,
        issuer_pubkey=issuer_pk_hex,
        delegate_pubkey=dpk,
        unit=unit,
        cap=cap_val,
        issued_at=ts,
        expires_at=expires_at,
        domains=dom_tuple,
        schemes=sch_tuple,
        nonce=nonce_hex,
        parent_policy_seq=policy.policy_seq,
        mandate_id_hex=mid_hex,
        signature=sig_hex,
    )


def verify_subwarrant_chain(
    chain: list[SubWarrant] | tuple[SubWarrant, ...],
    policy: OwnerPolicy,
    *,
    now: int | None = None,
    require_active_ttl: bool = True,
) -> None:
    """Verify an ordered delegation chain `[depth_1, ..., depth_d]` against `OwnerPolicy`."""
    if not chain:
        raise DelegationError("delegation chain cannot be empty")
    policy.verify_signature()
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    seen_ids: set[str] = set()
    prev: SubWarrant | None = None

    for idx, link in enumerate(chain, start=1):
        if link.warrant_id in seen_ids:
            raise DelegationAttenuationError(f"duplicate warrant_id {link.warrant_id} in chain")
        seen_ids.add(link.warrant_id)
        if link.passport_id != policy.passport_id:
            raise DelegationAttenuationError("sub-warrant passport_id mismatch")
        if link.depth != idx:
            raise DelegationAttenuationError(f"expected depth {idx}, got {link.depth}")
        if (
            link.depth > MAX_DELEGATION_DEPTH
            or link.max_depth > MAX_DELEGATION_DEPTH
            or link.depth > policy.max_delegation_depth
            or link.max_depth > policy.max_delegation_depth
        ):
            raise DelegationAttenuationError(
                "sub-warrant exceeds maximum delegation depth",
                error_code="ERR_MAX_DEPTH",
            )
        if link.unit != policy.unit:
            raise DelegationAttenuationError("sub-warrant unit mismatch")
        if link.parent_policy_seq > policy.policy_seq:
            raise DelegationAttenuationError("sub-warrant references future policy_seq")
        if link.expires_at <= link.issued_at:
            raise DelegationAttenuationError("sub-warrant expires_at <= issued_at")
        if (link.expires_at - link.issued_at) > MAX_SUBWARRANT_TTL_SEC and not policy.allow_batch_ttl_override:
            raise DelegationAttenuationError(
                f"sub-warrant TTL {link.expires_at - link.issued_at} exceeds MAX_SUBWARRANT_TTL_SEC ({MAX_SUBWARRANT_TTL_SEC})",
                error_code="E_TTL_EXCEEDED",
            )
        if require_active_ttl and ts > link.expires_at:
            raise DelegationPolicyError(f"sub-warrant {link.warrant_id} expired at {link.expires_at}", error_code="E_WARRANT_EXPIRED")

        if prev is None:
            if link.parent_warrant_id is not None:
                raise DelegationAttenuationError("depth=1 link must not have parent_warrant_id")
            link.verify_signature(expected_issuer_pubkey=policy.root_agent_pubkey)
            if link.cap > policy.root_cap:
                raise DelegationAttenuationError("depth=1 cap exceeds policy.root_cap")
            if policy.expires_at is not None and link.expires_at > policy.expires_at:
                raise DelegationAttenuationError("depth=1 expires_at exceeds policy.expires_at")
            if not set(link.domains).issubset(policy.allowed_domains):
                raise DelegationAttenuationError("depth=1 domains widen policy allowlist")
            if not set(link.schemes).issubset(policy.allowed_schemes):
                raise DelegationAttenuationError("depth=1 schemes widen policy allowlist")
        else:
            if link.parent_warrant_id != prev.warrant_id:
                raise DelegationAttenuationError("broken parent_warrant_id link in chain")
            if link.max_depth > prev.max_depth:
                raise DelegationAttenuationError("child max_depth exceeds parent max_depth")
            link.verify_signature(expected_issuer_pubkey=prev.delegate_pubkey)
            if link.cap > prev.cap:
                raise DelegationAttenuationError("child cap exceeds parent cap")
            if link.expires_at > prev.expires_at:
                raise DelegationAttenuationError("child expires_at exceeds parent expires_at")
            if not set(link.domains).issubset(prev.domains):
                raise DelegationAttenuationError("child domains widen parent allowlist")
            if not set(link.schemes).issubset(prev.schemes):
                raise DelegationAttenuationError("child schemes widen parent allowlist")
        prev = link


def _load_records(state: PassportState) -> tuple[list[SubWarrantRecord], dict[str, SubWarrantRecord]]:
    recs = [SubWarrantRecord.from_dict(item, verify_sig=False) for item in state.warrants]
    by_id: dict[str, SubWarrantRecord] = {}
    for rec in recs:
        if rec.warrant.warrant_id in by_id:
            raise DelegationError(f"duplicate warrant_id {rec.warrant.warrant_id} in passport state")
        by_id[rec.warrant.warrant_id] = rec
    return recs, by_id


def _store_records(state: PassportState, recs: list[SubWarrantRecord]) -> None:
    state.warrants = [r.to_dict() for r in recs]


def _roll_daily_window(policy: OwnerPolicy, state: PassportState, now: int) -> None:
    if now - state.window_started_at >= policy.daily_window_sec:
        state.window_started_at = now
        state.window_spent = 0


def _check_policy_active(policy: OwnerPolicy, state: PassportState, now: int) -> None:
    if policy.kill_switch:
        raise DelegationPolicyError("passport kill switch is active", error_code="E_KILL_SWITCH")
    if state.local_frozen:
        raise DelegationPolicyError(
            f"passport is locally frozen: {state.local_frozen_reason or 'emergency freeze'}",
            error_code="E_FROZEN",
        )
    if policy.expires_at is not None and now > policy.expires_at:
        raise DelegationPolicyError("passport policy has expired", error_code="E_POLICY_EXPIRED")


def _check_domain_and_scheme(
    domain: str,
    scheme: str,
    allowed_domains: tuple[str, ...],
    allowed_schemes: tuple[str, ...],
    *,
    context: str,
) -> tuple[str, str]:
    nd = normalize_domain(domain)
    ns = normalize_scheme(scheme)
    if ns not in allowed_schemes:
        raise DelegationPolicyError(
            f"scheme {ns!r} is not allowlisted for {context}",
            error_code="E_SCHEME_DENIED",
        )
    if nd not in allowed_domains:
        raise DelegationPolicyError(
            f"domain {nd!r} is not allowlisted for {context}",
            error_code="E_DOMAIN_DENIED",
        )
    return nd, ns


def _close_record(
    rec: SubWarrantRecord,
    by_id: dict[str, SubWarrantRecord],
    state: PassportState,
    *,
    new_status: str,
    reason: str | None,
    now: int,
) -> int:
    """Close an `ACTIVE` record whose active children have already been closed; returns root reclaimed."""
    if rec.status != STATUS_ACTIVE:
        return 0
    if rec.reserved != 0:
        raise DelegationError(f"cannot close warrant {rec.warrant.warrant_id} with non-zero reserved={rec.reserved}")
    unused = rec.remaining
    rec.reclaimed += unused
    rec.status = new_status
    rec.revoked_reason = reason
    rec.updated_at = now
    rec.assert_conserved()
    pwid = rec.warrant.parent_warrant_id
    if pwid is None:
        if state.reserved < unused:
            raise DelegationError("root reserved underflow during reclaim")
        state.reserved -= unused
        return unused
    parent = by_id[pwid]
    if parent.reserved < unused:
        raise DelegationError(f"parent {pwid} reserved underflow during reclaim")
    parent.reserved -= unused
    parent.updated_at = now
    return 0


def _is_record_stale_or_expired(rec: SubWarrantRecord, ts: int, *, default_lease_sec: int | None = None) -> str | None:
    if ts > rec.warrant.expires_at:
        return "expired"
    lease = rec.heartbeat_lease_sec if rec.heartbeat_lease_sec is not None else default_lease_sec
    if lease is not None:
        anchor = rec.last_heartbeat_at if rec.last_heartbeat_at is not None else rec.warrant.issued_at
        if ts > anchor + lease:
            return "heartbeat_expired"
    return None


def _reclaim_inactive_warrants(
    state: PassportState,
    *,
    ts: int,
    default_lease_sec: int | None,
    ancestor_fallback_reason: str,
) -> int:
    recs, by_id = _load_records(state)
    to_expire: list[tuple[SubWarrantRecord, str]] = []
    for rec in recs:
        if rec.status != STATUS_ACTIVE:
            continue
        reason = _is_record_stale_or_expired(rec, ts, default_lease_sec=default_lease_sec)
        if reason is not None:
            to_expire.append((rec, reason))
            continue
        # Cascade-expire if any ancestor is no longer active or already expired/stale.
        cur = rec
        while cur.warrant.parent_warrant_id is not None:
            parent = by_id[cur.warrant.parent_warrant_id]
            p_reason = _is_record_stale_or_expired(parent, ts, default_lease_sec=default_lease_sec)
            if parent.status != STATUS_ACTIVE or p_reason is not None:
                to_expire.append((rec, p_reason or ancestor_fallback_reason))
                break
            cur = parent
    if not to_expire:
        return 0
    to_expire.sort(key=lambda item: item[0].warrant.depth, reverse=True)
    reclaimed_root = 0
    for rec, reason in to_expire:
        reclaimed_root += _close_record(
            rec,
            by_id,
            state,
            new_status=STATUS_EXPIRED,
            reason=reason,
            now=ts,
        )
    _store_records(state, recs)
    return reclaimed_root


def reclaim_expired_warrants(state: PassportState, *, now: int | None = None) -> int:
    """Automatically transition expired or heartbeat-stale `ACTIVE` warrants to `EXPIRED` bottom-up."""
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    return _reclaim_inactive_warrants(state, ts=ts, default_lease_sec=None, ancestor_fallback_reason="expired")


def record_worker_heartbeat(
    state: PassportState,
    warrant_id: str,
    *,
    now: int | None = None,
    lease_sec: int | None = None,
) -> dict[str, Any]:
    """Refresh a worker's heartbeat timestamp (and optional lease duration) on an active sub-warrant."""
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    wid = _validate_non_sentinel_id(warrant_id, "warrant_id")
    eff_lease = None if lease_sec is None else validate_u63(lease_sec, "lease_sec", lo=1, hi=_MAX_TTL_SEC)
    recs, by_id = _load_records(state)
    rec = by_id.get(wid)
    if rec is None:
        raise DelegationError(f"unknown warrant_id {wid}", error_code="E_UNKNOWN_WARRANT")
    if rec.status != STATUS_ACTIVE:
        raise DelegationPolicyError(f"sub-warrant {wid} is {rec.status}", error_code="E_WARRANT_INACTIVE")
    rec.last_heartbeat_at = ts
    if eff_lease is not None:
        rec.heartbeat_lease_sec = eff_lease
    elif rec.heartbeat_lease_sec is None:
        rec.heartbeat_lease_sec = WORKER_HEARTBEAT_LEASE_SEC
    rec.updated_at = max(ts, rec.updated_at)
    _store_records(state, recs)
    state.state_seq += 1
    state.updated_at = max(ts, state.updated_at)
    return {
        "warrant_id": wid,
        "last_heartbeat_at": rec.last_heartbeat_at,
        "heartbeat_lease_sec": rec.heartbeat_lease_sec,
        "lease_expires_at": rec.last_heartbeat_at + rec.heartbeat_lease_sec,
    }


def reclaim_stale_worker_holds(
    state: PassportState,
    *,
    now: int | None = None,
    lease_sec: int = WORKER_HEARTBEAT_LEASE_SEC,
) -> int:
    """Reclaim crashed/silent worker sub-warrant holds whose heartbeat exceeds `lease_sec` (default 30 s)."""
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    eff_lease = validate_u63(lease_sec, "lease_sec", lo=1, hi=_MAX_TTL_SEC)
    return _reclaim_inactive_warrants(
        state, ts=ts, default_lease_sec=eff_lease, ancestor_fallback_reason="heartbeat_expired"
    )


def _ancestors_for(by_id: dict[str, SubWarrantRecord], rec: SubWarrantRecord) -> list[SubWarrantRecord]:
    """Return ordered `[depth_1, ..., rec]` chain."""
    chain: list[SubWarrantRecord] = []
    cur: SubWarrantRecord | None = rec
    while cur is not None:
        chain.append(cur)
        pwid = cur.warrant.parent_warrant_id
        if pwid is None:
            break
        if pwid not in by_id:
            raise DelegationError(f"missing parent warrant {pwid}")
        cur = by_id[pwid]
    chain.reverse()
    return chain


def register_subwarrant_mint(
    policy: OwnerPolicy,
    state: PassportState,
    warrant: SubWarrant,
    *,
    now: int | None = None,
    nonce_journal: WarrantNonceJournal | None = None,
    heartbeat_lease_sec: int | None = None,
    db: sqlite3.Connection | None = None,
) -> SubWarrantRecord:
    """Verify, anti-replay check, and atomically reserve budget for a minted `SubWarrant`."""
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    _check_policy_active(policy, state, ts)
    reclaim_expired_warrants(state, now=ts)

    recs, by_id = _load_records(state)
    if warrant.warrant_id in by_id:
        raise WarrantNonceReplayError(f"duplicate warrant_id {warrant.warrant_id}")
    nkey = warrant.nonce_key()
    if nkey in state.consumed_spend_nonces:
        raise WarrantNonceReplayError(f"replayed sub-warrant nonce {warrant.nonce} in domain_id={warrant.domain_id}")

    if warrant.parent_warrant_id is None:
        verify_subwarrant_chain([warrant], policy, now=ts, require_active_ttl=True)
        root_rem = max(0, policy.root_cap - state.total_spent - state.reserved)
        if warrant.cap > root_rem:
            raise DelegationBudgetError(
                f"sub-warrant cap {warrant.cap} exceeds root remaining {root_rem}"
            )
        parent_rec: SubWarrantRecord | None = None
    else:
        parent_rec = by_id.get(warrant.parent_warrant_id)
        if parent_rec is None:
            raise DelegationError(f"unknown parent_warrant_id {warrant.parent_warrant_id}", error_code="E_UNKNOWN_WARRANT")
        if parent_rec.status != STATUS_ACTIVE:
            raise DelegationPolicyError(
                f"parent warrant {parent_rec.warrant.warrant_id} is {parent_rec.status}",
                error_code="E_WARRANT_INACTIVE",
            )
        anc_recs = _ancestors_for(by_id, parent_rec)
        for ar in anc_recs:
            if ar.status != STATUS_ACTIVE:
                raise DelegationPolicyError(
                    f"ancestor warrant {ar.warrant.warrant_id} is {ar.status}",
                    error_code="E_WARRANT_INACTIVE",
                )
        verify_subwarrant_chain([r.warrant for r in anc_recs] + [warrant], policy, now=ts, require_active_ttl=True)
        if warrant.cap > parent_rec.remaining:
            raise DelegationBudgetError(
                f"child cap {warrant.cap} exceeds parent remaining {parent_rec.remaining}"
            )

    if nonce_journal is not None:
        nonce_journal.record_mint_nonce(warrant.domain_id, warrant.nonce, warrant.warrant_id, now=ts, db=db)

    if parent_rec is None:
        state.reserved += warrant.cap
    else:
        parent_rec.reserved += warrant.cap
        parent_rec.updated_at = ts

    ttl_span = max(1, warrant.expires_at - warrant.issued_at)
    if heartbeat_lease_sec is None:
        eff_hb_lease: int | None = min(WORKER_HEARTBEAT_LEASE_SEC, ttl_span)
    else:
        eff_hb_lease = validate_u63(heartbeat_lease_sec, "heartbeat_lease_sec", lo=1, hi=_MAX_TTL_SEC)
    new_rec = SubWarrantRecord(
        warrant=warrant,
        status=STATUS_ACTIVE,
        updated_at=ts,
        last_heartbeat_at=ts,
        heartbeat_lease_sec=eff_hb_lease,
    )
    recs.append(new_rec)
    _store_records(state, recs)
    state.consumed_spend_nonces = sorted(set(state.consumed_spend_nonces) | {nkey})
    state.state_seq += 1
    state.updated_at = max(ts, state.updated_at)
    return new_rec


def apply_root_spend(
    policy: OwnerPolicy,
    state: PassportState,
    *,
    amount: int,
    domain: str,
    scheme: str = "https",
    now: int | None = None,
    allow_zero: bool = False,
) -> dict[str, Any]:
    """Validate and apply a direct root spend against `policy` and `state`."""
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    amt = validate_u63(amount, "amount", lo=0 if allow_zero else 1)
    target = state
    state = copy.deepcopy(state)
    _check_policy_active(policy, state, ts)
    reclaim_expired_warrants(state, now=ts)
    _roll_daily_window(policy, state, ts)
    nd, ns = _check_domain_and_scheme(
        domain, scheme, policy.allowed_domains, policy.allowed_schemes, context="passport policy"
    )
    if policy.root_cap == 0:
        raise DelegationBudgetError("spend denied: passport default cap is 0", error_code="E_ZERO_CAP")
    if amt > policy.per_tx_cap:
        raise DelegationBudgetError(f"amount {amt} exceeds per_tx_cap {policy.per_tx_cap}", error_code="E_PER_TX_CAP")
    if state.window_spent + amt > policy.daily_cap:
        raise DelegationBudgetError(
            f"daily spend {state.window_spent + amt} exceeds daily_cap {policy.daily_cap}",
            error_code="E_DAILY_CAP",
        )
    rem = max(0, policy.root_cap - state.total_spent - state.reserved)
    if amt > rem:
        raise DelegationBudgetError(f"amount {amt} exceeds remaining root cap {rem}", error_code="E_CAP_EXCEEDED")

    if amt > 0:
        state.total_spent += amt
        state.window_spent += amt
        state.state_seq += 1
        state.updated_at = max(ts, state.updated_at)
        target.__dict__.update(state.__dict__)
    return {
        "domain": nd,
        "scheme": ns,
        "amount": amt,
        "warrant_id": None,
        "remaining": max(0, policy.root_cap - state.total_spent - state.reserved),
        "root_remaining": max(0, policy.root_cap - state.total_spent - state.reserved),
        "state_seq": state.state_seq,
    }


def apply_subwarrant_spend(
    policy: OwnerPolicy,
    state: PassportState,
    warrant_id: str,
    *,
    amount: int,
    domain: str,
    scheme: str = "https",
    now: int | None = None,
    allow_zero: bool = False,
) -> dict[str, Any]:
    """Validate and apply a spend against an active delegated `SubWarrant`."""
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    amt = validate_u63(amount, "amount", lo=0 if allow_zero else 1)
    target = state
    state = copy.deepcopy(state)
    wid = _validate_non_sentinel_id(warrant_id, "warrant_id")
    _check_policy_active(policy, state, ts)
    reclaim_expired_warrants(state, now=ts)
    _roll_daily_window(policy, state, ts)

    recs, by_id = _load_records(state)
    rec = by_id.get(wid)
    if rec is None:
        raise DelegationError(f"unknown warrant_id {wid}", error_code="E_UNKNOWN_WARRANT")
    if rec.status == STATUS_EXPIRED:
        raise DelegationPolicyError(f"sub-warrant {wid} is expired", error_code="E_WARRANT_EXPIRED")
    if rec.status == STATUS_REVOKED:
        raise DelegationPolicyError(f"sub-warrant {wid} is revoked", error_code="E_WARRANT_REVOKED")

    anc_recs = _ancestors_for(by_id, rec)
    for ar in anc_recs:
        if ar.status != STATUS_ACTIVE:
            raise DelegationPolicyError(
                f"ancestor sub-warrant {ar.warrant.warrant_id} is {ar.status}",
                error_code="E_WARRANT_INACTIVE",
            )
    verify_subwarrant_chain([r.warrant for r in anc_recs], policy, now=ts, require_active_ttl=True)

    nd, ns = _check_domain_and_scheme(
        domain, scheme, rec.warrant.domains, rec.warrant.schemes, context=f"sub-warrant {wid[:12]}"
    )
    if policy.root_cap == 0:
        raise DelegationBudgetError("spend denied: passport cap is 0", error_code="E_ZERO_CAP")
    if amt > policy.per_tx_cap:
        raise DelegationBudgetError(f"amount {amt} exceeds policy per_tx_cap {policy.per_tx_cap}", error_code="E_PER_TX_CAP")
    if state.window_spent + amt > policy.daily_cap:
        raise DelegationBudgetError(
            f"daily spend {state.window_spent + amt} exceeds daily_cap {policy.daily_cap}",
            error_code="E_DAILY_CAP",
        )
    if amt > rec.remaining:
        raise DelegationBudgetError(
            f"amount {amt} exceeds sub-warrant remaining {rec.remaining}",
            error_code="E_CAP_EXCEEDED",
        )
    if state.total_spent + amt > policy.root_cap:
        raise DelegationBudgetError("amount exceeds lowered root_cap", error_code="E_CAP_EXCEEDED")
    if state.reserved < amt:
        raise DelegationError("root reserved underflow during sub-warrant spend")

    if amt > 0:
        rec.spent += amt
        rec.updated_at = ts
        rec.assert_conserved()
        for ancestor in anc_recs[:-1]:
            if ancestor.reserved < amt:
                raise DelegationError(f"ancestor {ancestor.warrant.warrant_id} reserved underflow")
            ancestor.reserved -= amt
            ancestor.children_spent += amt
            ancestor.updated_at = ts
            ancestor.assert_conserved()
        state.reserved -= amt
        state.total_spent += amt
        state.window_spent += amt
        _store_records(state, recs)
        state.state_seq += 1
        state.updated_at = max(ts, state.updated_at)
        target.__dict__.update(state.__dict__)
    return {
        "domain": nd,
        "scheme": ns,
        "amount": amt,
        "warrant_id": wid,
        "remaining": rec.remaining,
        "root_remaining": max(0, policy.root_cap - state.total_spent - state.reserved),
        "state_seq": state.state_seq,
    }


def revoke_subwarrant(
    state: PassportState,
    warrant_id: str,
    *,
    reason: str = "revoked",
    now: int | None = None,
) -> dict[str, Any]:
    """Revoke `warrant_id` and cascade-revoke all active descendants, reclaiming unused budget."""
    ts = int(time.time()) if now is None else validate_u63(now, "now")
    wid = _validate_non_sentinel_id(warrant_id, "warrant_id")
    if not isinstance(reason, str) or len(reason) > 256:
        raise PassportValidationError("reason must be string <= 256 chars")
    reclaim_expired_warrants(state, now=ts)

    recs, by_id = _load_records(state)
    target = by_id.get(wid)
    if target is None:
        raise DelegationError(f"unknown warrant_id {wid}", error_code="E_UNKNOWN_WARRANT")
    if target.status != STATUS_ACTIVE:
        return {
            "warrant_id": wid,
            "status": target.status,
            "revoked_ids": [],
            "reclaimed_to_parent": 0,
            "reclaimed_to_root": 0,
        }

    # Gather target and all descendants via parent pointer traversal.
    subtree: list[SubWarrantRecord] = []
    for rec in recs:
        if rec.status != STATUS_ACTIVE:
            continue
        anc_ids = {r.warrant.warrant_id for r in _ancestors_for(by_id, rec)}
        if wid in anc_ids:
            subtree.append(rec)
    subtree.sort(key=lambda r: r.warrant.depth, reverse=True)

    reclaimed_root = 0
    revoked_ids: list[str] = []
    for rec in subtree:
        reclaimed_root += _close_record(
            rec,
            by_id,
            state,
            new_status=STATUS_REVOKED,
            reason=reason,
            now=ts,
        )
        revoked_ids.append(rec.warrant.warrant_id)

    _store_records(state, recs)
    state.state_seq += 1
    state.updated_at = max(ts, state.updated_at)
    return {
        "warrant_id": wid,
        "status": STATUS_REVOKED,
        "revoked_ids": revoked_ids,
        "reclaimed_to_parent": target.reclaimed,
        "reclaimed_to_root": reclaimed_root,
    }


def get_warrant_record(state: PassportState, warrant_id: str) -> SubWarrantRecord | None:
    wid = _validate_non_sentinel_id(warrant_id, "warrant_id")
    _, by_id = _load_records(state)
    return by_id.get(wid)


# ---------------------------------------------------------------------------
# Live Slot 3 Breach Proof Bridge (`surety_kernel.py` + `ergo-6.0.8.jar`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SubWarrantBreachProof:
    """Verified Slot 3 breach proof ready for `pred_agent_mandate_breach.es` slashing."""

    breach_kind: str  # "equivocation" | "cap_overflow"
    vault_nft_id: bytes
    agent_pk33: bytes
    mandate_id16: bytes
    spend_cap_nanoerg: int
    claimant_pk33: bytes
    subject57: bytes
    payout_nanoerg: int
    receipts: tuple[DelegatedSpendReceipt, ...]
    warrant: S.ValunBearerWarrant
    x_valun_warranty_header: str

    def packed_receipts(self) -> bytes:
        return b"".join(r.packed81() for r in self.receipts)

    def seqs(self) -> list[int]:
        return [r.seq for r in self.receipts]

    def amts(self) -> list[int]:
        return [r.amount_nanoerg for r in self.receipts]


def default_mandate_breach_predicate_hash() -> bytes:
    meta = v20.load_v20_surety_metadata()
    return bytes.fromhex(meta["pred_agent_mandate_breach.es"]["ergo_tree_blake2b256"])


def build_breach_proof(
    quorum: S.FrostQuorum,
    *,
    breach_kind: str,
    vault_nft_id: bytes,
    agent_pk33: bytes,
    mandate_id16: bytes,
    spend_cap_nanoerg: int,
    claimant_pk33: bytes,
    receipts: list[DelegatedSpendReceipt] | tuple[DelegatedSpendReceipt, ...],
    predicate_hash: bytes | None = None,
    expiry_height: int = 1_942_720,
    payout_cap_nanoerg: int | None = None,
    pair: tuple[int, int] = (1, 2),
) -> SubWarrantBreachProof:
    """Validate conflicting/over-cap receipts and issue an `X-Valun-Warranty` Slot 3 breach proof."""
    vnft = bytes(vault_nft_id)
    apk = bytes(agent_pk33)
    mid = bytes(mandate_id16)
    cpk = bytes(claimant_pk33)
    if len(vnft) != 32 or len(apk) != 33 or len(mid) != 16 or len(cpk) != 33:
        raise PassportValidationError("invalid breach proof identifier lengths")
    S.decode_point(apk)
    S.decode_point(cpk)
    cap = validate_u63(spend_cap_nanoerg, "spend_cap_nanoerg")
    rec_tuple = tuple(receipts)
    if not (2 <= len(rec_tuple) <= 4):
        raise PassportValidationError("pred_agent_mandate_breach.es requires k in 2..4 receipts")
    for rec in rec_tuple:
        if not rec.verify(vault_nft_id=vnft, agent_pk33=apk, mandate_id16=mid):
            raise PassportAuthError("breach receipt failed Schnorr verification", error_code="E_RECEIPT_SIG")

    if breach_kind == "equivocation":
        if len(rec_tuple) != 2:
            raise PassportValidationError("equivocation breach requires exactly 2 receipts")
        r0, r1 = rec_tuple
        if r0.seq != r1.seq:
            raise PassportValidationError("equivocation receipts must share the same seq")
        if r0.amount_nanoerg == r1.amount_nanoerg and r0.merchant_id16 == r1.merchant_id16:
            raise PassportValidationError("equivocation receipts must differ in amount or merchant")
        raw_payout = max(r0.amount_nanoerg, r1.amount_nanoerg)
    elif breach_kind == "cap_overflow":
        for i in range(1, len(rec_tuple)):
            if rec_tuple[i - 1].seq >= rec_tuple[i].seq:
                raise PassportValidationError("cap_overflow receipts must have strictly ascending seqs")
        total = sum(r.amount_nanoerg for r in rec_tuple)
        if total <= cap:
            raise PassportValidationError(f"total {total} does not exceed spend cap {cap}")
        raw_payout = total - cap
    else:
        raise PassportValidationError(f"unsupported breach_kind {breach_kind!r}")

    payout = (raw_payout // S.UNIT_NANOERG) * S.UNIT_NANOERG
    if payout < S.UNIT_NANOERG:
        raise PassportValidationError(f"payout {payout} below minimum unit {S.UNIT_NANOERG}")
    pcap = payout if payout_cap_nanoerg is None else validate_u63(payout_cap_nanoerg, "payout_cap_nanoerg", lo=payout)
    if pcap % S.UNIT_NANOERG != 0:
        raise PassportValidationError("payout_cap_nanoerg must be a multiple of UNIT_NANOERG")

    subject57 = apk + mid + struct.pack(">Q", cap)
    warrant_id = S.compute_warrant_id(vnft, cpk, subject57)
    pred_hash = default_mandate_breach_predicate_hash() if predicate_hash is None else bytes(predicate_hash)
    warrant = S.ValunBearerWarrant.issue(
        quorum,
        vault_nft_id=vnft,
        warrant_id=warrant_id,
        claimant_pk=cpk,
        payout_cap=pcap,
        expiry_height=expiry_height,
        predicate_hash=pred_hash,
        pair=pair,
    )
    return SubWarrantBreachProof(
        breach_kind=breach_kind,
        vault_nft_id=vnft,
        agent_pk33=apk,
        mandate_id16=mid,
        spend_cap_nanoerg=cap,
        claimant_pk33=cpk,
        subject57=subject57,
        payout_nanoerg=payout,
        receipts=rec_tuple,
        warrant=warrant,
        x_valun_warranty_header=warrant.to_http_header(),
    )


def build_slot3_slash_tx(
    proof: SubWarrantBreachProof,
    compiled_contracts: dict[str, dict[str, Any]],
    *,
    quorum_pk33: bytes,
    vault_value_nanoerg: int = 100_002_000_000,
    height: int = 1_942_000,
    maturity: int = 1_944_000,
    max_epoch_cap: int = 50_000_000_000,
    bill_auth_id: bytes | None = None,
    cold_pk: bytes | None = None,
    hot_pk: bytes | None = None,
    treasury_pk: bytes | None = None,
    override_receipts: tuple[bytes, list[int], list[int]] | None = None,
) -> dict[str, Any]:
    """Construct the exact 3-input, 4-output Slot 3 slashing transaction for `ergo-6.0.8.jar`."""
    pad = S.PAD_NANOERG
    mod_val = S.MOD_VALUE_NANOERG
    floor = 2 * pad
    bauth = bytes.fromhex("a2" * 32) if bill_auth_id is None else bytes(bill_auth_id)
    _, def_cold = S.keypair_from_seed(b"valun-runtime-slot3-cold")
    _, def_hot = S.keypair_from_seed(b"valun-runtime-slot3-hot")
    _, def_treas = S.keypair_from_seed(b"valun-runtime-slot3-treasury")
    cpk = def_cold if cold_pk is None else bytes(cold_pk)
    hpk = def_hot if hot_pk is None else bytes(hot_pk)
    tpk = def_treas if treasury_pk is None else bytes(treasury_pk)

    table160 = S.build_v20_r7_table_160(compiled_contracts)
    avl = S.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
    init_digest = avl.digest()
    avl.insert(proof.warrant.warrant_id, b"\x01")
    avl_proof = avl.generate_proof()
    next_digest = avl.digest()

    vault_in = S.make_ergo_box(
        value=vault_value_nanoerg,
        ergo_tree_hex=compiled_contracts["v20_microkernel_vault.es"]["ergo_tree_hex"],
        creation_height=height - 100,
        assets=[{"tokenId": proof.vault_nft_id.hex(), "amount": 1}, {"tokenId": bauth.hex(), "amount": 33}],
        registers={
            "R4": S.sigma_coll_group_element([cpk, hpk, tpk]),
            "R5": S.sigma_coll_long([floor, maturity, 0, height - 200, 0, 32]),
            "R6": S.sigma_group_element(S.encode_point(S.point_mul(73, S.G))),
            "R7": S.sigma_coll_byte(table160),
            "R8": S.sigma_coll_byte(bytes.fromhex(compiled_contracts["v20_dark_bill.es"]["ergo_tree_blake2b256"])),
            "R9": S.sigma_coll_byte(bytes.fromhex(compiled_contracts["v20_prorata_liquidation_pool.es"]["ergo_tree_blake2b256"])),
        },
        tx_id_hex="c1" * 32,
        index=0,
    )
    slot3_in = S.make_ergo_box(
        value=mod_val,
        ergo_tree_hex=compiled_contracts["v20_mod_predicate_claim.es"]["ergo_tree_hex"],
        creation_height=height - 100,
        assets=[{"tokenId": bauth.hex(), "amount": 1}],
        registers={
            "R4": S.sigma_coll_byte(proof.vault_nft_id),
            "R5": S.sigma_avl_tree(init_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
            "R6": S.sigma_coll_long([0, 0, max_epoch_cap]),
            "R7": S.sigma_group_element(bytes(quorum_pk33)),
        },
        tx_id_hex="c2" * 32,
        index=1,
    )
    pred_in = S.make_ergo_box(
        value=2 * pad,
        ergo_tree_hex=compiled_contracts["pred_agent_mandate_breach.es"]["ergo_tree_hex"],
        creation_height=height,
        registers={
            "R4": S.sigma_coll_byte(proof.warrant.warrant_id),
            "R5": S.sigma_coll_byte(proof.vault_nft_id),
            "R6": S.sigma_coll_byte(proof.subject57),
            "R7": S.sigma_long(proof.payout_nanoerg),
        },
        tx_id_hex="c3" * 32,
        index=2,
    )

    if override_receipts is None:
        packed_recs, seqs, amts = proof.packed_receipts(), proof.seqs(), proof.amts()
    else:
        packed_recs, seqs, amts = override_receipts

    exts = [
        {"0": S.sigma_byte(3)},
        {
            "0": S.sigma_byte(3),
            "1": S.sigma_coll_byte(proof.warrant.to_extension_bytes()),
            "2": S.sigma_coll_byte(avl_proof),
            "3": S.sigma_long(proof.payout_nanoerg),
        },
        {
            "0": S.sigma_coll_byte(packed_recs),
            "1": S.sigma_coll_long(seqs),
            "2": S.sigma_coll_long(amts),
        },
    ]

    vault_out = {
        "value": vault_in["value"] - proof.payout_nanoerg,
        "ergoTree": vault_in["ergoTree"],
        "creationHeight": height,
        "assets": copy.deepcopy(vault_in["assets"]),
        "additionalRegisters": copy.deepcopy(vault_in["additionalRegisters"]),
    }
    slot3_out = {
        "value": mod_val,
        "ergoTree": slot3_in["ergoTree"],
        "creationHeight": height,
        "assets": copy.deepcopy(slot3_in["assets"]),
        "additionalRegisters": {
            "R4": slot3_in["additionalRegisters"]["R4"],
            "R5": S.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
            "R6": S.sigma_coll_long([height, proof.payout_nanoerg, max_epoch_cap]),
            "R7": slot3_in["additionalRegisters"]["R7"],
        },
    }
    pay_out = {
        "value": proof.payout_nanoerg + pred_in["value"] - pad,
        "ergoTree": S.p2pk_ergo_tree_hex(proof.claimant_pk33),
        "creationHeight": height,
        "assets": [],
        "additionalRegisters": {},
    }
    fee_out = {
        "value": pad,
        "ergoTree": S.ERGO_MINER_FEE_TREE_HEX,
        "creationHeight": height,
        "assets": [],
        "additionalRegisters": {},
    }
    raw_outs = [vault_out, slot3_out, pay_out, fee_out]
    boxes_in = [vault_in, slot3_in, pred_in]
    tx_unsigned = {
        "inputs": [{"boxId": b["boxId"], "extension": e} for b, e in zip(boxes_in, exts, strict=True)],
        "dataInputs": [],
        "outputs": raw_outs,
    }
    tx_id = S.compute_tx_id(tx_unsigned)
    outs = [
        S.make_ergo_box(
            value=o["value"],
            ergo_tree_hex=o["ergoTree"],
            creation_height=height,
            assets=o["assets"],
            registers=o["additionalRegisters"],
            tx_id_hex=tx_id,
            index=idx,
        )
        for idx, o in enumerate(raw_outs)
    ]
    return {
        "tx_id": tx_id,
        "height": height,
        "boxes_in": boxes_in,
        "outputs": outs,
        "extensions": exts,
        "pred_box_bytes": S.box_byte_size(pred_in),
    }


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _sigma_is_prove_dlog(sigma_val: Any, expected_pk_hex: str) -> bool:
    if not isinstance(sigma_val, dict):
        return False
    # Ergo 6.0.8 /script/executeWithContext represents ProveDlog as {"op": -51, "h": "<pk>"} or nested "value".
    h = sigma_val.get("h")
    if isinstance(h, str) and h.lower() == expected_pk_hex.lower():
        return True
    inner = sigma_val.get("value")
    if isinstance(inner, dict):
        return _sigma_is_prove_dlog(inner, expected_pk_hex)
    return False


def verify_slot3_breach_on_ergo6(
    proof: SubWarrantBreachProof,
    *,
    quorum_pk33: bytes,
    ergo_jar: Path | str | None = None,
    run_negative_control: bool = True,
    claimant_sk: int | None = None,
    run_stateful_scala: bool = False,
    scala_driver_path: Path | str | None = None,
    height: int = 1_942_000,
    maturity: int = 1_944_000,
) -> dict[str, Any]:
    """Execute and verify a `SubWarrantBreachProof` Slot 3 slash on unmodified `ergo-6.0.8.jar`."""
    api_port = _pick_free_port()
    p2p_port = _pick_free_port()
    while p2p_port == api_port:
        p2p_port = _pick_free_port()

    sources = {name: S.load_contract_source(name) for name in SLOT3_REQUIRED_CONTRACTS}
    manifest = v20.load_v20_all_covenant_metadata()

    with S.OfflineErgo6VM(
        api_port=api_port,
        p2p_port=p2p_port,
        api_key="valun-runtime-slot3-vm",
        ergo_jar=ergo_jar,
    ) as vm:
        compiled = {name: vm.compile_script(sources[name], tree_version=1) for name in SLOT3_REQUIRED_CONTRACTS}
        for name in SLOT3_REQUIRED_CONTRACTS:
            if compiled[name]["ergo_tree_blake2b256"] != manifest[name]["ergo_tree_blake2b256"]:
                raise RuntimeError(f"compiled ErgoTree digest drift for {name}")
        if compiled["pred_agent_mandate_breach.es"]["ergo_tree_blake2b256"] != proof.warrant.predicate_hash.hex():
            raise ValueError("proof.warrant.predicate_hash does not match compiled pred_agent_mandate_breach.es")

        tx_bundle = build_slot3_slash_tx(
            proof,
            compiled,
            quorum_pk33=quorum_pk33,
            height=height,
            maturity=maturity,
        )
        reductions: list[dict[str, Any]] = []
        first_ctx: dict[str, Any] | None = None
        for idx, sname in enumerate(
            ("v20_microkernel_vault.es", "v20_mod_predicate_claim.es", "pred_agent_mandate_breach.es")
        ):
            ctx = S.make_ergo_like_context(
                height=height,
                boxes_to_spend=tx_bundle["boxes_in"],
                outputs=tx_bundle["outputs"],
                self_index=idx,
                extensions=tx_bundle["extensions"],
                tx_id=tx_bundle["tx_id"],
            )
            if first_ctx is None:
                first_ctx = ctx
            res = vm.execute_with_context(sources[sname], ctx, tree_version=1)
            reductions.append({"input": idx, "script": sname, "cost": res["cost"], "sigma": res["value"]})

        if reductions[0]["sigma"] != {"op": -45, "condition": True}:
            raise RuntimeError(f"vault input did not reduce to True: {reductions[0]['sigma']}")
        if not _sigma_is_prove_dlog(reductions[1]["sigma"], proof.claimant_pk33.hex()):
            raise RuntimeError(
                f"slot3 input did not reduce to ProveDlog({proof.claimant_pk33.hex()[:12]}...): {reductions[1]['sigma']}"
            )
        if reductions[2]["sigma"] != {"op": -45, "condition": True}:
            raise RuntimeError(f"predicate input did not reduce to True: {reductions[2]['sigma']}")

        negative_controls: list[dict[str, Any]] = []
        if run_negative_control:
            # 1. Tampered Schnorr signature byte in receipt 0 must reduce to False.
            bad_packed = bytearray(proof.packed_receipts())
            bad_packed[80] ^= 0x01
            neg_bundle = build_slot3_slash_tx(
                proof,
                compiled,
                quorum_pk33=quorum_pk33,
                height=height,
                maturity=maturity,
                override_receipts=(bytes(bad_packed), proof.seqs(), proof.amts()),
            )
            neg_ctx = S.make_ergo_like_context(
                height=height,
                boxes_to_spend=neg_bundle["boxes_in"],
                outputs=neg_bundle["outputs"],
                self_index=2,
                extensions=neg_bundle["extensions"],
                tx_id=neg_bundle["tx_id"],
            )
            neg_res = vm.execute_with_context(sources["pred_agent_mandate_breach.es"], neg_ctx, tree_version=1)
            if neg_res["value"] != {"op": -46, "condition": False}:
                raise RuntimeError(f"tampered-sig negative control unexpectedly returned {neg_res['value']}")
            negative_controls.append({"case": "tampered_receipt_sig", "rejected": True, "cost": neg_res["cost"]})

            # 2. Duplicate identical receipt (non-equivocation) must reduce to False.
            if proof.breach_kind == "equivocation":
                dup_r = proof.receipts[0]
                dup_bundle = build_slot3_slash_tx(
                    proof,
                    compiled,
                    quorum_pk33=quorum_pk33,
                    height=height,
                    maturity=maturity,
                    override_receipts=(dup_r.packed81() * 2, [dup_r.seq, dup_r.seq], [dup_r.amount_nanoerg] * 2),
                )
                dup_ctx = S.make_ergo_like_context(
                    height=height,
                    boxes_to_spend=dup_bundle["boxes_in"],
                    outputs=dup_bundle["outputs"],
                    self_index=2,
                    extensions=dup_bundle["extensions"],
                    tx_id=dup_bundle["tx_id"],
                )
                dup_res = vm.execute_with_context(sources["pred_agent_mandate_breach.es"], dup_ctx, tree_version=1)
                if dup_res["value"] != {"op": -46, "condition": False}:
                    raise RuntimeError(f"identical-receipt negative control returned {dup_res['value']}")
                negative_controls.append({"case": "identical_non_equivocation", "rejected": True, "cost": dup_res["cost"]})

        stateful: dict[str, Any] | None = None
        if run_stateful_scala:
            if claimant_sk is None or scala_driver_path is None or vm.tmp_dir is None:
                raise ValueError("run_stateful_scala requires claimant_sk and scala_driver_path")
            assert first_ctx is not None
            stateful = S.sign_and_verify_ergo6(
                vm.tmp_dir,
                Path(scala_driver_path),
                {"runtime_slash": {"context": first_ctx, "keys": [[], [format(claimant_sk, "x")], []]}},
                ergo_jar=vm.ergo_jar,
            )["runtime_slash"]

        return {
            "exit_code": 0,
            "ergo_version": vm.version,
            "jar_sha256": S.EXPECTED_JAR_SHA256,
            "breach_kind": proof.breach_kind,
            "tx_id": tx_bundle["tx_id"],
            "payout_nanoerg": proof.payout_nanoerg,
            "pred_box_bytes": tx_bundle["pred_box_bytes"],
            "x_valun_warranty_header": proof.x_valun_warranty_header,
            "reductions": reductions,
            "negative_controls": negative_controls,
            "stateful_verification": stateful,
        }
