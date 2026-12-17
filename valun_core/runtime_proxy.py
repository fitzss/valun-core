"""Out-of-Process Sovereign Runtime Firewall & 5-Tool MCP Daemon (`valun_core/runtime_proxy.py`).

Pure Python 3.12+ standard library only. Built strictly above `v1.1.0-surety-verified`:

- Holds the decrypted `.valun` passport and its `IsolatedSigner` strictly inside an
  isolated daemon process; neither the owner signing key nor the root signing key nor
  direct policy-state write access is ever exposed to the LLM/agent process.
- Exposes BOTH local loopback HTTP/JSON-RPC + HTTP MCP (`/mcp`, `/rpc`, `/`) and
  newline-delimited stdio MCP (`--transport stdio`).
- Implements the thin 5-tool MCP surface (`valun-runtime/1`) with zero Ergo-layer
  concepts exposed:
    1. `valun_pay`
    2. `valun_issue_note`
    3. `valun_delegate_budget`
    4. `valun_prove_credit`
    5. `valun_settle_btc`
- Enforces closed schemas (`additionalProperties: false`), strict float/NaN/Inf and
  duplicate-key rejection, hard 64 KiB JSON-RPC frame ceiling, canonical base-10
  atomic integer strings, `$0` fail-closed defaults, `MainnetActivationBlockedError`,
  and atomic SQLite WAL monotonic state transitions.
- Returns structured hedged-Schnorr-signed denial/escalation receipts
  (`valun-denial-receipt/1`) for every rejected request.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hmac
import ipaddress
import re
import secrets
import signal
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from . import __version__
from . import zk_credit_bureau as _zk_credit
from .cbor import blake2b256, jcs_encode
from .delegation import (
    DelegationError,
    SubWarrant,
    WarrantNonceJournal,
    apply_root_spend,
    apply_subwarrant_spend,
    get_warrant_record,
    mint_subwarrant,
    reclaim_expired_warrants,
    register_subwarrant_mint,
    revoke_subwarrant,
)
from .passport import (
    MAX_I63,
    MAX_PASSPORT_ENVELOPE_BYTES,
    OwnerPolicy,
    PassportAuthError,
    PassportDowngradeError,
    PassportError,
    PassportRollbackError,
    PassportState,
    PassportStateStore,
    PassportValidationError,
    UnsealedPassport,
    apply_owner_policy,
    domain_digest,
    export_passport_file,
    load_seal_key,
    normalize_domain,
    normalize_scheme,
    parse_atomic_int_str,
    parse_target_url,
    require_closed_keys,
    strict_json_loads_bytes,
    unseal_passport,
    validate_hex,
    validate_pubkey_hex,
    validate_u63,
)
from .pq_hybrid_envelope import HybridKeyPair
from .surety_kernel import schnorr_verify_ergo
from .taproot_adaptor import MainnetActivationBlockedError, assert_btc_network_allowed

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "valun-runtime/1"
PROXY_SCHEMA = "valun-proxy/1"
MAX_REQUEST_BYTES = 65_536
MAX_ADMIN_IMPORT_BYTES = min(MAX_PASSPORT_ENVELOPE_BYTES * 2 + 1024, 1_048_576)

PAYMENT_RECEIPT_TAG = "valun-payment-receipt/1"
NOTE_RECEIPT_TAG = "valun-note-receipt/1"
DELEGATION_RECEIPT_TAG = "valun-delegation-receipt/1"
CREDIT_PROOF_TAG = "valun-credit-proof/1"
BTC_SETTLE_RECEIPT_TAG = "valun-btc-settle-receipt/1"
DENIAL_RECEIPT_TAG = "valun-denial-receipt/1"

CANONICAL_TOOL_NAMES: tuple[str, ...] = (
    "valun_pay",
    "valun_issue_note",
    "valun_delegate_budget",
    "valun_prove_credit",
    "valun_settle_btc",
)

_ESCALATION_CODES: frozenset[str] = frozenset(
    {
        "E_ZERO_CAP",
        "E_CAP_EXCEEDED",
        "E_PER_TX_CAP",
        "E_DAILY_CAP",
        "E_DOMAIN_DENIED",
        "E_SCHEME_DENIED",
        "E_KILL_SWITCH",
        "E_FROZEN",
        "E_POLICY_EXPIRED",
        "E_MAINNET_BLOCKED",
        "E_ATTENUATION_VIOLATION",
        "E_NO_CREDIT_CREDENTIAL",
        "E_CREDIT_TIER_INSUFFICIENT",
        "E_UNIT_MISMATCH",
    }
)

_BTC_DEST_RE = re.compile(r"^[A-Za-z0-9:._-]{8,512}$")
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")


# ---------------------------------------------------------------------------
# Closed 5-Tool MCP Surface (Zero Ergo-Layer Concepts Exposed)
# ---------------------------------------------------------------------------

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "valun_pay",
        "description": "Authorize and record a capped payment to an allowlisted domain, optionally using a delegated sub-warrant.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["domain", "amount", "request_id"],
            "properties": {
                "domain": {"type": "string", "minLength": 1, "maxLength": 253},
                "amount": {"type": "string", "pattern": "^[1-9][0-9]*$"},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "scheme": {"type": "string", "minLength": 1, "maxLength": 16},
                "url": {"type": "string", "minLength": 1, "maxLength": 2048},
                "unit": {"type": "string", "enum": ["USD_CENTS", "SATS", "ATOMIC"]},
                "warrant_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "memo": {"type": "string", "maxLength": 256},
            },
        },
    },
    {
        "name": "valun_issue_note",
        "description": "Issue a signed bearer credit note with a blinded amount commitment under the active spend cap.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["recipient", "domain", "amount", "maturity_sec", "request_id"],
            "properties": {
                "recipient": {"type": "string", "pattern": "^[0-9a-f]{66}$"},
                "domain": {"type": "string", "minLength": 1, "maxLength": 253},
                "amount": {"type": "string", "pattern": "^[1-9][0-9]*$"},
                "maturity_sec": {"type": "integer", "minimum": 60, "maximum": 31536000},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "scheme": {"type": "string", "minLength": 1, "maxLength": 16},
                "memo": {"type": "string", "maxLength": 256},
            },
        },
    },
    {
        "name": "valun_delegate_budget",
        "description": "Mint a narrowed recursive sub-warrant for a sub-agent, revoke a sub-warrant, or reclaim expired budget.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["request_id"],
            "properties": {
                "op": {"type": "string", "enum": ["mint", "revoke", "reclaim"]},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "delegate_pubkey": {"type": "string", "pattern": "^[0-9a-f]{66}$"},
                "cap": {"type": "string", "pattern": "^(0|[1-9][0-9]*)$"},
                "ttl_sec": {"type": "integer", "minimum": 1, "maximum": 31536000},
                "domains": {"type": "array", "items": {"type": "string"}, "maxItems": 256},
                "schemes": {"type": "array", "items": {"type": "string"}, "maxItems": 16},
                "parent_warrant_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "signed_warrant": {"type": "object"},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 8},
                "domain_id": {"type": "integer", "enum": [1, 2, 3]},
                "warrant_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "reason": {"type": "string", "maxLength": 256},
            },
        },
    },
    {
        "name": "valun_prove_credit",
        "description": "Produce a privacy-preserving proof of the passport's active credit tier credential for a verifier context.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["verifier_context", "required_max_tier", "request_id"],
            "properties": {
                "verifier_context": {"type": "string", "minLength": 1, "maxLength": 256},
                "required_max_tier": {"type": "integer", "minimum": 0, "maximum": 7},
                "min_clean_cycles": {"type": "integer", "minimum": 0, "maximum": 1000000},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
            },
        },
    },
    {
        "name": "valun_settle_btc",
        "description": "Prepare and authorize a Bitcoin or Lightning settlement under the active spend cap and network gate.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["network", "rail", "destination", "amount_sats", "domain", "request_id"],
            "properties": {
                "network": {"type": "string", "minLength": 1, "maxLength": 32},
                "rail": {"type": "string", "enum": ["LIGHTNING", "ONCHAIN"]},
                "destination": {"type": "string", "minLength": 8, "maxLength": 512},
                "amount_sats": {"type": "string", "pattern": "^[1-9][0-9]*$"},
                "domain": {"type": "string", "minLength": 1, "maxLength": 253},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "scheme": {"type": "string", "minLength": 1, "maxLength": 16},
                "warrant_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "max_fee_sats": {"type": "string", "pattern": "^(0|[1-9][0-9]*)$"},
            },
        },
    },
]


# ---------------------------------------------------------------------------
# Receipt Verification Helpers
# ---------------------------------------------------------------------------


def verify_signed_receipt(domain_tag: str, receipt: Any, signer_pubkey_hex: str) -> bool:
    """Verify a hedged-Schnorr receipt emitted by `valun-proxy`."""
    if not isinstance(receipt, dict) or "signature" not in receipt:
        return False
    sig_hex = receipt.get("signature")
    if not isinstance(sig_hex, str) or len(sig_hex) != 130:
        return False
    try:
        sig = bytes.fromhex(sig_hex)
        pk = bytes.fromhex(signer_pubkey_hex)
        unsigned = {k: v for k, v in receipt.items() if k != "signature"}
        digest = domain_digest(domain_tag, unsigned)
        return schnorr_verify_ergo(sig, digest, pk)
    except Exception:
        return False


def verify_denial_receipt(receipt: Any, root_agent_pubkey_hex: str) -> bool:
    """Verify a `valun-denial-receipt/1` denial/escalation receipt."""
    return isinstance(receipt, dict) and receipt.get("schema") == DENIAL_RECEIPT_TAG and verify_signed_receipt(
        DENIAL_RECEIPT_TAG, receipt, root_agent_pubkey_hex
    )


# ---------------------------------------------------------------------------
# Optional Full ZK Credit Presentation Context
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CreditPresentationContext:
    """Optional external cohort/registry inputs for full ZK credit presentations."""

    cohort: _zk_credit.EpochCohortRing
    registry: _zk_credit.SlashRevocationRegistry
    y_slash_pubkey33: bytes
    current_height: int


# ---------------------------------------------------------------------------
# Isolated Seal Key Holder (Closure-Backed)
# ---------------------------------------------------------------------------


class _SealedHostKey:
    """Holds `HybridKeyPair` inside a closure so PQ decryption keys are never public attrs."""

    __slots__ = ("composite_pubkey_hex", "_unseal_fn", "_export_fn")

    def __init__(self, keypair: HybridKeyPair) -> None:
        _kp = keypair

        def _unseal(raw: bytes, expected_owner_pubkey: str | None) -> UnsealedPassport:
            return unseal_passport(raw, _kp, expected_owner_pubkey=expected_owner_pubkey)

        def _export(passport: UnsealedPassport, dst_path: Path | str) -> bytes:
            return export_passport_file(passport, dst_path, _kp)

        self.composite_pubkey_hex = _kp.composite_pubkey_hex
        self._unseal_fn = _unseal
        self._export_fn = _export

    def unseal(self, raw: bytes, *, expected_owner_pubkey: str | None = None) -> UnsealedPassport:
        return self._unseal_fn(raw, expected_owner_pubkey)

    def export(self, passport: UnsealedPassport, dst_path: Path | str) -> bytes:
        return self._export_fn(passport, dst_path)

    def __repr__(self) -> str:
        return f"_SealedHostKey(pub={self.composite_pubkey_hex[:12]}...)"


# ---------------------------------------------------------------------------
# Helpers & Validators
# ---------------------------------------------------------------------------


def _require_request_id(value: Any) -> str:
    if not isinstance(value, str) or not _REQ_ID_RE.match(value):
        raise PassportValidationError(
            "request_id must be 1..128 ASCII chars matching [A-Za-z0-9_.:/-]",
            error_code="E_INVALID_PARAMS",
        )
    return value


def _require_optional_memo(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 256:
        raise PassportValidationError("memo must be a string <= 256 chars", error_code="E_INVALID_PARAMS")
    if any(ord(ch) < 0x20 and ch not in ("\t",) or ord(ch) == 0x7F for ch in value):
        raise PassportValidationError("memo contains forbidden control character", error_code="E_INVALID_PARAMS")
    return value


def _validate_btc_destination(network: str, rail: str, destination: Any) -> str:
    if not isinstance(destination, str) or not _BTC_DEST_RE.match(destination):
        raise PassportValidationError("invalid settlement destination format", error_code="E_INVALID_DESTINATION")
    low = destination.lower()
    if rail == "LIGHTNING":
        if low.startswith("lnbc1"):
            raise MainnetActivationBlockedError("mainnet Lightning invoice rejected")
        if network == "regtest" and not low.startswith("lnbcrt"):
            raise PassportValidationError("regtest Lightning invoice must start with lnbcrt", error_code="E_INVALID_DESTINATION")
        if network == "signet" and not (low.startswith("lntbs") or low.startswith("lntb")):
            raise PassportValidationError("signet Lightning invoice must start with lntbs/lntb", error_code="E_INVALID_DESTINATION")
        if network == "offline" and not low.startswith(("lnbcrt", "lntbs", "lntb", "lnoffline")):
            raise PassportValidationError("offline Lightning invoice prefix invalid", error_code="E_INVALID_DESTINATION")
    elif rail == "ONCHAIN":
        if low.startswith("bc1") or destination.startswith(("1", "3")):
            raise MainnetActivationBlockedError("mainnet Bitcoin address rejected")
        if network == "regtest" and not (low.startswith("bcrt1") or destination.startswith(("m", "n", "2"))):
            raise PassportValidationError("regtest Bitcoin address invalid", error_code="E_INVALID_DESTINATION")
        if network == "signet" and not (low.startswith("tb1") or destination.startswith(("m", "n", "2"))):
            raise PassportValidationError("signet Bitcoin address invalid", error_code="E_INVALID_DESTINATION")
        if network == "offline" and not (low.startswith(("bcrt1", "tb1")) or destination.startswith(("m", "n", "2"))):
            raise PassportValidationError("offline Bitcoin address invalid", error_code="E_INVALID_DESTINATION")
    else:
        raise PassportValidationError(f"unsupported rail {rail!r}", error_code="E_INVALID_PARAMS")
    return destination


def _nonce_journal_path_for(state_db_path: Path | str) -> str:
    raw = str(state_db_path)
    if raw == ":memory:":
        return ":memory:"
    return f"{raw}.nonces.sqlite"


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _sanitize_error_reason(text: str) -> str:
    """Keep error messages bounded and free of internal Ergo terminology on the MCP boundary."""
    cleaned = text.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > 320:
        cleaned = cleaned[:317] + "..."
    return cleaned


# ---------------------------------------------------------------------------
# PassportRuntime & Firewall Engine
# ---------------------------------------------------------------------------


class PassportRuntime:
    """Thread-safe, atomic, out-of-process policy firewall around an unsealed `.valun` passport."""

    def __init__(
        self,
        passport: UnsealedPassport,
        store: PassportStateStore,
        *,
        nonce_journal: WarrantNonceJournal | None = None,
        seal_keypair: HybridKeyPair | None = None,
        credit_context: CreditPresentationContext | None = None,
        clock: Callable[[], int] | None = None,
        owns_store: bool = False,
        owns_journal: bool = False,
    ) -> None:
        self._lock = threading.RLock()
        self._passport = passport
        self._store = store
        self._owns_store = owns_store
        if nonce_journal is None:
            self._journal = WarrantNonceJournal(_nonce_journal_path_for(store.path))
            self._owns_journal = True
        else:
            self._journal = nonce_journal
            self._owns_journal = owns_journal
        self._host_key = _SealedHostKey(seal_keypair) if seal_keypair is not None else None
        self._credit_context = credit_context
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._cached_policy_json = jcs_encode(passport.policy.to_dict()).decode("utf-8")

        self._store.mount_passport(passport, now=self._now())
        self._seed_journal_from_passport(passport)

    @classmethod
    def open_sealed(
        cls,
        passport_path: Path | str,
        seal_keypair: HybridKeyPair,
        state_db_path: Path | str,
        *,
        credit_context: CreditPresentationContext | None = None,
        clock: Callable[[], int] | None = None,
    ) -> PassportRuntime:
        raw = Path(passport_path).read_bytes()
        passport = unseal_passport(raw, seal_keypair)
        store = PassportStateStore(state_db_path)
        try:
            journal = WarrantNonceJournal(_nonce_journal_path_for(state_db_path))
        except BaseException:
            store.close()
            raise
        try:
            return cls(
                passport,
                store,
                nonce_journal=journal,
                seal_keypair=seal_keypair,
                credit_context=credit_context,
                clock=clock,
                owns_store=True,
                owns_journal=True,
            )
        except BaseException:
            journal.close()
            store.close()
            raise

    def _seed_journal_from_passport(self, passport: UnsealedPassport) -> None:
        for rec in passport.state.warrants:
            w = rec.get("warrant")
            if isinstance(w, dict) and "domain_id" in w and "nonce" in w and "warrant_id" in w:
                self._journal.seed_mint_nonce(
                    int(w["domain_id"]),
                    str(w["nonce"]),
                    str(w["warrant_id"]),
                    now=int(w.get("issued_at", 0)),
                )

    def _now(self) -> int:
        return int(self._clock())

    def close(self) -> None:
        with self._lock:
            try:
                if self._owns_journal:
                    self._journal.close()
            finally:
                if self._owns_store:
                    self._store.close()

    def __enter__(self) -> PassportRuntime:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def passport_id(self) -> str:
        return self._passport.passport_id

    @property
    def owner_pubkey(self) -> str:
        return self._passport.owner_pubkey

    @property
    def root_agent_pubkey(self) -> str:
        return self._passport.root_agent_pubkey

    def _effective_state_view(self) -> tuple[UnsealedPassport, PassportState]:
        p = self._passport
        st = copy.deepcopy(p.state)
        reclaim_expired_warrants(st, now=self._now())
        return p, st

    def reclaim_expired(self) -> int:
        """Persist automatic reclamation for any currently expired active warrants."""
        ts = self._now()
        with self._lock:
            with self._store.transaction() as db:
                cand, pol_json = self._load_candidate_in_tx(db)
                reclaimed = reclaim_expired_warrants(cand.state, now=ts)
                if cand.state.warrants == self._passport.state.warrants and reclaimed == 0:
                    return 0
                cand.state.state_seq += 1
                cand.state.updated_at = max(ts, cand.state.updated_at)
                cand.refresh_integrity()
                self._store.save_in_tx(
                    db, cand, event_type="reclaim_expired", now=ts, audit_payload={"reclaimed": reclaimed}
                )
            self._commit_candidate(cand, pol_json)
            return reclaimed

    def public_summary(self) -> dict[str, Any]:
        with self._lock:
            p, st = self._effective_state_view()
            view = UnsealedPassport(
                passport_id=p.passport_id,
                owner_pubkey=p.owner_pubkey,
                root_agent_pubkey=p.root_agent_pubkey,
                policy=p.policy,
                state=st,
                credit_tier_handle=p.credit_tier_handle,
                warrant_authority=p.warrant_authority,
                state_hash=p.state_hash,
                snapshot_signature=p.snapshot_signature,
                signer=p.signer,
            )
            return view.to_public_summary()

    def health(self) -> dict[str, Any]:
        with self._lock:
            p, st = self._effective_state_view()
            status = "kill_switch" if p.policy.kill_switch else ("frozen" if st.local_frozen else "active")
            rem = max(0, p.policy.root_cap - st.total_spent - st.reserved)
            return {
                "ok": True,
                "schema": PROXY_SCHEMA,
                "passport_id": p.passport_id,
                "root_agent_pubkey": p.root_agent_pubkey,
                "status": status,
                "policy_seq": p.policy.policy_seq,
                "state_seq": st.state_seq,
                "unit": p.policy.unit,
                "remaining": rem,
                "total_spent": st.total_spent,
                "reserved": st.reserved,
            }

    def export_sealed(
        self,
        dst_path: Path | str,
        recipient: HybridKeyPair | tuple[bytes, bytes] | None = None,
    ) -> bytes:
        with self._lock:
            if recipient is not None:
                return export_passport_file(self._passport, dst_path, recipient)
            if self._host_key is None:
                raise PassportError("no seal key configured for export")
            return self._host_key.export(self._passport, dst_path)

    def _build_denial_receipt(
        self,
        *,
        tool: str,
        error_code: str,
        reason: str,
        request_bytes: bytes,
    ) -> dict[str, Any]:
        with self._lock:
            p = self._passport
            signer = p.signer
            pid = p.passport_id
            pseq = p.policy.policy_seq
            sseq = p.state.state_seq
        unsigned = {
            "schema": DENIAL_RECEIPT_TAG,
            "receipt_id": secrets.token_hex(32),
            "passport_id": pid,
            "tool": tool,
            "error_code": error_code,
            "reason": _sanitize_error_reason(reason),
            "escalation_required": error_code in _ESCALATION_CODES,
            "request_hash": blake2b256(request_bytes).hex(),
            "policy_seq": pseq,
            "state_seq": sseq,
            "issued_at": self._now(),
        }
        sig_hex = signer.sign_object(DENIAL_RECEIPT_TAG, unsigned)
        return {**unsigned, "signature": sig_hex}

    def _load_candidate_in_tx(self, db: Any) -> tuple[UnsealedPassport, str]:
        row = db.execute(
            "SELECT policy_json, state_json FROM passport_current WHERE passport_id = ?",
            (self._passport.passport_id,),
        ).fetchone()
        if row is None:
            raise PassportError("passport is not mounted", error_code="E_NOT_MOUNTED")
        pol_json, state_json = str(row[0]), str(row[1])
        if pol_json == self._cached_policy_json:
            policy = self._passport.policy
        else:
            policy = OwnerPolicy.from_dict(
                strict_json_loads_bytes(pol_json.encode("utf-8")),
                verify=True,
                expected_owner_pubkey=self._passport.owner_pubkey,
            )
        state = PassportState.from_dict(strict_json_loads_bytes(state_json.encode("utf-8")))
        cand = UnsealedPassport(
            passport_id=self._passport.passport_id,
            owner_pubkey=self._passport.owner_pubkey,
            root_agent_pubkey=self._passport.root_agent_pubkey,
            policy=policy,
            state=state,
            credit_tier_handle=self._passport.credit_tier_handle,
            warrant_authority=self._passport.warrant_authority,
            state_hash=self._passport.state_hash,
            snapshot_signature=self._passport.snapshot_signature,
            signer=self._passport.signer,
        )
        return cand, pol_json

    def _commit_candidate(self, cand: UnsealedPassport, pol_json: str) -> None:
        self._passport = cand
        self._cached_policy_json = pol_json

    def _run_mutating_tool(
        self,
        tool: str,
        request_id: str,
        canonical_args: dict[str, Any],
        mutate_fn: Callable[[UnsealedPassport, int], tuple[dict[str, Any], str, dict[str, Any]]],
    ) -> dict[str, Any]:
        args_hash = blake2b256(jcs_encode({"tool": tool, "args": canonical_args})).hex()
        ts = self._now()
        with self._lock:
            with self._store.transaction() as db:
                cached = self._store.lookup_idempotency_in_tx(db, self._passport.passport_id, request_id)
                if cached is not None:
                    c_tool, c_hash, c_resp = cached
                    if c_tool == tool and hmac.compare_digest(c_hash, args_hash):
                        return copy.deepcopy(c_resp)
                    raise PassportValidationError(
                        f"request_id {request_id!r} already used with different arguments",
                        error_code="E_IDEMPOTENCY_CONFLICT",
                    )
                cand, pol_json = self._load_candidate_in_tx(db)
                payload, event_type, audit_info = mutate_fn(cand, ts)
                cand.refresh_integrity()
                self._store.save_in_tx(db, cand, event_type=event_type, now=ts, audit_payload=audit_info)
                body = {"ok": True, **payload}
                self._store.store_idempotency_in_tx(
                    db,
                    passport_id=cand.passport_id,
                    request_id=request_id,
                    tool=tool,
                    args_hash=args_hash,
                    response=body,
                    now=ts,
                )
            self._commit_candidate(cand, pol_json)
            return body

    # -----------------------------------------------------------------------
    # Admin Operations (Owner-Signed Policy Update & VALUNPQ1 Import)
    # -----------------------------------------------------------------------

    def install_owner_policy(self, raw_policy: Any) -> dict[str, Any]:
        new_policy = OwnerPolicy.from_dict(
            raw_policy,
            verify=True,
            expected_owner_pubkey=self._passport.owner_pubkey,
        )
        ts = self._now()
        with self._lock:
            with self._store.transaction() as db:
                cand, _ = self._load_candidate_in_tx(db)
                apply_owner_policy(cand, new_policy, now=ts)
                new_pol_json = jcs_encode(cand.policy.to_dict()).decode("utf-8")
                self._store.save_in_tx(
                    db,
                    cand,
                    event_type="policy_update",
                    now=ts,
                    audit_payload={"policy_seq": cand.policy.policy_seq, "root_cap": cand.policy.root_cap},
                )
            self._commit_candidate(cand, new_pol_json)
            return {
                "ok": True,
                "passport_id": cand.passport_id,
                "policy_seq": cand.policy.policy_seq,
                "state_seq": cand.state.state_seq,
                "root_cap": cand.policy.root_cap,
                "remaining": cand.remaining(),
                "kill_switch": cand.policy.kill_switch,
            }

    def import_sealed_envelope(self, raw_envelope: bytes) -> dict[str, Any]:
        if self._host_key is None:
            raise PassportAuthError("import disabled: no host seal key configured", error_code="E_IMPORT_DISABLED")
        imported = self._host_key.unseal(raw_envelope, expected_owner_pubkey=self._passport.owner_pubkey)
        ts = self._now()
        with self._lock:
            if imported.passport_id != self._passport.passport_id:
                raise PassportAuthError("imported passport_id does not match active passport", error_code="E_PASSPORT_MISMATCH")
            if imported.root_agent_pubkey != self._passport.root_agent_pubkey:
                raise PassportAuthError("imported root_agent_pubkey mismatch", error_code="E_KEY_MISMATCH")
            self._store.mount_passport(imported, now=ts)
            self._seed_journal_from_passport(imported)
            self._commit_candidate(imported, jcs_encode(imported.policy.to_dict()).decode("utf-8"))
            return {
                "ok": True,
                "passport_id": imported.passport_id,
                "policy_seq": imported.policy.policy_seq,
                "state_seq": imported.state.state_seq,
                "remaining": imported.remaining(),
            }

    # -----------------------------------------------------------------------
    # 5 Canonical MCP Tool Handlers
    # -----------------------------------------------------------------------

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "valun_pay":
            return self._tool_pay(arguments)
        if name == "valun_issue_note":
            return self._tool_issue_note(arguments)
        if name == "valun_delegate_budget":
            return self._tool_delegate_budget(arguments)
        if name == "valun_prove_credit":
            return self._tool_prove_credit(arguments)
        if name == "valun_settle_btc":
            return self._tool_settle_btc(arguments)
        raise PassportValidationError(
            f"unknown tool {name!r}; allowed: {list(CANONICAL_TOOL_NAMES)}",
            error_code="E_UNKNOWN_TOOL",
        )

    def _tool_pay(self, args: dict[str, Any]) -> dict[str, Any]:
        obj = require_closed_keys(
            args,
            allowed={"domain", "amount", "request_id", "scheme", "url", "unit", "warrant_id", "memo"},
            required={"domain", "amount", "request_id"},
            context="valun_pay",
        )
        req_id = _require_request_id(obj["request_id"])
        domain = normalize_domain(obj["domain"])
        scheme = normalize_scheme(obj.get("scheme", "https"))
        url = obj.get("url")
        if url is not None:
            u_scheme, u_domain = parse_target_url(url)
            if u_scheme != scheme or u_domain != domain:
                raise PassportValidationError(
                    "url scheme/host does not match declared scheme/domain",
                    error_code="E_DOMAIN_DENIED",
                )
        amount = parse_atomic_int_str(obj["amount"], allow_zero=False, name="amount")
        unit = obj.get("unit")
        if unit is not None and (not isinstance(unit, str) or unit not in ("USD_CENTS", "SATS", "ATOMIC")):
            raise PassportValidationError(f"invalid unit {unit!r}", error_code="E_INVALID_PARAMS")
        warrant_id = obj.get("warrant_id")
        if warrant_id is not None:
            warrant_id = validate_hex(warrant_id, 32, "warrant_id")
        memo = _require_optional_memo(obj.get("memo"))

        def _mutate(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
            if unit is not None and unit != cand.policy.unit:
                raise PassportValidationError(
                    f"requested unit {unit!r} != passport unit {cand.policy.unit!r}",
                    error_code="E_UNIT_MISMATCH",
                )
            if warrant_id is None:
                res = apply_root_spend(cand.policy, cand.state, amount=amount, domain=domain, scheme=scheme, now=ts)
            else:
                res = apply_subwarrant_spend(
                    cand.policy, cand.state, warrant_id, amount=amount, domain=domain, scheme=scheme, now=ts
                )
            receipt_unsigned = {
                "schema": PAYMENT_RECEIPT_TAG,
                "receipt_id": secrets.token_hex(32),
                "passport_id": cand.passport_id,
                "domain": res["domain"],
                "scheme": res["scheme"],
                "amount": str(res["amount"]),
                "unit": cand.policy.unit,
                "warrant_id": res["warrant_id"],
                "remaining": str(res["remaining"]),
                "root_remaining": str(res["root_remaining"]),
                "state_seq": res["state_seq"],
                "memo": memo,
                "issued_at": ts,
            }
            sig = cand.signer.sign_object(PAYMENT_RECEIPT_TAG, receipt_unsigned)
            receipt = {**receipt_unsigned, "signature": sig}
            out: dict[str, Any] = {"receipt": receipt}
            if cand.warrant_authority is not None:
                out["warranty_header"] = cand.warrant_authority.x_valun_warranty_header
            return out, "pay", {"amount": amount, "domain": domain, "warrant_id": warrant_id}

        return self._run_mutating_tool("valun_pay", req_id, obj, _mutate)

    def _tool_issue_note(self, args: dict[str, Any]) -> dict[str, Any]:
        obj = require_closed_keys(
            args,
            allowed={"recipient", "domain", "amount", "maturity_sec", "request_id", "scheme", "memo"},
            required={"recipient", "domain", "amount", "maturity_sec", "request_id"},
            context="valun_issue_note",
        )
        req_id = _require_request_id(obj["request_id"])
        recipient = validate_pubkey_hex(obj["recipient"], "recipient")
        domain = normalize_domain(obj["domain"])
        scheme = normalize_scheme(obj.get("scheme", "https"))
        amount = parse_atomic_int_str(obj["amount"], allow_zero=False, name="amount")
        maturity_sec = validate_u63(obj["maturity_sec"], "maturity_sec", lo=60, hi=31_536_000)
        memo = _require_optional_memo(obj.get("memo"))

        def _mutate(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
            res = apply_root_spend(cand.policy, cand.state, amount=amount, domain=domain, scheme=scheme, now=ts)
            note_id = secrets.token_hex(32)
            maturity_at = ts + maturity_sec
            commit_hex = cand.signer.pedersen_commit(
                amount,
                context=b"note:" + bytes.fromhex(note_id) + bytes.fromhex(recipient),
            )
            note_unsigned = {
                "schema": NOTE_RECEIPT_TAG,
                "note_id": note_id,
                "passport_id": cand.passport_id,
                "issuer": cand.root_agent_pubkey,
                "recipient": recipient,
                "domain": res["domain"],
                "amount": str(amount),
                "unit": cand.policy.unit,
                "amount_commitment": commit_hex,
                "maturity_at": maturity_at,
                "status": "ISSUED",
                "memo": memo,
                "state_seq": res["state_seq"],
                "issued_at": ts,
            }
            sig = cand.signer.sign_object(NOTE_RECEIPT_TAG, note_unsigned)
            note = {**note_unsigned, "signature": sig}
            cand.state.notes.append(note)
            return {"note": note, "remaining": str(res["remaining"])}, "issue_note", {
                "note_id": note_id,
                "amount": amount,
                "domain": domain,
            }

        return self._run_mutating_tool("valun_issue_note", req_id, obj, _mutate)

    def _tool_delegate_budget(self, args: dict[str, Any]) -> dict[str, Any]:
        obj = require_closed_keys(
            args,
            allowed={
                "op",
                "request_id",
                "delegate_pubkey",
                "cap",
                "ttl_sec",
                "domains",
                "schemes",
                "parent_warrant_id",
                "signed_warrant",
                "max_depth",
                "domain_id",
                "warrant_id",
                "reason",
            },
            required={"request_id"},
            context="valun_delegate_budget",
        )
        req_id = _require_request_id(obj["request_id"])
        op = obj.get("op", "mint")
        if op not in ("mint", "revoke", "reclaim"):
            raise PassportValidationError(f"invalid op {op!r}", error_code="E_INVALID_PARAMS")

        if op == "reclaim":
            def _mut_reclaim(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
                reclaimed = reclaim_expired_warrants(cand.state, now=ts)
                if reclaimed > 0:
                    cand.state.state_seq += 1
                    cand.state.updated_at = max(ts, cand.state.updated_at)
                body_u = {
                    "schema": DELEGATION_RECEIPT_TAG,
                    "op": "reclaim",
                    "passport_id": cand.passport_id,
                    "reclaimed": str(reclaimed),
                    "remaining": str(cand.remaining()),
                    "state_seq": cand.state.state_seq,
                    "issued_at": ts,
                }
                sig = cand.signer.sign_object(DELEGATION_RECEIPT_TAG, body_u)
                return {**body_u, "signature": sig}, "delegate_reclaim", {"reclaimed": reclaimed}

            return self._run_mutating_tool("valun_delegate_budget", req_id, obj, _mut_reclaim)

        if op == "revoke":
            wid = validate_hex(obj.get("warrant_id"), 32, "warrant_id")
            reason = obj.get("reason", "revoked")
            if not isinstance(reason, str) or len(reason) > 256:
                raise PassportValidationError("reason must be string <= 256 chars", error_code="E_INVALID_PARAMS")

            def _mut_revoke(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
                res = revoke_subwarrant(cand.state, wid, reason=reason, now=ts)
                body_u = {
                    "schema": DELEGATION_RECEIPT_TAG,
                    "op": "revoke",
                    "passport_id": cand.passport_id,
                    "warrant_id": wid,
                    "status": res["status"],
                    "revoked_ids": res["revoked_ids"],
                    "reclaimed_to_parent": str(res["reclaimed_to_parent"]),
                    "reclaimed_to_root": str(res["reclaimed_to_root"]),
                    "remaining": str(cand.remaining()),
                    "state_seq": cand.state.state_seq,
                    "issued_at": ts,
                }
                sig = cand.signer.sign_object(DELEGATION_RECEIPT_TAG, body_u)
                return {**body_u, "signature": sig}, "delegate_revoke", {"warrant_id": wid}

            return self._run_mutating_tool("valun_delegate_budget", req_id, obj, _mut_revoke)

        # op == "mint"
        signed_raw = obj.get("signed_warrant")
        if signed_raw is not None:
            warrant = SubWarrant.from_dict(signed_raw, verify=True)

            def _mut_register(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
                rec = register_subwarrant_mint(cand.policy, cand.state, warrant, now=ts, nonce_journal=self._journal)
                body_u = {
                    "schema": DELEGATION_RECEIPT_TAG,
                    "op": "mint",
                    "passport_id": cand.passport_id,
                    "warrant": rec.warrant.to_dict(),
                    "remaining": str(rec.remaining),
                    "root_remaining": str(cand.remaining()),
                    "state_seq": cand.state.state_seq,
                    "issued_at": ts,
                }
                sig = cand.signer.sign_object(DELEGATION_RECEIPT_TAG, body_u)
                return {**body_u, "signature": sig}, "delegate_mint", {
                    "warrant_id": warrant.warrant_id,
                    "depth": warrant.depth,
                    "cap": warrant.cap,
                }

            return self._run_mutating_tool("valun_delegate_budget", req_id, obj, _mut_register)

        if obj.get("parent_warrant_id") is not None:
            raise PassportValidationError(
                "depth>=2 delegation requires signed_warrant signed by parent delegate key",
                error_code="E_MISSING_FIELD",
            )
        dpk = validate_pubkey_hex(obj.get("delegate_pubkey"), "delegate_pubkey")
        cap = parse_atomic_int_str(obj.get("cap"), allow_zero=True, name="cap")
        ttl_sec = validate_u63(obj.get("ttl_sec"), "ttl_sec", lo=1, hi=31_536_000)
        domains = obj.get("domains")
        if not isinstance(domains, list) or not domains:
            raise PassportValidationError("domains must be a non-empty list", error_code="E_INVALID_PARAMS")
        schemes = obj.get("schemes")
        max_depth = obj.get("max_depth")
        if max_depth is not None:
            max_depth = validate_u63(max_depth, "max_depth", lo=1, hi=8)
        domain_id = validate_u63(obj.get("domain_id", 1), "domain_id", lo=1, hi=3)

        def _mut_mint_root(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
            reclaim_expired_warrants(cand.state, now=ts)
            sw = mint_subwarrant(
                issuer_signer=cand.signer,
                policy=cand.policy,
                delegate_pubkey=dpk,
                cap=cap,
                ttl_sec=ttl_sec,
                domains=domains,
                schemes=schemes,
                parent=None,
                parent_remaining=cand.remaining(),
                max_depth=max_depth,
                domain_id=domain_id,
                now=ts,
            )
            rec = register_subwarrant_mint(cand.policy, cand.state, sw, now=ts, nonce_journal=self._journal)
            body_u = {
                "schema": DELEGATION_RECEIPT_TAG,
                "op": "mint",
                "passport_id": cand.passport_id,
                "warrant": rec.warrant.to_dict(),
                "remaining": str(rec.remaining),
                "root_remaining": str(cand.remaining()),
                "state_seq": cand.state.state_seq,
                "issued_at": ts,
            }
            sig = cand.signer.sign_object(DELEGATION_RECEIPT_TAG, body_u)
            return {**body_u, "signature": sig}, "delegate_mint", {
                "warrant_id": sw.warrant_id,
                "depth": sw.depth,
                "cap": sw.cap,
            }

        return self._run_mutating_tool("valun_delegate_budget", req_id, obj, _mut_mint_root)

    def _tool_prove_credit(self, args: dict[str, Any]) -> dict[str, Any]:
        obj = require_closed_keys(
            args,
            allowed={"verifier_context", "required_max_tier", "min_clean_cycles", "request_id"},
            required={"verifier_context", "required_max_tier", "request_id"},
            context="valun_prove_credit",
        )
        _require_request_id(obj["request_id"])
        vctx = obj["verifier_context"]
        if not isinstance(vctx, str) or not (1 <= len(vctx) <= 256):
            raise PassportValidationError("verifier_context must be string 1..256 chars", error_code="E_INVALID_PARAMS")
        req_tier = validate_u63(obj["required_max_tier"], "required_max_tier", lo=0, hi=7)
        min_cycles = validate_u63(obj.get("min_clean_cycles", 0), "min_clean_cycles", lo=0, hi=1_000_000)

        with self._lock:
            p = self._passport
            handle = p.credit_tier_handle
            signer = p.signer
            pid = p.passport_id
            sseq = p.state.state_seq
        if handle is None:
            raise PassportValidationError("no credit tier credential attached", error_code="E_NO_CREDIT_CREDENTIAL")
        if (
            handle.tier_bucket > req_tier
            or handle.clean_settlement_count < min_cycles
            or handle.default_epoch_bitmap != 0
        ):
            raise PassportValidationError(
                "credit tier credential does not meet verifier threshold",
                error_code="E_CREDIT_TIER_INSUFFICIENT",
            )
        ts = self._now()
        vctx_bytes = vctx.encode("utf-8")
        vctx_hash = blake2b256(b"valun-credit-ctx/1\x00" + vctx_bytes).hex()

        if self._credit_context is not None and handle.sk_rep_hex is not None:
            cc = self._credit_context
            if cc.cohort.min_clean_cycles < min_cycles:
                raise PassportValidationError(
                    "credit cohort floor is below required min_clean_cycles",
                    error_code="E_CREDIT_TIER_INSUFFICIENT",
                )
            cred = handle.to_blind_credential()
            pres = _zk_credit.present_credit_credential(
                cred,
                int(handle.sk_rep_hex, 16),
                cc.cohort,
                cc.registry,
                verifier_context=vctx_bytes,
                current_height=cc.current_height,
                required_max_tier=req_tier,
                min_clean_cycles=min_cycles,
                y_slash_pubkey33=cc.y_slash_pubkey33,
            )
            verified = _zk_credit.verify_credit_presentation(
                pres,
                bytes.fromhex(handle.bureau_pubkey_hex),
                cc.cohort,
                cc.registry,
                expected_verifier_context=vctx_bytes,
                current_height=cc.current_height,
                required_max_tier=req_tier,
                required_min_clean_cycles=min_cycles,
                y_slash_pubkey33=cc.y_slash_pubkey33,
            )
            if not verified:
                raise PassportAuthError("credit presentation self-verification failed", error_code="E_CREDIT_PROOF")
            proof_u: dict[str, Any] = {
                "schema": CREDIT_PROOF_TAG,
                "presentation_mode": "zk_full",
                "passport_id": pid,
                "required_max_tier": req_tier,
                "min_clean_cycles": min_cycles,
                "meets_threshold": True,
                "tier_bucket": handle.tier_bucket,
                "bureau_pubkey": handle.bureau_pubkey_hex,
                "credential_commitment": handle.credential_commitment_hex,
                "verifier_context_hash": vctx_hash,
                "context_pseudonym": pres.w_ctx_bytes.hex(),
                "presentation_commitment": blake2b256(
                    pres.c_cred_bytes + pres.d_prime_bytes + pres.j_ctx_bytes + pres.w_ctx_bytes
                ).hex(),
                "state_seq": sseq,
                "issued_at": ts,
            }
        else:
            pseudonym = blake2b256(
                b"valun-credit-nym/1\x00" + bytes.fromhex(handle.credential_commitment_hex) + bytes.fromhex(vctx_hash)
            ).hex()
            proof_u = {
                "schema": CREDIT_PROOF_TAG,
                "presentation_mode": "handle_attestation",
                "passport_id": pid,
                "required_max_tier": req_tier,
                "min_clean_cycles": min_cycles,
                "meets_threshold": True,
                "tier_bucket": handle.tier_bucket,
                "bureau_pubkey": handle.bureau_pubkey_hex,
                "credential_commitment": handle.credential_commitment_hex,
                "verifier_context_hash": vctx_hash,
                "context_pseudonym": pseudonym,
                "state_seq": sseq,
                "issued_at": ts,
            }
        sig = signer.sign_object(CREDIT_PROOF_TAG, proof_u)
        return {"ok": True, "proof": {**proof_u, "signature": sig}}

    def _tool_settle_btc(self, args: dict[str, Any]) -> dict[str, Any]:
        obj = require_closed_keys(
            args,
            allowed={
                "network",
                "rail",
                "destination",
                "amount_sats",
                "domain",
                "request_id",
                "scheme",
                "warrant_id",
                "max_fee_sats",
            },
            required={"network", "rail", "destination", "amount_sats", "domain", "request_id"},
            context="valun_settle_btc",
        )
        req_id = _require_request_id(obj["request_id"])
        network = obj["network"]
        # Fail-closed REAL-BTC-READINESS-GATE before any cap mutation.
        assert_btc_network_allowed(network)
        rail = obj["rail"]
        if rail not in ("LIGHTNING", "ONCHAIN"):
            raise PassportValidationError(f"unsupported rail {rail!r}", error_code="E_INVALID_PARAMS")
        destination = _validate_btc_destination(network, rail, obj["destination"])
        domain = normalize_domain(obj["domain"])
        scheme = normalize_scheme(obj.get("scheme", "https"))
        amount_sats = parse_atomic_int_str(obj["amount_sats"], allow_zero=False, name="amount_sats")
        max_fee_sats = parse_atomic_int_str(obj.get("max_fee_sats", "0"), allow_zero=True, name="max_fee_sats")
        if amount_sats + max_fee_sats > MAX_I63:
            raise PassportValidationError("amount_sats + max_fee_sats overflow", error_code="E_ATOMIC_RANGE")
        total_sats = amount_sats + max_fee_sats
        warrant_id = obj.get("warrant_id")
        if warrant_id is not None:
            warrant_id = validate_hex(warrant_id, 32, "warrant_id")

        def _mutate(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
            if cand.policy.unit != "SATS":
                raise PassportValidationError(
                    f"BTC settlement requires passport unit 'SATS', got {cand.policy.unit!r}",
                    error_code="E_UNIT_MISMATCH",
                )
            if warrant_id is None:
                res = apply_root_spend(cand.policy, cand.state, amount=total_sats, domain=domain, scheme=scheme, now=ts)
            else:
                res = apply_subwarrant_spend(
                    cand.policy, cand.state, warrant_id, amount=total_sats, domain=domain, scheme=scheme, now=ts
                )
            rec_u = {
                "schema": BTC_SETTLE_RECEIPT_TAG,
                "settlement_id": secrets.token_hex(32),
                "passport_id": cand.passport_id,
                "network": network,
                "rail": rail,
                "destination": destination,
                "domain": res["domain"],
                "amount_sats": str(amount_sats),
                "max_fee_sats": str(max_fee_sats),
                "total_authorized_sats": str(total_sats),
                "warrant_id": res["warrant_id"],
                "remaining_sats": str(res["remaining"]),
                "status": "authorized_pending_settlement",
                "observed_settlement": False,
                "observed_preimage": None,
                "state_seq": res["state_seq"],
                "issued_at": ts,
            }
            sig = cand.signer.sign_object(BTC_SETTLE_RECEIPT_TAG, rec_u)
            return {"settlement": {**rec_u, "signature": sig}}, "settle_btc", {
                "network": network,
                "rail": rail,
                "total_sats": total_sats,
                "domain": domain,
            }

        return self._run_mutating_tool("valun_settle_btc", req_id, obj, _mutate)

    # -----------------------------------------------------------------------
    # JSON-RPC 2.0 / MCP Dispatcher
    # -----------------------------------------------------------------------

    def _rpc_error(
        self,
        req_id: Any,
        code: int,
        message: str,
        *,
        error_code: str,
        raw_bytes: bytes,
        tool: str = "jsonrpc",
    ) -> dict[str, Any]:
        receipt = self._build_denial_receipt(
            tool=tool,
            error_code=error_code,
            reason=message,
            request_bytes=raw_bytes,
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": code,
                "message": _sanitize_error_reason(message),
                "data": {"error_code": error_code, "denial_receipt": receipt},
            },
        }

    def _tool_ok(self, req_id: Any, body: dict[str, Any]) -> dict[str, Any]:
        text = jcs_encode(body).decode("utf-8")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": False,
                "content": [{"type": "text", "text": text}],
                "structuredContent": body,
            },
        }

    def _tool_denied(
        self,
        req_id: Any,
        *,
        tool: str,
        error_code: str,
        message: str,
        raw_bytes: bytes,
    ) -> dict[str, Any]:
        receipt = self._build_denial_receipt(
            tool=tool,
            error_code=error_code,
            reason=message,
            request_bytes=raw_bytes,
        )
        body = {
            "ok": False,
            "error_code": error_code,
            "message": _sanitize_error_reason(message),
            "denial_receipt": receipt,
        }
        text = jcs_encode(body).decode("utf-8")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": text}],
                "structuredContent": body,
            },
        }

    def handle_jsonrpc(self, raw_bytes: bytes | str) -> dict[str, Any]:
        """Process a single JSON-RPC 2.0 / MCP frame (<= 64 KiB) with fail-closed signed denials."""
        if isinstance(raw_bytes, str):
            data = raw_bytes.encode("utf-8", errors="replace")
        elif isinstance(raw_bytes, (bytes, bytearray)):
            data = bytes(raw_bytes)
        else:
            return self._rpc_error(
                None, -32600, "request must be bytes or str", error_code="E_INVALID_REQUEST", raw_bytes=b""
            )

        if len(data) > MAX_REQUEST_BYTES:
            return self._rpc_error(
                None,
                -32600,
                f"request size {len(data)} exceeds {MAX_REQUEST_BYTES}B ceiling",
                error_code="E_REQUEST_TOO_LARGE",
                raw_bytes=data[:1024],
            )

        try:
            req = strict_json_loads_bytes(data, max_bytes=MAX_REQUEST_BYTES)
        except PassportError as exc:
            rpc_code = -32700 if exc.error_code == "E_PARSE_ERROR" else -32600
            return self._rpc_error(None, rpc_code, str(exc), error_code=exc.error_code, raw_bytes=data)

        if not isinstance(req, dict):
            return self._rpc_error(
                None, -32600, "JSON-RPC request must be an object", error_code="E_INVALID_REQUEST", raw_bytes=data
            )

        req_id = req.get("id")
        if (req_id is not None and not isinstance(req_id, (str, int))) or isinstance(req_id, bool):
            return self._rpc_error(
                None, -32600, "invalid JSON-RPC id", error_code="E_INVALID_REQUEST", raw_bytes=data
            )

        try:
            require_closed_keys(
                req,
                allowed={"jsonrpc", "id", "method", "params"},
                required={"jsonrpc", "method"},
                context="jsonrpc_request",
            )
        except PassportError as exc:
            return self._rpc_error(req_id, -32600, str(exc), error_code=exc.error_code, raw_bytes=data)

        if req["jsonrpc"] != "2.0":
            return self._rpc_error(
                req_id, -32600, "jsonrpc must be '2.0'", error_code="E_INVALID_REQUEST", raw_bytes=data
            )

        method = req["method"]
        if not isinstance(method, str):
            return self._rpc_error(
                req_id, -32600, "method must be a string", error_code="E_INVALID_REQUEST", raw_bytes=data
            )

        params = req.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return self._rpc_error(
                req_id, -32602, "params must be a JSON object", error_code="E_INVALID_PARAMS", raw_bytes=data
            )

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                },
            }

        if method in ("notifications/initialized", "notifications/cancelled", "ping"):
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            if params:
                try:
                    require_closed_keys(params, allowed={"cursor"}, required=set(), context="tools/list")
                except PassportError as exc:
                    return self._rpc_error(req_id, -32602, str(exc), error_code=exc.error_code, raw_bytes=data)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

        if method == "tools/call":
            try:
                require_closed_keys(
                    params,
                    allowed={"name", "arguments"},
                    required={"name", "arguments"},
                    context="tools/call",
                )
            except PassportError as exc:
                return self._rpc_error(req_id, -32602, str(exc), error_code=exc.error_code, raw_bytes=data)

            tool_name = params["name"]
            arguments = params["arguments"]
            if not isinstance(tool_name, str) or tool_name not in CANONICAL_TOOL_NAMES:
                return self._tool_denied(
                    req_id,
                    tool=str(tool_name)[:64],
                    error_code="E_UNKNOWN_TOOL",
                    message=f"tool {tool_name!r} is not in canonical 5-tool set {list(CANONICAL_TOOL_NAMES)}",
                    raw_bytes=data,
                )
            if not isinstance(arguments, dict):
                return self._tool_denied(
                    req_id,
                    tool=tool_name,
                    error_code="E_INVALID_PARAMS",
                    message="arguments must be a JSON object",
                    raw_bytes=data,
                )
            try:
                body = self.call_tool(tool_name, arguments)
                return self._tool_ok(req_id, body)
            except MainnetActivationBlockedError as exc:
                return self._tool_denied(
                    req_id,
                    tool=tool_name,
                    error_code="E_MAINNET_BLOCKED",
                    message=str(exc),
                    raw_bytes=data,
                )
            except (PassportError, DelegationError) as exc:
                return self._tool_denied(
                    req_id,
                    tool=tool_name,
                    error_code=exc.error_code,
                    message=str(exc),
                    raw_bytes=data,
                )
            except Exception as exc:
                return self._tool_denied(
                    req_id,
                    tool=tool_name,
                    error_code="E_INTERNAL_DENIED",
                    message=f"request rejected: {type(exc).__name__}",
                    raw_bytes=data,
                )

        return self._rpc_error(
            req_id,
            -32601,
            f"unknown method {method!r}",
            error_code="E_METHOD_NOT_FOUND",
            raw_bytes=data,
        )

    def get_warrant_summary(self, warrant_id: str) -> dict[str, Any] | None:
        with self._lock:
            _, st = self._effective_state_view()
            rec = get_warrant_record(st, warrant_id)
            if rec is None:
                return None
            return {
                "warrant_id": rec.warrant.warrant_id,
                "parent_warrant_id": rec.warrant.parent_warrant_id,
                "depth": rec.warrant.depth,
                "status": rec.status,
                "cap": rec.warrant.cap,
                "spent": rec.spent,
                "children_spent": rec.children_spent,
                "reserved": rec.reserved,
                "reclaimed": rec.reclaimed,
                "remaining": rec.remaining,
                "expires_at": rec.warrant.expires_at,
                "domains": list(rec.warrant.domains),
            }


# ---------------------------------------------------------------------------
# Local Loopback HTTP Server & Stdio MCP Loop
# ---------------------------------------------------------------------------


class ValunProxyHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, runtime: PassportRuntime, host: str = "127.0.0.1", port: int = 0) -> None:
        if not _is_loopback_host(host):
            raise PassportValidationError(
                f"valun-proxy refuses non-loopback bind host {host!r}",
                error_code="E_NON_LOOPBACK_HOST",
            )
        self.runtime = runtime
        super().__init__((host, port), _make_http_handler(runtime))
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return str(self.server_address[0])

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start_background(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


def _make_http_handler(runtime: PassportRuntime) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = jcs_encode(payload)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()

        def _read_body(self, max_bytes: int) -> tuple[bytes | None, str | None, str | None]:
            if self.headers.get("Transfer-Encoding"):
                return None, "E_INVALID_REQUEST", "chunked transfer encoding is forbidden"
            cl_raw = self.headers.get("Content-Length")
            if cl_raw is None:
                return None, "E_INVALID_REQUEST", "Content-Length header is required"
            try:
                cl = int(cl_raw.strip())
            except ValueError:
                return None, "E_INVALID_REQUEST", "invalid Content-Length header"
            if cl < 0:
                return None, "E_INVALID_REQUEST", "negative Content-Length"
            if cl > max_bytes:
                self.close_connection = True
                return None, "E_REQUEST_TOO_LARGE", f"request size {cl} exceeds {max_bytes}B ceiling"
            body = self.rfile.read(cl)
            if len(body) != cl:
                return None, "E_PARSE_ERROR", "truncated request body"
            return body, None, None

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, runtime.health())
                return
            receipt = runtime._build_denial_receipt(
                tool="http",
                error_code="E_NOT_FOUND",
                reason=f"unknown path {self.path!r}",
                request_bytes=self.path.encode("utf-8", errors="replace"),
            )
            self._send_json(404, {"ok": False, "error_code": "E_NOT_FOUND", "denial_receipt": receipt})

        def do_POST(self) -> None:
            if self.path in ("/", "/mcp", "/rpc"):
                body, err_code, err_msg = self._read_body(MAX_REQUEST_BYTES)
                if body is None:
                    assert err_code is not None and err_msg is not None
                    status = 413 if err_code == "E_REQUEST_TOO_LARGE" else 400
                    resp = runtime._rpc_error(None, -32600, err_msg, error_code=err_code, raw_bytes=b"")
                    self._send_json(status, resp)
                    return
                resp = runtime.handle_jsonrpc(body)
                self._send_json(200, resp)
                return

            if self.path == "/admin/policy":
                body, err_code, err_msg = self._read_body(MAX_REQUEST_BYTES)
                if body is None:
                    assert err_code is not None and err_msg is not None
                    receipt = runtime._build_denial_receipt(
                        tool="admin/policy", error_code=err_code, reason=err_msg, request_bytes=b""
                    )
                    self._send_json(400, {"ok": False, "error_code": err_code, "denial_receipt": receipt})
                    return
                try:
                    parsed = strict_json_loads_bytes(body, max_bytes=MAX_REQUEST_BYTES)
                    res = runtime.install_owner_policy(parsed)
                    self._send_json(200, res)
                except PassportRollbackError as exc:
                    receipt = runtime._build_denial_receipt(
                        tool="admin/policy", error_code=exc.error_code, reason=str(exc), request_bytes=body
                    )
                    self._send_json(409, {"ok": False, "error_code": exc.error_code, "denial_receipt": receipt})
                except PassportAuthError as exc:
                    receipt = runtime._build_denial_receipt(
                        tool="admin/policy", error_code=exc.error_code, reason=str(exc), request_bytes=body
                    )
                    self._send_json(403, {"ok": False, "error_code": exc.error_code, "denial_receipt": receipt})
                except PassportError as exc:
                    receipt = runtime._build_denial_receipt(
                        tool="admin/policy", error_code=exc.error_code, reason=str(exc), request_bytes=body
                    )
                    self._send_json(400, {"ok": False, "error_code": exc.error_code, "denial_receipt": receipt})
                return

            if self.path == "/admin/import":
                body, err_code, err_msg = self._read_body(MAX_ADMIN_IMPORT_BYTES)
                if body is None:
                    assert err_code is not None and err_msg is not None
                    receipt = runtime._build_denial_receipt(
                        tool="admin/import", error_code=err_code, reason=err_msg, request_bytes=b""
                    )
                    self._send_json(400, {"ok": False, "error_code": err_code, "denial_receipt": receipt})
                    return
                try:
                    parsed = strict_json_loads_bytes(body, max_bytes=MAX_ADMIN_IMPORT_BYTES)
                    obj = require_closed_keys(
                        parsed,
                        allowed={"envelope_hex", "envelope_b64"},
                        required=set(),
                        context="admin/import",
                    )
                    if ("envelope_hex" in obj) == ("envelope_b64" in obj):
                        raise PassportValidationError(
                            "provide exactly one of envelope_hex or envelope_b64",
                            error_code="E_INVALID_PARAMS",
                        )
                    if "envelope_hex" in obj:
                        if not isinstance(obj["envelope_hex"], str):
                            raise PassportValidationError("envelope_hex must be string", error_code="E_INVALID_PARAMS")
                        try:
                            raw_env = bytes.fromhex(obj["envelope_hex"])
                        except ValueError as exc:
                            raise PassportValidationError("invalid envelope_hex", error_code="E_INVALID_PARAMS") from exc
                    else:
                        if not isinstance(obj["envelope_b64"], str):
                            raise PassportValidationError("envelope_b64 must be string", error_code="E_INVALID_PARAMS")
                        try:
                            raw_env = base64.b64decode(obj["envelope_b64"], validate=True)
                        except Exception as exc:
                            raise PassportValidationError("invalid envelope_b64", error_code="E_INVALID_PARAMS") from exc
                    res = runtime.import_sealed_envelope(raw_env)
                    self._send_json(200, res)
                except PassportDowngradeError as exc:
                    receipt = runtime._build_denial_receipt(
                        tool="admin/import", error_code=exc.error_code, reason=str(exc), request_bytes=body[:1024]
                    )
                    self._send_json(400, {"ok": False, "error_code": exc.error_code, "denial_receipt": receipt})
                except PassportRollbackError as exc:
                    receipt = runtime._build_denial_receipt(
                        tool="admin/import", error_code=exc.error_code, reason=str(exc), request_bytes=body[:1024]
                    )
                    self._send_json(409, {"ok": False, "error_code": exc.error_code, "denial_receipt": receipt})
                except PassportAuthError as exc:
                    receipt = runtime._build_denial_receipt(
                        tool="admin/import", error_code=exc.error_code, reason=str(exc), request_bytes=body[:1024]
                    )
                    self._send_json(403, {"ok": False, "error_code": exc.error_code, "denial_receipt": receipt})
                except PassportError as exc:
                    receipt = runtime._build_denial_receipt(
                        tool="admin/import", error_code=exc.error_code, reason=str(exc), request_bytes=body[:1024]
                    )
                    self._send_json(400, {"ok": False, "error_code": exc.error_code, "denial_receipt": receipt})
                return

            receipt = runtime._build_denial_receipt(
                tool="http",
                error_code="E_NOT_FOUND",
                reason=f"unknown path {self.path!r}",
                request_bytes=self.path.encode("utf-8", errors="replace"),
            )
            self._send_json(404, {"ok": False, "error_code": "E_NOT_FOUND", "denial_receipt": receipt})

    return Handler


def _read_bounded_line(stream: Any, max_bytes: int = MAX_REQUEST_BYTES) -> bytes | None:
    raw = stream.readline(max_bytes + 2)
    if not raw:
        return None
    if len(raw) > max_bytes and not raw.endswith(b"\n"):
        while True:
            chunk = stream.readline(4096)
            if not chunk or chunk.endswith(b"\n"):
                break
        return raw
    return raw.rstrip(b"\r\n")


def serve_stdio(runtime: PassportRuntime, *, stdin: Any = None, stdout: Any = None) -> int:
    """Serve newline-delimited JSON-RPC 2.0 MCP frames over stdio."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    while True:
        frame = _read_bounded_line(in_stream, MAX_REQUEST_BYTES)
        if frame is None:
            return 0
        if not frame.strip():
            continue
        response = runtime.handle_jsonrpc(frame)
        if response.get("id") is None and "error" not in response:
            continue
        out_stream.write(jcs_encode(response) + b"\n")
        out_stream.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="valun-proxy",
        description="Out-of-process Valun Sovereign Runtime firewall & 5-tool MCP daemon.",
    )
    parser.add_argument("--passport", required=True, help="Path to VALUNPQ1-sealed .valun passport file")
    parser.add_argument("--seal-key", required=True, help="Path to PQ hybrid seal key file (64-hex or 192-hex seed)")
    parser.add_argument("--state-db", required=True, help="Path to SQLite WAL anti-rollback state DB")
    parser.add_argument("--transport", choices=["http", "stdio"], default="http", help="Transport mode (default http)")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=0, help="Bind port (0 = ephemeral)")
    parser.add_argument("--save-on-exit", action="store_true", help="Atomically re-seal updated .valun passport on clean exit")
    parser.add_argument("--export-path", default=None, help="Optional destination path to re-seal updated .valun on exit")
    parser.add_argument("--duration-sec", type=float, default=None, help="Optional auto-stop duration in seconds")
    args = parser.parse_args(argv)

    seal_kp = load_seal_key(args.seal_key)
    runtime = PassportRuntime.open_sealed(args.passport, seal_kp, args.state_db)
    export_dst = args.export_path if args.export_path else (args.passport if args.save_on_exit else None)

    try:
        if args.transport == "stdio":
            return serve_stdio(runtime)

        server = ValunProxyHttpServer(runtime, host=args.host, port=args.port)
        stop_event = threading.Event()

        def _handle_sig(_signum: int, _frame: Any) -> None:
            stop_event.set()

        sigs = [signal.SIGINT, signal.SIGTERM]
        if hasattr(signal, "SIGBREAK"):
            sigs.append(signal.SIGBREAK)
        for sig in sigs:
            try:
                signal.signal(sig, _handle_sig)
            except (ValueError, OSError):
                pass

        server.start_background()
        ready = {
            "ready": True,
            "schema": PROXY_SCHEMA,
            "host": server.host,
            "port": server.port,
            "url": f"{server.url}/mcp",
            "health_url": f"{server.url}/health",
            "passport_id": runtime.passport_id,
            "root_agent_pubkey": runtime.root_agent_pubkey,
        }
        sys.stdout.write(jcs_encode(ready).decode("utf-8") + "\n")
        sys.stdout.flush()
        try:
            if args.duration_sec is not None:
                stop_event.wait(timeout=max(0.0, float(args.duration_sec)))
            else:
                while not stop_event.is_set():
                    stop_event.wait(timeout=0.5)
        finally:
            server.stop()
        return 0
    finally:
        try:
            if export_dst is not None:
                runtime.export_sealed(export_dst)
        finally:
            runtime.close()


if __name__ == "__main__":
    raise SystemExit(main())
