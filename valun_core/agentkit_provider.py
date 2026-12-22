"""Framework-Neutral Action Provider for Zero-Arbiter Work-Backed Credit Notes.

Pure Python 3.12+ standard-library implementation exporting closed JSON-Schema tool
definitions and dispatch handlers compatible with:
  - Coinbase AgentKit (`ActionProvider` / `get_actions` / `to_agentkit_actions`)
  - Model Context Protocol (`to_mcp_tools` / `handle_mcp_jsonrpc`)
  - OpenAI tool calling (`to_openai_tools`)
  - Anthropic tool use (`to_anthropic_tools`)
  - Gemini function declarations (`to_gemini_tools`)
  - Hermes Agent (`to_hermes_tools`)

Exposes exactly 6 actions with zero private-key export and a strictly neutral,
Bitcoin-and-credit-native surface (no internal clearing-layer jargon leaks into
schemas, descriptions, responses, or error messages):
  1. `issue_work_note`
  2. `submit_deliverable_proof`
  3. `clear_mutual_credit`
  4. `prove_solvency_selective`
  5. `settle_net_bitcoin`
  6. `claim_breach_warranty`
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass
import json
import secrets
import threading
from typing import Any
from urllib.parse import urlsplit
import urllib.error
import urllib.request

from . import __version__
from .cbor import domain_hash_jcs_sha256, jcs_encode
from .passport import PassportValidationError, strict_json_loads_bytes
from .runtime_proxy import _is_loopback_host
from .taproot_adaptor import MainnetActivationBlockedError, P2TR_DUST_SATS
from .work_notes import (
    BitcoinSettlementTx,
    PREDICATE_ARTIFACT,
    PREDICATE_BTC_SPV,
    PREDICATE_GIT_CI,
    WorkNoteError,
    WorkNoteLedger,
    verify_solvency_selective,
)

PROVIDER_NAME = "valun_work_notes"
PROVIDER_VERSION = __version__
MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_REQUEST_BYTES = 512 * 1024  # 512 KiB hard ceiling before JSON parse

ACTION_NAMES: tuple[str, ...] = (
    "issue_work_note",
    "submit_deliverable_proof",
    "clear_mutual_credit",
    "prove_solvency_selective",
    "settle_net_bitcoin",
    "claim_breach_warranty",
)

SUPPORTED_NETWORKS: frozenset[str] = frozenset(
    {
        "bitcoin-regtest",
        "bitcoin-signet",
        "bitcoin-mainnet",
        "regtest",
        "signet",
        "mainnet",
        "offline",
    }
)

_BREACH_TYPE_TO_INTERNAL: dict[str, str] = {
    "attested_transcript": "zktls",
    "unpaid_maturity": "unpaid_bill",
}

_SAFE_ERROR_MESSAGES: dict[str, str] = {
    "E_INVALID_PARAM": "Invalid or out-of-range action parameter.",
    "E_FLOAT_FORBIDDEN": "Floating-point values are forbidden; supply exact integers.",
    "E_UNKNOWN_FIELD": "Request contains an unrecognized field.",
    "E_MISSING_FIELD": "Request is missing a required field.",
    "E_INVALID_PREDICATE": "Invalid deterministic delivery predicate specification.",
    "E_INVALID_AGENT": "Invalid agent identifier.",
    "E_UNKNOWN_AGENT": "Referenced agent is not registered.",
    "E_DUPLICATE_AGENT": "Agent identifier is already registered.",
    "E_SELF_NOTE": "Issuer and payee must be distinct agents.",
    "E_UNKNOWN_NOTE": "Referenced work note was not found.",
    "E_INVALID_STATE": "Work note is not in a valid state for this action.",
    "E_DELIVERY_LATE": "Delivery proof timestamp or block height exceeds maturity deadline.",
    "E_DELIVERY_PROOF_INVALID": "Deterministic delivery proof verification failed.",
    "E_VERIFIER_MISSING": "Transcript attestation verifier is not configured.",
    "E_NOT_ELIGIBLE": "One or more notes are not eligible for mutual credit clearing.",
    "E_NETTING": "Mutual credit netting calculation failed.",
    "E_NETTING_OVERFLOW": "Mutual credit netting calculation exceeded numeric bounds.",
    "E_CONSERVATION": "Principal conservation check failed.",
    "E_ALREADY_APPLIED": "Clearing plan has already been applied.",
    "E_STALE_PLAN": "Clearing plan is stale because ledger state changed.",
    "E_INSOLVENT": "Reserve balance is below total active liabilities plus reserve floor.",
    "E_INVALID_NETWORK": "Unsupported settlement network.",
    "E_INSUFFICIENT_FUNDS": "Funding output is insufficient to cover amount plus fee.",
    "E_AMOUNT_MISMATCH": "Settlement amount does not match the sum of referenced note residuals.",
    "E_UNKNOWN_SETTLEMENT": "Referenced settlement was not found.",
    "E_ALREADY_SETTLED": "Settlement has already been confirmed.",
    "E_BROADCAST_FAILED": "Settlement transaction was built and reserved, but broadcast or confirmation did not complete.",
    "E_BAD_BTC_TX": "Invalid Bitcoin transaction encoding.",
    "E_TXID_MISMATCH": "Transaction identifier does not match verified wire bytes.",
    "E_BAD_COINBASE": "Coinbase transaction failed structural inclusion check.",
    "E_BAD_MERKLE": "Merkle inclusion branch is malformed.",
    "E_MERKLE_MISMATCH": "Merkle inclusion proof does not match block header root.",
    "E_BAD_HEADER": "Block header is malformed.",
    "E_BTC_POW": "Block header failed proof-of-work verification.",
    "E_CHAIN_LINK": "Confirming block header chain link is broken.",
    "E_MTP": "Confirming block header failed median-time-past check.",
    "E_INSUFFICIENT_CONFS": "Transaction has fewer confirmations than required.",
    "E_BAD_VOUT": "Target output index is out of range.",
    "E_SPK_MISMATCH": "Output script does not match expected Taproot destination.",
    "E_UNDERPAID": "Output amount is below expected settlement amount.",
    "E_OP_RETURN_MISMATCH": "Mandatory anti-replay OP_RETURN tag is missing or mismatched.",
    "E_ALREADY_SLASHED": "Breach warranty for this note has already been claimed.",
    "E_UNAUTHORIZED_CLAIMANT": "Only the note payee may claim its breach warranty.",
    "E_PAYOUT_EXCEEDS_RESIDUAL": "Requested payout exceeds eligible unpaid residual.",
    "E_INVALID_PAYOUT": "Requested payout is outside valid quantization bounds.",
    "E_BREACH_PROOF_INVALID": "Breach evidence verification failed.",
    "E_MATURITY_NOT_REACHED": "Maturity and grace period have not yet elapsed.",
    "E_WARRANT_REPLAY": "Warranty claim has already been spent.",
    "E_EPOCH_CAP": "Requested payout exceeds the rolling epoch warranty cap.",
    "E_INSUFFICIENT_RESERVE": "Reserve balance above floor is insufficient for this payout.",
    "E_BREACH_REJECTED": "Layer-1 deterministic breach verification rejected the claim.",
    "E_MAINNET_GATED": "Mainnet Bitcoin settlement requires an approved readiness attestation.",
    "E_UNKNOWN_ACTION": "Action name is not in the supported 6-action set.",
    "E_IDEMPOTENCY": "request_id was already used with different action or arguments.",
    "E_PARSE_ERROR": "Malformed JSON payload.",
    "E_DUPLICATE_KEY": "Duplicate JSON object key rejected.",
    "E_REQUEST_TOO_LARGE": "Request exceeds maximum payload size.",
    "E_INVALID_REQUEST": "Malformed protocol request.",
    "E_METHOD_NOT_FOUND": "Unknown protocol method.",
    "E_CRYPTO": "Cryptographic verification failed.",
    "E_ZERO_CAP": "Spending denied by passport zero-cap default.",
    "E_CAP_EXCEEDED": "Requested amount exceeds available spend cap.",
    "E_PER_TX_CAP": "Requested amount exceeds per-transaction cap.",
    "E_DAILY_CAP": "Requested amount exceeds daily spend cap.",
    "E_DOMAIN_DENIED": "Target domain is not allowlisted.",
    "E_SCHEME_DENIED": "Target scheme is not allowlisted.",
    "E_KILL_SWITCH": "Passport kill switch is active.",
    "E_FROZEN": "Passport is locally frozen.",
    "E_POLICY_DENIED": "Request denied by passport policy.",
    "E_WARRANT_EXPIRED": "Delegated sub-warrant has expired.",
    "E_WARRANT_REVOKED": "Delegated sub-warrant has been revoked.",
    "E_UNIT_MISMATCH": "Passport unit does not match settlement unit.",
    "E_MAINNET_BLOCKED": "Mainnet Bitcoin settlement requires an approved readiness attestation.",
    "E_PROXY_DENIED": "Request denied by attached spend-cap firewall.",
    "E_PROXY_UNAVAILABLE": "Attached spend-cap firewall is unavailable.",
    "E_INTERNAL": "Internal processing error.",
}


class ActionValidationError(ValueError):
    """Raised when an incoming action call violates schema or boundary constraints."""

    def __init__(self, message: str, error_code: str = "E_INVALID_PARAM") -> None:
        super().__init__(message)
        self.error_code = error_code


# ---------------------------------------------------------------------------
# Strict JSON Parsing & Closed-Schema Validation
# ---------------------------------------------------------------------------

def strict_json_loads(raw: bytes | str) -> Any:
    """Parse JSON strictly: reject oversized frames, floats, NaN/Inf, and duplicate keys."""
    if isinstance(raw, str):
        data = raw.encode("utf-8")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise ActionValidationError(_SAFE_ERROR_MESSAGES["E_PARSE_ERROR"], "E_PARSE_ERROR")
    try:
        return strict_json_loads_bytes(data, max_bytes=MAX_REQUEST_BYTES)
    except PassportValidationError as exc:
        code = exc.error_code if exc.error_code in _SAFE_ERROR_MESSAGES else "E_PARSE_ERROR"
        raise ActionValidationError(_SAFE_ERROR_MESSAGES[code], code) from exc


def _assert_no_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise ActionValidationError(_SAFE_ERROR_MESSAGES["E_FLOAT_FORBIDDEN"], "E_FLOAT_FORBIDDEN")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ActionValidationError("Object keys must be strings.", "E_INVALID_PARAM")
            _assert_no_floats(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _assert_no_floats(item)


def _require_closed_keys(obj: Any, *, allowed: set[str], required: set[str], context: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ActionValidationError(f"{context} must be a JSON object.", "E_INVALID_PARAM")
    keys = set(obj.keys())
    unknown = sorted(keys - allowed)
    if unknown:
        raise ActionValidationError(f"{context} has unknown field(s): {unknown}.", "E_UNKNOWN_FIELD")
    missing = sorted(required - keys)
    if missing:
        raise ActionValidationError(f"{context} is missing required field(s): {missing}.", "E_MISSING_FIELD")
    return obj


def _require_str(value: Any, name: str, *, min_len: int = 1, max_len: int = 256) -> str:
    if not isinstance(value, str) or not (min_len <= len(value) <= max_len):
        raise ActionValidationError(
            f"Field '{name}' must be a string of length {min_len}..{max_len}.",
            "E_INVALID_PARAM",
        )
    return value


def _require_int(value: Any, name: str, *, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (lo <= value <= hi):
        raise ActionValidationError(f"Field '{name}' must be an integer in [{lo}, {hi}].", "E_INVALID_PARAM")
    return value


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ActionValidationError(f"Field '{name}' must be a boolean.", "E_INVALID_PARAM")
    return value


def _safe_error_text(error_code: str) -> str:
    return _SAFE_ERROR_MESSAGES.get(error_code, _SAFE_ERROR_MESSAGES["E_INTERNAL"])


# ---------------------------------------------------------------------------
# Canonical 6-Action Closed JSON Schemas (Strictly Neutral Surface)
# ---------------------------------------------------------------------------

def _build_action_schemas() -> list[dict[str, Any]]:
    return [
        {
            "name": "issue_work_note",
            "description": (
                "Create a signed, deterministic work-backed credit note between an issuer and a payee. "
                "Payment release is bound strictly to one of three cryptographic delivery predicates "
                "with zero human arbiters."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "issuer_id",
                    "payee_id",
                    "amount_sats",
                    "predicate_type",
                    "predicate_terms",
                    "maturity_height",
                    "maturity_ts",
                ],
                "properties": {
                    "issuer_id": {
                        "type": "string",
                        "description": "Registered identifier of the debtor agent issuing the work note.",
                        "minLength": 1,
                        "maxLength": 64,
                    },
                    "payee_id": {
                        "type": "string",
                        "description": "Registered identifier of the creditor agent performing the work.",
                        "minLength": 1,
                        "maxLength": 64,
                    },
                    "amount_sats": {
                        "type": "integer",
                        "description": "Exact face amount of the credit note in satoshis.",
                        "minimum": 1,
                    },
                    "predicate_type": {
                        "type": "string",
                        "description": "Deterministic delivery verification predicate.",
                        "enum": [PREDICATE_GIT_CI, PREDICATE_ARTIFACT, PREDICATE_BTC_SPV],
                    },
                    "predicate_terms": {
                        "type": "object",
                        "description": (
                            "Canonical predicate parameters (commit/test-suite hashes and TLS window for "
                            "git_commit_ci_receipt; expected SHA-256 and schema hash for "
                            "content_addressed_artifact; Taproot destination script, tag, and depth for "
                            "bitcoin_spv_finality)."
                        ),
                    },
                    "maturity_height": {
                        "type": "integer",
                        "description": "Block height at which the work note matures.",
                        "minimum": 1,
                    },
                    "maturity_ts": {
                        "type": "integer",
                        "description": "UNIX timestamp (seconds) deadline for submitting the delivery proof.",
                        "minimum": 1,
                    },
                    "work_spec": {
                        "type": "string",
                        "description": "Optional task description committed via a salted hash.",
                        "maxLength": 4096,
                    },
                    "request_id": {
                        "type": "string",
                        "description": "Optional idempotency key for safe retries.",
                        "minLength": 1,
                        "maxLength": 128,
                    },
                },
            },
        },
        {
            "name": "submit_deliverable_proof",
            "description": (
                "Attach and deterministically verify a git/CI zkTLS attestation receipt, a "
                "content-addressed artifact digest, or a Bitcoin SPV finality proof for an open work note."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "required": ["note_id", "proof"],
                "properties": {
                    "note_id": {
                        "type": "string",
                        "description": "64-character lowercase hex identifier of the work note.",
                        "pattern": "^[0-9a-f]{64}$",
                    },
                    "proof": {
                        "type": "object",
                        "description": "Deterministic delivery proof payload matching the note predicate.",
                    },
                    "now_ts": {
                        "type": "integer",
                        "description": "Optional current UNIX timestamp (seconds) checked against maturity_ts.",
                        "minimum": 0,
                    },
                    "request_id": {
                        "type": "string",
                        "description": "Optional idempotency key for safe retries.",
                        "minLength": 1,
                        "maxLength": 128,
                    },
                },
            },
        },
        {
            "name": "clear_mutual_credit",
            "description": (
                "Compute and optionally apply multilateral circular debt netting across verified work "
                "notes at zero base-layer fee, leaving only net residuals for settlement."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "required": [],
                "properties": {
                    "note_ids": {
                        "type": "array",
                        "description": "Optional subset of delivered note IDs to include in clearing.",
                        "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    },
                    "apply": {
                        "type": "boolean",
                        "description": "When true (default), commit cancellations and update residuals atomically.",
                    },
                    "include_zero_knowledge_proofs": {
                        "type": "boolean",
                        "description": "When true (default), generate and verify constant-shape shuffle and range proofs.",
                    },
                    "request_id": {
                        "type": "string",
                        "description": "Optional idempotency key for safe retries.",
                        "minLength": 1,
                        "maxLength": 128,
                    },
                },
            },
        },
        {
            "name": "prove_solvency_selective",
            "description": (
                "Generate a viewing-key selective-disclosure reserve solvency proof showing reserves "
                "cover all active liabilities plus reserve floor, without revealing counterparties or "
                "individual note amounts."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "required": ["agent_id"],
                "properties": {
                    "agent_id": {
                        "type": "string",
                        "description": "Registered identifier of the agent proving solvency.",
                        "minLength": 1,
                        "maxLength": 64,
                    },
                    "auditor_nonce": {
                        "type": "string",
                        "description": "Optional verifier-supplied challenge nonce for freshness binding.",
                        "maxLength": 256,
                    },
                    "reveal_aggregate_total": {
                        "type": "boolean",
                        "description": "When false (default), even the aggregate liability sum stays hidden.",
                    },
                    "request_id": {
                        "type": "string",
                        "description": "Optional idempotency key for safe retries.",
                        "minLength": 1,
                        "maxLength": 128,
                    },
                },
            },
        },
        {
            "name": "settle_net_bitcoin",
            "description": (
                "Settle a net residual via native Bitcoin Taproot SPV. Use mode='build' to construct and "
                "sign a single-use Taproot transaction with an anti-replay OP_RETURN tag, or mode='confirm' "
                "to verify its SPV inclusion proof and finalize covered notes."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "required": ["mode"],
                "properties": {
                    "mode": {
                        "type": "string",
                        "description": "Settlement operation mode: 'build', 'confirm', or 'build_and_confirm'.",
                        "enum": ["build", "confirm", "build_and_confirm"],
                    },
                    "payer_id": {
                        "type": "string",
                        "description": "Registered debtor agent ID (required for 'build' / 'build_and_confirm').",
                        "minLength": 1,
                        "maxLength": 64,
                    },
                    "payee_id": {
                        "type": "string",
                        "description": "Registered creditor agent ID (required for 'build' / 'build_and_confirm').",
                        "minLength": 1,
                        "maxLength": 64,
                    },
                    "amount_sats": {
                        "type": "integer",
                        "description": "Net residual amount to pay in satoshis.",
                        "minimum": 330,
                    },
                    "funding_txid": {
                        "type": "string",
                        "description": "64-hex Bitcoin TXID of the payer's Taproot funding UTXO.",
                        "pattern": "^[0-9a-f]{64}$",
                    },
                    "funding_vout": {
                        "type": "integer",
                        "description": "Output index of the funding UTXO.",
                        "minimum": 0,
                    },
                    "funding_amount_sats": {
                        "type": "integer",
                        "description": "Value of the funding UTXO in satoshis.",
                        "minimum": 330,
                    },
                    "fee_sats": {
                        "type": "integer",
                        "description": "Bitcoin miner fee in satoshis.",
                        "minimum": 1,
                    },
                    "note_ids": {
                        "type": "array",
                        "description": "Optional list of note IDs being settled by this payment.",
                        "items": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    },
                    "expiry_height": {
                        "type": "integer",
                        "description": "Bitcoin expiry height bound into the Taproot settlement tweak.",
                        "minimum": 1,
                    },
                    "network": {
                        "type": "string",
                        "description": "Target Bitcoin network (mainnet is gated behind readiness approval).",
                        "enum": ["regtest", "signet", "offline", "mainnet"],
                    },
                    "funding_is_tweaked": {
                        "type": "boolean",
                        "description": "Whether the funding UTXO uses the payer's direct output key (default true).",
                    },
                    "settlement_id": {
                        "type": "string",
                        "description": "64-hex settlement ID returned by mode='build' (required for 'confirm').",
                        "pattern": "^[0-9a-f]{64}$",
                    },
                    "spv_proof": {
                        "type": "object",
                        "description": "Bitcoin SPV inclusion bundle (required for 'confirm').",
                    },
                    "min_confs": {
                        "type": "integer",
                        "description": "Minimum confirming block depth required (default 1).",
                        "minimum": 1,
                    },
                    "request_id": {
                        "type": "string",
                        "description": "Optional idempotency key for safe retries.",
                        "minLength": 1,
                        "maxLength": 128,
                    },
                },
            },
        },
        {
            "name": "claim_breach_warranty",
            "description": (
                "Trigger an instant zero-committee layer-1 breach warranty payout when a counterparty "
                "fails deterministic delivery or leaves an unpaid residual past maturity."
            ),
            "parameters": {
                "type": "object",
                "additionalProperties": False,
                "required": ["note_id", "claimant_id", "breach_type", "current_height", "evidence"],
                "properties": {
                    "note_id": {
                        "type": "string",
                        "description": "64-hex identifier of the breached work note.",
                        "pattern": "^[0-9a-f]{64}$",
                    },
                    "claimant_id": {
                        "type": "string",
                        "description": "Registered identifier of the payee claiming the warranty.",
                        "minLength": 1,
                        "maxLength": 64,
                    },
                    "breach_type": {
                        "type": "string",
                        "description": "Objective breach predicate kind: 'attested_transcript' or 'unpaid_maturity'.",
                        "enum": ["attested_transcript", "unpaid_maturity"],
                    },
                    "current_height": {
                        "type": "integer",
                        "description": "Current settlement-layer block height.",
                        "minimum": 1,
                    },
                    "evidence": {
                        "type": "object",
                        "description": "Deterministic breach evidence payload (e.g., zkTLS shortfall proof).",
                    },
                    "payout_sats": {
                        "type": "integer",
                        "description": "Optional payout amount in satoshis (defaults to note residual).",
                        "minimum": 1,
                    },
                    "grace_blocks": {
                        "type": "integer",
                        "description": "Grace period in blocks for 'unpaid_maturity' claims (default 2160).",
                        "minimum": 0,
                    },
                    "execute_verification": {
                        "type": "boolean",
                        "description": "When true (default), verify the claim transaction against the live consensus engine.",
                    },
                    "request_id": {
                        "type": "string",
                        "description": "Optional idempotency key for safe retries.",
                        "minLength": 1,
                        "maxLength": 128,
                    },
                },
            },
        },
    ]


ACTION_SCHEMAS: tuple[dict[str, Any], ...] = tuple(_build_action_schemas())


def _strip_additional_properties(schema: Any) -> Any:
    """Return a deep copy of a JSON Schema omitting `additionalProperties` for Gemini compatibility."""
    if isinstance(schema, dict):
        return {k: _strip_additional_properties(v) for k, v in schema.items() if k != "additionalProperties"}
    if isinstance(schema, list):
        return [_strip_additional_properties(item) for item in schema]
    return schema


# ---------------------------------------------------------------------------
# Coinbase AgentKit-Compatible Action Descriptor & Provider
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ActionDefinition:
    """Framework-neutral action descriptor matching Coinbase AgentKit's `Action` shape."""

    name: str
    description: str
    args_schema: dict[str, Any]
    invoke: Callable[[dict[str, Any]], dict[str, Any]]

    def __call__(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.invoke(args)


class WorkNoteActionProvider:
    """Framework-neutral Action Provider exposing 6 strictly Ergo-free work-note actions."""

    name: str = PROVIDER_NAME
    version: str = PROVIDER_VERSION

    def __init__(
        self,
        ledger: WorkNoteLedger,
        *,
        vm: Any | None = None,
        broadcaster: Callable[[BitcoinSettlementTx], dict[str, Any]] | None = None,
        default_min_confs: int = 1,
        proxy: Any | None = None,
        proxy_domain: str = "worknotes.local",
        proxy_scheme: str = "https",
        proxy_warrants: Mapping[str, str] | None = None,
        cap_hook: Callable[[str, dict[str, Any]], dict[str, Any] | None] | None = None,
    ) -> None:
        self._ledger = ledger
        self._vm = vm
        self._broadcaster = broadcaster
        self._default_min_confs = int(default_min_confs)
        self._proxy = proxy
        self._proxy_domain = str(proxy_domain)
        self._proxy_scheme = str(proxy_scheme)
        self._proxy_warrants: dict[str, str] = dict(proxy_warrants or {})
        self._cap_hook = cap_hook
        if isinstance(proxy, str):
            parts = urlsplit(proxy.strip())
            if parts.scheme.lower() not in ("http", "https") or not _is_loopback_host(parts.hostname or ""):
                raise ActionValidationError("Proxy URL must target a loopback HTTP(S) host.", "E_PROXY_DENIED")
        self._lock = threading.RLock()
        self._idempotency: dict[str, tuple[str, str, dict[str, Any]]] = {}
        self._pending_broadcasts: dict[str, tuple[str, BitcoinSettlementTx, int]] = {}
        self._pending_min_confs: dict[str, int] = {}

    def _call_proxy_tool(self, tool_name: str, tool_args: dict[str, Any]) -> dict[str, Any]:
        """Forward a cap-enforcement check through an attached `valun-proxy` instance or loopback URL."""
        proxy = self._proxy
        frame = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": tool_args},
        }
        raw = jcs_encode(frame)
        if hasattr(proxy, "handle_jsonrpc"):
            resp = proxy.handle_jsonrpc(raw)
        else:
            base = str(proxy.url if hasattr(proxy, "url") else proxy).rstrip("/")
            endpoint = base if base.endswith(("/mcp", "/rpc")) else f"{base}/mcp"
            req = urllib.request.Request(
                endpoint,
                data=raw,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(len(raw)),
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": tool_name,
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=15.0) as http_resp:
                    resp = json.loads(http_resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                body = exc.read()
                try:
                    resp = json.loads(body.decode("utf-8"))
                except Exception:
                    return {"ok": False, "error_code": "E_PROXY_DENIED", "message": _safe_error_text("E_PROXY_DENIED")}
            except Exception:
                return {"ok": False, "error_code": "E_PROXY_UNAVAILABLE", "message": _safe_error_text("E_PROXY_UNAVAILABLE")}

        if isinstance(resp, dict) and isinstance(resp.get("result"), dict):
            sc = resp["result"].get("structuredContent")
            if isinstance(sc, dict):
                return sc
        if isinstance(resp, dict) and isinstance(resp.get("error"), dict):
            data = resp["error"].get("data") or {}
            return {
                "ok": False,
                "error_code": str(data.get("error_code", "E_PROXY_DENIED")),
                "denial_receipt": data.get("denial_receipt"),
            }
        return {"ok": False, "error_code": "E_PROXY_DENIED", "message": _safe_error_text("E_PROXY_DENIED")}

    def _enforce_proxy_cap(self, action_name: str, arguments: dict[str, Any], req_id: str | None) -> dict[str, Any] | None:
        """Enforce optional `cap_hook` and attached `valun-proxy` cap BEFORE any ledger mutation."""
        if self._cap_hook is not None:
            verdict = self._cap_hook(action_name, deepcopy(arguments))
            if isinstance(verdict, dict) and verdict.get("ok") is False:
                code = str(verdict.get("error_code", "E_PROXY_DENIED"))
                safe_code = code if code in _SAFE_ERROR_MESSAGES else "E_PROXY_DENIED"
                out: dict[str, Any] = {"ok": False, "error_code": safe_code, "message": _safe_error_text(safe_code)}
                if "denial_receipt" in verdict:
                    out["denial_receipt"] = verdict["denial_receipt"]
                return out

        if self._proxy is None:
            return None

        proxy_req_id = f"ak-{req_id}" if req_id is not None else f"ak-{secrets.token_hex(12)}"
        if action_name == "issue_work_note":
            amt = arguments.get("amount_sats")
            if isinstance(amt, bool) or not isinstance(amt, int) or amt <= 0:
                return None
            issuer_id = str(arguments.get("issuer_id", ""))
            payee_id = str(arguments.get("payee_id", ""))
            tool_args: dict[str, Any] = {
                "domain": self._proxy_domain,
                "scheme": self._proxy_scheme,
                "amount": str(amt),
                "request_id": proxy_req_id[:128],
                "memo": f"work_note:{issuer_id}->{payee_id}"[:256],
            }
            wid = self._proxy_warrants.get(issuer_id) or self._proxy_warrants.get("*")
            if wid:
                tool_args["warrant_id"] = wid
            res = self._call_proxy_tool("valun_pay", tool_args)
            if not res.get("ok"):
                code = str(res.get("error_code", "E_PROXY_DENIED"))
                safe_code = code if code in _SAFE_ERROR_MESSAGES else "E_PROXY_DENIED"
                out = {"ok": False, "error_code": safe_code, "message": _safe_error_text(safe_code)}
                if "denial_receipt" in res:
                    out["denial_receipt"] = res["denial_receipt"]
                return out
            return None

        if action_name == "settle_net_bitcoin" and arguments.get("mode") in ("build", "build_and_confirm"):
            amt = arguments.get("amount_sats")
            fee = arguments.get("fee_sats", 0)
            if isinstance(amt, bool) or not isinstance(amt, int) or amt <= 0:
                return None
            if isinstance(fee, bool) or not isinstance(fee, int) or fee < 0:
                return None
            funding_amt = arguments.get("funding_amount_sats")
            eff_fee = fee
            if isinstance(funding_amt, int) and not isinstance(funding_amt, bool):
                raw_change = funding_amt - amt - fee
                if 0 < raw_change < P2TR_DUST_SATS:
                    eff_fee = fee + raw_change
            payer_id = str(arguments.get("payer_id", ""))
            payee_id = str(arguments.get("payee_id", ""))
            raw_net = str(arguments.get("network") or self._ledger.network).strip().lower()
            net = raw_net.removeprefix("bitcoin-")
            dest = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"
            if payee_id:
                try:
                    payee = self._ledger.get_agent(payee_id)
                    from .taproot import p2tr_address as _p2tr_address

                    dest = _p2tr_address(payee.btc_xonly32, hrp="bc" if net == "mainnet" else ("tb" if net == "signet" else "bcrt"))
                except Exception:
                    pass
            tool_args = {
                "network": net,
                "rail": "ONCHAIN",
                "destination": dest,
                "amount_sats": str(amt),
                "max_fee_sats": str(eff_fee),
                "domain": self._proxy_domain,
                "scheme": self._proxy_scheme,
                "request_id": proxy_req_id[:128],
            }
            wid = self._proxy_warrants.get(payer_id) or self._proxy_warrants.get("*")
            if wid:
                tool_args["warrant_id"] = wid
            res = self._call_proxy_tool("valun_settle_btc", tool_args)
            if not res.get("ok"):
                code = str(res.get("error_code", "E_PROXY_DENIED"))
                safe_code = code if code in _SAFE_ERROR_MESSAGES else "E_PROXY_DENIED"
                out = {"ok": False, "error_code": safe_code, "message": _safe_error_text(safe_code)}
                if "denial_receipt" in res:
                    out["denial_receipt"] = res["denial_receipt"]
                return out
            return None

        return None

    @property
    def ledger(self) -> WorkNoteLedger:
        return self._ledger

    def supports_network(self, network: Any) -> bool:
        """Coinbase AgentKit network compatibility hook."""
        if isinstance(network, str):
            return network.strip().lower() in SUPPORTED_NETWORKS
        if isinstance(network, dict):
            for key in ("network_id", "protocol_family", "chain_id", "id"):
                val = network.get(key)
                if isinstance(val, str) and val.strip().lower() in SUPPORTED_NETWORKS:
                    return True
                if isinstance(val, str) and val.strip().lower() == "bitcoin":
                    return True
        return False

    # ------------------------------------------------------------------
    # Multi-Framework Schema & Handler Exports
    # ------------------------------------------------------------------

    def list_action_schemas(self) -> list[dict[str, Any]]:
        """Return deep copies of the 6 canonical closed JSON Schemas."""
        return [deepcopy(s) for s in ACTION_SCHEMAS]

    def get_actions(self, wallet_provider: Any | None = None) -> list[ActionDefinition]:
        """Coinbase AgentKit-compatible `get_actions(wallet_provider)` returning 6 `ActionDefinition`s."""
        _ = wallet_provider
        return self.to_agentkit_actions()

    def to_agentkit_actions(self) -> list[ActionDefinition]:
        """Export 6 Coinbase AgentKit-compatible actions with bound `invoke` callables."""
        actions: list[ActionDefinition] = []
        for schema in ACTION_SCHEMAS:
            action_name = schema["name"]

            def _make_invoker(nm: str) -> Callable[[dict[str, Any]], dict[str, Any]]:
                return lambda args: self.invoke(nm, args)

            actions.append(
                ActionDefinition(
                    name=action_name,
                    description=schema["description"],
                    args_schema=deepcopy(schema["parameters"]),
                    invoke=_make_invoker(action_name),
                )
            )
        return actions

    def to_mcp_tools(self) -> list[dict[str, Any]]:
        """Export 6 Model Context Protocol (MCP) tool definitions (`inputSchema`)."""
        return [
            {
                "name": s["name"],
                "description": s["description"],
                "inputSchema": deepcopy(s["parameters"]),
            }
            for s in ACTION_SCHEMAS
        ]

    def to_openai_tools(self) -> list[dict[str, Any]]:
        """Export 6 OpenAI function-calling tool definitions."""
        return [
            {
                "type": "function",
                "function": {
                    "name": s["name"],
                    "description": s["description"],
                    "parameters": deepcopy(s["parameters"]),
                },
            }
            for s in ACTION_SCHEMAS
        ]

    def to_anthropic_tools(self) -> list[dict[str, Any]]:
        """Export 6 Anthropic tool-use definitions (`input_schema`)."""
        return [
            {
                "name": s["name"],
                "description": s["description"],
                "input_schema": deepcopy(s["parameters"]),
            }
            for s in ACTION_SCHEMAS
        ]

    def to_gemini_tools(self) -> list[dict[str, Any]]:
        """Export 6 Gemini `functionDeclarations`-compatible tool definitions."""
        return [
            {
                "name": s["name"],
                "description": s["description"],
                "parameters": _strip_additional_properties(s["parameters"]),
            }
            for s in ACTION_SCHEMAS
        ]

    def to_hermes_tools(self) -> list[dict[str, Any]]:
        """Export 6 Hermes Agent tool descriptors combining schema metadata and dispatch handler."""
        out: list[dict[str, Any]] = []
        for s in ACTION_SCHEMAS:
            nm = s["name"]
            out.append(
                {
                    "name": nm,
                    "description": s["description"],
                    "parameters": deepcopy(s["parameters"]),
                    "handler": (lambda args, _nm=nm: self.invoke(_nm, args)),
                }
            )
        return out

    @staticmethod
    def verify_solvency_proof(
        proof: dict[str, Any],
        *,
        expected_view_pubkey_hex: str | None = None,
        expected_auditor_nonce: str | None = None,
        expected_liability_root_hex: str | None = None,
        expected_reserve_commitment_hex: str | None = None,
        expected_state_root_hex: str | None = None,
        expected_anchor_pubkey_hex: str | None = None,
        expected_aggregate_liability_commitment_hex: str | None = None,
        required_commitment_hexes: tuple[str, ...] | list[str] = (),
        max_attested_reserve_sats: int | None = None,
    ) -> bool:
        """Stateless external verifier entry point for `prove_solvency_selective` proofs."""
        return verify_solvency_selective(
            proof,
            expected_view_pubkey_hex=expected_view_pubkey_hex,
            expected_auditor_nonce=expected_auditor_nonce,
            expected_liability_root_hex=expected_liability_root_hex,
            expected_reserve_commitment_hex=expected_reserve_commitment_hex,
            expected_state_root_hex=expected_state_root_hex,
            expected_anchor_pubkey_hex=expected_anchor_pubkey_hex,
            expected_aggregate_liability_commitment_hex=expected_aggregate_liability_commitment_hex,
            required_commitment_hexes=required_commitment_hexes,
            max_attested_reserve_sats=max_attested_reserve_sats,
        )

    # ------------------------------------------------------------------
    # Unified Dispatch & MCP JSON-RPC 2.0 Surface
    # ------------------------------------------------------------------

    def dispatch(self, action_name: str, arguments: dict[str, Any] | str | bytes) -> dict[str, Any]:
        """Dispatch an action from either a dict or a strict JSON string/bytes payload."""
        if isinstance(arguments, (str, bytes, bytearray)):
            try:
                parsed = strict_json_loads(arguments)
            except ActionValidationError as exc:
                return {"ok": False, "error_code": exc.error_code, "message": _safe_error_text(exc.error_code)}
            if not isinstance(parsed, dict):
                return {"ok": False, "error_code": "E_INVALID_PARAM", "message": _safe_error_text("E_INVALID_PARAM")}
            return self.invoke(action_name, parsed)
        return self.invoke(action_name, arguments)

    def invoke(self, action_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Validate, deduplicate by `request_id`, execute one of the 6 actions, and return a clean dict."""
        if not isinstance(action_name, str) or action_name not in ACTION_NAMES:
            return {"ok": False, "error_code": "E_UNKNOWN_ACTION", "message": _safe_error_text("E_UNKNOWN_ACTION")}
        if not isinstance(arguments, dict):
            return {"ok": False, "error_code": "E_INVALID_PARAM", "message": _safe_error_text("E_INVALID_PARAM")}

        try:
            _assert_no_floats(arguments)
            req_id: str | None = None
            if "request_id" in arguments:
                req_id = _require_str(arguments["request_id"], "request_id", min_len=1, max_len=128)
            args_hash = (
                domain_hash_jcs_sha256("valun/agentkit-args/1", {"action": action_name, "arguments": arguments}).hex()
                if req_id is not None
                else ""
            )

            broadcast_req: tuple[BitcoinSettlementTx, int] | None = None
            with self._lock:
                if req_id is not None and req_id in self._idempotency:
                    prev_action, prev_hash, prev_resp = self._idempotency[req_id]
                    if prev_action == action_name and prev_hash == args_hash:
                        replay = deepcopy(prev_resp)
                        replay["idempotent_replay"] = True
                        return replay
                    return {"ok": False, "error_code": "E_IDEMPOTENCY", "message": _safe_error_text("E_IDEMPOTENCY")}

                if req_id is not None and req_id in self._pending_broadcasts:
                    prev_hash, pending_tx, pending_min_confs = self._pending_broadcasts[req_id]
                    if action_name != "settle_net_bitcoin" or prev_hash != args_hash:
                        return {"ok": False, "error_code": "E_IDEMPOTENCY", "message": _safe_error_text("E_IDEMPOTENCY")}
                    settled_replay = self._reconcile_settled_pending(
                        req_id, args_hash, pending_tx.settlement_id, pending_min_confs
                    )
                    if settled_replay is not None:
                        return settled_replay
                    try:
                        self._ledger.validate_pending_bitcoin_settlement(pending_tx.settlement_id)
                    except WorkNoteError as exc:
                        if exc.error_code == "E_ALREADY_SETTLED":
                            settled_replay = self._reconcile_settled_pending(
                                req_id, args_hash, pending_tx.settlement_id, pending_min_confs
                            )
                            if settled_replay is not None:
                                return settled_replay
                        else:
                            self._pending_broadcasts.pop(req_id, None)
                            self._pending_min_confs.pop(pending_tx.settlement_id.strip().lower(), None)
                            code = exc.error_code if exc.error_code in _SAFE_ERROR_MESSAGES else "E_INVALID_STATE"
                            fail_res = {"ok": False, "error_code": code, "message": _safe_error_text(code)}
                            self._idempotency[req_id] = (action_name, args_hash, deepcopy(fail_res))
                            return fail_res
                    broadcast_req = (pending_tx, pending_min_confs)
                else:
                    if action_name not in ("issue_work_note", "settle_net_bitcoin") and self._cap_hook is not None:
                        denied = self._enforce_proxy_cap(action_name, arguments, req_id)
                        if denied is not None:
                            return denied

                    if action_name == "issue_work_note":
                        payload = self._handle_issue_work_note(arguments)
                    elif action_name == "submit_deliverable_proof":
                        payload = self._handle_submit_deliverable_proof(arguments)
                    elif action_name == "clear_mutual_credit":
                        payload = self._handle_clear_mutual_credit(arguments)
                    elif action_name == "prove_solvency_selective":
                        payload = self._handle_prove_solvency_selective(arguments)
                    elif action_name == "settle_net_bitcoin":
                        payload = self._handle_settle_net_bitcoin(arguments)
                    elif action_name == "claim_breach_warranty":
                        payload = self._handle_claim_breach_warranty(arguments)
                    else:
                        return {"ok": False, "error_code": "E_UNKNOWN_ACTION", "message": _safe_error_text("E_UNKNOWN_ACTION")}

                    if "__proxy_denied__" in payload:
                        return payload["__proxy_denied__"]

                    if "__broadcast_tx__" in payload:
                        b_tx, b_confs = payload["__broadcast_tx__"]
                        b_sid = b_tx.settlement_id.strip().lower()
                        self._pending_min_confs[b_sid] = max(self._pending_min_confs.get(b_sid, 0), b_confs)
                        if req_id is not None:
                            self._pending_broadcasts[req_id] = (args_hash, b_tx, b_confs)
                        broadcast_req = (b_tx, b_confs)
                    else:
                        result = {"ok": True, **payload}
                        if req_id is not None:
                            self._idempotency[req_id] = (action_name, args_hash, deepcopy(result))
                        return result

            # Invoke external broadcaster outside self._lock; ledger guard blocks concurrent cancel/slash.
            b_tx, b_confs = broadcast_req
            b_payload: dict[str, Any] = {}
            b_exc: WorkNoteError | None = None
            try:
                b_payload = self._broadcast_and_confirm_pending_tx(b_tx, b_confs)
            except WorkNoteError as exc:
                if exc.error_code == "E_BROADCAST_IN_PROGRESS":
                    return {"ok": False, "error_code": "E_BROADCAST_FAILED", "message": _safe_error_text("E_BROADCAST_FAILED")}
                b_exc = exc

            b_sid = b_tx.settlement_id.strip().lower()
            with self._lock:
                if req_id is not None and req_id in self._idempotency:
                    return deepcopy(self._idempotency[req_id][2])
                if b_exc is not None or "__pending_error__" in b_payload:
                    if req_id is not None:
                        settled_replay = self._reconcile_settled_pending(req_id, args_hash, b_sid, b_confs)
                        if settled_replay is not None:
                            return settled_replay
                    if b_exc is None:
                        if req_id is not None:
                            self._pending_broadcasts[req_id] = (args_hash, b_tx, b_confs)
                        return deepcopy(b_payload["__pending_error__"])
                    code = b_exc.error_code if b_exc.error_code in _SAFE_ERROR_MESSAGES else "E_INVALID_STATE"
                    done_res = {"ok": False, "error_code": code, "message": _safe_error_text(code)}
                    if code == "E_ALREADY_SETTLED":
                        return done_res
                    self._pending_min_confs.pop(b_sid, None)
                else:
                    done_res = {"ok": True, **b_payload}
                    if int(b_payload.get("spv_inclusion", {}).get("confirmations", 0)) >= self._pending_min_confs.get(b_sid, 0):
                        self._pending_min_confs.pop(b_sid, None)
                if req_id is not None:
                    self._idempotency[req_id] = (action_name, args_hash, deepcopy(done_res))
                    self._pending_broadcasts.pop(req_id, None)
                return done_res

        except ActionValidationError as exc:
            return {"ok": False, "error_code": exc.error_code, "message": _safe_error_text(exc.error_code)}
        except MainnetActivationBlockedError:
            return {"ok": False, "error_code": "E_MAINNET_GATED", "message": _safe_error_text("E_MAINNET_GATED")}
        except WorkNoteError as exc:
            code = exc.error_code if exc.error_code in _SAFE_ERROR_MESSAGES else "E_INTERNAL"
            return {"ok": False, "error_code": code, "message": _safe_error_text(code)}
        except Exception:
            return {"ok": False, "error_code": "E_INTERNAL", "message": _safe_error_text("E_INTERNAL")}

    def handle_mcp_jsonrpc(self, raw: bytes | str | dict[str, Any]) -> dict[str, Any]:
        """Handle one MCP JSON-RPC 2.0 request frame (`initialize`, `ping`, `tools/list`, `tools/call`)."""
        if isinstance(raw, dict):
            try:
                _assert_no_floats(raw)
                req = raw
            except ActionValidationError as exc:
                return self._rpc_error(None, -32600, exc.error_code)
        else:
            try:
                req = strict_json_loads(raw)
            except ActionValidationError as exc:
                code = -32700 if exc.error_code == "E_PARSE_ERROR" else -32600
                return self._rpc_error(None, code, exc.error_code)

        if not isinstance(req, dict):
            return self._rpc_error(None, -32600, "E_INVALID_REQUEST")
        req_id = req.get("id")
        if req_id is not None and (isinstance(req_id, bool) or not isinstance(req_id, (str, int))):
            return self._rpc_error(None, -32600, "E_INVALID_REQUEST")
        try:
            _require_closed_keys(
                req,
                allowed={"jsonrpc", "id", "method", "params"},
                required={"jsonrpc", "method"},
                context="request",
            )
        except ActionValidationError as exc:
            return self._rpc_error(req_id, -32600, exc.error_code)

        if req["jsonrpc"] != "2.0" or not isinstance(req["method"], str):
            return self._rpc_error(req_id, -32600, "E_INVALID_REQUEST")

        method = req["method"]
        params = req.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return self._rpc_error(req_id, -32602, "E_INVALID_PARAM")

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": PROVIDER_NAME, "version": PROVIDER_VERSION},
                },
            }
        if method in ("ping", "notifications/initialized", "notifications/cancelled"):
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            if params:
                try:
                    _require_closed_keys(params, allowed={"cursor"}, required=set(), context="tools/list")
                except ActionValidationError as exc:
                    return self._rpc_error(req_id, -32602, exc.error_code)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.to_mcp_tools()}}
        if method == "tools/call":
            try:
                _require_closed_keys(params, allowed={"name", "arguments"}, required={"name", "arguments"}, context="tools/call")
            except ActionValidationError as exc:
                return self._rpc_error(req_id, -32602, exc.error_code)
            body = self.invoke(params["name"], params["arguments"])
            text = jcs_encode(body).decode("utf-8")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": not bool(body.get("ok")),
                    "content": [{"type": "text", "text": text}],
                    "structuredContent": body,
                },
            }
        return self._rpc_error(req_id, -32601, "E_METHOD_NOT_FOUND")

    @staticmethod
    def _rpc_error(req_id: Any, code: int, error_code: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": code,
                "message": _safe_error_text(error_code),
                "data": {"error_code": error_code},
            },
        }

    # ------------------------------------------------------------------
    # Action Handlers (1..6)
    # ------------------------------------------------------------------

    def _handle_issue_work_note(self, args: dict[str, Any]) -> dict[str, Any]:
        _require_closed_keys(
            args,
            allowed={
                "issuer_id",
                "payee_id",
                "amount_sats",
                "predicate_type",
                "predicate_terms",
                "maturity_height",
                "maturity_ts",
                "work_spec",
                "request_id",
            },
            required={
                "issuer_id",
                "payee_id",
                "amount_sats",
                "predicate_type",
                "predicate_terms",
                "maturity_height",
                "maturity_ts",
            },
            context="issue_work_note",
        )
        issuer_id = _require_str(args["issuer_id"], "issuer_id", max_len=64)
        payee_id = _require_str(args["payee_id"], "payee_id", max_len=64)
        amount_sats = _require_int(args["amount_sats"], "amount_sats", lo=1, hi=(1 << 62))
        pred_type = _require_str(args["predicate_type"], "predicate_type", max_len=64)
        pred_terms = args["predicate_terms"]
        if not isinstance(pred_terms, dict):
            raise ActionValidationError("predicate_terms must be an object.", "E_INVALID_PARAM")
        mat_h = _require_int(args["maturity_height"], "maturity_height", lo=1, hi=(1 << 31) - 1)
        mat_ts = _require_int(args["maturity_ts"], "maturity_ts", lo=1, hi=(1 << 63) - 1)
        work_spec = _require_str(args.get("work_spec", ""), "work_spec", min_len=0, max_len=4096)

        # H-03: Pre-validate all ledger invariants (agents, self-note, maturity, predicate terms)
        # BEFORE calling the mutating proxy spend hook so invalid notes never consume proxy budget.
        self._ledger.validate_issue_note(
            issuer_id=issuer_id,
            payee_id=payee_id,
            face_sats=amount_sats,
            predicate_type=pred_type,
            predicate_terms=pred_terms,
            maturity_height=mat_h,
            maturity_ts=mat_ts,
            work_spec=work_spec,
        )

        denied = self._enforce_proxy_cap("issue_work_note", args, args.get("request_id"))
        if denied is not None:
            return {"__proxy_denied__": denied}

        note = self._ledger.issue_note(
            issuer_id=issuer_id,
            payee_id=payee_id,
            face_sats=amount_sats,
            predicate_type=pred_type,
            predicate_terms=pred_terms,
            maturity_height=mat_h,
            maturity_ts=mat_ts,
            work_spec=work_spec,
        )
        return {
            "note": {
                "schema": note.schema,
                "note_id": note.note_id,
                "issuer_id": note.issuer_id,
                "payee_id": note.payee_id,
                "amount_sats": note.face_sats,
                "residual_sats": note.residual_sats,
                "predicate_type": note.predicate_type,
                "predicate_hash_hex": note.predicate_hash_hex,
                "maturity_height": note.maturity_height,
                "maturity_ts": note.maturity_ts,
                "commitment_hex": note.pedersen_commitment_hex,
                "salted_spec_hash_hex": note.salted_spec_hash_hex,
                "issuer_signature_hex": note.issuer_signature_hex,
                "state": note.state,
            }
        }

    def _handle_submit_deliverable_proof(self, args: dict[str, Any]) -> dict[str, Any]:
        _require_closed_keys(
            args,
            allowed={"note_id", "proof", "now_ts", "request_id"},
            required={"note_id", "proof"},
            context="submit_deliverable_proof",
        )
        note_id = _require_str(args["note_id"], "note_id", min_len=64, max_len=64)
        proof = args["proof"]
        if not isinstance(proof, dict):
            raise ActionValidationError("proof must be an object.", "E_INVALID_PARAM")
        now_ts = (
            _require_int(args["now_ts"], "now_ts", lo=0, hi=(1 << 63) - 1)
            if "now_ts" in args and args["now_ts"] is not None
            else None
        )
        note = self._ledger.submit_delivery_proof(note_id, proof, now_ts=now_ts)
        rec = dict(note.delivery_proof or {})
        rec.pop("v14_extension", None)
        rec.pop("relay_registers", None)
        rec.pop("relay_tip_digest_hex", None)
        return {
            "note_id": note.note_id,
            "state": note.state,
            "predicate_type": note.predicate_type,
            "verified": True,
            "receipt": rec,
        }

    def _handle_clear_mutual_credit(self, args: dict[str, Any]) -> dict[str, Any]:
        _require_closed_keys(
            args,
            allowed={"note_ids", "apply", "include_zero_knowledge_proofs", "request_id"},
            required=set(),
            context="clear_mutual_credit",
        )
        note_ids = None
        if "note_ids" in args and args["note_ids"] is not None:
            raw_ids = args["note_ids"]
            if not isinstance(raw_ids, list):
                raise ActionValidationError("note_ids must be an array.", "E_INVALID_PARAM")
            note_ids = [_require_str(nid, "note_ids[]", min_len=64, max_len=64) for nid in raw_ids]
        apply_flag = _require_bool(args.get("apply", True), "apply")
        zk_flag = _require_bool(args.get("include_zero_knowledge_proofs", True), "include_zero_knowledge_proofs")

        plan = self._ledger.compute_netting_plan(
            note_ids=note_ids,
            include_v182_proofs=zk_flag,
            apply=apply_flag,
        )
        return {
            "plan_id": plan.plan_id,
            "applied": plan.applied,
            "gross_sats": plan.gross_sats,
            "cancelled_sats": plan.cancelled_sats,
            "residual_sats": plan.residual_sats,
            "compression_bps": plan.compression_bps,
            "compression_pct": plan.compression_pct_str,
            "base_money_moved_sats": 0,
            "gas_fee_sats": 0,
            "cycles_cleared": len(plan.cycles),
            "cycles": deepcopy(plan.cycles),
            "net_positions": dict(plan.net_positions),
            "residual_obligations": deepcopy(plan.residual_obligations),
            "direct_net_settlements": deepcopy(plan.direct_net_settlements),
        }

    def _handle_prove_solvency_selective(self, args: dict[str, Any]) -> dict[str, Any]:
        _require_closed_keys(
            args,
            allowed={"agent_id", "auditor_nonce", "reveal_aggregate_total", "request_id"},
            required={"agent_id"},
            context="prove_solvency_selective",
        )
        agent_id = _require_str(args["agent_id"], "agent_id", max_len=64)
        nonce = _require_str(args.get("auditor_nonce", ""), "auditor_nonce", min_len=0, max_len=256)
        reveal = _require_bool(args.get("reveal_aggregate_total", False), "reveal_aggregate_total")

        proof = self._ledger.prove_solvency_selective(
            agent_id,
            auditor_nonce=nonce,
            reveal_aggregate_total=reveal,
        )
        return {
            "solvent": True,
            "counterparties_disclosed": 0,
            "individual_amounts_disclosed": 0,
            "aggregate_total_disclosed": reveal,
            "proof": proof,
        }

    def _handle_settle_net_bitcoin(self, args: dict[str, Any]) -> dict[str, Any]:
        mode = args.get("mode")
        if mode == "confirm":
            _require_closed_keys(
                args,
                allowed={"mode", "settlement_id", "spv_proof", "min_confs", "request_id"},
                required={"mode", "settlement_id", "spv_proof"},
                context="settle_net_bitcoin(confirm)",
            )
            sid = _require_str(args["settlement_id"], "settlement_id", min_len=64, max_len=64).strip().lower()
            spv_proof = args["spv_proof"]
            if not isinstance(spv_proof, dict):
                raise ActionValidationError("spv_proof must be an object.", "E_INVALID_PARAM")
            min_confs = _require_int(args.get("min_confs", self._default_min_confs), "min_confs", lo=1, hi=52_560)
            min_confs = max(
                [min_confs, self._pending_min_confs.get(sid, 0), *(p_confs for _, p_tx, p_confs in self._pending_broadcasts.values() if p_tx.settlement_id.strip().lower() == sid)]
            )
            receipt = self._ledger.confirm_bitcoin_settlement(sid, spv_proof, min_confs=min_confs)
            sanitized = self._sanitize_settlement_receipt(receipt)
            done_res = {"ok": True, **sanitized}
            confirmed_confs = int(receipt.get("spv", {}).get("confirmations", 0))
            for p_req, (p_hash, p_tx, p_confs) in list(self._pending_broadcasts.items()):
                if p_tx.settlement_id.strip().lower() == sid and confirmed_confs >= p_confs:
                    self._idempotency[p_req] = ("settle_net_bitcoin", p_hash, deepcopy(done_res))
                    self._pending_broadcasts.pop(p_req, None)
            if confirmed_confs >= self._pending_min_confs.get(sid, 0):
                self._pending_min_confs.pop(sid, None)
            return sanitized

        if mode in ("build", "build_and_confirm"):
            _require_closed_keys(
                args,
                allowed={
                    "mode",
                    "payer_id",
                    "payee_id",
                    "amount_sats",
                    "funding_txid",
                    "funding_vout",
                    "funding_amount_sats",
                    "fee_sats",
                    "note_ids",
                    "expiry_height",
                    "network",
                    "funding_is_tweaked",
                    "min_confs",
                    "request_id",
                },
                required={
                    "mode",
                    "payer_id",
                    "payee_id",
                    "amount_sats",
                    "funding_txid",
                    "funding_vout",
                    "funding_amount_sats",
                    "fee_sats",
                },
                context=f"settle_net_bitcoin({mode})",
            )
            payer_id = _require_str(args["payer_id"], "payer_id", max_len=64)
            payee_id = _require_str(args["payee_id"], "payee_id", max_len=64)
            amount_sats = _require_int(args["amount_sats"], "amount_sats", lo=330, hi=2_100_000_000_000_000)
            funding_txid = _require_str(args["funding_txid"], "funding_txid", min_len=64, max_len=64)
            funding_vout = _require_int(args["funding_vout"], "funding_vout", lo=0, hi=(1 << 32) - 1)
            funding_amount = _require_int(args["funding_amount_sats"], "funding_amount_sats", lo=330, hi=2_100_000_000_000_000)
            fee_sats = _require_int(args["fee_sats"], "fee_sats", lo=1, hi=2_100_000_000_000_000)
            expiry_h = _require_int(args.get("expiry_height", 1_000_000), "expiry_height", lo=1, hi=(1 << 32) - 1)
            network = _require_str(args["network"], "network", max_len=16) if "network" in args and args["network"] is not None else None
            tweaked = _require_bool(args.get("funding_is_tweaked", True), "funding_is_tweaked")
            note_ids: list[str] = []
            if "note_ids" in args and args["note_ids"] is not None:
                if not isinstance(args["note_ids"], list):
                    raise ActionValidationError("note_ids must be an array.", "E_INVALID_PARAM")
                note_ids = [_require_str(nid, "note_ids[]", min_len=64, max_len=64) for nid in args["note_ids"]]
            min_confs_val: int | None = None
            if mode == "build_and_confirm":
                if self._broadcaster is None:
                    raise ActionValidationError("No settlement broadcaster configured.", "E_INVALID_PARAM")
                min_confs_val = _require_int(args.get("min_confs", self._default_min_confs), "min_confs", lo=1, hi=52_560)

            # H-03: Pre-validate all settlement invariants (agents, network gate, funding, notes,
            # duplicates, reservations) BEFORE calling the mutating proxy spend hook.
            self._ledger.validate_residual_bitcoin_settlement(
                payer_id=payer_id,
                payee_id=payee_id,
                amount_sats=amount_sats,
                funding_txid=funding_txid,
                funding_vout=funding_vout,
                funding_amount_sats=funding_amount,
                fee_sats=fee_sats,
                note_ids=note_ids,
                expiry_height=expiry_h,
                network=network,
            )

            denied = self._enforce_proxy_cap("settle_net_bitcoin", args, args.get("request_id"))
            if denied is not None:
                return {"__proxy_denied__": denied}

            tx = self._ledger.build_residual_bitcoin_settlement(
                payer_id=payer_id,
                payee_id=payee_id,
                amount_sats=amount_sats,
                funding_txid=funding_txid,
                funding_vout=funding_vout,
                funding_amount_sats=funding_amount,
                fee_sats=fee_sats,
                note_ids=note_ids,
                expiry_height=expiry_h,
                network=network,
                funding_is_tweaked=tweaked,
            )
            if mode == "build_and_confirm":
                assert self._broadcaster is not None and min_confs_val is not None
                return {"__broadcast_tx__": (tx, min_confs_val)}

            return {
                "mode": "build",
                "status": "SIGNED_READY_FOR_BROADCAST",
                "settlement": tx.to_dict(),
            }

        raise ActionValidationError("Field 'mode' must be 'build', 'confirm', or 'build_and_confirm'.", "E_INVALID_PARAM")

    def _reconcile_settled_pending(
        self, req_id: str, args_hash: str, settlement_id: str, required_min_confs: int
    ) -> dict[str, Any] | None:
        sid = settlement_id.strip().lower()
        try:
            rec = self._ledger.get_settlement_receipt(sid)
        except WorkNoteError:
            return None
        confirmed_confs = int(rec.get("spv", {}).get("confirmations", 0)) if rec is not None else 0
        if rec is None or confirmed_confs < required_min_confs:
            return None
        done_res = {"ok": True, **self._sanitize_settlement_receipt(rec)}
        self._idempotency[req_id] = ("settle_net_bitcoin", args_hash, deepcopy(done_res))
        self._pending_broadcasts.pop(req_id, None)
        if confirmed_confs >= self._pending_min_confs.get(sid, 0):
            self._pending_min_confs.pop(sid, None)
        replay = deepcopy(done_res)
        replay["idempotent_replay"] = True
        return replay

    def _broadcast_and_confirm_pending_tx(self, tx: BitcoinSettlementTx, min_confs_val: int) -> dict[str, Any]:
        assert self._broadcaster is not None
        with self._ledger.broadcast_bitcoin_settlement_guard(tx.settlement_id, min_confs=min_confs_val):
            try:
                spv_proof = self._broadcaster(tx)
                receipt = self._ledger.confirm_bitcoin_settlement(tx.settlement_id, spv_proof, min_confs=min_confs_val)
            except WorkNoteError as exc:
                code = exc.error_code if exc.error_code in _SAFE_ERROR_MESSAGES else "E_BROADCAST_FAILED"
                return {
                    "__pending_error__": {
                        "ok": False,
                        "error_code": code,
                        "message": _safe_error_text(code),
                        "status": "PENDING_CONFIRMATION",
                        "settlement_id": tx.settlement_id,
                        "txid": tx.txid,
                        "note_ids": list(tx.note_ids),
                        "settlement": tx.to_dict(),
                    },
                    "__pending_tx__": (tx, min_confs_val),
                }
            except Exception:
                return {
                    "__pending_error__": {
                        "ok": False,
                        "error_code": "E_BROADCAST_FAILED",
                        "message": _safe_error_text("E_BROADCAST_FAILED"),
                        "status": "PENDING_CONFIRMATION",
                        "settlement_id": tx.settlement_id,
                        "txid": tx.txid,
                        "note_ids": list(tx.note_ids),
                        "settlement": tx.to_dict(),
                    },
                    "__pending_tx__": (tx, min_confs_val),
                }
        return self._sanitize_settlement_receipt(receipt)

    @staticmethod
    def _sanitize_settlement_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
        spv = receipt["spv"]
        return {
            "mode": "confirm",
            "status": "CONFIRMED_SPV",
            "settlement_id": receipt["settlement_id"],
            "txid": receipt["txid"],
            "payer_id": receipt["payer_id"],
            "payee_id": receipt["payee_id"],
            "amount_sats": receipt["amount_sats"],
            "recipient_address": receipt["recipient_address"],
            "note_ids": list(receipt["note_ids"]),
            "spv_inclusion": {
                "verified": True,
                "network": spv["network"],
                "block_hash": spv["block_hash"],
                "block_height": spv["block_height"],
                "tip_height": spv["tip_height"],
                "confirmations": spv["confirmations"],
                "tx_index": spv["tx_index"],
                "merkle_depth": spv["merkle_depth"],
                "merkle_root_hex": spv["merkle_root_hex"],
                "coinbase_txid": spv["coinbase_txid"],
                "target_vout": spv["target_vout"],
                "paid_sats": spv["paid_sats"],
                "scriptpubkey_hex": spv["scriptpubkey_hex"],
                "op_return_tag_hex": spv["op_return_tag_hex"],
            },
        }

    def _handle_claim_breach_warranty(self, args: dict[str, Any]) -> dict[str, Any]:
        _require_closed_keys(
            args,
            allowed={
                "note_id",
                "claimant_id",
                "breach_type",
                "current_height",
                "evidence",
                "payout_sats",
                "grace_blocks",
                "execute_verification",
                "request_id",
            },
            required={"note_id", "claimant_id", "breach_type", "current_height", "evidence"},
            context="claim_breach_warranty",
        )
        note_id = _require_str(args["note_id"], "note_id", min_len=64, max_len=64)
        claimant_id = _require_str(args["claimant_id"], "claimant_id", max_len=64)
        breach_type = _require_str(args["breach_type"], "breach_type", max_len=64)
        internal_kind = _BREACH_TYPE_TO_INTERNAL.get(breach_type)
        if internal_kind is None:
            raise ActionValidationError(
                "Field 'breach_type' must be 'attested_transcript' or 'unpaid_maturity'.",
                "E_INVALID_PARAM",
            )
        current_height = _require_int(args["current_height"], "current_height", lo=1, hi=(1 << 31) - 1)
        evidence = args["evidence"]
        if not isinstance(evidence, dict):
            raise ActionValidationError("evidence must be an object.", "E_INVALID_PARAM")
        payout_sats = (
            _require_int(args["payout_sats"], "payout_sats", lo=1, hi=(1 << 62))
            if "payout_sats" in args and args["payout_sats"] is not None
            else None
        )
        grace_blocks = _require_int(args.get("grace_blocks", 2_160), "grace_blocks", lo=0, hi=525_600)
        execute_flag = _require_bool(args.get("execute_verification", True), "execute_verification")

        receipt = self._ledger.claim_breach_warranty(
            note_id=note_id,
            claimant_id=claimant_id,
            predicate_kind=internal_kind,
            current_height=current_height,
            evidence=evidence,
            payout_sats=payout_sats,
            grace_blocks=grace_blocks,
            execute_vm=execute_flag,
            vm=self._vm,
        )
        vm_exec = receipt.get("vm_execution")
        return {
            "claim_id": receipt["claim_id"],
            "note_id": receipt["note_id"],
            "claimant_id": receipt["claimant_id"],
            "breach_type": breach_type,
            "warrant_id": receipt["warrant_id"],
            "settlement_tx_id": receipt["tx_id"],
            "payout_sats": receipt["payout_sats"],
            "eliminated_residual_sats": receipt["eliminated_residual_sats"],
            "warranty_payout_sats": receipt["warranty_payout_sats"],
            "unrecovered_principal_sats": receipt["unrecovered_principal_sats"],
            "block_height": receipt["height"],
            "slashed": True,
            "note_state": "BREACHED_SLASHED",
            "layer1_verified": bool(vm_exec and vm_exec.get("verified")),
            "verification_status": "EXIT_0" if (vm_exec and vm_exec.get("exit_code") == 0) else "NOT_EXECUTED",
            "verification_cost_units": int(vm_exec["total_cost"]) if vm_exec else 0,
            "inputs_verified": len(vm_exec["reductions"]) if vm_exec else 0,
        }
