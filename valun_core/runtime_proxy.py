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
import errno
import hashlib
import hmac
import io
import ipaddress
import os
import re
import secrets
import signal
import socket
import sqlite3
import sys
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from . import __version__
from . import zk_credit_bureau as _zk_credit
from .cbor import blake2b256, jcs_encode
from .mcp_server import _read_bounded_line
from .delegation import (
    DEFAULT_SUBWARRANT_TTL_SEC,
    MAX_DELEGATION_DEPTH,
    MAX_SUBWARRANT_TTL_SEC,
    WORKER_HEARTBEAT_LEASE_SEC,
    DelegationError,
    SubWarrant,
    WarrantNonceJournal,
    _check_domain_and_scheme,
    _check_policy_active,
    apply_root_spend,
    apply_subwarrant_spend,
    get_warrant_record,
    mint_subwarrant,
    reclaim_expired_warrants,
    reclaim_stale_worker_holds,
    record_worker_heartbeat,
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
    get_fair_writer_lock,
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
from .schnorr import KeyPair
from .surety_kernel import schnorr_sign_ergo, schnorr_verify_ergo
from .taproot_adaptor import MainnetActivationBlockedError, assert_btc_network_allowed

PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)
SERVER_NAME = "valun-runtime/1"
PROXY_SCHEMA = "valun-proxy/1"
MAX_REQUEST_BYTES = 65_536
MAX_JSONRPC_BATCH_SIZE = 64
MAX_ADMIN_IMPORT_BYTES = min(MAX_PASSPORT_ENVELOPE_BYTES * 2 + 1024, 1_048_576)
ADMIN_REQUEST_TAG = "valun-admin-request/1"
ADMIN_AUTH_CLOCK_SKEW_SEC = 300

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
        "ERR_MAX_DEPTH",
        "E_TTL_EXCEEDED",
        "E_ORIGIN_FORBIDDEN",
        "E_HOST_FORBIDDEN",
        "E_ADMIN_AUTH_REQUIRED",
        "E_METHOD_NOT_ALLOWED",
        "E_MCP_HEADER_MISMATCH",
        "E_NO_CREDIT_CREDENTIAL",
        "E_CREDIT_TIER_INSUFFICIENT",
        "E_UNIT_MISMATCH",
    }
)

_BTC_DEST_RE = re.compile(r"^[A-Za-z0-9:._-]{8,512}$")
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")

UNIT_TO_X402_ASSET: dict[str, str] = {
    "SATS": "BTC-SAT",
    "USD_CENTS": "USD_CENTS",
    "ATOMIC": "ATOMIC",
}
_UNIT_ALLOWED_AP2_CURRENCIES: dict[str, frozenset[str]] = {
    "SATS": frozenset({"BTC-SAT", "SATS"}),
    "USD_CENTS": frozenset({"USD_CENTS", "USD-CENT"}),
    "ATOMIC": frozenset({"ATOMIC"}),
}
_PERSISTED_HASH_LOCK = threading.Lock()
_PERSISTED_HASH_BY_PATH: dict[str, tuple[str, str]] = {}


# ---------------------------------------------------------------------------
# Closed 5-Tool MCP Surface (Zero Ergo-Layer Concepts Exposed)
# ---------------------------------------------------------------------------

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "valun_pay",
        "description": (
            "Authorize and commit a capped HTTP or x402 V2 (valun-netted) payment to an allowlisted domain. "
            "Use for immediate API payments or HTTP 402 challenges; use valun_issue_note for deferred bearer "
            "credit notes, valun_delegate_budget to fund worker sub-agents, and valun_settle_btc for Bitcoin "
            "or Lightning settlement authorizations. Mutating and idempotent per request_id (mismatched replay "
            "returns E_IDEMPOTENCY_CONFLICT). Debits durable SQLite WAL state; in x402 mode (execute_http=true "
            "default), once a signed payment header hits the wire, spend stays irrevocably committed even on "
            "HTTP 5xx or timeout. Returns valun-payment-receipt/1 (plus optional x402/warranty headers) on "
            "success, or signed valun-denial-receipt/1 on failure (e.g., E_ZERO_CAP, E_PER_TX_CAP, "
            "E_DAILY_CAP, E_DOMAIN_DENIED, E_UNIT_MISMATCH, E_X402_ERROR, E_KILL_SWITCH)."
        ),
        "annotations": {
            "title": "Authorize Capped Payment",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["domain", "amount", "request_id"],
            "properties": {
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "ASCII FQDN or loopback host matching the policy allowlist (e.g., 'api.example.com').",
                },
                "amount": {
                    "type": "string",
                    "pattern": "^[1-9][0-9]*$",
                    "description": "Positive atomic integer string in passport units; floats and leading zeros are rejected (e.g., '250').",
                },
                "request_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Caller-chosen idempotency key (chars A-Za-z0-9_.:/-). Reuse on safe retries with identical args.",
                },
                "scheme": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 16,
                    "description": "Payment/URL scheme allowed by policy. Defaults to 'https'; use 'valun-netted' for x402 V2.",
                },
                "url": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 2048,
                    "description": "Target HTTP/HTTPS URL. Its host (and scheme unless valun-netted) must match domain/scheme.",
                },
                "unit": {
                    "type": "string",
                    "enum": ["USD_CENTS", "SATS", "ATOMIC"],
                    "description": "Optional explicit unit assertion; must match the active passport unit or E_UNIT_MISMATCH is returned.",
                },
                "warrant_id": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                    "description": "Optional 64-hex delegated sub-warrant ID to debit instead of the root passport balance.",
                },
                "memo": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Optional short audit label embedded in the signed payment receipt.",
                },
                "payment_required": {
                    "type": ["string", "object"],
                    "description": "Optional x402 V2 PAYMENT-REQUIRED challenge as a base64 header string or decoded JSON object.",
                },
                "method": {
                    "type": "string",
                    "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"],
                    "description": "HTTP method bound to the x402 request when execute_http is true. Defaults to 'POST'.",
                },
                "ap2_mandate": {
                    "type": "string",
                    "maxLength": 65536,
                    "description": "Optional ES256 AP2 SD-JWT mandate authorizing merchant and cap constraints for x402 V2.",
                },
                "credit_proof_b64": {
                    "type": "string",
                    "maxLength": 512,
                    "description": "Optional URL-safe base64 blind credit-tier presentation attached to an x402 V2 payment.",
                },
                "seq": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Optional x402 mandate sequence number. Out-of-order seqs within the 64-wide window are accepted; exact replays and seqs more than 63 behind highest_seq fail with E_X402_SEQ_REPLAY.",
                },
                "pay_to": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": "Optional locally pinned merchant recipient string; x402 quotes with a different payTo are rejected.",
                },
                "execute_http": {
                    "type": "boolean",
                    "description": "When true (default) in x402 mode, proxy sends the signed HTTP retry. Set false to return headers without sending.",
                },
            },
        },
    },
    {
        "name": "valun_issue_note",
        "description": (
            "Issue a signed bearer credit note with a blinded amount commitment against the root passport cap. "
            "Use for deferred-maturity obligations to a known counterparty public key; use valun_pay for "
            "immediate HTTP/x402 payments and valun_delegate_budget to allocate spend budget to a worker agent. "
            "Mutating, local-only (no outbound HTTP), idempotent per request_id, and always debits the root cap "
            "(sub-warrants are not supported). Returns note (valun-note-receipt/1) and remaining balance string, "
            "or signed valun-denial-receipt/1 (e.g., E_ZERO_CAP, E_CAP_EXCEEDED, E_DOMAIN_DENIED, E_KILL_SWITCH)."
        ),
        "annotations": {
            "title": "Issue Signed Credit Note",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["recipient", "domain", "amount", "maturity_sec", "request_id"],
            "properties": {
                "recipient": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{66}$",
                    "description": "66-hex compressed secp256k1 public key of the note recipient.",
                },
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Allowlisted ASCII domain associated with the counterparty (e.g., 'clearing.example.com').",
                },
                "amount": {
                    "type": "string",
                    "pattern": "^[1-9][0-9]*$",
                    "description": "Positive atomic integer string in passport units; floats are forbidden.",
                },
                "maturity_sec": {
                    "type": "integer",
                    "minimum": 60,
                    "maximum": 31536000,
                    "description": "Seconds until note maturity (60 s minimum, 31536000 s / 365 days maximum).",
                },
                "request_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Caller-chosen idempotency key (chars A-Za-z0-9_.:/-). Reuse with identical args on retry.",
                },
                "scheme": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 16,
                    "description": "Optional policy-checked scheme label. Defaults to 'https'.",
                },
                "memo": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Optional short audit label stored inside the signed note receipt.",
                },
            },
        },
    },
    {
        "name": "valun_delegate_budget",
        "description": (
            "Manage attenuated recursive sub-warrants (mint, heartbeat, revoke, reclaim, reclaim_stale) up to "
            "depth 3. Use to isolate worker-agent spend caps instead of sharing the root passport; use valun_pay "
            "to actually spend a minted warrant_id. Mutating, local-only, idempotent per request_id. Never raises "
            "the root cap (operator /admin/policy only). Required args by op (default 'mint'): 'mint' needs "
            "delegate_pubkey + cap + non-empty domains (or signed_warrant for depth>=2); 'heartbeat' and 'revoke' "
            "need warrant_id; 'reclaim' and 'reclaim_stale' need only request_id. Returns valun-delegation-receipt/1 "
            "or signed denial (E_ATTENUATION_VIOLATION, ERR_MAX_DEPTH, E_TTL_EXCEEDED, E_UNKNOWN_WARRANT)."
        ),
        "annotations": {
            "title": "Manage Delegated Sub-Warrants",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["request_id"],
            "properties": {
                "op": {
                    "type": "string",
                    "enum": ["mint", "revoke", "reclaim", "heartbeat", "reclaim_stale"],
                    "description": "Lifecycle action. Defaults to 'mint'.",
                },
                "request_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Caller-chosen idempotency key (chars A-Za-z0-9_.:/-).",
                },
                "delegate_pubkey": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{66}$",
                    "description": "Required for root 'mint' (without signed_warrant): 66-hex compressed pubkey of the worker.",
                },
                "cap": {
                    "type": "string",
                    "pattern": "^(0|[1-9][0-9]*)$",
                    "description": "Required for root 'mint': non-negative atomic integer string (<= remaining parent cap).",
                },
                "ttl_sec": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 31536000,
                    "default": DEFAULT_SUBWARRANT_TTL_SEC,
                    "description": "Optional sub-warrant lifetime in seconds (default 60; policy caps at 300 unless batch override is enabled).",
                },
                "heartbeat_lease_sec": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SUBWARRANT_TTL_SEC,
                    "default": WORKER_HEARTBEAT_LEASE_SEC,
                    "description": "Optional worker liveness lease in seconds for 'mint', 'heartbeat', or 'reclaim_stale' (default 30, max 300).",
                },
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 256,
                    "description": "Required for root 'mint': non-empty list of allowed domains (must be subset of parent domains).",
                },
                "schemes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 16,
                    "description": "Optional narrowed list of allowed schemes (must be subset of parent schemes).",
                },
                "parent_warrant_id": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                    "description": "Parent 64-hex warrant ID when registering depth>=2; requires signed_warrant (omitting fails with E_MISSING_FIELD).",
                },
                "signed_warrant": {
                    "type": "object",
                    "description": "Pre-signed SubWarrant object signed by the parent delegate key for depth>=2 registration under 'mint'.",
                },
                "max_depth": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_DELEGATION_DEPTH,
                    "description": "Optional delegation depth ceiling for the child (1..3; cannot exceed parent or policy max_delegation_depth).",
                },
                "domain_id": {
                    "type": "integer",
                    "enum": [1, 2, 3],
                    "description": "Optional anti-replay nonce journal partition ID (1, 2, or 3). Defaults to 1.",
                },
                "warrant_id": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                    "description": "Required for 'heartbeat' and 'revoke': 64-hex target sub-warrant ID.",
                },
                "reason": {
                    "type": "string",
                    "maxLength": 256,
                    "description": "Optional human-readable revocation note recorded when op='revoke'. Defaults to 'revoked'.",
                },
            },
        },
    },
    {
        "name": "valun_prove_credit",
        "description": (
            "Generate a privacy-preserving proof of the passport's active credit tier credential for a verifier "
            "context. Use before or alongside valun_pay when a counterparty asks for credit-tier or ERC-8004 "
            "accountability; never moves funds or alters caps. Strictly read-only, local-only (no outbound "
            "network calls), and safe to retry. Lower tier numbers are stricter (passes only when passport "
            "tier_bucket <= required_max_tier, clean cycles >= min_clean_cycles, and zero defaults). Set "
            "format='erc8004' to also emit an offline #proof=v1z. bundle (requires configured proxy contexts). "
            "Returns proof (valun-credit-proof/1) plus optional erc8004 object, or E_NO_CREDIT_CREDENTIAL / "
            "E_CREDIT_TIER_INSUFFICIENT / E_ERC8004_NOT_CONFIGURED."
        ),
        "annotations": {
            "title": "Prove Credit Tier Credential",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["verifier_context", "required_max_tier", "request_id"],
            "properties": {
                "verifier_context": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "description": "Opaque domain-separation string binding the proof to one verifier/session (e.g., 'merchant:alpha:2026-12').",
                },
                "required_max_tier": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 7,
                    "description": "Maximum allowed credit tier bucket (0=strictest, 7=broadest). Fails if tier_bucket > required_max_tier.",
                },
                "min_clean_cycles": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 1000000,
                    "description": "Optional minimum completed clean settlement cycles required. Defaults to 0.",
                },
                "request_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Caller-chosen request correlation ID (chars A-Za-z0-9_.:/-).",
                },
                "format": {
                    "type": "string",
                    "enum": ["default", "erc8004"],
                    "description": "Output format. Defaults to 'default'; 'erc8004' appends registration, validation_response, proof_fragment, and proof_url.",
                },
                "agent_registry": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Optional (erc8004 only): CAIP-10/registry identifier override for the agent.",
                },
                "agent_id": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Optional (erc8004 only): non-negative integer agent ID override.",
                },
                "request_hash": {
                    "type": "string",
                    "pattern": "^0x[0-9a-fA-F]{64}$",
                    "description": "Optional (erc8004 only): 0x-prefixed 32-byte hex request hash (defaults to SHA-256 of verifier_context).",
                },
                "validator_address": {
                    "type": "string",
                    "pattern": "^0x[0-9a-fA-F]{40}$",
                    "description": "Optional (erc8004 only): 0x-prefixed 20-byte hex validator address override.",
                },
                "viewer_base_url": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 512,
                    "description": "Optional (erc8004 only): base URL for #proof=v1z. (no '?' or '#'; e.g., 'https://valun.tech/verify/').",
                },
            },
        },
    },
    {
        "name": "valun_settle_btc",
        "description": (
            "Authorize and reserve a Bitcoin ONCHAIN or LIGHTNING settlement under a SATS passport cap and "
            "network gate. Use only for Bitcoin/Lightning payouts on 'offline', 'regtest', or 'signet'; use "
            "valun_pay for HTTP/x402 calls and valun_issue_note for off-chain credit notes. Mainnet fails closed "
            "with E_MAINNET_BLOCKED before any cap mutation. Mutating, local-only (does NOT broadcast a transaction "
            "or pay an invoice), idempotent per request_id. Debits amount_sats + max_fee_sats from a SATS passport "
            "(E_UNIT_MISMATCH otherwise). Returns valun-btc-settle-receipt/1 with status='authorized_pending_settlement' "
            "and observed_settlement=false, or signed valun-denial-receipt/1."
        ),
        "annotations": {
            "title": "Authorize Bitcoin Settlement",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["network", "rail", "destination", "amount_sats", "domain", "request_id"],
            "properties": {
                "network": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 32,
                    "description": "Target Bitcoin network: 'offline', 'regtest', or 'signet'. 'mainnet' always fails closed (E_MAINNET_BLOCKED).",
                },
                "rail": {
                    "type": "string",
                    "enum": ["LIGHTNING", "ONCHAIN"],
                    "description": "Settlement rail: 'LIGHTNING' (BOLT11 invoice) or 'ONCHAIN' (Bitcoin address).",
                },
                "destination": {
                    "type": "string",
                    "minLength": 8,
                    "maxLength": 512,
                    "description": "Validated invoice or address matching the chosen network and rail (E_INVALID_DESTINATION otherwise).",
                },
                "amount_sats": {
                    "type": "string",
                    "pattern": "^[1-9][0-9]*$",
                    "description": "Positive integer satoshi amount string; floats are forbidden.",
                },
                "domain": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 253,
                    "description": "Allowlisted ASCII counterparty domain (e.g., 'merchant.example.com').",
                },
                "request_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Caller-chosen idempotency key (chars A-Za-z0-9_.:/-). Reuse with identical args on retry.",
                },
                "scheme": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 16,
                    "description": "Optional policy-checked scheme label. Defaults to 'https'.",
                },
                "warrant_id": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$",
                    "description": "Optional 64-hex delegated sub-warrant ID to debit instead of the root passport.",
                },
                "max_fee_sats": {
                    "type": "string",
                    "pattern": "^(0|[1-9][0-9]*)$",
                    "description": "Optional non-negative integer fee ceiling in satoshis added to total_authorized_sats. Defaults to '0'.",
                },
            },
        },
    },
]


# ---------------------------------------------------------------------------
# Receipt Verification Helpers
# ---------------------------------------------------------------------------


_RECEIPT_HEX_RE = re.compile(r"^[0-9a-fA-F]+\Z")


def verify_signed_receipt(domain_tag: str, receipt: Any, signer_pubkey_hex: str) -> bool:
    """Verify a hedged-Schnorr receipt emitted by `valun-proxy`."""
    if not isinstance(receipt, dict) or "signature" not in receipt:
        return False
    sig_hex = receipt.get("signature")
    if not isinstance(sig_hex, str) or len(sig_hex) != 130 or not _RECEIPT_HEX_RE.fullmatch(sig_hex):
        return False
    if (
        not isinstance(signer_pubkey_hex, str)
        or len(signer_pubkey_hex) != 66
        or not _RECEIPT_HEX_RE.fullmatch(signer_pubkey_hex)
    ):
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


def sign_admin_request(
    owner_key: KeyPair | bytes | int,
    *,
    method: str = "POST",
    path: str,
    passport_id: str,
    body: bytes,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Produce owner-signed HTTP headers authorizing a `/admin/*` request against `valun-proxy`."""
    if isinstance(owner_key, KeyPair):
        sk_int = int.from_bytes(owner_key.secret_bytes, "big")
    elif isinstance(owner_key, (bytes, bytearray)) and len(owner_key) == 32:
        sk_int = int.from_bytes(owner_key, "big")
    elif isinstance(owner_key, int) and not isinstance(owner_key, bool):
        sk_int = owner_key
    else:
        raise PassportValidationError("owner_key must be KeyPair, 32-byte secret, or int scalar")
    ts = int(time.time()) if timestamp is None else validate_u63(timestamp, "timestamp")
    nonce_hex = secrets.token_hex(16) if nonce is None else validate_hex(nonce, 16, "nonce")
    payload = {
        "method": method.upper(),
        "path": path,
        "passport_id": passport_id,
        "timestamp": ts,
        "nonce": nonce_hex,
        "body_sha256": hashlib.sha256(body).hexdigest(),
    }
    digest = domain_digest(ADMIN_REQUEST_TAG, payload)
    sig_hex = schnorr_sign_ergo(sk_int, digest, aux_seed=ADMIN_REQUEST_TAG.encode("utf-8")).hex()
    return {
        "X-Valun-Owner-Timestamp": str(ts),
        "X-Valun-Owner-Nonce": nonce_hex,
        "X-Valun-Owner-Signature": sig_hex,
    }


@dataclass(frozen=True)
class Erc8004AccountabilityContext:
    """Optional external inputs enabling `valun_prove_credit(format='erc8004')` bundles."""

    agent_registry: str
    agent_id: int
    agent_name: str
    agent_description: str
    validator_address: str
    warrant: Any
    frost_quorum_pubkey33: bytes
    bank_keypair: KeyPair
    peer_card: Any
    tee_attestation: dict[str, Any]
    nipopow_bundle: dict[str, Any]
    viewer_base_url: str = "enclave/valun_proof_viewer.html"
    endpoints: list[dict[str, str]] | None = None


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


_BIDI_CTL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")


def _require_optional_memo(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 256:
        raise PassportValidationError("memo must be a string <= 256 chars", error_code="E_INVALID_PARAMS")
    if any(ord(ch) < 0x20 and ch not in ("\t",) or ord(ch) == 0x7F for ch in value) or _BIDI_CTL_RE.search(value):
        raise PassportValidationError("memo contains forbidden control or BiDi character", error_code="E_INVALID_PARAMS")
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


_UNIQUE_HTTP_HEADERS: tuple[str, ...] = (
    "Host",
    "Origin",
    "Content-Length",
    "Transfer-Encoding",
    "Mcp-Method",
    "Mcp-Name",
    "Authorization",
    "X-Valun-Admin-Token",
    "X-Valun-Owner-Timestamp",
    "X-Valun-Owner-Nonce",
    "X-Valun-Owner-Signature",
)


def _find_duplicate_http_header(headers: Any) -> str | None:
    """Return the first duplicate single-valued security/framing HTTP header name, or None (V120-07)."""
    for hname in _UNIQUE_HTTP_HEADERS:
        if len(headers.get_all(hname) or []) > 1:
            return hname
    for raw_k in {k.lower() for k in headers.keys()}:
        if raw_k.startswith(("x-valun-admin-", "x-valun-owner-")) and len(headers.get_all(raw_k) or []) > 1:
            return raw_k
    return None


_BODYLESS_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS", "DELETE"})
_CLIENT_DISCONNECT_WINERRORS: frozenset[int] = frozenset({10038, 10053, 10054, 10057, 10058})
_CLIENT_DISCONNECT_ERRNOS: frozenset[int] = frozenset(
    e
    for e in (
        getattr(errno, "EPIPE", None),
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "ECONNABORTED", None),
        getattr(errno, "EBADF", None),
        getattr(errno, "ENOTCONN", None),
        getattr(errno, "ESHUTDOWN", None),
    )
    if e is not None
)


MAX_HTTP_HEADER_BYTES = 65_536
DEFAULT_HTTP_REQUEST_TIMEOUT_SEC = 10.0
DEFAULT_MAX_CONCURRENT_CONNECTIONS = 64
_OVERFLOW_503_BODY = b'{"error_code":"E_SERVER_BUSY","message":"too many concurrent connections","ok":false}'
_OVERFLOW_503_RESPONSE = (
    b"HTTP/1.1 503 Service Unavailable\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: " + str(len(_OVERFLOW_503_BODY)).encode("ascii") + b"\r\n"
    b"Cache-Control: no-store\r\n"
    b"X-Content-Type-Options: nosniff\r\n"
    b"Connection: close\r\n\r\n"
    + _OVERFLOW_503_BODY
)
_HTTP_HEADER_NAME_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HTTP_HEADER_CTL_RE = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")


class _DeadlineSocketReader(io.RawIOBase):
    """Non-owning socket reader enforcing an overall monotonic per-request read deadline."""

    def __init__(
        self,
        sock: socket.socket,
        get_deadline: Callable[[], float | None],
        on_bytes: Callable[[], None],
    ) -> None:
        super().__init__()
        self._sock = sock
        self._get_deadline = get_deadline
        self._on_bytes = on_bytes

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        deadline = self._get_deadline()
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError("HTTP request read deadline exceeded")
            self._sock.settimeout(remaining)
        n = int(self._sock.recv_into(b))
        if n > 0:
            self._on_bytes()
        return n


class _StrictHttpHeaderError(ValueError):
    """Raised when a raw HTTP/1.x request-line or header block violates RFC 9112 framing."""


def _validate_raw_http_header_line(line: bytes) -> None:
    """Validate a single non-empty raw HTTP/1.x header line before `email.parser` runs."""
    if not line.endswith(b"\r\n"):
        raise _StrictHttpHeaderError("HTTP header line must terminate with CRLF")
    body = line[:-2]
    if b"\r" in body or b"\n" in body or b"\x00" in body:
        raise _StrictHttpHeaderError("bare CR, bare LF, or NUL byte in HTTP header line")
    if _HTTP_HEADER_CTL_RE.search(body) is not None:
        raise _StrictHttpHeaderError("forbidden control character in HTTP header line")
    if body[:1] in (b" ", b"\t"):
        raise _StrictHttpHeaderError("obs-fold leading whitespace in HTTP header line")
    colon = body.find(b":")
    if colon <= 0:
        raise _StrictHttpHeaderError("malformed HTTP header line missing field name or colon")
    if _HTTP_HEADER_NAME_RE.fullmatch(body[:colon]) is None:
        raise _StrictHttpHeaderError("invalid whitespace or character in HTTP header field name")


def read_strict_http_headers(
    rfile: Any,
    *,
    max_bytes: int = MAX_HTTP_HEADER_BYTES,
    deadline: float | None = None,
) -> bytes:
    """Read and strictly validate a raw RFC 9112 HTTP header block bounded to `max_bytes`.

    Reads directly from `rfile` up to and including the terminating `b"\\r\\n"` line
    before `http.client.parse_headers()` / `email.feedparser` executes, blocking bare-CR
    (`\\r` / `\\r\\r`) header-truncation bypasses (KC-04). When `deadline` (a `time.monotonic()`
    timestamp) is supplied, raises `TimeoutError` if reading exceeds it.
    """
    if max_bytes < 2:
        raise ValueError("max_bytes must be at least 2")
    chunks: list[bytes] = []
    total = 0
    while True:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("HTTP header read deadline exceeded")
        remaining = max_bytes - total
        if remaining <= 0:
            raise _StrictHttpHeaderError(f"HTTP header block exceeds {max_bytes}B limit")
        line = rfile.readline(remaining + 1)
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("HTTP header read deadline exceeded")
        if not isinstance(line, (bytes, bytearray)):
            raise _StrictHttpHeaderError("HTTP header stream must yield bytes")
        line_b = bytes(line)
        if not line_b:
            raise _StrictHttpHeaderError("unexpected EOF before end of HTTP header block")
        total += len(line_b)
        if total > max_bytes:
            raise _StrictHttpHeaderError(f"HTTP header block exceeds {max_bytes}B limit")
        if line_b == b"\r\n":
            chunks.append(line_b)
            return b"".join(chunks)
        _validate_raw_http_header_line(line_b)
        chunks.append(line_b)


class _StrictHeaderBlockStream:
    """Lazy one-shot reader that validates the full raw HTTP header block prior to parsing."""

    def __init__(
        self,
        rfile: Any,
        *,
        max_bytes: int = MAX_HTTP_HEADER_BYTES,
        deadline: float | None = None,
    ) -> None:
        self._rfile = rfile
        self._max_bytes = max_bytes
        self._deadline = deadline
        self._buf: io.BytesIO | None = None

    def readline(self, size: int = -1) -> bytes:
        if self._buf is None:
            raw_block = read_strict_http_headers(self._rfile, max_bytes=self._max_bytes, deadline=self._deadline)
            self._buf = io.BytesIO(raw_block)
        if size is None or size < 0:
            return self._buf.readline()
        return self._buf.readline(size)


def _headers_have_payload_or_defects(headers: Any) -> bool:
    """Return True if parsed HTTP headers carried unexpected payload text or parser defects."""
    if headers is None:
        return False
    get_payload = getattr(headers, "get_payload", None)
    if callable(get_payload) and bool(get_payload()):
        return True
    return bool(getattr(headers, "defects", None))


def _parse_strict_http_request(
    handler: BaseHTTPRequestHandler,
    super_parse_request: Callable[[], bool],
    *,
    max_bytes: int = MAX_HTTP_HEADER_BYTES,
    deadline: float | None = None,
) -> tuple[bool, str | None]:
    """Run strict RFC 9112 raw framing validation around `BaseHTTPRequestHandler.parse_request`.

    Returns `(True, None)` on success, `(False, None)` if `super_parse_request` already
    emitted an HTTP error response, or `(False, reason)` when the caller must fail closed
    with `400 E_INVALID_REQUEST` and `Connection: close`.
    """
    raw_rl = getattr(handler, "raw_requestline", b"")
    if not isinstance(raw_rl, (bytes, bytearray)):
        handler.close_connection = True
        return False, "HTTP request line must be bytes"
    raw_rl_b = bytes(raw_rl)
    if not raw_rl_b.endswith(b"\r\n"):
        handler.close_connection = True
        return False, "HTTP request line must terminate with CRLF"
    rl_body = raw_rl_b[:-2]
    if b"\r" in rl_body or b"\n" in rl_body or b"\x00" in rl_body:
        handler.close_connection = True
        return False, "bare CR, bare LF, or NUL byte in HTTP request line"
    if _HTTP_HEADER_CTL_RE.search(rl_body) is not None or b"\t" in rl_body:
        handler.close_connection = True
        return False, "forbidden control character in HTTP request line"

    orig_rfile = handler.rfile
    had_expect_override = "handle_expect_100" in handler.__dict__
    orig_expect = handler.__dict__.get("handle_expect_100")
    base_expect = handler.handle_expect_100

    def _guarded_expect_100() -> bool:
        if _headers_have_payload_or_defects(getattr(handler, "headers", None)):
            raise _StrictHttpHeaderError("HTTP headers produced unexpected payload or parser defects")
        return bool(base_expect())

    handler.rfile = _StrictHeaderBlockStream(orig_rfile, max_bytes=max_bytes, deadline=deadline)  # type: ignore[assignment]
    handler.handle_expect_100 = _guarded_expect_100  # type: ignore[method-assign]
    try:
        ok = bool(super_parse_request())
    except _StrictHttpHeaderError as exc:
        handler.close_connection = True
        return False, str(exc)
    finally:
        handler.rfile = orig_rfile
        if had_expect_override:
            handler.__dict__["handle_expect_100"] = orig_expect
        else:
            handler.__dict__.pop("handle_expect_100", None)

    if not ok:
        handler.close_connection = True
        return False, None
    if _headers_have_payload_or_defects(getattr(handler, "headers", None)):
        handler.close_connection = True
        return False, "HTTP headers produced unexpected payload or parser defects"
    return True, None


def _prepare_strict_header_rejection(handler: BaseHTTPRequestHandler) -> None:
    """Ensure handler attributes are safe for emitting an HTTP/1.1 400 error during `parse_request`."""
    handler.close_connection = True
    handler.request_version = "HTTP/1.1"
    if not getattr(handler, "command", None):
        handler.command = ""
    if not getattr(handler, "path", None):
        handler.path = ""
    if not getattr(handler, "requestline", None):
        raw_rl = getattr(handler, "raw_requestline", b"")
        handler.requestline = (
            bytes(raw_rl).decode("iso-8859-1", errors="replace").rstrip("\r\n")
            if isinstance(raw_rl, (bytes, bytearray))
            else ""
        )


def _check_http_request_framing(headers: Any, *, method: str) -> tuple[bool, str | None, bool]:
    """Validate RFC 9112 framing headers strictly across all HTTP methods.

    Returns `(ok, error_reason, has_body_framing)`.
    """
    te_vals = headers.get_all("Transfer-Encoding") or []
    if te_vals:
        return False, "chunked transfer encoding is forbidden", True
    cl_vals = headers.get_all("Content-Length") or []
    if len(cl_vals) > 1:
        return False, "duplicate Content-Length header", True
    if len(cl_vals) == 1:
        cl_s = cl_vals[0].strip()
        if not cl_s or len(cl_s) > 20 or not cl_s.isascii() or not cl_s.isdigit():
            return False, "invalid Content-Length header", True
        cl = int(cl_s, 10)
        if method.upper() in _BODYLESS_HTTP_METHODS and cl > 0:
            return False, f"{method.upper()} request must not carry a message body", True
        return True, None, cl > 0
    return True, None, False


def _is_client_disconnect_error(exc: BaseException) -> bool:
    """Return True for benign peer-reset/disconnect socket exceptions (C4-07)."""
    if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError)):
        return True
    if isinstance(exc, OSError):
        if getattr(exc, "winerror", None) in _CLIENT_DISCONNECT_WINERRORS:
            return True
        if getattr(exc, "errno", None) in _CLIENT_DISCONNECT_ERRNOS:
            return True
    return False


def _lingering_close_socket(
    conn: Any,
    *,
    max_drain_bytes: int = 262_144,
    timeout_sec: float = 0.08,
) -> None:
    """Bounded RFC 9112 §9.6 half-close + drain so Windows loopback avoids RST on 413/4xx."""
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        return
    prev_timeout: float | None = None
    try:
        prev_timeout = conn.gettimeout()
        deadline = time.monotonic() + timeout_sec
        drained = 0
        while drained < max_drain_bytes:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                break
            conn.settimeout(min(timeout_sec, rem))
            chunk = conn.recv(min(16_384, max_drain_bytes - drained))
            if not chunk:
                break
            drained += len(chunk)
    except OSError:
        pass
    finally:
        try:
            conn.settimeout(prev_timeout)
        except OSError:
            pass


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _validate_origin_header(origin: str, *, allowed_origins: frozenset[str] = frozenset()) -> bool:
    """Strictly validate an HTTP `Origin` header (allows only loopback or explicit allowlist)."""
    raw = origin.strip()
    if not raw or raw.lower() == "null":
        return False
    if raw in allowed_origins:
        return True
    try:
        parts = urlsplit(raw)
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https"):
        return False
    if not parts.netloc or "@" in parts.netloc or parts.username is not None or parts.password is not None:
        return False
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return False
    hostname = parts.hostname
    if not hostname:
        return False
    return _is_loopback_host(hostname)


def _format_loopback_http_url(host: str, port: int) -> str:
    """Format an `http://` loopback URL, preserving RFC 3986 brackets around IPv6 hosts."""
    clean = str(host).strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if ":" in clean:
        return f"http://[{clean}]:{int(port)}"
    return f"http://{clean}:{int(port)}"


def _validate_host_header(host_header: str) -> bool:
    """Verify an HTTP `Host` header targets loopback (blocks localhost DNS rebinding)."""
    raw = host_header.strip()
    if not raw or any(ch.isspace() for ch in raw) or "/" in raw or "@" in raw:
        return False
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return False
        hostname = raw[1:end]
        rest = raw[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isascii() or not rest[1:].isdigit():
                return False
            if not (1 <= int(rest[1:], 10) <= 65535):
                return False
        return _is_loopback_host(hostname)
    hostname, sep, port_str = raw.rpartition(":")
    if not sep:
        hostname = raw
    else:
        if not port_str.isascii() or not port_str.isdigit():
            return False
        if not (1 <= int(port_str, 10) <= 65535):
            return False
    if ":" in hostname:
        return False
    return _is_loopback_host(hostname)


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
        erc8004_context: Erc8004AccountabilityContext | None = None,
        x402_client: Any | None = None,
        ap2_issuer_keys: Mapping[str, Any] | None = None,
        expected_lattice_scale: int | None = None,
        clock: Callable[[], int] | None = None,
        owns_store: bool = False,
        owns_journal: bool = False,
        persist_path: Path | str | None = None,
        save_on_exit: bool = False,
        write_through: bool = False,
        _initial_persisted_state_hash: str | None = None,
        _checkpoint_on_mount: str | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._passport = passport
        self._store = store
        self._owns_store = owns_store
        if nonce_journal is None:
            # Share the state SQLite connection so mint nonces and passport state commit
            # inside a single BEGIN IMMEDIATE transaction (eliminates cross-DB SIGKILL split).
            self._journal = WarrantNonceJournal.attach_connection(
                store.connection, lock=store.writer_lock, path=store.path
            )
            self._owns_journal = False
        else:
            self._journal = nonce_journal
            self._owns_journal = owns_journal
        self._active_tx_db: sqlite3.Connection | None = None
        self._host_key = _SealedHostKey(seal_keypair) if seal_keypair is not None else None
        self._credit_context = credit_context
        self._erc8004_context = erc8004_context
        self._x402_client = x402_client
        if expected_lattice_scale is None:
            eff_scale = int(getattr(x402_client, "expected_lattice_scale", 1)) if x402_client is not None else 1
        else:
            eff_scale = expected_lattice_scale
        if type(eff_scale) is not int or eff_scale <= 0:
            raise PassportValidationError(
                "expected_lattice_scale must be a positive integer", error_code="E_INVALID_PARAMS"
            )
        if x402_client is not None:
            client_scale = getattr(x402_client, "expected_lattice_scale", 1)
            if client_scale != eff_scale:
                raise PassportValidationError(
                    f"x402_client expected_lattice_scale {client_scale} != runtime {eff_scale}",
                    error_code="E_INVALID_PARAMS",
                )
        self._expected_lattice_scale = eff_scale
        self._ap2_issuer_keys: dict[str, Any] = dict(ap2_issuer_keys or {})
        self._seen_admin_nonces: dict[str, int] = {}
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._cached_policy_json = jcs_encode(passport.policy.to_dict()).decode("utf-8")
        self._persist_path: Path | None = (
            Path(persist_path).resolve(strict=False) if persist_path is not None else None
        )
        self._save_on_exit = bool(save_on_exit)
        self._write_through = bool(write_through)
        self._last_persisted_state_hash: str | None = _initial_persisted_state_hash
        self._closed = False

        eff_checkpoint = _checkpoint_on_mount
        if (
            eff_checkpoint is None
            and (self._write_through or self._save_on_exit)
            and self._persist_path is not None
            and self._host_key is not None
        ):
            try:
                if self._persist_path.is_file():
                    disk_pp = self._host_key.unseal(
                        self._persist_path.read_bytes(),
                        expected_owner_pubkey=passport.owner_pubkey,
                    )
                    if disk_pp.passport_id == passport.passport_id and hmac.compare_digest(
                        disk_pp.state_hash, passport.state_hash
                    ):
                        eff_checkpoint = os.path.normcase(str(self._persist_path))
                        if self._last_persisted_state_hash is None:
                            self._last_persisted_state_hash = passport.state_hash
            except (OSError, PassportError):
                pass

        self._store.mount_passport(passport, now=self._now(), checkpoint_path=eff_checkpoint)
        self._seed_journal_from_passport(passport)

    @property
    def expected_lattice_scale(self) -> int:
        return self._expected_lattice_scale

    @classmethod
    def open_sealed(
        cls,
        passport_path: Path | str,
        seal_keypair: HybridKeyPair,
        state_db_path: Path | str,
        *,
        credit_context: CreditPresentationContext | None = None,
        expected_lattice_scale: int | None = None,
        clock: Callable[[], int] | None = None,
        save_on_exit: bool = True,
        write_through: bool = True,
        persist_path: Path | str | None = None,
    ) -> PassportRuntime:
        src_path = Path(passport_path).resolve(strict=False)
        raw = src_path.read_bytes()
        passport = unseal_passport(raw, seal_keypair)
        eff_persist = (
            Path(persist_path).resolve(strict=False)
            if persist_path is not None
            else (src_path if (save_on_exit or write_through) else None)
        )
        norm_src = os.path.normcase(str(src_path))
        same_path = eff_persist is not None and norm_src == os.path.normcase(str(eff_persist))
        init_hash: str | None = passport.state_hash if same_path else None
        recovered_from_wal = False
        store = PassportStateStore(state_db_path)
        try:
            with store.transaction() as db:
                hwm = store.get_hwm_in_tx(db, passport.passport_id)
                if hwm is not None:
                    pseq = passport.policy.policy_seq
                    sseq = passport.state.state_seq
                    spent = passport.state.total_spent
                    strictly_behind = (
                        pseq <= hwm.max_policy_seq
                        and sseq <= hwm.max_state_seq
                        and spent <= hwm.max_total_spent
                        and (pseq, sseq, spent) < (hwm.max_policy_seq, hwm.max_state_seq, hwm.max_total_spent)
                    )
                    if strictly_behind:
                        ckpt = store.get_sealed_checkpoint_in_tx(db, passport.passport_id)
                        pending_hashes = ckpt.pending_state_hashes if ckpt is not None else ()
                        if (
                            ckpt is not None
                            and ckpt.pending_state_hash
                            and ckpt.pending_state_hash not in pending_hashes
                        ):
                            pending_hashes = (*pending_hashes, ckpt.pending_state_hash)
                        ckpt_matches = (
                            ckpt is not None
                            and ckpt.persist_path == norm_src
                            and (
                                (
                                    bool(ckpt.persisted_state_hash)
                                    and hmac.compare_digest(passport.state_hash, ckpt.persisted_state_hash)
                                )
                                or any(
                                    bool(ph) and hmac.compare_digest(passport.state_hash, ph)
                                    for ph in pending_hashes
                                )
                            )
                        )
                        if ckpt_matches:
                            cur_row = db.execute(
                                "SELECT owner_pubkey, root_agent_pubkey, policy_json, state_json, "
                                "state_hash, snapshot_signature "
                                "FROM passport_current WHERE passport_id = ?",
                                (passport.passport_id,),
                            ).fetchone()
                            if (
                                cur_row is not None
                                and str(cur_row[0]) == passport.owner_pubkey
                                and str(cur_row[1]) == passport.root_agent_pubkey
                            ):
                                pol = OwnerPolicy.from_dict(
                                    strict_json_loads_bytes(str(cur_row[2]).encode("utf-8")),
                                    verify=True,
                                    expected_owner_pubkey=passport.owner_pubkey,
                                )
                                st = PassportState.from_dict(strict_json_loads_bytes(str(cur_row[3]).encode("utf-8")))
                                cand = UnsealedPassport(
                                    passport_id=passport.passport_id,
                                    owner_pubkey=passport.owner_pubkey,
                                    root_agent_pubkey=passport.root_agent_pubkey,
                                    policy=pol,
                                    state=st,
                                    credit_tier_handle=passport.credit_tier_handle,
                                    warrant_authority=passport.warrant_authority,
                                    state_hash=str(cur_row[4]),
                                    snapshot_signature=str(cur_row[5]),
                                    signer=passport.signer,
                                )
                                cand.verify_integrity()
                                if hmac.compare_digest(cand.state_hash, hwm.last_state_hash):
                                    passport = cand
                                    init_hash = None
                                    recovered_from_wal = True

            rt = cls(
                passport,
                store,
                nonce_journal=None,
                seal_keypair=seal_keypair,
                credit_context=credit_context,
                expected_lattice_scale=expected_lattice_scale,
                clock=clock,
                owns_store=True,
                owns_journal=False,
                persist_path=eff_persist,
                save_on_exit=save_on_exit,
                write_through=write_through,
                _initial_persisted_state_hash=init_hash,
                _checkpoint_on_mount=(norm_src if (same_path and not recovered_from_wal) else None),
            )
            if recovered_from_wal and eff_persist is not None:
                with rt._lock:
                    rt._persist_locked(Path(eff_persist), force=True)
            return rt
        except BaseException:
            store.close()
            raise

    def _seed_journal_from_passport(self, passport: UnsealedPassport) -> None:
        if not passport.state.warrants:
            return
        if self._journal.shares_connection(self._store.connection):
            with self._store.transaction() as db:
                for rec in passport.state.warrants:
                    w = rec.get("warrant")
                    if isinstance(w, dict) and "domain_id" in w and "nonce" in w and "warrant_id" in w:
                        self._journal.seed_mint_nonce_in_tx(
                            db,
                            int(w["domain_id"]),
                            str(w["nonce"]),
                            str(w["warrant_id"]),
                            now=int(w.get("issued_at", 0)),
                        )
            return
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
            if self._closed:
                return
            self._closed = True
            try:
                if self._save_on_exit and self._persist_path is not None and self._host_key is not None:
                    try:
                        self._persist_locked(self._persist_path)
                    except Exception:
                        if self._owns_store:
                            raise
            finally:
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
        p = self._refresh_from_store_locked()
        st = copy.deepcopy(p.state)
        reclaim_expired_warrants(st, now=self._now())
        return p, st

    def reclaim_expired(self) -> int:
        """Persist automatic reclamation for any currently expired active warrants."""
        ts = self._now()
        with self._lock:
            with self._store.transaction() as db:
                cand, pol_json = self._load_candidate_in_tx(db)
                initial_warrants = copy.deepcopy(cand.state.warrants)
                reclaimed = reclaim_expired_warrants(cand.state, now=ts)
                if cand.state.warrants == initial_warrants and reclaimed == 0:
                    self._commit_candidate(cand, pol_json, persist=False)
                    return 0
                cand.state.state_seq += 1
                cand.state.updated_at = max(ts, cand.state.updated_at)
                cand.refresh_integrity()
                self._store.save_in_tx(
                    db, cand, event_type="reclaim_expired", now=ts, audit_payload={"reclaimed": reclaimed}
                )
            self._commit_candidate(cand, pol_json)
            return reclaimed

    def heartbeat_warrant(self, warrant_id: str, *, lease_sec: int | None = None) -> dict[str, Any]:
        """Refresh a worker's heartbeat lease on an active sub-warrant."""
        ts = self._now()
        with self._lock:
            with self._store.transaction() as db:
                cand, pol_json = self._load_candidate_in_tx(db)
                reclaim_expired_warrants(cand.state, now=ts)
                res = record_worker_heartbeat(cand.state, warrant_id, now=ts, lease_sec=lease_sec)
                cand.refresh_integrity()
                self._store.save_in_tx(db, cand, event_type="warrant_heartbeat", now=ts, audit_payload=res)
            self._commit_candidate(cand, pol_json)
            return {"ok": True, **res}

    def reclaim_stale_warrants(self, *, lease_sec: int = WORKER_HEARTBEAT_LEASE_SEC) -> int:
        """Reclaim crashed/silent worker sub-warrant holds exceeding `lease_sec` (default 30 s)."""
        ts = self._now()
        with self._lock:
            with self._store.transaction() as db:
                cand, pol_json = self._load_candidate_in_tx(db)
                initial_warrants = copy.deepcopy(cand.state.warrants)
                reclaimed = reclaim_stale_worker_holds(cand.state, now=ts, lease_sec=lease_sec)
                if cand.state.warrants == initial_warrants and reclaimed == 0:
                    self._commit_candidate(cand, pol_json, persist=False)
                    return 0
                cand.state.state_seq += 1
                cand.state.updated_at = max(ts, cand.state.updated_at)
                cand.refresh_integrity()
                self._store.save_in_tx(
                    db, cand, event_type="reclaim_stale", now=ts, audit_payload={"reclaimed": reclaimed, "lease_sec": lease_sec}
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
                "root_cap": p.policy.root_cap,
                "per_tx_cap": p.policy.per_tx_cap,
                "daily_cap": p.policy.daily_cap,
                "remaining": rem,
                "total_spent": st.total_spent,
                "reserved": st.reserved,
            }

    def export_sealed(
        self,
        dst_path: Path | str,
        recipient: HybridKeyPair | tuple[bytes, bytes] | None = None,
    ) -> bytes:
        target = Path(dst_path).resolve(strict=False)
        norm_dst = os.path.normcase(str(target))
        with self._lock:
            is_primary_persist = (
                self._persist_path is not None
                and norm_dst == os.path.normcase(str(self._persist_path.resolve(strict=False)))
            )
            with self._store.writer_lock:
                with get_fair_writer_lock(target):
                    if is_primary_persist:
                        if recipient is None and self._host_key is None:
                            raise PassportError("no seal key configured for export")
                        raw = self._persist_locked(target, force=True, recipient=recipient)
                        return raw if raw is not None else target.read_bytes()
                    p = self._refresh_from_store_locked()
                    if recipient is not None:
                        return export_passport_file(p, target, recipient)
                    if self._host_key is None:
                        raise PassportError("no seal key configured for export")
                    raw = self._host_key.export(p, target)
                    with _PERSISTED_HASH_LOCK:
                        _PERSISTED_HASH_BY_PATH[norm_dst] = (p.state_hash, self._host_key.composite_pubkey_hex)
                    return raw

    def _build_denial_receipt(
        self,
        *,
        tool: str,
        error_code: str,
        reason: str,
        request_bytes: bytes,
    ) -> dict[str, Any]:
        with self._lock:
            p = self._refresh_from_store_locked() if not self._closed else self._passport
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

    def _build_passport_from_raw(
        self, pol_json: str, state_json: str, state_hash: str, snapshot_signature: str
    ) -> UnsealedPassport:
        if pol_json == self._cached_policy_json:
            policy = self._passport.policy
        else:
            policy = OwnerPolicy.from_dict(
                strict_json_loads_bytes(pol_json.encode("utf-8")),
                verify=True,
                expected_owner_pubkey=self._passport.owner_pubkey,
            )
        state = PassportState.from_dict(strict_json_loads_bytes(state_json.encode("utf-8")))
        return UnsealedPassport(
            passport_id=self._passport.passport_id,
            owner_pubkey=self._passport.owner_pubkey,
            root_agent_pubkey=self._passport.root_agent_pubkey,
            policy=policy,
            state=state,
            credit_tier_handle=self._passport.credit_tier_handle,
            warrant_authority=self._passport.warrant_authority,
            state_hash=state_hash,
            snapshot_signature=snapshot_signature,
            signer=self._passport.signer,
        )

    def _load_candidate_in_tx(self, db: Any) -> tuple[UnsealedPassport, str]:
        row = db.execute(
            "SELECT policy_json, state_json, state_hash, snapshot_signature "
            "FROM passport_current WHERE passport_id = ?",
            (self._passport.passport_id,),
        ).fetchone()
        if row is None:
            raise PassportError("passport is not mounted", error_code="E_NOT_MOUNTED")
        pol_json, state_json, state_hash, snap_sig = str(row[0]), str(row[1]), str(row[2]), str(row[3])
        cand = self._build_passport_from_raw(pol_json, state_json, state_hash, snap_sig)
        return cand, pol_json

    def _refresh_from_store_locked(self) -> UnsealedPassport:
        """Reconcile cached passport with durable `PassportStateStore` under `FairFifoWriterLock`."""
        with self._store.writer_lock:
            row = self._store.load_current_raw(self._passport.passport_id)
            if row is None:
                return self._passport
            pol_json, state_json, state_hash, snap_sig = row
            if (
                pol_json == self._cached_policy_json
                and state_hash == self._passport.state_hash
                and snap_sig == self._passport.snapshot_signature
            ):
                return self._passport
            fresh = self._build_passport_from_raw(pol_json, state_json, state_hash, snap_sig)
            self._passport = fresh
            self._cached_policy_json = pol_json
            return fresh

    def _persist_locked(
        self,
        dst_path: Path,
        *,
        force: bool = False,
        recipient: HybridKeyPair | tuple[bytes, bytes] | None = None,
    ) -> bytes | None:
        if recipient is None and self._host_key is None:
            return None
        resolved_dst = dst_path.resolve(strict=False)
        norm_dst = os.path.normcase(str(resolved_dst))
        pub_hex = self._host_key.composite_pubkey_hex if (recipient is None and self._host_key is not None) else None
        with self._store.writer_lock:
            with get_fair_writer_lock(resolved_dst):
                for _ in range(64):
                    p = self._refresh_from_store_locked()
                    if not force and resolved_dst.is_file():
                        if self._last_persisted_state_hash == p.state_hash:
                            with _PERSISTED_HASH_LOCK:
                                _PERSISTED_HASH_BY_PATH[norm_dst] = (p.state_hash, pub_hex)
                            return
                        with _PERSISTED_HASH_LOCK:
                            prev = _PERSISTED_HASH_BY_PATH.get(norm_dst)
                        if prev == (p.state_hash, pub_hex):
                            self._last_persisted_state_hash = p.state_hash
                            return
                        ckpt0 = self._store.get_sealed_checkpoint(p.passport_id)
                        if (
                            ckpt0 is not None
                            and ckpt0.persist_path == norm_dst
                            and ckpt0.pending_state_hash is None
                            and not ckpt0.pending_state_hashes
                            and hmac.compare_digest(ckpt0.persisted_state_hash, p.state_hash)
                        ):
                            with _PERSISTED_HASH_LOCK:
                                _PERSISTED_HASH_BY_PATH[norm_dst] = (p.state_hash, pub_hex)
                            self._last_persisted_state_hash = p.state_hash
                            return
                    ts_now = self._now()
                    self._store.begin_sealed_checkpoint(
                        p.passport_id,
                        norm_dst,
                        p.state_hash,
                        now=ts_now,
                        policy_seq=p.policy.policy_seq,
                        state_seq=p.state.state_seq,
                        total_spent=p.state.total_spent,
                    )
                    with self._store.transaction() as db:
                        latest, latest_pol_json = self._load_candidate_in_tx(db)
                        self._passport = latest
                        self._cached_policy_json = latest_pol_json
                        ckpt = self._store.get_sealed_checkpoint_in_tx(db, latest.passport_id)
                        if (
                            ckpt is not None
                            and ckpt.persist_path == norm_dst
                            and (latest.policy.policy_seq, latest.state.state_seq, latest.state.total_spent)
                            < (ckpt.persisted_policy_seq, ckpt.persisted_state_seq, ckpt.persisted_total_spent)
                        ):
                            return
                        if (
                            not force
                            and resolved_dst.is_file()
                            and ckpt is not None
                            and ckpt.persist_path == norm_dst
                            and hmac.compare_digest(ckpt.persisted_state_hash, latest.state_hash)
                        ):
                            self._store.confirm_sealed_checkpoint_in_tx(db, latest, norm_dst, now=ts_now)
                            with _PERSISTED_HASH_LOCK:
                                _PERSISTED_HASH_BY_PATH[norm_dst] = (latest.state_hash, pub_hex)
                            self._last_persisted_state_hash = latest.state_hash
                            return
                        if not hmac.compare_digest(latest.state_hash, p.state_hash):
                            continue
                        raw = (
                            export_passport_file(latest, resolved_dst, recipient)
                            if recipient is not None
                            else self._host_key.export(latest, resolved_dst)  # type: ignore[union-attr]
                        )
                        self._store.confirm_sealed_checkpoint_in_tx(db, latest, norm_dst, now=ts_now)
                    with _PERSISTED_HASH_LOCK:
                        if pub_hex is not None:
                            _PERSISTED_HASH_BY_PATH[norm_dst] = (latest.state_hash, pub_hex)
                        else:
                            _PERSISTED_HASH_BY_PATH.pop(norm_dst, None)
                    self._last_persisted_state_hash = latest.state_hash if pub_hex is not None else None
                    return raw
                raise PassportError("sealed passport write-through contended beyond retry limit", error_code="E_BUSY")

    def _commit_candidate(self, cand: UnsealedPassport, pol_json: str, *, persist: bool = True) -> None:
        self._passport = cand
        self._cached_policy_json = pol_json
        if persist and self._write_through and self._persist_path is not None and self._host_key is not None:
            self._persist_locked(self._persist_path)

    @staticmethod
    def _resolve_idempotency_hit(
        cached: tuple[str, str, dict[str, Any]],
        *,
        tool: str,
        args_hash: str,
        request_id: str,
    ) -> dict[str, Any]:
        c_tool, c_hash, c_resp = cached
        if c_tool == tool and hmac.compare_digest(c_hash, args_hash):
            if c_resp.get("ok") is False and isinstance(c_resp.get("error_code"), str):
                raise PassportValidationError(
                    str(c_resp.get("error", "request previously failed after commitment")),
                    error_code=str(c_resp["error_code"]),
                )
            return copy.deepcopy(c_resp)
        raise PassportValidationError(
            f"request_id {request_id!r} already used with different arguments",
            error_code="E_IDEMPOTENCY_CONFLICT",
        )

    def _check_x402_seq_bounds(
        self,
        eff_seq: int,
        *,
        max_seq: int | None = None,
        req_obj: Mapping[str, Any] | None = None,
        pay_to: str | None = None,
    ) -> None:
        from . import ap2_bridge as _ap2

        if eff_seq < 1:
            raise PassportValidationError(
                f"ap2_seq_exceeds_max: x402 seq {eff_seq} must be >= 1",
                error_code="E_X402_ERROR",
            )
        if max_seq is not None and eff_seq > max_seq:
            raise PassportValidationError(
                f"ap2_seq_exceeds_max: x402 seq {eff_seq} exceeds AP2 mandate max_seq {max_seq}",
                error_code="E_X402_ERROR",
            )
        default_pred = _ap2.default_mandate_predicate_hash()
        is_default_pred = False
        if req_obj is not None:
            extra = req_obj.get("extra")
            if isinstance(extra, Mapping):
                raw_pred = extra.get("slot3PredicateHash")
                if isinstance(raw_pred, str) and raw_pred.lower() == default_pred.hex():
                    is_default_pred = True
        if not is_default_pred and self._x402_client is not None:
            warrant = (
                (self._x402_client.warrants.get(pay_to) if pay_to else None)
                or self._x402_client.warrants.get("*")
                or self._x402_client.default_warrant
            )
            if warrant is None and not pay_to and len(self._x402_client.warrants) == 1:
                warrant = next(iter(self._x402_client.warrants.values()))
            if warrant is not None and warrant.predicate_hash == default_pred:
                is_default_pred = True
        if is_default_pred and eff_seq > _ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ:
            raise PassportValidationError(
                f"ap2_seq_exceeds_max: x402 seq {eff_seq} exceeds default mandate predicate max_seq "
                f"{_ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ}",
                error_code="E_X402_ERROR",
            )

    def _allocate_and_sign_x402(
        self,
        db: sqlite3.Connection,
        passport_id: str,
        req: Mapping[str, Any],
        resource: Mapping[str, Any],
        *,
        url: str,
        method: str,
        ap2_mandate: str | None,
        cp_bytes: bytes | None,
        seq_opt: int | None,
        expected_scale: int,
        expected_asset: str,
        amount: int,
        expected_pay_to: str | None = None,
        allowed_merchants: Iterable[str] | None = None,
        include_ap2_mandate: bool = True,
        expected_mandate_id16: bytes | None = None,
        max_seq: int | None = None,
        seq_sink: list[tuple[bytes, int]] | None = None,
    ) -> tuple[str, str | None, bytes, bytes, int]:
        assert self._x402_client is not None
        pay_to = str(req.get("payTo", ""))
        eff_mid16 = self._x402_client.resolve_mandate_id16(pay_to)
        if expected_mandate_id16 is not None and not hmac.compare_digest(eff_mid16, expected_mandate_id16):
            raise PassportAuthError(
                "AP2 mandate_id16 does not match x402 warrant mandate_id16", error_code="E_AP2_ERROR"
            )
        min_next = self._x402_client.peek_next_seq(eff_mid16)
        seq_floor = max(
            self._store.peek_x402_seq_in_tx(db, passport_id, self._x402_client.agent_pk.hex(), eff_mid16.hex()),
            min_next,
        )
        cand_seq = seq_floor if seq_opt is None else seq_opt
        if seq_opt is not None:
            self._store.check_x402_seq_acceptable_in_tx(
                db, passport_id, self._x402_client.agent_pk.hex(), eff_mid16.hex(), seq_opt
            )
        self._check_x402_seq_bounds(cand_seq, max_seq=max_seq, req_obj=req, pay_to=pay_to)
        eff_seq = self._store.allocate_x402_seq_in_tx(
            db,
            passport_id,
            self._x402_client.agent_pk.hex(),
            eff_mid16.hex(),
            min_next_seq=min_next,
            explicit_seq=seq_opt,
        )
        if seq_sink is not None:
            seq_sink.append((eff_mid16, eff_seq + 1))
        _, pay_sig_b64, w_hdr, receipt97 = self._x402_client.sign_payment_for_requirement(
            req,
            resource,
            url=url,
            method=method,
            ap2_mandate=ap2_mandate,
            mandate_id16=eff_mid16,
            credit_proof149=cp_bytes,
            seq=eff_seq,
            max_seq=max_seq,
            lattice_scale=expected_scale,
            expected_asset=expected_asset,
            authorized_spend_cap=amount,
            expected_pay_to=expected_pay_to,
            allowed_merchants=allowed_merchants,
            include_ap2_mandate=include_ap2_mandate,
        )
        return pay_sig_b64, w_hdr, receipt97, eff_mid16, eff_seq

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
                    return self._resolve_idempotency_hit(
                        cached, tool=tool, args_hash=args_hash, request_id=request_id
                    )
                cand, pol_json = self._load_candidate_in_tx(db)
                prev_tx_db = self._active_tx_db
                self._active_tx_db = db
                try:
                    payload, event_type, audit_info = mutate_fn(cand, ts)
                finally:
                    self._active_tx_db = prev_tx_db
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

    def verify_admin_request(
        self,
        *,
        method: str,
        path: str,
        body: bytes,
        headers: Mapping[str, str],
        admin_token: str | None = None,
    ) -> str:
        """Authenticate a `/admin/*` call via owner-signed Schnorr headers or configured admin token."""
        lower = {k.lower(): v for k, v in headers.items()}
        sig_hex = lower.get("x-valun-owner-signature", "").strip()
        ts_raw = lower.get("x-valun-owner-timestamp", "").strip()
        nonce_hex = lower.get("x-valun-owner-nonce", "").strip()
        if sig_hex or ts_raw or nonce_hex:
            if not (sig_hex and ts_raw and nonce_hex):
                raise PassportAuthError(
                    "incomplete owner-signed admin headers",
                    error_code="E_ADMIN_AUTH_REQUIRED",
                )
            try:
                ts_val = int(ts_raw, 10)
            except ValueError as exc:
                raise PassportAuthError("invalid X-Valun-Owner-Timestamp", error_code="E_ADMIN_AUTH_REQUIRED") from exc
            now_ts = self._now()
            if abs(now_ts - ts_val) > ADMIN_AUTH_CLOCK_SKEW_SEC:
                raise PassportAuthError("owner-signed admin request expired", error_code="E_ADMIN_AUTH_REQUIRED")
            try:
                nonce_clean = validate_hex(nonce_hex, 16, "nonce")
                sig_clean = validate_hex(sig_hex, 65, "signature")
            except PassportValidationError as exc:
                raise PassportAuthError(str(exc), error_code="E_ADMIN_AUTH_REQUIRED") from exc
            payload = {
                "method": method.upper(),
                "path": path,
                "passport_id": self.passport_id,
                "timestamp": ts_val,
                "nonce": nonce_clean,
                "body_sha256": hashlib.sha256(body).hexdigest(),
            }
            digest = domain_digest(ADMIN_REQUEST_TAG, payload)
            if not schnorr_verify_ergo(
                bytes.fromhex(sig_clean),
                digest,
                bytes.fromhex(self.owner_pubkey),
            ):
                raise PassportAuthError("invalid owner signature on admin request", error_code="E_ADMIN_AUTH_REQUIRED")
            with self._lock:
                cutoff = now_ts - ADMIN_AUTH_CLOCK_SKEW_SEC
                stale = [k for k, v in self._seen_admin_nonces.items() if v < cutoff]
                for k in stale:
                    del self._seen_admin_nonces[k]
                if nonce_clean in self._seen_admin_nonces:
                    raise PassportAuthError("replayed owner admin request nonce", error_code="E_ADMIN_AUTH_REQUIRED")
                self._seen_admin_nonces[nonce_clean] = ts_val
            return "owner_sig"

        if admin_token:
            tok = lower.get("x-valun-admin-token", "").strip()
            if not tok:
                auth_hdr = lower.get("authorization", "").strip()
                if auth_hdr.lower().startswith("bearer "):
                    tok = auth_hdr[7:].strip()
            if tok and hmac.compare_digest(tok, admin_token):
                return "admin_token"

        raise PassportAuthError(
            "admin endpoint requires verified owner-signed headers or admin token",
            error_code="E_ADMIN_AUTH_REQUIRED",
        )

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
            allowed={
                "domain",
                "amount",
                "request_id",
                "scheme",
                "url",
                "unit",
                "warrant_id",
                "memo",
                "payment_required",
                "method",
                "ap2_mandate",
                "credit_proof_b64",
                "seq",
                "pay_to",
                "execute_http",
            },
            required={"domain", "amount", "request_id"},
            context="valun_pay",
        )
        req_id = _require_request_id(obj["request_id"])
        domain = normalize_domain(obj["domain"])
        scheme = normalize_scheme(obj.get("scheme", "https"))
        url = obj.get("url")
        pr_raw = obj.get("payment_required")
        is_x402 = scheme == "valun-netted" or pr_raw is not None
        if url is not None:
            u_scheme, u_domain = parse_target_url(url)
            if is_x402 and scheme == "valun-netted":
                if u_scheme not in ("http", "https") or u_domain != domain:
                    raise PassportValidationError(
                        "url scheme/host does not match valun-netted domain",
                        error_code="E_DOMAIN_DENIED",
                    )
            elif u_scheme != scheme or u_domain != domain:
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
        http_method = str(obj.get("method", "POST")).upper()
        if http_method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise PassportValidationError(f"unsupported HTTP method {http_method!r}", error_code="E_INVALID_PARAMS")
        ap2_mandate = obj.get("ap2_mandate")
        if ap2_mandate is not None and (not isinstance(ap2_mandate, str) or not ap2_mandate or len(ap2_mandate) > 65_536):
            raise PassportValidationError("invalid ap2_mandate", error_code="E_AP2_ERROR")
        cp_b64 = obj.get("credit_proof_b64")
        cp_bytes: bytes | None = None
        if cp_b64 is not None:
            if not isinstance(cp_b64, str) or len(cp_b64) > 512:
                raise PassportValidationError("invalid credit_proof_b64", error_code="E_INVALID_PARAMS")
            try:
                pad = "=" * ((4 - len(cp_b64) % 4) % 4)
                cp_bytes = base64.urlsafe_b64decode(cp_b64.encode("ascii") + pad.encode("ascii"))
            except Exception as exc:
                raise PassportValidationError("malformed credit_proof_b64", error_code="E_INVALID_PARAMS") from exc
        seq_opt = obj.get("seq")
        if seq_opt is not None:
            seq_opt = validate_u63(seq_opt, "seq")
            if seq_opt >= MAX_I63:
                raise PassportValidationError(
                    f"x402 seq exhausted: {seq_opt} >= {MAX_I63}",
                    error_code="E_INVALID_PARAMS",
                )
        execute_http = obj.get("execute_http", True)
        if not isinstance(execute_http, bool):
            raise PassportValidationError("execute_http must be boolean", error_code="E_INVALID_PARAMS")

        decoded_pr: dict[str, Any] | None = None
        chosen_req: dict[str, Any] | None = None
        pr_resource: dict[str, Any] | None = None
        if pr_raw is not None:
            from . import x402_netted as _x402

            try:
                if isinstance(pr_raw, str):
                    decoded_pr = _x402.decode_x402_header(pr_raw)
                elif isinstance(pr_raw, dict):
                    decoded_pr = dict(pr_raw)
                else:
                    raise PassportValidationError("payment_required must be base64 string or object", error_code="E_X402_ERROR")
                if decoded_pr.get("x402Version") != _x402.X402_VERSION:
                    raise PassportValidationError("unsupported x402Version in payment_required", error_code="E_X402_ERROR")
                res_obj = decoded_pr.get("resource")
                if not isinstance(res_obj, dict) or not isinstance(res_obj.get("url"), str):
                    raise PassportValidationError("payment_required missing resource.url", error_code="E_X402_ERROR")
                pr_resource = dict(res_obj)
                _, r_domain = parse_target_url(pr_resource["url"])
                if r_domain != domain:
                    raise PassportValidationError("payment_required resource.url domain mismatch", error_code="E_DOMAIN_DENIED")
                if url is not None and _x402.normalize_request_url(url) != _x402.normalize_request_url(pr_resource["url"]):
                    raise PassportValidationError("payment_required resource.url does not match url", error_code="E_DOMAIN_DENIED")
                accepts = decoded_pr.get("accepts")
                if not isinstance(accepts, list):
                    raise PassportValidationError("payment_required missing accepts list", error_code="E_X402_ERROR")
                for item in accepts:
                    if isinstance(item, dict) and item.get("scheme") == _x402.X402_SCHEME:
                        chosen_req = dict(item)
                        break
                if chosen_req is None:
                    raise PassportValidationError("payment_required does not accept valun-netted", error_code="E_X402_ERROR")
                btc_net = self._x402_client.btc_network if self._x402_client is not None else "offline"
                _x402.assert_x402_network_allowed(str(chosen_req.get("network", "")), btc_network=btc_net)
                quoted_amt = parse_atomic_int_str(str(chosen_req.get("amount", "")), allow_zero=False, name="quoted_amount")
                if quoted_amt != amount:
                    raise PassportValidationError(
                        f"quoted amount {quoted_amt} does not match authorized amount {amount}",
                        error_code="E_X402_ERROR",
                    )
                if obj.get("pay_to") is not None and str(chosen_req.get("payTo", "")) != str(obj["pay_to"]):
                    raise PassportValidationError("payment_required payTo mismatch", error_code="E_X402_ERROR")
            except PassportError:
                raise
            except MainnetActivationBlockedError:
                raise
            except _x402.X402Error as exc:
                raise PassportValidationError(str(exc), error_code="E_X402_ERROR") from exc

        verified_ap2_cache: dict[str, Any] = {}

        def _verify_ap2_raw(raw_jwt: Any, ts: int, *, check_amount: int) -> Any:
            if not isinstance(raw_jwt, str) or not raw_jwt or len(raw_jwt) > 65_536:
                raise PassportValidationError("invalid ap2_mandate", error_code="E_AP2_ERROR")
            cached_v = verified_ap2_cache.get(raw_jwt)
            if cached_v is None:
                from . import ap2_bridge as _ap2
                from . import x402_netted as _x402

                iss = _x402._extract_unverified_jwt_issuer(raw_jwt)
                issuer_pub = self._ap2_issuer_keys.get(iss) if iss else None
                if issuer_pub is None:
                    raise PassportAuthError("untrusted or unconfigured AP2 mandate issuer", error_code="E_AP2_ERROR")
                try:
                    cached_v = _ap2.verify_ap2_sd_jwt(
                        raw_jwt,
                        issuer_pub,
                        now=ts,
                        expected_issuer=iss,
                        require_all_disclosed=True,
                    )
                except _ap2.AP2Error as exc:
                    raise PassportAuthError(str(exc), error_code="E_AP2_ERROR") from exc
                verified_ap2_cache[raw_jwt] = cached_v
            if cached_v.max_amount is not None and check_amount > cached_v.max_amount:
                raise DelegationError(
                    f"amount {check_amount} exceeds AP2 mandate max_amount {cached_v.max_amount}",
                    error_code="E_CAP_EXCEEDED",
                )
            if cached_v.per_tx_max_amount is not None and check_amount > cached_v.per_tx_max_amount:
                raise DelegationError(
                    f"amount {check_amount} exceeds AP2 mandate per_tx_max_amount {cached_v.per_tx_max_amount}",
                    error_code="E_PER_TX_CAP",
                )
            return cached_v

        raw_pay_to = obj.get("pay_to")
        if raw_pay_to is not None and (not isinstance(raw_pay_to, str) or not raw_pay_to.strip()):
            raise PassportValidationError("invalid pay_to", error_code="E_INVALID_PARAMS")
        req_pay_to: str | None = raw_pay_to

        def _resolve_verified_ap2(
            pay_to_val: str | None,
            ts: int,
            *,
            check_amount: int,
        ) -> tuple[str | None, Any | None, bytes | None]:
            caller_v = _verify_ap2_raw(ap2_mandate, ts, check_amount=check_amount) if ap2_mandate is not None else None
            raw_jwt, eff_v, eff_mid16 = ap2_mandate, caller_v, None
            if is_x402 and self._x402_client is not None:
                from . import x402_netted as _x402

                try:
                    client_jwt = self._x402_client.resolve_ap2_mandate(pay_to_val, None)
                except _x402.X402Error as exc:
                    raise PassportAuthError(str(exc), error_code="E_AP2_ERROR") from exc
                if client_jwt is not None:
                    client_v = _verify_ap2_raw(client_jwt, ts, check_amount=check_amount)
                    if caller_v is not None and (
                        not hmac.compare_digest(caller_v.mandate_id16, client_v.mandate_id16)
                        or caller_v.agent_pk != client_v.agent_pk
                    ):
                        raise PassportAuthError(
                            "AP2 mandate does not match configured x402 mandate", error_code="E_AP2_ERROR"
                        )
                    raw_jwt, eff_v = (ap2_mandate, caller_v) if caller_v is not None else (client_jwt, client_v)
                if eff_v is not None or self._x402_client.default_mandate_id16 is not None or self._x402_client.mandate_ids:
                    try:
                        eff_mid16 = self._x402_client.resolve_mandate_id16(pay_to_val)
                    except _x402.X402Error as exc:
                        raise PassportAuthError(str(exc), error_code="E_AP2_ERROR") from exc
                if eff_v is not None and eff_mid16 is not None and not hmac.compare_digest(eff_v.mandate_id16, eff_mid16):
                    raise PassportAuthError(
                        "AP2 mandate_id16 does not match configured x402 mandate_id16", error_code="E_AP2_ERROR"
                    )
            return raw_jwt, eff_v, eff_mid16

        def _validate_and_apply(
            cand: UnsealedPassport,
            ts: int,
            *,
            req_obj: Mapping[str, Any] | None,
            defer_ap2_merchant: bool,
            allow_lower_quote: bool,
            eff_verified_ap2: Any | None = None,
            charge_zero: bool = False,
        ) -> tuple[dict[str, Any], str | None, int]:
            if unit is not None and unit != cand.policy.unit:
                raise PassportValidationError(
                    f"requested unit {unit!r} != passport unit {cand.policy.unit!r}",
                    error_code="E_UNIT_MISMATCH",
                )

            eff_amount = 0 if charge_zero else amount
            expected_asset = UNIT_TO_X402_ASSET.get(cand.policy.unit)
            expected_scale = self._expected_lattice_scale
            if is_x402:
                from . import ap2_bridge as _ap2

                if expected_asset is None:
                    raise PassportValidationError(
                        f"unsupported passport unit {cand.policy.unit!r} for x402 payment",
                        error_code="E_UNIT_MISMATCH",
                    )
                if self._x402_client is not None:
                    client_scale = getattr(self._x402_client, "expected_lattice_scale", 1)
                    if client_scale != expected_scale:
                        raise PassportValidationError(
                            f"x402 client pinned lattice_scale {client_scale} != proxy expected {expected_scale}",
                            error_code="E_X402_ERROR",
                        )
                if req_obj is not None:
                    quoted_amt_chk = parse_atomic_int_str(
                        str(req_obj.get("amount", "")), allow_zero=False, name="quoted_amount"
                    )
                    if allow_lower_quote:
                        if quoted_amt_chk > amount:
                            raise PassportValidationError(
                                f"quoted amount {quoted_amt_chk} exceeds authorized amount {amount}",
                                error_code="E_X402_ERROR",
                            )
                        eff_amount = quoted_amt_chk
                    elif quoted_amt_chk != amount:
                        raise PassportValidationError(
                            f"quoted amount {quoted_amt_chk} does not match authorized amount {amount}",
                            error_code="E_X402_ERROR",
                        )
                    quoted_asset = req_obj.get("asset")
                    if type(quoted_asset) is not str or quoted_asset != expected_asset:
                        raise PassportValidationError(
                            f"x402 quoted asset {quoted_asset!r} != expected {expected_asset!r} for unit {cand.policy.unit!r}",
                            error_code="E_UNIT_MISMATCH",
                        )
                    raw_extra = req_obj.get("extra")
                    if raw_extra is not None and not isinstance(raw_extra, Mapping):
                        raise PassportValidationError("payment_required extra must be an object", error_code="E_X402_ERROR")
                    extra_chk = raw_extra if isinstance(raw_extra, Mapping) else {}
                    raw_scale = extra_chk.get("latticeScale", 1)
                    if type(raw_scale) is not int or raw_scale <= 0 or raw_scale != expected_scale:
                        raise PassportValidationError(
                            f"untrusted x402 extra.latticeScale {raw_scale!r} != pinned lattice_scale {expected_scale}",
                            error_code="E_X402_ERROR",
                        )
                    signed_receipt_amount = eff_amount * expected_scale
                    auth_cap = cand.policy.root_cap
                    if warrant_id is not None:
                        wrec_chk = get_warrant_record(cand.state, warrant_id)
                        if wrec_chk is not None:
                            auth_cap = min(auth_cap, wrec_chk.remaining)
                    if (
                        signed_receipt_amount > auth_cap * expected_scale
                        or signed_receipt_amount > _ap2.PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT
                    ):
                        raise DelegationError(
                            f"signed receipt amount {signed_receipt_amount} exceeds authorized spend cap",
                            error_code="E_CAP_EXCEEDED",
                        )

            # Enforce $0/domain policy before AP2 checks on root spends, while preserving AP2-before-cap ordering.
            if eff_verified_ap2 is not None and warrant_id is None:
                _check_policy_active(cand.policy, cand.state, ts)
                _check_domain_and_scheme(
                    domain, scheme, cand.policy.allowed_domains, cand.policy.allowed_schemes, context="passport policy"
                )
            ap2_mid_hex: str | None = None
            ap2_new_spent: int | None = None
            if eff_verified_ap2 is not None:
                if not eff_verified_ap2.check_active(now=ts):
                    raise PassportAuthError("AP2 mandate is expired or not yet valid", error_code="E_AP2_ERROR")
                allowed_currencies = _UNIT_ALLOWED_AP2_CURRENCIES.get(cand.policy.unit, frozenset({cand.policy.unit}))
                if eff_verified_ap2.currency not in allowed_currencies:
                    raise PassportValidationError(
                        f"AP2 mandate currency {eff_verified_ap2.currency!r} incompatible with passport unit {cand.policy.unit!r}",
                        error_code="E_UNIT_MISMATCH",
                    )
                if req_obj is not None and eff_verified_ap2.currency != str(req_obj.get("asset", "")):
                    raise PassportValidationError(
                        f"AP2 mandate currency {eff_verified_ap2.currency!r} != x402 asset {req_obj.get('asset')!r}",
                        error_code="E_UNIT_MISMATCH",
                    )
                if eff_verified_ap2.per_tx_max_amount is not None and eff_amount > eff_verified_ap2.per_tx_max_amount:
                    raise DelegationError(
                        f"amount {eff_amount} exceeds AP2 mandate per_tx_max_amount {eff_verified_ap2.per_tx_max_amount}",
                        error_code="E_PER_TX_CAP",
                    )
                if not defer_ap2_merchant:
                    merchant_id = str(req_obj.get("payTo", "")) if req_obj is not None else (req_pay_to or domain)
                    if not eff_verified_ap2.check_merchant_allowed(merchant_id):
                        raise DelegationError(
                            f"merchant {merchant_id!r} is not authorized by AP2 mandate",
                            error_code="E_AP2_ERROR",
                        )
                if warrant_id is not None:
                    wrec_ap2 = get_warrant_record(cand.state, warrant_id)
                    if wrec_ap2 is None:
                        raise DelegationError(f"unknown warrant_id {warrant_id}", error_code="E_UNKNOWN_WARRANT")
                    expected_agent_pk = bytes.fromhex(wrec_ap2.warrant.delegate_pubkey)
                else:
                    expected_agent_pk = bytes.fromhex(cand.root_agent_pubkey)
                if eff_verified_ap2.agent_pk is not None and eff_verified_ap2.agent_pk != expected_agent_pk:
                    raise PassportAuthError(
                        "AP2 mandate agent_pk does not match authorized agent key",
                        error_code="E_AP2_ERROR",
                    )
                if (
                    self._x402_client is not None
                    and eff_verified_ap2.agent_pk is not None
                    and self._x402_client.agent_pk != eff_verified_ap2.agent_pk
                ):
                    raise PassportAuthError(
                        "AP2 mandate agent_pk does not match x402 client key",
                        error_code="E_AP2_ERROR",
                    )
                ap2_mid_hex = eff_verified_ap2.mandate_id16.hex()
                prev_ap2_spent = int(cand.state.ap2_mandate_spent.get(ap2_mid_hex, 0))
                if eff_verified_ap2.max_amount is not None and prev_ap2_spent + eff_amount > eff_verified_ap2.max_amount:
                    raise DelegationError(
                        f"cumulative AP2 spend {prev_ap2_spent + eff_amount} exceeds mandate max_amount {eff_verified_ap2.max_amount}",
                        error_code="E_CAP_EXCEEDED",
                    )
                ap2_new_spent = prev_ap2_spent + eff_amount

            # Enforce $0 default cap / delegated sub-warrant cap atomically BEFORE any x402 signing or HTTP call.
            st_target = copy.deepcopy(cand.state) if charge_zero else cand.state
            if warrant_id is None:
                res = apply_root_spend(
                    cand.policy, st_target, amount=eff_amount, domain=domain, scheme=scheme, now=ts, allow_zero=charge_zero
                )
            else:
                res = apply_subwarrant_spend(
                    cand.policy,
                    st_target,
                    warrant_id,
                    amount=eff_amount,
                    domain=domain,
                    scheme=scheme,
                    now=ts,
                    allow_zero=charge_zero,
                )
            if eff_amount > 0 and ap2_mid_hex is not None and ap2_new_spent is not None:
                cand.state.ap2_mandate_spent[ap2_mid_hex] = ap2_new_spent
            return res, expected_asset, expected_scale

        def _build_payment_receipt(cand: UnsealedPassport, res: dict[str, Any], ts: int) -> dict[str, Any]:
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
            return {**receipt_unsigned, "signature": sig}

        live_x402_http = (
            is_x402
            and chosen_req is None
            and self._x402_client is not None
            and url is not None
            and scheme == "valun-netted"
            and execute_http
        )
        if live_x402_http:
            from . import x402_netted as _x402

            assert url is not None and self._x402_client is not None
            args_hash = blake2b256(jcs_encode({"tool": "valun_pay", "args": obj})).hex()
            # Phase 0: Read-only preflight inside lock (no save_in_tx) so unauthorized/over-cap
            # calls fail closed before emitting any HTTP probe.
            with self._lock:
                with self._store.transaction() as db:
                    cached = self._store.lookup_idempotency_in_tx(db, self._passport.passport_id, req_id)
                    if cached is not None:
                        return self._resolve_idempotency_hit(
                            cached, tool="valun_pay", args_hash=args_hash, request_id=req_id
                        )
                    cand_pre, _ = self._load_candidate_in_tx(db)
                    pre_ts = self._now()
                    _, pre_verified_ap2, pre_mid16 = _resolve_verified_ap2(req_pay_to, pre_ts, check_amount=amount)
                    _validate_and_apply(
                        cand_pre,
                        pre_ts,
                        req_obj=None,
                        defer_ap2_merchant=req_pay_to is None,
                        allow_lower_quote=True,
                        eff_verified_ap2=pre_verified_ap2,
                    )
                    pre_max_seq = pre_verified_ap2.max_seq if pre_verified_ap2 is not None else None
                    if pre_mid16 is not None:
                        pre_floor = max(
                            self._store.peek_x402_seq_in_tx(
                                db, cand_pre.passport_id, self._x402_client.agent_pk.hex(), pre_mid16.hex()
                            ),
                            self._x402_client.peek_next_seq(pre_mid16),
                        )
                        if seq_opt is not None:
                            self._store.check_x402_seq_acceptable_in_tx(
                                db,
                                cand_pre.passport_id,
                                self._x402_client.agent_pk.hex(),
                                pre_mid16.hex(),
                                seq_opt,
                            )
                        self._check_x402_seq_bounds(
                            pre_floor if seq_opt is None else seq_opt,
                            max_seq=pre_max_seq,
                            req_obj=None,
                            pay_to=req_pay_to,
                        )
                    elif seq_opt is not None:
                        self._check_x402_seq_bounds(
                            seq_opt,
                            max_seq=pre_max_seq,
                            req_obj=None,
                            pay_to=req_pay_to,
                        )

            # Phase 1: Unauthenticated HTTP 402 quote probe outside SQLite transaction & lock.
            try:
                probe_resp, probed_pr, probed_req, probed_resource = self._x402_client.probe_payment_required(
                    url,
                    method=http_method,
                    max_auto_pay_amount=amount,
                )
            except (PassportError, MainnetActivationBlockedError):
                raise
            except _x402.X402Error as exc:
                raise PassportValidationError(str(exc), error_code="E_X402_ERROR") from exc
            except Exception as exc:
                raise PassportValidationError(
                    f"x402 HTTP probe failed: {type(exc).__name__}", error_code="E_X402_ERROR"
                ) from exc

            if probe_resp is not None:
                if not (200 <= probe_resp.status < 300) or (
                    isinstance(probe_resp.payment_response, dict) and probe_resp.payment_response.get("success") is False
                ):
                    reason = ""
                    if isinstance(probe_resp.payment_response, dict):
                        reason = str(probe_resp.payment_response.get("errorReason", ""))
                    raise PassportValidationError(
                        f"x402 HTTP {probe_resp.status} rejected{(': ' + reason) if reason else ''}",
                        error_code="E_X402_ERROR",
                    )

                with self._lock:
                    ts = self._now()
                    with self._store.transaction() as db:
                        cached = self._store.lookup_idempotency_in_tx(db, self._passport.passport_id, req_id)
                        if cached is not None:
                            return self._resolve_idempotency_hit(
                                cached, tool="valun_pay", args_hash=args_hash, request_id=req_id
                            )
                        cand, _ = self._load_candidate_in_tx(db)
                        _, no402_ap2, _ = _resolve_verified_ap2(req_pay_to, ts, check_amount=0)
                        res, _, _ = _validate_and_apply(
                            cand,
                            ts,
                            req_obj=None,
                            defer_ap2_merchant=req_pay_to is None,
                            allow_lower_quote=True,
                            eff_verified_ap2=no402_ap2,
                            charge_zero=True,
                        )
                        body_no402: dict[str, Any] = {
                            "ok": True,
                            "receipt": _build_payment_receipt(cand, res, ts),
                            "x402": {
                                "scheme": _x402.X402_SCHEME,
                                "status": probe_resp.status,
                                "payment_response": probe_resp.payment_response,
                                "payment_signature_header": None,
                                "warranty_header": None,
                            },
                        }
                        if cand.warrant_authority is not None:
                            body_no402["warranty_header"] = cand.warrant_authority.x_valun_warranty_header
                        if no402_ap2 is not None:
                            body_no402["ap2_mandate_id"] = no402_ap2.mandate_id
                        self._store.append_audit_in_tx(
                            db,
                            passport_id=cand.passport_id,
                            event_type="pay",
                            state_seq=cand.state.state_seq,
                            payload={"amount": 0, "domain": domain, "warrant_id": warrant_id},
                            now=ts,
                        )
                        self._store.store_idempotency_in_tx(
                            db,
                            passport_id=cand.passport_id,
                            request_id=req_id,
                            tool="valun_pay",
                            args_hash=args_hash,
                            response=body_no402,
                            now=ts,
                        )
                    return body_no402

            # Phase 2: Re-validate against fresh state, allocate durable seq, sign 97B receipt,
            # and COMMIT spend + write-through .valun BEFORE putting PAYMENT-SIGNATURE on the wire.
            assert probed_pr is not None and probed_req is not None and probed_resource is not None
            probed_req_dict = dict(probed_req)
            probed_res_dict = dict(probed_resource)
            probed_extra = probed_req_dict.get("extra") if isinstance(probed_req_dict.get("extra"), Mapping) else {}
            probed_pay_to = str(probed_req_dict.get("payTo", ""))
            eff_pay_to = str(obj["pay_to"]) if obj.get("pay_to") is not None else None
            eff_verified_ap2: Any | None = None
            seq_to_advance_p2: list[tuple[bytes, int]] = []
            with self._lock:
                ts = self._now()
                with self._store.transaction() as db:
                    cached = self._store.lookup_idempotency_in_tx(db, self._passport.passport_id, req_id)
                    if cached is not None:
                        return self._resolve_idempotency_hit(
                            cached, tool="valun_pay", args_hash=args_hash, request_id=req_id
                        )
                    cand, pol_json = self._load_candidate_in_tx(db)
                    try:
                        _x402.assert_x402_network_allowed(
                            str(probed_req_dict.get("network", "")), btc_network=self._x402_client.btc_network
                        )
                        if eff_pay_to is not None and probed_pay_to != eff_pay_to:
                            raise PassportValidationError("payment_required payTo mismatch", error_code="E_X402_ERROR")
                        quoted_amt_p2 = parse_atomic_int_str(
                            str(probed_req_dict.get("amount", "")), allow_zero=False, name="quoted_amount"
                        )
                        if quoted_amt_p2 > amount:
                            raise PassportValidationError(
                                f"quoted amount {quoted_amt_p2} exceeds authorized amount {amount}",
                                error_code="E_X402_ERROR",
                            )
                        eff_ap2_raw, eff_verified_ap2, _ = _resolve_verified_ap2(
                            probed_pay_to, ts, check_amount=quoted_amt_p2
                        )
                        allowed_merchants = eff_verified_ap2.merchant_allowlist if eff_verified_ap2 is not None else None
                        res, expected_asset_val, expected_scale_val = _validate_and_apply(
                            cand,
                            ts,
                            req_obj=probed_req_dict,
                            defer_ap2_merchant=False,
                            allow_lower_quote=True,
                            eff_verified_ap2=eff_verified_ap2,
                        )
                        charged_amount = int(res["amount"])
                        assert expected_asset_val is not None
                        pay_sig_b64, w_hdr, receipt97, signed_mid16, signed_seq = self._allocate_and_sign_x402(
                            db,
                            cand.passport_id,
                            probed_req_dict,
                            probed_res_dict,
                            url=_x402.normalize_request_url(url),
                            method=http_method,
                            ap2_mandate=eff_ap2_raw,
                            cp_bytes=cp_bytes,
                            seq_opt=seq_opt,
                            expected_scale=expected_scale_val,
                            expected_asset=expected_asset_val,
                            amount=charged_amount,
                            expected_pay_to=eff_pay_to,
                            allowed_merchants=allowed_merchants,
                            include_ap2_mandate=(eff_ap2_raw is not None),
                            expected_mandate_id16=(eff_verified_ap2.mandate_id16 if eff_verified_ap2 is not None else None),
                            max_seq=(eff_verified_ap2.max_seq if eff_verified_ap2 is not None else None),
                            seq_sink=seq_to_advance_p2,
                        )
                    except (PassportError, MainnetActivationBlockedError):
                        raise
                    except _x402.X402Error as exc:
                        raise PassportValidationError(str(exc), error_code="E_X402_ERROR") from exc
                    receipt = _build_payment_receipt(cand, res, ts)
                    committed_x402_base: dict[str, Any] = {
                        "scheme": _x402.X402_SCHEME,
                        "network": str(probed_req_dict.get("network", "")),
                        "quote_id": str(probed_extra.get("quoteId", "")),
                        "pay_to": probed_pay_to,
                        "amount": str(charged_amount),
                        "payment_signature_header": pay_sig_b64,
                        "warranty_header": w_hdr,
                        "spend_committed": True,
                    }
                    warranty_header_out = (
                        cand.warrant_authority.x_valun_warranty_header
                        if cand.warrant_authority is not None
                        else None
                    )
                    pending_body: dict[str, Any] = {
                        "ok": False,
                        "error_code": "E_X402_ERROR",
                        "error": "x402 payment already committed; delivery status pending or interrupted",
                        "spend_committed": True,
                        "receipt": receipt,
                        "x402": {**committed_x402_base, "delivery_status": "pending"},
                    }
                    if warranty_header_out is not None:
                        pending_body["warranty_header"] = warranty_header_out
                    if eff_verified_ap2 is not None:
                        pending_body["ap2_mandate_id"] = eff_verified_ap2.mandate_id
                    passport_id_val = cand.passport_id
                    state_seq_val = cand.state.state_seq
                    cand.refresh_integrity()
                    self._store.save_in_tx(
                        db,
                        cand,
                        event_type="pay",
                        now=ts,
                        audit_payload={
                            "amount": charged_amount,
                            "domain": domain,
                            "warrant_id": warrant_id,
                            "x402_seq": signed_seq,
                            "x402_delivery": "pending",
                        },
                    )
                    self._store.store_idempotency_in_tx(
                        db,
                        passport_id=passport_id_val,
                        request_id=req_id,
                        tool="valun_pay",
                        args_hash=args_hash,
                        response=pending_body,
                        now=ts,
                    )
                self._x402_client.advance_seq(signed_mid16, signed_seq + 1)
                self._commit_candidate(cand, pol_json)

            # Phase 3: Transmit signed PAYMENT-SIGNATURE outside SQLite tx & lock.
            # Spend is already irrevocably committed regardless of upstream response or timeout.
            def _record_delivery_result(
                final_response: dict[str, Any], *, event_type: str, audit_payload: dict[str, Any], strict: bool
            ) -> None:
                try:
                    with self._lock:
                        if self._closed:
                            return
                        with self._store.transaction() as db:
                            self._store.update_idempotency_in_tx(
                                db, passport_id=passport_id_val, request_id=req_id, response=final_response
                            )
                            self._store.append_audit_in_tx(
                                db,
                                passport_id=passport_id_val,
                                event_type=event_type,
                                state_seq=state_seq_val,
                                payload=audit_payload,
                                now=self._now(),
                            )
                except Exception:
                    if strict:
                        raise

            try:
                c_resp = self._x402_client.submit_signed_payment(
                    url,
                    method=http_method,
                    payment_required=probed_pr,
                    payment_signature_header=pay_sig_b64,
                    warranty_header=w_hdr,
                    receipt97=receipt97,
                )
            except MainnetActivationBlockedError as exc:
                fail_msg = f"{exc} (spend committed; signed receipt transmitted)"
                _record_delivery_result(
                    {
                        **pending_body,
                        "error_code": "E_MAINNET_BLOCKED",
                        "error": fail_msg,
                        "x402": {**committed_x402_base, "delivery_status": "failed"},
                    },
                    event_type="pay_x402_failed",
                    audit_payload={"request_id": req_id, "x402_seq": signed_seq, "error_type": type(exc).__name__},
                    strict=False,
                )
                raise
            except _x402.X402Error as exc:
                fail_msg = f"{exc} (spend committed; signed receipt transmitted)"
                _record_delivery_result(
                    {**pending_body, "error": fail_msg, "x402": {**committed_x402_base, "delivery_status": "failed"}},
                    event_type="pay_x402_failed",
                    audit_payload={
                        "request_id": req_id,
                        "x402_seq": signed_seq,
                        "error_type": type(exc).__name__,
                        "error_reason": exc.error_reason,
                    },
                    strict=False,
                )
                raise PassportValidationError(fail_msg, error_code="E_X402_ERROR") from exc
            except Exception as exc:
                fail_msg = f"x402 HTTP transport failed: {type(exc).__name__} (spend committed; signed receipt transmitted)"
                _record_delivery_result(
                    {**pending_body, "error": fail_msg, "x402": {**committed_x402_base, "delivery_status": "failed"}},
                    event_type="pay_x402_failed",
                    audit_payload={"request_id": req_id, "x402_seq": signed_seq, "error_type": type(exc).__name__},
                    strict=False,
                )
                raise PassportValidationError(fail_msg, error_code="E_X402_ERROR") from exc

            if not (200 <= c_resp.status < 300) or (
                isinstance(c_resp.payment_response, dict) and c_resp.payment_response.get("success") is False
            ):
                reason = ""
                if isinstance(c_resp.payment_response, dict):
                    reason = str(c_resp.payment_response.get("errorReason", ""))
                fail_msg = (
                    f"x402 HTTP {c_resp.status} rejected{(': ' + reason) if reason else ''} "
                    "(spend committed; signed receipt transmitted)"
                )
                _record_delivery_result(
                    {
                        **pending_body,
                        "error": fail_msg,
                        "x402": {
                            **committed_x402_base,
                            "status": c_resp.status,
                            "delivery_status": "failed",
                        },
                    },
                    event_type="pay_x402_failed",
                    audit_payload={
                        "request_id": req_id,
                        "x402_seq": signed_seq,
                        "http_status": c_resp.status,
                        "error_reason": reason,
                    },
                    strict=False,
                )
                raise PassportValidationError(fail_msg, error_code="E_X402_ERROR")

            final_x402_info = {
                "scheme": _x402.X402_SCHEME,
                "status": c_resp.status,
                "payment_response": c_resp.payment_response,
                "payment_signature_header": c_resp.payment_signature_header,
                "warranty_header": c_resp.warranty_header,
            }
            final_body: dict[str, Any] = {"ok": True, "receipt": receipt, "x402": final_x402_info}
            if warranty_header_out is not None:
                final_body["warranty_header"] = warranty_header_out
            if eff_verified_ap2 is not None:
                final_body["ap2_mandate_id"] = eff_verified_ap2.mandate_id
            _record_delivery_result(
                final_body,
                event_type="pay_x402_settled",
                audit_payload={"request_id": req_id, "x402_seq": signed_seq, "http_status": c_resp.status},
                strict=False,
            )
            return final_body

        seq_to_advance: list[tuple[bytes, int]] = []

        def _mutate(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
            mut_pay_to = str(chosen_req.get("payTo", "")) if (chosen_req is not None and pr_resource is not None) else req_pay_to
            eff_ap2_raw, eff_verified_ap2, _ = _resolve_verified_ap2(mut_pay_to, ts, check_amount=amount)
            res, expected_asset, expected_scale = _validate_and_apply(
                cand,
                ts,
                req_obj=chosen_req,
                defer_ap2_merchant=False,
                allow_lower_quote=False,
                eff_verified_ap2=eff_verified_ap2,
            )
            x402_info: dict[str, Any] | None = None
            audit_extra: dict[str, Any] = {}
            if is_x402:
                from . import x402_netted as _x402

                try:
                    if chosen_req is not None and pr_resource is not None:
                        eff_url = url if url is not None else str(pr_resource["url"])
                        extra = chosen_req.get("extra") if isinstance(chosen_req.get("extra"), dict) else {}
                        if self._x402_client is not None:
                            assert self._active_tx_db is not None and expected_asset is not None
                            pay_sig_b64, w_hdr, _, signed_mid16, signed_seq = self._allocate_and_sign_x402(
                                self._active_tx_db,
                                cand.passport_id,
                                chosen_req,
                                pr_resource,
                                url=eff_url,
                                method=http_method,
                                ap2_mandate=eff_ap2_raw,
                                cp_bytes=cp_bytes,
                                seq_opt=seq_opt,
                                expected_scale=expected_scale,
                                expected_asset=expected_asset,
                                amount=amount,
                                allowed_merchants=(
                                    eff_verified_ap2.merchant_allowlist if eff_verified_ap2 is not None else None
                                ),
                                include_ap2_mandate=(eff_ap2_raw is not None),
                                expected_mandate_id16=(
                                    eff_verified_ap2.mandate_id16 if eff_verified_ap2 is not None else None
                                ),
                                max_seq=(eff_verified_ap2.max_seq if eff_verified_ap2 is not None else None),
                                seq_sink=seq_to_advance,
                            )
                            audit_extra["x402_seq"] = signed_seq
                            x402_info = {
                                "scheme": _x402.X402_SCHEME,
                                "network": str(chosen_req["network"]),
                                "quote_id": str(extra.get("quoteId", "")),
                                "pay_to": str(chosen_req["payTo"]),
                                "amount": str(amount),
                                "payment_signature_header": pay_sig_b64,
                                "warranty_header": w_hdr,
                            }
                        else:
                            x402_info = {
                                "scheme": _x402.X402_SCHEME,
                                "network": str(chosen_req["network"]),
                                "quote_id": str(extra.get("quoteId", "")),
                                "pay_to": str(chosen_req["payTo"]),
                                "amount": str(amount),
                                "authorized_only": True,
                            }
                except (PassportError, MainnetActivationBlockedError):
                    raise
                except _x402.X402Error as exc:
                    raise PassportValidationError(str(exc), error_code="E_X402_ERROR") from exc

            out: dict[str, Any] = {"receipt": _build_payment_receipt(cand, res, ts)}
            if cand.warrant_authority is not None:
                out["warranty_header"] = cand.warrant_authority.x_valun_warranty_header
            if x402_info is not None:
                out["x402"] = x402_info
            if eff_verified_ap2 is not None:
                out["ap2_mandate_id"] = eff_verified_ap2.mandate_id
            return out, "pay", {"amount": amount, "domain": domain, "warrant_id": warrant_id, **audit_extra}

        try:
            result = self._run_mutating_tool("valun_pay", req_id, obj, _mutate)
        except BaseException:
            # Never recycle a seq after it was reserved for signing, even if the
            # surrounding spend transaction rolled back.
            if seq_to_advance and self._x402_client is not None:
                mid16, next_seq = seq_to_advance[-1]
                burned = next_seq - 1
                try:
                    with self._store.transaction() as db:
                        self._store.allocate_x402_seq_in_tx(
                            db,
                            self._passport.passport_id,
                            self._x402_client.agent_pk.hex(),
                            mid16.hex(),
                            explicit_seq=burned,
                        )
                except PassportValidationError:
                    pass
                self._x402_client.advance_seq(mid16, next_seq)
            raise
        if seq_to_advance and self._x402_client is not None:
            mid16, next_seq = seq_to_advance[-1]
            self._x402_client.advance_seq(mid16, next_seq)
        return result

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
                "heartbeat_lease_sec",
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
        if op not in ("mint", "revoke", "reclaim", "heartbeat", "reclaim_stale"):
            raise PassportValidationError(f"invalid op {op!r}", error_code="E_INVALID_PARAMS")

        if op == "heartbeat":
            wid = validate_hex(obj.get("warrant_id"), 32, "warrant_id")
            hb_lease_raw = obj.get("heartbeat_lease_sec")
            hb_lease_opt = (
                None
                if hb_lease_raw is None
                else validate_u63(hb_lease_raw, "heartbeat_lease_sec", lo=1, hi=MAX_SUBWARRANT_TTL_SEC)
            )

            def _mut_heartbeat(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
                reclaim_expired_warrants(cand.state, now=ts)
                hb_res = record_worker_heartbeat(cand.state, wid, now=ts, lease_sec=hb_lease_opt)
                body_u = {
                    "schema": DELEGATION_RECEIPT_TAG,
                    "op": "heartbeat",
                    "passport_id": cand.passport_id,
                    "warrant_id": hb_res["warrant_id"],
                    "last_heartbeat_at": hb_res["last_heartbeat_at"],
                    "heartbeat_lease_sec": hb_res["heartbeat_lease_sec"],
                    "lease_expires_at": hb_res["lease_expires_at"],
                    "state_seq": cand.state.state_seq,
                    "issued_at": ts,
                }
                sig = cand.signer.sign_object(DELEGATION_RECEIPT_TAG, body_u)
                return {**body_u, "signature": sig}, "delegate_heartbeat", hb_res

            return self._run_mutating_tool("valun_delegate_budget", req_id, obj, _mut_heartbeat)

        if op == "reclaim_stale":
            hb_lease_raw = obj.get("heartbeat_lease_sec")
            lease_sec = (
                WORKER_HEARTBEAT_LEASE_SEC
                if hb_lease_raw is None
                else validate_u63(hb_lease_raw, "heartbeat_lease_sec", lo=1, hi=MAX_SUBWARRANT_TTL_SEC)
            )

            def _mut_reclaim_stale(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
                reclaimed = reclaim_stale_worker_holds(cand.state, now=ts, lease_sec=lease_sec)
                if reclaimed > 0:
                    cand.state.state_seq += 1
                    cand.state.updated_at = max(ts, cand.state.updated_at)
                body_u = {
                    "schema": DELEGATION_RECEIPT_TAG,
                    "op": "reclaim_stale",
                    "passport_id": cand.passport_id,
                    "reclaimed": str(reclaimed),
                    "lease_sec": lease_sec,
                    "remaining": str(cand.remaining()),
                    "state_seq": cand.state.state_seq,
                    "issued_at": ts,
                }
                sig = cand.signer.sign_object(DELEGATION_RECEIPT_TAG, body_u)
                return {**body_u, "signature": sig}, "delegate_reclaim_stale", {
                    "reclaimed": reclaimed,
                    "lease_sec": lease_sec,
                }

            return self._run_mutating_tool("valun_delegate_budget", req_id, obj, _mut_reclaim_stale)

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
        hb_lease_raw = obj.get("heartbeat_lease_sec")
        hb_lease_explicit = (
            None
            if hb_lease_raw is None
            else validate_u63(hb_lease_raw, "heartbeat_lease_sec", lo=1, hi=MAX_SUBWARRANT_TTL_SEC)
        )
        signed_raw = obj.get("signed_warrant")
        if signed_raw is not None:
            warrant = SubWarrant.from_dict(signed_raw, verify=True)
            signed_hb_lease = (
                hb_lease_explicit
                if hb_lease_explicit is not None
                else min(WORKER_HEARTBEAT_LEASE_SEC, max(1, warrant.expires_at - warrant.issued_at))
            )

            def _mut_register(cand: UnsealedPassport, ts: int) -> tuple[dict[str, Any], str, dict[str, Any]]:
                rec = register_subwarrant_mint(
                    cand.policy,
                    cand.state,
                    warrant,
                    now=ts,
                    nonce_journal=self._journal,
                    heartbeat_lease_sec=signed_hb_lease,
                    db=self._active_tx_db,
                )
                body_u = {
                    "schema": DELEGATION_RECEIPT_TAG,
                    "op": "mint",
                    "passport_id": cand.passport_id,
                    "warrant": rec.warrant.to_dict(),
                    "remaining": str(rec.remaining),
                    "root_remaining": str(cand.remaining()),
                    "heartbeat_lease_sec": rec.heartbeat_lease_sec,
                    "last_heartbeat_at": rec.last_heartbeat_at,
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
        raw_ttl = DEFAULT_SUBWARRANT_TTL_SEC if obj.get("ttl_sec") is None else obj.get("ttl_sec")
        ttl_sec = validate_u63(raw_ttl, "ttl_sec", lo=1, hi=31_536_000)
        hb_lease = hb_lease_explicit if hb_lease_explicit is not None else min(WORKER_HEARTBEAT_LEASE_SEC, ttl_sec)
        domains = obj.get("domains")
        if not isinstance(domains, list) or not domains:
            raise PassportValidationError("domains must be a non-empty list", error_code="E_INVALID_PARAMS")
        schemes = obj.get("schemes")
        max_depth = obj.get("max_depth")
        if max_depth is not None:
            max_depth = validate_u63(max_depth, "max_depth", lo=1, hi=MAX_DELEGATION_DEPTH)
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
            rec = register_subwarrant_mint(
                cand.policy,
                cand.state,
                sw,
                now=ts,
                nonce_journal=self._journal,
                heartbeat_lease_sec=hb_lease,
                db=self._active_tx_db,
            )
            body_u = {
                "schema": DELEGATION_RECEIPT_TAG,
                "op": "mint",
                "passport_id": cand.passport_id,
                "warrant": rec.warrant.to_dict(),
                "remaining": str(rec.remaining),
                "root_remaining": str(cand.remaining()),
                "heartbeat_lease_sec": rec.heartbeat_lease_sec,
                "last_heartbeat_at": rec.last_heartbeat_at,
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
            allowed={
                "verifier_context",
                "required_max_tier",
                "min_clean_cycles",
                "request_id",
                "format",
                "agent_registry",
                "agent_id",
                "request_hash",
                "validator_address",
                "viewer_base_url",
            },
            required={"verifier_context", "required_max_tier", "request_id"},
            context="valun_prove_credit",
        )
        _require_request_id(obj["request_id"])
        fmt = obj.get("format", "default")
        if fmt not in ("default", "erc8004"):
            raise PassportValidationError(f"unsupported credit proof format {fmt!r}", error_code="E_INVALID_PARAMS")
        vctx = obj["verifier_context"]
        if not isinstance(vctx, str) or not (1 <= len(vctx) <= 256):
            raise PassportValidationError("verifier_context must be string 1..256 chars", error_code="E_INVALID_PARAMS")
        req_tier = validate_u63(obj["required_max_tier"], "required_max_tier", lo=0, hi=7)
        min_cycles = validate_u63(obj.get("min_clean_cycles", 0), "min_clean_cycles", lo=0, hi=1_000_000)

        with self._lock:
            p = self._refresh_from_store_locked()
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
        result: dict[str, Any] = {"ok": True, "proof": {**proof_u, "signature": sig}}
        if fmt == "erc8004":
            if self._credit_context is None or handle.sk_rep_hex is None or self._erc8004_context is None:
                raise PassportValidationError(
                    "erc8004 accountability bundle requires credit_context, sk_rep, and erc8004_context",
                    error_code="E_ERC8004_NOT_CONFIGURED",
                )
            from . import erc8004_accountability as _e8

            cc = self._credit_context
            ec = self._erc8004_context
            agent_reg = obj.get("agent_registry", ec.agent_registry)
            agent_id = ec.agent_id if obj.get("agent_id") is None else validate_u63(obj["agent_id"], "agent_id", hi=(1 << 53) - 1)
            req_hash = obj.get("request_hash") or ("0x" + hashlib.sha256(vctx_bytes).hexdigest())
            validator_addr = obj.get("validator_address", ec.validator_address)
            viewer_url = obj.get("viewer_base_url", ec.viewer_base_url)
            try:
                art = _e8.build_erc8004_accountability_bundle(
                    agent_registry=agent_reg,
                    agent_id=agent_id,
                    agent_name=ec.agent_name,
                    agent_description=ec.agent_description,
                    request_hash=req_hash,
                    validator_address=validator_addr,
                    credential_or_149b=handle.to_blind_credential(),
                    sk_rep=int(handle.sk_rep_hex, 16),
                    cohort=cc.cohort,
                    bureau_pubkey33=bytes.fromhex(handle.bureau_pubkey_hex),
                    revocation_registry=cc.registry,
                    warrant=ec.warrant,
                    frost_quorum_pubkey33=ec.frost_quorum_pubkey33,
                    bank_keypair=ec.bank_keypair,
                    peer_card=ec.peer_card,
                    tee_attestation=ec.tee_attestation,
                    nipopow_bundle=ec.nipopow_bundle,
                    current_height=cc.current_height,
                    endpoints=ec.endpoints,
                    required_max_tier=req_tier,
                    min_clean_cycles=min_cycles,
                    y_slash_pubkey33=cc.y_slash_pubkey33,
                    viewer_base_url=viewer_url,
                )
            except _e8.Erc8004AccountabilityError as exc:
                raise PassportValidationError(str(exc), error_code=exc.code) from exc
            result["erc8004"] = {
                "registration": art.registration_json,
                "validation_response": art.validation_response,
                "proof_bundle": art.proof_bundle,
                "proof_fragment": art.proof_fragment,
                "proof_url": art.zero_rpc_proof_url,
                "evidence_hash": art.evidence_hash,
            }
        return result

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

    def handle_jsonrpc(
        self,
        raw_bytes: bytes | str,
        *,
        mcp_method_header: str | None = None,
        mcp_name_header: str | None = None,
    ) -> dict[str, Any] | list[dict[str, Any]]:
        """Process a single JSON-RPC 2.0 / MCP frame (or bounded batch, <= 64 KiB) with fail-closed signed denials."""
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

        if isinstance(req, list):
            if len(req) == 0 or len(req) > MAX_JSONRPC_BATCH_SIZE:
                return self._rpc_error(
                    None,
                    -32600,
                    f"JSON-RPC batch must contain 1..{MAX_JSONRPC_BATCH_SIZE} items",
                    error_code="E_INVALID_REQUEST",
                    raw_bytes=data,
                )
            if mcp_method_header is not None or mcp_name_header is not None:
                return self._rpc_error(
                    None,
                    -32600,
                    "Mcp-Method/Mcp-Name headers are ambiguous on JSON-RPC batch",
                    error_code="E_MCP_HEADER_MISMATCH",
                    raw_bytes=data,
                    tool="http",
                )
            out: list[dict[str, Any]] = []
            for item in req:
                if not isinstance(item, dict):
                    out.append(
                        self._rpc_error(
                            None, -32600, "JSON-RPC batch element must be an object", error_code="E_INVALID_REQUEST", raw_bytes=data
                        )
                    )
                    continue
                is_notif = "id" not in item
                r_item = self._handle_jsonrpc_obj(item, data, mcp_method_header=None, mcp_name_header=None)
                if is_notif and r_item.get("id") is None and "error" not in r_item:
                    continue
                out.append(r_item)
            return out

        if not isinstance(req, dict):
            return self._rpc_error(
                None, -32600, "JSON-RPC request must be an object", error_code="E_INVALID_REQUEST", raw_bytes=data
            )
        return self._handle_jsonrpc_obj(
            req,
            data,
            mcp_method_header=mcp_method_header,
            mcp_name_header=mcp_name_header,
        )

    def _handle_jsonrpc_obj(
        self,
        req: dict[str, Any],
        data: bytes,
        *,
        mcp_method_header: str | None = None,
        mcp_name_header: str | None = None,
    ) -> dict[str, Any]:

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

        if mcp_method_header is not None and mcp_method_header.strip() != method:
            return self._rpc_error(
                req_id,
                -32600,
                f"Mcp-Method header {mcp_method_header!r} does not match JSON-RPC method {method!r}",
                error_code="E_MCP_HEADER_MISMATCH",
                raw_bytes=data,
                tool="http",
            )
        if mcp_name_header is not None:
            expected_name = params.get("name") if method == "tools/call" else None
            if not isinstance(expected_name, str) or mcp_name_header.strip() != expected_name:
                return self._rpc_error(
                    req_id,
                    -32600,
                    f"Mcp-Name header {mcp_name_header!r} does not match JSON-RPC body",
                    error_code="E_MCP_HEADER_MISMATCH",
                    raw_bytes=data,
                    tool="http",
                )

        if method == "initialize":
            req_ver = params.get("protocolVersion")
            negotiated = req_ver if (isinstance(req_ver, str) and req_ver in SUPPORTED_PROTOCOL_VERSIONS) else PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}, "stateless": True},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                },
            }

        if method == "server/discover":
            if params:
                try:
                    require_closed_keys(params, allowed=set(), required=set(), context="server/discover")
                except PassportError as exc:
                    return self._rpc_error(req_id, -32602, str(exc), error_code=exc.error_code, raw_bytes=data)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}, "stateless": True},
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                    "tools": TOOL_DEFINITIONS,
                },
            }

        if method == "ping" or method in ("notifications/initialized", "notifications/cancelled") or (
            "id" not in req and method.startswith("notifications/")
        ):
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            if params:
                try:
                    require_closed_keys(params, allowed={"cursor", "_meta"}, required=set(), context="tools/list")
                    if "_meta" in params and not isinstance(params["_meta"], dict):
                        raise PassportValidationError("tools/list _meta must be a JSON object", error_code="E_INVALID_PARAMS")
                except PassportError as exc:
                    return self._rpc_error(req_id, -32602, str(exc), error_code=exc.error_code, raw_bytes=data)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

        if method == "tools/call":
            try:
                require_closed_keys(
                    params,
                    allowed={"name", "arguments", "_meta"},
                    required={"name", "arguments"},
                    context="tools/call",
                )
                if "_meta" in params and not isinstance(params["_meta"], dict):
                    raise PassportValidationError("tools/call _meta must be a JSON object", error_code="E_INVALID_PARAMS")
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
                "heartbeat_lease_sec": rec.heartbeat_lease_sec,
                "last_heartbeat_at": rec.last_heartbeat_at,
            }


# ---------------------------------------------------------------------------
# Local Loopback HTTP Server & Stdio MCP Loop
# ---------------------------------------------------------------------------


class ValunProxyHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256
    max_concurrent_connections = DEFAULT_MAX_CONCURRENT_CONNECTIONS

    def __init__(
        self,
        runtime: PassportRuntime,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        admin_token: str | None = None,
        allowed_origins: Iterable[str] | None = None,
        request_timeout: float = DEFAULT_HTTP_REQUEST_TIMEOUT_SEC,
        max_connections: int = DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    ) -> None:
        if not _is_loopback_host(host):
            raise PassportValidationError(
                f"valun-proxy refuses non-loopback bind host {host!r}",
                error_code="E_NON_LOOPBACK_HOST",
            )
        if admin_token is not None and (not isinstance(admin_token, str) or len(admin_token) < 16):
            raise PassportValidationError("admin_token must be at least 16 characters when set", error_code="E_INVALID_PARAMS")
        if isinstance(request_timeout, bool) or not isinstance(request_timeout, (int, float)) or request_timeout <= 0:
            raise PassportValidationError("request_timeout must be a positive number", error_code="E_INVALID_PARAMS")
        if isinstance(max_connections, bool) or not isinstance(max_connections, int) or max_connections < 1:
            raise PassportValidationError("max_connections must be a positive integer", error_code="E_INVALID_PARAMS")
        bind_host = host.strip()
        if bind_host.startswith("[") and bind_host.endswith("]"):
            bind_host = bind_host[1:-1]
        self.address_family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
        self.runtime = runtime
        self.admin_token = admin_token
        self.allowed_origins = frozenset(str(o).strip() for o in (allowed_origins or ()) if str(o).strip())
        self.request_timeout = float(request_timeout)
        self.max_concurrent_connections = max_connections
        self._conn_semaphore = threading.BoundedSemaphore(max_connections)
        self._thread: threading.Thread | None = None
        super().__init__(
            (bind_host, port),
            _make_http_handler(
                runtime,
                admin_token=admin_token,
                allowed_origins=self.allowed_origins,
                request_timeout=self.request_timeout,
            ),
        )

    @property
    def host(self) -> str:
        return str(self.server_address[0])

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return _format_loopback_http_url(self.host, self.port)

    def start_background(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        thread = self._thread
        if thread is not None:
            if thread.is_alive():
                self.shutdown()
            thread.join(timeout=5.0)
            self._thread = None
        self.server_close()

    def _reject_overflow_connection(self, request: Any) -> None:
        try:
            if hasattr(request, "settimeout"):
                request.settimeout(0.05)
            if hasattr(request, "sendall"):
                request.sendall(_OVERFLOW_503_RESPONSE)
        except OSError:
            pass
        finally:
            self.shutdown_request(request)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_semaphore.acquire(blocking=False):
            self._reject_overflow_connection(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._conn_semaphore.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_semaphore.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc, _ = sys.exc_info()
        if exc is not None and _is_client_disconnect_error(exc):
            return
        super().handle_error(request, client_address)


def _make_http_handler(
    runtime: PassportRuntime,
    *,
    admin_token: str | None = None,
    allowed_origins: frozenset[str] = frozenset(),
    request_timeout: float = DEFAULT_HTTP_REQUEST_TIMEOUT_SEC,
) -> type[BaseHTTPRequestHandler]:
    if isinstance(request_timeout, bool) or not isinstance(request_timeout, (int, float)) or request_timeout <= 0:
        raise PassportValidationError("request_timeout must be a positive number", error_code="E_INVALID_PARAMS")
    _POST_ONLY_PATHS = frozenset({"/", "/mcp", "/rpc", "/admin/policy", "/admin/import"})
    _handler_timeout = float(request_timeout)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = _handler_timeout
        _body_consumed: bool = False
        _has_body_framing: bool = False
        _request_deadline: float | None = None
        _request_saw_bytes: bool = False
        _requests_handled: int = 0

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _get_request_deadline(self) -> float | None:
            return self._request_deadline

        def _mark_request_bytes_seen(self) -> None:
            self._request_saw_bytes = True

        def _restore_socket_timeout(self, seconds: float | None = None) -> None:
            self._request_deadline = None
            conn = getattr(self, "connection", None)
            if conn is not None and hasattr(conn, "settimeout"):
                try:
                    t_val = float(self.timeout) if self.timeout is not None else DEFAULT_HTTP_REQUEST_TIMEOUT_SEC
                    conn.settimeout(t_val if seconds is None else min(t_val, float(seconds)))
                except OSError:
                    pass

        def setup(self) -> None:
            self._request_deadline = None
            self._request_saw_bytes = False
            self._requests_handled = 0
            super().setup()
            conn = getattr(self, "connection", None)
            if conn is not None and hasattr(conn, "recv_into"):
                orig_rfile = self.rfile
                buf_sz = self.rbufsize if self.rbufsize > 0 else io.DEFAULT_BUFFER_SIZE
                self.rfile = io.BufferedReader(  # type: ignore[assignment]
                    _DeadlineSocketReader(conn, self._get_request_deadline, self._mark_request_bytes_seen),
                    buffer_size=max(1, buf_sz),
                )
                try:
                    orig_rfile.close()
                except OSError:
                    pass

        def _send_request_timeout(self, reason: str) -> None:
            self._restore_socket_timeout(seconds=1.0)
            self._has_body_framing = True
            _prepare_strict_header_rejection(self)
            self._send_json(408, {"ok": False, "error_code": "E_REQUEST_TIMEOUT", "message": reason})

        def handle_one_request(self) -> None:
            t_val = float(self.timeout) if self.timeout is not None else DEFAULT_HTTP_REQUEST_TIMEOUT_SEC
            self._request_deadline = time.monotonic() + t_val
            self._request_saw_bytes = False
            try:
                self.raw_requestline = self.rfile.readline(MAX_HTTP_HEADER_BYTES + 1)
                if len(self.raw_requestline) > MAX_HTTP_HEADER_BYTES:
                    self.requestline = ""
                    self.request_version = ""
                    self.command = ""
                    self._restore_socket_timeout(seconds=1.0)
                    self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                    return
                if not self.raw_requestline:
                    self.close_connection = True
                    return
                if not self.parse_request():
                    return
                mname = "do_" + self.command
                if not hasattr(self, mname):
                    self._restore_socket_timeout(seconds=1.0)
                    self.send_error(HTTPStatus.NOT_IMPLEMENTED, "Unsupported method (%r)" % self.command)
                    return
                method = getattr(self, mname)
                method()
                self.wfile.flush()
                self._requests_handled += 1
            except TimeoutError:
                self.close_connection = True
                if self._request_saw_bytes or self._requests_handled == 0:
                    self._send_request_timeout("HTTP request read deadline exceeded")
            finally:
                self._restore_socket_timeout()

        def parse_request(self) -> bool:
            self._body_consumed = False
            self._has_body_framing = False
            ok, bad_reason = _parse_strict_http_request(
                self,
                super().parse_request,
                deadline=self._request_deadline,
            )
            if not ok:
                if bad_reason is not None:
                    self._restore_socket_timeout(seconds=1.0)
                    self._has_body_framing = True
                    _prepare_strict_header_rejection(self)
                    self._reject_bad_header(bad_reason)
                return False
            if self.headers is not None and hasattr(self.headers, "get_all"):
                te_present = bool(self.headers.get_all("Transfer-Encoding"))
                cl_vals = self.headers.get_all("Content-Length") or []
                cl_nonzero = len(cl_vals) > 1 or any(v.strip() != "0" for v in cl_vals)
                self._has_body_framing = te_present or cl_nonzero
            if not self._has_body_framing:
                self._restore_socket_timeout()
            return True

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            self.close_connection = True
            try:
                super().send_error(code, message, explain)
            except OSError as exc:
                if _is_client_disconnect_error(exc):
                    return
                raise
            if getattr(self, "_has_body_framing", False) and not getattr(self, "_body_consumed", False):
                _lingering_close_socket(self.connection, timeout_sec=0.05)

        def finish(self) -> None:
            try:
                super().finish()
            except OSError as exc:
                if _is_client_disconnect_error(exc):
                    return
                raise

        def _send_json(self, status: int, payload: dict[str, Any] | list[Any], *, extra_headers: Mapping[str, str] | None = None) -> None:
            unread_framing = getattr(self, "_has_body_framing", False) and not getattr(self, "_body_consumed", False)
            if status >= 400 or unread_framing:
                self.close_connection = True
            raw = jcs_encode(payload)
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()
            except OSError as exc:
                self.close_connection = True
                if _is_client_disconnect_error(exc):
                    return
                raise
            if self.close_connection and unread_framing:
                _lingering_close_socket(self.connection, timeout_sec=0.15 if status == 413 else 0.05)

        def _send_accepted(self) -> None:
            try:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                if self.close_connection:
                    self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.flush()
            except OSError as exc:
                self.close_connection = True
                if _is_client_disconnect_error(exc):
                    return
                raise

        def _drain_small_body(self, limit: int = 4096) -> None:
            """Drain a tiny unread request body before replying so Windows TCP avoids RST."""
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) != 1:
                return
            cl_s = cl_vals[0].strip()
            if not cl_s.isascii() or not cl_s.isdigit():
                return
            cl = int(cl_s, 10)
            if 0 < cl <= limit:
                try:
                    self.rfile.read(cl)
                except OSError:
                    pass

        def _send_denial(
            self,
            status: int,
            *,
            tool: str,
            error_code: str,
            reason: str,
            request_bytes: bytes,
            message: str | None = None,
            extra_headers: Mapping[str, str] | None = None,
        ) -> None:
            receipt = runtime._build_denial_receipt(
                tool=tool, error_code=error_code, reason=reason, request_bytes=request_bytes
            )
            payload: dict[str, Any] = {"ok": False, "error_code": error_code, "denial_receipt": receipt}
            if message is not None:
                payload["message"] = message
            self._send_json(status, payload, extra_headers=extra_headers)

        def _reject_bad_header(self, reason: str, *, error_code: str = "E_INVALID_REQUEST") -> None:
            self.close_connection = True
            self._send_denial(
                400,
                tool="http",
                error_code=error_code,
                reason=reason,
                request_bytes=f"{self.command} {self.path} {reason}".encode("utf-8", errors="replace"),
                message=reason,
            )

        def _get_unique_header(self, name: str, *, required: bool = False) -> tuple[bool, str | None]:
            vals = self.headers.get_all(name) or []
            if len(vals) > 1:
                self._reject_bad_header(f"duplicate HTTP header: {name}")
                return False, None
            if required and len(vals) == 0:
                self._reject_bad_header(f"missing required HTTP header: {name}")
                return False, None
            return True, (vals[0] if vals else None)

        def _check_origin_and_host(self) -> bool:
            dup_hdr = _find_duplicate_http_header(self.headers)
            if dup_hdr is not None:
                self._reject_bad_header(f"duplicate HTTP header: {dup_hdr}")
                return False

            ok_frame, frame_reason, has_framing = _check_http_request_framing(self.headers, method=self.command)
            self._has_body_framing = self._has_body_framing or has_framing
            if not ok_frame:
                assert frame_reason is not None
                self._reject_bad_header(frame_reason)
                return False

            is_http11 = str(getattr(self, "request_version", "HTTP/1.1")).upper() == "HTTP/1.1"
            ok_host, host_hdr = self._get_unique_header("Host", required=is_http11)
            if not ok_host:
                return False
            if host_hdr is not None and not _validate_host_header(host_hdr):
                self.close_connection = True
                self._send_denial(
                    403,
                    tool="http",
                    error_code="E_HOST_FORBIDDEN",
                    reason=f"disallowed Host header {host_hdr!r}",
                    request_bytes=host_hdr.encode("utf-8", errors="replace"),
                )
                return False
            ok_orig, origin_hdr = self._get_unique_header("Origin", required=False)
            if not ok_orig:
                return False
            if origin_hdr is not None and not _validate_origin_header(origin_hdr, allowed_origins=allowed_origins):
                self.close_connection = True
                self._send_denial(
                    403,
                    tool="http",
                    error_code="E_ORIGIN_FORBIDDEN",
                    reason=f"disallowed Origin header {origin_hdr!r}",
                    request_bytes=origin_hdr.encode("utf-8", errors="replace"),
                )
                return False
            return True

        def _send_method_not_allowed(self, allow: str) -> None:
            self.close_connection = True
            self._send_denial(
                405,
                tool="http",
                error_code="E_METHOD_NOT_ALLOWED",
                reason=f"method {self.command} not allowed on {self.path!r}",
                request_bytes=f"{self.command} {self.path}".encode("utf-8", errors="replace"),
                extra_headers={"Allow": allow},
            )

        def _read_body(self, max_bytes: int) -> tuple[bytes | None, str | None, str | None]:
            if self.headers.get_all("Transfer-Encoding"):
                self.close_connection = True
                return None, "E_INVALID_REQUEST", "chunked transfer encoding is forbidden"
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) > 1:
                self.close_connection = True
                return None, "E_INVALID_REQUEST", "duplicate Content-Length header"
            if len(cl_vals) == 0:
                self.close_connection = True
                return None, "E_INVALID_REQUEST", "Content-Length header is required"
            cl_s = cl_vals[0].strip()
            if not cl_s or len(cl_s) > 20 or not cl_s.isascii() or not cl_s.isdigit():
                self.close_connection = True
                return None, "E_INVALID_REQUEST", "invalid Content-Length header"
            cl = int(cl_s, 10)
            if cl > max_bytes:
                self.close_connection = True
                return None, "E_REQUEST_TOO_LARGE", f"request size {cl} exceeds {max_bytes}B ceiling"
            try:
                body = self.rfile.read(cl) if cl > 0 else b""
            except TimeoutError:
                self.close_connection = True
                self._restore_socket_timeout(seconds=1.0)
                return None, "E_REQUEST_TIMEOUT", "request body read deadline exceeded"
            except OSError as exc:
                self.close_connection = True
                if _is_client_disconnect_error(exc):
                    return None, "E_PARSE_ERROR", "connection closed while reading request body"
                raise
            self._restore_socket_timeout()
            if len(body) != cl:
                self.close_connection = True
                return None, "E_PARSE_ERROR", "truncated request body"
            self._body_consumed = True
            return body, None, None

        def do_GET(self) -> None:
            if not self._check_origin_and_host():
                return
            if self.path == "/health":
                self._send_json(200, runtime.health())
                return
            if self.path in _POST_ONLY_PATHS:
                self._send_method_not_allowed("POST")
                return
            self._send_denial(
                404,
                tool="http",
                error_code="E_NOT_FOUND",
                reason=f"unknown path {self.path!r}",
                request_bytes=self.path.encode("utf-8", errors="replace"),
            )

        def _handle_unsupported_method(self) -> None:
            if not self._check_origin_and_host():
                return
            if self.path == "/health":
                self._send_method_not_allowed("GET")
                return
            if self.path in _POST_ONLY_PATHS:
                self._send_method_not_allowed("POST")
                return
            self._send_method_not_allowed("GET, POST")

        def do_DELETE(self) -> None:
            self._handle_unsupported_method()

        def do_PUT(self) -> None:
            self._handle_unsupported_method()

        def do_PATCH(self) -> None:
            self._handle_unsupported_method()

        def do_OPTIONS(self) -> None:
            self._handle_unsupported_method()

        def do_HEAD(self) -> None:
            self._handle_unsupported_method()

        def do_POST(self) -> None:
            if not self._check_origin_and_host():
                return
            if self.path == "/health":
                self._send_method_not_allowed("GET")
                return
            if self.path in ("/", "/mcp", "/rpc"):
                body, err_code, err_msg = self._read_body(MAX_REQUEST_BYTES)
                if body is None:
                    assert err_code is not None and err_msg is not None
                    status = 408 if err_code == "E_REQUEST_TIMEOUT" else (413 if err_code == "E_REQUEST_TOO_LARGE" else 400)
                    resp = runtime._rpc_error(None, -32600, err_msg, error_code=err_code, raw_bytes=b"")
                    self._send_json(status, resp)
                    return
                ok_mm, mcp_method_hdr = self._get_unique_header("Mcp-Method", required=False)
                if not ok_mm:
                    return
                ok_mn, mcp_name_hdr = self._get_unique_header("Mcp-Name", required=False)
                if not ok_mn:
                    return
                resp = runtime.handle_jsonrpc(
                    body,
                    mcp_method_header=mcp_method_hdr,
                    mcp_name_header=mcp_name_hdr,
                )
                if isinstance(resp, list):
                    if not resp:
                        self._send_accepted()
                        return
                    self._send_json(200, resp)
                    return
                if resp.get("id") is None and "error" not in resp:
                    self._send_accepted()
                    return
                err_data = resp.get("error", {}).get("data", {}) if isinstance(resp.get("error"), dict) else {}
                status = 400 if err_data.get("error_code") == "E_MCP_HEADER_MISMATCH" else 200
                self._send_json(status, resp)
                return

            if self.path == "/admin/policy":
                body, err_code, err_msg = self._read_body(MAX_REQUEST_BYTES)
                if body is None:
                    assert err_code is not None and err_msg is not None
                    status = 408 if err_code == "E_REQUEST_TIMEOUT" else (413 if err_code == "E_REQUEST_TOO_LARGE" else 400)
                    self._send_denial(status, tool="admin/policy", error_code=err_code, reason=err_msg, request_bytes=b"")
                    return
                try:
                    runtime.verify_admin_request(
                        method="POST",
                        path=self.path,
                        body=body,
                        headers={k: v for k, v in self.headers.items()},
                        admin_token=admin_token,
                    )
                    parsed = strict_json_loads_bytes(body, max_bytes=MAX_REQUEST_BYTES)
                    res = runtime.install_owner_policy(parsed)
                    self._send_json(200, res)
                except PassportError as exc:
                    status = (
                        409
                        if isinstance(exc, PassportRollbackError)
                        else (403 if isinstance(exc, PassportAuthError) else 400)
                    )
                    self._send_denial(status, tool="admin/policy", error_code=exc.error_code, reason=str(exc), request_bytes=body)
                return

            if self.path == "/admin/import":
                body, err_code, err_msg = self._read_body(MAX_ADMIN_IMPORT_BYTES)
                if body is None:
                    assert err_code is not None and err_msg is not None
                    status = 408 if err_code == "E_REQUEST_TIMEOUT" else (413 if err_code == "E_REQUEST_TOO_LARGE" else 400)
                    self._send_denial(status, tool="admin/import", error_code=err_code, reason=err_msg, request_bytes=b"")
                    return
                try:
                    runtime.verify_admin_request(
                        method="POST",
                        path=self.path,
                        body=body,
                        headers={k: v for k, v in self.headers.items()},
                        admin_token=admin_token,
                    )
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
                except PassportError as exc:
                    status = (
                        400
                        if isinstance(exc, PassportDowngradeError)
                        else (
                            409
                            if isinstance(exc, PassportRollbackError)
                            else (403 if isinstance(exc, PassportAuthError) else 400)
                        )
                    )
                    self._send_denial(
                        status, tool="admin/import", error_code=exc.error_code, reason=str(exc), request_bytes=body[:1024]
                    )
                return

            self._send_denial(
                404,
                tool="http",
                error_code="E_NOT_FOUND",
                reason=f"unknown path {self.path!r}",
                request_bytes=self.path.encode("utf-8", errors="replace"),
            )

    return Handler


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
        if isinstance(response, list):
            if not response:
                continue
        elif response.get("id") is None and "error" not in response:
            continue
        out_stream.write(jcs_encode(response) + b"\n")
        out_stream.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="valun-proxy",
        description="Out-of-process Valun Sovereign Runtime firewall & 5-tool MCP daemon.",
    )
    parser.add_argument("--version", action="version", version=f"valun-proxy {__version__}")
    parser.add_argument("--passport", required=True, help="Path to VALUNPQ1-sealed .valun passport file")
    parser.add_argument("--seal-key", required=True, help="Path to PQ hybrid seal key file (64-hex or 192-hex seed)")
    parser.add_argument("--state-db", required=True, help="Path to SQLite WAL anti-rollback state DB")
    parser.add_argument("--transport", choices=["http", "stdio"], default="http", help="Transport mode (default http)")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=0, help="Bind port (0 = ephemeral)")
    parser.add_argument(
        "--save-on-exit",
        dest="save_on_exit",
        action="store_true",
        default=True,
        help="Atomically re-seal updated .valun passport on state advance and clean exit (default: enabled)",
    )
    parser.add_argument(
        "--no-save-on-exit",
        dest="save_on_exit",
        action="store_false",
        help="Disable automatic re-sealing of updated .valun passport (opt-out)",
    )
    parser.add_argument("--export-path", default=None, help="Optional destination path to re-seal updated .valun on exit")
    parser.add_argument("--duration-sec", type=float, default=None, help="Optional auto-stop duration in seconds")
    parser.add_argument("--admin-token-file", default=None, help="Optional path to admin bearer token file (>= 16 chars)")
    parser.add_argument(
        "--cockpit",
        action="store_true",
        help="Serve the local loopback Owner Cockpit alongside valun-proxy (HTTP transport only)",
    )
    parser.add_argument(
        "--cockpit-host",
        default="127.0.0.1",
        help="Loopback bind host for the Owner Cockpit (default 127.0.0.1)",
    )
    parser.add_argument(
        "--cockpit-port",
        type=int,
        default=0,
        help="Loopback bind port for the Owner Cockpit (default 0 = ephemeral)",
    )
    args = parser.parse_args(argv)

    if args.cockpit and args.transport != "http":
        parser.error("--cockpit requires --transport http")
    if args.cockpit and not (0 <= args.cockpit_port <= 65535):
        parser.error("--cockpit-port must be in 0..65535")

    def _emit_startup_error(error_code: str, exc: BaseException) -> int:
        sys.stderr.write(
            jcs_encode({"ok": False, "error_code": error_code, "message": _sanitize_error_reason(str(exc))}).decode("utf-8")
            + "\n"
        )
        sys.stderr.flush()
        return 2

    admin_token: str | None = None
    try:
        if args.admin_token_file:
            admin_token = Path(args.admin_token_file).read_text(encoding="utf-8").strip()
        elif os.environ.get("VALUN_ADMIN_TOKEN", "").strip():
            admin_token = os.environ["VALUN_ADMIN_TOKEN"].strip()
    except OSError as exc:
        return _emit_startup_error("E_ADMIN_TOKEN_UNREADABLE", exc)

    try:
        seal_kp = load_seal_key(args.seal_key)
    except (PassportError, OSError, UnicodeError) as exc:
        return _emit_startup_error(getattr(exc, "error_code", "E_SEAL_KEY_INVALID"), exc)

    export_dst = args.export_path if args.export_path else (args.passport if args.save_on_exit else None)
    try:
        runtime = PassportRuntime.open_sealed(
            args.passport,
            seal_kp,
            args.state_db,
            save_on_exit=(export_dst is not None),
            write_through=(export_dst is not None),
            persist_path=export_dst,
        )
    except PassportError as exc:
        return _emit_startup_error(exc.error_code, exc)
    except (sqlite3.Error, OSError) as exc:
        return _emit_startup_error("E_STATE_DB_UNAVAILABLE", exc)

    try:
        if args.transport == "stdio":
            return serve_stdio(runtime)

        try:
            server = ValunProxyHttpServer(runtime, host=args.host, port=args.port, admin_token=admin_token)
        except OSError as exc:
            sys.stderr.write(
                jcs_encode({"ok": False, "error_code": "E_BIND_FAILED", "message": str(exc)}).decode("utf-8") + "\n"
            )
            sys.stderr.flush()
            return 2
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
        cockpit: Any = None
        try:
            if args.cockpit:
                from .cockpit_bridge import CockpitBridgeError, CockpitBridgeServer, resolve_enclave_asset_path

                try:
                    viewer_path = resolve_enclave_asset_path("valun_proof_viewer.html", required=False)
                    cockpit = CockpitBridgeServer(
                        host=args.cockpit_host,
                        port=args.cockpit_port,
                        viewer_html_path=viewer_path,
                        proxy_url=server.url,
                        state_db_path=args.state_db,
                    )
                    cockpit.start_background()
                except CockpitBridgeError as exc:
                    sys.stderr.write(
                        jcs_encode({"ok": False, "error_code": exc.error_code, "message": str(exc)}).decode("utf-8") + "\n"
                    )
                    sys.stderr.flush()
                    return 2
                except OSError as exc:
                    sys.stderr.write(
                        jcs_encode({"ok": False, "error_code": "E_BIND_FAILED", "message": str(exc)}).decode("utf-8") + "\n"
                    )
                    sys.stderr.flush()
                    return 2

            ready: dict[str, Any] = {
                "ready": True,
                "schema": PROXY_SCHEMA,
                "host": server.host,
                "port": server.port,
                "url": f"{server.url}/mcp",
                "health_url": f"{server.url}/health",
                "passport_id": runtime.passport_id,
                "root_agent_pubkey": runtime.root_agent_pubkey,
            }
            if cockpit is not None:
                ready["cockpit_url"] = cockpit.url
                ready["cockpit_host"] = cockpit.host
                ready["cockpit_port"] = cockpit.port
            sys.stdout.write(jcs_encode(ready).decode("utf-8") + "\n")
            sys.stdout.flush()
            if args.duration_sec is not None:
                stop_event.wait(timeout=max(0.0, float(args.duration_sec)))
            else:
                while not stop_event.is_set():
                    stop_event.wait(timeout=0.5)
        finally:
            try:
                if cockpit is not None:
                    cockpit.stop()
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
