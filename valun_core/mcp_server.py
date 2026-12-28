"""Canonical 6-Tool `valun-bank/1` JSON-RPC 2.0 / MCP Local Stdio Server.

Exposes ONLY the exact 6 canonical tools in `tools/list` and `tools/call`:
  1. `bank_account` (`op: status | activate | freeze`, optional `owner_mandate`)
  2. `bank_quote`   (read-only 60s risk & discount quote — never mutates/reserves)
  3. `bank_bill`    (`op: commit | issue | accept | decline` — authenticated object IDs only)
  4. `bank_present` (`op: redeem | propose | prepare | finalize` — binding `prepare` non-timeout lock)
  5. `bank_settle`  (`obligation_id`, `rail: ERGO | LIGHTNING`, `payment_request_id`, `max_fee`)
  6. `bank_endorse` (`op: request | offer | bind | claim` — <=80% face, <=200 bps premium, House auth)

Security & wire invariants (ADR-001):
- Zero external runtime dependencies (pure Python 3.12+ stdlib).
- Hard 64 KiB (`65_536` byte) request ceiling checked BEFORE JSON parsing.
- Strict JSON parser rejecting floats, NaN/Inf, and duplicate object keys.
- Closed schemas everywhere (`additionalProperties: false`); unknown fields rejected (`E_UNKNOWN_FIELD`).
- Strict canonical base-10 atomic integer strings (`0 <= x <= 2^63 - 1`, no floats/signs/leading zeros).
- `request_id` idempotency: same `request_id` + same canonical args returns cached result;
  same `request_id` + different args returns `E_IDEMPOTENCY`.
- Zero-fund 60-second cold-start in `Receive and inspect only` zero-spend default mandate.
- Zero key-export tools or methods anywhere on the agent-facing surface.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import __version__
from .cbor import check_atomic_u64, domain_hash_cbor, domain_hash_jcs_sha256, jcs_encode
from .ledger import (
    ALL_KNOWN_OPS,
    AssetDisabledError,
    AssetPolicyLimit,
    IdempotencyConflictError,
    LedgerError,
    MandateGuard,
    NoteState,
    OwnerMandate,
    PolicyViolationError,
    PostingSpec,
    SettlementUnknownError,
    ValunLedger,
    _validate_hex32,
    _validate_pubkey_hex,
)
from .schnorr import KeyPair

MAX_REQUEST_BYTES = 65_536  # 64 KiB hard ceiling
PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "valun-bank/1"
SERVER_VERSION = __version__

MAX_ENDORSE_COVERAGE_BPS = 8_000  # <= 80% face
MAX_ENDORSE_PREMIUM_BPS = 200  # <= 200 bps premium
QUOTE_TTL_SEC = 60

CANONICAL_TOOL_NAMES: tuple[str, ...] = (
    "bank_account",
    "bank_quote",
    "bank_bill",
    "bank_present",
    "bank_settle",
    "bank_endorse",
)

_ATOMIC_STR_RE = re.compile(r"^(0|[1-9][0-9]*)$")


# ---------------------------------------------------------------------------
# Strict Parsing & Closed-Schema Validation Helpers
# ---------------------------------------------------------------------------


class McpValidationError(ValueError):
    """Raised on wire/schema/type violations at the MCP boundary."""

    def __init__(self, message: str, error_code: str = "E_INVALID_PARAMS") -> None:
        super().__init__(message)
        self.error_code = error_code


def _reject_float(raw: str) -> Any:
    raise McpValidationError(
        f"floating-point literal {raw!r} is strictly forbidden in valun-bank/1; use atomic integer strings",
        error_code="E_FLOAT_FORBIDDEN",
    )


def _reject_constant(raw: str) -> Any:
    raise McpValidationError(
        f"non-standard JSON constant {raw!r} is forbidden",
        error_code="E_FLOAT_FORBIDDEN",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise McpValidationError(f"duplicate JSON key {k!r} rejected", error_code="E_DUPLICATE_KEY")
        out[k] = v
    return out


def _validate_json_tree(root: Any, *, max_depth: int = 64) -> None:
    """Iteratively enforce bounded JSON nesting depth and reject unpaired UTF-16 surrogates."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise McpValidationError(
                f"JSON nesting depth exceeds maximum {max_depth}",
                error_code="E_PARSE_ERROR",
            )
        if isinstance(node, str):
            try:
                node.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise McpValidationError(
                    "unpaired UTF-16 surrogate is forbidden in UTF-8 JSON",
                    error_code="E_PARSE_ERROR",
                ) from exc
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth and node:
                raise McpValidationError(
                    f"JSON nesting depth exceeds maximum {max_depth}",
                    error_code="E_PARSE_ERROR",
                )
            for k, v in node.items():
                if isinstance(k, str):
                    try:
                        k.encode("utf-8")
                    except UnicodeEncodeError as exc:
                        raise McpValidationError(
                            "unpaired UTF-16 surrogate is forbidden in UTF-8 JSON key",
                            error_code="E_PARSE_ERROR",
                        ) from exc
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth and node:
                raise McpValidationError(
                    f"JSON nesting depth exceeds maximum {max_depth}",
                    error_code="E_PARSE_ERROR",
                )
            for item in node:
                stack.append((item, next_depth))


def strict_json_loads(raw_bytes: bytes) -> Any:
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise McpValidationError("request must be UTF-8 bytes", error_code="E_PARSE_ERROR")
    if len(raw_bytes) > MAX_REQUEST_BYTES:
        raise McpValidationError(
            f"request size {len(raw_bytes)} exceeds hard 64 KiB ({MAX_REQUEST_BYTES}B) ceiling",
            error_code="E_REQUEST_TOO_LARGE",
        )
    try:
        text = bytes(raw_bytes).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise McpValidationError("request is not valid UTF-8", error_code="E_PARSE_ERROR") from exc
    try:
        parsed = json.loads(
            text,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except McpValidationError:
        raise
    except RecursionError as exc:
        raise McpValidationError("JSON nesting depth limit exceeded", error_code="E_PARSE_ERROR") from exc
    except json.JSONDecodeError as exc:
        raise McpValidationError(f"malformed JSON: {exc}", error_code="E_PARSE_ERROR") from exc
    _validate_json_tree(parsed, max_depth=64)
    return parsed


def parse_atomic_str(value: Any, *, allow_zero: bool = True, name: str = "amount") -> int:
    """Strictly parse canonical decimal atomic integer string in [0|1, 2^63 - 1]."""
    if not isinstance(value, str):
        raise McpValidationError(
            f"{name} must be an integer atomic decimal string, got {type(value).__name__}",
            error_code="E_INVALID_ATOMIC_STR",
        )
    if not _ATOMIC_STR_RE.match(value):
        raise McpValidationError(
            f"{name}={value!r} is not a canonical non-negative base-10 integer string",
            error_code="E_INVALID_ATOMIC_STR",
        )
    parsed = int(value)
    try:
        return check_atomic_u64(parsed, allow_zero=allow_zero, name=name)
    except ValueError as exc:
        raise McpValidationError(str(exc), error_code="E_ATOMIC_RANGE") from exc


def _require_closed_keys(
    obj: Any,
    *,
    allowed: set[str],
    required: set[str],
    context: str,
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise McpValidationError(f"{context} must be a JSON object", error_code="E_INVALID_PARAMS")
    keys = set(obj.keys())
    unknown = sorted(keys - allowed)
    if unknown:
        raise McpValidationError(
            f"{context} contains forbidden unknown field(s): {unknown}",
            error_code="E_UNKNOWN_FIELD",
        )
    missing = sorted(required - keys)
    if missing:
        raise McpValidationError(
            f"{context} missing required field(s): {missing}",
            error_code="E_MISSING_FIELD",
        )
    return obj


def _require_str(value: Any, *, name: str, min_len: int = 1, max_len: int = 256) -> str:
    if not isinstance(value, str):
        raise McpValidationError(f"{name} must be a string", error_code="E_INVALID_PARAMS")
    if len(value) < min_len or len(value) > max_len:
        raise McpValidationError(
            f"{name} length {len(value)} outside [{min_len}, {max_len}]",
            error_code="E_INVALID_PARAMS",
        )
    return value


def _require_int(value: Any, *, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise McpValidationError(f"{name} must be an integer", error_code="E_INVALID_PARAMS")
    if value < lo or value > hi:
        raise McpValidationError(f"{name}={value} outside [{lo}, {hi}]", error_code="E_INVALID_PARAMS")
    return value


def _require_bool(value: Any, *, name: str) -> bool:
    if not isinstance(value, bool):
        raise McpValidationError(f"{name} must be a boolean", error_code="E_INVALID_PARAMS")
    return value


def _parse_owner_mandate_dict(raw: Any) -> OwnerMandate:
    m = _require_closed_keys(
        raw,
        allowed={
            "mandate_seq",
            "owner_pubkey",
            "bank_pubkey",
            "asset_limits",
            "unsecured_incoming_max",
            "allowed_ops",
            "frozen",
            "house_endorse_authorized",
            "effective_at",
            "owner_signature",
        },
        required={
            "mandate_seq",
            "owner_pubkey",
            "bank_pubkey",
            "asset_limits",
            "unsecured_incoming_max",
            "allowed_ops",
            "frozen",
            "house_endorse_authorized",
            "effective_at",
            "owner_signature",
        },
        context="owner_mandate",
    )
    mandate_seq = _require_int(m["mandate_seq"], name="mandate_seq", lo=1, hi=(1 << 63) - 1)
    owner_pub = _validate_pubkey_hex(m["owner_pubkey"], "owner_pubkey")
    bank_pub = _validate_pubkey_hex(m["bank_pubkey"], "bank_pubkey")
    unsecured_max = parse_atomic_str(
        m["unsecured_incoming_max"], allow_zero=True, name="unsecured_incoming_max"
    )
    frozen = _require_bool(m["frozen"], name="frozen")
    house_auth = _require_bool(m["house_endorse_authorized"], name="house_endorse_authorized")
    effective_at = _require_int(m["effective_at"], name="effective_at", lo=0, hi=(1 << 63) - 1)

    sig_hex = _require_str(m["owner_signature"], name="owner_signature", min_len=130, max_len=130)
    if not re.fullmatch(r"[0-9a-f]{130}", sig_hex):
        raise McpValidationError("owner_signature must be lowercase 130-char hex", error_code="E_MANDATE_SIG")
    owner_sig = bytes.fromhex(sig_hex)

    if not isinstance(m["allowed_ops"], list) or len(m["allowed_ops"]) > 64:
        raise McpValidationError("allowed_ops must be a list of strings", error_code="E_INVALID_PARAMS")
    allowed_ops: list[str] = []
    for op in m["allowed_ops"]:
        if not isinstance(op, str) or op not in ALL_KNOWN_OPS:
            raise McpValidationError(f"unknown op {op!r} in allowed_ops", error_code="E_INVALID_PARAMS")
        allowed_ops.append(op)

    if not isinstance(m["asset_limits"], list) or len(m["asset_limits"]) > 32:
        raise McpValidationError("asset_limits must be a list", error_code="E_INVALID_PARAMS")
    limits: list[AssetPolicyLimit] = []
    for idx, entry in enumerate(m["asset_limits"]):
        lim_obj = _require_closed_keys(
            entry,
            allowed={
                "asset_id",
                "max_single_atoms",
                "max_outstanding_atoms",
                "max_rolling_24h_atoms",
                "reserve_floor_atoms",
                "max_fee_atoms",
            },
            required={
                "asset_id",
                "max_single_atoms",
                "max_outstanding_atoms",
                "max_rolling_24h_atoms",
                "reserve_floor_atoms",
                "max_fee_atoms",
            },
            context=f"asset_limits[{idx}]",
        )
        aid = _validate_hex32(lim_obj["asset_id"], f"asset_limits[{idx}].asset_id")
        limits.append(
            AssetPolicyLimit(
                asset_id=aid,
                max_single_atoms=parse_atomic_str(lim_obj["max_single_atoms"], allow_zero=True, name="max_single_atoms"),
                max_outstanding_atoms=parse_atomic_str(
                    lim_obj["max_outstanding_atoms"], allow_zero=True, name="max_outstanding_atoms"
                ),
                max_rolling_24h_atoms=parse_atomic_str(
                    lim_obj["max_rolling_24h_atoms"], allow_zero=True, name="max_rolling_24h_atoms"
                ),
                reserve_floor_atoms=parse_atomic_str(
                    lim_obj["reserve_floor_atoms"], allow_zero=True, name="reserve_floor_atoms"
                ),
                max_fee_atoms=parse_atomic_str(lim_obj["max_fee_atoms"], allow_zero=True, name="max_fee_atoms"),
            )
        )

    return OwnerMandate(
        mandate_seq=mandate_seq,
        owner_pubkey=owner_pub,
        bank_pubkey=bank_pub,
        asset_limits=tuple(limits),
        unsecured_incoming_max=unsecured_max,
        allowed_ops=tuple(allowed_ops),
        frozen=frozen,
        house_endorse_authorized=house_auth,
        effective_at=effective_at,
        owner_signature=owner_sig,
    )


# ---------------------------------------------------------------------------
# Closed JSON Schemas for `tools/list` (Exact 6 Tools)
# ---------------------------------------------------------------------------

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "bank_account",
        "description": "Inspect bank status, activate an owner-signed mandate, or immediately self-freeze.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["op"],
            "properties": {
                "op": {"type": "string", "enum": ["status", "activate", "freeze"]},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "owner_mandate": {"type": "object", "additionalProperties": False},
                "reason": {"type": "string", "maxLength": 256},
            },
        },
    },
    {
        "name": "bank_quote",
        "description": "Read-only 60-second risk and discount quote. Never mutates state or reserves exposure.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["asset_id", "face_atoms", "tenor_days"],
            "properties": {
                "asset_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "face_atoms": {"type": "string", "pattern": "^[1-9][0-9]*$"},
                "tenor_days": {"type": "integer", "minimum": 1, "maximum": 365},
                "counterparty_pubkey": {"type": "string", "pattern": "^[0-9a-f]{66}$"},
                "backed": {"type": "boolean"},
                "guarantee_coverage_bps": {"type": "integer", "minimum": 0, "maximum": 8000},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
            },
        },
    },
    {
        "name": "bank_bill",
        "description": "Commit, issue, accept, or decline commercial real-bills strictly by authenticated object_id.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["op", "object_id", "request_id"],
            "properties": {
                "op": {"type": "string", "enum": ["commit", "issue", "accept", "decline"]},
                "object_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "reason": {"type": "string", "maxLength": 256},
            },
        },
    },
    {
        "name": "bank_present",
        "description": "Redeem, propose, binding-prepare (non-timeout lock), or finalize note clearing.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["op", "note_id", "request_id"],
            "properties": {
                "op": {"type": "string", "enum": ["redeem", "propose", "prepare", "finalize"]},
                "note_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "proposal_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "ttl_sec": {"type": "integer", "minimum": 1, "maximum": 86400},
                "proof_ref": {"type": "string", "minLength": 1, "maxLength": 256},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
            },
        },
    },
    {
        "name": "bank_settle",
        "description": "Settle an obligation on ERGO or LIGHTNING rail by authenticated payment_request_id.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["obligation_id", "rail", "payment_request_id", "max_fee", "request_id"],
            "properties": {
                "obligation_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "rail": {"type": "string", "enum": ["ERGO", "LIGHTNING"]},
                "payment_request_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "max_fee": {"type": "string", "pattern": "^(0|[1-9][0-9]*)$"},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
            },
        },
    },
    {
        "name": "bank_endorse",
        "description": "Request, offer (House-mandated), bind, or claim guarantee endorsements (<=80% face, <=200 bps).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["op", "object_id", "request_id"],
            "properties": {
                "op": {"type": "string", "enum": ["request", "offer", "bind", "claim"]},
                "object_id": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "coverage_bps": {"type": "integer", "minimum": 1, "maximum": 8000},
                "premium_bps": {"type": "integer", "minimum": 0, "maximum": 200},
                "request_id": {"type": "string", "minLength": 1, "maxLength": 128},
            },
        },
    },
]


# ---------------------------------------------------------------------------
# ValunBankMcpServer
# ---------------------------------------------------------------------------


class ValunBankMcpServer:
    """Testable canonical 6-tool `valun-bank/1` MCP JSON-RPC 2.0 server."""

    def __init__(
        self,
        ledger: ValunLedger,
        guard: MandateGuard,
        *,
        clock: Any | None = None,
    ) -> None:
        self._ledger = ledger
        self._guard = guard
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self._op_lock = threading.RLock()

    def _now(self) -> int:
        return int(self._clock())

    def _rpc_error(
        self,
        req_id: Any,
        code: int,
        message: str,
        *,
        error_code: str,
    ) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": code,
                "message": message,
                "data": {"error_code": error_code},
            },
        }

    def _tool_ok(self, req_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
        body = {"ok": True, **payload}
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

    def _tool_error(self, req_id: Any, error_code: str, message: str) -> dict[str, Any]:
        body = {"ok": False, "error_code": error_code, "message": message}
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
        """Process one JSON-RPC 2.0 request frame (<= 64 KiB) and return a response dict."""
        if isinstance(raw_bytes, str):
            data = raw_bytes.encode("utf-8")
        elif isinstance(raw_bytes, (bytes, bytearray)):
            data = bytes(raw_bytes)
        else:
            return self._rpc_error(None, -32600, "request must be bytes or str", error_code="E_INVALID_REQUEST")

        # Hard 64 KiB ceiling checked BEFORE JSON parsing
        if len(data) > MAX_REQUEST_BYTES:
            return self._rpc_error(
                None,
                -32600,
                f"request size {len(data)} exceeds 64 KiB ({MAX_REQUEST_BYTES}B) ceiling",
                error_code="E_REQUEST_TOO_LARGE",
            )

        try:
            req = strict_json_loads(data)
        except McpValidationError as exc:
            rpc_code = -32700 if exc.error_code == "E_PARSE_ERROR" else -32600
            return self._rpc_error(None, rpc_code, str(exc), error_code=exc.error_code)

        if not isinstance(req, dict):
            return self._rpc_error(None, -32600, "JSON-RPC request must be an object", error_code="E_INVALID_REQUEST")

        req_id = req.get("id")
        if req_id is not None and not isinstance(req_id, (str, int)) or isinstance(req_id, bool):
            return self._rpc_error(None, -32600, "invalid JSON-RPC id", error_code="E_INVALID_REQUEST")

        try:
            _require_closed_keys(
                req,
                allowed={"jsonrpc", "id", "method", "params"},
                required={"jsonrpc", "method"},
                context="jsonrpc_request",
            )
        except McpValidationError as exc:
            return self._rpc_error(req_id, -32600, str(exc), error_code=exc.error_code)

        if req["jsonrpc"] != "2.0":
            return self._rpc_error(req_id, -32600, "jsonrpc must be '2.0'", error_code="E_INVALID_REQUEST")

        method = req["method"]
        if not isinstance(method, str):
            return self._rpc_error(req_id, -32600, "method must be a string", error_code="E_INVALID_REQUEST")

        params = req.get("params", {})
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return self._rpc_error(req_id, -32602, "params must be a JSON object", error_code="E_INVALID_PARAMS")

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method in ("notifications/initialized", "notifications/cancelled"):
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            if params:
                try:
                    _require_closed_keys(params, allowed={"cursor"}, required=set(), context="tools/list")
                except McpValidationError as exc:
                    return self._rpc_error(req_id, -32602, str(exc), error_code=exc.error_code)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOL_DEFINITIONS},
            }

        if method == "tools/call":
            try:
                _require_closed_keys(
                    params,
                    allowed={"name", "arguments"},
                    required={"name", "arguments"},
                    context="tools/call",
                )
            except McpValidationError as exc:
                return self._rpc_error(req_id, -32602, str(exc), error_code=exc.error_code)

            tool_name = params["name"]
            arguments = params["arguments"]
            if not isinstance(tool_name, str) or tool_name not in CANONICAL_TOOL_NAMES:
                return self._tool_error(
                    req_id,
                    "E_UNKNOWN_TOOL",
                    f"tool {tool_name!r} is not in canonical 6-tool set {list(CANONICAL_TOOL_NAMES)}",
                )
            if not isinstance(arguments, dict):
                return self._tool_error(req_id, "E_INVALID_PARAMS", "arguments must be a JSON object")

            return self._dispatch_tool(req_id, tool_name, arguments)

        return self._rpc_error(req_id, -32601, f"unknown method {method!r}", error_code="E_METHOD_NOT_FOUND")

    # -----------------------------------------------------------------------
    # Tool Dispatcher & Idempotency Barrier
    # -----------------------------------------------------------------------

    def _compute_args_hash(self, tool_name: str, arguments: dict[str, Any]) -> str:
        return domain_hash_jcs_sha256(
            "valun/mcp-args/1", {"tool": tool_name, "arguments": arguments}
        ).hex()

    def _dispatch_tool(self, req_id: Any, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        # Read-only tools (never mutate state or operations table unless checking collision)
        if tool_name == "bank_quote":
            try:
                res = self._handle_bank_quote(arguments)
                return self._tool_ok(req_id, res)
            except (McpValidationError, LedgerError) as exc:
                return self._tool_error(req_id, exc.error_code, str(exc))

        if tool_name == "bank_account" and arguments.get("op") == "status":
            try:
                _require_closed_keys(
                    arguments,
                    allowed={"op", "request_id"},
                    required={"op"},
                    context="bank_account(status)",
                )
                if "request_id" in arguments:
                    rid = _require_str(arguments["request_id"], name="request_id", min_len=1, max_len=128)
                    existing = self._ledger.get_operation(rid)
                    if existing is not None:
                        ahash = self._compute_args_hash(tool_name, arguments)
                        if existing["tool_name"] != tool_name or existing["args_hash"] != ahash:
                            return self._tool_error(
                                req_id,
                                "E_IDEMPOTENCY",
                                f"request_id {rid!r} already used with different tool or arguments",
                            )
                return self._tool_ok(req_id, self._guard.status(now_ts=self._now()))
            except (McpValidationError, LedgerError) as exc:
                return self._tool_error(req_id, exc.error_code, str(exc))

        # Mutating tools: require request_id and enforce atomic idempotency barrier
        if "request_id" not in arguments:
            return self._tool_error(req_id, "E_MISSING_FIELD", f"{tool_name} requires 'request_id'")
        try:
            request_id = _require_str(arguments["request_id"], name="request_id", min_len=1, max_len=128)
        except McpValidationError as exc:
            return self._tool_error(req_id, exc.error_code, str(exc))

        args_hash = self._compute_args_hash(tool_name, arguments)

        with self._op_lock:
            existing = self._ledger.get_operation(request_id)
            if existing is not None:
                if existing["tool_name"] == tool_name and existing["args_hash"] == args_hash:
                    cached = dict(existing["response"])
                    cached["idempotent_replay"] = True
                    return self._tool_ok(req_id, cached)
                return self._tool_error(
                    req_id,
                    "E_IDEMPOTENCY",
                    f"request_id {request_id!r} already bound to different tool or arguments",
                )

            try:
                if tool_name == "bank_account":
                    result = self._handle_bank_account_mut(arguments)
                elif tool_name == "bank_bill":
                    result = self._handle_bank_bill(arguments)
                elif tool_name == "bank_present":
                    result = self._handle_bank_present(arguments)
                elif tool_name == "bank_settle":
                    result = self._handle_bank_settle(arguments)
                elif tool_name == "bank_endorse":
                    result = self._handle_bank_endorse(arguments)
                else:
                    return self._tool_error(req_id, "E_UNKNOWN_TOOL", f"unknown tool {tool_name!r}")
            except (McpValidationError, LedgerError) as exc:
                return self._tool_error(req_id, exc.error_code, str(exc))

            # Persist committed idempotency record
            self._ledger.save_operation(
                request_id=request_id,
                tool_name=tool_name,
                args_hash=args_hash,
                status="COMMITTED",
                response=result,
                now_ts=self._now(),
            )
            return self._tool_ok(req_id, result)

    # -----------------------------------------------------------------------
    # Tool 1: bank_account (activate | freeze; status handled read-only above)
    # -----------------------------------------------------------------------

    def _handle_bank_account_mut(self, args: dict[str, Any]) -> dict[str, Any]:
        op = args.get("op")
        if op == "activate":
            _require_closed_keys(
                args,
                allowed={"op", "owner_mandate", "request_id"},
                required={"op", "owner_mandate", "request_id"},
                context="bank_account(activate)",
            )
            mandate = _parse_owner_mandate_dict(args["owner_mandate"])
            return self._guard.install_mandate(mandate, now_ts=self._now())

        if op == "freeze":
            _require_closed_keys(
                args,
                allowed={"op", "request_id", "reason"},
                required={"op", "request_id"},
                context="bank_account(freeze)",
            )
            reason = _require_str(args.get("reason", "self_freeze"), name="reason", min_len=1, max_len=256)
            return self._guard.freeze(reason=reason, now_ts=self._now())

        raise McpValidationError(f"invalid bank_account op {op!r}", error_code="E_INVALID_PARAMS")

    # -----------------------------------------------------------------------
    # Tool 2: bank_quote (read-only 60s risk & discount quote — never mutates)
    # -----------------------------------------------------------------------

    def _handle_bank_quote(self, args: dict[str, Any]) -> dict[str, Any]:
        _require_closed_keys(
            args,
            allowed={
                "asset_id",
                "face_atoms",
                "tenor_days",
                "counterparty_pubkey",
                "backed",
                "guarantee_coverage_bps",
                "request_id",
            },
            required={"asset_id", "face_atoms", "tenor_days"},
            context="bank_quote",
        )
        asset_id = _validate_hex32(args["asset_id"], "asset_id")
        asset = self._ledger.require_active_asset(asset_id)
        face_atoms = parse_atomic_str(args["face_atoms"], allow_zero=False, name="face_atoms")
        tenor_days = _require_int(args["tenor_days"], name="tenor_days", lo=1, hi=365)
        backed = _require_bool(args.get("backed", True), name="backed")
        cov_bps = _require_int(args.get("guarantee_coverage_bps", 0), name="guarantee_coverage_bps", lo=0, hi=MAX_ENDORSE_COVERAGE_BPS)
        if "counterparty_pubkey" in args:
            _validate_pubkey_hex(args["counterparty_pubkey"], "counterparty_pubkey")
        if "request_id" in args:
            rid = _require_str(args["request_id"], name="request_id", min_len=1, max_len=128)
            existing = self._ledger.get_operation(rid)
            if existing is not None:
                ahash = self._compute_args_hash("bank_quote", args)
                if existing["tool_name"] != "bank_quote" or existing["args_hash"] != ahash:
                    raise IdempotencyConflictError(f"request_id {rid!r} collision")

        # Pure deterministic integer pricing (ADR-001 §2.1: round risk/discount UP)
        base_apr_bps = 400 if backed else 1200
        guarantee_relief = (cov_bps * 200) // 10_000
        delivery_buffer = 150 if asset.delivery_gated else 0
        eff_apr_bps = max(100, base_apr_bps - guarantee_relief) + delivery_buffer
        discount_bps = min(9_500, (eff_apr_bps * tenor_days + 364) // 365)
        discount_atoms = (face_atoms * discount_bps + 9_999) // 10_000
        net_proceeds_atoms = face_atoms - discount_atoms

        ts = self._now()
        return {
            "asset_id": asset.asset_id,
            "symbol": asset.symbol,
            "face_atoms": str(face_atoms),
            "tenor_days": tenor_days,
            "backed": backed,
            "guarantee_coverage_bps": cov_bps,
            "delivery_gated": asset.delivery_gated,
            "eligible_real_bill_pool": not asset.delivery_gated and backed,
            "discount_bps": discount_bps,
            "discount_atoms": str(discount_atoms),
            "net_proceeds_atoms": str(net_proceeds_atoms),
            "quote_ttl_sec": QUOTE_TTL_SEC,
            "quoted_at": ts,
            "expires_at": ts + QUOTE_TTL_SEC,
            "mutated": False,
            "reserved": False,
        }

    # -----------------------------------------------------------------------
    # Tool 3: bank_bill (commit | issue | accept | decline — object IDs only)
    # -----------------------------------------------------------------------

    def _handle_bank_bill(self, args: dict[str, Any]) -> dict[str, Any]:
        op = args.get("op")
        if op not in ("commit", "issue", "accept", "decline"):
            raise McpValidationError(f"invalid bank_bill op {op!r}", error_code="E_INVALID_PARAMS")
        allowed = {"op", "object_id", "request_id"} | ({"reason"} if op == "decline" else set())
        _require_closed_keys(
            args,
            allowed=allowed,
            required={"op", "object_id", "request_id"},
            context=f"bank_bill({op})",
        )
        object_id = _validate_hex32(args["object_id"], "object_id")
        obj = self._ledger.get_object(object_id)
        if obj["object_type"] not in ("FACILITY", "NOTE_TERMS", "DELIVERY_RECEIPT"):
            raise LedgerError(
                f"object {object_id} type {obj['object_type']!r} not valid for bank_bill",
                error_code="E_OBJECT_TYPE",
            )
        asset_id = obj["asset_id"]
        if asset_id is None:
            raise LedgerError("bill object lacks asset_id", error_code="E_OBJECT_INVALID")
        asset = self._ledger.require_active_asset(asset_id)

        meta = obj["metadata"]
        principal = parse_atomic_str(str(meta.get("principal_atoms", "")), allow_zero=False, name="principal_atoms")
        issuer_pk = str(meta.get("issuer_pubkey", self._guard.bank_pubkey.hex()))
        holder_pk = str(meta.get("holder_pubkey", ""))
        _validate_pubkey_hex(issuer_pk, "issuer_pubkey")
        _validate_pubkey_hex(holder_pk, "holder_pubkey")
        maturity_ts = _require_int(meta.get("maturity_ts", 0), name="maturity_ts", lo=1, hi=(1 << 63) - 1)
        facility_id = meta.get("facility_id")
        secured = bool(meta.get("secured", True))
        delivery_verified = bool(meta.get("delivery_verified", False))
        ts = self._now()

        if op == "commit":
            # Verify note does not already exist before emitting a signer intent
            try:
                existing_note = self._ledger.get_note(object_id)
                raise LedgerError(
                    f"note {existing_note.note_id} already exists in state {existing_note.state.value}",
                    error_code="E_NOTE_EXISTS",
                )
            except LedgerError as exc:
                if exc.error_code != "E_NOTE_NOT_FOUND":
                    raise
            digest = domain_hash_cbor("valun/bill-commit/1", [object_id, asset_id, principal, maturity_ts])
            intent_id, sig = self._guard.authorize_and_sign(
                operation="bank_bill:commit",
                object_id=object_id,
                asset_id=asset_id,
                exposure_atoms=principal,
                signing_digest=digest,
                now_ts=ts,
            )
            note = self._ledger.create_note(
                note_id=object_id,
                facility_id=facility_id,
                issuer_pubkey=issuer_pk,
                holder_pubkey=holder_pk,
                asset_id=asset_id,
                principal_atoms=principal,
                maturity_ts=maturity_ts,
                initial_state=NoteState.DRAFT,
                now_ts=ts,
            )
            note = self._ledger.transition_note(note.note_id, NoteState.OFFERED, now_ts=ts)
            return {
                "op": "commit",
                "note": note.to_dict(),
                "signer_intent_id": intent_id,
                "signature": sig.hex(),
            }

        if op == "issue":
            if asset.delivery_gated and not delivery_verified:
                raise PolicyViolationError(
                    f"delivery-gated asset {asset.symbol} requires verified delivery receipt before real-bill issuance",
                    error_code="E_DELIVERY_REQUIRED",
                )
            existing_note = None
            try:
                existing_note = self._ledger.get_note(object_id)
                if existing_note.state not in (NoteState.DRAFT, NoteState.OFFERED):
                    raise LedgerError(
                        f"cannot issue note {object_id} in state {existing_note.state.value}",
                        error_code="E_NOTE_STATE",
                    )
            except LedgerError as exc:
                if exc.error_code != "E_NOTE_NOT_FOUND":
                    raise
            digest = domain_hash_cbor("valun/bill-issue/1", [object_id, asset_id, principal, maturity_ts])
            intent_id, sig = self._guard.authorize_and_sign(
                operation="bank_bill:issue",
                object_id=object_id,
                asset_id=asset_id,
                exposure_atoms=principal,
                signing_digest=digest,
                now_ts=ts,
            )
            if existing_note is not None:
                note = existing_note
                if note.state == NoteState.DRAFT:
                    note = self._ledger.transition_note(note.note_id, NoteState.OFFERED, now_ts=ts)
                if note.state == NoteState.OFFERED:
                    note = self._ledger.transition_note(note.note_id, NoteState.ISSUE_PENDING, now_ts=ts)
                note = self._ledger.transition_note(note.note_id, NoteState.LIVE, now_ts=ts)
            else:
                note = self._ledger.create_note(
                    note_id=object_id,
                    facility_id=facility_id,
                    issuer_pubkey=issuer_pk,
                    holder_pubkey=holder_pk,
                    asset_id=asset_id,
                    principal_atoms=principal,
                    maturity_ts=maturity_ts,
                    initial_state=NoteState.OFFERED,
                    now_ts=ts,
                )
                note = self._ledger.transition_note(note.note_id, NoteState.ISSUE_PENDING, now_ts=ts)
                note = self._ledger.transition_note(note.note_id, NoteState.LIVE, now_ts=ts)

            journal_id = self._ledger.post_journal_entry(
                event_type="BILL_ISSUE",
                ref_id=note.note_id,
                memo=f"Issue bill {note.note_id[:12]}",
                postings=(
                    PostingSpec(f"notes_receivable:{asset_id}", asset_id, principal),
                    PostingSpec(f"notes_payable:{asset_id}", asset_id, -principal),
                ),
                now_ts=ts,
            )
            return {
                "op": "issue",
                "note": note.to_dict(),
                "journal_id": journal_id,
                "signer_intent_id": intent_id,
                "signature": sig.hex(),
            }

        if op == "accept":
            if not secured:
                self._guard.check_unsecured_incoming(principal)
            digest = domain_hash_cbor("valun/bill-accept/1", [object_id, asset_id, principal])
            intent_id, sig = self._guard.authorize_and_sign(
                operation="bank_bill:accept",
                object_id=object_id,
                asset_id=asset_id,
                exposure_atoms=0 if secured else principal,
                signing_digest=digest,
                now_ts=ts,
            )
            try:
                note = self._ledger.get_note(object_id)
                if note.state == NoteState.OFFERED:
                    note = self._ledger.transition_note(note.note_id, NoteState.LIVE, now_ts=ts)
            except LedgerError as exc:
                if exc.error_code != "E_NOTE_NOT_FOUND":
                    raise
                note = self._ledger.create_note(
                    note_id=object_id,
                    facility_id=facility_id,
                    issuer_pubkey=issuer_pk,
                    holder_pubkey=holder_pk,
                    asset_id=asset_id,
                    principal_atoms=principal,
                    maturity_ts=maturity_ts,
                    initial_state=NoteState.OFFERED,
                    now_ts=ts,
                )
                note = self._ledger.transition_note(note.note_id, NoteState.LIVE, now_ts=ts)
            return {
                "op": "accept",
                "note": note.to_dict(),
                "secured": secured,
                "signer_intent_id": intent_id,
                "signature": sig.hex(),
            }

        # op == "decline"
        reason = _require_str(args.get("reason", "declined"), name="reason", min_len=1, max_len=256)
        mandate = self._guard.current_mandate()
        if self._guard.is_frozen():
            raise PolicyViolationError("bank is frozen", error_code="E_FROZEN")
        if "bank_bill:decline" not in mandate.allowed_ops:
            raise PolicyViolationError("bank_bill:decline not allowed by mandate", error_code="E_OP_NOT_ALLOWED")
        note = self._ledger.get_note(object_id)
        if note.state != NoteState.OFFERED:
            raise LedgerError(f"cannot decline note in state {note.state.value}", error_code="E_NOTE_STATE")
        note = self._ledger.transition_note(note.note_id, NoteState.EXTINGUISHED, now_ts=ts)
        return {"op": "decline", "note": note.to_dict(), "reason": reason}

    # -----------------------------------------------------------------------
    # Tool 4: bank_present (redeem | propose | prepare | finalize)
    # -----------------------------------------------------------------------

    def _handle_bank_present(self, args: dict[str, Any]) -> dict[str, Any]:
        op = args.get("op")
        if op not in ("redeem", "propose", "prepare", "finalize"):
            raise McpValidationError(f"invalid bank_present op {op!r}", error_code="E_INVALID_PARAMS")

        ts = self._now()

        if op == "redeem":
            _require_closed_keys(
                args,
                allowed={"op", "note_id", "request_id"},
                required={"op", "note_id", "request_id"},
                context="bank_present(redeem)",
            )
            note_id = _validate_hex32(args["note_id"], "note_id")
            note = self._ledger.get_note(note_id)
            if note.state not in (NoteState.LIVE, NoteState.OVERDUE):
                raise LedgerError(
                    f"cannot redeem note {note.note_id} in state {note.state.value}",
                    error_code="E_NOTE_STATE",
                )
            digest = domain_hash_cbor("valun/present-redeem/1", [note.note_id, note.version, ts])
            intent_id, sig = self._guard.authorize_and_sign(
                operation="bank_present:redeem",
                object_id=note.note_id,
                asset_id=note.asset_id,
                exposure_atoms=0,
                signing_digest=digest,
                now_ts=ts,
            )
            note = self._ledger.transition_note(
                note.note_id, NoteState.SETTLING, expected_version=note.version, now_ts=ts
            )
            return {
                "op": "redeem",
                "note": note.to_dict(),
                "signer_intent_id": intent_id,
                "signature": sig.hex(),
            }

        if op == "propose":
            _require_closed_keys(
                args,
                allowed={"op", "note_id", "proposal_id", "ttl_sec", "request_id"},
                required={"op", "note_id", "proposal_id", "request_id"},
                context="bank_present(propose)",
            )
            note_id = _validate_hex32(args["note_id"], "note_id")
            proposal_id = _validate_hex32(args["proposal_id"], "proposal_id")
            ttl_sec = _require_int(args.get("ttl_sec", 300), name="ttl_sec", lo=1, hi=86_400)
            self._ledger.get_object(proposal_id, expected_type="CLEARING_PROPOSAL")
            mandate = self._guard.current_mandate()
            if self._guard.is_frozen():
                raise PolicyViolationError("bank is frozen", error_code="E_FROZEN")
            if "bank_present:propose" not in mandate.allowed_ops:
                raise PolicyViolationError("bank_present:propose not allowed by mandate", error_code="E_OP_NOT_ALLOWED")
            lock = self._ledger.acquire_note_lock(
                note_id,
                purpose="CLEARING_PROPOSE",
                holder_ref=proposal_id,
                ttl_sec=ttl_sec,
                now_ts=ts,
            )
            note = self._ledger.get_note(note_id)
            return {"op": "propose", "note": note.to_dict(), "lock": lock.to_dict()}

        if op == "prepare":
            _require_closed_keys(
                args,
                allowed={"op", "note_id", "proposal_id", "ttl_sec", "request_id"},
                required={"op", "note_id", "proposal_id", "request_id"},
                context="bank_present(prepare)",
            )
            note_id = _validate_hex32(args["note_id"], "note_id")
            proposal_id = _validate_hex32(args["proposal_id"], "proposal_id")
            ttl_sec = _require_int(args.get("ttl_sec", 300), name="ttl_sec", lo=1, hi=86_400)
            self._ledger.get_object(proposal_id, expected_type="CLEARING_PROPOSAL")
            note = self._ledger.get_note(note_id)

            # Pre-flight mandate checks BEFORE acquiring any lock so rejected calls leave zero side effects
            mandate = self._guard.current_mandate()
            if self._guard.is_frozen():
                raise PolicyViolationError("bank is frozen; prepare blocked", error_code="E_FROZEN")
            if "bank_present:prepare" not in mandate.allowed_ops:
                raise PolicyViolationError("bank_present:prepare not allowed by mandate", error_code="E_OP_NOT_ALLOWED")
            if mandate.limit_for(note.asset_id) is None:
                raise PolicyViolationError(
                    f"asset {note.asset_id} is not authorized in mandate",
                    error_code="E_ASSET_NOT_IN_MANDATE",
                )

            active_lock = self._ledger.get_active_lock(note_id)
            acquired_here = False
            if active_lock is None:
                active_lock = self._ledger.acquire_note_lock(
                    note_id,
                    purpose="CLEARING_PREPARE",
                    holder_ref=proposal_id,
                    ttl_sec=ttl_sec,
                    now_ts=ts,
                )
                acquired_here = True
                note = self._ledger.get_note(note_id)
            else:
                if active_lock.holder_ref != proposal_id:
                    raise LedgerError(
                        f"note {note_id} is locked by different proposal {active_lock.holder_ref}",
                        error_code="E_LOCK_CONFLICT",
                    )

            digest = domain_hash_cbor(
                "valun/present-prepare/1",
                [note.note_id, proposal_id, note.version, active_lock.generation],
            )
            try:
                # Atomic pre-sign intent persistence + authorization_released=1 flip BEFORE signature release!
                intent_id, sig = self._guard.authorize_and_sign(
                    operation="bank_present:prepare",
                    object_id=proposal_id,
                    asset_id=note.asset_id,
                    exposure_atoms=0,
                    signing_digest=digest,
                    lock_id=active_lock.lock_id,
                    now_ts=ts,
                )
            except Exception:
                if acquired_here:
                    # Still unsigned (authorization_released=0) -> roll back cleanly
                    self._ledger.unlock_note_by_timeout(active_lock.lock_id, now_ts=active_lock.expires_at)
                raise
            note = self._ledger.transition_note(
                note.note_id, NoteState.COMMIT_PENDING, expected_version=note.version, now_ts=ts
            )
            updated_lock = self._ledger.get_lock(active_lock.lock_id)
            return {
                "op": "prepare",
                "note": note.to_dict(),
                "lock": updated_lock.to_dict(),
                "signer_intent_id": intent_id,
                "signature": sig.hex(),
            }

        # op == "finalize"
        _require_closed_keys(
            args,
            allowed={"op", "note_id", "proposal_id", "proof_ref", "request_id"},
            required={"op", "note_id", "proposal_id", "proof_ref", "request_id"},
            context="bank_present(finalize)",
        )
        note_id = _validate_hex32(args["note_id"], "note_id")
        proposal_id = _validate_hex32(args["proposal_id"], "proposal_id")
        proof_ref = _require_str(args["proof_ref"], name="proof_ref", min_len=1, max_len=256)
        mandate = self._guard.current_mandate()
        if self._guard.is_frozen():
            raise PolicyViolationError("bank is frozen", error_code="E_FROZEN")
        if "bank_present:finalize" not in mandate.allowed_ops:
            raise PolicyViolationError("bank_present:finalize not allowed by mandate", error_code="E_OP_NOT_ALLOWED")

        note = self._ledger.get_note(note_id)
        if note.state != NoteState.COMMIT_PENDING:
            raise LedgerError(
                f"finalize requires note in COMMIT_PENDING state (got {note.state.value})",
                error_code="E_NOTE_STATE",
            )
        active_lock = self._ledger.get_active_lock(note_id)
        if active_lock is None or not active_lock.authorization_released or active_lock.holder_ref != proposal_id:
            raise LedgerError("finalize requires active signed prepare lock matching proposal_id", error_code="E_LOCK_STATE")

        self._ledger.consume_lock(active_lock.lock_id, reason=f"finalized:{proof_ref}", now_ts=ts)
        note = self._ledger.transition_note(
            note.note_id, NoteState.EXTINGUISHED, expected_version=note.version, now_ts=ts
        )
        journal_id = self._ledger.post_journal_entry(
            event_type="CLEARING_FINALIZE",
            ref_id=note.note_id,
            memo=f"Finalize clearing {proposal_id[:12]} ({proof_ref[:32]})",
            postings=(
                PostingSpec(f"notes_payable:{note.asset_id}", note.asset_id, note.principal_atoms),
                PostingSpec(f"notes_receivable:{note.asset_id}", note.asset_id, -note.principal_atoms),
            ),
            now_ts=ts,
        )
        return {
            "op": "finalize",
            "note": note.to_dict(),
            "journal_id": journal_id,
            "proof_ref": proof_ref,
        }

    # -----------------------------------------------------------------------
    # Tool 5: bank_settle (ERGO | LIGHTNING, fee tightening, UNKNOWN blocks retry)
    # -----------------------------------------------------------------------

    def _handle_bank_settle(self, args: dict[str, Any]) -> dict[str, Any]:
        _require_closed_keys(
            args,
            allowed={"obligation_id", "rail", "payment_request_id", "max_fee", "request_id"},
            required={"obligation_id", "rail", "payment_request_id", "max_fee", "request_id"},
            context="bank_settle",
        )
        obligation_id = _require_str(args["obligation_id"], name="obligation_id", min_len=1, max_len=128)
        rail = args["rail"]
        if rail not in ("ERGO", "LIGHTNING"):
            raise McpValidationError(f"rail must be ERGO or LIGHTNING, got {rail!r}", error_code="E_INVALID_PARAMS")
        payment_request_id = _validate_hex32(args["payment_request_id"], "payment_request_id")
        caller_max_fee = parse_atomic_str(args["max_fee"], allow_zero=True, name="max_fee")

        # Block blind retries when prior settlement is in UNKNOWN (or already CONFIRMED) state
        self._ledger.check_settlement_retry_allowed(obligation_id)

        pr = self._ledger.get_object(payment_request_id, expected_type="PAYMENT_REQUEST")
        asset_id = pr["asset_id"]
        if asset_id is None:
            raise LedgerError("PAYMENT_REQUEST lacks asset_id", error_code="E_OBJECT_INVALID")
        asset = self._ledger.require_active_asset(asset_id)

        # Strict rail segregation (ADR-001 §1: no fake cross-rail atomicity)
        if rail == "ERGO" and asset.network != "ergo":
            raise PolicyViolationError(
                f"ERGO rail cannot settle non-Ergo asset {asset.symbol} ({asset.network})",
                error_code="E_CROSS_RAIL_FORBIDDEN",
            )
        if rail == "LIGHTNING" and asset.network != "lightning":
            raise PolicyViolationError(
                f"LIGHTNING rail cannot settle non-Lightning asset {asset.symbol} ({asset.network})",
                error_code="E_CROSS_RAIL_FORBIDDEN",
            )

        meta = pr["metadata"]
        amount_atoms = parse_atomic_str(str(meta.get("amount_atoms", "")), allow_zero=False, name="amount_atoms")

        # Caller max_fee can ONLY tighten mandate, NEVER widen
        effective_max_fee = self._guard.check_fee_ceiling(asset_id, caller_max_fee)
        total_exposure = check_atomic_u64(amount_atoms + effective_max_fee, allow_zero=False, name="total_exposure")

        ts = self._now()
        digest = domain_hash_cbor(
            "valun/settle/1",
            [obligation_id, rail, payment_request_id, asset_id, amount_atoms, effective_max_fee],
        )
        intent_id, sig = self._guard.authorize_and_sign(
            operation=f"bank_settle:{rail}",
            object_id=payment_request_id,
            asset_id=asset_id,
            exposure_atoms=total_exposure,
            signing_digest=digest,
            require_reserve_spend=True,
            now_ts=ts,
        )

        settlement_id = domain_hash_cbor(
            "valun/settlement-record/1", [obligation_id, rail, payment_request_id, intent_id]
        ).hex()
        record = self._ledger.record_settlement(
            settlement_id=settlement_id,
            obligation_id=obligation_id,
            rail=rail,
            payment_request_id=payment_request_id,
            asset_id=asset_id,
            amount_atoms=amount_atoms,
            max_fee_atoms=effective_max_fee,
            state="INITIATED",
            signer_intent_id=intent_id,
            now_ts=ts,
        )
        journal_id = self._ledger.post_journal_entry(
            event_type="SETTLEMENT_INITIATED",
            ref_id=settlement_id,
            memo=f"Initiate {rail} settlement for {obligation_id[:24]}",
            postings=(
                PostingSpec(f"notes_payable:{asset_id}", asset_id, amount_atoms),
                PostingSpec(f"clearing:{asset_id}", asset_id, -amount_atoms),
            ),
            now_ts=ts,
        )
        return {
            "settlement": record,
            "journal_id": journal_id,
            "signature": sig.hex(),
        }

    # -----------------------------------------------------------------------
    # Tool 6: bank_endorse (request | offer | bind | claim; <=80%, <=200 bps)
    # -----------------------------------------------------------------------

    def _handle_bank_endorse(self, args: dict[str, Any]) -> dict[str, Any]:
        op = args.get("op")
        if op not in ("request", "offer", "bind", "claim"):
            raise McpValidationError(f"invalid bank_endorse op {op!r}", error_code="E_INVALID_PARAMS")

        if op in ("request", "offer", "bind"):
            _require_closed_keys(
                args,
                allowed={"op", "object_id", "coverage_bps", "premium_bps", "request_id"},
                required={"op", "object_id", "coverage_bps", "premium_bps", "request_id"},
                context=f"bank_endorse({op})",
            )
            coverage_bps = _require_int(args["coverage_bps"], name="coverage_bps", lo=0, hi=10_000)
            premium_bps = _require_int(args["premium_bps"], name="premium_bps", lo=0, hi=10_000)
            if coverage_bps < 1 or coverage_bps > MAX_ENDORSE_COVERAGE_BPS:
                raise PolicyViolationError(
                    f"endorsement coverage_bps={coverage_bps} outside hard cap [1, {MAX_ENDORSE_COVERAGE_BPS}] (<=80% face)",
                    error_code="E_ENDORSE_CAP",
                )
            if premium_bps > MAX_ENDORSE_PREMIUM_BPS:
                raise PolicyViolationError(
                    f"endorsement premium_bps={premium_bps} exceeds hard cap {MAX_ENDORSE_PREMIUM_BPS} bps",
                    error_code="E_ENDORSE_CAP",
                )
        else:
            _require_closed_keys(
                args,
                allowed={"op", "object_id", "request_id"},
                required={"op", "object_id", "request_id"},
                context="bank_endorse(claim)",
            )
            coverage_bps = None
            premium_bps = None

        object_id = _validate_hex32(args["object_id"], "object_id")
        obj = self._ledger.get_object(object_id)
        asset_id = obj["asset_id"]
        if asset_id is None:
            raise LedgerError("endorse object lacks asset_id", error_code="E_OBJECT_INVALID")
        self._ledger.require_active_asset(asset_id)

        meta = obj["metadata"]
        face_atoms = parse_atomic_str(str(meta.get("face_atoms", meta.get("principal_atoms", ""))), allow_zero=False, name="face_atoms")
        ts = self._now()

        if op == "offer":
            assert coverage_bps is not None and premium_bps is not None
            max_guarantee = (face_atoms * coverage_bps + 9_999) // 10_000
            premium_atoms = (face_atoms * premium_bps + 9_999) // 10_000
            digest = domain_hash_cbor(
                "valun/endorse-offer/1", [object_id, asset_id, coverage_bps, premium_bps, max_guarantee]
            )
            intent_id, sig = self._guard.authorize_and_sign(
                operation="bank_endorse:offer",
                object_id=object_id,
                asset_id=asset_id,
                exposure_atoms=max_guarantee,
                signing_digest=digest,
                require_house_endorse=True,
                now_ts=ts,
            )
            return {
                "op": "offer",
                "object_id": object_id,
                "asset_id": asset_id,
                "coverage_bps": coverage_bps,
                "premium_bps": premium_bps,
                "max_guarantee_atoms": str(max_guarantee),
                "premium_atoms": str(premium_atoms),
                "signer_intent_id": intent_id,
                "signature": sig.hex(),
            }

        if op == "request":
            assert coverage_bps is not None and premium_bps is not None
            digest = domain_hash_cbor("valun/endorse-request/1", [object_id, asset_id, coverage_bps, premium_bps])
            intent_id, sig = self._guard.authorize_and_sign(
                operation="bank_endorse:request",
                object_id=object_id,
                asset_id=asset_id,
                exposure_atoms=0,
                signing_digest=digest,
                now_ts=ts,
            )
            return {
                "op": "request",
                "object_id": object_id,
                "asset_id": asset_id,
                "coverage_bps": coverage_bps,
                "premium_bps": premium_bps,
                "signer_intent_id": intent_id,
                "signature": sig.hex(),
            }

        if op == "bind":
            assert coverage_bps is not None and premium_bps is not None
            digest = domain_hash_cbor("valun/endorse-bind/1", [object_id, asset_id, coverage_bps, premium_bps])
            intent_id, sig = self._guard.authorize_and_sign(
                operation="bank_endorse:bind",
                object_id=object_id,
                asset_id=asset_id,
                exposure_atoms=0,
                signing_digest=digest,
                now_ts=ts,
            )
            return {
                "op": "bind",
                "object_id": object_id,
                "asset_id": asset_id,
                "coverage_bps": coverage_bps,
                "premium_bps": premium_bps,
                "signer_intent_id": intent_id,
                "signature": sig.hex(),
            }

        # op == "claim"
        claim_cov_bps = _require_int(meta.get("coverage_bps", 0), name="coverage_bps", lo=1, hi=MAX_ENDORSE_COVERAGE_BPS)
        claim_atoms = (face_atoms * claim_cov_bps + 9_999) // 10_000
        digest = domain_hash_cbor("valun/endorse-claim/1", [object_id, asset_id, claim_atoms])
        intent_id, sig = self._guard.authorize_and_sign(
            operation="bank_endorse:claim",
            object_id=object_id,
            asset_id=asset_id,
            exposure_atoms=claim_atoms,
            signing_digest=digest,
            now_ts=ts,
        )
        return {
            "op": "claim",
            "object_id": object_id,
            "asset_id": asset_id,
            "claim_atoms": str(claim_atoms),
            "signer_intent_id": intent_id,
            "signature": sig.hex(),
        }


# ---------------------------------------------------------------------------
# Local Stdio MCP Loop (`valun-bank-mcp`)
# ---------------------------------------------------------------------------


def _read_bounded_line(stream: Any, max_bytes: int = MAX_REQUEST_BYTES) -> bytes | None:
    """Read one newline-delimited frame from binary stdin without unbounded memory allocation."""
    raw = stream.readline(max_bytes + 2)
    if not raw:
        return None
    if len(raw) > max_bytes and not raw.endswith(b"\n"):
        # Drain remainder of oversized line safely in fixed chunks
        while True:
            chunk = stream.readline(4096)
            if not chunk or chunk.endswith(b"\n"):
                break
        return raw  # exceeds max_bytes -> handle_jsonrpc will emit E_REQUEST_TOO_LARGE
    return raw.rstrip(b"\r\n")


def serve_stdio(server: ValunBankMcpServer, *, stdin: Any = None, stdout: Any = None) -> int:
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    while True:
        frame = _read_bounded_line(in_stream, MAX_REQUEST_BYTES)
        if frame is None:
            return 0
        if not frame.strip():
            continue
        response = server.handle_jsonrpc(frame)
        # JSON-RPC notifications without an id produce no reply if succeeded without error
        if response.get("id") is None and "error" not in response:
            continue
        out_stream.write(jcs_encode(response) + b"\n")
        out_stream.flush()


def _load_or_create_seed_file(path: Path) -> bytes:
    if path.exists():
        raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())
        if len(raw) == 32:
            return raw
    raw = os.urandom(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(raw.hex() + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return raw


def _default_mcp_db_path() -> Path:
    env_db = os.environ.get("VALUN_DB", "").strip()
    if env_db:
        return Path(env_db).expanduser()
    return Path.home() / ".valun" / "bank.sqlite3"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="valun-bank-mcp",
        description="Canonical 6-tool valun-bank/1 local stdio MCP server (Receive-and-Inspect cold-start).",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Path to SQLite WAL ledger file (defaults to $VALUN_DB or ~/.valun/bank.sqlite3)",
    )
    parser.add_argument(
        "--owner-pubkey",
        default=None,
        help="66-char compressed secp256k1 owner pubkey hex (defaults to persisted local cold-start owner key)",
    )
    parser.add_argument(
        "--bank-seed",
        default=None,
        help="Optional hex seed for deterministic local bank keypair (dev/test only)",
    )
    args = parser.parse_args(argv)

    db_path = Path(args.db).expanduser() if args.db else _default_mcp_db_path()
    if str(db_path) != ":memory:":
        db_path.parent.mkdir(parents=True, exist_ok=True)

    ledger = ValunLedger(db_path)
    try:
        if args.bank_seed:
            bank_kp = KeyPair.from_seed(bytes.fromhex(args.bank_seed), domain="valun/bank-key/1")
        elif str(db_path) == ":memory:":
            bank_kp = KeyPair.generate()
        else:
            bank_seed = _load_or_create_seed_file(db_path.parent / f"{db_path.name}.bank.seed")
            bank_kp = KeyPair.from_seed(bank_seed, domain="valun/bank-key/1")

        if args.owner_pubkey:
            owner_pub = _validate_pubkey_hex(args.owner_pubkey, "owner_pubkey")
        elif str(db_path) == ":memory:":
            owner_pub = KeyPair.generate().pubkey
        else:
            owner_seed = _load_or_create_seed_file(db_path.parent / f"{db_path.name}.owner.seed")
            owner_pub = KeyPair.from_seed(owner_seed, domain="valun/owner-key/1").pubkey

        guard = MandateGuard(ledger, owner_pubkey=owner_pub, bank_keypair=bank_kp)
        server = ValunBankMcpServer(ledger, guard)
        return serve_stdio(server)
    finally:
        ledger.close()


if __name__ == "__main__":
    raise SystemExit(main())
