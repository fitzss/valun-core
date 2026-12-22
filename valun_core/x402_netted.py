"""Linux Foundation x402 V2 `"valun-netted"` Scheme, Multilateral Netting Book & Breach Escalation.

Pure Python standard-library implementation (zero third-party runtime imports) providing:
  1. Exact x402 V2 base64-encoded JSON HTTP headers:
     - `PAYMENT-REQUIRED` (`x402Version: 2`, `resource`, `accepts` with `scheme: "valun-netted"`,
       `network: "valun:btc-spv-ergo-v20"`, `asset: "BTC-SAT"`, `extra: {vaultId,
       slot3PredicateHash, creditTierRequired, warrantyRequired: true, ...}`).
     - `PAYMENT-SIGNATURE` (signed off-chain mutual-credit voucher bound strictly to URL,
       HTTP method, amount, asset, payTo, quoteId, and expiry + 97 B `pred_agent_mandate_breach.es`
       spend receipt + `X-Valun-Warranty` bearer warrant + optional AP2 SD-JWT mandate +
       optional 149 B Slot 4 blind credit proof).
     - `PAYMENT-RESPONSE` (ALWAYS returned on HTTP 200 AND on every validation/settlement failure
       with `success: false` and structured `errorReason`, never omitted).
  2. `MultilateralNettingBook` wrapping Valun's existing V07 exact integer cycle-netting engine
     (`valun_core.clearing.build_clearing_proposal` / `solve_canonical_circulation`) so circular
     obligations (`A -> B -> C -> A`) cancel at `$0` gas and `0` L1 TXs, leaving only net residuals.
  3. `X402NettedServer` (drop-in PEP 3333 WSGI middleware + `http.server` handler factory +
     facilitator-free local `/verify` and `/settle` endpoints) with instant zero-committee breach
     escalation (`MandateBreachWitness` / `Slot3SlashingTransaction`).
  4. `X402NettedClient` (automatic HTTP 402 negotiation, quote URL binding, retry with
     `PAYMENT-SIGNATURE` + `X-Valun-Warranty`).
  5. Fail-closed `MainnetActivationBlockedError` imported from `valun_core.taproot_adaptor`.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from fractions import Fraction
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count
import json
import math
import os
import re
import socket
import struct
import threading
import time
from typing import Any, Iterator
import urllib.error
import urllib.parse
import urllib.request

from . import ap2_bridge as _ap2
from . import clearing as _clearing
from . import surety_kernel as _sk
from . import zk_credit_bureau as _zkc
from .taproot_adaptor import (
    MainnetActivationBlockedError,
    ReadinessAttestation,
    assert_btc_network_allowed,
)
from .three_vendor_dkg import b64url_decode, b64url_encode

__all__ = [
    "X402_VERSION",
    "X402_SCHEME",
    "X402_NETWORK",
    "X402_ASSET_BTC_SAT",
    "ALLOWED_X402_NETWORKS",
    "HEADER_PAYMENT_REQUIRED",
    "HEADER_PAYMENT_SIGNATURE",
    "HEADER_PAYMENT_RESPONSE",
    "HEADER_VALUN_WARRANTY",
    "SLOT4_CREDIT_PROOF_BYTES",
    "DEFAULT_NETTING_EPOCH_SEC",
    "L1_CHECKPOINT_CADENCE_SEC",
    "EARLY_FLUSH_SURETY_UTILIZATION",
    "MAX_BODY_BYTES",
    "MainnetActivationBlockedError",
    "ReadinessAttestation",
    "assert_btc_network_allowed",
    "assert_x402_network_allowed",
    "X402Error",
    "encode_x402_header",
    "decode_x402_header",
    "normalize_request_url",
    "ParsedCreditProof149",
    "verify_slot4_credit_proof149",
    "voucher_signing_message",
    "NettedObligationRecord",
    "NettingBatch",
    "MultilateralNettingBook",
    "X402RouteConfig",
    "IssuedQuote",
    "MandateBreachRecord",
    "VerificationOutcome",
    "SettlementOutcome",
    "X402NettedServer",
    "X402ClientResponse",
    "X402NettedClient",
]

X402_VERSION = 2
X402_SCHEME = "valun-netted"
X402_NETWORK = "valun:btc-spv-ergo-v20"
X402_ASSET_BTC_SAT = "BTC-SAT"
ALLOWED_X402_NETWORKS: frozenset[str] = frozenset(
    {
        X402_NETWORK,
        "valun:btc-spv-ergo-v20-regtest",
        "valun:btc-spv-ergo-v20-testnet",
        "valun:btc-spv-ergo-v20-signet",
        "valun:btc-spv-ergo-v20-offline",
    }
)

HEADER_PAYMENT_REQUIRED = "PAYMENT-REQUIRED"
HEADER_PAYMENT_SIGNATURE = "PAYMENT-SIGNATURE"
HEADER_PAYMENT_RESPONSE = "PAYMENT-RESPONSE"
HEADER_VALUN_WARRANTY = "X-Valun-Warranty"

SLOT4_CREDIT_PROOF_BYTES = 149
DEFAULT_NETTING_EPOCH_SEC = 30
L1_CHECKPOINT_CADENCE_SEC = 120
EARLY_FLUSH_SURETY_UTILIZATION = 0.50
_MAX_HEADER_BYTES = 65_536
MAX_BODY_BYTES = 65_536
_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_VOUCHER_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "version",
        "quoteId",
        "method",
        "url",
        "amount",
        "asset",
        "payTo",
        "payer",
        "nonce",
        "seq",
        "issuedAt",
        "expiresAt",
        "vaultId",
        "mandateId",
        "merchantId16",
        "receipt97Hex",
        "signatureHex",
    }
)
_VOUCHER_DOMAIN = b"valun/x402-netted/voucher/2:"
_ASSET_ID_DOMAIN = b"valun/x402/asset/1:"
_BOOK_DOMAIN_ID = _sk.blake2b256(b"valun/x402-netted/clearing-domain/2")
_UINT_STR_RE = re.compile(r"^[1-9][0-9]*$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_MAX_ERGO_LONG = (1 << 63) - 1
_BITCOIN_MAINNET_BIP122 = "bip122:000000000019d6689c085ae165831e93"


class X402Error(ValueError):
    """Protocol or encoding error carrying a structured x402 V2 `errorReason`."""

    def __init__(self, message: str, *, error_reason: str = "invalid_payment_signature") -> None:
        super().__init__(message)
        self.error_reason = error_reason


# ---------------------------------------------------------------------------
# Strict Encoding, URL Normalization & Network Guard
# ---------------------------------------------------------------------------


_len_frame = _sk._len_frame
_canonical_json_bytes = _ap2._canonical_json_bytes


def _loads_x402_object(raw: bytes) -> dict[str, Any]:
    """Decode strict UTF-8 JSON object, rejecting duplicate keys, depth > 64, and NaN/Infinity."""
    from .cbor import DEFAULT_MAX_JSON_DEPTH, JsonDepthError, check_json_depth

    try:
        text = raw.decode("utf-8")
        check_json_depth(text, max_depth=DEFAULT_MAX_JSON_DEPTH)
        return _ap2._loads_strict_object(raw)
    except (UnicodeDecodeError, JsonDepthError, _ap2.AP2Error) as exc:
        raise X402Error(str(exc), error_reason="invalid_payment_signature") from exc


def encode_x402_header(payload: Mapping[str, Any]) -> str:
    """Encode an x402 V2 header object as canonical standard base64 UTF-8 JSON."""
    try:
        raw = _canonical_json_bytes(dict(payload))
    except (UnicodeEncodeError, ValueError, TypeError) as exc:
        raise X402Error(f"invalid x402 header payload: {exc}") from exc
    if len(raw) > _MAX_HEADER_BYTES:
        raise X402Error("x402 header exceeds maximum 64 KiB size")
    return base64.b64encode(raw).decode("ascii")


def decode_x402_header(header_val: str) -> dict[str, Any]:
    """Strictly decode a base64-encoded JSON x402 V2 HTTP header (rejects duplicate keys & NaN)."""
    if type(header_val) is not str:
        raise X402Error("x402 header must be a string")
    stripped = header_val.strip()
    if not stripped or len(stripped) > (_MAX_HEADER_BYTES * 2):
        raise X402Error("x402 header empty or oversized")
    try:
        raw_bytes = stripped.encode("ascii")
        decoded = base64.b64decode(raw_bytes, validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise X402Error(f"invalid base64 in x402 header: {exc}") from exc
    if len(decoded) > _MAX_HEADER_BYTES:
        raise X402Error("decoded x402 header exceeds 64 KiB")
    return _loads_x402_object(decoded)


def _parse_amount_str(val: Any, *, field_name: str = "amount") -> int:
    if type(val) is str:
        if not _UINT_STR_RE.fullmatch(val):
            raise X402Error(f"{field_name} must be a canonical positive base-10 integer string", error_reason="quote_amount_mismatch")
        return int(val, 10)
    raise X402Error(f"{field_name} must be a base-10 integer string", error_reason="quote_amount_mismatch")


def _parse_hex_bytes(val: Any, expected_len: int, field_name: str) -> bytes:
    if type(val) is not str or len(val) != expected_len * 2 or not _HEX_RE.fullmatch(val):
        raise X402Error(f"{field_name} must be a {expected_len * 2}-char hex string")
    return bytes.fromhex(val)


def normalize_request_url(url: str) -> str:
    """Canonicalize an HTTP(S) URL for strict quote binding (scheme/host lowercase, fragment stripped)."""
    if type(url) is not str or not url.strip():
        raise X402Error("empty request URL", error_reason="quote_url_mismatch")
    stripped = url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped) or "\\" in stripped:
        raise X402Error("URL contains forbidden control character or backslash", error_reason="quote_url_mismatch")
    try:
        stripped.encode("utf-8")
        parts = urllib.parse.urlsplit(stripped)
    except (UnicodeEncodeError, ValueError) as exc:
        raise X402Error(f"invalid request URL: {exc}", error_reason="quote_url_mismatch") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise X402Error(f"unsupported URL scheme {scheme!r}", error_reason="quote_url_mismatch")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise X402Error("URL userinfo is forbidden", error_reason="quote_url_mismatch")
    try:
        hostname = (parts.hostname or "").lower()
    except ValueError as exc:
        raise X402Error(f"invalid URL host: {exc}", error_reason="quote_url_mismatch") from exc
    if not hostname:
        raise X402Error("URL missing host", error_reason="quote_url_mismatch")
    try:
        port = parts.port
    except ValueError as exc:
        raise X402Error(f"invalid URL port: {exc}", error_reason="quote_url_mismatch") from exc
    default_port = 80 if scheme == "http" else 443
    host_out = f"[{hostname}]" if ":" in hostname else hostname
    netloc = host_out if (port is None or port == default_port) else f"{host_out}:{port}"
    path = parts.path or "/"
    try:
        return urllib.parse.urlunsplit((scheme, netloc, path, parts.query, ""))
    except ValueError as exc:
        raise X402Error(f"invalid request URL: {exc}", error_reason="quote_url_mismatch") from exc


def assert_x402_network_allowed(
    network: str,
    *,
    btc_network: str = "offline",
    readiness_attestation: ReadinessAttestation | None = None,
) -> None:
    """Fail closed with `MainnetActivationBlockedError` on mainnet or unknown settlement networks."""
    assert_btc_network_allowed(btc_network, readiness_attestation)
    if type(network) is not str or not network.strip():
        raise MainnetActivationBlockedError("missing or invalid x402 network identifier")
    low = network.strip().lower()
    if "mainnet" in low or low.startswith(_BITCOIN_MAINNET_BIP122):
        assert_btc_network_allowed("mainnet", readiness_attestation)
    if network not in ALLOWED_X402_NETWORKS:
        raise MainnetActivationBlockedError(f"unsupported or gated x402 network: {network!r}")


# ---------------------------------------------------------------------------
# Optional Sidecar Slot 4 149-Byte Blind Credit Proof Verifier
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParsedCreditProof149:
    """Decoded 149-byte `zk_credit_bureau.BlindCreditCredential.to_bytes()` payload."""

    tier_bucket: int
    clean_settlement_count: int
    default_epoch_bitmap: int
    expiry_height: int
    cohort_index: int
    beta_blind32: bytes
    b_leaf_bytes: bytes
    frost_signature65: bytes


def verify_slot4_credit_proof149(
    proof149: bytes,
    bureau_pubkey33: bytes,
    *,
    required_max_tier: int = 3,
    current_height: int,
    trailing_slash_window: int = 16,
) -> ParsedCreditProof149:
    """Verify a 149-byte Slot 4 blind credit proof against the 2-of-3 FROST credit bureau key."""
    if type(proof149) is not bytes or len(proof149) != SLOT4_CREDIT_PROOF_BYTES:
        raise X402Error(
            f"Slot 4 credit proof must be exactly {SLOT4_CREDIT_PROOF_BYTES} bytes",
            error_reason="invalid_credit_proof",
        )
    tier, clean_cnt, bmp, expiry_h, cohort_idx = struct.unpack(">BIQIH", proof149[:19])
    beta_blind32 = proof149[19:51]
    b_leaf_bytes = proof149[51:84]
    sig65 = proof149[84:149]

    if tier not in _zkc.TIER_POLICY_MIN_CLEAN_CYCLES:
        raise X402Error(f"unsupported credit tier_bucket {tier}", error_reason="invalid_credit_proof")
    if required_max_tier > 0 and tier > required_max_tier:
        raise X402Error(
            f"credit tier {tier} does not satisfy required tier <= {required_max_tier}",
            error_reason="insufficient_credit_tier",
        )
    if current_height > expiry_h:
        raise X402Error("Slot 4 credit proof expired", error_reason="invalid_credit_proof")
    mask = (1 << trailing_slash_window) - 1
    if (bmp & mask) != 0:
        raise X402Error("Slot 4 credit proof carries trailing slash bit", error_reason="insufficient_credit_tier")
    leaf_msg = b"valun/v20/zk-credit/leaf/1" + b_leaf_bytes + struct.pack(">BI", tier, expiry_h)
    try:
        ok = _zkc.verify_frost_schnorr(bureau_pubkey33, leaf_msg, sig65)
    except Exception as exc:
        raise X402Error(f"Slot 4 credit proof signature check failed: {exc}", error_reason="invalid_credit_proof") from exc
    if not ok:
        raise X402Error("invalid FROST signature on Slot 4 149 B credit proof", error_reason="invalid_credit_proof")
    return ParsedCreditProof149(
        tier_bucket=tier,
        clean_settlement_count=clean_cnt,
        default_epoch_bitmap=bmp,
        expiry_height=expiry_h,
        cohort_index=cohort_idx,
        beta_blind32=beta_blind32,
        b_leaf_bytes=b_leaf_bytes,
        frost_signature65=sig65,
    )


# ---------------------------------------------------------------------------
# Off-Chain Mutual-Credit Voucher Signing Message
# ---------------------------------------------------------------------------


def voucher_signing_message(
    voucher: Mapping[str, Any],
    *,
    warranty_header: str | None = None,
    ap2_mandate: str | None = None,
    credit_proof_b64: str | None = None,
) -> bytes:
    """Compute the canonical 32-byte BLAKE2b-256 digest binding a voucher to its exact HTTP quote & attachments."""
    try:
        w_hash = hashlib.sha256((warranty_header or "").encode("ascii")).digest()
        a_hash = hashlib.sha256((ap2_mandate or "").encode("ascii")).digest()
        c_hash = hashlib.sha256((credit_proof_b64 or "").encode("ascii")).digest()
        fields = (
            str(voucher["version"]),
            str(voucher["quoteId"]),
            str(voucher["method"]).upper(),
            normalize_request_url(str(voucher["url"])),
            str(voucher["amount"]),
            str(voucher["asset"]),
            str(voucher["payTo"]),
            str(voucher["payer"]).lower(),
            str(voucher["nonce"]),
            str(int(voucher["seq"])),
            str(int(voucher["issuedAt"])),
            str(int(voucher["expiresAt"])),
            str(voucher["vaultId"]).lower(),
            str(voucher["mandateId"]).lower(),
            str(voucher["merchantId16"]).lower(),
            str(voucher["receipt97Hex"]).lower(),
        )
        buf = bytearray(_VOUCHER_DOMAIN)
        for item in fields:
            buf.extend(_len_frame(item.encode("utf-8")))
    except X402Error:
        raise
    except (UnicodeEncodeError, KeyError, ValueError, TypeError) as exc:
        raise X402Error(f"invalid voucher field encoding: {exc}") from exc
    buf.extend(w_hash)
    buf.extend(a_hash)
    buf.extend(c_hash)
    return _sk.blake2b256(bytes(buf))


def compute_voucher_tx_id(
    voucher: Mapping[str, Any],
    *,
    warranty_header: str | None = None,
    ap2_mandate: str | None = None,
    credit_proof_b64: str | None = None,
) -> str:
    """Deterministic 64-hex off-chain transaction identifier bound strictly to canonical signed fields."""
    canonical_msg = voucher_signing_message(
        voucher,
        warranty_header=warranty_header,
        ap2_mandate=ap2_mandate,
        credit_proof_b64=credit_proof_b64,
    )
    return _sk.blake2b256(b"valun/x402-netted/tx/2:" + canonical_msg).hex()


# ---------------------------------------------------------------------------
# Multilateral Netting Clearinghouse Book (Backed by `valun_core.clearing`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NettedObligationRecord:
    """Single accepted off-chain x402 V2 obligation queued in the netting book."""

    voucher_id: str
    debtor: str
    creditor: str
    amount: int
    asset: str
    registry_seq: int
    maturity_ms: int
    warrant_id: str | None = None
    mandate_id16_hex: str | None = None
    url: str | None = None
    coverage_atoms: int = 0
    enforcement_class: _clearing.EnforcementClass = _clearing.EnforcementClass.ERG_COVENANT


@dataclass(frozen=True)
class NettingBatch:
    """Result of executing V07 exact canonical cycle netting over open x402 obligations."""

    batch_id: str
    epoch_seq: int
    asset: str
    asset_id: bytes
    obligation_count: int
    gross_amount: int
    cycle_cancelled_amount: int
    residual_amount: int
    compression_ratio: float
    compression_pct: float
    compression_bps_exact: tuple[int, int]
    l1_txs_for_cycle_cancellation: int
    residuals: tuple[_clearing.ResidualObligation, ...]
    net_positions: dict[str, int]
    proposal: _clearing.ClearingProposal
    obligation_ids: tuple[str, ...]


class MultilateralNettingBook:
    """Thread-safe single-asset x402 V2 multilateral netting book backed by `valun_core.clearing`."""

    def __init__(
        self,
        *,
        asset: str = X402_ASSET_BTC_SAT,
        domain_id: bytes = _BOOK_DOMAIN_ID,
        netting_epoch_sec: int = DEFAULT_NETTING_EPOCH_SEC,
        l1_checkpoint_cadence_sec: int = L1_CHECKPOINT_CADENCE_SEC,
        early_flush_surety_utilization: float = EARLY_FLUSH_SURETY_UTILIZATION,
        clock_fn: Callable[[], float] | None = None,
        surety_cap: int = 0,
        auto_flush_epoch: bool = False,
        on_flush_signal: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if type(asset) is not str or not asset.strip():
            raise ValueError("asset must be a non-empty string")
        if type(domain_id) is not bytes or len(domain_id) != 32:
            raise ValueError("domain_id must be 32 bytes")
        if type(netting_epoch_sec) is not int or netting_epoch_sec <= 0:
            raise ValueError("netting_epoch_sec must be a positive integer")
        if type(l1_checkpoint_cadence_sec) is not int or l1_checkpoint_cadence_sec <= 0:
            raise ValueError("l1_checkpoint_cadence_sec must be a positive integer")
        if isinstance(early_flush_surety_utilization, bool) or not isinstance(
            early_flush_surety_utilization, (int, float, Fraction)
        ):
            raise ValueError("early_flush_surety_utilization must be in (0.0, 1.0]")
        ef_float = float(early_flush_surety_utilization)
        if not math.isfinite(ef_float) or not (0.0 < ef_float <= 1.0):
            raise ValueError("early_flush_surety_utilization must be in (0.0, 1.0]")
        ef_frac = (
            Fraction(early_flush_surety_utilization)
            if isinstance(early_flush_surety_utilization, (int, Fraction))
            else Fraction(str(ef_float))
        )
        if type(surety_cap) is not int or surety_cap < 0:
            raise ValueError("surety_cap must be a non-negative integer")
        self.asset = asset
        self.asset_id = _sk.blake2b256(_ASSET_ID_DOMAIN + asset.encode("utf-8"))
        self.domain_id = domain_id
        self.netting_epoch_sec = netting_epoch_sec
        self.l1_checkpoint_cadence_sec = l1_checkpoint_cadence_sec
        self.early_flush_surety_utilization = ef_float
        self._early_flush_num: int = ef_frac.numerator
        self._early_flush_den: int = ef_frac.denominator
        self._clock_fn: Callable[[], float] = clock_fn if clock_fn is not None else time.time
        self.surety_cap = surety_cap
        self.auto_flush_epoch = bool(auto_flush_epoch)
        self.on_flush_signal = on_flush_signal
        self._lock = threading.RLock()
        self._seq_counter = count(1)
        self._epoch_counter = count(1)
        self._aliases: dict[str, str] = {}
        self._seen_vouchers: set[str] = set()
        self._open: dict[str, NettedObligationRecord] = {}
        self._batches: list[NettingBatch] = []
        self._voucher_batch: dict[str, str] = {}
        self._pending_batch_tag = f"pending-epoch-1"
        init_ts = float(self._clock_fn())
        self._last_flush_ts: float = init_ts
        self._last_checkpoint_ts: float = init_ts
        self.epoch_flush_due: bool = False
        self.l1_checkpoint_due: bool = False
        self.flush_signals: list[dict[str, Any]] = []
        self.flush_signal_errors: list[dict[str, Any]] = []
        # Optional cross-merchant mandate receipt watchtower keyed by (agent_pk_hex, mandate_id16_hex).
        self._receipts: dict[tuple[str, str], list[bytes]] = {}
        self.l1_tx_count: int = 0

    def register_party(self, canonical_id: str, *aliases: str) -> None:
        """Map one or more aliases (e.g. compressed secp256k1 pubkey hex) to a canonical clearing party ID."""
        if not canonical_id:
            raise ValueError("canonical_id must be non-empty")
        with self._lock:
            self._aliases[canonical_id] = canonical_id
            for alias in aliases:
                if alias:
                    self._aliases[alias] = canonical_id
                    self._aliases[alias.lower()] = canonical_id

    def resolve_party(self, ident: str) -> str:
        with self._lock:
            return self._aliases.get(ident) or self._aliases.get(ident.lower()) or ident

    def record_receipt(self, agent_pk_hex: str, mandate_id16_hex: str, receipt97: bytes) -> list[bytes]:
        """Record a verified 97 B receipt in the shared watchtower and return all receipts for that mandate."""
        key = (agent_pk_hex.lower(), mandate_id16_hex.lower())
        with self._lock:
            bucket = self._receipts.setdefault(key, [])
            if receipt97 not in bucket:
                bucket.append(receipt97)
            return list(bucket)

    def get_receipts(self, agent_pk_hex: str, mandate_id16_hex: str) -> list[bytes]:
        key = (agent_pk_hex.lower(), mandate_id16_hex.lower())
        with self._lock:
            return list(self._receipts.get(key, ()))

    def has_seen_voucher(self, voucher_id: str) -> bool:
        with self._lock:
            return voucher_id in self._seen_vouchers

    def record_obligation(
        self,
        *,
        debtor: str,
        creditor: str,
        amount: int,
        voucher_id: str,
        asset: str | None = None,
        maturity_ms: int | None = None,
        warrant_id: str | None = None,
        mandate_id16_hex: str | None = None,
        url: str | None = None,
        coverage_atoms: int | None = None,
        enforcement_class: _clearing.EnforcementClass = _clearing.EnforcementClass.ERG_COVENANT,
        now: float | None = None,
        surety_utilized: int | None = None,
        surety_cap: int | None = None,
    ) -> tuple[NettedObligationRecord, str]:
        """Append a single-asset obligation to the open book and evaluate active flush/checkpoint hooks."""
        eff_asset = self.asset if asset is None else asset
        if eff_asset != self.asset:
            raise _clearing.ClearingError(f"mixed-asset clearing forbidden: {eff_asset!r} != {self.asset!r}")
        if type(amount) is not int or not (1 <= amount <= _MAX_ERGO_LONG):
            raise _clearing.ClearingError(f"obligation amount must be an integer in [1, {_MAX_ERGO_LONG}]")
        if maturity_ms is not None and (type(maturity_ms) is not int or not (0 <= maturity_ms <= _MAX_ERGO_LONG)):
            raise _clearing.ClearingError(f"maturity_ms must be an integer in [0, {_MAX_ERGO_LONG}]")
        if coverage_atoms is not None and (type(coverage_atoms) is not int or not (0 <= coverage_atoms <= _MAX_ERGO_LONG)):
            raise _clearing.ClearingError(f"coverage_atoms must be an integer in [0, {_MAX_ERGO_LONG}]")
        signal_to_emit: dict[str, Any] | None = None
        flush_cb: Callable[[dict[str, Any]], None] | None = None
        with self._lock:
            d_id = self.resolve_party(debtor)
            c_id = self.resolve_party(creditor)
            if not isinstance(d_id, str) or not d_id or not isinstance(c_id, str) or not c_id:
                raise _clearing.ClearingError("debtor and creditor must be non-empty strings")
            if not isinstance(voucher_id, str) or not voucher_id:
                raise _clearing.ClearingError("voucher_id must be a non-empty string")
            try:
                d_id.encode("utf-8")
                c_id.encode("utf-8")
                voucher_id.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise _clearing.ClearingError(f"invalid UTF-8 string in obligation: {exc}") from exc
            if d_id == c_id:
                raise _clearing.ClearingError("self-owed obligations are forbidden")
            if voucher_id in self._seen_vouchers:
                raise _clearing.ClearingError(f"duplicate voucher_id {voucher_id!r}")
            ts_now = float(self._clock_fn()) if now is None else float(now)
            if not math.isfinite(ts_now):
                raise _clearing.ClearingError("timestamp must be finite")
            mat = int(ts_now * 1000) + 86_400_000 if maturity_ms is None else maturity_ms
            if not (0 <= mat <= _MAX_ERGO_LONG):
                raise _clearing.ClearingError(f"maturity_ms must be an integer in [0, {_MAX_ERGO_LONG}]")
            cov = amount if coverage_atoms is None else coverage_atoms
            reg_seq = next(self._seq_counter)
            rec = NettedObligationRecord(
                voucher_id=voucher_id,
                debtor=d_id,
                creditor=c_id,
                amount=amount,
                asset=eff_asset,
                registry_seq=reg_seq,
                maturity_ms=mat,
                warrant_id=warrant_id,
                mandate_id16_hex=mandate_id16_hex,
                url=url,
                coverage_atoms=min(cov, amount),
                enforcement_class=enforcement_class,
            )
            self._seen_vouchers.add(voucher_id)
            self._open[voucher_id] = rec
            batch_tag = self._pending_batch_tag
            self._voucher_batch[voucher_id] = batch_tag

            epoch_elapsed = max(0.0, ts_now - self._last_flush_ts)
            ckpt_elapsed = max(0.0, ts_now - self._last_checkpoint_ts)
            eff_cap = self.surety_cap if surety_cap is None else int(surety_cap)
            eff_used = sum(r.amount for r in self._open.values()) if surety_utilized is None else int(surety_utilized)
            flush_due = self.should_flush_epoch(
                elapsed_sec=epoch_elapsed, surety_utilized=eff_used, surety_cap=eff_cap
            )
            ckpt_due = self.should_anchor_l1_checkpoint(elapsed_sec=ckpt_elapsed)
            self.epoch_flush_due = flush_due
            self.l1_checkpoint_due = ckpt_due
            if flush_due or ckpt_due:
                reasons: list[str] = []
                if epoch_elapsed >= self.netting_epoch_sec:
                    reasons.append("netting_epoch_elapsed")
                if eff_cap > 0 and eff_used >= 0 and eff_used * self._early_flush_den >= eff_cap * self._early_flush_num:
                    reasons.append("early_flush_surety_utilization")
                if ckpt_due:
                    reasons.append("l1_checkpoint_due")
                signal_to_emit = {
                    "voucher_id": voucher_id,
                    "epoch_flush_due": flush_due,
                    "l1_checkpoint_due": ckpt_due,
                    "epoch_elapsed_sec": epoch_elapsed,
                    "checkpoint_elapsed_sec": ckpt_elapsed,
                    "surety_utilized": eff_used,
                    "surety_cap": eff_cap,
                    "reasons": tuple(reasons),
                    "ts": ts_now,
                }
                self.flush_signals.append(signal_to_emit)
                flush_cb = self.on_flush_signal
                if flush_due and self.auto_flush_epoch:
                    batch = self.clear_batch()
                    self._last_flush_ts = ts_now
                    batch_tag = batch.batch_id
        if signal_to_emit is not None and flush_cb is not None:
            try:
                flush_cb(dict(signal_to_emit))
            except Exception as exc:
                err_entry: dict[str, Any] = {
                    "signal": dict(signal_to_emit),
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                }
                with self._lock:
                    self.flush_signal_errors.append(err_entry)
        return rec, batch_tag

    @property
    def open_obligations(self) -> list[NettedObligationRecord]:
        with self._lock:
            return list(self._open.values())

    @property
    def batches(self) -> list[NettingBatch]:
        with self._lock:
            return list(self._batches)

    def _to_clearing_edges(self, records: Iterable[NettedObligationRecord]) -> list[_clearing.ClearingEdge]:
        edges: list[_clearing.ClearingEdge] = []
        for rec in records:
            ob_id = _sk.blake2b256(b"valun/x402/ob/1:" + rec.voucher_id.encode("utf-8"))
            sl_id = _sk.blake2b256(
                b"valun/x402/slice/1:" + rec.voucher_id.encode("utf-8") + struct.pack(">Q", rec.registry_seq)
            )
            edges.append(
                _clearing.ClearingEdge(
                    obligation_id=ob_id,
                    slice_id=sl_id,
                    issuer=rec.debtor.encode("utf-8"),
                    holder=rec.creditor.encode("utf-8"),
                    asset_id=self.asset_id,
                    face_atoms=rec.amount,
                    maturity_ms=rec.maturity_ms,
                    registry_seq=rec.registry_seq,
                    coverage_atoms=rec.coverage_atoms,
                    enforcement_class=rec.enforcement_class,
                    cycle_clearing_allowed=True,
                    counterparty_novation_allowed=False,
                )
            )
        return edges

    def should_flush_epoch(
        self,
        *,
        elapsed_sec: float = 0.0,
        surety_utilized: int = 0,
        surety_cap: int = 0,
    ) -> bool:
        """Return True when the off-chain netting tick (30 s) or 50% Slot 3 surety threshold is reached (exact integer math)."""
        if elapsed_sec >= self.netting_epoch_sec:
            return True
        if surety_cap > 0 and surety_utilized >= 0:
            if surety_utilized * self._early_flush_den >= surety_cap * self._early_flush_num:
                return True
        return False

    def should_anchor_l1_checkpoint(self, *, elapsed_sec: float) -> bool:
        """Return True when the 1-Ergo-block (120 s) L1 AVL+ checkpoint cadence has elapsed."""
        return elapsed_sec >= self.l1_checkpoint_cadence_sec

    def mark_l1_checkpoint_anchored(self, *, now: float | None = None) -> None:
        """Reset the L1 checkpoint cadence timer after an AVL+ checkpoint is anchored."""
        with self._lock:
            self._last_checkpoint_ts = float(self._clock_fn()) if now is None else float(now)
            self.l1_checkpoint_due = False

    def clear_batch(
        self,
        *,
        allow_all_novation: bool = False,
        approved_novation_pairs: Iterable[tuple[str, str]] | None = None,
        consent_deadline_ms: int | None = None,
    ) -> NettingBatch:
        """Run Valun's exact V07 canonical circulation solver over all open obligations ($0 gas, 0 L1 TXs)."""
        with self._lock:
            if not self._open:
                raise ValueError("no open obligations to clear")
            records = list(self._open.values())
            edges = self._to_clearing_edges(records)
            epoch_seq = next(self._epoch_counter)
            epoch_id = _sk.blake2b256(b"valun/x402/epoch/2:" + struct.pack(">Q", epoch_seq))
            deadline = int(time.time() * 1000) + 3_600_000 if consent_deadline_ms is None else int(consent_deadline_ms)
            pairs_bytes = (
                [(self.resolve_party(u).encode("utf-8"), self.resolve_party(v).encode("utf-8")) for u, v in approved_novation_pairs]
                if approved_novation_pairs is not None
                else None
            )
            proposal = _clearing.build_clearing_proposal(
                domain_id=self.domain_id,
                epoch_id=epoch_id,
                edges=edges,
                consent_deadline_ms=deadline,
                allow_all_novation=allow_all_novation,
                approved_novation_pairs=pairs_bytes,
            )
            batch_id = proposal.proposal_id().hex()
            gross = proposal.gross_presented
            cancelled = proposal.cycle_cancelled
            residual = proposal.final_settlement_total
            ratio = (gross - residual) / gross if gross > 0 else 0.0
            raw_net = _clearing.compute_net_positions(proposal.replacement_obligations)
            net_positions = {k.decode("utf-8"): v for k, v in raw_net.items() if v != 0}
            ob_ids = tuple(r.voucher_id for r in records)
            for vid in ob_ids:
                self._voucher_batch[vid] = batch_id
            self._open.clear()
            self._pending_batch_tag = f"pending-epoch-{epoch_seq + 1}"
            self._last_flush_ts = float(self._clock_fn())
            self.epoch_flush_due = False
            batch = NettingBatch(
                batch_id=batch_id,
                epoch_seq=epoch_seq,
                asset=self.asset,
                asset_id=self.asset_id,
                obligation_count=len(records),
                gross_amount=gross,
                cycle_cancelled_amount=cancelled,
                residual_amount=residual,
                compression_ratio=ratio,
                compression_pct=ratio * 100.0,
                compression_bps_exact=proposal.gross_reduction_bps_exact,
                l1_txs_for_cycle_cancellation=0,
                residuals=proposal.replacement_obligations,
                net_positions=net_positions,
                proposal=proposal,
                obligation_ids=ob_ids,
            )
            self._batches.append(batch)
            return batch


# ---------------------------------------------------------------------------
# Server Configuration & Outcomes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class X402RouteConfig:
    """Pricing and requirement policy for a protected HTTP endpoint."""

    price: int
    asset: str = X402_ASSET_BTC_SAT
    description: str = "Valun x402 V2 protected resource"
    mime_type: str = "application/json"
    max_timeout_seconds: int = 60
    credit_tier_required: int = 0
    warranty_required: bool = True
    methods: tuple[str, ...] = ("GET", "POST")


@dataclass
class IssuedQuote:
    quote_id: str
    method: str
    url: str
    amount: int
    asset: str
    pay_to: str
    issued_at: int
    expires_at: int
    credit_tier_required: int
    warranty_required: bool
    used: bool = False


@dataclass(frozen=True)
class MandateBreachRecord:
    """Recorded breach escalation produced automatically on HTTP 402 retry."""

    breach_type: str
    agent_pk_hex: str
    mandate_id16_hex: str
    warrant: _sk.ValunBearerWarrant
    witness: _ap2.MandateBreachWitness
    detected_at: int
    slashing_tx: _ap2.Slot3SlashingTransaction | None = None


@dataclass(frozen=True)
class VerificationOutcome:
    is_valid: bool
    error_reason: str | None = None
    error_message: str = ""
    payer: str = ""
    voucher: dict[str, Any] | None = None
    voucher_id: str = ""
    quote: IssuedQuote | None = None
    warrant: _sk.ValunBearerWarrant | None = None
    mandate: _ap2.VerifiedAP2Mandate | None = None
    spend_cap_lattice: int | None = None
    receipt: _ap2.MandateReceipt | None = None
    credit_proof: ParsedCreditProof149 | None = None
    amount: int = 0


@dataclass(frozen=True)
class SettlementOutcome:
    success: bool
    http_status: int
    response_payload: dict[str, Any]
    response_header: str
    error_reason: str | None = None
    payer: str = ""
    transaction: str = ""
    netting_batch_id: str = ""
    warranty_id: str = ""
    breach: MandateBreachRecord | None = None


@dataclass(frozen=True)
class _PreparedSettlement:
    ver: VerificationOutcome
    payer_pk: bytes
    mandate_id16_hex: str
    mandate_id16: bytes
    mkey: tuple[str, str]
    seq_key: tuple[str, str, int]
    spend_cap: int | None
    quote_was_used: bool


def _stricter_credit_tier(a: int, b: int) -> int:
    """Combine two max-tier requirements where 0 means no tier required and smaller >0 is stricter."""
    if a <= 0:
        return b
    if b <= 0:
        return a
    return min(a, b)


def _format_host_for_url(host: str) -> str:
    cleaned = str(host).strip()
    if ":" in cleaned and not (cleaned.startswith("[") and cleaned.endswith("]")):
        return f"[{cleaned}]"
    return cleaned


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler preventing automatic cross-host/unpinned redirects."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


RouteHandler = Callable[[str, str, Mapping[str, str], bytes], tuple[int, Mapping[str, str], bytes]]


def _as_bytes(val: bytes | str, expected_len: int, name: str) -> bytes:
    if isinstance(val, str):
        return _parse_hex_bytes(val, expected_len, name)
    if type(val) is bytes and len(val) == expected_len:
        return val
    raise ValueError(f"{name} must be {expected_len} bytes")


def _extract_unverified_jwt_issuer(sd_jwt: str) -> str | None:
    if "~" not in sd_jwt:
        return None
    jwt_part = sd_jwt.split("~", 1)[0]
    if jwt_part.count(".") != 2:
        return None
    try:
        pay = json.loads(b64url_decode(jwt_part.split(".")[1]).decode("utf-8"))
        iss = pay.get("iss")
        return iss if isinstance(iss, str) else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# X402NettedServer (WSGI + http.server + /verify & /settle)
# ---------------------------------------------------------------------------


class X402NettedServer:
    """Facilitator-free x402 V2 `"valun-netted"` server middleware (WSGI & `http.server`)."""

    def __init__(
        self,
        *,
        pay_to: str,
        vault_id: bytes | str,
        quorum_pk: bytes | str,
        claimant_pk: bytes | str | None = None,
        predicate_hash: bytes | str | None = None,
        merchant_id16: bytes | str | None = None,
        network: str = X402_NETWORK,
        btc_network: str = "offline",
        readiness_attestation: ReadinessAttestation | None = None,
        current_height: int = 1_942_000,
        current_height_fn: Callable[[], int] | None = None,
        vault_maturity: int | None = None,
        clock_fn: Callable[[], int] | None = None,
        clearing_book: MultilateralNettingBook | None = None,
        asset: str = X402_ASSET_BTC_SAT,
        ap2_issuer_keys: Mapping[str, Any] | None = None,
        require_ap2_mandate: bool = False,
        enforce_ap2_currency: bool = True,
        credit_bureau_pk: bytes | str | None = None,
        lattice_scale: int = 1,
        scheme_for_url: str = "http",
        l1_slash_builder: Callable[[_sk.ValunBearerWarrant, _ap2.MandateBreachWitness], _ap2.Slot3SlashingTransaction] | None = None,
        allow_external_facilitator_settle: bool = False,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        assert_x402_network_allowed(network, btc_network=btc_network, readiness_attestation=readiness_attestation)
        if not isinstance(pay_to, str) or not pay_to.strip():
            raise ValueError("pay_to must be a non-empty string")
        if type(lattice_scale) is not int or lattice_scale <= 0:
            raise ValueError("lattice_scale must be a positive integer")
        if type(max_body_bytes) is not int or max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be a positive integer")

        self.pay_to = pay_to
        self.vault_id = _as_bytes(vault_id, 32, "vault_id")
        self.quorum_pk = _as_bytes(quorum_pk, 33, "quorum_pk")
        _sk.decode_point(self.quorum_pk)
        self.claimant_pk = _as_bytes(claimant_pk, 33, "claimant_pk") if claimant_pk is not None else None
        if self.claimant_pk is not None:
            _sk.decode_point(self.claimant_pk)
        self.predicate_hash = (
            _ap2.default_mandate_predicate_hash()
            if predicate_hash is None
            else _as_bytes(predicate_hash, 32, "predicate_hash")
        )
        self.merchant_id16 = (
            _ap2.compute_merchant_id16(pay_to)
            if merchant_id16 is None
            else _as_bytes(merchant_id16, 16, "merchant_id16")
        )
        self.network = network
        self.btc_network = btc_network
        self.vault_maturity = vault_maturity
        self._height_fn = current_height_fn if current_height_fn is not None else (lambda h=current_height: h)
        self._clock_fn = clock_fn if clock_fn is not None else (lambda: int(time.time()))
        self.clearing_book = (
            clearing_book
            if clearing_book is not None
            else MultilateralNettingBook(asset=asset, clock_fn=self._clock_fn)
        )
        if self.claimant_pk is not None:
            self.clearing_book.register_party(self.pay_to, self.claimant_pk.hex())
        else:
            self.clearing_book.register_party(self.pay_to)
        self.ap2_issuer_keys: dict[str, Any] = dict(ap2_issuer_keys or {})
        self.require_ap2_mandate = bool(require_ap2_mandate)
        self.enforce_ap2_currency = bool(enforce_ap2_currency)
        self.credit_bureau_pk = _as_bytes(credit_bureau_pk, 33, "credit_bureau_pk") if credit_bureau_pk is not None else None
        self.lattice_scale = lattice_scale
        self.scheme_for_url = scheme_for_url
        self.l1_slash_builder = l1_slash_builder
        self.allow_external_facilitator_settle = bool(allow_external_facilitator_settle)
        self.max_body_bytes = max_body_bytes

        self._lock = threading.RLock()
        self._in_flight_vouchers: set[str] = set()
        self._quote_secret = os.urandom(32)
        self._quote_counter = count(1)
        self._quotes: dict[str, IssuedQuote] = {}
        self._routes: dict[str, tuple[X402RouteConfig, RouteHandler]] = {}
        # Registered mandate spend caps (lattice units) keyed by (agent_pk_hex, mandate_id16_hex).
        self._mandate_caps: dict[tuple[str, str], int] = {}
        # Optional registered mandate max_seq bounds keyed by (agent_pk_hex, mandate_id16_hex).
        self._mandate_max_seqs: dict[tuple[str, str], int] = {}
        # Seen nonces/receipts keyed by (agent_pk_hex, mandate_id16_hex, seq) -> MandateReceipt.
        self._seen_seqs: dict[tuple[str, str, int], _ap2.MandateReceipt] = {}
        # All verified receipts per mandate keyed by (agent_pk_hex, mandate_id16_hex).
        self._mandate_receipts: dict[tuple[str, str], list[bytes]] = {}
        self.breaches: list[MandateBreachRecord] = []
        self.l1_tx_count: int = 0
        self.settled_count: int = 0

    def register_mandate(
        self,
        agent_pk: bytes | str,
        mandate_id16: bytes | str,
        spend_cap_lattice: int,
        *,
        max_seq: int | None = None,
    ) -> None:
        """Pre-register an expected AP2 mandate cap so subsequent retries need only `X-Valun-Warranty`."""
        apk = _as_bytes(agent_pk, 33, "agent_pk").hex()
        mid = _as_bytes(mandate_id16, 16, "mandate_id16").hex()
        if type(spend_cap_lattice) is not int or spend_cap_lattice < 0:
            raise ValueError("spend_cap_lattice must be a non-negative integer")
        is_default_pred = self.predicate_hash == _ap2.default_mandate_predicate_hash()
        if max_seq is None and is_default_pred:
            max_seq = _ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ
        if max_seq is not None:
            upper = _ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ if is_default_pred else (1 << 63) - 1
            if type(max_seq) is not int or not (1 <= max_seq <= upper):
                raise ValueError(f"max_seq must be an integer in [1, {upper}]")
        with self._lock:
            self._mandate_caps[(apk, mid)] = spend_cap_lattice
            if max_seq is not None:
                self._mandate_max_seqs[(apk, mid)] = max_seq

    def add_route(
        self,
        path: str,
        handler: RouteHandler,
        *,
        price: int,
        asset: str | None = None,
        description: str = "Valun x402 V2 protected resource",
        mime_type: str = "application/json",
        max_timeout_seconds: int = 60,
        credit_tier_required: int = 0,
        warranty_required: bool = True,
        methods: tuple[str, ...] = ("GET", "POST"),
    ) -> None:
        if not path.startswith("/"):
            raise ValueError("route path must start with '/'")
        if type(price) is not int or price <= 0:
            raise ValueError("route price must be a positive integer")
        cfg = X402RouteConfig(
            price=price,
            asset=self.clearing_book.asset if asset is None else asset,
            description=description,
            mime_type=mime_type,
            max_timeout_seconds=int(max_timeout_seconds),
            credit_tier_required=int(credit_tier_required),
            warranty_required=bool(warranty_required),
            methods=tuple(m.upper() for m in methods),
        )
        with self._lock:
            self._routes[path] = (cfg, handler)

    def route(self, path: str, **kwargs: Any) -> Callable[[RouteHandler], RouteHandler]:
        def decorator(fn: RouteHandler) -> RouteHandler:
            self.add_route(path, fn, **kwargs)
            return fn

        return decorator

    def build_payment_required(
        self,
        url: str,
        *,
        method: str = "POST",
        route_cfg: X402RouteConfig | None = None,
        price: int | None = None,
        asset: str | None = None,
        description: str = "Valun x402 V2 protected resource",
        mime_type: str = "application/json",
        max_timeout_seconds: int = 60,
        credit_tier_required: int = 0,
        warranty_required: bool = True,
        error: str = "Payment Required",
    ) -> tuple[dict[str, Any], str]:
        """Issue a bound, expiring x402 V2 `PAYMENT-REQUIRED` challenge and base64 header."""
        norm_url = normalize_request_url(url)
        meth = method.upper()
        if route_cfg is not None:
            amt = route_cfg.price
            eff_asset = route_cfg.asset
            desc = route_cfg.description
            mtype = route_cfg.mime_type
            timeout_s = route_cfg.max_timeout_seconds
            tier_req = route_cfg.credit_tier_required
            w_req = route_cfg.warranty_required
        else:
            if price is None or type(price) is not int or price <= 0:
                raise ValueError("price must be a positive integer")
            amt = price
            eff_asset = self.clearing_book.asset if asset is None else asset
            desc = description
            mtype = mime_type
            timeout_s = int(max_timeout_seconds)
            tier_req = int(credit_tier_required)
            w_req = bool(warranty_required)

        now = int(self._clock_fn())
        expires_at = now + timeout_s
        with self._lock:
            q_seq = next(self._quote_counter)
            q_msg = (
                _len_frame(meth.encode("ascii"))
                + _len_frame(norm_url.encode("utf-8"))
                + struct.pack(">QQQQ", amt, now, expires_at, q_seq)
                + _len_frame(eff_asset.encode("utf-8"))
                + _len_frame(self.pay_to.encode("utf-8"))
            )
            quote_id = hmac.new(self._quote_secret, q_msg, hashlib.sha256).hexdigest()
            self._quotes[quote_id] = IssuedQuote(
                quote_id=quote_id,
                method=meth,
                url=norm_url,
                amount=amt,
                asset=eff_asset,
                pay_to=self.pay_to,
                issued_at=now,
                expires_at=expires_at,
                credit_tier_required=tier_req,
                warranty_required=w_req,
            )

        payload: dict[str, Any] = {
            "x402Version": X402_VERSION,
            "error": error,
            "resource": {
                "url": norm_url,
                "description": desc,
                "mimeType": mtype,
            },
            "accepts": [
                {
                    "scheme": X402_SCHEME,
                    "network": self.network,
                    "amount": str(amt),
                    "asset": eff_asset,
                    "payTo": self.pay_to,
                    "maxTimeoutSeconds": timeout_s,
                    "extra": {
                        "vaultId": self.vault_id.hex(),
                        "slot3PredicateHash": self.predicate_hash.hex(),
                        "creditTierRequired": tier_req,
                        "warrantyRequired": w_req,
                        "quoteId": quote_id,
                        "merchantId16": self.merchant_id16.hex(),
                        "expiresAt": expires_at,
                        "method": meth,
                        "latticeScale": self.lattice_scale,
                    },
                }
            ],
        }
        return payload, encode_x402_header(payload)

    def _make_error_response(
        self,
        error_reason: str,
        error_message: str = "",
        *,
        payer: str = "",
        http_status: int = 402,
        breach: MandateBreachRecord | None = None,
    ) -> SettlementOutcome:
        payload: dict[str, Any] = {
            "x402Version": X402_VERSION,
            "success": False,
            "errorReason": error_reason,
            "errorMessage": error_message or error_reason,
            "network": self.network,
            "transaction": "",
            "payer": payer,
            "slashTriggered": breach is not None,
        }
        if breach is not None:
            payload["breachType"] = breach.breach_type
            payload["slashPayout"] = breach.witness.payout
            payload["warrantyId"] = breach.warrant.warrant_id.hex()
            payload["breachWitnessDigest"] = breach.witness.digest().hex()
            if breach.slashing_tx is not None:
                payload["slashingTxId"] = breach.slashing_tx.tx_id
        return SettlementOutcome(
            success=False,
            http_status=http_status,
            response_payload=payload,
            response_header=encode_x402_header(payload),
            error_reason=error_reason,
            payer=payer,
            warranty_id=breach.warrant.warrant_id.hex() if breach is not None else "",
            breach=breach,
        )

    def _resolve_ap2_key(self, sd_jwt: str) -> Any:
        iss = _extract_unverified_jwt_issuer(sd_jwt)
        if iss is not None and iss in self.ap2_issuer_keys:
            return self.ap2_issuer_keys[iss]
        if "*" in self.ap2_issuer_keys:
            return self.ap2_issuer_keys["*"]
        raise _ap2.AP2SignatureError(f"no trusted AP2 issuer key registered for iss={iss!r}")

    def _verify_locked(
        self,
        payment_obj_or_header: str | Mapping[str, Any],
        *,
        url: str,
        method: str,
        warranty_header: str | None = None,
        expected_amount: int | None = None,
        expected_asset: str | None = None,
        credit_tier_required: int = 0,
        warranty_required: bool = True,
        allow_external_requirements: Mapping[str, Any] | None = None,
    ) -> VerificationOutcome:
        def fail(reason: str, msg: str, payer: str = "") -> VerificationOutcome:
            return VerificationOutcome(is_valid=False, error_reason=reason, error_message=msg, payer=payer)

        try:
            norm_url = normalize_request_url(url)
        except X402Error as exc:
            return fail("quote_url_mismatch", str(exc))
        meth = method.upper()
        eff_asset = self.clearing_book.asset if expected_asset is None else expected_asset

        if isinstance(payment_obj_or_header, Mapping):
            envelope = dict(payment_obj_or_header)
        else:
            try:
                envelope = decode_x402_header(payment_obj_or_header)
            except X402Error as exc:
                return fail(exc.error_reason, str(exc))

        if envelope.get("x402Version") != X402_VERSION:
            return fail("unsupported_x402_version", f"expected x402Version={X402_VERSION}")

        accepted = envelope.get("accepted")
        scheme = envelope.get("scheme") or (accepted.get("scheme") if isinstance(accepted, Mapping) else None)
        network = envelope.get("network") or (accepted.get("network") if isinstance(accepted, Mapping) else None)
        if scheme != X402_SCHEME:
            return fail("unsupported_scheme", f"expected scheme={X402_SCHEME!r}")
        if network != self.network:
            return fail("unsupported_network", f"expected network={self.network!r}")

        inner = envelope.get("payload")
        if not isinstance(inner, Mapping):
            return fail("invalid_payment_signature", "missing payload object")
        voucher = inner.get("voucher")
        if not isinstance(voucher, Mapping):
            return fail("invalid_payment_signature", "missing payload.voucher object")

        v_keys = set(voucher.keys())
        missing_keys = _VOUCHER_REQUIRED_KEYS - v_keys
        if missing_keys:
            return fail("invalid_payment_signature", f"missing voucher field {sorted(missing_keys)[0]!r}")
        extra_keys = v_keys - _VOUCHER_REQUIRED_KEYS
        if extra_keys:
            return fail("invalid_payment_signature", f"unexpected voucher field(s): {sorted(extra_keys)}")

        if voucher["version"] != X402_VERSION:
            return fail("unsupported_x402_version", "voucher version must be 2")

        for skey in ("quoteId", "method", "url", "asset", "payTo", "nonce"):
            if type(voucher[skey]) is not str:
                return fail("invalid_payment_signature", f"voucher.{skey} must be a string")

        try:
            payer_pk = _parse_hex_bytes(voucher["payer"], 33, "voucher.payer")
            _sk.decode_point(payer_pk)
            payer_hex = payer_pk.hex()
            quote_id = str(voucher["quoteId"])
            v_method = str(voucher["method"]).upper()
            v_url = normalize_request_url(str(voucher["url"]))
            v_amount = _parse_amount_str(voucher["amount"], field_name="voucher.amount")
            v_asset = str(voucher["asset"])
            v_pay_to = str(voucher["payTo"])
            v_nonce = str(voucher["nonce"])
            if not v_nonce:
                raise X402Error("voucher.nonce must be non-empty")
            if type(voucher["seq"]) is not int or not (0 <= voucher["seq"] < (1 << 63)):
                raise X402Error("voucher.seq must be a non-negative 63-bit integer")
            v_seq = int(voucher["seq"])
            if type(voucher["issuedAt"]) is not int or type(voucher["expiresAt"]) is not int:
                raise X402Error("voucher timestamps must be integers")
            v_expires = int(voucher["expiresAt"])
            v_vault_id = _parse_hex_bytes(voucher["vaultId"], 32, "voucher.vaultId")
            v_mandate_id16 = _parse_hex_bytes(voucher["mandateId"], 16, "voucher.mandateId")
            v_merch16 = _parse_hex_bytes(voucher["merchantId16"], 16, "voucher.merchantId16")
            v_receipt97 = _parse_hex_bytes(voucher["receipt97Hex"], 97, "voucher.receipt97Hex")
            v_sig65 = _parse_hex_bytes(voucher["signatureHex"], 65, "voucher.signatureHex")
        except (X402Error, ValueError) as exc:
            reason = exc.error_reason if isinstance(exc, X402Error) else "invalid_payment_signature"
            return fail(reason, str(exc))

        now = int(self._clock_fn())

        # Strict URL/method binding checked before quote_not_found/quote_already_used so cross-URL replays
        # report `quote_url_mismatch` unambiguously.
        if v_url != norm_url:
            return fail("quote_url_mismatch", f"voucher url {v_url!r} != request url {norm_url!r}", payer_hex)
        if v_method != meth:
            return fail("quote_method_mismatch", f"voucher method {v_method!r} != {meth!r}", payer_hex)

        quote = self._quotes.get(quote_id)
        if quote is not None:
            if quote.url != norm_url:
                return fail("quote_url_mismatch", "quote was issued for a different URL", payer_hex)
            if quote.method != meth:
                return fail("quote_method_mismatch", "quote was issued for a different HTTP method", payer_hex)
            if quote.used:
                return fail("quote_already_used", "quoteId has already been redeemed", payer_hex)
            if now > quote.expires_at or now > v_expires:
                return fail("quote_expired", "payment quote has expired", payer_hex)
            if v_amount != quote.amount or (expected_amount is not None and v_amount != expected_amount):
                return fail("quote_amount_mismatch", f"expected amount {quote.amount}, got {v_amount}", payer_hex)
            if v_asset != quote.asset or v_asset != eff_asset:
                return fail("quote_asset_mismatch", f"expected asset {quote.asset!r}, got {v_asset!r}", payer_hex)
            if v_pay_to != quote.pay_to or v_pay_to != self.pay_to:
                return fail("quote_payto_mismatch", "voucher payTo mismatch", payer_hex)
            credit_tier_required = _stricter_credit_tier(credit_tier_required, quote.credit_tier_required)
            warranty_required = warranty_required or quote.warranty_required
        elif allow_external_requirements is not None:
            try:
                req_amt = _parse_amount_str(allow_external_requirements["amount"], field_name="paymentRequirements.amount")
            except (KeyError, X402Error) as exc:
                return fail("quote_amount_mismatch", str(exc), payer_hex)
            if now > v_expires:
                return fail("quote_expired", "voucher has expired", payer_hex)
            if v_amount != req_amt or (expected_amount is not None and v_amount != expected_amount):
                return fail("quote_amount_mismatch", f"expected amount {req_amt}, got {v_amount}", payer_hex)
            if v_asset != str(allow_external_requirements.get("asset", eff_asset)):
                return fail("quote_asset_mismatch", "voucher asset mismatch", payer_hex)
            if v_pay_to != str(allow_external_requirements.get("payTo", self.pay_to)) or v_pay_to != self.pay_to:
                return fail("quote_payto_mismatch", "voucher payTo mismatch", payer_hex)
            extra = allow_external_requirements.get("extra")
            if isinstance(extra, Mapping):
                exp_ext = extra.get("expiresAt")
                if type(exp_ext) is int and now > exp_ext:
                    return fail("quote_expired", "paymentRequirements quote expired", payer_hex)
                if type(extra.get("creditTierRequired")) is int:
                    credit_tier_required = _stricter_credit_tier(credit_tier_required, int(extra["creditTierRequired"]))
                if type(extra.get("warrantyRequired")) is bool:
                    warranty_required = warranty_required or bool(extra["warrantyRequired"])
        else:
            if now > v_expires:
                return fail("quote_expired", "voucher has expired", payer_hex)
            if expected_amount is not None and v_amount != expected_amount:
                return fail("quote_amount_mismatch", f"expected amount {expected_amount}, got {v_amount}", payer_hex)
            return fail("quote_not_found", "unknown or expired quoteId", payer_hex)

        if v_vault_id != self.vault_id:
            return fail("invalid_payment_signature", "voucher vaultId mismatch", payer_hex)
        if v_merch16 != self.merchant_id16:
            return fail("quote_payto_mismatch", "voucher merchantId16 mismatch", payer_hex)
        if self.clearing_book.resolve_party(payer_hex) == self.clearing_book.resolve_party(self.pay_to):
            return fail("self_payment_forbidden", "payer cannot pay itself", payer_hex)

        # Verify optional/required `X-Valun-Warranty`.
        payload_warranty = inner.get("warranty")
        if payload_warranty is not None and type(payload_warranty) is not str:
            return fail("invalid_warranty", "payload.warranty must be a string", payer_hex)
        if warranty_header is not None and payload_warranty is not None and warranty_header != payload_warranty:
            return fail("warranty_header_mismatch", "X-Valun-Warranty header differs from payload.warranty", payer_hex)
        eff_warranty_b64 = warranty_header if warranty_header is not None else payload_warranty
        warrant: _sk.ValunBearerWarrant | None = None
        if warranty_required and not eff_warranty_b64:
            return fail("missing_warranty", "X-Valun-Warranty header is required", payer_hex)
        if eff_warranty_b64:
            try:
                warrant = _sk.ValunBearerWarrant.from_http_header(eff_warranty_b64)
            except Exception as exc:
                return fail("invalid_warranty", f"malformed X-Valun-Warranty: {exc}", payer_hex)
            if warrant.vault_nft_id != self.vault_id:
                return fail("invalid_warranty", "warrant vault_nft_id mismatch", payer_hex)
            if self.claimant_pk is not None and warrant.claimant_pk != self.claimant_pk:
                return fail("invalid_warranty", "warrant claimant_pk mismatch", payer_hex)
            if warrant.predicate_hash != self.predicate_hash:
                return fail("invalid_warranty", "warrant predicate_hash mismatch", payer_hex)

        # Verify optional/required AP2 SD-JWT mandate.
        ap2_raw = inner.get("ap2Mandate")
        if ap2_raw is not None and type(ap2_raw) is not str:
            return fail("invalid_ap2_mandate", "payload.ap2Mandate must be a string", payer_hex)
        mandate: _ap2.VerifiedAP2Mandate | None = None
        if self.require_ap2_mandate and not ap2_raw:
            return fail("invalid_ap2_mandate", "AP2 SD-JWT mandate is required", payer_hex)
        if ap2_raw:
            try:
                pub_key = self._resolve_ap2_key(ap2_raw)
                mandate = _ap2.verify_ap2_sd_jwt(ap2_raw, pub_key, now=now, require_all_disclosed=True)
            except _ap2.AP2Error as exc:
                return fail(exc.error_reason, str(exc), payer_hex)
            if not mandate.check_merchant_allowed(self.pay_to):
                return fail("ap2_merchant_not_allowed", f"merchant {self.pay_to!r} not in AP2 allowlist", payer_hex)
            if self.enforce_ap2_currency and mandate.currency != v_asset:
                return fail(
                    "ap2_currency_mismatch",
                    f"AP2 currency {mandate.currency!r} != {v_asset!r}",
                    payer_hex,
                )
            if mandate.agent_pk is not None and mandate.agent_pk != payer_pk:
                return fail("invalid_ap2_mandate", "AP2 agent_pk does not match voucher payer", payer_hex)
            if mandate.mandate_id16 != v_mandate_id16:
                return fail("invalid_ap2_mandate", "AP2 mandate_id16 does not match voucher mandateId", payer_hex)
            if mandate.per_tx_max_amount is not None and v_amount > mandate.per_tx_max_amount:
                return fail(
                    "ap2_amount_exceeds_cap",
                    f"amount {v_amount} exceeds AP2 per_tx_max_amount {mandate.per_tx_max_amount}",
                    payer_hex,
                )
            if self.predicate_hash == _ap2.default_mandate_predicate_hash() and (
                mandate.max_seq is None or not (1 <= mandate.max_seq <= _ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ)
            ):
                return fail(
                    "invalid_ap2_mandate",
                    f"breach-enforceable AP2 mandate requires max_seq in [1, {_ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ}]",
                    payer_hex,
                )
            if mandate.max_seq is not None and not (1 <= v_seq <= mandate.max_seq):
                return fail(
                    "ap2_seq_exceeds_max",
                    f"voucher seq {v_seq} outside AP2 mandate max_seq [1, {mandate.max_seq}]",
                    payer_hex,
                )

        # Unconditionally enforce [1, 4] for the default mandate breach predicate even when ap2Mandate is omitted.
        if self.predicate_hash == _ap2.default_mandate_predicate_hash() and not (
            1 <= v_seq <= _ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ
        ):
            return fail(
                "ap2_seq_exceeds_max",
                f"voucher seq {v_seq} outside default mandate breach predicate max_seq "
                f"[1, {_ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ}]",
                payer_hex,
            )

        # Resolve expected spend cap (in lattice units) and verify warrant signature + subject57.
        spend_cap_lattice: int | None = None
        mandate_key = (payer_hex, v_mandate_id16.hex())
        if mandate is not None:
            spend_cap_lattice = mandate.max_amount * self.lattice_scale
            if mandate_key in self._mandate_caps and self._mandate_caps[mandate_key] != spend_cap_lattice:
                return fail("invalid_ap2_mandate", "AP2 mandate spend cap conflicts with registered mandate", payer_hex)
        elif mandate_key in self._mandate_caps:
            spend_cap_lattice = self._mandate_caps[mandate_key]
        reg_max_seq = self._mandate_max_seqs.get(mandate_key)
        if reg_max_seq is not None and not (1 <= v_seq <= reg_max_seq):
            return fail(
                "ap2_seq_exceeds_max",
                f"voucher seq {v_seq} outside registered mandate max_seq [1, {reg_max_seq}]",
                payer_hex,
            )

        cur_height = int(self._height_fn())
        if warrant is not None:
            expected_subject = (
                _ap2.pack_mandate_subject57(payer_pk, v_mandate_id16, spend_cap_lattice)
                if spend_cap_lattice is not None
                else None
            )
            if not warrant.verify_offchain(
                self.quorum_pk,
                cur_height,
                expected_subject=expected_subject,
                vault_maturity=self.vault_maturity,
            ):
                return fail("invalid_warranty", "X-Valun-Warranty FROST signature, expiry, or subject check failed", payer_hex)

        # Verify optional/required Slot 4 149-byte blind credit proof.
        credit_b64 = inner.get("creditProof149")
        if credit_b64 is not None and type(credit_b64) is not str:
            return fail("invalid_credit_proof", "payload.creditProof149 must be a base64url string", payer_hex)
        credit_proof: ParsedCreditProof149 | None = None
        if credit_b64 is not None:
            if self.credit_bureau_pk is None:
                return fail("invalid_credit_proof", "server has no credit_bureau_pk configured", payer_hex)
            try:
                raw_cp = b64url_decode(credit_b64)
                credit_proof = verify_slot4_credit_proof149(
                    raw_cp,
                    self.credit_bureau_pk,
                    required_max_tier=credit_tier_required,
                    current_height=cur_height,
                )
            except X402Error as exc:
                return fail(exc.error_reason, str(exc), payer_hex)
            except ValueError as exc:
                return fail("invalid_credit_proof", str(exc), payer_hex)
        elif credit_tier_required > 0 and self.credit_bureau_pk is not None:
            return fail("invalid_credit_proof", f"Slot 4 149 B credit proof required for tier <= {credit_tier_required}", payer_hex)

        # Verify voucher ErgoScript Schnorr signature over canonical fields + attachment hashes.
        try:
            v_msg = voucher_signing_message(
                voucher,
                warranty_header=eff_warranty_b64,
                ap2_mandate=ap2_raw,
                credit_proof_b64=credit_b64,
            )
        except X402Error as exc:
            return fail(exc.error_reason, str(exc), payer_hex)
        if not _sk.schnorr_verify_ergo(v_sig65, v_msg, payer_pk):
            return fail("invalid_voucher_signature", "voucher Schnorr signature verification failed", payer_hex)

        # Verify 97-byte `pred_agent_mandate_breach.es` spend receipt.
        try:
            receipt = _ap2.verify_mandate_receipt(
                v_receipt97,
                vault_nft_id=self.vault_id,
                agent_pk=payer_pk,
                mandate_id16=v_mandate_id16,
                expected_merchant_id16=self.merchant_id16,
            )
        except ValueError as exc:
            return fail("invalid_receipt_signature", str(exc), payer_hex)

        expected_lattice_amt = v_amount * self.lattice_scale
        if receipt.seq != v_seq:
            return fail("invalid_receipt_signature", "receipt seq does not match voucher seq", payer_hex)
        if receipt.amount != expected_lattice_amt:
            return fail("quote_amount_mismatch", "receipt amount does not match voucher amount", payer_hex)

        return VerificationOutcome(
            is_valid=True,
            payer=payer_hex,
            voucher=dict(voucher),
            voucher_id=compute_voucher_tx_id(
                voucher,
                warranty_header=eff_warranty_b64,
                ap2_mandate=ap2_raw,
                credit_proof_b64=credit_b64,
            ),
            quote=quote,
            warrant=warrant,
            mandate=mandate,
            spend_cap_lattice=spend_cap_lattice,
            receipt=receipt,
            credit_proof=credit_proof,
            amount=v_amount,
        )

    def verify_payment(
        self,
        payment_obj_or_header: str | Mapping[str, Any],
        *,
        url: str,
        method: str = "POST",
        warranty_header: str | None = None,
        expected_amount: int | None = None,
        expected_asset: str | None = None,
        credit_tier_required: int = 0,
        warranty_required: bool = True,
        payment_requirements: Mapping[str, Any] | None = None,
    ) -> VerificationOutcome:
        """Statelessly verify a `PAYMENT-SIGNATURE` header without mutating clearing state."""
        with self._lock:
            return self._verify_locked(
                payment_obj_or_header,
                url=url,
                method=method,
                warranty_header=warranty_header,
                expected_amount=expected_amount,
                expected_asset=expected_asset,
                credit_tier_required=credit_tier_required,
                warranty_required=warranty_required,
                allow_external_requirements=payment_requirements,
            )

    def _record_breach(
        self,
        warrant: _sk.ValunBearerWarrant,
        witness: _ap2.MandateBreachWitness,
    ) -> MandateBreachRecord:
        tx: _ap2.Slot3SlashingTransaction | None = None
        if self.l1_slash_builder is not None:
            tx = self.l1_slash_builder(warrant, witness)
        rec = MandateBreachRecord(
            breach_type=witness.breach_type,
            agent_pk_hex=witness.agent_pk.hex(),
            mandate_id16_hex=witness.mandate_id16.hex(),
            warrant=warrant,
            witness=witness,
            detected_at=int(self._clock_fn()),
            slashing_tx=tx,
        )
        self.breaches.append(rec)
        return rec

    def _check_shared_replay_and_cap_locked(
        self,
        ver: VerificationOutcome,
        *,
        payer_pk: bytes,
        mandate_id16_hex: str,
        mandate_id16: bytes,
        local_recs: list[bytes],
        spend_cap: int | None,
    ) -> SettlementOutcome | None:
        assert ver.receipt is not None
        shared_recs = self.clearing_book.get_receipts(ver.payer, mandate_id16_hex)
        prior_combined = list(local_recs)
        for sr in shared_recs:
            if sr not in prior_combined:
                prior_combined.append(sr)

        for raw_prev in prior_combined:
            prev_seq, prev_amt = struct.unpack(">QQ", raw_prev[:16])
            prev_merch = raw_prev[16:32]
            if prev_seq == ver.receipt.seq:
                if prev_amt != ver.receipt.amount or prev_merch != ver.receipt.merchant_id16:
                    if ver.receipt.raw97 not in local_recs:
                        local_recs.append(ver.receipt.raw97)
                    self.clearing_book.record_receipt(ver.payer, mandate_id16_hex, ver.receipt.raw97)
                    if ver.warrant is not None and spend_cap is not None:
                        witness = _ap2.select_breach_evidence(
                            [raw_prev, ver.receipt.raw97],
                            vault_nft_id=self.vault_id,
                            agent_pk=payer_pk,
                            mandate_id16=mandate_id16,
                            spend_cap=spend_cap,
                            payout_cap=ver.warrant.payout_cap,
                            warrant_id=ver.warrant.warrant_id,
                        )
                        if witness is not None:
                            breach_rec = self._record_breach(ver.warrant, witness)
                            return self._make_error_response(
                                "mandate_nonce_equivocation",
                                f"cross-merchant equivocation for seq={ver.receipt.seq}; L1 slashing proof generated",
                                payer=ver.payer,
                                http_status=409,
                                breach=breach_rec,
                            )
                    return self._make_error_response(
                        "mandate_nonce_equivocation",
                        f"cross-merchant equivocation for seq={ver.receipt.seq}",
                        payer=ver.payer,
                        http_status=409,
                    )
                return self._make_error_response(
                    "nonce_replay",
                    f"duplicate receipt replay for seq={ver.receipt.seq}",
                    payer=ver.payer,
                    http_status=402,
                )

        if spend_cap is not None:
            candidate_recs = list(prior_combined)
            if ver.receipt.raw97 not in candidate_recs:
                candidate_recs.append(ver.receipt.raw97)
            cum_lattice = sum(struct.unpack(">Q", r[8:16])[0] for r in candidate_recs)
            if cum_lattice > spend_cap:
                if ver.receipt.raw97 not in local_recs:
                    local_recs.append(ver.receipt.raw97)
                self.clearing_book.record_receipt(ver.payer, mandate_id16_hex, ver.receipt.raw97)
                if ver.warrant is not None:
                    witness = _ap2.select_breach_evidence(
                        candidate_recs,
                        vault_nft_id=self.vault_id,
                        agent_pk=payer_pk,
                        mandate_id16=mandate_id16,
                        spend_cap=spend_cap,
                        payout_cap=ver.warrant.payout_cap,
                        warrant_id=ver.warrant.warrant_id,
                    )
                    if witness is not None:
                        breach_rec = self._record_breach(ver.warrant, witness)
                        return self._make_error_response(
                            "mandate_cap_breach",
                            f"cumulative spend {cum_lattice} exceeds AP2 cap {spend_cap}; L1 slashing proof generated",
                            payer=ver.payer,
                            http_status=409,
                            breach=breach_rec,
                        )
                return self._make_error_response(
                    "ap2_amount_exceeds_cap",
                    f"cumulative spend {cum_lattice} exceeds AP2 cap {spend_cap}",
                    payer=ver.payer,
                    http_status=402,
                )
        return None

    def _prepare_settlement_locked(
        self,
        payment_obj_or_header: str | Mapping[str, Any],
        *,
        url: str,
        method: str = "POST",
        warranty_header: str | None = None,
        expected_amount: int | None = None,
        expected_asset: str | None = None,
        credit_tier_required: int = 0,
        warranty_required: bool = True,
        payment_requirements: Mapping[str, Any] | None = None,
    ) -> tuple[_PreparedSettlement | None, SettlementOutcome | None]:
        eff_ext_reqs = payment_requirements if self.allow_external_facilitator_settle else None
        ver = self._verify_locked(
            payment_obj_or_header,
            url=url,
            method=method,
            warranty_header=warranty_header,
            expected_amount=expected_amount,
            expected_asset=expected_asset,
            credit_tier_required=credit_tier_required,
            warranty_required=warranty_required,
            allow_external_requirements=eff_ext_reqs,
        )
        if not ver.is_valid:
            return None, self._make_error_response(
                ver.error_reason or "invalid_payment_signature",
                ver.error_message,
                payer=ver.payer,
                http_status=402,
            )

        assert ver.voucher is not None and ver.receipt is not None
        payer_pk = bytes.fromhex(ver.payer)
        mandate_id16_hex = str(ver.voucher["mandateId"]).lower()
        mandate_id16 = bytes.fromhex(mandate_id16_hex)
        mkey = (ver.payer, mandate_id16_hex)
        seq_key = (ver.payer, mandate_id16_hex, ver.receipt.seq)

        if ver.spend_cap_lattice is not None:
            self._mandate_caps.setdefault(mkey, ver.spend_cap_lattice)
        if ver.mandate is not None and ver.mandate.max_seq is not None:
            prev_max_seq = self._mandate_max_seqs.get(mkey)
            if prev_max_seq is None or ver.mandate.max_seq < prev_max_seq:
                self._mandate_max_seqs[mkey] = ver.mandate.max_seq
        spend_cap = self._mandate_caps.get(mkey)
        local_recs = self._mandate_receipts.setdefault(mkey, [])

        # 1. Local nonce replay / equivocation check.
        prior_seq = self._seen_seqs.get(seq_key)
        if prior_seq is not None:
            if prior_seq.amount != ver.receipt.amount or prior_seq.merchant_id16 != ver.receipt.merchant_id16:
                if prior_seq.raw97 not in local_recs:
                    local_recs.append(prior_seq.raw97)
                if ver.receipt.raw97 not in local_recs:
                    local_recs.append(ver.receipt.raw97)
                self.clearing_book.record_receipt(ver.payer, mandate_id16_hex, ver.receipt.raw97)
                if ver.warrant is not None and spend_cap is not None:
                    witness = _ap2.select_breach_evidence(
                        [prior_seq.raw97, ver.receipt.raw97],
                        vault_nft_id=self.vault_id,
                        agent_pk=payer_pk,
                        mandate_id16=mandate_id16,
                        spend_cap=spend_cap,
                        payout_cap=ver.warrant.payout_cap,
                        warrant_id=ver.warrant.warrant_id,
                    )
                    if witness is not None:
                        breach_rec = self._record_breach(ver.warrant, witness)
                        return None, self._make_error_response(
                            "mandate_nonce_equivocation",
                            f"equivocating receipt for seq={ver.receipt.seq}; L1 slashing proof generated",
                            payer=ver.payer,
                            http_status=409,
                            breach=breach_rec,
                        )
                return None, self._make_error_response(
                    "mandate_nonce_equivocation",
                    f"conflicting receipt for already-used seq={ver.receipt.seq}",
                    payer=ver.payer,
                    http_status=409,
                )
            return None, self._make_error_response(
                "nonce_replay",
                f"duplicate receipt replay for seq={ver.receipt.seq}",
                payer=ver.payer,
                http_status=402,
            )

        if ver.voucher_id in self._in_flight_vouchers or self.clearing_book.has_seen_voucher(ver.voucher_id):
            return None, self._make_error_response(
                "nonce_replay",
                f"duplicate voucher replay for voucher_id={ver.voucher_id[:16]}...",
                payer=ver.payer,
                http_status=402,
            )

        # 2. Shared watchtower equivocation / identical-seq replay / spend-cap check.
        err = self._check_shared_replay_and_cap_locked(
            ver,
            payer_pk=payer_pk,
            mandate_id16_hex=mandate_id16_hex,
            mandate_id16=mandate_id16,
            local_recs=local_recs,
            spend_cap=spend_cap,
        )
        if err is not None:
            return None, err

        # Reserve quote, seq, and voucher_id without mutating the clearing book until commit.
        quote_was_used = bool(ver.quote.used) if ver.quote is not None else False
        if ver.quote is not None:
            ver.quote.used = True
        self._seen_seqs[seq_key] = ver.receipt
        self._in_flight_vouchers.add(ver.voucher_id)
        return (
            _PreparedSettlement(
                ver=ver,
                payer_pk=payer_pk,
                mandate_id16_hex=mandate_id16_hex,
                mandate_id16=mandate_id16,
                mkey=mkey,
                seq_key=seq_key,
                spend_cap=spend_cap,
                quote_was_used=quote_was_used,
            ),
            None,
        )

    def _rollback_prepared_locked(self, prep: _PreparedSettlement) -> None:
        self._in_flight_vouchers.discard(prep.ver.voucher_id)
        if prep.ver.quote is not None and not prep.quote_was_used:
            prep.ver.quote.used = False
        local_recs = self._mandate_receipts.get(prep.mkey, ())
        assert prep.ver.receipt is not None
        if self._seen_seqs.get(prep.seq_key) == prep.ver.receipt and prep.ver.receipt.raw97 not in local_recs:
            self._seen_seqs.pop(prep.seq_key, None)

    def _commit_prepared_locked(self, prep: _PreparedSettlement, url: str) -> SettlementOutcome:
        ver = prep.ver
        assert ver.voucher is not None and ver.receipt is not None
        local_recs = self._mandate_receipts.setdefault(prep.mkey, [])
        err = self._check_shared_replay_and_cap_locked(
            ver,
            payer_pk=prep.payer_pk,
            mandate_id16_hex=prep.mandate_id16_hex,
            mandate_id16=prep.mandate_id16,
            local_recs=local_recs,
            spend_cap=prep.spend_cap,
        )
        if err is not None:
            self._rollback_prepared_locked(prep)
            return err

        now_ts = float(self._clock_fn())
        try:
            _, batch_id = self.clearing_book.record_obligation(
                debtor=ver.payer,
                creditor=self.pay_to,
                amount=ver.amount,
                voucher_id=ver.voucher_id,
                asset=str(ver.voucher["asset"]),
                warrant_id=ver.warrant.warrant_id.hex() if ver.warrant is not None else None,
                mandate_id16_hex=prep.mandate_id16_hex,
                url=normalize_request_url(url),
                now=now_ts,
            )
        except _clearing.ClearingError as exc:
            self._rollback_prepared_locked(prep)
            return self._make_error_response("settlement_failed", str(exc), payer=ver.payer, http_status=402)

        self._in_flight_vouchers.discard(ver.voucher_id)
        if ver.receipt.raw97 not in local_recs:
            local_recs.append(ver.receipt.raw97)
        self.clearing_book.record_receipt(ver.payer, prep.mandate_id16_hex, ver.receipt.raw97)
        self.settled_count += 1

        wid_hex = ver.warrant.warrant_id.hex() if ver.warrant is not None else ""
        resp_payload: dict[str, Any] = {
            "x402Version": X402_VERSION,
            "success": True,
            "transaction": ver.voucher_id,
            "network": self.network,
            "payer": ver.payer,
            "nettingBatchId": batch_id,
            "warrantyId": wid_hex,
            "l1Transactions": 0,
            "settlementMode": "offchain-netted",
            "epochFlushDue": bool(self.clearing_book.epoch_flush_due),
            "checkpointDue": bool(self.clearing_book.l1_checkpoint_due),
        }
        return SettlementOutcome(
            success=True,
            http_status=200,
            response_payload=resp_payload,
            response_header=encode_x402_header(resp_payload),
            payer=ver.payer,
            transaction=ver.voucher_id,
            netting_batch_id=batch_id,
            warranty_id=wid_hex,
        )

    def settle_payment(
        self,
        payment_obj_or_header: str | Mapping[str, Any],
        *,
        url: str,
        method: str = "POST",
        warranty_header: str | None = None,
        expected_amount: int | None = None,
        expected_asset: str | None = None,
        credit_tier_required: int = 0,
        warranty_required: bool = True,
        payment_requirements: Mapping[str, Any] | None = None,
    ) -> SettlementOutcome:
        """Atomically verify, check breach/equivocation, escalate if breached, or record into the netting book."""
        with self._lock:
            prep, err_out = self._prepare_settlement_locked(
                payment_obj_or_header,
                url=url,
                method=method,
                warranty_header=warranty_header,
                expected_amount=expected_amount,
                expected_asset=expected_asset,
                credit_tier_required=credit_tier_required,
                warranty_required=warranty_required,
                payment_requirements=payment_requirements,
            )
            if err_out is not None or prep is None:
                assert err_out is not None
                return err_out
            return self._commit_prepared_locked(prep, url)

    def _error_http_reply(
        self,
        error_reason: str,
        error_message: str,
        http_status: int,
        *,
        extra_fields: Mapping[str, Any] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        out = self._make_error_response(error_reason, error_message, http_status=http_status)
        body_obj = {**extra_fields, **out.response_payload} if extra_fields else out.response_payload
        raw = _canonical_json_bytes(body_obj)
        return http_status, {"Content-Type": "application/json", HEADER_PAYMENT_RESPONSE: out.response_header}, raw

    def _handle_facilitator_endpoint(
        self, path: str, body: bytes
    ) -> tuple[int, dict[str, str], bytes]:
        try:
            req = _loads_x402_object(body)
        except Exception as exc:
            return self._error_http_reply(
                "invalid_payment_signature",
                str(exc),
                400,
                extra_fields={"isValid": False, "invalidReason": "invalid_payment_signature"},
            )

        payment_input = req.get("paymentHeader") if "paymentHeader" in req else req.get("paymentPayload")
        if payment_input is None:
            return self._error_http_reply(
                "invalid_payment_signature",
                "missing paymentPayload or paymentHeader",
                400,
                extra_fields={"isValid": False, "invalidReason": "invalid_payment_signature"},
            )

        reqs = req.get("paymentRequirements")
        if reqs is not None and not isinstance(reqs, Mapping):
            return self._error_http_reply(
                "invalid_payment_signature",
                "paymentRequirements must be an object",
                400,
                extra_fields={"isValid": False, "invalidReason": "invalid_payment_signature"},
            )

        url = str(req.get("url") or (reqs.get("resource") if isinstance(reqs, Mapping) and isinstance(reqs.get("resource"), str) else "") or "")
        if not url and isinstance(payment_input, Mapping):
            url = str(((payment_input.get("payload") or {}).get("voucher") or {}).get("url") or "")
        if not url and isinstance(payment_input, str):
            try:
                dec = decode_x402_header(payment_input)
                url = str(((dec.get("payload") or {}).get("voucher") or {}).get("url") or "")
            except X402Error:
                url = f"{self.scheme_for_url}://localhost/"
        method = str(req.get("method") or ((reqs.get("extra") or {}).get("method") if isinstance(reqs, Mapping) else None) or "POST").upper()
        warranty_hdr = req.get("warrantyHeader") if isinstance(req.get("warrantyHeader"), str) else None

        if path == "/verify":
            ver = self.verify_payment(
                payment_input,
                url=url,
                method=method,
                warranty_header=warranty_hdr,
                payment_requirements=reqs,
            )
            if ver.is_valid:
                resp_hdr = encode_x402_header(
                    {
                        "x402Version": X402_VERSION,
                        "success": True,
                        "transaction": ver.voucher_id,
                        "network": self.network,
                        "payer": ver.payer,
                        "nettingBatchId": "",
                        "warrantyId": ver.warrant.warrant_id.hex() if ver.warrant is not None else "",
                    }
                )
                raw = _canonical_json_bytes({"isValid": True, "payer": ver.payer})
                return 200, {"Content-Type": "application/json", HEADER_PAYMENT_RESPONSE: resp_hdr}, raw
            out = self._make_error_response(ver.error_reason or "invalid_payment_signature", ver.error_message, payer=ver.payer, http_status=200)
            raw = _canonical_json_bytes({"isValid": False, "invalidReason": ver.error_reason, "payer": ver.payer})
            return 200, {"Content-Type": "application/json", HEADER_PAYMENT_RESPONSE: out.response_header}, raw

        # `/settle` — strictly bound to server-issued `self._quotes` (and registered route policy)
        # unless `allow_external_facilitator_settle=True` was explicitly enabled.
        exp_amt: int | None = None
        exp_asset: str | None = None
        tier_req = 0
        w_req = True
        try:
            r_path = urllib.parse.urlsplit(url).path or "/"
        except ValueError:
            r_path = "/"
        with self._lock:
            r_entry = self._routes.get(r_path)
        if r_entry is not None:
            rcfg = r_entry[0]
            exp_amt = rcfg.price
            exp_asset = rcfg.asset
            tier_req = rcfg.credit_tier_required
            w_req = rcfg.warranty_required
        out = self.settle_payment(
            payment_input,
            url=url,
            method=method,
            warranty_header=warranty_hdr,
            expected_amount=exp_amt,
            expected_asset=exp_asset,
            credit_tier_required=tier_req,
            warranty_required=w_req,
            payment_requirements=(reqs if self.allow_external_facilitator_settle else None),
        )
        raw = _canonical_json_bytes(out.response_payload)
        return out.http_status, {"Content-Type": "application/json", HEADER_PAYMENT_RESPONSE: out.response_header}, raw

    def handle_request(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        """Dispatch an HTTP request (used by both `http.server` and WSGI adapters)."""
        meth = method.upper()
        try:
            path = urllib.parse.urlsplit(url).path or "/"
        except ValueError as exc:
            return self._error_http_reply("quote_url_mismatch", f"invalid request URL: {exc}", 400)
        lower_hdrs = {k.lower(): v for k, v in headers.items()}

        if path in ("/verify", "/settle"):
            if meth != "POST":
                out = self._make_error_response("invalid_payment_signature", "method not allowed", http_status=405)
                return 405, {"Content-Type": "application/json", HEADER_PAYMENT_RESPONSE: out.response_header}, _canonical_json_bytes(out.response_payload)
            return self._handle_facilitator_endpoint(path, body)

        with self._lock:
            entry = self._routes.get(path)
        if entry is None:
            out_404 = self._make_error_response("route_not_found", f"unknown path {path!r}", http_status=404)
            return (
                404,
                {"Content-Type": "application/json", HEADER_PAYMENT_RESPONSE: out_404.response_header},
                _canonical_json_bytes({"error": "not_found", **out_404.response_payload}),
            )

        route_cfg, handler = entry
        if meth not in route_cfg.methods:
            out_405 = self._make_error_response("method_not_allowed", f"method {meth!r} not allowed", http_status=405)
            return (
                405,
                {
                    "Content-Type": "application/json",
                    "Allow": ", ".join(route_cfg.methods),
                    HEADER_PAYMENT_RESPONSE: out_405.response_header,
                },
                _canonical_json_bytes({"error": "method_not_allowed", **out_405.response_payload}),
            )

        pay_sig = lower_hdrs.get(HEADER_PAYMENT_SIGNATURE.lower())
        warranty_hdr = lower_hdrs.get(HEADER_VALUN_WARRANTY.lower())

        if pay_sig is None:
            req_payload, req_b64 = self.build_payment_required(url, method=meth, route_cfg=route_cfg)
            return (
                402,
                {
                    "Content-Type": "application/json",
                    HEADER_PAYMENT_REQUIRED: req_b64,
                },
                _canonical_json_bytes(req_payload),
            )

        with self._lock:
            prep, err_out = self._prepare_settlement_locked(
                pay_sig,
                url=url,
                method=meth,
                warranty_header=warranty_hdr,
                expected_amount=route_cfg.price,
                expected_asset=route_cfg.asset,
                credit_tier_required=route_cfg.credit_tier_required,
                warranty_required=route_cfg.warranty_required,
            )
        if err_out is not None or prep is None:
            assert err_out is not None
            resp_hdrs: dict[str, str] = {
                "Content-Type": "application/json",
                HEADER_PAYMENT_RESPONSE: err_out.response_header,
            }
            if err_out.http_status == 402:
                _, fresh_b64 = self.build_payment_required(
                    url, method=meth, route_cfg=route_cfg, error=err_out.error_reason or "payment_failed"
                )
                resp_hdrs[HEADER_PAYMENT_REQUIRED] = fresh_b64
            return err_out.http_status, resp_hdrs, _canonical_json_bytes(err_out.response_payload)

        try:
            status, h_hdrs, h_body = handler(meth, url, headers, body)
            status_int = int(status)
            final_hdrs = dict(h_hdrs)
            body_bytes = bytes(h_body)
        except Exception as exc:
            with self._lock:
                self._rollback_prepared_locked(prep)
            fail_out = self._make_error_response(
                "handler_failed",
                f"paid resource handler raised {type(exc).__name__}",
                payer=prep.ver.payer,
                http_status=500,
            )
            return (
                500,
                {"Content-Type": "application/json", HEADER_PAYMENT_RESPONSE: fail_out.response_header},
                _canonical_json_bytes(fail_out.response_payload),
            )

        if not (200 <= status_int < 300):
            with self._lock:
                self._rollback_prepared_locked(prep)
            fail_out = self._make_error_response(
                "handler_error",
                f"paid resource handler returned HTTP {status_int}",
                payer=prep.ver.payer,
                http_status=status_int,
            )
            final_hdrs.setdefault("Content-Type", route_cfg.mime_type)
            final_hdrs[HEADER_PAYMENT_RESPONSE] = fail_out.response_header
            return status_int, final_hdrs, body_bytes

        with self._lock:
            out = self._commit_prepared_locked(prep, url)
        if not out.success:
            return (
                out.http_status,
                {"Content-Type": "application/json", HEADER_PAYMENT_RESPONSE: out.response_header},
                _canonical_json_bytes(out.response_payload),
            )
        final_hdrs.setdefault("Content-Type", route_cfg.mime_type)
        final_hdrs[HEADER_PAYMENT_RESPONSE] = out.response_header
        return status_int, final_hdrs, body_bytes

    def make_http_handler(self) -> type[BaseHTTPRequestHandler]:
        """Return a `BaseHTTPRequestHandler` subclass ready for `ThreadingHTTPServer`."""
        from .runtime_proxy import _parse_strict_http_request, _prepare_strict_header_rejection

        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def parse_request(self) -> bool:
                ok, bad_reason = _parse_strict_http_request(self, super().parse_request)
                if not ok:
                    if bad_reason is not None:
                        _prepare_strict_header_rejection(self)
                        self._send_reply(
                            *parent._error_http_reply(
                                "invalid_request",
                                bad_reason,
                                400,
                                extra_fields={"ok": False, "error_code": "E_INVALID_REQUEST"},
                            ),
                            linger=True,
                        )
                    return False
                return True

            def _send_reply(
                self, status: int, resp_hdrs: Mapping[str, str], resp_body: bytes, *, linger: bool = False
            ) -> None:
                self.close_connection = True
                try:
                    self.send_response(status)
                    for hk, hv in resp_hdrs.items():
                        if hk.lower() not in ("content-length", "connection"):
                            self.send_header(hk, hv)
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(resp_body)
                    self.wfile.flush()
                except OSError:
                    return
                if linger:
                    try:
                        self.connection.shutdown(socket.SHUT_WR)
                        self.connection.settimeout(0.1)
                        drained = 0
                        while drained < 262_144:
                            chunk = self.connection.recv(16384)
                            if not chunk:
                                break
                            drained += len(chunk)
                    except OSError:
                        pass

            def finish(self) -> None:
                try:
                    super().finish()
                except OSError:
                    pass

            def _dispatch(self, method: str) -> None:
                for uniq_h in ("Host", "Origin", "Content-Length", "Transfer-Encoding", "Authorization", HEADER_PAYMENT_SIGNATURE, HEADER_VALUN_WARRANTY):
                    if len(self.headers.get_all(uniq_h) or []) > 1:
                        self._send_reply(*parent._error_http_reply("invalid_request", f"duplicate {uniq_h} header", 400), linger=True)
                        return
                if self.headers.get_all("Transfer-Encoding"):
                    self._send_reply(*parent._error_http_reply("invalid_request", "Transfer-Encoding is not supported", 400), linger=True)
                    return
                cl_vals = self.headers.get_all("Content-Length") or []
                cl = 0
                if cl_vals:
                    cl_s = cl_vals[0].strip()
                    if not cl_s or len(cl_s) > 20 or not cl_s.isascii() or not cl_s.isdigit():
                        self._send_reply(*parent._error_http_reply("invalid_request", "invalid Content-Length header", 400), linger=True)
                        return
                    cl = int(cl_s, 10)
                    if cl > parent.max_body_bytes:
                        self._send_reply(
                            *parent._error_http_reply(
                                "payload_too_large", f"request body {cl} exceeds limit {parent.max_body_bytes}", 413
                            ),
                            linger=True,
                        )
                        return
                try:
                    body = self.rfile.read(cl) if cl > 0 else b""
                except OSError:
                    self.close_connection = True
                    return
                srv_host = _format_host_for_url(str(self.server.server_address[0]))
                host = self.headers.get("Host") or f"{srv_host}:{self.server.server_address[1]}"
                url = f"{parent.scheme_for_url}://{host}{self.path}"
                hdrs = {k: v for k, v in self.headers.items()}
                status, resp_hdrs, resp_body = parent.handle_request(
                    method=method, url=url, headers=hdrs, body=body
                )
                self._send_reply(status, resp_hdrs, resp_body)

            def do_GET(self) -> None:
                self._dispatch("GET")

            def do_POST(self) -> None:
                self._dispatch("POST")

            def do_PUT(self) -> None:
                self._dispatch("PUT")

            def do_PATCH(self) -> None:
                self._dispatch("PATCH")

            def do_DELETE(self) -> None:
                self._dispatch("DELETE")

        return _Handler

    @contextmanager
    def serve_http(self, host: str = "127.0.0.1", port: int = 0) -> Iterator[tuple[ThreadingHTTPServer, str]]:
        """Run a background loopback `ThreadingHTTPServer` with guaranteed clean teardown."""
        httpd = ThreadingHTTPServer((host, port), self.make_http_handler())
        bound_port = httpd.server_address[1]
        base_url = f"{self.scheme_for_url}://{_format_host_for_url(host)}:{bound_port}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield httpd, base_url
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5.0)

    def wsgi_middleware(self, app: Callable[..., Any] | None = None) -> Callable[..., Any]:
        """Return a PEP 3333 WSGI callable wrapping an optional downstream `app`."""
        parent = self

        def _wsgi_app(environ: Mapping[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
            method = str(environ.get("REQUEST_METHOD", "GET")).upper()
            scheme = str(environ.get("wsgi.url_scheme", parent.scheme_for_url))
            srv_name = _format_host_for_url(str(environ.get("SERVER_NAME", "127.0.0.1")))
            host = str(environ.get("HTTP_HOST") or f"{srv_name}:{environ.get('SERVER_PORT', '80')}")
            path = str(environ.get("SCRIPT_NAME", "")) + str(environ.get("PATH_INFO", "/"))
            qs = str(environ.get("QUERY_STRING", ""))
            url = f"{scheme}://{host}{path}" + (f"?{qs}" if qs else "")

            with parent._lock:
                handled = path in ("/verify", "/settle") or path in parent._routes
            if not handled and app is not None:
                return app(environ, start_response)

            reason_map = {
                200: "OK",
                201: "Created",
                202: "Accepted",
                204: "No Content",
                400: "Bad Request",
                402: "Payment Required",
                403: "Forbidden",
                404: "Not Found",
                405: "Method Not Allowed",
                409: "Conflict",
                413: "Payload Too Large",
                500: "Internal Server Error",
            }
            def _wsgi_error(error_reason: str, error_message: str, http_status: int) -> Iterable[bytes]:
                st, ehdrs, ebody = parent._error_http_reply(error_reason, error_message, http_status)
                ehdrs["Content-Length"] = str(len(ebody))
                start_response(f"{st} {reason_map[st]}", list(ehdrs.items()))
                return [ebody]

            if environ.get("HTTP_TRANSFER_ENCODING"):
                return _wsgi_error("invalid_request", "Transfer-Encoding is not supported", 400)

            headers: dict[str, str] = {}
            for k, v in environ.items():
                if k.startswith("HTTP_"):
                    hname = k[5:].replace("_", "-").title()
                    headers[hname] = str(v)
            if "CONTENT_TYPE" in environ and environ["CONTENT_TYPE"]:
                headers["Content-Type"] = str(environ["CONTENT_TYPE"])
            cl_raw = environ.get("CONTENT_LENGTH")
            cl = 0
            if cl_raw not in (None, ""):
                cl_s = str(cl_raw).strip()
                if not cl_s.isascii() or not cl_s.isdigit():
                    return _wsgi_error("invalid_request", "invalid Content-Length header", 400)
                cl = int(cl_s, 10)
                if cl > parent.max_body_bytes:
                    return _wsgi_error("payload_too_large", f"request body {cl} exceeds limit {parent.max_body_bytes}", 413)
            wsgi_in = environ.get("wsgi.input")
            body = wsgi_in.read(cl) if (wsgi_in is not None and cl > 0) else b""

            status, resp_hdrs, resp_body = parent.handle_request(
                method=method, url=url, headers=headers, body=body
            )
            resp_hdrs = {k: v for k, v in resp_hdrs.items() if k.lower() != "content-length"}
            resp_hdrs["Content-Length"] = str(len(resp_body))
            start_response(f"{status} {reason_map.get(status, 'Status')}", list(resp_hdrs.items()))
            return [resp_body]

        return _wsgi_app

    def __call__(self, environ: Mapping[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        return self.wsgi_middleware(None)(environ, start_response)


# ---------------------------------------------------------------------------
# X402NettedClient (Automatic HTTP 402 Negotiation & URL-Bound Retry)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class X402ClientResponse:
    """Result of an `X402NettedClient.request` call with parsed x402 V2 headers."""

    status: int
    headers: dict[str, str]
    body: bytes
    payment_required: dict[str, Any] | None = None
    payment_response: dict[str, Any] | None = None
    payment_signature_header: str | None = None
    warranty_header: str | None = None
    receipt97: bytes | None = None

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


class X402NettedClient:
    """Automatic x402 V2 `"valun-netted"` HTTP client (quote verification + hedged-nonce retry)."""

    def __init__(
        self,
        *,
        agent_sk: int,
        agent_pk: bytes | None = None,
        warrants: Mapping[str, _sk.ValunBearerWarrant] | None = None,
        ap2_mandates: Mapping[str, str] | None = None,
        mandate_ids: Mapping[str, bytes] | None = None,
        default_warrant: _sk.ValunBearerWarrant | None = None,
        default_ap2_mandate: str | None = None,
        default_mandate_id16: bytes | None = None,
        credit_proof149: bytes | None = None,
        seq_start: int = 1,
        max_auto_pay_amount: int | None = None,
        expected_lattice_scale: int = 1,
        expected_asset: str | None = None,
        btc_network: str = "offline",
        readiness_attestation: ReadinessAttestation | None = None,
        clock_fn: Callable[[], int] | None = None,
        urlopen_fn: Callable[..., Any] | None = None,
    ) -> None:
        assert_btc_network_allowed(btc_network, readiness_attestation)
        if type(agent_sk) is not int or not (1 <= agent_sk < _sk.N):
            raise ValueError("agent_sk must be in [1, N-1]")
        if type(expected_lattice_scale) is not int or expected_lattice_scale <= 0:
            raise ValueError("expected_lattice_scale must be a positive integer")
        if expected_asset is not None and (type(expected_asset) is not str or not expected_asset.strip()):
            raise ValueError("expected_asset must be a non-empty string when provided")
        derived_pk = _sk.encode_point(_sk.point_mul(agent_sk, _sk.G))
        if agent_pk is not None and agent_pk != derived_pk:
            raise ValueError("agent_pk does not match agent_sk")
        self._agent_sk = agent_sk
        self.agent_pk = derived_pk
        self.warrants: dict[str, _sk.ValunBearerWarrant] = dict(warrants or {})
        self.ap2_mandates: dict[str, str] = dict(ap2_mandates or {})
        self.mandate_ids: dict[str, bytes] = dict(mandate_ids or {})
        self.default_warrant = default_warrant
        self.default_ap2_mandate = default_ap2_mandate
        self.default_mandate_id16 = default_mandate_id16
        self.credit_proof149 = credit_proof149
        self.max_auto_pay_amount = max_auto_pay_amount
        self._expected_lattice_scale = expected_lattice_scale
        self._expected_asset = expected_asset
        self.btc_network = btc_network
        self.readiness_attestation = readiness_attestation
        self._clock_fn = clock_fn if clock_fn is not None else (lambda: int(time.time()))
        self._urlopen = (
            urlopen_fn
            if urlopen_fn is not None
            else urllib.request.build_opener(_NoRedirectHandler()).open
        )
        self._lock = threading.RLock()
        self._seq_counters: dict[bytes, int] = {}
        self._seq_start = int(seq_start)
        self.receipts: list[bytes] = []

    @property
    def expected_lattice_scale(self) -> int:
        return self._expected_lattice_scale

    @property
    def expected_asset(self) -> str | None:
        return self._expected_asset

    def _next_seq(self, mandate_id16: bytes) -> int:
        with self._lock:
            cur = self._seq_counters.get(mandate_id16, self._seq_start)
            self._seq_counters[mandate_id16] = cur + 1
            return cur

    def peek_next_seq(self, mandate_id16: bytes) -> int:
        """Return the next unused sequence number for `mandate_id16` without consuming it."""
        with self._lock:
            return self._seq_counters.get(mandate_id16, self._seq_start)

    def advance_seq(self, mandate_id16: bytes, min_next_seq: int) -> None:
        """Monotonically advance the cached sequence floor for `mandate_id16` after commit."""
        with self._lock:
            cur = self._seq_counters.get(mandate_id16, self._seq_start)
            if min_next_seq > cur:
                self._seq_counters[mandate_id16] = min_next_seq

    @staticmethod
    def _resolve_merchant_cfg(
        mapping: Mapping[str, Any], default: Any, pay_to: str | None, *, label: str, reason: str
    ) -> Any:
        fallback = mapping.get("*") or default
        if not pay_to:
            if len({fallback, *(v or fallback for v in mapping.values())}) > 1:
                raise X402Error(
                    f"pay_to is required when multiple distinct {label} values are configured",
                    error_reason=reason,
                )
            return fallback
        return mapping.get(pay_to) or fallback

    def resolve_mandate_id16(self, pay_to: str | None = None, mandate_id16: bytes | None = None) -> bytes:
        """Resolve the 16-byte mandate ID configured for `pay_to`."""
        eff_mid16 = mandate_id16 or self._resolve_merchant_cfg(
            self.mandate_ids, self.default_mandate_id16, pay_to, label="mandate_id16", reason="invalid_payment_signature"
        )
        if eff_mid16 is None:
            raise X402Error(f"no mandate_id16 configured for payTo={pay_to!r}", error_reason="invalid_payment_signature")
        return eff_mid16

    def resolve_ap2_mandate(self, pay_to: str | None = None, ap2_mandate: str | None = None) -> str | None:
        """Resolve the exact AP2 mandate SD-JWT configured for `pay_to`."""
        if ap2_mandate is not None:
            return ap2_mandate
        resolved = self._resolve_merchant_cfg(
            self.ap2_mandates, self.default_ap2_mandate, pay_to, label="AP2 mandate", reason="invalid_ap2_mandate"
        )
        if resolved is None and (self.default_ap2_mandate is not None or self.ap2_mandates):
            raise X402Error(f"no AP2 mandate configured for payTo={pay_to!r}", error_reason="invalid_ap2_mandate")
        return resolved

    def set_warrant(self, pay_to: str, warrant: _sk.ValunBearerWarrant, *, mandate_id16: bytes | None = None, ap2_mandate: str | None = None) -> None:
        with self._lock:
            self.warrants[pay_to] = warrant
            if mandate_id16 is not None:
                self.mandate_ids[pay_to] = mandate_id16
            if ap2_mandate is not None:
                self.ap2_mandates[pay_to] = ap2_mandate

    def sign_payment_for_requirement(
        self,
        requirement: Mapping[str, Any],
        resource: Mapping[str, Any],
        *,
        url: str,
        method: str = "POST",
        warrant: _sk.ValunBearerWarrant | None = None,
        ap2_mandate: str | None = None,
        mandate_id16: bytes | None = None,
        seq: int | None = None,
        max_seq: int | None = None,
        credit_proof149: bytes | None = None,
        lattice_scale: int | None = None,
        expected_asset: str | None = None,
        authorized_spend_cap: int | None = None,
        expected_pay_to: str | None = None,
        allowed_merchants: Iterable[str] | None = None,
        amount_override: int | None = None,
        url_override: str | None = None,
        method_override: str | None = None,
        expires_at_override: int | None = None,
        quote_id_override: str | None = None,
        include_ap2_mandate: bool = True,
        nonce_override: str | None = None,
    ) -> tuple[dict[str, Any], str, str | None, bytes]:
        """Construct and sign a `PAYMENT-SIGNATURE` envelope bound to the exact x402 V2 quote."""
        network = str(requirement["network"])
        assert_x402_network_allowed(network, btc_network=self.btc_network, readiness_attestation=self.readiness_attestation)
        if requirement.get("scheme") != X402_SCHEME:
            raise X402Error(f"unsupported scheme {requirement.get('scheme')!r}", error_reason="unsupported_scheme")

        pay_to = str(requirement["payTo"])
        amount = _parse_amount_str(requirement["amount"]) if amount_override is None else int(amount_override)
        asset = str(requirement["asset"])
        extra = requirement.get("extra") if isinstance(requirement.get("extra"), Mapping) else {}
        vault_id = _parse_hex_bytes(extra["vaultId"], 32, "extra.vaultId")
        merch16 = (
            _parse_hex_bytes(extra["merchantId16"], 16, "extra.merchantId16")
            if "merchantId16" in extra
            else _ap2.compute_merchant_id16(pay_to)
        )
        quote_id = str(quote_id_override if quote_id_override is not None else extra["quoteId"])
        now = int(self._clock_fn())
        expires_at = (
            int(expires_at_override)
            if expires_at_override is not None
            else int(extra.get("expiresAt", now + int(requirement.get("maxTimeoutSeconds", 60))))
        )
        pinned_scale = self._expected_lattice_scale if lattice_scale is None else lattice_scale
        if type(pinned_scale) is not int or pinned_scale <= 0:
            raise X402Error("pinned lattice_scale must be a positive integer", error_reason="quote_amount_mismatch")
        if "latticeScale" in extra:
            raw_scale = extra["latticeScale"]
            if type(raw_scale) is not int or raw_scale <= 0:
                raise X402Error("extra.latticeScale must be a positive integer", error_reason="quote_amount_mismatch")
            if raw_scale != pinned_scale:
                raise X402Error(
                    f"untrusted extra.latticeScale {raw_scale} != pinned lattice_scale {pinned_scale}",
                    error_reason="quote_scale_mismatch",
                )
        scale = pinned_scale

        pinned_asset = self._expected_asset if expected_asset is None else expected_asset
        if pinned_asset is not None and asset != pinned_asset:
            raise X402Error(
                f"quoted asset {asset!r} != pinned asset {pinned_asset!r}",
                error_reason="quote_asset_mismatch",
            )
        if expected_pay_to is not None and pay_to != expected_pay_to:
            raise X402Error(
                f"quoted payTo {pay_to!r} != expected {expected_pay_to!r}",
                error_reason="quote_payto_mismatch",
            )
        if allowed_merchants is not None:
            allowed_set = set(allowed_merchants)
            if "*" not in allowed_set and pay_to not in allowed_set:
                raise X402Error(
                    f"quoted payTo {pay_to!r} not in authorized merchant allowlist",
                    error_reason="ap2_merchant_not_allowed",
                )
        if type(amount) is not int or amount <= 0:
            raise X402Error("amount must be a positive integer", error_reason="quote_amount_mismatch")
        signed_receipt_amount = amount * scale
        if not (1 <= signed_receipt_amount <= _ap2.PRED_AGENT_MANDATE_BREACH_AMOUNT_LIMIT):
            raise X402Error(
                f"signed receipt amount {signed_receipt_amount} exceeds mandate receipt limit",
                error_reason="quote_amount_mismatch",
            )
        if authorized_spend_cap is not None:
            if type(authorized_spend_cap) is not int or authorized_spend_cap < 0:
                raise X402Error("authorized_spend_cap must be a non-negative integer", error_reason="quote_amount_mismatch")
            if signed_receipt_amount > authorized_spend_cap * scale:
                raise X402Error(
                    f"signed receipt amount {signed_receipt_amount} exceeds authorized spend cap {authorized_spend_cap * scale}",
                    error_reason="quote_amount_mismatch",
                )

        eff_warrant = warrant or self.warrants.get(pay_to) or self.warrants.get("*") or self.default_warrant
        eff_ap2 = self.resolve_ap2_mandate(pay_to, ap2_mandate) if include_ap2_mandate else None
        eff_mid16 = self.resolve_mandate_id16(pay_to, mandate_id16)

        if seq is not None and type(seq) is not int:
            raise X402Error("seq must be an integer", error_reason="ap2_seq_exceeds_max")
        if max_seq is not None and (type(max_seq) is not int or max_seq < 1):
            raise X402Error("max_seq must be a positive integer", error_reason="ap2_seq_exceeds_max")
        default_pred = _ap2.default_mandate_predicate_hash()
        raw_pred_hex = extra.get("slot3PredicateHash")
        is_default_pred = (
            isinstance(raw_pred_hex, str) and raw_pred_hex.lower() == default_pred.hex()
        ) or (eff_warrant is not None and eff_warrant.predicate_hash == default_pred)
        eff_max_seq = max_seq
        if is_default_pred:
            eff_max_seq = (
                _ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ
                if eff_max_seq is None
                else min(eff_max_seq, _ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ)
            )
        with self._lock:
            cand_seq = self._seq_counters.get(eff_mid16, self._seq_start) if seq is None else seq
            if type(cand_seq) is not int or cand_seq < 1 or cand_seq >= (1 << 63):
                raise X402Error(
                    f"voucher seq {cand_seq} must be in [1, {(1 << 63) - 1}]",
                    error_reason="ap2_seq_exceeds_max",
                )
            if eff_max_seq is not None and cand_seq > eff_max_seq:
                raise X402Error(
                    f"voucher seq {cand_seq} exceeds mandate max_seq {eff_max_seq}",
                    error_reason="ap2_seq_exceeds_max",
                )
            if seq is None:
                self._seq_counters[eff_mid16] = cand_seq + 1
            eff_seq = cand_seq
        eff_cp = credit_proof149 if credit_proof149 is not None else self.credit_proof149
        cp_b64 = b64url_encode(eff_cp).decode("ascii") if eff_cp is not None else None
        w_hdr = eff_warrant.to_http_header() if eff_warrant is not None else None

        receipt97 = _ap2.sign_mandate_receipt(
            self._agent_sk,
            self.agent_pk,
            vault_nft_id=vault_id,
            mandate_id16=eff_mid16,
            seq=eff_seq,
            amount=signed_receipt_amount,
            merchant_id16=merch16,
            aux_seed=quote_id.encode("ascii"),
        )
        nonce = nonce_override or _sk.blake2b256(
            b"valun/x402/nonce/2:" + quote_id.encode("ascii") + struct.pack(">Q", eff_seq) + os.urandom(16)
        )[:16].hex()

        norm_url = normalize_request_url(url_override if url_override is not None else url)
        eff_method = (method_override if method_override is not None else method).upper()
        voucher: dict[str, Any] = {
            "version": X402_VERSION,
            "quoteId": quote_id,
            "method": eff_method,
            "url": norm_url,
            "amount": str(amount),
            "asset": asset,
            "payTo": pay_to,
            "payer": self.agent_pk.hex(),
            "nonce": nonce,
            "seq": eff_seq,
            "issuedAt": now,
            "expiresAt": expires_at,
            "vaultId": vault_id.hex(),
            "mandateId": eff_mid16.hex(),
            "merchantId16": merch16.hex(),
            "receipt97Hex": receipt97.hex(),
        }
        v_msg = voucher_signing_message(
            voucher,
            warranty_header=w_hdr,
            ap2_mandate=eff_ap2,
            credit_proof_b64=cp_b64,
        )
        voucher["signatureHex"] = _sk.schnorr_sign_ergo(
            self._agent_sk, v_msg, aux_seed=quote_id.encode("ascii")
        ).hex()

        inner_payload: dict[str, Any] = {"voucher": voucher}
        if w_hdr is not None:
            inner_payload["warranty"] = w_hdr
        if eff_ap2 is not None:
            inner_payload["ap2Mandate"] = eff_ap2
        if cp_b64 is not None:
            inner_payload["creditProof149"] = cp_b64

        envelope: dict[str, Any] = {
            "x402Version": X402_VERSION,
            "scheme": X402_SCHEME,
            "network": network,
            "resource": dict(resource),
            "accepted": dict(requirement),
            "payload": inner_payload,
        }
        return envelope, encode_x402_header(envelope), w_hdr, receipt97

    def _raw_http(
        self, url: str, method: str, body: bytes | None, headers: Mapping[str, str], timeout: float
    ) -> tuple[int, dict[str, str], bytes]:
        norm_req_url = normalize_request_url(url)
        req = urllib.request.Request(url, data=body, method=method.upper(), headers=dict(headers))
        try:
            with self._urlopen(req, timeout=timeout) as resp:
                resp_url = getattr(resp, "geturl", lambda: None)()
                if isinstance(resp_url, str) and resp_url and normalize_request_url(resp_url) != norm_req_url:
                    raise X402Error(
                        f"HTTP redirect to {resp_url!r} blocked; unpinned redirects are forbidden",
                        error_reason="redirect_blocked",
                    )
                status = int(resp.status)
                hdrs = {k: v for k, v in resp.headers.items()}
                data = resp.read()
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            hdrs = {k: v for k, v in exc.headers.items()} if exc.headers is not None else {}
            data = exc.read()
        if status in _REDIRECT_STATUSES:
            loc = next((v for k, v in hdrs.items() if k.lower() == "location"), "")
            raise X402Error(
                f"HTTP redirect ({status}) to {loc!r} blocked; cross-host/unpinned redirects are forbidden",
                error_reason="redirect_blocked",
            )
        return status, hdrs, data

    def probe_payment_required(
        self,
        url: str,
        *,
        method: str = "POST",
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float = 10.0,
        max_auto_pay_amount: int | None = None,
    ) -> tuple[X402ClientResponse | None, dict[str, Any] | None, Mapping[str, Any] | None, Mapping[str, Any] | None]:
        """Issue the unauthenticated probe and validate any HTTP 402 `PAYMENT-REQUIRED` quote before signing."""
        norm_url = normalize_request_url(url)
        meth = method.upper()
        st, r_hdrs, r_body = self._raw_http(url, meth, body, dict(headers or {}), timeout)
        lower_hdrs = {k.lower(): v for k, v in r_hdrs.items()}

        if st != 402:
            pr_hdr = lower_hdrs.get(HEADER_PAYMENT_RESPONSE.lower())
            return (
                X402ClientResponse(
                    status=st,
                    headers=r_hdrs,
                    body=r_body,
                    payment_response=decode_x402_header(pr_hdr) if pr_hdr else None,
                ),
                None,
                None,
                None,
            )

        req_hdr = lower_hdrs.get(HEADER_PAYMENT_REQUIRED.lower())
        if not req_hdr:
            return X402ClientResponse(status=st, headers=r_hdrs, body=r_body), None, None, None

        payment_required = decode_x402_header(req_hdr)
        if payment_required.get("x402Version") != X402_VERSION:
            raise X402Error("server returned unsupported x402Version", error_reason="unsupported_x402_version")
        resource = payment_required.get("resource")
        if not isinstance(resource, Mapping):
            raise X402Error("PAYMENT-REQUIRED missing resource object")
        if normalize_request_url(str(resource.get("url", ""))) != norm_url:
            raise X402Error("server PAYMENT-REQUIRED resource.url does not match request URL", error_reason="quote_url_mismatch")

        accepts = payment_required.get("accepts")
        if not isinstance(accepts, list):
            raise X402Error("PAYMENT-REQUIRED missing accepts list")
        chosen: Mapping[str, Any] | None = None
        for item in accepts:
            if isinstance(item, Mapping) and item.get("scheme") == X402_SCHEME:
                chosen = item
                break
        if chosen is None:
            raise X402Error(f"server does not accept scheme {X402_SCHEME!r}", error_reason="unsupported_scheme")

        amt = _parse_amount_str(chosen["amount"])
        eff_cap = self.max_auto_pay_amount
        if max_auto_pay_amount is not None:
            eff_cap = max_auto_pay_amount if eff_cap is None else min(eff_cap, max_auto_pay_amount)
        if eff_cap is not None and amt > eff_cap:
            raise X402Error(
                f"quoted amount {amt} exceeds client max_auto_pay_amount {eff_cap}",
                error_reason="quote_amount_mismatch",
            )
        return None, payment_required, chosen, resource

    def submit_signed_payment(
        self,
        url: str,
        *,
        method: str = "POST",
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float = 10.0,
        payment_required: dict[str, Any] | None,
        payment_signature_header: str,
        warranty_header: str | None,
        receipt97: bytes,
    ) -> X402ClientResponse:
        """Transmit an already-signed `PAYMENT-SIGNATURE` header (irrevocable once put on the wire)."""
        retry_hdrs = dict(headers or {})
        retry_hdrs[HEADER_PAYMENT_SIGNATURE] = payment_signature_header
        if warranty_header is not None:
            retry_hdrs[HEADER_VALUN_WARRANTY] = warranty_header

        st2, r_hdrs2, r_body2 = self._raw_http(url, method.upper(), body, retry_hdrs, timeout)
        lower2 = {k.lower(): v for k, v in r_hdrs2.items()}
        pr_hdr2 = lower2.get(HEADER_PAYMENT_RESPONSE.lower())
        parsed_resp = decode_x402_header(pr_hdr2) if pr_hdr2 else None
        if 200 <= st2 < 300 and (parsed_resp is None or parsed_resp.get("success") is True):
            with self._lock:
                self.receipts.append(receipt97)
        return X402ClientResponse(
            status=st2,
            headers=r_hdrs2,
            body=r_body2,
            payment_required=payment_required,
            payment_response=parsed_resp,
            payment_signature_header=payment_signature_header,
            warranty_header=warranty_header,
            receipt97=receipt97,
        )

    def request(
        self,
        url: str,
        *,
        method: str = "POST",
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float = 10.0,
        auto_pay: bool = True,
        max_auto_pay_amount: int | None = None,
        **sign_kwargs: Any,
    ) -> X402ClientResponse:
        """Perform an HTTP request, automatically negotiating x402 V2 on HTTP 402."""
        norm_url = normalize_request_url(url)
        meth = method.upper()
        base_hdrs = dict(headers or {})
        if not auto_pay:
            st, r_hdrs, r_body = self._raw_http(url, meth, body, base_hdrs, timeout)
            pr_hdr = {k.lower(): v for k, v in r_hdrs.items()}.get(HEADER_PAYMENT_RESPONSE.lower())
            return X402ClientResponse(
                status=st,
                headers=r_hdrs,
                body=r_body,
                payment_response=decode_x402_header(pr_hdr) if pr_hdr else None,
            )
        probe_resp, payment_required, chosen, resource = self.probe_payment_required(
            url, method=meth, body=body, headers=base_hdrs, timeout=timeout, max_auto_pay_amount=max_auto_pay_amount
        )
        if probe_resp is not None:
            return probe_resp
        assert payment_required is not None and chosen is not None and resource is not None

        eff_cap = self.max_auto_pay_amount
        if max_auto_pay_amount is not None:
            eff_cap = max_auto_pay_amount if eff_cap is None else min(eff_cap, max_auto_pay_amount)
        if eff_cap is not None and "authorized_spend_cap" not in sign_kwargs:
            sign_kwargs = dict(sign_kwargs, authorized_spend_cap=eff_cap)
        _, pay_sig_b64, w_hdr, receipt97 = self.sign_payment_for_requirement(
            chosen, resource, url=norm_url, method=meth, **sign_kwargs
        )
        return self.submit_signed_payment(
            url,
            method=meth,
            body=body,
            headers=base_hdrs,
            timeout=timeout,
            payment_required=payment_required,
            payment_signature_header=pay_sig_b64,
            warranty_header=w_hdr,
            receipt97=receipt97,
        )
