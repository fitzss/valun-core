"""Lightning BOLT11 Codec, Crash-Safe LND REST Adapter, Hold-Invoice CLTV Guard, & V06 Submarine Swaps.

Zero external runtime dependencies (pure Python 3.12+ stdlib + valun_core primitives).

Implements per Valun V06, V07, and ADR-001:
1. Pure-Python BIP-173 Bech32 codec & BOLT11 encoder/decoder + strict Valun validator:
   - Exact BIP-173 polymod checksum verification (rejects mixed case, invalid chars, corrupted checksums).
   - Decodes HRP network (`bc`, `tb`, `bcrt`, `tbs`), exact integer `msat` (rejects zero-amount and
     sub-msat `p` values), 35-bit timestamp, tagged fields (`p` payment_hash, `h` description_hash,
     `d` description, `x` expiry default 3600s, `s` payment_secret, `9` feature bits, `c`, `n`),
     and 65-byte trailing signature.
   - `validate_valun_bolt11`: strictly rejects zero-amount invoices, MPP/AMP/keysend feature bits,
     expired or `<120s` remaining expiry, wrong integer `msat`, and mismatched `description_hash`
     against `SHA256(JCS(["VALUN/V07/LN", invoice_id, principal_sats, debtor_hex, creditor_hex]))`.
   - Constant-time `verify_preimage(preimage32, payment_hash32)`.
2. Crash-safe `LndRestAdapter` (`v06`/`v07`):
   - Talks to LND REST endpoints (`/v1/getinfo`, `/v2/invoices/hodl`, `/v2/invoices/lookup`,
     `/v2/invoices/settle`, `/v2/invoices/cancel`, `/v2/router/send`, `/v2/router/track/{hash}`,
     `/v1/channels`).
   - Fail-closed `list_accepted_htlcs` capability gate (`LightningCapabilityError` if missing).
   - Persist-Before-Send Double-Pay Immunity via SQLite WAL (`synchronous=FULL`): persists
     `(payment_hash, amount_msat, state='IN_FLIGHT')` BEFORE `/v2/router/send`; timeout/crash
     transitions to `UNKNOWN` and strictly raises `DoublePayPreventionError` on any retry or
     replacement invoice until `track_payment` returns definitive `SUCCEEDED` or `FAILED`.
   - Hold-Invoice CLTV Force-Settle Safety Boundary (`v07` §2.4): coverage is strictly `0` until
     `state == 'ACCEPTED'` and `sum(htlc.amt_msat) == expected_msat`; computes
     `H_force = min(htlc_expiries) - delta_node - delta_safety`; auto-settles at `btc_height >= H_force`,
     `now_ts >= settlement_deadline`, or early release; refuses long 6–24h hold locks in LN channels.
3. `V06` Atomic Ergo-HTLC <-> Lightning Submarine Swap Engine & Make-vs-Buy Economics:
   - Signed Schnorr `IntentV1` / `SwapQuote` (`QuoteV1`, 30s accept, 120s fund).
   - Exact forward & reverse quantile timelock safety predicates.
   - `SubmarineSwapStateMachine` for Forward (`ERG -> LN`) and Reverse (`LN -> ERG` via Hold Invoice)
     enforcing: (a) direct-to-creditor forward swap blocked without creditor-signed irrevocable
     preimage=discharge agreement; (b) independent ERG fee inputs required (rejects Babel Fees for
     HTLC recovery); (c) segregated `ERG` and `BTC_SATS` double-entry ledger books linked by `swap_id`.
   - Exact `V06` Make-vs-Buy & Directional Imbalance Cliff Economics (`Fraction`-exact):
     `$9,917.36/mo` break-even (`$10,000` whole-ticket), `$100k/mo`: `64 bp` (`$640`) -> `27.67 bp`
     (`$276.67`), and `d_critical = 14.1 days` imbalance cliff.
"""

from __future__ import annotations

import base64
import hmac
import http.client
import json
import socket
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterable, Literal, Sequence

from .cbor import check_atomic_u64, domain_hash_cbor, jcs_encode, sha256
from .ledger import BTC_SATS_ASSET_ID, ERG_ASSET_ID, PostingSpec, ValunLedger
from .schnorr import KeyPair, schnorr_verify, validate_pubkey

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CHARSET_REV: dict[str, int] = {ch: idx for idx, ch in enumerate(BECH32_CHARSET)}
_BECH32_GEN: tuple[int, ...] = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

# Longest prefixes first so 'bcrt' matches before 'bc' and 'tbs' before 'tb'.
BOLT11_NETWORK_PREFIXES: tuple[str, ...] = ("bcrt", "tbs", "bc", "tb")
BOLT11_VALID_NETWORKS: frozenset[str] = frozenset(BOLT11_NETWORK_PREFIXES)

DEFAULT_BOLT11_EXPIRY_SEC = 3600
DEFAULT_BOLT11_MIN_FINAL_CLTV = 18
DEFAULT_MIN_REMAINING_SEC = 120

# BOLT11 tagged field type codes (index in BECH32_CHARSET)
TAG_PAYMENT_HASH = 1        # 'p'
TAG_ROUTING_INFO = 3        # 'r'
TAG_FEATURE_BITS = 5        # '9'
TAG_EXPIRY = 6              # 'x'
TAG_FALLBACK_ADDR = 9       # 'f'
TAG_DESCRIPTION = 13        # 'd'
TAG_PAYMENT_SECRET = 16     # 's'
TAG_PAYEE_PUBKEY = 19       # 'n'
TAG_DESCRIPTION_HASH = 23   # 'h'
TAG_MIN_FINAL_CLTV = 24     # 'c'
TAG_METADATA = 27           # 'm'

# BOLT9 / LND feature bit positions
FEATURE_VAR_ONION_REQUIRED = 8
FEATURE_VAR_ONION_OPTIONAL = 9
FEATURE_PAYMENT_SECRET_REQUIRED = 14
FEATURE_PAYMENT_SECRET_OPTIONAL = 15
FEATURE_BASIC_MPP_REQUIRED = 16
FEATURE_BASIC_MPP_OPTIONAL = 17
FEATURE_AMP_REQUIRED = 30
FEATURE_AMP_OPTIONAL = 31
FEATURE_KEYSEND_REQUIRED = 54
FEATURE_KEYSEND_OPTIONAL = 55

FORBIDDEN_FEATURE_BITS: frozenset[int] = frozenset(
    {
        FEATURE_BASIC_MPP_REQUIRED,
        FEATURE_BASIC_MPP_OPTIONAL,
        FEATURE_AMP_REQUIRED,
        FEATURE_AMP_OPTIONAL,
        FEATURE_KEYSEND_REQUIRED,
        FEATURE_KEYSEND_OPTIONAL,
    }
)

FORBIDDEN_FEATURE_NAMES: dict[int, str] = {
    FEATURE_BASIC_MPP_REQUIRED: "basic_mpp (required, bit 16)",
    FEATURE_BASIC_MPP_OPTIONAL: "basic_mpp (optional, bit 17)",
    FEATURE_AMP_REQUIRED: "amp (required, bit 30)",
    FEATURE_AMP_OPTIONAL: "amp (optional, bit 31)",
    FEATURE_KEYSEND_REQUIRED: "keysend (required, bit 54)",
    FEATURE_KEYSEND_OPTIONAL: "keysend (optional, bit 55)",
}

# Hold-invoice CLTV safety parameters (v07 §2.4)
DEFAULT_DELTA_NODE = 40
DEFAULT_DELTA_SAFETY = 24
MAX_HOLD_INVOICE_DURATION_SEC = 3600  # Hard ceiling (1h): strictly prevents 6–24h LN channel locks

# V06 Submarine Swap constants
SWAP_ACCEPT_TTL_SEC = 30
SWAP_FUND_TTL_SEC = 120
DEFAULT_TIMELOCK_GRACE_SEC = 3600
MIN_ERGO_TX_FEE_NANOERG = 1_000_000  # 0.001 ERG independent fee floor

# V06 Liquidity Make-vs-Buy exact defaults
V06_EXTERNAL_PCT_BPS = Fraction(50, 1)              # 50 bp external swap LP fee
V06_EXTERNAL_FIXED_PER_TICKET_USD = Fraction(35, 100)  # $0.35/swap -> 14 bp @ $250 -> 64 bp total
V06_OWN_FIXED_MONTHLY_USD = Fraction(40, 1)         # $40/mo node/ops infra
V06_OWN_REBALANCE_PCT_BPS = Fraction(15, 1)         # 15 bp rebalance + LN routing
V06_OWN_FIXED_PER_TICKET_USD = Fraction(5, 100)     # $0.05/swap -> 2 bp @ $250 -> 17 bp total
V06_ANNUAL_CAPITAL_COST_PCT = Fraction(12, 1)       # 12% APR -> 1%/mo on d/30 inventory = 10/3 bp/day
V06_DAYS_PER_MONTH = 30


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class LightningError(ValueError):
    """Base error for Valun Lightning, BOLT11, LND REST, and Submarine Swap violations."""

    def __init__(self, message: str, error_code: str = "E_LIGHTNING") -> None:
        super().__init__(message)
        self.error_code = error_code


class Bech32Error(LightningError):
    """Raised when BIP-173 Bech32 encoding or decoding fails."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_BECH32")


class Bolt11Error(LightningError):
    """Raised when a BOLT11 invoice is structurally malformed."""

    def __init__(self, message: str, error_code: str = "E_BOLT11") -> None:
        super().__init__(message, error_code=error_code)


class Bolt11ValidationError(Bolt11Error):
    """Raised when a BOLT11 invoice fails strict Valun V06/V07 policy validation."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_BOLT11_VALIDATION")


class LightningCapabilityError(LightningError):
    """Raised fail-closed when the LND node lacks required `list_accepted_htlcs` capability."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_LN_CAPABILITY")


class DoublePayPreventionError(LightningError):
    """Raised when attempting to retry/replace a payment while a prior attempt is IN_FLIGHT/UNKNOWN/SUCCEEDED."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_DOUBLE_PAY_BLOCKED")


class PaymentOutcomeUnknownError(LightningError):
    """Raised when `/v2/router/send` fails ambiguously and durable state transitions to UNKNOWN."""

    def __init__(self, message: str, payment_hash: bytes | None = None) -> None:
        super().__init__(message, error_code="E_PAYMENT_UNKNOWN")
        self.payment_hash = payment_hash


class HoldInvoiceDurationError(LightningError):
    """Raised when a hold invoice duration exceeds safe LN channel lock bounds (never 6–24h)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_HOLD_DURATION")


class LndRpcError(LightningError):
    """Raised on HTTP/JSON errors from an LND REST endpoint."""

    def __init__(self, message: str, *, status_code: int | None = None, body: str = "") -> None:
        super().__init__(message, error_code="E_LND_RPC")
        self.status_code = status_code
        self.body = body


class SwapError(LightningError):
    """Base error for V06 Atomic Submarine Swaps."""

    def __init__(self, message: str, error_code: str = "E_SWAP") -> None:
        super().__init__(message, error_code=error_code)


class SwapQuoteError(SwapError):
    """Raised on invalid signature, expired 30s accept window, or expired 120s fund window."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_SWAP_QUOTE")


class SwapTimelockError(SwapError):
    """Raised when V06 forward or reverse quantile timelock safety predicates fail."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_SWAP_TIMELOCK")


class SwapSecurityError(SwapError):
    """Base error for V06 Submarine Swap security guards."""

    def __init__(self, message: str, error_code: str = "E_SWAP_SECURITY") -> None:
        super().__init__(message, error_code=error_code)


class DirectToCreditorBlockedError(SwapSecurityError):
    """Raised when a direct-to-creditor forward swap lacks a creditor-signed irrevocable discharge agreement."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_DIRECT_TO_CREDITOR_BLOCKED")


class BabelFeeForbiddenError(SwapSecurityError):
    """Raised when an Ergo HTLC operation uses Babel Fees or lacks independent ERG fee inputs."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_BABEL_FEE_FORBIDDEN")


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _now_ts(override: int | None = None) -> int:
    if override is None:
        return int(time.time())
    if isinstance(override, bool) or not isinstance(override, int) or override < 0 or override > (1 << 63) - 1:
        raise LightningError(f"invalid timestamp {override!r}")
    return override


def _check_bytes32(value: bytes, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
        raise LightningError(f"{name} must be exactly 32 bytes")
    return bytes(value)


def _check_hex32(value: str, name: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise LightningError(f"{name} must be a 64-char lowercase hex string")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise LightningError(f"{name} is not valid hex") from exc
    if len(raw) != 32:
        raise LightningError(f"{name} must represent 32 bytes")
    return value


def _to_fraction(val: int | float | Fraction | Decimal, name: str) -> Fraction:
    if isinstance(val, bool):
        raise ValueError(f"{name} must be numeric, not bool")
    if isinstance(val, Fraction):
        return val
    if isinstance(val, int):
        return Fraction(val, 1)
    if isinstance(val, Decimal):
        if not val.is_finite():
            raise ValueError(f"{name} must be finite")
        return Fraction(val)
    if isinstance(val, float):
        # Convert via str() to avoid binary float artifacts (e.g. 14.1 -> 141/10)
        s = repr(val)
        if s.lower() in ("nan", "inf", "-inf"):
            raise ValueError(f"{name} must be finite")
        return Fraction(Decimal(str(val)))
    raise ValueError(f"{name} must be int, Decimal, Fraction, or float; got {type(val).__name__}")


def _round_fraction_decimal(val: Fraction, quant: str = "0.01") -> Decimal:
    """Round an exact Fraction to a Decimal quantum using ROUND_HALF_UP."""
    d_quant = Decimal(quant)
    dec_exact = Decimal(val.numerator) / Decimal(val.denominator)
    return dec_exact.quantize(d_quant, rounding=ROUND_HALF_UP)


def _ceil_fraction_int(val: Fraction) -> int:
    if val < 0:
        raise ValueError("cannot ceil negative fraction")
    return (val.numerator + val.denominator - 1) // val.denominator


def _decode_lnd_bytes(raw: str | bytes, expected_len: int | None = None) -> bytes:
    """Decode LND REST bytes field accepting either hex or standard/urlsafe base64."""
    if isinstance(raw, (bytes, bytearray)):
        out = bytes(raw)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            return b""
        # Prefer exact hex match when length matches expected_len * 2
        if expected_len is not None and len(s) == expected_len * 2:
            try:
                out = bytes.fromhex(s)
                if len(out) == expected_len:
                    return out
            except ValueError:
                pass
        # Try standard/urlsafe base64
        padded = s + "=" * ((4 - len(s) % 4) % 4)
        try:
            if "-" in s or "_" in s:
                out = base64.urlsafe_b64decode(padded)
            else:
                out = base64.b64decode(padded, validate=True)
        except Exception:
            try:
                out = bytes.fromhex(s)
            except ValueError as exc:
                raise LightningError(f"unable to decode LND bytes value: {s!r}") from exc
    else:
        raise LightningError(f"unsupported LND bytes type: {type(raw).__name__}")
    if expected_len is not None and len(out) != expected_len:
        raise LightningError(f"expected {expected_len} bytes, decoded {len(out)} bytes")
    return out


# ---------------------------------------------------------------------------
# 1. Pure-Python BIP-173 Bech32 & BOLT11 Codec + Strict Validator (v06 / v07)
# ---------------------------------------------------------------------------


def bech32_polymod(values: Sequence[int]) -> int:
    """Compute the BIP-173 Bech32 generator polynomial checksum."""
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def bech32_hrp_expand(hrp: str) -> list[int]:
    """Expand the human-readable part into values for BIP-173 checksum computation."""
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_verify_checksum(hrp: str, data: Sequence[int]) -> bool:
    """Verify a BIP-173 Bech32 checksum (constant = 1; used by BOLT11)."""
    return bech32_polymod(bech32_hrp_expand(hrp) + list(data)) == 1


def bech32_create_checksum(hrp: str, data: Sequence[int]) -> list[int]:
    """Compute the 6 five-bit BIP-173 Bech32 checksum words."""
    values = bech32_hrp_expand(hrp) + list(data)
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def bech32_encode(hrp: str, data: Sequence[int]) -> str:
    """Encode `(hrp, data_5bit)` into a lowercase BIP-173 Bech32 string."""
    if not isinstance(hrp, str) or len(hrp) < 1:
        raise Bech32Error("Bech32 HRP must be a non-empty string")
    for ch in hrp:
        code = ord(ch)
        if code < 33 or code > 126:
            raise Bech32Error(f"Bech32 HRP character out of ASCII [33, 126]: {ch!r}")
    hrp_lower = hrp.lower()
    if hrp != hrp_lower and hrp != hrp.upper():
        raise Bech32Error("Bech32 HRP must not mix case")
    words = list(data)
    for w in words:
        if isinstance(w, bool) or not isinstance(w, int) or not (0 <= w <= 31):
            raise Bech32Error(f"Bech32 data word out of range [0, 31]: {w!r}")
    combined = words + bech32_create_checksum(hrp_lower, words)
    return hrp_lower + "1" + "".join(BECH32_CHARSET[w] for w in combined)


def bech32_decode(bech: str, *, max_length: int | None = None) -> tuple[str, list[int]]:
    """Decode and strictly verify a BIP-173 Bech32 string -> `(hrp, data_5bit)`.

    Note: BOLT11 explicitly lifts BIP-173's 90-char address limit, so `max_length` defaults to
    `None` (pass `max_length=90` if enforcing Bitcoin address length).
    """
    if not isinstance(bech, str) or len(bech) < 8:
        raise Bech32Error("Bech32 string too short or not a string")
    if max_length is not None and len(bech) > max_length:
        raise Bech32Error(f"Bech32 string length {len(bech)} exceeds max_length {max_length}")
    has_lower = False
    has_upper = False
    for ch in bech:
        code = ord(ch)
        if code < 33 or code > 126:
            raise Bech32Error(f"Bech32 character out of ASCII [33, 126]: {ch!r}")
        if "a" <= ch <= "z":
            has_lower = True
        elif "A" <= ch <= "Z":
            has_upper = True
    if has_lower and has_upper:
        raise Bech32Error("Bech32 string mixes uppercase and lowercase characters")
    lower = bech.lower()
    sep = lower.rfind("1")
    if sep < 1 or sep + 7 > len(lower):
        raise Bech32Error("Bech32 separator '1' missing or misplaced")
    hrp = lower[:sep]
    data_part = lower[sep + 1 :]
    data: list[int] = []
    for ch in data_part:
        val = BECH32_CHARSET_REV.get(ch)
        if val is None:
            raise Bech32Error(f"invalid Bech32 character {ch!r}")
        data.append(val)
    if not bech32_verify_checksum(hrp, data):
        raise Bech32Error("invalid BIP-173 Bech32 checksum")
    return hrp, data[:-6]


def convertbits(data: Sequence[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    """General power-of-2 base conversion per BIP-173."""
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or (value >> frombits):
            raise Bech32Error(f"convertbits value {value!r} outside {frombits}-bit range")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise Bech32Error("invalid non-zero padding in convertbits")
    return ret


def _words_to_uint(words: Sequence[int]) -> int:
    val = 0
    for w in words:
        val = (val << 5) | w
    return val


def _uint_to_words(val: int, count: int | None = None) -> list[int]:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise Bolt11Error(f"BOLT11 base32 integer must be non-negative int, got {val!r}")
    if count is not None:
        if val >= (1 << (5 * count)):
            raise Bolt11Error(f"value {val} overflows {count} five-bit words")
        return [(val >> (5 * (count - 1 - i))) & 31 for i in range(count)]
    if val == 0:
        return [0]
    words: list[int] = []
    cur = val
    while cur > 0:
        words.append(cur & 31)
        cur >>= 5
    words.reverse()
    return words


def _parse_bolt11_hrp(hrp: str) -> tuple[str, int | None]:
    """Parse BOLT11 HRP `ln<network>[<amount><multiplier>]` -> `(network, amount_msat | None)`."""
    if not hrp.startswith("ln"):
        raise Bolt11Error(f"BOLT11 HRP must start with 'ln', got {hrp!r}")
    rest = hrp[2:]
    network: str | None = None
    for prefix in BOLT11_NETWORK_PREFIXES:
        if rest.startswith(prefix):
            network = prefix
            amount_str = rest[len(prefix) :]
            break
    if network is None:
        raise Bolt11Error(f"unsupported BOLT11 network in HRP {hrp!r}")

    if not amount_str:
        return network, None

    if amount_str[-1] in ("m", "u", "n", "p"):
        mult = amount_str[-1]
        digits = amount_str[:-1]
    else:
        mult = ""
        digits = amount_str

    if not digits or not digits.isdigit():
        raise Bolt11Error(f"malformed BOLT11 amount in HRP {hrp!r}")
    if digits[0] == "0":
        raise Bolt11Error(f"BOLT11 amount must be positive with no leading zeros: {hrp!r}")

    num = int(digits)
    if num <= 0:
        raise Bolt11Error("BOLT11 amount must be strictly positive")

    if mult == "":
        amount_msat = num * 100_000_000_000
    elif mult == "m":
        amount_msat = num * 100_000_000
    elif mult == "u":
        amount_msat = num * 100_000
    elif mult == "n":
        amount_msat = num * 100
    elif mult == "p":
        # 1 pico-BTC = 0.1 msat; BOLT11 forbids sub-millisatoshi amounts
        if num % 10 != 0:
            raise Bolt11Error(f"BOLT11 pico-BTC amount {amount_str!r} is not an integer multiple of 1 msat")
        amount_msat = num // 10
    else:
        raise Bolt11Error(f"unknown BOLT11 multiplier {mult!r}")

    if amount_msat <= 0 or amount_msat > (1 << 63) - 1:
        raise Bolt11Error("BOLT11 amount_msat must be in [1, 2^63-1]")
    return network, amount_msat


def _encode_bolt11_amount_msat(amount_msat: int) -> str:
    """Encode an exact positive integer `msat` into minimal canonical BOLT11 HRP amount suffix."""
    if isinstance(amount_msat, bool) or not isinstance(amount_msat, int) or amount_msat <= 0:
        raise Bolt11Error("amount_msat must be a positive integer")
    if amount_msat % 100_000_000_000 == 0:
        return str(amount_msat // 100_000_000_000)
    if amount_msat % 100_000_000 == 0:
        return f"{amount_msat // 100_000_000}m"
    if amount_msat % 100_000 == 0:
        return f"{amount_msat // 100_000}u"
    if amount_msat % 100 == 0:
        return f"{amount_msat // 100}n"
    return f"{amount_msat * 10}p"


@dataclass(frozen=True, slots=True)
class Bolt11Invoice:
    """Parsed BOLT11 Lightning invoice with exact integer `amount_msat` and decoded tagged fields."""

    raw: str
    hrp: str
    network: str
    amount_msat: int | None
    timestamp: int
    payment_hash: bytes
    description: str | None = None
    description_hash: bytes | None = None
    expiry: int = DEFAULT_BOLT11_EXPIRY_SEC
    payment_secret: bytes | None = None
    feature_bits: frozenset[int] = frozenset()
    min_final_cltv_expiry: int = DEFAULT_BOLT11_MIN_FINAL_CLTV
    payee_pubkey: bytes | None = None
    signature: bytes = b""

    @property
    def amount_sats(self) -> int | None:
        if self.amount_msat is None or self.amount_msat % 1000 != 0:
            return None
        return self.amount_msat // 1000

    @property
    def expires_at(self) -> int:
        return self.timestamp + self.expiry

    @property
    def forbidden_features_present(self) -> frozenset[int]:
        return self.feature_bits & FORBIDDEN_FEATURE_BITS


def parse_bolt11(invoice_str: str, *, allow_zero_amount: bool = False) -> Bolt11Invoice:
    """Decode and strictly parse a BOLT11 invoice string (rejects zero-amount invoices by default)."""
    if not isinstance(invoice_str, str):
        raise Bolt11Error("BOLT11 invoice must be a string")
    cleaned = invoice_str.strip()
    if cleaned.lower().startswith("lightning:"):
        cleaned = cleaned[10:]
    hrp, data = bech32_decode(cleaned, max_length=65_536)
    network, amount_msat = _parse_bolt11_hrp(hrp)

    if amount_msat is None and not allow_zero_amount:
        raise Bolt11ValidationError("zero-amount BOLT11 invoices are strictly forbidden")

    # 7 words (35-bit timestamp) + 104 words (65-byte signature) = minimum 111 words
    if len(data) < 111:
        raise Bolt11Error(f"BOLT11 data part too short: {len(data)} < 111 five-bit words")

    timestamp = _words_to_uint(data[:7])
    sig_words = data[-104:]
    signature = bytes(convertbits(sig_words, 5, 8, pad=False))
    if len(signature) != 65:
        raise Bolt11Error(f"BOLT11 signature must be 65 bytes, got {len(signature)}")

    tagged = data[7:-104]
    pos = 0
    payment_hash: bytes | None = None
    description: str | None = None
    description_hash: bytes | None = None
    expiry: int = DEFAULT_BOLT11_EXPIRY_SEC
    seen_expiry = False
    payment_secret: bytes | None = None
    feature_bits: set[int] = set()
    seen_features = False
    min_final_cltv = DEFAULT_BOLT11_MIN_FINAL_CLTV
    seen_cltv = False
    payee_pubkey: bytes | None = None

    while pos < len(tagged):
        if pos + 3 > len(tagged):
            raise Bolt11Error("truncated BOLT11 tagged field header")
        tag_code = tagged[pos]
        field_len = (tagged[pos + 1] << 5) | tagged[pos + 2]
        pos += 3
        if pos + field_len > len(tagged):
            raise Bolt11Error(f"truncated BOLT11 tagged field payload for tag {tag_code}")
        field_words = tagged[pos : pos + field_len]
        pos += field_len

        if tag_code == TAG_PAYMENT_HASH:
            if payment_hash is not None:
                raise Bolt11Error("duplicate BOLT11 payment_hash ('p') tag")
            if field_len != 52:
                raise Bolt11Error(f"BOLT11 payment_hash ('p') must be 52 words, got {field_len}")
            payment_hash = bytes(convertbits(field_words, 5, 8, pad=False))
            if len(payment_hash) != 32:
                raise Bolt11Error("BOLT11 payment_hash ('p') must decode to 32 bytes")
        elif tag_code == TAG_DESCRIPTION_HASH:
            if description_hash is not None:
                raise Bolt11Error("duplicate BOLT11 description_hash ('h') tag")
            if field_len != 52:
                raise Bolt11Error(f"BOLT11 description_hash ('h') must be 52 words, got {field_len}")
            description_hash = bytes(convertbits(field_words, 5, 8, pad=False))
            if len(description_hash) != 32:
                raise Bolt11Error("BOLT11 description_hash ('h') must decode to 32 bytes")
        elif tag_code == TAG_DESCRIPTION:
            if description is not None:
                raise Bolt11Error("duplicate BOLT11 description ('d') tag")
            raw_desc = bytes(convertbits(field_words, 5, 8, pad=False)) if field_len > 0 else b""
            try:
                description = raw_desc.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise Bolt11Error("BOLT11 description ('d') is not valid UTF-8") from exc
        elif tag_code == TAG_EXPIRY:
            if seen_expiry:
                raise Bolt11Error("duplicate BOLT11 expiry ('x') tag")
            if field_len == 0:
                raise Bolt11Error("empty BOLT11 expiry ('x') tag")
            expiry = _words_to_uint(field_words)
            seen_expiry = True
        elif tag_code == TAG_PAYMENT_SECRET:
            if payment_secret is not None:
                raise Bolt11Error("duplicate BOLT11 payment_secret ('s') tag")
            if field_len != 52:
                raise Bolt11Error(f"BOLT11 payment_secret ('s') must be 52 words, got {field_len}")
            payment_secret = bytes(convertbits(field_words, 5, 8, pad=False))
            if len(payment_secret) != 32:
                raise Bolt11Error("BOLT11 payment_secret ('s') must decode to 32 bytes")
        elif tag_code == TAG_FEATURE_BITS:
            if seen_features:
                raise Bolt11Error("duplicate BOLT11 feature_bits ('9') tag")
            seen_features = True
            mask = _words_to_uint(field_words) if field_len > 0 else 0
            bit_idx = 0
            while mask:
                if mask & 1:
                    feature_bits.add(bit_idx)
                mask >>= 1
                bit_idx += 1
        elif tag_code == TAG_MIN_FINAL_CLTV:
            if seen_cltv:
                raise Bolt11Error("duplicate BOLT11 min_final_cltv_expiry ('c') tag")
            if field_len == 0:
                raise Bolt11Error("empty BOLT11 min_final_cltv_expiry ('c') tag")
            min_final_cltv = _words_to_uint(field_words)
            seen_cltv = True
        elif tag_code == TAG_PAYEE_PUBKEY:
            if payee_pubkey is not None:
                raise Bolt11Error("duplicate BOLT11 payee_pubkey ('n') tag")
            if field_len != 53:
                raise Bolt11Error(f"BOLT11 payee_pubkey ('n') must be 53 words, got {field_len}")
            payee_pubkey = bytes(convertbits(field_words, 5, 8, pad=False))
            if len(payee_pubkey) != 33:
                raise Bolt11Error("BOLT11 payee_pubkey ('n') must decode to 33 bytes")
        else:
            # Per BOLT11, unknown tagged fields are skipped cleanly for forward compatibility
            continue

    if payment_hash is None:
        raise Bolt11Error("BOLT11 invoice missing mandatory payment_hash ('p') tag")
    if description is not None and description_hash is not None:
        raise Bolt11Error("BOLT11 invoice must not contain both description ('d') and description_hash ('h')")

    return Bolt11Invoice(
        raw=cleaned.lower(),
        hrp=hrp,
        network=network,
        amount_msat=amount_msat,
        timestamp=timestamp,
        payment_hash=payment_hash,
        description=description,
        description_hash=description_hash,
        expiry=expiry,
        payment_secret=payment_secret,
        feature_bits=frozenset(feature_bits),
        min_final_cltv_expiry=min_final_cltv,
        payee_pubkey=payee_pubkey,
        signature=signature,
    )


def _encode_tagged_field(tag_code: int, field_words: Sequence[int]) -> list[int]:
    length = len(field_words)
    if length > 1023:
        raise Bolt11Error(f"BOLT11 tagged field length {length} exceeds 1023 words")
    return [tag_code, (length >> 5) & 31, length & 31, *field_words]


def encode_test_bolt11(
    *,
    payment_hash: bytes,
    timestamp: int,
    network: str = "bcrt",
    amount_msat: int | None = None,
    amount_sats: int | None = None,
    description_hash: bytes | None = None,
    description: str | None = None,
    expiry: int | None = None,
    payment_secret: bytes | None = None,
    feature_bits: Iterable[int] = (),
    min_final_cltv_expiry: int | None = None,
    payee_pubkey: bytes | None = None,
    signature: bytes | None = None,
) -> str:
    """Encode a syntactically valid BIP-173 Bech32 BOLT11 invoice for local/regtest testing.

    Supports omitting `amount_msat` & `amount_sats` to synthesize zero-amount invoices for
    negative validation testing.
    """
    if network not in BOLT11_VALID_NETWORKS:
        raise Bolt11Error(f"unsupported network {network!r}; expected one of {sorted(BOLT11_VALID_NETWORKS)}")
    _check_bytes32(payment_hash, "payment_hash")
    if amount_msat is not None and amount_sats is not None:
        raise Bolt11Error("specify at most one of amount_msat or amount_sats")
    if amount_sats is not None:
        if isinstance(amount_sats, bool) or not isinstance(amount_sats, int) or amount_sats <= 0:
            raise Bolt11Error("amount_sats must be a positive integer")
        amount_msat = amount_sats * 1000
    if description is not None and description_hash is not None:
        raise Bolt11Error("cannot specify both description ('d') and description_hash ('h')")

    hrp = f"ln{network}"
    if amount_msat is not None:
        hrp += _encode_bolt11_amount_msat(amount_msat)

    data_words: list[int] = _uint_to_words(timestamp, count=7)
    data_words.extend(_encode_tagged_field(TAG_PAYMENT_HASH, convertbits(payment_hash, 8, 5, pad=True)))

    if description_hash is not None:
        _check_bytes32(description_hash, "description_hash")
        data_words.extend(
            _encode_tagged_field(TAG_DESCRIPTION_HASH, convertbits(description_hash, 8, 5, pad=True))
        )
    elif description is not None:
        desc_bytes = description.encode("utf-8")
        desc_words = convertbits(desc_bytes, 8, 5, pad=True) if desc_bytes else []
        data_words.extend(_encode_tagged_field(TAG_DESCRIPTION, desc_words))

    if expiry is not None:
        if isinstance(expiry, bool) or not isinstance(expiry, int) or expiry < 0:
            raise Bolt11Error("expiry must be a non-negative integer")
        data_words.extend(_encode_tagged_field(TAG_EXPIRY, _uint_to_words(expiry)))

    if payment_secret is not None:
        _check_bytes32(payment_secret, "payment_secret")
        data_words.extend(
            _encode_tagged_field(TAG_PAYMENT_SECRET, convertbits(payment_secret, 8, 5, pad=True))
        )

    bits_set = set(feature_bits)
    if bits_set:
        mask = 0
        for bit in bits_set:
            if isinstance(bit, bool) or not isinstance(bit, int) or bit < 0 or bit > 1024:
                raise Bolt11Error(f"invalid BOLT11 feature bit index {bit!r}")
            mask |= 1 << bit
        data_words.extend(_encode_tagged_field(TAG_FEATURE_BITS, _uint_to_words(mask)))

    if min_final_cltv_expiry is not None:
        if isinstance(min_final_cltv_expiry, bool) or not isinstance(min_final_cltv_expiry, int) or min_final_cltv_expiry <= 0:
            raise Bolt11Error("min_final_cltv_expiry must be a positive integer")
        data_words.extend(
            _encode_tagged_field(TAG_MIN_FINAL_CLTV, _uint_to_words(min_final_cltv_expiry))
        )

    if payee_pubkey is not None:
        validate_pubkey(payee_pubkey)
        data_words.extend(
            _encode_tagged_field(TAG_PAYEE_PUBKEY, convertbits(payee_pubkey, 8, 5, pad=True))
        )

    if signature is None:
        # Deterministic 65-byte test signature (r32 || s32 || recovery_id=0)
        preimage_sig = hrp.encode("ascii") + bytes(convertbits(data_words, 5, 8, pad=True))
        r_part = sha256(b"valun/test-bolt11-sig/r\x00" + preimage_sig)
        s_part = sha256(b"valun/test-bolt11-sig/s\x00" + preimage_sig)
        sig_bytes = r_part + s_part + b"\x00"
    else:
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 65:
            raise Bolt11Error("BOLT11 signature must be exactly 65 bytes")
        sig_bytes = bytes(signature)

    data_words.extend(convertbits(sig_bytes, 8, 5, pad=False))
    return bech32_encode(hrp, data_words)


def compute_valun_description_hash(
    invoice_id: str,
    principal_sats: int,
    debtor_hex: str,
    creditor_hex: str,
) -> bytes:
    """Compute canonical V07 BOLT11 description_hash:

    `SHA256(JCS(["VALUN/V07/LN", invoice_id, principal_sats, debtor_hex, creditor_hex]))`.
    """
    if not isinstance(invoice_id, str) or not invoice_id:
        raise Bolt11ValidationError("invoice_id must be a non-empty string")
    check_atomic_u64(principal_sats, allow_zero=False, name="principal_sats")
    if not isinstance(debtor_hex, str) or not debtor_hex:
        raise Bolt11ValidationError("debtor_hex must be a non-empty hex string")
    if not isinstance(creditor_hex, str) or not creditor_hex:
        raise Bolt11ValidationError("creditor_hex must be a non-empty hex string")
    try:
        bytes.fromhex(debtor_hex)
        bytes.fromhex(creditor_hex)
    except ValueError as exc:
        raise Bolt11ValidationError("debtor_hex and creditor_hex must be valid hex") from exc
    return sha256(jcs_encode(["VALUN/V07/LN", invoice_id, principal_sats, debtor_hex, creditor_hex]))


def verify_preimage(preimage32: bytes, payment_hash32: bytes) -> bool:
    """Constant-time verification `SHA256(preimage32) == payment_hash32`."""
    if not isinstance(preimage32, (bytes, bytearray)) or len(preimage32) != 32:
        return False
    if not isinstance(payment_hash32, (bytes, bytearray)) or len(payment_hash32) != 32:
        return False
    return hmac.compare_digest(sha256(bytes(preimage32)), bytes(payment_hash32))


def validate_valun_bolt11(
    invoice: Bolt11Invoice | str,
    expected_amount_sats: int,
    expected_description_hash: bytes,
    now_ts: int,
    min_remaining_sec: int = DEFAULT_MIN_REMAINING_SEC,
    *,
    expected_network: str | None = None,
) -> Bolt11Invoice:
    """Strictly validate a BOLT11 invoice against Valun V06/V07 rules.

    Rejects:
    - Zero-amount / amountless invoices
    - Forbidden MPP (16/17), AMP (30/31), or keysend (54/55) feature bits
    - Expired invoices or `< min_remaining_sec` (default 120s) remaining expiry
    - Exact integer `amount_msat != expected_amount_sats * 1000`
    - Missing or mismatched 32-byte `description_hash` (constant-time comparison)
    - Unexpected network (when `expected_network` is specified)
    """
    parsed = parse_bolt11(invoice, allow_zero_amount=False) if isinstance(invoice, str) else invoice
    if not isinstance(parsed, Bolt11Invoice):
        raise Bolt11ValidationError("invoice must be Bolt11Invoice or BOLT11 string")

    check_atomic_u64(expected_amount_sats, allow_zero=False, name="expected_amount_sats")
    _check_bytes32(expected_description_hash, "expected_description_hash")
    if isinstance(now_ts, bool) or not isinstance(now_ts, int) or now_ts < 0:
        raise Bolt11ValidationError("now_ts must be a non-negative integer")
    if isinstance(min_remaining_sec, bool) or not isinstance(min_remaining_sec, int) or min_remaining_sec < 0:
        raise Bolt11ValidationError("min_remaining_sec must be a non-negative integer")

    if expected_network is not None and parsed.network != expected_network:
        raise Bolt11ValidationError(
            f"BOLT11 network mismatch: expected {expected_network!r}, got {parsed.network!r}"
        )

    if parsed.amount_msat is None or parsed.amount_msat <= 0:
        raise Bolt11ValidationError("zero-amount BOLT11 invoices are strictly forbidden")

    expected_msat = expected_amount_sats * 1000
    if parsed.amount_msat != expected_msat:
        raise Bolt11ValidationError(
            f"BOLT11 amount mismatch: expected {expected_msat} msat ({expected_amount_sats} sats), "
            f"got {parsed.amount_msat} msat"
        )

    forbidden = parsed.forbidden_features_present
    if forbidden:
        names = ", ".join(FORBIDDEN_FEATURE_NAMES.get(b, f"bit {b}") for b in sorted(forbidden))
        raise Bolt11ValidationError(f"BOLT11 carries forbidden feature bits: {names}")

    remaining_sec = parsed.expires_at - now_ts
    if remaining_sec <= 0:
        raise Bolt11ValidationError(
            f"BOLT11 invoice expired (expires_at={parsed.expires_at}, now_ts={now_ts})"
        )
    if remaining_sec < min_remaining_sec:
        raise Bolt11ValidationError(
            f"BOLT11 invoice has only {remaining_sec}s remaining (< required {min_remaining_sec}s)"
        )

    if len(parsed.payment_hash) != 32:
        raise Bolt11ValidationError("BOLT11 payment_hash must be 32 bytes")

    if parsed.description_hash is None or len(parsed.description_hash) != 32:
        raise Bolt11ValidationError(
            "BOLT11 invoice missing mandatory 32-byte description_hash ('h') commitment"
        )

    if not hmac.compare_digest(parsed.description_hash, expected_description_hash):
        raise Bolt11ValidationError("BOLT11 description_hash mismatch against canonical Valun commitment")

    return parsed


# ---------------------------------------------------------------------------
# 2. Hold-Invoice CLTV Safety & Force-Settle Boundary (v07 §2.4)
# ---------------------------------------------------------------------------


def _normalize_invoice_state(raw_state: str) -> str:
    s = str(raw_state).strip().upper()
    if s == "CANCELED":
        return "CANCELLED"
    if s in ("OPEN", "ACCEPTED", "SETTLED", "CANCELLED"):
        return s
    raise LightningError(f"unknown LND hold-invoice state: {raw_state!r}")


@dataclass(frozen=True, slots=True)
class AcceptedHtlc:
    """Single HTLC attached to a Lightning hold invoice."""

    chan_id: str
    htlc_index: int
    amt_msat: int
    accept_height: int
    expiry_height: int
    state: str = "ACCEPTED"

    def __post_init__(self) -> None:
        if isinstance(self.htlc_index, bool) or not isinstance(self.htlc_index, int) or self.htlc_index < 0:
            raise LightningError(f"HTLC htlc_index must be non-negative int, got {self.htlc_index!r}")
        if isinstance(self.amt_msat, bool) or not isinstance(self.amt_msat, int) or self.amt_msat <= 0 or self.amt_msat > (1 << 63) - 1:
            raise LightningError(f"HTLC amt_msat must be positive int64, got {self.amt_msat!r}")
        if isinstance(self.accept_height, bool) or not isinstance(self.accept_height, int) or self.accept_height < 0:
            raise LightningError(f"HTLC accept_height must be non-negative int, got {self.accept_height!r}")
        if isinstance(self.expiry_height, bool) or not isinstance(self.expiry_height, int):
            raise LightningCapabilityError("HTLC expiry_height must be an integer")


@dataclass(frozen=True, slots=True)
class HoldInvoiceSnapshot:
    """Observed state of a Lightning hold invoice from LND `/v2/invoices/lookup`."""

    payment_hash: bytes
    state: str  # OPEN | ACCEPTED | SETTLED | CANCELLED
    expected_msat: int
    htlcs: tuple[AcceptedHtlc, ...] = ()
    expiry_ts: int = 0
    payment_request: str = ""
    settled_at: int | None = None

    def __post_init__(self) -> None:
        _check_bytes32(self.payment_hash, "payment_hash")
        norm = _normalize_invoice_state(self.state)
        object.__setattr__(self, "state", norm)
        if isinstance(self.expected_msat, bool) or not isinstance(self.expected_msat, int) or self.expected_msat <= 0 or self.expected_msat > (1 << 63) - 1:
            raise LightningError("expected_msat must be a positive int64")
        if isinstance(self.expiry_ts, bool) or not isinstance(self.expiry_ts, int) or self.expiry_ts < 0:
            raise LightningError("expiry_ts must be a non-negative integer")

    @property
    def accepted_htlcs(self) -> tuple[AcceptedHtlc, ...]:
        return tuple(h for h in self.htlcs if h.state.upper() == "ACCEPTED")

    @property
    def coverage_msat(self) -> int:
        """Strictly 0 until `state == 'ACCEPTED'` and `sum(htlc.amt_msat) == expected_msat`."""
        if self.state != "ACCEPTED":
            return 0
        acc = self.accepted_htlcs
        if not acc:
            return 0
        total = sum(h.amt_msat for h in acc)
        return self.expected_msat if total == self.expected_msat else 0


class HoldInvoiceAction(str, Enum):
    WAIT = "WAIT"
    SETTLE = "SETTLE"
    CANCEL = "CANCEL"
    ALREADY_FINAL = "ALREADY_FINAL"


@dataclass(frozen=True, slots=True)
class HoldInvoiceDecision:
    action: HoldInvoiceAction
    reason: str
    coverage_msat: int
    force_settle_height: int | None
    blocks_until_force_settle: int | None
    seconds_until_deadline: int | None


def compute_force_settle_height(
    htlc_expiries: Sequence[int],
    delta_node: int = DEFAULT_DELTA_NODE,
    delta_safety: int = DEFAULT_DELTA_SAFETY,
) -> int:
    """Compute `H_force = min(htlc_expiries) - delta_node - delta_safety` (v07 §2.4).

    Fails closed (`LightningCapabilityError`) if `htlc_expiries` is empty or contains non-positive heights.
    """
    if not htlc_expiries:
        raise LightningCapabilityError("cannot compute H_force without observed accepted HTLC expiries")
    for h in htlc_expiries:
        if isinstance(h, bool) or not isinstance(h, int) or h <= 0:
            raise LightningCapabilityError(f"invalid HTLC expiry height: {h!r}")
    if isinstance(delta_node, bool) or not isinstance(delta_node, int) or delta_node < 0:
        raise LightningError("delta_node must be a non-negative integer")
    if isinstance(delta_safety, bool) or not isinstance(delta_safety, int) or delta_safety < 0:
        raise LightningError("delta_safety must be a non-negative integer")
    return min(htlc_expiries) - delta_node - delta_safety


def check_hold_invoice_action(
    snapshot: HoldInvoiceSnapshot,
    *,
    btc_height: int,
    now_ts: int,
    settlement_deadline: int,
    early_release: bool = False,
    cancel_requested: bool = False,
    delta_node: int = DEFAULT_DELTA_NODE,
    delta_safety: int = DEFAULT_DELTA_SAFETY,
    accepted_at: int | None = None,
    max_hold_duration_sec: int = MAX_HOLD_INVOICE_DURATION_SEC,
) -> HoldInvoiceDecision:
    """Evaluate hold-invoice coverage and CLTV force-settle boundary (`v07` §2.4).

    Invariants:
    - Coverage is strictly `0` until `state == 'ACCEPTED'` and `sum(htlc.amt_msat) == expected_msat`.
    - Rejects long hold locks (`settlement_deadline - accepted_at > max_hold_duration_sec`);
      never locks 6–24h invoices in Lightning channels.
    - Triggers `HoldInvoiceAction.SETTLE` whenever `btc_height >= H_force`,
      `now_ts >= settlement_deadline`, or `early_release` is signalled.
    - Triggers `HoldInvoiceAction.CANCEL` when `cancel_requested` (e.g., Ergo refund before settlement).
    """
    for h_name, h_val in (
        ("btc_height", btc_height),
        ("now_ts", now_ts),
        ("settlement_deadline", settlement_deadline),
    ):
        if isinstance(h_val, bool) or not isinstance(h_val, int) or h_val < 0:
            raise LightningError(f"{h_name} must be a non-negative integer")
    if isinstance(max_hold_duration_sec, bool) or not isinstance(max_hold_duration_sec, int) or max_hold_duration_sec <= 0:
        raise HoldInvoiceDurationError("max_hold_duration_sec must be a positive integer")
    if not isinstance(early_release, bool) or not isinstance(cancel_requested, bool):
        raise LightningError("early_release and cancel_requested must be booleans")
    if accepted_at is not None:
        if isinstance(accepted_at, bool) or not isinstance(accepted_at, int) or accepted_at < 0:
            raise LightningError("accepted_at must be a non-negative integer")
        if (settlement_deadline - accepted_at) > max_hold_duration_sec:
            raise HoldInvoiceDurationError(
                f"hold invoice lock duration {settlement_deadline - accepted_at}s exceeds "
                f"maximum safe LN channel hold duration {max_hold_duration_sec}s (never lock 6–24h)"
            )

    if snapshot.state in ("SETTLED", "CANCELLED"):
        return HoldInvoiceDecision(
            action=HoldInvoiceAction.ALREADY_FINAL,
            reason=f"invoice_already_{snapshot.state.lower()}",
            coverage_msat=0,
            force_settle_height=None,
            blocks_until_force_settle=None,
            seconds_until_deadline=None,
        )

    if snapshot.state == "OPEN":
        if cancel_requested:
            return HoldInvoiceDecision(
                action=HoldInvoiceAction.CANCEL,
                reason="cancel_requested_while_open",
                coverage_msat=0,
                force_settle_height=None,
                blocks_until_force_settle=None,
                seconds_until_deadline=settlement_deadline - now_ts,
            )
        return HoldInvoiceDecision(
            action=HoldInvoiceAction.WAIT,
            reason="invoice_open_zero_coverage",
            coverage_msat=0,
            force_settle_height=None,
            blocks_until_force_settle=None,
            seconds_until_deadline=settlement_deadline - now_ts,
        )

    # State == ACCEPTED: fail closed if accepted HTLC CLTV expiries are unavailable
    acc = snapshot.accepted_htlcs
    if not acc:
        raise LightningCapabilityError(
            "ACCEPTED hold invoice returned zero accepted HTLC entries; cannot compute H_force"
        )
    expiries = [h.expiry_height for h in acc]
    h_force = compute_force_settle_height(expiries, delta_node=delta_node, delta_safety=delta_safety)
    blocks_left = h_force - btc_height
    secs_left = settlement_deadline - now_ts
    coverage = snapshot.coverage_msat

    if cancel_requested:
        return HoldInvoiceDecision(
            action=HoldInvoiceAction.CANCEL,
            reason="cancel_requested",
            coverage_msat=coverage,
            force_settle_height=h_force,
            blocks_until_force_settle=blocks_left,
            seconds_until_deadline=secs_left,
        )

    if coverage == 0:
        # Partial or mismatched HTLC funding provides strictly zero coverage
        return HoldInvoiceDecision(
            action=HoldInvoiceAction.WAIT,
            reason="accepted_htlc_amount_mismatch_zero_coverage",
            coverage_msat=0,
            force_settle_height=h_force,
            blocks_until_force_settle=blocks_left,
            seconds_until_deadline=secs_left,
        )

    if early_release:
        return HoldInvoiceDecision(
            action=HoldInvoiceAction.SETTLE,
            reason="early_release",
            coverage_msat=coverage,
            force_settle_height=h_force,
            blocks_until_force_settle=blocks_left,
            seconds_until_deadline=secs_left,
        )

    if btc_height >= h_force:
        return HoldInvoiceDecision(
            action=HoldInvoiceAction.SETTLE,
            reason="btc_height_reached_force_settle_boundary",
            coverage_msat=coverage,
            force_settle_height=h_force,
            blocks_until_force_settle=blocks_left,
            seconds_until_deadline=secs_left,
        )

    if now_ts >= settlement_deadline:
        return HoldInvoiceDecision(
            action=HoldInvoiceAction.SETTLE,
            reason="settlement_deadline_reached",
            coverage_msat=coverage,
            force_settle_height=h_force,
            blocks_until_force_settle=blocks_left,
            seconds_until_deadline=secs_left,
        )

    return HoldInvoiceDecision(
        action=HoldInvoiceAction.WAIT,
        reason="accepted_within_safety_margin",
        coverage_msat=coverage,
        force_settle_height=h_force,
        blocks_until_force_settle=blocks_left,
        seconds_until_deadline=secs_left,
    )


# ---------------------------------------------------------------------------
# 3. Durable Persist-Before-Send Store & Crash-Safe LndRestAdapter
# ---------------------------------------------------------------------------


class PaymentState(str, Enum):
    IN_FLIGHT = "IN_FLIGHT"
    UNKNOWN = "UNKNOWN"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


@dataclass(frozen=True, slots=True)
class OutboundPaymentRecord:
    payment_hash: bytes
    amount_msat: int
    max_fee_msat: int
    payment_request: str
    state: PaymentState
    obligation_id: str | None
    preimage: bytes | None
    fee_msat: int | None
    failure_reason: str | None
    attempts: int
    created_at: int
    updated_at: int


@dataclass(frozen=True, slots=True)
class LndNodeCapabilities:
    identity_pubkey: str
    version: str
    block_height: int
    synced_to_chain: bool
    synced_to_graph: bool
    network: str
    has_list_accepted_htlcs: bool
    has_hold_invoices: bool


@dataclass(frozen=True, slots=True)
class ChannelBalanceSummary:
    channel_count: int
    active_channel_count: int
    local_balance_sats: int
    remote_balance_sats: int
    channels: tuple[dict[str, Any], ...]


_LN_STORE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ln_outbound_payments (
    payment_hash_hex TEXT PRIMARY KEY,
    amount_msat INTEGER NOT NULL CHECK(amount_msat > 0),
    max_fee_msat INTEGER NOT NULL CHECK(max_fee_msat >= 0),
    payment_request TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('IN_FLIGHT','UNKNOWN','SUCCEEDED','FAILED')),
    obligation_id TEXT,
    preimage_hex TEXT,
    fee_msat INTEGER CHECK(fee_msat IS NULL OR fee_msat >= 0),
    failure_reason TEXT,
    attempts INTEGER NOT NULL DEFAULT 1 CHECK(attempts >= 1),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_ln_outbound_obligation
    ON ln_outbound_payments(obligation_id, state);
"""


class LightningPaymentStore:
    """Durable SQLite WAL (`synchronous=FULL`) payment state store enforcing persist-before-send."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.executescript(_LN_STORE_SCHEMA_SQL)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> OutboundPaymentRecord:
        return OutboundPaymentRecord(
            payment_hash=bytes.fromhex(row["payment_hash_hex"]),
            amount_msat=int(row["amount_msat"]),
            max_fee_msat=int(row["max_fee_msat"]),
            payment_request=str(row["payment_request"]),
            state=PaymentState(row["state"]),
            obligation_id=row["obligation_id"],
            preimage=bytes.fromhex(row["preimage_hex"]) if row["preimage_hex"] else None,
            fee_msat=int(row["fee_msat"]) if row["fee_msat"] is not None else None,
            failure_reason=row["failure_reason"],
            attempts=int(row["attempts"]),
            created_at=int(row["created_at"]),
            updated_at=int(row["updated_at"]),
        )

    def get(self, payment_hash: bytes) -> OutboundPaymentRecord | None:
        ph_hex = _check_bytes32(payment_hash, "payment_hash").hex()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM ln_outbound_payments WHERE payment_hash_hex = ?", (ph_hex,)
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_by_obligation(self, obligation_id: str) -> list[OutboundPaymentRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ln_outbound_payments WHERE obligation_id = ? ORDER BY created_at ASC",
                (obligation_id,),
            ).fetchall()
            return [self._row_to_record(r) for r in rows]

    def recover_inflight_as_unknown(self, *, now_ts: int | None = None) -> list[bytes]:
        """Crash recovery: mark any orphaned `IN_FLIGHT` records as `UNKNOWN` (blocking blind retries)."""
        ts = _now_ts(now_ts)
        recovered: list[bytes] = []
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    "SELECT payment_hash_hex FROM ln_outbound_payments WHERE state = 'IN_FLIGHT'"
                ).fetchall()
                for row in rows:
                    ph_hex = row["payment_hash_hex"]
                    self._conn.execute(
                        """
                        UPDATE ln_outbound_payments
                        SET state = 'UNKNOWN',
                            failure_reason = COALESCE(failure_reason, 'crash_recovery_inflight_uncertain'),
                            updated_at = ?
                        WHERE payment_hash_hex = ?
                        """,
                        (ts, ph_hex),
                    )
                    recovered.append(bytes.fromhex(ph_hex))
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
        return recovered

    def persist_in_flight(
        self,
        payment_hash: bytes,
        amount_msat: int,
        max_fee_msat: int,
        payment_request: str,
        *,
        obligation_id: str | None = None,
        now_ts: int | None = None,
    ) -> OutboundPaymentRecord:
        """Atomically persist `(payment_hash, amount_msat, state='IN_FLIGHT')` BEFORE `/v2/router/send`.

        Raises `DoublePayPreventionError` if this `payment_hash` OR any payment for the same
        `obligation_id` is currently `IN_FLIGHT`, `UNKNOWN`, or already `SUCCEEDED`.
        """
        ph_hex = _check_bytes32(payment_hash, "payment_hash").hex()
        if isinstance(amount_msat, bool) or not isinstance(amount_msat, int) or amount_msat <= 0 or amount_msat > (1 << 63) - 1:
            raise LightningError("amount_msat must be a positive int64")
        if isinstance(max_fee_msat, bool) or not isinstance(max_fee_msat, int) or max_fee_msat < 0 or max_fee_msat > (1 << 63) - 1:
            raise LightningError("max_fee_msat must be a non-negative int64")
        ts = _now_ts(now_ts)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT * FROM ln_outbound_payments WHERE payment_hash_hex = ?", (ph_hex,)
                ).fetchone()
                if existing is not None:
                    st = PaymentState(existing["state"])
                    if st in (PaymentState.IN_FLIGHT, PaymentState.UNKNOWN):
                        raise DoublePayPreventionError(
                            f"payment {ph_hex[:16]} is in {st.value} state; blind retry is strictly "
                            "blocked until TrackPaymentV2 returns definitive SUCCEEDED or FAILED"
                        )
                    if st == PaymentState.SUCCEEDED:
                        raise DoublePayPreventionError(
                            f"payment {ph_hex[:16]} already SUCCEEDED; duplicate payment blocked"
                        )

                if obligation_id is not None:
                    ob_rows = self._conn.execute(
                        "SELECT payment_hash_hex, state FROM ln_outbound_payments WHERE obligation_id = ?",
                        (obligation_id,),
                    ).fetchall()
                    for obr in ob_rows:
                        obst = PaymentState(obr["state"])
                        if obst in (PaymentState.IN_FLIGHT, PaymentState.UNKNOWN, PaymentState.SUCCEEDED):
                            raise DoublePayPreventionError(
                                f"obligation {obligation_id!r} already has payment "
                                f"{obr['payment_hash_hex'][:16]} in {obst.value} state; replacement "
                                "payment strictly blocked until reconciled"
                            )

                if existing is not None:
                    # Previous attempt reached definitive FAILED; safe to retry
                    self._conn.execute(
                        """
                        UPDATE ln_outbound_payments
                        SET amount_msat = ?,
                            max_fee_msat = ?,
                            payment_request = ?,
                            state = 'IN_FLIGHT',
                            obligation_id = COALESCE(?, obligation_id),
                            preimage_hex = NULL,
                            fee_msat = NULL,
                            failure_reason = NULL,
                            attempts = attempts + 1,
                            updated_at = ?
                        WHERE payment_hash_hex = ?
                        """,
                        (amount_msat, max_fee_msat, payment_request, obligation_id, ts, ph_hex),
                    )
                else:
                    self._conn.execute(
                        """
                        INSERT INTO ln_outbound_payments (
                            payment_hash_hex, amount_msat, max_fee_msat, payment_request,
                            state, obligation_id, preimage_hex, fee_msat, failure_reason,
                            attempts, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, 'IN_FLIGHT', ?, NULL, NULL, NULL, 1, ?, ?)
                        """,
                        (ph_hex, amount_msat, max_fee_msat, payment_request, obligation_id, ts, ts),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            rec = self.get(payment_hash)
            assert rec is not None
            return rec

    def mark_unknown(
        self,
        payment_hash: bytes,
        *,
        reason: str = "transport_or_timeout_unknown",
        now_ts: int | None = None,
    ) -> OutboundPaymentRecord:
        ph_hex = _check_bytes32(payment_hash, "payment_hash").hex()
        ts = _now_ts(now_ts)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "SELECT state FROM ln_outbound_payments WHERE payment_hash_hex = ?", (ph_hex,)
                ).fetchone()
                if cur is None:
                    raise LightningError(f"payment {ph_hex[:16]} not found in store")
                if cur["state"] == PaymentState.SUCCEEDED.value:
                    raise LightningError(f"cannot downgrade SUCCEEDED payment {ph_hex[:16]} to UNKNOWN")
                self._conn.execute(
                    """
                    UPDATE ln_outbound_payments
                    SET state = 'UNKNOWN', failure_reason = ?, updated_at = ?
                    WHERE payment_hash_hex = ?
                    """,
                    (reason[:512], ts, ph_hex),
                )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            rec = self.get(payment_hash)
            assert rec is not None
            return rec

    def mark_succeeded(
        self,
        payment_hash: bytes,
        *,
        preimage: bytes,
        fee_msat: int = 0,
        now_ts: int | None = None,
    ) -> OutboundPaymentRecord:
        ph = _check_bytes32(payment_hash, "payment_hash")
        if not verify_preimage(preimage, ph):
            raise LightningError("refusing to mark payment SUCCEEDED: preimage does not match payment_hash")
        if isinstance(fee_msat, bool) or not isinstance(fee_msat, int) or fee_msat < 0 or fee_msat > (1 << 63) - 1:
            raise LightningError("fee_msat must be a non-negative int64")
        ts = _now_ts(now_ts)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "SELECT state FROM ln_outbound_payments WHERE payment_hash_hex = ?", (ph.hex(),)
                ).fetchone()
                if cur is None:
                    raise LightningError(f"payment {ph.hex()[:16]} not found in store")
                self._conn.execute(
                    """
                    UPDATE ln_outbound_payments
                    SET state = 'SUCCEEDED',
                        preimage_hex = ?,
                        fee_msat = ?,
                        failure_reason = NULL,
                        updated_at = ?
                    WHERE payment_hash_hex = ?
                    """,
                    (bytes(preimage).hex(), int(fee_msat), ts, ph.hex()),
                )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            rec = self.get(ph)
            assert rec is not None
            return rec

    def mark_failed(
        self,
        payment_hash: bytes,
        *,
        failure_reason: str = "FAILURE_REASON_NONE",
        now_ts: int | None = None,
    ) -> OutboundPaymentRecord:
        ph_hex = _check_bytes32(payment_hash, "payment_hash").hex()
        ts = _now_ts(now_ts)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "SELECT state FROM ln_outbound_payments WHERE payment_hash_hex = ?", (ph_hex,)
                ).fetchone()
                if cur is None:
                    raise LightningError(f"payment {ph_hex[:16]} not found in store")
                if cur["state"] == PaymentState.SUCCEEDED.value:
                    raise LightningError(f"cannot mark SUCCEEDED payment {ph_hex[:16]} as FAILED")
                self._conn.execute(
                    """
                    UPDATE ln_outbound_payments
                    SET state = 'FAILED',
                        failure_reason = ?,
                        updated_at = ?
                    WHERE payment_hash_hex = ?
                    """,
                    (failure_reason[:512], ts, ph_hex),
                )
                self._conn.execute("COMMIT")
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            rec = self.get(payment_hash)
            assert rec is not None
            return rec


class LndRestAdapter:
    """Crash-safe LND REST adapter enforcing `list_accepted_htlcs`, persist-before-send, and CLTV safety."""

    def __init__(
        self,
        base_url: str,
        *,
        macaroon_hex: str | None = None,
        state_db_path: str | Path = ":memory:",
        ledger: ValunLedger | None = None,
        timeout_sec: float = 10.0,
        ssl_context: ssl.SSLContext | None = None,
        max_hold_duration_sec: int = MAX_HOLD_INVOICE_DURATION_SEC,
        allow_mainnet: bool = False,
    ) -> None:
        if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
            raise LightningError("base_url must start with http:// or https://")
        self.base_url = base_url.rstrip("/")
        self._macaroon_hex = macaroon_hex
        self.store = LightningPaymentStore(state_db_path)
        self.ledger = ledger
        self.timeout_sec = float(timeout_sec)
        self._ssl_context = ssl_context
        self.max_hold_duration_sec = int(max_hold_duration_sec)
        self.allow_mainnet = bool(allow_mainnet)
        self._capabilities: LndNodeCapabilities | None = None
        # Crash recovery on startup: any orphaned IN_FLIGHT becomes UNKNOWN (blocking blind retries)
        self.store.recover_inflight_as_unknown()

    def close(self) -> None:
        self.store.close()

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self._macaroon_hex:
            headers["Grpc-Metadata-macaroon"] = self._macaroon_hex
        return headers

    def _parse_lnd_json_response(self, raw_body: bytes) -> dict[str, Any]:
        text = raw_body.decode("utf-8").strip()
        if not text:
            return {}
        # LND grpc-gateway streaming endpoints may emit newline-delimited JSON objects
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            if not lines:
                return {}
            parsed = json.loads(lines[-1])
        if not isinstance(parsed, dict):
            raise LndRpcError(f"unexpected non-object JSON from LND: {type(parsed).__name__}")
        if "error" in parsed and parsed["error"]:
            err_obj = parsed["error"]
            msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
            raise LndRpcError(f"LND stream error: {msg}", body=text)
        if "result" in parsed and isinstance(parsed["result"], dict):
            return parsed["result"]
        return parsed

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=body_bytes, headers=self._headers(), method=method)
        try:
            with urllib.request.urlopen(
                req,
                timeout=self.timeout_sec if timeout is None else timeout,
                context=self._ssl_context,
            ) as resp:
                raw = resp.read()
                return self._parse_lnd_json_response(raw)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            raise LndRpcError(
                f"LND HTTP {exc.code} on {method} {path}: {err_body}",
                status_code=exc.code,
                body=err_body,
            ) from exc

    # --- Node info & Fail-Closed Capability Gate ---

    def get_info(self) -> dict[str, Any]:
        """GET `/v1/getinfo`."""
        return self._request("GET", "/v1/getinfo")

    def probe_capabilities(self) -> LndNodeCapabilities:
        """Probe `/v1/getinfo` and fail-closed determine `has_list_accepted_htlcs`."""
        info = self.get_info()
        chains = info.get("chains") or []
        network = "unknown"
        if isinstance(chains, list) and chains:
            first = chains[0]
            if isinstance(first, dict) and first.get("network"):
                network = str(first["network"]).lower()
        elif info.get("network"):
            network = str(info["network"]).lower()

        # Fail-closed capability inspection: defaults to False if absent!
        caps_obj = info.get("capabilities") if isinstance(info.get("capabilities"), dict) else {}
        if "has_list_accepted_htlcs" in info:
            has_list_htlcs = bool(info["has_list_accepted_htlcs"])
        elif "list_accepted_htlcs" in caps_obj:
            has_list_htlcs = bool(caps_obj["list_accepted_htlcs"])
        else:
            has_list_htlcs = False

        if "has_hold_invoices" in info:
            has_hold = bool(info["has_hold_invoices"])
        elif "hold_invoices" in caps_obj:
            has_hold = bool(caps_obj["hold_invoices"])
        else:
            has_hold = has_list_htlcs

        caps = LndNodeCapabilities(
            identity_pubkey=str(info.get("identity_pubkey", "")),
            version=str(info.get("version", "")),
            block_height=int(info.get("block_height", 0)),
            synced_to_chain=bool(info.get("synced_to_chain", False)),
            synced_to_graph=bool(info.get("synced_to_graph", False)),
            network=network,
            has_list_accepted_htlcs=has_list_htlcs,
            has_hold_invoices=has_hold,
        )
        self._capabilities = caps
        return caps

    def require_list_accepted_htlcs(self) -> LndNodeCapabilities:
        """Fail-closed gate: raises `LightningCapabilityError` if `has_list_accepted_htlcs` is False."""
        caps = self._capabilities if self._capabilities is not None else self.probe_capabilities()
        if not caps.has_list_accepted_htlcs:
            raise LightningCapabilityError(
                "LND node lacks required `list_accepted_htlcs` capability (cannot inspect actual "
                "accepted HTLC CLTV expiries); hold invoices and reverse swaps are strictly refused"
            )
        return caps

    def _guard_mainnet(self) -> None:
        if not self.allow_mainnet:
            caps = self._capabilities
            if caps is not None and caps.network == "mainnet":
                raise LightningError(
                    "refusing live mainnet LND spend/broadcast without explicit allow_mainnet=True",
                    error_code="E_MAINNET_BLOCKED",
                )

    def list_channels(self) -> ChannelBalanceSummary:
        """GET `/v1/channels`."""
        data = self._request("GET", "/v1/channels")
        raw_channels = data.get("channels") or []
        channels = tuple(ch for ch in raw_channels if isinstance(ch, dict))
        active = [ch for ch in channels if bool(ch.get("active", False))]
        local_bal = sum(int(ch.get("local_balance", 0)) for ch in active)
        remote_bal = sum(int(ch.get("remote_balance", 0)) for ch in active)
        return ChannelBalanceSummary(
            channel_count=len(channels),
            active_channel_count=len(active),
            local_balance_sats=local_bal,
            remote_balance_sats=remote_bal,
            channels=channels,
        )

    # --- Hold Invoices (`/v2/invoices/hodl`, `/lookup`, `/settle`, `/cancel`) ---

    def add_hold_invoice(
        self,
        payment_hash: bytes,
        *,
        amount_msat: int,
        description_hash: bytes | None = None,
        memo: str = "",
        expiry_sec: int = 1800,
        cltv_expiry: int = 80,
    ) -> HoldInvoiceSnapshot:
        """Create a hold invoice via `POST /v2/invoices/hodl` (enforces capability + duration gates)."""
        self.require_list_accepted_htlcs()
        self._guard_mainnet()
        ph = _check_bytes32(payment_hash, "payment_hash")
        if isinstance(amount_msat, bool) or not isinstance(amount_msat, int) or amount_msat <= 0:
            raise LightningError("hold invoice amount_msat must be a positive integer")
        if isinstance(expiry_sec, bool) or not isinstance(expiry_sec, int) or expiry_sec <= 0:
            raise HoldInvoiceDurationError("expiry_sec must be a positive integer")
        if expiry_sec > self.max_hold_duration_sec:
            raise HoldInvoiceDurationError(
                f"hold invoice expiry {expiry_sec}s exceeds max_hold_duration_sec="
                f"{self.max_hold_duration_sec}s (never lock 6–24h invoices in LN channels)"
            )
        if isinstance(cltv_expiry, bool) or not isinstance(cltv_expiry, int) or cltv_expiry < 18:
            raise LightningError("cltv_expiry must be an integer >= 18")

        body: dict[str, Any] = {
            "hash": base64.b64encode(ph).decode("ascii"),
            "value_msat": str(amount_msat),
            "value": str(amount_msat // 1000),
            "expiry": str(expiry_sec),
            "cltv_expiry": str(cltv_expiry),
            "memo": memo,
        }
        if description_hash is not None:
            dh = _check_bytes32(description_hash, "description_hash")
            body["description_hash"] = base64.b64encode(dh).decode("ascii")

        resp = self._request("POST", "/v2/invoices/hodl", body)
        pay_req = str(resp.get("payment_request", ""))
        expiry_ts = int(resp.get("expiry_ts", _now_ts() + expiry_sec))
        return HoldInvoiceSnapshot(
            payment_hash=ph,
            state="OPEN",
            expected_msat=amount_msat,
            htlcs=(),
            expiry_ts=expiry_ts,
            payment_request=pay_req,
        )

    def lookup_hold_invoice(
        self,
        payment_hash: bytes,
        *,
        expected_msat: int | None = None,
    ) -> HoldInvoiceSnapshot:
        """Inspect hold invoice via `GET /v2/invoices/lookup?payment_hash=<hex>` (fail-closed HTLCs)."""
        self.require_list_accepted_htlcs()
        ph = _check_bytes32(payment_hash, "payment_hash")
        qs = urllib.parse.urlencode({"payment_hash": ph.hex()})
        resp = self._request("GET", f"/v2/invoices/lookup?{qs}")

        state = _normalize_invoice_state(resp.get("state", "OPEN"))
        resp_val_msat = resp.get("value_msat")
        if resp_val_msat is not None and int(resp_val_msat) > 0:
            inv_expected_msat = int(resp_val_msat)
        elif resp.get("value") is not None and int(resp["value"]) > 0:
            inv_expected_msat = int(resp["value"]) * 1000
        elif expected_msat is not None:
            inv_expected_msat = expected_msat
        else:
            raise LightningError("lookup_hold_invoice response missing invoice value_msat")

        target_msat = expected_msat if expected_msat is not None else inv_expected_msat
        raw_htlcs = resp.get("htlcs")
        parsed_htlcs: list[AcceptedHtlc] = []
        if raw_htlcs is not None:
            if not isinstance(raw_htlcs, list):
                raise LightningCapabilityError("LND lookup returned non-list htlcs field")
            for idx, h in enumerate(raw_htlcs):
                if not isinstance(h, dict):
                    raise LightningCapabilityError("malformed HTLC entry in LND lookup response")
                h_state = _normalize_invoice_state(h.get("state", "ACCEPTED"))
                if h_state == "ACCEPTED" and (
                    "expiry_height" not in h or h["expiry_height"] is None or int(h["expiry_height"]) <= 0
                ):
                    raise LightningCapabilityError(
                        "ACCEPTED HTLC entry missing positive `expiry_height`; failing closed"
                    )
                parsed_htlcs.append(
                    AcceptedHtlc(
                        chan_id=str(h.get("chan_id", "")),
                        htlc_index=int(h.get("htlc_index", idx)),
                        amt_msat=int(h["amt_msat"]),
                        accept_height=int(h.get("accept_height", 0)),
                        expiry_height=int(h.get("expiry_height", 0)),
                        state=h_state,
                    )
                )
        elif state == "ACCEPTED":
            raise LightningCapabilityError(
                "LND lookup returned ACCEPTED hold invoice without `htlcs` array; failing closed"
            )

        creation_date = int(resp.get("creation_date", 0))
        expiry_s = int(resp.get("expiry", DEFAULT_BOLT11_EXPIRY_SEC))
        expiry_ts = int(resp.get("expiry_ts", creation_date + expiry_s if creation_date else 0))
        settled_at_raw = resp.get("settle_date")
        settled_at = int(settled_at_raw) if settled_at_raw not in (None, "", 0, "0") else None

        return HoldInvoiceSnapshot(
            payment_hash=ph,
            state=state,
            expected_msat=target_msat,
            htlcs=tuple(parsed_htlcs),
            expiry_ts=expiry_ts,
            payment_request=str(resp.get("payment_request", "")),
            settled_at=settled_at,
        )

    def settle_invoice(
        self,
        preimage: bytes,
        *,
        expected_payment_hash: bytes | None = None,
    ) -> dict[str, Any]:
        """Settle a hold invoice via `POST /v2/invoices/settle`."""
        self._guard_mainnet()
        pre = _check_bytes32(preimage, "preimage")
        if expected_payment_hash is not None and not verify_preimage(pre, expected_payment_hash):
            raise LightningError("preimage does not match expected_payment_hash; refusing SettleInvoice")
        return self._request(
            "POST",
            "/v2/invoices/settle",
            {"preimage": base64.b64encode(pre).decode("ascii")},
        )

    def cancel_invoice(self, payment_hash: bytes) -> dict[str, Any]:
        """Cancel a hold invoice via `POST /v2/invoices/cancel`."""
        ph = _check_bytes32(payment_hash, "payment_hash")
        return self._request(
            "POST",
            "/v2/invoices/cancel",
            {"payment_hash": base64.b64encode(ph).decode("ascii")},
        )

    def process_hold_invoice(
        self,
        payment_hash: bytes,
        *,
        preimage: bytes | None,
        btc_height: int,
        now_ts: int,
        settlement_deadline: int,
        expected_msat: int | None = None,
        early_release: bool = False,
        cancel_requested: bool = False,
        delta_node: int = DEFAULT_DELTA_NODE,
        delta_safety: int = DEFAULT_DELTA_SAFETY,
        accepted_at: int | None = None,
    ) -> tuple[HoldInvoiceDecision, HoldInvoiceSnapshot]:
        """Inspect hold invoice, evaluate CLTV boundary, and auto-settle or cancel when triggered."""
        snap = self.lookup_hold_invoice(payment_hash, expected_msat=expected_msat)
        decision = check_hold_invoice_action(
            snap,
            btc_height=btc_height,
            now_ts=now_ts,
            settlement_deadline=settlement_deadline,
            early_release=early_release,
            cancel_requested=cancel_requested,
            delta_node=delta_node,
            delta_safety=delta_safety,
            accepted_at=accepted_at,
            max_hold_duration_sec=self.max_hold_duration_sec,
        )
        if decision.action == HoldInvoiceAction.SETTLE:
            if preimage is None:
                raise LightningError("SETTLE triggered on hold invoice but preimage was not supplied")
            self.settle_invoice(preimage, expected_payment_hash=payment_hash)
            snap = self.lookup_hold_invoice(payment_hash, expected_msat=snap.expected_msat)
        elif decision.action == HoldInvoiceAction.CANCEL:
            self.cancel_invoice(payment_hash)
            snap = self.lookup_hold_invoice(payment_hash, expected_msat=snap.expected_msat)
        return decision, snap

    # --- Outbound Payments (`/v2/router/send`, `/v2/router/track/{hash}`) ---

    def _sync_ledger_settlement_init(
        self,
        *,
        payment_hash: bytes,
        obligation_id: str | None,
        amount_msat: int,
        max_fee_msat: int,
        attempt: int,
        now_ts: int,
    ) -> str | None:
        if self.ledger is None or obligation_id is None:
            return None
        self.ledger.check_settlement_retry_allowed(obligation_id)
        settlement_id = f"ln:{payment_hash.hex()[:24]}:{attempt}:{now_ts}"
        amount_sats = max(1, (amount_msat + 999) // 1000)
        max_fee_sats = (max_fee_msat + 999) // 1000
        self.ledger.record_settlement(
            settlement_id=settlement_id,
            obligation_id=obligation_id,
            rail="LIGHTNING",
            payment_request_id=payment_hash.hex(),
            asset_id=BTC_SATS_ASSET_ID,
            amount_atoms=amount_sats,
            max_fee_atoms=max_fee_sats,
            state="INITIATED",
            now_ts=now_ts,
        )
        return settlement_id

    def _sync_ledger_settlement_state(
        self,
        *,
        payment_hash: bytes,
        new_state: str,
        actual_fee_msat: int | None = None,
        external_ref: str | None = None,
        now_ts: int,
    ) -> None:
        if self.ledger is None:
            return
        with self.ledger._lock:
            row = self.ledger._conn.execute(
                """
                SELECT settlement_id FROM settlements
                WHERE rail = 'LIGHTNING' AND payment_request_id = ?
                ORDER BY rowid DESC LIMIT 1
                """,
                (payment_hash.hex(),),
            ).fetchone()
        if row is not None:
            fee_sats = None if actual_fee_msat is None else (actual_fee_msat + 999) // 1000
            self.ledger.update_settlement_state(
                row["settlement_id"],
                new_state,
                actual_fee_atoms=fee_sats,
                external_ref=external_ref,
                now_ts=now_ts,
            )

    def send_payment(
        self,
        invoice: Bolt11Invoice | str,
        *,
        max_fee_msat: int,
        timeout_seconds: int = 30,
        obligation_id: str | None = None,
        now_ts: int | None = None,
        expected_amount_sats: int | None = None,
        expected_description_hash: bytes | None = None,
        min_remaining_sec: int = DEFAULT_MIN_REMAINING_SEC,
        expected_network: str | None = None,
    ) -> OutboundPaymentRecord:
        """Persist-Before-Send outbound Lightning payment via `POST /v2/router/send`.

        1. Strictly validates BOLT11 (zero-amount and MPP/AMP/keysend always rejected; full V07 check
           when `expected_amount_sats` and `expected_description_hash` are given).
        2. Persists `(payment_hash, amount_msat, state='IN_FLIGHT')` to SQLite WAL BEFORE network I/O.
           If already `IN_FLIGHT`, `UNKNOWN`, or `SUCCEEDED` (by `payment_hash` OR `obligation_id`),
           raises `DoublePayPreventionError`.
        3. Invokes `POST /v2/router/send` with `max_parts=1` (MPP disabled).
        4. Any timeout, connection reset, crash, 5xx, or ambiguous result transitions state to
           `UNKNOWN` and raises `PaymentOutcomeUnknownError`, blocking all retries until
           `track_payment` returns definitive `SUCCEEDED` or `FAILED`.
        """
        self._guard_mainnet()
        ts = _now_ts(now_ts)

        if expected_amount_sats is not None and expected_description_hash is not None:
            parsed = validate_valun_bolt11(
                invoice,
                expected_amount_sats=expected_amount_sats,
                expected_description_hash=expected_description_hash,
                now_ts=ts,
                min_remaining_sec=min_remaining_sec,
                expected_network=expected_network,
            )
        else:
            parsed = parse_bolt11(invoice, allow_zero_amount=False) if isinstance(invoice, str) else invoice
            if parsed.amount_msat is None or parsed.amount_msat <= 0:
                raise Bolt11ValidationError("zero-amount BOLT11 invoices are strictly forbidden")
            if parsed.forbidden_features_present:
                raise Bolt11ValidationError("BOLT11 invoice carries forbidden MPP/AMP/keysend feature bits")
            if expected_network is not None and parsed.network != expected_network:
                raise Bolt11ValidationError(
                    f"BOLT11 network mismatch: expected {expected_network!r}, got {parsed.network!r}"
                )

        assert parsed.amount_msat is not None

        # Step 1: Persist IN_FLIGHT BEFORE touching network (Double-Pay Immunity)
        inflight_rec = self.store.persist_in_flight(
            parsed.payment_hash,
            parsed.amount_msat,
            max_fee_msat,
            parsed.raw,
            obligation_id=obligation_id,
            now_ts=ts,
        )
        self._sync_ledger_settlement_init(
            payment_hash=parsed.payment_hash,
            obligation_id=obligation_id,
            amount_msat=parsed.amount_msat,
            max_fee_msat=max_fee_msat,
            attempt=inflight_rec.attempts,
            now_ts=ts,
        )

        # Step 2: Execute `/v2/router/send` with single-path enforcement (`max_parts: 1`)
        payload = {
            "payment_request": parsed.raw,
            "timeout_seconds": int(timeout_seconds),
            "fee_limit_msat": str(max_fee_msat),
            "no_inflight_updates": True,
            "allow_self_payment": False,
            "max_parts": 1,
        }
        try:
            resp = self._request("POST", "/v2/router/send", payload, timeout=max(self.timeout_sec, timeout_seconds + 5))
        except (
            urllib.error.URLError,
            TimeoutError,
            socket.timeout,
            OSError,
            http.client.HTTPException,
            json.JSONDecodeError,
            LndRpcError,
        ) as exc:
            # Timeout / crash / 5xx / transport drop -> transition to UNKNOWN (never blind-retry!)
            self.store.mark_unknown(parsed.payment_hash, reason=f"send_ambiguous: {exc}", now_ts=ts)
            self._sync_ledger_settlement_state(
                payment_hash=parsed.payment_hash,
                new_state="UNKNOWN",
                now_ts=ts,
            )
            raise PaymentOutcomeUnknownError(
                f"payment {parsed.payment_hash.hex()[:16]} outcome UNKNOWN after send error ({exc}); "
                "must reconcile via track_payment before any retry",
                payment_hash=parsed.payment_hash,
            ) from exc

        return self._reconcile_payment_response(parsed.payment_hash, resp, now_ts=ts)

    def _reconcile_payment_response(
        self,
        payment_hash: bytes,
        resp: dict[str, Any],
        *,
        now_ts: int,
    ) -> OutboundPaymentRecord:
        status = str(resp.get("status", "UNKNOWN")).strip().upper()
        if status == "SUCCEEDED":
            raw_preimage = resp.get("payment_preimage", "")
            try:
                preimage = _decode_lnd_bytes(raw_preimage, expected_len=32)
            except LightningError as exc:
                self.store.mark_unknown(payment_hash, reason=f"invalid_preimage_format: {exc}", now_ts=now_ts)
                self._sync_ledger_settlement_state(payment_hash=payment_hash, new_state="UNKNOWN", now_ts=now_ts)
                raise PaymentOutcomeUnknownError(
                    f"LND reported SUCCEEDED without valid 32B preimage: {exc}", payment_hash=payment_hash
                ) from exc
            if not verify_preimage(preimage, payment_hash):
                self.store.mark_unknown(payment_hash, reason="forged_or_mismatched_preimage", now_ts=now_ts)
                self._sync_ledger_settlement_state(payment_hash=payment_hash, new_state="UNKNOWN", now_ts=now_ts)
                raise PaymentOutcomeUnknownError(
                    "LND reported SUCCEEDED with preimage failing SHA256(preimage) == payment_hash",
                    payment_hash=payment_hash,
                )
            fee_msat = int(resp.get("fee_msat", int(resp.get("fee_sat", 0)) * 1000))
            if fee_msat < 0 or fee_msat > (1 << 63) - 1:
                self.store.mark_unknown(payment_hash, reason=f"invalid_fee_msat:{fee_msat}", now_ts=now_ts)
                self._sync_ledger_settlement_state(payment_hash=payment_hash, new_state="UNKNOWN", now_ts=now_ts)
                raise PaymentOutcomeUnknownError(
                    f"LND reported invalid fee_msat={fee_msat}; failing closed to UNKNOWN",
                    payment_hash=payment_hash,
                )
            rec = self.store.mark_succeeded(payment_hash, preimage=preimage, fee_msat=fee_msat, now_ts=now_ts)
            self._sync_ledger_settlement_state(
                payment_hash=payment_hash,
                new_state="CONFIRMED",
                actual_fee_msat=fee_msat,
                external_ref=preimage.hex(),
                now_ts=now_ts,
            )
            return rec

        if status == "FAILED":
            reason = str(resp.get("failure_reason", "FAILURE_REASON_ERROR"))
            rec = self.store.mark_failed(payment_hash, failure_reason=reason, now_ts=now_ts)
            self._sync_ledger_settlement_state(payment_hash=payment_hash, new_state="FAILED", now_ts=now_ts)
            return rec

        # IN_FLIGHT / UNKNOWN / anything non-definitive keeps payment in UNKNOWN
        self.store.mark_unknown(payment_hash, reason=f"non_definitive_status:{status}", now_ts=now_ts)
        self._sync_ledger_settlement_state(payment_hash=payment_hash, new_state="UNKNOWN", now_ts=now_ts)
        raise PaymentOutcomeUnknownError(
            f"payment {payment_hash.hex()[:16]} returned non-definitive status {status}; "
            "retry remains blocked until TrackPaymentV2 returns SUCCEEDED or FAILED",
            payment_hash=payment_hash,
        )

    def track_payment(
        self,
        payment_hash: bytes,
        *,
        now_ts: int | None = None,
    ) -> OutboundPaymentRecord:
        """Reconcile an `IN_FLIGHT` or `UNKNOWN` payment via `GET /v2/router/track/{hash}`."""
        ph = _check_bytes32(payment_hash, "payment_hash")
        ts = _now_ts(now_ts)
        existing = self.store.get(ph)
        if existing is None:
            raise LightningError(f"cannot track unknown payment_hash {ph.hex()[:16]} not in local store")

        try:
            resp = self._request("GET", f"/v2/router/track/{ph.hex()}")
        except (
            urllib.error.URLError,
            TimeoutError,
            socket.timeout,
            OSError,
            http.client.HTTPException,
            json.JSONDecodeError,
            LndRpcError,
        ) as exc:
            self.store.mark_unknown(ph, reason=f"track_error:{exc}", now_ts=ts)
            raise PaymentOutcomeUnknownError(
                f"track_payment for {ph.hex()[:16]} failed ({exc}); payment remains UNKNOWN",
                payment_hash=ph,
            ) from exc

        return self._reconcile_payment_response(ph, resp, now_ts=ts)


# ---------------------------------------------------------------------------
# 4. V06 Atomic Ergo-HTLC <-> Lightning Submarine Swap Engine
# ---------------------------------------------------------------------------


def verify_forward_timelocks(
    q_e_001_sec: int,
    q_b_999_sec: int,
    f_e_sec: int,
    grace_sec: int = DEFAULT_TIMELOCK_GRACE_SEC,
) -> bool:
    """V06 Forward (`ERG -> LN`) quantile timelock safety predicate:

    `Q_E(0.001, E) > Q_B(0.999, B) + F_E + G` (strictly greater).
    """
    for name, val in (
        ("q_e_001_sec", q_e_001_sec),
        ("q_b_999_sec", q_b_999_sec),
        ("f_e_sec", f_e_sec),
        ("grace_sec", grace_sec),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise SwapTimelockError(f"{name} must be a non-negative integer, got {val!r}")
    if q_e_001_sec == 0:
        return False
    return q_e_001_sec > (q_b_999_sec + f_e_sec + grace_sec)


def verify_reverse_timelocks(
    q_b_001_sec: int,
    q_e_999_sec: int,
    q_e_001_sec: int,
    f_b_sec: int,
    f_e_sec: int,
    grace_sec: int = DEFAULT_TIMELOCK_GRACE_SEC,
) -> bool:
    """V06 Reverse (`LN -> ERG` via Hold Invoice) quantile timelock safety predicate:

    `Q_B(0.001, B - D_H) > Q_E(0.999, E) + F_B + G`  AND  `Q_E(0.001, E) > F_E + G`.
    """
    for name, val in (
        ("q_b_001_sec", q_b_001_sec),
        ("q_e_999_sec", q_e_999_sec),
        ("q_e_001_sec", q_e_001_sec),
        ("f_b_sec", f_b_sec),
        ("f_e_sec", f_e_sec),
        ("grace_sec", grace_sec),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise SwapTimelockError(f"{name} must be a non-negative integer, got {val!r}")
    if q_b_001_sec == 0 or q_e_001_sec == 0:
        return False
    return (q_b_001_sec > (q_e_999_sec + f_b_sec + grace_sec)) and (
        q_e_001_sec > (f_e_sec + grace_sec)
    )


class SwapDirection(str, Enum):
    FORWARD = "FORWARD"  # ERG -> LN
    REVERSE = "REVERSE"  # LN -> ERG (Hold Invoice)


class SwapState(str, Enum):
    QUOTED = "QUOTED"
    ACCEPTED = "ACCEPTED"
    LN_HOLD_ACCEPTED = "LN_HOLD_ACCEPTED"
    ERGO_HTLC_LOCKED = "ERGO_HTLC_LOCKED"
    LN_PAYING = "LN_PAYING"
    LN_PAID = "LN_PAID"
    COMPLETED = "COMPLETED"
    REFUNDED = "REFUNDED"
    CANCELLED = "CANCELLED"


@dataclass(frozen=True, slots=True)
class ErgoFeeInputs:
    """Independent ERG fee inputs required for all Ergo HTLC claim/refund/lock txs (forbids Babel Fees)."""

    erg_box_ids: tuple[str, ...]
    fee_nanoerg: int
    uses_babel_fees: bool = False

    def validate(self) -> None:
        if self.uses_babel_fees:
            raise BabelFeeForbiddenError(
                "Babel Fees are strictly forbidden for Ergo HTLC claim/refund recovery; "
                "independent native ERG fee inputs are mandatory"
            )
        if not self.erg_box_ids:
            raise BabelFeeForbiddenError("at least one independent ERG fee input box_id is required")
        for box_id in self.erg_box_ids:
            try:
                _check_hex32(box_id, "erg_box_id")
            except LightningError as exc:
                raise BabelFeeForbiddenError(f"invalid ERG fee input box_id: {exc}") from exc
        if (
            isinstance(self.fee_nanoerg, bool)
            or not isinstance(self.fee_nanoerg, int)
            or self.fee_nanoerg < MIN_ERGO_TX_FEE_NANOERG
        ):
            raise BabelFeeForbiddenError(
                f"independent ERG fee {self.fee_nanoerg} nanoERG below minimum {MIN_ERGO_TX_FEE_NANOERG}"
            )


@dataclass(frozen=True, slots=True)
class CreditorDischargeAgreement:
    """Creditor-signed irrevocable `preimage == discharge` agreement required for direct-to-creditor swaps."""

    swap_id: bytes
    obligation_id: str
    payment_hash: bytes
    debtor_pubkey: bytes
    creditor_pubkey: bytes
    amount_sats: int
    irrevocable: bool = True
    creditor_signature: bytes = b""

    def __post_init__(self) -> None:
        _check_bytes32(self.swap_id, "swap_id")
        if not isinstance(self.obligation_id, str) or not self.obligation_id:
            raise DirectToCreditorBlockedError("obligation_id must be non-empty")
        _check_bytes32(self.payment_hash, "payment_hash")
        validate_pubkey(self.debtor_pubkey)
        validate_pubkey(self.creditor_pubkey)
        check_atomic_u64(self.amount_sats, allow_zero=False, name="amount_sats")
        if not isinstance(self.irrevocable, bool):
            raise DirectToCreditorBlockedError("irrevocable must be a boolean")

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/v06/preimage-discharge/1",
            {
                0: 1,
                1: self.swap_id,
                2: self.obligation_id,
                3: self.payment_hash,
                4: self.debtor_pubkey,
                5: self.creditor_pubkey,
                6: self.amount_sats,
                7: self.irrevocable,
            },
        )

    def sign(self, creditor_keypair: KeyPair) -> CreditorDischargeAgreement:
        if creditor_keypair.pubkey != self.creditor_pubkey:
            raise DirectToCreditorBlockedError("creditor_keypair does not match creditor_pubkey")
        sig = creditor_keypair.sign(self.signing_digest())
        return CreditorDischargeAgreement(
            swap_id=self.swap_id,
            obligation_id=self.obligation_id,
            payment_hash=self.payment_hash,
            debtor_pubkey=self.debtor_pubkey,
            creditor_pubkey=self.creditor_pubkey,
            amount_sats=self.amount_sats,
            irrevocable=self.irrevocable,
            creditor_signature=sig,
        )

    def verify(self) -> bool:
        if not self.irrevocable:
            return False
        return schnorr_verify(self.creditor_signature, self.signing_digest(), self.creditor_pubkey)


@dataclass(frozen=True, slots=True)
class IntentV1:
    """Signed V06 submarine swap request (`IntentV1`)."""

    direction: SwapDirection
    requester_pubkey: bytes
    erg_amount_nanoerg: int
    btc_amount_sats: int
    payment_hash: bytes
    created_at: int
    nonce: int = 0
    requester_signature: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.direction, SwapDirection):
            raise SwapQuoteError(f"invalid SwapDirection: {self.direction!r}")
        validate_pubkey(self.requester_pubkey)
        check_atomic_u64(self.erg_amount_nanoerg, allow_zero=False, name="erg_amount_nanoerg")
        check_atomic_u64(self.btc_amount_sats, allow_zero=False, name="btc_amount_sats")
        _check_bytes32(self.payment_hash, "payment_hash")
        check_atomic_u64(self.created_at, allow_zero=True, name="created_at")
        check_atomic_u64(self.nonce, allow_zero=True, name="nonce")

    def canonical_cbor_map(self) -> dict[int, Any]:
        return {
            0: 1,
            1: self.direction.value,
            2: self.requester_pubkey,
            3: self.erg_amount_nanoerg,
            4: self.btc_amount_sats,
            5: self.payment_hash,
            6: self.created_at,
            7: self.nonce,
        }

    def intent_id(self) -> bytes:
        return domain_hash_cbor("valun/v06/intent/1", self.canonical_cbor_map())

    def sign(self, requester_keypair: KeyPair) -> IntentV1:
        if requester_keypair.pubkey != self.requester_pubkey:
            raise SwapQuoteError("requester_keypair does not match requester_pubkey")
        sig = requester_keypair.sign(self.intent_id())
        return IntentV1(
            direction=self.direction,
            requester_pubkey=self.requester_pubkey,
            erg_amount_nanoerg=self.erg_amount_nanoerg,
            btc_amount_sats=self.btc_amount_sats,
            payment_hash=self.payment_hash,
            created_at=self.created_at,
            nonce=self.nonce,
            requester_signature=sig,
        )

    def verify_signature(self) -> bool:
        return schnorr_verify(self.requester_signature, self.intent_id(), self.requester_pubkey)


@dataclass(frozen=True, slots=True)
class SwapQuote:
    """Signed V06 submarine swap quote (`QuoteV1`, 30s accept TTL, 120s fund TTL)."""

    intent_id: bytes
    direction: SwapDirection
    provider_pubkey: bytes
    user_pubkey: bytes
    erg_amount_nanoerg: int
    btc_amount_sats: int
    fee_sats: int
    payment_hash: bytes
    ergo_timeout_blocks: int
    btc_timeout_blocks: int
    quoted_at: int
    accept_ttl_sec: int = SWAP_ACCEPT_TTL_SEC
    fund_ttl_sec: int = SWAP_FUND_TTL_SEC
    provider_signature: bytes = b""

    def __post_init__(self) -> None:
        _check_bytes32(self.intent_id, "intent_id")
        if not isinstance(self.direction, SwapDirection):
            raise SwapQuoteError(f"invalid SwapDirection: {self.direction!r}")
        validate_pubkey(self.provider_pubkey)
        validate_pubkey(self.user_pubkey)
        if self.provider_pubkey == self.user_pubkey:
            raise SwapQuoteError("provider_pubkey and user_pubkey must be distinct")
        check_atomic_u64(self.erg_amount_nanoerg, allow_zero=False, name="erg_amount_nanoerg")
        check_atomic_u64(self.btc_amount_sats, allow_zero=False, name="btc_amount_sats")
        check_atomic_u64(self.fee_sats, allow_zero=True, name="fee_sats")
        _check_bytes32(self.payment_hash, "payment_hash")
        if isinstance(self.ergo_timeout_blocks, bool) or not isinstance(self.ergo_timeout_blocks, int) or self.ergo_timeout_blocks <= 0:
            raise SwapQuoteError("ergo_timeout_blocks must be a positive integer")
        if isinstance(self.btc_timeout_blocks, bool) or not isinstance(self.btc_timeout_blocks, int) or self.btc_timeout_blocks <= 0:
            raise SwapQuoteError("btc_timeout_blocks must be a positive integer")
        check_atomic_u64(self.quoted_at, allow_zero=True, name="quoted_at")
        if isinstance(self.accept_ttl_sec, bool) or not isinstance(self.accept_ttl_sec, int) or not (1 <= self.accept_ttl_sec <= SWAP_ACCEPT_TTL_SEC):
            raise SwapQuoteError(f"accept_ttl_sec must be integer in [1, {SWAP_ACCEPT_TTL_SEC}]")
        if isinstance(self.fund_ttl_sec, bool) or not isinstance(self.fund_ttl_sec, int) or not (1 <= self.fund_ttl_sec <= SWAP_FUND_TTL_SEC):
            raise SwapQuoteError(f"fund_ttl_sec must be integer in [1, {SWAP_FUND_TTL_SEC}]")

    @property
    def accept_deadline(self) -> int:
        return self.quoted_at + self.accept_ttl_sec

    def canonical_cbor_map(self) -> dict[int, Any]:
        return {
            0: 1,
            1: self.intent_id,
            2: self.direction.value,
            3: self.provider_pubkey,
            4: self.user_pubkey,
            5: self.erg_amount_nanoerg,
            6: self.btc_amount_sats,
            7: self.fee_sats,
            8: self.payment_hash,
            9: self.ergo_timeout_blocks,
            10: self.btc_timeout_blocks,
            11: self.quoted_at,
            12: self.accept_ttl_sec,
            13: self.fund_ttl_sec,
        }

    def quote_id(self) -> bytes:
        return domain_hash_cbor("valun/v06/quote/1", self.canonical_cbor_map())

    def sign(self, provider_keypair: KeyPair) -> SwapQuote:
        if provider_keypair.pubkey != self.provider_pubkey:
            raise SwapQuoteError("provider_keypair does not match provider_pubkey")
        sig = provider_keypair.sign(self.quote_id())
        return SwapQuote(
            intent_id=self.intent_id,
            direction=self.direction,
            provider_pubkey=self.provider_pubkey,
            user_pubkey=self.user_pubkey,
            erg_amount_nanoerg=self.erg_amount_nanoerg,
            btc_amount_sats=self.btc_amount_sats,
            fee_sats=self.fee_sats,
            payment_hash=self.payment_hash,
            ergo_timeout_blocks=self.ergo_timeout_blocks,
            btc_timeout_blocks=self.btc_timeout_blocks,
            quoted_at=self.quoted_at,
            accept_ttl_sec=self.accept_ttl_sec,
            fund_ttl_sec=self.fund_ttl_sec,
            provider_signature=sig,
        )

    def verify_signature(self) -> bool:
        return schnorr_verify(self.provider_signature, self.quote_id(), self.provider_pubkey)


# Canonical alias matching V06 wire naming
QuoteV1 = SwapQuote


@dataclass
class SwapRecord:
    """Mutable state record managed by `SubmarineSwapStateMachine`."""

    swap_id: bytes
    quote: SwapQuote
    state: SwapState = SwapState.QUOTED
    accepted_at: int | None = None
    fund_deadline: int | None = None
    funded_at: int | None = None
    bolt11_invoice: Bolt11Invoice | None = None
    direct_to_creditor: bool = False
    discharge_agreement: CreditorDischargeAgreement | None = None
    ergo_htlc_box_id: str | None = None
    ergo_timeout_height: int | None = None
    hold_invoice: HoldInvoiceSnapshot | None = None
    force_settle_height: int | None = None
    preimage: bytes | None = None
    ledger_journal_ids: tuple[int, ...] = ()


class SubmarineSwapStateMachine:
    """Full V06 Forward (`ERG -> LN`) & Reverse (`LN -> ERG` via Hold Invoice) state machine.

    Enforces:
    - Signed Schnorr `SwapQuote` with strict 30s accept & 120s fund windows.
    - Exact V06 forward & reverse quantile timelock safety predicates.
    - Direct-to-creditor forward swap blocked without creditor-signed irrevocable discharge agreement.
    - Independent native ERG fee inputs on all Ergo HTLC operations (strictly rejects Babel Fees).
    - Fail-closed `list_accepted_htlcs` capability gate & CLTV force-settle boundary on reverse swaps.
    - Segregated `ERG` and `BTC_SATS` double-entry ledger books linked by `swap_id` (zero cross-asset
      balancing).
    """

    def __init__(
        self,
        ledger: ValunLedger,
        lnd: LndRestAdapter,
        *,
        book_role: Literal["USER", "PROVIDER"] = "USER",
    ) -> None:
        if book_role not in ("USER", "PROVIDER"):
            raise SwapError(f"invalid book_role {book_role!r}")
        self.ledger = ledger
        self.lnd = lnd
        self.book_role = book_role
        self._lock = threading.RLock()
        self._swaps: dict[bytes, SwapRecord] = {}
        self._ensure_fx_bridge_accounts()

    def _ensure_fx_bridge_accounts(self) -> None:
        for asset_id, label in (
            (ERG_ASSET_ID, "FX Bridge Clearing (ERG)"),
            (BTC_SATS_ASSET_ID, "FX Bridge Clearing (BTC_SATS)"),
        ):
            acc_id = f"fx_bridge:{asset_id}"
            with self.ledger._lock:
                exists = self.ledger._conn.execute(
                    "SELECT 1 FROM accounts WHERE account_id = ?", (acc_id,)
                ).fetchone()
            if exists is None:
                self.ledger.create_account(
                    acc_id,
                    name=label,
                    account_type="CLEARING",
                    asset_id=asset_id,
                    now_ts=0,
                )

    def get_swap(self, swap_id: bytes) -> SwapRecord:
        sid = _check_bytes32(swap_id, "swap_id")
        with self._lock:
            rec = self._swaps.get(sid)
            if rec is None:
                raise SwapError(f"swap {sid.hex()[:16]} not found")
            return rec

    def register_quote(self, quote: SwapQuote) -> SwapRecord:
        """Verify provider Schnorr signature (and `list_accepted_htlcs` for reverse swaps) and open QUOTED swap."""
        if not quote.verify_signature():
            raise SwapQuoteError("SwapQuote failed provider Schnorr signature verification")
        if quote.direction == SwapDirection.REVERSE:
            self.lnd.require_list_accepted_htlcs()
        sid = quote.quote_id()
        with self._lock:
            if sid in self._swaps:
                raise SwapQuoteError(f"swap quote {sid.hex()[:16]} already registered")
            rec = SwapRecord(swap_id=sid, quote=quote, state=SwapState.QUOTED)
            self._swaps[sid] = rec
            return rec

    def _post_segregated_fx_settlement(
        self,
        swap_id: bytes,
        *,
        direction: SwapDirection,
        erg_amount_nanoerg: int,
        btc_amount_sats: int,
        now_ts: int,
    ) -> tuple[int, int]:
        """Post two strictly single-asset double-entry journal entries linked by `swap_id`.

        - Forward (`ERG -> LN`) for USER: disposes `ERG`, acquires `BTC_SATS` (inverted for PROVIDER).
        - Reverse (`LN -> ERG`) for USER: disposes `BTC_SATS`, acquires `ERG` (inverted for PROVIDER).
        Never mixes `ERG` and `BTC_SATS` in a cross-asset unbalanced entry.
        """
        ref_id = f"swap:{swap_id.hex()}"
        user_disposes_erg = direction == SwapDirection.FORWARD
        disposes_erg = user_disposes_erg if self.book_role == "USER" else (not user_disposes_erg)

        if disposes_erg:
            erg_event = "FX_SWAP_DISPOSAL"
            erg_postings = (
                PostingSpec(f"reserve:{ERG_ASSET_ID}", ERG_ASSET_ID, -erg_amount_nanoerg),
                PostingSpec(f"fx_bridge:{ERG_ASSET_ID}", ERG_ASSET_ID, erg_amount_nanoerg),
            )
            btc_event = "FX_SWAP_ACQUISITION"
            btc_postings = (
                PostingSpec(f"reserve:{BTC_SATS_ASSET_ID}", BTC_SATS_ASSET_ID, btc_amount_sats),
                PostingSpec(f"fx_bridge:{BTC_SATS_ASSET_ID}", BTC_SATS_ASSET_ID, -btc_amount_sats),
            )
        else:
            erg_event = "FX_SWAP_ACQUISITION"
            erg_postings = (
                PostingSpec(f"reserve:{ERG_ASSET_ID}", ERG_ASSET_ID, erg_amount_nanoerg),
                PostingSpec(f"fx_bridge:{ERG_ASSET_ID}", ERG_ASSET_ID, -erg_amount_nanoerg),
            )
            btc_event = "FX_SWAP_DISPOSAL"
            btc_postings = (
                PostingSpec(f"reserve:{BTC_SATS_ASSET_ID}", BTC_SATS_ASSET_ID, -btc_amount_sats),
                PostingSpec(f"fx_bridge:{BTC_SATS_ASSET_ID}", BTC_SATS_ASSET_ID, btc_amount_sats),
            )

        jid_erg = self.ledger.post_journal_entry(
            event_type=erg_event,
            ref_id=ref_id,
            memo=f"Segregated ERG leg for {direction.value} swap {swap_id.hex()[:16]}",
            postings=erg_postings,
            now_ts=now_ts,
        )
        jid_btc = self.ledger.post_journal_entry(
            event_type=btc_event,
            ref_id=ref_id,
            memo=f"Segregated BTC_SATS leg for {direction.value} swap {swap_id.hex()[:16]}",
            postings=btc_postings,
            now_ts=now_ts,
        )
        return jid_erg, jid_btc

    # --- Forward Submarine Swap (`ERG -> LN`) ---

    def accept_forward_swap(
        self,
        swap_id: bytes,
        *,
        invoice: Bolt11Invoice | str,
        expected_description_hash: bytes,
        now_ts: int,
        q_e_001_sec: int,
        q_b_999_sec: int,
        f_e_sec: int,
        grace_sec: int = DEFAULT_TIMELOCK_GRACE_SEC,
        direct_to_creditor: bool = False,
        discharge_agreement: CreditorDischargeAgreement | None = None,
        min_remaining_sec: int = DEFAULT_MIN_REMAINING_SEC,
        expected_network: str | None = None,
    ) -> SwapRecord:
        """Accept a Forward (`ERG -> LN`) quote within 30s, verifying timelocks, BOLT11, & discharge guard."""
        ts = _now_ts(now_ts)
        if not isinstance(direct_to_creditor, bool):
            raise DirectToCreditorBlockedError("direct_to_creditor must be a boolean")
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.FORWARD:
                raise SwapError("swap is not a FORWARD (ERG -> LN) swap")
            if rec.state != SwapState.QUOTED:
                raise SwapError(f"cannot accept forward swap in state {rec.state.value}")
            if ts > rec.quote.accept_deadline:
                raise SwapQuoteError(
                    f"30s quote accept window expired (now={ts} > accept_deadline={rec.quote.accept_deadline})"
                )

            if not verify_forward_timelocks(q_e_001_sec, q_b_999_sec, f_e_sec, grace_sec=grace_sec):
                raise SwapTimelockError(
                    f"forward timelock unsafe: Q_E(0.001)={q_e_001_sec} <= "
                    f"Q_B(0.999)={q_b_999_sec} + F_E={f_e_sec} + G={grace_sec}"
                )

            parsed = validate_valun_bolt11(
                invoice,
                expected_amount_sats=rec.quote.btc_amount_sats,
                expected_description_hash=expected_description_hash,
                now_ts=ts,
                min_remaining_sec=min_remaining_sec,
                expected_network=expected_network,
            )
            if parsed.payment_hash != rec.quote.payment_hash:
                raise Bolt11ValidationError("BOLT11 payment_hash does not match SwapQuote.payment_hash")

            if direct_to_creditor:
                if discharge_agreement is None:
                    raise DirectToCreditorBlockedError(
                        "direct-to-creditor forward swap blocked: creditor must sign an irrevocable "
                        "preimage=discharge agreement before locking funds"
                    )
                if discharge_agreement.swap_id != swap_id:
                    raise DirectToCreditorBlockedError("CreditorDischargeAgreement swap_id mismatch")
                if discharge_agreement.payment_hash != rec.quote.payment_hash:
                    raise DirectToCreditorBlockedError("CreditorDischargeAgreement payment_hash mismatch")
                if discharge_agreement.amount_sats != rec.quote.btc_amount_sats:
                    raise DirectToCreditorBlockedError("CreditorDischargeAgreement amount_sats mismatch")
                if discharge_agreement.debtor_pubkey != rec.quote.user_pubkey:
                    raise DirectToCreditorBlockedError("CreditorDischargeAgreement debtor_pubkey mismatch")
                if not discharge_agreement.verify():
                    raise DirectToCreditorBlockedError(
                        "CreditorDischargeAgreement must be irrevocable=True with valid creditor Schnorr signature"
                    )

            rec.state = SwapState.ACCEPTED
            rec.accepted_at = ts
            rec.fund_deadline = ts + rec.quote.fund_ttl_sec
            rec.bolt11_invoice = parsed
            rec.direct_to_creditor = direct_to_creditor
            rec.discharge_agreement = discharge_agreement
            return rec

    def lock_forward_ergo_htlc(
        self,
        swap_id: bytes,
        *,
        ergo_htlc_box_id: str,
        ergo_timeout_height: int,
        fee_inputs: ErgoFeeInputs,
        now_ts: int,
    ) -> SwapRecord:
        """Lock the Ergo HTLC within the 120s fund window using independent ERG fee inputs."""
        ts = _now_ts(now_ts)
        _check_hex32(ergo_htlc_box_id, "ergo_htlc_box_id")
        if isinstance(ergo_timeout_height, bool) or not isinstance(ergo_timeout_height, int) or ergo_timeout_height <= 0:
            raise SwapError("ergo_timeout_height must be a positive integer")
        fee_inputs.validate()
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.FORWARD or rec.state != SwapState.ACCEPTED:
                raise SwapError(f"cannot lock forward Ergo HTLC from state {rec.state.value}")
            assert rec.fund_deadline is not None
            if ts > rec.fund_deadline:
                raise SwapQuoteError(
                    f"120s quote fund window expired (now={ts} > fund_deadline={rec.fund_deadline})"
                )

            rec.ergo_htlc_box_id = ergo_htlc_box_id
            rec.ergo_timeout_height = ergo_timeout_height
            rec.funded_at = ts
            rec.state = SwapState.ERGO_HTLC_LOCKED
            return rec

    def execute_forward_ln_payment(
        self,
        swap_id: bytes,
        *,
        max_fee_msat: int,
        timeout_seconds: int = 30,
        now_ts: int | None = None,
    ) -> tuple[SwapRecord, OutboundPaymentRecord]:
        """Pay the BOLT11 invoice via crash-safe `LndRestAdapter.send_payment`."""
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.FORWARD or rec.state != SwapState.ERGO_HTLC_LOCKED:
                raise SwapError(f"cannot execute forward LN payment from state {rec.state.value}")
            assert rec.bolt11_invoice is not None
            try:
                pay_rec = self.lnd.send_payment(
                    rec.bolt11_invoice,
                    max_fee_msat=max_fee_msat,
                    timeout_seconds=timeout_seconds,
                    obligation_id=f"swap:{swap_id.hex()}",
                    now_ts=now_ts,
                )
            except PaymentOutcomeUnknownError:
                rec.state = SwapState.LN_PAYING
                raise

            if pay_rec.state == PaymentState.SUCCEEDED:
                assert pay_rec.preimage is not None
                rec.preimage = pay_rec.preimage
                rec.state = SwapState.LN_PAID
            return rec, pay_rec

    def reconcile_forward_ln_payment(
        self,
        swap_id: bytes,
        *,
        now_ts: int | None = None,
    ) -> tuple[SwapRecord, OutboundPaymentRecord]:
        """Reconcile an ambiguous `LN_PAYING` forward swap via `TrackPaymentV2`."""
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.FORWARD or rec.state != SwapState.LN_PAYING:
                raise SwapError(f"cannot reconcile forward LN payment from state {rec.state.value}")
            pay_rec = self.lnd.track_payment(rec.quote.payment_hash, now_ts=now_ts)
            if pay_rec.state == PaymentState.SUCCEEDED:
                assert pay_rec.preimage is not None
                rec.preimage = pay_rec.preimage
                rec.state = SwapState.LN_PAID
            elif pay_rec.state == PaymentState.FAILED:
                rec.state = SwapState.ERGO_HTLC_LOCKED
            return rec, pay_rec

    def claim_forward_ergo_htlc(
        self,
        swap_id: bytes,
        *,
        preimage: bytes,
        fee_inputs: ErgoFeeInputs,
        now_ts: int,
    ) -> SwapRecord:
        """Claim Ergo HTLC using revealed preimage + independent ERG fee inputs -> segregated ledger posts."""
        ts = _now_ts(now_ts)
        fee_inputs.validate()
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.FORWARD or rec.state not in (
                SwapState.LN_PAID,
                SwapState.ERGO_HTLC_LOCKED,
            ):
                raise SwapError(f"cannot claim forward Ergo HTLC from state {rec.state.value}")
            if not verify_preimage(preimage, rec.quote.payment_hash):
                raise SwapSecurityError("invalid preimage for forward Ergo HTLC claim")

            jids = self._post_segregated_fx_settlement(
                swap_id,
                direction=SwapDirection.FORWARD,
                erg_amount_nanoerg=rec.quote.erg_amount_nanoerg,
                btc_amount_sats=rec.quote.btc_amount_sats,
                now_ts=ts,
            )
            rec.preimage = bytes(preimage)
            rec.ledger_journal_ids = jids
            rec.state = SwapState.COMPLETED
            return rec

    def refund_forward_ergo_htlc(
        self,
        swap_id: bytes,
        *,
        ergo_height: int,
        fee_inputs: ErgoFeeInputs,
    ) -> SwapRecord:
        """Refund expired Forward Ergo HTLC using independent ERG fee inputs (rejects Babel Fees)."""
        if isinstance(ergo_height, bool) or not isinstance(ergo_height, int) or ergo_height < 0:
            raise SwapError("ergo_height must be a non-negative integer")
        fee_inputs.validate()
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.FORWARD or rec.state != SwapState.ERGO_HTLC_LOCKED:
                raise SwapError(f"cannot refund forward Ergo HTLC from state {rec.state.value}")
            assert rec.ergo_timeout_height is not None
            if ergo_height < rec.ergo_timeout_height:
                raise SwapTimelockError(
                    f"Ergo HTLC timeout not yet reached (ergo_height={ergo_height} < {rec.ergo_timeout_height})"
                )
            rec.state = SwapState.REFUNDED
            return rec

    # --- Reverse Submarine Swap (`LN -> ERG` via Hold Invoice) ---

    def accept_reverse_swap(
        self,
        swap_id: bytes,
        *,
        description_hash: bytes,
        now_ts: int,
        q_b_001_sec: int,
        q_e_999_sec: int,
        q_e_001_sec: int,
        f_b_sec: int,
        f_e_sec: int,
        grace_sec: int = DEFAULT_TIMELOCK_GRACE_SEC,
        hold_expiry_sec: int = 1800,
        cltv_expiry: int = 80,
    ) -> SwapRecord:
        """Accept a Reverse (`LN -> ERG`) quote within 30s, verifying reverse timelocks & creating hold invoice."""
        ts = _now_ts(now_ts)
        self.lnd.require_list_accepted_htlcs()
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.REVERSE:
                raise SwapError("swap is not a REVERSE (LN -> ERG) swap")
            if rec.state != SwapState.QUOTED:
                raise SwapError(f"cannot accept reverse swap in state {rec.state.value}")
            if ts > rec.quote.accept_deadline:
                raise SwapQuoteError(
                    f"30s quote accept window expired (now={ts} > accept_deadline={rec.quote.accept_deadline})"
                )

            if not verify_reverse_timelocks(
                q_b_001_sec, q_e_999_sec, q_e_001_sec, f_b_sec, f_e_sec, grace_sec=grace_sec
            ):
                raise SwapTimelockError(
                    f"reverse timelock unsafe: Q_B(0.001)={q_b_001_sec}, Q_E(0.999)={q_e_999_sec}, "
                    f"Q_E(0.001)={q_e_001_sec}, F_B={f_b_sec}, F_E={f_e_sec}, G={grace_sec}"
                )

            hold = self.lnd.add_hold_invoice(
                rec.quote.payment_hash,
                amount_msat=rec.quote.btc_amount_sats * 1000,
                description_hash=description_hash,
                memo=f"valun-reverse-swap:{swap_id.hex()[:16]}",
                expiry_sec=hold_expiry_sec,
                cltv_expiry=cltv_expiry,
            )
            rec.hold_invoice = hold
            rec.accepted_at = ts
            rec.fund_deadline = ts + rec.quote.fund_ttl_sec
            rec.state = SwapState.ACCEPTED
            return rec

    def confirm_reverse_hold_accepted(
        self,
        swap_id: bytes,
        *,
        btc_height: int,
        now_ts: int,
        settlement_deadline: int,
        delta_node: int = DEFAULT_DELTA_NODE,
        delta_safety: int = DEFAULT_DELTA_SAFETY,
    ) -> tuple[SwapRecord, HoldInvoiceDecision]:
        """Verify LN hold invoice reached ACCEPTED with 100% exact HTLC coverage within 120s fund window."""
        ts = _now_ts(now_ts)
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.REVERSE or rec.state != SwapState.ACCEPTED:
                raise SwapError(f"cannot confirm reverse hold invoice from state {rec.state.value}")
            assert rec.fund_deadline is not None
            if ts > rec.fund_deadline:
                raise SwapQuoteError(
                    f"120s quote fund window expired (now={ts} > fund_deadline={rec.fund_deadline})"
                )

            expected_msat = rec.quote.btc_amount_sats * 1000
            snap = self.lnd.lookup_hold_invoice(rec.quote.payment_hash, expected_msat=expected_msat)
            decision = check_hold_invoice_action(
                snap,
                btc_height=btc_height,
                now_ts=ts,
                settlement_deadline=settlement_deadline,
                delta_node=delta_node,
                delta_safety=delta_safety,
                accepted_at=ts,
                max_hold_duration_sec=self.lnd.max_hold_duration_sec,
            )
            if decision.coverage_msat != expected_msat:
                raise SwapSecurityError(
                    f"reverse hold invoice has zero effective coverage (state={snap.state}, "
                    f"coverage_msat={decision.coverage_msat} != expected {expected_msat})"
                )
            rec.hold_invoice = snap
            rec.force_settle_height = decision.force_settle_height
            rec.funded_at = ts
            rec.state = SwapState.LN_HOLD_ACCEPTED
            return rec, decision

    def lock_reverse_ergo_htlc(
        self,
        swap_id: bytes,
        *,
        ergo_htlc_box_id: str,
        ergo_timeout_height: int,
        fee_inputs: ErgoFeeInputs,
        btc_height: int,
    ) -> SwapRecord:
        """Lock Ergo HTLC for Reverse swap after LN hold invoice is ACCEPTED with safe CLTV margin."""
        if isinstance(btc_height, bool) or not isinstance(btc_height, int) or btc_height < 0:
            raise SwapError("btc_height must be a non-negative integer")
        _check_hex32(ergo_htlc_box_id, "ergo_htlc_box_id")
        if isinstance(ergo_timeout_height, bool) or not isinstance(ergo_timeout_height, int) or ergo_timeout_height <= 0:
            raise SwapError("ergo_timeout_height must be a positive integer")
        fee_inputs.validate()
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.REVERSE or rec.state != SwapState.LN_HOLD_ACCEPTED:
                raise SwapError(f"cannot lock reverse Ergo HTLC from state {rec.state.value}")
            assert rec.force_settle_height is not None
            if btc_height >= rec.force_settle_height:
                raise SwapTimelockError(
                    f"cannot lock Ergo HTLC: btc_height={btc_height} already at/past H_force={rec.force_settle_height}"
                )

            rec.ergo_htlc_box_id = ergo_htlc_box_id
            rec.ergo_timeout_height = ergo_timeout_height
            rec.state = SwapState.ERGO_HTLC_LOCKED
            return rec

    def claim_reverse_ergo_and_settle_hold(
        self,
        swap_id: bytes,
        *,
        preimage: bytes,
        fee_inputs: ErgoFeeInputs,
        btc_height: int,
        now_ts: int,
        settlement_deadline: int,
        early_release: bool = True,
        delta_node: int = DEFAULT_DELTA_NODE,
        delta_safety: int = DEFAULT_DELTA_SAFETY,
    ) -> tuple[SwapRecord, HoldInvoiceDecision]:
        """Claim Reverse Ergo HTLC (non-Babel ERG fee inputs) and settle LN hold invoice -> segregated books."""
        ts = _now_ts(now_ts)
        fee_inputs.validate()
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.REVERSE or rec.state != SwapState.ERGO_HTLC_LOCKED:
                raise SwapError(f"cannot claim reverse swap from state {rec.state.value}")
            if not verify_preimage(preimage, rec.quote.payment_hash):
                raise SwapSecurityError("invalid preimage for reverse Ergo HTLC claim / hold settle")

            decision, updated_snap = self.lnd.process_hold_invoice(
                rec.quote.payment_hash,
                preimage=preimage,
                btc_height=btc_height,
                now_ts=ts,
                settlement_deadline=settlement_deadline,
                expected_msat=rec.quote.btc_amount_sats * 1000,
                early_release=early_release,
                delta_node=delta_node,
                delta_safety=delta_safety,
                accepted_at=rec.funded_at,
            )
            if updated_snap.state != "SETTLED":
                raise SwapError(f"expected hold invoice SETTLED, got {updated_snap.state}")

            jids = self._post_segregated_fx_settlement(
                swap_id,
                direction=SwapDirection.REVERSE,
                erg_amount_nanoerg=rec.quote.erg_amount_nanoerg,
                btc_amount_sats=rec.quote.btc_amount_sats,
                now_ts=ts,
            )
            rec.hold_invoice = updated_snap
            rec.preimage = bytes(preimage)
            rec.ledger_journal_ids = jids
            rec.state = SwapState.COMPLETED
            return rec, decision

    def refund_reverse_ergo_and_cancel_hold(
        self,
        swap_id: bytes,
        *,
        ergo_height: int,
        fee_inputs: ErgoFeeInputs,
        btc_height: int,
        now_ts: int,
        settlement_deadline: int,
    ) -> tuple[SwapRecord, HoldInvoiceDecision]:
        """Refund expired Reverse Ergo HTLC (independent ERG fee inputs) and cancel LN hold invoice."""
        if isinstance(ergo_height, bool) or not isinstance(ergo_height, int) or ergo_height < 0:
            raise SwapError("ergo_height must be a non-negative integer")
        ts = _now_ts(now_ts)
        fee_inputs.validate()
        with self._lock:
            rec = self.get_swap(swap_id)
            if rec.quote.direction != SwapDirection.REVERSE or rec.state != SwapState.ERGO_HTLC_LOCKED:
                raise SwapError(f"cannot refund/cancel reverse swap from state {rec.state.value}")
            assert rec.ergo_timeout_height is not None
            if ergo_height < rec.ergo_timeout_height:
                raise SwapTimelockError(
                    f"Ergo HTLC timeout not yet reached (ergo_height={ergo_height} < {rec.ergo_timeout_height})"
                )

            decision, updated_snap = self.lnd.process_hold_invoice(
                rec.quote.payment_hash,
                preimage=None,
                btc_height=btc_height,
                now_ts=ts,
                settlement_deadline=settlement_deadline,
                expected_msat=rec.quote.btc_amount_sats * 1000,
                cancel_requested=True,
                accepted_at=rec.funded_at,
            )
            if updated_snap.state != "CANCELLED":
                raise SwapError(f"expected hold invoice CANCELLED, got {updated_snap.state}")
            rec.hold_invoice = updated_snap
            rec.state = SwapState.CANCELLED
            return rec, decision


# ---------------------------------------------------------------------------
# 5. Exact V06 Liquidity Make-vs-Buy & Directional Imbalance Cliff Economics
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LiquidityComparison:
    """Exact rational (`Fraction`) V06 External vs. Own Liquidity Make-vs-Buy comparison."""

    monthly_volume_usd: Fraction
    avg_ticket_usd: Fraction
    inventory_days: Fraction
    tickets_per_month: Fraction
    external_monthly_cost_usd: Fraction
    external_effective_bps: Fraction
    own_fixed_monthly_usd: Fraction
    own_rebalance_and_tx_bps: Fraction
    own_carry_bps: Fraction
    own_variable_bps: Fraction
    own_monthly_cost_usd: Fraction
    own_effective_bps: Fraction
    monthly_savings_usd: Fraction
    savings_bps: Fraction
    breakeven_volume_usd: Fraction | None
    whole_ticket_breakeven_usd: Fraction | None
    whole_ticket_breakeven_count: int | None
    d_critical_days: Fraction
    above_imbalance_cliff: bool
    recommendation: str  # "OWN_LIQUIDITY" | "EXTERNAL_LIQUIDITY"

    @property
    def external_monthly_cost_usd_2dp(self) -> Decimal:
        return _round_fraction_decimal(self.external_monthly_cost_usd, "0.01")

    @property
    def external_effective_bps_2dp(self) -> Decimal:
        return _round_fraction_decimal(self.external_effective_bps, "0.01")

    @property
    def own_monthly_cost_usd_2dp(self) -> Decimal:
        return _round_fraction_decimal(self.own_monthly_cost_usd, "0.01")

    @property
    def own_effective_bps_2dp(self) -> Decimal:
        return _round_fraction_decimal(self.own_effective_bps, "0.01")

    @property
    def breakeven_volume_usd_2dp(self) -> Decimal | None:
        if self.breakeven_volume_usd is None:
            return None
        return _round_fraction_decimal(self.breakeven_volume_usd, "0.01")

    @property
    def whole_ticket_breakeven_usd_2dp(self) -> Decimal | None:
        if self.whole_ticket_breakeven_usd is None:
            return None
        return _round_fraction_decimal(self.whole_ticket_breakeven_usd, "0.01")

    @property
    def d_critical_days_1dp(self) -> Decimal:
        return _round_fraction_decimal(self.d_critical_days, "0.1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "monthly_volume_usd": str(_round_fraction_decimal(self.monthly_volume_usd, "0.01")),
            "avg_ticket_usd": str(_round_fraction_decimal(self.avg_ticket_usd, "0.01")),
            "inventory_days": str(_round_fraction_decimal(self.inventory_days, "0.1")),
            "external_monthly_cost_usd": str(self.external_monthly_cost_usd_2dp),
            "external_effective_bps": str(self.external_effective_bps_2dp),
            "own_monthly_cost_usd": str(self.own_monthly_cost_usd_2dp),
            "own_effective_bps": str(self.own_effective_bps_2dp),
            "monthly_savings_usd": str(_round_fraction_decimal(self.monthly_savings_usd, "0.01")),
            "breakeven_volume_usd": (
                str(self.breakeven_volume_usd_2dp) if self.breakeven_volume_usd_2dp is not None else None
            ),
            "whole_ticket_breakeven_usd": (
                str(self.whole_ticket_breakeven_usd_2dp)
                if self.whole_ticket_breakeven_usd_2dp is not None
                else None
            ),
            "whole_ticket_breakeven_count": self.whole_ticket_breakeven_count,
            "d_critical_days": str(self.d_critical_days_1dp),
            "above_imbalance_cliff": self.above_imbalance_cliff,
            "recommendation": self.recommendation,
        }


def compare_external_vs_own_liquidity(
    monthly_volume_usd: int | float | Fraction | Decimal,
    avg_ticket_usd: int | float | Fraction | Decimal = 250,
    inventory_days: int | float | Fraction | Decimal = 2,
    *,
    external_pct_bps: Fraction = V06_EXTERNAL_PCT_BPS,
    external_fixed_per_ticket_usd: Fraction = V06_EXTERNAL_FIXED_PER_TICKET_USD,
    own_fixed_monthly_usd: Fraction = V06_OWN_FIXED_MONTHLY_USD,
    own_rebalance_pct_bps: Fraction = V06_OWN_REBALANCE_PCT_BPS,
    own_fixed_per_ticket_usd: Fraction = V06_OWN_FIXED_PER_TICKET_USD,
    annual_capital_cost_pct: Fraction = V06_ANNUAL_CAPITAL_COST_PCT,
    days_per_month: int = V06_DAYS_PER_MONTH,
) -> LiquidityComparison:
    """Exact rational V06 Liquidity Make-vs-Buy & Directional Imbalance Cliff model.

    Canonical V06 defaults (`avg_ticket_usd=250`, `inventory_days=2`):
    - External liquidity: `50 bp + $0.35/$250 (14 bp) = 64 bp` -> `$640.00/mo` at `$100,000/mo`.
    - Own liquidity: `$40/mo` fixed infra + `(15 bp + $0.05/$250 = 17 bp)` rebalance/tx +
      `(12% APR / 12) * (d / 30) = (10/3) * d bp` working-capital carry (`6.67 bp` at `d=2`):
      - Variable cost: `71/3 bp` (`23.67 bp`); spread vs external = `121/3 bp` (`40.33 bp`).
      - Exact break-even: `$40 / (121 / 30000) = $1,200,000 / 121 = $9,917.36/mo`
        (`40` tickets = `$10,000` whole-ticket).
      - At `$100,000/mo`: drops from `64 bp` (`$640.00`) to `83/3 = 27.67 bp` (`$830/3 = $276.67`).
      - Directional imbalance cliff `d_critical`: `17 + (10/3)*d = 64 => d_critical = 141/10 = 14.1 days`.
    """
    vol = _to_fraction(monthly_volume_usd, "monthly_volume_usd")
    ticket = _to_fraction(avg_ticket_usd, "avg_ticket_usd")
    days = _to_fraction(inventory_days, "inventory_days")

    if vol <= 0:
        raise ValueError("monthly_volume_usd must be strictly positive")
    if ticket <= 0:
        raise ValueError("avg_ticket_usd must be strictly positive")
    if days < 0:
        raise ValueError("inventory_days must be non-negative")
    if isinstance(days_per_month, bool) or not isinstance(days_per_month, int) or days_per_month <= 0:
        raise ValueError("days_per_month must be a strictly positive integer")

    ext_pct_bps = _to_fraction(external_pct_bps, "external_pct_bps")
    ext_fixed_ticket = _to_fraction(external_fixed_per_ticket_usd, "external_fixed_per_ticket_usd")
    own_fixed_mo = _to_fraction(own_fixed_monthly_usd, "own_fixed_monthly_usd")
    own_reb_bps = _to_fraction(own_rebalance_pct_bps, "own_rebalance_pct_bps")
    own_fixed_ticket = _to_fraction(own_fixed_per_ticket_usd, "own_fixed_per_ticket_usd")
    cap_apr_pct = _to_fraction(annual_capital_cost_pct, "annual_capital_cost_pct")

    if ext_pct_bps < 0 or ext_fixed_ticket < 0 or own_fixed_mo < 0 or own_reb_bps < 0 or own_fixed_ticket < 0:
        raise ValueError("liquidity cost parameters must be non-negative")
    if cap_apr_pct <= 0:
        raise ValueError("annual_capital_cost_pct must be strictly positive")

    bps_scale = Fraction(10_000, 1)
    tickets_per_month = vol / ticket

    # Per-USD variable rates in basis points
    ext_ticket_bps = (ext_fixed_ticket / ticket) * bps_scale
    ext_var_bps = ext_pct_bps + ext_ticket_bps  # 64 bp at $250 ticket

    own_ticket_bps = (own_fixed_ticket / ticket) * bps_scale
    own_base_var_bps = own_reb_bps + own_ticket_bps  # 17 bp at $250 ticket

    # Working capital carry: (APR / 100 / 12) * (inventory_days / days_per_month) in bps
    # At 12% APR and 30 days/month: (12 / 1200) / 30 * 10000 = 10/3 bp per inventory day
    carry_bps_per_day = (cap_apr_pct / Fraction(1200, 1)) * (bps_scale / Fraction(days_per_month, 1))
    own_carry_bps = carry_bps_per_day * days
    own_var_bps = own_base_var_bps + own_carry_bps

    # Total monthly costs & effective basis points
    ext_cost_usd = vol * (ext_var_bps / bps_scale)
    own_cost_usd = own_fixed_mo + vol * (own_var_bps / bps_scale)
    own_eff_bps = (own_cost_usd / vol) * bps_scale

    savings_usd = ext_cost_usd - own_cost_usd
    savings_bps = ext_var_bps - own_eff_bps

    # Directional imbalance cliff: inventory days at which own variable cost equals external cost
    d_critical = (ext_var_bps - own_base_var_bps) / carry_bps_per_day
    var_spread_bps = ext_var_bps - own_var_bps
    above_cliff = var_spread_bps <= 0

    if above_cliff:
        breakeven_vol: Fraction | None = None
        whole_ticket_count: int | None = None
        whole_ticket_usd: Fraction | None = None
    else:
        breakeven_vol = own_fixed_mo / (var_spread_bps / bps_scale)
        whole_ticket_count = _ceil_fraction_int(breakeven_vol / ticket)
        whole_ticket_usd = ticket * whole_ticket_count

    recommendation = "OWN_LIQUIDITY" if own_cost_usd < ext_cost_usd else "EXTERNAL_LIQUIDITY"

    return LiquidityComparison(
        monthly_volume_usd=vol,
        avg_ticket_usd=ticket,
        inventory_days=days,
        tickets_per_month=tickets_per_month,
        external_monthly_cost_usd=ext_cost_usd,
        external_effective_bps=ext_var_bps,
        own_fixed_monthly_usd=own_fixed_mo,
        own_rebalance_and_tx_bps=own_base_var_bps,
        own_carry_bps=own_carry_bps,
        own_variable_bps=own_var_bps,
        own_monthly_cost_usd=own_cost_usd,
        own_effective_bps=own_eff_bps,
        monthly_savings_usd=savings_usd,
        savings_bps=savings_bps,
        breakeven_volume_usd=breakeven_vol,
        whole_ticket_breakeven_usd=whole_ticket_usd,
        whole_ticket_breakeven_count=whole_ticket_count,
        d_critical_days=d_critical,
        above_imbalance_cliff=above_cliff,
        recommendation=recommendation,
    )
