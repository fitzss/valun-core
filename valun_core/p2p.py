"""Founder-Offline Direct P2P Transport, Signed PeerCards, Canonical CBOR Envelopes & Equivocation Quarantine.

Zero external runtime dependencies (pure Python 3.12+ stdlib + valun_core primitives).
Zero founder URLs, DNS seeds, or central relays (Axiom N05): peers connect strictly via
manually exchanged Schnorr-signed `PeerCard`s over direct HTTP carrying deterministic RFC 8949 CBOR.

Implements:
- `PeerCard`: static signed identity card `(peer_id, bank_pubkey33, endpoint_url, capabilities,
  created_at, signature65)` verified via ErgoScript-compatible secp256k1 Schnorr (`schnorr_verify`).
- `SignedEnvelope`: canonical deterministic CBOR envelope (`<= 256 KiB`) across the 13 Valun P2P verbs:
  `HELLO`, `OFFER`, `ACCEPT`, `DECLINE`, `DELIVERY`, `QUOTE_REQ`, `QUOTE_RESP`,
  `CLEAR_PROPOSE`, `CLEAR_PREPARE`, `CLEAR_COMMIT`, `REFRESH`, `FAULT_PROOF`, `ACK`.
- `PeerSequenceStore`: SQLite WAL persisted per-peer directed monotonic `(seq, prev_hash32)` log:
  - Exact duplicate `(sender, seq, envelope_id)` -> idempotent cached ACK (0 duplicate side effects
    even across 10,000+ replays).
  - Conflicting validly signed `(sender, seq)` with a DIFFERENT `envelope_id` -> automatically builds
    and verifies a `PeerEquivocationProof`, persists the offender in `quarantined_peers`, and refuses
    all further envelopes from that sender.
- `DirectPeerTransport`: lightweight `ThreadingHTTPServer` bound to `127.0.0.1:<port>` (default port `0`
  for OS-assigned ephemeral ports) serving `POST /valun/p2p/envelope` and `GET /valun/p2p/card`, plus
  direct no-proxy `urllib.request` client helpers.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Sequence

from .cbor import (
    CborError,
    cbor_decode,
    cbor_encode,
    check_atomic_u64,
    domain_hash_cbor,
    jcs_encode,
)
from ._observatory import bank_console, observatory, prefers_html, privacy_lab
from .pq_hybrid_envelope import COMPOSITE_PUBKEY_BYTES, split_composite_pubkey
from .schnorr import CryptoError, KeyPair, schnorr_verify, validate_pubkey

MAX_ENVELOPE_BYTES = 256 * 1024  # 256 KiB hard wire ceiling
MAX_PEER_CARD_BYTES = 16 * 1024  # 16 KiB peer card ceiling
ZERO_HASH32 = b"\x00" * 32
CBOR_CONTENT_TYPE = "application/cbor"

# Direct opener bypassing any ambient HTTP_PROXY environment variables for local/direct P2P
_DIRECT_HTTP_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class P2PError(ValueError):
    """Base error for Valun P2P envelope, PeerCard, sequence, or transport violations."""

    def __init__(self, message: str, error_code: str = "E_P2P") -> None:
        super().__init__(message)
        self.error_code = error_code


class EnvelopeSizeError(P2PError):
    """Raised when an encoded CBOR envelope exceeds MAX_ENVELOPE_BYTES (256 KiB)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_ENVELOPE_TOO_LARGE")


class InvalidSignatureError(P2PError):
    """Raised when a PeerCard or SignedEnvelope fails secp256k1 Schnorr verification."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code="E_INVALID_SIGNATURE")


class SequenceViolationError(P2PError):
    """Raised when an inbound envelope violates per-peer monotonic seq or prev_hash32."""

    def __init__(self, message: str, *, expected_seq: int | None = None) -> None:
        super().__init__(message, error_code="E_SEQUENCE_VIOLATION")
        self.expected_seq = expected_seq


class EquivocationDetectedError(P2PError):
    """Raised when a peer signs two conflicting envelopes at the same directed sequence number."""

    def __init__(self, message: str, proof: PeerEquivocationProof) -> None:
        super().__init__(message, error_code="E_EQUIVOCATION_QUARANTINED")
        self.proof = proof


class PeerQuarantinedError(P2PError):
    """Raised when a previously quarantined peer attempts further communication."""

    def __init__(self, message: str, *, proof_id: str | None = None) -> None:
        super().__init__(message, error_code="E_PEER_QUARANTINED")
        self.proof_id = proof_id


class P2PRejectedError(P2PError):
    """Raised by `send_envelope` when the remote peer rejects an envelope with HTTP 4xx/5xx."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        error_code: str = "E_P2P_REJECTED",
        ack_envelope: SignedEnvelope | None = None,
        error_body: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.status_code = status_code
        self.ack_envelope = ack_envelope
        self.error_body = error_body


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now_ms(override: int | None = None) -> int:
    return int(time.time() * 1000) if override is None else int(override)


def _validate_endpoint_url(url: str) -> str:
    if not isinstance(url, str) or not url or len(url) > 512:
        raise P2PError("endpoint_url must be a non-empty string <= 512 chars", error_code="E_INVALID_URL")
    try:
        url.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise P2PError("endpoint_url contains unpaired UTF-16 surrogate", error_code="E_INVALID_URL") from exc
    if any(ch.isspace() or ord(ch) < 33 or ord(ch) == 127 for ch in url):
        raise P2PError("endpoint_url must not contain whitespace or control characters", error_code="E_INVALID_URL")
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError as exc:
        raise P2PError(f"invalid P2P endpoint_url: {url!r}", error_code="E_INVALID_URL") from exc
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise P2PError(f"invalid P2P endpoint_url: {url!r}", error_code="E_INVALID_URL")
    return url.rstrip("/")


def _normalize_pubkey33(pubkey: bytes | str, name: str = "pubkey33") -> bytes:
    if isinstance(pubkey, str):
        if len(pubkey) != 66:
            raise P2PError(f"{name} hex must be 66 chars", error_code="E_INVALID_PUBKEY")
        try:
            raw = bytes.fromhex(pubkey)
        except ValueError as exc:
            raise P2PError(f"{name} is not valid hex", error_code="E_INVALID_PUBKEY") from exc
        if len(raw) != 33:
            raise P2PError(f"{name} hex must decode to 33 bytes", error_code="E_INVALID_PUBKEY")
    elif isinstance(pubkey, (bytes, bytearray)):
        raw = bytes(pubkey)
    else:
        raise P2PError(f"{name} must be 33 bytes or 66-char hex", error_code="E_INVALID_PUBKEY")
    try:
        validate_pubkey(raw)
    except CryptoError as exc:
        raise P2PError(f"{name} is not a valid compressed public key", error_code="E_INVALID_PUBKEY") from exc
    return raw


# ---------------------------------------------------------------------------
# Canonical P2P Verbs
# ---------------------------------------------------------------------------


class EnvelopeVerb(str, Enum):
    """Canonical Valun founder-offline P2P protocol verbs."""

    HELLO = "HELLO"
    OFFER = "OFFER"
    ACCEPT = "ACCEPT"
    DECLINE = "DECLINE"
    DELIVERY = "DELIVERY"
    QUOTE_REQ = "QUOTE_REQ"
    QUOTE_RESP = "QUOTE_RESP"
    CLEAR_PROPOSE = "CLEAR_PROPOSE"
    CLEAR_PREPARE = "CLEAR_PREPARE"
    CLEAR_COMMIT = "CLEAR_COMMIT"
    V17_BATCH_PROPOSE = "V17_BATCH_PROPOSE"
    V17_BATCH_COSIGN = "V17_BATCH_COSIGN"
    V17_BATCH_FINALIZE = "V17_BATCH_FINALIZE"
    REFRESH = "REFRESH"
    FAULT_PROOF = "FAULT_PROOF"
    ACK = "ACK"


# ---------------------------------------------------------------------------
# PeerCard
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PeerCard:
    """Signed static peer identity card exchanged out-of-band or via GET /valun/p2p/card."""

    peer_id: str
    bank_pubkey33: bytes
    endpoint_url: str
    capabilities: tuple[str, ...]
    created_at: int
    signature65: bytes = b""
    pq_hybrid_pubkey: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.peer_id, str) or not (1 <= len(self.peer_id) <= 128):
            raise P2PError("peer_id must be a non-empty string (<= 128 chars)", error_code="E_INVALID_CARD")
        try:
            self.peer_id.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise P2PError("peer_id contains unpaired UTF-16 surrogate", error_code="E_INVALID_CARD") from exc
        pk = _normalize_pubkey33(self.bank_pubkey33, "bank_pubkey33")
        object.__setattr__(self, "bank_pubkey33", pk)
        clean_url = _validate_endpoint_url(self.endpoint_url)
        object.__setattr__(self, "endpoint_url", clean_url)
        if isinstance(self.capabilities, list):
            caps = tuple(self.capabilities)
        elif isinstance(self.capabilities, tuple):
            caps = self.capabilities
        else:
            raise P2PError("capabilities must be a tuple or list of strings", error_code="E_INVALID_CARD")
        for cap in caps:
            if not isinstance(cap, str) or not cap or len(cap) > 64:
                raise P2PError(f"invalid capability {cap!r}", error_code="E_INVALID_CARD")
            try:
                cap.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise P2PError("capability contains unpaired UTF-16 surrogate", error_code="E_INVALID_CARD") from exc
        norm_caps = tuple(sorted(set(caps)))
        object.__setattr__(self, "capabilities", norm_caps)
        check_atomic_u64(self.created_at, allow_zero=True, name="created_at")
        if isinstance(self.signature65, bytearray):
            object.__setattr__(self, "signature65", bytes(self.signature65))
        if not isinstance(self.signature65, bytes) or len(self.signature65) not in (0, 65):
            raise P2PError("PeerCard signature65 must be 0 (unsigned) or 65 bytes", error_code="E_INVALID_CARD")
        raw_pq = self.pq_hybrid_pubkey
        if raw_pq in (b"", "", None):
            object.__setattr__(self, "pq_hybrid_pubkey", b"")
        elif isinstance(raw_pq, (bytes, bytearray, str)):
            try:
                x_pk, mlkem_ek = split_composite_pubkey(raw_pq)
            except (ValueError, TypeError) as exc:
                raise P2PError(f"invalid PeerCard pq_hybrid_pubkey: {exc}", error_code="E_INVALID_CARD") from exc
            object.__setattr__(self, "pq_hybrid_pubkey", x_pk + mlkem_ek)
        else:
            raise P2PError("PeerCard pq_hybrid_pubkey must be 0 or 1216 bytes", error_code="E_INVALID_CARD")

    def unsigned_cbor_map(self) -> dict[int, Any]:
        m: dict[int, Any] = {
            0: 1,  # card format version
            1: self.peer_id,
            2: self.bank_pubkey33,
            3: self.endpoint_url,
            4: list(self.capabilities),
            5: self.created_at,
        }
        if self.pq_hybrid_pubkey:
            m[7] = self.pq_hybrid_pubkey
        return m

    def signing_digest(self) -> bytes:
        return domain_hash_cbor("valun/p2p/peer-card/1", self.unsigned_cbor_map())

    def card_id(self) -> bytes:
        m = self.unsigned_cbor_map()
        m[6] = self.signature65
        return domain_hash_cbor("valun/p2p/peer-card-signed/1", m)

    def sign(self, keypair: KeyPair) -> PeerCard:
        if keypair.pubkey != self.bank_pubkey33:
            raise InvalidSignatureError("keypair pubkey does not match PeerCard.bank_pubkey33")
        return self.sign_with(keypair.sign)

    def sign_with(self, sign_fn: Callable[[bytes], bytes]) -> PeerCard:
        sig = bytes(sign_fn(self.signing_digest()))
        card = PeerCard(
            peer_id=self.peer_id,
            bank_pubkey33=self.bank_pubkey33,
            endpoint_url=self.endpoint_url,
            capabilities=self.capabilities,
            created_at=self.created_at,
            signature65=sig,
            pq_hybrid_pubkey=self.pq_hybrid_pubkey,
        )
        if not card.verify():
            raise InvalidSignatureError("produced PeerCard signature failed self-verification")
        return card

    def verify(self) -> bool:
        if len(self.signature65) != 65:
            return False
        return schnorr_verify(self.signature65, self.signing_digest(), self.bank_pubkey33)

    def to_cbor(self) -> bytes:
        m = self.unsigned_cbor_map()
        m[6] = self.signature65
        raw = cbor_encode(m)
        if len(raw) > MAX_PEER_CARD_BYTES:
            raise EnvelopeSizeError(f"PeerCard CBOR {len(raw)}B exceeds {MAX_PEER_CARD_BYTES}B limit")
        return raw

    @classmethod
    def from_cbor(cls, data: bytes) -> PeerCard:
        if not isinstance(data, (bytes, bytearray)):
            raise P2PError("PeerCard payload must be bytes", error_code="E_INVALID_CBOR")
        if len(data) > MAX_PEER_CARD_BYTES:
            raise EnvelopeSizeError("PeerCard payload missing or exceeds size limit")
        try:
            obj = cbor_decode(bytes(data))
        except CborError as exc:
            raise P2PError(f"malformed PeerCard CBOR: {exc}", error_code="E_INVALID_CBOR") from exc
        if (
            not isinstance(obj, dict)
            or not all(type(k) is int for k in obj.keys())
            or set(obj.keys()) not in (
                {0, 1, 2, 3, 4, 5, 6},
                {0, 1, 2, 3, 4, 5, 6, 7},
            )
        ):
            raise P2PError("PeerCard CBOR schema mismatch", error_code="E_INVALID_CARD")
        if type(obj[0]) is not int or obj[0] != 1:
            raise P2PError(f"unsupported PeerCard version {obj[0]!r}", error_code="E_INVALID_CARD")
        if not isinstance(obj[2], bytes):
            raise P2PError("PeerCard bank_pubkey33 must be CBOR byte string", error_code="E_INVALID_CARD")
        if not isinstance(obj[4], list):
            raise P2PError("PeerCard capabilities must be a CBOR array", error_code="E_INVALID_CARD")
        pq_pk = b""
        if 7 in obj:
            if not isinstance(obj[7], bytes) or len(obj[7]) != COMPOSITE_PUBKEY_BYTES:
                raise P2PError("PeerCard CBOR pq_hybrid_pubkey must be 1216 bytes", error_code="E_INVALID_CARD")
            pq_pk = obj[7]
        card = cls(
            peer_id=obj[1],
            bank_pubkey33=obj[2],
            endpoint_url=obj[3],
            capabilities=tuple(obj[4]),
            created_at=obj[5],
            signature65=obj[6],
            pq_hybrid_pubkey=pq_pk,
        )
        if card.endpoint_url != obj[3] or list(card.capabilities) != obj[4]:
            raise P2PError("non-canonical PeerCard endpoint_url or capabilities order", error_code="E_INVALID_CARD")
        return card


# ---------------------------------------------------------------------------
# SignedEnvelope
# ---------------------------------------------------------------------------


def compute_envelope_id(
    *,
    verb: EnvelopeVerb | str,
    sender_pubkey33: bytes,
    recipient_pubkey33: bytes,
    seq: int,
    prev_hash32: bytes,
    timestamp_ms: int,
    payload: dict[str, Any],
) -> bytes:
    """Compute canonical 32-byte BLAKE2b-256 domain commitment for a SignedEnvelope."""
    v = verb if isinstance(verb, EnvelopeVerb) else EnvelopeVerb(verb)
    return domain_hash_cbor(
        "valun/p2p/envelope/1",
        {
            0: 1,  # envelope protocol version
            1: v.value,
            2: sender_pubkey33,
            3: recipient_pubkey33,
            4: seq,
            5: prev_hash32,
            6: timestamp_ms,
            7: payload,
        },
    )


@dataclass(frozen=True)
class SignedEnvelope:
    """Canonical deterministic RFC 8949 CBOR P2P envelope (<= 256 KiB)."""

    envelope_id: bytes
    verb: EnvelopeVerb
    sender_pubkey33: bytes
    recipient_pubkey33: bytes
    seq: int
    prev_hash32: bytes
    timestamp_ms: int
    payload: dict[str, Any]
    signature65: bytes = b""

    def __post_init__(self) -> None:
        if isinstance(self.verb, str) and not isinstance(self.verb, EnvelopeVerb):
            try:
                object.__setattr__(self, "verb", EnvelopeVerb(self.verb))
            except ValueError as exc:
                raise P2PError(f"unknown P2P verb {self.verb!r}", error_code="E_UNKNOWN_VERB") from exc
        if not isinstance(self.verb, EnvelopeVerb):
            raise P2PError(f"invalid verb type {type(self.verb).__name__}", error_code="E_UNKNOWN_VERB")
        if isinstance(self.envelope_id, bytearray):
            object.__setattr__(self, "envelope_id", bytes(self.envelope_id))
        if not isinstance(self.envelope_id, bytes) or len(self.envelope_id) != 32:
            raise P2PError("envelope_id must be exactly 32 bytes", error_code="E_INVALID_ENVELOPE")
        sender = _normalize_pubkey33(self.sender_pubkey33, "sender_pubkey33")
        recip = _normalize_pubkey33(self.recipient_pubkey33, "recipient_pubkey33")
        object.__setattr__(self, "sender_pubkey33", sender)
        object.__setattr__(self, "recipient_pubkey33", recip)
        check_atomic_u64(self.seq, allow_zero=True, name="seq")
        if isinstance(self.prev_hash32, bytearray):
            object.__setattr__(self, "prev_hash32", bytes(self.prev_hash32))
        if not isinstance(self.prev_hash32, bytes) or len(self.prev_hash32) != 32:
            raise P2PError("prev_hash32 must be exactly 32 bytes", error_code="E_INVALID_ENVELOPE")
        check_atomic_u64(self.timestamp_ms, allow_zero=True, name="timestamp_ms")
        if not isinstance(self.payload, dict):
            raise P2PError("envelope payload must be a dict", error_code="E_INVALID_ENVELOPE")
        if isinstance(self.signature65, bytearray):
            object.__setattr__(self, "signature65", bytes(self.signature65))
        if not isinstance(self.signature65, bytes) or len(self.signature65) not in (0, 65):
            raise P2PError("signature65 must be 0 or 65 bytes", error_code="E_INVALID_ENVELOPE")

    def expected_envelope_id(self) -> bytes:
        return compute_envelope_id(
            verb=self.verb,
            sender_pubkey33=self.sender_pubkey33,
            recipient_pubkey33=self.recipient_pubkey33,
            seq=self.seq,
            prev_hash32=self.prev_hash32,
            timestamp_ms=self.timestamp_ms,
            payload=self.payload,
        )

    @classmethod
    def create_and_sign(
        cls,
        *,
        verb: EnvelopeVerb | str,
        sender_pubkey33: bytes,
        recipient_pubkey33: bytes,
        seq: int,
        prev_hash32: bytes,
        payload: dict[str, Any],
        sign_fn: Callable[[bytes], bytes],
        timestamp_ms: int | None = None,
    ) -> SignedEnvelope:
        v = verb if isinstance(verb, EnvelopeVerb) else EnvelopeVerb(verb)
        ts = _now_ms(timestamp_ms)
        sender = _normalize_pubkey33(sender_pubkey33, "sender_pubkey33")
        recip = _normalize_pubkey33(recipient_pubkey33, "recipient_pubkey33")
        env_id = compute_envelope_id(
            verb=v,
            sender_pubkey33=sender,
            recipient_pubkey33=recip,
            seq=seq,
            prev_hash32=prev_hash32,
            timestamp_ms=ts,
            payload=payload,
        )
        sig = bytes(sign_fn(env_id))
        env = cls(
            envelope_id=env_id,
            verb=v,
            sender_pubkey33=sender,
            recipient_pubkey33=recip,
            seq=seq,
            prev_hash32=prev_hash32,
            timestamp_ms=ts,
            payload=payload,
            signature65=sig,
        )
        # Enforce 256 KiB canonical CBOR wire cap on creation
        env.to_cbor()
        return env

    def verify(self) -> bool:
        """Verify canonical envelope_id binding, <= 256 KiB wire bound, and sender Schnorr signature."""
        if len(self.signature65) != 65:
            return False
        try:
            if self.envelope_id != self.expected_envelope_id():
                return False
            self.to_cbor()
        except (P2PError, CborError, ValueError):
            return False
        return schnorr_verify(self.signature65, self.envelope_id, self.sender_pubkey33)

    def to_cbor(self) -> bytes:
        raw = cbor_encode(
            {
                0: 1,  # wire version
                1: self.envelope_id,
                2: self.verb.value,
                3: self.sender_pubkey33,
                4: self.recipient_pubkey33,
                5: self.seq,
                6: self.prev_hash32,
                7: self.timestamp_ms,
                8: self.payload,
                9: self.signature65,
            }
        )
        if len(raw) > MAX_ENVELOPE_BYTES:
            raise EnvelopeSizeError(
                f"encoded SignedEnvelope {len(raw)} bytes exceeds {MAX_ENVELOPE_BYTES}-byte (256 KiB) ceiling"
            )
        return raw

    @classmethod
    def from_cbor(cls, data: bytes) -> SignedEnvelope:
        if not isinstance(data, (bytes, bytearray)):
            raise P2PError("envelope input must be bytes", error_code="E_INVALID_CBOR")
        if len(data) > MAX_ENVELOPE_BYTES:
            raise EnvelopeSizeError(
                f"incoming envelope {len(data)} bytes exceeds {MAX_ENVELOPE_BYTES}-byte (256 KiB) ceiling"
            )
        try:
            obj = cbor_decode(bytes(data))
        except CborError as exc:
            raise P2PError(f"malformed envelope CBOR: {exc}", error_code="E_INVALID_CBOR") from exc
        if (
            not isinstance(obj, dict)
            or not all(type(k) is int for k in obj.keys())
            or set(obj.keys()) != {0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
        ):
            raise P2PError("SignedEnvelope CBOR schema mismatch", error_code="E_INVALID_ENVELOPE")
        if type(obj[0]) is not int or obj[0] != 1:
            raise P2PError(f"unsupported SignedEnvelope version {obj[0]!r}", error_code="E_INVALID_ENVELOPE")
        if not isinstance(obj[2], str) or not isinstance(obj[3], bytes) or not isinstance(obj[4], bytes):
            raise P2PError("SignedEnvelope verb/pubkey CBOR type mismatch", error_code="E_INVALID_ENVELOPE")
        return cls(
            envelope_id=obj[1],
            verb=obj[2],
            sender_pubkey33=obj[3],
            recipient_pubkey33=obj[4],
            seq=obj[5],
            prev_hash32=obj[6],
            timestamp_ms=obj[7],
            payload=obj[8],
            signature65=obj[9],
        )


# ---------------------------------------------------------------------------
# Peer Equivocation Proof (Conflicting Validly Signed Envelopes at Same Seq)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PeerEquivocationProof:
    """Self-verifying cryptographic proof that `sender_pubkey33` double-signed two envelopes at `seq`."""

    sender_pubkey33: bytes
    recipient_pubkey33: bytes
    seq: int
    envelope_a_cbor: bytes
    envelope_b_cbor: bytes
    detected_at_ms: int

    def __post_init__(self) -> None:
        sender = _normalize_pubkey33(self.sender_pubkey33, "sender_pubkey33")
        recip = _normalize_pubkey33(self.recipient_pubkey33, "recipient_pubkey33")
        object.__setattr__(self, "sender_pubkey33", sender)
        object.__setattr__(self, "recipient_pubkey33", recip)
        check_atomic_u64(self.seq, allow_zero=True, name="seq")
        if not isinstance(self.envelope_a_cbor, (bytes, bytearray)) or len(self.envelope_a_cbor) > MAX_ENVELOPE_BYTES:
            raise P2PError("envelope_a_cbor must be bytes <= MAX_ENVELOPE_BYTES", error_code="E_INVALID_PROOF")
        if not isinstance(self.envelope_b_cbor, (bytes, bytearray)) or len(self.envelope_b_cbor) > MAX_ENVELOPE_BYTES:
            raise P2PError("envelope_b_cbor must be bytes <= MAX_ENVELOPE_BYTES", error_code="E_INVALID_PROOF")
        object.__setattr__(self, "envelope_a_cbor", bytes(self.envelope_a_cbor))
        object.__setattr__(self, "envelope_b_cbor", bytes(self.envelope_b_cbor))
        check_atomic_u64(self.detected_at_ms, allow_zero=True, name="detected_at_ms")

    def proof_id(self) -> bytes:
        a = SignedEnvelope.from_cbor(self.envelope_a_cbor)
        b = SignedEnvelope.from_cbor(self.envelope_b_cbor)
        id_lo, id_hi = (a.envelope_id, b.envelope_id) if a.envelope_id <= b.envelope_id else (b.envelope_id, a.envelope_id)
        return domain_hash_cbor(
            "valun/p2p/equivocation-proof/1",
            {
                0: 1,
                1: self.sender_pubkey33,
                2: self.recipient_pubkey33,
                3: self.seq,
                4: id_lo,
                5: id_hi,
            },
        )

    def verify(self) -> bool:
        try:
            env_a = SignedEnvelope.from_cbor(self.envelope_a_cbor)
            env_b = SignedEnvelope.from_cbor(self.envelope_b_cbor)
        except P2PError:
            return False
        if not (env_a.verify() and env_b.verify()):
            return False
        if env_a.sender_pubkey33 != self.sender_pubkey33 or env_b.sender_pubkey33 != self.sender_pubkey33:
            return False
        if env_a.recipient_pubkey33 != self.recipient_pubkey33 or env_b.recipient_pubkey33 != self.recipient_pubkey33:
            return False
        if env_a.seq != self.seq or env_b.seq != self.seq:
            return False
        return env_a.envelope_id != env_b.envelope_id

    def to_cbor(self) -> bytes:
        return cbor_encode(
            {
                0: 1,
                1: self.sender_pubkey33,
                2: self.recipient_pubkey33,
                3: self.seq,
                4: self.envelope_a_cbor,
                5: self.envelope_b_cbor,
                6: self.detected_at_ms,
            }
        )

    @classmethod
    def from_cbor(cls, data: bytes) -> PeerEquivocationProof:
        if not isinstance(data, (bytes, bytearray)):
            raise P2PError("PeerEquivocationProof input must be bytes", error_code="E_INVALID_CBOR")
        if len(data) > MAX_ENVELOPE_BYTES * 3:
            raise EnvelopeSizeError("PeerEquivocationProof exceeds size limit")
        try:
            obj = cbor_decode(bytes(data))
        except CborError as exc:
            raise P2PError(f"malformed PeerEquivocationProof CBOR: {exc}", error_code="E_INVALID_CBOR") from exc
        if (
            not isinstance(obj, dict)
            or not all(type(k) is int for k in obj.keys())
            or set(obj.keys()) != {0, 1, 2, 3, 4, 5, 6}
            or type(obj[0]) is not int
            or obj[0] != 1
        ):
            raise P2PError("PeerEquivocationProof CBOR schema mismatch", error_code="E_INVALID_PROOF")
        if not isinstance(obj[1], bytes) or not isinstance(obj[2], bytes):
            raise P2PError("PeerEquivocationProof pubkeys must be CBOR byte strings", error_code="E_INVALID_PROOF")
        return cls(
            sender_pubkey33=obj[1],
            recipient_pubkey33=obj[2],
            seq=obj[3],
            envelope_a_cbor=obj[4],
            envelope_b_cbor=obj[5],
            detected_at_ms=obj[6],
        )


# ---------------------------------------------------------------------------
# SQLite WAL Peer Directory, Directed Monotonic Sequence Log & Quarantine
# ---------------------------------------------------------------------------

P2P_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS p2p_peers (
    bank_pubkey TEXT PRIMARY KEY,
    peer_id TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    card_cbor BLOB NOT NULL,
    registered_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS p2p_outbound_log (
    recipient_pubkey TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK(seq >= 1),
    envelope_id TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    verb TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    raw_cbor BLOB NOT NULL,
    delivery_state TEXT NOT NULL DEFAULT 'DIRECT',
    expect_inline_response INTEGER NOT NULL DEFAULT 0,
    ack_cbor BLOB,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (recipient_pubkey, seq)
) STRICT;

CREATE TABLE IF NOT EXISTS p2p_inbound_log (
    sender_pubkey TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK(seq >= 1),
    envelope_id TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    verb TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    raw_cbor BLOB NOT NULL,
    ack_cbor BLOB NOT NULL,
    PRIMARY KEY (sender_pubkey, seq)
) STRICT;

CREATE TABLE IF NOT EXISTS quarantined_peers (
    sender_pubkey TEXT PRIMARY KEY,
    proof_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    seq INTEGER NOT NULL,
    envelope_a_id TEXT NOT NULL,
    envelope_b_id TEXT NOT NULL,
    proof_cbor BLOB NOT NULL,
    quarantined_at_ms INTEGER NOT NULL
) STRICT;
"""


@dataclass(frozen=True)
class InboundCheckResult:
    """Outcome of checking an inbound envelope against quarantine & monotonic sequence log."""

    status: str  # "NEW" | "DUPLICATE"
    envelope: SignedEnvelope
    cached_ack_cbor: bytes | None = None


class PeerSequenceStore:
    """SQLite WAL persisted peer directory, directed `(seq, prev_hash)` logs, and local quarantine."""

    def __init__(
        self,
        *,
        local_pubkey33: bytes,
        db_path: str | Path | None = None,
        conn: sqlite3.Connection | None = None,
        lock: threading.RLock | None = None,
    ) -> None:
        self.local_pubkey33 = _normalize_pubkey33(local_pubkey33, "local_pubkey33")
        if conn is not None:
            self._conn = conn
            self._lock = lock if lock is not None else threading.RLock()
            self._owns_conn = False
        else:
            path_str = ":memory:" if db_path is None else str(db_path)
            self._conn = sqlite3.connect(
                path_str,
                isolation_level=None,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._lock = lock if lock is not None else threading.RLock()
            self._owns_conn = True

        self._init_schema()
        # In-memory fast cache for hot duplicate-replay checks: (sender_hex, seq) -> (env_id_hex, raw_cbor, ack_cbor)
        self._dup_cache: dict[tuple[str, int], tuple[str, bytes, bytes]] = {}
        # Exact bit-for-bit verified raw CBOR replay cache: raw_cbor -> (sender_hex, ack_cbor)
        self._raw_dup_cache: dict[bytes, tuple[str, bytes]] = {}
        self._quarantine_cache: set[str] = set()
        self._warm_caches()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(P2P_SCHEMA_SQL)
            out_cols = {
                str(r[1])
                for r in self._conn.execute("PRAGMA table_info(p2p_outbound_log)").fetchall()
            }
            migrations = (
                ("delivery_state", "ALTER TABLE p2p_outbound_log ADD COLUMN delivery_state TEXT NOT NULL DEFAULT 'DIRECT'"),
                ("expect_inline_response", "ALTER TABLE p2p_outbound_log ADD COLUMN expect_inline_response INTEGER NOT NULL DEFAULT 0"),
                ("ack_cbor", "ALTER TABLE p2p_outbound_log ADD COLUMN ack_cbor BLOB"),
                ("attempt_count", "ALTER TABLE p2p_outbound_log ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0"),
                ("last_error", "ALTER TABLE p2p_outbound_log ADD COLUMN last_error TEXT"),
                ("updated_at_ms", "ALTER TABLE p2p_outbound_log ADD COLUMN updated_at_ms INTEGER NOT NULL DEFAULT 0"),
            )
            for col_name, ddl in migrations:
                if col_name not in out_cols:
                    self._conn.execute(ddl)
            self._conn.execute("PRAGMA foreign_keys=ON;")

    def _warm_caches(self) -> None:
        with self._lock:
            q_rows = self._conn.execute("SELECT sender_pubkey FROM quarantined_peers").fetchall()
            self._quarantine_cache = {str(r["sender_pubkey"]) for r in q_rows}
            in_rows = self._conn.execute(
                "SELECT sender_pubkey, seq, envelope_id, raw_cbor, ack_cbor FROM p2p_inbound_log"
            ).fetchall()
            self._dup_cache = {
                (str(r["sender_pubkey"]), int(r["seq"])): (
                    str(r["envelope_id"]),
                    bytes(r["raw_cbor"]),
                    bytes(r["ack_cbor"]),
                )
                for r in in_rows
            }
            self._raw_dup_cache = {
                bytes(r["raw_cbor"]): (str(r["sender_pubkey"]), bytes(r["ack_cbor"]))
                for r in in_rows
            }

    def close(self) -> None:
        if self._owns_conn:
            with self._lock:
                self._conn.close()

    def _begin(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")

    def _commit(self) -> None:
        self._conn.execute("COMMIT")

    def _rollback(self) -> None:
        if self._conn.in_transaction:
            self._conn.execute("ROLLBACK")

    # -----------------------------------------------------------------------
    # Peer Directory
    # -----------------------------------------------------------------------

    def register_peer(self, card: PeerCard, *, now_ts: int | None = None) -> PeerCard:
        if not card.verify():
            raise InvalidSignatureError("PeerCard failed secp256k1 Schnorr verification")
        ts = int(time.time()) if now_ts is None else int(now_ts)
        pk_hex = card.bank_pubkey33.hex()
        caps_json = jcs_encode(list(card.capabilities)).decode("utf-8")
        card_cbor = card.to_cbor()
        with self._lock:
            self._begin()
            try:
                self._conn.execute(
                    """
                    INSERT INTO p2p_peers (
                        bank_pubkey, peer_id, endpoint_url, capabilities_json,
                        created_at, card_cbor, registered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(bank_pubkey) DO UPDATE SET
                        peer_id = excluded.peer_id,
                        endpoint_url = excluded.endpoint_url,
                        capabilities_json = excluded.capabilities_json,
                        created_at = excluded.created_at,
                        card_cbor = excluded.card_cbor,
                        registered_at = excluded.registered_at
                    """,
                    (pk_hex, card.peer_id, card.endpoint_url, caps_json, card.created_at, card_cbor, ts),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
        return card

    def get_peer(self, pubkey: bytes | str) -> PeerCard:
        pk_hex = _normalize_pubkey33(pubkey).hex()
        with self._lock:
            row = self._conn.execute(
                "SELECT card_cbor FROM p2p_peers WHERE bank_pubkey = ?", (pk_hex,)
            ).fetchone()
            if row is None:
                raise P2PError(f"peer {pk_hex[:16]}... is not registered", error_code="E_UNKNOWN_PEER")
            return PeerCard.from_cbor(bytes(row["card_cbor"]))

    def list_peers(self) -> list[PeerCard]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT card_cbor FROM p2p_peers ORDER BY bank_pubkey ASC"
            ).fetchall()
            return [PeerCard.from_cbor(bytes(r["card_cbor"])) for r in rows]

    # -----------------------------------------------------------------------
    # Quarantine Management
    # -----------------------------------------------------------------------

    def is_quarantined(self, sender_pubkey: bytes | str) -> bool:
        pk_hex = _normalize_pubkey33(sender_pubkey).hex()
        with self._lock:
            if pk_hex in self._quarantine_cache:
                return True
            row = self._conn.execute(
                "SELECT 1 FROM quarantined_peers WHERE sender_pubkey = ?", (pk_hex,)
            ).fetchone()
            if row is not None:
                self._quarantine_cache.add(pk_hex)
                return True
            return False

    def quarantine_peer(self, proof: PeerEquivocationProof, *, reason: str = "equivocation") -> str:
        if not proof.verify():
            raise InvalidSignatureError("cannot quarantine peer with invalid PeerEquivocationProof")
        sender_hex = proof.sender_pubkey33.hex()
        pid_hex = proof.proof_id().hex()
        env_a = SignedEnvelope.from_cbor(proof.envelope_a_cbor)
        env_b = SignedEnvelope.from_cbor(proof.envelope_b_cbor)
        proof_cbor = proof.to_cbor()
        with self._lock:
            self._begin()
            try:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO quarantined_peers (
                        sender_pubkey, proof_id, reason, seq,
                        envelope_a_id, envelope_b_id, proof_cbor, quarantined_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sender_hex,
                        pid_hex,
                        reason,
                        proof.seq,
                        env_a.envelope_id.hex(),
                        env_b.envelope_id.hex(),
                        proof_cbor,
                        proof.detected_at_ms,
                    ),
                )
                self._commit()
                self._quarantine_cache.add(sender_hex)
            except Exception:
                self._rollback()
                raise
        return pid_hex

    def get_quarantine_record(self, sender_pubkey: bytes | str) -> dict[str, Any] | None:
        pk_hex = _normalize_pubkey33(sender_pubkey).hex()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM quarantined_peers WHERE sender_pubkey = ?", (pk_hex,)
            ).fetchone()
            if row is None:
                return None
            return {
                "sender_pubkey": row["sender_pubkey"],
                "proof_id": row["proof_id"],
                "reason": row["reason"],
                "seq": int(row["seq"]),
                "envelope_a_id": row["envelope_a_id"],
                "envelope_b_id": row["envelope_b_id"],
                "proof_cbor": bytes(row["proof_cbor"]),
                "proof": PeerEquivocationProof.from_cbor(bytes(row["proof_cbor"])),
                "quarantined_at_ms": int(row["quarantined_at_ms"]),
            }

    def list_quarantined_peers(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM quarantined_peers ORDER BY sender_pubkey ASC"
            ).fetchall()
            return [
                {
                    "sender_pubkey": r["sender_pubkey"],
                    "proof_id": r["proof_id"],
                    "reason": r["reason"],
                    "seq": int(r["seq"]),
                    "envelope_a_id": r["envelope_a_id"],
                    "envelope_b_id": r["envelope_b_id"],
                    "quarantined_at_ms": int(r["quarantined_at_ms"]),
                }
                for r in rows
            ]

    # -----------------------------------------------------------------------
    # Outbound Directed Sequence Log
    # -----------------------------------------------------------------------

    _VALID_DELIVERY_STATES = frozenset(
        {"DIRECT", "PENDING", "ACKED_RESPONSE_PENDING", "ACKED", "INLINE", "REJECTED"}
    )

    @staticmethod
    def _row_to_outbound_record(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "recipient_pubkey": str(row["recipient_pubkey"]),
            "seq": int(row["seq"]),
            "envelope_id": str(row["envelope_id"]),
            "prev_hash": str(row["prev_hash"]),
            "verb": str(row["verb"]),
            "timestamp_ms": int(row["timestamp_ms"]),
            "raw_cbor": bytes(row["raw_cbor"]),
            "delivery_state": str(row["delivery_state"]),
            "expect_inline_response": bool(row["expect_inline_response"]),
            "ack_cbor": bytes(row["ack_cbor"]) if row["ack_cbor"] is not None else None,
            "attempt_count": int(row["attempt_count"]),
            "last_error": str(row["last_error"]) if row["last_error"] is not None else None,
            "updated_at_ms": int(row["updated_at_ms"]),
        }

    def create_next_outbound(
        self,
        *,
        recipient_pubkey33: bytes,
        verb: EnvelopeVerb | str,
        payload: dict[str, Any],
        sign_fn: Callable[[bytes], bytes],
        timestamp_ms: int | None = None,
        delivery_state: str = "DIRECT",
        expect_inline_response: bool = False,
        require_no_pending: bool = False,
    ) -> SignedEnvelope:
        """Atomically allocate next `(seq, prev_hash32)` for `recipient_pubkey33`, sign, and persist."""
        recip = _normalize_pubkey33(recipient_pubkey33, "recipient_pubkey33")
        recip_hex = recip.hex()
        if delivery_state not in self._VALID_DELIVERY_STATES:
            raise P2PError(f"invalid outbound delivery_state {delivery_state!r}", error_code="E_INVALID_OUTBOX_STATE")
        ts = _now_ms(timestamp_ms)
        with self._lock:
            self._begin()
            try:
                if require_no_pending:
                    pending = self._conn.execute(
                        """
                        SELECT seq, verb, delivery_state FROM p2p_outbound_log
                        WHERE recipient_pubkey = ? AND delivery_state = 'PENDING'
                        ORDER BY seq ASC LIMIT 1
                        """,
                        (recip_hex,),
                    ).fetchone()
                    if pending is not None:
                        raise P2PError(
                            f"cannot allocate next outbound seq for {recip_hex[:16]}... while "
                            f"seq={int(pending['seq'])} ({pending['verb']}) is {pending['delivery_state']}",
                            error_code="E_OUTBOX_PENDING",
                        )

                last = self._conn.execute(
                    """
                    SELECT seq, envelope_id FROM p2p_outbound_log
                    WHERE recipient_pubkey = ?
                    ORDER BY seq DESC LIMIT 1
                    """,
                    (recip_hex,),
                ).fetchone()
                if last is None:
                    next_seq = 1
                    prev_hash = ZERO_HASH32
                else:
                    next_seq = int(last["seq"]) + 1
                    prev_hash = bytes.fromhex(str(last["envelope_id"]))

                env = SignedEnvelope.create_and_sign(
                    verb=verb,
                    sender_pubkey33=self.local_pubkey33,
                    recipient_pubkey33=recip,
                    seq=next_seq,
                    prev_hash32=prev_hash,
                    payload=payload,
                    sign_fn=sign_fn,
                    timestamp_ms=ts,
                )
                raw = env.to_cbor()
                self._conn.execute(
                    """
                    INSERT INTO p2p_outbound_log (
                        recipient_pubkey, seq, envelope_id, prev_hash, verb, timestamp_ms, raw_cbor,
                        delivery_state, expect_inline_response, ack_cbor, attempt_count, last_error, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        recip_hex,
                        env.seq,
                        env.envelope_id.hex(),
                        env.prev_hash32.hex(),
                        env.verb.value,
                        env.timestamp_ms,
                        raw,
                        delivery_state,
                        1 if expect_inline_response else 0,
                        None,
                        0,
                        None,
                        ts,
                    ),
                )
                self._commit()
                return env
            except Exception:
                self._rollback()
                raise

    def get_outbound_record(self, recipient_pubkey: bytes | str, seq: int) -> dict[str, Any] | None:
        pk_hex = _normalize_pubkey33(recipient_pubkey).hex()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM p2p_outbound_log WHERE recipient_pubkey = ? AND seq = ?",
                (pk_hex, int(seq)),
            ).fetchone()
            return self._row_to_outbound_record(row) if row is not None else None

    def get_outbound_range(
        self,
        recipient_pubkey: bytes | str,
        *,
        from_seq: int,
        to_seq: int,
        max_count: int = 32,
        max_total_bytes: int = MAX_ENVELOPE_BYTES - 8_192,
    ) -> list[dict[str, Any]]:
        pk_hex = _normalize_pubkey33(recipient_pubkey).hex()
        f_seq = max(1, int(from_seq))
        t_seq = max(f_seq, int(to_seq))
        lim = max(1, int(max_count))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM p2p_outbound_log
                WHERE recipient_pubkey = ? AND seq >= ? AND seq <= ?
                ORDER BY seq ASC LIMIT ?
                """,
                (pk_hex, f_seq, t_seq, lim),
            ).fetchall()
        out: list[dict[str, Any]] = []
        total_bytes = 0
        for r in rows:
            rec = self._row_to_outbound_record(r)
            item_len = len(rec["raw_cbor"])
            if total_bytes + item_len > max_total_bytes:
                break
            out.append(rec)
            total_bytes += item_len
        return out

    def list_pending_outbound(
        self,
        recipient_pubkey: bytes | str | None = None,
        *,
        include_response_pending: bool = True,
        verbs: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        states = ("PENDING", "ACKED_RESPONSE_PENDING") if include_response_pending else ("PENDING",)
        placeholders = ",".join("?" for _ in states)
        sql = f"SELECT * FROM p2p_outbound_log WHERE delivery_state IN ({placeholders})"
        params: list[Any] = list(states)
        if recipient_pubkey is not None:
            sql += " AND recipient_pubkey = ?"
            params.append(_normalize_pubkey33(recipient_pubkey).hex())
        if verbs is not None:
            v_list = [v.value if isinstance(v, EnvelopeVerb) else str(v) for v in verbs]
            if not v_list:
                return []
            v_ph = ",".join("?" for _ in v_list)
            sql += f" AND verb IN ({v_ph})"
            params.extend(v_list)
        sql += " ORDER BY recipient_pubkey ASC, seq ASC"
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_outbound_record(r) for r in rows]

    def has_pending_outbound(
        self,
        recipient_pubkey: bytes | str | None = None,
        *,
        include_response_pending: bool = True,
    ) -> bool:
        states = ("PENDING", "ACKED_RESPONSE_PENDING") if include_response_pending else ("PENDING",)
        placeholders = ",".join("?" for _ in states)
        sql = f"SELECT 1 FROM p2p_outbound_log WHERE delivery_state IN ({placeholders})"
        params: list[Any] = list(states)
        if recipient_pubkey is not None:
            sql += " AND recipient_pubkey = ?"
            params.append(_normalize_pubkey33(recipient_pubkey).hex())
        sql += " LIMIT 1"
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchone() is not None

    def record_outbound_attempt(
        self,
        recipient_pubkey: bytes | str,
        seq: int,
        *,
        error: str | None = None,
        now_ms: int | None = None,
    ) -> None:
        pk_hex = _normalize_pubkey33(recipient_pubkey).hex()
        ts = _now_ms(now_ms)
        with self._lock:
            self._begin()
            try:
                self._conn.execute(
                    """
                    UPDATE p2p_outbound_log
                    SET attempt_count = attempt_count + 1,
                        last_error = ?,
                        updated_at_ms = ?
                    WHERE recipient_pubkey = ? AND seq = ?
                    """,
                    (error, ts, pk_hex, int(seq)),
                )
                self._commit()
            except Exception:
                self._rollback()
                raise

    def mark_outbound_acked(
        self,
        recipient_pubkey: bytes | str,
        seq: int,
        *,
        ack_cbor: bytes | None = None,
        delivery_state: str = "ACKED",
        last_error: str | None = None,
        now_ms: int | None = None,
    ) -> None:
        if delivery_state not in self._VALID_DELIVERY_STATES:
            raise P2PError(f"invalid outbound delivery_state {delivery_state!r}", error_code="E_INVALID_OUTBOX_STATE")
        pk_hex = _normalize_pubkey33(recipient_pubkey).hex()
        ts = _now_ms(now_ms)
        with self._lock:
            self._begin()
            try:
                if ack_cbor is not None:
                    self._conn.execute(
                        """
                        UPDATE p2p_outbound_log
                        SET delivery_state = ?,
                            ack_cbor = ?,
                            attempt_count = attempt_count + 1,
                            last_error = ?,
                            updated_at_ms = ?
                        WHERE recipient_pubkey = ? AND seq = ?
                        """,
                        (delivery_state, bytes(ack_cbor), last_error, ts, pk_hex, int(seq)),
                    )
                else:
                    self._conn.execute(
                        """
                        UPDATE p2p_outbound_log
                        SET delivery_state = ?,
                            last_error = ?,
                            updated_at_ms = ?
                        WHERE recipient_pubkey = ? AND seq = ?
                        """,
                        (delivery_state, last_error, ts, pk_hex, int(seq)),
                    )
                self._commit()
            except Exception:
                self._rollback()
                raise

    def outbound_count(self, recipient_pubkey: bytes | str | None = None) -> int:
        with self._lock:
            if recipient_pubkey is None:
                row = self._conn.execute("SELECT COUNT(*) AS c FROM p2p_outbound_log").fetchone()
            else:
                pk_hex = _normalize_pubkey33(recipient_pubkey).hex()
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM p2p_outbound_log WHERE recipient_pubkey = ?", (pk_hex,)
                ).fetchone()
            return int(row["c"]) if row else 0

    # -----------------------------------------------------------------------
    # Inbound Directed Sequence Validation, Replay Dedup & Equivocation Guard
    # -----------------------------------------------------------------------

    def inspect_inbound(
        self,
        env: SignedEnvelope,
        *,
        raw_cbor: bytes | None = None,
        now_ms: int | None = None,
    ) -> InboundCheckResult:
        """Validate quarantine, duplicate idempotency, equivocation, signature, and monotonic `(seq, prev_hash)`."""
        sender_hex = env.sender_pubkey33.hex()
        env_id_hex = env.envelope_id.hex()
        incoming_raw = raw_cbor if raw_cbor is not None else env.to_cbor()

        with self._lock:
            # 1. Permanently refuse any already-quarantined sender
            if sender_hex in self._quarantine_cache or self.is_quarantined(env.sender_pubkey33):
                qrec = self.get_quarantine_record(env.sender_pubkey33)
                raise PeerQuarantinedError(
                    f"sender {sender_hex[:16]}... is locally quarantined",
                    proof_id=qrec["proof_id"] if qrec else None,
                )

            if env.recipient_pubkey33 != self.local_pubkey33:
                raise P2PError("envelope recipient_pubkey33 does not match local node", error_code="E_WRONG_RECIPIENT")

            if env.seq < 1:
                raise SequenceViolationError(f"directed peer envelope seq must be >= 1, got {env.seq}")

            # 2. Fast-path exact bit-for-bit duplicate check (already Schnorr-verified when recorded!)
            cached = self._dup_cache.get((sender_hex, env.seq))
            if cached is not None:
                stored_id_hex, stored_raw, stored_ack = cached
                if stored_id_hex == env_id_hex and stored_raw == incoming_raw:
                    return InboundCheckResult(status="DUPLICATE", envelope=env, cached_ack_cbor=stored_ack)

            # 3. Check persistent SQLite inbound log for (sender, seq)
            existing = self._conn.execute(
                """
                SELECT envelope_id, raw_cbor, ack_cbor
                FROM p2p_inbound_log
                WHERE sender_pubkey = ? AND seq = ?
                """,
                (sender_hex, env.seq),
            ).fetchone()

            if existing is not None:
                stored_id_hex = str(existing["envelope_id"])
                stored_raw = bytes(existing["raw_cbor"])
                stored_ack = bytes(existing["ack_cbor"])
                if stored_id_hex == env_id_hex:
                    # Same (sender, seq, envelope_id): if raw bytes differ (e.g. different valid nonce), verify sig!
                    if stored_raw != incoming_raw and not env.verify():
                        raise InvalidSignatureError("duplicate envelope_id carried invalid Schnorr signature")
                    self._dup_cache[(sender_hex, env.seq)] = (stored_id_hex, stored_raw, stored_ack)
                    return InboundCheckResult(status="DUPLICATE", envelope=env, cached_ack_cbor=stored_ack)

                # Conflicting (sender, seq) with DIFFERENT envelope_id!
                # Verify incoming signature BEFORE quarantining so unauthenticated forged junk cannot DoS honest peers.
                if not env.verify():
                    raise InvalidSignatureError("conflicting seq envelope failed Schnorr signature verification")

                proof = PeerEquivocationProof(
                    sender_pubkey33=env.sender_pubkey33,
                    recipient_pubkey33=env.recipient_pubkey33,
                    seq=env.seq,
                    envelope_a_cbor=stored_raw,
                    envelope_b_cbor=incoming_raw,
                    detected_at_ms=_now_ms(now_ms),
                )
                assert proof.verify()
                self.quarantine_peer(
                    proof,
                    reason=f"equivocation_at_seq_{env.seq}:{stored_id_hex[:12]}_vs_{env_id_hex[:12]}",
                )
                raise EquivocationDetectedError(
                    f"equivocation detected from {sender_hex[:16]}... at seq={env.seq}: "
                    f"{stored_id_hex[:12]} != {env_id_hex[:12]}",
                    proof=proof,
                )

            # 4. Brand-new (sender, seq): full secp256k1 Schnorr verification + strict monotonic chain check
            if not env.verify():
                raise InvalidSignatureError("envelope failed secp256k1 Schnorr signature verification")

            last = self._conn.execute(
                """
                SELECT seq, envelope_id FROM p2p_inbound_log
                WHERE sender_pubkey = ?
                ORDER BY seq DESC LIMIT 1
                """,
                (sender_hex,),
            ).fetchone()
            if last is None:
                if env.seq != 1:
                    raise SequenceViolationError(
                        f"first envelope from {sender_hex[:16]}... must have seq=1, got {env.seq}",
                        expected_seq=1,
                    )
                if env.prev_hash32 != ZERO_HASH32:
                    raise SequenceViolationError("first envelope (seq=1) must have prev_hash32 == 0x00*32")
            else:
                expected_seq = int(last["seq"]) + 1
                expected_prev = bytes.fromhex(str(last["envelope_id"]))
                if env.seq != expected_seq:
                    raise SequenceViolationError(
                        f"expected seq={expected_seq} from {sender_hex[:16]}..., got {env.seq}",
                        expected_seq=expected_seq,
                    )
                if env.prev_hash32 != expected_prev:
                    raise SequenceViolationError(
                        f"prev_hash32 mismatch at seq={env.seq}: expected {expected_prev.hex()[:12]}, "
                        f"got {env.prev_hash32.hex()[:12]}"
                    )

            return InboundCheckResult(status="NEW", envelope=env, cached_ack_cbor=None)

    def lookup_exact_duplicate_raw(self, raw_cbor: bytes) -> bytes | None:
        """Fast-path O(1) lookup for bit-for-bit identical already-Schnorr-verified envelopes.

        Returns cached `ack_cbor` ONLY when the exact wire bytes were previously verified & logged
        AND the sender is NOT quarantined (quarantined peers always fall through to rejection).
        """
        with self._lock:
            hit = self._raw_dup_cache.get(raw_cbor)
            if hit is None:
                return None
            sender_hex, ack_cbor = hit
            if sender_hex in self._quarantine_cache:
                return None
            return ack_cbor

    def record_inbound(self, env: SignedEnvelope, *, raw_cbor: bytes, ack_cbor: bytes) -> None:
        """Persist verified inbound envelope and its signed ACK CBOR for idempotent replay handling."""
        sender_hex = env.sender_pubkey33.hex()
        env_id_hex = env.envelope_id.hex()
        raw_b = bytes(raw_cbor)
        ack_b = bytes(ack_cbor)
        with self._lock:
            self._begin()
            try:
                self._conn.execute(
                    """
                    INSERT INTO p2p_inbound_log (
                        sender_pubkey, seq, envelope_id, prev_hash, verb,
                        timestamp_ms, raw_cbor, ack_cbor
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sender_hex,
                        env.seq,
                        env_id_hex,
                        env.prev_hash32.hex(),
                        env.verb.value,
                        env.timestamp_ms,
                        raw_b,
                        ack_b,
                    ),
                )
                self._commit()
                self._dup_cache[(sender_hex, env.seq)] = (env_id_hex, raw_b, ack_b)
                self._raw_dup_cache[raw_b] = (sender_hex, ack_b)
            except Exception:
                self._rollback()
                raise

    def inbound_count(self, sender_pubkey: bytes | str | None = None) -> int:
        with self._lock:
            if sender_pubkey is None:
                row = self._conn.execute("SELECT COUNT(*) AS c FROM p2p_inbound_log").fetchone()
            else:
                pk_hex = _normalize_pubkey33(sender_pubkey).hex()
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM p2p_inbound_log WHERE sender_pubkey = ?", (pk_hex,)
                ).fetchone()
            return int(row["c"]) if row else 0


# ---------------------------------------------------------------------------
# DirectPeerTransport (Pure-Stdlib ThreadingHTTPServer + urllib.request)
# ---------------------------------------------------------------------------


class _ValunThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def shutdown_request(self, request: Any) -> None:
        """RFC 7230 §6.6 lingering half-close: transmit FIN first, then briefly drain
        unread client bytes (<= 512 KiB / 50ms) so Winsock does not emit TCP RST on 4xx/413 closes.
        """
        try:
            request.shutdown(socket.SHUT_WR)
            request.settimeout(0.05)
            drained = 0
            while drained < 524_288:
                chunk = request.recv(65_536)
                if not chunk:
                    break
                drained += len(chunk)
        except OSError:
            pass
        self.close_request(request)


class DirectPeerTransport:
    """Direct founder-offline HTTP/CBOR P2P transport (`POST /valun/p2p/envelope`, `GET /valun/p2p/card`)."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        get_peer_card: Callable[[], PeerCard],
        on_envelope_bytes: Callable[[bytes], tuple[int, bytes]],
        get_status: Callable[[], dict[str, Any]] | None = None,
        get_bank_status: Callable[[], dict[str, Any]] | None = None,
        get_mainnet_status: Callable[[], dict[str, Any]] | None = None,
        get_proof_of_reserves: Callable[[], dict[str, Any]] | None = None,
        get_treasury_status: Callable[[], dict[str, Any]] | None = None,
        get_scale_health: Callable[[], dict[str, Any]] | None = None,
        get_keeper_status: Callable[[], dict[str, Any]] | None = None,
        get_batch_pool_status: Callable[[], dict[str, Any]] | None = None,
        get_bounty_status: Callable[[], dict[str, Any]] | None = None,
        get_attestation: Callable[[str], tuple[int, dict[str, Any]]] | None = None,
        get_l1_nipopow_bundle: Callable[[], dict[str, Any]] | None = None,
        on_bank_post: Callable[[str, dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.host = host
        self._requested_port = int(port)
        self._get_peer_card = get_peer_card
        self._on_envelope_bytes = on_envelope_bytes
        self._get_status = get_status
        self._get_bank_status = get_bank_status
        self._get_mainnet_status = get_mainnet_status
        self._get_proof_of_reserves = get_proof_of_reserves
        self._get_treasury_status = get_treasury_status
        self._get_scale_health = get_scale_health
        self._get_keeper_status = get_keeper_status
        self._get_batch_pool_status = get_batch_pool_status
        self._get_bounty_status = get_bounty_status
        self._get_attestation = get_attestation
        self._get_l1_nipopow_bundle = get_l1_nipopow_bundle
        self._on_bank_post = on_bank_post
        self._server: _ValunThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._actual_port: int | None = None
        self._state_lock = threading.Lock()

    @property
    def port(self) -> int:
        if self._actual_port is None:
            raise P2PError("DirectPeerTransport has not been started yet", error_code="E_TRANSPORT_NOT_STARTED")
        return self._actual_port

    @property
    def endpoint_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def is_running(self) -> bool:
        with self._state_lock:
            return self._server is not None

    def start(self) -> str:
        """Bind `127.0.0.1:<port>` (port 0 = OS ephemeral) and start serving in a daemon thread."""
        with self._state_lock:
            if self._server is not None:
                return self.endpoint_url

            get_card = self._get_peer_card
            handle_env = self._on_envelope_bytes
            get_status = self._get_status
            get_bank_status = self._get_bank_status
            get_mainnet_status = self._get_mainnet_status
            get_proof_of_reserves = self._get_proof_of_reserves
            get_treasury_status = self._get_treasury_status
            get_scale_health = self._get_scale_health
            get_keeper_status = self._get_keeper_status
            get_batch_pool_status = self._get_batch_pool_status
            get_bounty_status = self._get_bounty_status
            get_attestation = self._get_attestation
            get_l1_nipopow_bundle = self._get_l1_nipopow_bundle
            handle_bank_post = self._on_bank_post
            concurrency_sem = threading.BoundedSemaphore(12)
            get_concurrency_sem = threading.BoundedSemaphore(24)
            rate_lock = threading.Lock()
            rate_hits: OrderedDict[str, list[float]] = OrderedDict()
            attest_rate_hits: OrderedDict[str, list[float]] = OrderedDict()
            nipopow_rate_hits: OrderedDict[str, list[float]] = OrderedDict()
            _RATE_MAX_BUCKETS = 1024

            def _evict_rate_buckets(table: OrderedDict[str, list[float]], now_m: float, *, limit: int) -> None:
                if len(table) <= _RATE_MAX_BUCKETS:
                    return
                expired = [ip for ip, ts in table.items() if not ts or (now_m - ts[-1]) >= 60.0]
                for ip in expired:
                    table.pop(ip, None)
                if len(table) <= _RATE_MAX_BUCKETS:
                    return
                # Prefer evicting oldest low-volume/non-throttled IPs so 1-hit IP sprays cannot clear active 429 bans.
                for ip in list(table.keys()):
                    if len(table) <= _RATE_MAX_BUCKETS:
                        break
                    if len(table[ip]) < limit:
                        table.pop(ip, None)
                while len(table) > _RATE_MAX_BUCKETS:
                    table.popitem(last=False)

            def _check_heavy_rate_limit(client_ip: str, path: str, *, is_direct_localhost: bool = False) -> bool:
                if not (
                    path.startswith("/bank/mainnet/")
                    or path.startswith("/bank/privacy/zk-solvency")
                    or path.startswith("/bank/privacy/zk-range-proof")
                    or path.startswith("/bank/privacy/zk-dark-clear")
                    or path.startswith("/bank/privacy/zk-cycle-net")
                    or path.startswith("/bank/privacy/attempt-exploit")
                ):
                    return True
                if is_direct_localhost:
                    return True
                now_m = time.monotonic()
                with rate_lock:
                    bucket = [t for t in rate_hits.get(client_ip, []) if now_m - t < 60.0]
                    if len(bucket) >= 30:
                        rate_hits[client_ip] = bucket
                        rate_hits.move_to_end(client_ip)
                        return False
                    bucket.append(now_m)
                    rate_hits[client_ip] = bucket
                    rate_hits.move_to_end(client_ip)
                    _evict_rate_buckets(rate_hits, now_m, limit=30)
                    return True

            def _check_attestation_rate_limit(client_ip: str, *, is_direct_localhost: bool = False) -> bool:
                if is_direct_localhost:
                    return True
                now_m = time.monotonic()
                with rate_lock:
                    bucket = [t for t in attest_rate_hits.get(client_ip, []) if now_m - t < 60.0]
                    if len(bucket) >= 20:
                        attest_rate_hits[client_ip] = bucket
                        attest_rate_hits.move_to_end(client_ip)
                        return False
                    bucket.append(now_m)
                    attest_rate_hits[client_ip] = bucket
                    attest_rate_hits.move_to_end(client_ip)
                    _evict_rate_buckets(attest_rate_hits, now_m, limit=20)
                    return True

            def _check_nipopow_rate_limit(client_ip: str, *, is_direct_localhost: bool = False) -> bool:
                if is_direct_localhost:
                    return True
                now_m = time.monotonic()
                with rate_lock:
                    bucket = [t for t in nipopow_rate_hits.get(client_ip, []) if now_m - t < 60.0]
                    if len(bucket) >= 20:
                        nipopow_rate_hits[client_ip] = bucket
                        nipopow_rate_hits.move_to_end(client_ip)
                        return False
                    bucket.append(now_m)
                    nipopow_rate_hits[client_ip] = bucket
                    nipopow_rate_hits.move_to_end(client_ip)
                    _evict_rate_buckets(nipopow_rate_hits, now_m, limit=20)
                    return True

            def _resolve_client_ip(raw_peer_ip: str, headers: Any) -> tuple[str, bool]:
                """V094-02: Trust proxy IP headers ONLY for the configured deployment boundary."""
                is_loopback = raw_peer_ip in ("127.0.0.1", "::1")
                trust_local_proxy = (
                    os.environ.get("VALUN_TRUST_LOCAL_PROXY_HEADER", "").strip().lower() in ("1", "true", "yes")
                )
                if trust_local_proxy and is_loopback:
                    real_ip = str(headers.get("X-Real-Client-IP") or "").strip()
                    return (real_ip or raw_peer_ip), False
                if os.environ.get("FLY_APP_NAME", "").strip():
                    fly_ip = str(headers.get("Fly-Client-IP") or "").strip()
                    return (fly_ip or raw_peer_ip), False
                return raw_peer_ip, is_loopback

            class _Handler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def setup(self) -> None:
                    super().setup()
                    self.connection.settimeout(15.0)

                def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                    # Keep test & CLI stderr clean
                    return

                def _send_cors_headers(self) -> None:
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
                    self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")

                def _parse_strict_content_length(self, raw_hdr: str) -> int | None:
                    val = raw_hdr.strip()
                    if not val or not (val.isascii() and val.isdigit()):
                        return None
                    return int(val)

                def _reject_unexpected_body_framing(self) -> bool:
                    """V095-RC2-MED-01: Reject Content-Length > 0 / Transfer-Encoding on bodyless methods + close."""
                    if self.headers.get("Transfer-Encoding") is not None:
                        self._send_json(
                            400,
                            {"ok": False, "error": "E_TRANSFER_ENCODING_UNSUPPORTED"},
                            close_connection=True,
                        )
                        return True
                    cl_all = self.headers.get_all("Content-Length") or []
                    if len(cl_all) > 1:
                        self._send_json(
                            400,
                            {"ok": False, "error": "E_DUPLICATE_CONTENT_LENGTH"},
                            close_connection=True,
                        )
                        return True
                    if len(cl_all) == 1:
                        length = self._parse_strict_content_length(cl_all[0])
                        if length is None:
                            self._send_json(400, {"ok": False, "error": "E_BAD_LENGTH"}, close_connection=True)
                            return True
                        if length != 0:
                            self._send_json(
                                400,
                                {"ok": False, "error": "E_UNEXPECTED_BODY_FRAMING"},
                                close_connection=True,
                            )
                            return True
                    return False

                def _finish_response(self, body: bytes, *, close_connection: bool = False) -> None:
                    if close_connection or (
                        self.command == "POST" and not getattr(self, "_post_body_consumed", False)
                    ):
                        self.close_connection = True
                        self.send_header("Connection", "close")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)

                def _send_cbor(self, status: int, body: bytes, *, close_connection: bool = False) -> None:
                    force_close = close_connection or status in (405, 411, 413, 429, 503)
                    self.send_response(status)
                    self._send_cors_headers()
                    self.send_header("Content-Type", CBOR_CONTENT_TYPE)
                    self._finish_response(body, close_connection=force_close)

                def _send_json(
                    self,
                    status: int,
                    payload: dict[str, Any],
                    *,
                    close_connection: bool = False,
                    extra_headers: dict[str, str] | None = None,
                ) -> None:
                    force_close = close_connection or status in (405, 411, 413, 429, 503)
                    body = json.dumps(payload, sort_keys=True).encode("utf-8")
                    self.send_response(status)
                    self._send_cors_headers()
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    if extra_headers:
                        for hk, hv in extra_headers.items():
                            self.send_header(hk, hv)
                    self._finish_response(body, close_connection=force_close)

                def _method_not_allowed(self) -> None:
                    self._send_json(
                        405,
                        {"ok": False, "error": "E_METHOD_NOT_ALLOWED", "method": str(self.command or "")},
                        close_connection=True,
                        extra_headers={"Allow": "GET, HEAD, POST, OPTIONS"},
                    )

                def __getattr__(self, name: str) -> Any:
                    if name.startswith("do_"):
                        return self._method_not_allowed
                    raise AttributeError(name)

                def _send_html(self, body: bytes) -> None:
                    self.send_response(200)
                    self._send_cors_headers()
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Vary", "Accept")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self._finish_response(body)

                def _send_js(self, body: bytes) -> None:
                    self.send_response(200)
                    self._send_cors_headers()
                    self.send_header("Content-Type", "application/javascript; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self._finish_response(body)

                def do_OPTIONS(self) -> None:
                    if self._reject_unexpected_body_framing():
                        return
                    self.send_response(204)
                    self._send_cors_headers()
                    self.send_header("Allow", "GET, HEAD, POST, OPTIONS")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def do_HEAD(self) -> None:
                    # Keep GET negotiation and error responses identical. Only the final write differs.
                    self.do_GET()

                def do_GET(self) -> None:
                    if self._reject_unexpected_body_framing():
                        return
                    if not get_concurrency_sem.acquire(blocking=False):
                        self._send_json(503, {"ok": False, "error": "E_SERVER_BUSY"}, close_connection=True)
                        return
                    try:
                        self._do_get_inner()
                    finally:
                        get_concurrency_sem.release()

                def _do_get_inner(self) -> None:
                    path = urllib.parse.urlsplit(self.path).path
                    if path == "/valun/p2p/card":
                        try:
                            card = get_card()
                            self._send_cbor(200, card.to_cbor())
                        except Exception as exc:
                            self._send_cbor(500, cbor_encode({"error": "E_CARD_UNAVAILABLE", "message": str(exc)}))
                        return
                    if path == "/valun/p2p/card.json":
                        try:
                            card = get_card()
                            card_payload: dict[str, Any] = {
                                "peer_id": card.peer_id,
                                "bank_pubkey": card.bank_pubkey33.hex(),
                                "endpoint_url": card.endpoint_url,
                                "capabilities": list(card.capabilities),
                                "created_at": card.created_at,
                                "signature_hex": card.signature65.hex(),
                                "card_cbor_hex": card.to_cbor().hex(),
                                "signature_valid": card.verify(),
                            }
                            if card.pq_hybrid_pubkey:
                                card_payload["pq_hybrid_pubkey"] = card.pq_hybrid_pubkey.hex()
                                card_payload["pq_hybrid_alg"] = "X25519+ML-KEM-768"
                                card_payload["pq_hybrid_pubkey_bytes"] = len(card.pq_hybrid_pubkey)
                            self._send_json(200, card_payload)
                        except Exception as exc:
                            self._send_json(500, {"error": "E_CARD_UNAVAILABLE", "message": str(exc)})
                        return
                    if path in ("/", "/health"):
                        try:
                            if path == "/" and prefers_html(self.headers):
                                status = get_status() if get_status is not None else {"ok": True}
                                self._send_html(observatory(status, get_card()))
                                return
                            if get_status is not None:
                                self._send_json(200, get_status())
                            else:
                                card = get_card()
                                self._send_json(
                                    200,
                                    {
                                        "ok": True,
                                        "peer_id": card.peer_id,
                                        "bank_pubkey": card.bank_pubkey33.hex(),
                                        "endpoint_url": card.endpoint_url,
                                        "card_url": "/valun/p2p/card",
                                    },
                                )
                        except Exception as exc:
                            self._send_json(500, {"ok": False, "error": str(exc)})
                        return
                    if path == "/openapi.json":
                        from . import __version__ as _pkg_ver

                        spec = {
                            "openapi": "3.1.0",
                            "info": {
                                "title": "Valun Core Autonomous Clearing Bank & P2P API",
                                "version": _pkg_ver,
                                "description": (
                                    f"REST + CBOR API for Valun Core v{_pkg_ver}: live Ergo Mainnet V12-V18 vaults, "
                                    "zero-knowledge dark-pool range/solvency/cycle-netting proofs, Bitcoin-SPV header relay, "
                                    "V14B gasless tip-bounty, Intel TDX TEE attestation, and signed Proof-of-Reserves."
                                ),
                                "license": {"name": "MIT", "url": "https://github.com/fitzss/valun-core/blob/main/LICENSE"},
                            },
                            "servers": [{"url": "/", "description": "This sovereign Valun peer"}],
                            "paths": {
                                "/health": {"get": {"summary": "Node health, PeerCard pubkey & live AVL+ root", "responses": {"200": {"description": "OK"}}}},
                                "/openapi.json": {"get": {"summary": "OpenAPI 3.1.0 machine-readable schema", "responses": {"200": {"description": "OpenAPI schema"}}}},
                                "/valun/p2p/card.json": {"get": {"summary": "Schnorr-signed PeerCard (JSON)", "responses": {"200": {"description": "PeerCard JSON"}}}},
                                "/valun/p2p/card": {"get": {"summary": "Schnorr-signed PeerCard (canonical CBOR)", "responses": {"200": {"description": "PeerCard CBOR"}}}},
                                "/bank/status": {"get": {"summary": "Autonomous bank status, covenants & live Ergo Mainnet height", "responses": {"200": {"description": "Bank status"}}}},
                                "/bank/mainnet": {"get": {"summary": "Dual-node Ergo Mainnet UTXO scan, TVL & invariant watchdog", "responses": {"200": {"description": "Mainnet snapshot"}}}},
                                "/bank/reserves.json": {"get": {"summary": "Schnorr-signed Proof-of-Reserves attestation", "responses": {"200": {"description": "Signed PoR"}}}},
                                "/bank/treasury": {"get": {"summary": "Immutable Owner Treasury routing & payout log", "responses": {"200": {"description": "Treasury status"}}}},
                                "/bank/keeper": {"get": {"summary": "AutonomousBankKeeper & BitcoinHeaderRelay status", "responses": {"200": {"description": "Keeper telemetry"}}}},
                                "/bank/mainnet/bounty": {"get": {"summary": "V14B 0-signature gasless Bitcoin PoW relay tip-bounty vaults", "responses": {"200": {"description": "Bounty vaults"}}}},
                                "/bank/attestation": {"get": {"summary": "Intel TDX Confidential Space hardware attestation (OIDC+PKI) bound to caller nonce, RAM-only ephemeral key, and live state root", "responses": {"200": {"description": "Hardware attestation payload or local enclave_mode=false"}}}},
                                "/bank/l1-nipopow-bundle": {"get": {"summary": "Zero-RPC verifiable Ergo Autolykos2 NiPoPoW + Scorex AVL+ Vault UTXO proof bundle", "responses": {"200": {"description": "NiPoPoW bundle JSON"}}}},
                                "/assets/verify_attestation_browser.js": {"get": {"summary": "Browser Intel TDX + Zero-RPC NiPoPoW verifier ES module", "responses": {"200": {"description": "JavaScript ES module"}}}},
                                "/assets/nipopow_verifier.mjs": {"get": {"summary": "Zero-RPC pure-JS Ergo Autolykos2 NiPoPoW + Scorex AVL+ verifier ES module", "responses": {"200": {"description": "JavaScript ES module"}}}},
                                "/bank/mainnet/batch-pool": {"get": {"summary": "Multi-peer V17 dark-pool batch clearing queue status", "responses": {"200": {"description": "Batch pool status"}}}},
                                "/bank/quote/underwrite": {"post": {"summary": "Quote work-backed underwriting fee + V12 Action 0 blueprint", "responses": {"200": {"description": "Signed quote"}}}},
                                "/bank/quote/discount": {"post": {"summary": "Quote secondary discount desk bid + V12 Action 2 blueprint", "responses": {"200": {"description": "Signed quote"}}}},
                                "/bank/clear/quote": {"post": {"summary": "Solve multilateral circulation clearing + toll quote", "responses": {"200": {"description": "Clearing quote"}}}},
                                "/bank/privacy/zk-conservation": {"post": {"summary": "Verify V15 Pedersen split conservation + adversarial inflation check", "responses": {"200": {"description": "ZK conservation receipt"}}}},
                                "/bank/privacy/zk-solvency": {"post": {"summary": "Generate V15/V16 range-proven dark-pool solvency proof", "responses": {"200": {"description": "ZK solvency receipt"}}}},
                                "/bank/privacy/zk-range-proof": {"post": {"summary": "Generate & verify 64-bit CDS Sigma Pedersen range proof", "responses": {"200": {"description": "Range64 receipt"}}}},
                                "/bank/privacy/zk-dark-clear": {"post": {"summary": "Confidential multilateral dark-pool clearing proof", "responses": {"200": {"description": "Dark-clear receipt"}}}},
                                "/bank/privacy/zk-cycle-net": {"post": {"summary": "V18 blind multilateral cycle netting (64-bit Range64 + 5 adversarial transcripts)", "responses": {"200": {"description": "ZK cycle-net receipt"}}}},
                                "/bank/mainnet/relay/advance": {"post": {"summary": "Build 0B-proof BitcoinHeaderRelay PoW batch-append TX", "responses": {"200": {"description": "Unsigned/EIP-12 TX"}}}},
                                "/bank/mainnet/spv-clear": {"post": {"summary": "Build V14 <-> V17 Action 5 Bitcoin-SPV clearing TX", "responses": {"200": {"description": "Unsigned/EIP-12 TX"}}}},
                                "/bank/mainnet/bounty/claim": {"post": {"summary": "Build 0-signature gasless V14B relay tip-bounty claim TX", "responses": {"200": {"description": "Ready TX"}}}},
                                "/bank/mainnet/spv-catchup-plan": {"post": {"summary": "Compose chained multi-hop Bitcoin-SPV catchup TX plan", "responses": {"200": {"description": "Chained hops"}}}},
                            },
                        }
                        self._send_json(200, spec)
                        return
                    if path == "/bank/mainnet" and get_mainnet_status is not None:
                        try:
                            self._send_json(200, get_mainnet_status())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/bank/reserves.json" and get_proof_of_reserves is not None:
                        try:
                            self._send_json(200, get_proof_of_reserves())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/bank/treasury" and get_treasury_status is not None:
                        try:
                            self._send_json(200, get_treasury_status())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/bank/scale/health" and get_scale_health is not None:
                        try:
                            self._send_json(200, get_scale_health())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/bank/keeper" and get_keeper_status is not None:
                        try:
                            self._send_json(200, get_keeper_status())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/bank/mainnet/batch-pool" and get_batch_pool_status is not None:
                        try:
                            self._send_json(200, get_batch_pool_status())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/bank/mainnet/bounty" and get_bounty_status is not None:
                        try:
                            self._send_json(200, get_bounty_status())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/privacy" and get_bank_status is not None:
                        try:
                            bstat = get_bank_status()
                            if prefers_html(self.headers):
                                self._send_html(privacy_lab(bstat, get_card()))
                                return
                            sc = bstat.get("smart_contracts", {})
                            mn_stat = bstat.get("mainnet", {})
                            from .ergo_mainnet import build_multi_output_tx_index, build_vault_migration_lineage
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "schema": "valun-v15-zk-privacy-status/1",
                                    "nums_pedersen_h_hex": sc.get("v15_nums_pedersen_h_hex"),
                                    "v15_zk_dark_pool_bill": sc.get("v15_zk_dark_pool_bill"),
                                    "v15_zk_solvency_vault": sc.get("v15_zk_solvency_vault"),
                                    "v15_vm_proofs_passed": sc.get("v15_vm_proofs_passed"),
                                    "v15_adversarial_rejections": sc.get("v15_adversarial_rejections"),
                                    "total_ergo6_vm_proofs": sc.get("total_ergo6_vm_proofs"),
                                    "vault_migration_lineage": mn_stat.get("vault_migration_lineage")
                                    or build_vault_migration_lineage(),
                                    "multi_output_tx_index": mn_stat.get("multi_output_tx_index")
                                    or build_multi_output_tx_index(),
                                    "endpoints": {
                                        "privacy_lab": "GET /privacy",
                                        "shield_bill": "POST /bank/privacy/shield-bill",
                                        "view_decrypt": "POST /bank/privacy/view-decrypt",
                                        "zk_conservation": "POST /bank/privacy/zk-conservation",
                                        "zk_solvency": "POST /bank/privacy/zk-solvency",
                                        "zk_range_proof": "POST /bank/privacy/zk-range-proof",
                                        "zk_dark_clear": "POST /bank/privacy/zk-dark-clear",
                                        "zk_cycle_net": "POST /bank/privacy/zk-cycle-net",
                                        "attempt_exploit": "POST /bank/privacy/attempt-exploit",
                                        "tdx_verifier_js": "GET /bank/attestation/verifier.js",
                                    },
                                },
                            )
                        except Exception as exc:
                            self._send_json(500, {"ok": False, "error": str(exc)})
                        return
                    if path in ("/bank", "/bank/status") and get_bank_status is not None:
                        try:
                            bstat = get_bank_status()
                            if path == "/bank" and prefers_html(self.headers):
                                self._send_html(bank_console(bstat, get_card()))
                                return
                            self._send_json(200, bstat)
                        except Exception as exc:
                            self._send_json(500, {"ok": False, "error": str(exc)})
                        return
                    if path in ("/bank/attestation/verifier.js", "/assets/verify_attestation_browser.js"):
                        try:
                            js_path = Path(__file__).resolve().parent.parent / "enclave" / "verify_attestation_browser.js"
                            if not js_path.is_file():
                                self._send_json(404, {"ok": False, "error": "E_VERIFIER_NOT_FOUND"})
                                return
                            self._send_js(js_path.read_bytes())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path in ("/assets/nipopow_verifier.mjs", "/bank/attestation/nipopow_verifier.mjs"):
                        try:
                            mjs_path = Path(__file__).resolve().parent.parent / "enclave" / "nipopow_verifier.mjs"
                            if not mjs_path.is_file():
                                self._send_json(404, {"ok": False, "error": "E_VERIFIER_NOT_FOUND"})
                                return
                            self._send_js(mjs_path.read_bytes())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/bank/l1-nipopow-bundle" and get_l1_nipopow_bundle is not None:
                        raw_peer_ip = str((self.client_address or ("", 0))[0])
                        client_ip, is_direct_localhost = _resolve_client_ip(raw_peer_ip, self.headers)
                        if not _check_nipopow_rate_limit(client_ip, is_direct_localhost=is_direct_localhost):
                            self._send_json(429, {"ok": False, "error": "E_RATE_LIMITED"}, close_connection=True)
                            return
                        try:
                            self._send_json(200, get_l1_nipopow_bundle())
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    if path == "/bank/attestation" and get_attestation is not None:
                        raw_peer_ip = str((self.client_address or ("", 0))[0])
                        client_ip, is_direct_localhost = _resolve_client_ip(raw_peer_ip, self.headers)
                        if not _check_attestation_rate_limit(client_ip, is_direct_localhost=is_direct_localhost):
                            self._send_json(429, {"ok": False, "error": "E_RATE_LIMITED"}, close_connection=True)
                            return
                        try:
                            status, payload = get_attestation(urllib.parse.urlsplit(self.path).query)
                            self._send_json(status, payload)
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL_ERROR"})
                        return
                    self._send_cbor(404, cbor_encode({"error": "E_NOT_FOUND", "path": path}))

                def do_POST(self) -> None:
                    self._post_body_consumed = False
                    if not concurrency_sem.acquire(blocking=False):
                        self._send_json(503, {"ok": False, "error": "E_SERVER_BUSY"}, close_connection=True)
                        return
                    try:
                        self._do_post_inner()
                    finally:
                        concurrency_sem.release()

                def _do_post_inner(self) -> None:
                    if self.headers.get("Transfer-Encoding") is not None:
                        self._send_json(
                            400,
                            {"ok": False, "error": "E_TRANSFER_ENCODING_UNSUPPORTED"},
                            close_connection=True,
                        )
                        return
                    cl_all = self.headers.get_all("Content-Length") or []
                    if len(cl_all) > 1:
                        self._send_json(
                            400,
                            {"ok": False, "error": "E_DUPLICATE_CONTENT_LENGTH"},
                            close_connection=True,
                        )
                        return
                    path = urllib.parse.urlsplit(self.path).path
                    raw_peer_ip = str((self.client_address or ("", 0))[0])
                    client_ip, is_direct_localhost = _resolve_client_ip(raw_peer_ip, self.headers)
                    if not _check_heavy_rate_limit(client_ip, path, is_direct_localhost=is_direct_localhost):
                        self._send_json(429, {"ok": False, "error": "E_RATE_LIMITED"}, close_connection=True)
                        return
                    if (
                        path
                        in (
                            "/bank/quote/underwrite",
                            "/bank/quote/discount",
                            "/bank/clear/quote",
                            "/bank/mainnet/prepare-genesis",
                            "/bank/mainnet/prepare-withdraw",
                            "/bank/mainnet/prepare-real-bill",
                            "/bank/mainnet/prepare-btc-bill",
                            "/bank/mainnet/prepare-zk-vault",
                            "/bank/mainnet/prepare-zk-vault-withdraw",
                            "/bank/mainnet/prepare-zk-bill",
                            "/bank/mainnet/audit-zk-bills",
                            "/bank/mainnet/hot-sign/v15-underwrite",
                            "/bank/mainnet/hot-sign/v15-solvency",
                            "/bank/mainnet/hot-sign/v12-toll-anchor",
                            "/bank/mainnet/hot-sign/v16-genesis-commitment",
                            "/bank/mainnet/hot-sign/v16-underwrite",
                            "/bank/mainnet/hot-sign/v16-solvency",
                            "/bank/mainnet/hot-sign/v16-settle",
                            "/bank/mainnet/hot-sign/v16-treasury-sweep",
                            "/bank/mainnet/hot-sign/v17-genesis-commitment",
                            "/bank/mainnet/hot-sign/v17-batch-underwrite",
                            "/bank/mainnet/hot-sign/v17-batch-settle",
                            "/bank/mainnet/hot-sign/v17-treasury-sweep",
                            "/bank/mainnet/hot-sign/v15-ring-factor",
                            "/bank/keeper/tick",
                            "/bank/mainnet/relay/advance",
                            "/bank/mainnet/bounty/claim",
                            "/bank/mainnet/spv-catchup-plan",
                            "/bank/mainnet/spv-clear",
                            "/bank/mainnet/batch-pool/submit",
                            "/bank/mainnet/batch-pool/build",
                            "/bank/mainnet/broadcast",
                            "/bank/treasury/prepare-sweep",
                            "/bank/privacy/shield-bill",
                            "/bank/privacy/view-decrypt",
                            "/bank/privacy/zk-conservation",
                            "/bank/privacy/zk-solvency",
                            "/bank/privacy/zk-range-proof",
                            "/bank/privacy/zk-dark-clear",
                            "/bank/privacy/zk-cycle-net",
                            "/bank/privacy/attempt-exploit",
                        )
                        and handle_bank_post is not None
                    ):
                        cl_hdr = self.headers.get("Content-Length")
                        if cl_hdr is None:
                            self._send_json(411, {"ok": False, "error": "E_LENGTH_REQUIRED"}, close_connection=True)
                            return
                        length = self._parse_strict_content_length(cl_hdr)
                        if length is None:
                            self._send_json(400, {"ok": False, "error": "E_BAD_LENGTH"}, close_connection=True)
                            return
                        if length <= 0 or length > 262_144:
                            self._send_json(
                                413 if length > 262_144 else 400,
                                {"ok": False, "error": "E_INVALID_BODY_SIZE"},
                                close_connection=True,
                            )
                            return
                        raw = self.rfile.read(length)
                        if len(raw) != length:
                            self._send_json(400, {"ok": False, "error": "E_TRUNCATED_BODY"}, close_connection=True)
                            return
                        self._post_body_consumed = True
                        try:
                            req_obj = json.loads(raw.decode("utf-8"))
                            if not isinstance(req_obj, dict):
                                raise ValueError("JSON body must be an object")
                        except Exception as exc:
                            self._send_json(400, {"ok": False, "error": "E_INVALID_JSON", "message": str(exc)})
                            return
                        try:
                            st, resp_obj = handle_bank_post(path, req_obj)
                            self._send_json(st, resp_obj)
                        except Exception:
                            self._send_json(500, {"ok": False, "error": "E_INTERNAL"})
                        return
                    if path != "/valun/p2p/envelope":
                        self._send_cbor(404, cbor_encode({"error": "E_NOT_FOUND", "path": path}))
                        return

                    cl_hdr = self.headers.get("Content-Length")
                    if cl_hdr is None:
                        self._send_cbor(
                            411,
                            cbor_encode({"error": "E_LENGTH_REQUIRED", "message": "Content-Length required"}),
                            close_connection=True,
                        )
                        return
                    length = self._parse_strict_content_length(cl_hdr)
                    if length is None:
                        self._send_cbor(
                            400,
                            cbor_encode({"error": "E_BAD_LENGTH", "message": "invalid Content-Length"}),
                            close_connection=True,
                        )
                        return
                    if length <= 0:
                        self._send_cbor(
                            400,
                            cbor_encode({"error": "E_EMPTY_BODY", "message": "empty envelope body"}),
                            close_connection=True,
                        )
                        return
                    if length > MAX_ENVELOPE_BYTES:
                        self._send_cbor(
                            413,
                            cbor_encode(
                                {
                                    "error": "E_ENVELOPE_TOO_LARGE",
                                    "message": f"payload {length} > {MAX_ENVELOPE_BYTES} bytes",
                                }
                            ),
                            close_connection=True,
                        )
                        return

                    raw = self.rfile.read(length)
                    if len(raw) != length:
                        self._send_cbor(
                            400,
                            cbor_encode({"error": "E_TRUNCATED_BODY", "message": "truncated CBOR body"}),
                            close_connection=True,
                        )
                        return
                    self._post_body_consumed = True

                    try:
                        status, resp_bytes = handle_env(raw)
                        self._send_cbor(status, resp_bytes)
                    except Exception as exc:
                        self._send_cbor(500, cbor_encode({"error": "E_INTERNAL", "message": str(exc)}))

            server = _ValunThreadingHTTPServer((self.host, self._requested_port), _Handler)
            self._server = server
            self._actual_port = int(server.server_address[1])
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                name=f"valun-p2p-{self._actual_port}",
                daemon=True,
            )
            self._thread = thread
            thread.start()
            return self.endpoint_url

    def stop(self) -> None:
        with self._state_lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
        if server is not None:
            try:
                server.shutdown()
            finally:
                server.server_close()
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)

    def __enter__(self) -> DirectPeerTransport:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    @staticmethod
    def fetch_peer_card(peer_url: str, *, timeout: float = 15.0) -> PeerCard:
        """Fetch and Schnorr-verify a peer's static PeerCard via `GET /valun/p2p/card`."""
        base = _validate_endpoint_url(peer_url)
        req = urllib.request.Request(
            f"{base}/valun/p2p/card",
            headers={"Accept": CBOR_CONTENT_TYPE, "Connection": "close"},
            method="GET",
        )
        try:
            with _DIRECT_HTTP_OPENER.open(req, timeout=timeout) as resp:
                raw = resp.read(MAX_PEER_CARD_BYTES + 1)
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            raise P2PError(f"failed to fetch PeerCard from {base}: {exc}", error_code="E_TRANSPORT") from exc
        card = PeerCard.from_cbor(raw)
        if not card.verify():
            raise InvalidSignatureError(f"PeerCard from {base} failed Schnorr signature verification")
        return card

    @staticmethod
    def send_envelope(
        peer_url: str,
        env: SignedEnvelope,
        *,
        timeout: float = 15.0,
    ) -> SignedEnvelope:
        """Send a canonical CBOR `SignedEnvelope` to `POST /valun/p2p/envelope` and verify returned signed `ACK`."""
        base = _validate_endpoint_url(peer_url)
        raw = env.to_cbor()
        req = urllib.request.Request(
            f"{base}/valun/p2p/envelope",
            data=raw,
            headers={
                "Content-Type": CBOR_CONTENT_TYPE,
                "Accept": CBOR_CONTENT_TYPE,
                "Connection": "close",
            },
            method="POST",
        )
        try:
            with _DIRECT_HTTP_OPENER.open(req, timeout=timeout) as resp:
                cl_hdr = resp.headers.get("Content-Length")
                resp_bytes = resp.read(MAX_ENVELOPE_BYTES + 1)
                if cl_hdr is not None:
                    try:
                        expected_len = int(cl_hdr.strip())
                    except ValueError:
                        expected_len = None
                    if expected_len is not None and expected_len <= MAX_ENVELOPE_BYTES and len(resp_bytes) < expected_len:
                        raise P2PError(
                            f"truncated ACK response from {base}: expected {expected_len}B, got {len(resp_bytes)}B",
                            error_code="E_TRANSPORT",
                        )
            ack = SignedEnvelope.from_cbor(resp_bytes)
            if not ack.verify():
                raise InvalidSignatureError("remote ACK envelope failed Schnorr verification")
            if ack.sender_pubkey33 != env.recipient_pubkey33:
                raise InvalidSignatureError("ACK sender_pubkey33 does not match intended recipient")
            return ack
        except urllib.error.HTTPError as err:
            try:
                body_bytes = err.read(MAX_ENVELOPE_BYTES + 1)
            except (OSError, http.client.HTTPException):
                body_bytes = b""
            ack_env: SignedEnvelope | None = None
            err_dict: dict[str, Any] | None = None
            err_code = "E_P2P_REJECTED"
            err_msg = f"peer {base} rejected envelope with HTTP {err.code}"
            try:
                ack_env = SignedEnvelope.from_cbor(body_bytes)
                if ack_env.verify():
                    err_code = str(ack_env.payload.get("error_code", err_code))
                    err_msg = str(ack_env.payload.get("message", err_msg))
                else:
                    ack_env = None
            except Exception:
                try:
                    decoded = cbor_decode(body_bytes)
                    if isinstance(decoded, dict):
                        err_dict = decoded
                        err_code = str(decoded.get("error", err_code))
                        err_msg = str(decoded.get("message", err_msg))
                except Exception:
                    pass
            raise P2PRejectedError(
                err_msg,
                status_code=int(err.code),
                error_code=err_code,
                ack_envelope=ack_env,
                error_body=err_dict,
            ) from err
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            raise P2PError(f"transport error sending to {base}: {exc}", error_code="E_TRANSPORT") from exc
