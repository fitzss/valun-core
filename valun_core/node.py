"""Standalone Founder-Offline ValunNode combining SQLite WAL Ledger, MandateGuard, Scorex AVL+,
Direct P2P Transport, Multilateral Adverse Clearing, V08 Discounting & Optional Acceptance House.

Zero external runtime dependencies (pure Python 3.12+ stdlib + valun_core modules).
Zero founder URLs, DNS seeds, or central relays (Axiom N05): all peers connect exclusively via
manually exchanged Schnorr-signed `PeerCard`s.
"""

from __future__ import annotations

import copy
import http.client
import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Sequence

from . import __version__
from .acceptance_house import (
    AcceptanceCircuit,
    EndorsementQuote,
    SpecialistHouseProfile,
)
from .avl import ScorexAvlTree
from .bank_engine import AutonomousBankEngine, BankEngineError, BankRiskConfig
from .ergo_mainnet import ErgoMainnetClient, decode_v17_dark_bank_box
from .ergo_sigma_prover import (
    ProtocolBoundedBankSigner,
    compute_tx_id,
    prove_cand_dlog_sigma,
    prove_dlog_sigma,
    tx_bytes_to_sign,
    verify_cand_dlog_sigma,
    verify_dlog_sigma,
)
from .keeper import AutonomousBankKeeper
from .nipopow_builder import (
    DEFAULT_ERGO_TREE_HASH_HEX,
    DEFAULT_VAULT_NFT_HEX,
    EMPTY_AVL_DIGEST_HEX32,
    build_synthetic_nipopow_fixture,
)
from .pq_hybrid_envelope import (
    HybridKeyPair,
    derive_hybrid_keypair_from_seed,
    open_ingress_payload,
)
from .cbor import (
    CborError,
    blake2b256,
    cbor_decode,
    cbor_encode,
    check_atomic_u64,
    domain_hash_cbor,
)
from .clearing import (
    ClearingEdge,
    build_clearing_proposal,
    canonical_sort_edges,
    solve_canonical_circulation,
)
from .discounting import (
    ClearingObservation,
    compute_effective_clearing_history,
    v08_purchase_amount,
    v08_risk_1_bid_bps,
)
from .ledger import (
    LedgerError,
    LockStateError,
    MandateGuard,
    NoteRecord,
    NoteState,
    OwnerMandate,
    PolicyViolationError,
    PostingSpec,
    ValunLedger,
)
from .p2p import (
    DirectPeerTransport,
    EnvelopeSizeError,
    EnvelopeVerb,
    EquivocationDetectedError,
    InvalidSignatureError,
    MAX_ENVELOPE_BYTES,
    P2PError,
    P2PRejectedError,
    PeerCard,
    PeerEquivocationProof,
    PeerQuarantinedError,
    PeerSequenceStore,
    SequenceViolationError,
    SignedEnvelope,
    _normalize_pubkey33,
    _validate_endpoint_url,
)
from .real_bill import (
    DeliveryClass,
    DeliveryReceipt,
    SignedReceiptEnvelope,
    VerificationProfile,
    WitnessAttestation,
)
from .schnorr import G, KeyPair, N, _point_mul, basis_debt_key, encode_point, schnorr_sign, schnorr_verify, validate_pubkey

DEFAULT_CLEARING_DOMAIN_ID = blake2b256(b"valun/p2p/clearing-domain/1")
DEFAULT_MIN_ACCEPT_BID_BPS = 8_000  # V08-LIMIT-1 hard local gate (< 8000 bps suspends unsecured)

NODE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS node_avl_entries (
    avl_key BLOB PRIMARY KEY,
    avl_value BLOB NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS node_clearing_history (
    obs_id TEXT PRIMARY KEY,
    issuer_pubkey TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    epoch_height INTEGER NOT NULL,
    note_id TEXT NOT NULL,
    face_value INTEGER NOT NULL,
    issuer_paid_amount INTEGER NOT NULL,
    netting_amount INTEGER NOT NULL,
    reserve_recovered_amount INTEGER NOT NULL,
    guarantor_paid_amount INTEGER NOT NULL,
    late_paid_amount INTEGER NOT NULL,
    counterparty_pubkey TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS node_bill_meta (
    note_id TEXT PRIMARY KEY,
    issuer_pubkey TEXT NOT NULL,
    holder_pubkey TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    face_atoms INTEGER NOT NULL,
    reserve_amount INTEGER NOT NULL,
    guarantee_amount INTEGER NOT NULL,
    delivery_receipt_id TEXT,
    house_pubkey TEXT,
    vault_id TEXT,
    issuer_intent_id TEXT,
    holder_intent_id TEXT,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS node_clearing_proposals (
    proposal_id TEXT PRIMARY KEY,
    epoch_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    status TEXT NOT NULL,
    proposal_cbor BLOB NOT NULL,
    prepares_cbor BLOB NOT NULL,
    avl_digest_hex TEXT,
    coordinator_pubkey TEXT,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS node_kv (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS node_pending_clear_commits (
    proposal_id TEXT NOT NULL,
    peer_pubkey TEXT NOT NULL,
    commit_payload_cbor BLOB NOT NULL,
    outbound_seq INTEGER,
    status TEXT NOT NULL DEFAULT 'PENDING',
    avl_digest_hex TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (proposal_id, peer_pubkey)
) STRICT;

CREATE TABLE IF NOT EXISTS node_pending_clear_aborts (
    proposal_id TEXT NOT NULL,
    peer_pubkey TEXT NOT NULL,
    abort_payload_cbor BLOB NOT NULL,
    outbound_seq INTEGER,
    status TEXT NOT NULL DEFAULT 'PENDING',
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (proposal_id, peer_pubkey)
) STRICT;

CREATE TABLE IF NOT EXISTS p2p_v17_batch_sessions (
    session_id TEXT PRIMARY KEY,
    tx_id TEXT NOT NULL,
    status TEXT NOT NULL,
    initiator_pubkey TEXT NOT NULL,
    input_count INTEGER NOT NULL,
    signed_inputs_json TEXT NOT NULL,
    unsigned_tx_json TEXT NOT NULL,
    signed_tx_json TEXT,
    updated_at INTEGER NOT NULL
) STRICT;
"""


def _make_transport_signer(secret_bytes: bytes, pubkey: bytes) -> Callable[[bytes], bytes]:
    """Capture K_bank secret scalar strictly inside a private closure for P2P envelope framing."""
    _s = bytes(secret_bytes)
    _pub = bytes(pubkey)

    def _sign(digest: bytes) -> bytes:
        return schnorr_sign(bytes(digest), _s, _pub)

    return _sign


def _make_ephemeral_tee_signer() -> tuple[bytes, Callable[[bytes], bytes]]:
    """Generate a RAM-only secp256k1 ephemeral keypair that NEVER touches KMS, SQLite, or GCS."""
    kp = KeyPair.generate()
    _s = bytes(kp.secret_bytes)
    _pub = bytes(kp.pubkey)
    del kp

    def _sign(message: bytes) -> bytes:
        return schnorr_sign(bytes(message), _s, _pub)

    return _pub, _sign


def _make_blinding_deriver(secret_bytes: bytes) -> Callable[[bytes, bytes], int]:
    """Capture K_bank secret scalar strictly inside a private closure for deterministic V15 Pedersen blindings."""
    _s = bytes(secret_bytes)

    def _derive(domain: bytes, tag: bytes) -> int:
        for ctr in range(256):
            val = int.from_bytes(blake2b256(b"valun/v15/blinding-kdf/1:" + _s + domain + bytes([ctr]) + tag), "big") % N
            if 1 <= val < N:
                return val
        raise RuntimeError("failed to derive non-zero blinding scalar")

    return _derive


_HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_EXPECTED_SEQ_RE = re.compile(r"expected seq=(\d+)")
_FIRST_SEQ_RE = re.compile(r"must have seq=1, got (\d+)")


def _is_transient_transport_error(exc: BaseException) -> bool:
    """Return True if `exc` represents a transient transport/availability failure safe to retry."""
    if isinstance(exc, P2PRejectedError):
        if exc.status_code in (408, 429, 502, 503, 504):
            return True
        if exc.status_code == 400 and exc.error_code == "E_TRUNCATED_BODY":
            return True
        return False
    if isinstance(exc, P2PError):
        return exc.error_code == "E_TRANSPORT"
    return isinstance(exc, (OSError, TimeoutError, urllib.error.URLError, http.client.HTTPException))


def _extract_expected_seq(exc: P2PRejectedError) -> int | None:
    """Extract remote peer's `expected_seq` from an `E_SEQUENCE_VIOLATION` rejection."""
    if exc.error_code != "E_SEQUENCE_VIOLATION":
        return None
    if exc.ack_envelope is not None:
        val = exc.ack_envelope.payload.get("expected_seq")
        if isinstance(val, int) and not isinstance(val, bool) and val >= 1:
            return val
    msg = str(exc)
    m = _EXPECTED_SEQ_RE.search(msg)
    if m:
        return int(m.group(1))
    if _FIRST_SEQ_RE.search(msg):
        return 1
    return None


def _require_cbor_bytes(
    val: Any,
    name: str = "field",
    *,
    expected_len: int | None = None,
    max_len: int = 256 * 1024,
) -> bytes:
    if not isinstance(val, (bytes, bytearray)):
        raise P2PError(f"{name} must be bytes", error_code="E_INVALID_PAYLOAD")
    if len(val) > max_len:
        raise P2PError(f"{name} exceeds max length {max_len}", error_code="E_INVALID_PAYLOAD")
    if expected_len is not None and len(val) != expected_len:
        raise P2PError(f"{name} must be {expected_len} bytes", error_code="E_INVALID_PAYLOAD")
    return bytes(val)


def _require_cbor_int(val: Any, name: str = "field", *, min_val: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise P2PError(f"{name} must be an integer", error_code="E_INVALID_PAYLOAD")
    if min_val is not None and val < min_val:
        raise P2PError(f"{name} must be >= {min_val}", error_code="E_INVALID_PAYLOAD")
    return val


def _normalize_asset_hex(asset_id: str | bytes) -> str:
    if isinstance(asset_id, (bytes, bytearray)):
        if len(asset_id) != 32:
            raise P2PError("asset_id bytes must be 32 bytes", error_code="E_INVALID_ASSET")
        return bytes(asset_id).hex()
    if isinstance(asset_id, str) and _HEX64_RE.match(asset_id):
        return asset_id.lower()
    raise P2PError("asset_id must be 32 bytes or 64-char hex", error_code="E_INVALID_ASSET")


def _normalize_hex32_opt(val: str | bytes | None) -> str | None:
    if val is None:
        return None
    if isinstance(val, (bytes, bytearray)):
        if len(val) != 32:
            raise P2PError("32-byte identifier expected", error_code="E_INVALID_HEX")
        return bytes(val).hex()
    if isinstance(val, str):
        if not _HEX64_RE.match(val):
            raise P2PError("64-char hex identifier expected", error_code="E_INVALID_HEX")
        return val.lower()
    raise P2PError("expected 32-byte or 64-char hex identifier", error_code="E_INVALID_HEX")


def _now_sec() -> int:
    return int(time.time())


def _now_ms() -> int:
    return int(time.time() * 1000)


def _endorsement_quote_to_dict(q: EndorsementQuote) -> dict[str, Any]:
    return {
        "house_name": q.house_name,
        "house_pubkey": q.house_pubkey,
        "bill_id": q.bill_id,
        "circuit_id": q.circuit_id,
        "asset_id": q.asset_id,
        "bill_face": q.bill_face,
        "cap": q.cap,
        "spread_bps": q.spread_bps,
        "premium_atoms": q.premium_atoms,
        "quote_expiry_height": q.quote_expiry_height,
        "house_signature": q.house_signature,
    }


def _endorsement_quote_from_dict(d: dict[str, Any]) -> EndorsementQuote:
    if not isinstance(d, dict):
        raise P2PError("endorsement_quote must be a map", error_code="E_INVALID_PAYLOAD")
    house_name = d.get("house_name")
    if not isinstance(house_name, str) or not house_name:
        raise P2PError("house_name must be a non-empty string", error_code="E_INVALID_PAYLOAD")
    return EndorsementQuote(
        house_name=house_name,
        house_pubkey=_require_cbor_bytes(d["house_pubkey"], "house_pubkey", expected_len=33),
        bill_id=_require_cbor_bytes(d["bill_id"], "bill_id", expected_len=32),
        circuit_id=_require_cbor_bytes(d["circuit_id"], "circuit_id", expected_len=32),
        asset_id=_require_cbor_bytes(d["asset_id"], "asset_id", expected_len=32),
        bill_face=_require_cbor_int(d["bill_face"], "bill_face", min_val=1),
        cap=_require_cbor_int(d["cap"], "cap", min_val=1),
        spread_bps=_require_cbor_int(d["spread_bps"], "spread_bps", min_val=0),
        premium_atoms=_require_cbor_int(d["premium_atoms"], "premium_atoms", min_val=1),
        quote_expiry_height=_require_cbor_int(d["quote_expiry_height"], "quote_expiry_height", min_val=0),
        house_signature=_require_cbor_bytes(d["house_signature"], "house_signature"),
    )


def _decode_signed_receipt_envelope(raw: bytes) -> SignedReceiptEnvelope:
    """Decode canonical CBOR produced by `SignedReceiptEnvelope.encode()`."""
    raw_b = _require_cbor_bytes(raw, "receipt_envelope_cbor")
    obj = cbor_decode(raw_b)
    if (
        not isinstance(obj, dict)
        or not all(type(k) is int for k in obj.keys())
        or set(obj.keys()) != {0, 1, 2}
    ):
        raise P2PError("SignedReceiptEnvelope CBOR schema mismatch", error_code="E_INVALID_DELIVERY")
    rmap = obj[0]
    expected_rkeys = set(range(17))
    if (
        not isinstance(rmap, dict)
        or not all(type(k) is int for k in rmap.keys())
        or set(rmap.keys()) != expected_rkeys
        or type(rmap.get(0)) is not int
        or rmap[0] != 1
    ):
        raise P2PError("DeliveryReceipt CBOR schema mismatch", error_code="E_INVALID_DELIVERY")
    if not isinstance(rmap[16], bool):
        raise P2PError("DeliveryReceipt passed field must be a boolean", error_code="E_INVALID_DELIVERY")
    pred_raw = rmap[14]
    pred_bytes = _require_cbor_bytes(pred_raw, "predecessor_receipt", expected_len=32) if pred_raw is not None else None
    receipt = DeliveryReceipt(
        facility_id=_require_cbor_bytes(rmap[1], "facility_id", expected_len=32),
        tranche=_require_cbor_int(rmap[2], "tranche"),
        delivery_class=DeliveryClass(_require_cbor_int(rmap[3], "delivery_class")),
        predicate_root=_require_cbor_bytes(rmap[4], "predicate_root", expected_len=32),
        input_root=_require_cbor_bytes(rmap[5], "input_root", expected_len=32),
        environment_root=_require_cbor_bytes(rmap[6], "environment_root", expected_len=32),
        output_root=_require_cbor_bytes(rmap[7], "output_root", expected_len=32),
        execution_trace_root=_require_cbor_bytes(rmap[8], "execution_trace_root", expected_len=32),
        evidence_manifest_root=_require_cbor_bytes(rmap[9], "evidence_manifest_root", expected_len=32),
        started_at=_require_cbor_int(rmap[10], "started_at", min_val=0),
        completed_at=_require_cbor_int(rmap[11], "completed_at", min_val=0),
        evidence_expiry=_require_cbor_int(rmap[12], "evidence_expiry", min_val=0),
        contract_nonce=_require_cbor_int(rmap[13], "contract_nonce", min_val=0),
        predecessor_receipt=pred_bytes,
        verification_profile=VerificationProfile(_require_cbor_int(rmap[15], "verification_profile")),
        passed=rmap[16],
    )
    if not isinstance(obj[1], list):
        raise P2PError("SignedReceiptEnvelope attestations must be a list", error_code="E_INVALID_DELIVERY")
    atts: list[WitnessAttestation] = []
    for item in obj[1]:
        if not isinstance(item, list) or len(item) != 3:
            raise P2PError("invalid WitnessAttestation entry", error_code="E_INVALID_DELIVERY")
        atts.append(
            WitnessAttestation(
                witness_pubkey=_require_cbor_bytes(item[0], "witness_pubkey", expected_len=33),
                attested_at=_require_cbor_int(item[1], "attested_at", min_val=0),
                signature=_require_cbor_bytes(item[2], "witness_signature"),
            )
        )
    buyer_sig = _require_cbor_bytes(obj[2], "buyer_acceptance_sig") if obj[2] is not None else None
    return SignedReceiptEnvelope(receipt=receipt, attestations=tuple(atts), buyer_acceptance_sig=buyer_sig)


# ---------------------------------------------------------------------------
# ValunNode
# ---------------------------------------------------------------------------


class ValunNode:
    """Complete standalone founder-offline Valun node with isolated SQLite WAL ledger,
    MandateGuard, Scorex AVL+ state digest, DirectPeerTransport, and optional Acceptance House role.
    """

    def __init__(
        self,
        *,
        peer_id: str,
        db_path: str | Path,
        owner_pubkey: bytes,
        bank_keypair: KeyPair,
        host: str = "127.0.0.1",
        port: int = 0,
        public_url: str | None = None,
        capabilities: tuple[str, ...] | None = None,
        acceptance_circuit: AcceptanceCircuit | None = None,
        house_profile: SpecialistHouseProfile | None = None,
        min_accept_bid_bps: int = DEFAULT_MIN_ACCEPT_BID_BPS,
        ergo_node_url: str | None = None,
        mainnet_client: ErgoMainnetClient | None = None,
        bank_risk_config: BankRiskConfig | None = None,
        l1_vault_nft_id: str | None = None,
        l1_anchor_mode: str | None = None,
        l1_min_confirmations: int | None = None,
        l1_anchor_refresh_sec: float = 600.0,
        pq_keypair: HybridKeyPair | None = None,
        cold_key_isolated: bool = False,
        auto_start: bool = True,
        outbound_max_retries: int = 4,
        outbound_retry_base_delay_sec: float = 0.02,
        outbox_drain_interval_sec: float = 0.15,
        auto_drain_outbox: bool = True,
    ) -> None:
        validate_pubkey(owner_pubkey)
        validate_pubkey(bank_keypair.pubkey)
        self.peer_id = str(peer_id)
        self.cold_key_isolated = bool(cold_key_isolated)
        self.db_path = Path(db_path) if str(db_path) != ":memory:" else Path(":memory:")
        self._db_path_str = str(db_path)
        self.host = host
        self._requested_port = int(port)
        self._public_url = _validate_endpoint_url(public_url) if public_url else None
        self._started_at = time.time()
        self.min_accept_bid_bps = int(min_accept_bid_bps)

        # Optional Acceptance House role
        self.acceptance_circuit = acceptance_circuit
        self.house_profile = house_profile

        if capabilities is None:
            caps = ["BILL", "CLEAR", "DISCOUNT"]
            if acceptance_circuit is not None:
                caps.append("ACCEPTANCE_HOUSE")
            self._capabilities: tuple[str, ...] = tuple(sorted(set(caps)))
        else:
            self._capabilities = tuple(sorted(set(capabilities)))

        # Core isolated components (all backed by the single SQLite WAL DB file)
        self.ledger = ValunLedger(self._db_path_str)
        self.guard = MandateGuard(self.ledger, owner_pubkey=owner_pubkey, bank_keypair=bank_keypair)
        self._transport_sign = _make_transport_signer(bank_keypair.secret_bytes, bank_keypair.pubkey)
        self.p2p_store = PeerSequenceStore(
            local_pubkey33=bank_keypair.pubkey,
            conn=self.ledger._conn,
            lock=self.ledger._lock,
        )
        self._init_node_schema()
        self._set_kv("peer_id", self.peer_id)

        # Canonical Scorex AVL+ authenticated state root
        self.avl_tree = ScorexAvlTree()
        self._reload_avl_tree()

        # Serialization lock for inbound envelope handling (never held across outbound HTTP)
        self._inbound_lock = threading.RLock()
        self._inbound_seq_cond = threading.Condition(self._inbound_lock)
        self._peer_locks_guard = threading.Lock()
        self._peer_outbound_locks: dict[bytes, threading.RLock] = {}
        self._inflight_inline_rpcs: dict[bytes, int] = {}
        self._resync_in_progress: set[bytes] = set()
        self._outbound_max_retries = max(0, int(outbound_max_retries))
        self._outbound_retry_base_delay_sec = max(0.0, float(outbound_retry_base_delay_sec))
        self._outbox_drain_interval_sec = max(0.01, float(outbox_drain_interval_sec))
        self._auto_drain_outbox = bool(auto_drain_outbox)
        self._outbox_stop_event = threading.Event()
        self._outbox_wake_event = threading.Event()
        self._outbox_thread: threading.Thread | None = None
        self._outbox_thread_lock = threading.Lock()
        self._clearing_run_lock = threading.Lock()
        self._clearing_claims_lock = threading.Lock()
        # Ephemeral coordination hints for deterministic dual-coordinator tie-breaking (BUG-P2P-5);
        # NEVER used to expire/unlock signed locks (Non-Timeout Signed Lock Safety always holds).
        self._active_clearing_claims: dict[tuple[str, bytes], dict[bytes, tuple[bytes, frozenset[bytes], float]]] = {}
        self._recent_clear_proposers: dict[tuple[str, bytes], dict[bytes, tuple[bytes, frozenset[bytes], float]]] = {}
        self._last_clear_activity: dict[bytes, float] = {}
        self._peer_card: PeerCard | None = None
        # Local Ergo L1 Sigma input signers for zero-coordinator P2P CBOR V17 batch co-signing
        self._v17_local_signers: dict[str, dict[str, Any]] = {}

        resolved_ergo_url = ergo_node_url if ergo_node_url is not None else os.environ.get("VALUN_ERGO_NODE_URL", "").strip() or None
        if mainnet_client is not None:
            resolved_mainnet = mainnet_client
        else:
            mp = os.environ.get("VALUN_ERGO_MAINNET_PRIMARY", "").strip() or None
            ms = os.environ.get("VALUN_ERGO_MAINNET_SECONDARY", "").strip() or None
            me = os.environ.get("VALUN_ERGO_MAINNET_EXPLORER", "").strip() or None
            resolved_mainnet = ErgoMainnetClient(primary_url=mp, secondary_url=ms, explorer_api_url=me)

        self._tee_ephemeral_pubkey33, self._tee_ephemeral_sign = _make_ephemeral_tee_signer()
        self._pq_keypair: HybridKeyPair = (
            pq_keypair
            if pq_keypair is not None
            else derive_hybrid_keypair_from_seed(bank_keypair.secret_bytes)
        )
        self._nipopow_cache_lock = threading.Lock()
        self._nipopow_cache: tuple[tuple[Any, ...], dict[str, Any]] | None = None
        self._l1_mainnet_client = resolved_mainnet
        self._l1_vault_nft_id = l1_vault_nft_id
        self._l1_anchor_mode = l1_anchor_mode
        self._l1_min_confirmations = l1_min_confirmations
        self._l1_anchor_refresh_sec = max(0.0, float(l1_anchor_refresh_sec))
        self._l1_anchor_lock = threading.Lock()
        self.l1_boot_anchor = self._verify_l1_boot_anchor(
            resolved_mainnet,
            bank_pubkey_hex=bank_keypair.pubkey.hex(),
            vault_nft_id=l1_vault_nft_id,
            anchor_mode=l1_anchor_mode,
            min_confirmations=l1_min_confirmations,
        )
        self._l1_anchor_refreshed_at = time.monotonic()
        preview_only = os.environ.get("VALUN_PUBLIC_PREVIEW_ONLY", "").strip().lower() in ("1", "true", "yes")
        self._preview_only = preview_only
        has_op_token = bool(os.environ.get("VALUN_OPERATOR_TOKEN", "").strip())
        hot_signer: ProtocolBoundedBankSigner | None = None
        if not (preview_only and not has_op_token):
            hot_signer = ProtocolBoundedBankSigner(
                bank_hot_secret32=bank_keypair.secret_bytes,
                bank_hot_pubkey33=bank_keypair.pubkey,
                v15_vault_ergo_tree_hex=resolved_mainnet.v15_solvency_vault_meta["ergo_tree_hex"],
                v15_bill_ergo_tree_hex=resolved_mainnet.v15_dark_bill_meta["ergo_tree_hex"],
                v12_vault_ergo_tree_hex=resolved_mainnet.v12_vault_meta["ergo_tree_hex"],
                v16_vault_ergo_tree_hex=resolved_mainnet.v16_dark_bank_meta["ergo_tree_hex"],
                v17_vault_ergo_tree_hex=resolved_mainnet.v17_dark_bank_meta["ergo_tree_hex"],
                v17_bill_ergo_tree_hex=resolved_mainnet.v17_batch_bill_meta["ergo_tree_hex"],
                v14_bill_ergo_tree_hex=resolved_mainnet.v14_btc_bill_meta["ergo_tree_hex"],
            )

        self.bank_engine = AutonomousBankEngine(
            self.ledger._conn,
            bank_hot_pubkey33=bank_keypair.pubkey,
            sign_fn=self._transport_sign,
            derive_blinding_fn=_make_blinding_deriver(bank_keypair.secret_bytes),
            owner_cold_pubkey33=owner_pubkey,
            config=bank_risk_config,
            ergo_node_url=resolved_ergo_url,
            mainnet_client=resolved_mainnet,
            get_avl_digest_hex=lambda: self.avl_digest_hex,
            house_profile=house_profile,
            hot_signer=hot_signer,
            db_lock=self.ledger._lock,
        )

        self.keeper = AutonomousBankKeeper(
            self.ledger._conn,
            db_lock=self.ledger._lock,
            bank_engine=self.bank_engine,
        )

        self.transport = DirectPeerTransport(
            host=self.host,
            port=self._requested_port,
            get_peer_card=self.get_peer_card,
            on_envelope_bytes=self._on_http_envelope_bytes,
            get_status=self.get_public_status,
            get_bank_status=self.bank_engine.status,
            get_mainnet_status=self.bank_engine.mainnet_status,
            get_proof_of_reserves=self.bank_engine.proof_of_reserves,
            get_treasury_status=self.bank_engine.treasury_status,
            get_scale_health=self.bank_engine.scale_health,
            get_keeper_status=self.keeper.status,
            get_batch_pool_status=self.bank_engine.batch_pool_status,
            get_bounty_status=self.bank_engine.bounty_status,
            get_attestation=self.get_tee_attestation,
            get_l1_nipopow_bundle=self.get_l1_nipopow_bundle,
            on_bank_post=self._on_http_bank_post,
        )
        if auto_start:
            self.start()

    # -----------------------------------------------------------------------
    # Lifecycle, Identity & Crash-Restart Durability
    # -----------------------------------------------------------------------

    def _init_node_schema(self) -> None:
        with self.ledger._lock:
            self.ledger._conn.executescript(NODE_SCHEMA_SQL)
            cols = {
                str(r[1])
                for r in self.ledger._conn.execute("PRAGMA table_info(node_clearing_history)").fetchall()
            }
            if "counterparty_pubkey" not in cols:
                self.ledger._conn.execute("ALTER TABLE node_clearing_history ADD COLUMN counterparty_pubkey TEXT")
            prop_cols = {
                str(r[1])
                for r in self.ledger._conn.execute("PRAGMA table_info(node_clearing_proposals)").fetchall()
            }
            if "coordinator_pubkey" not in prop_cols:
                self.ledger._conn.execute("ALTER TABLE node_clearing_proposals ADD COLUMN coordinator_pubkey TEXT")
            self.ledger._conn.execute("PRAGMA foreign_keys=ON;")

    def _get_kv(self, key: str, default: str | None = None) -> str | None:
        with self.ledger._lock:
            row = self.ledger._conn.execute("SELECT v FROM node_kv WHERE k = ?", (key,)).fetchone()
            return str(row["v"]) if row is not None else default

    def _set_kv(self, key: str, value: str) -> None:
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                self.ledger._conn.execute(
                    "INSERT INTO node_kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    (key, str(value)),
                )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _next_counter(self, key: str) -> int:
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                row = self.ledger._conn.execute("SELECT v FROM node_kv WHERE k = ?", (key,)).fetchone()
                nxt = 1 if row is None else int(row["v"]) + 1
                self.ledger._conn.execute(
                    "INSERT INTO node_kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    (key, str(nxt)),
                )
                self.ledger._commit()
                return nxt
            except Exception:
                self.ledger._rollback()
                raise

    @property
    def bank_pubkey33(self) -> bytes:
        return self.guard.bank_pubkey

    @property
    def owner_pubkey33(self) -> bytes:
        return self.guard.owner_pubkey

    @property
    def endpoint_url(self) -> str:
        return self._public_url or self.transport.endpoint_url

    @property
    def avl_digest33(self) -> bytes:
        return self.avl_tree.digest()

    @property
    def avl_digest_hex(self) -> str:
        return self.avl_tree.digest_hex()

    @property
    def pq_hybrid_pubkey_bytes(self) -> bytes:
        """Canonical 1,216-byte composite `X25519 + ML-KEM-768` public key."""
        return self._pq_keypair.composite_pubkey_bytes

    @property
    def pq_hybrid_pubkey_hex(self) -> str:
        """Canonical 2,432-char lowercase hex composite `X25519 + ML-KEM-768` public key."""
        return self._pq_keypair.composite_pubkey_hex

    def open_pq_ingress_payload(self, envelope: bytes, *, route: str = "/p2p/clear") -> bytes:
        """Decrypt and authenticate a `VALUNPQ1` ingress envelope addressed to this node."""
        return open_ingress_payload(envelope, self._pq_keypair, route=route)

    def get_l1_nipopow_bundle(self) -> dict[str, Any]:
        """Return a zero-network NiPoPoW + Scorex AVL+ Vault bundle (refuses synthetic fixtures in production/strict mode)."""
        anchor = self.l1_boot_anchor if isinstance(self.l1_boot_anchor, dict) else {}
        l1_verified = bool(anchor.get("verified", False))
        is_production = (
            os.environ.get("VALUN_ENCLAVE_MODE", "").strip() == "1"
            or str(anchor.get("mode") or "").strip().lower() == "strict"
        )
        allow_synthetic = os.environ.get("VALUN_ALLOW_SYNTHETIC_NIPOPOW", "").strip() == "1"
        if is_production and not allow_synthetic:
            return {
                "ok": False,
                "error": "E_LIVE_L1_NIPOPOW_UNAVAILABLE",
                "schema": "valun-ergo-nipopow-bundle/1",
                "mode": "unavailable",
                "live_l1_chain_backed": False,
                "l1_boot_anchor_verified": l1_verified,
                "zero_rpc_verifiable": False,
                "production_verifiable": False,
                "notice": (
                    "Live Ergo Mainnet NiPoPoW header prover is not configured on this enclave; "
                    "synthetic self-contained bundles are refused fail-closed in production/strict mode."
                ),
            }

        vault_nft_id = str(anchor.get("vault_nft_id") or DEFAULT_VAULT_NFT_HEX).lower()
        vault_r8_hex = str(anchor.get("vault_r8_hex") or self.avl_digest_hex[:64]).lower()
        bank_pk_hex = self.bank_pubkey33.hex()
        eph_pk_hex = self._tee_ephemeral_pubkey33.hex()
        audience = (
            self._public_url
            or os.environ.get("VALUN_ATTESTATION_AUDIENCE", "").strip()
            or (self.transport.endpoint_url if self.transport.is_running else f"http://{self.host}:{self._requested_port}")
        )
        cache_key = (vault_nft_id, vault_r8_hex, bank_pk_hex, eph_pk_hex, self.avl_digest_hex, l1_verified, audience)

        with self._nipopow_cache_lock:
            if self._nipopow_cache is not None and self._nipopow_cache[0] == cache_key:
                return copy.deepcopy(self._nipopow_cache[1])

        bundle = build_synthetic_nipopow_fixture(
            chain_length=96,
            m=6,
            k=6,
            anchor_offset_from_tip=2,
            vault_nft_id_hex=vault_nft_id,
            bank_hot_pubkey_hex=bank_pk_hex,
            vault_r8_hex=vault_r8_hex,
            ephemeral_pubkey_hex=eph_pk_hex,
            audience=audience,
        )
        bundle["policy"]["expected_ergo_tree_hash"] = DEFAULT_ERGO_TREE_HASH_HEX
        bundle["policy"]["max_target_nbits_hex"] = bundle["proof"]["prefix"][0]["nbits_hex"]
        sr_root = (
            (EMPTY_AVL_DIGEST_HEX32 + "00")
            if vault_r8_hex == ("00" * 32)
            else (self.avl_digest_hex if self.avl_digest_hex[:64].lower() == vault_r8_hex else vault_r8_hex + "00")
        )
        bundle["state_receipt"]["state_root_hex"] = sr_root
        result: dict[str, Any] = {
            "ok": True,
            **bundle,
            "mode": "synthetic_self_contained",
            "live_l1_chain_backed": False,
            "l1_boot_anchor_verified": l1_verified,
            "zero_rpc_verifiable": True,
            "production_verifiable": False,
            "notice": (
                "Offline synthetic Autolykos2 NiPoPoW + Scorex AVL+ fixture (NOT live Ergo mainnet headers; "
                "rejected fail-closed in production verification unless allow_synthetic_bundle is explicitly set)."
            ),
        }
        with self._nipopow_cache_lock:
            self._nipopow_cache = (cache_key, result)
        return copy.deepcopy(result)

    def _verify_l1_boot_anchor(
        self,
        mainnet_client: ErgoMainnetClient,
        *,
        bank_pubkey_hex: str,
        vault_nft_id: str | None = None,
        anchor_mode: str | None = None,
        min_confirmations: int | None = None,
    ) -> dict[str, Any]:
        """Verify restored SQLite AVL+ state root against confirmed Ergo L1 V17_Vault.R8 before serving traffic."""
        nft = (
            vault_nft_id.strip().lower()
            if isinstance(vault_nft_id, str) and vault_nft_id.strip()
            else os.environ.get("VALUN_L1_VAULT_NFT_ID", "").strip().lower() or None
        )
        mode_raw = (
            anchor_mode.strip().lower()
            if isinstance(anchor_mode, str) and anchor_mode.strip()
            else os.environ.get("VALUN_L1_ANCHOR_MODE", "").strip().lower() or ("strict" if nft else "off")
        )
        if mode_raw not in ("strict", "audit", "off"):
            raise ValueError(f"VALUN_L1_ANCHOR_MODE must be strict, audit, or off (got {mode_raw!r})")
        confs = (
            int(min_confirmations)
            if min_confirmations is not None
            else int(os.environ.get("VALUN_L1_MIN_CONFIRMATIONS", "2") or "2")
        )
        if confs < 1:
            raise ValueError("VALUN_L1_MIN_CONFIRMATIONS must be >= 1")

        if mode_raw == "off":
            return {
                "mode": "off",
                "verified": False,
                "vault_nft_id": nft,
                "vault_r8_hex": None,
                "anchor_height": None,
                "anchor_block_hash": None,
                "min_confirmations": confs,
                "reason": "l1_anchor_disabled",
            }
        if not nft or len(nft) != 64:
            if mode_raw == "strict":
                raise RuntimeError("E_L1_ANCHOR_MISMATCH: VALUN_L1_VAULT_NFT_ID (64-hex) required in strict mode")
            return {
                "mode": mode_raw,
                "verified": False,
                "vault_nft_id": None,
                "vault_r8_hex": None,
                "anchor_height": None,
                "anchor_block_hash": None,
                "min_confirmations": confs,
                "reason": "l1_vault_nft_unconfigured",
            }
        try:
            bytes.fromhex(nft)
        except ValueError as exc:
            if mode_raw == "strict":
                raise RuntimeError("E_L1_ANCHOR_MISMATCH: malformed VALUN_L1_VAULT_NFT_ID") from exc
            return {
                "mode": mode_raw,
                "verified": False,
                "vault_nft_id": None,
                "vault_r8_hex": None,
                "anchor_height": None,
                "anchor_block_hash": None,
                "min_confirmations": confs,
                "reason": "malformed_vault_nft_id",
            }

        def _fail(code: str, detail: str, *, r8: str | None = None, height: int | None = None, bhash: str | None = None) -> dict[str, Any]:
            if mode_raw == "strict":
                raise RuntimeError(f"{code}: {detail}")
            return {
                "mode": mode_raw,
                "verified": False,
                "vault_nft_id": nft,
                "vault_r8_hex": r8,
                "anchor_height": height,
                "anchor_block_hash": bhash,
                "min_confirmations": confs,
                "reason": f"{code}: {detail}",
            }

        try:
            boxes = mainnet_client.fetch_unspent_boxes_by_token_id(nft, limit=5)
        except Exception as exc:
            return _fail("E_L1_ANCHOR_UNAVAILABLE", f"failed to fetch confirmed Ergo L1 V17 box: {exc}")
        if not boxes:
            return _fail("E_L1_VAULT_MISMATCH", f"no unspent Ergo L1 box found for singleton NFT {nft}")
        box = boxes[0]
        decoded = decode_v17_dark_bank_box(
            box,
            expected_v17_bill_hash=mainnet_client.v17_batch_bill_meta["ergo_tree_blake2b256"],
            expected_v14_bill_hash=mainnet_client.v14_btc_bill_meta["ergo_tree_blake2b256"],
        )
        if not decoded.get("valid_v17_dark_bank") or not decoded.get("invariants_ok"):
            return _fail("E_L1_VAULT_MISMATCH", f"V17 box invariant check failed: {decoded.get('alerts')}")

        tip_height: int | None = None
        block_hash: str | None = None
        for probe_fn in (
            lambda: mainnet_client.fetch_node_info(mainnet_client.primary_url),
            lambda: mainnet_client.fetch_explorer_state(),
            lambda: mainnet_client.fetch_node_info(mainnet_client.secondary_url),
        ):
            try:
                info = probe_fn()
            except Exception:
                continue
            if isinstance(info, dict) and info.get("reachable") and isinstance(info.get("full_height"), int):
                tip_height = int(info["full_height"])
                bh = info.get("best_block_id")
                if isinstance(bh, str) and len(bh) == 64:
                    block_hash = bh.lower()
                break

        l1_r8 = str(decoded.get("avl_digest_r8") or "").lower()
        l1_hot = str(decoded.get("bank_hot_pubkey") or "").lower()
        if l1_hot != bank_pubkey_hex.lower():
            return _fail(
                "E_HOTKEY_ROTATED_OR_MISMATCH",
                "Ergo L1 V17_Vault.R4 bankHotPk does not match local hot bank pubkey",
                r8=l1_r8,
                height=tip_height,
                bhash=block_hash,
            )

        box_height = box.get("inclusionHeight") or box.get("settlementHeight") or box.get("creationHeight")
        if tip_height is None or box_height is None:
            return _fail(
                "E_L1_ANCHOR_UNCONFIRMED",
                "cannot verify Ergo L1 confirmation depth without chain height and box inclusion height",
                r8=l1_r8,
                height=tip_height,
                bhash=block_hash,
            )
        if (tip_height - int(box_height) + 1) < confs:
            return _fail(
                "E_L1_ANCHOR_UNCONFIRMED",
                f"V17 box confirmation depth {tip_height - int(box_height) + 1} < {confs}",
                r8=l1_r8,
                height=tip_height,
                bhash=block_hash,
            )

        empty_avl32 = ScorexAvlTree().digest_hex()[:64].lower()
        local_avl32 = self.avl_digest_hex[:64].lower()
        with self.ledger._lock:
            avl_row = self.ledger._conn.execute("SELECT COUNT(*) AS c FROM node_avl_entries").fetchone()
            avl_count = int(avl_row["c"]) if avl_row else 0
        active_bill_count = int(decoded.get("active_bill_count", 0))
        if l1_r8 == ("00" * 32):
            if active_bill_count != 0 or avl_count != 0 or local_avl32 != empty_avl32:
                return _fail(
                    "E_L1_ANCHOR_MISMATCH",
                    f"genesis zero R8 requires empty AVL+ ({empty_avl32[:16]}...) and 0 active bills (got avl={local_avl32[:16]}..., entries={avl_count}, bills={active_bill_count})",
                    r8=l1_r8,
                    height=tip_height,
                    bhash=block_hash,
                )
        elif local_avl32 != l1_r8:
            return _fail(
                "E_L1_ANCHOR_MISMATCH",
                f"restored SQLite AVL+ root {local_avl32[:16]}... != confirmed Ergo L1 V17_Vault.R8 {l1_r8[:16]}... (possible GCS rollback)",
                r8=l1_r8,
                height=tip_height,
                bhash=block_hash,
            )

        return {
            "mode": mode_raw,
            "verified": True,
            "vault_nft_id": nft,
            "vault_r8_hex": l1_r8,
            "anchor_height": tip_height,
            "anchor_block_hash": block_hash,
            "min_confirmations": confs,
            "reason": "ok",
        }

    def refresh_l1_boot_anchor(self, *, force: bool = False) -> dict[str, Any]:
        """Refresh the Ergo L1 anchor lazily when approaching the 30-block freshness window."""
        cur = self.l1_boot_anchor
        if not isinstance(cur, dict) or cur.get("mode") == "off" or not cur.get("vault_nft_id"):
            return cur
        now_m = time.monotonic()
        if not force and (now_m - self._l1_anchor_refreshed_at) < self._l1_anchor_refresh_sec:
            return cur
        with self._l1_anchor_lock:
            now_m = time.monotonic()
            if not force and (now_m - self._l1_anchor_refreshed_at) < self._l1_anchor_refresh_sec:
                return self.l1_boot_anchor
            refreshed = self._verify_l1_boot_anchor(
                self._l1_mainnet_client,
                bank_pubkey_hex=self.bank_pubkey33.hex(),
                vault_nft_id=self._l1_vault_nft_id,
                anchor_mode="audit",
                min_confirmations=self._l1_min_confirmations,
            )
            refreshed["mode"] = cur.get("mode", refreshed.get("mode"))
            self._l1_anchor_refreshed_at = now_m
            reason = str(refreshed.get("reason") or "")
            if refreshed.get("verified") is True:
                self.l1_boot_anchor = refreshed
            elif not reason.startswith("E_L1_ANCHOR_UNAVAILABLE"):
                # Real rollback / hotkey rotation / invariant failure must immediately drop verified=True.
                self.l1_boot_anchor = refreshed
            return self.l1_boot_anchor

    def get_tee_attestation(self, query_string: str) -> tuple[int, dict[str, Any]]:
        """Serve Intel TDX Confidential Space OIDC+PKI attestation bound to RAM-only ephemeral key, live state root, and L1 boot anchor."""
        from enclave.tee_attestation import handle_bank_attestation_query

        anchor = self.refresh_l1_boot_anchor(force=False)
        qs = urllib.parse.parse_qs(query_string.lstrip("?"), keep_blank_values=True)
        bind_pq_vals = qs.get("bind_pq", [])
        bind_pq = len(bind_pq_vals) == 1 and bind_pq_vals[0].strip().lower() in ("1", "true", "yes")
        return handle_bank_attestation_query(
            query_string,
            self.bank_pubkey33,
            ephemeral_pubkey=self._tee_ephemeral_pubkey33,
            ephemeral_sign_fn=self._tee_ephemeral_sign,
            state_root_hex=self.avl_digest_hex,
            l1_boot_anchor=anchor,
            pq_hybrid_pubkey=self.pq_hybrid_pubkey_bytes if bind_pq else None,
        )

    def get_public_status(self) -> dict[str, Any]:
        """Public zero-secret node status & live P2P telemetry served at `GET /` and `GET /health`."""
        with self.ledger._lock:
            in_row = self.ledger._conn.execute(
                "SELECT COUNT(*) AS total, COUNT(DISTINCT sender_pubkey) AS uniq FROM p2p_inbound_log"
            ).fetchone()
            peer_row = self.ledger._conn.execute("SELECT COUNT(*) AS c FROM p2p_peers").fetchone()
        return {
            "ok": True,
            "protocol": "valun-p2p/1",
            "version": __version__,
            "peer_id": self.peer_id,
            "bank_pubkey": self.bank_pubkey33.hex(),
            "endpoint_url": self.endpoint_url,
            "capabilities": list(self._capabilities),
            "acceptance_house_active": self.acceptance_circuit is not None,
            "house_profile": self.house_profile.name if self.house_profile is not None else None,
            "avl_digest_hex": self.avl_digest_hex,
            "public_preview_only": bool(self._preview_only),
            "cold_key_isolated": bool(self.cold_key_isolated),
            "l1_boot_anchor": dict(self.l1_boot_anchor),
            "tee_ephemeral_pubkey": self._tee_ephemeral_pubkey33.hex(),
            "pq_hybrid_pubkey": self.pq_hybrid_pubkey_hex,
            "pq_hybrid_alg": "X25519+ML-KEM-768",
            "use_enabled": False,
            "registered_peers": int(peer_row["c"]) if peer_row else 0,
            "inbound_envelopes": int(in_row["total"]) if in_row else 0,
            "unique_external_senders": int(in_row["uniq"]) if in_row else 0,
            "uptime_sec": int(max(0.0, time.time() - self._started_at)),
            "endpoints": {
                "health": "/health",
                "peer_card_cbor": "/valun/p2p/card",
                "peer_card_json": "/valun/p2p/card.json",
                "p2p_envelope": "/valun/p2p/envelope",
                "bank_console": "/bank",
                "bank_status": "/bank/status",
                "bank_scale_health": "/bank/scale/health",
                "bank_treasury": "/bank/treasury",
                "bank_treasury_prepare_sweep": "/bank/treasury/prepare-sweep",
                "bank_mainnet": "/bank/mainnet",
                "bank_mainnet_prepare_genesis": "/bank/mainnet/prepare-genesis",
                "bank_mainnet_prepare_zk_vault": "/bank/mainnet/prepare-zk-vault",
                "bank_mainnet_prepare_zk_vault_withdraw": "/bank/mainnet/prepare-zk-vault-withdraw",
                "bank_mainnet_prepare_zk_bill": "/bank/mainnet/prepare-zk-bill",
                "bank_mainnet_audit_zk_bills": "/bank/mainnet/audit-zk-bills",
                "bank_mainnet_hot_sign_v15_underwrite": "/bank/mainnet/hot-sign/v15-underwrite",
                "bank_mainnet_hot_sign_v15_solvency": "/bank/mainnet/hot-sign/v15-solvency",
                "bank_mainnet_hot_sign_v12_toll_anchor": "/bank/mainnet/hot-sign/v12-toll-anchor",
                "bank_mainnet_hot_sign_v16_genesis_commitment": "/bank/mainnet/hot-sign/v16-genesis-commitment",
                "bank_mainnet_hot_sign_v16_underwrite": "/bank/mainnet/hot-sign/v16-underwrite",
                "bank_mainnet_hot_sign_v16_solvency": "/bank/mainnet/hot-sign/v16-solvency",
                "bank_mainnet_hot_sign_v16_settle": "/bank/mainnet/hot-sign/v16-settle",
                "bank_mainnet_hot_sign_v16_treasury_sweep": "/bank/mainnet/hot-sign/v16-treasury-sweep",
                "bank_mainnet_hot_sign_v17_genesis_commitment": "/bank/mainnet/hot-sign/v17-genesis-commitment",
                "bank_mainnet_hot_sign_v17_batch_underwrite": "/bank/mainnet/hot-sign/v17-batch-underwrite",
                "bank_mainnet_hot_sign_v17_batch_settle": "/bank/mainnet/hot-sign/v17-batch-settle",
                "bank_mainnet_hot_sign_v17_treasury_sweep": "/bank/mainnet/hot-sign/v17-treasury-sweep",
                "bank_mainnet_hot_sign_v15_ring_factor": "/bank/mainnet/hot-sign/v15-ring-factor",
                "bank_keeper": "/bank/keeper",
                "bank_keeper_tick": "/bank/keeper/tick",
                "bank_mainnet_relay_advance": "/bank/mainnet/relay/advance",
                "bank_mainnet_bounty": "/bank/mainnet/bounty",
                "bank_attestation": "/bank/attestation",
                "bank_l1_nipopow_bundle": "/bank/l1-nipopow-bundle",
                "asset_verify_attestation_browser_js": "/assets/verify_attestation_browser.js",
                "asset_nipopow_verifier_mjs": "/assets/nipopow_verifier.mjs",
                "bank_mainnet_bounty_claim": "/bank/mainnet/bounty/claim",
                "bank_mainnet_spv_catchup_plan": "/bank/mainnet/spv-catchup-plan",
                "bank_mainnet_spv_clear": "/bank/mainnet/spv-clear",
                "bank_mainnet_batch_pool": "/bank/mainnet/batch-pool",
                "bank_mainnet_batch_pool_submit": "/bank/mainnet/batch-pool/submit",
                "bank_mainnet_batch_pool_build": "/bank/mainnet/batch-pool/build",
                "bank_mainnet_broadcast": "/bank/mainnet/broadcast",
                "bank_quote_underwrite": "/bank/quote/underwrite",
                "bank_quote_discount": "/bank/quote/discount",
                "bank_clear_quote": "/bank/clear/quote",
                "privacy_lab": "/privacy",
                "privacy_shield_bill": "/bank/privacy/shield-bill",
                "privacy_view_decrypt": "/bank/privacy/view-decrypt",
                "privacy_zk_conservation": "/bank/privacy/zk-conservation",
                "privacy_zk_solvency": "/bank/privacy/zk-solvency",
                "privacy_zk_range_proof": "/bank/privacy/zk-range-proof",
                "privacy_zk_dark_clear": "/bank/privacy/zk-dark-clear",
                "privacy_zk_cycle_net": "/bank/privacy/zk-cycle-net",
                "privacy_attempt_exploit": "/bank/privacy/attempt-exploit",
            },
        }

    def _on_http_bank_post(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Dispatch live Autonomous Smart-Contract Bank REST desk requests."""
        try:
            if path == "/bank/quote/underwrite":
                res = self.bank_engine.quote_underwrite(
                    face_nanoerg=int(payload.get("face_nanoerg", 0)),
                    cap_nanoerg=int(payload["cap_nanoerg"]) if payload.get("cap_nanoerg") is not None else None,
                    blocks_to_maturity=int(payload.get("blocks_to_maturity", 720)),
                    work_proof_verified=bool(payload.get("work_proof_verified", True)),
                    issuer_pubkey_hex=payload.get("issuer_pubkey_hex"),
                    bearer_pubkey_hex=payload.get("bearer_pubkey_hex"),
                )
                return 200, res
            if path == "/bank/quote/discount":
                res = self.bank_engine.quote_discount(
                    face_nanoerg=int(payload.get("face_nanoerg", 0)),
                    covered_nanoerg=int(payload.get("covered_nanoerg", 0)),
                    blocks_to_maturity=int(payload.get("blocks_to_maturity", 720)),
                    issuer_paid_history=int(payload.get("issuer_paid_history", 0)),
                    issuer_due_history=int(payload.get("issuer_due_history", 0)),
                    issuer_pubkey_hex=payload.get("issuer_pubkey_hex"),
                    bill_id_hex=payload.get("bill_id_hex"),
                )
                return 200, res
            if path == "/bank/clear/quote":
                edges = payload.get("edges")
                if not isinstance(edges, list):
                    raise BankEngineError("edges must be a JSON array", error_code="E_INVALID_EDGES")
                return 200, self.bank_engine.quote_clearing(edges=edges)
            if path == "/bank/mainnet/prepare-genesis":
                return 200, self.bank_engine.prepare_mainnet_genesis(payload)
            if path == "/bank/mainnet/prepare-withdraw":
                return 200, self.bank_engine.prepare_mainnet_withdraw(payload)
            if path == "/bank/mainnet/prepare-real-bill":
                return 200, self.bank_engine.prepare_mainnet_real_bill(payload)
            if path == "/bank/mainnet/prepare-btc-bill":
                return 200, self.bank_engine.prepare_mainnet_btc_bill(payload)
            if path == "/bank/mainnet/prepare-zk-vault":
                return 200, self.bank_engine.prepare_mainnet_zk_vault(payload)
            if path == "/bank/mainnet/prepare-zk-vault-withdraw":
                return 200, self.bank_engine.prepare_mainnet_zk_vault_withdraw(payload)
            if path == "/bank/mainnet/prepare-zk-bill":
                return 200, self.bank_engine.prepare_mainnet_zk_bill(payload)
            if path == "/bank/mainnet/audit-zk-bills":
                return 200, self.bank_engine.audit_mainnet_zk_bills(payload)
            if path == "/bank/mainnet/hot-sign/v15-underwrite":
                return 200, self.bank_engine.hot_sign_v15_underwrite(payload)
            if path == "/bank/mainnet/hot-sign/v15-solvency":
                return 200, self.bank_engine.hot_sign_v15_solvency(payload)
            if path == "/bank/mainnet/hot-sign/v12-toll-anchor":
                return 200, self.bank_engine.hot_sign_v12_toll_anchor(payload)
            if path == "/bank/mainnet/hot-sign/v16-genesis-commitment":
                return 200, self.bank_engine.v16_genesis_commitment(payload)
            if path == "/bank/mainnet/hot-sign/v16-underwrite":
                return 200, self.bank_engine.hot_sign_v16_underwrite(payload)
            if path == "/bank/mainnet/hot-sign/v16-solvency":
                return 200, self.bank_engine.hot_sign_v16_solvency(payload)
            if path == "/bank/mainnet/hot-sign/v16-settle":
                return 200, self.bank_engine.hot_sign_v16_settle(payload)
            if path == "/bank/mainnet/hot-sign/v16-treasury-sweep":
                return 200, self.bank_engine.hot_sign_v16_treasury_sweep(payload)
            if path == "/bank/mainnet/hot-sign/v17-genesis-commitment":
                return 200, self.bank_engine.v17_genesis_commitment(payload)
            if path == "/bank/mainnet/hot-sign/v17-batch-underwrite":
                return 200, self.bank_engine.hot_sign_v17_batch_underwrite(payload)
            if path == "/bank/mainnet/hot-sign/v17-batch-settle":
                return 200, self.bank_engine.hot_sign_v17_batch_settle(payload)
            if path == "/bank/mainnet/hot-sign/v17-treasury-sweep":
                return 200, self.bank_engine.hot_sign_v17_treasury_sweep(payload)
            if path == "/bank/mainnet/hot-sign/v15-ring-factor":
                return 200, self.bank_engine.hot_sign_v15_ring_factor(payload)
            if path == "/bank/keeper/tick":
                self.bank_engine._require_operator_token_on_live(payload, "Autonomous Keeper Manual Tick")
                return 200, self.keeper.run_tick(
                    force_scan=True,
                    allow_broadcast=payload.get("allow_broadcast"),
                    bypass_cooldown=bool(payload.get("bypass_cooldown", False)),
                    override_cushion_nanoerg=int(payload["cushion_nanoerg"]) if payload.get("cushion_nanoerg") is not None else None,
                )
            if path == "/bank/mainnet/relay/advance":
                return 200, self.bank_engine.prepare_mainnet_relay_advance(payload)
            if path == "/bank/mainnet/bounty/claim":
                return 200, self.bank_engine.prepare_mainnet_bounty_claim(payload)
            if path == "/bank/mainnet/spv-catchup-plan":
                return 200, self.bank_engine.prepare_mainnet_spv_catchup_plan(payload)
            if path == "/bank/mainnet/spv-clear":
                return 200, self.bank_engine.prepare_mainnet_spv_clear(payload)
            if path == "/bank/mainnet/batch-pool/submit":
                return 200, self.bank_engine.batch_pool_submit(payload)
            if path == "/bank/mainnet/batch-pool/build":
                return 200, self.bank_engine.batch_pool_build(payload)
            if path == "/bank/mainnet/broadcast":
                return 200, self.bank_engine.broadcast_mainnet_tx(payload)
            if path == "/bank/treasury/prepare-sweep":
                return 200, self.bank_engine.prepare_treasury_sweep(payload)
            if path == "/bank/privacy/shield-bill":
                return 200, self.bank_engine.privacy_shield_bill(payload)
            if path == "/bank/privacy/view-decrypt":
                return 200, self.bank_engine.privacy_view_decrypt(payload)
            if path == "/bank/privacy/zk-conservation":
                return 200, self.bank_engine.privacy_zk_conservation(payload)
            if path == "/bank/privacy/zk-solvency":
                return 200, self.bank_engine.privacy_zk_solvency(payload)
            if path == "/bank/privacy/zk-range-proof":
                return 200, self.bank_engine.privacy_zk_range_proof(payload)
            if path == "/bank/privacy/zk-dark-clear":
                return 200, self.bank_engine.privacy_zk_dark_clear(payload)
            if path == "/bank/privacy/zk-cycle-net":
                return 200, self.bank_engine.privacy_zk_cycle_net(payload)
            if path == "/bank/privacy/attempt-exploit":
                return 200, self.bank_engine.privacy_attempt_exploit(payload)
            return 404, {"ok": False, "error": "E_NOT_FOUND", "path": path}
        except BankEngineError as exc:
            return 400, {"ok": False, "error": exc.error_code, "message": str(exc)}
        except (ValueError, TypeError) as exc:
            return 400, {"ok": False, "error": "E_INVALID_PARAMS", "message": str(exc)}

    def start(self) -> PeerCard:
        url = self.transport.start()
        advertised_url = self._public_url or url
        card = PeerCard(
            peer_id=self.peer_id,
            bank_pubkey33=self.bank_pubkey33,
            endpoint_url=advertised_url,
            capabilities=self._capabilities,
            created_at=_now_sec(),
            pq_hybrid_pubkey=self.pq_hybrid_pubkey_bytes,
        ).sign_with(self._transport_sign)
        self._peer_card = card
        self._start_outbox_drainer()
        self.keeper.start()
        return card

    def stop(self) -> None:
        self._stop_outbox_drainer()
        self.keeper.stop()
        self.transport.stop()
        try:
            self.ledger.close()
        except Exception:
            pass

    def __enter__(self) -> ValunNode:
        if not self.transport.is_running:
            self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def get_peer_card(self) -> PeerCard:
        if self._peer_card is None:
            raise P2PError("node transport has not been started; call start() first", error_code="E_NOT_STARTED")
        return self._peer_card

    @classmethod
    def restart_from_disk(
        cls,
        db_path: str | Path,
        *,
        owner_pubkey: bytes,
        bank_keypair: KeyPair,
        peer_id: str | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        capabilities: tuple[str, ...] | None = None,
        acceptance_circuit: AcceptanceCircuit | None = None,
        house_profile: SpecialistHouseProfile | None = None,
        min_accept_bid_bps: int = DEFAULT_MIN_ACCEPT_BID_BPS,
        ergo_node_url: str | None = None,
        mainnet_client: ErgoMainnetClient | None = None,
        bank_risk_config: BankRiskConfig | None = None,
        l1_vault_nft_id: str | None = None,
        l1_anchor_mode: str | None = None,
        l1_min_confirmations: int | None = None,
        l1_anchor_refresh_sec: float = 600.0,
        pq_keypair: HybridKeyPair | None = None,
        cold_key_isolated: bool = False,
        auto_start: bool = True,
        outbound_max_retries: int = 4,
        outbound_retry_base_delay_sec: float = 0.02,
        outbox_drain_interval_sec: float = 0.15,
        auto_drain_outbox: bool = True,
    ) -> ValunNode:
        """Reopen an existing node strictly from its SQLite WAL DB on disk (crash-restart durability)."""
        p = Path(db_path)
        if not p.exists():
            raise FileNotFoundError(f"cannot restart ValunNode: WAL database {p} does not exist")
        recovered_peer_id = peer_id
        if recovered_peer_id is None:
            probe = sqlite3.connect(str(p))
            try:
                row = probe.execute("SELECT v FROM node_kv WHERE k = 'peer_id'").fetchone()
                recovered_peer_id = str(row[0]) if row else f"node-{bank_keypair.pubkey.hex()[:8]}"
            except sqlite3.Error:
                recovered_peer_id = f"node-{bank_keypair.pubkey.hex()[:8]}"
            finally:
                probe.close()
        return cls(
            peer_id=recovered_peer_id,
            db_path=p,
            owner_pubkey=owner_pubkey,
            bank_keypair=bank_keypair,
            host=host,
            port=port,
            capabilities=capabilities,
            acceptance_circuit=acceptance_circuit,
            house_profile=house_profile,
            min_accept_bid_bps=min_accept_bid_bps,
            ergo_node_url=ergo_node_url,
            mainnet_client=mainnet_client,
            bank_risk_config=bank_risk_config,
            l1_vault_nft_id=l1_vault_nft_id,
            l1_anchor_mode=l1_anchor_mode,
            l1_min_confirmations=l1_min_confirmations,
            cold_key_isolated=cold_key_isolated,
            auto_start=auto_start,
            outbound_max_retries=outbound_max_retries,
            outbound_retry_base_delay_sec=outbound_retry_base_delay_sec,
            outbox_drain_interval_sec=outbox_drain_interval_sec,
            auto_drain_outbox=auto_drain_outbox,
        )

    # -----------------------------------------------------------------------
    # Scorex AVL+ State Synchronization
    # -----------------------------------------------------------------------

    def _reload_avl_tree(self) -> bytes:
        tree = ScorexAvlTree()
        with self.ledger._lock:
            rows = self.ledger._conn.execute(
                "SELECT avl_key, avl_value FROM node_avl_entries ORDER BY avl_key ASC"
            ).fetchall()
        for r in rows:
            tree.insert_or_update(bytes(r["avl_key"]), bytes(r["avl_value"]))
        self.avl_tree = tree
        return tree.digest()

    def _simulate_avl_digest_with(self, updates: dict[bytes, bytes]) -> bytes:
        merged: dict[bytes, bytes] = {}
        with self.ledger._lock:
            rows = self.ledger._conn.execute("SELECT avl_key, avl_value FROM node_avl_entries").fetchall()
        for r in rows:
            merged[bytes(r["avl_key"])] = bytes(r["avl_value"])
        for k, v in updates.items():
            merged[bytes(k)] = bytes(v)
        tree = ScorexAvlTree()
        for k in sorted(merged.keys()):
            tree.insert_or_update(k, merged[k])
        return tree.digest()

    def _commit_avl_updates(self, updates: dict[bytes, bytes], *, now_ts: int | None = None) -> bytes:
        ts = _now_sec() if now_ts is None else int(now_ts)
        with self.ledger._lock:
            expected_digest33 = self._simulate_avl_digest_with(updates)
            self.ledger._begin_immediate()
            try:
                for k, v in sorted(updates.items()):
                    self.ledger._conn.execute(
                        """
                        INSERT INTO node_avl_entries (avl_key, avl_value, updated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT(avl_key) DO UPDATE SET
                            avl_value = excluded.avl_value,
                            updated_at = excluded.updated_at
                        """,
                        (bytes(k), bytes(v), ts),
                    )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise
            new_digest33 = self._reload_avl_tree()
            if new_digest33 != expected_digest33:
                raise P2PError(
                    "local Scorex AVL+ digest mismatch after committing clearing updates",
                    error_code="E_AVL_INTEGRITY",
                )
            for k, expected_v in sorted(updates.items()):
                proof = self.avl_tree.lookup_with_proof(bytes(k))
                if not proof.found or proof.leaf_value != bytes(expected_v) or not proof.verify(new_digest33):
                    raise P2PError(
                        "local Scorex AVL+ inclusion proof verification failed after commit",
                        error_code="E_AVL_INTEGRITY",
                    )
            return new_digest33

    # -----------------------------------------------------------------------
    # Mandate, Reserves, Peers & Clearing History
    # -----------------------------------------------------------------------

    def install_mandate(self, mandate: OwnerMandate, *, now_ts: int | None = None) -> dict[str, Any]:
        return self.guard.install_mandate(mandate, now_ts=now_ts)

    def fund_reserve(
        self,
        asset_id: str | bytes,
        amount_atoms: int,
        *,
        ref_id: str = "owner-funding",
        memo: str = "Reserve funding",
        now_ts: int | None = None,
    ) -> int:
        aid = _normalize_asset_hex(asset_id)
        return self.ledger.fund_reserve(aid, amount_atoms, ref_id=ref_id, memo=memo, now_ts=now_ts)

    def register_peer(self, card: PeerCard) -> PeerCard:
        """Verify `card` Schnorr signature via `schnorr_verify` and store in local SQLite peer directory."""
        if not card.verify():
            raise InvalidSignatureError("PeerCard failed Schnorr signature verification")
        if card.bank_pubkey33 == self.bank_pubkey33:
            raise P2PError("cannot register self as remote peer", error_code="E_SELF_PEER")
        return self.p2p_store.register_peer(card)

    def _peer_outbound_lock(self, peer_pubkey33: bytes) -> threading.RLock:
        pk = bytes(peer_pubkey33)
        with self._peer_locks_guard:
            lk = self._peer_outbound_locks.get(pk)
            if lk is None:
                lk = threading.RLock()
                self._peer_outbound_locks[pk] = lk
            return lk

    def _get_inflight_inline_rpcs(self, peer_pubkey33: bytes) -> int:
        with self._peer_locks_guard:
            return self._inflight_inline_rpcs.get(bytes(peer_pubkey33), 0)

    def _begin_inline_rpc(self, peer_pubkey33: bytes) -> None:
        pk = bytes(peer_pubkey33)
        with self._peer_locks_guard:
            self._inflight_inline_rpcs[pk] = self._inflight_inline_rpcs.get(pk, 0) + 1

    def _end_inline_rpc(self, peer_pubkey33: bytes) -> None:
        pk = bytes(peer_pubkey33)
        with self._peer_locks_guard:
            rem = self._inflight_inline_rpcs.get(pk, 0) - 1
            if rem <= 0:
                self._inflight_inline_rpcs.pop(pk, None)
            else:
                self._inflight_inline_rpcs[pk] = rem
        with self._inbound_seq_cond:
            self._inbound_seq_cond.notify_all()

    def _ingest_inline_response_cbor(self, resp_cbor: bytes, *, timeout_sec: float = 15.0) -> tuple[int, bytes]:
        """Ingest an inline `response_envelope_cbor` returned on an outbound RPC.

        Waits briefly if an earlier concurrent POST from that same peer (`seq < resp_env.seq`)
        is still in flight; if a reverse-channel gap persists (e.g. a prior inline ACCEPT was
        dropped by a downstream TCP RST, BUG-P2P-2), pulls and verifies the missing signed
        envelopes from the peer via `OUTBOUND_RESYNC` before ingesting `resp_cbor`.
        """
        resp_env = SignedEnvelope.from_cbor(resp_cbor)
        if resp_env.seq > 1:
            wait_before_resync = min(0.25, timeout_sec)
            deadline = time.monotonic() + wait_before_resync
            with self._inbound_seq_cond:
                while self.p2p_store.inbound_count(resp_env.sender_pubkey33) + 1 < resp_env.seq:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    self._inbound_seq_cond.wait(timeout=min(0.025, rem))

            if self.p2p_store.inbound_count(resp_env.sender_pubkey33) + 1 < resp_env.seq:
                if resp_env.verify() and not self.p2p_store.is_quarantined(resp_env.sender_pubkey33):
                    self._resync_missing_inbound_from_peer(
                        resp_env.sender_pubkey33,
                        up_to_seq=resp_env.seq - 1,
                    )

            if self.p2p_store.inbound_count(resp_env.sender_pubkey33) + 1 < resp_env.seq:
                rem_total = max(0.0, timeout_sec - wait_before_resync)
                deadline2 = time.monotonic() + min(1.0, rem_total)
                with self._inbound_seq_cond:
                    while self.p2p_store.inbound_count(resp_env.sender_pubkey33) + 1 < resp_env.seq:
                        rem = deadline2 - time.monotonic()
                        if rem <= 0:
                            break
                        self._inbound_seq_cond.wait(timeout=min(0.05, rem))
        return self.receive_envelope_bytes(resp_cbor)

    # -----------------------------------------------------------------------
    # Reliable Outbox Delivery, Reverse-Channel Resync & CLEAR_COMMIT Drain (BUG-P2P-1..3)
    # -----------------------------------------------------------------------

    def _signal_outbox_drainer(self) -> None:
        self._outbox_wake_event.set()

    def _has_any_pending_outbox_work(self) -> bool:
        if self.p2p_store.has_pending_outbound(include_response_pending=True):
            return True
        with self.ledger._lock:
            row = self.ledger._conn.execute(
                "SELECT 1 FROM node_pending_clear_commits WHERE status = 'PENDING' LIMIT 1"
            ).fetchone()
            if row is not None:
                return True
            row2 = self.ledger._conn.execute(
                "SELECT 1 FROM node_pending_clear_aborts WHERE status = 'PENDING' LIMIT 1"
            ).fetchone()
            return row2 is not None

    def _start_outbox_drainer(self) -> None:
        if not self._auto_drain_outbox:
            return
        with self._outbox_thread_lock:
            if self._outbox_thread is not None and self._outbox_thread.is_alive():
                return
            self._outbox_stop_event.clear()
            if self._has_any_pending_outbox_work():
                self._outbox_wake_event.set()
            t = threading.Thread(
                target=self._outbox_drain_loop,
                name=f"valun-outbox-{self.peer_id}",
                daemon=True,
            )
            self._outbox_thread = t
            t.start()

    def _stop_outbox_drainer(self) -> None:
        self._outbox_stop_event.set()
        self._outbox_wake_event.set()
        with self._outbox_thread_lock:
            t = self._outbox_thread
            self._outbox_thread = None
        if t is not None and t.is_alive():
            t.join(timeout=3.0)

    def _outbox_drain_loop(self) -> None:
        while not self._outbox_stop_event.is_set():
            try:
                has_work = self._has_any_pending_outbox_work()
            except Exception:
                if self._outbox_stop_event.is_set():
                    break
                self._outbox_stop_event.wait(timeout=self._outbox_drain_interval_sec)
                continue

            if not has_work:
                self._outbox_wake_event.wait(timeout=1.0)
                self._outbox_wake_event.clear()
                continue

            self._outbox_wake_event.clear()
            try:
                self._drain_outbox_background_pass()
            except Exception:
                pass

            if self._outbox_stop_event.is_set():
                break
            try:
                still_pending = self._has_any_pending_outbox_work()
            except Exception:
                still_pending = False
            if still_pending:
                self._outbox_stop_event.wait(timeout=self._outbox_drain_interval_sec)

    def _drain_outbox_background_pass(self) -> None:
        pending_peers: set[str] = {
            r["recipient_pubkey"] for r in self.p2p_store.list_pending_outbound(include_response_pending=True)
        }
        with self.ledger._lock:
            cc_rows = self.ledger._conn.execute(
                "SELECT DISTINCT peer_pubkey FROM node_pending_clear_commits WHERE status = 'PENDING'"
            ).fetchall()
            ca_rows = self.ledger._conn.execute(
                "SELECT DISTINCT peer_pubkey FROM node_pending_clear_aborts WHERE status = 'PENDING'"
            ).fetchall()
        for r in cc_rows:
            pending_peers.add(str(r["peer_pubkey"]))
        for r in ca_rows:
            pending_peers.add(str(r["peer_pubkey"]))

        for pk_hex in sorted(pending_peers):
            if self._outbox_stop_event.is_set():
                break
            pk = bytes.fromhex(pk_hex)
            if self.p2p_store.is_quarantined(pk):
                continue
            lk = self._peer_outbound_lock(pk)
            if not lk.acquire(blocking=False):
                continue
            try:
                try:
                    self._drain_pending_outbound_locked(pk, max_retries=0, timeout=2.0)
                except Exception:
                    continue
                self._flush_pending_clear_aborts_for_peer_locked(pk, max_retries=0, timeout=2.0)
                self._flush_unassigned_clear_commits_for_peer_locked(pk, max_retries=0, timeout=2.0)
            finally:
                lk.release()

    def _enqueue_pending_clear_commits(
        self,
        proposal_id_hex: str,
        peer_pks: Sequence[bytes],
        commit_payload: dict[str, Any],
    ) -> None:
        raw_payload = cbor_encode(commit_payload)
        ts = _now_ms()
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                for pk in peer_pks:
                    self.ledger._conn.execute(
                        """
                        INSERT INTO node_pending_clear_commits (
                            proposal_id, peer_pubkey, commit_payload_cbor,
                            outbound_seq, status, avl_digest_hex, updated_at_ms
                        ) VALUES (?, ?, ?, NULL, 'PENDING', NULL, ?)
                        ON CONFLICT(proposal_id, peer_pubkey) DO NOTHING
                        """,
                        (proposal_id_hex, pk.hex(), raw_payload, ts),
                    )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _set_pending_clear_commit_seq(self, proposal_id_hex: str, peer_pk: bytes, seq: int) -> None:
        ts = _now_ms()
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                self.ledger._conn.execute(
                    """
                    UPDATE node_pending_clear_commits
                    SET outbound_seq = ?, updated_at_ms = ?
                    WHERE proposal_id = ? AND peer_pubkey = ? AND outbound_seq IS NULL
                    """,
                    (int(seq), ts, proposal_id_hex, peer_pk.hex()),
                )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _mark_pending_clear_commit_acked(
        self,
        peer_pk: bytes,
        *,
        seq: int,
        proposal_id_hex: str | None = None,
        avl_digest_hex: str | None = None,
    ) -> None:
        ts = _now_ms()
        pk_hex = peer_pk.hex()
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                if proposal_id_hex is not None:
                    self.ledger._conn.execute(
                        """
                        UPDATE node_pending_clear_commits
                        SET status = 'ACKED',
                            outbound_seq = COALESCE(outbound_seq, ?),
                            avl_digest_hex = ?,
                            updated_at_ms = ?
                        WHERE proposal_id = ? AND peer_pubkey = ?
                        """,
                        (int(seq), avl_digest_hex or "", ts, proposal_id_hex, pk_hex),
                    )
                else:
                    self.ledger._conn.execute(
                        """
                        UPDATE node_pending_clear_commits
                        SET status = 'ACKED',
                            avl_digest_hex = ?,
                            updated_at_ms = ?
                        WHERE peer_pubkey = ? AND outbound_seq = ?
                        """,
                        (avl_digest_hex or "", ts, pk_hex, int(seq)),
                    )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _enqueue_pending_clear_aborts(
        self,
        proposal_id_hex: str,
        peer_pks: Sequence[bytes],
        abort_payload: dict[str, Any],
    ) -> None:
        raw_payload = cbor_encode(abort_payload)
        ts = _now_ms()
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                for pk in peer_pks:
                    self.ledger._conn.execute(
                        """
                        INSERT INTO node_pending_clear_aborts (
                            proposal_id, peer_pubkey, abort_payload_cbor,
                            outbound_seq, status, updated_at_ms
                        ) VALUES (?, ?, ?, NULL, 'PENDING', ?)
                        ON CONFLICT(proposal_id, peer_pubkey) DO UPDATE SET
                            abort_payload_cbor = excluded.abort_payload_cbor,
                            updated_at_ms = excluded.updated_at_ms
                        WHERE node_pending_clear_aborts.status = 'PENDING'
                        """,
                        (proposal_id_hex, pk.hex(), raw_payload, ts),
                    )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _set_pending_clear_abort_seq(self, proposal_id_hex: str, peer_pk: bytes, seq: int) -> None:
        ts = _now_ms()
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                self.ledger._conn.execute(
                    """
                    UPDATE node_pending_clear_aborts
                    SET outbound_seq = ?, updated_at_ms = ?
                    WHERE proposal_id = ? AND peer_pubkey = ? AND outbound_seq IS NULL
                    """,
                    (int(seq), ts, proposal_id_hex, peer_pk.hex()),
                )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _mark_pending_clear_abort_acked(
        self,
        peer_pk: bytes,
        *,
        seq: int,
        proposal_id_hex: str | None = None,
        status: str = "ACKED",
    ) -> None:
        ts = _now_ms()
        pk_hex = peer_pk.hex()
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                if proposal_id_hex is not None:
                    self.ledger._conn.execute(
                        """
                        UPDATE node_pending_clear_aborts
                        SET status = ?,
                            outbound_seq = COALESCE(outbound_seq, ?),
                            updated_at_ms = ?
                        WHERE proposal_id = ? AND peer_pubkey = ?
                        """,
                        (status, int(seq), ts, proposal_id_hex, pk_hex),
                    )
                else:
                    self.ledger._conn.execute(
                        """
                        UPDATE node_pending_clear_aborts
                        SET status = ?,
                            updated_at_ms = ?
                        WHERE peer_pubkey = ? AND outbound_seq = ?
                        """,
                        (status, ts, pk_hex, int(seq)),
                    )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _resync_missing_inbound_from_peer(
        self,
        sender_pk: bytes,
        *,
        up_to_seq: int,
        timeout: float = 15.0,
    ) -> int:
        """Pull missing signed envelopes `[inbound_count+1 .. up_to_seq]` from `sender_pk`
        via authenticated `HELLO (action=OUTBOUND_RESYNC)` and verify/ingest each in order.
        """
        pk = _normalize_pubkey33(sender_pk)
        with self._peer_locks_guard:
            if pk in self._resync_in_progress:
                return 0
            self._resync_in_progress.add(pk)
        ingested = 0
        try:
            try:
                self.p2p_store.get_peer(pk)
            except P2PError:
                return 0
            if self.p2p_store.is_quarantined(pk):
                return 0

            with self._peer_outbound_lock(pk):
                for _ in range(64):
                    expected = self.p2p_store.inbound_count(pk) + 1
                    if expected > up_to_seq:
                        break
                    try:
                        _, ack, _ = self._send_outbound_rpc(
                            pk,
                            verb=EnvelopeVerb.HELLO,
                            payload={
                                "action": "OUTBOUND_RESYNC",
                                "from_seq": expected,
                                "to_seq": up_to_seq,
                            },
                            expect_inline_response=False,
                            drain_response_pending=False,
                            timeout=timeout,
                        )
                    except Exception:
                        break
                    raw_list = ack.payload.get("envelopes_cbor")
                    if not isinstance(raw_list, list) or not raw_list:
                        break
                    before = self.p2p_store.inbound_count(pk)
                    for item in raw_list:
                        if not isinstance(item, (bytes, bytearray)):
                            break
                        sc, _ = self.receive_envelope_bytes(bytes(item))
                        if sc == 200:
                            ingested += 1
                    if self.p2p_store.inbound_count(pk) <= before:
                        break
            return ingested
        finally:
            with self._peer_locks_guard:
                self._resync_in_progress.discard(pk)

    def _finish_inline_response_for_outbound_locked(
        self,
        recip_pk: bytes,
        seq: int,
        ack: SignedEnvelope,
    ) -> tuple[SignedEnvelope, int, str | None]:
        resp_cbor = bytes(ack.payload["response_envelope_cbor"])
        resp_env = SignedEnvelope.from_cbor(resp_cbor)
        status_code, resp_ack_bytes = self._ingest_inline_response_cbor(resp_cbor)
        if status_code == 200:
            self.p2p_store.mark_outbound_acked(recip_pk, seq, delivery_state="ACKED")
            return resp_env, 200, None

        err_code: str | None = None
        is_terminal_error = False
        try:
            ra = SignedEnvelope.from_cbor(resp_ack_bytes)
            err_code = str(ra.payload.get("error_code") or "E_INLINE_RESPONSE_FAILED")
            if ra.payload.get("status") == "ERROR":
                is_terminal_error = True
        except Exception:
            err_code = "E_INLINE_RESPONSE_FAILED"

        if is_terminal_error:
            self.p2p_store.mark_outbound_acked(
                recip_pk,
                seq,
                delivery_state="REJECTED",
                last_error=f"inline response status {status_code} {err_code}",
            )
        else:
            self.p2p_store.record_outbound_attempt(
                recip_pk,
                seq,
                error=f"inline response status {status_code} {err_code}",
            )
            self._signal_outbox_drainer()
        return resp_env, status_code, err_code

    def _replay_outbound_gap_locked(
        self,
        recip_pk: bytes,
        *,
        from_seq: int,
        to_seq: int,
        timeout: float = 15.0,
    ) -> bool:
        """Replay persisted outbound envelopes `[from_seq..to_seq]` (including dropped INLINE
        responses such as ACCEPT) when `recip_pk` reports `E_SEQUENCE_VIOLATION` with `expected_seq < seq`.
        """
        count = to_seq - from_seq + 1
        if count <= 0 or count > 256:
            return False
        rows = self.p2p_store.get_outbound_range(
            recip_pk,
            from_seq=from_seq,
            to_seq=to_seq,
            max_count=count,
            max_total_bytes=MAX_ENVELOPE_BYTES * 256,
        )
        if len(rows) != count:
            return False
        for idx, r in enumerate(rows):
            if int(r["seq"]) != from_seq + idx:
                return False

        for r in rows:
            gap_seq = int(r["seq"])
            state = str(r["delivery_state"])
            if state in ("PENDING", "ACKED_RESPONSE_PENDING"):
                self._deliver_persisted_outbound_locked(
                    recip_pk,
                    gap_seq,
                    max_retries=self._outbound_max_retries,
                    timeout=timeout,
                    allow_seq_recovery=False,
                )
            else:
                gap_env = SignedEnvelope.from_cbor(r["raw_cbor"])
                attempt = 0
                while True:
                    attempt += 1
                    card = self.p2p_store.get_peer(recip_pk)
                    try:
                        ack = DirectPeerTransport.send_envelope(card.endpoint_url, gap_env, timeout=timeout)
                        if state == "INLINE":
                            self.p2p_store.mark_outbound_acked(
                                recip_pk,
                                gap_seq,
                                ack_cbor=ack.to_cbor(),
                                delivery_state="ACKED",
                            )
                        break
                    except Exception as exc:
                        if (
                            _is_transient_transport_error(exc)
                            and attempt <= self._outbound_max_retries
                            and not self._outbox_stop_event.is_set()
                        ):
                            delay = min(0.25, self._outbound_retry_base_delay_sec * (2 ** (attempt - 1)))
                            if delay > 0:
                                self._outbox_stop_event.wait(timeout=delay)
                            continue
                        raise
        return True

    def _deliver_persisted_outbound_locked(
        self,
        recip_pk: bytes,
        seq: int,
        *,
        max_retries: int | None = None,
        timeout: float = 15.0,
        allow_seq_recovery: bool = True,
    ) -> tuple[SignedEnvelope, SignedEnvelope, tuple[SignedEnvelope, int, str | None] | None]:
        """Deliver (or finish ingesting inline response for) an already-persisted outbound
        `SignedEnvelope` from `p2p_outbound_log`. Never allocates `seq+1` on transient failure.
        Caller MUST hold `self._peer_outbound_lock(recip_pk)`.
        """
        rec = self.p2p_store.get_outbound_record(recip_pk, seq)
        if rec is None:
            raise P2PError(
                f"outbound seq={seq} not found for peer {recip_pk.hex()[:16]}...",
                error_code="E_OUTBOX_MISSING",
            )

        expect_inline = bool(rec["expect_inline_response"])
        retries = self._outbound_max_retries if max_retries is None else max(0, int(max_retries))
        seq_recovered = False

        if expect_inline:
            self._begin_inline_rpc(recip_pk)
        try:
            attempt = 0
            while True:
                attempt += 1
                fresh_rec = self.p2p_store.get_outbound_record(recip_pk, seq)
                assert fresh_rec is not None
                env = SignedEnvelope.from_cbor(fresh_rec["raw_cbor"])

                # If remote peer already ACKed and we durably persisted `ack_cbor`, finish inline ingestion
                if fresh_rec["delivery_state"] == "ACKED_RESPONSE_PENDING" and fresh_rec["ack_cbor"] is not None:
                    ack = SignedEnvelope.from_cbor(fresh_rec["ack_cbor"])
                    try:
                        resp_info = self._finish_inline_response_for_outbound_locked(recip_pk, seq, ack)
                        return env, ack, resp_info
                    except Exception as exc:
                        if not _is_transient_transport_error(exc):
                            raise
                        self.p2p_store.record_outbound_attempt(
                            recip_pk, seq, error=f"inline_ingest:{type(exc).__name__}: {exc}"
                        )
                        if attempt <= retries and not self._outbox_stop_event.is_set():
                            delay = min(0.25, self._outbound_retry_base_delay_sec * (2 ** (attempt - 1)))
                            if delay > 0:
                                self._outbox_stop_event.wait(timeout=delay)
                            continue
                        self._signal_outbox_drainer()
                        if isinstance(exc, P2PError):
                            raise
                        raise P2PError(
                            f"transport error finishing inline response for seq={seq}: {exc}",
                            error_code="E_TRANSPORT",
                        ) from exc

                card = self.p2p_store.get_peer(recip_pk)
                try:
                    ack = DirectPeerTransport.send_envelope(card.endpoint_url, env, timeout=timeout)
                    ack_cbor = ack.to_cbor()
                    if expect_inline and "response_envelope_cbor" in ack.payload:
                        self.p2p_store.mark_outbound_acked(
                            recip_pk,
                            seq,
                            ack_cbor=ack_cbor,
                            delivery_state="ACKED_RESPONSE_PENDING",
                        )
                        resp_info = self._finish_inline_response_for_outbound_locked(recip_pk, seq, ack)
                        return env, ack, resp_info

                    self.p2p_store.mark_outbound_acked(
                        recip_pk,
                        seq,
                        ack_cbor=ack_cbor,
                        delivery_state="ACKED",
                    )
                    if env.verb == EnvelopeVerb.CLEAR_COMMIT and "proposal_id" in env.payload:
                        self._mark_pending_clear_commit_acked(
                            recip_pk,
                            seq=seq,
                            proposal_id_hex=bytes(env.payload["proposal_id"]).hex(),
                            avl_digest_hex=str(ack.payload.get("avl_digest_hex") or ""),
                        )
                    elif (
                        env.verb == EnvelopeVerb.REFRESH
                        and env.payload.get("action") == "ABORT_PROPOSAL"
                        and "proposal_id" in env.payload
                    ):
                        self._mark_pending_clear_abort_acked(
                            recip_pk,
                            seq=seq,
                            proposal_id_hex=bytes(env.payload["proposal_id"]).hex(),
                        )
                    return env, ack, None
                except P2PRejectedError as exc:
                    self.p2p_store.record_outbound_attempt(
                        recip_pk, seq, error=f"HTTP {exc.status_code} {exc.error_code}: {exc}"
                    )
                    if (
                        allow_seq_recovery
                        and not seq_recovered
                        and exc.status_code == 400
                        and exc.error_code == "E_SEQUENCE_VIOLATION"
                    ):
                        exp_seq = _extract_expected_seq(exc)
                        if exp_seq is not None and 1 <= exp_seq < seq and (seq - exp_seq) <= 256:
                            seq_recovered = True
                            try:
                                if self._replay_outbound_gap_locked(
                                    recip_pk, from_seq=exp_seq, to_seq=seq - 1, timeout=timeout
                                ):
                                    continue
                            except Exception:
                                pass

                    if _is_transient_transport_error(exc):
                        if attempt <= retries and not self._outbox_stop_event.is_set():
                            delay = min(0.25, self._outbound_retry_base_delay_sec * (2 ** (attempt - 1)))
                            if delay > 0:
                                self._outbox_stop_event.wait(timeout=delay)
                            continue
                        self._signal_outbox_drainer()
                        raise

                    if (
                        exc.status_code == 400
                        and exc.ack_envelope is not None
                        and exc.ack_envelope.payload.get("status") == "ERROR"
                    ):
                        self.p2p_store.mark_outbound_acked(
                            recip_pk,
                            seq,
                            ack_cbor=exc.ack_envelope.to_cbor(),
                            delivery_state="REJECTED",
                            last_error=f"HTTP {exc.status_code} {exc.error_code}: {exc}",
                        )
                        if (
                            env.verb == EnvelopeVerb.REFRESH
                            and env.payload.get("action") == "ABORT_PROPOSAL"
                            and "proposal_id" in env.payload
                        ):
                            self._mark_pending_clear_abort_acked(
                                recip_pk,
                                seq=seq,
                                proposal_id_hex=bytes(env.payload["proposal_id"]).hex(),
                                status="REJECTED",
                            )
                    raise
                except Exception as exc:
                    if not _is_transient_transport_error(exc):
                        raise
                    self.p2p_store.record_outbound_attempt(recip_pk, seq, error=f"{type(exc).__name__}: {exc}")
                    if attempt <= retries and not self._outbox_stop_event.is_set():
                        delay = min(0.25, self._outbound_retry_base_delay_sec * (2 ** (attempt - 1)))
                        if delay > 0:
                            self._outbox_stop_event.wait(timeout=delay)
                        continue
                    self._signal_outbox_drainer()
                    if isinstance(exc, P2PError):
                        raise
                    raise P2PError(
                        f"transport error delivering seq={seq} ({env.verb.value}) to {recip_pk.hex()[:16]}...: {exc}",
                        error_code="E_TRANSPORT",
                    ) from exc
        finally:
            if expect_inline:
                self._end_inline_rpc(recip_pk)

    def _drain_pending_outbound_locked(
        self,
        recip_pk: bytes,
        *,
        include_response_pending: bool = True,
        max_retries: int | None = None,
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]:
        """Drain all pending outbound envelopes for `recip_pk` in strict ascending `seq` order.
        Caller MUST hold `self._peer_outbound_lock(recip_pk)`.
        """
        delivered: list[dict[str, Any]] = []
        pending = self.p2p_store.list_pending_outbound(
            recip_pk,
            include_response_pending=include_response_pending,
        )
        allowed_states = ("PENDING", "ACKED_RESPONSE_PENDING") if include_response_pending else ("PENDING",)
        for rec in pending:
            seq = int(rec["seq"])
            fresh = self.p2p_store.get_outbound_record(recip_pk, seq)
            if fresh is None or fresh["delivery_state"] not in allowed_states:
                continue
            try:
                env, ack, resp_info = self._deliver_persisted_outbound_locked(
                    recip_pk,
                    seq,
                    max_retries=max_retries,
                    timeout=timeout,
                )
            except P2PRejectedError as exc:
                # If a stale CLEAR_PROPOSE belonging to an already-ABORTED proposal is cleanly
                # rejected (HTTP 400 -> marked REJECTED in p2p_outbound_log), continue draining
                # so subsequent queued ABORT_PROPOSAL / CLEARING_DISCOVER RPCs proceed cleanly.
                if exc.status_code == 400 and str(fresh["verb"]) == EnvelopeVerb.CLEAR_PROPOSE.value:
                    post = self.p2p_store.get_outbound_record(recip_pk, seq)
                    if post is not None and post["delivery_state"] == "REJECTED":
                        try:
                            stale_env = SignedEnvelope.from_cbor(fresh["raw_cbor"])
                            pid_hex = bytes(stale_env.payload["proposal_id"]).hex()
                            with self.ledger._lock:
                                prow = self.ledger._conn.execute(
                                    "SELECT status FROM node_clearing_proposals WHERE proposal_id = ?",
                                    (pid_hex,),
                                ).fetchone()
                            if prow is not None and str(prow["status"]) == "ABORTED":
                                delivered.append(
                                    {
                                        "peer_pubkey": recip_pk.hex(),
                                        "seq": seq,
                                        "verb": stale_env.verb.value,
                                        "envelope_id": stale_env.envelope_id.hex(),
                                        "avl_digest_hex": None,
                                        "rejected_stale_abort": True,
                                    }
                                )
                                continue
                        except Exception:
                            pass
                raise
            if resp_info is not None:
                _, sc, err_code = resp_info
                if sc != 200:
                    raise P2PError(
                        f"failed ingesting inline response while draining seq={seq} (status {sc}, {err_code})",
                        error_code=err_code or "E_INLINE_RESPONSE_FAILED",
                    )
            delivered.append(
                {
                    "peer_pubkey": recip_pk.hex(),
                    "seq": seq,
                    "verb": env.verb.value,
                    "envelope_id": env.envelope_id.hex(),
                    "avl_digest_hex": ack.payload.get("avl_digest_hex"),
                }
            )
        return delivered

    def _send_outbound_rpc(
        self,
        recip_pk: bytes,
        *,
        verb: EnvelopeVerb | str,
        payload: dict[str, Any],
        expect_inline_response: bool = False,
        drain_response_pending: bool = True,
        max_retries: int | None = None,
        timeout: float = 15.0,
    ) -> tuple[SignedEnvelope, SignedEnvelope, tuple[SignedEnvelope, int, str | None] | None]:
        """Atomically drain any earlier pending outbound envelopes to `recip_pk`, allocate and
        persist `seq`, deliver with exact-envelope retry on transient failures, and ingest any
        inline response envelope. Guarantees `seq+1` is NEVER allocated while `seq` is unacked.
        """
        pk = _normalize_pubkey33(recip_pk)
        with self._peer_outbound_lock(pk):
            self._drain_pending_outbound_locked(
                pk,
                include_response_pending=drain_response_pending,
                max_retries=max_retries,
                timeout=timeout,
            )
            if drain_response_pending:
                self._flush_pending_clear_aborts_for_peer_locked(
                    pk,
                    max_retries=max_retries,
                    timeout=timeout,
                )
            env = self.p2p_store.create_next_outbound(
                recipient_pubkey33=pk,
                verb=verb,
                payload=payload,
                sign_fn=self._transport_sign,
                delivery_state="PENDING",
                expect_inline_response=expect_inline_response,
                require_no_pending=True,
            )
            return self._deliver_persisted_outbound_locked(
                pk,
                env.seq,
                max_retries=max_retries,
                timeout=timeout,
            )

    def _flush_pending_clear_aborts_for_peer_locked(
        self,
        peer_pk: bytes,
        *,
        max_retries: int | None = None,
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]:
        """Flush queued `REFRESH (action=ABORT_PROPOSAL)` envelopes for `peer_pk` strictly after
        draining earlier pending outbound envelopes. Caller MUST hold `self._peer_outbound_lock(peer_pk)`.
        """
        delivered: list[dict[str, Any]] = []
        with self.ledger._lock:
            rows = self.ledger._conn.execute(
                """
                SELECT proposal_id, abort_payload_cbor, outbound_seq
                FROM node_pending_clear_aborts
                WHERE peer_pubkey = ? AND status = 'PENDING'
                ORDER BY updated_at_ms ASC, proposal_id ASC
                """,
                (peer_pk.hex(),),
            ).fetchall()
        for r in rows:
            pid = str(r["proposal_id"])
            payload = cbor_decode(bytes(r["abort_payload_cbor"]))
            outbound_seq: int | None = int(r["outbound_seq"]) if r["outbound_seq"] is not None else None
            try:
                if outbound_seq is None:
                    env = self.p2p_store.create_next_outbound(
                        recipient_pubkey33=peer_pk,
                        verb=EnvelopeVerb.REFRESH,
                        payload=payload,
                        sign_fn=self._transport_sign,
                        delivery_state="PENDING",
                        expect_inline_response=False,
                        require_no_pending=True,
                    )
                    outbound_seq = env.seq
                    self._set_pending_clear_abort_seq(pid, peer_pk, outbound_seq)
                else:
                    rec = self.p2p_store.get_outbound_record(peer_pk, outbound_seq)
                    if rec is not None and rec["delivery_state"] in ("ACKED", "REJECTED"):
                        self._mark_pending_clear_abort_acked(
                            peer_pk,
                            seq=outbound_seq,
                            proposal_id_hex=pid,
                            status=str(rec["delivery_state"]),
                        )
                        continue
                env, _, _ = self._deliver_persisted_outbound_locked(
                    peer_pk,
                    outbound_seq,
                    max_retries=max_retries,
                    timeout=timeout,
                )
                delivered.append(
                    {
                        "proposal_id": pid,
                        "peer_pubkey": peer_pk.hex(),
                        "seq": env.seq,
                        "envelope_id": env.envelope_id.hex(),
                    }
                )
            except P2PRejectedError as exc:
                if exc.status_code == 400:
                    continue
                break
            except Exception:
                break
        return delivered

    def _deliver_pending_clear_commit_for_peer_locked(
        self,
        proposal_id_hex: str,
        peer_pk: bytes,
        commit_payload: dict[str, Any],
        *,
        max_retries: int | None = None,
        timeout: float = 15.0,
    ) -> tuple[int, str, str]:
        """Deliver a durably queued `CLEAR_COMMIT` for `(proposal_id_hex, peer_pk)` idempotently.
        Caller MUST hold `self._peer_outbound_lock(peer_pk)`.
        Returns `(seq, envelope_id_hex, avl_digest_hex)`.
        """
        pk_hex = peer_pk.hex()
        # Drain any earlier pending outbound envelopes first (which may also deliver this CLEAR_COMMIT)
        self._drain_pending_outbound_locked(peer_pk, max_retries=max_retries, timeout=timeout)

        with self.ledger._lock:
            row = self.ledger._conn.execute(
                """
                SELECT outbound_seq, status, avl_digest_hex
                FROM node_pending_clear_commits
                WHERE proposal_id = ? AND peer_pubkey = ?
                """,
                (proposal_id_hex, pk_hex),
            ).fetchone()

        if row is not None and str(row["status"]) == "ACKED":
            seq_val = int(row["outbound_seq"]) if row["outbound_seq"] is not None else 0
            rec = self.p2p_store.get_outbound_record(peer_pk, seq_val) if seq_val > 0 else None
            env_id = str(rec["envelope_id"]) if rec is not None else ""
            return seq_val, env_id, str(row["avl_digest_hex"] or "")

        outbound_seq: int | None = int(row["outbound_seq"]) if (row is not None and row["outbound_seq"] is not None) else None
        if outbound_seq is None:
            commit_env = self.p2p_store.create_next_outbound(
                recipient_pubkey33=peer_pk,
                verb=EnvelopeVerb.CLEAR_COMMIT,
                payload=commit_payload,
                sign_fn=self._transport_sign,
                delivery_state="PENDING",
                expect_inline_response=False,
                require_no_pending=True,
            )
            outbound_seq = commit_env.seq
            self._set_pending_clear_commit_seq(proposal_id_hex, peer_pk, outbound_seq)
        else:
            rec = self.p2p_store.get_outbound_record(peer_pk, outbound_seq)
            if rec is not None and rec["delivery_state"] == "ACKED":
                avl_hex = ""
                if rec["ack_cbor"] is not None:
                    try:
                        avl_hex = str(SignedEnvelope.from_cbor(rec["ack_cbor"]).payload.get("avl_digest_hex") or "")
                    except Exception:
                        avl_hex = ""
                self._mark_pending_clear_commit_acked(
                    peer_pk, seq=outbound_seq, proposal_id_hex=proposal_id_hex, avl_digest_hex=avl_hex
                )
                return outbound_seq, str(rec["envelope_id"]), avl_hex

        env, ack, _ = self._deliver_persisted_outbound_locked(
            peer_pk,
            outbound_seq,
            max_retries=max_retries,
            timeout=timeout,
        )
        return env.seq, env.envelope_id.hex(), str(ack.payload.get("avl_digest_hex") or "")

    def _flush_unassigned_clear_commits_for_peer_locked(
        self,
        peer_pk: bytes,
        *,
        max_retries: int | None = None,
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]:
        delivered: list[dict[str, Any]] = []
        with self.ledger._lock:
            rows = self.ledger._conn.execute(
                """
                SELECT proposal_id, commit_payload_cbor
                FROM node_pending_clear_commits
                WHERE peer_pubkey = ? AND status = 'PENDING'
                ORDER BY updated_at_ms ASC, proposal_id ASC
                """,
                (peer_pk.hex(),),
            ).fetchall()
        for r in rows:
            pid = str(r["proposal_id"])
            payload = cbor_decode(bytes(r["commit_payload_cbor"]))
            try:
                seq, env_id, avl_hex = self._deliver_pending_clear_commit_for_peer_locked(
                    pid,
                    peer_pk,
                    payload,
                    max_retries=max_retries,
                    timeout=timeout,
                )
                delivered.append(
                    {
                        "proposal_id": pid,
                        "peer_pubkey": peer_pk.hex(),
                        "seq": seq,
                        "envelope_id": env_id,
                        "avl_digest_hex": avl_hex,
                    }
                )
            except Exception:
                break
        return delivered

    def pending_outbound_envelopes(self, peer_pubkey: bytes | str | None = None) -> list[dict[str, Any]]:
        """Inspect all currently unacked outbound envelopes persisted in `p2p_outbound_log`."""
        return self.p2p_store.list_pending_outbound(peer_pubkey, include_response_pending=True)

    def pending_clear_commits(self, peer_pubkey: bytes | str | None = None) -> list[dict[str, Any]]:
        """Inspect all currently unacked `CLEAR_COMMIT` entries pending delivery."""
        sql = (
            "SELECT proposal_id, peer_pubkey, outbound_seq, status, avl_digest_hex, updated_at_ms "
            "FROM node_pending_clear_commits WHERE status = 'PENDING'"
        )
        params: list[Any] = []
        if peer_pubkey is not None:
            sql += " AND peer_pubkey = ?"
            params.append(_normalize_pubkey33(peer_pubkey).hex())
        sql += " ORDER BY updated_at_ms ASC, proposal_id ASC, peer_pubkey ASC"
        with self.ledger._lock:
            rows = self.ledger._conn.execute(sql, tuple(params)).fetchall()
        return [
            {
                "proposal_id": str(r["proposal_id"]),
                "peer_pubkey": str(r["peer_pubkey"]),
                "outbound_seq": int(r["outbound_seq"]) if r["outbound_seq"] is not None else None,
                "status": str(r["status"]),
                "avl_digest_hex": str(r["avl_digest_hex"]) if r["avl_digest_hex"] is not None else None,
                "updated_at_ms": int(r["updated_at_ms"]),
            }
            for r in rows
        ]

    def pending_clear_aborts(self, peer_pubkey: bytes | str | None = None) -> list[dict[str, Any]]:
        """Inspect all currently unacked `REFRESH (action=ABORT_PROPOSAL)` entries pending delivery."""
        sql = (
            "SELECT proposal_id, peer_pubkey, outbound_seq, status, updated_at_ms "
            "FROM node_pending_clear_aborts WHERE status = 'PENDING'"
        )
        params: list[Any] = []
        if peer_pubkey is not None:
            sql += " AND peer_pubkey = ?"
            params.append(_normalize_pubkey33(peer_pubkey).hex())
        sql += " ORDER BY updated_at_ms ASC, proposal_id ASC, peer_pubkey ASC"
        with self.ledger._lock:
            rows = self.ledger._conn.execute(sql, tuple(params)).fetchall()
        return [
            {
                "proposal_id": str(r["proposal_id"]),
                "peer_pubkey": str(r["peer_pubkey"]),
                "outbound_seq": int(r["outbound_seq"]) if r["outbound_seq"] is not None else None,
                "status": str(r["status"]),
                "updated_at_ms": int(r["updated_at_ms"]),
            }
            for r in rows
        ]

    def drain_pending_outbound(
        self,
        peer_pubkey: bytes | str | None = None,
        *,
        max_retries: int | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Synchronously and idempotently drain all pending outbound envelopes (and queued
        `CLEAR_COMMIT`s) in strict per-peer ascending `seq` order.
        """
        target_peers: set[str] = set()
        if peer_pubkey is not None:
            target_peers.add(_normalize_pubkey33(peer_pubkey).hex())
        else:
            for r in self.p2p_store.list_pending_outbound(include_response_pending=True):
                target_peers.add(str(r["recipient_pubkey"]))
            for r in self.pending_clear_commits():
                target_peers.add(str(r["peer_pubkey"]))
            with self.ledger._lock:
                for r in self.ledger._conn.execute(
                    "SELECT DISTINCT peer_pubkey FROM node_pending_clear_aborts WHERE status = 'PENDING'"
                ).fetchall():
                    target_peers.add(str(r["peer_pubkey"]))

        delivered: list[dict[str, Any]] = []
        still_pending: list[dict[str, Any]] = []

        for pk_hex in sorted(target_peers):
            pk = bytes.fromhex(pk_hex)
            if self.p2p_store.is_quarantined(pk):
                continue
            with self._peer_outbound_lock(pk):
                try:
                    delivered.extend(
                        self._drain_pending_outbound_locked(pk, max_retries=max_retries, timeout=timeout)
                    )
                    ab_deliv = self._flush_pending_clear_aborts_for_peer_locked(
                        pk, max_retries=max_retries, timeout=timeout
                    )
                    for item in ab_deliv:
                        delivered.append(
                            {
                                "peer_pubkey": item["peer_pubkey"],
                                "seq": item["seq"],
                                "verb": EnvelopeVerb.REFRESH.value,
                                "envelope_id": item["envelope_id"],
                                "avl_digest_hex": None,
                            }
                        )
                    cc_deliv = self._flush_unassigned_clear_commits_for_peer_locked(
                        pk, max_retries=max_retries, timeout=timeout
                    )
                    for item in cc_deliv:
                        delivered.append(
                            {
                                "peer_pubkey": item["peer_pubkey"],
                                "seq": item["seq"],
                                "verb": EnvelopeVerb.CLEAR_COMMIT.value,
                                "envelope_id": item["envelope_id"],
                                "avl_digest_hex": item["avl_digest_hex"],
                            }
                        )
                except Exception as exc:
                    for rem in self.p2p_store.list_pending_outbound(pk, include_response_pending=True):
                        still_pending.append(
                            {
                                "peer_pubkey": pk_hex,
                                "seq": int(rem["seq"]),
                                "verb": str(rem["verb"]),
                                "error": str(exc),
                            }
                        )

        return {
            "delivered": delivered,
            "still_pending": still_pending,
            "pending_count": (
                len(still_pending)
                + len(self.pending_clear_commits(peer_pubkey))
                + len(self.pending_clear_aborts(peer_pubkey))
            ),
        }

    def drain_pending_clear_commits(
        self,
        peer_pubkey: bytes | str | None = None,
        *,
        max_retries: int | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Synchronously and idempotently replay all unacked `CLEAR_COMMIT` envelopes (and any
        preceding unacked envelopes on the same peer channel) until peers converge.
        """
        sql = (
            "SELECT proposal_id, peer_pubkey, commit_payload_cbor, outbound_seq "
            "FROM node_pending_clear_commits WHERE status = 'PENDING'"
        )
        params: list[Any] = []
        if peer_pubkey is not None:
            sql += " AND peer_pubkey = ?"
            params.append(_normalize_pubkey33(peer_pubkey).hex())
        sql += " ORDER BY updated_at_ms ASC, proposal_id ASC, peer_pubkey ASC"
        with self.ledger._lock:
            rows = self.ledger._conn.execute(sql, tuple(params)).fetchall()

        delivered: list[dict[str, Any]] = []
        still_pending: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, int]] = set()

        for r in rows:
            pid = str(r["proposal_id"])
            pk_hex = str(r["peer_pubkey"])
            pk = bytes.fromhex(pk_hex)
            if self.p2p_store.is_quarantined(pk):
                continue
            payload = cbor_decode(bytes(r["commit_payload_cbor"]))
            with self._peer_outbound_lock(pk):
                try:
                    seq, env_id, avl_hex = self._deliver_pending_clear_commit_for_peer_locked(
                        pid,
                        pk,
                        payload,
                        max_retries=max_retries,
                        timeout=timeout,
                    )
                    seen_keys.add((pk_hex, seq))
                    delivered.append(
                        {
                            "proposal_id": pid,
                            "peer_pubkey": pk_hex,
                            "seq": seq,
                            "envelope_id": env_id,
                            "avl_digest_hex": avl_hex,
                        }
                    )
                except Exception as exc:
                    still_pending.append(
                        {
                            "proposal_id": pid,
                            "peer_pubkey": pk_hex,
                            "seq": int(r["outbound_seq"]) if r["outbound_seq"] is not None else None,
                            "error": str(exc),
                        }
                    )

        # Also drain any stray PENDING CLEAR_COMMIT rows in p2p_outbound_log not in node_pending_clear_commits
        for rec in self.p2p_store.list_pending_outbound(peer_pubkey, verbs=[EnvelopeVerb.CLEAR_COMMIT.value]):
            pk_hex = str(rec["recipient_pubkey"])
            seq = int(rec["seq"])
            if (pk_hex, seq) in seen_keys:
                continue
            pk = bytes.fromhex(pk_hex)
            if self.p2p_store.is_quarantined(pk):
                continue
            with self._peer_outbound_lock(pk):
                try:
                    env, ack, _ = self._deliver_persisted_outbound_locked(
                        pk, seq, max_retries=max_retries, timeout=timeout
                    )
                    delivered.append(
                        {
                            "proposal_id": bytes(env.payload["proposal_id"]).hex() if "proposal_id" in env.payload else "",
                            "peer_pubkey": pk_hex,
                            "seq": seq,
                            "envelope_id": env.envelope_id.hex(),
                            "avl_digest_hex": str(ack.payload.get("avl_digest_hex") or ""),
                        }
                    )
                except Exception as exc:
                    still_pending.append(
                        {
                            "proposal_id": "",
                            "peer_pubkey": pk_hex,
                            "seq": seq,
                            "error": str(exc),
                        }
                    )

        return {
            "delivered": delivered,
            "still_pending": still_pending,
            "pending_count": len(still_pending),
        }

    def discover_and_register_peer(self, endpoint_url: str) -> PeerCard:
        """Fetch a peer's signed PeerCard directly from its manually supplied endpoint URL and register it."""
        card = DirectPeerTransport.fetch_peer_card(endpoint_url)
        return self.register_peer(card)

    def exchange_hello(self, peer_pubkey: bytes | str) -> PeerCard:
        """Send a signed `HELLO` envelope carrying our PeerCard and verify the peer's card in ACK."""
        peer_card = self.p2p_store.get_peer(peer_pubkey)
        _, ack, _ = self._send_outbound_rpc(
            peer_card.bank_pubkey33,
            verb=EnvelopeVerb.HELLO,
            payload={"action": "PEER_HELLO", "peer_card_cbor": self.get_peer_card().to_cbor()},
            expect_inline_response=False,
        )
        remote_card = PeerCard.from_cbor(bytes(ack.payload["peer_card_cbor"]))
        if not remote_card.verify() or remote_card.bank_pubkey33 != peer_card.bank_pubkey33:
            raise InvalidSignatureError("HELLO ACK PeerCard signature or pubkey mismatch")
        return self.register_peer(remote_card)

    def record_clearing_observation(self, obs: ClearingObservation) -> None:
        """Persist a completed-epoch V08 clearing observation for an issuer in SQLite WAL."""
        obs_id = domain_hash_cbor(
            "valun/p2p/clearing-obs/1",
            [obs.issuer_pubkey, obs.asset_id, obs.epoch_height, obs.note_id],
        ).hex()
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                self.ledger._conn.execute(
                    """
                    INSERT OR REPLACE INTO node_clearing_history (
                        obs_id, issuer_pubkey, asset_id, epoch_height, note_id,
                        face_value, issuer_paid_amount, netting_amount,
                        reserve_recovered_amount, guarantor_paid_amount, late_paid_amount,
                        counterparty_pubkey
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        obs_id,
                        obs.issuer_pubkey.hex(),
                        obs.asset_id.hex(),
                        obs.epoch_height,
                        obs.note_id.hex(),
                        obs.face_value,
                        obs.issuer_paid_amount,
                        obs.netting_amount,
                        obs.reserve_recovered_amount,
                        obs.guarantor_paid_amount,
                        obs.late_paid_amount,
                        obs.counterparty_pubkey.hex() if obs.counterparty_pubkey is not None else None,
                    ),
                )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _load_clearing_observations(self, issuer_pubkey33: bytes, asset_id_hex: str) -> list[ClearingObservation]:
        with self.ledger._lock:
            rows = self.ledger._conn.execute(
                """
                SELECT * FROM node_clearing_history
                WHERE issuer_pubkey = ? AND asset_id = ?
                ORDER BY epoch_height ASC
                """,
                (issuer_pubkey33.hex(), asset_id_hex),
            ).fetchall()
        return [
            ClearingObservation(
                issuer_pubkey=bytes.fromhex(r["issuer_pubkey"]),
                asset_id=bytes.fromhex(r["asset_id"]),
                epoch_height=int(r["epoch_height"]),
                note_id=bytes.fromhex(r["note_id"]),
                face_value=int(r["face_value"]),
                issuer_paid_amount=int(r["issuer_paid_amount"]),
                netting_amount=int(r["netting_amount"]),
                reserve_recovered_amount=int(r["reserve_recovered_amount"]),
                guarantor_paid_amount=int(r["guarantor_paid_amount"]),
                late_paid_amount=int(r["late_paid_amount"]),
                counterparty_pubkey=(
                    bytes.fromhex(r["counterparty_pubkey"]) if r["counterparty_pubkey"] is not None else None
                ),
            )
            for r in rows
        ]

    def _compute_v08_bid_bps(
        self,
        *,
        issuer_pubkey33: bytes,
        asset_id_hex: str,
        face: int,
        reserve_amount: int,
        guarantee_amount: int,
        blocks_to_clear: int,
    ) -> tuple[int, int]:
        """Compute exact integer V08-RISK-1 `bid_bps` (0..10000) and observed distinct epochs."""
        unsecured = max(0, face - reserve_amount - guarantee_amount)
        obs = self._load_clearing_observations(issuer_pubkey33, asset_id_hex)
        hist = compute_effective_clearing_history(
            obs,
            issuer_pubkey=issuer_pubkey33,
            asset_id=bytes.fromhex(asset_id_hex),
            proposed_unsecured=unsecured,
        )
        if unsecured == 0:
            return 10_000, hist.distinct_epochs
        # Brand-new unknown wildcat (zero observed due history) -> due_history=0 -> exact 0 bps (NO_BID)
        if hist.raw_due == 0:
            paid_h, due_h = 0, 0
        else:
            paid_h, due_h = hist.paid_history, hist.due_history
        bid_bps = v08_risk_1_bid_bps(
            face=face,
            reserve=reserve_amount,
            funded_guarantees=guarantee_amount,
            paid_history=paid_h,
            due_history=due_h,
            blocks=blocks_to_clear,
        )
        return bid_bps, hist.distinct_epochs

    # -----------------------------------------------------------------------
    # Bill Metadata & Query Helpers
    # -----------------------------------------------------------------------

    def _save_bill_meta(
        self,
        *,
        note_id: str,
        issuer_pubkey: str,
        holder_pubkey: str,
        asset_id: str,
        face_atoms: int,
        reserve_amount: int,
        guarantee_amount: int,
        delivery_receipt_id: str | None = None,
        house_pubkey: str | None = None,
        vault_id: str | None = None,
        issuer_intent_id: str | None = None,
        holder_intent_id: str | None = None,
    ) -> None:
        ts = _now_sec()
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                self.ledger._conn.execute(
                    """
                    INSERT INTO node_bill_meta (
                        note_id, issuer_pubkey, holder_pubkey, asset_id, face_atoms,
                        reserve_amount, guarantee_amount, delivery_receipt_id,
                        house_pubkey, vault_id, issuer_intent_id, holder_intent_id, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(note_id) DO UPDATE SET
                        face_atoms = excluded.face_atoms,
                        reserve_amount = excluded.reserve_amount,
                        guarantee_amount = excluded.guarantee_amount,
                        delivery_receipt_id = COALESCE(excluded.delivery_receipt_id, node_bill_meta.delivery_receipt_id),
                        house_pubkey = COALESCE(excluded.house_pubkey, node_bill_meta.house_pubkey),
                        vault_id = COALESCE(excluded.vault_id, node_bill_meta.vault_id),
                        issuer_intent_id = COALESCE(excluded.issuer_intent_id, node_bill_meta.issuer_intent_id),
                        holder_intent_id = COALESCE(excluded.holder_intent_id, node_bill_meta.holder_intent_id),
                        updated_at = excluded.updated_at
                    """,
                    (
                        note_id,
                        issuer_pubkey,
                        holder_pubkey,
                        asset_id,
                        face_atoms,
                        reserve_amount,
                        guarantee_amount,
                        delivery_receipt_id,
                        house_pubkey,
                        vault_id,
                        issuer_intent_id,
                        holder_intent_id,
                        ts,
                    ),
                )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def _get_bill_meta(self, note_id: str) -> dict[str, Any] | None:
        with self.ledger._lock:
            row = self.ledger._conn.execute(
                "SELECT * FROM node_bill_meta WHERE note_id = ?", (note_id,)
            ).fetchone()
            return dict(row) if row is not None else None

    def list_notes(self, *, asset_id: str | None = None, state: NoteState | None = None) -> list[NoteRecord]:
        sql = "SELECT * FROM notes WHERE 1=1"
        params: list[Any] = []
        if asset_id is not None:
            sql += " AND asset_id = ?"
            params.append(_normalize_asset_hex(asset_id))
        if state is not None:
            sql += " AND state = ?"
            params.append(state.value)
        sql += " ORDER BY created_at ASC, note_id ASC"
        with self.ledger._lock:
            rows = self.ledger._conn.execute(sql, tuple(params)).fetchall()
            return [self.ledger._row_to_note(r) for r in rows]

    def _outstanding_payable_atoms(self, asset_id_hex: str) -> int:
        bal = self.ledger.account_balance(f"notes_payable:{asset_id_hex}")
        return max(0, -bal)

    # -----------------------------------------------------------------------
    # Over-the-Wire Workflow 1: Issue & Send Commercial Bill (OFFER -> ACCEPT / DECLINE)
    # -----------------------------------------------------------------------

    def issue_and_send_bill(
        self,
        recipient_pubkey: bytes | str,
        asset_id: str | bytes,
        face: int,
        maturity_ms: int,
        delivery_receipt_id: str | bytes | None = None,
        *,
        reserve_amount: int | None = None,
        guarantee_amount: int = 0,
        blocks_to_clear: int = 720,
        endorsement_quote: EndorsementQuote | None = None,
    ) -> dict[str, Any]:
        """Reserve exposure via MandateGuard, persist OFFERED note, send signed OFFER over HTTP,
        and settle bilateral double-entry books upon verified ACCEPT (or extinguish on DECLINE).
        """
        recip_pk = _normalize_pubkey33(recipient_pubkey, "recipient_pubkey")
        self.p2p_store.get_peer(recip_pk)
        asset_hex = _normalize_asset_hex(asset_id)
        self.ledger.require_active_asset(asset_hex)
        check_atomic_u64(face, allow_zero=False, name="face")
        check_atomic_u64(maturity_ms, allow_zero=False, name="maturity_ms")
        dr_hex = _normalize_hex32_opt(delivery_receipt_id)

        # BUG-P2P-1/2: Drain any unacked outbound envelopes (and pending inline responses) for this
        # peer BEFORE reserving MandateGuard exposure or creating a new OFFERED note, so we never
        # allocate seq+1 or orphan a second OFFERED note while seq is still unacked.
        with self._peer_outbound_lock(recip_pk):
            self._drain_pending_outbound_locked(recip_pk)

        # Compute honest available reserve backing if caller did not specify reserve_amount
        avail_reserve = max(0, self.ledger.reserve_balance(asset_hex) - self._outstanding_payable_atoms(asset_hex))
        if reserve_amount is None:
            eff_reserve = min(face, avail_reserve)
        else:
            check_atomic_u64(reserve_amount, allow_zero=True, name="reserve_amount")
            eff_reserve = min(face, reserve_amount, avail_reserve)

        eff_guarantee = int(guarantee_amount)
        if endorsement_quote is not None:
            if not endorsement_quote.verify_signature():
                raise InvalidSignatureError("endorsement_quote lacks valid Acceptance House Schnorr signature")
            eff_guarantee = min(face - eff_reserve, endorsement_quote.cap) if eff_guarantee == 0 else eff_guarantee

        check_atomic_u64(eff_guarantee, allow_zero=True, name="guarantee_amount")
        if eff_reserve + eff_guarantee > face:
            raise P2PError("reserve_amount + guarantee_amount cannot exceed face", error_code="E_INVALID_TERMS")

        nonce = self._next_counter("bill_nonce")
        note_id = domain_hash_cbor(
            "valun/p2p/note/1",
            [
                self.bank_pubkey33,
                recip_pk,
                bytes.fromhex(asset_hex),
                face,
                maturity_ms,
                dr_hex or "",
                nonce,
            ],
        ).hex()

        maturity_ts = max(1, maturity_ms // 1000)
        bill_digest = domain_hash_cbor(
            "valun/p2p/bill-offer/1",
            {
                0: note_id,
                1: self.bank_pubkey33,
                2: recip_pk,
                3: bytes.fromhex(asset_hex),
                4: face,
                5: maturity_ms,
                6: dr_hex or "",
                7: eff_reserve,
                8: eff_guarantee,
            },
        )

        # Reserve exposure & sign via isolated MandateGuard BEFORE creating/sending OFFER
        intent_id, issuer_bill_sig = self.guard.authorize_and_sign(
            operation="bank_bill:issue",
            object_id=note_id,
            asset_id=asset_hex,
            exposure_atoms=face,
            signing_digest=bill_digest,
        )

        self.ledger.register_object(
            "NOTE_TERMS",
            {
                "note_id": note_id,
                "issuer_pubkey": self.bank_pubkey33.hex(),
                "holder_pubkey": recip_pk.hex(),
                "asset_id": asset_hex,
                "face": face,
                "maturity_ms": maturity_ms,
                "delivery_receipt_id": dr_hex,
                "reserve_amount": eff_reserve,
                "guarantee_amount": eff_guarantee,
            },
            asset_id=asset_hex,
            metadata={
                "note_id": note_id,
                "issuer_pubkey": self.bank_pubkey33.hex(),
                "holder_pubkey": recip_pk.hex(),
                "principal_atoms": str(face),
                "maturity_ts": maturity_ts,
                "secured": (eff_reserve + eff_guarantee) >= face,
                "delivery_verified": dr_hex is not None,
            },
        )
        self.ledger.create_note(
            note_id=note_id,
            issuer_pubkey=self.bank_pubkey33.hex(),
            holder_pubkey=recip_pk.hex(),
            asset_id=asset_hex,
            principal_atoms=face,
            maturity_ts=maturity_ts,
            initial_state=NoteState.OFFERED,
        )
        self._save_bill_meta(
            note_id=note_id,
            issuer_pubkey=self.bank_pubkey33.hex(),
            holder_pubkey=recip_pk.hex(),
            asset_id=asset_hex,
            face_atoms=face,
            reserve_amount=eff_reserve,
            guarantee_amount=eff_guarantee,
            delivery_receipt_id=dr_hex,
            house_pubkey=endorsement_quote.house_pubkey.hex() if endorsement_quote else None,
            issuer_intent_id=intent_id,
        )

        offer_payload: dict[str, Any] = {
            "note_id": note_id,
            "issuer_pubkey33": self.bank_pubkey33,
            "holder_pubkey33": recip_pk,
            "asset_id": bytes.fromhex(asset_hex),
            "face_atoms": face,
            "maturity_ms": maturity_ms,
            "delivery_receipt_id": dr_hex or "",
            "reserve_amount": eff_reserve,
            "guarantee_amount": eff_guarantee,
            "blocks_to_clear": int(blocks_to_clear),
            "bill_digest": bill_digest,
            "issuer_bill_signature65": issuer_bill_sig,
        }
        if endorsement_quote is not None:
            offer_payload["endorsement_quote"] = _endorsement_quote_to_dict(endorsement_quote)

        offer_env, ack, resp_info = self._send_outbound_rpc(
            recip_pk,
            verb=EnvelopeVerb.OFFER,
            payload=offer_payload,
            expect_inline_response=True,
        )
        if resp_info is None:
            raise P2PError("missing response_envelope_cbor in OFFER ACK", error_code="E_INVALID_RESPONSE")
        resp_env, status_code, _ = resp_info
        if status_code != 200:
            raise P2PError(f"failed processing bill response envelope (status {status_code})")

        accepted = resp_env.verb == EnvelopeVerb.ACCEPT
        return {
            "accepted": accepted,
            "decision": resp_env.verb.value,
            "note_id": note_id,
            "bid_bps": int(resp_env.payload.get("bid_bps", 0)),
            "reason": resp_env.payload.get("reason"),
            "offer_envelope": offer_env,
            "response_envelope": resp_env,
            "offer_ack": ack,
        }

    # -----------------------------------------------------------------------
    # Over-the-Wire Workflow 2: V08-RISK-1 Secondary Discount Quote (QUOTE_REQ / QUOTE_RESP)
    # -----------------------------------------------------------------------

    def request_discount_quote(
        self,
        dealer_pubkey: bytes | str,
        note_id: str | bytes,
        reserve_amount: int,
        guarantee_amount: int,
        blocks_to_clear: int,
        *,
        issuer_pubkey: bytes | str | None = None,
        asset_id: str | bytes | None = None,
        face: int | None = None,
    ) -> dict[str, Any]:
        """Request an over-the-wire V08-RISK-1 secondary discount quote (`QUOTE_REQ` -> `QUOTE_RESP`)."""
        dealer_pk = _normalize_pubkey33(dealer_pubkey, "dealer_pubkey")
        dealer_card = self.p2p_store.get_peer(dealer_pk)
        nid_hex = _normalize_hex32_opt(note_id)
        assert nid_hex is not None

        if issuer_pubkey is None or asset_id is None or face is None:
            note = self.ledger.get_note(nid_hex)
            iss_pk = _normalize_pubkey33(issuer_pubkey if issuer_pubkey is not None else note.issuer_pubkey)
            aid_hex = _normalize_asset_hex(asset_id if asset_id is not None else note.asset_id)
            face_atoms = int(face if face is not None else note.principal_atoms)
        else:
            iss_pk = _normalize_pubkey33(issuer_pubkey)
            aid_hex = _normalize_asset_hex(asset_id)
            face_atoms = int(face)

        check_atomic_u64(face_atoms, allow_zero=False, name="face")
        check_atomic_u64(reserve_amount, allow_zero=True, name="reserve_amount")
        check_atomic_u64(guarantee_amount, allow_zero=True, name="guarantee_amount")

        _, _, resp_info = self._send_outbound_rpc(
            dealer_pk,
            verb=EnvelopeVerb.QUOTE_REQ,
            payload={
                "quote_type": "DISCOUNT",
                "note_id": nid_hex,
                "issuer_pubkey33": iss_pk,
                "asset_id": bytes.fromhex(aid_hex),
                "face_atoms": face_atoms,
                "reserve_amount": int(reserve_amount),
                "guarantee_amount": int(guarantee_amount),
                "blocks_to_clear": int(blocks_to_clear),
            },
            expect_inline_response=True,
        )
        if resp_info is None:
            raise P2PError("invalid QUOTE_RESP returned from dealer", error_code="E_BAD_QUOTE_RESP")
        resp_env, status_code, _ = resp_info
        if status_code != 200 or resp_env.verb != EnvelopeVerb.QUOTE_RESP:
            raise P2PError("invalid QUOTE_RESP returned from dealer", error_code="E_BAD_QUOTE_RESP")

        return {
            "note_id": nid_hex,
            "dealer_pubkey": dealer_pk.hex(),
            "issuer_pubkey": iss_pk.hex(),
            "asset_id": aid_hex,
            "face_atoms": face_atoms,
            "reserve_amount": int(reserve_amount),
            "guarantee_amount": int(guarantee_amount),
            "blocks_to_clear": int(blocks_to_clear),
            "bid_bps": int(resp_env.payload["bid_bps"]),
            "purchase_amount": int(resp_env.payload["purchase_amount"]),
            "status": str(resp_env.payload["status"]),
            "observed_epochs": int(resp_env.payload.get("observed_epochs", 0)),
            "quote_envelope": resp_env,
        }

    # -----------------------------------------------------------------------
    # Over-the-Wire Workflow 3: Multilateral Adverse Clearing (PROPOSE -> PREPARE -> COMMIT)
    # -----------------------------------------------------------------------

    @staticmethod
    def _compute_cohort_hash(
        *,
        domain_id: bytes,
        asset_id: bytes,
        participants: Sequence[bytes],
    ) -> bytes:
        ordered = sorted({bytes(pk) for pk in participants})
        return domain_hash_cbor(
            "valun/p2p/clearing-cohort/1",
            [bytes(domain_id), bytes(asset_id), ordered],
        )

    @staticmethod
    def elect_clearing_coordinator_order(
        *,
        asset_id: str | bytes,
        participants: Sequence[bytes | str],
        cycle_note_ids: Sequence[str],
        domain_id: bytes = DEFAULT_CLEARING_DOMAIN_ID,
    ) -> list[bytes]:
        """Compute a deterministic, consensus-identical coordinator priority order over
        `participants` for a clearing cycle (`index 0` is the elected primary coordinator).
        Rotates fairly across distinct cycles via BLAKE2b-256 over `(domain_id, asset_id,
        sorted_participants, sorted_cycle_note_ids)`.
        """
        asset_bytes = bytes.fromhex(_normalize_asset_hex(asset_id))
        ordered = sorted({_normalize_pubkey33(pk) for pk in participants})
        if not ordered:
            return []
        norm_notes = sorted({str(nid).lower() for nid in cycle_note_ids})
        seed = domain_hash_cbor(
            "valun/p2p/clearing-coordinator-election/1",
            [bytes(domain_id), asset_bytes, ordered, norm_notes],
        )
        leader_idx = int.from_bytes(seed[:8], "big") % len(ordered)
        return ordered[leader_idx:] + ordered[:leader_idx]

    def _record_clearing_claim(
        self,
        asset_hex: str,
        domain_id: bytes,
        coordinator_pk: bytes,
        *,
        cohort_hash: bytes,
        participants: Sequence[bytes],
        ttl_sec: float = 5.0,
    ) -> list[list[Any]]:
        now_m = time.monotonic()
        key = (asset_hex, bytes(domain_id))
        pk = bytes(coordinator_pk)
        p_set = frozenset(bytes(x) for x in participants)
        with self._clearing_claims_lock:
            bucket = self._active_clearing_claims.setdefault(key, {})
            expired = [k for k, (_, _, exp) in bucket.items() if exp <= now_m]
            for k in expired:
                bucket.pop(k, None)
            bucket[pk] = (bytes(cohort_hash), p_set, now_m + max(0.1, float(ttl_sec)))
            return [
                [c_pk.hex(), c_hash.hex(), sorted(p.hex() for p in c_parts)]
                for c_pk, (c_hash, c_parts, _) in sorted(bucket.items(), key=lambda kv: kv[0])
            ]

    def _clear_clearing_claim(
        self,
        asset_hex: str,
        domain_id: bytes,
        coordinator_pk: bytes,
    ) -> None:
        key = (asset_hex, bytes(domain_id))
        pk = bytes(coordinator_pk)
        with self._clearing_claims_lock:
            bucket = self._active_clearing_claims.get(key)
            if bucket is not None:
                bucket.pop(pk, None)
                if not bucket:
                    self._active_clearing_claims.pop(key, None)

    def _clear_clearing_claim_for_peer(self, coordinator_pk: bytes, *, asset_hex: str | None = None) -> None:
        pk = bytes(coordinator_pk)
        with self._clearing_claims_lock:
            empty_keys: list[tuple[str, bytes]] = []
            for key, bucket in self._active_clearing_claims.items():
                if asset_hex is not None and key[0] != asset_hex:
                    continue
                bucket.pop(pk, None)
                if not bucket:
                    empty_keys.append(key)
            for key in empty_keys:
                self._active_clearing_claims.pop(key, None)

    def _clear_overlapping_clearing_claims(
        self,
        asset_hex: str,
        domain_id: bytes,
        committed_participants: Sequence[bytes],
    ) -> None:
        key = (asset_hex, bytes(domain_id))
        part_set = frozenset(bytes(x) for x in committed_participants)
        with self._clearing_claims_lock:
            for store in (self._active_clearing_claims, self._recent_clear_proposers):
                bucket = store.get(key)
                if bucket is not None:
                    to_drop = [
                        c_pk for c_pk, (_, c_parts, _) in bucket.items() if len(c_parts & part_set) >= 2
                    ]
                    for c_pk in to_drop:
                        bucket.pop(c_pk, None)
                    if not bucket:
                        store.pop(key, None)

    def _record_clear_proposer(
        self,
        asset_hex: str,
        domain_id: bytes,
        coordinator_pk: bytes,
        *,
        cohort_hash: bytes,
        participants: Sequence[bytes],
    ) -> None:
        now_m = time.monotonic()
        key = (asset_hex, bytes(domain_id))
        pk = bytes(coordinator_pk)
        p_set = frozenset(bytes(x) for x in participants)
        with self._clearing_claims_lock:
            bucket = self._recent_clear_proposers.setdefault(key, {})
            stale = [k for k, (_, _, ts) in bucket.items() if now_m - ts > 10.0]
            for k in stale:
                bucket.pop(k, None)
            bucket[pk] = (bytes(cohort_hash), p_set, now_m)

    def _get_recent_proposers_since(
        self,
        asset_hex: str,
        domain_id: bytes,
        my_participants: Sequence[bytes],
        since_monotonic: float,
    ) -> dict[bytes, bytes]:
        key = (asset_hex, bytes(domain_id))
        my_set = frozenset(bytes(x) for x in my_participants)
        rivals: dict[bytes, bytes] = {}
        with self._clearing_claims_lock:
            bucket = self._recent_clear_proposers.get(key)
            if not bucket:
                return rivals
            for c_pk, (c_hash, c_parts, ts) in bucket.items():
                if c_pk == self.bank_pubkey33 or ts < since_monotonic:
                    continue
                if len(c_parts & my_set) >= 2:
                    rivals[c_pk] = c_hash
        return rivals

    def _get_active_clearing_rivals(
        self,
        asset_hex: str,
        domain_id: bytes,
        my_participants: Sequence[bytes],
    ) -> dict[bytes, bytes]:
        """Return `{rival_pk33: rival_cohort_hash32}` for active rival coordinators whose
        participant cohort overlaps `my_participants` in >= 2 nodes (capable of sharing edges).
        """
        now_m = time.monotonic()
        key = (asset_hex, bytes(domain_id))
        my_set = frozenset(bytes(x) for x in my_participants)
        rivals: dict[bytes, bytes] = {}
        with self._clearing_claims_lock:
            bucket = self._active_clearing_claims.get(key)
            if not bucket:
                return rivals
            expired = [k for k, (_, _, exp) in bucket.items() if exp <= now_m]
            for k in expired:
                bucket.pop(k, None)
            for c_pk, (c_hash, c_parts, _) in bucket.items():
                if c_pk == self.bank_pubkey33:
                    continue
                if len(c_parts & my_set) >= 2:
                    rivals[c_pk] = c_hash
        return rivals

    def _mark_clear_activity(self, coordinator_pk: bytes) -> None:
        with self._clearing_claims_lock:
            self._last_clear_activity[bytes(coordinator_pk)] = time.monotonic()

    def _has_clear_activity_since(self, coordinator_pk: bytes, since_monotonic: float) -> bool:
        with self._clearing_claims_lock:
            return self._last_clear_activity.get(bytes(coordinator_pk), -1.0) >= since_monotonic

    def _higher_priority_rival(
        self,
        *,
        my_cohort_hash: bytes,
        priority_order: Sequence[bytes],
        rivals: dict[bytes, bytes],
    ) -> bytes | None:
        """Deterministically select the highest-priority active rival outranking `self`, or `None`.
        Uses rotating cycle election order for same-cohort races and antisymmetric `(cohort_hash, pk)`
        ordering for overlapping distinct-subset races.
        """
        my_pk = self.bank_pubkey33
        my_rank = priority_order.index(my_pk) if my_pk in priority_order else len(priority_order)
        best_rival: bytes | None = None
        best_key: tuple[int, bytes, bytes] | None = None
        for rival_pk, rival_cohort in rivals.items():
            if rival_pk == my_pk:
                continue
            if rival_cohort == my_cohort_hash and rival_pk in priority_order:
                r_rank = priority_order.index(rival_pk)
                if r_rank < my_rank:
                    cand_key = (0, r_rank.to_bytes(4, "big"), rival_pk)
                    if best_key is None or cand_key < best_key:
                        best_key = cand_key
                        best_rival = rival_pk
            elif rival_cohort != my_cohort_hash:
                if (rival_cohort, rival_pk) < (my_cohort_hash, my_pk):
                    cand_key = (1, rival_cohort, rival_pk)
                    if best_key is None or cand_key < best_key:
                        best_key = cand_key
                        best_rival = rival_pk
        return best_rival

    def _abort_and_refresh_proposal_local(
        self,
        proposal_id_hex: str,
        *,
        proof_ref: str,
    ) -> list[dict[str, Any]]:
        """Atomically mark `proposal_id_hex` ABORTED locally and unlock every active lock bound to
        `holder_ref == proposal_id_hex` strictly via `refresh_stalled_clearing` / monotonic
        `refresh_generation` (never wall-clock timeout).
        """
        refreshed: list[dict[str, Any]] = []
        with self._inbound_lock:
            with self.ledger._lock:
                prop_row = self.ledger._conn.execute(
                    "SELECT status FROM node_clearing_proposals WHERE proposal_id = ?",
                    (proposal_id_hex,),
                ).fetchone()
                if prop_row is not None and str(prop_row["status"]) == "COMMITTED":
                    raise P2PError(
                        f"cannot abort already-COMMITTED proposal {proposal_id_hex}",
                        error_code="E_ALREADY_COMMITTED",
                    )
                lock_rows = self.ledger._conn.execute(
                    """
                    SELECT lock_id, note_id FROM locks
                    WHERE status = 'ACTIVE' AND holder_ref = ?
                    ORDER BY note_id ASC
                    """,
                    (proposal_id_hex,),
                ).fetchall()

            for lr in lock_rows:
                nid = str(lr["note_id"])
                try:
                    res = self.refresh_stalled_clearing(
                        nid,
                        proof_ref=f"{proof_ref}:{nid[:12]}",
                        notify_peers=False,
                        expected_holder_ref=proposal_id_hex,
                    )
                    refreshed.append(res)
                except LockStateError:
                    continue

            with self.ledger._lock:
                self.ledger._begin_immediate()
                try:
                    self.ledger._conn.execute(
                        """
                        UPDATE node_clearing_proposals
                        SET status = 'ABORTED', updated_at = ?
                        WHERE proposal_id = ? AND status = 'PREPARED'
                        """,
                        (_now_sec(), proposal_id_hex),
                    )
                    self.ledger._commit()
                except Exception:
                    self.ledger._rollback()
                    raise
        return refreshed

    def _abort_and_refresh_proposal_distributed(
        self,
        proposal_id_hex: str,
        *,
        peer_pks: Sequence[bytes],
        transport_failed_peers: set[bytes],
        asset_hex: str,
        reason: str,
        will_retry: bool,
    ) -> dict[str, Any]:
        """Automatically abort `proposal_id_hex` locally and propagate signed
        `REFRESH (action=ABORT_PROPOSAL)` across all cohort peers so zero notes remain stuck in
        `COMMIT_PENDING` after a non-unanimous or concurrent-coordinator abort (BUG-P2P-5).
        """
        proof_ref = f"p2p-abort-refresh:{proposal_id_hex[:16]}"
        local_refreshed = self._abort_and_refresh_proposal_local(proposal_id_hex, proof_ref=proof_ref)
        abort_payload: dict[str, Any] = {
            "action": "ABORT_PROPOSAL",
            "proposal_id": bytes.fromhex(proposal_id_hex),
            "proof_ref": proof_ref,
            "reason": str(reason),
            "will_retry": bool(will_retry),
            "asset_id_hex": asset_hex,
        }
        refreshed_peers: list[str] = []
        pending_abort_peers: list[str] = []

        for pk in peer_pks:
            if self.p2p_store.is_quarantined(pk):
                continue
            if pk in transport_failed_peers:
                self._enqueue_pending_clear_aborts(proposal_id_hex, [pk], abort_payload)
                pending_abort_peers.append(pk.hex())
                self._signal_outbox_drainer()
                continue
            try:
                self._send_outbound_rpc(
                    pk,
                    verb=EnvelopeVerb.REFRESH,
                    payload=abort_payload,
                    expect_inline_response=False,
                )
                refreshed_peers.append(pk.hex())
            except Exception as exc:
                if _is_transient_transport_error(exc):
                    self._enqueue_pending_clear_aborts(proposal_id_hex, [pk], abort_payload)
                    pending_abort_peers.append(pk.hex())
                    self._signal_outbox_drainer()

        return {
            "refreshed_local_notes": local_refreshed,
            "refreshed_peers": refreshed_peers,
            "pending_abort_peers": pending_abort_peers,
        }

    def run_multilateral_clearing(
        self,
        peer_pubkeys: Sequence[bytes | str],
        asset_id: str | bytes,
        *,
        domain_id: bytes = DEFAULT_CLEARING_DOMAIN_ID,
        simulate_abort_after_prepare: bool = False,
        auto_refresh_on_abort: bool = True,
        max_contention_retries: int = 4,
    ) -> dict[str, Any]:
        """Gather eligible bilateral LIVE notes across `peer_pubkeys`, solve exact canonical V07
        circulation, execute unanimous `CLEAR_PROPOSE -> CLEAR_PREPARE` (binding non-timeout signed
        locks `authorization_released=1`) -> `CLEAR_COMMIT` extinguishing principal in SQLite WAL
        double-entry journals and updating every participant's 33-byte Scorex AVL+ digest identically.

        Handles concurrent dual-coordinator races (BUG-P2P-5) via deterministic coordinator
        election/tie-break + automatic `refresh_stalled_clearing` propagation on abort, and safely
        catches local prepare contention errors (BUG-P2P-6) as clean aborts instead of raising.
        """
        asset_hex = _normalize_asset_hex(asset_id)
        asset_bytes = bytes.fromhex(asset_hex)
        self.ledger.require_active_asset(asset_hex)

        peer_pks = sorted({_normalize_pubkey33(pk) for pk in peer_pubkeys} - {self.bank_pubkey33})
        for pk in peer_pks:
            self.p2p_store.get_peer(pk)
        all_participants = sorted(set(peer_pks) | {self.bank_pubkey33})
        participant_hexes = [pk.hex() for pk in all_participants]
        participant_set = set(participant_hexes)
        my_cohort_hash = self._compute_cohort_hash(
            domain_id=domain_id,
            asset_id=asset_bytes,
            participants=all_participants,
        )
        max_attempts = 1 if simulate_abort_after_prepare else max(1, int(max_contention_retries) + 1)

        with self._clearing_run_lock:
            try:
                for attempt in range(1, max_attempts + 1):
                    attempt_start = time.monotonic()
                    # Phase 0: Gather eligible LIVE bilateral notes + active coordinator claims from local & peers
                    self._record_clearing_claim(
                        asset_hex,
                        domain_id,
                        self.bank_pubkey33,
                        cohort_hash=my_cohort_hash,
                        participants=all_participants,
                    )
                    discovered: dict[str, dict[str, Any]] = {}
                    busy_notes: set[str] = set()
                    observed_rivals: dict[bytes, bytes] = self._get_active_clearing_rivals(
                        asset_hex, domain_id, all_participants
                    )

                    def _merge_note_summary(item: dict[str, Any]) -> None:
                        nid = str(item["note_id"])
                        iss = str(item["issuer_pubkey"])
                        hol = str(item["holder_pubkey"])
                        amt = int(item["principal_atoms"])
                        mat_ts = int(item["maturity_ts"])
                        if iss not in participant_set or hol not in participant_set:
                            return
                        if nid in discovered:
                            prev = discovered[nid]
                            if (
                                prev["issuer_pubkey"] != iss
                                or prev["holder_pubkey"] != hol
                                or prev["principal_atoms"] != amt
                            ):
                                raise P2PError(
                                    f"inconsistent bilateral note summary for {nid}", error_code="E_NOTE_MISMATCH"
                                )
                            return
                        discovered[nid] = {
                            "note_id": nid,
                            "issuer_pubkey": iss,
                            "holder_pubkey": hol,
                            "principal_atoms": amt,
                            "maturity_ts": mat_ts,
                        }

                    for note in self.list_notes(asset_id=asset_hex):
                        if note.issuer_pubkey in participant_set and note.holder_pubkey in participant_set:
                            if note.state == NoteState.LIVE:
                                _merge_note_summary(
                                    {
                                        "note_id": note.note_id,
                                        "issuer_pubkey": note.issuer_pubkey,
                                        "holder_pubkey": note.holder_pubkey,
                                        "principal_atoms": note.principal_atoms,
                                        "maturity_ts": note.maturity_ts,
                                    }
                                )
                            elif note.state in (NoteState.LOCKED, NoteState.COMMIT_PENDING):
                                busy_notes.add(note.note_id)

                    my_part_set = frozenset(all_participants)
                    for pk in peer_pks:
                        self.p2p_store.get_peer(pk)
                        _, ack, _ = self._send_outbound_rpc(
                            pk,
                            verb=EnvelopeVerb.HELLO,
                            payload={
                                "action": "CLEARING_DISCOVER",
                                "asset_id": asset_hex,
                                "participants": participant_hexes,
                                "domain_id": domain_id,
                                "cohort_hash": my_cohort_hash,
                            },
                            expect_inline_response=False,
                        )
                        for item in ack.payload.get("eligible_notes", []):
                            _merge_note_summary(item)
                        for bnid in ack.payload.get("busy_note_ids", []):
                            busy_notes.add(str(bnid).lower())
                        for claim in ack.payload.get("active_coordinator_claims", []):
                            if isinstance(claim, list) and len(claim) == 3:
                                try:
                                    c_pk = bytes.fromhex(str(claim[0]))
                                    c_hash = bytes.fromhex(str(claim[1]))
                                    c_parts = frozenset(bytes.fromhex(str(p)) for p in claim[2])
                                except (ValueError, TypeError):
                                    continue
                                if (
                                    len(c_pk) == 33
                                    and len(c_hash) == 32
                                    and c_pk != self.bank_pubkey33
                                    and len(c_parts & my_part_set) >= 2
                                ):
                                    observed_rivals[c_pk] = c_hash

                    observed_rivals.update(
                        self._get_active_clearing_rivals(asset_hex, domain_id, all_participants)
                    )

                    if not discovered:
                        if busy_notes and attempt < max_attempts:
                            time.sleep(min(0.15, 0.04 * attempt))
                            continue
                        return {
                            "committed": False,
                            "reason": "NO_ELIGIBLE_NOTES",
                            "total_cancelled": 0,
                            "avl_digest33": self.avl_digest33,
                            "avl_digest_hex": self.avl_digest_hex,
                        }

                    # Convert discovered notes into canonical V07 ClearingEdges
                    edges: list[ClearingEdge] = []
                    for nid in sorted(discovered.keys()):
                        d = discovered[nid]
                        nid_bytes = bytes.fromhex(nid)
                        edges.append(
                            ClearingEdge(
                                obligation_id=nid_bytes,
                                slice_id=nid_bytes,
                                issuer=bytes.fromhex(d["issuer_pubkey"]),
                                holder=bytes.fromhex(d["holder_pubkey"]),
                                asset_id=asset_bytes,
                                face_atoms=int(d["principal_atoms"]),
                                maturity_ms=int(d["maturity_ts"]) * 1000,
                                registry_seq=0,
                            )
                        )

                    epoch_num = self._next_counter("clearing_epoch")
                    ordered_edges = canonical_sort_edges(edges)
                    epoch_id = domain_hash_cbor(
                        "valun/p2p/clearing-epoch/1",
                        [asset_bytes, epoch_num, [e.slice_id for e in ordered_edges]],
                    )
                    proposal = build_clearing_proposal(
                        domain_id=domain_id,
                        epoch_id=epoch_id,
                        edges=ordered_edges,
                        consent_deadline_ms=_now_ms() + 300_000,
                        allow_all_novation=False,
                    )

                    if proposal.cycle_cancelled == 0:
                        if busy_notes and attempt < max_attempts:
                            time.sleep(min(0.15, 0.04 * attempt))
                            continue
                        return {
                            "committed": False,
                            "reason": "NO_CYCLE_TO_CLEAR",
                            "total_cancelled": 0,
                            "avl_digest33": self.avl_digest33,
                            "avl_digest_hex": self.avl_digest_hex,
                        }

                    cycle_note_ids = [sid.hex() for sid, amt in proposal.cancellations if amt > 0]
                    priority_order = self.elect_clearing_coordinator_order(
                        domain_id=domain_id,
                        asset_id=asset_bytes,
                        participants=all_participants,
                        cycle_note_ids=cycle_note_ids,
                    )
                    elected_coord_hex = priority_order[0].hex() if priority_order else self.bank_pubkey33.hex()

                    # Pre-lock deterministic coordinator tie-break (BUG-P2P-5):
                    # If a strictly higher-priority rival is concurrently active on an overlapping cohort,
                    # yield briefly (waking immediately when the winner locks/clears our notes) so the
                    # elected coordinator commits cleanly on the first pass without locking contention.
                    if not simulate_abort_after_prepare:
                        winner_pk = self._higher_priority_rival(
                            my_cohort_hash=my_cohort_hash,
                            priority_order=priority_order,
                            rivals=observed_rivals,
                        )
                        if winner_pk is not None:
                            self._clear_clearing_claim(asset_hex, domain_id, self.bank_pubkey33)
                            my_hex = self.bank_pubkey33.hex()
                            my_cycle_nids = [
                                nid
                                for nid in cycle_note_ids
                                if my_hex in (discovered[nid]["issuer_pubkey"], discovered[nid]["holder_pubkey"])
                            ]
                            wait_start = time.monotonic()
                            deadline = wait_start + 0.25
                            rival_took_over = False
                            with self._inbound_seq_cond:
                                while True:
                                    if self._has_clear_activity_since(winner_pk, wait_start - 0.05):
                                        rival_took_over = True
                                        break
                                    if any(self.ledger.get_note(nid).state != NoteState.LIVE for nid in my_cycle_nids):
                                        rival_took_over = True
                                        break
                                    rem = deadline - time.monotonic()
                                    if rem <= 0:
                                        break
                                    self._inbound_seq_cond.wait(timeout=min(0.025, rem))
                            if rival_took_over:
                                return {
                                    "committed": False,
                                    "aborted": True,
                                    "prepared": False,
                                    "yielded": True,
                                    "reason": "COORDINATOR_TIEBREAK_YIELD",
                                    "winning_coordinator": winner_pk.hex(),
                                    "elected_coordinator": elected_coord_hex,
                                    "total_cancelled": 0,
                                    "avl_digest33": self.avl_digest33,
                                    "avl_digest_hex": self.avl_digest_hex,
                                }
                            # Claimed higher-priority leader did not act within yield window; evict stale claim & proceed
                            observed_rivals.pop(winner_pk, None)
                            self._clear_clearing_claim(asset_hex, domain_id, winner_pk)
                            self._record_clearing_claim(
                                asset_hex,
                                domain_id,
                                self.bank_pubkey33,
                                cohort_hash=my_cohort_hash,
                                participants=all_participants,
                            )

                        # Avoid acquiring doomed locks if any cycle edge is already mid-lock on a peer
                        if any(nid in busy_notes for nid in cycle_note_ids) and attempt < max_attempts:
                            time.sleep(min(0.15, 0.04 * attempt))
                            continue

                    proposal_id_bytes = proposal.proposal_id()
                    proposal_id_hex = proposal_id_bytes.hex()
                    proposal_payload: dict[str, Any] = {
                        "proposal_id": proposal_id_bytes,
                        "domain_id": proposal.domain_id,
                        "epoch_id": proposal.epoch_id,
                        "asset_id": proposal.asset_id,
                        "coordinator_pubkey33": self.bank_pubkey33,
                        "participants": all_participants,
                        "edges": [
                            {
                                "note_id": e.slice_id.hex(),
                                "issuer_pubkey33": e.issuer,
                                "holder_pubkey33": e.holder,
                                "face_atoms": e.face_atoms,
                                "maturity_ms": e.maturity_ms,
                                "registry_seq": e.registry_seq,
                            }
                            for e in proposal.input_edges
                        ],
                        "cancellations": [[sid.hex(), amt] for sid, amt in proposal.cancellations],
                    }

                    # Phase 1: Coordinator prepares locally (locks notes + authorization_released=1),
                    # catching local contention/validation errors cleanly (BUG-P2P-6) instead of raising.
                    prepare_proofs: dict[bytes, dict[str, Any]] = {}
                    phase1_rivals: dict[bytes, bytes] = {}
                    try:
                        local_prep = self._prepare_clearing_proposal_local(
                            proposal_payload,
                            coordinator_pubkey33=self.bank_pubkey33,
                        )
                    except (P2PError, LedgerError, ValueError) as exc:
                        err_code = getattr(exc, "error_code", "E_LOCAL_PREPARE_FAILED")
                        extra = getattr(exc, "extra_payload", None)
                        if isinstance(extra, dict) and extra.get("conflicting_coordinator"):
                            try:
                                c_pk = bytes.fromhex(str(extra["conflicting_coordinator"]))
                                c_ch_raw = extra.get("conflicting_cohort_hash")
                                c_ch = (
                                    bytes.fromhex(str(c_ch_raw))
                                    if isinstance(c_ch_raw, str) and len(c_ch_raw) == 64
                                    else my_cohort_hash
                                )
                                if len(c_pk) == 33 and c_pk != self.bank_pubkey33:
                                    phase1_rivals[c_pk] = c_ch
                            except ValueError:
                                pass
                        phase1_rivals.update(
                            self._get_recent_proposers_since(
                                asset_hex, domain_id, all_participants, attempt_start - 0.10
                            )
                        )
                        is_contention = err_code in (
                            "E_NOTE_NOT_LIVE",
                            "E_NOTE_LOCKED",
                            "E_LOCK_STATE",
                            "E_NOTE_STATE",
                        )
                        winner_pk = self._higher_priority_rival(
                            my_cohort_hash=my_cohort_hash,
                            priority_order=priority_order,
                            rivals=phase1_rivals,
                        )
                        if is_contention and not simulate_abort_after_prepare:
                            if winner_pk is not None:
                                return {
                                    "committed": False,
                                    "aborted": True,
                                    "prepared": False,
                                    "yielded": True,
                                    "proposal_id": proposal_id_hex,
                                    "reason": "LOCAL_PREPARE_ABORT",
                                    "error_code": err_code,
                                    "error": str(exc),
                                    "winning_coordinator": winner_pk.hex(),
                                    "elected_coordinator": elected_coord_hex,
                                    "aborted_peers": [self.bank_pubkey33.hex()],
                                    "prepared_participants": [],
                                    "total_cancelled": 0,
                                    "avl_digest33": self.avl_digest33,
                                    "avl_digest_hex": self.avl_digest_hex,
                                }
                            if attempt < max_attempts:
                                time.sleep(min(0.15, 0.04 * attempt))
                                continue
                        return {
                            "committed": False,
                            "aborted": True,
                            "prepared": False,
                            "yielded": False,
                            "proposal_id": proposal_id_hex,
                            "reason": "LOCAL_PREPARE_ABORT",
                            "error_code": err_code,
                            "error": str(exc),
                            "elected_coordinator": elected_coord_hex,
                            "aborted_peers": [self.bank_pubkey33.hex()],
                            "prepared_participants": [],
                            "total_cancelled": 0,
                            "avl_digest33": self.avl_digest33,
                            "avl_digest_hex": self.avl_digest_hex,
                        }

                    prepare_proofs[self.bank_pubkey33] = local_prep

                    aborted_peers: list[str] = []
                    transport_failed_peers: set[bytes] = set()
                    contention_peers: set[bytes] = set()
                    for pk in peer_pks:
                        self.p2p_store.get_peer(pk)
                        try:
                            _, _, resp_info = self._send_outbound_rpc(
                                pk,
                                verb=EnvelopeVerb.CLEAR_PROPOSE,
                                payload=proposal_payload,
                                expect_inline_response=True,
                            )
                            if resp_info is None:
                                aborted_peers.append(pk.hex())
                                continue
                            resp_env, sc, _ = resp_info
                            if sc != 200 or resp_env.verb != EnvelopeVerb.CLEAR_PREPARE:
                                aborted_peers.append(pk.hex())
                                continue
                            prep = resp_env.payload
                            if bytes(prep["proposal_id"]) != proposal_id_bytes:
                                aborted_peers.append(pk.hex())
                                continue
                            if not self._verify_prepare_proof(proposal_id_bytes, pk, prep):
                                aborted_peers.append(pk.hex())
                                continue
                            prepare_proofs[pk] = {
                                "peer_pubkey33": pk,
                                "proposal_id": proposal_id_bytes,
                                "proposal_delta_commitment": bytes(prep["proposal_delta_commitment"]),
                                "proposal_avl_digest33": bytes(prep["proposal_avl_digest33"]),
                                "expected_avl_digest33": bytes(prep["expected_avl_digest33"]),
                                "prepare_digest": bytes(prep["prepare_digest"]),
                                "prepare_signature65": bytes(prep["prepare_signature65"]),
                                "locked_notes": list(prep["locked_notes"]),
                            }
                        except P2PRejectedError as exc:
                            aborted_peers.append(pk.hex())
                            if _is_transient_transport_error(exc):
                                transport_failed_peers.add(pk)
                            if exc.error_code in ("E_NOTE_NOT_LIVE", "E_NOTE_LOCKED", "E_LOCK_STATE", "E_NOTE_STATE"):
                                contention_peers.add(pk)
                            if exc.ack_envelope is not None:
                                c_coord = exc.ack_envelope.payload.get("conflicting_coordinator")
                                c_ch_raw = exc.ack_envelope.payload.get("conflicting_cohort_hash")
                                if isinstance(c_coord, str) and len(c_coord) == 66:
                                    try:
                                        c_pk = bytes.fromhex(c_coord)
                                        c_ch = (
                                            bytes.fromhex(str(c_ch_raw))
                                            if isinstance(c_ch_raw, str) and len(c_ch_raw) == 64
                                            else my_cohort_hash
                                        )
                                        if len(c_pk) == 33 and c_pk != self.bank_pubkey33:
                                            phase1_rivals[c_pk] = c_ch
                                    except ValueError:
                                        pass
                        except Exception as exc:
                            aborted_peers.append(pk.hex())
                            if _is_transient_transport_error(exc):
                                transport_failed_peers.add(pk)

                    # Unanimous prepare gate (BUG-P2P-4): verify identical proposal-scoped delta/residual
                    # commitment and proposal-scoped 33-byte Scorex AVL+ digest across all participants,
                    # rather than requiring identical full-history local self.avl_tree roots across nodes
                    # that previously cleared in disjoint subsets.
                    expected_delta_commitment = bytes(local_prep["proposal_delta_commitment"])
                    expected_proposal_avl = bytes(local_prep["proposal_avl_digest33"])
                    unanimous = (
                        not aborted_peers
                        and len(prepare_proofs) == len(all_participants)
                        and all(
                            bytes(p["proposal_delta_commitment"]) == expected_delta_commitment
                            and bytes(p["proposal_avl_digest33"]) == expected_proposal_avl
                            for p in prepare_proofs.values()
                        )
                    )
                    if not unanimous or simulate_abort_after_prepare:
                        if simulate_abort_after_prepare:
                            return {
                                "committed": False,
                                "aborted": True,
                                "prepared": True,
                                "proposal_id": proposal_id_hex,
                                "proposal_delta_commitment_hex": expected_delta_commitment.hex(),
                                "proposal_avl_digest_hex": expected_proposal_avl.hex(),
                                "aborted_peers": aborted_peers,
                                "prepared_participants": sorted(pk.hex() for pk in prepare_proofs),
                                "total_cancelled": 0,
                                "avl_digest33": self.avl_digest33,
                                "avl_digest_hex": self.avl_digest_hex,
                            }

                        phase1_rivals.update(
                            self._get_recent_proposers_since(
                                asset_hex, domain_id, all_participants, attempt_start - 0.10
                            )
                        )
                        winner_pk = self._higher_priority_rival(
                            my_cohort_hash=my_cohort_hash,
                            priority_order=priority_order,
                            rivals=phase1_rivals,
                        )
                        had_contention = bool(contention_peers)
                        should_retry = had_contention and (winner_pk is None) and (attempt < max_attempts)

                        refresh_summary: dict[str, Any] = {
                            "refreshed_local_notes": [],
                            "refreshed_peers": [],
                            "pending_abort_peers": [],
                        }
                        if auto_refresh_on_abort:
                            refresh_summary = self._abort_and_refresh_proposal_distributed(
                                proposal_id_hex,
                                peer_pks=peer_pks,
                                transport_failed_peers=transport_failed_peers,
                                asset_hex=asset_hex,
                                reason="contention_abort" if had_contention else "non_unanimous_abort",
                                will_retry=should_retry,
                            )

                        if should_retry:
                            time.sleep(min(0.15, 0.04 * attempt))
                            continue

                        abort_res: dict[str, Any] = {
                            "committed": False,
                            "aborted": True,
                            "prepared": True,
                            "yielded": winner_pk is not None,
                            "auto_refreshed": bool(auto_refresh_on_abort),
                            "refreshed_local_notes": refresh_summary["refreshed_local_notes"],
                            "refreshed_peers": refresh_summary["refreshed_peers"],
                            "pending_abort_peers": refresh_summary["pending_abort_peers"],
                            "elected_coordinator": elected_coord_hex,
                            "proposal_id": proposal_id_hex,
                            "proposal_delta_commitment_hex": expected_delta_commitment.hex(),
                            "proposal_avl_digest_hex": expected_proposal_avl.hex(),
                            "aborted_peers": aborted_peers,
                            "prepared_participants": sorted(pk.hex() for pk in prepare_proofs),
                            "total_cancelled": 0,
                            "avl_digest33": self.avl_digest33,
                            "avl_digest_hex": self.avl_digest_hex,
                        }
                        if winner_pk is not None:
                            abort_res["winning_coordinator"] = winner_pk.hex()
                        return abort_res

                    # Phase 2: Unanimous CLEAR_COMMIT across coordinator + all peers
                    commit_payload: dict[str, Any] = {
                        "proposal_id": proposal_id_bytes,
                        "epoch_id": proposal.epoch_id,
                        "asset_id": proposal.asset_id,
                        "proposal_delta_commitment": expected_delta_commitment,
                        "proposal_avl_digest33": expected_proposal_avl,
                        "prepare_proofs": [
                            {
                                "peer_pubkey33": pk,
                                "proposal_delta_commitment": bytes(prepare_proofs[pk]["proposal_delta_commitment"]),
                                "proposal_avl_digest33": bytes(prepare_proofs[pk]["proposal_avl_digest33"]),
                                "expected_avl_digest33": bytes(prepare_proofs[pk]["expected_avl_digest33"]),
                                "prepare_digest": bytes(prepare_proofs[pk]["prepare_digest"]),
                                "prepare_signature65": bytes(prepare_proofs[pk]["prepare_signature65"]),
                            }
                            for pk in all_participants
                        ],
                    }

                    local_commit = self._apply_clear_commit_local(commit_payload)
                    self._enqueue_pending_clear_commits(proposal_id_hex, peer_pks, commit_payload)
                    peer_digests: dict[str, str] = {self.bank_pubkey33.hex(): local_commit["avl_digest_hex"]}
                    pending_commit_peers: list[str] = []

                    for pk in peer_pks:
                        self.p2p_store.get_peer(pk)
                        with self._peer_outbound_lock(pk):
                            try:
                                _, _, peer_avl_hex = self._deliver_pending_clear_commit_for_peer_locked(
                                    proposal_id_hex,
                                    pk,
                                    commit_payload,
                                )
                                peer_digests[pk.hex()] = peer_avl_hex
                            except Exception as exc:
                                if not _is_transient_transport_error(exc):
                                    raise
                                pending_commit_peers.append(pk.hex())
                                self._signal_outbox_drainer()

                    return {
                        "committed": True,
                        "proposal_id": proposal_id_hex,
                        "epoch_id": proposal.epoch_id.hex(),
                        "asset_id": asset_hex,
                        "elected_coordinator": elected_coord_hex,
                        "attempts": attempt,
                        "gross_presented": proposal.gross_presented,
                        "total_cancelled": proposal.cycle_cancelled,
                        "cancellations": {sid.hex(): amt for sid, amt in proposal.cancellations},
                        "residuals": [
                            {
                                "issuer_pubkey": r.debtor.hex(),
                                "holder_pubkey": r.creditor.hex(),
                                "residual_atoms": r.face_atoms,
                            }
                            for r in proposal.post_cycle_residuals
                        ],
                        "proposal_delta_commitment_hex": expected_delta_commitment.hex(),
                        "proposal_avl_digest33": expected_proposal_avl,
                        "proposal_avl_digest_hex": expected_proposal_avl.hex(),
                        "avl_digest33": self.avl_digest33,
                        "avl_digest_hex": self.avl_digest_hex,
                        "peer_digests": peer_digests,
                        "pending_commit_peers": pending_commit_peers,
                    }

                return {
                    "committed": False,
                    "aborted": True,
                    "prepared": False,
                    "reason": "CONTENTION_RETRIES_EXHAUSTED",
                    "total_cancelled": 0,
                    "avl_digest33": self.avl_digest33,
                    "avl_digest_hex": self.avl_digest_hex,
                }
            finally:
                self._clear_clearing_claim(asset_hex, domain_id, self.bank_pubkey33)

    # -----------------------------------------------------------------------
    # Over-the-Wire Workflow 4: Crash/Stall Recovery via Generation Refresh (Non-Timeout!)
    # -----------------------------------------------------------------------

    def refresh_stalled_clearing(
        self,
        note_id: str | bytes,
        *,
        proof_ref: str | None = None,
        notify_peers: bool = True,
        expected_holder_ref: str | None = None,
    ) -> dict[str, Any]:
        """Recover a stalled clearing note strictly via monotonic `refresh_generation` (never wall-clock timeout)."""
        nid_hex = _normalize_hex32_opt(note_id)
        if nid_hex is None:
            raise P2PError("note_id required", error_code="E_INVALID_PAYLOAD")

        with self._inbound_lock:
            note = self.ledger.get_note(nid_hex)
            active_lock = self.ledger.get_active_lock(nid_hex)
            if active_lock is None:
                raise LockStateError(f"note {nid_hex} has no active lock to refresh")
            if expected_holder_ref is not None and active_lock.holder_ref != expected_holder_ref:
                raise LockStateError(
                    f"note {nid_hex} active lock holder_ref {active_lock.holder_ref[:12]} != expected {expected_holder_ref[:12]}"
                )

            new_gen = note.lock_generation + 1
            ref = proof_ref if proof_ref else f"p2p-refresh-gen:{nid_hex[:16]}:g{new_gen}"
            unlocked_lock = self.ledger.unlock_note_by_refresh_generation(
                active_lock.lock_id,
                new_generation=new_gen,
                proof_ref=ref,
            )
            if active_lock.purpose == "CLEARING_PREPARE" and active_lock.holder_ref:
                with self.ledger._lock:
                    self.ledger._begin_immediate()
                    try:
                        self.ledger._conn.execute(
                            """
                            UPDATE node_clearing_proposals
                            SET status = 'ABORTED', updated_at = ?
                            WHERE proposal_id = ? AND status = 'PREPARED'
                            """,
                            (_now_sec(), active_lock.holder_ref),
                        )
                        self.ledger._commit()
                    except Exception:
                        self.ledger._rollback()
                        raise
            refreshed_note = self.ledger.get_note(nid_hex)

        # Notify counterparty peer over HTTP outside `_inbound_lock` if registered & reachable
        notified_peer: str | None = None
        if notify_peers:
            other_hex = note.holder_pubkey if note.issuer_pubkey == self.bank_pubkey33.hex() else note.issuer_pubkey
            other_pk = bytes.fromhex(other_hex)
            if other_pk != self.bank_pubkey33 and not self.p2p_store.is_quarantined(other_pk):
                try:
                    self.p2p_store.get_peer(other_pk)
                    self._send_outbound_rpc(
                        other_pk,
                        verb=EnvelopeVerb.REFRESH,
                        payload={
                            "note_id": nid_hex,
                            "new_generation": new_gen,
                            "proof_ref": ref,
                            "old_lock_id": active_lock.lock_id,
                        },
                        expect_inline_response=False,
                    )
                    notified_peer = other_hex
                except Exception:
                    # Counterparty may currently be offline; local refresh still succeeds durably
                    notified_peer = None

        return {
            "note_id": nid_hex,
            "state": refreshed_note.state.value,
            "lock_generation": refreshed_note.lock_generation,
            "old_lock_id": unlocked_lock.lock_id,
            "old_lock_status": unlocked_lock.status,
            "proof_ref": ref,
            "notified_peer": notified_peer,
        }

    # -----------------------------------------------------------------------
    # Over-the-Wire Workflow 5: Real-Bill Delivery & Competing Acceptance House Financing
    # -----------------------------------------------------------------------

    def send_delivery_receipt(
        self,
        peer_pubkey: bytes | str,
        receipt_envelope: SignedReceiptEnvelope,
        *,
        buyer_pubkey: bytes | None = None,
    ) -> dict[str, Any]:
        """Send a signed `valun-real-bill/1` `SignedReceiptEnvelope` over P2P (`DELIVERY`)."""
        peer_pk = _normalize_pubkey33(peer_pubkey)
        peer_card = self.p2p_store.get_peer(peer_pk)
        encoded = receipt_envelope.encode()
        payload: dict[str, Any] = {
            "receipt_envelope_cbor": encoded,
            "receipt_id": receipt_envelope.receipt.receipt_id().hex(),
        }
        if buyer_pubkey is not None:
            payload["buyer_pubkey33"] = _normalize_pubkey33(buyer_pubkey)

        env, ack, _ = self._send_outbound_rpc(
            peer_pk,
            verb=EnvelopeVerb.DELIVERY,
            payload=payload,
            expect_inline_response=False,
        )
        return {
            "accepted": bool(ack.payload.get("accepted", False)),
            "receipt_id": str(ack.payload["receipt_id"]),
            "object_id": str(ack.payload["object_id"]),
            "envelope": env,
            "ack": ack,
        }

    def request_house_endorsement(
        self,
        house_pubkey: bytes | str,
        *,
        bill_id: str | bytes,
        asset_id: str | bytes,
        face: int,
        issuer_pubkey: bytes | str,
        initial_payee_pubkey: bytes | str,
        delivery_receipt_id: str | bytes,
        delivery_domain: str = "SOFTWARE_DELIVERY",
        current_height: int = 1_000,
        maturity_height: int = 2_440,
        group_mask: int = 1,
    ) -> dict[str, Any]:
        """Request a competing Acceptance House `FIFO-INTERVAL-1` guarantee endorsement over P2P."""
        house_pk = _normalize_pubkey33(house_pubkey)
        house_card = self.p2p_store.get_peer(house_pk)
        bid_hex = _normalize_hex32_opt(bill_id)
        dr_hex = _normalize_hex32_opt(delivery_receipt_id)
        assert bid_hex is not None and dr_hex is not None
        aid_hex = _normalize_asset_hex(asset_id)
        iss_pk = _normalize_pubkey33(issuer_pubkey)
        payee_pk = _normalize_pubkey33(initial_payee_pubkey)
        check_atomic_u64(face, allow_zero=False, name="face")

        _, _, resp_info = self._send_outbound_rpc(
            house_pk,
            verb=EnvelopeVerb.QUOTE_REQ,
            payload={
                "quote_type": "HOUSE_ENDORSEMENT",
                "bill_id": bytes.fromhex(bid_hex),
                "asset_id": bytes.fromhex(aid_hex),
                "face_atoms": face,
                "issuer_pubkey33": iss_pk,
                "initial_payee_pubkey33": payee_pk,
                "delivery_receipt_id": dr_hex,
                "delivery_domain": delivery_domain,
                "current_height": int(current_height),
                "maturity_height": int(maturity_height),
                "group_mask": int(group_mask),
            },
            expect_inline_response=True,
        )
        if resp_info is None:
            raise P2PError("invalid HOUSE_ENDORSEMENT QUOTE_RESP from Acceptance House")
        resp_env, sc, _ = resp_info
        if sc != 200 or resp_env.verb != EnvelopeVerb.QUOTE_RESP:
            raise P2PError("invalid HOUSE_ENDORSEMENT QUOTE_RESP from Acceptance House")
        if not resp_env.payload.get("accepted"):
            return {
                "accepted": False,
                "reason": resp_env.payload.get("reason", "HOUSE_DECLINED"),
                "quote_envelope": resp_env,
            }
        quote = _endorsement_quote_from_dict(resp_env.payload["endorsement_quote"])
        if not quote.verify_signature() or quote.house_pubkey != house_pk:
            raise InvalidSignatureError("Acceptance House EndorsementQuote signature invalid")
        return {
            "accepted": True,
            "bill_id": bid_hex,
            "quote": quote,
            "cap": quote.cap,
            "spread_bps": quote.spread_bps,
            "premium_atoms": quote.premium_atoms,
            "vault_id": bytes(resp_env.payload["vault_id"]).hex(),
            "conservation_tuple": tuple(int(x) for x in resp_env.payload["conservation_tuple"]),
            "circuit_status": str(resp_env.payload["circuit_status"]),
            "quote_envelope": resp_env,
        }

    def discount_endorsed_bill_to_peer(
        self,
        discounter_pubkey: bytes | str,
        house_pubkey: bytes | str,
        *,
        endorsement_quote: EndorsementQuote,
        issuer_pubkey: bytes | str,
        delivery_receipt_id: str | bytes,
        current_height: int = 1_000,
        maturity_ms: int = 2_000_000_000_000,
        blocks_to_clear: int = 720,
    ) -> dict[str, Any]:
        """Sell/discount a House-endorsed real bill over P2P for immediate liquid proceeds with $0 upfront capital."""
        disc_pk = _normalize_pubkey33(discounter_pubkey)
        disc_card = self.p2p_store.get_peer(disc_pk)
        house_pk = _normalize_pubkey33(house_pubkey)
        house_card = self.p2p_store.get_peer(house_pk)
        iss_pk = _normalize_pubkey33(issuer_pubkey)
        dr_hex = _normalize_hex32_opt(delivery_receipt_id)
        assert dr_hex is not None

        if not endorsement_quote.verify_signature() or endorsement_quote.house_pubkey != house_pk:
            raise InvalidSignatureError("endorsement_quote failed House Schnorr verification")

        aid_hex = endorsement_quote.asset_id.hex()
        bill_id_hex = endorsement_quote.bill_id.hex()
        face = endorsement_quote.bill_face
        premium = endorsement_quote.premium_atoms

        # Record authorized outbound endorsed-bill sale offer BEFORE sending over HTTP
        self._set_kv(
            f"endorsed_sale_offer:{bill_id_hex}",
            json.dumps(
                {
                    "discounter_pubkey": disc_pk.hex(),
                    "asset_id": aid_hex,
                    "face_atoms": face,
                    "premium_atoms": premium,
                    "settled": False,
                },
                sort_keys=True,
            ),
        )

        # Step 1: Send signed OFFER (offer_type="ENDORSED_BILL_SALE") to liquid discounter over HTTP
        _, _, resp_info = self._send_outbound_rpc(
            disc_pk,
            verb=EnvelopeVerb.OFFER,
            payload={
                "offer_type": "ENDORSED_BILL_SALE",
                "bill_id": bill_id_hex,
                "seller_pubkey33": self.bank_pubkey33,
                "issuer_pubkey33": iss_pk,
                "asset_id": endorsement_quote.asset_id,
                "face_atoms": face,
                "maturity_ms": int(maturity_ms),
                "delivery_receipt_id": dr_hex,
                "blocks_to_clear": int(blocks_to_clear),
                "endorsement_quote": _endorsement_quote_to_dict(endorsement_quote),
            },
            expect_inline_response=True,
        )
        if resp_info is None:
            raise P2PError("discounter response processing failed")
        resp_env, sc, _ = resp_info
        if sc != 200:
            raise P2PError("discounter response processing failed")
        if resp_env.verb != EnvelopeVerb.ACCEPT:
            return {
                "settled": False,
                "decision": resp_env.verb.value,
                "reason": resp_env.payload.get("reason"),
                "bid_bps": int(resp_env.payload.get("bid_bps", 0)),
            }

        purchase_amount = int(resp_env.payload["purchase_amount"])
        bid_bps = int(resp_env.payload["bid_bps"])
        net_proceeds = purchase_amount - premium
        if net_proceeds <= 0:
            raise P2PError("net proceeds after endorsement premium are non-positive")

        # Step 2: Instruct Acceptance House over HTTP to execute FIFO-INTERVAL-1 lot transfer
        # (seller -> discounter) & collect its endorsement premium out of settlement proceeds
        _, house_ack, _ = self._send_outbound_rpc(
            house_pk,
            verb=EnvelopeVerb.OFFER,
            payload={
                "offer_type": "HOUSE_LOT_TRANSFER",
                "bill_id": endorsement_quote.bill_id,
                "from_pubkey33": self.bank_pubkey33,
                "to_pubkey33": disc_pk,
                "amount": face,
                "premium_atoms": premium,
                "current_height": int(current_height),
            },
            expect_inline_response=False,
        )
        if house_ack.payload.get("status") != "OK":
            raise P2PError(f"Acceptance House lot transfer rejected: {house_ack.payload}")

        return {
            "settled": True,
            "bill_id": bill_id_hex,
            "bid_bps": bid_bps,
            "face_atoms": face,
            "purchase_amount": purchase_amount,
            "premium_atoms": premium,
            "net_proceeds_atoms": net_proceeds,
            "house_moved_intervals": [tuple(x) for x in house_ack.payload["moved_intervals"]],
            "house_conservation_tuple": tuple(int(x) for x in house_ack.payload["conservation_tuple"]),
        }

    def resolve_endorsed_bill_at_maturity(
        self,
        bill_id: str | bytes,
        *,
        issuer_deposit: int,
        current_height: int,
        bearer_pubkey: bytes | str,
    ) -> dict[str, Any]:
        """Acceptance House helper: record issuer maturity deposit, run height-automatic waterfall
        resolution, execute bearer payout withdrawal, and unlock house endorse_reserve in SQLite WAL.
        """
        with self._inbound_lock:
            if self.acceptance_circuit is None:
                raise P2PError("node does not hold an AcceptanceCircuit", error_code="E_NOT_A_HOUSE")
            bid_hex = _normalize_hex32_opt(bill_id)
            assert bid_hex is not None
            bid_bytes = bytes.fromhex(bid_hex)
            bearer_pk = _normalize_pubkey33(bearer_pubkey)
            vault = self.acceptance_circuit.active_bills.get(bid_bytes)
            if vault is None:
                raise P2PError(f"bill {bid_hex} is not active in AcceptanceCircuit", error_code="E_BILL_NOT_ACTIVE")

            aid_hex = vault.asset_id.hex()
            cap = vault.cap
            if issuer_deposit > 0:
                vault.deposit_issuer_funds(issuer_deposit, current_height=vault.maturity_height - 1)
            res = self.acceptance_circuit.resolve_bill(bid_bytes, current_height=current_height)
            payout = self.acceptance_circuit.withdraw_from_bill(bid_bytes, bearer_pk)

            # Unlock unused house collateral back from endorse_reserve -> liquid reserve
            if res.unused_house_collateral > 0:
                self.ledger.post_journal_entry(
                    event_type="HOUSE_ENDORSE_RELEASE",
                    ref_id=bid_hex,
                    memo=f"Release unused house collateral {res.unused_house_collateral} for {bid_hex[:12]}",
                    postings=(
                        PostingSpec(f"reserve:{aid_hex}", aid_hex, res.unused_house_collateral),
                        PostingSpec(f"endorse_reserve:{aid_hex}", aid_hex, -res.unused_house_collateral),
                    ),
                )
            if res.house_called_k > 0:
                self.ledger.post_journal_entry(
                    event_type="HOUSE_ENDORSE_CALL",
                    ref_id=bid_hex,
                    memo=f"House guarantee call {res.house_called_k} for {bid_hex[:12]}",
                    postings=(
                        PostingSpec(f"fee_expense:{aid_hex}", aid_hex, res.house_called_k),
                        PostingSpec(f"endorse_reserve:{aid_hex}", aid_hex, -res.house_called_k),
                    ),
                )

            return {
                "bill_id": bid_hex,
                "cap": cap,
                "issuer_deposited": res.issuer_deposited,
                "house_called_k": res.house_called_k,
                "issuer_discharged_cover_r": res.issuer_discharged_cover_r,
                "unused_house_collateral": res.unused_house_collateral,
                "bearer_payout": payout,
                "circuit_free_reserve": self.acceptance_circuit.free_reserve,
                "circuit_committed_caps": self.acceptance_circuit.committed_caps,
                "circuit_status": self.acceptance_circuit.status.value,
            }

    # -----------------------------------------------------------------------
    # Portable Snapshot Export
    # -----------------------------------------------------------------------

    def export_portable_snapshot(self) -> dict[str, Any]:
        """Export a deterministic, self-verifying portable snapshot of the node's full WAL state."""
        integrity = self.ledger.verify_integrity()
        mandate = self.guard.current_mandate()
        notes = [n.to_dict() for n in self.list_notes()]

        with self.ledger._lock:
            lock_rows = self.ledger._conn.execute(
                "SELECT * FROM locks WHERE status = 'ACTIVE' ORDER BY lock_id ASC"
            ).fetchall()
            active_locks = [self.ledger._row_to_lock(r).to_dict() for r in lock_rows]
            avl_rows = self.ledger._conn.execute(
                "SELECT avl_key, avl_value FROM node_avl_entries ORDER BY avl_key ASC"
            ).fetchall()
            avl_entries = [[bytes(r["avl_key"]).hex(), bytes(r["avl_value"]).hex()] for r in avl_rows]

        balances: dict[str, dict[str, int]] = {}
        for asset in self.ledger.list_assets():
            aid = asset.asset_id
            balances[asset.symbol] = {
                "reserve": self.ledger.account_balance(f"reserve:{aid}"),
                "equity": self.ledger.account_balance(f"equity:{aid}"),
                "notes_payable": self.ledger.account_balance(f"notes_payable:{aid}"),
                "notes_receivable": self.ledger.account_balance(f"notes_receivable:{aid}"),
                "clearing": self.ledger.account_balance(f"clearing:{aid}"),
                "endorse_reserve": self.ledger.account_balance(f"endorse_reserve:{aid}"),
                "fee_expense": self.ledger.account_balance(f"fee_expense:{aid}"),
                "premium_revenue": self.ledger.account_balance(f"premium_revenue:{aid}"),
            }

        peers = [
            {"peer_id": c.peer_id, "bank_pubkey": c.bank_pubkey33.hex(), "endpoint_url": c.endpoint_url}
            for c in self.p2p_store.list_peers()
        ]
        quarantined = self.p2p_store.list_quarantined_peers()

        body = {
            "peer_id": self.peer_id,
            "bank_pubkey": self.bank_pubkey33.hex(),
            "owner_pubkey": self.owner_pubkey33.hex(),
            "avl_digest_hex": self.avl_digest_hex,
            "avl_entries": avl_entries,
            "journal_head_hash": integrity["head_hash"],
            "journal_entries": integrity["journal_entries"],
            "postings_count": integrity["postings_count"],
            "integrity_ok": integrity["ok"],
            "mandate_seq": mandate.mandate_seq,
            "frozen": self.guard.is_frozen(),
            "notes": notes,
            "active_locks": active_locks,
            "balances": balances,
            "peers": peers,
            "quarantined_peers": quarantined,
        }
        snapshot_hash = domain_hash_cbor("valun/p2p/portable-snapshot/1", body).hex()
        body["snapshot_hash"] = snapshot_hash
        body["endpoint_url"] = self._peer_card.endpoint_url if self._peer_card else None
        return body

    # -----------------------------------------------------------------------
    # Inbound Envelope Processing (HTTP & In-Process)
    # -----------------------------------------------------------------------

    def _make_signed_ack(self, req_env: SignedEnvelope, payload: dict[str, Any]) -> bytes:
        ack_payload = dict(payload)
        ack_payload["ack_envelope_id"] = req_env.envelope_id
        ack_env = SignedEnvelope.create_and_sign(
            verb=EnvelopeVerb.ACK,
            sender_pubkey33=self.bank_pubkey33,
            recipient_pubkey33=req_env.sender_pubkey33,
            seq=0,
            prev_hash32=req_env.envelope_id,
            payload=ack_payload,
            sign_fn=self._transport_sign,
        )
        return ack_env.to_cbor()

    def _on_http_envelope_bytes(self, raw_bytes: bytes) -> tuple[int, bytes]:
        return self.receive_envelope_bytes(raw_bytes)

    def receive_envelope(self, env: SignedEnvelope) -> tuple[int, SignedEnvelope]:
        status, ack_bytes = self.receive_envelope_bytes(env.to_cbor())
        return status, SignedEnvelope.from_cbor(ack_bytes)

    @staticmethod
    def _cached_ack_http_status(ack_cbor: bytes) -> int:
        try:
            ack_env = SignedEnvelope.from_cbor(ack_cbor)
            if ack_env.payload.get("status") == "ERROR":
                return 400
        except Exception:
            pass
        return 200

    def receive_envelope_bytes(self, raw_bytes: bytes) -> tuple[int, bytes]:
        """Process a canonical CBOR `SignedEnvelope` with full idempotency, quarantine, and equivocation guards."""
        if not isinstance(raw_bytes, (bytes, bytearray)):
            return 400, cbor_encode({"error": "E_INVALID_CBOR", "message": "envelope input must be bytes"})
        if len(raw_bytes) > 256 * 1024:
            return 413, cbor_encode({"error": "E_ENVELOPE_TOO_LARGE", "message": "envelope exceeds 256 KiB"})

        # Fast-path O(1) exact bit-for-bit duplicate replay check (bypassed if sender is quarantined)
        cached_ack = self.p2p_store.lookup_exact_duplicate_raw(bytes(raw_bytes))
        if cached_ack is not None:
            return self._cached_ack_http_status(cached_ack), cached_ack

        try:
            env = SignedEnvelope.from_cbor(bytes(raw_bytes))
        except EnvelopeSizeError as exc:
            return 413, cbor_encode({"error": exc.error_code, "message": str(exc)})
        except P2PError as exc:
            return 400, cbor_encode({"error": exc.error_code, "message": str(exc)})

        with self._inbound_lock:
            if env.seq > 1 and self._get_inflight_inline_rpcs(env.sender_pubkey33) > 0:
                deadline = time.monotonic() + 15.0
                while (
                    self._get_inflight_inline_rpcs(env.sender_pubkey33) > 0
                    and 0 < env.seq - (self.p2p_store.inbound_count(env.sender_pubkey33) + 1) <= 32
                ):
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    self._inbound_seq_cond.wait(timeout=min(0.05, rem))

            try:
                check = self.p2p_store.inspect_inbound(env, raw_cbor=bytes(raw_bytes))
            except PeerQuarantinedError as exc:
                return 403, self._make_signed_ack(
                    env,
                    {
                        "status": "QUARANTINED",
                        "error_code": exc.error_code,
                        "message": str(exc),
                        "proof_id": exc.proof_id or "",
                    },
                )
            except EquivocationDetectedError as exc:
                return 409, self._make_signed_ack(
                    env,
                    {
                        "status": "EQUIVOCATION_DETECTED",
                        "error_code": exc.error_code,
                        "message": str(exc),
                        "proof_id": exc.proof.proof_id().hex(),
                    },
                )
            except (InvalidSignatureError, SequenceViolationError, P2PError) as exc:
                err_payload: dict[str, Any] = {
                    "status": "REJECTED",
                    "error_code": exc.error_code,
                    "message": str(exc),
                }
                if isinstance(exc, SequenceViolationError) and exc.expected_seq is not None:
                    err_payload["expected_seq"] = exc.expected_seq
                return 400, self._make_signed_ack(env, err_payload)

            # Exact duplicate `(sender, seq, envelope_id)`: return cached signed ACK with 0 side effects!
            if check.status == "DUPLICATE":
                assert check.cached_ack_cbor is not None
                return self._cached_ack_http_status(check.cached_ack_cbor), check.cached_ack_cbor

            # Brand-new verified next-in-sequence envelope: dispatch to verb handler
            try:
                ack_payload = self._dispatch_verified_envelope(env)
            except (P2PError, LedgerError, ValueError, KeyError, TypeError) as exc:
                default_code = "E_INVALID_PAYLOAD" if isinstance(exc, (KeyError, TypeError)) else "E_HANDLER_FAILED"
                err_code = getattr(exc, "error_code", default_code)
                err_ack: dict[str, Any] = {"status": "ERROR", "error_code": err_code, "message": str(exc)}
                extra = getattr(exc, "extra_payload", None)
                if isinstance(extra, dict):
                    for k, v in extra.items():
                        if k not in err_ack and isinstance(v, (str, int, bool, bytes)):
                            err_ack[k] = v
                ack_bytes = self._make_signed_ack(env, err_ack)
                self.p2p_store.record_inbound(env, raw_cbor=bytes(raw_bytes), ack_cbor=ack_bytes)
                self._inbound_seq_cond.notify_all()
                return 400, ack_bytes

            ack_bytes = self._make_signed_ack(env, ack_payload)
            self.p2p_store.record_inbound(env, raw_cbor=bytes(raw_bytes), ack_cbor=ack_bytes)
            self._inbound_seq_cond.notify_all()
            return 200, ack_bytes

    def _dispatch_verified_envelope(self, env: SignedEnvelope) -> dict[str, Any]:
        verb = env.verb
        if verb == EnvelopeVerb.HELLO:
            return self._handle_hello(env)
        if verb == EnvelopeVerb.OFFER:
            return self._handle_offer(env)
        if verb == EnvelopeVerb.ACCEPT:
            return self._handle_accept(env)
        if verb == EnvelopeVerb.DECLINE:
            return self._handle_decline(env)
        if verb == EnvelopeVerb.DELIVERY:
            return self._handle_delivery(env)
        if verb == EnvelopeVerb.QUOTE_REQ:
            return self._handle_quote_req(env)
        if verb == EnvelopeVerb.QUOTE_RESP:
            return {"status": "OK", "verb": "QUOTE_RESP"}
        if verb == EnvelopeVerb.CLEAR_PROPOSE:
            return self._handle_clear_propose(env)
        if verb == EnvelopeVerb.CLEAR_PREPARE:
            return {"status": "OK", "verb": "CLEAR_PREPARE"}
        if verb == EnvelopeVerb.CLEAR_COMMIT:
            return self._handle_clear_commit(env)
        if verb == EnvelopeVerb.REFRESH:
            return self._handle_refresh(env)
        if verb == EnvelopeVerb.FAULT_PROOF:
            return self._handle_fault_proof(env)
        if verb == EnvelopeVerb.V17_BATCH_PROPOSE:
            return self._handle_v17_batch_propose(env)
        if verb == EnvelopeVerb.V17_BATCH_COSIGN:
            return {"status": "OK", "verb": "V17_BATCH_COSIGN"}
        if verb == EnvelopeVerb.V17_BATCH_FINALIZE:
            return self._handle_v17_batch_finalize(env)
        raise P2PError(f"unexpected inbound verb {verb.value}", error_code="E_UNEXPECTED_VERB")

    # -----------------------------------------------------------------------
    # Individual Verb Handlers
    # -----------------------------------------------------------------------

    def _handle_hello(self, env: SignedEnvelope) -> dict[str, Any]:
        action = str(env.payload.get("action", "PEER_HELLO"))
        if action == "OUTBOUND_RESYNC":
            from_seq = _require_cbor_int(env.payload["from_seq"], "from_seq", min_val=1)
            to_seq = _require_cbor_int(env.payload["to_seq"], "to_seq", min_val=from_seq)
            rows = self.p2p_store.get_outbound_range(
                env.sender_pubkey33,
                from_seq=from_seq,
                to_seq=to_seq,
                max_count=32,
                max_total_bytes=MAX_ENVELOPE_BYTES - 16_384,
            )
            return {
                "status": "OK",
                "action": "OUTBOUND_RESYNC",
                "from_seq": from_seq,
                "to_seq": to_seq,
                "envelopes_cbor": [r["raw_cbor"] for r in rows],
            }
        if action == "CLEARING_DISCOVER":
            asset_hex = _normalize_asset_hex(env.payload["asset_id"])
            raw_participants = env.payload.get("participants", [])
            participants = set(str(p) for p in raw_participants) if isinstance(raw_participants, list) else set()
            raw_domain = env.payload.get("domain_id")
            domain_id = (
                _require_cbor_bytes(raw_domain, "domain_id", expected_len=32)
                if raw_domain is not None
                else DEFAULT_CLEARING_DOMAIN_ID
            )
            participant_pks: list[bytes] = []
            for p_hex in participants:
                if len(p_hex) == 66:
                    try:
                        raw_pk = bytes.fromhex(p_hex)
                        if len(raw_pk) == 33:
                            participant_pks.append(raw_pk)
                    except ValueError:
                        pass
            active_claims: list[list[Any]] = []
            if len(participant_pks) >= 2:
                raw_ch = env.payload.get("cohort_hash")
                cohort_hash = (
                    _require_cbor_bytes(raw_ch, "cohort_hash", expected_len=32)
                    if raw_ch is not None
                    else self._compute_cohort_hash(
                        domain_id=domain_id,
                        asset_id=bytes.fromhex(asset_hex),
                        participants=participant_pks,
                    )
                )
                active_claims = self._record_clearing_claim(
                    asset_hex,
                    domain_id,
                    env.sender_pubkey33,
                    cohort_hash=cohort_hash,
                    participants=participant_pks,
                )
            eligible = []
            busy_note_ids = []
            for n in self.list_notes(asset_id=asset_hex):
                if n.issuer_pubkey in participants and n.holder_pubkey in participants:
                    if n.state == NoteState.LIVE:
                        eligible.append(
                            {
                                "note_id": n.note_id,
                                "issuer_pubkey": n.issuer_pubkey,
                                "holder_pubkey": n.holder_pubkey,
                                "principal_atoms": n.principal_atoms,
                                "maturity_ts": n.maturity_ts,
                            }
                        )
                    elif n.state in (NoteState.LOCKED, NoteState.COMMIT_PENDING):
                        busy_note_ids.append(n.note_id)
            return {
                "status": "OK",
                "action": "CLEARING_DISCOVER",
                "eligible_notes": eligible,
                "busy_note_ids": busy_note_ids,
                "active_coordinators": [c[0] for c in active_claims],
                "active_coordinator_claims": active_claims,
            }

        if "peer_card_cbor" in env.payload:
            card = PeerCard.from_cbor(_require_cbor_bytes(env.payload["peer_card_cbor"], "peer_card_cbor"))
            if card.bank_pubkey33 == env.sender_pubkey33 and card.verify():
                self.p2p_store.register_peer(card)
        return {
            "status": "OK",
            "action": "PEER_HELLO",
            "peer_card_cbor": self.get_peer_card().to_cbor(),
        }

    def _handle_offer(self, env: SignedEnvelope) -> dict[str, Any]:
        offer_type = str(env.payload.get("offer_type", "COMMERCIAL_BILL"))
        if offer_type == "ENDORSED_BILL_SALE":
            return self._handle_endorsed_bill_sale_offer(env)
        if offer_type == "HOUSE_LOT_TRANSFER":
            return self._handle_house_lot_transfer(env)

        p = env.payload
        note_id = _normalize_hex32_opt(p["note_id"])
        assert note_id is not None
        issuer_pk = _require_cbor_bytes(p["issuer_pubkey33"], "issuer_pubkey33", expected_len=33)
        holder_pk = _require_cbor_bytes(p["holder_pubkey33"], "holder_pubkey33", expected_len=33)
        asset_bytes = _require_cbor_bytes(p["asset_id"], "asset_id", expected_len=32)
        asset_hex = asset_bytes.hex()
        face = _require_cbor_int(p["face_atoms"], "face_atoms", min_val=1)
        maturity_ms = _require_cbor_int(p["maturity_ms"], "maturity_ms", min_val=1)
        raw_dr = p.get("delivery_receipt_id", "")
        if not isinstance(raw_dr, str):
            raise P2PError("delivery_receipt_id must be a string", error_code="E_INVALID_PAYLOAD")
        dr_hex = _normalize_hex32_opt(raw_dr) if raw_dr else None
        reserve_amount = _require_cbor_int(p.get("reserve_amount", 0), "reserve_amount", min_val=0)
        claimed_guarantee = _require_cbor_int(p.get("guarantee_amount", 0), "guarantee_amount", min_val=0)
        blocks_to_clear = _require_cbor_int(p.get("blocks_to_clear", 720), "blocks_to_clear", min_val=0)
        bill_digest = _require_cbor_bytes(p["bill_digest"], "bill_digest", expected_len=32)
        issuer_bill_sig = _require_cbor_bytes(p["issuer_bill_signature65"], "issuer_bill_signature65", expected_len=65)

        if issuer_pk != env.sender_pubkey33 or holder_pk != self.bank_pubkey33:
            raise P2PError("OFFER issuer/holder pubkey mismatch", error_code="E_OFFER_PARTY_MISMATCH")

        expected_digest = domain_hash_cbor(
            "valun/p2p/bill-offer/1",
            {
                0: note_id,
                1: issuer_pk,
                2: holder_pk,
                3: asset_bytes,
                4: face,
                5: maturity_ms,
                6: dr_hex or "",
                7: reserve_amount,
                8: claimed_guarantee,
            },
        )
        if bill_digest != expected_digest or not schnorr_verify(issuer_bill_sig, bill_digest, issuer_pk):
            raise InvalidSignatureError("OFFER issuer_bill_signature65 failed Schnorr verification")

        # Verify any attached Acceptance House EndorsementQuote before crediting guarantee_amount
        verified_guarantee = 0
        house_pk_hex: str | None = None
        if "endorsement_quote" in p and p["endorsement_quote"] is not None:
            try:
                eq = _endorsement_quote_from_dict(p["endorsement_quote"])
                if eq.verify_signature() and eq.asset_id == asset_bytes and eq.bill_face == face:
                    verified_guarantee = min(claimed_guarantee, eq.cap, max(0, face - reserve_amount))
                    house_pk_hex = eq.house_pubkey.hex()
            except Exception:
                verified_guarantee = 0

        # Evaluate anti-wildcat V08-RISK-1 & MandateGuard acceptance policy
        decline_reason: str | None = None
        bid_bps = 0
        try:
            self.ledger.require_active_asset(asset_hex)
            bid_bps, _ = self._compute_v08_bid_bps(
                issuer_pubkey33=issuer_pk,
                asset_id_hex=asset_hex,
                face=face,
                reserve_amount=reserve_amount,
                guarantee_amount=verified_guarantee,
                blocks_to_clear=blocks_to_clear,
            )
            if bid_bps < self.min_accept_bid_bps:
                decline_reason = f"V08_RISK_1_WILDCAT_REJECTED:bid_bps={bid_bps}<{self.min_accept_bid_bps}"
            else:
                unsecured = max(0, face - reserve_amount - verified_guarantee)
                if unsecured > 0:
                    self.guard.check_unsecured_incoming(unsecured)
                accept_digest = domain_hash_cbor(
                    "valun/p2p/bill-accept/1", [note_id, issuer_pk, holder_pk, asset_bytes, face]
                )
                holder_intent_id, accept_sig = self.guard.authorize_and_sign(
                    operation="bank_bill:accept",
                    object_id=note_id,
                    asset_id=asset_hex,
                    exposure_atoms=0 if unsecured == 0 else unsecured,
                    signing_digest=accept_digest,
                )
        except LedgerError as exc:
            decline_reason = f"{exc.error_code}:{exc}"

        if decline_reason is not None:
            decline_env = self.p2p_store.create_next_outbound(
                recipient_pubkey33=issuer_pk,
                verb=EnvelopeVerb.DECLINE,
                payload={
                    "note_id": note_id,
                    "accepted": False,
                    "bid_bps": bid_bps,
                    "reason": decline_reason,
                },
                sign_fn=self._transport_sign,
                delivery_state="INLINE",
            )
            return {
                "status": "OK",
                "decision": "DECLINE",
                "note_id": note_id,
                "bid_bps": bid_bps,
                "reason": decline_reason,
                "response_envelope_cbor": decline_env.to_cbor(),
            }

        # Accepted: persist LIVE receivable note + balanced double-entry accounting
        maturity_ts = max(1, maturity_ms // 1000)
        self.ledger.create_note(
            note_id=note_id,
            issuer_pubkey=issuer_pk.hex(),
            holder_pubkey=holder_pk.hex(),
            asset_id=asset_hex,
            principal_atoms=face,
            maturity_ts=maturity_ts,
            initial_state=NoteState.OFFERED,
        )
        self.ledger.transition_note(note_id, NoteState.LIVE)
        self.ledger.post_journal_entry(
            event_type="BILL_ACCEPT",
            ref_id=note_id,
            memo=f"Accept commercial bill {note_id[:12]} from {issuer_pk.hex()[:12]}",
            postings=(
                PostingSpec(f"notes_receivable:{asset_hex}", asset_hex, face),
                PostingSpec(f"clearing:{asset_hex}", asset_hex, -face),
            ),
        )
        self._save_bill_meta(
            note_id=note_id,
            issuer_pubkey=issuer_pk.hex(),
            holder_pubkey=holder_pk.hex(),
            asset_id=asset_hex,
            face_atoms=face,
            reserve_amount=reserve_amount,
            guarantee_amount=verified_guarantee,
            delivery_receipt_id=dr_hex,
            house_pubkey=house_pk_hex,
            holder_intent_id=holder_intent_id,
        )

        accept_env = self.p2p_store.create_next_outbound(
            recipient_pubkey33=issuer_pk,
            verb=EnvelopeVerb.ACCEPT,
            payload={
                "accept_type": "COMMERCIAL_BILL",
                "note_id": note_id,
                "accepted": True,
                "bid_bps": bid_bps,
                "accept_digest": accept_digest,
                "acceptor_signature65": accept_sig,
            },
            sign_fn=self._transport_sign,
            delivery_state="INLINE",
        )
        return {
            "status": "OK",
            "decision": "ACCEPT",
            "note_id": note_id,
            "bid_bps": bid_bps,
            "response_envelope_cbor": accept_env.to_cbor(),
        }

    def _handle_endorsed_bill_sale_offer(self, env: SignedEnvelope) -> dict[str, Any]:
        """Discounter/buyer side of discounting a House-endorsed real bill over P2P."""
        p = env.payload
        bill_id = _normalize_hex32_opt(p["bill_id"])
        assert bill_id is not None
        seller_pk = _require_cbor_bytes(p["seller_pubkey33"], "seller_pubkey33", expected_len=33)
        issuer_pk = _require_cbor_bytes(p["issuer_pubkey33"], "issuer_pubkey33", expected_len=33)
        asset_bytes = _require_cbor_bytes(p["asset_id"], "asset_id", expected_len=32)
        asset_hex = asset_bytes.hex()
        face = _require_cbor_int(p["face_atoms"], "face_atoms", min_val=1)
        blocks_to_clear = _require_cbor_int(p.get("blocks_to_clear", 720), "blocks_to_clear", min_val=0)

        eq = _endorsement_quote_from_dict(p["endorsement_quote"])
        if not eq.verify_signature() or eq.asset_id != asset_bytes or eq.bill_face != face:
            raise InvalidSignatureError("endorsed bill sale lacks valid House EndorsementQuote signature")

        bid_bps, _ = self._compute_v08_bid_bps(
            issuer_pubkey33=issuer_pk,
            asset_id_hex=asset_hex,
            face=face,
            reserve_amount=0,
            guarantee_amount=eq.cap,
            blocks_to_clear=blocks_to_clear,
        )
        if bid_bps < self.min_accept_bid_bps:
            decline_env = self.p2p_store.create_next_outbound(
                recipient_pubkey33=seller_pk,
                verb=EnvelopeVerb.DECLINE,
                payload={
                    "note_id": bill_id,
                    "accepted": False,
                    "bid_bps": bid_bps,
                    "reason": f"V08_RISK_1_REJECTED:bid_bps={bid_bps}",
                },
                sign_fn=self._transport_sign,
                delivery_state="INLINE",
            )
            return {
                "status": "OK",
                "decision": "DECLINE",
                "bid_bps": bid_bps,
                "response_envelope_cbor": decline_env.to_cbor(),
            }

        purchase_amount = v08_purchase_amount(face, bid_bps)
        if self.ledger.reserve_balance(asset_hex) < purchase_amount:
            decline_env = self.p2p_store.create_next_outbound(
                recipient_pubkey33=seller_pk,
                verb=EnvelopeVerb.DECLINE,
                payload={
                    "note_id": bill_id,
                    "accepted": False,
                    "bid_bps": bid_bps,
                    "reason": "INSUFFICIENT_DISCOUNTER_RESERVE",
                },
                sign_fn=self._transport_sign,
                delivery_state="INLINE",
            )
            return {
                "status": "OK",
                "decision": "DECLINE",
                "bid_bps": bid_bps,
                "response_envelope_cbor": decline_env.to_cbor(),
            }

        accept_digest = domain_hash_cbor(
            "valun/p2p/endorsed-bill-purchase/1",
            [bill_id, seller_pk, self.bank_pubkey33, asset_bytes, face, purchase_amount],
        )
        _, accept_sig = self.guard.authorize_and_sign(
            operation="bank_bill:accept",
            object_id=bill_id,
            asset_id=asset_hex,
            exposure_atoms=max(0, face - eq.cap),
            signing_digest=accept_digest,
        )

        # Discounter books: acquire endorsed bill receivable of `face`, disburse `purchase_amount` liquid reserve
        postings: list[PostingSpec] = [
            PostingSpec(f"notes_receivable:{asset_hex}", asset_hex, face),
            PostingSpec(f"reserve:{asset_hex}", asset_hex, -purchase_amount),
        ]
        if face > purchase_amount:
            postings.append(PostingSpec(f"premium_revenue:{asset_hex}", asset_hex, -(face - purchase_amount)))
        self.ledger.post_journal_entry(
            event_type="ENDORSED_BILL_PURCHASE",
            ref_id=bill_id,
            memo=f"Purchase House-endorsed bill {bill_id[:12]} at {bid_bps} bps",
            postings=tuple(postings),
        )

        accept_env = self.p2p_store.create_next_outbound(
            recipient_pubkey33=seller_pk,
            verb=EnvelopeVerb.ACCEPT,
            payload={
                "accept_type": "ENDORSED_BILL_SALE",
                "note_id": bill_id,
                "asset_id": asset_bytes,
                "accepted": True,
                "bid_bps": bid_bps,
                "face_atoms": face,
                "purchase_amount": purchase_amount,
                "premium_atoms": eq.premium_atoms,
                "accept_digest": accept_digest,
                "acceptor_signature65": accept_sig,
            },
            sign_fn=self._transport_sign,
            delivery_state="INLINE",
        )
        return {
            "status": "OK",
            "decision": "ACCEPT",
            "bid_bps": bid_bps,
            "purchase_amount": purchase_amount,
            "response_envelope_cbor": accept_env.to_cbor(),
        }

    def _handle_house_lot_transfer(self, env: SignedEnvelope) -> dict[str, Any]:
        """Acceptance House handler executing FIFO-INTERVAL-1 lot transfer & collecting endorsement premium."""
        if self.acceptance_circuit is None:
            raise P2PError("node is not an Acceptance House", error_code="E_NOT_A_HOUSE")
        p = env.payload
        bill_id_bytes = _require_cbor_bytes(p["bill_id"], "bill_id", expected_len=32)
        from_pk = _require_cbor_bytes(p["from_pubkey33"], "from_pubkey33", expected_len=33)
        to_pk = _require_cbor_bytes(p["to_pubkey33"], "to_pubkey33", expected_len=33)
        amount = check_atomic_u64(_require_cbor_int(p["amount"], "amount", min_val=1), allow_zero=False, name="amount")
        premium = check_atomic_u64(_require_cbor_int(p["premium_atoms"], "premium_atoms", min_val=0), allow_zero=True, name="premium_atoms")
        current_height = check_atomic_u64(_require_cbor_int(p["current_height"], "current_height", min_val=0), allow_zero=True, name="current_height")

        if from_pk != env.sender_pubkey33:
            raise P2PError("only current lot owner may authorize FIFO-INTERVAL-1 transfer", error_code="E_UNAUTHORIZED")

        vault = self.acceptance_circuit.active_bills.get(bill_id_bytes)
        if vault is None:
            raise P2PError("bill not active in AcceptanceCircuit", error_code="E_BILL_NOT_ACTIVE")

        moved = vault.transfer(from_pk, to_pk, amount, current_height=current_height)
        aid_hex = vault.asset_id.hex()
        if premium > 0:
            self.ledger.post_journal_entry(
                event_type="HOUSE_ENDORSE_PREMIUM",
                ref_id=bill_id_bytes.hex(),
                memo=f"Collect endorsement premium {premium} for {bill_id_bytes.hex()[:12]}",
                postings=(
                    PostingSpec(f"reserve:{aid_hex}", aid_hex, premium),
                    PostingSpec(f"premium_revenue:{aid_hex}", aid_hex, -premium),
                ),
            )
        u, k, r = vault.conservation_tuple()
        return {
            "status": "OK",
            "bill_id": bill_id_bytes.hex(),
            "moved_intervals": [[lo, hi] for lo, hi in moved],
            "conservation_tuple": [u, k, r],
        }

    def _handle_accept(self, env: SignedEnvelope) -> dict[str, Any]:
        p = env.payload
        accept_type = str(p.get("accept_type", "COMMERCIAL_BILL"))
        if accept_type == "ENDORSED_BILL_SALE":
            # Seller ($0-capital Node D) books immediate net liquid proceeds ONLY for an authorized outbound sale offer
            bill_id = _normalize_hex32_opt(p["note_id"])
            assert bill_id is not None
            asset_bytes = _require_cbor_bytes(p["asset_id"], "asset_id", expected_len=32)
            asset_hex = asset_bytes.hex()
            purchase_amount = check_atomic_u64(
                _require_cbor_int(p["purchase_amount"], "purchase_amount", min_val=1),
                allow_zero=False,
                name="purchase_amount",
            )
            premium = check_atomic_u64(
                _require_cbor_int(p["premium_atoms"], "premium_atoms", min_val=0),
                allow_zero=True,
                name="premium_atoms",
            )
            accept_digest = _require_cbor_bytes(p["accept_digest"], "accept_digest", expected_len=32)
            accept_sig = _require_cbor_bytes(p["acceptor_signature65"], "acceptor_signature65", expected_len=65)

            pending_raw = self._get_kv(f"endorsed_sale_offer:{bill_id}")
            if pending_raw is None:
                raise P2PError("unsolicited ENDORSED_BILL_SALE ACCEPT rejected", error_code="E_UNSOLICITED_ACCEPT")
            pending = json.loads(pending_raw)
            if pending.get("settled"):
                raise P2PError("ENDORSED_BILL_SALE already settled", error_code="E_ALREADY_SETTLED")
            if (
                pending.get("discounter_pubkey") != env.sender_pubkey33.hex()
                or pending.get("asset_id") != asset_hex
                or int(pending.get("premium_atoms", -1)) != premium
            ):
                raise P2PError("ENDORSED_BILL_SALE ACCEPT terms mismatch", error_code="E_ACCEPT_PARTY_MISMATCH")
            face = int(pending["face_atoms"])
            if "face_atoms" in p and _require_cbor_int(p["face_atoms"], "face_atoms", min_val=1) != face:
                raise P2PError("ENDORSED_BILL_SALE ACCEPT face_atoms mismatch", error_code="E_INVALID_TERMS")
            expected_digest = domain_hash_cbor(
                "valun/p2p/endorsed-bill-purchase/1",
                [bill_id, self.bank_pubkey33, env.sender_pubkey33, asset_bytes, face, purchase_amount],
            )
            if accept_digest != expected_digest or not schnorr_verify(accept_sig, accept_digest, env.sender_pubkey33):
                raise InvalidSignatureError("ENDORSED_BILL_SALE acceptor_signature65 failed Schnorr verification")

            net_proceeds = purchase_amount - premium
            if net_proceeds <= 0:
                raise P2PError("net proceeds after endorsement premium are non-positive", error_code="E_INVALID_TERMS")
            postings: list[PostingSpec] = [
                PostingSpec(f"reserve:{asset_hex}", asset_hex, net_proceeds),
                PostingSpec(f"equity:{asset_hex}", asset_hex, -purchase_amount),
            ]
            if premium > 0:
                postings.append(PostingSpec(f"fee_expense:{asset_hex}", asset_hex, premium))
            self.ledger.post_journal_entry(
                event_type="ENDORSED_BILL_PROCEEDS",
                ref_id=bill_id,
                memo=f"Realized net proceeds {net_proceeds} (premium {premium}) on endorsed bill {bill_id[:12]}",
                postings=tuple(postings),
            )
            pending["settled"] = True
            self._set_kv(f"endorsed_sale_offer:{bill_id}", json.dumps(pending, sort_keys=True))
            return {"status": "OK", "note_id": bill_id, "net_proceeds": net_proceeds}

        note_id = _normalize_hex32_opt(p["note_id"])
        assert note_id is not None
        accept_digest = _require_cbor_bytes(p["accept_digest"], "accept_digest", expected_len=32)
        accept_sig = _require_cbor_bytes(p["acceptor_signature65"], "acceptor_signature65", expected_len=65)
        note = self.ledger.get_note(note_id)
        if note.issuer_pubkey != self.bank_pubkey33.hex() or note.holder_pubkey != env.sender_pubkey33.hex():
            raise P2PError("ACCEPT party mismatch", error_code="E_ACCEPT_PARTY_MISMATCH")

        expected_digest = domain_hash_cbor(
            "valun/p2p/bill-accept/1",
            [note_id, self.bank_pubkey33, env.sender_pubkey33, bytes.fromhex(note.asset_id), note.principal_atoms],
        )
        if accept_digest != expected_digest or not schnorr_verify(accept_sig, accept_digest, env.sender_pubkey33):
            raise InvalidSignatureError("ACCEPT acceptor_signature65 failed Schnorr verification")

        self.ledger.transition_note(note_id, NoteState.LIVE)
        self.ledger.post_journal_entry(
            event_type="BILL_ISSUE",
            ref_id=note_id,
            memo=f"Accepted commercial bill {note_id[:12]} held by {note.holder_pubkey[:12]}",
            postings=(
                PostingSpec(f"clearing:{note.asset_id}", note.asset_id, note.principal_atoms),
                PostingSpec(f"notes_payable:{note.asset_id}", note.asset_id, -note.principal_atoms),
            ),
        )
        return {"status": "OK", "note_id": note_id, "state": "LIVE"}

    def _handle_decline(self, env: SignedEnvelope) -> dict[str, Any]:
        note_id = str(env.payload["note_id"])
        note = self.ledger.get_note(note_id)
        if note.issuer_pubkey != self.bank_pubkey33.hex() or note.holder_pubkey != env.sender_pubkey33.hex():
            raise P2PError("DECLINE party mismatch", error_code="E_DECLINE_PARTY_MISMATCH")
        if note.state == NoteState.OFFERED:
            self.ledger.transition_note(note_id, NoteState.EXTINGUISHED)
        meta = self._get_bill_meta(note_id)
        if meta and meta.get("issuer_intent_id"):
            with self.ledger._lock:
                self.ledger._begin_immediate()
                try:
                    self.ledger._conn.execute(
                        "UPDATE signer_intents SET state = 'CONFLICT_EXCLUDED', updated_at = ? WHERE intent_id = ?",
                        (_now_sec(), meta["issuer_intent_id"]),
                    )
                    self.ledger._commit()
                except Exception:
                    self.ledger._rollback()
                    raise
        return {"status": "OK", "note_id": note_id, "state": "EXTINGUISHED"}

    def _handle_delivery(self, env: SignedEnvelope) -> dict[str, Any]:
        raw_receipt = _require_cbor_bytes(env.payload["receipt_envelope_cbor"], "receipt_envelope_cbor")
        signed_env = _decode_signed_receipt_envelope(raw_receipt)
        # Re-encode to enforce valun-real-bill/1 size ceiling (<= 768B unsigned / <= 1,536B w/ 3 witnesses)
        signed_env.encode()
        r = signed_env.receipt
        rid = r.receipt_id()
        if not r.passed:
            raise P2PError("delivery receipt did not pass verification", error_code="E_DELIVERY_FAILED")
        if not signed_env.attestations:
            raise P2PError("delivery receipt requires >= 1 valid witness attestation", error_code="E_NO_WITNESS")
        for att in signed_env.attestations:
            if not att.verify(rid):
                raise InvalidSignatureError("delivery receipt witness attestation failed Schnorr verification")
        if "buyer_pubkey33" in env.payload and r.tranche == 1:
            buyer_pk = _require_cbor_bytes(env.payload["buyer_pubkey33"], "buyer_pubkey33", expected_len=33)
            if not signed_env.buyer_acceptance_sig or not schnorr_verify(
                signed_env.buyer_acceptance_sig,
                domain_hash_cbor("valun/buyer-accept/1", [r.facility_id, rid, 1]),
                buyer_pk,
            ):
                raise InvalidSignatureError("delivery receipt buyer acceptance signature invalid")

        obj_id = self.ledger.register_object(
            "DELIVERY_RECEIPT",
            {
                "receipt_id": rid.hex(),
                "facility_id": r.facility_id.hex(),
                "tranche": r.tranche,
                "delivery_class": int(r.delivery_class),
                "passed": r.passed,
                "envelope_cbor": raw_receipt,
            },
            metadata={
                "receipt_id": rid.hex(),
                "facility_id": r.facility_id.hex(),
                "tranche": r.tranche,
                "passed": r.passed,
                "witness_count": len(signed_env.attestations),
                "sender_pubkey": env.sender_pubkey33.hex(),
            },
        )
        # Also store direct lookup alias by receipt_id in node_kv
        self._set_kv(f"delivery_receipt:{rid.hex()}", obj_id)
        return {"status": "OK", "accepted": True, "receipt_id": rid.hex(), "object_id": obj_id}

    def _handle_quote_req(self, env: SignedEnvelope) -> dict[str, Any]:
        p = env.payload
        quote_type = str(p.get("quote_type", "DISCOUNT"))
        if quote_type == "HOUSE_ENDORSEMENT":
            return self._handle_house_endorsement_req(env)

        note_id = _normalize_hex32_opt(p["note_id"])
        assert note_id is not None
        issuer_pk = _require_cbor_bytes(p["issuer_pubkey33"], "issuer_pubkey33", expected_len=33)
        asset_bytes = _require_cbor_bytes(p["asset_id"], "asset_id", expected_len=32)
        asset_hex = asset_bytes.hex()
        face = _require_cbor_int(p["face_atoms"], "face_atoms", min_val=1)
        reserve_amount = _require_cbor_int(p["reserve_amount"], "reserve_amount", min_val=0)
        guarantee_amount = _require_cbor_int(p["guarantee_amount"], "guarantee_amount", min_val=0)
        blocks_to_clear = _require_cbor_int(p["blocks_to_clear"], "blocks_to_clear", min_val=0)

        self.ledger.require_active_asset(asset_hex)
        bid_bps, observed_epochs = self._compute_v08_bid_bps(
            issuer_pubkey33=issuer_pk,
            asset_id_hex=asset_hex,
            face=face,
            reserve_amount=reserve_amount,
            guarantee_amount=guarantee_amount,
            blocks_to_clear=blocks_to_clear,
        )
        purchase_amount = v08_purchase_amount(face, bid_bps)
        if bid_bps == 0:
            status = "NO_BID"
        elif bid_bps == 10_000:
            status = "PAR"
        else:
            status = "DISCOUNTED"

        resp_env = self.p2p_store.create_next_outbound(
            recipient_pubkey33=env.sender_pubkey33,
            verb=EnvelopeVerb.QUOTE_RESP,
            payload={
                "quote_type": "DISCOUNT",
                "note_id": note_id,
                "issuer_pubkey33": issuer_pk,
                "asset_id": asset_bytes,
                "face_atoms": face,
                "bid_bps": bid_bps,
                "purchase_amount": purchase_amount,
                "status": status,
                "observed_epochs": observed_epochs,
            },
            sign_fn=self._transport_sign,
            delivery_state="INLINE",
        )
        return {
            "status": "OK",
            "bid_bps": bid_bps,
            "quote_status": status,
            "response_envelope_cbor": resp_env.to_cbor(),
        }

    def _handle_house_endorsement_req(self, env: SignedEnvelope) -> dict[str, Any]:
        if self.acceptance_circuit is None or self.house_profile is None:
            resp_env = self.p2p_store.create_next_outbound(
                recipient_pubkey33=env.sender_pubkey33,
                verb=EnvelopeVerb.QUOTE_RESP,
                payload={
                    "quote_type": "HOUSE_ENDORSEMENT",
                    "accepted": False,
                    "reason": "NOT_AN_ACCEPTANCE_HOUSE",
                },
                sign_fn=self._transport_sign,
                delivery_state="INLINE",
            )
            return {"status": "OK", "response_envelope_cbor": resp_env.to_cbor()}

        p = env.payload
        bill_id = _require_cbor_bytes(p["bill_id"], "bill_id", expected_len=32)
        asset_bytes = _require_cbor_bytes(p["asset_id"], "asset_id", expected_len=32)
        asset_hex = asset_bytes.hex()
        face = _require_cbor_int(p["face_atoms"], "face_atoms", min_val=1)
        issuer_pk = _require_cbor_bytes(p["issuer_pubkey33"], "issuer_pubkey33", expected_len=33)
        payee_pk = _require_cbor_bytes(p["initial_payee_pubkey33"], "initial_payee_pubkey33", expected_len=33)
        dr_hex = _normalize_hex32_opt(p["delivery_receipt_id"])
        assert dr_hex is not None
        delivery_domain = str(p.get("delivery_domain", self.house_profile.specialization))
        current_height = _require_cbor_int(p.get("current_height", 1_000), "current_height", min_val=0)
        maturity_height = _require_cbor_int(p.get("maturity_height", current_height + 1_440), "maturity_height", min_val=1)
        group_mask = _require_cbor_int(p.get("group_mask", 1), "group_mask", min_val=0)

        # Verify delivery receipt was already received and verified on this Acceptance House node
        dr_obj_id = self._get_kv(f"delivery_receipt:{dr_hex}")
        if dr_obj_id is None:
            resp_env = self.p2p_store.create_next_outbound(
                recipient_pubkey33=env.sender_pubkey33,
                verb=EnvelopeVerb.QUOTE_RESP,
                payload={
                    "quote_type": "HOUSE_ENDORSEMENT",
                    "accepted": False,
                    "reason": "DELIVERY_RECEIPT_NOT_VERIFIED",
                },
                sign_fn=self._transport_sign,
                delivery_state="INLINE",
            )
            return {"status": "OK", "response_envelope_cbor": resp_env.to_cbor()}
        dr_obj = self.ledger.get_object(dr_obj_id, expected_type="DELIVERY_RECEIPT")
        if not dr_obj["metadata"].get("passed", False):
            raise P2PError("delivery receipt failed verification", error_code="E_DELIVERY_FAILED")

        # Specialist pricing matching SpecialistHouseProfile.quote_bill
        prof = self.house_profile
        is_pref = delivery_domain == prof.specialization
        cov_bps = prof.max_coverage_bps if is_pref else prof.off_domain_coverage_bps
        spread_bps = prof.preferred_spread_bps if is_pref else prof.off_domain_spread_bps
        cap = (face * cov_bps) // 10_000
        premium = (cap * spread_bps + 9_999) // 10_000
        quote_expiry_height = current_height + self.acceptance_circuit.policy.quote_validity_blocks

        unsigned_quote = EndorsementQuote(
            house_name=prof.name,
            house_pubkey=self.bank_pubkey33,
            bill_id=bill_id,
            circuit_id=self.acceptance_circuit.circuit_id,
            asset_id=asset_bytes,
            bill_face=face,
            cap=cap,
            spread_bps=spread_bps,
            premium_atoms=premium,
            quote_expiry_height=quote_expiry_height,
        )

        # Enforce MandateGuard house_endorse_authorized=True + exposure limits BEFORE locking/signing
        _, house_sig = self.guard.authorize_and_sign(
            operation="bank_endorse:offer",
            object_id=bill_id.hex(),
            asset_id=asset_hex,
            exposure_atoms=cap,
            signing_digest=unsigned_quote.signing_digest(),
            require_house_endorse=True,
        )
        signed_quote = EndorsementQuote(
            house_name=unsigned_quote.house_name,
            house_pubkey=unsigned_quote.house_pubkey,
            bill_id=unsigned_quote.bill_id,
            circuit_id=unsigned_quote.circuit_id,
            asset_id=unsigned_quote.asset_id,
            bill_face=unsigned_quote.bill_face,
            cap=unsigned_quote.cap,
            spread_bps=unsigned_quote.spread_bps,
            premium_atoms=unsigned_quote.premium_atoms,
            quote_expiry_height=unsigned_quote.quote_expiry_height,
            house_signature=house_sig,
        )
        assert signed_quote.verify_signature()

        vault_id = domain_hash_cbor("valun/p2p/house-vault/1", [self.acceptance_circuit.circuit_id, bill_id])
        origin_utxo_id = domain_hash_cbor("valun/p2p/origin-utxo/1", [bill_id, bytes.fromhex(dr_hex)])
        invoice_key = domain_hash_cbor("valun/p2p/invoice-key/1", [bill_id, issuer_pk, payee_pk])

        # Atomically lock 100% of `cap` in FIFO-INTERVAL-1 EndorsedBillVault inside AcceptanceCircuit
        vault = self.acceptance_circuit.admit_bill(
            bill_id=bill_id,
            vault_id=vault_id,
            asset_id=asset_bytes,
            face=face,
            cap=cap,
            issuer=issuer_pk,
            initial_payee=payee_pk,
            origin_utxo_id=origin_utxo_id,
            invoice_key=invoice_key,
            group_mask=group_mask,
            current_height=current_height,
            maturity_height=maturity_height,
            quote_expiry_height=quote_expiry_height,
            delivery_policy_passed=True,
        )

        # Post balanced double-entry reserve lock on Acceptance House SQLite WAL ledger
        self.ledger.post_journal_entry(
            event_type="HOUSE_ENDORSE_LOCK",
            ref_id=bill_id.hex(),
            memo=f"Lock FIFO-INTERVAL-1 guarantee cap={cap} for bill {bill_id.hex()[:12]}",
            postings=(
                PostingSpec(f"endorse_reserve:{asset_hex}", asset_hex, cap),
                PostingSpec(f"reserve:{asset_hex}", asset_hex, -cap),
            ),
        )
        u, k, r = vault.conservation_tuple()

        resp_env = self.p2p_store.create_next_outbound(
            recipient_pubkey33=env.sender_pubkey33,
            verb=EnvelopeVerb.QUOTE_RESP,
            payload={
                "quote_type": "HOUSE_ENDORSEMENT",
                "accepted": True,
                "endorsement_quote": _endorsement_quote_to_dict(signed_quote),
                "vault_id": vault_id,
                "conservation_tuple": [u, k, r],
                "circuit_status": self.acceptance_circuit.status.value,
            },
            sign_fn=self._transport_sign,
            delivery_state="INLINE",
        )
        return {
            "status": "OK",
            "accepted": True,
            "cap": cap,
            "premium_atoms": premium,
            "response_envelope_cbor": resp_env.to_cbor(),
        }

    # -----------------------------------------------------------------------
    # Multilateral Clearing Prepare / Commit Helpers
    # -----------------------------------------------------------------------

    def _compute_proposal_avl_updates(self, proposal_payload: dict[str, Any]) -> dict[bytes, bytes]:
        asset_bytes = _require_cbor_bytes(proposal_payload["asset_id"], "asset_id", expected_len=32)
        cancel_map: dict[str, int] = {}
        for nid, amt in proposal_payload["cancellations"]:
            nid_norm = _normalize_hex32_opt(nid)
            if nid_norm is None:
                raise P2PError("cancellation note_id required", error_code="E_INVALID_PAYLOAD")
            cancel_map[nid_norm] = _require_cbor_int(amt, "cancel_amt", min_val=0)
        pair_residuals: dict[tuple[bytes, bytes], int] = {}
        for edge in proposal_payload["edges"]:
            nid_norm = _normalize_hex32_opt(edge["note_id"])
            if nid_norm is None:
                raise P2PError("edge note_id required", error_code="E_INVALID_PAYLOAD")
            iss = _require_cbor_bytes(edge["issuer_pubkey33"], "issuer_pubkey33", expected_len=33)
            hol = _require_cbor_bytes(edge["holder_pubkey33"], "holder_pubkey33", expected_len=33)
            face = _require_cbor_int(edge["face_atoms"], "face_atoms", min_val=1)
            cancel_amt = cancel_map.get(nid_norm, 0)
            if cancel_amt > face:
                raise P2PError(
                    f"clearing cancellation {cancel_amt} exceeds face {face} for note {nid_norm[:12]}",
                    error_code="E_CONSERVATION",
                )
            rem = face - cancel_amt
            pair_residuals[(iss, hol)] = pair_residuals.get((iss, hol), 0) + rem
        updates: dict[bytes, bytes] = {}
        for (iss, hol), rem_sum in sorted(pair_residuals.items()):
            key = basis_debt_key(iss, hol, asset_bytes)
            updates[key] = rem_sum.to_bytes(8, "big")
        return updates

    @staticmethod
    def _compute_proposal_avl_digest33(updates: dict[bytes, bytes]) -> bytes:
        """Compute a canonical 33-byte Scorex AVL+ digest strictly over the proposal's
        participating bilateral residual updates, independent of unrelated prior subset clearings.
        """
        tree = ScorexAvlTree()
        for k in sorted(updates.keys()):
            tree.insert_or_update(bytes(k), bytes(updates[k]))
        return tree.digest()

    def _compute_proposal_delta_commitment(
        self,
        proposal_payload: dict[str, Any],
        *,
        avl_updates: dict[bytes, bytes] | None = None,
        proposal_avl_digest33: bytes | None = None,
    ) -> bytes:
        """Compute a deterministic 32-byte proposal-scoped delta/residual commitment across all
        participating notes, per-note cancellations, deterministic residual note IDs, and the
        proposal-scoped 33-byte Scorex AVL+ residual digest.
        """
        proposal_id_bytes = _require_cbor_bytes(proposal_payload["proposal_id"], "proposal_id", expected_len=32)
        domain_id_bytes = _require_cbor_bytes(proposal_payload["domain_id"], "domain_id", expected_len=32)
        epoch_id_bytes = _require_cbor_bytes(proposal_payload["epoch_id"], "epoch_id", expected_len=32)
        asset_bytes = _require_cbor_bytes(proposal_payload["asset_id"], "asset_id", expected_len=32)
        raw_participants = proposal_payload["participants"]
        if not isinstance(raw_participants, list) or len(raw_participants) < 2:
            raise P2PError("clearing proposal must have at least 2 participants", error_code="E_INVALID_PAYLOAD")
        participants = sorted(
            _require_cbor_bytes(pk, "participant_pubkey33", expected_len=33)
            for pk in raw_participants
        )
        if len(set(participants)) != len(participants):
            raise P2PError("duplicate participant pubkey in clearing proposal", error_code="E_INVALID_PAYLOAD")

        updates = self._compute_proposal_avl_updates(proposal_payload) if avl_updates is None else avl_updates
        prop_avl33 = (
            self._compute_proposal_avl_digest33(updates)
            if proposal_avl_digest33 is None
            else _require_cbor_bytes(proposal_avl_digest33, "proposal_avl_digest33", expected_len=33)
        )

        cancel_map: dict[str, int] = {}
        for nid, amt in proposal_payload["cancellations"]:
            nid_norm = _normalize_hex32_opt(nid)
            if nid_norm is None:
                raise P2PError("cancellation note_id required", error_code="E_INVALID_PAYLOAD")
            cancel_map[nid_norm] = _require_cbor_int(amt, "cancel_amt", min_val=0)

        seen_note_ids: set[str] = set()
        note_deltas: list[list[Any]] = []
        for edge in proposal_payload["edges"]:
            nid_norm = _normalize_hex32_opt(edge["note_id"])
            if nid_norm is None:
                raise P2PError("edge note_id required", error_code="E_INVALID_PAYLOAD")
            if nid_norm in seen_note_ids:
                raise P2PError(f"duplicate note_id {nid_norm[:12]} in clearing proposal", error_code="E_INVALID_PAYLOAD")
            seen_note_ids.add(nid_norm)
            nid_bytes = bytes.fromhex(nid_norm)
            iss = _require_cbor_bytes(edge["issuer_pubkey33"], "issuer_pubkey33", expected_len=33)
            hol = _require_cbor_bytes(edge["holder_pubkey33"], "holder_pubkey33", expected_len=33)
            face = _require_cbor_int(edge["face_atoms"], "face_atoms", min_val=1)
            cancel_amt = cancel_map.get(nid_norm, 0)
            if cancel_amt > face:
                raise P2PError(
                    f"clearing cancellation {cancel_amt} exceeds face {face} for note {nid_norm[:12]}",
                    error_code="E_CONSERVATION",
                )
            rem = face - cancel_amt
            if cancel_amt > 0 and rem > 0:
                res_nid = domain_hash_cbor("valun/p2p/residual-note/1", [proposal_id_bytes, nid_bytes, rem])
            else:
                res_nid = b""
            note_deltas.append([nid_bytes, iss, hol, face, cancel_amt, rem, res_nid])
        note_deltas.sort(key=lambda row: row[0])

        return domain_hash_cbor(
            "valun/p2p/clear-proposal-delta/1",
            {
                0: proposal_id_bytes,
                1: domain_id_bytes,
                2: epoch_id_bytes,
                3: asset_bytes,
                4: participants,
                5: note_deltas,
                6: prop_avl33,
            },
        )

    def _verify_prepare_proof(
        self,
        proposal_id_bytes: bytes,
        peer_pk: bytes,
        prep: dict[str, Any],
        *,
        expected_delta_commitment: bytes | None = None,
        expected_proposal_avl_digest33: bytes | None = None,
    ) -> bool:
        try:
            expected_avl = _require_cbor_bytes(prep["expected_avl_digest33"], "expected_avl_digest33", expected_len=33)
            delta_commit = _require_cbor_bytes(
                prep["proposal_delta_commitment"], "proposal_delta_commitment", expected_len=32
            )
            prop_avl = _require_cbor_bytes(
                prep["proposal_avl_digest33"], "proposal_avl_digest33", expected_len=33
            )
            prep_digest = _require_cbor_bytes(prep["prepare_digest"], "prepare_digest", expected_len=32)
            prep_sig = _require_cbor_bytes(prep["prepare_signature65"], "prepare_signature65", expected_len=65)
        except (KeyError, P2PError, TypeError, ValueError):
            return False

        if expected_delta_commitment is not None and delta_commit != expected_delta_commitment:
            return False
        if expected_proposal_avl_digest33 is not None and prop_avl != expected_proposal_avl_digest33:
            return False

        expected_digest = domain_hash_cbor(
            "valun/p2p/clear-prepare/2",
            [proposal_id_bytes, peer_pk, delta_commit, prop_avl, expected_avl],
        )
        if prep_digest != expected_digest:
            return False
        return schnorr_verify(prep_sig, expected_digest, peer_pk)

    def _lookup_conflicting_proposal_meta(self, proposal_id_hex: str) -> dict[str, str]:
        meta: dict[str, str] = {"conflicting_proposal_id": proposal_id_hex}
        with self.ledger._lock:
            row = self.ledger._conn.execute(
                "SELECT coordinator_pubkey, asset_id, proposal_cbor FROM node_clearing_proposals WHERE proposal_id = ?",
                (proposal_id_hex,),
            ).fetchone()
        if row is None:
            return meta
        if row["coordinator_pubkey"]:
            meta["conflicting_coordinator"] = str(row["coordinator_pubkey"])
        try:
            prop = cbor_decode(bytes(row["proposal_cbor"]))
            dom = bytes(prop.get("domain_id") or DEFAULT_CLEARING_DOMAIN_ID)
            aid = bytes.fromhex(str(row["asset_id"]))
            parts = [bytes(pk) for pk in prop["participants"]]
            meta["conflicting_cohort_hash"] = self._compute_cohort_hash(
                domain_id=dom, asset_id=aid, participants=parts
            ).hex()
        except Exception:
            pass
        return meta

    def _prepare_clearing_proposal_local(
        self,
        proposal_payload: dict[str, Any],
        *,
        coordinator_pubkey33: bytes | None = None,
    ) -> dict[str, Any]:
        with self._inbound_lock:
            proposal_id_bytes = _require_cbor_bytes(proposal_payload["proposal_id"], "proposal_id", expected_len=32)
            proposal_id_hex = proposal_id_bytes.hex()
            asset_bytes = _require_cbor_bytes(proposal_payload["asset_id"], "asset_id", expected_len=32)
            asset_hex = asset_bytes.hex()
            self.ledger.require_active_asset(asset_hex)

            raw_participants = proposal_payload["participants"]
            if not isinstance(raw_participants, list) or len(raw_participants) < 2:
                raise P2PError("clearing proposal must have at least 2 participants", error_code="E_INVALID_PAYLOAD")
            participants = [
                _require_cbor_bytes(pk, "participant_pubkey33", expected_len=33) for pk in raw_participants
            ]
            if len(set(participants)) != len(participants):
                raise P2PError("duplicate participant pubkey in clearing proposal", error_code="E_INVALID_PAYLOAD")
            participant_set = set(participants)
            if self.bank_pubkey33 not in participant_set:
                raise P2PError("local node is not a participant in clearing proposal", error_code="E_UNAUTHORIZED")

            coord_pk = self.bank_pubkey33 if coordinator_pubkey33 is None else _normalize_pubkey33(coordinator_pubkey33)
            if coord_pk not in participant_set:
                raise P2PError("proposal coordinator is not a participant", error_code="E_UNAUTHORIZED")

            # Reconstruct ClearingEdges and independently verify V07 canonical circulation solution
            edges: list[ClearingEdge] = []
            seen_note_ids: set[str] = set()
            for ed in proposal_payload["edges"]:
                nid_hex = _normalize_hex32_opt(ed["note_id"])
                if nid_hex is None:
                    raise P2PError("edge note_id required", error_code="E_INVALID_PAYLOAD")
                if nid_hex in seen_note_ids:
                    raise P2PError(
                        f"duplicate note_id {nid_hex[:12]} in clearing proposal", error_code="E_INVALID_PAYLOAD"
                    )
                seen_note_ids.add(nid_hex)
                nid_bytes = bytes.fromhex(nid_hex)
                iss_bytes = _require_cbor_bytes(ed["issuer_pubkey33"], "issuer_pubkey33", expected_len=33)
                hol_bytes = _require_cbor_bytes(ed["holder_pubkey33"], "holder_pubkey33", expected_len=33)
                if iss_bytes not in participant_set or hol_bytes not in participant_set:
                    raise P2PError(
                        f"clearing edge {nid_hex[:12]} references non-participant",
                        error_code="E_INVALID_PAYLOAD",
                    )
                edges.append(
                    ClearingEdge(
                        obligation_id=nid_bytes,
                        slice_id=nid_bytes,
                        issuer=iss_bytes,
                        holder=hol_bytes,
                        asset_id=asset_bytes,
                        face_atoms=_require_cbor_int(ed["face_atoms"], "face_atoms", min_val=1),
                        maturity_ms=_require_cbor_int(ed["maturity_ms"], "maturity_ms", min_val=0),
                        registry_seq=_require_cbor_int(ed["registry_seq"], "registry_seq", min_val=0),
                    )
                )
            recomputed = solve_canonical_circulation(edges)
            proposed_cancel_map: dict[str, int] = {}
            for nid, amt in proposal_payload["cancellations"]:
                nid_norm = _normalize_hex32_opt(nid)
                if nid_norm is None or nid_norm in proposed_cancel_map or nid_norm not in seen_note_ids:
                    raise P2PError(
                        "invalid or unknown note_id in clearing cancellations",
                        error_code="E_CLEARING_SOLVER_MISMATCH",
                    )
                proposed_cancel_map[nid_norm] = _require_cbor_int(amt, "cancel_amt", min_val=0)
            for e in edges:
                if recomputed[e.slice_id] != proposed_cancel_map.get(e.slice_id.hex(), -1):
                    raise P2PError(
                        f"clearing proposal cancellation mismatch for {e.slice_id.hex()[:12]}",
                        error_code="E_CLEARING_SOLVER_MISMATCH",
                    )

            # Identify local LIVE notes touched by non-zero cancellations (fail before locking any note)
            my_hex = self.bank_pubkey33.hex()
            local_notes_to_lock: list[NoteRecord] = []
            for ed in proposal_payload["edges"]:
                nid = _normalize_hex32_opt(ed["note_id"])
                assert nid is not None
                cancel_amt = proposed_cancel_map.get(nid, 0)
                if cancel_amt <= 0:
                    continue
                iss_hex = bytes(ed["issuer_pubkey33"]).hex()
                hol_hex = bytes(ed["holder_pubkey33"]).hex()
                if my_hex in (iss_hex, hol_hex):
                    note = self.ledger.get_note(nid)
                    active_lock = self.ledger.get_active_lock(nid)
                    if note.state != NoteState.LIVE or active_lock is not None:
                        err_code = "E_NOTE_NOT_LIVE" if note.state != NoteState.LIVE else "E_NOTE_LOCKED"
                        exc = P2PError(f"note {nid} not LIVE (got {note.state.value})", error_code=err_code)
                        extra: dict[str, Any] = {"note_id": nid, "note_state": note.state.value}
                        if active_lock is not None and active_lock.holder_ref:
                            extra.update(self._lookup_conflicting_proposal_meta(active_lock.holder_ref))
                        exc.extra_payload = extra  # type: ignore[attr-defined]
                        raise exc
                    if (
                        note.issuer_pubkey != iss_hex
                        or note.holder_pubkey != hol_hex
                        or note.asset_id != asset_hex
                        or note.principal_atoms != int(ed["face_atoms"])
                    ):
                        raise P2PError(
                            f"local note {nid} does not match clearing proposal", error_code="E_NOTE_MISMATCH"
                        )
                    local_notes_to_lock.append(note)

            avl_updates = self._compute_proposal_avl_updates(proposal_payload)
            proposal_avl_digest33 = self._compute_proposal_avl_digest33(avl_updates)
            proposal_delta_commitment = self._compute_proposal_delta_commitment(
                proposal_payload,
                avl_updates=avl_updates,
                proposal_avl_digest33=proposal_avl_digest33,
            )
            expected_avl_digest33 = self._simulate_avl_digest_with(avl_updates)
            prepare_digest = domain_hash_cbor(
                "valun/p2p/clear-prepare/2",
                [
                    proposal_id_bytes,
                    self.bank_pubkey33,
                    proposal_delta_commitment,
                    proposal_avl_digest33,
                    expected_avl_digest33,
                ],
            )

            # Acquire locks & flip authorization_released=1 via MandateGuard BEFORE emitting prepare signature
            locked_notes: list[dict[str, Any]] = []
            unsigned_locks_acquired: list[str] = []
            try:
                for note in local_notes_to_lock:
                    lock = self.ledger.acquire_note_lock(
                        note.note_id,
                        purpose="CLEARING_PREPARE",
                        holder_ref=proposal_id_hex,
                        ttl_sec=300,
                    )
                    unsigned_locks_acquired.append(lock.lock_id)
                    note_prep_digest = domain_hash_cbor(
                        "valun/p2p/clear-prepare-note/1",
                        [proposal_id_bytes, bytes.fromhex(note.note_id), note.version + 1, lock.generation],
                    )
                    self.guard.authorize_and_sign(
                        operation="bank_present:prepare",
                        object_id=proposal_id_hex,
                        asset_id=asset_hex,
                        exposure_atoms=0,
                        signing_digest=note_prep_digest,
                        lock_id=lock.lock_id,
                    )
                    # Once authorize_and_sign commits, authorization_released=1 is durable; remove from unsigned rollback list
                    unsigned_locks_acquired.remove(lock.lock_id)
                    self.ledger.transition_note(note.note_id, NoteState.COMMIT_PENDING)
                    locked_notes.append(
                        {"note_id": note.note_id, "lock_id": lock.lock_id, "generation": lock.generation}
                    )

                _, prepare_sig = self.guard.authorize_and_sign(
                    operation="bank_present:prepare",
                    object_id=proposal_id_hex,
                    asset_id=asset_hex,
                    exposure_atoms=0,
                    signing_digest=prepare_digest,
                )
            except Exception:
                for lid in unsigned_locks_acquired:
                    try:
                        lk = self.ledger.get_lock(lid)
                        if not lk.authorization_released:
                            self.ledger.unlock_note_by_timeout(lid, now_ts=lk.expires_at)
                    except Exception:
                        pass
                # Any earlier note in this failed local prepare never had a CLEAR_PREPARE signature
                # transmitted externally; supersede cleanly via monotonic refresh_generation (never timeout).
                for item in locked_notes:
                    try:
                        cur_note = self.ledger.get_note(item["note_id"])
                        self.ledger.unlock_note_by_refresh_generation(
                            item["lock_id"],
                            new_generation=cur_note.lock_generation + 1,
                            proof_ref=f"p2p-local-prep-rollback:{proposal_id_hex[:16]}:{item['note_id'][:12]}",
                        )
                    except Exception:
                        pass
                raise

            # Persist PREPARED proposal durably in SQLite WAL
            prop_cbor = cbor_encode(proposal_payload)
            with self.ledger._lock:
                self.ledger._begin_immediate()
                try:
                    self.ledger._conn.execute(
                        """
                        INSERT OR REPLACE INTO node_clearing_proposals (
                            proposal_id, epoch_id, asset_id, status, proposal_cbor,
                            prepares_cbor, avl_digest_hex, coordinator_pubkey, updated_at
                        ) VALUES (?, ?, ?, 'PREPARED', ?, ?, ?, ?, ?)
                        """,
                        (
                            proposal_id_hex,
                            _require_cbor_bytes(proposal_payload["epoch_id"], "epoch_id", expected_len=32).hex(),
                            asset_hex,
                            prop_cbor,
                            cbor_encode([]),
                            expected_avl_digest33.hex(),
                            coord_pk.hex(),
                            _now_sec(),
                        ),
                    )
                    self.ledger._commit()
                except Exception:
                    self.ledger._rollback()
                    raise

            return {
                "peer_pubkey33": self.bank_pubkey33,
                "proposal_id": proposal_id_bytes,
                "proposal_delta_commitment": proposal_delta_commitment,
                "proposal_avl_digest33": proposal_avl_digest33,
                "expected_avl_digest33": expected_avl_digest33,
                "prepare_digest": prepare_digest,
                "prepare_signature65": prepare_sig,
                "locked_notes": locked_notes,
            }

    def _handle_clear_propose(self, env: SignedEnvelope) -> dict[str, Any]:
        p = env.payload
        if "coordinator_pubkey33" in p and p["coordinator_pubkey33"] is not None:
            claimed_coord = _require_cbor_bytes(p["coordinator_pubkey33"], "coordinator_pubkey33", expected_len=33)
            if claimed_coord != env.sender_pubkey33:
                raise P2PError(
                    "CLEAR_PROPOSE coordinator_pubkey33 does not match envelope sender",
                    error_code="E_UNAUTHORIZED",
                )
        try:
            asset_bytes = _require_cbor_bytes(p["asset_id"], "asset_id", expected_len=32)
            raw_dom = p.get("domain_id")
            domain_id = (
                _require_cbor_bytes(raw_dom, "domain_id", expected_len=32)
                if raw_dom is not None
                else DEFAULT_CLEARING_DOMAIN_ID
            )
            raw_parts = p.get("participants")
            if isinstance(raw_parts, list) and len(raw_parts) >= 2:
                parts = [_require_cbor_bytes(pk, "participant_pubkey33", expected_len=33) for pk in raw_parts]
                if env.sender_pubkey33 in set(parts):
                    cohort_hash = self._compute_cohort_hash(
                        domain_id=domain_id, asset_id=asset_bytes, participants=parts
                    )
                    self._record_clearing_claim(
                        asset_bytes.hex(),
                        domain_id,
                        env.sender_pubkey33,
                        cohort_hash=cohort_hash,
                        participants=parts,
                    )
                    self._record_clear_proposer(
                        asset_bytes.hex(),
                        domain_id,
                        env.sender_pubkey33,
                        cohort_hash=cohort_hash,
                        participants=parts,
                    )
        except Exception:
            pass
        prep = self._prepare_clearing_proposal_local(p, coordinator_pubkey33=env.sender_pubkey33)
        self._mark_clear_activity(env.sender_pubkey33)
        resp_env = self.p2p_store.create_next_outbound(
            recipient_pubkey33=env.sender_pubkey33,
            verb=EnvelopeVerb.CLEAR_PREPARE,
            payload=prep,
            sign_fn=self._transport_sign,
            delivery_state="INLINE",
        )
        return {
            "status": "OK",
            "proposal_id": bytes(prep["proposal_id"]).hex(),
            "proposal_delta_commitment_hex": bytes(prep["proposal_delta_commitment"]).hex(),
            "proposal_avl_digest_hex": bytes(prep["proposal_avl_digest33"]).hex(),
            "expected_avl_digest_hex": bytes(prep["expected_avl_digest33"]).hex(),
            "response_envelope_cbor": resp_env.to_cbor(),
        }

    def _apply_clear_commit_local(self, commit_payload: dict[str, Any]) -> dict[str, Any]:
        with self._inbound_lock:
            proposal_id_bytes = _require_cbor_bytes(commit_payload["proposal_id"], "proposal_id", expected_len=32)
            proposal_id_hex = proposal_id_bytes.hex()

            with self.ledger._lock:
                row = self.ledger._conn.execute(
                    "SELECT status, proposal_cbor, avl_digest_hex, coordinator_pubkey FROM node_clearing_proposals WHERE proposal_id = ?",
                    (proposal_id_hex,),
                ).fetchone()
            if row is None:
                raise P2PError(f"unknown clearing proposal {proposal_id_hex}", error_code="E_UNKNOWN_PROPOSAL")

            proposal_payload = cbor_decode(bytes(row["proposal_cbor"]))
            avl_updates = self._compute_proposal_avl_updates(proposal_payload)
            expected_proposal_avl_digest33 = self._compute_proposal_avl_digest33(avl_updates)
            expected_delta_commitment = self._compute_proposal_delta_commitment(
                proposal_payload,
                avl_updates=avl_updates,
                proposal_avl_digest33=expected_proposal_avl_digest33,
            )

            if row["status"] == "COMMITTED":
                return {
                    "status": "OK",
                    "proposal_id": proposal_id_hex,
                    "avl_digest_hex": str(row["avl_digest_hex"]),
                    "proposal_delta_commitment_hex": expected_delta_commitment.hex(),
                    "proposal_avl_digest_hex": expected_proposal_avl_digest33.hex(),
                    "already_committed": True,
                }
            if row["status"] == "ABORTED":
                raise P2PError(
                    f"clearing proposal {proposal_id_hex} was aborted and cannot commit",
                    error_code="E_PROPOSAL_ABORTED",
                )

            asset_bytes = _require_cbor_bytes(proposal_payload["asset_id"], "asset_id", expected_len=32)
            asset_hex = asset_bytes.hex()
            participants = [
                _require_cbor_bytes(pk, "participant_pubkey33", expected_len=33)
                for pk in proposal_payload["participants"]
            ]

            if "proposal_delta_commitment" in commit_payload:
                commit_delta = _require_cbor_bytes(
                    commit_payload["proposal_delta_commitment"], "proposal_delta_commitment", expected_len=32
                )
                if commit_delta != expected_delta_commitment:
                    raise P2PError(
                        "CLEAR_COMMIT proposal delta commitment mismatch",
                        error_code="E_PROPOSAL_DELTA_MISMATCH",
                    )
            if "proposal_avl_digest33" in commit_payload:
                commit_prop_avl = _require_cbor_bytes(
                    commit_payload["proposal_avl_digest33"], "proposal_avl_digest33", expected_len=33
                )
                if commit_prop_avl != expected_proposal_avl_digest33:
                    raise P2PError(
                        "CLEAR_COMMIT proposal AVL+ digest mismatch",
                        error_code="E_AVL_DIGEST_MISMATCH",
                    )

            # Verify unanimous signed CLEAR_PREPARE proofs from ALL participants against the
            # proposal-scoped delta/residual commitment & proposal-scoped Scorex AVL+ digest
            # (BUG-P2P-4), while binding our own signed local expected AVL+ digest to prepared state.
            raw_proofs = commit_payload["prepare_proofs"]
            if not isinstance(raw_proofs, list):
                raise P2PError("prepare_proofs must be a list", error_code="E_INVALID_PAYLOAD")
            proofs_by_pk: dict[bytes, dict[str, Any]] = {}
            for pr in raw_proofs:
                if not isinstance(pr, dict):
                    raise P2PError("each prepare_proof entry must be a map", error_code="E_INVALID_PAYLOAD")
                pk_b = _require_cbor_bytes(pr["peer_pubkey33"], "peer_pubkey33", expected_len=33)
                if pk_b in proofs_by_pk:
                    raise P2PError(
                        f"duplicate CLEAR_PREPARE proof for {pk_b.hex()[:12]}",
                        error_code="E_DUPLICATE_PROOF",
                    )
                proofs_by_pk[pk_b] = pr
            if set(proofs_by_pk.keys()) != set(participants):
                raise InvalidSignatureError("CLEAR_PREPARE proofs participant set mismatch")

            expected_self_prepared_avl_hex = str(row["avl_digest_hex"] or "").lower()
            for pk in participants:
                pr = proofs_by_pk.get(pk)
                if pr is None or not self._verify_prepare_proof(proposal_id_bytes, pk, pr):
                    raise InvalidSignatureError(f"missing or invalid CLEAR_PREPARE proof for {pk.hex()[:12]}")
                pr_delta = _require_cbor_bytes(
                    pr["proposal_delta_commitment"], "proposal_delta_commitment", expected_len=32
                )
                if pr_delta != expected_delta_commitment:
                    raise P2PError(
                        f"CLEAR_PREPARE proposal delta commitment mismatch for {pk.hex()[:12]}",
                        error_code="E_PROPOSAL_DELTA_MISMATCH",
                    )
                pr_prop_avl = _require_cbor_bytes(
                    pr["proposal_avl_digest33"], "proposal_avl_digest33", expected_len=33
                )
                if pr_prop_avl != expected_proposal_avl_digest33:
                    raise P2PError(
                        f"CLEAR_PREPARE proposal AVL+ digest mismatch for {pk.hex()[:12]}",
                        error_code="E_AVL_DIGEST_MISMATCH",
                    )
                if pk == self.bank_pubkey33 and expected_self_prepared_avl_hex:
                    pr_local_avl = _require_cbor_bytes(
                        pr["expected_avl_digest33"], "expected_avl_digest33", expected_len=33
                    )
                    if pr_local_avl.hex() != expected_self_prepared_avl_hex:
                        raise P2PError(
                            "CLEAR_PREPARE local AVL+ digest does not match prepared state",
                            error_code="E_AVL_DIGEST_MISMATCH",
                        )

            cancel_map = {
                _normalize_hex32_opt(nid): int(amt) for nid, amt in proposal_payload["cancellations"]
            }
            my_hex = self.bank_pubkey33.hex()
            cancelled_as_issuer = 0
            cancelled_as_holder = 0
            residual_note_ids: list[str] = []

            for ed in proposal_payload["edges"]:
                nid = _normalize_hex32_opt(ed["note_id"])
                assert nid is not None
                cancel_amt = cancel_map.get(nid, 0)
                if cancel_amt <= 0:
                    continue
                iss_hex = bytes(ed["issuer_pubkey33"]).hex()
                hol_hex = bytes(ed["holder_pubkey33"]).hex()
                if my_hex not in (iss_hex, hol_hex):
                    continue

                note = self.ledger.get_note(nid)
                if note.state != NoteState.COMMIT_PENDING:
                    raise P2PError(
                        f"note {nid} must be COMMIT_PENDING to commit clearing (got {note.state.value})",
                        error_code="E_NOTE_STATE",
                    )
                active_lock = self.ledger.get_active_lock(nid)
                if active_lock is None or not active_lock.authorization_released or active_lock.holder_ref != proposal_id_hex:
                    raise LockStateError(f"note {nid} lacks active signed prepare lock for {proposal_id_hex[:12]}")

                self.ledger.consume_lock(active_lock.lock_id, reason=f"clear_commit:{proposal_id_hex[:16]}")
                self.ledger.transition_note(nid, NoteState.EXTINGUISHED)

                rem = note.principal_atoms - cancel_amt
                old_meta = self._get_bill_meta(nid)
                if rem > 0:
                    rem_note_id = domain_hash_cbor(
                        "valun/p2p/residual-note/1", [proposal_id_bytes, bytes.fromhex(nid), rem]
                    ).hex()
                    self.ledger.create_note(
                        note_id=rem_note_id,
                        facility_id=note.facility_id,
                        issuer_pubkey=note.issuer_pubkey,
                        holder_pubkey=note.holder_pubkey,
                        asset_id=note.asset_id,
                        principal_atoms=rem,
                        maturity_ts=note.maturity_ts,
                        initial_state=NoteState.LIVE,
                    )
                    self._save_bill_meta(
                        note_id=rem_note_id,
                        issuer_pubkey=note.issuer_pubkey,
                        holder_pubkey=note.holder_pubkey,
                        asset_id=note.asset_id,
                        face_atoms=rem,
                        reserve_amount=min(int(old_meta["reserve_amount"]), rem) if old_meta else 0,
                        guarantee_amount=min(int(old_meta["guarantee_amount"]), rem) if old_meta else 0,
                        delivery_receipt_id=old_meta.get("delivery_receipt_id") if old_meta else None,
                        house_pubkey=old_meta.get("house_pubkey") if old_meta else None,
                        issuer_intent_id=old_meta.get("issuer_intent_id") if old_meta else None,
                        holder_intent_id=old_meta.get("holder_intent_id") if old_meta else None,
                    )
                    residual_note_ids.append(rem_note_id)
                else:
                    if old_meta:
                        if my_hex == iss_hex and old_meta.get("issuer_intent_id"):
                            self.guard.finalize_intent(str(old_meta["issuer_intent_id"]))
                        if my_hex == hol_hex and old_meta.get("holder_intent_id"):
                            self.guard.finalize_intent(str(old_meta["holder_intent_id"]))

                if my_hex == iss_hex:
                    cancelled_as_issuer += cancel_amt
                if my_hex == hol_hex:
                    cancelled_as_holder += cancel_amt

            if cancelled_as_issuer != cancelled_as_holder:
                raise P2PError(
                    f"multilateral clearing flow conservation violated: issuer={cancelled_as_issuer} != holder={cancelled_as_holder}",
                    error_code="E_CONSERVATION",
                )

            if cancelled_as_issuer > 0:
                self.ledger.post_journal_entry(
                    event_type="MULTILATERAL_CLEAR_COMMIT",
                    ref_id=proposal_id_hex,
                    memo=f"Extinguish {cancelled_as_issuer} via multilateral clearing {proposal_id_hex[:12]}",
                    postings=(
                        PostingSpec(f"notes_payable:{asset_hex}", asset_hex, cancelled_as_issuer),
                        PostingSpec(f"notes_receivable:{asset_hex}", asset_hex, -cancelled_as_holder),
                    ),
                )

            # Update local Scorex AVL+ state root (preserving prior subset entries + verifying inclusion proofs)
            new_digest33 = self._commit_avl_updates(avl_updates)

            with self.ledger._lock:
                self.ledger._begin_immediate()
                try:
                    self.ledger._conn.execute(
                        """
                        UPDATE node_clearing_proposals
                        SET status = 'COMMITTED', prepares_cbor = ?, avl_digest_hex = ?, updated_at = ?
                        WHERE proposal_id = ?
                        """,
                        (cbor_encode(commit_payload["prepare_proofs"]), new_digest33.hex(), _now_sec(), proposal_id_hex),
                    )
                    self.ledger._commit()
                except Exception:
                    self.ledger._rollback()
                    raise

            domain_id = bytes(proposal_payload.get("domain_id") or DEFAULT_CLEARING_DOMAIN_ID)
            self._clear_overlapping_clearing_claims(asset_hex, domain_id, participants)
            if row["coordinator_pubkey"]:
                try:
                    coord_pk = bytes.fromhex(str(row["coordinator_pubkey"]))
                    self._clear_clearing_claim(asset_hex, domain_id, coord_pk)
                    self._mark_clear_activity(coord_pk)
                except ValueError:
                    pass

            return {
                "status": "OK",
                "proposal_id": proposal_id_hex,
                "cancelled_atoms": cancelled_as_issuer,
                "residual_note_ids": residual_note_ids,
                "avl_digest_hex": new_digest33.hex(),
                "proposal_delta_commitment_hex": expected_delta_commitment.hex(),
                "proposal_avl_digest_hex": expected_proposal_avl_digest33.hex(),
            }

    def _handle_clear_commit(self, env: SignedEnvelope) -> dict[str, Any]:
        res = self._apply_clear_commit_local(env.payload)
        self._mark_clear_activity(env.sender_pubkey33)
        return res

    def _handle_abort_proposal_refresh(self, env: SignedEnvelope) -> dict[str, Any]:
        p = env.payload
        proposal_id_bytes = _require_cbor_bytes(p["proposal_id"], "proposal_id", expected_len=32)
        proposal_id_hex = proposal_id_bytes.hex()
        proof_ref = p.get("proof_ref")
        if not isinstance(proof_ref, str) or not proof_ref.strip():
            raise P2PError("proof_ref must be a non-empty string", error_code="E_INVALID_PAYLOAD")
        will_retry = bool(p.get("will_retry", False))
        sender_hex = env.sender_pubkey33.hex()

        with self.ledger._lock:
            row = self.ledger._conn.execute(
                "SELECT status, asset_id, proposal_cbor, coordinator_pubkey FROM node_clearing_proposals WHERE proposal_id = ?",
                (proposal_id_hex,),
            ).fetchone()

        if row is None:
            if not will_retry:
                aid_opt = p.get("asset_id_hex")
                self._clear_clearing_claim_for_peer(
                    env.sender_pubkey33,
                    asset_hex=str(aid_opt).lower() if isinstance(aid_opt, str) else None,
                )
            return {
                "status": "OK",
                "action": "ABORT_PROPOSAL",
                "proposal_id": proposal_id_hex,
                "already_absent": True,
                "refreshed_notes": [],
            }

        stored_coord = str(row["coordinator_pubkey"] or "")
        if not stored_coord or stored_coord != sender_hex:
            raise P2PError(
                "only the authenticated proposal coordinator may abort and refresh proposal locks",
                error_code="E_UNAUTHORIZED",
            )

        status = str(row["status"])
        asset_hex = str(row["asset_id"])
        proposal_payload = cbor_decode(bytes(row["proposal_cbor"]))
        domain_id = bytes(proposal_payload.get("domain_id") or DEFAULT_CLEARING_DOMAIN_ID)
        participants = [bytes(pk) for pk in proposal_payload["participants"]]
        cohort_hash = self._compute_cohort_hash(
            domain_id=domain_id,
            asset_id=bytes.fromhex(asset_hex),
            participants=participants,
        )
        if not will_retry:
            self._clear_clearing_claim(asset_hex, domain_id, env.sender_pubkey33)
        else:
            self._record_clearing_claim(
                asset_hex,
                domain_id,
                env.sender_pubkey33,
                cohort_hash=cohort_hash,
                participants=participants,
            )

        if status == "COMMITTED":
            raise P2PError(
                f"clearing proposal {proposal_id_hex} is already COMMITTED and cannot be aborted",
                error_code="E_ALREADY_COMMITTED",
            )

        refreshed_notes = self._abort_and_refresh_proposal_local(
            proposal_id_hex,
            proof_ref=proof_ref,
        )
        return {
            "status": "OK",
            "action": "ABORT_PROPOSAL",
            "proposal_id": proposal_id_hex,
            "already_aborted": status == "ABORTED",
            "refreshed_notes": refreshed_notes,
        }

    def _handle_refresh(self, env: SignedEnvelope) -> dict[str, Any]:
        action = str(env.payload.get("action", "REFRESH_NOTE"))
        if action == "ABORT_PROPOSAL":
            return self._handle_abort_proposal_refresh(env)
        note_id = _normalize_hex32_opt(env.payload["note_id"])
        if note_id is None:
            raise P2PError("note_id required", error_code="E_INVALID_PAYLOAD")
        new_gen = _require_cbor_int(env.payload["new_generation"], "new_generation", min_val=0)
        proof_ref = env.payload["proof_ref"]
        if not isinstance(proof_ref, str) or not proof_ref.strip():
            raise P2PError("proof_ref must be a non-empty string", error_code="E_INVALID_PAYLOAD")
        note = self.ledger.get_note(note_id)
        sender_hex = env.sender_pubkey33.hex()
        if sender_hex not in (note.issuer_pubkey, note.holder_pubkey):
            raise P2PError("REFRESH sender is not a party to note", error_code="E_UNAUTHORIZED")
        active_lock = self.ledger.get_active_lock(note_id)
        if active_lock is not None and new_gen > note.lock_generation:
            self.ledger.unlock_note_by_refresh_generation(
                active_lock.lock_id,
                new_generation=new_gen,
                proof_ref=proof_ref,
            )
            note = self.ledger.get_note(note_id)
        return {
            "status": "OK",
            "note_id": note_id,
            "state": note.state.value,
            "lock_generation": note.lock_generation,
        }

    def _handle_fault_proof(self, env: SignedEnvelope) -> dict[str, Any]:
        proof_cbor = _require_cbor_bytes(env.payload["proof_cbor"], "proof_cbor")
        proof = PeerEquivocationProof.from_cbor(proof_cbor)
        if not proof.verify():
            raise InvalidSignatureError("submitted PeerEquivocationProof failed verification")
        pid = self.p2p_store.quarantine_peer(proof, reason="gossip_verified_equivocation")
        return {
            "status": "OK",
            "quarantined_pubkey": proof.sender_pubkey33.hex(),
            "proof_id": pid,
        }

    # -----------------------------------------------------------------------
    # Zero-Coordinator Direct P2P CBOR V17 Multi-Peer Batch Co-Signing
    # -----------------------------------------------------------------------

    def register_v17_batch_input_signer(
        self,
        box_id: str,
        *,
        mode: str,
        secret_bytes32: bytes,
        second_secret_bytes32: bytes | None = None,
        required_output_ergo_tree_hex: str | None = None,
        min_output_nanoerg: int = 0,
    ) -> dict[str, Any]:
        """Register a local Ergo L1 Sigma input signer for autonomous P2P CBOR V17 batch co-signing.

        Secrets remain strictly isolated inside this node's local process memory and NEVER leave the node.
        Supported `mode`:
          - `"dlog"`: produces consensus-exact 56 B `ProveDlog(pk)` Ergo 6.0.8 Sigma proof.
          - `"cand"`: produces consensus-exact 88 B `CAND(ProveDlog(pk_0), ProveDlog(pk_1))` Sigma proof.
        Optional `required_output_ergo_tree_hex` + `min_output_nanoerg` enforces an independent local
        payout invariant so this peer refuses to co-sign any tampered or bait-and-switch transaction!
        """
        bid = str(box_id).strip().lower()
        if len(bid) != 64:
            raise P2PError("box_id must be 64-hex", error_code="E_BAD_BOX_ID")
        m = str(mode).strip().lower()
        if m not in ("dlog", "cand"):
            raise P2PError("mode must be 'dlog' or 'cand'", error_code="E_BAD_SIGNER_MODE")
        sk0 = bytes(secret_bytes32)
        if len(sk0) != 32:
            raise P2PError("secret_bytes32 must be 32 bytes", error_code="E_BAD_SECRET")
        pk0 = encode_point(_point_mul(int.from_bytes(sk0, "big") % N, G))
        secrets: list[bytes] = [sk0]
        pubkeys: list[bytes] = [pk0]
        if m == "cand":
            if second_secret_bytes32 is None or len(bytes(second_secret_bytes32)) != 32:
                raise P2PError("cand mode requires 32-byte second_secret_bytes32", error_code="E_BAD_SECRET")
            sk1 = bytes(second_secret_bytes32)
            pk1 = encode_point(_point_mul(int.from_bytes(sk1, "big") % N, G))
            secrets.append(sk1)
            pubkeys.append(pk1)
        self._v17_local_signers[bid] = {
            "box_id": bid,
            "mode": m,
            "secrets": secrets,
            "pubkeys": pubkeys,
            "required_output_ergo_tree_hex": str(required_output_ergo_tree_hex).strip().lower()
            if required_output_ergo_tree_hex
            else None,
            "min_output_nanoerg": int(min_output_nanoerg),
        }
        return {
            "box_id": bid,
            "mode": m,
            "pubkeys_hex": [pk.hex() for pk in pubkeys],
            "required_output_ergo_tree_hex": self._v17_local_signers[bid]["required_output_ergo_tree_hex"],
            "min_output_nanoerg": int(min_output_nanoerg),
        }

    def _sign_local_v17_inputs(
        self,
        unsigned_tx: dict[str, Any],
        msg_bytes: bytes,
    ) -> list[dict[str, Any]]:
        """Independently check local payout invariants & produce Ergo 6.0.8 Sigma proofs for matching inputs."""
        outputs = unsigned_tx.get("outputs") or []
        signed_parts: list[dict[str, Any]] = []
        for idx, inp in enumerate(unsigned_tx.get("inputs") or []):
            bid = str(inp.get("boxId") or "").strip().lower()
            spec = self._v17_local_signers.get(bid)
            if spec is None:
                continue
            req_tree = spec["required_output_ergo_tree_hex"]
            min_out = int(spec["min_output_nanoerg"])
            if req_tree is not None or min_out > 0:
                matched_val = sum(
                    int(o.get("value", 0))
                    for o in outputs
                    if req_tree is None or str(o.get("ergoTree", "")).strip().lower() == req_tree
                )
                if matched_val < max(1, min_out):
                    raise P2PError(
                        f"refusing V17 co-sign for {bid[:12]}...: expected output >= {min_out} to {req_tree}, found {matched_val}",
                        error_code="E_PAYOUT_INVARIANT_VIOLATED",
                    )
            if spec["mode"] == "dlog":
                proof_bytes = prove_dlog_sigma(spec["secrets"][0], msg_bytes)
                if not verify_dlog_sigma(spec["pubkeys"][0], msg_bytes, proof_bytes):
                    raise P2PError(
                        f"produced V17 dlog Sigma proof failed self-verification for {bid[:12]}...",
                        error_code="E_BAD_SIGMA_PROOF",
                    )
            else:
                proof_bytes = prove_cand_dlog_sigma(spec["secrets"], msg_bytes)
                if not verify_cand_dlog_sigma(spec["pubkeys"], msg_bytes, proof_bytes):
                    raise P2PError(
                        f"produced V17 CAND Sigma proof failed self-verification for {bid[:12]}...",
                        error_code="E_BAD_SIGMA_PROOF",
                    )
            signed_parts.append(
                {
                    "input_index": idx,
                    "box_id": bid,
                    "mode": spec["mode"],
                    "pubkeys_hex": [pk.hex() for pk in spec["pubkeys"]],
                    "proof_bytes_hex": proof_bytes.hex(),
                    "proof_len": len(proof_bytes),
                    "signer_peer_id": self.peer_id,
                    "signer_bank_pubkey": self.bank_pubkey33.hex(),
                }
            )
        return signed_parts

    @staticmethod
    def _verify_v17_sigma_part(part: dict[str, Any], msg_bytes: bytes) -> bool:
        mode = str(part.get("mode", "")).strip().lower()
        pks = [bytes.fromhex(str(h)) for h in (part.get("pubkeys_hex") or [])]
        proof_b = bytes.fromhex(str(part.get("proof_bytes_hex") or ""))
        if mode == "trivial":
            return len(proof_b) == 0
        if mode == "dlog" and len(pks) == 1:
            return verify_dlog_sigma(pks[0], msg_bytes, proof_b)
        if mode == "cand" and len(pks) >= 2:
            return verify_cand_dlog_sigma(pks, msg_bytes, proof_b)
        return False

    def _save_v17_batch_session(
        self,
        *,
        session_id: str,
        tx_id: str,
        status: str,
        initiator_pubkey: str,
        input_count: int,
        signed_inputs: list[dict[str, Any]],
        unsigned_tx: dict[str, Any],
        signed_tx: dict[str, Any] | None = None,
    ) -> None:
        with self.ledger._lock:
            self.ledger._begin_immediate()
            try:
                self.ledger._conn.execute(
                    """
                    INSERT INTO p2p_v17_batch_sessions (
                        session_id, tx_id, status, initiator_pubkey, input_count,
                        signed_inputs_json, unsigned_tx_json, signed_tx_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        status = excluded.status,
                        signed_inputs_json = excluded.signed_inputs_json,
                        signed_tx_json = excluded.signed_tx_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        session_id,
                        tx_id,
                        status,
                        initiator_pubkey,
                        int(input_count),
                        json.dumps(signed_inputs, sort_keys=True),
                        json.dumps(unsigned_tx, sort_keys=True),
                        json.dumps(signed_tx, sort_keys=True) if signed_tx is not None else None,
                        _now_sec(),
                    ),
                )
                self.ledger._commit()
            except Exception:
                self.ledger._rollback()
                raise

    def get_v17_batch_session(self, session_id: str) -> dict[str, Any] | None:
        with self.ledger._lock:
            row = self.ledger._conn.execute(
                "SELECT * FROM p2p_v17_batch_sessions WHERE session_id = ?", (str(session_id),)
            ).fetchone()
        if row is None:
            return None
        return {
            "session_id": str(row["session_id"]),
            "tx_id": str(row["tx_id"]),
            "status": str(row["status"]),
            "initiator_pubkey": str(row["initiator_pubkey"]),
            "input_count": int(row["input_count"]),
            "signed_inputs": json.loads(str(row["signed_inputs_json"])),
            "unsigned_tx": json.loads(str(row["unsigned_tx_json"])),
            "signed_tx": json.loads(str(row["signed_tx_json"])) if row["signed_tx_json"] else None,
            "updated_at": int(row["updated_at"]),
        }

    def _handle_v17_batch_propose(self, env: SignedEnvelope) -> dict[str, Any]:
        """Peer handler for direct P2P CBOR `V17_BATCH_PROPOSE`: independently checks `tx_id`,
        `tx_bytes_to_sign`, and local payout invariants before returning real Ergo 6.0.8 Sigma proof(s)!
        """
        p = env.payload
        session_id = str(p["session_id"])
        claimed_tx_id = str(p["tx_id"]).strip().lower()
        claimed_msg_hex = str(p["tx_bytes_to_sign_hex"]).strip().lower()
        unsigned_tx = json.loads(str(p["unsigned_tx_json"]))

        recomputed_msg = tx_bytes_to_sign(unsigned_tx)
        recomputed_tx_id = compute_tx_id(unsigned_tx)
        if recomputed_tx_id != claimed_tx_id or recomputed_msg.hex() != claimed_msg_hex:
            raise P2PError(
                f"V17_BATCH_PROPOSE tx_id/bytesToSign mismatch: claimed={claimed_tx_id[:12]} vs computed={recomputed_tx_id[:12]}",
                error_code="E_TX_ID_MISMATCH",
            )

        signed_parts = self._sign_local_v17_inputs(unsigned_tx, recomputed_msg)
        if not signed_parts:
            raise P2PError("no locally registered V17 batch inputs match proposal", error_code="E_NO_LOCAL_INPUTS")

        self._save_v17_batch_session(
            session_id=session_id,
            tx_id=recomputed_tx_id,
            status="COSIGNED",
            initiator_pubkey=env.sender_pubkey33.hex(),
            input_count=len(unsigned_tx.get("inputs") or []),
            signed_inputs=signed_parts,
            unsigned_tx=unsigned_tx,
        )
        resp_env = self.p2p_store.create_next_outbound(
            recipient_pubkey33=env.sender_pubkey33,
            verb=EnvelopeVerb.V17_BATCH_COSIGN,
            payload={
                "session_id": session_id,
                "tx_id": recomputed_tx_id,
                "peer_id": self.peer_id,
                "signed_inputs_json": json.dumps(signed_parts, sort_keys=True),
            },
            sign_fn=self._transport_sign,
            delivery_state="INLINE",
        )
        return {
            "status": "OK",
            "session_id": session_id,
            "tx_id": recomputed_tx_id,
            "signed_inputs_count": len(signed_parts),
            "response_envelope_cbor": resp_env.to_cbor(),
        }

    def _handle_v17_batch_finalize(self, env: SignedEnvelope) -> dict[str, Any]:
        """Peer handler for `V17_BATCH_FINALIZE`: independently verifies EVERY Sigma proof in the assembled TX!"""
        p = env.payload
        session_id = str(p["session_id"])
        tx_id = str(p["tx_id"]).strip().lower()
        signed_inputs = json.loads(str(p["signed_inputs_json"]))
        signed_tx = json.loads(str(p["signed_tx_json"]))
        unsigned_tx = json.loads(str(p["unsigned_tx_json"]))

        msg_bytes = tx_bytes_to_sign(unsigned_tx)
        if compute_tx_id(unsigned_tx) != tx_id or str(signed_tx.get("id", "")).lower() != tx_id:
            raise P2PError("V17_BATCH_FINALIZE tx_id mismatch", error_code="E_TX_ID_MISMATCH")
        if len(signed_inputs) != len(unsigned_tx.get("inputs") or []):
            raise P2PError("V17_BATCH_FINALIZE incomplete input proofs", error_code="E_INCOMPLETE_PROOFS")
        for part in signed_inputs:
            if not self._verify_v17_sigma_part(part, msg_bytes):
                raise InvalidSignatureError(f"V17_BATCH_FINALIZE invalid Ergo Sigma proof for input {part.get('input_index')}")
            idx = int(part["input_index"])
            tx_pf = str(signed_tx["inputs"][idx]["spendingProof"]["proofBytes"]).lower()
            if tx_pf != str(part["proof_bytes_hex"]).lower():
                raise P2PError(f"V17_BATCH_FINALIZE proof mismatch at input {idx}", error_code="E_PROOF_MISMATCH")

        self._save_v17_batch_session(
            session_id=session_id,
            tx_id=tx_id,
            status="FINALIZED",
            initiator_pubkey=env.sender_pubkey33.hex(),
            input_count=len(signed_inputs),
            signed_inputs=signed_inputs,
            unsigned_tx=unsigned_tx,
            signed_tx=signed_tx,
        )
        return {
            "status": "OK",
            "session_id": session_id,
            "tx_id": tx_id,
            "verified_sigma_proofs": len(signed_inputs),
            "persisted_status": "FINALIZED",
        }

    def run_p2p_v17_batch_cosign(
        self,
        *,
        peer_pubkeys: Sequence[bytes | str],
        unsigned_tx: dict[str, Any],
        expected_input_pubkeys: dict[int, tuple[str, list[str]]] | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute a zero-coordinator Direct P2P CBOR multi-peer Ergo 6.0.8 V17 batch co-signing round!

        1. Initiator signs any locally registered inputs.
        2. Sends Schnorr-signed CBOR `V17_BATCH_PROPOSE` directly to every participating sovereign peer.
        3. Each peer independently verifies `tx_id`, `tx_bytes_to_sign`, and its own output payout invariant,
           then returns its real consensus-exact `56 B ProveDlog` / `88 B CAND` Sigma proof over signed CBOR.
        4. Initiator cryptographically verifies EVERY returned Sigma proof against `tx_bytes_to_sign` and
           `expected_input_pubkeys`, assembles the complete broadcast-ready `signed_tx`, and broadcasts
           `V17_BATCH_FINALIZE` so every sovereign node verifies and persists the exact finalized TX!
        """
        msg_bytes = tx_bytes_to_sign(unsigned_tx)
        tx_id = compute_tx_id(unsigned_tx)
        sid = session_id or blake2b256(b"valun/p2p/v17-batch-cosign/1:" + bytes.fromhex(tx_id) + self.bank_pubkey33).hex()[:32]
        inputs = unsigned_tx.get("inputs") or []
        collected: dict[int, dict[str, Any]] = {}

        # Step 1: Sign local inputs
        for part in self._sign_local_v17_inputs(unsigned_tx, msg_bytes):
            collected[int(part["input_index"])] = part

        # Step 2: Direct P2P CBOR V17_BATCH_PROPOSE -> V17_BATCH_COSIGN with each sovereign peer
        peer_cards = [self.p2p_store.get_peer(pk) for pk in peer_pubkeys]
        propose_payload = {
            "session_id": sid,
            "tx_id": tx_id,
            "tx_bytes_to_sign_hex": msg_bytes.hex(),
            "unsigned_tx_json": json.dumps(unsigned_tx, sort_keys=True),
        }
        peer_acks: list[dict[str, Any]] = []
        for card in peer_cards:
            _, ack, resp_info = self._send_outbound_rpc(
                card.bank_pubkey33,
                verb=EnvelopeVerb.V17_BATCH_PROPOSE,
                payload=propose_payload,
                expect_inline_response=True,
            )
            if ack.payload.get("status") != "OK":
                raise P2PError(
                    f"peer {card.peer_id} rejected V17_BATCH_PROPOSE: {ack.payload}",
                    error_code=str(ack.payload.get("error_code") or "E_COSIGN_REJECTED"),
                )
            if resp_info is None:
                raise P2PError(f"peer {card.peer_id} omitted V17_BATCH_COSIGN response", error_code="E_BAD_COSIGN")
            resp_env, sc, _ = resp_info
            if sc != 200 or not resp_env.verify() or resp_env.sender_pubkey33 != card.bank_pubkey33:
                raise InvalidSignatureError(f"peer {card.peer_id} returned invalid V17_BATCH_COSIGN Schnorr envelope")
            if resp_env.verb != EnvelopeVerb.V17_BATCH_COSIGN or str(resp_env.payload.get("tx_id")) != tx_id:
                raise P2PError(f"peer {card.peer_id} returned unexpected V17_BATCH_COSIGN payload", error_code="E_BAD_COSIGN")
            parts = json.loads(str(resp_env.payload["signed_inputs_json"]))
            for part in parts:
                idx = int(part["input_index"])
                if idx in collected:
                    raise P2PError(f"duplicate Sigma proof returned for input {idx}", error_code="E_DUP_INPUT_PROOF")
                if not self._verify_v17_sigma_part(part, msg_bytes):
                    raise InvalidSignatureError(
                        f"peer {card.peer_id} returned INVALID Ergo 6.0.8 Sigma proof for input {idx}"
                    )
                collected[idx] = part
            peer_acks.append({"peer_id": card.peer_id, "signed_inputs": len(parts)})

        # Step 3: Fill any explicitly declared 0-byte trivial inputs & verify expected pubkeys
        for idx, inp in enumerate(inputs):
            if expected_input_pubkeys and idx in expected_input_pubkeys:
                exp_mode, exp_pks = expected_input_pubkeys[idx]
                if exp_mode == "trivial" and idx not in collected:
                    collected[idx] = {
                        "input_index": idx,
                        "box_id": str(inp["boxId"]).lower(),
                        "mode": "trivial",
                        "pubkeys_hex": [],
                        "proof_bytes_hex": "",
                        "proof_len": 0,
                        "signer_peer_id": "protocol-trivial",
                        "signer_bank_pubkey": "",
                    }
                if idx not in collected:
                    raise P2PError(f"missing Ergo Sigma proof for input {idx}", error_code="E_INCOMPLETE_PROOFS")
                got = collected[idx]
                if got["mode"] != exp_mode or [h.lower() for h in got["pubkeys_hex"]] != [h.lower() for h in exp_pks]:
                    raise InvalidSignatureError(f"input {idx} signer mode/pubkey mismatch")
            elif idx not in collected:
                raise P2PError(f"missing Ergo Sigma proof for input {idx}", error_code="E_INCOMPLETE_PROOFS")

        ordered_parts = [collected[i] for i in range(len(inputs))]
        signed_tx = {
            "id": tx_id,
            "inputs": [
                {
                    "boxId": str(inp["boxId"]),
                    "spendingProof": {
                        "proofBytes": str(collected[idx]["proof_bytes_hex"]),
                        "extension": dict(inp.get("extension") or {}),
                    },
                }
                for idx, inp in enumerate(inputs)
            ],
            "dataInputs": list(unsigned_tx.get("dataInputs") or []),
            "outputs": list(unsigned_tx.get("outputs") or []),
        }

        # Step 4: Persist locally & broadcast V17_BATCH_FINALIZE to every sovereign peer
        self._save_v17_batch_session(
            session_id=sid,
            tx_id=tx_id,
            status="FINALIZED",
            initiator_pubkey=self.bank_pubkey33.hex(),
            input_count=len(ordered_parts),
            signed_inputs=ordered_parts,
            unsigned_tx=unsigned_tx,
            signed_tx=signed_tx,
        )
        finalize_payload = {
            "session_id": sid,
            "tx_id": tx_id,
            "signed_inputs_json": json.dumps(ordered_parts, sort_keys=True),
            "unsigned_tx_json": json.dumps(unsigned_tx, sort_keys=True),
            "signed_tx_json": json.dumps(signed_tx, sort_keys=True),
        }
        finalized_peers: list[str] = [self.peer_id]
        for card in peer_cards:
            _, fack, _ = self._send_outbound_rpc(
                card.bank_pubkey33,
                verb=EnvelopeVerb.V17_BATCH_FINALIZE,
                payload=finalize_payload,
                expect_inline_response=False,
            )
            if fack.payload.get("status") != "OK":
                raise P2PError(f"peer {card.peer_id} rejected V17_BATCH_FINALIZE: {fack.payload}", error_code="E_FINALIZE_REJECTED")
            finalized_peers.append(card.peer_id)

        return {
            "ok": True,
            "schema": "valun-p2p-cbor-v17-batch-cosign/1",
            "central_coordinator_used": False,
            "session_id": sid,
            "tx_id": tx_id,
            "participants_finalized": finalized_peers,
            "verified_inputs_count": len(ordered_parts),
            "sigma_proof_summary": [
                {
                    "input_index": p["input_index"],
                    "box_id": p["box_id"],
                    "mode": p["mode"],
                    "proof_len_bytes": p["proof_len"],
                    "signer_peer_id": p["signer_peer_id"],
                    "verified": True,
                }
                for p in ordered_parts
            ],
            "signed_tx": signed_tx,
        }
