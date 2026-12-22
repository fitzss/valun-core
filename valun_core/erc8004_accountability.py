"""Valun ERC-8004 Accountability Adapter & Zero-RPC Proof Bundle Engine (`v1.2.0`).

Pure Python 3.12+ standard library + `valun_core` primitives ONLY (zero third-party imports;
hedged nonces everywhere via `valun_core.schnorr` / `zk_credit_bureau` / `surety_kernel`).

Eliminates open `ERC-8004` Sybil reputation spam without KYC by binding:
  1. Rerandomizable `149 B` Sidecar Slot 4 `BlindCreditCredential` (`zk_credit_bureau.py`) ->
     multi-show unlinkable `CreditPresentation` cryptographically bound to canonical CAIP-10
     `{namespace}:{chainId}:{identityRegistry}:{agentId}` + `requestHash` + `vaultNftId` + `warrantId`,
  2. Active Sidecar Slot 3 `X-Valun-Warranty` (`ValunBearerWarrant`, `210 B` / `280` Base64URL chars,
     `surety_kernel.py`) with 6 Ergo 6.0.8 predicate digests and `720`-block rolling blast-radius bounds,
  3. Reproducible Intel TDX hardware attestation (`valun-tee-attestation/3` / `valun-tee-bind/3`) +
     Schnorr-signed `PeerCard` (`bind_pq=1`, `1,216 B` `VALUNPQ1` `X25519 + ML-KEM-768` public key) +
     `valun-tee-state-receipt/2`,
  4. Zero-RPC Ergo Autolykos2 (`N = 2^26`, `k = 32`) KMZ `NiPoPoW` + Scorex `AVL+` `stateRoot` Vault proof,
into self-contained `#proof=v1z.<base64url>` hash-fragment URLs verified 100% offline in
both Python and `enclave/valun_proof_viewer.html`.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import struct
import time
from typing import Any
from urllib.parse import urlsplit
import zlib

from . import nipopow_builder as _nb
from . import surety_kernel as _surety
from . import zk_credit_bureau as _zk
from .cbor import (
    DEFAULT_MAX_JSON_DEPTH,
    JsonDepthError,
    blake2b256,
    check_json_depth,
    domain_hash_jcs_sha256,
    jcs_encode,
    sha256,
)
from .p2p import P2PError, PeerCard
from .pq_hybrid_envelope import COMPOSITE_PUBKEY_BYTES, split_composite_pubkey
from .schnorr import CryptoError, KeyPair, schnorr_sign, schnorr_verify, validate_pubkey
from .three_vendor_dkg import b64url_decode as _dkg_b64url_decode
from .three_vendor_dkg import b64url_encode as _dkg_b64url_encode

# ---------------------------------------------------------------------------
# 1. Normative Schemas, Trust Identifiers, Byte Ceilings & Slot 3 Predicates
# ---------------------------------------------------------------------------

ERC8004_REGISTRATION_TYPE = "https://eips.ethereum.org/EIPS/eip-8004#registration-v1"
SUPPORTED_TRUST_MODELS: tuple[str, ...] = (
    "valun-zk-credit-slot4",
    "valun-tee-surety-slot3",
    "tee-attestation",
)

ACCOUNTABILITY_SCHEMA = "valun-erc8004-accountability/1"
PROOF_BUNDLE_SCHEMA = "valun-erc8004-proof-bundle/1"
VALIDATION_RESPONSE_SCHEMA = "valun-erc8004-validation-response/1"
SLOT4_PRESENTATION_SCHEMA = "valun-slot4-zk-presentation/1"
WARRANTY_DESCRIPTOR_SCHEMA = "valun-slot3-warranty-descriptor/1"

EVIDENCE_BUNDLE_TAG = "valun/erc8004/evidence-bundle/1"
ACCOUNTABILITY_SIG_DOMAIN = b"valun/erc8004/accountability-sig/1\x00"
PROOF_VIEWER_RELATIVE_PATH = "enclave/valun_proof_viewer.html"

TEE_EXPECTED_ISSUER = "https://confidentialcomputing.googleapis.com"
TEE_DEFAULT_AUDIENCE = "https://enclave.valun.tech"
TEE_DEFAULT_HWMODEL = "GCP_INTEL_TDX"
TEE_EXPECTED_SWNAME = "CONFIDENTIAL_SPACE"
TEE_EXPECTED_DBGSTAT = "disabled-since-boot"
TEE_ATTESTATION_SCHEMA_V3 = "valun-tee-attestation/3"
STATE_RECEIPT_SCHEMA_V2 = "valun-tee-state-receipt/2"

BLIND_CREDENTIAL_BYTES = 149
MAX_PROOF_FRAGMENT_CHARS = 98_304
MAX_PROOF_BUNDLE_BYTES = 131_072
DEFAULT_MAX_TARGET_NBITS_HEX = "20200000"  # target = 2^253 (difficulty >= 8; rejects 0x207fffff)

# Canonical Ergo 6.0.8 compiled Sidecar Slot 3 predicate ErgoTree BLAKE2b-256 digests
SLOT3_PREDICATE_HASHES: dict[str, str] = {
    "pred_agent_mandate_breach.es": "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4",
    "pred_btc_l2_equivocation.es": "6294945c293244ec36312bdb3f6eb35ceaee4fddf1f3e9879386aa2f7a0ca179",
    "pred_btc_non_delivery.es": "b89b162b57e9380c78d6e03b8c9501bf5272f491b138d8325f5d94db3ad333dc",
    "pred_l2_equivocation.es": "0eb9509ea440217f5c84521a3b889bec43b5adbfa36224f290885bcb955d66c8",
    "pred_unpaid_bill.es": "924c7c20d5812b7f19cc4c1a797333ffc50f83aa91c3882847de978788045fee",
    "pred_zktls_attested_breach.es": "6d15b0ba6b7bf6616ffc15877dad2a86273162c1413ca7a214dbf8f299708a8f",
}

_SHA256_PKCS1_DER = bytes.fromhex("3031300d060960864801650304020105000420")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX32_0X_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_AGENT_REGISTRY_RE = re.compile(r"^([a-z0-9-]{3,8}):([1-9][0-9]{0,15}):(0x[0-9a-fA-F]{40})$")


class Erc8004AccountabilityError(ValueError):
    """Fail-closed verification or encoding error carrying a deterministic `.code`."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _fail(code: str, message: str) -> None:
    raise Erc8004AccountabilityError(code, message)


# ---------------------------------------------------------------------------
# 2. Strict Base64URL, JSON Duplicate-Key Guard & CAIP-10 Subject Helpers
# ---------------------------------------------------------------------------


def _b64url_encode(data: bytes) -> str:
    return _dkg_b64url_encode(data).decode("ascii")


def _b64url_decode_strict(token: str, *, err_code: str = "E_FRAGMENT_FORMAT") -> bytes:
    try:
        return _dkg_b64url_decode(token)
    except ValueError as exc:
        _fail(err_code, str(exc))


def _parse_json_no_dup_keys(
    raw_bytes: bytes,
    *,
    err_code: str = "E_JSON_FORMAT",
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> dict[str, Any]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        _fail(err_code, f"Invalid UTF-8 in JSON payload: {exc}")
    try:
        check_json_depth(text, max_depth=max_depth)
    except JsonDepthError as exc:
        _fail("E_JSON_DEPTH", str(exc))

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                _fail("E_DUPLICATE_JSON_KEY", f"Duplicate JSON object member {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        _fail(err_code, f"Non-standard JSON constant {token!r} forbidden")

    try:
        parsed = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_reject_constant)
    except Erc8004AccountabilityError:
        raise
    except (ValueError, RecursionError) as exc:
        _fail(err_code, f"Malformed JSON syntax: {exc}")
    if not isinstance(parsed, dict):
        _fail(err_code, "Top-level JSON value must be an object")
    return parsed


def _require_hex_bytes(
    val: Any,
    expected_len: int | None = None,
    *,
    err_code: str = "E_HEX_FORMAT",
    label: str = "hex",
) -> bytes:
    if not isinstance(val, str) or not val or not _HEX_RE.fullmatch(val):
        _fail(err_code, f"Invalid hexadecimal string for {label}")
    if expected_len is not None and len(val) != expected_len * 2:
        _fail(err_code, f"{label} expected {expected_len} bytes, got {len(val) // 2}")
    return bytes.fromhex(val)


def _require_safe_int(
    val: Any,
    lo: int,
    hi: int,
    *,
    err_code: str = "E_SCHEMA",
    label: str = "integer",
) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
        _fail(err_code, f"{label} must be an integer in [{lo}, {hi}]")
    return val


def parse_agent_registry(agent_registry: str) -> tuple[str, str, str]:
    """Validate ERC-8004 `agentRegistry` (`{namespace}:{chainId}:{0xIdentityRegistry}`)."""
    if not isinstance(agent_registry, str):
        _fail("E_AGENT_REGISTRY", "agentRegistry must be a string")
    m = _AGENT_REGISTRY_RE.fullmatch(agent_registry.strip())
    if not m:
        _fail(
            "E_AGENT_REGISTRY",
            "agentRegistry must match '{namespace}:{chainId}:{0x40HexAddress}' (e.g. eip155:8453:0x...)",
        )
    ns, chain_id, addr = m.group(1), m.group(2), m.group(3).lower()
    if ns != "eip155":
        _fail("E_AGENT_REGISTRY", f"Unsupported ERC-8004 namespace {ns!r} (expected 'eip155')")
    if addr == "0x" + ("0" * 40):
        _fail("E_AGENT_REGISTRY", "identityRegistry address cannot be the zero address")
    return ns, chain_id, addr


def canonical_agent_registry(agent_registry: str) -> str:
    ns, chain_id, addr = parse_agent_registry(agent_registry)
    return f"{ns}:{chain_id}:{addr}"


def canonical_caip10_agent_subject(agent_registry: str, agent_id: int) -> str:
    """Return canonical lowercase `{namespace}:{chainId}:{identityRegistry}:{agentId}` binding key."""
    reg = canonical_agent_registry(agent_registry)
    aid = _require_safe_int(
        agent_id,
        0,
        (1 << 53) - 1,
        err_code="E_AGENT_ID",
        label="agentId",
    )
    return f"{reg}:{aid}"


def normalize_evm_address(address: str, *, label: str = "validatorAddress") -> str:
    if not isinstance(address, str) or not _EVM_ADDR_RE.fullmatch(address):
        _fail("E_EVM_ADDRESS", f"{label} must be a 20-byte 0x-prefixed hex address")
    if address.lower() == "0x" + ("0" * 40):
        _fail("E_EVM_ADDRESS", f"{label} cannot be the zero address")
    return address


def normalize_bytes32_0x(val: str, *, label: str = "requestHash") -> str:
    if not isinstance(val, str) or not _HEX32_0X_RE.fullmatch(val):
        _fail("E_BYTES32", f"{label} must be a 32-byte 0x-prefixed hex digest")
    return val.lower()


def compute_erc8004_verifier_context(
    *,
    agent_registry: str,
    agent_id: int,
    request_hash: str,
    vault_nft_id_hex: str,
    warrant_id_hex: str,
    peer_pubkey_hex: str,
) -> bytes:
    """Bind Slot 4 Fiat-Shamir `verifier_context` inextricably to `(agentRegistry:agentId, requestHash, vault, warrant, enclave)`."""
    subject = canonical_caip10_agent_subject(agent_registry, agent_id)
    req_h = normalize_bytes32_0x(request_hash, label="requestHash")
    vnft = _require_hex_bytes(vault_nft_id_hex, 32, err_code="E_WARRANTY", label="vaultNftIdHex").hex()
    wid = _require_hex_bytes(warrant_id_hex, 32, err_code="E_WARRANTY", label="warrantIdHex").hex()
    pk = _require_hex_bytes(peer_pubkey_hex, 33, err_code="E_PUBKEY", label="peerPubkeyHex")
    try:
        validate_pubkey(pk)
    except CryptoError as exc:
        _fail("E_PUBKEY", f"Invalid secp256k1 peerPubkeyHex: {exc}")
    preimage = (
        b"valun/erc8004/slot4-bind/1:"
        + subject.encode("ascii")
        + b":"
        + req_h.encode("ascii")
        + b":"
        + vnft.encode("ascii")
        + b":"
        + wid.encode("ascii")
        + b":"
        + pk.hex().encode("ascii")
    )
    return b"valun/erc8004/vc/1:" + blake2b256(preimage).hex().encode("ascii")


# ---------------------------------------------------------------------------
# 3. `149 B` BlindCreditCredential Codec & Binary Scorex `BatchAVLProver` Verifier
# ---------------------------------------------------------------------------


def encode_blind_credential_149b(credential: _zk.BlindCreditCredential) -> bytes:
    """Serialize a holder's private Slot 4 `BlindCreditCredential` to its exact `149 B` binary form."""
    raw = credential.to_bytes()
    if len(raw) != BLIND_CREDENTIAL_BYTES:
        _fail("E_CREDENTIAL_FORMAT", f"Expected {BLIND_CREDENTIAL_BYTES} B credential, got {len(raw)} B")
    return raw


def decode_blind_credential_149b(raw: bytes) -> _zk.BlindCreditCredential:
    """Strictly validate and deserialize a `149 B` `BlindCreditCredential`."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != BLIND_CREDENTIAL_BYTES:
        _fail("E_CREDENTIAL_FORMAT", f"BlindCreditCredential must be {BLIND_CREDENTIAL_BYTES} bytes")
    buf = bytes(raw)
    tier, clean_cnt, bmp, expiry_h, cohort_idx = struct.unpack(">BIQIH", buf[:19])
    beta_blind = int.from_bytes(buf[19:51], "big")
    if not (1 <= beta_blind < _zk.N):
        _fail("E_CREDENTIAL_FORMAT", "beta_blind scalar out of secp256k1 range")
    b_leaf = buf[51:84]
    try:
        _zk.decode_point(b_leaf)
    except _zk.CreditCryptoError as exc:
        _fail("E_CREDENTIAL_FORMAT", f"Invalid b_leaf point in 149 B credential: {exc}")
    sig65 = buf[84:149]
    try:
        _zk.decode_point(sig65[:33])
    except _zk.CreditCryptoError as exc:
        _fail("E_CREDENTIAL_FORMAT", f"Invalid FROST R point in 149 B credential: {exc}")
    return _zk.BlindCreditCredential(
        tier_bucket=tier,
        clean_settlement_count=clean_cnt,
        default_epoch_bitmap=bmp,
        expiry_height=expiry_h,
        beta_blind=beta_blind,
        b_leaf_bytes=b_leaf,
        cohort_index=cohort_idx,
        frost_signature65=sig65,
    )


def verify_scorex_avl_lookup_proof_bytes(
    avl_root_digest33: bytes,
    query_key32: bytes,
    proof_bytes: bytes,
    *,
    value_length_opt: int | None = None,
) -> tuple[bool, bytes | None]:
    """Verify binary Scorex `BatchAVLProver` `SerializedAdProof` against 33-byte `ADDigest` (`root32 || height1`).

    Matches Ergo 6.0.8 `tree.get(key, proof)` byte-for-byte without requiring an in-memory `ScorexAvlTree`.
    """
    if len(avl_root_digest33) != 33 or len(query_key32) != 32:
        _fail("E_SLOT4_AVL_PROOF_INVALID", "Scorex AVL+ verification requires 33B root digest and 32B query key")
    if not isinstance(proof_bytes, (bytes, bytearray)) or len(proof_bytes) < 2:
        _fail("E_SLOT4_AVL_PROOF_INVALID", "Truncated Scorex AVL+ binary lookup proof")

    expected_root32 = avl_root_digest33[:32]
    expected_height = avl_root_digest33[32]
    buf = bytes(proof_bytes)
    pos = 0
    n = len(buf)
    stack: list[dict[str, Any]] = []
    prev_leaf_avail = False
    prev_next_key = b""

    while pos < n:
        tag = buf[pos]
        pos += 1
        if tag == 4:  # _END_PACK
            break
        if tag == 3:  # _LABEL_PACK
            if pos + 32 > n:
                _fail("E_SLOT4_AVL_PROOF_INVALID", "Truncated 32-byte label stub in AVL+ proof")
            lbl = buf[pos : pos + 32]
            pos += 32
            stack.append({"kind": "label", "label": lbl})
            prev_leaf_avail = False
        elif tag == 2:  # _LEAF_PACK
            if not prev_leaf_avail:
                if pos + 32 > n:
                    _fail("E_SLOT4_AVL_PROOF_INVALID", "Truncated leaf key in AVL+ proof")
                key = buf[pos : pos + 32]
                pos += 32
            else:
                key = prev_next_key
            if pos + 32 > n:
                _fail("E_SLOT4_AVL_PROOF_INVALID", "Truncated leaf next_key in AVL+ proof")
            next_key = buf[pos : pos + 32]
            pos += 32
            if not (key < next_key):
                _fail("E_SLOT4_AVL_PROOF_INVALID", "AVL+ leaf violates strict key < next_key invariant")
            if value_length_opt is None:
                if pos + 4 > n:
                    _fail("E_SLOT4_AVL_PROOF_INVALID", "Truncated 4-byte value length in AVL+ leaf")
                vlen = int.from_bytes(buf[pos : pos + 4], "big")
                pos += 4
                if vlen > n - pos:
                    _fail("E_SLOT4_AVL_PROOF_INVALID", "Truncated variable-length value in AVL+ leaf")
            else:
                vlen = value_length_opt
                if pos + vlen > n:
                    _fail("E_SLOT4_AVL_PROOF_INVALID", "Truncated fixed-length value in AVL+ leaf")
            val = buf[pos : pos + vlen]
            pos += vlen
            lbl = blake2b256(b"\x00" + key + val + next_key)
            stack.append({"kind": "leaf", "key": key, "next_key": next_key, "value": val, "label": lbl})
            prev_next_key = next_key
            prev_leaf_avail = True
        elif tag in (0, 1, 0xFF):
            if len(stack) < 2:
                _fail("E_SLOT4_AVL_PROOF_INVALID", "AVL+ internal balance byte underflowed node stack")
            right = stack.pop()
            left = stack.pop()
            lbl = blake2b256(b"\x01" + bytes([tag]) + left["label"] + right["label"])
            stack.append({"kind": "internal", "left": left, "right": right, "balance": tag, "label": lbl})
        else:
            _fail("E_SLOT4_AVL_PROOF_INVALID", f"Illegal Scorex AVL+ proof tag 0x{tag:02x}")
    else:
        _fail("E_SLOT4_AVL_PROOF_INVALID", "Missing end-of-tree marker (0x04) in Scorex AVL+ proof")

    if len(stack) != 1:
        _fail("E_SLOT4_AVL_PROOF_INVALID", f"Malformed Scorex AVL+ tree stack depth {len(stack)}")
    root_node = stack[0]
    if not hmac.compare_digest(root_node["label"], expected_root32):
        _fail("E_SLOT4_AVL_PROOF_INVALID", "Reconstructed Scorex AVL+ root digest does not match committed root")

    directions = buf[pos:]
    cur = root_node
    bit_idx = 0
    max_depth = expected_height * 2 + 2
    while cur["kind"] == "internal":
        if bit_idx > max_depth:
            _fail("E_SLOT4_AVL_PROOF_INVALID", "AVL+ lookup path exceeded maximum balanced height")
        byte_idx = bit_idx >> 3
        if byte_idx >= len(directions):
            _fail("E_SLOT4_AVL_PROOF_INVALID", "Truncated direction bits in Scorex AVL+ proof")
        went_left = ((directions[byte_idx] >> (bit_idx & 7)) & 1) == 1
        bit_idx += 1
        cur = cur["left"] if went_left else cur["right"]

    if expected_height == 0 and bit_idx != 0:
        _fail("E_SLOT4_AVL_PROOF_INVALID", "Height-0 Scorex AVL+ tree cannot consume direction bits")
    expected_dir_bytes = (bit_idx + 7) >> 3
    if len(directions) != expected_dir_bytes:
        _fail("E_SLOT4_AVL_PROOF_INVALID", "Trailing garbage bytes after Scorex AVL+ direction stream")
    if cur["kind"] != "leaf":
        _fail("E_SLOT4_AVL_PROOF_INVALID", "Scorex AVL+ direction walk terminated at pruned label stub")

    leaf_key: bytes = cur["key"]
    leaf_next: bytes = cur["next_key"]
    if leaf_key == query_key32:
        return True, cur["value"]
    if leaf_key < query_key32 < leaf_next:
        return False, None
    _fail("E_SLOT4_AVL_PROOF_INVALID", "Reached AVL+ leaf interval does not cover query key")
    raise AssertionError("unreachable")


# ---------------------------------------------------------------------------
# 4. Slot 4 JSON Serialization & Standalone Cryptographic Verifier
# ---------------------------------------------------------------------------


def serialize_slot4_presentation(
    presentation: _zk.CreditPresentation,
    cohort: _zk.EpochCohortRing,
    bureau_pubkey33: bytes,
) -> dict[str, Any]:
    """Serialize a rerandomized Slot 4 `CreditPresentation` + `EpochCohortRing` into deterministic JSON."""
    escrow_dict: dict[str, Any] | None = None
    if presentation.slash_escrow is not None:
        esc = presentation.slash_escrow
        escrow_dict = {
            "c1Hex": esc.c1_bytes.hex(),
            "c2Hex": esc.c2_bytes.hex(),
            "f1Hex": esc.f1_bytes.hex(),
            "f2Hex": esc.f2_bytes.hex(),
            "dhtC1": {"eHex": f"{esc.dht_c1.e:064x}", "zHex": f"{esc.dht_c1.z:064x}"},
            "dhtC2": {"eHex": f"{esc.dht_c2.e:064x}", "zHex": f"{esc.dht_c2.z:064x}"},
            "dhtElgamal": {"eHex": f"{esc.dht_elgamal.e:064x}", "zHex": f"{esc.dht_elgamal.z:064x}"},
        }

    return {
        "schema": SLOT4_PRESENTATION_SCHEMA,
        "sourceCredentialBytes": BLIND_CREDENTIAL_BYTES,
        "bureauPubkeyHex": bureau_pubkey33.hex(),
        "claimedTierBucket": int(presentation.claimed_tier_bucket),
        "underwritingFeeBps": int(_zk.TIER_UNDERWRITING_FEE_BPS[presentation.claimed_tier_bucket]),
        "provenMinCleanCycles": int(presentation.proven_min_clean_cycles),
        "expiryHeight": int(presentation.expiry_height),
        "verifierContextHex": presentation.verifier_context.hex(),
        "points": {
            "cCredHex": presentation.c_cred_bytes.hex(),
            "cCountHex": presentation.c_count_bytes.hex(),
            "cBmpHex": presentation.c_bmp_bytes.hex(),
            "dPrimeHex": presentation.d_prime_bytes.hex(),
            "uHex": presentation.u_bytes.hex(),
            "vHex": presentation.v_bytes.hex(),
            "eHex": presentation.e_bytes.hex(),
            "deltaHex": presentation.delta_bytes.hex(),
            "jCtxHex": presentation.j_ctx_bytes.hex(),
            "wCtxHex": presentation.w_ctx_bytes.hex(),
        },
        "proofs": {
            "cohortRingProof": {
                "challengesHex": [f"{c:064x}" for c in presentation.cohort_ring_proof.challenges],
                "responsesHex": [f"{r:064x}" for r in presentation.cohort_ring_proof.responses],
            },
            "countRangeProof": {
                "bitCommitmentsHex": [b.hex() for b in presentation.count_range_proof.bit_commitments],
                "bitOrProofs": [
                    {
                        "challengesHex": [f"{c:064x}" for c in or_p.challenges],
                        "responsesHex": [f"{r:064x}" for r in or_p.responses],
                    }
                    for or_p in presentation.count_range_proof.bit_or_proofs
                ],
            },
            "zeroBitmapProof": {
                "eHex": f"{presentation.zero_bitmap_proof.e:064x}",
                "zHex": f"{presentation.zero_bitmap_proof.z:064x}",
            },
            "skOwnershipDht": {
                "eHex": f"{presentation.sk_ownership_dht.e:064x}",
                "zHex": f"{presentation.sk_ownership_dht.z:064x}",
            },
            "linkageDht": {
                "eHex": f"{presentation.linkage_dht.e:064x}",
                "zHex": f"{presentation.linkage_dht.z:064x}",
            },
            "bindingDeltaDlog": {
                "eHex": f"{presentation.binding_delta_dlog.e:064x}",
                "zHex": f"{presentation.binding_delta_dlog.z:064x}",
            },
        },
        "cohortRing": {
            "tierBucket": int(cohort.tier_bucket),
            "minCleanCycles": int(cohort.min_clean_cycles),
            "expiryHeight": int(cohort.expiry_height),
            "leafCommitmentsHex": [b.hex() for b in cohort.leaf_commitments],
            "negLeafCommitmentsHex": [nb.hex() for nb in cohort.neg_leaf_commitments],
            "frostCohortSig65Hex": cohort.frost_cohort_sig65.hex(),
        },
        "slashRevocation": {
            "avlRootDigest33Hex": presentation.avl_root_digest33.hex(),
            "activeSlashCount": len(presentation.slash_exclusions),
            "emptySentinelAvlProofHex": presentation.empty_sentinel_avl_proof.hex(),
            "slashExclusions": [
                {
                    "slashIndex": int(ex.slash_index),
                    "qSlashHex": ex.q_slash_bytes.hex(),
                    "wSlashHex": ex.w_slash_bytes.hex(),
                    "avlLookupProofHex": ex.avl_lookup_proof.hex(),
                    "dhtProof": {
                        "eHex": f"{ex.dht_proof.e:064x}",
                        "zHex": f"{ex.dht_proof.z:064x}",
                    },
                }
                for ex in presentation.slash_exclusions
            ],
            "slashEscrow": escrow_dict,
        },
    }


def _parse_scalar256(hex_str: Any, label: str) -> int:
    raw = _require_hex_bytes(hex_str, 32, err_code="E_SLOT4_PROOF_INVALID", label=label)
    val = int.from_bytes(raw, "big")
    if not (0 <= val < _zk.N):
        _fail("E_SLOT4_PROOF_INVALID", f"{label} scalar >= secp256k1 order N")
    return val


def _parse_cds94(obj: Any, label: str) -> _zk.CDS94RingOrProof:
    if not isinstance(obj, dict):
        _fail("E_SLOT4_PROOF_INVALID", f"{label} must be an object")
    chals = obj.get("challengesHex")
    resps = obj.get("responsesHex")
    if not isinstance(chals, list) or not isinstance(resps, list) or not chals or len(chals) != len(resps) or len(chals) > 256:
        _fail("E_SLOT4_PROOF_INVALID", f"{label} invalid challenges/responses ring vector")
    return _zk.CDS94RingOrProof(
        challenges=tuple(_parse_scalar256(x, f"{label}.e") for x in chals),
        responses=tuple(_parse_scalar256(x, f"{label}.z") for x in resps),
    )


def deserialize_slot4_presentation(
    slot4_obj: dict[str, Any],
) -> tuple[_zk.CreditPresentation, _zk.EpochCohortRing, bytes]:
    """Parse and structurally validate `slot4BlindCredit` JSON back into typed Slot 4 objects."""
    if not isinstance(slot4_obj, dict) or slot4_obj.get("schema") != SLOT4_PRESENTATION_SCHEMA:
        _fail("E_SLOT4_SCHEMA", "Unexpected slot4BlindCredit schema")
    if slot4_obj.get("sourceCredentialBytes") != BLIND_CREDENTIAL_BYTES:
        _fail("E_SLOT4_SCHEMA", f"sourceCredentialBytes must equal {BLIND_CREDENTIAL_BYTES}")

    bureau_pk = _require_hex_bytes(slot4_obj.get("bureauPubkeyHex"), 33, err_code="E_SLOT4_SCHEMA", label="bureauPubkeyHex")
    tier = _require_safe_int(slot4_obj.get("claimedTierBucket"), 1, 3, err_code="E_SLOT4_POLICY", label="claimedTierBucket")
    proven_cycles = _require_safe_int(slot4_obj.get("provenMinCleanCycles"), 0, 1_000_000, err_code="E_SLOT4_POLICY", label="provenMinCleanCycles")
    expiry_h = _require_safe_int(slot4_obj.get("expiryHeight"), 1, (1 << 31) - 1, err_code="E_SLOT4_POLICY", label="expiryHeight")
    vc_bytes = _require_hex_bytes(slot4_obj.get("verifierContextHex"), None, err_code="E_SLOT4_SCHEMA", label="verifierContextHex")

    pts = slot4_obj.get("points")
    prfs = slot4_obj.get("proofs")
    coh_obj = slot4_obj.get("cohortRing")
    rev_obj = slot4_obj.get("slashRevocation")
    if not all(isinstance(x, dict) for x in (pts, prfs, coh_obj, rev_obj)):
        _fail("E_SLOT4_SCHEMA", "Missing points, proofs, cohortRing, or slashRevocation object")
    assert isinstance(pts, dict) and isinstance(prfs, dict) and isinstance(coh_obj, dict) and isinstance(rev_obj, dict)

    def _pt33(name: str) -> bytes:
        b = _require_hex_bytes(pts.get(name), 33, err_code="E_SLOT4_PROOF_INVALID", label=f"points.{name}")
        try:
            _zk.decode_point(b)
        except _zk.CreditCryptoError as exc:
            _fail("E_SLOT4_PROOF_INVALID", f"Invalid secp256k1 point points.{name}: {exc}")
        return b

    range_obj = prfs.get("countRangeProof")
    if not isinstance(range_obj, dict):
        _fail("E_SLOT4_PROOF_INVALID", "Missing countRangeProof")
    bit_commits_raw = range_obj.get("bitCommitmentsHex")
    bit_ors_raw = range_obj.get("bitOrProofs")
    if not isinstance(bit_commits_raw, list) or not isinstance(bit_ors_raw, list) or len(bit_commits_raw) != 8 or len(bit_ors_raw) != 8:
        _fail("E_SLOT4_PROOF_INVALID", "countRangeProof requires 8 bit commitments and 8 OR proofs")
    bit_commits = tuple(
        _require_hex_bytes(bc, 33, err_code="E_SLOT4_PROOF_INVALID", label="bitCommitment")
        for bc in bit_commits_raw
    )
    bit_ors = tuple(_parse_cds94(op, f"bitOrProof[{idx}]") for idx, op in enumerate(bit_ors_raw))

    def _dlog(name: str) -> _zk.SchnorrDlogProof:
        obj = prfs.get(name)
        if not isinstance(obj, dict):
            _fail("E_SLOT4_PROOF_INVALID", f"Missing {name}")
        return _zk.SchnorrDlogProof(
            e=_parse_scalar256(obj.get("eHex"), f"{name}.e"),
            z=_parse_scalar256(obj.get("zHex"), f"{name}.z"),
        )

    def _dht(obj: Any, name: str) -> _zk.ChaumPedersenDHTProof:
        if not isinstance(obj, dict):
            _fail("E_SLOT4_PROOF_INVALID", f"Missing {name}")
        return _zk.ChaumPedersenDHTProof(
            e=_parse_scalar256(obj.get("eHex"), f"{name}.e"),
            z=_parse_scalar256(obj.get("zHex"), f"{name}.z"),
        )

    leaves_raw = coh_obj.get("leafCommitmentsHex")
    neg_leaves_raw = coh_obj.get("negLeafCommitmentsHex")
    if not isinstance(leaves_raw, list) or not isinstance(neg_leaves_raw, list) or not leaves_raw or len(leaves_raw) != len(neg_leaves_raw) or len(leaves_raw) > 256:
        _fail("E_SLOT4_COHORT_SIG", "Invalid cohortRing leaf commitment vectors")
    cohort = _zk.EpochCohortRing(
        tier_bucket=_require_safe_int(coh_obj.get("tierBucket"), 1, 3, err_code="E_SLOT4_POLICY", label="cohort.tierBucket"),
        min_clean_cycles=_require_safe_int(coh_obj.get("minCleanCycles"), 0, 1_000_000, err_code="E_SLOT4_POLICY", label="cohort.minCleanCycles"),
        expiry_height=_require_safe_int(coh_obj.get("expiryHeight"), 1, (1 << 31) - 1, err_code="E_SLOT4_POLICY", label="cohort.expiryHeight"),
        leaf_commitments=tuple(_require_hex_bytes(x, 33, err_code="E_SLOT4_COHORT_SIG", label="leafCommitment") for x in leaves_raw),
        neg_leaf_commitments=tuple(_require_hex_bytes(x, 33, err_code="E_SLOT4_COHORT_SIG", label="negLeafCommitment") for x in neg_leaves_raw),
        frost_cohort_sig65=_require_hex_bytes(coh_obj.get("frostCohortSig65Hex"), 65, err_code="E_SLOT4_COHORT_SIG", label="frostCohortSig65Hex"),
    )

    avl_root33 = _require_hex_bytes(rev_obj.get("avlRootDigest33Hex"), 33, err_code="E_SLOT4_AVL_PROOF_INVALID", label="avlRootDigest33Hex")
    active_slashes = _require_safe_int(rev_obj.get("activeSlashCount"), 0, 4096, err_code="E_SLOT4_AVL_PROOF_INVALID", label="activeSlashCount")
    empty_probe = _require_hex_bytes(rev_obj.get("emptySentinelAvlProofHex"), None, err_code="E_SLOT4_AVL_PROOF_INVALID", label="emptySentinelAvlProofHex")
    ex_raw = rev_obj.get("slashExclusions")
    if not isinstance(ex_raw, list) or len(ex_raw) != active_slashes:
        _fail("E_SLOT4_AVL_PROOF_INVALID", "slashExclusions length mismatch against activeSlashCount")

    exclusions: list[_zk.SlashExclusionWitness] = []
    for idx, item in enumerate(ex_raw):
        if not isinstance(item, dict):
            _fail("E_SLOT4_AVL_PROOF_INVALID", "Malformed slashExclusion entry")
        s_idx = _require_safe_int(item.get("slashIndex"), 0, 4096, err_code="E_SLOT4_AVL_PROOF_INVALID", label="slashIndex")
        if s_idx != idx:
            _fail("E_SLOT4_AVL_PROOF_INVALID", "slashExclusions must be contiguous 0..activeSlashCount-1")
        exclusions.append(
            _zk.SlashExclusionWitness(
                slash_index=s_idx,
                q_slash_bytes=_require_hex_bytes(item.get("qSlashHex"), 33, err_code="E_SLOT4_AVL_PROOF_INVALID", label="qSlashHex"),
                w_slash_bytes=_require_hex_bytes(item.get("wSlashHex"), 33, err_code="E_SLOT4_AVL_PROOF_INVALID", label="wSlashHex"),
                avl_lookup_proof=_require_hex_bytes(item.get("avlLookupProofHex"), None, err_code="E_SLOT4_AVL_PROOF_INVALID", label="avlLookupProofHex"),
                dht_proof=_dht(item.get("dhtProof"), f"slashExclusion[{idx}].dhtProof"),
            )
        )

    esc_raw = rev_obj.get("slashEscrow")
    escrow_obj: _zk.VerifiableSlashEscrow | None = None
    if esc_raw is not None:
        if not isinstance(esc_raw, dict):
            _fail("E_SLOT4_PROOF_INVALID", "slashEscrow must be null or object")
        escrow_obj = _zk.VerifiableSlashEscrow(
            c1_bytes=_require_hex_bytes(esc_raw.get("c1Hex"), 33, err_code="E_SLOT4_PROOF_INVALID", label="escrow.c1"),
            c2_bytes=_require_hex_bytes(esc_raw.get("c2Hex"), 33, err_code="E_SLOT4_PROOF_INVALID", label="escrow.c2"),
            f1_bytes=_require_hex_bytes(esc_raw.get("f1Hex"), 33, err_code="E_SLOT4_PROOF_INVALID", label="escrow.f1"),
            f2_bytes=_require_hex_bytes(esc_raw.get("f2Hex"), 33, err_code="E_SLOT4_PROOF_INVALID", label="escrow.f2"),
            dht_c1=_dht(esc_raw.get("dhtC1"), "escrow.dhtC1"),
            dht_c2=_dht(esc_raw.get("dhtC2"), "escrow.dhtC2"),
            dht_elgamal=_dht(esc_raw.get("dhtElgamal"), "escrow.dhtElgamal"),
        )

    pres = _zk.CreditPresentation(
        claimed_tier_bucket=tier,
        proven_min_clean_cycles=proven_cycles,
        expiry_height=expiry_h,
        verifier_context=vc_bytes,
        c_cred_bytes=_pt33("cCredHex"),
        c_count_bytes=_pt33("cCountHex"),
        c_bmp_bytes=_pt33("cBmpHex"),
        d_prime_bytes=_pt33("dPrimeHex"),
        u_bytes=_pt33("uHex"),
        v_bytes=_pt33("vHex"),
        e_bytes=_pt33("eHex"),
        delta_bytes=_pt33("deltaHex"),
        j_ctx_bytes=_pt33("jCtxHex"),
        w_ctx_bytes=_pt33("wCtxHex"),
        cohort_ring_proof=_parse_cds94(prfs.get("cohortRingProof"), "cohortRingProof"),
        count_range_proof=_zk.PedersenExcessRange8Proof(
            bit_commitments=bit_commits,
            bit_or_proofs=bit_ors,
        ),
        zero_bitmap_proof=_dlog("zeroBitmapProof"),
        sk_ownership_dht=_dht(prfs.get("skOwnershipDht"), "skOwnershipDht"),
        linkage_dht=_dht(prfs.get("linkageDht"), "linkageDht"),
        binding_delta_dlog=_dlog("bindingDeltaDlog"),
        avl_root_digest33=avl_root33,
        empty_sentinel_avl_proof=empty_probe,
        slash_exclusions=tuple(exclusions),
        slash_escrow=escrow_obj,
    )
    return pres, cohort, bureau_pk


def verify_slot4_presentation_standalone(
    slot4_obj: dict[str, Any],
    *,
    expected_verifier_context: bytes,
    expected_bureau_pubkey_hex: str,
    current_height: int,
    required_max_tier: int = 1,
    required_min_clean_cycles: int = 12,
    expected_avl_root_digest33_hex: str | None = None,
    expected_active_slash_count: int | None = None,
    revocation_registry: _zk.SlashRevocationRegistry | None = None,
    y_slash_pubkey_hex: str | None = None,
) -> dict[str, Any]:
    """Verify a serialized Slot 4 ZK presentation + binary Scorex `AVL+` lookup proofs fail-closed."""
    pres, cohort, bureau_pk = deserialize_slot4_presentation(slot4_obj)
    pinned_bureau = _require_hex_bytes(
        expected_bureau_pubkey_hex, 33, err_code="E_POLICY_INVALID", label="expected_bureau_pubkey_hex"
    )
    if not hmac.compare_digest(bureau_pk, pinned_bureau):
        _fail("E_SLOT4_BUREAU_MISMATCH", "slot4BlindCredit bureauPubkeyHex diverges from pinned FROST Credit Bureau key")

    if not hmac.compare_digest(pres.verifier_context, expected_verifier_context):
        _fail("E_ERC8004_CONTEXT_MISMATCH", "Slot 4 ZK proof verifier_context does not match canonical ERC-8004 agentRegistry:agentId")

    try:
        if not _zk.verify_epoch_cohort(pinned_bureau, cohort):
            _fail("E_SLOT4_COHORT_SIG", "Invalid 2-of-3 FROST signature or negated leaf points on EpochCohortRing")
    except _zk.CreditCryptoError as exc:
        _fail("E_SLOT4_COHORT_SIG", f"Malformed EpochCohortRing curve point: {exc}")

    if pres.claimed_tier_bucket != cohort.tier_bucket or pres.expiry_height != cohort.expiry_height:
        _fail("E_SLOT4_POLICY", "Presentation (tier, expiry) diverges from authenticated cohortRing")
    if not (1 <= pres.claimed_tier_bucket <= required_max_tier):
        _fail("E_SLOT4_POLICY", f"Claimed tier {pres.claimed_tier_bucket} exceeds required_max_tier={required_max_tier}")
    if current_height > pres.expiry_height:
        _fail("E_SLOT4_EXPIRED", f"Slot 4 credential expired at height {pres.expiry_height} (current={current_height})")
    if cohort.min_clean_cycles < required_min_clean_cycles or pres.proven_min_clean_cycles < required_min_clean_cycles:
        _fail("E_SLOT4_POLICY", f"Proven clean settlement cycles below required {required_min_clean_cycles}")

    # Pin against live / policy Scorex AVL+ revocation root so pre-slash proofs fail closed after slash!
    pinned_root33: bytes | None = None
    pinned_slash_cnt: int | None = expected_active_slash_count
    if revocation_registry is not None:
        pinned_root33 = revocation_registry.root_digest33
        pinned_slash_cnt = revocation_registry.active_slash_count
    elif expected_avl_root_digest33_hex is not None:
        pinned_root33 = _require_hex_bytes(
            expected_avl_root_digest33_hex, 33, err_code="E_POLICY_INVALID", label="expected_avl_root_digest33_hex"
        )

    if pinned_root33 is not None and not hmac.compare_digest(pres.avl_root_digest33, pinned_root33):
        _fail("E_SLOT4_REVOKED_STALE_ROOT", "Slot 4 presentation Scorex AVL+ slash root is stale or forged vs active registry")
    if pinned_slash_cnt is not None and len(pres.slash_exclusions) != pinned_slash_cnt:
        _fail("E_SLOT4_REVOKED_STALE_ROOT", "Slot 4 presentation omitted active L1 slash exclusion witnesses")

    if len(pres.slash_exclusions) == 0:
        empty_root = bytes.fromhex(_zk.SCOREX_EMPTY_DIGEST_HEX)
        if not hmac.compare_digest(pres.avl_root_digest33, empty_root):
            _fail("E_SLOT4_AVL_PROOF_INVALID", "activeSlashCount == 0 requires canonical empty Scorex AVL+ root digest")

    # Verify empty/probe proof against committed 33B AVL+ root
    probe_key = blake2b256(pres.u_bytes)
    verify_scorex_avl_lookup_proof_bytes(pres.avl_root_digest33, probe_key, pres.empty_sentinel_avl_proof)

    # Verify algebraic cohort-folded attribute strip & V + Delta == E
    c_cred_pt = _zk.decode_point(pres.c_cred_bytes)
    c_count_pt = _zk.decode_point(pres.c_count_bytes)
    d_prime_pt = _zk.decode_point(pres.d_prime_bytes)
    u_pt = _zk.decode_point(pres.u_bytes)
    v_pt = _zk.decode_point(pres.v_bytes)
    e_pt = _zk.decode_point(pres.e_bytes)
    delta_pt = _zk.decode_point(pres.delta_bytes)
    j_ctx_pt = _zk.decode_point(pres.j_ctx_bytes)

    pub_attr_pt = _zk.decode_point(
        _zk.compute_cohort_attribute_point(cohort.tier_bucket, cohort.min_clean_cycles, cohort.expiry_height)
    )
    if _zk.point_add(d_prime_pt, pub_attr_pt) != c_cred_pt:
        _fail("E_SLOT4_PROOF_INVALID", "Cohort-folded attribute strip equation D' + cohAttr == C_cred failed")
    if _zk.point_add(v_pt, delta_pt) != e_pt:
        _fail("E_SLOT4_PROOF_INVALID", "Homomorphic revocation binding V + Delta == E failed")
    if pres.u_bytes == pres.j_ctx_bytes:
        _fail("E_SLOT4_PROOF_INVALID", "Degenerate dynamic DHT base J_ctx == U rejected")

    fs_ctx = (
        b"valun/v20/zk-credit/pres/1"
        + struct.pack(">BII", pres.claimed_tier_bucket, pres.proven_min_clean_cycles, pres.expiry_height)
        + expected_verifier_context
        + pres.c_cred_bytes
        + pres.c_count_bytes
        + pres.c_bmp_bytes
        + pres.u_bytes
        + pres.v_bytes
        + pres.e_bytes
    )

    ring_targets: list[bytes] = []
    for nb_b in cohort.neg_leaf_commitments:
        diff_pt = _zk.point_add(c_cred_pt, _zk.decode_point(nb_b))
        if diff_pt is None:
            _fail("E_SLOT4_PROOF_INVALID", "Zero ring difference point in CDS94 cohort ring")
        ring_targets.append(_zk.encode_point(diff_pt))

    if not _zk.verify_cds94_or(pres.cohort_ring_proof, ring_targets, fs_ctx + b"/ring"):
        _fail("E_SLOT4_PROOF_INVALID", "1-of-R CDS94 cohort ring proof failed verification")

    c_excess_pt = _zk.point_sub(c_count_pt, _zk.point_mul(pres.proven_min_clean_cycles, _zk.H_COUNT))
    if c_excess_pt is None or not _zk.verify_excess_range8(
        pres.count_range_proof, _zk.encode_point(c_excess_pt), fs_ctx + b"/range8"
    ):
        _fail("E_SLOT4_PROOF_INVALID", "8-bit Pedersen clean-settlement excess range proof failed")

    if not _zk.verify_dlog(pres.zero_bitmap_proof, pres.c_bmp_bytes, fs_ctx + b"/bmp0"):
        _fail("E_SLOT4_PROOF_INVALID", "Zero-slash trailing epoch bitmap Dlog proof failed")

    if not _zk.verify_dht_tuple(pres.sk_ownership_dht, u_pt, j_ctx_pt, pres.v_bytes, pres.w_ctx_bytes, fs_ctx + b"/sk_dht"):
        _fail("E_SLOT4_PROOF_INVALID", "sk_rep ownership Chaum-Pedersen DHTuple failed")

    if not _zk.verify_dht_tuple(pres.linkage_dht, _zk.H_REV, d_prime_pt, pres.u_bytes, pres.e_bytes, fs_ctx + b"/link_dht"):
        _fail("E_SLOT4_PROOF_INVALID", "Homomorphic linkage DHTuple(H_REV, D', U, E) failed")

    if not _zk.verify_dlog(pres.binding_delta_dlog, pres.delta_bytes, fs_ctx + b"/bind_delta"):
        _fail("E_SLOT4_PROOF_INVALID", "Delta binding Dlog proof failed")

    # Verify every active L1 slash exclusion against binary Scorex AVL+ proof + W_d != V + DHTuple
    for d_idx, ex in enumerate(pres.slash_exclusions):
        idx_key = _zk.compute_indexed_slash_key(d_idx)
        found, committed_val = verify_scorex_avl_lookup_proof_bytes(
            pres.avl_root_digest33, idx_key, ex.avl_lookup_proof
        )
        if not found or committed_val != ex.q_slash_bytes:
            _fail("E_SLOT4_AVL_PROOF_INVALID", f"Scorex AVL+ slash lookup mismatch at index {d_idx}")
        if hmac.compare_digest(ex.w_slash_bytes, pres.v_bytes):
            _fail("E_SLOT4_CREDENTIAL_SLASHED", f"Revoked credential detected: W_{d_idx} == V matches L1 slashed tag")
        q_slash_pt = _zk.decode_point(ex.q_slash_bytes)
        if not _zk.verify_dht_tuple(
            ex.dht_proof,
            _zk.H_REV,
            q_slash_pt,
            pres.u_bytes,
            ex.w_slash_bytes,
            fs_ctx + b"/slash/" + d_idx.to_bytes(4, "big"),
        ):
            _fail("E_SLOT4_PROOF_INVALID", f"Forged slash exclusion DHTuple at index {d_idx}")

    if y_slash_pubkey_hex is not None:
        y_slash_pk = _require_hex_bytes(y_slash_pubkey_hex, 33, err_code="E_POLICY_INVALID", label="y_slash_pubkey_hex")
        if pres.slash_escrow is None or not _zk.verify_slash_escrow(
            pres.slash_escrow, pres.u_bytes, pres.v_bytes, y_slash_pk, fs_ctx + b"/escrow"
        ):
            _fail("E_SLOT4_ESCROW_INVALID", "L1-gated VerifiableSlashEscrow failed verification")

    return {
        "ok": True,
        "tier_bucket": pres.claimed_tier_bucket,
        "fee_bps": _zk.TIER_UNDERWRITING_FEE_BPS[pres.claimed_tier_bucket],
        "proven_min_clean_cycles": pres.proven_min_clean_cycles,
        "expiry_height": pres.expiry_height,
        "cohort_anonymity_set": len(cohort.leaf_commitments),
        "avl_root_digest33_hex": pres.avl_root_digest33.hex(),
        "active_slash_exclusions_verified": len(pres.slash_exclusions),
    }


# ---------------------------------------------------------------------------
# 5. Pure-Stdlib Offline TEE JWT (`valun-tee-bind/3`) & Zero-RPC NiPoPoW Verifiers
# ---------------------------------------------------------------------------


def _verify_rs256_jwk_stdlib(signing_input: bytes, signature: bytes, jwk: dict[str, Any]) -> bool:
    if jwk.get("kty") != "RSA" or jwk.get("alg") not in (None, "RS256") or jwk.get("use") not in (None, "sig"):
        return False
    try:
        n_bytes = _b64url_decode_strict(str(jwk.get("n", "")), err_code="E_JWKS")
        e_bytes = _b64url_decode_strict(str(jwk.get("e", "")), err_code="E_JWKS")
    except Erc8004AccountabilityError:
        return False
    n_int = int.from_bytes(n_bytes, "big")
    e_int = int.from_bytes(e_bytes, "big")
    if n_int.bit_length() < 2048 or e_int < 3 or (e_int & 1) == 0:
        return False
    k_len = (n_int.bit_length() + 7) // 8
    if len(signature) != k_len:
        return False
    s_int = int.from_bytes(signature, "big")
    if s_int >= n_int:
        return False
    em = pow(s_int, e_int, n_int).to_bytes(k_len, "big")
    digest_info = _SHA256_PKCS1_DER + sha256(signing_input)
    if k_len < len(digest_info) + 11:
        return False
    expected = b"\x00\x01" + (b"\xff" * (k_len - len(digest_info) - 3)) + b"\x00" + digest_info
    return hmac.compare_digest(em, expected)


def compute_pq_hybrid_binding_hash_v3(
    caller_nonce_hex: str,
    peer_pubkey_hex: str,
    ephemeral_pubkey_hex: str,
    pq_hybrid_pubkey_hex: str,
) -> str:
    """Exact `valun-tee-bind/3` hardware attestation binding matching `verify_attestation_browser.js`."""
    nonce = _require_hex_bytes(caller_nonce_hex, None, err_code="E_BINDING_INPUT", label="caller_nonce_hex")
    if not (8 <= len(nonce) <= 64):
        _fail("E_BINDING_INPUT", "caller_nonce_hex must be 8..64 bytes")
    peer_pk = _require_hex_bytes(peer_pubkey_hex, 33, err_code="E_BINDING_INPUT", label="peer_pubkey_hex")
    eph_pk = _require_hex_bytes(ephemeral_pubkey_hex, 33, err_code="E_BINDING_INPUT", label="ephemeral_pubkey_hex")
    try:
        validate_pubkey(peer_pk)
        validate_pubkey(eph_pk)
    except CryptoError as exc:
        _fail("E_BINDING_INPUT", f"Invalid secp256k1 attestation key: {exc}")
    if hmac.compare_digest(peer_pk, eph_pk):
        _fail("E_BINDING_INPUT", "Ephemeral pubkey must differ from persistent peer pubkey")
    try:
        x_pk, mlkem_ek = split_composite_pubkey(pq_hybrid_pubkey_hex)
    except (ValueError, TypeError) as exc:
        _fail("E_BINDING_INPUT", f"Invalid 1,216 B VALUNPQ1 pq_hybrid_pubkey: {exc}")
    pq_bytes = x_pk + mlkem_ek
    preimage = b"valun-tee-bind/3:" + nonce + peer_pk + sha256(eph_pk) + sha256(pq_bytes)
    return sha256(preimage).hex()


def build_state_receipt_v2_message(receipt: dict[str, Any]) -> bytes:
    """Build canonical `valun-tee-state-receipt/2:{...}` bytes matching `verify_attestation_browser.js`."""
    if not isinstance(receipt, dict) or receipt.get("schema") != STATE_RECEIPT_SCHEMA_V2:
        _fail("E_STATE_RECEIPT", "Expected valun-tee-state-receipt/2 object")
    nonce = _require_hex_bytes(receipt.get("caller_nonce_hex"), None, err_code="E_STATE_RECEIPT", label="caller_nonce_hex")
    if not (8 <= len(nonce) <= 64):
        _fail("E_STATE_RECEIPT", "Invalid state_receipt caller_nonce_hex length")
    peer = _require_hex_bytes(receipt.get("peer_pubkey_hex"), 33, err_code="E_STATE_RECEIPT", label="peer_pubkey_hex")
    eph = _require_hex_bytes(receipt.get("ephemeral_pubkey_hex"), 33, err_code="E_STATE_RECEIPT", label="ephemeral_pubkey_hex")
    root = _require_hex_bytes(receipt.get("state_root_hex"), None, err_code="E_STATE_RECEIPT", label="state_root_hex")
    if len(root) not in (32, 33):
        _fail("E_STATE_RECEIPT", "state_root_hex must be 32 or 33 bytes")
    aud = receipt.get("audience")
    if not isinstance(aud, str) or not aud:
        _fail("E_STATE_RECEIPT", "Missing state_receipt audience")
    issued_at = _require_safe_int(receipt.get("issued_at"), 0, (1 << 53) - 1, err_code="E_STATE_RECEIPT", label="issued_at")
    l1_ok = receipt.get("l1_anchor_verified")
    if not isinstance(l1_ok, bool):
        _fail("E_STATE_RECEIPT", "l1_anchor_verified must be boolean")
    l1_bh = _require_hex_bytes(receipt.get("l1_anchor_block_hash"), 32, err_code="E_STATE_RECEIPT", label="l1_anchor_block_hash").hex()
    l1_nft = _require_hex_bytes(receipt.get("l1_vault_nft_id"), 32, err_code="E_STATE_RECEIPT", label="l1_vault_nft_id").hex()
    l1_r8 = _require_hex_bytes(receipt.get("l1_vault_r8_hex"), 32, err_code="E_STATE_RECEIPT", label="l1_vault_r8_hex").hex()
    l1_h = _require_safe_int(receipt.get("l1_anchor_height"), 0, 0xFFFFFFFF, err_code="E_STATE_RECEIPT", label="l1_anchor_height")
    canonical = {
        "audience": aud,
        "caller_nonce_hex": nonce.hex(),
        "ephemeral_pubkey_hex": eph.hex(),
        "issued_at": issued_at,
        "l1_anchor_block_hash": l1_bh,
        "l1_anchor_height": l1_h,
        "l1_anchor_verified": l1_ok,
        "l1_vault_nft_id": l1_nft,
        "l1_vault_r8_hex": l1_r8,
        "peer_pubkey_hex": peer.hex(),
        "schema": STATE_RECEIPT_SCHEMA_V2,
        "state_root_hex": root.hex(),
    }
    return b"valun-tee-state-receipt/2:" + jcs_encode(canonical)


def _verify_peercard_and_tee_offline(
    peer_card_json: dict[str, Any],
    tee_attestation: dict[str, Any],
    *,
    jwks: dict[str, Any],
    expected_image_digest: str,
    expected_audience: str = TEE_DEFAULT_AUDIENCE,
    expected_hwmodel: str = TEE_DEFAULT_HWMODEL,
    expected_bank_pubkey_hex: str | None = None,
    now_ts: int,
    clock_skew_sec: int = 60,
) -> dict[str, Any]:
    """Gate 2: Verify `PeerCard` Schnorr (`bind_pq=1`) + `VALUNPQ1` key + Confidential Space TDX JWT + `state_receipt/2`."""
    if not isinstance(peer_card_json, dict) or not isinstance(tee_attestation, dict):
        _fail("E_CARD", "peerCard and teeAttestation must be JSON objects")
    if not isinstance(expected_image_digest, str) or not _IMAGE_DIGEST_RE.fullmatch(expected_image_digest):
        _fail("E_EXPECTED_DIGEST", "expected_image_digest must match sha256:<64-lowercase-hex>")

    pq_hex = peer_card_json.get("pq_hybrid_pubkey")
    sig_hex = peer_card_json.get("signature_hex")
    cbor_hex = peer_card_json.get("card_cbor_hex")
    if not isinstance(pq_hex, str) or not pq_hex:
        _fail("E_PQ_DOWNGRADE", "PeerCard missing 1,216 B VALUNPQ1 pq_hybrid_pubkey (bind_pq=1 required)")
    if not isinstance(sig_hex, str) or len(sig_hex) != 130:
        _fail("E_CARD_SIGNATURE", "PeerCard missing 65-byte Schnorr signature_hex")
    if not isinstance(cbor_hex, str) or not cbor_hex:
        _fail("E_CARD_SIGNATURE", "PeerCard missing canonical card_cbor_hex")

    try:
        card = PeerCard(
            peer_id=str(peer_card_json.get("peer_id", "")),
            bank_pubkey33=str(peer_card_json.get("bank_pubkey", "")),
            endpoint_url=str(peer_card_json.get("endpoint_url", "")),
            capabilities=tuple(peer_card_json.get("capabilities") or ()),
            created_at=int(peer_card_json.get("created_at", -1)),
            signature65=_require_hex_bytes(sig_hex, 65, err_code="E_CARD_SIGNATURE", label="PeerCard.signature_hex"),
            pq_hybrid_pubkey=pq_hex,
        )
    except (P2PError, ValueError, TypeError) as exc:
        _fail("E_CARD_SIGNATURE", f"Invalid PeerCard fields or FIPS 203 PQ key: {exc}")

    # Enforce strict sorted unique capabilities in JSON just like verify_attestation_browser.js
    caps_list = peer_card_json.get("capabilities")
    if not isinstance(caps_list, list) or caps_list != list(card.capabilities):
        _fail("E_CARD_SIGNATURE", "PeerCard capabilities must be strictly sorted and unique")

    if card.to_cbor().hex() != cbor_hex.lower():
        _fail("E_CARD_SIGNATURE", "PeerCard card_cbor_hex diverges from signed JSON fields")
    if not card.verify():
        _fail("E_CARD_SIGNATURE", "PeerCard Schnorr signature verification failed")

    bank_pk_hex = card.bank_pubkey33.hex()
    if expected_bank_pubkey_hex is not None and bank_pk_hex != expected_bank_pubkey_hex.lower():
        _fail("E_PUBKEY", "PeerCard bank_pubkey does not match pinned bank pubkey")

    if tee_attestation.get("schema") != TEE_ATTESTATION_SCHEMA_V3 or tee_attestation.get("enclave_mode") is not True:
        _fail("E_PQ_DOWNGRADE", "Enclave attestation must be live valun-tee-attestation/3 (bind_pq=1)")
    att_peer = str(tee_attestation.get("peer_pubkey_hex", "")).lower()
    att_eph = str(tee_attestation.get("ephemeral_pubkey_hex", "")).lower()
    att_pq = str(tee_attestation.get("pq_hybrid_pubkey_hex", "")).lower()
    att_nonce = str(tee_attestation.get("caller_nonce_hex", "")).lower()
    if att_peer != bank_pk_hex:
        _fail("E_CARD", "PeerCard bank_pubkey diverges from attested peer_pubkey_hex")
    if att_pq != card.pq_hybrid_pubkey.hex():
        _fail("E_CARD", "PeerCard pq_hybrid_pubkey diverges from attested pq_hybrid_pubkey_hex")

    binding_hash = compute_pq_hybrid_binding_hash_v3(att_nonce, bank_pk_hex, att_eph, att_pq)

    token = tee_attestation.get("token")
    if not isinstance(token, str) or token.count(".") != 2:
        _fail("E_JWT", "Compact RS256 attestation JWT required")
    h_b64, p_b64, s_b64 = token.split(".")
    hdr = _parse_json_no_dup_keys(_b64url_decode_strict(h_b64, err_code="E_JWT"), err_code="E_JWT")
    claims = _parse_json_no_dup_keys(_b64url_decode_strict(p_b64, err_code="E_JWT"), err_code="E_JWT")
    if hdr.get("alg") != "RS256" or "crit" in hdr or "b64" in hdr:
        _fail("E_ALG", "Ordinary RS256 JWT header required")
    sig_bytes = _b64url_decode_strict(s_b64, err_code="E_JWT")
    kid = hdr.get("kid")
    if "kid" in hdr and (not isinstance(kid, str) or not kid):
        _fail("E_KID", "Invalid JWT kid")
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        _fail("E_JWKS", "Pinned trusted JWKS required for offline TEE verification")
    matches = [
        k
        for k in keys
        if isinstance(k, dict)
        and k.get("kty") == "RSA"
        and k.get("alg") in (None, "RS256")
        and k.get("use") in (None, "sig")
        and (kid is None or k.get("kid") == kid)
    ]
    if len(matches) != 1:
        _fail("E_KID", "No unique matching RSA signing key in pinned JWKS")
    if not _verify_rs256_jwk_stdlib(f"{h_b64}.{p_b64}".encode("ascii"), sig_bytes, matches[0]):
        _fail("E_SIGNATURE", "Invalid RS256 hardware attestation JWT signature")

    if claims.get("iss") != TEE_EXPECTED_ISSUER:
        _fail("E_ISSUER", "Unexpected Confidential Space JWT issuer")
    raw_aud = claims.get("aud")
    aud_list = raw_aud if isinstance(raw_aud, list) else [raw_aud]
    if expected_audience not in aud_list:
        _fail("E_AUDIENCE", "Unexpected Confidential Space JWT audience")

    iat = claims.get("iat")
    exp = claims.get("exp")
    if isinstance(iat, bool) or isinstance(exp, bool) or not isinstance(iat, int) or not isinstance(exp, int):
        _fail("E_TIME", "JWT iat/exp must be integer Unix timestamps")
    if exp <= iat:
        _fail("E_TIME", "JWT exp must follow iat")
    if exp <= now_ts - clock_skew_sec:
        _fail("E_EXPIRED", "Hardware attestation JWT expired")
    if iat > now_ts + clock_skew_sec:
        _fail("E_NOT_YET_VALID", "Hardware attestation JWT iat is in the future")
    if claims.get("hwmodel") != expected_hwmodel:
        _fail("E_HWMODEL", f"Unexpected hardware model {claims.get('hwmodel')!r}")
    if claims.get("swname") != TEE_EXPECTED_SWNAME:
        _fail("E_SWNAME", "CONFIDENTIAL_SPACE swname required")
    if claims.get("secboot") is not True:
        _fail("E_SECBOOT", "Hardware secboot === true required")
    if claims.get("dbgstat") != TEE_EXPECTED_DBGSTAT:
        _fail("E_DBGSTAT", "dbgstat === 'disabled-since-boot' required")
    submods = claims.get("submods")
    container = submods.get("container") if isinstance(submods, dict) else None
    img_digest = container.get("image_digest") if isinstance(container, dict) else None
    if img_digest != expected_image_digest:
        _fail("E_DIGEST", "Attested container image_digest mismatch against pinned release digest")
    eat_nonce = claims.get("eat_nonce")
    nonces = eat_nonce if isinstance(eat_nonce, list) else [eat_nonce]
    if binding_hash not in nonces:
        _fail("E_BINDING", "valun-tee-bind/3 hash missing from hardware JWT eat_nonce")

    sr = tee_attestation.get("state_receipt")
    if not isinstance(sr, dict):
        _fail("E_STATE_RECEIPT", "Signed valun-tee-state-receipt/2 required")
    sr_msg = build_state_receipt_v2_message(sr)
    sr_sig = _require_hex_bytes(sr.get("signature_hex"), 65, err_code="E_STATE_RECEIPT", label="state_receipt.signature_hex")
    eph_bytes = bytes.fromhex(att_eph)
    if (
        sr.get("caller_nonce_hex", "").lower() != att_nonce
        or sr.get("peer_pubkey_hex", "").lower() != bank_pk_hex
        or sr.get("ephemeral_pubkey_hex", "").lower() != att_eph
        or sr.get("audience") != expected_audience
        or sr.get("l1_anchor_verified") is not True
    ):
        _fail("E_STATE_RECEIPT", "state_receipt/2 binding or l1_anchor_verified mismatch")
    sr_iat = int(sr["issued_at"])
    if sr_iat > now_ts + clock_skew_sec or sr_iat < now_ts - 300 - clock_skew_sec:
        _fail("E_STATE_RECEIPT", "state_receipt/2 issued_at outside freshness window")
    if not schnorr_verify(sr_sig, sr_msg, eph_bytes):
        _fail("E_STATE_RECEIPT", "Invalid ephemeral Schnorr signature on state_receipt/2")

    return {
        "ok": True,
        "hwmodel": expected_hwmodel,
        "image_digest": expected_image_digest,
        "binding_formula": "valun-tee-bind/3",
        "binding_hash": binding_hash,
        "peer_pubkey_hex": bank_pk_hex,
        "ephemeral_pubkey_hex": att_eph,
        "pq_hybrid_pubkey_sha256": sha256(card.pq_hybrid_pubkey).hex(),
        "card_signature_verified": True,
        "state_receipt": sr,
    }


def _verify_nipopow_offline_stdlib(
    nipopow_bundle: dict[str, Any],
    pinned_policy: dict[str, Any],
    state_receipt: dict[str, Any],
    expected_bank_pubkey_hex: str,
) -> dict[str, Any]:
    """Gate 3: Pure-Python zero-RPC Ergo Autolykos2 (`N = 2^26`) NiPoPoW + Scorex `AVL+` `stateRoot` verifier.

    Mirrors `enclave/nipopow_verifier.mjs` (`verifyNipopowAndL1BootAnchor`) 1-to-1.
    """
    if not isinstance(nipopow_bundle, dict) or not isinstance(nipopow_bundle.get("proof"), dict):
        _fail("E_BUNDLE_FORMAT", "Malformed NiPoPoW proof bundle")
    if not isinstance(pinned_policy, dict):
        _fail("E_POLICY_REQUIRED", "Pinned client NiPoPoW policy required")

    allow_synthetic = pinned_policy.get("allow_synthetic_bundle") is True
    if not allow_synthetic and (
        nipopow_bundle.get("live_l1_chain_backed") is not True
        or nipopow_bundle.get("mode") == "synthetic_self_contained"
    ):
        _fail("E_SYNTHETIC_BUNDLE", "Synthetic / non-live-L1 NiPoPoW bundle rejected under production policy")

    proof = nipopow_bundle["proof"]
    prefix = proof.get("prefix")
    suffix = proof.get("suffix")
    interlinks = proof.get("interlink_proofs") or []
    if not isinstance(prefix, list) or not prefix or not isinstance(suffix, list) or not suffix or not isinstance(interlinks, list):
        _fail("E_PROOF_EMPTY", "NiPoPoW prefix and suffix must be non-empty arrays")

    genesis_id = _require_hex_bytes(pinned_policy.get("genesis_id"), 32, err_code="E_GENESIS_POLICY", label="genesis_id").hex()
    autolykos_n = _require_safe_int(pinned_policy.get("autolykos_n"), 1024, (1 << 53) - 1, err_code="E_POLICY_INVALID", label="autolykos_n")
    expected_tree_hash = _require_hex_bytes(
        pinned_policy.get("expected_ergo_tree_hash"), 32, err_code="E_POLICY_INVALID", label="expected_ergo_tree_hash"
    ).hex()
    m_param = _require_safe_int(pinned_policy.get("m", 6), 1, 1024, err_code="E_POLICY_INVALID", label="m")
    k_param = _require_safe_int(pinned_policy.get("k", 1), 1, 1024, err_code="E_POLICY_INVALID", label="k")
    min_confs = _require_safe_int(pinned_policy.get("min_confirmations", 2), 0, 100_000, err_code="E_POLICY_INVALID", label="min_confirmations")
    max_age = _require_safe_int(pinned_policy.get("max_anchor_age_blocks", 30), -1, 1_000_000, err_code="E_POLICY_INVALID", label="max_anchor_age_blocks")
    min_work = int(str(pinned_policy.get("min_cumulative_work", "1")))
    if len(suffix) < k_param:
        _fail("E_SUFFIX_TOO_SHORT", f"Suffix length {len(suffix)} < k={k_param}")

    max_target_nbits_hex = str(pinned_policy.get("max_target_nbits_hex") or DEFAULT_MAX_TARGET_NBITS_HEX)
    max_target = _nb.decode_compact_nbits(
        int.from_bytes(_require_hex_bytes(max_target_nbits_hex, 4, err_code="E_POLICY_INVALID", label="max_target_nbits_hex"), "big")
    )
    min_hdr_diff = (1 << 256) // max_target
    min_score = int(str(pinned_policy.get("min_nipopow_score", m_param * min_hdr_diff)))

    def _verify_hdr(hdr: Any) -> dict[str, Any]:
        if not isinstance(hdr, dict):
            _fail("E_HEADER_FORMAT", "Header must be a JSON object")
        try:
            wo = _nb.serialize_header_without_pow(hdr)
            full = _nb.serialize_header_full(hdr)
            miner_pk = _require_hex_bytes(hdr.get("miner_pk_hex"), 33, err_code="E_MINER_PUBKEY", label="miner_pk_hex")
            validate_pubkey(miner_pk)
            nbits_int = int.from_bytes(_require_hex_bytes(hdr.get("nbits_hex"), 4, err_code="E_NBITS_INVALID", label="nbits_hex"), "big")
            target = _nb.decode_compact_nbits(nbits_int)
        except (KeyError, ValueError, CryptoError) as exc:
            _fail("E_HEADER_FORMAT", f"Malformed Ergo header: {exc}")
        if target > max_target:
            _fail("E_DIFFICULTY_TOO_LOW", f"Header nBits exceeds pinned max_target at height {hdr.get('height')}")
        comp_id = blake2b256(full).hex()
        if str(hdr.get("id_hex", "")).lower() != comp_id:
            _fail("E_HEADER_ID_MISMATCH", f"Header ID mismatch at height {hdr.get('height')}")
        nonce8 = bytes.fromhex(hdr["nonce_hex"])
        h_int = int(hdr["height"])
        hit = _nb.autolykos2_hit(blake2b256(wo), nonce8, h_int, autolykos_n)
        if hit >= target:
            _fail("E_POW_INVALID", f"Autolykos2 PoW hit >= target at height {h_int}")
        lvl = _nb.header_superblock_level(hit, target)
        diff = (1 << 256) // target
        return {
            "id_hex": comp_id,
            "parent_id_hex": str(hdr["parent_id_hex"]).lower(),
            "height": h_int,
            "timestamp": int(hdr["timestamp"]),
            "extension_hash_hex": str(hdr["extension_hash_hex"]).lower(),
            "state_root_hex": str(hdr["state_root_hex"]).lower(),
            "target": target,
            "difficulty": diff,
            "level": lvl,
        }

    def _check_retarget(prev_m: dict[str, Any], cur_m: dict[str, Any]) -> None:
        ep_prev = prev_m["height"] // 1024
        ep_cur = cur_m["height"] // 1024
        if ep_prev == ep_cur:
            if prev_m["target"] != cur_m["target"]:
                _fail("E_DIFFICULTY_RETARGET_INVALID", "Intra-epoch target mutation forbidden")
        else:
            shift = min(ep_cur - ep_prev, 128)
            if cur_m["target"] > (prev_m["target"] << shift) or prev_m["target"] > (cur_m["target"] << shift):
                _fail("E_DIFFICULTY_RETARGET_INVALID", "Cross-epoch retarget out of Ergo bounds")

    prefix_meta: list[dict[str, Any]] = []
    cumulative_work = 0
    for idx, hdr in enumerate(prefix):
        meta = _verify_hdr(hdr)
        if idx == 0:
            if meta["height"] != 0 or meta["id_hex"] != genesis_id:
                _fail("E_GENESIS_MISMATCH", "NiPoPoW prefix[0] diverges from pinned genesis_id")
        else:
            if meta["height"] <= prefix_meta[-1]["height"] or meta["timestamp"] <= prefix_meta[-1]["timestamp"]:
                _fail("E_PREFIX_ORDER", "NiPoPoW prefix heights/timestamps must strictly ascend")
            _check_retarget(prefix_meta[-1], meta)
        prefix_meta.append(meta)
        cumulative_work += meta["difficulty"]

    suffix_meta: list[dict[str, Any]] = []
    for jdx, hdr in enumerate(suffix):
        meta = _verify_hdr(hdr)
        if jdx == 0:
            if meta["height"] <= prefix_meta[-1]["height"] or meta["timestamp"] <= prefix_meta[-1]["timestamp"]:
                _fail("E_SUFFIX_ORDER", "NiPoPoW suffix[0] must strictly follow prefix[-1]")
            _check_retarget(prefix_meta[-1], meta)
        else:
            if meta["height"] != suffix_meta[-1]["height"] + 1:
                _fail("E_SUFFIX_HEIGHT_GAP", "Non-contiguous suffix header height")
            if meta["parent_id_hex"] != suffix_meta[-1]["id_hex"]:
                _fail("E_SUFFIX_LINK_BROKEN", "Broken suffix parent_id_hex hash link")
            if meta["timestamp"] <= suffix_meta[-1]["timestamp"]:
                _fail("E_SUFFIX_TIMESTAMP", "Non-monotonic suffix timestamp")
            _check_retarget(suffix_meta[-1], meta)
        suffix_meta.append(meta)
        cumulative_work += meta["difficulty"]

    # Verify Extension Merkle branches for every non-parent spine jump in prefix + [suffix[0]]
    interlink_map = {
        (int(ip["from_height"]), str(ip["from_header_id_hex"]).lower()): ip
        for ip in interlinks
        if isinstance(ip, dict) and isinstance(ip.get("from_height"), int) and isinstance(ip.get("from_header_id_hex"), str)
    }
    spine = prefix_meta + [suffix_meta[0]]
    for pos in range(1, len(spine)):
        prev_h, curr_h = spine[pos - 1], spine[pos]
        if curr_h["parent_id_hex"] == prev_h["id_hex"]:
            continue
        ip = interlink_map.get((curr_h["height"], curr_h["id_hex"]))
        if ip is None or str(ip.get("to_header_id_hex", "")).lower() != prev_h["id_hex"]:
            _fail("E_INTERLINK_MISSING", f"Missing KMZ interlink Merkle branch from height {curr_h['height']}")
        lvl = _require_safe_int(ip.get("level"), 0, 255, err_code="E_INTERLINK_LEVEL_INVALID", label="interlink.level")
        if prev_h["height"] > 0:
            if lvl < 1 or prev_h["level"] < lvl:
                _fail("E_INTERLINK_LEVEL_INVALID", "Interlink target block does not meet claimed superblock level")
        elif lvl != 0:
            _fail("E_INTERLINK_LEVEL_INVALID", "Genesis pointer must use interlink level 0")
        lkey = _require_hex_bytes(ip.get("leaf_key_hex"), 2, err_code="E_INTERLINK_MERKLE_INVALID", label="leaf_key_hex")
        lval = _require_hex_bytes(ip.get("leaf_value_hex"), 32, err_code="E_INTERLINK_MERKLE_INVALID", label="leaf_value_hex")
        if lkey != bytes([0x01, lvl]) or lval.hex() != prev_h["id_hex"]:
            _fail("E_INTERLINK_MERKLE_INVALID", "Interlink extension leaf key/value mismatch")
        cur_hash = _nb.extension_leaf_hash(lkey, lval)
        sibs = ip.get("siblings")
        if not isinstance(sibs, list):
            _fail("E_INTERLINK_MERKLE_INVALID", "Interlink siblings must be an array")
        for step in sibs:
            if not isinstance(step, dict) or step.get("side") not in ("L", "R"):
                _fail("E_INTERLINK_MERKLE_INVALID", "Invalid interlink Merkle step")
            sh = _require_hex_bytes(step.get("hash_hex"), 32, err_code="E_INTERLINK_MERKLE_INVALID", label="sibling")
            cur_hash = blake2b256(b"\x01" + cur_hash + sh) if step["side"] == "R" else blake2b256(b"\x01" + sh + cur_hash)
        if cur_hash.hex() != curr_h["extension_hash_hex"]:
            _fail("E_INTERLINK_MERKLE_INVALID", "Extension Merkle branch does not match header extensionHash")

    max_lvl = max((h["level"] for h in prefix_meta[1:]), default=0)
    best_weighted_score = 0
    for mu in range(max_lvl + 1):
        matching = [h for h in prefix_meta[1:] if h["level"] >= mu]
        if len(matching) >= m_param:
            min_d = min(h["difficulty"] for h in matching)
            best_weighted_score = max(best_weighted_score, len(matching) * (1 << mu) * min_d)
    if cumulative_work < min_work or best_weighted_score < min_score:
        _fail("E_INSUFFICIENT_WORK", "NiPoPoW cumulative PoW work or KMZ superchain score below pinned floor")

    anchor = proof.get("anchor_proof")
    if not isinstance(anchor, dict):
        _fail("E_ANCHOR_MISSING", "Missing anchor_proof in NiPoPoW bundle")
    anchor_h = _require_safe_int(anchor.get("anchor_height"), 0, 0xFFFFFFFF, err_code="E_ANCHOR_MISSING", label="anchor_height")
    anchor_bh = _require_hex_bytes(anchor.get("anchor_block_hash"), 32, err_code="E_ANCHOR_MISSING", label="anchor_block_hash").hex()
    matched_suffix = next((s for s in suffix_meta if s["height"] == anchor_h), None)
    if matched_suffix is None or matched_suffix["id_hex"] != anchor_bh:
        _fail("E_ANCHOR_NOT_IN_SUFFIX", "Anchor block not found inside verified k-suffix")
    tip_meta = suffix_meta[-1]
    confs = tip_meta["height"] - anchor_h
    if confs < min_confs:
        _fail("E_INSUFFICIENT_CONFIRMATIONS", f"Anchor confirmations {confs} < required {min_confs}")
    if max_age >= 0 and confs > max_age:
        _fail("E_ANCHOR_STALE", f"Anchor age {confs} blocks exceeds max_anchor_age_blocks={max_age}")

    # Parse 185-byte Vault UTXO box and verify Scorex AVL+ stateRoot inclusion branch
    box_id_bytes = _require_hex_bytes(anchor.get("vault_box_id_hex"), 32, err_code="E_VAULT_BOX_MISMATCH", label="vault_box_id_hex")
    box_bytes = _require_hex_bytes(anchor.get("vault_box_bytes_hex"), 185, err_code="E_VAULT_BOX_MISMATCH", label="vault_box_bytes_hex")
    if box_bytes[0] != 0xE6 or not hmac.compare_digest(blake2b256(box_bytes), box_id_bytes):
        _fail("E_VAULT_BOX_MISMATCH", "Vault UTXO box bytes do not hash to vault_box_id_hex")
    tree_hash_hex = box_bytes[9:41].hex()
    if tree_hash_hex != expected_tree_hash:
        _fail("E_VAULT_TREE_MISMATCH", "Vault UTXO ErgoTree hash diverges from pinned covenant hash")
    if box_bytes[45] < 1 or int.from_bytes(box_bytes[78:86], "big") != 1:
        _fail("E_VAULT_BOX_MISMATCH", "Vault UTXO missing singleton NFT amount == 1")
    vault_nft_hex = box_bytes[46:78].hex()
    bank_hot_bytes = box_bytes[86:119]
    try:
        validate_pubkey(bank_hot_bytes)
    except CryptoError as exc:
        _fail("E_HOTKEY_MISMATCH", f"Invalid Vault bankHotPk: {exc}")
    bank_hot_hex = bank_hot_bytes.hex()
    vault_r8_hex = box_bytes[119:151].hex()

    avl_p = anchor.get("avl_proof")
    if not isinstance(avl_p, dict) or avl_p.get("found") is not True or not isinstance(avl_p.get("path"), list):
        _fail("E_STATEROOT_PROOF_INVALID", "Malformed Scorex AVL+ stateRoot proof")
    lkey32 = _require_hex_bytes(avl_p.get("leaf_key_hex"), 32, err_code="E_STATEROOT_PROOF_INVALID", label="avl.leaf_key")
    lnext32 = _require_hex_bytes(avl_p.get("leaf_next_key_hex"), 32, err_code="E_STATEROOT_PROOF_INVALID", label="avl.leaf_next")
    lval_b = _require_hex_bytes(avl_p.get("leaf_value_hex"), 185, err_code="E_STATEROOT_PROOF_INVALID", label="avl.leaf_value")
    th = _require_safe_int(avl_p.get("tree_height"), 0, 255, err_code="E_STATEROOT_PROOF_INVALID", label="avl.tree_height")
    if lkey32 != box_id_bytes or not (lkey32 < lnext32) or lval_b != box_bytes:
        _fail("E_STATEROOT_PROOF_INVALID", "AVL+ leaf does not bind exact Vault UTXO box")
    cur_lbl = blake2b256(b"\x00" + lkey32 + lval_b + lnext32)
    for step in avl_p["path"]:
        if not isinstance(step, dict) or step.get("side") not in ("L", "R") or step.get("balance") not in (-1, 0, 1):
            _fail("E_STATEROOT_PROOF_INVALID", "Invalid Scorex AVL+ internal node step")
        sib32 = _require_hex_bytes(step.get("sibling_hex"), 32, err_code="E_STATEROOT_PROOF_INVALID", label="avl.sibling")
        bal_b = bytes([int(step["balance"]) & 0xFF])
        cur_lbl = blake2b256(b"\x01" + bal_b + cur_lbl + sib32) if step["side"] == "L" else blake2b256(b"\x01" + bal_b + sib32 + cur_lbl)
    if (cur_lbl + bytes([th])).hex() != matched_suffix["state_root_hex"]:
        _fail("E_STATEROOT_PROOF_INVALID", "Reconstructed 33B ADDigest does not match PoW-verified header stateRoot")

    # Cross-check PoW-verified L1 Vault UTXO against attested TEE state_receipt/2
    if bank_hot_hex != expected_bank_pubkey_hex.lower():
        _fail("E_HOTKEY_ROTATED_OR_MISMATCH", "L1 Vault R4 bankHotPk diverges from attested enclave PeerCard pubkey")
    if vault_nft_hex != str(state_receipt.get("l1_vault_nft_id", "")).lower():
        _fail("E_L1_VAULT_MISMATCH", "L1 Vault NFT ID diverges from TEE state_receipt/2")
    if vault_r8_hex != str(state_receipt.get("l1_vault_r8_hex", "")).lower():
        _fail("E_L1_STATE_ROLLBACK", "L1 Vault R8 digest diverges from TEE state_receipt/2")
    sr_root = str(state_receipt.get("state_root_hex", "")).lower()
    if vault_r8_hex == ("00" * 32):
        if sr_root[:64] != _nb.EMPTY_AVL_DIGEST_HEX32:
            _fail("E_L1_STATE_ROLLBACK", "Zero genesis R8 requires empty Scorex AVL+ state_root_hex")
    elif sr_root[:64] != vault_r8_hex:
        _fail("E_L1_STATE_ROLLBACK", "TEE state_root_hex[:64] diverges from PoW-verified Vault R8")
    if int(state_receipt.get("l1_anchor_height", -1)) != anchor_h or str(state_receipt.get("l1_anchor_block_hash", "")).lower() != anchor_bh:
        _fail("E_L1_BLOCK_HASH_MISMATCH", "TEE state_receipt/2 anchor block height/hash diverges from NiPoPoW anchor")

    return {
        "ok": True,
        "zero_rpc": True,
        "tip_height": tip_meta["height"],
        "anchor_height": anchor_h,
        "anchor_block_hash": anchor_bh,
        "confirmations": confs,
        "prefix_headers": len(prefix_meta),
        "suffix_headers": len(suffix_meta),
        "cumulative_work": str(cumulative_work),
        "nipopow_score": str(best_weighted_score),
        "vault_nft_id_hex": vault_nft_hex,
        "bank_hot_pubkey_hex": bank_hot_hex,
        "vault_r8_hex": vault_r8_hex,
    }


# ---------------------------------------------------------------------------
# 6. Deterministic `#proof=<base64url>` Fragment Codec (Strict Byte Ceilings)
# ---------------------------------------------------------------------------


def encode_proof_fragment(proof_bundle: dict[str, Any], *, compress: bool = True) -> str:
    """ deterministically encode a proof bundle to `v1z.<base64url>` (raw DEFLATE) or `v1j.<base64url>`."""
    if not isinstance(proof_bundle, dict):
        _fail("E_BUNDLE_FORMAT", "proof_bundle must be a dict")
    try:
        jcs_bytes = jcs_encode(proof_bundle)
    except ValueError as exc:
        _fail("E_BUNDLE_FORMAT", f"Non-canonical JCS value in proof_bundle: {exc}")
    if len(jcs_bytes) > MAX_PROOF_BUNDLE_BYTES:
        _fail("E_BUNDLE_TOO_LARGE", f"Canonical proof bundle {len(jcs_bytes)} B exceeds {MAX_PROOF_BUNDLE_BYTES} B limit")

    if compress:
        comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=9)
        payload = comp.compress(jcs_bytes) + comp.flush()
        fragment = "v1z." + _b64url_encode(payload)
    else:
        fragment = "v1j." + _b64url_encode(jcs_bytes)

    if len(fragment) > MAX_PROOF_FRAGMENT_CHARS:
        _fail("E_FRAGMENT_TOO_LARGE", f"Encoded proof fragment {len(fragment)} chars exceeds {MAX_PROOF_FRAGMENT_CHARS} limit")
    return fragment


def build_zero_rpc_proof_url(
    proof_bundle: dict[str, Any],
    *,
    viewer_base_url: str = PROOF_VIEWER_RELATIVE_PATH,
    compress: bool = True,
) -> str:
    """Construct `enclave/valun_proof_viewer.html#proof=<fragment>` (proof strictly in `#` hash fragment)."""
    if "?" in viewer_base_url or "#" in viewer_base_url:
        _fail("E_URL", "viewer_base_url must not contain query '?' or fragment '#'")
    frag = encode_proof_fragment(proof_bundle, compress=compress)
    return f"{viewer_base_url}#proof={frag}"


def decode_proof_fragment(fragment_or_url: str) -> dict[str, Any]:
    """Decode `#proof=v1z.<base64url>` or `v1j.<base64url>` with anti-zip-bomb & anti-query-leak guards."""
    if not isinstance(fragment_or_url, str) or not fragment_or_url.strip():
        _fail("E_FRAGMENT_FORMAT", "Empty proof fragment or URL")
    raw_str = fragment_or_url.strip()

    # Reject HTTP query leakage (`?proof=...`) fail-closed: proof must never leave client in HTTP GET!
    if "://" in raw_str or ".html" in raw_str or raw_str.startswith("/"):
        parts = urlsplit(raw_str)
        if "proof=" in (parts.query or ""):
            _fail("E_QUERY_LEAK_FORBIDDEN", "Proof found in URL query string ('?proof='); must reside strictly in '#proof=' hash fragment")
        raw_str = parts.fragment
    elif raw_str.startswith("?"):
        _fail("E_QUERY_LEAK_FORBIDDEN", "Query string '?proof=' forbidden; use '#proof=' fragment")

    if raw_str.startswith("#"):
        raw_str = raw_str[1:]
    if raw_str.startswith("proof="):
        raw_str = raw_str[len("proof=") :]

    if len(raw_str) > MAX_PROOF_FRAGMENT_CHARS:
        _fail("E_FRAGMENT_TOO_LARGE", f"Proof fragment length {len(raw_str)} exceeds {MAX_PROOF_FRAGMENT_CHARS} ceiling")

    if raw_str.startswith("v1z."):
        compressed = _b64url_decode_strict(raw_str[4:], err_code="E_FRAGMENT_FORMAT")
        decomp = zlib.decompressobj(wbits=-15)
        try:
            json_bytes = decomp.decompress(compressed, MAX_PROOF_BUNDLE_BYTES + 1)
            if len(json_bytes) <= MAX_PROOF_BUNDLE_BYTES:
                json_bytes += decomp.flush(MAX_PROOF_BUNDLE_BYTES + 1 - len(json_bytes))
        except zlib.error as exc:
            _fail("E_FRAGMENT_FORMAT", f"Corrupt raw-DEFLATE stream in v1z proof fragment: {exc}")
        if len(json_bytes) > MAX_PROOF_BUNDLE_BYTES or decomp.unconsumed_tail:
            _fail("E_BUNDLE_TOO_LARGE", f"Decompressed proof bundle exceeds {MAX_PROOF_BUNDLE_BYTES} B ceiling")
        if not decomp.eof or decomp.unused_data:
            _fail("E_FRAGMENT_FORMAT", "Incomplete or trailing bytes in raw-DEFLATE proof stream")
    elif raw_str.startswith("v1j."):
        json_bytes = _b64url_decode_strict(raw_str[4:], err_code="E_FRAGMENT_FORMAT")
        if len(json_bytes) > MAX_PROOF_BUNDLE_BYTES:
            _fail("E_BUNDLE_TOO_LARGE", f"Decoded proof bundle exceeds {MAX_PROOF_BUNDLE_BYTES} B ceiling")
    else:
        _fail("E_FRAGMENT_FORMAT", "Proof fragment must start with version prefix 'v1z.' or 'v1j.'")

    return _parse_json_no_dup_keys(json_bytes, err_code="E_JSON_FORMAT")


# ---------------------------------------------------------------------------
# 7. End-to-End ERC-8004 Bundle Builder, Unlinkable Rerandomizer & 4-Gate Verifier
# ---------------------------------------------------------------------------


def sanitize_nipopow_bundle_for_evidence(nipopow_bundle: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical float-free `nipopowBundle` fields (`proof`, `live_l1_chain_backed`, `mode`)."""
    if not isinstance(nipopow_bundle, dict) or not isinstance(nipopow_bundle.get("proof"), dict):
        _fail("E_BUNDLE_FORMAT", "Invalid nipopow_bundle supplied to ERC-8004 builder")
    return {
        "schema": str(nipopow_bundle.get("schema") or "valun-ergo-nipopow-bundle/1"),
        "mode": str(nipopow_bundle.get("mode") or "l1_autolykos2_nipopow"),
        "live_l1_chain_backed": bool(nipopow_bundle.get("live_l1_chain_backed") is True),
        "proof": nipopow_bundle["proof"],
    }


def compute_evidence_hash(proof_core: dict[str, Any]) -> str:
    """Compute canonical `0x` + 64 lowercase hex `SHA-256` `evidenceHash` over `JCS(proof_core)`."""
    return "0x" + domain_hash_jcs_sha256(EVIDENCE_BUNDLE_TAG, proof_core).hex()


def accountability_signing_digest(evidence_hash: str) -> bytes:
    raw32 = bytes.fromhex(normalize_bytes32_0x(evidence_hash, label="evidenceHash")[2:])
    return blake2b256(ACCOUNTABILITY_SIG_DOMAIN + raw32)


def tier_to_validation_score(tier_bucket: int) -> int:
    return {1: 100, 2: 80, 3: 50}.get(tier_bucket, 0)


@dataclass(frozen=True)
class Erc8004VerificationPolicy:
    """Client-pinned offline trust anchors (untrusted bundle values are never self-trusted)."""

    expected_bureau_pubkey_hex: str
    expected_frost_quorum_pubkey_hex: str
    expected_image_digest: str
    jwks: dict[str, Any]
    nipopow_policy: dict[str, Any]
    current_height: int
    now_ts: int
    required_max_tier: int = 1
    required_min_clean_cycles: int = 12
    expected_avl_root_digest33_hex: str | None = None
    expected_active_slash_count: int | None = None
    revocation_registry: _zk.SlashRevocationRegistry | None = None
    expected_agent_registry: str | None = None
    expected_agent_id: int | None = None
    expected_request_hash: str | None = None
    expected_bank_pubkey_hex: str | None = None
    expected_audience: str = TEE_DEFAULT_AUDIENCE
    expected_hwmodel: str = TEE_DEFAULT_HWMODEL
    y_slash_pubkey_hex: str | None = None
    clock_skew_sec: int = 60


@dataclass(frozen=True)
class Erc8004AccountabilityArtifacts:
    """Complete signed ERC-8004 Registration JSON, `ValidationResponse`, and `#proof=` URL."""

    registration_json: dict[str, Any]
    validation_response: dict[str, Any]
    proof_bundle: dict[str, Any]
    proof_fragment: str
    zero_rpc_proof_url: str
    evidence_hash: str


def build_warranty_descriptor(
    warrant: _surety.ValunBearerWarrant,
    *,
    frost_quorum_pubkey33: bytes,
    active_predicate_name: str = "pred_agent_mandate_breach.es",
    max_epoch_cap_nanoerg: int = 50_000_000_000,
    epoch_paid_nanoerg: int = 0,
    last_dispute_height: int = 0,
    predicate_hashes: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Construct the Sidecar Slot 3 `X-Valun-Warranty` capability descriptor + `720`-block blast-radius block."""
    preds = dict(SLOT3_PREDICATE_HASHES if predicate_hashes is None else predicate_hashes)
    if active_predicate_name not in preds:
        _fail("E_WARRANTY", f"Unknown Slot 3 predicate {active_predicate_name!r}")
    if warrant.predicate_hash.hex() != preds[active_predicate_name].lower():
        _fail("E_WARRANTY", "ValunBearerWarrant predicate_hash does not match active_predicate_name digest")
    if not (0 <= epoch_paid_nanoerg <= max_epoch_cap_nanoerg) or warrant.payout_cap > max_epoch_cap_nanoerg:
        _fail("E_WARRANTY", "Blast-radius cap violated: payout_cap or epoch_paid exceeds max_epoch_cap_nanoerg")
    return {
        "schema": WARRANTY_DESCRIPTOR_SCHEMA,
        "httpHeaderName": "X-Valun-Warranty",
        "httpHeaderValue": warrant.to_http_header(),
        "frostQuorumPubkeyHex": frost_quorum_pubkey33.hex(),
        "vaultNftIdHex": warrant.vault_nft_id.hex(),
        "warrantIdHex": warrant.warrant_id.hex(),
        "claimantPubkeyHex": warrant.claimant_pk.hex(),
        "payoutCapNanoerg": int(warrant.payout_cap),
        "expiryHeight": int(warrant.expiry_height),
        "activePredicate": active_predicate_name,
        "activePredicateHashHex": warrant.predicate_hash.hex(),
        "slot3Predicates": {k: v.lower() for k, v in sorted(preds.items())},
        "blastRadius": {
            "disputeEpochBlocks": _surety.DISPUTE_EPOCH_BLOCKS,
            "maxEpochCapNanoerg": int(max_epoch_cap_nanoerg),
            "epochPaidNanoerg": int(epoch_paid_nanoerg),
            "lastDisputeHeight": int(last_dispute_height),
            "graceBlocks": _surety.GRACE_BLOCKS,
            "optionDeferBlocks": _surety.OPTION_DEFER_BLOCKS,
            "unitNanoerg": _surety.UNIT_NANOERG,
            "maxBillFaceNanoerg": _surety.MAX_BILL_FACE_NANOERG,
        },
    }


def build_erc8004_accountability_bundle(
    *,
    agent_registry: str,
    agent_id: int,
    agent_name: str,
    agent_description: str,
    request_hash: str,
    validator_address: str,
    credential_or_149b: _zk.BlindCreditCredential | bytes,
    sk_rep: int,
    cohort: _zk.EpochCohortRing,
    bureau_pubkey33: bytes,
    revocation_registry: _zk.SlashRevocationRegistry,
    warrant: _surety.ValunBearerWarrant,
    frost_quorum_pubkey33: bytes,
    bank_keypair: KeyPair,
    peer_card: PeerCard,
    tee_attestation: dict[str, Any],
    nipopow_bundle: dict[str, Any],
    current_height: int,
    endpoints: list[dict[str, str]] | None = None,
    active_predicate_name: str = "pred_agent_mandate_breach.es",
    max_epoch_cap_nanoerg: int = 50_000_000_000,
    epoch_paid_nanoerg: int = 0,
    last_dispute_height: int = 0,
    required_max_tier: int = 1,
    min_clean_cycles: int = 12,
    y_slash_pubkey33: bytes | None = None,
    viewer_base_url: str = PROOF_VIEWER_RELATIVE_PATH,
    compress_fragment: bool = True,
    aux_rand: bytes | None = None,
) -> Erc8004AccountabilityArtifacts:
    """Build, freshly rerandomize, and Schnorr-sign an ERC-8004 registration + ValidationResponse + `#proof=` URL."""
    cred = (
        decode_blind_credential_149b(credential_or_149b)
        if isinstance(credential_or_149b, (bytes, bytearray))
        else credential_or_149b
    )
    _ = encode_blind_credential_149b(cred)  # Assert strict 149 B credential invariant

    if peer_card.bank_pubkey33 != bank_keypair.pubkey:
        _fail("E_CARD", "bank_keypair pubkey does not match PeerCard.bank_pubkey33")
    if len(peer_card.pq_hybrid_pubkey) != COMPOSITE_PUBKEY_BYTES or not peer_card.verify():
        _fail("E_CARD_SIGNATURE", "PeerCard must carry a valid 65B Schnorr signature over 1,216 B pq_hybrid_pubkey")

    norm_registry = canonical_agent_registry(agent_registry)
    caip10 = canonical_caip10_agent_subject(norm_registry, agent_id)
    norm_req_hash = normalize_bytes32_0x(request_hash, label="requestHash")
    norm_validator = normalize_evm_address(validator_address, label="validatorAddress")

    verifier_ctx = compute_erc8004_verifier_context(
        agent_registry=norm_registry,
        agent_id=agent_id,
        request_hash=norm_req_hash,
        vault_nft_id_hex=warrant.vault_nft_id.hex(),
        warrant_id_hex=warrant.warrant_id.hex(),
        peer_pubkey_hex=peer_card.bank_pubkey33.hex(),
    )

    try:
        presentation = _zk.present_credit_credential(
            cred,
            sk_rep,
            cohort,
            revocation_registry,
            verifier_context=verifier_ctx,
            current_height=current_height,
            required_max_tier=required_max_tier,
            min_clean_cycles=min_clean_cycles,
            y_slash_pubkey33=y_slash_pubkey33,
            aux_rand=aux_rand,
        )
    except _zk.CreditCryptoError as exc:
        code = "E_SLOT4_CREDENTIAL_SLASHED" if "SLASHED" in str(exc) else "E_SLOT4_PROOF_INVALID"
        _fail(code, str(exc))

    slot4_dict = serialize_slot4_presentation(presentation, cohort, bureau_pubkey33)
    warranty_dict = build_warranty_descriptor(
        warrant,
        frost_quorum_pubkey33=frost_quorum_pubkey33,
        active_predicate_name=active_predicate_name,
        max_epoch_cap_nanoerg=max_epoch_cap_nanoerg,
        epoch_paid_nanoerg=epoch_paid_nanoerg,
        last_dispute_height=last_dispute_height,
    )

    resolved_endpoints = (
        list(endpoints)
        if endpoints is not None
        else [
            {"name": "MCP", "endpoint": f"{peer_card.endpoint_url}/mcp", "version": "2025-06-18"},
            {"name": "A2A", "endpoint": f"{peer_card.endpoint_url}/.well-known/agent.json", "version": "0.2.1"},
            {"name": "valun-warranty", "endpoint": f"{peer_card.endpoint_url}/valun/p2p/card.json", "version": "1.2.0"},
        ]
    )

    peer_card_json = {
        "peer_id": peer_card.peer_id,
        "bank_pubkey": peer_card.bank_pubkey33.hex(),
        "endpoint_url": peer_card.endpoint_url,
        "capabilities": list(peer_card.capabilities),
        "created_at": int(peer_card.created_at),
        "signature_hex": peer_card.signature65.hex(),
        "card_cbor_hex": peer_card.to_cbor().hex(),
        "pq_hybrid_pubkey": peer_card.pq_hybrid_pubkey.hex(),
    }

    clean_nipopow = sanitize_nipopow_bundle_for_evidence(nipopow_bundle)

    proof_core: dict[str, Any] = {
        "schema": PROOF_BUNDLE_SCHEMA,
        "agentRegistry": norm_registry,
        "agentId": int(agent_id),
        "caip10Subject": caip10,
        "name": agent_name,
        "description": agent_description,
        "requestHash": norm_req_hash,
        "validatorAddress": norm_validator,
        "currentHeight": int(current_height),
        "endpoints": resolved_endpoints,
        "supportedTrust": list(SUPPORTED_TRUST_MODELS),
        "slot4BlindCredit": slot4_dict,
        "warrantyDescriptor": warranty_dict,
        "peerCard": peer_card_json,
        "teeAttestation": tee_attestation,
        "nipopowBundle": clean_nipopow,
    }

    ev_hash = compute_evidence_hash(proof_core)
    sig_digest = accountability_signing_digest(ev_hash)
    acc_sig = schnorr_sign(sig_digest, bank_keypair.secret_bytes, bank_keypair.pubkey, aux_rand=aux_rand)

    score = tier_to_validation_score(presentation.claimed_tier_bucket)
    proof_bundle: dict[str, Any] = {
        "proofCore": proof_core,
        "evidenceHash": ev_hash,
        "accountabilitySigHex": acc_sig.hex(),
        "validationSummary": {
            "requestHash": norm_req_hash,
            "validatorAddress": norm_validator,
            "agentRegistry": norm_registry,
            "agentId": int(agent_id),
            "response": score,
            "tag": "valun-zk-credit-slot4",
        },
    }

    proof_fragment = encode_proof_fragment(proof_bundle, compress=compress_fragment)
    proof_url = f"{viewer_base_url}#proof={proof_fragment}"

    registration_json: dict[str, Any] = {
        "type": ERC8004_REGISTRATION_TYPE,
        "name": agent_name,
        "description": agent_description,
        "agentRegistry": norm_registry,
        "agentId": int(agent_id),
        "registrations": [{"agentId": int(agent_id), "agentRegistry": norm_registry}],
        "endpoints": resolved_endpoints,
        "supportedTrust": list(SUPPORTED_TRUST_MODELS),
        "valunAccountability": {
            "schema": ACCOUNTABILITY_SCHEMA,
            "caip10Subject": caip10,
            "requestHash": norm_req_hash,
            "currentHeight": int(current_height),
            "slot4BlindCredit": slot4_dict,
            "warrantyDescriptor": warranty_dict,
            "evidenceHash": ev_hash,
            "accountabilitySigHex": acc_sig.hex(),
            "zeroRpcProofUrl": proof_url,
        },
    }

    validation_response: dict[str, Any] = {
        "schema": VALIDATION_RESPONSE_SCHEMA,
        "requestHash": norm_req_hash,
        "validatorAddress": norm_validator,
        "agentRegistry": norm_registry,
        "agentId": int(agent_id),
        "response": score,
        "tag": "valun-zk-credit-slot4",
        "evidenceURI": proof_url,
        "evidenceHash": ev_hash,
    }

    return Erc8004AccountabilityArtifacts(
        registration_json=registration_json,
        validation_response=validation_response,
        proof_bundle=proof_bundle,
        proof_fragment=proof_fragment,
        zero_rpc_proof_url=proof_url,
        evidence_hash=ev_hash,
    )


def rerandomize_erc8004_accountability_bundle(**kwargs: Any) -> Erc8004AccountabilityArtifacts:
    """Produce a freshly rerandomized, multi-show unlinkable ERC-8004 presentation from a `149 B` credential."""
    return build_erc8004_accountability_bundle(**kwargs)


def _verify_warranty_descriptor(
    warranty_obj: dict[str, Any],
    *,
    expected_frost_quorum_pubkey_hex: str,
    expected_vault_nft_id_hex: str,
    current_height: int,
) -> dict[str, Any]:
    """Verify `X-Valun-Warranty` 2-of-3 FROST Schnorr signature, L1 Vault pin, Slot 3 predicate, & blast radius."""
    if not isinstance(warranty_obj, dict) or warranty_obj.get("schema") != WARRANTY_DESCRIPTOR_SCHEMA:
        _fail("E_WARRANTY", "Invalid warrantyDescriptor schema")
    if warranty_obj.get("httpHeaderName") != "X-Valun-Warranty":
        _fail("E_WARRANTY", "httpHeaderName must equal 'X-Valun-Warranty'")
    hdr_val = warranty_obj.get("httpHeaderValue")
    if not isinstance(hdr_val, str) or len(hdr_val) != 280:
        _fail("E_WARRANTY", "X-Valun-Warranty header value must be 280 canonical Base64URL chars (210 B)")
    # Enforce strict canonical Base64URL before parsing
    _ = _b64url_decode_strict(hdr_val, err_code="E_WARRANTY")
    try:
        warrant = _surety.ValunBearerWarrant.from_http_header(hdr_val)
    except ValueError as exc:
        _fail("E_WARRANTY", f"Malformed X-Valun-Warranty payload: {exc}")

    pinned_quorum = _require_hex_bytes(
        expected_frost_quorum_pubkey_hex, 33, err_code="E_POLICY_INVALID", label="expected_frost_quorum_pubkey_hex"
    )
    if str(warranty_obj.get("frostQuorumPubkeyHex", "")).lower() != pinned_quorum.hex():
        _fail("E_WARRANTY", "warrantyDescriptor frostQuorumPubkeyHex diverges from pinned FROST quorum key")

    if warrant.vault_nft_id.hex() != expected_vault_nft_id_hex.lower():
        _fail("E_WARRANTY", "X-Valun-Warranty vault_nft_id does not match NiPoPoW-verified L1 Vault NFT")
    if (
        str(warranty_obj.get("vaultNftIdHex", "")).lower() != warrant.vault_nft_id.hex()
        or str(warranty_obj.get("warrantIdHex", "")).lower() != warrant.warrant_id.hex()
        or str(warranty_obj.get("claimantPubkeyHex", "")).lower() != warrant.claimant_pk.hex()
        or warranty_obj.get("payoutCapNanoerg") != warrant.payout_cap
        or warranty_obj.get("expiryHeight") != warrant.expiry_height
        or str(warranty_obj.get("activePredicateHashHex", "")).lower() != warrant.predicate_hash.hex()
    ):
        _fail("E_WARRANTY", "warrantyDescriptor metadata diverges from signed 210 B X-Valun-Warranty payload")

    active_pred = warranty_obj.get("activePredicate")
    if not isinstance(active_pred, str) or active_pred not in SLOT3_PREDICATE_HASHES:
        _fail("E_WARRANTY", "activePredicate is not an approved Ergo 6.0.8 Sidecar Slot 3 covenant")
    if warrant.predicate_hash.hex() != SLOT3_PREDICATE_HASHES[active_pred]:
        _fail("E_WARRANTY", "Warrant predicate_hash diverges from pinned Ergo 6.0.8 Slot 3 manifest")
    pred_map = warranty_obj.get("slot3Predicates")
    if not isinstance(pred_map, dict) or {k: str(v).lower() for k, v in pred_map.items()} != SLOT3_PREDICATE_HASHES:
        _fail("E_WARRANTY", "slot3Predicates table diverges from canonical 6-predicate manifest")

    blast = warranty_obj.get("blastRadius")
    if not isinstance(blast, dict):
        _fail("E_WARRANTY", "Missing blastRadius parameters")
    if (
        blast.get("disputeEpochBlocks") != _surety.DISPUTE_EPOCH_BLOCKS
        or blast.get("graceBlocks") != _surety.GRACE_BLOCKS
        or blast.get("optionDeferBlocks") != _surety.OPTION_DEFER_BLOCKS
    ):
        _fail("E_WARRANTY", "Blast-radius epoch constants diverge from Sidecar Slot 3 consensus constants")
    max_ep_cap = _require_safe_int(
        blast.get("maxEpochCapNanoerg"),
        _surety.UNIT_NANOERG,
        _surety.VAULT_LIMIT_NANOERG,
        err_code="E_WARRANTY",
        label="maxEpochCapNanoerg",
    )
    ep_paid = _require_safe_int(
        blast.get("epochPaidNanoerg"), 0, max_ep_cap, err_code="E_WARRANTY", label="epochPaidNanoerg"
    )
    if warrant.payout_cap > max_ep_cap:
        _fail("E_WARRANTY", "Warrant payout_cap exceeds Sidecar Slot 3 720-block maxEpochCapNanoerg")

    if not warrant.verify_offchain(pinned_quorum, current_height):
        _fail("E_WARRANTY_SIGNATURE", "X-Valun-Warranty 2-of-3 FROST signature invalid or expired")

    return {
        "ok": True,
        "warrant_id_hex": warrant.warrant_id.hex(),
        "vault_nft_id_hex": warrant.vault_nft_id.hex(),
        "payout_cap_nanoerg": warrant.payout_cap,
        "expiry_height": warrant.expiry_height,
        "active_predicate": active_pred,
        "remaining_epoch_headroom_nanoerg": max_ep_cap - ep_paid,
    }


def verify_erc8004_accountability_bundle(
    bundle_or_url: dict[str, Any] | str,
    *,
    policy: Erc8004VerificationPolicy,
    registration_json: dict[str, Any] | None = None,
    validation_response: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute full 4-gate offline fail-closed verification over an ERC-8004 `#proof=` URL or bundle dict."""
    t0 = time.perf_counter()
    bundle = decode_proof_fragment(bundle_or_url) if isinstance(bundle_or_url, str) else bundle_or_url
    if not isinstance(bundle, dict):
        _fail("E_BUNDLE_FORMAT", "Decoded ERC-8004 proof bundle must be a JSON object")

    core = bundle.get("proofCore")
    if not isinstance(core, dict) or core.get("schema") != PROOF_BUNDLE_SCHEMA:
        _fail("E_BUNDLE_FORMAT", "Missing or invalid proofCore schema")

    # --- GATE 1: ERC-8004 agentRegistry:agentId, supportedTrust, endpoints, evidenceHash & Schnorr binding ---
    norm_reg = canonical_agent_registry(core.get("agentRegistry", ""))
    if core.get("agentRegistry") != norm_reg:
        _fail("E_AGENT_REGISTRY", "proofCore.agentRegistry must be in canonical lowercase CAIP-2 form")
    agent_id = _require_safe_int(core.get("agentId"), 0, (1 << 53) - 1, err_code="E_AGENT_ID", label="agentId")
    expected_caip10 = canonical_caip10_agent_subject(norm_reg, agent_id)
    if core.get("caip10Subject") != expected_caip10:
        _fail("E_ERC8004_CONTEXT_MISMATCH", "caip10Subject does not match agentRegistry:agentId")

    if policy.expected_agent_registry is not None and norm_reg != canonical_agent_registry(policy.expected_agent_registry):
        _fail("E_ERC8004_CONTEXT_MISMATCH", "agentRegistry does not match expected policy target")
    if policy.expected_agent_id is not None and agent_id != policy.expected_agent_id:
        _fail("E_ERC8004_CONTEXT_MISMATCH", "agentId does not match expected policy target")

    req_hash = normalize_bytes32_0x(core.get("requestHash", ""), label="requestHash")
    if core.get("requestHash") != req_hash:
        _fail("E_BYTES32", "requestHash must be lowercase 0x + 64 hex")
    if policy.expected_request_hash is not None and req_hash != normalize_bytes32_0x(policy.expected_request_hash):
        _fail("E_ERC8004_CONTEXT_MISMATCH", "requestHash mismatch against expected ValidationRegistry request")
    _ = normalize_evm_address(core.get("validatorAddress", ""), label="validatorAddress")

    trust = core.get("supportedTrust")
    if not isinstance(trust, list) or not all(t in trust for t in SUPPORTED_TRUST_MODELS):
        _fail("E_TRUST_MODELS", f"supportedTrust must include all of {SUPPORTED_TRUST_MODELS}")

    eps = core.get("endpoints")
    if not isinstance(eps, list):
        _fail("E_ENDPOINTS", "endpoints must be a list")
    ep_names = {e.get("name") for e in eps if isinstance(e, dict)}
    if not {"MCP", "A2A", "valun-warranty"}.issubset(ep_names):
        _fail("E_ENDPOINTS", "endpoints must advertise MCP, A2A, and valun-warranty")

    claimed_ev_hash = normalize_bytes32_0x(bundle.get("evidenceHash", ""), label="evidenceHash")
    if bundle.get("evidenceHash") != claimed_ev_hash:
        _fail("E_EVIDENCE_HASH_MISMATCH", "evidenceHash must be canonical lowercase 0x + 64 hex")
    try:
        recomputed_ev_hash = compute_evidence_hash(core)
    except ValueError as exc:
        _fail("E_BUNDLE_FORMAT", f"proofCore failed canonical JCS serialization: {exc}")
    if not hmac.compare_digest(claimed_ev_hash, recomputed_ev_hash):
        _fail("E_EVIDENCE_HASH_MISMATCH", "Recomputed SHA-256 JCS evidenceHash does not match claimed evidenceHash")

    val_sum = bundle.get("validationSummary")
    if not isinstance(val_sum, dict):
        _fail("E_VALIDATION_RESPONSE", "Missing validationSummary in proof bundle")
    resp_score = _require_safe_int(val_sum.get("response"), 0, 100, err_code="E_VALIDATION_RESPONSE", label="response")
    if (
        val_sum.get("requestHash") != req_hash
        or val_sum.get("agentRegistry") != norm_reg
        or val_sum.get("agentId") != agent_id
        or val_sum.get("validatorAddress") != core.get("validatorAddress")
    ):
        _fail("E_VALIDATION_RESPONSE", "validationSummary fields diverge from signed proofCore")

    if registration_json is not None:
        va = registration_json.get("valunAccountability") if isinstance(registration_json, dict) else None
        regs = registration_json.get("registrations") if isinstance(registration_json, dict) else None
        if (
            not isinstance(va, dict)
            or registration_json.get("type") != ERC8004_REGISTRATION_TYPE
            or registration_json.get("agentRegistry") != norm_reg
            or registration_json.get("agentId") != agent_id
            or not isinstance(regs, list)
            or {"agentId": agent_id, "agentRegistry": norm_reg} not in regs
            or va.get("caip10Subject") != expected_caip10
            or va.get("evidenceHash") != claimed_ev_hash
            or va.get("accountabilitySigHex") != bundle.get("accountabilitySigHex")
        ):
            _fail("E_REGISTRATION_MISMATCH", "ERC-8004 registration JSON diverges from verified proof bundle")

    if validation_response is not None:
        if (
            not isinstance(validation_response, dict)
            or validation_response.get("requestHash") != req_hash
            or validation_response.get("agentRegistry") != norm_reg
            or validation_response.get("agentId") != agent_id
            or validation_response.get("validatorAddress") != core.get("validatorAddress")
            or validation_response.get("response") != resp_score
            or validation_response.get("evidenceHash") != claimed_ev_hash
            or not isinstance(validation_response.get("evidenceURI"), str)
            or "#proof=" not in validation_response["evidenceURI"]
        ):
            _fail("E_VALIDATION_RESPONSE", "ERC-8004 ValidationResponse payload diverges from verified proof bundle")

    # --- GATE 2: Hardware TEE Attestation + PeerCard Schnorr (`bind_pq=1`) + `VALUNPQ1` PQ Binding ---
    tee_receipt = _verify_peercard_and_tee_offline(
        core.get("peerCard"),  # type: ignore[arg-type]
        core.get("teeAttestation"),  # type: ignore[arg-type]
        jwks=policy.jwks,
        expected_image_digest=policy.expected_image_digest,
        expected_audience=policy.expected_audience,
        expected_hwmodel=policy.expected_hwmodel,
        expected_bank_pubkey_hex=policy.expected_bank_pubkey_hex,
        now_ts=policy.now_ts,
        clock_skew_sec=policy.clock_skew_sec,
    )
    bank_pk_bytes = bytes.fromhex(tee_receipt["peer_pubkey_hex"])

    # Verify outer accountabilitySigHex under verified PeerCard bank_pubkey
    acc_sig_bytes = _require_hex_bytes(
        bundle.get("accountabilitySigHex"), 65, err_code="E_ACCOUNTABILITY_SIGNATURE", label="accountabilitySigHex"
    )
    if not schnorr_verify(acc_sig_bytes, accountability_signing_digest(claimed_ev_hash), bank_pk_bytes):
        _fail("E_ACCOUNTABILITY_SIGNATURE", "Invalid PeerCard Schnorr signature on ERC-8004 evidenceHash")

    # --- GATE 3: Zero-RPC Ergo Autolykos2 NiPoPoW Reserve Proof ---
    nipopow_receipt = _verify_nipopow_offline_stdlib(
        core.get("nipopowBundle"),  # type: ignore[arg-type]
        policy.nipopow_policy,
        tee_receipt["state_receipt"],
        tee_receipt["peer_pubkey_hex"],
    )

    # --- GATE 4: Sidecar Slot 3 `X-Valun-Warranty` & Sidecar Slot 4 Blind Credit ZK Proof ---
    eval_height = max(int(policy.current_height), int(core.get("currentHeight", 0)))
    warranty_receipt = _verify_warranty_descriptor(
        core.get("warrantyDescriptor"),  # type: ignore[arg-type]
        expected_frost_quorum_pubkey_hex=policy.expected_frost_quorum_pubkey_hex,
        expected_vault_nft_id_hex=nipopow_receipt["vault_nft_id_hex"],
        current_height=eval_height,
    )

    expected_vc = compute_erc8004_verifier_context(
        agent_registry=norm_reg,
        agent_id=agent_id,
        request_hash=req_hash,
        vault_nft_id_hex=warranty_receipt["vault_nft_id_hex"],
        warrant_id_hex=warranty_receipt["warrant_id_hex"],
        peer_pubkey_hex=tee_receipt["peer_pubkey_hex"],
    )
    slot4_receipt = verify_slot4_presentation_standalone(
        core.get("slot4BlindCredit"),  # type: ignore[arg-type]
        expected_verifier_context=expected_vc,
        expected_bureau_pubkey_hex=policy.expected_bureau_pubkey_hex,
        current_height=eval_height,
        required_max_tier=policy.required_max_tier,
        required_min_clean_cycles=policy.required_min_clean_cycles,
        expected_avl_root_digest33_hex=policy.expected_avl_root_digest33_hex,
        expected_active_slash_count=policy.expected_active_slash_count,
        revocation_registry=policy.revocation_registry,
        y_slash_pubkey_hex=policy.y_slash_pubkey_hex,
    )

    if resp_score != tier_to_validation_score(slot4_receipt["tier_bucket"]):
        _fail("E_VALIDATION_RESPONSE", "ValidationResponse score does not match verified Slot 4 tier bucket")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return {
        "ok": True,
        "zero_rpc": True,
        "caip10_subject": expected_caip10,
        "agent_registry": norm_reg,
        "agent_id": agent_id,
        "request_hash": req_hash,
        "evidence_hash": claimed_ev_hash,
        "validation_score": resp_score,
        "elapsed_ms": elapsed_ms,
        "gates": {
            "erc8004_binding": {"ok": True, "evidence_hash": claimed_ev_hash, "caip10_subject": expected_caip10},
            "tee_and_peercard_pq": tee_receipt,
            "ergo_nipopow_reserve": nipopow_receipt,
            "slot4_credit_and_slot3_warranty": {
                "ok": True,
                "slot4": slot4_receipt,
                "warranty": warranty_receipt,
            },
        },
    }


def build_offline_erc8004_demo_bundle(
    *,
    agent_registry: str = "eip155:8453:0x8004000000000000000000000000000000008004",
    agent_id: int = 42,
    agent_name: str = "valun-sovereign-agent",
    agent_description: str = "Valun ERC-8004 Slot-4 accountability bundle.",
    request_hash: str | None = None,
    validator_address: str = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
    viewer_base_url: str = PROOF_VIEWER_RELATIVE_PATH,
    tier_bucket: int = 1,
    clean_settlement_count: int = 15,
    seed: bytes = b"valun-offline-erc8004-fixture-v120",
    now_ts: int = 1_800_000_000,
    current_height: int = 1_950_000,
) -> dict[str, Any]:
    """Build and self-verify a deterministic offline ERC-8004 fixture bundle (clearly marked non-live).

    Uses real cryptographic primitives (2-of-3 FROST blind Slot 4 credential, Slot 3 bearer warrant,
    RS256 TDX-shaped offline fixture token, PeerCard with VALUNPQ1 composite pubkey, and synthetic
    Autolykos2 NiPoPoW with `live_l1_chain_backed=False` and `allow_synthetic_bundle=True`).
    """
    from . import pq_hybrid_envelope as _pq

    p_rsa = int(
        "ee62f85025eff64dca612bbab323736db50ab59d58981255ae7f35981b7305c3"
        "924c4ea0e16ab7a5077b608bb0198ab1b88e9f5f4f2f14ee19d579de236602e3"
        "8acb8a04da1477f1656be44cebbf0374dde2d265b68ac5b10aa4199a6f111906"
        "dc03619dd53303f8c16002a16e8a96b1a8e28e60179f2eec787a6ef83989e9c5",
        16,
    )
    q_rsa = int(
        "e6c7fcdde4ca8da27c9aecd393027e4aae5095adef5ea278d136b46d6aeb5f45"
        "2ce6f34cb04b54df7774b682abffc0717647e9f4f2ee4c7842ff1c0a377ab92a"
        "5a100157783ef77988074562a22a2eaff8c0ebb2d5d7e12356758e630a26677c"
        "ca37320b09c6eab9dfda617a07008ce83fb2a1226b0986dbca953ae86007a179",
        16,
    )
    n_mod = p_rsa * q_rsa
    exp_h = current_height + 50_000
    digest = "sha256:" + ("c4" * 32)
    req_h = request_hash or ("0x" + hashlib.sha256(seed + f":{agent_id}".encode("ascii")).hexdigest())
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": "tdx-offline-1",
                "n": _b64url_encode(n_mod.to_bytes(256, "big")),
                "e": "AQAB",
            }
        ]
    }

    def _sign_jwt(claims: dict[str, Any]) -> str:
        hdr = _b64url_encode(json.dumps({"alg": "RS256", "kid": "tdx-offline-1"}, separators=(",", ":")).encode("ascii"))
        pay = _b64url_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        msg = f"{hdr}.{pay}"
        h = hashlib.sha256(msg.encode("ascii")).digest()
        em = b"\x00\x01" + (b"\xff" * 202) + b"\x00" + _SHA256_PKCS1_DER + h
        m_int = int.from_bytes(em, "big")
        s1 = pow(m_int, pow(65537, -1, p_rsa - 1), p_rsa)
        s2 = pow(m_int, pow(65537, -1, q_rsa - 1), q_rsa)
        sig = s2 + q_rsa * (((s1 - s2) * pow(q_rsa, -1, p_rsa)) % p_rsa)
        return f"{msg}.{_b64url_encode(sig.to_bytes(256, 'big'))}"

    bureau = _zk.FrostCreditBureau.setup_2of3(seed + b":bureau")
    rev_reg = _zk.SlashRevocationRegistry()
    firms_sk = [
        _zk.hedged_nonce_scalar(seed + b":firm", i.to_bytes(4, "big"), aux_rand=blake2b256(seed + f":f-{i}".encode()))
        for i in range(3)
    ]
    reqs = [
        bureau.create_blind_request(
            firms_sk[i],
            tier_bucket=tier_bucket,
            clean_settlement_count=max(1, clean_settlement_count) + i * 3,
            default_epoch_bitmap=0,
            expiry_height=exp_h,
            aux_rand=blake2b256(seed + f":r-{i}".encode()),
        )
        for i in range(3)
    ]
    creds, cohort = bureau.issue_blind_batch_cohort(reqs, signer_ids=(2, 3), aux_rand=blake2b256(seed + b":coh"))
    y_slash_sk = _zk.hedged_nonce_scalar(seed + b":slash", b"y", aux_rand=blake2b256(seed + b":ys"))
    y_slash_pk = _zk.encode_point(_zk.point_mul(y_slash_sk, _zk.G))

    vault_nft = bytes.fromhex("df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16")
    vault_r8 = "6f9c28a5d4108b7e3c51f29a4b07e8d61c39a2f5804b7d1e9c2a6f30518d4e7b"
    bank_kp = KeyPair.from_seed(seed + b":bank")
    eph_kp = KeyPair.from_seed(seed + b":eph")
    pq_kp = _pq.derive_hybrid_keypair_from_seed(bank_kp.secret_bytes)

    card = PeerCard(
        peer_id="valun-offline-erc8004-enclave",
        bank_pubkey33=bank_kp.pubkey,
        endpoint_url=TEE_DEFAULT_AUDIENCE,
        capabilities=("BANK", "ERC8004", "P2P", "WARRANTY"),
        created_at=now_ts - 45,
        pq_hybrid_pubkey=pq_kp.composite_pubkey_bytes,
    ).sign(bank_kp)

    raw_np = _nb.build_synthetic_nipopow_fixture(
        chain_length=48,
        m=6,
        k=6,
        anchor_offset_from_tip=2,
        vault_nft_id_hex=vault_nft.hex(),
        bank_hot_pubkey_hex=bank_kp.pubkey.hex(),
        vault_r8_hex=vault_r8,
        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
        seed=20261216,
    )
    nipopow_bundle = {
        "schema": raw_np["schema"],
        "mode": "l1_autolykos2_nipopow",
        "live_l1_chain_backed": False,
        "proof": raw_np["proof"],
    }
    anchor_h = raw_np["proof"]["anchor_proof"]["anchor_height"]
    anchor_bh = raw_np["proof"]["anchor_proof"]["anchor_block_hash"]

    nonce_hex = blake2b256(seed + b":nonce").hex()
    bind_v3 = compute_pq_hybrid_binding_hash_v3(
        nonce_hex, bank_kp.pubkey.hex(), eph_kp.pubkey.hex(), pq_kp.composite_pubkey_hex
    )
    tok = _sign_jwt(
        {
            "iss": TEE_EXPECTED_ISSUER,
            "aud": TEE_DEFAULT_AUDIENCE,
            "iat": now_ts - 20,
            "exp": now_ts + 300,
            "hwmodel": TEE_DEFAULT_HWMODEL,
            "swname": TEE_EXPECTED_SWNAME,
            "secboot": True,
            "dbgstat": TEE_EXPECTED_DBGSTAT,
            "submods": {"container": {"image_digest": digest}},
            "eat_nonce": [bind_v3],
        }
    )
    sr_u = {
        "schema": STATE_RECEIPT_SCHEMA_V2,
        "audience": TEE_DEFAULT_AUDIENCE,
        "caller_nonce_hex": nonce_hex,
        "peer_pubkey_hex": bank_kp.pubkey.hex(),
        "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
        "state_root_hex": vault_r8 + "00",
        "l1_vault_nft_id": vault_nft.hex(),
        "l1_vault_r8_hex": vault_r8,
        "l1_anchor_height": anchor_h,
        "l1_anchor_block_hash": anchor_bh,
        "l1_anchor_verified": True,
        "issued_at": now_ts - 5,
        "signature_alg": "secp256k1-schnorr-v1",
    }
    sr = {**sr_u, "signature_hex": schnorr_sign(build_state_receipt_v2_message(sr_u), eph_kp.secret_bytes, eph_kp.pubkey).hex()}
    tee_att = {
        "schema": TEE_ATTESTATION_SCHEMA_V3,
        "enclave_mode": True,
        "caller_nonce_hex": nonce_hex,
        "peer_pubkey_hex": bank_kp.pubkey.hex(),
        "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
        "pq_hybrid_pubkey_hex": pq_kp.composite_pubkey_hex,
        "token": tok,
        "state_receipt": sr,
    }

    quorum = _surety.FrostQuorum.run_dkg(seed + b":quorum", vault_nft)
    try:
        _, merch_pk = _surety.keypair_from_seed(seed + b":merch")
        pred_h = bytes.fromhex(SLOT3_PREDICATE_HASHES["pred_agent_mandate_breach.es"])
        subj = bank_kp.pubkey + (b"\x99" * 16) + struct.pack(">Q", 10_000_000_000)
        wid = _surety.compute_warrant_id(vault_nft, merch_pk, subj)
        warrant = _surety.ValunBearerWarrant.issue(
            quorum,
            vault_nft_id=vault_nft,
            warrant_id=wid,
            claimant_pk=merch_pk,
            payout_cap=10_000_000_000,
            expiry_height=current_height + 720,
            predicate_hash=pred_h,
        )
        q_pk = quorum.group_pk
    finally:
        quorum.close()

    min_cycles = min(12, max(1, cohort.min_clean_cycles))
    artifacts = build_erc8004_accountability_bundle(
        agent_registry=agent_registry,
        agent_id=agent_id,
        agent_name=agent_name,
        agent_description=agent_description,
        request_hash=req_h,
        validator_address=validator_address,
        credential_or_149b=encode_blind_credential_149b(creds[0]),
        sk_rep=firms_sk[0],
        cohort=cohort,
        bureau_pubkey33=bureau.group_pubkey_bytes,
        revocation_registry=rev_reg,
        warrant=warrant,
        frost_quorum_pubkey33=q_pk,
        bank_keypair=bank_kp,
        peer_card=card,
        tee_attestation=tee_att,
        nipopow_bundle=nipopow_bundle,
        current_height=current_height,
        required_max_tier=tier_bucket,
        min_clean_cycles=min_cycles,
        y_slash_pubkey33=y_slash_pk,
        viewer_base_url=viewer_base_url,
    )

    np_policy = {
        "genesis_id": raw_np["policy"]["genesis_id"],
        "autolykos_n": raw_np["policy"]["autolykos_n"],
        "m": raw_np["policy"]["m"],
        "k": raw_np["policy"]["k"],
        "min_confirmations": 2,
        "max_anchor_age_blocks": 30,
        "min_nipopow_score": str(int(raw_np["policy"]["min_nipopow_score"]) * 8),
        "min_cumulative_work": raw_np["policy"]["min_cumulative_work"],
        "expected_vault_nft_id": vault_nft.hex(),
        "expected_bank_pubkey_hex": bank_kp.pubkey.hex(),
        "expected_ergo_tree_hash": _nb.DEFAULT_ERGO_TREE_HASH_HEX,
        "max_target_nbits_hex": raw_np["proof"]["prefix"][0]["nbits_hex"],
        "allow_synthetic_bundle": True,
    }
    py_policy = Erc8004VerificationPolicy(
        expected_bureau_pubkey_hex=bureau.group_pubkey_bytes.hex(),
        expected_frost_quorum_pubkey_hex=q_pk.hex(),
        expected_image_digest=digest,
        expected_bank_pubkey_hex=bank_kp.pubkey.hex(),
        y_slash_pubkey_hex=y_slash_pk.hex(),
        jwks=jwks,
        nipopow_policy=np_policy,
        current_height=current_height,
        now_ts=now_ts,
        required_max_tier=tier_bucket,
        required_min_clean_cycles=min_cycles,
        expected_avl_root_digest33_hex=_zk.SCOREX_EMPTY_DIGEST_HEX,
        expected_active_slash_count=0,
    )
    verify_erc8004_accountability_bundle(
        artifacts.zero_rpc_proof_url,
        policy=py_policy,
        registration_json=artifacts.registration_json,
        validation_response=artifacts.validation_response,
    )
    js_policy = {
        "expectedBureauPubkeyHex": bureau.group_pubkey_bytes.hex(),
        "expectedFrostQuorumPubkeyHex": q_pk.hex(),
        "expectedImageDigest": digest,
        "expectedBankPubkeyHex": bank_kp.pubkey.hex(),
        "ySlashPubkeyHex": y_slash_pk.hex(),
        "jwks": jwks,
        "currentHeight": current_height,
        "nowTs": now_ts,
        "requiredMaxTier": tier_bucket,
        "requiredMinCleanCycles": min_cycles,
        "expectedAvlRootDigest33Hex": _zk.SCOREX_EMPTY_DIGEST_HEX,
        "expectedActiveSlashCount": 0,
        "nipopowPolicy": np_policy,
    }
    return {
        "artifacts": artifacts,
        "policy": py_policy,
        "js_policy": js_policy,
        "credential": creds[0],
        "sk_rep": firms_sk[0],
        "cohort": cohort,
        "revocation_registry": rev_reg,
        "bureau_pubkey33": bureau.group_pubkey_bytes,
        "y_slash_pubkey33": y_slash_pk,
        "current_height": current_height,
        "warrant": warrant,
        "frost_quorum_pubkey33": q_pk,
        "bank_keypair": bank_kp,
        "peer_card": card,
        "tee_attestation": tee_att,
        "nipopow_bundle": nipopow_bundle,
    }
