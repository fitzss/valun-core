"""Zero-Arbiter Work-Backed Mutual Credit Notes (`valun-worknote/1`).

Pure Python 3.12+ standard-library implementation (zero third-party imports) providing:
  1. `WorkNote` (`valun-worknote/1`) issuance with hedged-nonce ErgoScript-compatible
     Schnorr signatures (`hedged_nonce_scalar`, `0 < e, z < 2^255`) and Pedersen
     commitments (`C = v*H + r*G` over NUMS `H`).
  2. Three strictly deterministic, zero-arbiter delivery predicates:
       - `git_commit_ci_receipt`: commit/test-suite hash attested by `2-of-3`
         heterogeneous TEE quorum over TLS 1.2 proxy-mode transcript (`zktls_verifier.py`).
       - `content_addressed_artifact`: exact SHA-256 + canonical schema hash verified
         prior to maturity.
       - `bitcoin_spv_finality`: witness-stripped Bitcoin Taproot SPV inclusion with
         paired coinbase CVE-2017-12842 guard and per-obligation `OP_RETURN` anti-replay tag.
  3. Multilateral circular debt compression (`compute_netting_plan`) combining exact
     lexicographic min-cost circulation (`clearing.solve_canonical_circulation`) with
     `V18.2` constant-shape `k = 8` cycle padding, base-16 shuffle witness verification,
     and quaternary 64-bit range proofs (`zk_cycle_netting_v182.py`).
  4. Selective-disclosure viewing-key Pedersen solvency proofs (`reserves >= liabilities`)
     with per-note + surplus 64-bit CDS range proofs and Chaum-Pedersen `DHTuple`
     viewing-key binding — leaking zero counterparty identities or individual note amounts.
  5. Real Sidecar Slot 3 breach warranty builders & `ergo-6.0.8.jar` VM execution for
     `pred_zktls_attested_breach.es` and `pred_unpaid_bill.es` (`surety_kernel.py`).
  6. Native BIP-341 Taproot key-path residual settlement transaction builder & SPV
     inclusion verifier (`taproot.py`, `btc_spv.py`), with mainnet fail-closed behind
     `assert_btc_network_allowed` (`REAL-BTC-READINESS-GATE`).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
import contextlib
from copy import deepcopy
from dataclasses import dataclass, field
from fractions import Fraction
import hmac
import os
import re
import secrets
import socket
import struct
import threading
import time
from typing import Any

from .btc_spv import (
    BTC_MAINNET_POW_LIMIT,
    BtcSpvError,
    ScorexBatchAVLProver as RelayAVLProver,
    compute_merkle_root,
    dbl_sha256,
    header_work,
    make_relay_registers,
    nbits_to_target,
    pack_v14_spv_extension,
    parse_btc_header,
    parse_stripped_tx_outputs,
    relay_avl_entry,
    strip_segwit_tx,
    verify_cve_2017_12842_coinbase,
)
from .cbor import blake2b256, domain_hash_cbor, jcs_encode, sha256
from .clearing import (
    ClearingEdge,
    ClearingError,
    compute_net_positions,
    compute_residuals,
    direct_net_invoices,
    solve_canonical_circulation,
)
from .schnorr import (
    G,
    N,
    KeyPair,
    _nonce_aux_rand,
    _point_add,
    _point_mul,
    compute_challenge,
    decode_point,
    encode_point,
    hedged_nonce_scalar,
    is_ergoscript_positive_be32,
    schnorr_verify,
    validate_pubkey,
)
from . import surety_kernel as F
from .taproot import (
    Settlement,
    bip340_pubkey,
    bip340_sign,
    bip340_verify,
    p2tr_address,
    p2tr_scriptpubkey,
    tagged_hash,
    taproot_tweak_seckey,
)
from .taproot_adaptor import (
    MAX_MONEY,
    P2TR_DUST_SATS,
    ReadinessAttestation,
    assert_btc_network_allowed,
)
from . import v20_microkernel as v20
from .zk_cycle_netting_v182 import (
    Lot,
    Obligation,
    build_roll_witness,
    load_v182_covenant_metadata,
    pad_cycle_to_k8,
    prove_quaternary_range64,
    verify_base16_shuffle_witness,
    verify_quaternary_range64,
)
from .zk_privacy import (
    H_POINT,
    NUMS_H_HEX,
    StealthIdentity,
    _point_neg,
    _rand_scalar,
    pedersen_commit,
    prove_dh_tuple,
    verify_dh_tuple,
)
from .zk_range_and_clearing import prove_pedersen_range64, verify_pedersen_range64
from .zktls_verifier import AttestedZkTlsQuorumVerifier, ZkTlsBreachAttestation


# ---------------------------------------------------------------------------
# Constants & Domain Tags
# ---------------------------------------------------------------------------

WORKNOTE_SCHEMA = "valun-worknote/1"
WORKNOTE_BODY_DOMAIN = "valun/worknote/1"
WORKNOTE_PRED_DOMAIN = "valun/worknote/predicate/1"
WORKNOTE_NONCE_DOMAIN = b"valun/worknote/schnorr/1"
WORKNOTE_ZERO_SOLVENCY_DOMAIN = b"valun/worknote/solvency-zero/1:"
WORKNOTE_TOTAL_SOLVENCY_DOMAIN = b"valun/worknote/solvency-total/1:"

SOLVENCY_SCHEMA = "valun-worknote-solvency/1"
SOLVENCY_LIAB_DOMAIN = b"valun/worknote/solvency-liab/1"
SOLVENCY_SURPLUS_DOMAIN = b"valun/worknote/solvency-surplus/1"
SOLVENCY_VK_DOMAIN = b"valun/worknote/solvency-vk/1"
SOLVENCY_CHALLENGE_DOMAIN = "valun/worknote/solvency-challenge/1"
SOLVENCY_R_DOMAIN = "valun/worknote/solvency-r/1"
SOLVENCY_LIAB_ROOT_DOMAIN = "valun/worknote/liability-root/1"
SOLVENCY_RESERVE_DOMAIN = "valun/worknote/reserve-commit/1"
SOLVENCY_STATE_ROOT_DOMAIN = "valun/worknote/solvency-state-root/1"
SOLVENCY_ANCHOR_SIGN_DOMAIN = b"valun/worknote/solvency-anchor/1"
SOLVENCY_ANCHOR_SEED_DOMAIN = b"valun/worknote/ledger-anchor/1"
SOLVENCY_ANCHOR_SCHEMA = "valun-worknote-solvency-anchor/1"
GIT_CI_POLICY_DOMAIN = b"valun/worknote/git-ci-policy/1"
NETTING_DIGEST_DOMAIN = "valun/worknote/active-digest/1"

PREDICATE_GIT_CI = "git_commit_ci_receipt"
PREDICATE_ARTIFACT = "content_addressed_artifact"
PREDICATE_BTC_SPV = "bitcoin_spv_finality"
VALID_PREDICATES: tuple[str, ...] = (
    PREDICATE_GIT_CI,
    PREDICATE_ARTIFACT,
    PREDICATE_BTC_SPV,
)

STATE_ISSUED = "ISSUED"
STATE_DELIVERED = "DELIVERED"
STATE_NETTED_PARTIAL = "NETTED_PARTIAL"
STATE_PENDING_BTC_SETTLEMENT = "PENDING_BTC_SETTLEMENT"
STATE_EXTINGUISHED = "EXTINGUISHED"
STATE_SETTLED_BTC = "SETTLED_BTC"
STATE_BREACHED_SLASHED = "BREACHED_SLASHED"

ASSET_BTC_SAT = "BTC_SAT"
BTC_SAT_ASSET_ID = blake2b256(b"valun/asset/BTC_SAT/1")

BTC_REGTEST_POW_LIMIT = 0x7FFFFF << (8 * 29)
BTC_SIGNET_POW_LIMIT = 0x000377AE << (8 * 26)
BTC_NETWORK_HRP = {
    "mainnet": "bc",
    "signet": "tb",
    "regtest": "bcrt",
    "offline": "bcrt",
}

SAT_TO_WARRANT_UNIT = F.UNIT_NANOERG  # 1 sat -> 100,000 nanoERG (exact Slot 3 unit)
MAX_NOTE_SATS = 1 << 62
MAX_MATURITY_TS = ((1 << 63) - 1) // 1000
DEFAULT_V182_FLOOR = 1_000
DEFAULT_VAULT_MATURITY = 1_944_000
DEFAULT_VAULT_RESERVE_NANOERG = 500 * (10**9)
DEFAULT_SLOT3_EPOCH_CAP_NANOERG = 100 * (10**9)
DEFAULT_NETTING_EPOCH_SEC = 30
L1_CHECKPOINT_CADENCE_SEC = 120
EARLY_FLUSH_SURETY_UTILIZATION = 0.50
EARLY_FLUSH_SURETY_NUM = 1
EARLY_FLUSH_SURETY_DEN = 2

_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX66_RE = re.compile(r"^[0-9a-f]{66}$")
_HEX68_RE = re.compile(r"^[0-9a-f]{68}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,63}$")


class WorkNoteError(ValueError):
    """Raised on deterministic validation, cryptographic, solvency, or state violations."""

    def __init__(self, message: str, error_code: str = "E_WORKNOTE") -> None:
        super().__init__(message)
        self.error_code = error_code


# ---------------------------------------------------------------------------
# Pure Helpers: Hashing, Validation, Hedged Schnorr, Merkle Branches
# ---------------------------------------------------------------------------

def _require_int(value: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorkNoteError(f"{name} must be an integer", "E_INVALID_PARAM")
    if value < lo or value > hi:
        raise WorkNoteError(f"{name}={value} outside [{lo}, {hi}]", "E_INVALID_PARAM")
    return value


def _require_hex(value: Any, name: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str):
        raise WorkNoteError(f"{name} must be a lowercase hex string", "E_INVALID_PARAM")
    s = value.strip().lower()
    if not pattern.match(s):
        raise WorkNoteError(f"{name} failed hex format check", "E_INVALID_PARAM")
    return s


def _assert_no_floats(obj: Any, path: str = "value") -> None:
    if isinstance(obj, float):
        raise WorkNoteError(f"floating-point value forbidden at {path}", "E_FLOAT_FORBIDDEN")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise WorkNoteError(f"object key must be string at {path}", "E_INVALID_PARAM")
            _assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_floats(item, f"{path}[{idx}]")


def _encode_compact_size(n: int) -> bytes:
    if n < 0:
        raise WorkNoteError("compact size must be non-negative", "E_INVALID_PARAM")
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def compute_artifact_sha256(data: bytes) -> str:
    """Return lowercase 64-hex SHA-256 of raw artifact bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise WorkNoteError("artifact data must be bytes", "E_INVALID_PARAM")
    return sha256(data).hex()


def compute_schema_hash(schema: str | bytes | dict[str, Any]) -> str:
    """Return lowercase 64-hex SHA-256 of a canonical schema (JCS JSON for dicts)."""
    if isinstance(schema, dict):
        raw = jcs_encode(schema)
    elif isinstance(schema, str):
        raw = schema.encode("utf-8")
    elif isinstance(schema, (bytes, bytearray)):
        raw = bytes(schema)
    else:
        raise WorkNoteError("schema must be dict, str, or bytes", "E_INVALID_PARAM")
    return sha256(raw).hex()


def compute_git_ci_policy_id(repo_id: str, commit_sha: str, test_suite_hash: str) -> bytes:
    """Return canonical 16-byte policy_id binding `(repo_id, commit_sha, test_suite_hash, ci_passed=True)`."""
    if not isinstance(repo_id, str) or not (1 <= len(repo_id.strip()) <= 200):
        raise WorkNoteError("repo_id must be a non-empty string", "E_INVALID_PREDICATE")
    c_sha = _require_hex(commit_sha, "commit_sha", _COMMIT_SHA_RE)
    s_hash = _require_hex(test_suite_hash, "test_suite_hash", _HEX64_RE)
    return blake2b256(
        GIT_CI_POLICY_DOMAIN
        + jcs_encode(
            {
                "repo_id": repo_id.strip(),
                "commit_sha": c_sha,
                "test_suite_hash": s_hash,
                "ci_passed": True,
            }
        )
    )[:16]


def compute_liability_root(commitments_hex: Sequence[str]) -> bytes:
    """Return canonical 32-byte commitment root over unique sorted 33-byte liability Pedersen commitments."""
    norm = sorted(_require_hex(c, "liability_commitment_hex", _HEX66_RE) for c in commitments_hex)
    if len(set(norm)) != len(norm):
        raise WorkNoteError("duplicate liability commitment in solvency proof", "E_INVALID_PARAM")
    return domain_hash_cbor(SOLVENCY_LIAB_ROOT_DOMAIN, {"commitments": norm})


def compute_reserve_commitment(reserve_sats: int, min_reserve_floor_sats: int, view_pubkey_hex: str) -> bytes:
    """Return canonical 32-byte commitment anchoring `(reserve_sats, min_reserve_floor_sats, view_pubkey_hex)`."""
    res_val = _require_int(reserve_sats, "reserve_sats", 0, (1 << 63) - 1)
    flr_val = _require_int(min_reserve_floor_sats, "min_reserve_floor_sats", 0, (1 << 63) - 1)
    vk_hex = _require_hex(view_pubkey_hex, "view_pubkey_hex", _HEX66_RE)
    return domain_hash_cbor(
        SOLVENCY_RESERVE_DOMAIN,
        {
            "reserve_sats": res_val,
            "min_reserve_floor_sats": flr_val,
            "view_pubkey_hex": vk_hex,
        },
    )


def compute_solvency_state_root(
    *,
    view_pubkey_hex: str,
    note_count: int,
    aggregate_liability_commitment_hex: str,
    liability_root_hex: str,
    reserve_commitment_hex: str,
) -> bytes:
    """Return canonical 32-byte solvency state root anchoring both `C_liab` and `C_res` for an issuer."""
    vk_hex = _require_hex(view_pubkey_hex, "view_pubkey_hex", _HEX66_RE)
    cnt = _require_int(note_count, "note_count", 0, (1 << 31) - 1)
    agg_hex = _require_hex(aggregate_liability_commitment_hex, "aggregate_liability_commitment_hex", _HEX66_RE)
    liab_root = _require_hex(liability_root_hex, "liability_root_hex", _HEX64_RE)
    res_commit = _require_hex(reserve_commitment_hex, "reserve_commitment_hex", _HEX64_RE)
    return domain_hash_cbor(
        SOLVENCY_STATE_ROOT_DOMAIN,
        {
            "view_pubkey_hex": vk_hex,
            "note_count": cnt,
            "aggregate_liability_commitment_hex": agg_hex if cnt > 0 else ("00" * 33),
            "liability_root_hex": liab_root,
            "reserve_commitment_hex": res_commit,
        },
    )


def compute_merkle_branch(txids_display_hex: Sequence[str], tx_index: int) -> list[str]:
    """Compute Bitcoin display-order Merkle sibling hashes for `tx_index` in a block's txid list."""
    n = len(txids_display_hex)
    if n == 0 or not (0 <= tx_index < n):
        raise WorkNoteError(f"tx_index {tx_index} out of range for block with {n} txs", "E_BAD_MERKLE")
    level = [bytes.fromhex(_require_hex(h, "txid", _HEX64_RE))[::-1] for h in txids_display_hex]
    idx = int(tx_index)
    branch: list[str] = []
    while len(level) > 1:
        sib_idx = idx ^ 1
        sib = level[sib_idx] if sib_idx < len(level) else level[idx]
        branch.append(sib[::-1].hex())
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(dbl_sha256(left + right))
        level = nxt
        idx >>= 1
    return branch


def find_free_loopback_port() -> int:
    """Return an unused ephemeral TCP port on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def sign_work_note_digest(
    secret_bytes32: bytes,
    pubkey33: bytes,
    digest32: bytes,
    *,
    domain: bytes = WORKNOTE_NONCE_DOMAIN,
    aux_rand: bytes | None = None,
) -> bytes:
    """Sign a 32-byte digest with 65B ErgoScript-compatible Schnorr using `hedged_nonce_scalar`."""
    if not isinstance(secret_bytes32, bytes) or len(secret_bytes32) != 32:
        raise WorkNoteError("secret_bytes32 must be 32 bytes", "E_INVALID_KEY")
    if not isinstance(digest32, bytes) or len(digest32) != 32:
        raise WorkNoteError("digest32 must be 32 bytes", "E_INVALID_PARAM")
    validate_pubkey(pubkey33)
    sk = int.from_bytes(secret_bytes32, "big")
    if not (1 <= sk < N):
        raise WorkNoteError("secret scalar out of range [1, N-1]", "E_INVALID_KEY")
    if encode_point(_point_mul(sk, G)) != pubkey33:
        raise WorkNoteError("pubkey does not match secret_bytes32", "E_INVALID_KEY")

    aux = _nonce_aux_rand(aux_rand)
    for counter in range(10_000):
        k = hedged_nonce_scalar(
            secret_bytes32,
            pubkey33,
            digest32,
            domain=domain,
            aux_rand=aux,
            salt=struct.pack(">I", counter),
        )
        a_pt = _point_mul(k, G)
        if a_pt is None:
            continue
        a_bytes = encode_point(a_pt)
        e_bytes = compute_challenge(a_bytes, digest32, pubkey33)
        if not is_ergoscript_positive_be32(e_bytes):
            continue
        e = int.from_bytes(e_bytes, "big")
        if not (1 <= e < N):
            continue
        z = (k + e * sk) % N
        if z == 0:
            continue
        z_bytes = z.to_bytes(32, "big")
        if not is_ergoscript_positive_be32(z_bytes):
            continue
        sig65 = a_bytes + z_bytes
        if not schnorr_verify(sig65, digest32, pubkey33):
            raise WorkNoteError("signature self-verification failed", "E_CRYPTO")
        return sig65
    raise WorkNoteError("exhausted hedged nonce retries", "E_CRYPTO")


def _format_bps_pct(bps: int) -> str:
    """Format exact integer basis points as decimal percentage string (e.g. 9473 -> '94.73')."""
    return f"{bps // 100}.{bps % 100:02d}"


def _derive_distinct_masks(amount_mask: int | None = None) -> tuple[int, int, int, int]:
    """Return four distinct non-zero scalars mod N (for V18.2 Lot)."""
    seen: set[int] = set()
    m3 = _rand_scalar() if amount_mask is None else int(amount_mask)
    if not (1 <= m3 < N):
        raise WorkNoteError("amount_mask out of range", "E_CRYPTO")
    seen.add(m3)
    others: list[int] = []
    while len(others) < 3:
        s = _rand_scalar()
        if s not in seen:
            seen.add(s)
            others.append(s)
    return (others[0], others[1], others[2], m3)


def _strip_prove_ms(range_proof: dict[str, Any]) -> dict[str, Any]:
    """Drop ephemeral float `prove_ms` so proofs stay strictly float-free and leak no timing."""
    out = dict(range_proof)
    out.pop("prove_ms", None)
    return out


def _validate_predicate_terms(predicate_type: str, terms: Any) -> dict[str, Any]:
    """Strictly validate and normalize predicate terms for one of the 3 deterministic predicates."""
    if predicate_type not in VALID_PREDICATES:
        raise WorkNoteError(
            f"unsupported predicate_type {predicate_type!r}; must be one of {list(VALID_PREDICATES)}",
            "E_INVALID_PREDICATE",
        )
    if not isinstance(terms, dict):
        raise WorkNoteError("predicate_terms must be an object", "E_INVALID_PREDICATE")
    _assert_no_floats(terms, "predicate_terms")

    if predicate_type == PREDICATE_GIT_CI:
        allowed = {
            "repo_id",
            "expected_commit_sha",
            "expected_test_suite_hash",
            "api_domain",
            "min_tls_ts",
            "max_tls_ts",
            "policy_id_hex",
            "min_passed_checks",
            "zktls_quorum_pubkey_hex",
        }
        unknown = sorted(set(terms.keys()) - allowed)
        if unknown:
            raise WorkNoteError(f"unknown git_commit_ci_receipt field(s): {unknown}", "E_UNKNOWN_FIELD")
        repo_id = terms.get("repo_id")
        if not isinstance(repo_id, str) or not (1 <= len(repo_id.strip()) <= 200):
            raise WorkNoteError("repo_id must be a non-empty string", "E_INVALID_PREDICATE")
        try:
            api_domain = F.normalize_fqdn(str(terms.get("api_domain", "")))
        except ValueError as exc:
            raise WorkNoteError(str(exc), "E_INVALID_PREDICATE") from exc
        min_ts = _require_int(terms.get("min_tls_ts"), "min_tls_ts", 1, (1 << 63) - 1)
        max_ts = _require_int(terms.get("max_tls_ts"), "max_tls_ts", min_ts, (1 << 63) - 1)
        norm: dict[str, Any] = {
            "repo_id": repo_id.strip(),
            "expected_test_suite_hash": _require_hex(
                terms.get("expected_test_suite_hash"), "expected_test_suite_hash", _HEX64_RE
            ),
            "api_domain": api_domain,
            "min_tls_ts": min_ts,
            "max_tls_ts": max_ts,
            "policy_id_hex": _require_hex(terms.get("policy_id_hex"), "policy_id_hex", _HEX32_RE),
            "min_passed_checks": _require_int(terms.get("min_passed_checks", 1), "min_passed_checks", 1, 10**9),
        }
        if "expected_commit_sha" in terms and terms["expected_commit_sha"] is not None:
            norm["expected_commit_sha"] = _require_hex(
                terms["expected_commit_sha"], "expected_commit_sha", _COMMIT_SHA_RE
            )
            expected_pid_hex = compute_git_ci_policy_id(
                norm["repo_id"], norm["expected_commit_sha"], norm["expected_test_suite_hash"]
            ).hex()
            if not hmac.compare_digest(norm["policy_id_hex"], expected_pid_hex):
                raise WorkNoteError(
                    "policy_id_hex must match canonical binding of (repo_id, expected_commit_sha, expected_test_suite_hash)",
                    "E_INVALID_PREDICATE",
                )
        if "zktls_quorum_pubkey_hex" in terms and terms["zktls_quorum_pubkey_hex"] is not None:
            q_hex = _require_hex(terms["zktls_quorum_pubkey_hex"], "zktls_quorum_pubkey_hex", _HEX66_RE)
            validate_pubkey(bytes.fromhex(q_hex))
            norm["zktls_quorum_pubkey_hex"] = q_hex
        return norm

    if predicate_type == PREDICATE_ARTIFACT:
        allowed = {"expected_artifact_sha256", "expected_schema_hash", "max_size_bytes"}
        unknown = sorted(set(terms.keys()) - allowed)
        if unknown:
            raise WorkNoteError(f"unknown content_addressed_artifact field(s): {unknown}", "E_UNKNOWN_FIELD")
        norm = {
            "expected_artifact_sha256": _require_hex(
                terms.get("expected_artifact_sha256"), "expected_artifact_sha256", _HEX64_RE
            ),
            "expected_schema_hash": _require_hex(
                terms.get("expected_schema_hash"), "expected_schema_hash", _HEX64_RE
            ),
        }
        if "max_size_bytes" in terms and terms["max_size_bytes"] is not None:
            norm["max_size_bytes"] = _require_int(terms["max_size_bytes"], "max_size_bytes", 1, 1 << 40)
        return norm

    # PREDICATE_BTC_SPV
    allowed = {
        "recipient_scriptpubkey_hex",
        "expected_amount_sats",
        "op_return_tag_hex",
        "min_confs",
        "deadline_btc_height",
        "network",
    }
    unknown = sorted(set(terms.keys()) - allowed)
    if unknown:
        raise WorkNoteError(f"unknown bitcoin_spv_finality field(s): {unknown}", "E_UNKNOWN_FIELD")
    spk_hex = _require_hex(terms.get("recipient_scriptpubkey_hex"), "recipient_scriptpubkey_hex", _HEX68_RE)
    if not spk_hex.startswith("5120"):
        raise WorkNoteError("recipient_scriptpubkey_hex must be a BIP-341 P2TR script (5120...)", "E_INVALID_PREDICATE")
    network = str(terms.get("network", "regtest")).strip().lower()
    if network not in BTC_NETWORK_HRP:
        raise WorkNoteError(f"unsupported Bitcoin network {network!r}", "E_INVALID_PREDICATE")
    return {
        "recipient_scriptpubkey_hex": spk_hex,
        "expected_amount_sats": _require_int(terms.get("expected_amount_sats"), "expected_amount_sats", P2TR_DUST_SATS, MAX_MONEY),
        "op_return_tag_hex": _require_hex(terms.get("op_return_tag_hex"), "op_return_tag_hex", _HEX64_RE),
        "min_confs": _require_int(terms.get("min_confs", 1), "min_confs", 1, 52_560),
        "deadline_btc_height": _require_int(terms.get("deadline_btc_height"), "deadline_btc_height", 1, 100_000_000),
        "network": network,
    }


def compute_predicate_hash(predicate_type: str, predicate_terms: dict[str, Any]) -> bytes:
    """Compute canonical 32-byte BLAKE2b-256 commitment to `(predicate_type, predicate_terms)`."""
    return domain_hash_cbor(WORKNOTE_PRED_DOMAIN, {"type": predicate_type, "terms": predicate_terms})


# ---------------------------------------------------------------------------
# Bitcoin Taproot Settlement TX Builder & SPV Verifier
# ---------------------------------------------------------------------------

def _pow_limit_for_network(network: str) -> int:
    if network == "mainnet":
        return BTC_MAINNET_POW_LIMIT
    if network == "signet":
        return BTC_SIGNET_POW_LIMIT
    if network in ("regtest", "offline"):
        return BTC_REGTEST_POW_LIMIT
    raise WorkNoteError(f"unsupported Bitcoin network {network!r}", "E_INVALID_NETWORK")


def _parse_and_check_header_for_network(raw80: bytes, network: str) -> dict[str, Any]:
    info = parse_btc_header(raw80)
    limit = _pow_limit_for_network(network)
    target = nbits_to_target(info["n_bits"])
    hash_int = int.from_bytes(info["hash_internal"][::-1], "big")
    net_pow_ok = 0 < target <= limit and hash_int <= target
    if not net_pow_ok:
        raise WorkNoteError(
            f"Bitcoin header {info['block_hash'][:16]} failed {network} PoW check",
            "E_BTC_POW",
        )
    return info


@dataclass(frozen=True)
class BitcoinSettlementTx:
    """Signed BIP-144 SegWit v1 (Taproot key-path) residual settlement transaction."""

    settlement_id: str
    network: str
    payer_id: str
    payee_id: str
    amount_sats: int
    fee_sats: int
    change_sats: int
    recipient_address: str
    recipient_scriptpubkey_hex: str
    recipient_output_key_hex: str
    op_return_tag_hex: str
    raw_tx_hex: str
    stripped_tx_hex: str
    txid: str
    vbytes: int
    weight_wu: int
    target_vout: int
    note_ids: tuple[str, ...]
    predicate_hash_hex: str
    expiry_height: int
    tweak_commitment_hex: str
    locked_residuals: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "settlement_id": self.settlement_id,
            "network": self.network,
            "payer_id": self.payer_id,
            "payee_id": self.payee_id,
            "amount_sats": self.amount_sats,
            "fee_sats": self.fee_sats,
            "change_sats": self.change_sats,
            "recipient_address": self.recipient_address,
            "recipient_scriptpubkey_hex": self.recipient_scriptpubkey_hex,
            "recipient_output_key_hex": self.recipient_output_key_hex,
            "op_return_tag_hex": self.op_return_tag_hex,
            "raw_tx_hex": self.raw_tx_hex,
            "stripped_tx_hex": self.stripped_tx_hex,
            "txid": self.txid,
            "vbytes": self.vbytes,
            "weight_wu": self.weight_wu,
            "target_vout": self.target_vout,
            "note_ids": list(self.note_ids),
            "predicate_hash_hex": self.predicate_hash_hex,
            "expiry_height": self.expiry_height,
            "tweak_commitment_hex": self.tweak_commitment_hex,
            "locked_residuals": dict(self.locked_residuals),
        }


def build_taproot_settlement_tx(
    *,
    settlement_id32: bytes,
    vault_nft_id32: bytes,
    predicate_hash32: bytes,
    payer_id: str,
    payee_id: str,
    recipient_internal_xonly32: bytes,
    amount_sats: int,
    expiry_height: int,
    funding_txid: str,
    funding_vout: int,
    funding_amount_sats: int,
    funding_secret32: bytes,
    fee_sats: int,
    note_ids: Sequence[str] = (),
    network: str = "regtest",
    funding_is_tweaked: bool = True,
    change_xonly32: bytes | None = None,
    sequence: int = 0xFFFFFFFD,
    readiness_attestation: ReadinessAttestation | None = None,
    aux_rand: bytes | None = None,
    locked_residuals: dict[str, int] | None = None,
) -> BitcoinSettlementTx:
    """Build and BIP-340 sign a native Taproot (P2TR) settlement tx with V14 `OP_RETURN` anti-replay tag.

    Mainnet is strictly fail-closed via `assert_btc_network_allowed` (`REAL-BTC-READINESS-GATE`).
    If `funding_is_tweaked` is True (e.g., `rawtr(xonly)` UTXO or pre-tweaked scalar),
    `funding_secret32` is used directly as the BIP-341 output scalar; if False (raw
    BIP-86 internal key with empty TapTree), it is tweaked via `taproot_tweak_seckey`.
    """
    net = str(network).strip().lower()
    assert_btc_network_allowed(net, readiness_attestation)
    if net not in BTC_NETWORK_HRP:
        raise WorkNoteError(f"unsupported Bitcoin network {net!r}", "E_INVALID_NETWORK")

    if len(settlement_id32) != 32 or len(vault_nft_id32) != 32 or len(predicate_hash32) != 32:
        raise WorkNoteError("settlement/vault/predicate IDs must be 32 bytes", "E_INVALID_PARAM")
    if len(recipient_internal_xonly32) != 32 or len(funding_secret32) != 32:
        raise WorkNoteError("x-only pubkey and funding secret must be 32 bytes", "E_INVALID_PARAM")

    _require_int(amount_sats, "amount_sats", P2TR_DUST_SATS, MAX_MONEY)
    _require_int(funding_vout, "funding_vout", 0, (1 << 32) - 1)
    _require_int(funding_amount_sats, "funding_amount_sats", P2TR_DUST_SATS, MAX_MONEY)
    _require_int(fee_sats, "fee_sats", 1, MAX_MONEY)
    _require_int(expiry_height, "expiry_height", 1, (1 << 32) - 1)
    _require_int(sequence, "sequence", 0, 0xFFFFFFFF)
    ftx_hex = _require_hex(funding_txid, "funding_txid", _HEX64_RE)
    norm_note_ids = [_require_hex(nid, "note_ids[]", _HEX64_RE) for nid in note_ids]
    if len(set(norm_note_ids)) != len(norm_note_ids):
        raise WorkNoteError("duplicate note_id in settlement", "E_INVALID_PARAM")

    if funding_amount_sats < amount_sats + fee_sats:
        raise WorkNoteError(
            f"insufficient funding UTXO: {funding_amount_sats} < {amount_sats} + {fee_sats}",
            "E_INSUFFICIENT_FUNDS",
        )

    # Single-use BIP-341 Taproot tweak bound to settlement commitment
    settlement = Settlement(
        bill_id32=settlement_id32,
        vault_nft_id32=vault_nft_id32,
        work_pred_hash32=predicate_hash32,
        amount_sats=amount_sats,
        expiry_height=expiry_height,
    )
    out_xonly = settlement.output_key(recipient_internal_xonly32)
    recipient_spk = p2tr_scriptpubkey(out_xonly)
    recipient_addr = p2tr_address(out_xonly, BTC_NETWORK_HRP[net])

    # Mandatory V14 per-settlement OP_RETURN anti-replay tag
    op_ret_tag32 = blake2b256(settlement_id32 + predicate_hash32)
    op_ret_spk = b"\x6a\x20" + op_ret_tag32

    spend_secret = funding_secret32 if funding_is_tweaked else taproot_tweak_seckey(funding_secret32)
    spend_xonly = bip340_pubkey(spend_secret)
    funding_spk = p2tr_scriptpubkey(spend_xonly)

    raw_change = funding_amount_sats - amount_sats - fee_sats
    outputs: list[bytes] = [
        struct.pack("<Q", amount_sats) + _encode_compact_size(len(recipient_spk)) + recipient_spk,
        struct.pack("<Q", 0) + _encode_compact_size(len(op_ret_spk)) + op_ret_spk,
    ]
    change_sats = 0
    actual_fee = fee_sats
    if raw_change >= P2TR_DUST_SATS:
        chg_key = change_xonly32 if change_xonly32 is not None else spend_xonly
        if len(chg_key) != 32:
            raise WorkNoteError("change_xonly32 must be 32 bytes", "E_INVALID_PARAM")
        chg_spk = p2tr_scriptpubkey(chg_key)
        outputs.append(struct.pack("<Q", raw_change) + _encode_compact_size(len(chg_spk)) + chg_spk)
        change_sats = raw_change
    else:
        actual_fee = fee_sats + raw_change

    outpoint = bytes.fromhex(ftx_hex)[::-1] + struct.pack("<I", funding_vout)
    version_le = struct.pack("<I", 2)
    locktime_le = struct.pack("<I", 0)
    seq_le = struct.pack("<I", sequence)

    # BIP-341 epoch 0, SIGHASH_DEFAULT (0x00), key-path spend (spend_type = 0x00)
    sigmsg = (
        b"\x00"  # hash_type = SIGHASH_DEFAULT
        + version_le
        + locktime_le
        + sha256(outpoint)
        + sha256(struct.pack("<Q", funding_amount_sats))
        + sha256(_encode_compact_size(len(funding_spk)) + funding_spk)
        + sha256(seq_le)
        + sha256(b"".join(outputs))
        + b"\x00"  # spend_type = key-path, no annex
        + struct.pack("<I", 0)  # input_index
    )
    sighash = tagged_hash("TapSighash", b"\x00" + sigmsg)
    sig64 = bip340_sign(spend_secret, sighash, aux_rand=aux_rand)
    if not bip340_verify(spend_xonly, sighash, sig64):
        raise WorkNoteError("BIP-340 Taproot signature self-check failed", "E_CRYPTO")

    body = (
        b"\x01"
        + outpoint
        + b"\x00"
        + seq_le
        + _encode_compact_size(len(outputs))
        + b"".join(outputs)
    )
    witness = b"\x01" + _encode_compact_size(len(sig64)) + sig64
    stripped_tx = version_le + body + locktime_le
    raw_tx = version_le + b"\x00\x01" + body + witness + locktime_le

    if len(stripped_tx) == 64:
        raise WorkNoteError("stripped transaction is 64 bytes (CVE-2017-12842 forbidden)", "E_BAD_BTC_TX")
    if strip_segwit_tx(raw_tx) != stripped_tx:
        raise WorkNoteError("strip_segwit_tx round-trip mismatch", "E_BAD_BTC_TX")
    txid = dbl_sha256(stripped_tx)[::-1].hex()
    weight_wu = 3 * len(stripped_tx) + len(raw_tx)
    vbytes = (weight_wu + 3) // 4

    return BitcoinSettlementTx(
        settlement_id=settlement_id32.hex(),
        network=net,
        payer_id=payer_id,
        payee_id=payee_id,
        amount_sats=amount_sats,
        fee_sats=actual_fee,
        change_sats=change_sats,
        recipient_address=recipient_addr,
        recipient_scriptpubkey_hex=recipient_spk.hex(),
        recipient_output_key_hex=out_xonly.hex(),
        op_return_tag_hex=op_ret_tag32.hex(),
        raw_tx_hex=raw_tx.hex(),
        stripped_tx_hex=stripped_tx.hex(),
        txid=txid,
        vbytes=vbytes,
        weight_wu=weight_wu,
        target_vout=0,
        note_ids=tuple(norm_note_ids),
        predicate_hash_hex=predicate_hash32.hex(),
        expiry_height=expiry_height,
        tweak_commitment_hex=settlement.commitment().hex(),
        locked_residuals=dict(locked_residuals) if locked_residuals is not None else {},
    )


def _check_header_mtp(
    n_time: int,
    recent_times: Sequence[int],
    *,
    network: str,
    strict_full_window: bool,
    label: str,
) -> None:
    """Enforce Bitcoin BIP-113 Median-Time-Past checks across all networks without breaking valid regtest bursts."""
    if not recent_times:
        return
    if network in ("mainnet", "signet") or strict_full_window or len(recent_times) >= 11:
        if sum(1 for ts in recent_times if ts < n_time) <= len(recent_times) // 2:
            raise WorkNoteError(f"{label} violated MTP", "E_MTP")
        return
    # On regtest/offline when fewer than 11 prior timestamps are available, consecutive
    # blocks mined within the same second can legitimately share `nTime` (up to 5 times
    # before the 11-block median catches up). Reject backwards regressions below the
    # partial median and any plateau of 6+ timestamps >= n_time (impossible under BIP-113).
    partial_median = sorted(recent_times)[len(recent_times) // 2]
    if n_time < partial_median or sum(1 for ts in recent_times if ts >= n_time) >= 6:
        raise WorkNoteError(f"{label} violated MTP", "E_MTP")


def verify_taproot_spv_inclusion(
    *,
    raw_or_stripped_tx_hex: str,
    expected_txid: str | None = None,
    tx_index: int,
    tx_merkle_branch: Sequence[str],
    coinbase_raw_or_stripped_hex: str,
    coinbase_merkle_branch: Sequence[str],
    block_header_hex: str,
    btc_height: int,
    target_vout: int,
    expected_scriptpubkey_hex: str,
    expected_amount_sats: int,
    expected_op_return_tag_hex: str,
    confirming_headers_hex: Sequence[str] = (),
    min_confs: int = 1,
    network: str = "regtest",
    init_cum_work: int = 1 << 80,
    canonical_relay_prover: RelayAVLProver | None = None,
    canonical_header_hashes: Mapping[int, str] | None = None,
    canonical_relay_digest_hex: str | None = None,
    expected_prev_hash: str | None = None,
    canonical_tip_work: int | None = None,
    prior_timestamps: Sequence[int] | None = None,
    require_canonical_anchor: bool | None = None,
) -> dict[str, Any]:
    """Statelessly verify Bitcoin Taproot SPV inclusion, paired coinbase, canonical relay anchor, and `OP_RETURN` tag."""
    net = str(network).strip().lower()
    if net not in BTC_NETWORK_HRP:
        raise WorkNoteError(f"unsupported Bitcoin network {net!r}", "E_INVALID_NETWORK")
    _require_int(tx_index, "tx_index", 1, (1 << 16) - 1)
    _require_int(btc_height, "btc_height", 1, 100_000_000)
    _require_int(target_vout, "target_vout", 0, 10_000)
    _require_int(expected_amount_sats, "expected_amount_sats", P2TR_DUST_SATS, MAX_MONEY)
    _require_int(min_confs, "min_confs", 1, 52_560)
    exp_spk = _require_hex(expected_scriptpubkey_hex, "expected_scriptpubkey_hex", _HEX68_RE)
    if not exp_spk.startswith("5120"):
        raise WorkNoteError("expected P2TR scriptPubKey (5120...)", "E_BAD_BTC_TX")
    exp_tag = _require_hex(expected_op_return_tag_hex, "expected_op_return_tag_hex", _HEX64_RE)

    must_anchor = (net in ("mainnet", "signet")) if require_canonical_anchor is None else bool(require_canonical_anchor)
    has_canonical_anchor = any(
        x is not None
        for x in (canonical_relay_prover, canonical_header_hashes, canonical_relay_digest_hex)
    )
    if must_anchor and not has_canonical_anchor:
        raise WorkNoteError(
            f"canonical Bitcoin relay/header anchor required for {net} SPV verification",
            "E_UNANCHORED_SPV",
        )

    norm_canonical_hashes: dict[int, str] | None = None
    if canonical_header_hashes is not None:
        norm_canonical_hashes = {}
        for h_key, h_val in canonical_header_hashes.items():
            norm_canonical_hashes[_require_int(h_key, "canonical_header_hashes key", 0, 100_000_000)] = _require_hex(
                h_val, f"canonical_header_hashes[{h_key}]", _HEX64_RE
            )

    norm_relay_digest: str | None = None
    if canonical_relay_digest_hex is not None:
        norm_relay_digest = _require_hex(canonical_relay_digest_hex, "canonical_relay_digest_hex", _HEX66_RE)

    norm_prev_hash: str | None = None
    if expected_prev_hash is not None:
        norm_prev_hash = _require_hex(expected_prev_hash, "expected_prev_hash", _HEX64_RE)

    prior_win: list[int] = []
    if prior_timestamps is not None:
        prior_win = [_require_int(ts, "prior_timestamps[]", 0, (1 << 32) - 1) for ts in prior_timestamps][-11:]

    try:
        stripped_tx = strip_segwit_tx(bytes.fromhex(raw_or_stripped_tx_hex.strip()))
        cb_stripped = strip_segwit_tx(bytes.fromhex(coinbase_raw_or_stripped_hex.strip()))
    except (ValueError, BtcSpvError) as exc:
        raise WorkNoteError(f"invalid Bitcoin tx wire bytes: {exc}", "E_BAD_BTC_TX") from exc

    if len(stripped_tx) == 64:
        raise WorkNoteError("64-byte stripped transaction rejected (CVE-2017-12842)", "E_BAD_BTC_TX")
    txid_internal = dbl_sha256(stripped_tx)
    txid = txid_internal[::-1].hex()
    if expected_txid is not None and txid != _require_hex(expected_txid, "expected_txid", _HEX64_RE):
        raise WorkNoteError(f"txid mismatch: derived {txid} != expected {expected_txid}", "E_TXID_MISMATCH")

    if not verify_cve_2017_12842_coinbase(cb_stripped):
        raise WorkNoteError("coinbase failed CVE-2017-12842 5-predicate guard", "E_BAD_COINBASE")

    tx_branch = [_require_hex(h, "tx_merkle_branch[]", _HEX64_RE) for h in tx_merkle_branch]
    cb_branch = [_require_hex(h, "coinbase_merkle_branch[]", _HEX64_RE) for h in coinbase_merkle_branch]
    if len(tx_branch) != len(cb_branch) or not (1 <= len(tx_branch) <= 16):
        raise WorkNoteError("Merkle branch depth mismatch or outside 1..16", "E_BAD_MERKLE")

    try:
        hdr_raw = bytes.fromhex(block_header_hex.strip())
        hdr_info = _parse_and_check_header_for_network(hdr_raw, net)
    except (ValueError, BtcSpvError) as exc:
        raise WorkNoteError(f"invalid block header: {exc}", "E_BAD_HEADER") from exc

    if norm_prev_hash is not None and hdr_info["prev_hash_internal"][::-1].hex() != norm_prev_hash:
        raise WorkNoteError(
            f"orphaned block header at height {btc_height}: prev_hash does not match canonical parent",
            "E_ORPHAN_HEADER",
        )
    if norm_canonical_hashes is not None:
        exp_blk = norm_canonical_hashes.get(btc_height)
        if exp_blk is None or not hmac.compare_digest(hdr_info["block_hash"], exp_blk):
            raise WorkNoteError(
                f"orphaned block header at height {btc_height}: not on canonical header chain",
                "E_ORPHAN_HEADER",
            )
        exp_parent = norm_canonical_hashes.get(btc_height - 1)
        if exp_parent is not None and not hmac.compare_digest(hdr_info["prev_hash_internal"][::-1].hex(), exp_parent):
            raise WorkNoteError(
                f"orphaned block header at height {btc_height}: parent hash diverges from canonical height {btc_height - 1}",
                "E_ORPHAN_HEADER",
            )

    if prior_win:
        _check_header_mtp(
            int(hdr_info["n_time"]),
            prior_win,
            network=net,
            strict_full_window=(len(prior_win) >= 11),
            label=f"block header at height {btc_height}",
        )

    expected_root = hdr_info["merkle_root_internal"]
    try:
        tx_root = compute_merkle_root(txid_internal, tx_index, tx_branch)
        cb_root = compute_merkle_root(dbl_sha256(cb_stripped), 0, cb_branch)
    except BtcSpvError as exc:
        raise WorkNoteError(str(exc), "E_BAD_MERKLE") from exc

    if not hmac.compare_digest(tx_root, expected_root) or not hmac.compare_digest(cb_root, expected_root):
        raise WorkNoteError("paired TX/coinbase Merkle root does not match block header", "E_MERKLE_MISMATCH")

    # Verify confirming successor header chain linkage, PoW, MTP, and canonical anchoring
    prev_internal = hdr_info["hash_internal"]
    cur_work = int(init_cum_work)
    chain_infos: list[tuple[int, dict[str, Any]]] = [(btc_height, hdr_info)]
    tip_h = btc_height
    tip_info = hdr_info
    recent_times = (prior_win + [int(hdr_info["n_time"])])[-11:]
    has_full_mtp = len(prior_win) >= 11

    prover: RelayAVLProver | None = None
    if canonical_relay_prover is None:
        prover = RelayAVLProver(key_length=8, value_length_opt=96)
        k8, v96 = relay_avl_entry(btc_height, hdr_info, cur_work)
        prover.insert(k8, v96)

    for offset, conf_hex in enumerate(confirming_headers_hex, start=1):
        try:
            c_raw = bytes.fromhex(conf_hex.strip())
            c_info = _parse_and_check_header_for_network(c_raw, net)
        except (ValueError, BtcSpvError) as exc:
            raise WorkNoteError(f"invalid confirming header +{offset}: {exc}", "E_BAD_HEADER") from exc
        if c_info["prev_hash_internal"] != prev_internal:
            raise WorkNoteError(f"broken header chain link at height {btc_height + offset}", "E_CHAIN_LINK")
        _check_header_mtp(
            int(c_info["n_time"]),
            recent_times,
            network=net,
            strict_full_window=has_full_mtp,
            label=f"confirming header +{offset}",
        )
        tip_h = btc_height + offset
        if norm_canonical_hashes is not None:
            exp_conf = norm_canonical_hashes.get(tip_h)
            if exp_conf is None or not hmac.compare_digest(c_info["block_hash"], exp_conf):
                raise WorkNoteError(
                    f"orphaned confirming header at height {tip_h}: detached from canonical chain",
                    "E_ORPHAN_HEADER",
                )
        cur_work += header_work(c_info["n_bits"])
        tip_info = c_info
        prev_internal = c_info["hash_internal"]
        recent_times = (recent_times + [int(c_info["n_time"])])[-11:]
        chain_infos.append((tip_h, c_info))
        if prover is not None:
            ck8, cv96 = relay_avl_entry(tip_h, c_info, cur_work)
            prover.insert(ck8, cv96)

    confirmations = tip_h - btc_height + 1
    if confirmations < min_confs:
        raise WorkNoteError(
            f"insufficient confirmations: {confirmations} < min_confs={min_confs}",
            "E_INSUFFICIENT_CONFS",
        )

    if canonical_relay_prover is not None:
        anchor_prover = deepcopy(canonical_relay_prover)
        tip_digest33 = anchor_prover.digest()
        if norm_relay_digest is not None and not hmac.compare_digest(tip_digest33.hex(), norm_relay_digest):
            raise WorkNoteError(
                f"canonical relay AVL digest mismatch: {tip_digest33.hex()} != {norm_relay_digest}",
                "E_RELAY_DIGEST_MISMATCH",
            )
        prev_relay_work = 0
        for h_idx, h_info in chain_infos:
            entry = anchor_prover.lookup(struct.pack(">Q", h_idx + 1))
            if (
                entry is None
                or len(entry) < 96
                or not hmac.compare_digest(entry[0:32], h_info["hash_internal"])
                or not hmac.compare_digest(entry[32:64], h_info["merkle_root_internal"])
            ):
                raise WorkNoteError(
                    f"orphaned block header at height {h_idx}: missing or mismatched in canonical relay AVL",
                    "E_ORPHAN_HEADER",
                )
            entry_work = int.from_bytes(entry[64:96], "big")
            if prev_relay_work > 0 and entry_work <= prev_relay_work:
                raise WorkNoteError(
                    f"non-monotonic canonical relay chainwork at height {h_idx}",
                    "E_INSUFFICIENT_CHAINWORK",
                )
            prev_relay_work = entry_work
        cur_work = prev_relay_work
        # Re-generate a clean single-key lookup proof for the payment block height against the canonical relay root.
        proof_prover = deepcopy(canonical_relay_prover)
        lookup_val = proof_prover.lookup(struct.pack(">Q", btc_height + 1))
        if lookup_val is None or lookup_val[32:64] != expected_root:
            raise WorkNoteError("relay AVL lookup failed for payment block height", "E_AVL_LOOKUP")
        avl_lookup_proof = proof_prover.generate_proof()
    else:
        assert prover is not None
        prover.generate_proof()
        tip_digest33 = prover.digest()
        if norm_relay_digest is not None and not hmac.compare_digest(tip_digest33.hex(), norm_relay_digest):
            raise WorkNoteError(
                f"computed relay AVL digest {tip_digest33.hex()} does not match canonical relay root {norm_relay_digest}",
                "E_RELAY_DIGEST_MISMATCH",
            )
        if canonical_tip_work is not None and cur_work < int(canonical_tip_work):
            raise WorkNoteError(
                f"detached fork chainwork {cur_work} < canonical chainwork {int(canonical_tip_work)}",
                "E_INSUFFICIENT_CHAINWORK",
            )
        lookup_val = prover.lookup(struct.pack(">Q", btc_height + 1))
        if lookup_val is None or lookup_val[32:64] != expected_root:
            raise WorkNoteError("relay AVL lookup failed for payment block height", "E_AVL_LOOKUP")
        avl_lookup_proof = prover.generate_proof()

    # Check target output and mandatory single OP_RETURN tag
    outs = parse_stripped_tx_outputs(stripped_tx)
    if not (0 <= target_vout < len(outs)):
        raise WorkNoteError(f"target_vout {target_vout} out of range", "E_BAD_VOUT")
    target_out = outs[target_vout]
    if target_out["scriptpubkey_hex"].lower() != exp_spk:
        raise WorkNoteError("target output scriptPubKey mismatch", "E_SPK_MISMATCH")
    if int(target_out["value_sats"]) < expected_amount_sats:
        raise WorkNoteError(
            f"paid {target_out['value_sats']} sats < expected {expected_amount_sats}",
            "E_UNDERPAID",
        )
    expected_op_ret_spk = "6a20" + exp_tag
    op_returns = [o for o in outs if o["scriptpubkey_hex"].lower().startswith("6a")]
    if len(op_returns) != 1 or op_returns[0]["scriptpubkey_hex"].lower() != expected_op_ret_spk:
        raise WorkNoteError("missing or mismatched mandatory single OP_RETURN anti-replay tag", "E_OP_RETURN_MISMATCH")

    v14_ext = pack_v14_spv_extension(
        stripped_tx=stripped_tx,
        tx_merkle_branch_display=tx_branch,
        coinbase_stripped=cb_stripped,
        coinbase_merkle_branch_display=cb_branch,
        btc_height=btc_height,
        tx_index=tx_index,
        target_vout=target_vout,
        avl_lookup_proof=avl_lookup_proof,
    )
    relay_regs = make_relay_registers(
        tip_hash_internal=tip_info["hash_internal"],
        tip_height=tip_h,
        current_nbits=int(tip_info["n_bits"]),
        epoch_start_time=int(hdr_info["n_time"]),
        recent_times=recent_times,
        cum_work=cur_work,
        avl_digest33=tip_digest33,
    )

    return {
        "verified": True,
        "network": net,
        "txid": txid,
        "block_hash": hdr_info["block_hash"],
        "block_height": btc_height,
        "tip_height": tip_h,
        "confirmations": confirmations,
        "tx_index": tx_index,
        "merkle_depth": len(tx_branch),
        "merkle_root_hex": expected_root[::-1].hex(),
        "coinbase_txid": dbl_sha256(cb_stripped)[::-1].hex(),
        "target_vout": target_vout,
        "paid_sats": int(target_out["value_sats"]),
        "scriptpubkey_hex": exp_spk,
        "op_return_tag_hex": exp_tag,
        "relay_tip_digest_hex": tip_digest33.hex(),
        "v14_extension": v14_ext,
        "relay_registers": relay_regs,
    }


# ---------------------------------------------------------------------------
# Data Structures: AgentAccount, WorkNote, NettingPlan
# ---------------------------------------------------------------------------

@dataclass
class AgentAccount:
    """Registered participant identity with isolated signing, viewing, and Bitcoin Taproot keys."""

    agent_id: str
    identity: StealthIdentity = field(repr=False)
    btc_secret32: bytes = field(repr=False)
    btc_xonly32: bytes
    reserve_sats: int = 0
    min_reserve_floor_sats: int = 0

    @property
    def spend_kp(self) -> KeyPair:
        return self.identity.spend_kp

    @property
    def view_kp(self) -> KeyPair:
        return self.identity.view_kp

    @property
    def spend_pubkey_hex(self) -> str:
        return self.identity.spend_kp.pubkey.hex()

    @property
    def view_pubkey_hex(self) -> str:
        return self.identity.view_kp.pubkey.hex()

    def btc_xonly_hex(self) -> str:
        return self.btc_xonly32.hex()

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "spend_pubkey_hex": self.spend_pubkey_hex,
            "view_pubkey_hex": self.view_pubkey_hex,
            "btc_xonly_hex": self.btc_xonly32.hex(),
            "reserve_sats": self.reserve_sats,
            "min_reserve_floor_sats": self.min_reserve_floor_sats,
        }


@dataclass
class WorkNote:
    """Signed `valun-worknote/1` deterministic work-backed credit obligation."""

    note_id: str
    issuer_id: str
    payee_id: str
    issuer_pubkey_hex: str
    payee_pubkey_hex: str
    face_sats: int
    residual_sats: int
    cancelled_sats: int
    settled_sats: int
    predicate_type: str
    predicate_terms: dict[str, Any]
    predicate_hash_hex: str
    maturity_height: int
    maturity_ts: int
    created_seq: int
    pedersen_commitment_hex: str
    initial_pedersen_commitment_hex: str
    salted_spec_hash_hex: str
    issuer_signature_hex: str
    state: str = STATE_ISSUED
    breached_sats: int = 0
    warranty_payout_sats: int = 0
    breach_unrecovered_sats: int = 0
    schema: str = WORKNOTE_SCHEMA
    asset: str = ASSET_BTC_SAT
    delivery_proof: dict[str, Any] | None = None
    settlement_receipt: dict[str, Any] | None = None
    breach_receipt: dict[str, Any] | None = None
    rejected_delivery_attempts: int = 0
    last_rejection_reason: str | None = None
    reserved_settlement_id: str | None = None
    _blinding_r: int = field(default=0, repr=False)

    def principal_conserved(self) -> bool:
        vals = (
            self.face_sats,
            self.residual_sats,
            self.cancelled_sats,
            self.settled_sats,
            self.breached_sats,
            self.warranty_payout_sats,
            self.breach_unrecovered_sats,
        )
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in vals):
            return False
        if self.breached_sats != self.warranty_payout_sats + self.breach_unrecovered_sats:
            return False
        return self.face_sats == (
            self.cancelled_sats + self.settled_sats + self.breached_sats + self.residual_sats
        )

    def assert_principal_conserved(self) -> None:
        if not self.principal_conserved():
            raise WorkNoteError(
                f"principal conservation violated for note {self.note_id[:12]}: "
                f"face={self.face_sats} cancelled={self.cancelled_sats} settled={self.settled_sats} "
                f"breached={self.breached_sats} (payout={self.warranty_payout_sats}, "
                f"unrecovered={self.breach_unrecovered_sats}) residual={self.residual_sats}",
                "E_CONSERVATION",
            )

    def signing_body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "asset": self.asset,
            "issuer_id": self.issuer_id,
            "payee_id": self.payee_id,
            "issuer_pubkey_hex": self.issuer_pubkey_hex,
            "payee_pubkey_hex": self.payee_pubkey_hex,
            "face_sats": self.face_sats,
            "predicate_type": self.predicate_type,
            "predicate_hash_hex": self.predicate_hash_hex,
            "maturity_height": self.maturity_height,
            "maturity_ts": self.maturity_ts,
            "created_seq": self.created_seq,
            "initial_pedersen_commitment_hex": self.initial_pedersen_commitment_hex,
            "salted_spec_hash_hex": self.salted_spec_hash_hex,
        }

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(WORKNOTE_BODY_DOMAIN, self.signing_body())

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "note_id": self.note_id,
            "asset": self.asset,
            "issuer_id": self.issuer_id,
            "payee_id": self.payee_id,
            "issuer_pubkey_hex": self.issuer_pubkey_hex,
            "payee_pubkey_hex": self.payee_pubkey_hex,
            "face_sats": self.face_sats,
            "residual_sats": self.residual_sats,
            "cancelled_sats": self.cancelled_sats,
            "settled_sats": self.settled_sats,
            "breached_sats": self.breached_sats,
            "warranty_payout_sats": self.warranty_payout_sats,
            "breach_unrecovered_sats": self.breach_unrecovered_sats,
            "predicate_type": self.predicate_type,
            "predicate_terms": deepcopy(self.predicate_terms),
            "predicate_hash_hex": self.predicate_hash_hex,
            "maturity_height": self.maturity_height,
            "maturity_ts": self.maturity_ts,
            "created_seq": self.created_seq,
            "pedersen_commitment_hex": self.pedersen_commitment_hex,
            "salted_spec_hash_hex": self.salted_spec_hash_hex,
            "issuer_signature_hex": self.issuer_signature_hex,
            "state": self.state,
            "reserved_settlement_id": self.reserved_settlement_id,
            "rejected_delivery_attempts": self.rejected_delivery_attempts,
        }


def verify_work_note_signature(note: WorkNote) -> bool:
    """Statelessly verify `WorkNote.note_id` and its hedged ErgoScript-compatible Schnorr signature."""
    try:
        digest = note.signing_digest()
        if digest.hex() != note.note_id:
            return False
        if compute_predicate_hash(note.predicate_type, note.predicate_terms).hex() != note.predicate_hash_hex:
            return False
        return schnorr_verify(
            bytes.fromhex(note.issuer_signature_hex),
            digest,
            bytes.fromhex(note.issuer_pubkey_hex),
        )
    except Exception:
        return False


@dataclass(frozen=True)
class NettingPlan:
    """Deterministic multilateral cycle-netting plan with optional `V18.2` shuffle & range proofs."""

    plan_id: str
    eligible_note_ids: tuple[str, ...]
    gross_sats: int
    cancelled_sats: int
    residual_sats: int
    compression_bps: int
    compression_pct_str: str
    cancellations: dict[str, int]
    cycles: list[dict[str, Any]]
    net_positions: dict[str, int]
    residual_obligations: list[dict[str, Any]]
    direct_net_settlements: list[dict[str, Any]]
    applied: bool = False
    ledger_version: int = 0
    active_notes_digest: str = ""
    note_residuals_snapshot: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "eligible_note_ids": list(self.eligible_note_ids),
            "gross_sats": self.gross_sats,
            "cancelled_sats": self.cancelled_sats,
            "residual_sats": self.residual_sats,
            "compression_bps": self.compression_bps,
            "compression_pct_str": self.compression_pct_str,
            "cancellations": dict(self.cancellations),
            "cycles": deepcopy(self.cycles),
            "net_positions": dict(self.net_positions),
            "residual_obligations": deepcopy(self.residual_obligations),
            "direct_net_settlements": deepcopy(self.direct_net_settlements),
            "applied": self.applied,
            "ledger_version": self.ledger_version,
            "active_notes_digest": self.active_notes_digest,
        }


# ---------------------------------------------------------------------------
# Stateless Solvency Proof Verification
# ---------------------------------------------------------------------------

def verify_solvency_selective(
    proof: dict[str, Any],
    *,
    expected_view_pubkey_hex: str | None = None,
    expected_auditor_nonce: str | None = None,
    expected_liability_root_hex: str | None = None,
    expected_reserve_commitment_hex: str | None = None,
    expected_state_root_hex: str | None = None,
    expected_anchor_pubkey_hex: str | None = None,
    expected_aggregate_liability_commitment_hex: str | None = None,
    required_commitment_hexes: Sequence[str] = (),
    max_attested_reserve_sats: int | None = None,
) -> bool:
    """Statelessly verify a viewing-key selective-disclosure Pedersen solvency proof.

    Requires ZERO private keys and learns ZERO counterparty identities or individual
    note amounts. Fails closed unless the verifier supplies an external anchor
    (`expected_anchor_pubkey_hex`, `expected_state_root_hex`, or BOTH
    `expected_liability_root_hex` and `expected_reserve_commitment_hex`). Confirms:
      1. Every individual liability commitment is unique and has a valid 64-bit CDS range proof.
      2. Homomorphic sum of liability commitments equals `aggregate_liability_commitment_hex`
         (or for 0 notes, `aggregate_liability_commitment_hex` carries a valid Schnorr PoK of
         blinding proving zero value).
      3. `surplus_commitment_hex == (reserve_sats - min_reserve_floor_sats)*H - C_agg` and
         carries a valid 64-bit CDS range proof (`reserve >= liabilities + floor`).
      4. Both `liability_root_hex` (`C_liab` set + aggregate) and `reserve_commitment_hex`
         (`C_res`) match `state_root_hex`, signed by a valid `ledger_anchor_signature_hex`
         under `ledger_anchor_pubkey_hex` and matching all caller-pinned anchors/roots.
      5. Chaum-Pedersen `DHTuple` binds the viewing public key to the deterministic
         challenge point derived from `(auditor_nonce, C_agg, reserve_sats,
         min_reserve_floor_sats, note_count, liability_root, reserve_commit, state_root)`.
    """
    try:
        has_anchor = (
            expected_anchor_pubkey_hex is not None
            or expected_state_root_hex is not None
            or (expected_liability_root_hex is not None and expected_reserve_commitment_hex is not None)
        )
        if not has_anchor:
            return False
        if not isinstance(proof, dict) or proof.get("schema") != SOLVENCY_SCHEMA:
            return False
        if proof.get("nums_h_hex", "").lower() != NUMS_H_HEX:
            return False
        if proof.get("solvent") is not True:
            return False

        reserve = int(proof["reserve_sats"])
        floor = int(proof["min_reserve_floor_sats"])
        if isinstance(proof["reserve_sats"], bool) or isinstance(proof["min_reserve_floor_sats"], bool):
            return False
        if reserve < 0 or floor < 0 or reserve < floor or reserve >= (1 << 63):
            return False
        if max_attested_reserve_sats is not None:
            if isinstance(max_attested_reserve_sats, bool) or not isinstance(max_attested_reserve_sats, int):
                return False
            if reserve > max_attested_reserve_sats:
                return False
        available = reserve - floor

        note_count = int(proof["note_count"])
        if isinstance(proof["note_count"], bool) or note_count < 0:
            return False

        commits_hex = proof["liability_commitments_hex"]
        liab_rps = proof["liability_range_proofs"]
        if not isinstance(commits_hex, list) or not isinstance(liab_rps, list):
            return False
        if len(commits_hex) != note_count or len(liab_rps) != note_count:
            return False
        norm_commits = [_require_hex(c, "liability_commitments_hex[]", _HEX66_RE) for c in commits_hex]
        if len(set(norm_commits)) != len(norm_commits):
            return False
        if required_commitment_hexes:
            commit_set = set(norm_commits)
            for req_c in required_commitment_hexes:
                if _require_hex(req_c, "required_commitment_hexes[]", _HEX66_RE) not in commit_set:
                    return False

        agg_hex = _require_hex(proof["aggregate_liability_commitment_hex"], "aggregate_liability_commitment_hex", _HEX66_RE)
        surplus_hex = _require_hex(proof["surplus_commitment_hex"], "surplus_commitment_hex", _HEX66_RE)
        if expected_aggregate_liability_commitment_hex is not None:
            exp_agg_hex = _require_hex(
                expected_aggregate_liability_commitment_hex,
                "expected_aggregate_liability_commitment_hex",
                _HEX66_RE,
            )
            if exp_agg_hex == ("00" * 33):
                if note_count != 0:
                    return False
            elif not hmac.compare_digest(agg_hex, exp_agg_hex):
                return False
        agg_bytes = bytes.fromhex(agg_hex)
        surplus_bytes = bytes.fromhex(surplus_hex)
        agg_pt = decode_point(agg_bytes)
        surplus_pt = decode_point(surplus_bytes)

        # 1. Verify aggregate commitment matches sum of individual commitments (or 0-note PoK)
        if note_count == 0:
            zero_sig_hex = str(proof.get("zero_liability_sig_hex") or "")
            if len(zero_sig_hex) != 130:
                return False
            zero_msg = blake2b256(WORKNOTE_ZERO_SOLVENCY_DOMAIN + agg_bytes)
            if not schnorr_verify(bytes.fromhex(zero_sig_hex), zero_msg, agg_bytes):
                return False
        else:
            acc = None
            for c_norm, rp in zip(norm_commits, liab_rps, strict=True):
                c_bytes = bytes.fromhex(c_norm)
                acc = _point_add(acc, decode_point(c_bytes))
                if not isinstance(rp, dict):
                    return False
                if str(rp.get("commitment_hex", "")).lower() != c_norm:
                    return False
                if str(rp.get("nums_h_hex", "")).lower() != NUMS_H_HEX:
                    return False
                if str(rp.get("context_tag_hex", "")).lower() != SOLVENCY_LIAB_DOMAIN.hex():
                    return False
                if not verify_pedersen_range64(rp):
                    return False
            if acc is None or encode_point(acc) != agg_bytes:
                return False

        # 2. Verify homomorphic surplus commitment: C_surplus == available*H - C_agg
        avail_h = _point_mul(available, H_POINT) if available > 0 else None
        expected_surplus_pt = _point_add(avail_h, _point_neg(agg_pt))
        if expected_surplus_pt is None or expected_surplus_pt != surplus_pt:
            return False

        # 3. Verify 64-bit CDS range proof on C_surplus (proves available - L >= 0)
        surplus_rp = proof.get("surplus_range_proof")
        if not isinstance(surplus_rp, dict):
            return False
        if str(surplus_rp.get("commitment_hex", "")).lower() != surplus_hex:
            return False
        if str(surplus_rp.get("nums_h_hex", "")).lower() != NUMS_H_HEX:
            return False
        if str(surplus_rp.get("context_tag_hex", "")).lower() != SOLVENCY_SURPLUS_DOMAIN.hex():
            return False
        if not verify_pedersen_range64(surplus_rp):
            return False

        # 4. Verify viewing-key binding & anchored ledger state root (C_liab + C_res)
        nonce = str(proof.get("auditor_nonce", ""))
        if not nonce:
            return False
        if expected_auditor_nonce is not None and nonce != expected_auditor_nonce:
            return False
        vk_binding = proof.get("viewing_key_binding")
        if not isinstance(vk_binding, dict):
            return False
        p_view_hex = _require_hex(vk_binding.get("p_view_hex"), "p_view_hex", _HEX66_RE)
        if expected_view_pubkey_hex is not None:
            if not hmac.compare_digest(
                p_view_hex, _require_hex(expected_view_pubkey_hex, "expected_view_pubkey_hex", _HEX66_RE)
            ):
                return False

        liab_root_hex = _require_hex(proof.get("liability_root_hex"), "liability_root_hex", _HEX64_RE)
        res_commit_hex = _require_hex(proof.get("reserve_commitment_hex"), "reserve_commitment_hex", _HEX64_RE)
        state_root_hex = _require_hex(proof.get("state_root_hex"), "state_root_hex", _HEX64_RE)
        anchor_pk_hex = _require_hex(proof.get("ledger_anchor_pubkey_hex"), "ledger_anchor_pubkey_hex", _HEX66_RE)
        anchor_sig_hex = str(proof.get("ledger_anchor_signature_hex") or "").strip().lower()
        if len(anchor_sig_hex) != 130:
            return False
        anchor_pk_bytes = bytes.fromhex(anchor_pk_hex)
        validate_pubkey(anchor_pk_bytes)
        anchor_sig_bytes = bytes.fromhex(anchor_sig_hex)

        recomputed_liab_root = compute_liability_root(norm_commits).hex()
        if not hmac.compare_digest(liab_root_hex, recomputed_liab_root):
            return False
        recomputed_res_commit = compute_reserve_commitment(reserve, floor, p_view_hex).hex()
        if not hmac.compare_digest(res_commit_hex, recomputed_res_commit):
            return False
        recomputed_state_root = compute_solvency_state_root(
            view_pubkey_hex=p_view_hex,
            note_count=note_count,
            aggregate_liability_commitment_hex=agg_hex if note_count > 0 else ("00" * 33),
            liability_root_hex=liab_root_hex,
            reserve_commitment_hex=res_commit_hex,
        )
        if not hmac.compare_digest(state_root_hex, recomputed_state_root.hex()):
            return False
        if not schnorr_verify(anchor_sig_bytes, recomputed_state_root, anchor_pk_bytes):
            return False

        if expected_anchor_pubkey_hex is not None:
            if not hmac.compare_digest(
                anchor_pk_hex, _require_hex(expected_anchor_pubkey_hex, "expected_anchor_pubkey_hex", _HEX66_RE)
            ):
                return False
        if expected_liability_root_hex is not None:
            if not hmac.compare_digest(
                liab_root_hex, _require_hex(expected_liability_root_hex, "expected_liability_root_hex", _HEX64_RE)
            ):
                return False
        if expected_reserve_commitment_hex is not None:
            if not hmac.compare_digest(
                res_commit_hex, _require_hex(expected_reserve_commitment_hex, "expected_reserve_commitment_hex", _HEX64_RE)
            ):
                return False
        if expected_state_root_hex is not None:
            if not hmac.compare_digest(
                state_root_hex, _require_hex(expected_state_root_hex, "expected_state_root_hex", _HEX64_RE)
            ):
                return False

        challenge_bytes = domain_hash_cbor(
            SOLVENCY_CHALLENGE_DOMAIN,
            {
                "nonce": nonce,
                "agg_c": agg_hex,
                "reserve": reserve,
                "floor": floor,
                "note_count": note_count,
                "liability_root": liab_root_hex,
                "reserve_commit": res_commit_hex,
                "state_root": state_root_hex,
            },
        )
        r_epoch_pk = KeyPair.from_seed(challenge_bytes, domain=SOLVENCY_R_DOMAIN).pubkey
        if str(vk_binding.get("r_point_hex", "")).lower() != r_epoch_pk.hex():
            return False
        if not verify_dh_tuple(vk_binding, expected_domain=SOLVENCY_VK_DOMAIN):
            return False

        # 5. Optional disclosed aggregate total verification
        if proof.get("aggregate_total_disclosed") is True:
            total_liab = int(proof["total_liabilities_sats"])
            surplus_sats = int(proof["surplus_sats"])
            if total_liab < 0 or surplus_sats < 0 or total_liab + surplus_sats != available:
                return False
            r_tot_bytes = bytes.fromhex(str(proof["r_total_point_hex"]))
            r_tot_sig = bytes.fromhex(str(proof["r_total_sig_hex"]))
            lhs = _point_add(_point_mul(total_liab, H_POINT) if total_liab > 0 else None, decode_point(r_tot_bytes))
            if lhs is None or encode_point(lhs) != agg_bytes:
                return False
            tot_msg = blake2b256(
                WORKNOTE_TOTAL_SOLVENCY_DOMAIN
                + struct.pack(">QQQ", reserve, floor, total_liab)
                + agg_bytes
                + r_tot_bytes
            )
            if not schnorr_verify(r_tot_sig, tot_msg, r_tot_bytes):
                return False

        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Sidecar Slot 3 Sigma Reduction & VM Execution Helper
# ---------------------------------------------------------------------------

def _is_trivial_true(val: Any) -> bool:
    return isinstance(val, dict) and val.get("condition") is True


def _is_trivial_false(val: Any) -> bool:
    return isinstance(val, dict) and val.get("condition") is False


def _is_prove_dlog(val: Any, expected_pk_hex: str) -> bool:
    if not isinstance(val, dict) or "condition" in val:
        return False
    return (
        val.get("op") in (-51, 205, None)
        and str(val.get("h", "")).lower() == expected_pk_hex.lower()
        and "args" not in val
    )


def execute_breach_warranty_on_vm(
    tx_bundle: dict[str, Any],
    *,
    vm: F.OfflineErgo6VM | None = None,
    api_port: int | None = None,
    p2p_port: int | None = None,
) -> dict[str, Any]:
    """Execute a 3-input Sidecar Slot 3 breach transaction on unmodified `ergo-6.0.8.jar`.

    If `vm` is omitted, starts an isolated loopback `OfflineErgo6VM` on free ephemeral
    ports and guarantees shutdown on exit.
    """
    if vm is None:
        a_port = api_port if api_port is not None else find_free_loopback_port()
        p_port = p2p_port if p2p_port is not None else find_free_loopback_port()
        if p_port == a_port:
            p_port = find_free_loopback_port()
        with F.OfflineErgo6VM(api_port=a_port, p2p_port=p_port) as local_vm:
            return execute_breach_warranty_on_vm(tx_bundle, vm=local_vm)

    ins = tx_bundle["inputs"]
    outs = tx_bundle["outputs"]
    exts = tx_bundle["extensions"]
    data_boxes = tx_bundle.get("data_boxes") or []
    height = int(tx_bundle["height"])
    tx_id = str(tx_bundle["tx_id"])
    script_names: list[str] = list(tx_bundle["input_script_names"])
    expected_claimant_pk_hex = str(tx_bundle["claimant_pubkey_hex"]).lower()
    expected_blind_pk_hex = tx_bundle.get("expected_blind_pubkey_hex")

    reductions: list[dict[str, Any]] = []
    all_ok = True
    total_cost = 0
    for idx, (box, cname) in enumerate(zip(ins, script_names, strict=True)):
        src = F.load_contract_source(cname)
        ctx = F.make_ergo_like_context(
            height=height,
            boxes_to_spend=ins,
            outputs=outs,
            self_index=idx,
            extensions=exts,
            data_boxes=data_boxes,
            tx_id=tx_id,
        )
        res = vm.execute_with_context(src, ctx, tree_version=1)
        val = res["value"]
        cost = int(res["cost"])
        total_cost += cost
        if _is_trivial_false(val):
            input_ok = False
        elif idx == 0:
            input_ok = _is_trivial_true(val)
        elif idx == 1:
            input_ok = _is_prove_dlog(val, expected_claimant_pk_hex)
        elif expected_blind_pk_hex is not None:
            input_ok = _is_prove_dlog(val, str(expected_blind_pk_hex).lower())
        else:
            input_ok = _is_trivial_true(val)
        if not input_ok:
            all_ok = False
        reductions.append(
            {
                "index": idx,
                "script": cname,
                "cost": cost,
                "accepted": input_ok,
                "result": val,
                "box_bytes": F.box_byte_size(box),
            }
        )

    return {
        "verified": all_ok,
        "exit_code": 0 if all_ok else 1,
        "ergo_version": vm.version,
        "jar_sha256": F.EXPECTED_JAR_SHA256,
        "tx_id": tx_id,
        "height": height,
        "predicate_contract": tx_bundle["predicate_contract"],
        "total_cost": total_cost,
        "reductions": reductions,
        "input_box_bytes": [F.box_byte_size(b) for b in ins],
        "output_box_bytes": [F.box_byte_size(o) for o in outs],
    }


# ---------------------------------------------------------------------------
# WorkNoteLedger
# ---------------------------------------------------------------------------

class WorkNoteLedger:
    """In-memory deterministic ledger for zero-arbiter `valun-worknote/1` work-backed credit."""

    def __init__(
        self,
        *,
        network: str = "regtest",
        vault_nft_id: bytes | None = None,
        bill_auth_token_id: bytes | None = None,
        sat_to_unit_scale: int = SAT_TO_WARRANT_UNIT,
        zktls_verifier: AttestedZkTlsQuorumVerifier | None = None,
        warrant_quorum: F.FrostQuorum | None = None,
        v182_roll_floor: int = DEFAULT_V182_FLOOR,
        vault_reserve_nanoerg: int = DEFAULT_VAULT_RESERVE_NANOERG,
        slot3_epoch_cap_nanoerg: int = DEFAULT_SLOT3_EPOCH_CAP_NANOERG,
        vault_maturity_height: int = DEFAULT_VAULT_MATURITY,
        netting_epoch_sec: int = DEFAULT_NETTING_EPOCH_SEC,
        l1_checkpoint_cadence_sec: int = L1_CHECKPOINT_CADENCE_SEC,
        early_flush_surety_utilization: float = EARLY_FLUSH_SURETY_UTILIZATION,
        anchor_keypair: KeyPair | None = None,
        clock_fn: Callable[[], float] | None = None,
        auto_flush_netting: bool = False,
    ) -> None:
        net = str(network).strip().lower()
        if net not in BTC_NETWORK_HRP:
            raise WorkNoteError(f"unsupported Bitcoin network {net!r}", "E_INVALID_NETWORK")
        self.network = net
        self.vault_nft_id = bytes(vault_nft_id) if vault_nft_id is not None else bytes.fromhex("31" * 32)
        self.bill_auth_token_id = (
            bytes(bill_auth_token_id) if bill_auth_token_id is not None else bytes.fromhex("32" * 32)
        )
        if len(self.vault_nft_id) != 32 or len(self.bill_auth_token_id) != 32:
            raise WorkNoteError("vault_nft_id and bill_auth_token_id must be 32 bytes", "E_INVALID_PARAM")
        self.sat_to_unit_scale = _require_int(sat_to_unit_scale, "sat_to_unit_scale", 1, 10**12)
        self.v182_roll_floor = _require_int(v182_roll_floor, "v182_roll_floor", 1_000, 1 << 60)
        self._zktls_verifier = zktls_verifier
        self._warrant_quorum = warrant_quorum

        self._lock = threading.RLock()
        self._seq = 0
        self._ledger_version = 0
        self._agents: dict[str, AgentAccount] = {}
        self._notes: dict[str, WorkNote] = {}
        self._netting_plans: dict[str, NettingPlan] = {}
        self._applied_plan_ids: set[str] = set()
        self._settlement_txs: dict[str, BitcoinSettlementTx] = {}
        self._settlement_receipts: dict[str, dict[str, Any]] = {}
        self._settlement_reservations: dict[str, dict[str, tuple[str, int]]] = {}
        self._note_pending_settlement: dict[str, str] = {}
        self._cancelled_settlement_ids: set[str] = set()
        self._broadcasting_settlement_ids: set[str] = set()
        self._consumed_delivery_transcripts: set[tuple[str, str]] = set()
        self._breach_receipts: dict[str, dict[str, Any]] = {}
        self._anchor_kp: KeyPair = (
            anchor_keypair
            if anchor_keypair is not None
            else KeyPair.from_seed(SOLVENCY_ANCHOR_SEED_DOMAIN + self.vault_nft_id)
        )

        # Sidecar Slot 3 stateful tracking (vault balance + insert-only spent-warrant AVL+)
        self._vault_floor = 2 * F.PAD_NANOERG
        self._vault_value = self._vault_floor + _require_int(
            vault_reserve_nanoerg, "vault_reserve_nanoerg", F.PAD_NANOERG, F.VAULT_LIMIT_NANOERG
        )
        self._vault_maturity = _require_int(vault_maturity_height, "vault_maturity_height", 10_000, 2_147_474_287)
        self._vault_base_h = max(1_000, self._vault_maturity - 10_000)
        self._slot3_max_cap = _require_int(
            slot3_epoch_cap_nanoerg, "slot3_epoch_cap_nanoerg", F.UNIT_NANOERG, F.VAULT_LIMIT_NANOERG
        )
        self.netting_epoch_sec = _require_int(netting_epoch_sec, "netting_epoch_sec", 1, 86_400)
        self.l1_checkpoint_cadence_sec = _require_int(l1_checkpoint_cadence_sec, "l1_checkpoint_cadence_sec", 1, 86_400)
        if isinstance(early_flush_surety_utilization, bool) or not (0.0 < float(early_flush_surety_utilization) <= 1.0):
            raise WorkNoteError("early_flush_surety_utilization must be in (0.0, 1.0]", "E_INVALID_PARAM")
        self.early_flush_surety_utilization = float(early_flush_surety_utilization)
        flush_frac = Fraction(str(early_flush_surety_utilization))
        self._early_flush_num = flush_frac.numerator
        self._early_flush_den = flush_frac.denominator
        self._clock_fn: Callable[[], float] = clock_fn if clock_fn is not None else time.monotonic
        self.auto_flush_netting = bool(auto_flush_netting)
        init_t = float(self._clock_fn())
        self._last_netting_epoch_ts: float = init_t
        self._last_l1_checkpoint_ts: float = init_t
        self._cadence_events: list[dict[str, Any]] = []
        self._netting_flush_due: bool = False
        self._l1_checkpoint_due: bool = False
        self._flush_due_reason: str | None = None
        self._last_auto_netting_plan: NettingPlan | None = None
        self._last_auto_flush_version: int = -1
        self._slot3_last_h = 0
        self._slot3_epoch_paid = 0
        self._slot3_avl = F.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        self._spent_warrants: set[bytes] = set()
        self._vault_tx_id = "10" * 32
        self._slot3_tx_id = "20" * 32
        self._vault_creation_h = self._vault_base_h - 500
        self._slot3_creation_h = self._vault_base_h - 500
        self._compiled_v20: dict[str, dict[str, Any]] | None = None
        self._compiled_v182: dict[str, Any] | None = None
        self._btc_canonical_headers: dict[int, str] = {}
        self._btc_canonical_times: dict[int, int] = {}
        self._btc_canonical_work: dict[int, int] = {}
        self._btc_relay_prover: RelayAVLProver | None = None
        self._btc_relay_digest_hex: str | None = None
        self._btc_relay_tip_height: int = 0
        self._btc_relay_tip_work: int = 0

    def anchor_bitcoin_headers(
        self,
        *,
        start_height: int,
        headers_hex: Sequence[str],
        init_cum_work: int = 1 << 80,
        prior_hash: str | None = None,
        prior_timestamps: Sequence[int] | None = None,
    ) -> dict[str, Any]:
        """Anchor or advance the ledger's canonical Bitcoin header relay AVL root for SPV verification."""
        _require_int(start_height, "start_height", 1, 100_000_000)
        if not headers_hex:
            raise WorkNoteError("headers_hex must be non-empty", "E_INVALID_PARAM")
        with self._lock:
            extending = (
                self._btc_relay_prover is not None
                and start_height == self._btc_relay_tip_height + 1
                and self._btc_relay_tip_height in self._btc_canonical_headers
            )
            if extending:
                staged_prover = deepcopy(self._btc_relay_prover)
                assert staged_prover is not None
                staged_headers = dict(self._btc_canonical_headers)
                staged_times = dict(self._btc_canonical_times)
                staged_work = dict(self._btc_canonical_work)
                prev_hash_expected: str | None = self._btc_canonical_headers[self._btc_relay_tip_height]
                cur_work = self._btc_relay_tip_work
                recent_times = [
                    self._btc_canonical_times[h]
                    for h in range(max(1, start_height - 11), start_height)
                    if h in self._btc_canonical_times
                ]
            else:
                staged_prover = RelayAVLProver(key_length=8, value_length_opt=96)
                staged_headers = {}
                staged_times = {}
                staged_work = {}
                prev_hash_expected = (
                    _require_hex(prior_hash, "prior_hash", _HEX64_RE) if prior_hash is not None else None
                )
                cur_work = int(init_cum_work)
                recent_times = (
                    [_require_int(ts, "prior_timestamps[]", 0, (1 << 32) - 1) for ts in prior_timestamps][-11:]
                    if prior_timestamps is not None
                    else []
                )

            has_full_mtp = len(recent_times) >= 11
            tip_h = start_height - 1
            tip_hash = prev_hash_expected or ""
            for idx, raw_hex in enumerate(headers_hex):
                h = start_height + idx
                try:
                    info = _parse_and_check_header_for_network(bytes.fromhex(raw_hex.strip()), self.network)
                except (ValueError, BtcSpvError) as exc:
                    raise WorkNoteError(f"invalid canonical header at height {h}: {exc}", "E_BAD_HEADER") from exc
                if prev_hash_expected is not None and not hmac.compare_digest(
                    info["prev_hash_internal"][::-1].hex(), prev_hash_expected
                ):
                    raise WorkNoteError(f"broken canonical header link at height {h}", "E_CHAIN_LINK")
                if recent_times:
                    _check_header_mtp(
                        int(info["n_time"]),
                        recent_times,
                        network=self.network,
                        strict_full_window=has_full_mtp,
                        label=f"canonical header at height {h}",
                    )
                if idx > 0 or extending:
                    cur_work += header_work(info["n_bits"])
                k8, v96 = relay_avl_entry(h, info, cur_work)
                staged_prover.insert(k8, v96)
                staged_headers[h] = info["block_hash"]
                staged_times[h] = int(info["n_time"])
                staged_work[h] = cur_work
                prev_hash_expected = info["block_hash"]
                recent_times = (recent_times + [int(info["n_time"])])[-11:]
                tip_h = h
                tip_hash = info["block_hash"]

            if not extending and self._btc_relay_prover is not None and cur_work <= self._btc_relay_tip_work:
                raise WorkNoteError(
                    f"reorg chainwork {cur_work} does not exceed canonical tip work {self._btc_relay_tip_work}",
                    "E_INSUFFICIENT_CHAINWORK",
                )

            staged_prover.generate_proof()
            digest_hex = staged_prover.digest().hex()
            self._btc_relay_prover = staged_prover
            self._btc_canonical_headers = staged_headers
            self._btc_canonical_times = staged_times
            self._btc_canonical_work = staged_work
            self._btc_relay_digest_hex = digest_hex
            self._btc_relay_tip_height = tip_h
            self._btc_relay_tip_work = cur_work
            return {
                "tip_height": tip_h,
                "tip_hash": tip_hash,
                "tip_work": cur_work,
                "relay_digest_hex": digest_hex,
                "header_count": len(staged_headers),
            }

    def _canonical_prior_timestamps_locked(self, btc_height: int) -> list[int] | None:
        if not self._btc_canonical_times:
            return None
        prior = [
            self._btc_canonical_times[h]
            for h in range(max(1, btc_height - 11), btc_height)
            if h in self._btc_canonical_times
        ]
        return prior or None

    def set_zktls_verifier(self, verifier: AttestedZkTlsQuorumVerifier) -> None:
        self._zktls_verifier = verifier

    def set_warrant_quorum(self, quorum: F.FrostQuorum) -> None:
        self._warrant_quorum = quorum

    @property
    def ledger_version(self) -> int:
        with self._lock:
            return self._ledger_version

    @property
    def anchor_pubkey_hex(self) -> str:
        return self._anchor_kp.pubkey.hex()

    @property
    def netting_flush_due(self) -> bool:
        with self._lock:
            return self._netting_flush_due

    @property
    def l1_checkpoint_due(self) -> bool:
        with self._lock:
            return self._l1_checkpoint_due

    @property
    def flush_due_reason(self) -> str | None:
        with self._lock:
            return self._flush_due_reason

    @property
    def cadence_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return deepcopy(self._cadence_events)

    @property
    def last_auto_netting_plan(self) -> NettingPlan | None:
        with self._lock:
            return self._last_auto_netting_plan

    def _active_notes_digest(self) -> str:
        rows = [
            (
                n.note_id,
                n.state,
                n.residual_sats,
                n.cancelled_sats,
                n.settled_sats,
                n.breached_sats,
                n.warranty_payout_sats,
                n.breach_unrecovered_sats,
                n.reserved_settlement_id or "",
            )
            for n in sorted(self._notes.values(), key=lambda x: x.created_seq)
        ]
        return domain_hash_cbor(NETTING_DIGEST_DOMAIN, {"notes": rows}).hex()

    def accounting_summary(self) -> dict[str, Any]:
        """Return exact ledger-wide integer conservation totals across all notes."""
        with self._lock:
            notes = list(self._notes.values())
            for note in notes:
                note.assert_principal_conserved()
            gross_face = sum(n.face_sats for n in notes)
            cancelled = sum(n.cancelled_sats for n in notes)
            settled = sum(n.settled_sats for n in notes)
            breached = sum(n.breached_sats for n in notes)
            warranty_payout = sum(n.warranty_payout_sats for n in notes)
            breach_unrecovered = sum(n.breach_unrecovered_sats for n in notes)
            active_residual = sum(n.residual_sats for n in notes)
            conserved = (
                breached == warranty_payout + breach_unrecovered
                and gross_face == cancelled + settled + breached + active_residual
            )
            return {
                "note_count": len(notes),
                "gross_face_sats": gross_face,
                "cancelled_sats": cancelled,
                "settled_sats": settled,
                "breached_sats": breached,
                "warranty_payout_sats": warranty_payout,
                "breach_unrecovered_sats": breach_unrecovered,
                "active_residual_sats": active_residual,
                "conserved": conserved,
            }

    def _read_cadence_clock_locked(self, trigger: str) -> float | None:
        try:
            cur = float(self._clock_fn())
            if cur != cur or cur in (float("inf"), float("-inf")):
                raise ValueError("non-finite cadence clock reading")
            return cur
        except Exception as exc:
            self._cadence_events.append(
                {
                    "kind": "CADENCE_CLOCK_FAILED",
                    "trigger": trigger,
                    "error_code": getattr(exc, "error_code", "E_CLOCK"),
                    "error": str(exc),
                    "ledger_version": self._ledger_version,
                }
            )
            return None

    def _refresh_cadence_locked(
        self,
        trigger: str,
        *,
        now: float | None = None,
        allow_auto_flush: bool = True,
    ) -> dict[str, Any]:
        if now is None:
            cur_opt = self._read_cadence_clock_locked(trigger)
            if cur_opt is None:
                return {
                    "flush_due": self._netting_flush_due,
                    "flush_reason": self._flush_due_reason,
                    "checkpoint_due": self._l1_checkpoint_due,
                    "netting_epoch_elapsed_sec": 0.0,
                    "l1_checkpoint_elapsed_sec": 0.0,
                }
            cur = cur_opt
        else:
            cur = float(now)
        net_elapsed = max(0.0, cur - self._last_netting_epoch_ts)
        ckpt_elapsed = max(0.0, cur - self._last_l1_checkpoint_ts)
        surety_hit = self._slot3_max_cap > 0 and (
            self._slot3_epoch_paid * self._early_flush_den >= self._slot3_max_cap * self._early_flush_num
        )
        epoch_hit = net_elapsed >= self.netting_epoch_sec
        flush_due = self.should_flush_netting_epoch(elapsed_sec=net_elapsed, surety_utilized_nanoerg=self._slot3_epoch_paid)
        ckpt_due = self.should_anchor_l1_checkpoint(elapsed_sec=ckpt_elapsed)
        reason = "surety_utilization" if surety_hit else ("netting_epoch_elapsed" if epoch_hit else None)

        self._netting_flush_due = flush_due
        self._flush_due_reason = reason
        self._l1_checkpoint_due = ckpt_due

        if flush_due:
            self._cadence_events.append(
                {
                    "kind": "NETTING_FLUSH_DUE",
                    "trigger": trigger,
                    "reason": reason,
                    "elapsed_sec": net_elapsed,
                    "surety_utilized_nanoerg": self._slot3_epoch_paid,
                    "surety_cap_nanoerg": self._slot3_max_cap,
                    "ledger_version": self._ledger_version,
                }
            )
            if self.auto_flush_netting and allow_auto_flush and self._last_auto_flush_version != self._ledger_version:
                has_eligible = any(
                    n.state in (STATE_DELIVERED, STATE_NETTED_PARTIAL)
                    and n.residual_sats > 0
                    and n.note_id not in self._note_pending_settlement
                    for n in self._notes.values()
                )
                if has_eligible:
                    self._last_auto_flush_version = self._ledger_version
                    try:
                        plan = self.compute_netting_plan(include_v182_proofs=False, apply=True)
                    except Exception as exc:
                        self._cadence_events.append(
                            {
                                "kind": "NETTING_AUTO_FLUSH_FAILED",
                                "trigger": trigger,
                                "reason": reason,
                                "error_code": getattr(exc, "error_code", "E_NETTING"),
                                "error": str(exc),
                                "ledger_version": self._ledger_version,
                            }
                        )
                    else:
                        self._last_auto_netting_plan = plan
                        self._cadence_events.append(
                            {
                                "kind": "NETTING_AUTO_FLUSHED",
                                "trigger": trigger,
                                "reason": reason,
                                "plan_id": plan.plan_id,
                                "cancelled_sats": plan.cancelled_sats,
                                "ledger_version": self._ledger_version,
                            }
                        )
                        self._last_auto_flush_version = self._ledger_version
                else:
                    self._last_netting_epoch_ts = cur
                    if not surety_hit:
                        self._netting_flush_due = False
                        self._flush_due_reason = None

        if ckpt_due:
            self._cadence_events.append(
                {
                    "kind": "L1_CHECKPOINT_DUE",
                    "trigger": trigger,
                    "elapsed_sec": ckpt_elapsed,
                    "cadence_sec": self.l1_checkpoint_cadence_sec,
                    "ledger_version": self._ledger_version,
                }
            )

        return {
            "flush_due": self._netting_flush_due,
            "flush_reason": self._flush_due_reason,
            "checkpoint_due": self._l1_checkpoint_due,
            "netting_epoch_elapsed_sec": net_elapsed,
            "l1_checkpoint_elapsed_sec": ckpt_elapsed,
        }

    def cadence_status(self, *, now: float | None = None) -> dict[str, Any]:
        """Evaluate current netting-epoch (30 s / 50% surety) and L1 checkpoint (120 s) cadence state."""
        with self._lock:
            cur = float(self._clock_fn()) if now is None else float(now)
            net_elapsed = max(0.0, cur - self._last_netting_epoch_ts)
            ckpt_elapsed = max(0.0, cur - self._last_l1_checkpoint_ts)
            surety_hit = self._slot3_max_cap > 0 and (
                self._slot3_epoch_paid * self._early_flush_den >= self._slot3_max_cap * self._early_flush_num
            )
            flush_due = self.should_flush_netting_epoch(
                elapsed_sec=net_elapsed, surety_utilized_nanoerg=self._slot3_epoch_paid
            )
            ckpt_due = self.should_anchor_l1_checkpoint(elapsed_sec=ckpt_elapsed)
            reason = "surety_utilization" if surety_hit else ("netting_epoch_elapsed" if net_elapsed >= self.netting_epoch_sec else None)
            return {
                "flush_due": flush_due,
                "flush_reason": reason,
                "checkpoint_due": ckpt_due,
                "netting_epoch_elapsed_sec": net_elapsed,
                "l1_checkpoint_elapsed_sec": ckpt_elapsed,
                "netting_epoch_sec": self.netting_epoch_sec,
                "l1_checkpoint_cadence_sec": self.l1_checkpoint_cadence_sec,
                "surety_utilized_nanoerg": self._slot3_epoch_paid,
                "surety_cap_nanoerg": self._slot3_max_cap,
            }

    def mark_l1_checkpoint_anchored(self, *, now: float | None = None) -> dict[str, Any]:
        """Record an L1 checkpoint anchor, resetting the 120 s checkpoint cadence timer."""
        with self._lock:
            cur = float(self._clock_fn()) if now is None else float(now)
            self._last_l1_checkpoint_ts = cur
            self._l1_checkpoint_due = False
            evt = {
                "kind": "L1_CHECKPOINT_ANCHORED",
                "ledger_version": self._ledger_version,
                "timestamp": cur,
            }
            self._cadence_events.append(evt)
            return deepcopy(evt)

    def get_solvency_anchor(self, agent_id: str) -> dict[str, Any]:
        """Return a signed ledger state-root anchor committing to both `C_liab` and `C_res` for `agent_id`."""
        with self._lock:
            agent = self.get_agent(agent_id)
            active = [
                n
                for n in self._notes.values()
                if n.issuer_id == agent.agent_id
                and n.state in (STATE_ISSUED, STATE_DELIVERED, STATE_NETTED_PARTIAL, STATE_PENDING_BTC_SETTLEMENT)
                and n.residual_sats > 0
            ]
            active.sort(key=lambda n: n.pedersen_commitment_hex)
            commits = [n.pedersen_commitment_hex for n in active]
            liab_root_hex = compute_liability_root(commits).hex()
            if not active:
                agg_hex = "00" * 33
            else:
                acc = None
                for c_hex in commits:
                    acc = _point_add(acc, decode_point(bytes.fromhex(c_hex)))
                if acc is None:
                    raise WorkNoteError("degenerate aggregate liability commitment", "E_CRYPTO")
                agg_hex = encode_point(acc).hex()
            res_commit_hex = compute_reserve_commitment(
                agent.reserve_sats, agent.min_reserve_floor_sats, agent.view_pubkey_hex
            ).hex()
            state_root = compute_solvency_state_root(
                view_pubkey_hex=agent.view_pubkey_hex,
                note_count=len(active),
                aggregate_liability_commitment_hex=agg_hex,
                liability_root_hex=liab_root_hex,
                reserve_commitment_hex=res_commit_hex,
            )
            sig65 = sign_work_note_digest(
                self._anchor_kp.secret_bytes,
                self._anchor_kp.pubkey,
                state_root,
                domain=SOLVENCY_ANCHOR_SIGN_DOMAIN,
            )
            return {
                "schema": SOLVENCY_ANCHOR_SCHEMA,
                "ledger_version": self._ledger_version,
                "view_pubkey_hex": agent.view_pubkey_hex,
                "note_count": len(active),
                "aggregate_liability_commitment_hex": agg_hex,
                "liability_root_hex": liab_root_hex,
                "reserve_commitment_hex": res_commit_hex,
                "state_root_hex": state_root.hex(),
                "ledger_anchor_pubkey_hex": self._anchor_kp.pubkey.hex(),
                "ledger_anchor_signature_hex": sig65.hex(),
            }

    def _get_warrant_quorum(self) -> F.FrostQuorum:
        if self._warrant_quorum is None:
            self._warrant_quorum = F.FrostQuorum.run_dkg(b"valun/worknote/warrant-quorum/1", self.vault_nft_id)
        return self._warrant_quorum

    def _load_contracts(self) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
        if self._compiled_v20 is None:
            self._compiled_v20 = v20.load_v20_all_covenant_metadata()
        if self._compiled_v182 is None:
            self._compiled_v182 = load_v182_covenant_metadata()["covenant"]
        return self._compiled_v20, self._compiled_v182

    # ------------------------------------------------------------------
    # Agent Registration
    # ------------------------------------------------------------------

    def register_agent(
        self,
        agent_id: str,
        *,
        reserve_sats: int = 0,
        min_reserve_floor_sats: int = 0,
        seed: bytes | None = None,
    ) -> dict[str, Any]:
        """Register an agent with isolated spend/view/Bitcoin keys; return public metadata only."""
        if not isinstance(agent_id, str) or not _AGENT_ID_RE.match(agent_id):
            raise WorkNoteError(f"invalid agent_id {agent_id!r}", "E_INVALID_AGENT")
        _require_int(reserve_sats, "reserve_sats", 0, MAX_NOTE_SATS)
        _require_int(min_reserve_floor_sats, "min_reserve_floor_sats", 0, MAX_NOTE_SATS)
        with self._lock:
            if agent_id in self._agents:
                raise WorkNoteError(f"agent {agent_id!r} already registered", "E_DUPLICATE_AGENT")
            if seed is not None:
                identity = StealthIdentity.from_seed(bytes(seed))
                btc_sk_int = F.det_scalar(b"valun/worknote/btc-key/1:" + bytes(seed))
                btc_secret = btc_sk_int.to_bytes(32, "big")
            else:
                identity = StealthIdentity.generate()
                btc_secret = _rand_scalar().to_bytes(32, "big")
            acct = AgentAccount(
                agent_id=agent_id,
                identity=identity,
                btc_secret32=btc_secret,
                btc_xonly32=bip340_pubkey(btc_secret),
                reserve_sats=reserve_sats,
                min_reserve_floor_sats=min_reserve_floor_sats,
            )
            self._agents[agent_id] = acct
            return acct.to_public_dict()

    def get_agent(self, agent_id: str) -> AgentAccount:
        acct = self._agents.get(agent_id)
        if acct is None:
            raise WorkNoteError(f"unknown agent {agent_id!r}", "E_UNKNOWN_AGENT")
        return acct

    def update_agent_reserve(
        self,
        agent_id: str,
        reserve_sats: int,
        *,
        min_reserve_floor_sats: int | None = None,
    ) -> dict[str, Any]:
        checked_reserve = _require_int(reserve_sats, "reserve_sats", 0, MAX_NOTE_SATS)
        checked_floor = (
            _require_int(min_reserve_floor_sats, "min_reserve_floor_sats", 0, MAX_NOTE_SATS)
            if min_reserve_floor_sats is not None
            else None
        )
        with self._lock:
            acct = self.get_agent(agent_id)
            acct.reserve_sats = checked_reserve
            if checked_floor is not None:
                acct.min_reserve_floor_sats = checked_floor
            self._ledger_version += 1
            return acct.to_public_dict()

    def get_note(self, note_id: str) -> WorkNote:
        nid = _require_hex(note_id, "note_id", _HEX64_RE)
        note = self._notes.get(nid)
        if note is None:
            raise WorkNoteError(f"unknown note_id {nid}", "E_UNKNOWN_NOTE")
        return note

    def list_notes(self, *, state: str | None = None) -> list[WorkNote]:
        with self._lock:
            items = sorted(self._notes.values(), key=lambda n: n.created_seq)
            if state is not None:
                items = [n for n in items if n.state == state]
            return items

    def get_breach_receipt(self, claim_id: str) -> dict[str, Any]:
        rec = self._breach_receipts.get(claim_id)
        if rec is None:
            raise WorkNoteError(f"unknown breach claim_id {claim_id!r}", "E_UNKNOWN_CLAIM")
        return deepcopy(rec)

    def get_settlement_receipt(self, settlement_id: str) -> dict[str, Any]:
        rec = self._settlement_receipts.get(settlement_id)
        if rec is None:
            raise WorkNoteError(f"unknown settlement_id {settlement_id!r}", "E_UNKNOWN_SETTLEMENT")
        return deepcopy(rec)

    # ------------------------------------------------------------------
    # 1. Issue Signed WorkNote
    # ------------------------------------------------------------------

    def validate_issue_note(
        self,
        *,
        issuer_id: str,
        payee_id: str,
        face_sats: int,
        predicate_type: str,
        predicate_terms: dict[str, Any],
        maturity_height: int,
        maturity_ts: int,
        work_spec: str = "",
    ) -> tuple[AgentAccount, AgentAccount, dict[str, Any]]:
        """Validate all `issue_note` ledger invariants without mutating state."""
        with self._lock:
            issuer = self.get_agent(issuer_id)
            payee = self.get_agent(payee_id)
            if issuer.agent_id == payee.agent_id:
                raise WorkNoteError("self-owed work notes are forbidden", "E_SELF_NOTE")
            _require_int(face_sats, "face_sats", 1, MAX_NOTE_SATS)
            _require_int(maturity_height, "maturity_height", 1, (1 << 31) - 1)
            _require_int(maturity_ts, "maturity_ts", 1, MAX_MATURITY_TS)
            if not isinstance(work_spec, str) or len(work_spec) > 4096:
                raise WorkNoteError("work_spec must be a string <= 4096 chars", "E_INVALID_PARAM")
            norm_terms = _validate_predicate_terms(predicate_type, predicate_terms)
            return issuer, payee, norm_terms

    def issue_note(
        self,
        *,
        issuer_id: str,
        payee_id: str,
        face_sats: int,
        predicate_type: str,
        predicate_terms: dict[str, Any],
        maturity_height: int,
        maturity_ts: int,
        work_spec: str = "",
        aux_rand: bytes | None = None,
    ) -> WorkNote:
        """Issue and sign a `valun-worknote/1` obligation using `hedged_nonce_scalar`."""
        with self._lock:
            issuer, payee, norm_terms = self.validate_issue_note(
                issuer_id=issuer_id,
                payee_id=payee_id,
                face_sats=face_sats,
                predicate_type=predicate_type,
                predicate_terms=predicate_terms,
                maturity_height=maturity_height,
                maturity_ts=maturity_ts,
                work_spec=work_spec,
            )
            pred_hash_hex = compute_predicate_hash(predicate_type, norm_terms).hex()

            blinding_r = _rand_scalar()
            commit33, _ = pedersen_commit(face_sats, blinding_r)
            commit_hex = commit33.hex()

            salt16 = os.urandom(16)
            salted_spec_hex = blake2b256(salt16 + work_spec.encode("utf-8")).hex()

            seq = self._seq + 1
            body = {
                "schema": WORKNOTE_SCHEMA,
                "asset": ASSET_BTC_SAT,
                "issuer_id": issuer.agent_id,
                "payee_id": payee.agent_id,
                "issuer_pubkey_hex": issuer.spend_pubkey_hex,
                "payee_pubkey_hex": payee.spend_pubkey_hex,
                "face_sats": face_sats,
                "predicate_type": predicate_type,
                "predicate_hash_hex": pred_hash_hex,
                "maturity_height": maturity_height,
                "maturity_ts": maturity_ts,
                "created_seq": seq,
                "initial_pedersen_commitment_hex": commit_hex,
                "salted_spec_hash_hex": salted_spec_hex,
            }
            digest32 = domain_hash_cbor(WORKNOTE_BODY_DOMAIN, body)
            sig65 = sign_work_note_digest(
                issuer.spend_kp.secret_bytes,
                issuer.spend_kp.pubkey,
                digest32,
                aux_rand=aux_rand,
            )

            note = WorkNote(
                note_id=digest32.hex(),
                issuer_id=issuer.agent_id,
                payee_id=payee.agent_id,
                issuer_pubkey_hex=issuer.spend_pubkey_hex,
                payee_pubkey_hex=payee.spend_pubkey_hex,
                face_sats=face_sats,
                residual_sats=face_sats,
                cancelled_sats=0,
                settled_sats=0,
                predicate_type=predicate_type,
                predicate_terms=norm_terms,
                predicate_hash_hex=pred_hash_hex,
                maturity_height=maturity_height,
                maturity_ts=maturity_ts,
                created_seq=seq,
                pedersen_commitment_hex=commit_hex,
                initial_pedersen_commitment_hex=commit_hex,
                salted_spec_hash_hex=salted_spec_hex,
                issuer_signature_hex=sig65.hex(),
                state=STATE_ISSUED,
                _blinding_r=blinding_r,
            )
            note.assert_principal_conserved()
            self._seq = seq
            self._notes[note.note_id] = note
            self._ledger_version += 1
            self._refresh_cadence_locked("issue_note")
            return note

    # ------------------------------------------------------------------
    # 2. Attach & Verify Deterministic Delivery Proof
    # ------------------------------------------------------------------

    def submit_delivery_proof(
        self,
        note_id: str,
        proof_payload: dict[str, Any],
        *,
        now_ts: int | None = None,
        verifier: AttestedZkTlsQuorumVerifier | None = None,
    ) -> WorkNote:
        """Deterministically verify and attach a delivery proof; transitions `ISSUED -> DELIVERED`."""
        with self._lock:
            note = self.get_note(note_id)
            if note.state != STATE_ISSUED:
                raise WorkNoteError(
                    f"note {note.note_id[:12]} is in state {note.state}, expected ISSUED",
                    "E_INVALID_STATE",
                )
            if not isinstance(proof_payload, dict):
                raise WorkNoteError("proof_payload must be an object", "E_INVALID_PARAM")
            _assert_no_floats(proof_payload, "proof_payload")

            try:
                if now_ts is not None:
                    ts_val = _require_int(now_ts, "now_ts", 0, (1 << 63) - 1)
                    if ts_val > note.maturity_ts:
                        raise WorkNoteError(
                            f"delivery timestamp {ts_val} exceeds maturity_ts {note.maturity_ts}",
                            "E_DELIVERY_LATE",
                        )
                if note.predicate_type == PREDICATE_ARTIFACT:
                    verified_rec = self._verify_artifact_delivery(note, proof_payload)
                elif note.predicate_type == PREDICATE_GIT_CI:
                    verified_rec = self._verify_git_ci_delivery(note, proof_payload, verifier=verifier)
                elif note.predicate_type == PREDICATE_BTC_SPV:
                    verified_rec = self._verify_btc_spv_delivery(note, proof_payload)
                else:
                    raise WorkNoteError(f"unsupported predicate {note.predicate_type}", "E_INVALID_PREDICATE")
            except WorkNoteError as exc:
                note.rejected_delivery_attempts += 1
                note.last_rejection_reason = str(exc)
                raise

            note.delivery_proof = verified_rec
            note.state = STATE_DELIVERED
            self._ledger_version += 1
            self._refresh_cadence_locked("submit_delivery_proof")
            return note

    def _verify_artifact_delivery(self, note: WorkNote, payload: dict[str, Any]) -> dict[str, Any]:
        terms = note.predicate_terms
        if "artifact_bytes" in payload and payload["artifact_bytes"] is not None:
            if not isinstance(payload["artifact_bytes"], (bytes, bytearray)):
                raise WorkNoteError("artifact_bytes must be raw bytes", "E_DELIVERY_PROOF_INVALID")
            raw = bytes(payload["artifact_bytes"])
        elif "artifact_hex" in payload and payload["artifact_hex"] is not None:
            if not isinstance(payload["artifact_hex"], str):
                raise WorkNoteError("artifact_hex must be a hex string", "E_DELIVERY_PROOF_INVALID")
            try:
                raw = bytes.fromhex(payload["artifact_hex"].strip())
            except ValueError as exc:
                raise WorkNoteError("artifact_hex is not valid hex", "E_DELIVERY_PROOF_INVALID") from exc
        elif "artifact_text" in payload and payload["artifact_text"] is not None:
            if not isinstance(payload["artifact_text"], str):
                raise WorkNoteError("artifact_text must be a UTF-8 string", "E_DELIVERY_PROOF_INVALID")
            raw = payload["artifact_text"].encode("utf-8")
        else:
            raise WorkNoteError(
                "artifact delivery requires raw preimage (artifact_bytes, artifact_hex, or artifact_text); bare hash rejected",
                "E_DELIVERY_PROOF_INVALID",
            )

        byte_len = len(raw)
        actual_sha = compute_artifact_sha256(raw)

        if "artifact_sha256" in payload and payload["artifact_sha256"] is not None:
            claimed_sha = _require_hex(payload["artifact_sha256"], "artifact_sha256", _HEX64_RE)
            if not hmac.compare_digest(claimed_sha, actual_sha):
                raise WorkNoteError("claimed artifact_sha256 does not match preimage bytes", "E_DELIVERY_PROOF_INVALID")

        if "byte_length" in payload and payload["byte_length"] is not None:
            claimed_len = _require_int(payload["byte_length"], "byte_length", 0, 1 << 40)
            if claimed_len != byte_len:
                raise WorkNoteError("claimed byte_length does not match preimage byte length", "E_DELIVERY_PROOF_INVALID")

        if "max_size_bytes" in terms and byte_len > int(terms["max_size_bytes"]):
            raise WorkNoteError(
                f"artifact size {byte_len} exceeds max_size_bytes {terms['max_size_bytes']}",
                "E_DELIVERY_PROOF_INVALID",
            )

        if not hmac.compare_digest(actual_sha, terms["expected_artifact_sha256"]):
            raise WorkNoteError("artifact SHA-256 mismatch against committed predicate", "E_DELIVERY_PROOF_INVALID")

        if "schema_hash" in payload and payload["schema_hash"] is not None:
            actual_schema_hash = _require_hex(payload["schema_hash"], "schema_hash", _HEX64_RE)
        elif "schema" in payload and payload["schema"] is not None:
            actual_schema_hash = compute_schema_hash(payload["schema"])
        else:
            raise WorkNoteError("artifact delivery requires schema_hash or schema", "E_DELIVERY_PROOF_INVALID")

        if not hmac.compare_digest(actual_schema_hash, terms["expected_schema_hash"]):
            raise WorkNoteError("schema hash mismatch against committed predicate", "E_DELIVERY_PROOF_INVALID")

        return {
            "predicate_type": PREDICATE_ARTIFACT,
            "verified": True,
            "artifact_sha256": actual_sha,
            "schema_hash": actual_schema_hash,
            "byte_length": byte_len,
        }

    def _verify_git_ci_delivery(
        self,
        note: WorkNote,
        payload: dict[str, Any],
        *,
        verifier: AttestedZkTlsQuorumVerifier | None = None,
    ) -> dict[str, Any]:
        terms = note.predicate_terms
        try:
            commit_sha = _require_hex(payload.get("commit_sha"), "commit_sha", _COMMIT_SHA_RE)
            suite_hash = _require_hex(payload.get("test_suite_hash"), "test_suite_hash", _HEX64_RE)
        except WorkNoteError as exc:
            raise WorkNoteError(str(exc), "E_DELIVERY_PROOF_INVALID") from exc

        if "expected_commit_sha" in terms and not hmac.compare_digest(commit_sha, terms["expected_commit_sha"]):
            raise WorkNoteError("commit SHA mismatch against committed predicate", "E_DELIVERY_PROOF_INVALID")
        if not hmac.compare_digest(suite_hash, terms["expected_test_suite_hash"]):
            raise WorkNoteError("test suite hash mismatch against committed predicate", "E_DELIVERY_PROOF_INVALID")
        if payload.get("ci_passed") is not True:
            raise WorkNoteError("CI receipt does not report ci_passed=true", "E_DELIVERY_PROOF_INVALID")

        policy_id16 = bytes.fromhex(terms["policy_id_hex"])
        expected_policy_id16 = compute_git_ci_policy_id(terms["repo_id"], commit_sha, suite_hash)
        if not hmac.compare_digest(policy_id16, expected_policy_id16):
            raise WorkNoteError(
                "policy_id_hex is not cryptographically bound to (repo_id, commit_sha, test_suite_hash, ci_passed=true)",
                "E_DELIVERY_PROOF_INVALID",
            )
        min_checks = int(terms["min_passed_checks"])
        target_threshold = min_checks - 1
        claimant_pk33 = bytes.fromhex(note.payee_pubkey_hex)
        active_verifier = verifier if verifier is not None else self._zktls_verifier

        if "web_proof" in payload and payload["web_proof"] is not None:
            if active_verifier is None:
                raise WorkNoteError(
                    "TLS transcript verifier quorum is not configured for git_commit_ci_receipt",
                    "E_VERIFIER_MISSING",
                )
            if "zktls_quorum_pubkey_hex" in terms:
                if active_verifier.frost_quorum.group_pk.hex() != terms["zktls_quorum_pubkey_hex"]:
                    raise WorkNoteError("quorum public key mismatch against committed predicate", "E_DELIVERY_PROOF_INVALID")
            raw_pair = payload.get("signer_pair", [1, 2])
            if not isinstance(raw_pair, (list, tuple)) or len(raw_pair) != 2:
                raise WorkNoteError("signer_pair must be a 2-element pair", "E_DELIVERY_PROOF_INVALID")
            signer_pair = (int(raw_pair[0]), int(raw_pair[1]))
            try:
                att = active_verifier.verify_and_cosign_breach(
                    payload["web_proof"],
                    vault_nft32=self.vault_nft_id,
                    claimant_pk33=claimant_pk33,
                    expected_domain=terms["api_domain"],
                    policy_id16=policy_id16,
                    min_tls_ts=int(terms["min_tls_ts"]),
                    max_tls_ts=int(terms["max_tls_ts"]),
                    target_amount=target_threshold,
                    mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
                    signer_pair=signer_pair,
                )
            except (ValueError, KeyError, TypeError, RuntimeError) as exc:
                raise WorkNoteError(f"TLS 1.2 2-of-3 quorum verification failed: {exc}", "E_DELIVERY_PROOF_INVALID") from exc
            quorum_pk33 = active_verifier.frost_quorum.group_pk
            _hdr80, msg = F.zktls_breach_signing_message(
                vault_nft32=self.vault_nft_id,
                warrant_id32=att.warrant_id32,
                subject106=att.subject106,
                obs_domain32=att.observed_domain_pin32,
                transcript_commit32=att.transcript_commit32,
                tls_ts=att.tls_timestamp_sec,
                observed_amount=att.observed_amount,
            )
            if not F.schnorr_verify_ergo(att.frost_sig65, msg, quorum_pk33):
                raise WorkNoteError("threshold attestation signature invalid", "E_DELIVERY_PROOF_INVALID")
            replay_key = (note.payee_pubkey_hex, att.transcript_commit32.hex())
            if replay_key in self._consumed_delivery_transcripts:
                raise WorkNoteError("CI delivery transcript already consumed (replay blocked)", "E_DELIVERY_PROOF_INVALID")
            self._consumed_delivery_transcripts.add(replay_key)
            return {
                "predicate_type": PREDICATE_GIT_CI,
                "verified": True,
                "repo_id": terms["repo_id"],
                "commit_sha": commit_sha,
                "test_suite_hash": suite_hash,
                "api_domain": terms["api_domain"],
                "observed_passed_checks": att.observed_amount,
                "tls_timestamp_sec": att.tls_timestamp_sec,
                "transcript_commit_hex": att.transcript_commit32.hex(),
                "quorum_pubkey_hex": quorum_pk33.hex(),
                "signer_pair": list(signer_pair),
                "attestation_bytes": 145,
                "attestation_hex": att.to_pred_extension_bytes().hex(),
            }

        if "attestation_hex" in payload and payload["attestation_hex"] is not None:
            try:
                raw_att = bytes.fromhex(str(payload["attestation_hex"]).strip())
            except ValueError as exc:
                raise WorkNoteError("attestation_hex is not valid hex", "E_DELIVERY_PROOF_INVALID") from exc
            if len(raw_att) != 145:
                raise WorkNoteError("attestation_hex must be exactly 145 bytes", "E_DELIVERY_PROOF_INVALID")
            if "zktls_quorum_pubkey_hex" in terms:
                quorum_pk33 = bytes.fromhex(terms["zktls_quorum_pubkey_hex"])
            elif active_verifier is not None:
                quorum_pk33 = active_verifier.frost_quorum.group_pk
            else:
                raise WorkNoteError("pinned quorum public key required to verify attestation", "E_VERIFIER_MISSING")
            obs_dom = raw_att[0:32]
            commit32 = raw_att[32:64]
            tls_ts, obs_amt = struct.unpack(">QQ", raw_att[64:80])
            sig65 = raw_att[80:145]
            exp_dom = F.compute_domain_pin(terms["api_domain"])
            if not hmac.compare_digest(obs_dom, exp_dom):
                raise WorkNoteError("attested domain pin mismatch", "E_DELIVERY_PROOF_INVALID")
            if not (int(terms["min_tls_ts"]) <= tls_ts <= int(terms["max_tls_ts"])):
                raise WorkNoteError("attested TLS timestamp outside window", "E_DELIVERY_PROOF_INVALID")
            if obs_amt < min_checks:
                raise WorkNoteError(f"attested checks {obs_amt} < required {min_checks}", "E_DELIVERY_PROOF_INVALID")
            subj106 = F.pack_zktls_subject(
                zktls_quorum_pk33=quorum_pk33,
                domain_pin32=exp_dom,
                policy_id16=policy_id16,
                min_tls_ts=int(terms["min_tls_ts"]),
                max_tls_ts=int(terms["max_tls_ts"]),
                target_amount=target_threshold,
                mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
            )
            wid = F.compute_warrant_id(self.vault_nft_id, claimant_pk33, subj106)
            _hdr80, msg = F.zktls_breach_signing_message(
                vault_nft32=self.vault_nft_id,
                warrant_id32=wid,
                subject106=subj106,
                obs_domain32=obs_dom,
                transcript_commit32=commit32,
                tls_ts=tls_ts,
                observed_amount=obs_amt,
            )
            if not F.schnorr_verify_ergo(sig65, msg, quorum_pk33):
                raise WorkNoteError("forged threshold attestation signature", "E_DELIVERY_PROOF_INVALID")
            replay_key = (note.payee_pubkey_hex, commit32.hex())
            if replay_key in self._consumed_delivery_transcripts:
                raise WorkNoteError("CI delivery attestation already consumed (replay blocked)", "E_DELIVERY_PROOF_INVALID")
            self._consumed_delivery_transcripts.add(replay_key)
            return {
                "predicate_type": PREDICATE_GIT_CI,
                "verified": True,
                "repo_id": terms["repo_id"],
                "commit_sha": commit_sha,
                "test_suite_hash": suite_hash,
                "api_domain": terms["api_domain"],
                "observed_passed_checks": obs_amt,
                "tls_timestamp_sec": tls_ts,
                "transcript_commit_hex": commit32.hex(),
                "quorum_pubkey_hex": quorum_pk33.hex(),
                "attestation_bytes": 145,
                "attestation_hex": raw_att.hex(),
            }

        raise WorkNoteError(
            "git_commit_ci_receipt requires web_proof or 145-byte attestation_hex",
            "E_DELIVERY_PROOF_INVALID",
        )

    def _verify_btc_spv_delivery(self, note: WorkNote, payload: dict[str, Any]) -> dict[str, Any]:
        terms = note.predicate_terms
        try:
            btc_h = int(payload["btc_height"])
            anchor_kwargs: dict[str, Any] = {}
            if self._btc_relay_prover is not None:
                anchor_kwargs = {
                    "canonical_relay_prover": self._btc_relay_prover,
                    "canonical_header_hashes": self._btc_canonical_headers,
                    "canonical_relay_digest_hex": self._btc_relay_digest_hex,
                    "prior_timestamps": self._canonical_prior_timestamps_locked(btc_h),
                    "require_canonical_anchor": True,
                }
            spv = verify_taproot_spv_inclusion(
                raw_or_stripped_tx_hex=str(payload["raw_tx_hex"]),
                expected_txid=payload.get("txid"),
                tx_index=int(payload["tx_index"]),
                tx_merkle_branch=payload["tx_merkle_branch"],
                coinbase_raw_or_stripped_hex=str(payload["coinbase_raw_tx_hex"]),
                coinbase_merkle_branch=payload["coinbase_merkle_branch"],
                block_header_hex=str(payload["block_header_hex"]),
                btc_height=btc_h,
                target_vout=int(payload.get("target_vout", 0)),
                expected_scriptpubkey_hex=terms["recipient_scriptpubkey_hex"],
                expected_amount_sats=int(terms["expected_amount_sats"]),
                expected_op_return_tag_hex=terms["op_return_tag_hex"],
                confirming_headers_hex=payload.get("confirming_headers_hex") or (),
                min_confs=int(terms["min_confs"]),
                network=terms["network"],
                **anchor_kwargs,
            )
        except KeyError as exc:
            raise WorkNoteError(f"missing Bitcoin SPV proof field: {exc}", "E_DELIVERY_PROOF_INVALID") from exc
        if spv["block_height"] > int(terms["deadline_btc_height"]):
            raise WorkNoteError(
                f"Bitcoin tx confirmed at height {spv['block_height']} > deadline {terms['deadline_btc_height']}",
                "E_DELIVERY_LATE",
            )
        return {"predicate_type": PREDICATE_BTC_SPV, **spv}

    # ------------------------------------------------------------------
    # 3. Multilateral Cycle Netting (`V18.2`)
    # ------------------------------------------------------------------

    @staticmethod
    def _decompose_cycles(
        edge_lookup: dict[str, tuple[str, str]],
        flows: dict[str, int],
    ) -> list[tuple[list[str], int]]:
        """Deterministically decompose a balanced positive circulation into simple directed cycles."""
        rem = {nid: amt for nid, amt in flows.items() if amt > 0}
        cycles: list[tuple[list[str], int]] = []
        while rem:
            start_nid = min(rem.keys(), key=lambda nid: (edge_lookup[nid][0], edge_lookup[nid][1], nid))
            path_nodes = [edge_lookup[start_nid][0]]
            node_pos = {path_nodes[0]: 0}
            path_edges: list[str] = []
            cur_edge: str | None = start_nid
            while True:
                assert cur_edge is not None
                _u, v = edge_lookup[cur_edge]
                path_edges.append(cur_edge)
                if v in node_pos:
                    idx = node_pos[v]
                    cyc_edges = path_edges[idx:]
                    delta = min(rem[e] for e in cyc_edges)
                    cycles.append((cyc_edges, delta))
                    for e in cyc_edges:
                        rem[e] -= delta
                        if rem[e] == 0:
                            del rem[e]
                    break
                node_pos[v] = len(path_nodes)
                path_nodes.append(v)
                outgoing = [nid for nid in rem if edge_lookup[nid][0] == v]
                if not outgoing:
                    raise WorkNoteError("internal error: unbalanced circulation flow", "E_NETTING")
                cur_edge = min(outgoing, key=lambda nid: (edge_lookup[nid][1], nid))
        return cycles

    def _build_v182_cycle_summary(
        self,
        cycle_note_ids: list[str],
        delta_sats: int,
        sim_residual: dict[str, int],
    ) -> dict[str, Any]:
        k = len(cycle_note_ids)
        if not (2 <= k <= 8) or delta_sats < self.v182_roll_floor:
            return {
                "enabled": False,
                "reason": "cycle outside k in [2, 8] or delta below floor",
                "real_edges_k": k,
            }
        lots: list[Lot] = []
        seen_debtors: set[int] = set()
        for nid in cycle_note_ids:
            note = self._notes[nid]
            deb_s = int.from_bytes(blake2b256(b"valun/v182/party/" + note.issuer_id.encode("utf-8")), "big") % (N - 1) + 1
            cred_s = int.from_bytes(blake2b256(b"valun/v182/party/" + note.payee_id.encode("utf-8")), "big") % (N - 1) + 1
            terms_s = int.from_bytes(bytes.fromhex(note.note_id), "big") % (N - 1) + 1
            if deb_s in seen_debtors:
                return {"enabled": False, "reason": "non-simple vertex hash", "real_edges_k": k}
            seen_debtors.add(deb_s)
            amt = sim_residual[nid]
            masks = _derive_distinct_masks()
            lots.append(Lot(Obligation(deb_s, cred_s, amt, terms_s), masks))

        padded = pad_cycle_to_k8(lots, delta_sats)
        roll = build_roll_witness(padded, delta_sats, floor=self.v182_roll_floor)
        shuffle_ok = verify_base16_shuffle_witness(roll.shuffle)
        delta_rp = prove_quaternary_range64(delta_sats - self.v182_roll_floor)
        delta_ok = verify_quaternary_range64(delta_rp)
        residuals_ok = True
        for lot in lots:
            res_rp = prove_quaternary_range64(lot.edge.amount - delta_sats)
            if not verify_quaternary_range64(res_rp):
                residuals_ok = False
                break
        if not (shuffle_ok and delta_ok and residuals_ok):
            raise WorkNoteError("V18.2 cycle proof self-verification failed", "E_NETTING")
        return {
            "enabled": True,
            "real_edges_k": k,
            "padded_bucket_k": len(padded),
            "dummy_self_edges": len(padded) - k,
            "shuffle_verified": shuffle_ok,
            "delta_range64_verified": delta_ok,
            "residual_range64_verified": residuals_ok,
            "selector_picks_count": len(roll.shuffle.picks),
            "extensions_count": len(roll.extensions),
            "roll_floor_sats": self.v182_roll_floor,
        }

    def should_flush_netting_epoch(
        self,
        *,
        elapsed_sec: float | None = None,
        surety_utilized_nanoerg: int | None = None,
    ) -> bool:
        """Return True when off-chain netting cadence (30 s) or exact 50% Slot 3 surety threshold is hit."""
        elapsed = max(0.0, float(self._clock_fn()) - self._last_netting_epoch_ts) if elapsed_sec is None else elapsed_sec
        if elapsed >= self.netting_epoch_sec:
            return True
        utilized = self._slot3_epoch_paid if surety_utilized_nanoerg is None else int(surety_utilized_nanoerg)
        if self._slot3_max_cap > 0 and (utilized * self._early_flush_den >= self._slot3_max_cap * self._early_flush_num):
            return True
        return False

    def should_anchor_l1_checkpoint(self, *, elapsed_sec: float | None = None) -> bool:
        """Return True when the 1-Ergo-block (120 s) L1 AVL+ checkpoint cadence has elapsed."""
        elapsed = max(0.0, float(self._clock_fn()) - self._last_l1_checkpoint_ts) if elapsed_sec is None else elapsed_sec
        return elapsed >= self.l1_checkpoint_cadence_sec

    def compute_netting_plan(
        self,
        *,
        note_ids: Sequence[str] | None = None,
        include_v182_proofs: bool = True,
        apply: bool = False,
    ) -> NettingPlan:
        """Compute exact deterministic multilateral cycle netting over delivered work notes."""
        with self._lock:
            snap_version = self._ledger_version
            snap_digest = self._active_notes_digest()
            if note_ids is not None:
                selected = [self.get_note(nid) for nid in note_ids]
                if len({n.note_id for n in selected}) != len(selected):
                    raise WorkNoteError("duplicate note_id in netting plan", "E_INVALID_PARAM")
                for note in selected:
                    if (
                        note.state not in (STATE_DELIVERED, STATE_NETTED_PARTIAL)
                        or note.residual_sats <= 0
                        or note.note_id in self._note_pending_settlement
                    ):
                        raise WorkNoteError(
                            f"note {note.note_id[:12]} is not eligible for netting (state={note.state})",
                            "E_NOT_ELIGIBLE",
                        )
                selected.sort(key=lambda n: n.created_seq)
            else:
                selected = [
                    n
                    for n in sorted(self._notes.values(), key=lambda x: x.created_seq)
                    if n.state in (STATE_DELIVERED, STATE_NETTED_PARTIAL)
                    and n.residual_sats > 0
                    and n.note_id not in self._note_pending_settlement
                ]

            if not selected:
                empty_id = domain_hash_cbor(
                    "valun/worknote/netting-plan/1",
                    {"notes": [], "ledger_version": snap_version, "active_notes_digest": snap_digest},
                ).hex()
                plan = NettingPlan(
                    plan_id=empty_id,
                    eligible_note_ids=(),
                    gross_sats=0,
                    cancelled_sats=0,
                    residual_sats=0,
                    compression_bps=0,
                    compression_pct_str="0.00",
                    cancellations={},
                    cycles=[],
                    net_positions={},
                    residual_obligations=[],
                    direct_net_settlements=[],
                    applied=apply,
                    ledger_version=snap_version,
                    active_notes_digest=snap_digest,
                    note_residuals_snapshot={},
                )
                self._netting_plans[plan.plan_id] = plan
                if apply:
                    self._applied_plan_ids.add(plan.plan_id)
                    cur = self._read_cadence_clock_locked("apply_netting_plan")
                    if cur is not None:
                        self._last_netting_epoch_ts = cur
                        self._refresh_cadence_locked("apply_netting_plan", now=cur, allow_auto_flush=False)
                return plan

            edges: list[ClearingEdge] = []
            try:
                for note in selected:
                    nid32 = bytes.fromhex(note.note_id)
                    edges.append(
                        ClearingEdge(
                            obligation_id=nid32,
                            slice_id=nid32,
                            issuer=note.issuer_id.encode("utf-8"),
                            holder=note.payee_id.encode("utf-8"),
                            asset_id=BTC_SAT_ASSET_ID,
                            face_atoms=note.residual_sats,
                            maturity_ms=note.maturity_ts * 1000,
                            registry_seq=note.created_seq,
                        )
                    )
                raw_flows = solve_canonical_circulation(edges)
            except (ClearingError, UnicodeEncodeError) as exc:
                raise WorkNoteError(f"netting plan clearing edge error: {exc}", "E_NETTING_OVERFLOW") from exc
            cancellations = {sid.hex(): int(amt) for sid, amt in raw_flows.items()}
            gross_sats = sum(n.residual_sats for n in selected)
            cancelled_sats = sum(cancellations.values())
            residual_sats = gross_sats - cancelled_sats
            compression_bps = (cancelled_sats * 10_000) // gross_sats if gross_sats > 0 else 0

            edge_lookup = {n.note_id: (n.issuer_id, n.payee_id) for n in selected}
            raw_cycles = self._decompose_cycles(edge_lookup, cancellations)
            sim_residual = {n.note_id: n.residual_sats for n in selected}
            cycles: list[dict[str, Any]] = []
            for cyc_nids, delta in raw_cycles:
                parties = [self._notes[nid].issuer_id for nid in cyc_nids]
                v182_summary = (
                    self._build_v182_cycle_summary(cyc_nids, delta, sim_residual)
                    if include_v182_proofs
                    else {"enabled": False, "real_edges_k": len(cyc_nids)}
                )
                for nid in cyc_nids:
                    sim_residual[nid] -= delta
                cycles.append(
                    {
                        "note_ids": list(cyc_nids),
                        "parties": parties,
                        "delta_sats": delta,
                        "cancelled_sats": delta * len(cyc_nids),
                        "zk_proof_summary": v182_summary,
                    }
                )

            try:
                res_objs = compute_residuals(edges, raw_flows)
                net_bytes = compute_net_positions(edges)
                net_positions = {k.decode("utf-8"): int(v) for k, v in sorted(net_bytes.items())}
                direct_objs = direct_net_invoices(net_bytes, BTC_SAT_ASSET_ID)
            except ClearingError as exc:
                raise WorkNoteError(f"netting plan residual overflow: {exc}", "E_NETTING_OVERFLOW") from exc

            residual_obligations = [
                {
                    "debtor_id": r.debtor.decode("utf-8"),
                    "creditor_id": r.creditor.decode("utf-8"),
                    "amount_sats": int(r.face_atoms),
                    "note_ids": [s.hex() for s in r.source_slice_ids],
                }
                for r in res_objs
            ]
            direct_net = [
                {
                    "debtor_id": d.debtor.decode("utf-8"),
                    "creditor_id": d.creditor.decode("utf-8"),
                    "amount_sats": int(d.face_atoms),
                    "novated": True,
                }
                for d in direct_objs
            ]

            plan_id = domain_hash_cbor(
                "valun/worknote/netting-plan/1",
                {
                    "notes": [(n.note_id, n.residual_sats) for n in selected],
                    "cancellations": sorted(cancellations.items()),
                    "ledger_version": snap_version,
                    "active_notes_digest": snap_digest,
                },
            ).hex()

            plan = NettingPlan(
                plan_id=plan_id,
                eligible_note_ids=tuple(n.note_id for n in selected),
                gross_sats=gross_sats,
                cancelled_sats=cancelled_sats,
                residual_sats=residual_sats,
                compression_bps=compression_bps,
                compression_pct_str=_format_bps_pct(compression_bps),
                cancellations=cancellations,
                cycles=cycles,
                net_positions=net_positions,
                residual_obligations=residual_obligations,
                direct_net_settlements=direct_net,
                applied=False,
                ledger_version=snap_version,
                active_notes_digest=snap_digest,
                note_residuals_snapshot={n.note_id: n.residual_sats for n in selected},
            )
            self._netting_plans[plan.plan_id] = plan
            if apply:
                return self.apply_netting_plan(plan)
            return plan

    def apply_netting_plan(self, plan: NettingPlan) -> NettingPlan:
        """Atomically commit a computed `NettingPlan`, updating residuals and Pedersen commitments.

        Fails closed (`E_STALE_PLAN`) if the ledger mutated between `compute_netting_plan` and
        `apply_netting_plan`, ensuring returned `gross`/`cancelled`/`residual` totals always
        equal the committed ledger delta.
        """
        with self._lock:
            if plan.plan_id in self._applied_plan_ids:
                raise WorkNoteError(f"netting plan {plan.plan_id[:12]} already applied", "E_ALREADY_APPLIED")
            cur_digest = self._active_notes_digest()
            if plan.ledger_version != self._ledger_version or not hmac.compare_digest(
                str(plan.active_notes_digest), cur_digest
            ):
                raise WorkNoteError(
                    f"stale netting plan {plan.plan_id[:12]}: expected ledger_version={plan.ledger_version}, "
                    f"current={self._ledger_version}",
                    "E_STALE_PLAN",
                )
            if len(set(plan.eligible_note_ids)) != len(plan.eligible_note_ids):
                raise WorkNoteError("duplicate note_id in netting plan", "E_INVALID_PARAM")
            eligible_set = set(plan.eligible_note_ids)
            if not set(plan.cancellations.keys()).issubset(eligible_set):
                raise WorkNoteError("cancellation references note outside eligible_note_ids", "E_NETTING")
            if plan.note_residuals_snapshot and set(plan.note_residuals_snapshot.keys()) != eligible_set:
                raise WorkNoteError("netting plan residual snapshot mismatch", "E_STALE_PLAN")

            # Validate all eligible notes before mutating any
            before_gross = 0
            for nid in plan.eligible_note_ids:
                note = self.get_note(nid)
                if note.state not in (STATE_DELIVERED, STATE_NETTED_PARTIAL) or nid in self._note_pending_settlement:
                    raise WorkNoteError(f"note {nid[:12]} changed state before apply", "E_STALE_PLAN")
                if plan.note_residuals_snapshot and note.residual_sats != plan.note_residuals_snapshot[nid]:
                    raise WorkNoteError(f"note {nid[:12]} residual changed before apply", "E_STALE_PLAN")
                before_gross += note.residual_sats

            total_delta = 0
            for nid, delta in plan.cancellations.items():
                if isinstance(delta, bool) or not isinstance(delta, int) or delta < 0:
                    raise WorkNoteError("negative or non-integer cancellation forbidden", "E_NETTING")
                note = self.get_note(nid)
                if delta > note.residual_sats:
                    raise WorkNoteError(f"cancellation exceeds residual for {nid[:12]}", "E_NETTING")
                total_delta += delta

            if before_gross != plan.gross_sats or total_delta != plan.cancelled_sats or (before_gross - total_delta) != plan.residual_sats:
                raise WorkNoteError("netting plan accounting totals diverge from live ledger", "E_STALE_PLAN")

            prepared_updates: list[tuple[WorkNote, int, int, int, str, str]] = []
            after_residual = 0
            for nid in plan.eligible_note_ids:
                note = self._notes[nid]
                delta = plan.cancellations.get(nid, 0)
                if delta == 0:
                    after_residual += note.residual_sats
                    continue
                new_res = note.residual_sats - delta
                new_canc = note.cancelled_sats + delta
                new_r = _rand_scalar()
                new_c, _ = pedersen_commit(new_res, new_r)
                new_state = STATE_EXTINGUISHED if new_res == 0 else STATE_NETTED_PARTIAL
                prepared_updates.append((note, new_res, new_canc, new_r, new_c.hex(), new_state))
                after_residual += new_res

            if after_residual != plan.residual_sats:
                raise WorkNoteError("post-apply residual conservation check failed", "E_NETTING")

            for note, new_res, new_canc, new_r, new_c_hex, new_state in prepared_updates:
                note.residual_sats = new_res
                note.cancelled_sats = new_canc
                note._blinding_r = new_r
                note.pedersen_commitment_hex = new_c_hex
                note.state = new_state
                note.assert_principal_conserved()

            self._ledger_version += 1
            applied_plan = NettingPlan(
                plan_id=plan.plan_id,
                eligible_note_ids=plan.eligible_note_ids,
                gross_sats=plan.gross_sats,
                cancelled_sats=plan.cancelled_sats,
                residual_sats=plan.residual_sats,
                compression_bps=plan.compression_bps,
                compression_pct_str=plan.compression_pct_str,
                cancellations=plan.cancellations,
                cycles=plan.cycles,
                net_positions=plan.net_positions,
                residual_obligations=plan.residual_obligations,
                direct_net_settlements=plan.direct_net_settlements,
                applied=True,
                ledger_version=plan.ledger_version,
                active_notes_digest=plan.active_notes_digest,
                note_residuals_snapshot=dict(plan.note_residuals_snapshot),
            )
            self._applied_plan_ids.add(plan.plan_id)
            self._netting_plans[plan.plan_id] = applied_plan
            cur = self._read_cadence_clock_locked("apply_netting_plan")
            if cur is not None:
                self._last_netting_epoch_ts = cur
            self._cadence_events.append(
                {
                    "kind": "NETTING_EPOCH_FLUSHED",
                    "plan_id": plan.plan_id,
                    "cancelled_sats": plan.cancelled_sats,
                    "ledger_version": self._ledger_version,
                }
            )
            if cur is not None:
                self._refresh_cadence_locked("apply_netting_plan", now=cur, allow_auto_flush=False)
            return applied_plan

    # ------------------------------------------------------------------
    # 4. Selective-Disclosure Viewing-Key Pedersen Solvency Proof
    # ------------------------------------------------------------------

    def prove_solvency_selective(
        self,
        agent_id: str,
        *,
        auditor_nonce: str = "",
        reveal_aggregate_total: bool = False,
    ) -> dict[str, Any]:
        """Prove `reserve_sats >= sum(active_net_liabilities) + min_reserve_floor_sats` in ZK.

        Leaks ZERO counterparty identities, note IDs, work specs, or individual note amounts.
        When `reveal_aggregate_total=False` (default), even the aggregate liability sum and
        surplus remain hidden (so even a single-note book hides that note's amount).
        """
        with self._lock:
            agent = self.get_agent(agent_id)
            reserve = agent.reserve_sats
            floor = agent.min_reserve_floor_sats
            if reserve < floor:
                raise WorkNoteError(
                    f"agent {agent_id!r} reserve {reserve} below floor {floor}",
                    "E_INSOLVENT",
                )
            available = reserve - floor

            active = [
                n
                for n in self._notes.values()
                if n.issuer_id == agent.agent_id
                and n.state in (STATE_ISSUED, STATE_DELIVERED, STATE_NETTED_PARTIAL, STATE_PENDING_BTC_SETTLEMENT)
                and n.residual_sats > 0
            ]
            # Sort strictly by opaque Pedersen commitment hex to hide creation order
            active.sort(key=lambda n: n.pedersen_commitment_hex)

            total_liab = sum(n.residual_sats for n in active)
            if total_liab > available:
                raise WorkNoteError(
                    f"INSOLVENT: agent {agent_id!r} reserve {reserve} < liabilities + floor",
                    "E_INSOLVENT",
                )

            nonce = auditor_nonce.strip() if isinstance(auditor_nonce, str) and auditor_nonce.strip() else secrets.token_hex(16)
            if len(nonce) > 256:
                raise WorkNoteError("auditor_nonce must be <= 256 chars", "E_INVALID_PARAM")

            liab_commits: list[str] = []
            liab_rps: list[dict[str, Any]] = []
            zero_sig_hex: str | None = None

            if not active:
                total_r = _rand_scalar()
                agg_c, _ = pedersen_commit(0, total_r)
                r_kp = KeyPair.from_secret(total_r.to_bytes(32, "big"))
                zero_msg = blake2b256(WORKNOTE_ZERO_SOLVENCY_DOMAIN + agg_c)
                zero_sig_hex = sign_work_note_digest(r_kp.secret_bytes, r_kp.pubkey, zero_msg).hex()
            else:
                total_r = 0
                for n in active:
                    c_bytes, r_val = pedersen_commit(n.residual_sats, n._blinding_r)
                    if c_bytes.hex() != n.pedersen_commitment_hex:
                        raise WorkNoteError("note Pedersen commitment integrity mismatch", "E_CRYPTO")
                    rp = _strip_prove_ms(
                        prove_pedersen_range64(
                            value=n.residual_sats,
                            blinding=r_val,
                            context_tag=SOLVENCY_LIAB_DOMAIN,
                        )
                    )
                    liab_commits.append(c_bytes.hex())
                    liab_rps.append(rp)
                    total_r = (total_r + r_val) % N
                if total_r == 0:
                    raise WorkNoteError("degenerate aggregate blinding == 0", "E_CRYPTO")
                agg_c, _ = pedersen_commit(total_liab, total_r)

            surplus = available - total_liab
            r_surplus = (-total_r) % N
            if r_surplus == 0:
                raise WorkNoteError("degenerate surplus blinding == 0", "E_CRYPTO")
            surplus_c, _ = pedersen_commit(surplus, r_surplus)
            surplus_rp = _strip_prove_ms(
                prove_pedersen_range64(
                    value=surplus,
                    blinding=r_surplus,
                    context_tag=SOLVENCY_SURPLUS_DOMAIN,
                )
            )

            liab_root_hex = compute_liability_root(liab_commits).hex()
            res_commit_hex = compute_reserve_commitment(reserve, floor, agent.view_pubkey_hex).hex()
            state_root = compute_solvency_state_root(
                view_pubkey_hex=agent.view_pubkey_hex,
                note_count=len(active),
                aggregate_liability_commitment_hex=agg_c.hex() if active else ("00" * 33),
                liability_root_hex=liab_root_hex,
                reserve_commitment_hex=res_commit_hex,
            )
            state_root_hex = state_root.hex()
            anchor_sig65 = sign_work_note_digest(
                self._anchor_kp.secret_bytes,
                self._anchor_kp.pubkey,
                state_root,
                domain=SOLVENCY_ANCHOR_SIGN_DOMAIN,
            )

            challenge_bytes = domain_hash_cbor(
                SOLVENCY_CHALLENGE_DOMAIN,
                {
                    "nonce": nonce,
                    "agg_c": agg_c.hex(),
                    "reserve": reserve,
                    "floor": floor,
                    "note_count": len(active),
                    "liability_root": liab_root_hex,
                    "reserve_commit": res_commit_hex,
                    "state_root": state_root_hex,
                },
            )
            r_epoch_pk = KeyPair.from_seed(challenge_bytes, domain=SOLVENCY_R_DOMAIN).pubkey
            view_sk = int.from_bytes(agent.view_kp.secret_bytes, "big")
            vk_binding = prove_dh_tuple(
                secret_scalar=view_sk,
                r_point33=r_epoch_pk,
                domain=SOLVENCY_VK_DOMAIN,
            )

            proof: dict[str, Any] = {
                "schema": SOLVENCY_SCHEMA,
                "solvent": True,
                "nums_h_hex": NUMS_H_HEX,
                "auditor_nonce": nonce,
                "reserve_sats": reserve,
                "min_reserve_floor_sats": floor,
                "note_count": len(active),
                "counterparties_disclosed": 0,
                "individual_amounts_disclosed": 0,
                "aggregate_total_disclosed": bool(reveal_aggregate_total),
                "liability_commitments_hex": liab_commits,
                "liability_range_proofs": liab_rps,
                "aggregate_liability_commitment_hex": agg_c.hex(),
                "surplus_commitment_hex": surplus_c.hex(),
                "surplus_range_proof": surplus_rp,
                "liability_root_hex": liab_root_hex,
                "reserve_commitment_hex": res_commit_hex,
                "state_root_hex": state_root_hex,
                "ledger_anchor_pubkey_hex": self._anchor_kp.pubkey.hex(),
                "ledger_anchor_signature_hex": anchor_sig65.hex(),
                "viewing_key_binding": vk_binding,
            }
            if zero_sig_hex is not None:
                proof["zero_liability_sig_hex"] = zero_sig_hex

            if reveal_aggregate_total:
                r_tot_kp = KeyPair.from_secret(total_r.to_bytes(32, "big"))
                tot_msg = blake2b256(
                    WORKNOTE_TOTAL_SOLVENCY_DOMAIN
                    + struct.pack(">QQQ", reserve, floor, total_liab)
                    + agg_c
                    + r_tot_kp.pubkey
                )
                proof["total_liabilities_sats"] = total_liab
                proof["surplus_sats"] = surplus
                proof["r_total_point_hex"] = r_tot_kp.pubkey.hex()
                proof["r_total_sig_hex"] = sign_work_note_digest(
                    r_tot_kp.secret_bytes, r_tot_kp.pubkey, tot_msg
                ).hex()

            if not verify_solvency_selective(
                proof,
                expected_view_pubkey_hex=agent.view_pubkey_hex,
                expected_auditor_nonce=nonce,
                expected_anchor_pubkey_hex=self._anchor_kp.pubkey.hex(),
                expected_state_root_hex=state_root_hex,
            ):
                raise WorkNoteError("solvency proof self-verification failed", "E_CRYPTO")
            return proof

    # ------------------------------------------------------------------
    # 5. Native Bitcoin Taproot SPV Residual Settlement
    # ------------------------------------------------------------------

    def validate_residual_bitcoin_settlement(
        self,
        *,
        payer_id: str,
        payee_id: str,
        amount_sats: int,
        funding_txid: str,
        funding_vout: int,
        funding_amount_sats: int,
        fee_sats: int,
        note_ids: Sequence[str] = (),
        expiry_height: int = 1_000_000,
        network: str | None = None,
        readiness_attestation: ReadinessAttestation | None = None,
    ) -> tuple[AgentAccount, AgentAccount, str, list[str], dict[str, int]]:
        """Validate all `build_residual_bitcoin_settlement` invariants without mutating ledger state."""
        with self._lock:
            payer = self.get_agent(payer_id)
            payee = self.get_agent(payee_id)
            if payer.agent_id == payee.agent_id:
                raise WorkNoteError("payer and payee must differ", "E_INVALID_PARAM")
            net = str(network if network is not None else self.network).strip().lower()
            assert_btc_network_allowed(net, readiness_attestation)
            if net not in BTC_NETWORK_HRP:
                raise WorkNoteError(f"unsupported Bitcoin network {net!r}", "E_INVALID_NETWORK")
            _require_int(amount_sats, "amount_sats", P2TR_DUST_SATS, MAX_MONEY)
            _require_int(funding_vout, "funding_vout", 0, (1 << 32) - 1)
            _require_int(funding_amount_sats, "funding_amount_sats", P2TR_DUST_SATS, MAX_MONEY)
            _require_int(fee_sats, "fee_sats", 1, MAX_MONEY)
            _require_int(expiry_height, "expiry_height", 1, (1 << 32) - 1)
            _require_hex(funding_txid, "funding_txid", _HEX64_RE)
            if funding_amount_sats < amount_sats + fee_sats:
                raise WorkNoteError(
                    f"insufficient funding UTXO: {funding_amount_sats} < {amount_sats} + {fee_sats}",
                    "E_INSUFFICIENT_FUNDS",
                )

            norm_nids: list[str] = []
            seen_nids: set[str] = set()
            locked_residuals: dict[str, int] = {}
            if note_ids:
                total_res = 0
                for raw_nid in note_ids:
                    note = self.get_note(raw_nid)
                    if note.note_id in seen_nids:
                        raise WorkNoteError(
                            f"duplicate note_id {note.note_id[:12]} in settlement",
                            "E_INVALID_PARAM",
                        )
                    seen_nids.add(note.note_id)
                    if note.issuer_id != payer.agent_id or note.payee_id != payee.agent_id:
                        raise WorkNoteError(
                            f"note {note.note_id[:12]} endpoints do not match {payer_id} -> {payee_id}",
                            "E_INVALID_PARAM",
                        )
                    if note.note_id in self._note_pending_settlement or note.state == STATE_PENDING_BTC_SETTLEMENT:
                        raise WorkNoteError(
                            f"note {note.note_id[:12]} is already reserved by a pending Bitcoin settlement",
                            "E_INVALID_STATE",
                        )
                    if note.state not in (STATE_DELIVERED, STATE_NETTED_PARTIAL) or note.residual_sats <= 0:
                        raise WorkNoteError(
                            f"note {note.note_id[:12]} state {note.state} cannot be settled",
                            "E_INVALID_STATE",
                        )
                    total_res += note.residual_sats
                    norm_nids.append(note.note_id)
                    locked_residuals[note.note_id] = note.residual_sats
                if amount_sats != total_res:
                    raise WorkNoteError(
                        f"settlement amount {amount_sats} must equal sum of note residuals {total_res}",
                        "E_AMOUNT_MISMATCH",
                    )
            return payer, payee, net, norm_nids, locked_residuals

    def build_residual_bitcoin_settlement(
        self,
        *,
        payer_id: str,
        payee_id: str,
        amount_sats: int,
        funding_txid: str,
        funding_vout: int,
        funding_amount_sats: int,
        fee_sats: int,
        note_ids: Sequence[str] = (),
        expiry_height: int = 1_000_000,
        network: str | None = None,
        funding_is_tweaked: bool = True,
        readiness_attestation: ReadinessAttestation | None = None,
        aux_rand: bytes | None = None,
    ) -> BitcoinSettlementTx:
        """Build and sign a Bitcoin Taproot residual settlement transaction between registered agents.

        Transitions every covered note into `PENDING_BTC_SETTLEMENT` and records an exact per-note
        residual reservation so the note cannot be concurrently netted, re-settled, or slashed
        via Slot 3 breach warranty while the settlement is unconfirmed.
        """
        with self._lock:
            payer, payee, net, norm_nids, locked_residuals = self.validate_residual_bitcoin_settlement(
                payer_id=payer_id,
                payee_id=payee_id,
                amount_sats=amount_sats,
                funding_txid=funding_txid,
                funding_vout=funding_vout,
                funding_amount_sats=funding_amount_sats,
                fee_sats=fee_sats,
                note_ids=note_ids,
                expiry_height=expiry_height,
                network=network,
                readiness_attestation=readiness_attestation,
            )

            pred_hash32 = domain_hash_cbor(
                "valun/worknote/btc-settle-pred/1",
                {
                    "payer": payer.agent_id,
                    "payee": payee.agent_id,
                    "amount_sats": amount_sats,
                    "note_ids": sorted(norm_nids),
                },
            )
            self._seq += 1
            settlement_id32 = domain_hash_cbor(
                "valun/worknote/btc-settle-id/1",
                {
                    "seq": self._seq,
                    "pred": pred_hash32.hex(),
                    "funding": f"{funding_txid.lower()}:{funding_vout}",
                },
            )
            tx = build_taproot_settlement_tx(
                settlement_id32=settlement_id32,
                vault_nft_id32=self.vault_nft_id,
                predicate_hash32=pred_hash32,
                payer_id=payer.agent_id,
                payee_id=payee.agent_id,
                recipient_internal_xonly32=payee.btc_xonly32,
                amount_sats=amount_sats,
                expiry_height=expiry_height,
                funding_txid=funding_txid,
                funding_vout=funding_vout,
                funding_amount_sats=funding_amount_sats,
                funding_secret32=payer.btc_secret32,
                fee_sats=fee_sats,
                note_ids=norm_nids,
                network=net,
                funding_is_tweaked=funding_is_tweaked,
                change_xonly32=payer.btc_xonly32,
                readiness_attestation=readiness_attestation,
                aux_rand=aux_rand,
                locked_residuals=locked_residuals,
            )
            self._settlement_txs[tx.settlement_id] = tx
            if norm_nids:
                reservation: dict[str, tuple[str, int]] = {}
                for nid in norm_nids:
                    note = self._notes[nid]
                    reservation[nid] = (note.state, note.residual_sats)
                    note.state = STATE_PENDING_BTC_SETTLEMENT
                    note.reserved_settlement_id = tx.settlement_id
                    self._note_pending_settlement[nid] = tx.settlement_id
                self._settlement_reservations[tx.settlement_id] = reservation
                self._ledger_version += 1
            return tx

    def cancel_bitcoin_settlement(
        self,
        settlement_id: str,
        *,
        current_btc_height: int | None = None,
    ) -> dict[str, Any]:
        """Cancel an unconfirmed pending Bitcoin settlement and release its reserved notes."""
        with self._lock:
            sid = _require_hex(settlement_id, "settlement_id", _HEX64_RE)
            tx = self._settlement_txs.get(sid)
            if tx is None:
                raise WorkNoteError(f"unknown settlement_id {sid}", "E_UNKNOWN_SETTLEMENT")
            if sid in self._settlement_receipts:
                raise WorkNoteError(f"settlement {sid[:12]} already confirmed", "E_ALREADY_SETTLED")
            if sid in self._cancelled_settlement_ids:
                raise WorkNoteError(f"settlement {sid[:12]} already cancelled", "E_INVALID_STATE")
            if sid in self._broadcasting_settlement_ids:
                raise WorkNoteError(f"settlement {sid[:12]} broadcast is in progress", "E_INVALID_STATE")
            if current_btc_height is not None:
                cur_h = _require_int(current_btc_height, "current_btc_height", 0, (1 << 32) - 1)
                if cur_h < tx.expiry_height:
                    raise WorkNoteError(
                        f"settlement {sid[:12]} has not expired ({cur_h} < {tx.expiry_height})",
                        "E_INVALID_STATE",
                    )
            reservation = self._settlement_reservations.pop(sid, {})
            released: list[str] = []
            for nid, (prior_state, _reserved_sats) in reservation.items():
                if self._note_pending_settlement.get(nid) == sid:
                    del self._note_pending_settlement[nid]
                note = self._notes.get(nid)
                if note is not None and note.state == STATE_PENDING_BTC_SETTLEMENT and note.reserved_settlement_id == sid:
                    note.state = prior_state
                    note.reserved_settlement_id = None
                    released.append(nid)
            self._cancelled_settlement_ids.add(sid)
            self._ledger_version += 1
            return {"settlement_id": sid, "cancelled": True, "released_note_ids": released}

    def validate_pending_bitcoin_settlement(self, settlement_id: str) -> BitcoinSettlementTx:
        """Verify under lock that `settlement_id` is still pending and all covered notes remain reserved."""
        with self._lock:
            return self._validate_pending_bitcoin_settlement_locked(settlement_id)

    @contextlib.contextmanager
    def broadcast_bitcoin_settlement_guard(self, settlement_id: str, *, min_confs: int = 1) -> Iterator[BitcoinSettlementTx]:
        """Atomically validate and pin `settlement_id` as broadcast-in-progress until dispatch completes."""
        with self._lock:
            tx = self._validate_pending_bitcoin_settlement_locked(settlement_id, min_confs=min_confs)
            if tx.settlement_id in self._broadcasting_settlement_ids:
                raise WorkNoteError(
                    f"settlement {tx.settlement_id[:12]} broadcast already in progress", "E_BROADCAST_IN_PROGRESS"
                )
            self._broadcasting_settlement_ids.add(tx.settlement_id)
        try:
            yield tx
        finally:
            with self._lock:
                self._broadcasting_settlement_ids.discard(tx.settlement_id)

    def _validate_pending_bitcoin_settlement_locked(self, settlement_id: str, *, min_confs: int = 1) -> BitcoinSettlementTx:
        sid = _require_hex(settlement_id, "settlement_id", _HEX64_RE)
        tx = self._settlement_txs.get(sid)
        if tx is None:
            raise WorkNoteError(f"unknown settlement_id {sid}", "E_UNKNOWN_SETTLEMENT")
        if sid in self._settlement_receipts:
            if int(self._settlement_receipts[sid].get("spv", {}).get("confirmations", 0)) < min_confs:
                return tx
            raise WorkNoteError(f"settlement {sid[:12]} already confirmed", "E_ALREADY_SETTLED")
        if sid in self._cancelled_settlement_ids:
            raise WorkNoteError(f"settlement {sid[:12]} was cancelled or invalidated", "E_INVALID_STATE")
        if len(set(tx.note_ids)) != len(tx.note_ids):
            raise WorkNoteError("settlement contains duplicate note_ids", "E_INVALID_PARAM")

        reservation = self._settlement_reservations.get(sid)
        if tx.note_ids:
            if reservation is None or set(reservation.keys()) != set(tx.note_ids):
                raise WorkNoteError("settlement reservation missing or mismatched", "E_INVALID_STATE")
            total_reserved = 0
            for nid in tx.note_ids:
                note = self._notes.get(nid)
                if note is None:
                    raise WorkNoteError(f"covered note {nid[:12]} missing", "E_UNKNOWN_NOTE")
                if note.state != STATE_PENDING_BTC_SETTLEMENT:
                    raise WorkNoteError(
                        f"covered note {nid[:12]} is in state {note.state}, expected PENDING_BTC_SETTLEMENT",
                        "E_INVALID_STATE",
                    )
                if self._note_pending_settlement.get(nid) != sid or note.reserved_settlement_id != sid:
                    raise WorkNoteError(
                        f"covered note {nid[:12]} reservation does not match settlement {sid[:12]}",
                        "E_INVALID_STATE",
                    )
                _prior_state, reserved_sats = reservation[nid]
                if reserved_sats <= 0 or note.residual_sats != reserved_sats:
                    raise WorkNoteError(
                        f"covered note {nid[:12]} residual diverged from reserved allocation",
                        "E_INVALID_STATE",
                    )
                if tx.locked_residuals and tx.locked_residuals.get(nid) != reserved_sats:
                    raise WorkNoteError(
                        f"covered note {nid[:12]} locked residual mismatch",
                        "E_INVALID_STATE",
                    )
                total_reserved += reserved_sats
            if total_reserved != tx.amount_sats:
                raise WorkNoteError(
                    f"reserved residual total {total_reserved} != settlement amount {tx.amount_sats}",
                    "E_AMOUNT_MISMATCH",
                )
        return tx

    def confirm_bitcoin_settlement(
        self,
        settlement_id: str,
        spv_proof: dict[str, Any],
        *,
        min_confs: int = 1,
        require_canonical_anchor: bool | None = None,
    ) -> dict[str, Any]:
        """Verify Bitcoin Taproot SPV inclusion for a built settlement and mark covered notes `SETTLED_BTC`."""
        with self._lock:
            sid_hex = _require_hex(settlement_id, "settlement_id", _HEX64_RE)
            existing = self._settlement_receipts.get(sid_hex)
            tx = self._settlement_txs[sid_hex] if existing is not None else self.validate_pending_bitcoin_settlement(sid_hex)
            sid = tx.settlement_id
            reservation = self._settlement_reservations.get(sid)
            if not isinstance(spv_proof, dict):
                raise WorkNoteError("spv_proof must be an object", "E_INVALID_PARAM")

            try:
                btc_h = int(spv_proof["btc_height"])
                anchor_kwargs: dict[str, Any] = {}
                if self._btc_relay_prover is not None:
                    anchor_kwargs = {
                        "canonical_relay_prover": self._btc_relay_prover,
                        "canonical_header_hashes": self._btc_canonical_headers,
                        "canonical_relay_digest_hex": self._btc_relay_digest_hex,
                        "prior_timestamps": self._canonical_prior_timestamps_locked(btc_h),
                        "require_canonical_anchor": True if require_canonical_anchor is None else require_canonical_anchor,
                    }
                elif require_canonical_anchor is not None:
                    anchor_kwargs["require_canonical_anchor"] = require_canonical_anchor
                spv = verify_taproot_spv_inclusion(
                    raw_or_stripped_tx_hex=str(spv_proof.get("raw_tx_hex", tx.raw_tx_hex)),
                    expected_txid=tx.txid,
                    tx_index=int(spv_proof["tx_index"]),
                    tx_merkle_branch=spv_proof["tx_merkle_branch"],
                    coinbase_raw_or_stripped_hex=str(spv_proof["coinbase_raw_tx_hex"]),
                    coinbase_merkle_branch=spv_proof["coinbase_merkle_branch"],
                    block_header_hex=str(spv_proof["block_header_hex"]),
                    btc_height=btc_h,
                    target_vout=tx.target_vout,
                    expected_scriptpubkey_hex=tx.recipient_scriptpubkey_hex,
                    expected_amount_sats=tx.amount_sats,
                    expected_op_return_tag_hex=tx.op_return_tag_hex,
                    confirming_headers_hex=spv_proof.get("confirming_headers_hex") or (),
                    min_confs=min_confs,
                    network=tx.network,
                    **anchor_kwargs,
                )
            except KeyError as exc:
                raise WorkNoteError(f"missing SPV proof field: {exc}", "E_INVALID_PARAM") from exc

            if existing is not None:
                if (
                    int(spv["block_height"]) != int(existing["spv"]["block_height"])
                    or str(spv["block_hash"]) != str(existing["spv"]["block_hash"])
                ):
                    raise WorkNoteError(
                        "SPV confirmation upgrade block_hash/height diverged from confirmed canonical block",
                        "E_ORPHAN_HEADER",
                    )
                if int(spv["confirmations"]) <= int(existing["spv"]["confirmations"]):
                    raise WorkNoteError(f"settlement {sid[:12]} already confirmed", "E_ALREADY_SETTLED")
                existing["spv"] = spv
                for nid in tx.note_ids:
                    note = self._notes.get(nid)
                    if note is not None and note.settlement_receipt is not None:
                        note.settlement_receipt["spv"] = deepcopy(spv)
                self._ledger_version += 1
                return deepcopy(existing)

            receipt = {
                "settlement_id": sid,
                "txid": tx.txid,
                "payer_id": tx.payer_id,
                "payee_id": tx.payee_id,
                "amount_sats": tx.amount_sats,
                "recipient_address": tx.recipient_address,
                "note_ids": list(tx.note_ids),
                "spv": spv,
            }
            prepared_settled: list[tuple[str, WorkNote, int, int, str]] = []
            for nid in tx.note_ids:
                assert reservation is not None
                _prior_state, reserved_sats = reservation[nid]
                note = self._notes[nid]
                new_r = _rand_scalar()
                new_c, _ = pedersen_commit(0, new_r)
                prepared_settled.append((nid, note, reserved_sats, new_r, new_c.hex()))

            for nid, note, reserved_sats, new_r, new_c_hex in prepared_settled:
                note.settled_sats += reserved_sats
                note.residual_sats = 0
                note.reserved_settlement_id = None
                note._blinding_r = new_r
                note.pedersen_commitment_hex = new_c_hex
                note.state = STATE_SETTLED_BTC
                note.settlement_receipt = deepcopy(receipt)
                note.assert_principal_conserved()
                self._note_pending_settlement.pop(nid, None)

            self._settlement_reservations.pop(sid, None)
            self._settlement_receipts[sid] = receipt
            self._ledger_version += 1
            cadence = self._refresh_cadence_locked("confirm_bitcoin_settlement")
            receipt["checkpoint_due"] = cadence["checkpoint_due"]
            receipt["netting_flush_due"] = cadence["flush_due"]
            return deepcopy(receipt)

    # ------------------------------------------------------------------
    # 6. Zero-Arbiter Breach Slashing (Sidecar Slot 3 on Ergo L1)
    # ------------------------------------------------------------------

    def _make_current_vault_and_slot3(
        self,
        compiled: dict[str, dict[str, Any]],
        quorum_pk33: bytes,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        _cold_sk, cold_pk = F.frontier_keypair_from_seed(b"worknote-cold")
        _hot_sk, hot_pk = F.frontier_keypair_from_seed(b"worknote-hot")
        _treas_sk, treas_pk = F.frontier_keypair_from_seed(b"worknote-treasury")
        module_table_160 = F.build_v20_r7_table_160(compiled)
        c_pt = F.encode_point(F.point_mul(73, F.G))
        vault_box = F.make_ergo_box(
            value=self._vault_value,
            ergo_tree_hex=compiled["v20_microkernel_vault.es"]["ergo_tree_hex"],
            creation_height=self._vault_creation_h,
            assets=[
                {"tokenId": self.vault_nft_id.hex(), "amount": 1},
                {"tokenId": self.bill_auth_token_id.hex(), "amount": 33},
            ],
            registers={
                "R4": F.sigma_coll_group_element([cold_pk, hot_pk, treas_pk]),
                "R5": F.sigma_coll_long([self._vault_floor, self._vault_maturity, 0, self._vault_base_h - 1000, 0, 0]),
                "R6": F.sigma_group_element(c_pt),
                "R7": F.sigma_coll_byte(module_table_160),
                "R8": F.sigma_coll_byte(bytes.fromhex(compiled["v20_dark_bill.es"]["ergo_tree_blake2b256"])),
                "R9": F.sigma_coll_byte(
                    bytes.fromhex(compiled["v20_prorata_liquidation_pool.es"]["ergo_tree_blake2b256"])
                ),
            },
            tx_id_hex=self._vault_tx_id,
            index=0,
        )
        slot3_box = F.make_ergo_box(
            value=F.MOD_VALUE_NANOERG,
            ergo_tree_hex=compiled["v20_mod_predicate_claim.es"]["ergo_tree_hex"],
            creation_height=self._slot3_creation_h,
            assets=[{"tokenId": self.bill_auth_token_id.hex(), "amount": 1}],
            registers={
                "R4": F.sigma_coll_byte(self.vault_nft_id),
                "R5": F.sigma_avl_tree(
                    self._slot3_avl.digest(), tree_flags=0x01, key_length=32, value_length_opt=1
                ),
                "R6": F.sigma_coll_long([self._slot3_last_h, self._slot3_epoch_paid, self._slot3_max_cap]),
                "R7": F.sigma_group_element(quorum_pk33),
            },
            tx_id_hex=self._slot3_tx_id,
            index=1,
        )
        return vault_box, slot3_box

    def build_breach_warranty_tx(
        self,
        *,
        note_id: str,
        claimant_id: str,
        predicate_kind: str,
        current_height: int,
        evidence: dict[str, Any],
        payout_sats: int | None = None,
        grace_blocks: int = F.GRACE_BLOCKS,
        bill_collateral_nanoerg: int = 5 * F.PAD_NANOERG,
        warrant_pair: tuple[int, int] = (1, 2),
        warrant_expiry_height: int | None = None,
        verifier: AttestedZkTlsQuorumVerifier | None = None,
        allow_adversarial: bool = False,
        override_obs_domain32: bytes | None = None,
    ) -> dict[str, Any]:
        """Build a real 3-input, 4-output Sidecar Slot 3 breach transaction (`zktls` or `unpaid_bill`)."""
        with self._lock:
            note = self.get_note(note_id)
            if not allow_adversarial and note.state == STATE_BREACHED_SLASHED:
                raise WorkNoteError(f"note {note.note_id[:12]} already slashed", "E_ALREADY_SLASHED")
            if not allow_adversarial and (
                note.state in (STATE_EXTINGUISHED, STATE_SETTLED_BTC, STATE_PENDING_BTC_SETTLEMENT)
                or note.note_id in self._note_pending_settlement
            ):
                raise WorkNoteError(
                    f"note {note.note_id[:12]} is already settled, extinguished, or pending BTC settlement",
                    "E_INVALID_STATE",
                )
            if not allow_adversarial and note.payee_id != claimant_id:
                raise WorkNoteError("only the note payee may claim its breach warranty", "E_UNAUTHORIZED_CLAIMANT")

            claimant = self.get_agent(claimant_id)
            claimant_pk33 = claimant.spend_kp.pubkey
            _require_int(current_height, "current_height", 1, self._vault_maturity + F.GRACE_BLOCKS - 1)

            pay_sats = note.residual_sats if payout_sats is None else _require_int(payout_sats, "payout_sats", 1, MAX_NOTE_SATS)
            if not allow_adversarial and pay_sats > note.residual_sats:
                raise WorkNoteError("payout_sats exceeds note residual_sats", "E_PAYOUT_EXCEEDS_RESIDUAL")
            payout_nanoerg = pay_sats * self.sat_to_unit_scale
            if payout_nanoerg < F.UNIT_NANOERG or (payout_nanoerg % F.UNIT_NANOERG) != 0:
                raise WorkNoteError("scaled payout must be a positive multiple of 100,000 units", "E_INVALID_PAYOUT")

            compiled, v182_cov = self._load_contracts()
            quorum = self._get_warrant_quorum()
            expiry_h = (
                warrant_expiry_height
                if warrant_expiry_height is not None
                else max(current_height, self._vault_maturity - 100)
            )
            data_boxes: list[dict[str, Any]] = []
            expected_blind_pk_hex: str | None = None
            pred_val = 2 * F.PAD_NANOERG
            pred_meta: dict[str, Any] = {}

            if predicate_kind == "zktls":
                pred_contract = "pred_zktls_attested_breach.es"
                pred_hash32 = bytes.fromhex(compiled[pred_contract]["ergo_tree_blake2b256"])
                att_obj = evidence.get("attestation")
                if isinstance(att_obj, ZkTlsBreachAttestation):
                    subj106 = att_obj.subject106
                    wid = att_obj.warrant_id32
                    att_bytes145 = att_obj.to_pred_extension_bytes()
                    payout_cap = max(payout_nanoerg, ((att_obj.breach_delta // F.UNIT_NANOERG) * F.UNIT_NANOERG))
                    pred_meta = {
                        "transcript_commit_hex": att_obj.transcript_commit32.hex(),
                        "tls_timestamp_sec": att_obj.tls_timestamp_sec,
                        "breach_delta_units": att_obj.breach_delta,
                    }
                elif "web_proof" in evidence:
                    active_verifier = verifier if verifier is not None else self._zktls_verifier
                    if active_verifier is None:
                        raise WorkNoteError("TLS transcript verifier quorum not configured", "E_VERIFIER_MISSING")
                    domain = str(evidence["domain"])
                    policy_id16 = bytes.fromhex(_require_hex(evidence["policy_id_hex"], "policy_id_hex", _HEX32_RE))
                    min_ts = _require_int(evidence["min_tls_ts"], "min_tls_ts", 1, (1 << 63) - 1)
                    max_ts = _require_int(evidence["max_tls_ts"], "max_tls_ts", min_ts, (1 << 63) - 1)
                    mode = _require_int(evidence.get("mode", F.ZKTLS_MODE_BANK_WIRE), "mode", 1, 2)
                    target_amt = _require_int(
                        evidence.get("target_amount_units", payout_nanoerg), "target_amount_units", 0, F.VAULT_LIMIT_NANOERG
                    )
                    pair_raw = evidence.get("signer_pair", [1, 2])
                    spair = (int(pair_raw[0]), int(pair_raw[1]))
                    try:
                        att = active_verifier.verify_and_cosign_breach(
                            evidence["web_proof"],
                            vault_nft32=self.vault_nft_id,
                            claimant_pk33=claimant_pk33,
                            expected_domain=domain,
                            policy_id16=policy_id16,
                            min_tls_ts=min_ts,
                            max_tls_ts=max_ts,
                            target_amount=target_amt,
                            mode=mode,
                            signer_pair=spair,
                        )
                    except (ValueError, KeyError, TypeError, RuntimeError) as exc:
                        raise WorkNoteError(f"breach transcript verification failed: {exc}", "E_BREACH_PROOF_INVALID") from exc
                    subj106 = att.subject106
                    wid = att.warrant_id32
                    if override_obs_domain32 is not None:
                        hdr80, msg = F.zktls_breach_signing_message(
                            vault_nft32=self.vault_nft_id,
                            warrant_id32=wid,
                            subject106=subj106,
                            obs_domain32=override_obs_domain32,
                            transcript_commit32=att.transcript_commit32,
                            tls_ts=att.tls_timestamp_sec,
                            observed_amount=att.observed_amount,
                        )
                        bad_sig = active_verifier.frost_quorum.sign_threshold(msg, pair=spair, session_tag=wid)
                        att_bytes145 = hdr80 + bad_sig
                    else:
                        att_bytes145 = att.to_pred_extension_bytes()
                    payout_cap = max(payout_nanoerg, (att.breach_delta // F.UNIT_NANOERG) * F.UNIT_NANOERG)
                    pred_meta = {
                        "domain": F.normalize_fqdn(domain),
                        "transcript_commit_hex": att.transcript_commit32.hex(),
                        "tls_timestamp_sec": att.tls_timestamp_sec,
                        "breach_delta_units": att.breach_delta,
                        "signer_pair": list(spair),
                    }
                else:
                    raise WorkNoteError("zktls breach requires web_proof or attestation", "E_INVALID_PARAM")

                pred_box = F.make_ergo_box(
                    value=pred_val,
                    ergo_tree_hex=compiled[pred_contract]["ergo_tree_hex"],
                    creation_height=min(current_height, self._vault_base_h),
                    registers={
                        "R4": F.sigma_coll_byte(wid),
                        "R5": F.sigma_coll_byte(self.vault_nft_id),
                        "R6": F.sigma_coll_byte(subj106),
                        "R7": F.sigma_long(payout_nanoerg),
                    },
                    tx_id_hex=blake2b256(b"valun/worknote/pred-zktls/" + wid).hex(),
                    index=2,
                )
                pred_ext = {"0": F.sigma_coll_byte(att_bytes145)}

            elif predicate_kind == "unpaid_bill":
                pred_contract = "pred_unpaid_bill.es"
                pred_hash32 = bytes.fromhex(compiled[pred_contract]["ergo_tree_blake2b256"])
                _require_int(grace_blocks, "grace_blocks", 0, 525_600)
                _require_int(bill_collateral_nanoerg, "bill_collateral_nanoerg", F.PAD_NANOERG, F.VAULT_LIMIT_NANOERG)
                if not allow_adversarial and current_height < note.maturity_height + grace_blocks:
                    raise WorkNoteError(
                        f"unpaid maturity claim premature: height {current_height} < {note.maturity_height + grace_blocks}",
                        "E_MATURITY_NOT_REACHED",
                    )
                residual_nanoerg = note.residual_sats * self.sat_to_unit_scale
                if not allow_adversarial and residual_nanoerg - bill_collateral_nanoerg < payout_nanoerg:
                    raise WorkNoteError(
                        "payout exceeds residual minus embedded bill collateral",
                        "E_PAYOUT_EXCEEDS_RESIDUAL",
                    )
                issuer = self.get_agent(note.issuer_id)
                blind_r = F.det_scalar(b"valun/worknote/unpaid-blind/1:" + bytes.fromhex(note.note_id))
                blind_pt = F.encode_point(F.point_mul(blind_r, F.G))
                c_pt = F.encode_point(
                    F.point_add(F.point_mul(residual_nanoerg, F.NUMS_H), F.point_mul(blind_r, F.G))
                )
                v182_hash32 = bytes.fromhex(v182_cov["ergo_tree_blake2b256"])
                bill_tok32 = blake2b256(b"valun/worknote/v182-tok/1:" + bytes.fromhex(note.note_id))
                cred_tag33 = claimant_pk33
                bill_box = F.make_ergo_box(
                    value=bill_collateral_nanoerg,
                    ergo_tree_hex=v182_cov["ergo_tree_hex"],
                    creation_height=max(1, note.maturity_height - 500),
                    assets=[{"tokenId": bill_tok32.hex(), "amount": 1}],
                    registers={
                        "R4": F.sigma_coll_byte(issuer.spend_kp.pubkey + cred_tag33),
                        "R5": F.sigma_group_element(c_pt),
                        "R6": F.sigma_coll_byte(blake2b256(b"ret") + blake2b256(b"clm")),
                        "R7": F.sigma_coll_long([note.maturity_height, bill_collateral_nanoerg, 1_000]),
                        "R8": F.sigma_coll_byte(blake2b256(b"m1") + blake2b256(b"m2")),
                        "R9": F.sigma_coll_group_element([issuer.spend_kp.pubkey, cred_tag33, claimant_pk33]),
                    },
                    tx_id_hex=blake2b256(b"valun/worknote/v182-box/" + bytes.fromhex(note.note_id)).hex(),
                    index=0,
                )
                data_boxes.append(bill_box)
                subj105 = v182_hash32 + bill_tok32 + cred_tag33 + struct.pack(">Q", grace_blocks)
                wid = F.compute_warrant_id(self.vault_nft_id, claimant_pk33, subj105)
                payout_cap = max(payout_nanoerg, ((residual_nanoerg // F.UNIT_NANOERG) * F.UNIT_NANOERG))
                pred_box = F.make_ergo_box(
                    value=pred_val,
                    ergo_tree_hex=compiled[pred_contract]["ergo_tree_hex"],
                    creation_height=min(current_height, self._vault_base_h),
                    registers={
                        "R4": F.sigma_coll_byte(wid),
                        "R5": F.sigma_coll_byte(self.vault_nft_id),
                        "R6": F.sigma_coll_byte(subj105),
                        "R7": F.sigma_long(payout_nanoerg),
                    },
                    tx_id_hex=blake2b256(b"valun/worknote/pred-bill/" + wid).hex(),
                    index=2,
                )
                pred_ext = {
                    "0": F.sigma_long(residual_nanoerg),
                    "1": F.sigma_group_element(blind_pt),
                }
                expected_blind_pk_hex = blind_pt.hex()
                pred_meta = {
                    "bill_maturity_height": note.maturity_height,
                    "grace_blocks": grace_blocks,
                    "residual_units": residual_nanoerg,
                    "collateral_deducted_units": bill_collateral_nanoerg,
                }
            else:
                raise WorkNoteError(
                    f"unsupported predicate_kind {predicate_kind!r}; expected 'zktls' or 'unpaid_bill'",
                    "E_INVALID_PARAM",
                )

            if wid in self._spent_warrants and not allow_adversarial:
                raise WorkNoteError("warrant_id already spent (replay blocked)", "E_WARRANT_REPLAY")

            warrant = F.ValunBearerWarrant.issue(
                quorum,
                vault_nft_id=self.vault_nft_id,
                warrant_id=wid,
                claimant_pk=claimant_pk33,
                payout_cap=payout_cap,
                expiry_height=expiry_h,
                predicate_hash=pred_hash32,
                pair=warrant_pair,
            )
            vault_in, slot3_in = self._make_current_vault_and_slot3(compiled, quorum.group_pk)
            eff_paid = (
                0
                if (self._slot3_epoch_paid == 0 or current_height >= self._slot3_last_h + F.DISPUTE_EPOCH_BLOCKS)
                else self._slot3_epoch_paid
            )
            if eff_paid + payout_nanoerg > self._slot3_max_cap:
                raise WorkNoteError("payout exceeds Slot 3 rolling epoch cap", "E_EPOCH_CAP")
            if self._vault_value - self._vault_floor < payout_nanoerg:
                raise WorkNoteError("payout exceeds available vault reserve above floor", "E_INSUFFICIENT_RESERVE")

            prover_next = deepcopy(self._slot3_avl)
            prover_next.insert(wid, b"\x01")
            avl_proof = prover_next.generate_proof()
            next_digest = prover_next.digest()

            vault_ext = {"0": F.sigma_byte(3)}
            slot3_ext = {
                "0": F.sigma_byte(3),
                "1": F.sigma_coll_byte(warrant.to_extension_bytes()),
                "2": F.sigma_coll_byte(avl_proof),
                "3": F.sigma_long(payout_nanoerg),
            }
            vault_out_tpl = {
                "value": vault_in["value"] - payout_nanoerg,
                "ergoTree": vault_in["ergoTree"],
                "assets": deepcopy(vault_in["assets"]),
                "additionalRegisters": deepcopy(vault_in["additionalRegisters"]),
            }
            slot3_out_tpl = {
                "value": F.MOD_VALUE_NANOERG,
                "ergoTree": slot3_in["ergoTree"],
                "assets": deepcopy(slot3_in["assets"]),
                "additionalRegisters": {
                    "R4": slot3_in["additionalRegisters"]["R4"],
                    "R5": F.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
                    "R6": F.sigma_coll_long([current_height, eff_paid + payout_nanoerg, self._slot3_max_cap]),
                    "R7": slot3_in["additionalRegisters"]["R7"],
                },
            }
            pay_out_tpl = {
                "value": payout_nanoerg + pred_box["value"] - F.PAD_NANOERG,
                "ergoTree": F.p2pk_ergo_tree_hex(claimant_pk33),
                "assets": [],
                "additionalRegisters": {},
            }
            fee_out_tpl = {
                "value": F.PAD_NANOERG,
                "ergoTree": F.ERGO_MINER_FEE_TREE_HEX,
                "assets": [],
                "additionalRegisters": {},
            }

            ins = [vault_in, slot3_in, pred_box]
            exts = [vault_ext, slot3_ext, pred_ext]
            out_tpls = [vault_out_tpl, slot3_out_tpl, pay_out_tpl, fee_out_tpl]
            tx_unsigned = {
                "inputs": [{"boxId": b["boxId"], "extension": e} for b, e in zip(ins, exts, strict=True)],
                "dataInputs": [{"boxId": db["boxId"]} for db in data_boxes],
                "outputs": [dict(o, creationHeight=current_height) for o in out_tpls],
            }
            tx_id = F.compute_tx_id(tx_unsigned)
            outs = [
                F.make_ergo_box(
                    value=o["value"],
                    ergo_tree_hex=o["ergoTree"],
                    creation_height=current_height,
                    assets=o["assets"],
                    registers=o["additionalRegisters"],
                    tx_id_hex=tx_id,
                    index=i,
                )
                for i, o in enumerate(out_tpls)
            ]

            # Strict conservation self-check
            if sum(b["value"] for b in ins) != sum(o["value"] for o in outs):
                raise WorkNoteError("internal error: unbalanced breach tx", "E_CRYPTO")

            in_tok: Counter[str] = Counter()
            out_tok: Counter[str] = Counter()
            for b in ins:
                for a in b["assets"]:
                    in_tok[a["tokenId"]] += int(a["amount"])
            for o in outs:
                for a in o["assets"]:
                    out_tok[a["tokenId"]] += int(a["amount"])
            if in_tok != out_tok:
                raise WorkNoteError("internal error: token conservation mismatch", "E_CRYPTO")

            return {
                "claim_id": tx_id,
                "note_id": note.note_id,
                "claimant_id": claimant.agent_id,
                "claimant_pubkey_hex": claimant_pk33.hex(),
                "expected_blind_pubkey_hex": expected_blind_pk_hex,
                "predicate_kind": predicate_kind,
                "predicate_contract": pred_contract,
                "warrant_id": wid.hex(),
                "warrant_extension_bytes": len(warrant.to_extension_bytes()),
                "payout_sats": pay_sats,
                "payout_nanoerg": payout_nanoerg,
                "height": current_height,
                "tx_id": tx_id,
                "inputs": ins,
                "outputs": outs,
                "extensions": exts,
                "data_boxes": data_boxes,
                "input_script_names": [
                    "v20_microkernel_vault.es",
                    "v20_mod_predicate_claim.es",
                    pred_contract,
                ],
                "predicate_meta": pred_meta,
                "_next_avl": prover_next,
                "_next_vault_value": vault_out_tpl["value"],
                "_next_epoch_paid": eff_paid + payout_nanoerg,
                "_warrant_id_bytes": wid,
            }

    def claim_breach_warranty(
        self,
        *,
        note_id: str,
        claimant_id: str,
        predicate_kind: str,
        current_height: int,
        evidence: dict[str, Any],
        payout_sats: int | None = None,
        grace_blocks: int = F.GRACE_BLOCKS,
        bill_collateral_nanoerg: int = 5 * F.PAD_NANOERG,
        warrant_pair: tuple[int, int] = (1, 2),
        execute_vm: bool = True,
        vm: F.OfflineErgo6VM | None = None,
        verifier: AttestedZkTlsQuorumVerifier | None = None,
    ) -> dict[str, Any]:
        """Build, optionally execute on unmodified `ergo-6.0.8.jar`, and commit a breach warranty slash."""
        with self._lock:
            bundle = self.build_breach_warranty_tx(
                note_id=note_id,
                claimant_id=claimant_id,
                predicate_kind=predicate_kind,
                current_height=current_height,
                evidence=evidence,
                payout_sats=payout_sats,
                grace_blocks=grace_blocks,
                bill_collateral_nanoerg=bill_collateral_nanoerg,
                warrant_pair=warrant_pair,
                verifier=verifier,
            )
            vm_result: dict[str, Any] | None = None
            if execute_vm:
                vm_result = execute_breach_warranty_on_vm(bundle, vm=vm)
                if not vm_result["verified"]:
                    raise WorkNoteError("layer-1 breach predicate verification rejected transaction", "E_BREACH_REJECTED")

            # Prepare replacement zero commitment and breach principal split before mutating state
            note = self._notes[bundle["note_id"]]
            if any(
                note.note_id in self._settlement_txs[s].note_ids
                for s in self._broadcasting_settlement_ids
                if s in self._settlement_txs
            ):
                raise WorkNoteError(f"note {note.note_id[:12]} has a settlement broadcast in progress", "E_INVALID_STATE")
            eliminated_sats = note.residual_sats
            pay_sats = int(bundle["payout_sats"])
            if pay_sats < 0 or pay_sats > eliminated_sats:
                raise WorkNoteError("payout_sats exceeds note residual_sats", "E_PAYOUT_EXCEEDS_RESIDUAL")
            unrecovered_sats = eliminated_sats - pay_sats
            zero_r = _rand_scalar()
            zero_c, _ = pedersen_commit(0, zero_r)

            # Commit stateful updates only after verification and commitment preparation succeed
            self._slot3_avl = bundle["_next_avl"]
            self._vault_value = bundle["_next_vault_value"]
            self._slot3_last_h = current_height
            self._slot3_epoch_paid = bundle["_next_epoch_paid"]
            self._spent_warrants.add(bundle["_warrant_id_bytes"])
            self._vault_tx_id = bundle["tx_id"]
            self._slot3_tx_id = bundle["tx_id"]
            self._vault_creation_h = current_height
            self._slot3_creation_h = current_height

            receipt = {
                "claim_id": bundle["claim_id"],
                "note_id": note.note_id,
                "claimant_id": claimant_id,
                "predicate_kind": predicate_kind,
                "predicate_contract": bundle["predicate_contract"],
                "warrant_id": bundle["warrant_id"],
                "tx_id": bundle["tx_id"],
                "payout_sats": pay_sats,
                "payout_nanoerg": bundle["payout_nanoerg"],
                "eliminated_residual_sats": eliminated_sats,
                "warranty_payout_sats": pay_sats,
                "unrecovered_principal_sats": unrecovered_sats,
                "height": current_height,
                "predicate_meta": bundle["predicate_meta"],
                "vm_execution": vm_result,
                "slashed": True,
            }
            note.state = STATE_BREACHED_SLASHED
            note.breached_sats += eliminated_sats
            note.warranty_payout_sats += pay_sats
            note.breach_unrecovered_sats += unrecovered_sats
            note.residual_sats = 0
            note.reserved_settlement_id = None
            note._blinding_r = zero_r
            note.pedersen_commitment_hex = zero_c.hex()
            note.assert_principal_conserved()
            # Invalidate any unconfirmed Bitcoin settlement referencing this slashed note
            for cand_sid, cand_tx in list(self._settlement_txs.items()):
                if cand_sid in self._settlement_receipts or cand_sid in self._cancelled_settlement_ids:
                    continue
                if note.note_id in cand_tx.note_ids:
                    self._cancelled_settlement_ids.add(cand_sid)
                    res_map = self._settlement_reservations.pop(cand_sid, {})
                    for other_nid, (prior_st, _) in res_map.items():
                        if self._note_pending_settlement.get(other_nid) == cand_sid:
                            del self._note_pending_settlement[other_nid]
                        other = self._notes.get(other_nid)
                        if other is not None and other_nid != note.note_id and other.state == STATE_PENDING_BTC_SETTLEMENT:
                            other.state = prior_st
                            other.reserved_settlement_id = None
            self._note_pending_settlement.pop(note.note_id, None)
            self._ledger_version += 1
            cadence = self._refresh_cadence_locked("claim_breach_warranty")
            receipt["checkpoint_due"] = cadence["checkpoint_due"]
            receipt["netting_flush_due"] = cadence["flush_due"]
            note.breach_receipt = deepcopy(receipt)
            self._breach_receipts[receipt["claim_id"]] = receipt
            return receipt
