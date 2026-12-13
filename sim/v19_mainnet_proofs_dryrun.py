"""Offline Deterministic Verifier & 12/12 Negative Test Suite for the 3 `$5-$30` Mainnet Proofs (`v19`).

Strictly offline (`0` sats / `0` ERG broadcast — zero mainnet spend!).
Depends strictly on `valun_core.{cbor,schnorr,avl,real_bill}` + Python stdlib + `numpy`.

Covers:
- Demo 1 (`8q`): Par (`0 bp`) for Backed Issuer `I` (`8q` V03R reserve, 100% cover) vs.
  Refusal (`10,000 bp`, `bid = 0`) for Wildcat `X` (`0` reserves, `24q` standing offers),
  plus real deterministic `int8` exact nearest-neighbor workload (`X[N, 128], Y[M, 128]`
  int8 squared L2 in exact `int64` arithmetic, seeded from Ergo block hash) with independent
  byte-for-byte recomputation.
- Demo 2 (`96.428571%`): 3-agent adverse clearing (`A->B 10q`, `B->C 9q`, `C->A 9q`;
  `28q` gross -> `27q` extinguished, residual `1q` `A->B`), 3-of-3 Schnorr-signed
  `ClearingRound`, real 33-byte Scorex AVL+ digest (`ScorexAvlTree`) committed into a
  `0.001 ERG` Ergo anchor box (`R4..R9`) with stateless inclusion proofs, plus 50/50
  BOLT11 preimage (`SHA256(p) == payment_hash`) + Ergo residual discharge verification.
- Demo 3 (`$0`-Capital Borrower): Fresh Borrower `D` (`0 ERG, 0 sats` opening balance),
  Customer `K` (`16q` Order Box), Acceptance House `H` (`8q` Guarantee Box), Supplier `M`
  (`8q` compute), Witness `V`. Verifies deterministic `valun-real-bill/1` GitBills delivery
  proof, constructs & verifies the single atomic 4-signer tx (`K, V, H, M`) balancing
  `16q + 8q + f -> 8q (M) + 9q (H) + 7q (D) + f` (`D` contributes `0` inputs/fees, earns
  `7q` = `43.75%` margin), AND verifies the default waterfall (`K` gets `16q` refund, `M`
  claims `8q` guarantee, House max loss capped at `8q`).
- All `12/12` Mandatory Negative Tests (`v19` §E).
"""

from __future__ import annotations

import argparse
import copy
import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import numpy as np

from valun_core.avl import AvlLookupProof, ScorexAvlTree
from valun_core.cbor import (
    RefKind,
    TypedRef33,
    blake2b256,
    cbor_encode,
    check_atomic_u64,
    domain_hash_cbor,
    sha256,
)
from valun_core.real_bill import (
    DeliveryClass,
    DeliveryReceipt,
    Facility,
    FacilityDrawTracker,
    GuaranteeBinding,
    SignedReceiptEnvelope,
    VerificationProfile,
    WitnessAttestation,
    WitnessPolicy,
)
from valun_core.schnorr import KeyPair, basis_debt_key, schnorr_verify

# Canonical exact-integer units (zero floats anywhere in protocol or accounting!)
Q_NANOERG = 100_000_000  # 1q = 0.1 ERG (100,000,000 nanoERG)
TX_FEE_NANOERG = 1_000_000  # f = 0.001 ERG (standard Ergo min tx fee)
AVL_ANCHOR_BOX_NANOERG = 1_000_000  # 0.001 ERG Scorex AVL+ anchor box
Q_LN_SATS = 5_000  # 1q Lightning equivalent in sats (0.5q = 2,500 sats)
MIN_CONFIRMATIONS_SMALL = 6  # ADR-001 < $50 Ergo confirmation depth
MIN_CONFIRMATIONS_CLEARING = 20  # ADR-001 multilateral clearing depth

EXPECTED_V03R_ERGOTREE_HASH = domain_hash_cbor(
    "valun/ergotree/v03r/1",
    {"contract": "v03r_anti_omission_reserve.es", "version": 1},
)
EXPECTED_ORDER_BOX_ERGOTREE_HASH = domain_hash_cbor(
    "valun/ergotree/v19-order-box/1",
    {"contract": "v19_witness_order_box.es", "version": 1},
)
EXPECTED_GUARANTEE_BOX_ERGOTREE_HASH = domain_hash_cbor(
    "valun/ergotree/v19-guarantee-box/1",
    {"contract": "v19_house_guarantee_box.es", "version": 1},
)
EXPECTED_AVL_ANCHOR_ERGOTREE_HASH = domain_hash_cbor(
    "valun/ergotree/v19-avl-anchor/1",
    {"contract": "v19_clearing_avl_anchor.es", "version": 1},
)

EXPECTED_NEGATIVE_TESTS: tuple[str, ...] = (
    "NT01_duplicate_reserve",
    "NT02_ergotree_swap",
    "NT03_edited_quote_policy",
    "NT04_workload_output_1byte_flip",
    "NT05_replayed_discharged_invoice",
    "NT06_net_position_1nanoerg_tamper",
    "NT07_missing_clearing_sig",
    "NT08_reordered_avl_ops",
    "NT09_forged_ln_preimage",
    "NT10_borrower_funded_input_demo3",
    "NT11_redirected_house_reserve",
    "NT12_funding_tx_reorg",
)


class V19VerificationError(ValueError):
    """Structured rejection with deterministic error code for offline & negative tests."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"[{code}] {message}")


# ---------------------------------------------------------------------------
# Offline Ergo Chain & Box Model (Strictly Zero Network / Zero Broadcast)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OfflineErgoBox:
    box_id: bytes
    owner_pubkey: bytes
    value_nanoerg: int
    ergotree_hash: bytes
    creation_height: int
    block_hash: bytes
    registers: dict[str, Any]


class OfflineErgoChain:
    """Deterministic local Ergo chain state for offline proof & reorg verification."""

    def __init__(self, tip_height: int = 1_400_030) -> None:
        self.tip_height = tip_height
        self.canonical_blocks: dict[int, bytes] = {}
        self.boxes: dict[bytes, OfflineErgoBox] = {}
        for h in range(tip_height - 50, tip_height + 1):
            self.canonical_blocks[h] = blake2b256(f"valun/v19/ergo-block/{h}".encode("utf-8"))

    def block_hash(self, height: int) -> bytes:
        return self.canonical_blocks[height]

    def add_box(self, box: OfflineErgoBox) -> None:
        self.boxes[box.box_id] = box

    def confirm_box(self, box_id: bytes, min_confirmations: int) -> OfflineErgoBox:
        if box_id not in self.boxes:
            raise V19VerificationError("ERR_BOX_NOT_FOUND", f"box {box_id.hex()[:16]} missing")
        box = self.boxes[box_id]
        expected_hash = self.canonical_blocks.get(box.creation_height)
        if expected_hash is None or expected_hash != box.block_hash:
            raise V19VerificationError(
                "ERR_FUNDING_TX_REORG",
                f"box {box_id.hex()[:16]} block {box.block_hash.hex()[:12]} orphaned at height {box.creation_height}",
            )
        confs = self.tip_height - box.creation_height + 1
        if confs < min_confirmations:
            raise V19VerificationError(
                "ERR_FUNDING_TX_REORG",
                f"box {box_id.hex()[:16]} has {confs} confirmations < required {min_confirmations}",
            )
        return box

    def reorg_height(self, height: int, fork_tag: bytes = b"reorg-fork-b") -> None:
        """Simulate an Ergo chain reorganization replacing canonical block at `height`."""
        self.canonical_blocks[height] = blake2b256(
            f"valun/v19/ergo-reorg/{height}".encode("utf-8") + fork_tag
        )


# ---------------------------------------------------------------------------
# Deterministic `int8` Exact Nearest-Neighbor Workload (Zero Float Drift)
# ---------------------------------------------------------------------------


def _deterministic_int8_matrix(seed_hash: bytes, tag: bytes, rows: int, cols: int) -> np.ndarray:
    """Expand a 32-byte Ergo block hash into a deterministic `int8` matrix via BLAKE2b256 counter."""
    total_bytes = rows * cols
    chunks: list[bytes] = []
    produced = 0
    ctr = 0
    while produced < total_bytes:
        block = blake2b256(b"valun/v19/knn-stream/1\x00" + seed_hash + tag + ctr.to_bytes(4, "big"))
        chunks.append(block)
        produced += len(block)
        ctr += 1
    raw = b"".join(chunks)[:total_bytes]
    return np.frombuffer(raw, dtype=np.int8).reshape((rows, cols)).copy()


@dataclass(frozen=True)
class Int8KnnWorkloadResult:
    ergo_block_hash: bytes
    n_queries: int
    m_corpus: int
    dim: int
    output_bytes: bytes
    output_digest: bytes


def run_int8_knn_workload(
    ergo_block_hash: bytes,
    *,
    n_queries: int = 512,
    m_corpus: int = 512,
    dim: int = 128,
) -> Int8KnnWorkloadResult:
    """Run exact integer squared-L2 nearest-neighbor search over `X[N, 128], Y[M, 128]` int8."""
    if len(ergo_block_hash) != 32:
        raise ValueError("ergo_block_hash must be 32 bytes")
    x_i8 = _deterministic_int8_matrix(ergo_block_hash, b"X", n_queries, dim)
    y_i8 = _deterministic_int8_matrix(ergo_block_hash, b"Y", m_corpus, dim)

    # Exact int64 arithmetic: ||x - y||^2 = ||x||^2 + ||y||^2 - 2 (x . y). ZERO floats!
    x64 = x_i8.astype(np.int64)
    y64 = y_i8.astype(np.int64)
    x_sq = np.sum(x64 * x64, axis=1, keepdims=True)  # max 128 * 128^2 = 2,097,152
    y_sq = np.sum(y64 * y64, axis=1, keepdims=True).T
    dots = x64 @ y64.T
    dist_sq = x_sq + y_sq - 2 * dots

    nearest_idx = np.argmin(dist_sq, axis=1).astype("<i4")
    min_dist_sq = dist_sq[np.arange(n_queries), nearest_idx].astype("<i4")
    output_bytes = nearest_idx.tobytes() + min_dist_sq.tobytes()
    output_digest = blake2b256(output_bytes)
    return Int8KnnWorkloadResult(
        ergo_block_hash=ergo_block_hash,
        n_queries=n_queries,
        m_corpus=m_corpus,
        dim=dim,
        output_bytes=output_bytes,
        output_digest=output_digest,
    )


def verify_int8_knn_workload(claimed: Int8KnnWorkloadResult) -> bool:
    """Independently recompute the exact int8 KNN workload and verify byte-for-byte match."""
    recomputed = run_int8_knn_workload(
        claimed.ergo_block_hash,
        n_queries=claimed.n_queries,
        m_corpus=claimed.m_corpus,
        dim=claimed.dim,
    )
    return (
        recomputed.output_bytes == claimed.output_bytes
        and recomputed.output_digest == claimed.output_digest
    )


# ---------------------------------------------------------------------------
# DEMO 1: Par (0 bp = 8q) vs. Wildcat Refusal (10,000 bp = 0) + Int8 KNN
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QuotePolicy:
    version: int
    expected_ergotree_hash: bytes
    min_confirmations: int
    min_cover_bps: int
    par_discount_bps: int
    refusal_discount_bps: int

    def to_cbor(self) -> dict[int, Any]:
        return {
            0: self.version,
            1: self.expected_ergotree_hash,
            2: self.min_confirmations,
            3: self.min_cover_bps,
            4: self.par_discount_bps,
            5: self.refusal_discount_bps,
        }

    def policy_hash(self) -> bytes:
        return domain_hash_cbor("valun/v19/quote-policy/1", self.to_cbor())


@dataclass(frozen=True)
class SignedQuote:
    issuer_label: str
    issuer_pubkey: bytes
    quote_engine_pubkey: bytes
    policy_hash: bytes
    reserve_box_id: bytes | None
    verified_reserve_nanoerg: int
    standing_offers_nanoerg: int
    face_nanoerg: int
    discount_bps: int
    bid_nanoerg: int
    workload_digest: bytes
    signature: bytes

    def payload_cbor(self) -> dict[int, Any]:
        return {
            0: self.issuer_pubkey,
            1: self.quote_engine_pubkey,
            2: self.policy_hash,
            3: self.reserve_box_id,
            4: self.verified_reserve_nanoerg,
            5: self.standing_offers_nanoerg,
            6: self.face_nanoerg,
            7: self.discount_bps,
            8: self.bid_nanoerg,
            9: self.workload_digest,
        }

    def digest(self) -> bytes:
        return domain_hash_cbor("valun/v19/quote/1", self.payload_cbor())


@dataclass
class Demo1Bundle:
    policy: QuotePolicy
    precommitted_policy_hash: bytes
    quote_engine_pubkey: bytes
    issuer_I_pubkey: bytes
    wildcat_X_pubkey: bytes
    workload: Int8KnnWorkloadResult
    quotes: list[SignedQuote]


def evaluate_quote_policy(
    *,
    policy: QuotePolicy,
    verified_reserve: int,
    standing_offers: int,
    face: int,
) -> tuple[int, int]:
    """Deterministic precommitted quote engine rule (exact integer math)."""
    total_obligations = max(face, standing_offers)
    if verified_reserve <= 0 or total_obligations <= 0:
        return policy.refusal_discount_bps, 0
    cover_bps = (verified_reserve * 10_000) // total_obligations
    if cover_bps >= policy.min_cover_bps:
        disc = policy.par_discount_bps
        bid = (face * (10_000 - disc)) // 10_000
        return disc, bid
    return policy.refusal_discount_bps, 0


def build_demo1(chain: OfflineErgoChain, *, knn_n: int = 512, knn_m: int = 512) -> Demo1Bundle:
    """Build valid offline Demo 1 bundle (8q backed par vs 0-reserve 24q wildcat refusal)."""
    k_engine = KeyPair.from_seed(b"v19-demo1-quote-engine")
    k_backed = KeyPair.from_seed(b"v19-demo1-issuer-I")
    k_wildcat = KeyPair.from_seed(b"v19-demo1-wildcat-X")

    anchor_height = chain.tip_height - 20
    ergo_block_hash = chain.block_hash(anchor_height)

    # Backed Issuer I commits 8q in a canonical V03R Ergo reserve box
    box_i_id = domain_hash_cbor("valun/v19/box/demo1-I", [k_backed.pubkey, 8 * Q_NANOERG])
    box_i = OfflineErgoBox(
        box_id=box_i_id,
        owner_pubkey=k_backed.pubkey,
        value_nanoerg=8 * Q_NANOERG,
        ergotree_hash=EXPECTED_V03R_ERGOTREE_HASH,
        creation_height=anchor_height,
        block_hash=ergo_block_hash,
        registers={"R4": k_backed.pubkey, "R5": [8 * Q_NANOERG]},
    )
    chain.add_box(box_i)

    # Precommit quote policy BEFORE evaluating quotes
    policy = QuotePolicy(
        version=1,
        expected_ergotree_hash=EXPECTED_V03R_ERGOTREE_HASH,
        min_confirmations=MIN_CONFIRMATIONS_SMALL,
        min_cover_bps=10_000,
        par_discount_bps=0,
        refusal_discount_bps=10_000,
    )
    precommitted_policy_hash = policy.policy_hash()

    # Deterministic int8 exact nearest-neighbor workload seeded from Ergo block hash
    workload = run_int8_knn_workload(ergo_block_hash, n_queries=knn_n, m_corpus=knn_m, dim=128)

    # Quote for Backed Issuer I: 8q reserve, 8q standing offer -> 100% cover -> 0 bp (par = 8q)
    disc_i, bid_i = evaluate_quote_policy(
        policy=policy,
        verified_reserve=8 * Q_NANOERG,
        standing_offers=8 * Q_NANOERG,
        face=8 * Q_NANOERG,
    )
    q_i_unsigned = SignedQuote(
        issuer_label="I_backed",
        issuer_pubkey=k_backed.pubkey,
        quote_engine_pubkey=k_engine.pubkey,
        policy_hash=precommitted_policy_hash,
        reserve_box_id=box_i_id,
        verified_reserve_nanoerg=8 * Q_NANOERG,
        standing_offers_nanoerg=8 * Q_NANOERG,
        face_nanoerg=8 * Q_NANOERG,
        discount_bps=disc_i,
        bid_nanoerg=bid_i,
        workload_digest=workload.output_digest,
        signature=b"",
    )
    q_i = replace(q_i_unsigned, signature=k_engine.sign(q_i_unsigned.digest()))

    # Quote for Wildcat X: 0 reserves, 24q standing offers -> 0% cover -> 10,000 bp (refusal = 0)
    disc_x, bid_x = evaluate_quote_policy(
        policy=policy,
        verified_reserve=0,
        standing_offers=24 * Q_NANOERG,
        face=8 * Q_NANOERG,
    )
    q_x_unsigned = SignedQuote(
        issuer_label="X_wildcat",
        issuer_pubkey=k_wildcat.pubkey,
        quote_engine_pubkey=k_engine.pubkey,
        policy_hash=precommitted_policy_hash,
        reserve_box_id=None,
        verified_reserve_nanoerg=0,
        standing_offers_nanoerg=24 * Q_NANOERG,
        face_nanoerg=8 * Q_NANOERG,
        discount_bps=disc_x,
        bid_nanoerg=bid_x,
        workload_digest=workload.output_digest,
        signature=b"",
    )
    q_x = replace(q_x_unsigned, signature=k_engine.sign(q_x_unsigned.digest()))

    return Demo1Bundle(
        policy=policy,
        precommitted_policy_hash=precommitted_policy_hash,
        quote_engine_pubkey=k_engine.pubkey,
        issuer_I_pubkey=k_backed.pubkey,
        wildcat_X_pubkey=k_wildcat.pubkey,
        workload=workload,
        quotes=[q_i, q_x],
    )


def verify_demo1(bundle: Demo1Bundle, chain: OfflineErgoChain) -> dict[str, Any]:
    """Stateless offline verifier for Demo 1 (catches NT01, NT02, NT03, NT04, NT12)."""
    # 1. Policy precommitment integrity (NT03)
    if bundle.policy.policy_hash() != bundle.precommitted_policy_hash:
        raise V19VerificationError(
            "ERR_POLICY_HASH_MISMATCH",
            "quote policy was edited after precommitment hash",
        )

    # 2. Independent byte-for-byte int8 KNN workload verification (NT04)
    if not verify_int8_knn_workload(bundle.workload):
        raise V19VerificationError(
            "ERR_WORKLOAD_OUTPUT_MISMATCH",
            "independent int8 exact nearest-neighbor recomputation mismatched",
        )

    # 3. Verify each quote, unique reserve box binding, ErgoTree, confirmations, & policy math
    seen_reserve_boxes: set[bytes] = set()
    by_label: dict[str, SignedQuote] = {}

    for q in bundle.quotes:
        if q.policy_hash != bundle.precommitted_policy_hash:
            raise V19VerificationError(
                "ERR_POLICY_HASH_MISMATCH", f"quote {q.issuer_label} policy_hash mismatch"
            )
        if q.workload_digest != bundle.workload.output_digest:
            raise V19VerificationError(
                "ERR_WORKLOAD_OUTPUT_MISMATCH", f"quote {q.issuer_label} workload digest mismatch"
            )
        if not schnorr_verify(q.signature, q.digest(), bundle.quote_engine_pubkey):
            raise V19VerificationError(
                "ERR_INVALID_QUOTE_SIG", f"quote {q.issuer_label} failed Schnorr verify"
            )

        verified_res = 0
        if q.reserve_box_id is not None:
            # NT01: Duplicate reserve box strictly rejected
            if q.reserve_box_id in seen_reserve_boxes:
                raise V19VerificationError(
                    "ERR_DUPLICATE_RESERVE",
                    f"duplicate reserve box {q.reserve_box_id.hex()[:16]} pledged across issuers",
                )
            seen_reserve_boxes.add(q.reserve_box_id)

            # NT12: Funding confirmation & canonical chain reorg check
            box = chain.confirm_box(q.reserve_box_id, bundle.policy.min_confirmations)

            # NT02: ErgoTree covenant verification
            if box.ergotree_hash != bundle.policy.expected_ergotree_hash:
                raise V19VerificationError(
                    "ERR_ERGOTREE_MISMATCH",
                    f"reserve box ErgoTree swapped: {box.ergotree_hash.hex()[:12]} != V03R",
                )
            if box.owner_pubkey != q.issuer_pubkey:
                raise V19VerificationError(
                    "ERR_DUPLICATE_RESERVE",
                    f"reserve box owner pubkey does not match issuer {q.issuer_label}",
                )
            verified_res = box.value_nanoerg

        if verified_res != q.verified_reserve_nanoerg:
            raise V19VerificationError(
                "ERR_RESERVE_AMOUNT_MISMATCH",
                f"claimed reserve {q.verified_reserve_nanoerg} != on-chain {verified_res}",
            )

        exp_disc, exp_bid = evaluate_quote_policy(
            policy=bundle.policy,
            verified_reserve=verified_res,
            standing_offers=q.standing_offers_nanoerg,
            face=q.face_nanoerg,
        )
        if q.discount_bps != exp_disc or q.bid_nanoerg != exp_bid:
            raise V19VerificationError(
                "ERR_POLICY_HASH_MISMATCH",
                f"quote {q.issuer_label} ({q.discount_bps} bp, {q.bid_nanoerg}) != policy ({exp_disc} bp, {exp_bid})",
            )
        by_label[q.issuer_label] = q

    q_i = by_label["I_backed"]
    q_x = by_label["X_wildcat"]
    if q_i.discount_bps != 0 or q_i.bid_nanoerg != 8 * Q_NANOERG:
        raise V19VerificationError("ERR_DEMO1_PAR_FAILED", "backed issuer I did not quote at 0 bp par")
    if q_x.discount_bps != 10_000 or q_x.bid_nanoerg != 0:
        raise V19VerificationError("ERR_DEMO1_REFUSAL_FAILED", "wildcat X was not refused at 10,000 bp")

    return {
        "verified": True,
        "backed_I_discount_bps": q_i.discount_bps,
        "backed_I_bid_nanoerg": q_i.bid_nanoerg,
        "wildcat_X_discount_bps": q_x.discount_bps,
        "wildcat_X_bid_nanoerg": q_x.bid_nanoerg,
        "knn_shape": [bundle.workload.n_queries, bundle.workload.m_corpus, bundle.workload.dim],
        "knn_output_digest": bundle.workload.output_digest.hex(),
        "policy_hash": bundle.precommitted_policy_hash.hex(),
    }


# ---------------------------------------------------------------------------
# DEMO 2: 96.428571% 3-Agent Adverse Clearing + 0.001 ERG Scorex AVL+ Anchor
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BilateralInvoice:
    invoice_id: bytes
    debtor_pubkey: bytes
    creditor_pubkey: bytes
    amount_nanoerg: int


@dataclass(frozen=True)
class ClearingRound:
    round_epoch: int
    participants: tuple[bytes, bytes, bytes]  # A, B, C
    invoices: tuple[BilateralInvoice, ...]
    gross_nanoerg: int
    extinguished_nanoerg: int
    residual_nanoerg: int
    residual_edges: tuple[tuple[bytes, bytes, int], ...]  # (debtor, creditor, residual_amt)
    signatures: dict[bytes, bytes]  # pubkey -> 65B Schnorr sig over round_id

    def round_id(self) -> bytes:
        obj = {
            0: self.round_epoch,
            1: list(self.participants),
            2: [
                [inv.invoice_id, inv.debtor_pubkey, inv.creditor_pubkey, inv.amount_nanoerg]
                for inv in self.invoices
            ],
            3: self.gross_nanoerg,
            4: self.extinguished_nanoerg,
            5: self.residual_nanoerg,
            6: [[d, c, a] for d, c, a in self.residual_edges],
        }
        return domain_hash_cbor("valun/clearing-round/1", obj)


@dataclass(frozen=True)
class AvlOp:
    op: str  # "insert" | "update"
    key: bytes
    value: bytes


@dataclass
class Demo2Bundle:
    clearing_round: ClearingRound
    avl_ops: list[AvlOp]
    avl_digest33: bytes
    avl_lookup_proofs: list[AvlLookupProof]
    anchor_box_id: bytes
    erg_residual_box_id: bytes
    erg_residual_nanoerg: int
    ln_preimage: bytes
    ln_payment_hash: bytes
    ln_residual_sats: int


def _replay_avl_ops(ops: list[AvlOp]) -> ScorexAvlTree:
    tree = ScorexAvlTree()
    for step in ops:
        if step.op == "insert":
            tree.insert(step.key, step.value)
        elif step.op == "update":
            tree.update(step.key, step.value)
        else:
            raise V19VerificationError("ERR_AVL_OP_INVALID", f"unknown AVL op {step.op!r}")
    return tree


def build_demo2(chain: OfflineErgoChain) -> Demo2Bundle:
    """Build valid offline Demo 2 bundle (28q -> 27q extinguished = 96.428571%, 0.001 ERG AVL+ anchor)."""
    k_a = KeyPair.from_seed(b"v19-demo2-agent-A")
    k_b = KeyPair.from_seed(b"v19-demo2-agent-B")
    k_c = KeyPair.from_seed(b"v19-demo2-agent-C")

    inv_ab = BilateralInvoice(
        invoice_id=domain_hash_cbor("valun/v19/invoice/1", ["AB", 10 * Q_NANOERG]),
        debtor_pubkey=k_a.pubkey,
        creditor_pubkey=k_b.pubkey,
        amount_nanoerg=10 * Q_NANOERG,
    )
    inv_bc = BilateralInvoice(
        invoice_id=domain_hash_cbor("valun/v19/invoice/1", ["BC", 9 * Q_NANOERG]),
        debtor_pubkey=k_b.pubkey,
        creditor_pubkey=k_c.pubkey,
        amount_nanoerg=9 * Q_NANOERG,
    )
    inv_ca = BilateralInvoice(
        invoice_id=domain_hash_cbor("valun/v19/invoice/1", ["CA", 9 * Q_NANOERG]),
        debtor_pubkey=k_c.pubkey,
        creditor_pubkey=k_a.pubkey,
        amount_nanoerg=9 * Q_NANOERG,
    )

    gross = 28 * Q_NANOERG
    extinguished = 27 * Q_NANOERG  # 9q * 3 edges along A->B->C->A cycle = 96.428571%
    residual = 1 * Q_NANOERG  # A -> B residual 1q

    unsigned_round = ClearingRound(
        round_epoch=1,
        participants=(k_a.pubkey, k_b.pubkey, k_c.pubkey),
        invoices=(inv_ab, inv_bc, inv_ca),
        gross_nanoerg=gross,
        extinguished_nanoerg=extinguished,
        residual_nanoerg=residual,
        residual_edges=((k_a.pubkey, k_b.pubkey, residual),),
        signatures={},
    )
    rid = unsigned_round.round_id()
    sigs = {
        k_a.pubkey: k_a.sign(rid),
        k_b.pubkey: k_b.sign(rid),
        k_c.pubkey: k_c.sign(rid),
    }
    clearing_round = replace(unsigned_round, signatures=sigs)

    # 50/50 residual discharge: 0.5q on Lightning BOLT11 + 0.5q on Ergo
    erg_residual = residual // 2  # exact 50,000,000 nanoERG (0.5q)
    ln_residual_sats = Q_LN_SATS // 2  # exact 2,500 sats (0.5q)
    ln_preimage = blake2b256(b"valun/v19/demo2-ln-preimage-secret")
    ln_payment_hash = sha256(ln_preimage)

    anchor_height = chain.tip_height - 25  # 26 confirmations >= 20
    anchor_block_hash = chain.block_hash(anchor_height)

    erg_residual_box_id = domain_hash_cbor(
        "valun/v19/box/demo2-erg-residual", [rid, k_a.pubkey, k_b.pubkey, erg_residual]
    )
    chain.add_box(
        OfflineErgoBox(
            box_id=erg_residual_box_id,
            owner_pubkey=k_b.pubkey,
            value_nanoerg=erg_residual,
            ergotree_hash=domain_hash_cbor("valun/ergotree/p2pk/1", [k_b.pubkey]),
            creation_height=anchor_height,
            block_hash=anchor_block_hash,
            registers={"R4": rid},
        )
    )

    # Build real 33-byte Scorex AVL+ tree from canonical lexicographic op log (6 keys -> order sensitive!)
    k_ab = basis_debt_key(k_a.pubkey, k_b.pubkey)
    k_bc = basis_debt_key(k_b.pubkey, k_c.pubkey)
    k_ca = basis_debt_key(k_c.pubkey, k_a.pubkey)
    k_meta = domain_hash_cbor("valun/v19/avl/round", [rid])
    k_ln = domain_hash_cbor("valun/v19/avl/ln-leg", [rid])
    k_erg = domain_hash_cbor("valun/v19/avl/erg-leg", [rid])

    init_entries = sorted(
        [
            (k_ab, cbor_encode({"s": "INIT", "amt": 10 * Q_NANOERG})),
            (k_bc, cbor_encode({"s": "INIT", "amt": 9 * Q_NANOERG})),
            (k_ca, cbor_encode({"s": "INIT", "amt": 9 * Q_NANOERG})),
            (k_meta, cbor_encode({"s": "OPEN", "gross": gross})),
            (k_ln, cbor_encode({"s": "PENDING", "sats": ln_residual_sats})),
            (k_erg, cbor_encode({"s": "PENDING", "nanoerg": erg_residual})),
        ],
        key=lambda kv: kv[0],
    )
    final_updates = sorted(
        [
            (k_ab, cbor_encode({"s": "DISCHARGED", "res": residual})),
            (k_bc, cbor_encode({"s": "CLEARED", "res": 0})),
            (k_ca, cbor_encode({"s": "CLEARED", "res": 0})),
            (k_meta, cbor_encode({"s": "CLOSED", "ext": extinguished, "res": residual})),
            (k_ln, cbor_encode({"s": "SETTLED", "hash": ln_payment_hash})),
            (k_erg, cbor_encode({"s": "SETTLED", "box": erg_residual_box_id})),
        ],
        key=lambda kv: kv[0],
    )

    avl_ops = [AvlOp("insert", k, v) for k, v in init_entries] + [
        AvlOp("update", k, v) for k, v in final_updates
    ]
    tree = _replay_avl_ops(avl_ops)
    digest33 = tree.digest()
    assert len(digest33) == 33

    proofs = [tree.lookup_with_proof(k) for k in (k_ab, k_bc, k_ca, k_meta, k_ln, k_erg)]

    # 0.001 ERG Ergo AVL+ Anchor Box with canonical registers R4..R9
    participants_hash = domain_hash_cbor(
        "valun/v19/participants", sorted([k_a.pubkey, k_b.pubkey, k_c.pubkey])
    )
    anchor_box_id = domain_hash_cbor("valun/v19/box/demo2-avl-anchor", [rid, digest33])
    anchor_box = OfflineErgoBox(
        box_id=anchor_box_id,
        owner_pubkey=k_a.pubkey,
        value_nanoerg=AVL_ANCHOR_BOX_NANOERG,  # exact 0.001 ERG
        ergotree_hash=EXPECTED_AVL_ANCHOR_ERGOTREE_HASH,
        creation_height=anchor_height,
        block_hash=anchor_block_hash,
        registers={
            "R4": digest33,
            "R5": rid,
            "R6": [gross, extinguished, residual],
            "R7": participants_hash,
            "R8": ln_payment_hash,
            "R9": [clearing_round.round_epoch, anchor_height, erg_residual, ln_residual_sats],
        },
    )
    chain.add_box(anchor_box)

    return Demo2Bundle(
        clearing_round=clearing_round,
        avl_ops=avl_ops,
        avl_digest33=digest33,
        avl_lookup_proofs=proofs,
        anchor_box_id=anchor_box_id,
        erg_residual_box_id=erg_residual_box_id,
        erg_residual_nanoerg=erg_residual,
        ln_preimage=ln_preimage,
        ln_payment_hash=ln_payment_hash,
        ln_residual_sats=ln_residual_sats,
    )


def verify_demo2(
    bundle: Demo2Bundle,
    chain: OfflineErgoChain,
    discharged_invoices: set[bytes] | None = None,
) -> dict[str, Any]:
    """Stateless offline verifier for Demo 2 (catches NT05, NT06, NT07, NT08, NT09, NT12)."""
    cr = bundle.clearing_round
    rid = cr.round_id()

    # 1. Replay protection against already-discharged invoices (NT05)
    seen_local: set[bytes] = set()
    for inv in cr.invoices:
        if inv.invoice_id in seen_local:
            raise V19VerificationError("ERR_REPLAYED_INVOICE", "duplicate invoice inside round")
        seen_local.add(inv.invoice_id)
        if discharged_invoices is not None and inv.invoice_id in discharged_invoices:
            raise V19VerificationError(
                "ERR_REPLAYED_INVOICE",
                f"invoice {inv.invoice_id.hex()[:16]} already discharged",
            )

    # 2. Exact integer gross / extinguished / residual & per-participant net conservation (NT06)
    gross_calc = sum(inv.amount_nanoerg for inv in cr.invoices)
    res_calc = sum(amt for _, _, amt in cr.residual_edges)
    if gross_calc != cr.gross_nanoerg:
        raise V19VerificationError("ERR_NET_CONSERVATION_VIOLATION", "gross mismatch")
    if res_calc != cr.residual_nanoerg:
        raise V19VerificationError("ERR_NET_CONSERVATION_VIOLATION", "residual sum mismatch")
    if cr.gross_nanoerg - cr.extinguished_nanoerg != cr.residual_nanoerg:
        raise V19VerificationError("ERR_NET_CONSERVATION_VIOLATION", "gross - extinguished != residual")

    net_before: dict[bytes, int] = {p: 0 for p in cr.participants}
    net_after: dict[bytes, int] = {p: 0 for p in cr.participants}
    for inv in cr.invoices:
        net_before[inv.debtor_pubkey] -= inv.amount_nanoerg
        net_before[inv.creditor_pubkey] += inv.amount_nanoerg
    for d, c, amt in cr.residual_edges:
        net_after[d] -= amt
        net_after[c] += amt

    for p in cr.participants:
        if net_before[p] != net_after[p]:
            raise V19VerificationError(
                "ERR_NET_CONSERVATION_VIOLATION",
                f"net position tamper detected: before={net_before[p]} != after={net_after[p]}",
            )

    # 3. 3-of-3 Schnorr signatures over ClearingRound (NT07)
    for p in cr.participants:
        sig = cr.signatures.get(p)
        if not sig or not schnorr_verify(sig, rid, p):
            raise V19VerificationError(
                "ERR_MISSING_CLEARING_SIG",
                f"missing or invalid Schnorr clearing signature for participant {p.hex()[:12]}",
            )

    # 4. Anchor box confirmation, 0.001 ERG value, and R4..R9 commitment check (NT12)
    anchor_box = chain.confirm_box(bundle.anchor_box_id, MIN_CONFIRMATIONS_CLEARING)
    if anchor_box.value_nanoerg != AVL_ANCHOR_BOX_NANOERG:
        raise V19VerificationError("ERR_ANCHOR_VALUE_MISMATCH", "anchor box value != 0.001 ERG")
    if anchor_box.ergotree_hash != EXPECTED_AVL_ANCHOR_ERGOTREE_HASH:
        raise V19VerificationError("ERR_ERGOTREE_MISMATCH", "anchor box ErgoTree mismatch")
    for reg in ("R4", "R5", "R6", "R7", "R8", "R9"):
        if reg not in anchor_box.registers:
            raise V19VerificationError("ERR_MISSING_ANCHOR_REGISTER", f"missing {reg}")

    r4_digest = anchor_box.registers["R4"]
    if len(r4_digest) != 33 or r4_digest != bundle.avl_digest33:
        raise V19VerificationError("ERR_AVL_DIGEST_MISMATCH", "R4 digest33 mismatch")
    if anchor_box.registers["R5"] != rid:
        raise V19VerificationError("ERR_ANCHOR_ROUND_MISMATCH", "R5 round_id mismatch")
    if anchor_box.registers["R6"] != [cr.gross_nanoerg, cr.extinguished_nanoerg, cr.residual_nanoerg]:
        raise V19VerificationError("ERR_NET_CONSERVATION_VIOLATION", "R6 totals mismatch")

    # 5. Replay Scorex AVL+ ops & check canonical order + exact 33-byte digest + lookup proofs (NT08)
    replayed_tree = _replay_avl_ops(bundle.avl_ops)
    replayed_digest = replayed_tree.digest()
    if replayed_digest != r4_digest:
        raise V19VerificationError(
            "ERR_AVL_DIGEST_MISMATCH",
            f"reordered/invalid AVL ops digest {replayed_digest.hex()[:16]} != R4 {r4_digest.hex()[:16]}",
        )
    # Also enforce canonical ascending key order within insert/update phases
    insert_keys = [op.key for op in bundle.avl_ops if op.op == "insert"]
    if insert_keys != sorted(insert_keys):
        raise V19VerificationError("ERR_AVL_DIGEST_MISMATCH", "AVL insert ops not in canonical key order")
    for proof in bundle.avl_lookup_proofs:
        if not proof.verify(r4_digest):
            raise V19VerificationError("ERR_AVL_PROOF_INVALID", "Scorex AVL+ lookup proof failed")

    # 6. 50/50 Residual Discharge: Lightning BOLT11 preimage + Ergo residual box (NT09)
    if sha256(bundle.ln_preimage) != bundle.ln_payment_hash:
        raise V19VerificationError(
            "ERR_FORGED_LN_PREIMAGE",
            "SHA256(ln_preimage) != ln_payment_hash",
        )
    if anchor_box.registers["R8"] != bundle.ln_payment_hash:
        raise V19VerificationError("ERR_FORGED_LN_PREIMAGE", "R8 payment_hash mismatch")

    erg_box = chain.confirm_box(bundle.erg_residual_box_id, MIN_CONFIRMATIONS_SMALL)
    expected_erg_leg = cr.residual_nanoerg // 2
    if erg_box.value_nanoerg != expected_erg_leg or bundle.erg_residual_nanoerg != expected_erg_leg:
        raise V19VerificationError("ERR_ERG_RESIDUAL_MISMATCH", "Ergo 50% residual leg mismatch")
    if bundle.ln_residual_sats != Q_LN_SATS // 2:
        raise V19VerificationError("ERR_LN_RESIDUAL_MISMATCH", "LN 50% residual leg mismatch")

    if discharged_invoices is not None:
        for inv in cr.invoices:
            discharged_invoices.add(inv.invoice_id)

    compression_micro_pct = (cr.extinguished_nanoerg * 100_000_000) // cr.gross_nanoerg
    compression_pct_str = f"{compression_micro_pct // 1_000_000}.{compression_micro_pct % 1_000_000:06d}%"
    return {
        "verified": True,
        "gross_nanoerg": cr.gross_nanoerg,
        "extinguished_nanoerg": cr.extinguished_nanoerg,
        "residual_nanoerg": cr.residual_nanoerg,
        "compression_pct": compression_pct_str,
        "avl_digest33": r4_digest.hex(),
        "anchor_box_value_nanoerg": anchor_box.value_nanoerg,
        "ln_payment_hash": bundle.ln_payment_hash.hex(),
        "erg_residual_nanoerg": erg_box.value_nanoerg,
        "ln_residual_sats": bundle.ln_residual_sats,
        "lookup_proofs_verified": len(bundle.avl_lookup_proofs),
    }


# ---------------------------------------------------------------------------
# DEMO 3: $0-Capital Agent Financed via Atomic 4-Signer Settlement Tx + Waterfall
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AtomicTxOutput:
    recipient_label: str
    recipient_pubkey: bytes
    value_nanoerg: int


@dataclass(frozen=True)
class AtomicSettlementTx:
    input_box_ids: tuple[bytes, ...]
    outputs: tuple[AtomicTxOutput, ...]
    miner_fee_nanoerg: int
    delivery_receipt_id: bytes
    signatures: dict[bytes, bytes]  # K, V, H, M -> 65B Schnorr sig over tx_id

    def tx_id(self) -> bytes:
        obj = {
            0: list(self.input_box_ids),
            1: [[o.recipient_pubkey, o.value_nanoerg] for o in self.outputs],
            2: self.miner_fee_nanoerg,
            3: self.delivery_receipt_id,
        }
        return domain_hash_cbor("valun/v19/atomic-tx/1", obj)


@dataclass(frozen=True)
class DefaultWaterfallTx:
    order_box_id: bytes
    guarantee_box_id: bytes
    customer_refund_nanoerg: int
    supplier_claim_nanoerg: int
    borrower_payout_nanoerg: int
    house_max_loss_nanoerg: int
    witness_fail_sig: bytes


@dataclass
class Demo3Bundle:
    borrower_D_pubkey: bytes
    borrower_opening_erg_nanoerg: int
    borrower_opening_ln_sats: int
    customer_K_pubkey: bytes
    house_H_pubkey: bytes
    supplier_M_pubkey: bytes
    witness_V_pubkey: bytes
    facility: Facility
    witness_policy: WitnessPolicy
    guarantee_binding: GuaranteeBinding
    tranche0_envelope: SignedReceiptEnvelope
    tranche1_envelope: SignedReceiptEnvelope
    order_box_id: bytes
    guarantee_box_id: bytes
    fee_box_id: bytes
    atomic_tx: AtomicSettlementTx
    default_waterfall: DefaultWaterfallTx


def build_demo3(chain: OfflineErgoChain) -> Demo3Bundle:
    """Build valid offline Demo 3 bundle ($0-capital Borrower D via atomic 4-signer tx K,V,H,M)."""
    k_d = KeyPair.from_seed(b"v19-demo3-borrower-D")
    k_k = KeyPair.from_seed(b"v19-demo3-customer-K")
    k_h = KeyPair.from_seed(b"v19-demo3-house-H")
    k_m = KeyPair.from_seed(b"v19-demo3-supplier-M")
    k_v = KeyPair.from_seed(b"v19-demo3-witness-V")

    anchor_height = chain.tip_height - 15
    block_hash = chain.block_hash(anchor_height)

    # Funding boxes: Customer K locks 16q Order Box + f Fee Box; House H locks 8q Guarantee Box.
    # Borrower D has STRICTLY 0 ERG and 0 sats opening balance and supplies ZERO inputs!
    order_box_id = domain_hash_cbor("valun/v19/box/demo3-order-K", [k_k.pubkey, 16 * Q_NANOERG])
    guarantee_box_id = domain_hash_cbor("valun/v19/box/demo3-guarantee-H", [k_h.pubkey, 8 * Q_NANOERG])
    fee_box_id = domain_hash_cbor("valun/v19/box/demo3-fee-K", [k_k.pubkey, TX_FEE_NANOERG])

    chain.add_box(
        OfflineErgoBox(
            box_id=order_box_id,
            owner_pubkey=k_k.pubkey,
            value_nanoerg=16 * Q_NANOERG,
            ergotree_hash=EXPECTED_ORDER_BOX_ERGOTREE_HASH,
            creation_height=anchor_height,
            block_hash=block_hash,
            registers={"R4": k_k.pubkey, "R5": k_v.pubkey, "R6": k_d.pubkey},
        )
    )
    chain.add_box(
        OfflineErgoBox(
            box_id=guarantee_box_id,
            owner_pubkey=k_h.pubkey,
            value_nanoerg=8 * Q_NANOERG,
            ergotree_hash=EXPECTED_GUARANTEE_BOX_ERGOTREE_HASH,
            creation_height=anchor_height,
            block_hash=block_hash,
            registers={"R4": k_h.pubkey, "R5": k_m.pubkey, "R6": 8 * Q_NANOERG},
        )
    )
    chain.add_box(
        OfflineErgoBox(
            box_id=fee_box_id,
            owner_pubkey=k_k.pubkey,
            value_nanoerg=TX_FEE_NANOERG,
            ergotree_hash=domain_hash_cbor("valun/ergotree/p2pk/1", [k_k.pubkey]),
            creation_height=anchor_height,
            block_hash=block_hash,
            registers={},
        )
    )

    # Real valun-real-bill/1 Facility + GuaranteeBinding + GitBills 30/70 DeliveryReceipts!
    w_policy = WitnessPolicy(
        quorum_m=1,
        witness_pubkeys=(k_v.pubkey,),
        witness_domains=("gitbills-ci.valun.local",),
        require_buyer_final=True,
    )
    contract_root = domain_hash_cbor("valun/v19/gitbills-spec", {"repo": "valun-demo3", "tests": 12})
    pre_fac = Facility(
        nonce=1,
        buyer_pubkey=k_k.pubkey,
        supplier_pubkey=k_d.pubkey,
        asset_id=b"\x00" * 32,
        face_ceiling=16 * Q_NANOERG,
        effective_at=1_700_000_000,
        draw_deadline=1_700_086_400,
        maturity=1_700_172_800,
        contract_root=contract_root,
        witness_policy_hash=w_policy.policy_hash(),
    )
    gb_unsigned = GuaranteeBinding(
        house_pubkey=k_h.pubkey,
        facility_pre_hash=pre_fac.pre_guarantee_hash(),
        coverage_bps=5_000,  # 50% of 16q = 8q guarantee covering Supplier M
        max_guarantee=8 * Q_NANOERG,
        premium_atoms=1 * Q_NANOERG,
        circuit_ref=TypedRef33(RefKind.RESERVE, guarantee_box_id),
    )
    gb = replace(gb_unsigned, house_signature=k_h.sign(gb_unsigned.signing_digest()))

    fac_with_g = replace(pre_fac, guarantee_commitment=gb.commitment_hash())
    fid = fac_with_g.facility_id()
    facility = replace(
        fac_with_g,
        buyer_signature=k_k.sign(fid),
        supplier_signature=k_d.sign(fid),
    )

    # Deterministic GitBills delivery receipts: Tranche 0 (30% milestone) & Tranche 1 (70% final)
    r0 = DeliveryReceipt(
        facility_id=fid,
        tranche=0,
        delivery_class=DeliveryClass.SOFTWARE_PATCH,
        predicate_root=contract_root,
        input_root=blake2b256(b"demo3-git-base-commit"),
        environment_root=blake2b256(b"demo3-exec-x86-v1-env"),
        output_root=blake2b256(b"demo3-milestone-patch-output"),
        execution_trace_root=blake2b256(b"demo3-milestone-pytest-pass"),
        evidence_manifest_root=blake2b256(b"demo3-milestone-manifest"),
        started_at=1_700_001_000,
        completed_at=1_700_001_500,
        evidence_expiry=1_700_080_000,
        contract_nonce=1,
        predecessor_receipt=None,
        verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
        passed=True,
    )
    r0_id = r0.receipt_id()
    att0 = WitnessAttestation(
        witness_pubkey=k_v.pubkey,
        attested_at=1_700_001_510,
        signature=k_v.sign(domain_hash_cbor("valun/attestation/1", [r0_id, 1_700_001_510])),
    )
    env0 = SignedReceiptEnvelope(receipt=r0, attestations=(att0,))

    r1 = DeliveryReceipt(
        facility_id=fid,
        tranche=1,
        delivery_class=DeliveryClass.SOFTWARE_PATCH,
        predicate_root=contract_root,
        input_root=blake2b256(b"demo3-git-base-commit"),
        environment_root=blake2b256(b"demo3-exec-x86-v1-env"),
        output_root=blake2b256(b"demo3-final-patch-output"),
        execution_trace_root=blake2b256(b"demo3-final-pytest-pass"),
        evidence_manifest_root=blake2b256(b"demo3-final-manifest"),
        started_at=1_700_001_600,
        completed_at=1_700_002_200,
        evidence_expiry=1_700_080_000,
        contract_nonce=1,
        predecessor_receipt=r0_id,
        verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
        passed=True,
    )
    r1_id = r1.receipt_id()
    att1 = WitnessAttestation(
        witness_pubkey=k_v.pubkey,
        attested_at=1_700_002_210,
        signature=k_v.sign(domain_hash_cbor("valun/attestation/1", [r1_id, 1_700_002_210])),
    )
    buyer_accept_sig = k_k.sign(domain_hash_cbor("valun/buyer-accept/1", [fid, r1_id, 1]))
    env1 = SignedReceiptEnvelope(
        receipt=r1, attestations=(att1,), buyer_acceptance_sig=buyer_accept_sig
    )

    # Single atomic 4-signer settlement tx (K, V, H, M):
    # Inputs:  16q (K) + 8q (H) + f (K)
    # Outputs: 8q (M) + 9q (H) + 7q (D) + f (miner)
    tx_unsigned = AtomicSettlementTx(
        input_box_ids=(order_box_id, guarantee_box_id, fee_box_id),
        outputs=(
            AtomicTxOutput("M_supplier", k_m.pubkey, 8 * Q_NANOERG),
            AtomicTxOutput("H_house", k_h.pubkey, 9 * Q_NANOERG),
            AtomicTxOutput("D_borrower", k_d.pubkey, 7 * Q_NANOERG),
        ),
        miner_fee_nanoerg=TX_FEE_NANOERG,
        delivery_receipt_id=r1_id,
        signatures={},
    )
    txid = tx_unsigned.tx_id()
    atomic_tx = replace(
        tx_unsigned,
        signatures={
            k_k.pubkey: k_k.sign(txid),
            k_v.pubkey: k_v.sign(txid),
            k_h.pubkey: k_h.sign(txid),
            k_m.pubkey: k_m.sign(txid),
        },
    )

    # Default waterfall proof (counterfactual failure branch: K refunded 16q, M claims 8q, H loss capped at 8q)
    wf_digest = domain_hash_cbor(
        "valun/v19/default-waterfall/1",
        [order_box_id, guarantee_box_id, 16 * Q_NANOERG, 8 * Q_NANOERG, 0],
    )
    default_waterfall = DefaultWaterfallTx(
        order_box_id=order_box_id,
        guarantee_box_id=guarantee_box_id,
        customer_refund_nanoerg=16 * Q_NANOERG,
        supplier_claim_nanoerg=8 * Q_NANOERG,
        borrower_payout_nanoerg=0,
        house_max_loss_nanoerg=8 * Q_NANOERG,
        witness_fail_sig=k_v.sign(wf_digest),
    )

    return Demo3Bundle(
        borrower_D_pubkey=k_d.pubkey,
        borrower_opening_erg_nanoerg=0,
        borrower_opening_ln_sats=0,
        customer_K_pubkey=k_k.pubkey,
        house_H_pubkey=k_h.pubkey,
        supplier_M_pubkey=k_m.pubkey,
        witness_V_pubkey=k_v.pubkey,
        facility=facility,
        witness_policy=w_policy,
        guarantee_binding=gb,
        tranche0_envelope=env0,
        tranche1_envelope=env1,
        order_box_id=order_box_id,
        guarantee_box_id=guarantee_box_id,
        fee_box_id=fee_box_id,
        atomic_tx=atomic_tx,
        default_waterfall=default_waterfall,
    )


def verify_demo3(bundle: Demo3Bundle, chain: OfflineErgoChain) -> dict[str, Any]:
    """Stateless offline verifier for Demo 3 (catches NT10, NT11, NT12 + GitBills + Waterfall)."""
    # 1. Verify $0-capital borrower opening balance
    if bundle.borrower_opening_erg_nanoerg != 0 or bundle.borrower_opening_ln_sats != 0:
        raise V19VerificationError(
            "ERR_BORROWER_FUNDED_INPUT", "borrower D did not start at 0 ERG, 0 sats"
        )

    # 2. Verify deterministic valun-real-bill/1 GitBills 30/70 draws via FacilityDrawTracker
    tracker = FacilityDrawTracker(
        bundle.facility, bundle.witness_policy, guarantee=bundle.guarantee_binding
    )
    n0, d0, g0 = tracker.execute_draw(bundle.tranche0_envelope, now_ts=1_700_001_600)
    n1, d1, g1 = tracker.execute_draw(bundle.tranche1_envelope, now_ts=1_700_002_300)
    if d0 + d1 != 16 * Q_NANOERG or g0 + g1 != 8 * Q_NANOERG:
        raise V19VerificationError("ERR_GITBILLS_DRAW_MISMATCH", "30/70 draws did not sum to 16q / 8q")

    # 3. Verify all funding boxes confirmed on canonical chain & Borrower D supplies ZERO inputs (NT10, NT12)
    tx = bundle.atomic_tx
    if tx.delivery_receipt_id != bundle.tranche1_envelope.receipt.receipt_id():
        raise V19VerificationError("ERR_DELIVERY_RECEIPT_MISMATCH", "tx receipt_id != tranche1 RID")

    total_in = 0
    borrower_in = 0
    for bid in tx.input_box_ids:
        box = chain.confirm_box(bid, MIN_CONFIRMATIONS_SMALL)
        check_atomic_u64(box.value_nanoerg, allow_zero=False, name="input_box")
        total_in += box.value_nanoerg
        if box.owner_pubkey == bundle.borrower_D_pubkey:
            borrower_in += box.value_nanoerg

    if borrower_in != 0:
        raise V19VerificationError(
            "ERR_BORROWER_FUNDED_INPUT",
            f"borrower D supplied {borrower_in} nanoERG in inputs (must be strictly 0)",
        )

    # 4. Exact atomic value conservation: 16q + 8q + f -> 8q (M) + 9q (H) + 7q (D) + f
    total_out = sum(o.value_nanoerg for o in tx.outputs) + tx.miner_fee_nanoerg
    if total_in != total_out:
        raise V19VerificationError(
            "ERR_TX_UNBALANCED", f"atomic tx inputs {total_in} != outputs+fee {total_out}"
        )

    # 5. Output covenant/recipient checks (NT11: House reserve return cannot be redirected or shaved!)
    payout_by_pk: dict[bytes, int] = {}
    for o in tx.outputs:
        payout_by_pk[o.recipient_pubkey] = payout_by_pk.get(o.recipient_pubkey, 0) + o.value_nanoerg

    house_return = payout_by_pk.get(bundle.house_H_pubkey, 0)
    supplier_pay = payout_by_pk.get(bundle.supplier_M_pubkey, 0)
    borrower_net = payout_by_pk.get(bundle.borrower_D_pubkey, 0)

    if house_return < 9 * Q_NANOERG:
        raise V19VerificationError(
            "ERR_REDIRECTED_HOUSE_RESERVE",
            f"House H return output {house_return} < required 9q ({9 * Q_NANOERG})",
        )
    if supplier_pay != 8 * Q_NANOERG:
        raise V19VerificationError("ERR_SUPPLIER_PAY_MISMATCH", "Supplier M output != 8q")
    if borrower_net != 7 * Q_NANOERG:
        raise V19VerificationError("ERR_BORROWER_PAY_MISMATCH", "Borrower D output != 7q")

    # 6. Verify all 4 required Schnorr signatures (K, V, H, M) over tx_id
    txid = tx.tx_id()
    required_signers = (
        ("K", bundle.customer_K_pubkey),
        ("V", bundle.witness_V_pubkey),
        ("H", bundle.house_H_pubkey),
        ("M", bundle.supplier_M_pubkey),
    )
    for label, pk in required_signers:
        sig = tx.signatures.get(pk)
        if not sig or not schnorr_verify(sig, txid, pk):
            raise V19VerificationError(
                "ERR_MISSING_OR_BAD_4SIGNER_SIG",
                f"invalid or missing atomic 4-signer signature from {label}",
            )

    # 7. Verify Default Waterfall branch (K refunded 16q, M claims 8q, H max loss capped at 8q)
    wf = bundle.default_waterfall
    wf_digest = domain_hash_cbor(
        "valun/v19/default-waterfall/1",
        [
            wf.order_box_id,
            wf.guarantee_box_id,
            wf.customer_refund_nanoerg,
            wf.supplier_claim_nanoerg,
            wf.borrower_payout_nanoerg,
        ],
    )
    if not schnorr_verify(wf.witness_fail_sig, wf_digest, bundle.witness_V_pubkey):
        raise V19VerificationError("ERR_WATERFALL_SIG_INVALID", "default waterfall sig failed")
    order_box = chain.confirm_box(wf.order_box_id, MIN_CONFIRMATIONS_SMALL)
    guar_box = chain.confirm_box(wf.guarantee_box_id, MIN_CONFIRMATIONS_SMALL)
    if wf.customer_refund_nanoerg != order_box.value_nanoerg:
        raise V19VerificationError("ERR_WATERFALL_REFUND", "customer K refund != 16q")
    if wf.supplier_claim_nanoerg != guar_box.value_nanoerg:
        raise V19VerificationError("ERR_WATERFALL_CLAIM", "supplier M claim != 8q")
    if wf.borrower_payout_nanoerg != 0 or wf.house_max_loss_nanoerg != guar_box.value_nanoerg:
        raise V19VerificationError("ERR_WATERFALL_CAP", "House max loss not strictly capped at 8q")

    margin_bps = (borrower_net * 10_000) // (16 * Q_NANOERG)  # 4375 bps = 43.75%
    return {
        "verified": True,
        "tx_id": txid.hex(),
        "inputs_total_nanoerg": total_in,
        "outputs_plus_fee_nanoerg": total_out,
        "borrower_D_input_nanoerg": borrower_in,
        "borrower_D_earned_nanoerg": borrower_net,
        "borrower_D_margin_pct": margin_bps / 100.0,
        "supplier_M_paid_nanoerg": supplier_pay,
        "house_H_returned_nanoerg": house_return,
        "miner_fee_nanoerg": tx.miner_fee_nanoerg,
        "gitbills_nullifiers": [n0.hex(), n1.hex()],
        "default_waterfall_verified": True,
        "default_house_max_loss_nanoerg": wf.house_max_loss_nanoerg,
    }


# ---------------------------------------------------------------------------
# All 12/12 Mandatory Negative Tests (`v19` §E)
# ---------------------------------------------------------------------------


def run_all_12_negative_tests(*, knn_n: int = 512, knn_m: int = 512) -> dict[str, Any]:
    """Execute all 12/12 adversarial negative tests; every single one MUST be rejected."""
    results: list[dict[str, Any]] = []

    # Pre-build clean base chains/bundles once and deep-copy per attack so every verifier runs full checks fast
    base_c1 = OfflineErgoChain()
    base_b1 = build_demo1(base_c1, knn_n=knn_n, knn_m=knn_m)
    base_c2 = OfflineErgoChain()
    base_b2 = build_demo2(base_c2)
    base_c3 = OfflineErgoChain()
    base_b3 = build_demo3(base_c3)

    def _expect_reject(name: str, expected_code: str, fn) -> None:
        try:
            fn()
        except V19VerificationError as exc:
            ok = exc.code == expected_code
            results.append(
                {
                    "test_id": name,
                    "expected_code": expected_code,
                    "actual_code": exc.code,
                    "rejected_as_expected": ok,
                    "detail": str(exc),
                }
            )
            return
        results.append(
            {
                "test_id": name,
                "expected_code": expected_code,
                "actual_code": "UNEXPECTED_ACCEPT",
                "rejected_as_expected": False,
                "detail": "verifier erroneously accepted tampered proof!",
            }
        )

    # NT01: Duplicate reserve box pledged across two quotes
    def _nt01() -> None:
        chain = copy.deepcopy(base_c1)
        b = copy.deepcopy(base_b1)
        k_engine = KeyPair.from_seed(b"v19-demo1-quote-engine")
        q_x_dup = replace(
            b.quotes[1],
            reserve_box_id=b.quotes[0].reserve_box_id,
            verified_reserve_nanoerg=8 * Q_NANOERG,
            standing_offers_nanoerg=8 * Q_NANOERG,
            discount_bps=0,
            bid_nanoerg=8 * Q_NANOERG,
            signature=b"",
        )
        q_x_dup = replace(q_x_dup, signature=k_engine.sign(q_x_dup.digest()))
        b.quotes[1] = q_x_dup
        verify_demo1(b, chain)

    _expect_reject("NT01_duplicate_reserve", "ERR_DUPLICATE_RESERVE", _nt01)

    # NT02: ErgoTree swap on reserve box
    def _nt02() -> None:
        chain = copy.deepcopy(base_c1)
        b = copy.deepcopy(base_b1)
        bid = b.quotes[0].reserve_box_id
        assert bid is not None
        orig = chain.boxes[bid]
        chain.boxes[bid] = replace(
            orig, ergotree_hash=blake2b256(b"malicious-p2pk-spend-anywhere")
        )
        verify_demo1(b, chain)

    _expect_reject("NT02_ergotree_swap", "ERR_ERGOTREE_MISMATCH", _nt02)

    # NT03: Edited quote policy post-precommitment
    def _nt03() -> None:
        chain = copy.deepcopy(base_c1)
        b = copy.deepcopy(base_b1)
        b.policy = replace(b.policy, min_cover_bps=1_000)  # lowered covertly after precommitment
        verify_demo1(b, chain)

    _expect_reject("NT03_edited_quote_policy", "ERR_POLICY_HASH_MISMATCH", _nt03)

    # NT04: 1-byte flip in deterministic int8 KNN workload output
    def _nt04() -> None:
        chain = copy.deepcopy(base_c1)
        b = copy.deepcopy(base_b1)
        tampered = bytearray(b.workload.output_bytes)
        tampered[0] ^= 0x01
        b.workload = replace(
            b.workload,
            output_bytes=bytes(tampered),
            output_digest=blake2b256(bytes(tampered)),
        )
        verify_demo1(b, chain)

    _expect_reject("NT04_workload_output_1byte_flip", "ERR_WORKLOAD_OUTPUT_MISMATCH", _nt04)

    # NT05: Replayed discharged invoice
    def _nt05() -> None:
        chain = copy.deepcopy(base_c2)
        b = copy.deepcopy(base_b2)
        discharged: set[bytes] = set()
        verify_demo2(b, chain, discharged_invoices=discharged)
        # Replay the exact same discharged clearing bundle a second time -> MUST reject!
        verify_demo2(b, chain, discharged_invoices=discharged)

    _expect_reject("NT05_replayed_discharged_invoice", "ERR_REPLAYED_INVOICE", _nt05)

    # NT06: 1-nanoERG net-position tamper in Demo 2 ClearingRound
    def _nt06() -> None:
        chain = copy.deepcopy(base_c2)
        b = copy.deepcopy(base_b2)
        d, c, amt = b.clearing_round.residual_edges[0]
        b.clearing_round = replace(
            b.clearing_round,
            extinguished_nanoerg=b.clearing_round.extinguished_nanoerg - 1,
            residual_nanoerg=b.clearing_round.residual_nanoerg + 1,
            residual_edges=((d, c, amt + 1),),
        )
        verify_demo2(b, chain)

    _expect_reject("NT06_net_position_1nanoerg_tamper", "ERR_NET_CONSERVATION_VIOLATION", _nt06)

    # NT07: Missing 1 of 3 clearing signatures
    def _nt07() -> None:
        chain = copy.deepcopy(base_c2)
        b = copy.deepcopy(base_b2)
        sigs = dict(b.clearing_round.signatures)
        del sigs[b.clearing_round.participants[2]]
        b.clearing_round = replace(b.clearing_round, signatures=sigs)
        verify_demo2(b, chain)

    _expect_reject("NT07_missing_clearing_sig", "ERR_MISSING_CLEARING_SIG", _nt07)

    # NT08: Reordered Scorex AVL+ ops (reversing 6-key insert order alters real 33-byte digest!)
    def _nt08() -> None:
        chain = copy.deepcopy(base_c2)
        b = copy.deepcopy(base_b2)
        inserts = [op for op in b.avl_ops if op.op == "insert"]
        updates = [op for op in b.avl_ops if op.op == "update"]
        b.avl_ops = list(reversed(inserts)) + updates
        verify_demo2(b, chain)

    _expect_reject("NT08_reordered_avl_ops", "ERR_AVL_DIGEST_MISMATCH", _nt08)

    # NT09: Forged Lightning BOLT11 preimage (1-byte flip)
    def _nt09() -> None:
        chain = copy.deepcopy(base_c2)
        b = copy.deepcopy(base_b2)
        bad_pre = bytearray(b.ln_preimage)
        bad_pre[-1] ^= 0xFF
        b.ln_preimage = bytes(bad_pre)
        verify_demo2(b, chain)

    _expect_reject("NT09_forged_ln_preimage", "ERR_FORGED_LN_PREIMAGE", _nt09)

    # NT10: Borrower-funded input in Demo 3 (violates $0-capital borrower invariant!)
    def _nt10() -> None:
        chain = copy.deepcopy(base_c3)
        b = copy.deepcopy(base_b3)
        # Swap the fee box owner from Customer K to Borrower D!
        orig_fee = chain.boxes[b.fee_box_id]
        chain.boxes[b.fee_box_id] = replace(orig_fee, owner_pubkey=b.borrower_D_pubkey)
        verify_demo3(b, chain)

    _expect_reject("NT10_borrower_funded_input_demo3", "ERR_BORROWER_FUNDED_INPUT", _nt10)

    # NT11: Redirected House reserve output in Demo 3 (diverting 1q from H to attacker while balanced)
    def _nt11() -> None:
        chain = copy.deepcopy(base_c3)
        b = copy.deepcopy(base_b3)
        attacker = KeyPair.from_seed(b"v19-attacker")
        tx = b.atomic_tx
        new_outputs = (
            tx.outputs[0],  # M = 8q
            AtomicTxOutput("H_house", b.house_H_pubkey, 8 * Q_NANOERG),  # shaved 1q!
            tx.outputs[2],  # D = 7q
            AtomicTxOutput("Attacker", attacker.pubkey, 1 * Q_NANOERG),  # redirected 1q!
        )
        b.atomic_tx = replace(tx, outputs=new_outputs)
        verify_demo3(b, chain)

    _expect_reject("NT11_redirected_house_reserve", "ERR_REDIRECTED_HOUSE_RESERVE", _nt11)

    # NT12: Funding transaction chain reorg (funding block orphaned)
    def _nt12() -> None:
        chain = copy.deepcopy(base_c1)
        b = copy.deepcopy(base_b1)
        bid = b.quotes[0].reserve_box_id
        assert bid is not None
        funding_height = chain.boxes[bid].creation_height
        chain.reorg_height(funding_height)
        verify_demo1(b, chain)

    _expect_reject("NT12_funding_tx_reorg", "ERR_FUNDING_TX_REORG", _nt12)

    passed = sum(1 for r in results if r["rejected_as_expected"])
    return {
        "negative_tests_passed": passed,
        "negative_tests_total": len(results),
        "all_rejected_as_expected": passed == len(results) == 12,
        "cases": results,
    }


def run_v19_dryrun_suite(*, knn_n: int = 512, knn_m: int = 512) -> dict[str, Any]:
    """Run all 3 offline mainnet-proof dry runs + all 12/12 negative tests (0 sats, 0 ERG spent)."""
    chain = OfflineErgoChain()

    d1_bundle = build_demo1(chain, knn_n=knn_n, knn_m=knn_m)
    d1_report = verify_demo1(d1_bundle, chain)

    d2_bundle = build_demo2(chain)
    discharged: set[bytes] = set()
    d2_report = verify_demo2(d2_bundle, chain, discharged_invoices=discharged)

    d3_bundle = build_demo3(chain)
    d3_report = verify_demo3(d3_bundle, chain)

    neg_report = run_all_12_negative_tests(knn_n=knn_n, knn_m=knn_m)

    all_ok = (
        d1_report["verified"]
        and d2_report["verified"]
        and d3_report["verified"]
        and neg_report["all_rejected_as_expected"]
    )
    return {
        "schema": "valun-v19-mainnet-proofs-dryrun/1",
        "mode": "OFFLINE_DETERMINISTIC_DRYRUN",
        "mainnet_broadcast": False,
        "sats_broadcast": 0,
        "erg_broadcast_nanoerg": 0,
        "q_unit_nanoerg": Q_NANOERG,
        "tx_fee_nanoerg": TX_FEE_NANOERG,
        "all_verified": all_ok,
        "demo1_par_vs_wildcat": d1_report,
        "demo2_adverse_clearing_avl": d2_report,
        "demo3_zero_capital_atomic": d3_report,
        "negative_tests": neg_report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Valun v19 Offline Mainnet Proofs Dry-Run & 12/12 Negative Suite")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "fixtures" / "v19_dryrun_bundle.json",
        help="Output JSON path for reproducible archive bundle",
    )
    parser.add_argument("--knn-n", type=int, default=512, help="KNN query matrix rows N")
    parser.add_argument("--knn-m", type=int, default=512, help="KNN corpus matrix rows M")
    args = parser.parse_args(argv)

    bundle = run_v19_dryrun_suite(knn_n=args.knn_n, knn_m=args.knn_m)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    nt = bundle["negative_tests"]
    print(
        f"[v19 dryrun] demo1={bundle['demo1_par_vs_wildcat']['verified']} "
        f"demo2={bundle['demo2_adverse_clearing_avl']['compression_pct']} "
        f"demo3_margin={bundle['demo3_zero_capital_atomic']['borrower_D_margin_pct']:.2f}% "
        f"negative={nt['negative_tests_passed']}/{nt['negative_tests_total']} "
        f"written={args.out}"
    )
    return 0 if bundle["all_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
