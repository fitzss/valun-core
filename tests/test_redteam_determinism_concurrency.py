"""Track 4 Red-Team Determinism & In-Process Multi-Threaded Concurrency Stress Suite.

Exercises `ThreadPoolExecutor` contention, tight GIL switch intervals (`sys.setswitchinterval`),
and thread barriers across non-protected `valun_core` subsystems:
1. Canonical RFC 8949 CBOR, RFC 8785 JCS, `TypedRef33`, and domain-separated BLAKE2b-256 / SHA-256
   serialization & hashing under scrambled key orders and shared input contention (`valun_core.cbor`).
2. Ergo Sigma VLQ/ZigZag register serialization, consensus `ErgoBox.bytes` / `boxId` hashing,
   context builders, and worst-case covenant box-size calculations (`valun_core.ergo_tx`).
3. Scorex AVL+ authenticated dictionary permutation-independent root digests, lookup proofs, and
   binary `SerializedAdProof` generation under multi-threaded contention (`valun_core.avl`).
4. Selgin V07 lexicographic min-cost circulation clearing & novation proposals plus V08-RISK-1
   discounting permutation invariance across concurrent threads (`valun_core.clearing`, `valun_core.discounting`).
5. Real-Bill 30/70 facility/receipt/nullifier codecs & Observatory `@lru_cache` thread-safety
   under concurrent cache eviction (`valun_core.real_bill`, `valun_core._observatory`).
6. SQLite WAL `ValunLedger`, `MandateGuard` atomic exposure cap & single-lock races, double-entry
   journal hash-chain integrity, and `ValunBankMcpServer` idempotency contention (`valun_core.ledger`, `valun_core.mcp_server`).
7. `LightningPaymentStore` atomic double-pay prevention & `AutonomousBankEngine` concurrent quote
   generation (`valun_core.lightning`, `valun_core.bank_engine`).
8. Live `ValunNode` HTTP/P2P concurrent status/card/quote queries, 16-thread simultaneous duplicate
   envelope replay storm, and deterministic `export_portable_snapshot` (`valun_core.node`, `valun_core.p2p`).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import random
import sys
import threading
from typing import Any, Iterator
import urllib.request

import pytest

from valun_core._observatory import _verified
from valun_core.avl import SCOREX_EMPTY_DIGEST_HEX, ScorexAvlTree
from valun_core.bank_engine import AutonomousBankEngine
from valun_core.cbor import (
    RefKind,
    TypedRef33,
    blake2b256,
    cbor_decode,
    cbor_encode,
    domain_hash_cbor,
    domain_hash_jcs_sha256,
    jcs_encode,
)
from valun_core.clearing import (
    ClearingEdge,
    build_clearing_proposal,
    compute_residuals,
    optimize_novated_residuals,
    solve_canonical_circulation,
)
from valun_core.discounting import (
    ClearingObservation,
    compute_effective_clearing_history,
    v08_purchase_amount,
    v08_risk_1_bid_bps,
)
from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.ergo_tx import (
    ERGO_MAX_BOX_BYTES,
    build_v03r_descriptor,
    build_v19_demo2_avl_anchor_output,
    build_v19_demo3_atomic_settlement_outputs,
    compute_ergo_box_id,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    pack_v03r_roster,
    serialize_ergo_box,
    sigma_avl_tree,
    sigma_big_int,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    sigma_long,
    v03c_voucher_message,
    v03r_claim_message,
    worst_case_covenant_box_bytes,
)
from valun_core.ledger import (
    ALL_KNOWN_OPS,
    AssetPolicyLimit,
    BTC_SATS_ASSET_ID,
    ERG_ASSET_ID,
    LockStateError,
    MandateGuard,
    NoteState,
    OwnerMandate,
    PolicyViolationError,
    PostingSpec,
    ValunLedger,
)
from valun_core.lightning import DoublePayPreventionError, LightningPaymentStore
from valun_core.mcp_server import ValunBankMcpServer
from valun_core.node import ValunNode
from valun_core.p2p import DirectPeerTransport, EnvelopeVerb, PeerCard, SignedEnvelope
from valun_core.real_bill import (
    DeliveryClass,
    DeliveryReceipt,
    Facility,
    GuaranteeBinding,
    SignedReceiptEnvelope,
    VerificationProfile,
    WitnessAttestation,
    WitnessPolicy,
    draw_nullifier,
)
from valun_core.schnorr import KeyPair, schnorr_verify


DEEP_MODE = os.environ.get("VALUN_DEEP_FUZZ", "").strip() in ("1", "true", "yes")
BASE_SEED = int(os.environ.get("VALUN_FUZZ_SEED", "20261227"))


@contextmanager
def _tight_gil_switch(interval: float = 2e-5) -> Iterator[None]:
    """Force frequent thread preemption across bytecode boundaries to expose hidden races."""
    prev = sys.getswitchinterval()
    sys.setswitchinterval(interval)
    try:
        yield
    finally:
        sys.setswitchinterval(prev)


# ---------------------------------------------------------------------------
# 1. Canonical CBOR / JCS / Domain-Hash Multi-Threaded Determinism
# ---------------------------------------------------------------------------


def test_multithreaded_cbor_jcs_and_domain_hash_bit_for_bit_determinism() -> None:
    workers = 12
    iters_per_worker = 250 if DEEP_MODE else 40
    ref_obj = TypedRef33(RefKind.RECEIPT, blake2b256(b"track4-cbor-ref"))

    base_map_items: list[tuple[Any, Any]] = [
        ("zeta", [0, 1, 23, 24, 255, 256, 65535, 65536, (1 << 63) - 1, -(1 << 63)]),
        ("alpha", {"nested_utf8": "Valun Free Banking — Δ₿⚡", "flag_true": True, "flag_false": False, "nil": None}),
        ("mu", ref_obj),
        ("beta", b"\x00\x01\xfe\xff" * 8),
        ("omega", [{"k": i, "v": f"item-{i}"} for i in range(12)]),
    ]
    jcs_items: list[tuple[str, Any]] = [
        ("z_amount", "9223372036854775807"),
        ("a_protocol", "valun-bank/1"),
        ("m_nested", {"b": [1, 2, 3], "a": "canonical-utf8-✓", "c": False}),
        ("d_null", None),
    ]

    expected_cbor = cbor_encode(dict(base_map_items))
    expected_cbor_hash = domain_hash_cbor("valun/redteam/cbor-det/1", dict(base_map_items))
    expected_jcs = jcs_encode(dict(jcs_items))
    expected_jcs_hash = domain_hash_jcs_sha256("valun/redteam/jcs-det/1", dict(jcs_items))

    barrier = threading.Barrier(workers)

    def _worker(tid: int) -> tuple[int, bytes, bytes]:
        rng = random.Random(BASE_SEED + tid * 1009)
        barrier.wait()
        local_distinct_hashes: set[bytes] = set()
        for step in range(iters_per_worker):
            shuffled_cbor = list(base_map_items)
            rng.shuffle(shuffled_cbor)
            d_cbor = dict(shuffled_cbor)

            raw_cbor = cbor_encode(d_cbor)
            assert raw_cbor == expected_cbor
            h_cbor = domain_hash_cbor("valun/redteam/cbor-det/1", d_cbor)
            assert h_cbor == expected_cbor_hash

            decoded = cbor_decode(raw_cbor)
            assert cbor_encode(decoded) == expected_cbor

            shuffled_jcs = list(jcs_items)
            rng.shuffle(shuffled_jcs)
            d_jcs = dict(shuffled_jcs)
            assert jcs_encode(d_jcs) == expected_jcs
            assert domain_hash_jcs_sha256("valun/redteam/jcs-det/1", d_jcs) == expected_jcs_hash

            # Thread-specific distinct payload must never bleed into or from another thread
            unique_payload = {"tid": tid, "step": step, "tag": f"t-{tid}-{step}"}
            uh = domain_hash_cbor("valun/redteam/thread-iso/1", unique_payload)
            local_distinct_hashes.add(uh)

        assert len(local_distinct_hashes) == iters_per_worker
        return len(local_distinct_hashes), expected_cbor_hash, expected_jcs_hash

    with _tight_gil_switch():
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_worker, range(workers)))

    assert len(results) == workers
    seen_thread_probe = set()
    for tid in range(workers):
        h0 = domain_hash_cbor("valun/redteam/thread-iso/1", {"tid": tid, "step": 0, "tag": f"t-{tid}-0"})
        seen_thread_probe.add(h0)
    assert len(seen_thread_probe) == workers


# ---------------------------------------------------------------------------
# 2. Ergo Transaction, Sigma Register & Covenant Box Serialization Contention
# ---------------------------------------------------------------------------


def test_multithreaded_ergo_tx_and_sigma_register_determinism() -> None:
    workers = 10
    iters = 120 if DEEP_MODE else 25
    kp1 = KeyPair.from_seed(b"track4-ergo-pk1")
    kp2 = KeyPair.from_seed(b"track4-ergo-pk2")
    kp3 = KeyPair.from_seed(b"track4-ergo-pk3")
    tree_hex = p2pk_ergo_tree_hex(kp1.pubkey)
    avl_empty = bytes.fromhex(SCOREX_EMPTY_DIGEST_HEX)

    reg_pairs = [
        ("R4", sigma_group_element(kp1.pubkey)),
        ("R5", sigma_coll_long([0, 1, -1, (1 << 62), -(1 << 62)])),
        ("R6", sigma_coll_int([0, -32768, 32767, (1 << 30)])),
        ("R7", sigma_big_int((1 << 200) - 12345)),
        ("R8", sigma_avl_tree(avl_empty, value_length_opt=8)),
        ("R9", sigma_coll_group_element([kp1.pubkey, kp2.pubkey, kp3.pubkey])),
    ]
    assets = [
        {"tokenId": "11" * 32, "amount": 1},
        {"tokenId": "22" * 32, "amount": 5_000_000_000},
    ]

    ref_box_bytes = serialize_ergo_box(
        value=10_000_000,
        ergo_tree_hex=tree_hex,
        creation_height=1_500_000,
        assets=assets,
        registers=dict(reg_pairs),
        tx_id_hex="ab" * 32,
        index=2,
    )
    ref_box_id = compute_ergo_box_id(
        value=10_000_000,
        ergo_tree_hex=tree_hex,
        creation_height=1_500_000,
        assets=assets,
        registers=dict(reg_pairs),
        tx_id_hex="ab" * 32,
        index=2,
    )
    ref_voucher = v03c_voucher_message(b"\x33" * 32, b"\x05" + b"\x44" * 32, kp1.pubkey, kp2.pubkey, 50_000, 1_600_000)
    ref_roster = pack_v03r_roster([(kp2.pubkey, 100_000), (kp3.pubkey, 250_000)])
    ref_desc = build_v03r_descriptor(b"\x05" + b"\x44" * 32, b"\x02" + b"\x55" * 32, b"\x66" * 32)
    ref_claim = v03r_claim_message(
        b"\x77" * 32, b"\x05" + b"\x44" * 32, b"\x02" + b"\x55" * 32, b"\x66" * 32,
        kp1.pubkey, kp2.pubkey, 75_000, 1_765_580_000_000,
    )
    ref_wc = worst_case_covenant_box_bytes("v17_btc_spv_batch_dark_bank.es", tree_hex)
    assert ref_wc <= ERGO_MAX_BOX_BYTES

    barrier = threading.Barrier(workers)

    def _worker(tid: int) -> None:
        rng = random.Random(BASE_SEED + 7717 * (tid + 1))
        barrier.wait()
        for _ in range(iters):
            shuffled_regs = list(reg_pairs)
            rng.shuffle(shuffled_regs)
            regs_dict = dict(shuffled_regs)

            b_raw = serialize_ergo_box(
                value=10_000_000,
                ergo_tree_hex=tree_hex,
                creation_height=1_500_000,
                assets=assets,
                registers=regs_dict,
                tx_id_hex="ab" * 32,
                index=2,
            )
            assert b_raw == ref_box_bytes
            box_obj = make_ergo_box(
                value=10_000_000,
                ergo_tree_hex=tree_hex,
                creation_height=1_500_000,
                assets=assets,
                registers=regs_dict,
                tx_id_hex="ab" * 32,
                index=2,
            )
            assert box_obj["boxId"] == ref_box_id.hex()
            assert sigma_byte(-128) == "0280" and sigma_byte(127) == "027f"
            assert sigma_int(-1) == "0401" and sigma_long(0) == "0500"
            assert sigma_coll_byte(b"abc") == "0e03616263"

            ctx = make_ergo_like_context(
                height=1_500_100,
                boxes_to_spend=[box_obj],
                outputs=build_v19_demo3_atomic_settlement_outputs(
                    supplier_pubkey33=kp1.pubkey,
                    house_pubkey33=kp2.pubkey,
                    borrower_pubkey33=kp3.pubkey,
                    q_nanoerg=1_000_000,
                    delivery_commitment32=b"\x99" * 32,
                    creation_height=1_500_100,
                ),
            )
            assert ctx["preHeader"]["height"] == 1_500_100
            anchor_out = build_v19_demo2_avl_anchor_output(
                anchor_pubkey33=kp1.pubkey,
                avl_digest33=avl_empty,
                unsigned_round_hash32=b"\xaa" * 32,
                evidence_manifest_hash32=b"\xbb" * 32,
                epoch=42,
                prev_anchor_id32=b"\xcc" * 32,
            )
            assert anchor_out["value"] == 1_000_000
            assert v03c_voucher_message(b"\x33" * 32, b"\x05" + b"\x44" * 32, kp1.pubkey, kp2.pubkey, 50_000, 1_600_000) == ref_voucher
            assert pack_v03r_roster([(kp2.pubkey, 100_000), (kp3.pubkey, 250_000)]) == ref_roster
            assert build_v03r_descriptor(b"\x05" + b"\x44" * 32, b"\x02" + b"\x55" * 32, b"\x66" * 32) == ref_desc
            assert (
                v03r_claim_message(
                    b"\x77" * 32, b"\x05" + b"\x44" * 32, b"\x02" + b"\x55" * 32, b"\x66" * 32,
                    kp1.pubkey, kp2.pubkey, 75_000, 1_765_580_000_000,
                )
                == ref_claim
            )
            assert worst_case_covenant_box_bytes("v17_btc_spv_batch_dark_bank.es", tree_hex) == ref_wc

    with _tight_gil_switch():
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_worker, range(workers)))


# ---------------------------------------------------------------------------
# 3. Scorex AVL+ Tree Digest & Proof Determinism Under Contention
# ---------------------------------------------------------------------------


def test_multithreaded_scorex_avl_digest_and_proof_determinism() -> None:
    workers = 12
    num_entries = 160 if DEEP_MODE else 64
    kv_entries = [
        (blake2b256(f"avl-key-{i}".encode()), blake2b256(f"avl-val-{i}".encode())[:16])
        for i in range(num_entries)
    ]
    missing_keys = [blake2b256(f"avl-missing-{i}".encode()) for i in range(16)]

    # Reference sequential tree
    ref_tree = ScorexAvlTree()
    for k, v in kv_entries:
        ref_tree.insert(k, v)
    ref_root_label32 = ref_tree.digest()[:32]
    ref_items = ref_tree.items()

    # Note: In AVL trees, different insertion orders can yield different valid balanced tree heights/shapes,
    # while identical insertion/update sequences MUST yield bit-for-bit identical 33B digests & Ergo ADProofs!
    # Also verify concurrent read/proof generation on a shared immutable snapshot (before label warm-up!)
    shared_cold_tree = ScorexAvlTree()
    for k, v in kv_entries:
        shared_cold_tree.insert_or_update(k, v)
    # Intentionally DO NOT call shared_cold_tree.digest() yet so all 12 threads race lazy `_label` population!

    ref_digest33 = ref_tree.digest()
    ref_ergo_proofs = {k: ref_tree.serialize_ergo_lookup_proof(k, value_length_opt=16) for k, _ in kv_entries[:20]}
    ref_missing_proofs = {mk: ref_tree.serialize_ergo_lookup_proof(mk, value_length_opt=16) for mk in missing_keys}

    barrier = threading.Barrier(workers)

    def _worker(tid: int) -> None:
        rng = random.Random(BASE_SEED + 31337 * (tid + 1))
        barrier.wait()

        # Part A: Race lazy _label evaluation + proof serialization on shared_cold_tree
        assert shared_cold_tree.digest() == ref_digest33
        probe_keys = [k for k, _ in kv_entries[:20]]
        rng.shuffle(probe_keys)
        for pk in probe_keys:
            lp = shared_cold_tree.lookup_with_proof(pk)
            assert lp.found is True
            assert lp.verify(ref_digest33) is True
            assert shared_cold_tree.serialize_ergo_lookup_proof(pk, value_length_opt=16) == ref_ergo_proofs[pk]

        for mk in missing_keys:
            mlp = shared_cold_tree.lookup_with_proof(mk)
            assert mlp.found is False
            assert mlp.verify(ref_digest33) is True
            assert shared_cold_tree.serialize_ergo_lookup_proof(mk, value_length_opt=16) == ref_missing_proofs[mk]

        # Part B: Independent tree built in identical sequence produces bit-for-bit identical 33B digest;
        # independent tree built in shuffled permutation preserves exact sorted linked-leaf items & verifiable proofs!
        same_order_tree = ScorexAvlTree()
        for k, v in kv_entries:
            same_order_tree.insert(k, v)
        assert same_order_tree.digest() == ref_digest33
        assert same_order_tree.digest()[:32] == ref_root_label32

        perm = list(kv_entries)
        rng.shuffle(perm)
        perm_tree = ScorexAvlTree()
        for k, v in perm:
            perm_tree.insert(k, v)
        assert perm_tree.items() == ref_items
        perm_d33 = perm_tree.digest()
        for k, v in kv_entries[:12]:
            p_inc = perm_tree.lookup_with_proof(k)
            assert p_inc.found and p_inc.leaf_value == v and p_inc.verify(perm_d33)
        for mk in missing_keys[:8]:
            p_non = perm_tree.lookup_with_proof(mk)
            assert (not p_non.found) and p_non.verify(perm_d33)

    with _tight_gil_switch():
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_worker, range(workers)))


# ---------------------------------------------------------------------------
# 4. Selgin V07 Adverse-Clearing & V08 Discounting Permutation Invariance
# ---------------------------------------------------------------------------


def test_multithreaded_clearing_and_v08_discounting_permutation_invariance() -> None:
    workers = 12
    rounds = 40 if DEEP_MODE else 10
    asset = bytes.fromhex(ERG_ASSET_ID)
    domain_id = blake2b256(b"track4-clearing-domain")
    epoch_id = blake2b256(b"track4-clearing-epoch")

    peers = [KeyPair.from_seed(f"track4-clear-peer-{i}".encode()).pubkey for i in range(8)]

    # Build overlapping multi-cycle graph with deliberate equal-cost tie-breaking paths
    raw_specs = [
        (0, 1, 1500, 1000, 1),
        (1, 2, 1200, 1000, 2),
        (2, 0, 1000, 1000, 3),
        (0, 2, 600, 1000, 4),   # competing chord with identical maturity_ms
        (2, 3, 900, 1000, 5),
        (3, 1, 700, 1000, 6),   # overlapping 3-cycle (1->2->3->1) sharing edge (1->2)!
        (3, 4, 500, 1050, 7),
        (4, 5, 500, 1050, 8),
        (5, 6, 400, 1050, 9),
        (6, 3, 450, 1050, 10),  # second SCC 4-cycle
        (6, 7, 800, 1100, 11),  # cross-SCC bridge (must get 0 cycle cancellation!)
    ]
    edges = [
        ClearingEdge(
            obligation_id=blake2b256(f"ob-{idx}".encode()),
            slice_id=blake2b256(f"sl-{idx}".encode()),
            issuer=peers[u],
            holder=peers[v],
            asset_id=asset,
            face_atoms=face,
            maturity_ms=mat,
            registry_seq=seq,
            coverage_atoms=face // 4,
        )
        for idx, (u, v, face, mat, seq) in enumerate(raw_specs)
    ]

    ref_flows = solve_canonical_circulation(edges)
    assert ref_flows[edges[-1].slice_id] == 0  # cross-SCC bridge must never cancel
    ref_prop_no_nov = build_clearing_proposal(
        domain_id=domain_id,
        epoch_id=epoch_id,
        edges=edges,
        consent_deadline_ms=2_000_000,
        allow_all_novation=False,
    )
    ref_prop_all_nov = build_clearing_proposal(
        domain_id=domain_id,
        epoch_id=epoch_id,
        edges=edges,
        consent_deadline_ms=2_000_000,
        allow_all_novation=True,
    )

    # V08 observations across 24 epochs
    issuer_pk = peers[0]
    observations = [
        ClearingObservation(
            issuer_pubkey=issuer_pk,
            asset_id=asset,
            epoch_height=100 + ep,
            note_id=blake2b256(f"v08-note-{ep}".encode()),
            face_value=100_000,
            issuer_paid_amount=85_000 if ep % 5 != 0 else 60_000,
            netting_amount=15_000 if ep % 5 != 0 else 20_000,
            reserve_recovered_amount=10_000,
            guarantor_paid_amount=5_000,
            late_paid_amount=5_000,
        )
        for ep in range(24)
    ]
    ref_hist = compute_effective_clearing_history(
        observations, issuer_pubkey=issuer_pk, asset_id=asset, proposed_unsecured=50_000
    )
    ref_bid = v08_risk_1_bid_bps(
        face=100_000,
        reserve=25_000,
        funded_guarantees=25_000,
        paid_history=ref_hist.paid_history,
        due_history=ref_hist.due_history,
        blocks=720,
    )
    ref_purchase = v08_purchase_amount(100_000, ref_bid)

    barrier = threading.Barrier(workers)

    def _worker(tid: int) -> None:
        rng = random.Random(BASE_SEED + 991 * (tid + 1))
        barrier.wait()
        for _ in range(rounds):
            perm_edges = list(edges)
            rng.shuffle(perm_edges)
            flows = solve_canonical_circulation(perm_edges)
            assert flows == ref_flows

            p1 = build_clearing_proposal(
                domain_id=domain_id,
                epoch_id=epoch_id,
                edges=perm_edges,
                consent_deadline_ms=2_000_000,
                allow_all_novation=False,
            )
            assert p1.proposal_id() == ref_prop_no_nov.proposal_id()
            assert p1.cancellations == ref_prop_no_nov.cancellations

            p2 = build_clearing_proposal(
                domain_id=domain_id,
                epoch_id=epoch_id,
                edges=perm_edges,
                consent_deadline_ms=2_000_000,
                allow_all_novation=True,
            )
            assert p2.proposal_id() == ref_prop_all_nov.proposal_id()
            assert p2.replacement_root() == ref_prop_all_nov.replacement_root()

            residuals = compute_residuals(perm_edges, flows)
            nov = optimize_novated_residuals(residuals, allow_all_pairs=True)
            assert [r.to_cbor_obj() for r in nov] == [r.to_cbor_obj() for r in ref_prop_all_nov.replacement_obligations]

            perm_obs = list(observations)
            rng.shuffle(perm_obs)
            hist = compute_effective_clearing_history(
                perm_obs, issuer_pubkey=issuer_pk, asset_id=asset, proposed_unsecured=50_000
            )
            assert hist == ref_hist
            bid = v08_risk_1_bid_bps(
                face=100_000,
                reserve=25_000,
                funded_guarantees=25_000,
                paid_history=hist.paid_history,
                due_history=hist.due_history,
                blocks=720,
            )
            assert bid == ref_bid
            assert v08_purchase_amount(100_000, bid) == ref_purchase

    with _tight_gil_switch():
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_worker, range(workers)))


# ---------------------------------------------------------------------------
# 5. Real-Bill Receipt Codecs & Observatory LRU Cache Contention
# ---------------------------------------------------------------------------


def test_multithreaded_real_bill_receipts_and_observatory_lru_cache() -> None:
    workers = 10
    iters = 8 if DEEP_MODE else 4

    buyer = KeyPair.from_seed(b"track4-rb-buyer")
    supplier = KeyPair.from_seed(b"track4-rb-supplier")
    house = KeyPair.from_seed(b"track4-rb-house")
    w1 = KeyPair.from_seed(b"track4-rb-w1")
    w2 = KeyPair.from_seed(b"track4-rb-w2")

    policy = WitnessPolicy(
        quorum_m=2,
        witness_pubkeys=(w1.pubkey, w2.pubkey),
        witness_domains=("ci.domain-a.invalid", "ci.domain-b.invalid"),
    )
    unsigned_fac = Facility(
        nonce=7,
        buyer_pubkey=buyer.pubkey,
        supplier_pubkey=supplier.pubkey,
        asset_id=bytes.fromhex(ERG_ASSET_ID),
        face_ceiling=100_000,
        effective_at=1_000,
        draw_deadline=2_000,
        maturity=3_000,
        contract_root=blake2b256(b"contract-root"),
        witness_policy_hash=policy.policy_hash(),
    )
    gb_unsigned = GuaranteeBinding(
        house_pubkey=house.pubkey,
        facility_pre_hash=unsigned_fac.pre_guarantee_hash(),
        coverage_bps=8_000,
        max_guarantee=80_000,
        premium_atoms=800,
        circuit_ref=TypedRef33(RefKind.RESERVE, blake2b256(b"circuit-1")),
    )
    gb = GuaranteeBinding(
        **{**gb_unsigned.__dict__, "house_signature": house.sign(gb_unsigned.signing_digest())}
    )
    fac_with_g = Facility(
        **{**unsigned_fac.__dict__, "guarantee_commitment": gb.commitment_hash()}
    )
    fid = fac_with_g.facility_id()
    fac = Facility(
        **{
            **fac_with_g.__dict__,
            "buyer_signature": buyer.sign(fid),
            "supplier_signature": supplier.sign(fid),
        }
    )

    rec0 = DeliveryReceipt(
        facility_id=fid,
        tranche=0,
        delivery_class=DeliveryClass.SOFTWARE_PATCH,
        predicate_root=blake2b256(b"pred"),
        input_root=blake2b256(b"in"),
        environment_root=blake2b256(b"env"),
        output_root=blake2b256(b"out"),
        execution_trace_root=blake2b256(b"trace"),
        evidence_manifest_root=blake2b256(b"ev"),
        started_at=1_100,
        completed_at=1_200,
        evidence_expiry=5_000,
        contract_nonce=7,
        predecessor_receipt=None,
        verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
        passed=True,
    )
    rid0 = rec0.receipt_id()
    att1 = WitnessAttestation(w1.pubkey, 1_205, w1.sign(domain_hash_cbor("valun/attestation/1", [rid0, 1_205])))
    att2 = WitnessAttestation(w2.pubkey, 1_206, w2.sign(domain_hash_cbor("valun/attestation/1", [rid0, 1_206])))
    env0 = SignedReceiptEnvelope(receipt=rec0, attestations=(att1, att2))
    ref_env0_bytes = env0.encode()
    ref_null0 = draw_nullifier(fid, 0)

    # Create 12 valid PeerCards and 12 forged PeerCards (> lru_cache maxsize=8 to force cache churn!)
    valid_cards: list[PeerCard] = []
    forged_cards: list[PeerCard] = []
    for i in range(12):
        pkp = KeyPair.from_seed(f"track4-card-{i}".encode())
        vc = PeerCard(
            peer_id=f"peer-{i}",
            bank_pubkey33=pkp.pubkey,
            endpoint_url=f"http://127.0.0.1:{20000 + i}",
            capabilities=("BILL", "CLEAR"),
            created_at=1_765_500_000 + i,
        ).sign_with(pkp.sign)
        valid_cards.append(vc)
        bad_sig = bytearray(vc.signature65)
        bad_sig[-1] ^= 0x01
        fc = PeerCard(
            peer_id=vc.peer_id,
            bank_pubkey33=vc.bank_pubkey33,
            endpoint_url=vc.endpoint_url,
            capabilities=vc.capabilities,
            created_at=vc.created_at,
            signature65=bytes(bad_sig),
        )
        forged_cards.append(fc)

    barrier = threading.Barrier(workers)

    def _worker(tid: int) -> None:
        rng = random.Random(BASE_SEED + 4243 * (tid + 1))
        barrier.wait()
        for _ in range(iters):
            assert fac.facility_id() == fid
            assert fac.verify_party_signatures() is True
            assert rec0.receipt_id() == rid0
            assert env0.encode() == ref_env0_bytes
            assert draw_nullifier(fid, 0) == ref_null0

            idx = rng.randrange(len(valid_cards))
            assert _verified(valid_cards[idx]) is True
            assert _verified(forged_cards[idx]) is False

    with _tight_gil_switch():
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_worker, range(workers)))


# ---------------------------------------------------------------------------
# 6. SQLite WAL Ledger, MandateGuard Caps, Locks & MCP Idempotency Contention
# ---------------------------------------------------------------------------


def test_multithreaded_sqlite_ledger_mandateguard_and_mcp_contention(tmp_path: Path) -> None:
    workers = 16
    journal_rounds = 15 if DEEP_MODE else 5

    ledger = ValunLedger(tmp_path / "track4_ledger.sqlite3")
    owner_kp = KeyPair.from_seed(b"track4-ledger-owner")
    bank_kp = KeyPair.from_seed(b"track4-ledger-bank")
    guard = MandateGuard(ledger, owner_pubkey=owner_kp.pubkey, bank_keypair=bank_kp)

    ledger.fund_reserve(ERG_ASSET_ID, 50_000_000, ref_id="init-erg")
    ledger.fund_reserve(BTC_SATS_ASSET_ID, 10_000_000, ref_id="init-btc")

    # Install mandate allowing max_outstanding = 6_000 atoms (each thread tries to reserve 1_000 -> exact 6 must win!)
    lim = AssetPolicyLimit(
        asset_id=ERG_ASSET_ID,
        max_single_atoms=1_000,
        max_outstanding_atoms=6_000,
        max_rolling_24h_atoms=6_000,
        reserve_floor_atoms=0,
        max_fee_atoms=500,
    )
    mandate = OwnerMandate(
        mandate_seq=1,
        owner_pubkey=owner_kp.pubkey,
        bank_pubkey=bank_kp.pubkey,
        asset_limits=(lim,),
        unsecured_incoming_max=5_000,
        allowed_ops=tuple(sorted(ALL_KNOWN_OPS)),
        effective_at=1_765_500_000,
    ).sign(owner_kp)
    guard.install_mandate(mandate)

    mcp = ValunBankMcpServer(ledger, guard, clock=lambda: 1_765_600_000)

    try:
        # Race A: 16 threads race authorize_and_sign(1_000) against max_outstanding = 6_000
        b_cap = threading.Barrier(workers)

        def _race_mandate(tid: int) -> str:
            b_cap.wait()
            intent_id, sig = guard.authorize_and_sign(
                operation="bank_bill:issue",
                object_id=f"{tid + 1:064x}",
                asset_id=ERG_ASSET_ID,
                exposure_atoms=1_000,
                signing_digest=blake2b256(f"mandate-race-{tid}".encode()),
                now_ts=1_765_600_000,
            )
            assert schnorr_verify(sig, blake2b256(f"mandate-race-{tid}".encode()), bank_kp.pubkey)
            return intent_id

        wins = 0
        cap_rejects = 0
        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_race_mandate, i) for i in range(workers)]
                for f in futs:
                    try:
                        f.result()
                        wins += 1
                    except PolicyViolationError as exc:
                        assert exc.error_code == "E_LIMIT_OUTSTANDING"
                        cap_rejects += 1

        assert wins == 6
        assert cap_rejects == workers - 6
        snap = guard.exposure_snapshot(ERG_ASSET_ID, now_ts=1_765_600_000)
        assert snap["outstanding_atoms"] == 6_000

        # Race B: 16 threads race acquire_note_lock on the SAME LIVE note -> exact 1 winner!
        shared_note_id = "aa" * 32
        ledger.create_note(
            note_id=shared_note_id,
            issuer_pubkey=bank_kp.pubkey.hex(),
            holder_pubkey=owner_kp.pubkey.hex(),
            asset_id=ERG_ASSET_ID,
            principal_atoms=5_000,
            maturity_ts=1_800_000_000,
            initial_state=NoteState.OFFERED,
        )
        ledger.transition_note(shared_note_id, NoteState.LIVE)

        b_lock = threading.Barrier(workers)

        def _race_note_lock(tid: int) -> str:
            b_lock.wait()
            lk = ledger.acquire_note_lock(
                shared_note_id,
                purpose="CLEARING_PREPARE",
                holder_ref=f"holder-{tid}",
                ttl_sec=300,
            )
            return lk.lock_id

        lock_winners: list[str] = []
        lock_rejects = 0
        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_race_note_lock, i) for i in range(workers)]
                for f in futs:
                    try:
                        lock_winners.append(f.result())
                    except LockStateError:
                        lock_rejects += 1

        assert len(lock_winners) == 1
        assert lock_rejects == workers - 1

        # Race C: Concurrent multi-asset balanced journal postings + concurrent verify_integrity() readers
        b_journal = threading.Barrier(workers)

        def _journal_worker(tid: int) -> None:
            b_journal.wait()
            for step in range(journal_rounds):
                amt = 100 + tid * 10 + step
                aid = ERG_ASSET_ID if (tid + step) % 2 == 0 else BTC_SATS_ASSET_ID
                ledger.post_journal_entry(
                    event_type="CONCURRENT_STRESS_TRANSFER",
                    ref_id=f"t{tid}-s{step}",
                    memo=f"Concurrent transfer tid={tid} step={step}",
                    postings=(
                        PostingSpec(f"clearing:{aid}", aid, amt),
                        PostingSpec(f"notes_payable:{aid}", aid, -amt),
                    ),
                )
                if step % 3 == 0:
                    integ = ledger.verify_integrity()
                    assert integ["ok"] is True

        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(_journal_worker, range(workers)))

        final_integ = ledger.verify_integrity()
        assert final_integ["ok"] is True
        # Sum across all accounts per asset must strictly equal 0!
        for aid in (ERG_ASSET_ID, BTC_SATS_ASSET_ID):
            with ledger._lock:
                row = ledger._conn.execute(
                    "SELECT COALESCE(SUM(amount), 0) AS s FROM postings WHERE asset_id = ?", (aid,)
                ).fetchone()
                assert int(row["s"]) == 0

        # Race D1: 16 threads hammer read-only `bank_quote` -> bit-for-bit identical JCS output
        quote_frame = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 76,
                "method": "tools/call",
                "params": {
                    "name": "bank_quote",
                    "arguments": {
                        "asset_id": ERG_ASSET_ID,
                        "face_atoms": "20000",
                        "tenor_days": 5,
                        "backed": True,
                    },
                },
            }
        )
        b_quote = threading.Barrier(workers)

        def _mcp_quote(tid: int) -> str:
            b_quote.wait()
            resp = mcp.handle_jsonrpc(quote_frame)
            assert resp["result"]["isError"] is False
            return json.dumps(resp, sort_keys=True)

        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=workers) as pool:
                quote_resps = list(pool.map(_mcp_quote, range(workers)))
        assert len(set(quote_resps)) == 1

        # Race D2: 16 threads hammer mutating `bank_account` (op='freeze') with identical request_id
        #          -> exact 1 initial commit + 15 idempotent replays, then E_IDEMPOTENCY on arg conflict!
        same_req_frame = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 77,
                "method": "tools/call",
                "params": {
                    "name": "bank_account",
                    "arguments": {
                        "op": "freeze",
                        "request_id": "mcp-idem-race-001",
                        "reason": "redteam-concurrent-freeze-drill",
                    },
                },
            }
        )
        b_mcp = threading.Barrier(workers)

        def _mcp_same(tid: int) -> dict[str, Any]:
            b_mcp.wait()
            resp = mcp.handle_jsonrpc(same_req_frame)
            assert resp["result"]["isError"] is False
            return resp["result"]["structuredContent"]

        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=workers) as pool:
                freeze_payloads = list(pool.map(_mcp_same, range(workers)))

        replays = sum(1 for p in freeze_payloads if p.get("idempotent_replay") is True)
        originals = sum(1 for p in freeze_payloads if not p.get("idempotent_replay"))
        assert originals == 1
        assert replays == workers - 1
        assert guard.is_frozen() is True

        # Conflicting arguments with same request_id must return E_IDEMPOTENCY error deterministically
        conflict_frame = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 78,
                "method": "tools/call",
                "params": {
                    "name": "bank_account",
                    "arguments": {
                        "op": "freeze",
                        "request_id": "mcp-idem-race-001",
                        "reason": "tampered-different-reason",
                    },
                },
            }
        )
        conflict_resp = mcp.handle_jsonrpc(conflict_frame)
        assert conflict_resp["result"]["isError"] is True
        assert conflict_resp["result"]["structuredContent"]["error_code"] == "E_IDEMPOTENCY"
    finally:
        ledger.close()


# ---------------------------------------------------------------------------
# 7. Lightning Double-Pay Prevention & AutonomousBankEngine Desk Contention
# ---------------------------------------------------------------------------


def test_multithreaded_lightning_double_pay_guard_and_bank_engine_quotes(tmp_path: Path) -> None:
    workers = 16
    ln_store = LightningPaymentStore(tmp_path / "track4_ln.sqlite3")
    try:
        # 16 threads race persist_in_flight for the SAME obligation_id with DISTINCT payment_hashes
        b_ob = threading.Barrier(workers)

        def _race_obligation(tid: int) -> str:
            b_ob.wait()
            ph = blake2b256(f"ln-ph-ob-{tid}".encode())
            rec = ln_store.persist_in_flight(
                payment_hash=ph,
                amount_msat=50_000,
                max_fee_msat=1_000,
                payment_request=f"lnbc500n1ptest{tid}",
                obligation_id="shared-obligation-001",
                now_ts=1_765_600_000,
            )
            return rec.payment_hash.hex()

        ob_winners: list[str] = []
        ob_blocked = 0
        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_race_obligation, i) for i in range(workers)]
                for f in futs:
                    try:
                        ob_winners.append(f.result())
                    except DoublePayPreventionError:
                        ob_blocked += 1

        assert len(ob_winners) == 1
        assert ob_blocked == workers - 1

        # 16 threads race persist_in_flight on the SAME payment_hash without obligation_id
        shared_ph = blake2b256(b"ln-shared-payment-hash")
        b_ph = threading.Barrier(workers)

        def _race_ph(tid: int) -> str:
            b_ph.wait()
            rec = ln_store.persist_in_flight(
                payment_hash=shared_ph,
                amount_msat=25_000,
                max_fee_msat=500,
                payment_request="lnbc250n1pshared",
                now_ts=1_765_600_010,
            )
            return rec.state.value

        ph_winners = 0
        ph_blocked = 0
        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_race_ph, i) for i in range(workers)]
                for f in futs:
                    try:
                        assert f.result() == "IN_FLIGHT"
                        ph_winners += 1
                    except DoublePayPreventionError:
                        ph_blocked += 1

        assert ph_winners == 1
        assert ph_blocked == workers - 1
    finally:
        ln_store.close()

    # AutonomousBankEngine concurrent desk quotes + read-only telemetry
    ledger = ValunLedger(tmp_path / "track4_bank.sqlite3")
    owner_kp = KeyPair.from_seed(b"track4-bank-owner")
    hot_kp = KeyPair.from_seed(b"track4-bank-hot")
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    engine = AutonomousBankEngine(
        ledger._conn,
        bank_hot_pubkey33=hot_kp.pubkey,
        sign_fn=hot_kp.sign,
        owner_cold_pubkey33=owner_kp.pubkey,
        mainnet_client=mn,
        db_lock=ledger._lock,
    )
    try:
        desk_workers = 10
        rounds = 5 if DEEP_MODE else 2
        b_desk = threading.Barrier(desk_workers)

        def _desk_worker(tid: int) -> None:
            b_desk.wait()
            for r in range(rounds):
                face = 10_000_000 + tid * 100_000 + r * 1_000
                uw = engine.quote_underwrite(face_nanoerg=face, blocks_to_maturity=720)
                assert uw["ok"] is True and uw["quote"]["approved"] is True
                assert uw["quote"]["face_nanoerg"] == face

                dq = engine.quote_discount(
                    face_nanoerg=face,
                    covered_nanoerg=face,
                    blocks_to_maturity=720,
                )
                assert dq["ok"] is True and dq["quote"]["credit_bid_bps"] == 10_000

                cq = engine.quote_clearing(
                    edges=[
                        {"debtor": "peer_a", "creditor": "peer_b", "amount": face},
                        {"debtor": "peer_b", "creditor": "peer_c", "amount": face},
                        {"debtor": "peer_c", "creditor": "peer_a", "amount": face},
                    ]
                )
                assert cq["ok"] is True and cq["quote"]["extinguished_nanoerg"] == face * 3

                st = engine.status()
                assert st["ok"] is True
                por = engine.proof_of_reserves()
                assert por["ok"] is True

        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=desk_workers) as pool:
                list(pool.map(_desk_worker, range(desk_workers)))
    finally:
        ledger.close()


# ---------------------------------------------------------------------------
# 8. Live ValunNode HTTP/P2P Replay Storm & Snapshot Determinism
# ---------------------------------------------------------------------------


def test_multithreaded_live_valun_node_http_replay_storm_and_snapshot_determinism(tmp_path: Path) -> None:
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    own_a = KeyPair.from_seed(b"track4-node-own-a")
    bank_a = KeyPair.from_seed(b"track4-node-bank-a")
    own_b = KeyPair.from_seed(b"track4-node-own-b")
    bank_b = KeyPair.from_seed(b"track4-node-bank-b")

    with ValunNode(
        peer_id="track4-alpha",
        db_path=tmp_path / "alpha.sqlite3",
        owner_pubkey=own_a.pubkey,
        bank_keypair=bank_a,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node_a, ValunNode(
        peer_id="track4-beta",
        db_path=tmp_path / "beta.sqlite3",
        owner_pubkey=own_b.pubkey,
        bank_keypair=bank_b,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node_b:
        for node, own in ((node_a, own_a), (node_b, own_b)):
            node.fund_reserve(ERG_ASSET_ID, 20_000_000, ref_id="seed")
            lim = AssetPolicyLimit(
                asset_id=ERG_ASSET_ID,
                max_single_atoms=5_000_000,
                max_outstanding_atoms=20_000_000,
                max_rolling_24h_atoms=20_000_000,
            )
            m = OwnerMandate(
                mandate_seq=1,
                owner_pubkey=own.pubkey,
                bank_pubkey=node.bank_pubkey33,
                asset_limits=(lim,),
                unsecured_incoming_max=1_000_000,
                allowed_ops=tuple(sorted(ALL_KNOWN_OPS)),
            ).sign(own)
            node.install_mandate(m)

        node_a.register_peer(node_b.get_peer_card())
        node_b.register_peer(node_a.get_peer_card())

        # Construct 1 valid signed OFFER envelope (seq=1) from node_a -> node_b
        note_id = blake2b256(b"track4-http-replay-note-1").hex()
        face = 50_000
        maturity_ms = 2_000_000_000_000
        bill_digest = domain_hash_cbor(
            "valun/p2p/bill-offer/1",
            {
                0: note_id,
                1: node_a.bank_pubkey33,
                2: node_b.bank_pubkey33,
                3: bytes.fromhex(ERG_ASSET_ID),
                4: face,
                5: maturity_ms,
                6: "",
                7: face,
                8: 0,
            },
        )
        _, bill_sig = node_a.guard.authorize_and_sign(
            operation="bank_bill:issue",
            object_id=note_id,
            asset_id=ERG_ASSET_ID,
            exposure_atoms=face,
            signing_digest=bill_digest,
        )
        offer_env = node_a.p2p_store.create_next_outbound(
            recipient_pubkey33=node_b.bank_pubkey33,
            verb=EnvelopeVerb.OFFER,
            payload={
                "note_id": note_id,
                "issuer_pubkey33": node_a.bank_pubkey33,
                "holder_pubkey33": node_b.bank_pubkey33,
                "asset_id": bytes.fromhex(ERG_ASSET_ID),
                "face_atoms": face,
                "maturity_ms": maturity_ms,
                "delivery_receipt_id": "",
                "reserve_amount": face,
                "guarantee_amount": 0,
                "blocks_to_clear": 720,
                "bill_digest": bill_digest,
                "issuer_bill_signature65": bill_sig,
            },
            sign_fn=bank_a.sign,
        )

        # 12 concurrent threads simultaneously send the EXACT SAME signed OFFER over live HTTP to node_b
        replay_workers = 12
        b_http = threading.Barrier(replay_workers)

        def _replay_over_http(tid: int) -> tuple[bytes, bytes]:
            b_http.wait()
            ack = DirectPeerTransport.send_envelope(node_b.endpoint_url, offer_env)
            assert ack.verify() is True
            card = DirectPeerTransport.fetch_peer_card(node_b.endpoint_url)
            assert card.verify() is True
            with urllib.request.urlopen(f"{node_b.endpoint_url}/health", timeout=10.0) as resp:
                st = json.loads(resp.read().decode("utf-8"))
                assert st["ok"] is True
            return ack.envelope_id, bytes(ack.payload["response_envelope_cbor"])

        with _tight_gil_switch():
            with ThreadPoolExecutor(max_workers=replay_workers) as pool:
                http_results = list(pool.map(_replay_over_http, range(replay_workers)))

        # Every single concurrent duplicate replay must receive the exact same cached signed ACK & ACCEPT CBOR!
        ack_ids = {aid for aid, _ in http_results}
        resp_cbors = {rc for _, rc in http_results}
        assert len(ack_ids) == 1
        assert len(resp_cbors) == 1

        # Zero double-credit on node_b: exact 1 LIVE note, exact 1 inbound log row, exact +50_000 receivable!
        notes_b = node_b.list_notes(asset_id=ERG_ASSET_ID)
        assert len(notes_b) == 1 and notes_b[0].note_id == note_id and notes_b[0].state == NoteState.LIVE
        assert node_b.p2p_store.inbound_count(node_a.bank_pubkey33) == 1
        assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == face

        # Concurrent export_portable_snapshot calls across 8 threads must produce bit-for-bit identical snapshot_hash!
        b_snap = threading.Barrier(8)

        def _snap_worker(_: int) -> str:
            b_snap.wait()
            snap = node_b.export_portable_snapshot()
            assert snap["integrity_ok"] is True
            return str(snap["snapshot_hash"])

        with ThreadPoolExecutor(max_workers=8) as pool:
            snap_hashes = list(pool.map(_snap_worker, range(8)))
        assert len(set(snap_hashes)) == 1


# ---------------------------------------------------------------------------
# 9. Regression Tests for Track 4 Uncovered Concurrency & Flake Bugs
# ---------------------------------------------------------------------------


def test_reg_t4_node_p2p_concurrent_outbound_and_bidirectional_seq_race(tmp_path: Path) -> None:
    """Regression for T4-NODE-P2P-SEQ-RACE: concurrent unidirectional & simultaneous bidirectional
    outbound P2P calls (`request_discount_quote`, `issue_and_send_bill`, `exchange_hello`) under
    `sys.setswitchinterval(1e-5)` must NEVER reorder monotonic `(seq, prev_hash)` or wedge channels.
    """
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    own_a = KeyPair.from_seed(b"t4-seqrace-own-a")
    bank_a = KeyPair.from_seed(b"t4-seqrace-bank-a")
    own_b = KeyPair.from_seed(b"t4-seqrace-own-b")
    bank_b = KeyPair.from_seed(b"t4-seqrace-bank-b")

    with ValunNode(
        peer_id="t4-seq-a",
        db_path=tmp_path / "seq_a.sqlite3",
        owner_pubkey=own_a.pubkey,
        bank_keypair=bank_a,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node_a, ValunNode(
        peer_id="t4-seq-b",
        db_path=tmp_path / "seq_b.sqlite3",
        owner_pubkey=own_b.pubkey,
        bank_keypair=bank_b,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node_b:
        node_a.register_peer(node_b.get_peer_card())
        node_b.register_peer(node_a.get_peer_card())
        for node, own in ((node_a, own_a), (node_b, own_b)):
            node.fund_reserve(ERG_ASSET_ID, 50_000_000, ref_id="init")
            lim = AssetPolicyLimit(
                asset_id=ERG_ASSET_ID,
                max_single_atoms=5_000_000,
                max_outstanding_atoms=50_000_000,
                max_rolling_24h_atoms=50_000_000,
            )
            m = OwnerMandate(
                mandate_seq=1,
                owner_pubkey=own.pubkey,
                bank_pubkey=node.bank_pubkey33,
                asset_limits=(lim,),
                unsecured_incoming_max=5_000_000,
                allowed_ops=tuple(sorted(ALL_KNOWN_OPS)),
            ).sign(own)
            node.install_mandate(m)

        workers = 8
        iters = 6 if DEEP_MODE else 3
        barrier = threading.Barrier(workers)

        def _bidi_worker(tid: int) -> int:
            barrier.wait()
            src = node_a if tid % 2 == 0 else node_b
            dst = node_b if tid % 2 == 0 else node_a
            completed = 0
            for k in range(iters):
                idx = tid * 1000 + k + 1
                if k % 3 == 0:
                    q = src.request_discount_quote(
                        dst.bank_pubkey33,
                        f"{idx:064x}",
                        reserve_amount=500,
                        guarantee_amount=500,
                        blocks_to_clear=720,
                        issuer_pubkey=src.bank_pubkey33,
                        asset_id=ERG_ASSET_ID,
                        face=1_000,
                    )
                    assert q["bid_bps"] == 10_000
                elif k % 3 == 1:
                    res = src.issue_and_send_bill(
                        dst.bank_pubkey33,
                        ERG_ASSET_ID,
                        face=1_000,
                        maturity_ms=2_000_000_000_000,
                        reserve_amount=1_000,
                    )
                    assert res["accepted"] is True
                else:
                    card = src.exchange_hello(dst.bank_pubkey33)
                    assert card.bank_pubkey33 == dst.bank_pubkey33
                completed += 1
            return completed

        with _tight_gil_switch(1e-5):
            with ThreadPoolExecutor(max_workers=workers) as pool:
                counts = list(pool.map(_bidi_worker, range(workers)))

        assert sum(counts) == workers * iters
        # Verify both directed channels remain 100% healthy after the bidirectional storm
        assert node_a.exchange_hello(node_b.bank_pubkey33).bank_pubkey33 == node_b.bank_pubkey33
        assert node_b.exchange_hello(node_a.bank_pubkey33).bank_pubkey33 == node_a.bank_pubkey33
        assert node_a.ledger.verify_integrity()["ok"] is True
        assert node_b.ledger.verify_integrity()["ok"] is True


def test_reg_t4_node_acceptance_circuit_concurrent_endorse_and_maturity_resolve(tmp_path: Path) -> None:
    """Regression for T4-NODE-HOUSE-CIRCUIT-RACE: concurrent `resolve_endorsed_bill_at_maturity`
    and live inbound HTTP `HOUSE_ENDORSEMENT` requests must serialize cleanly without corrupting
    `AcceptanceCircuit` capital/reserve invariants.
    """
    from valun_core.acceptance_house import AcceptanceCircuit, CircuitPolicy, PROOF_ACCEPTANCE

    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    erg_bytes = bytes.fromhex(ERG_ASSET_ID)
    own_h = KeyPair.from_seed(b"t4-house-own")
    bank_h = KeyPair.from_seed(b"t4-house-bank")
    own_c = KeyPair.from_seed(b"t4-client-own")
    bank_c = KeyPair.from_seed(b"t4-client-bank")
    w1 = KeyPair.from_seed(b"t4-house-w1")

    circuit = AcceptanceCircuit(
        house_id=blake2b256(bank_h.pubkey),
        circuit_id=blake2b256(b"t4-house-circuit"),
        asset_id=erg_bytes,
        initial_capital=500_000,
        policy=CircuitPolicy(
            capital_floor=100_000,
            idle_floor=50_000,
            aggregate_limit=400_000,
            individual_limit=50_000,
            issuer_limit=400_000,
        ),
    )

    with ValunNode(
        peer_id="t4-house",
        db_path=tmp_path / "house.sqlite3",
        owner_pubkey=own_h.pubkey,
        bank_keypair=bank_h,
        host="127.0.0.1",
        port=0,
        acceptance_circuit=circuit,
        house_profile=PROOF_ACCEPTANCE,
        mainnet_client=mn,
    ) as house, ValunNode(
        peer_id="t4-client",
        db_path=tmp_path / "client.sqlite3",
        owner_pubkey=own_c.pubkey,
        bank_keypair=bank_c,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as client:
        for node, own, is_h in ((house, own_h, True), (client, own_c, False)):
            node.fund_reserve(ERG_ASSET_ID, 500_000, ref_id="seed")
            lim = AssetPolicyLimit(
                asset_id=ERG_ASSET_ID,
                max_single_atoms=100_000,
                max_outstanding_atoms=500_000,
                max_rolling_24h_atoms=500_000,
            )
            m = OwnerMandate(
                mandate_seq=1,
                owner_pubkey=own.pubkey,
                bank_pubkey=node.bank_pubkey33,
                asset_limits=(lim,),
                unsecured_incoming_max=100_000,
                allowed_ops=tuple(sorted(ALL_KNOWN_OPS)),
                house_endorse_authorized=is_h,
            ).sign(own)
            node.install_mandate(m)

        house.register_peer(client.get_peer_card())
        client.register_peer(house.get_peer_card())

        # Deliver 1 verified real-bill receipt to the Acceptance House
        rec = DeliveryReceipt(
            facility_id=blake2b256(b"t4-house-fac"),
            tranche=0,
            delivery_class=DeliveryClass.SOFTWARE_PATCH,
            predicate_root=blake2b256(b"p"),
            input_root=blake2b256(b"i"),
            environment_root=blake2b256(b"e"),
            output_root=blake2b256(b"o"),
            execution_trace_root=blake2b256(b"t"),
            evidence_manifest_root=blake2b256(b"m"),
            started_at=100,
            completed_at=200,
            evidence_expiry=9_999,
            contract_nonce=1,
            predecessor_receipt=None,
            verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
            passed=True,
        )
        rid = rec.receipt_id()
        att = WitnessAttestation(w1.pubkey, 205, w1.sign(domain_hash_cbor("valun/attestation/1", [rid, 205])))
        deliv = client.send_delivery_receipt(house.bank_pubkey33, SignedReceiptEnvelope(receipt=rec, attestations=(att,)))
        assert deliv["accepted"] is True

        # Pre-admit 4 bills across distinct correlation groups so maturity resolution and 4 new live HTTP endorsements race
        pre_bills = [blake2b256(f"t4-pre-bill-{i}".encode()) for i in range(4)]
        for idx, bid in enumerate(pre_bills):
            end_res = client.request_house_endorsement(
                house.bank_pubkey33,
                bill_id=bid,
                asset_id=ERG_ASSET_ID,
                face=10_000,
                issuer_pubkey=client.bank_pubkey33,
                initial_payee_pubkey=client.bank_pubkey33,
                delivery_receipt_id=rid,
                current_height=1_000,
                maturity_height=2_000,
                group_mask=1 << idx,
            )
            assert end_res["accepted"] is True

        new_bills = [blake2b256(f"t4-new-bill-{i}".encode()) for i in range(4)]
        barrier = threading.Barrier(8)

        def _race_house(tid: int) -> None:
            barrier.wait()
            if tid < 4:
                r = house.resolve_endorsed_bill_at_maturity(
                    pre_bills[tid],
                    issuer_deposit=10_000,
                    current_height=2_005,
                    bearer_pubkey=client.bank_pubkey33,
                )
                assert r["bearer_payout"] == r["cap"]
            else:
                e = client.request_house_endorsement(
                    house.bank_pubkey33,
                    bill_id=new_bills[tid - 4],
                    asset_id=ERG_ASSET_ID,
                    face=10_000,
                    issuer_pubkey=client.bank_pubkey33,
                    initial_payee_pubkey=client.bank_pubkey33,
                    delivery_receipt_id=rid,
                    current_height=1_000,
                    maturity_height=2_500,
                    group_mask=1 << tid,
                )
                assert e["accepted"] is True

        with _tight_gil_switch(1e-5):
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(_race_house, range(8)))

        circuit.assert_solvency()
        assert len(circuit.active_bills) == 4
        assert house.ledger.verify_integrity()["ok"] is True


def test_reg_t4_work_oracle_stderr_timing_and_scratch_path_determinism() -> None:
    """Regression for T4-WORK-ORACLE-STDERR-FLAKE: Python `unittest` writes `'Ran N tests in 0.001s'`
    to `stderr`, and temp scratch dirs embed `valun_exec_x86_<rand>`. `_normalize_pytest_outcome`
    must normalize timing & scratch paths across BOTH `stdout` and `stderr` without masking real diffs.
    """
    from valun_core.work_oracle import _normalize_pytest_outcome

    h1 = _normalize_pytest_outcome(
        "ok from C:\\Temp\\valun_exec_x86_abc123\\workspace\\calc.py in 0.00s\n",
        ".\n----------------------------------------------------------------------\nRan 1 test in 0.000s\n\nOK\n",
    )
    h2 = _normalize_pytest_outcome(
        "ok from C:\\Temp\\valun_exec_x86_xyz987\\workspace\\calc.py in 0.14s\n",
        ".\n----------------------------------------------------------------------\nRan 1 test in 0.019s\n\nOK\n",
    )
    h_diff = _normalize_pytest_outcome(
        "ok from C:\\Temp\\valun_exec_x86_xyz987\\workspace\\calc.py in 0.14s\n",
        "F\n----------------------------------------------------------------------\nRan 1 test in 0.019s\n\nFAILED\n",
    )
    assert h1 == h2
    assert h1 != h_diff


def test_reg_t4_p2p_http413_oversized_post_burst_no_winsock_rst(tmp_path: Path) -> None:
    """Regression for T4-P2P-HTTP413-WINSOCK-RST: concurrent oversized `POST /valun/p2p/envelope`
    payloads (`> 256 KiB`) must reliably return HTTP `413` without triggering Winsock TCP `RST`
    (`ConnectionAbortedError: [WinError 10053]` / `ConnectionResetError: [WinError 10054]`).
    """
    import http.client
    import urllib.parse
    from valun_core.p2p import CBOR_CONTENT_TYPE, MAX_ENVELOPE_BYTES

    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    own = KeyPair.from_seed(b"t4-413-own")
    bank = KeyPair.from_seed(b"t4-413-bank")

    with ValunNode(
        peer_id="t4-413-node",
        db_path=tmp_path / "node413.sqlite3",
        owner_pubkey=own.pubkey,
        bank_keypair=bank,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node:
        parsed = urllib.parse.urlsplit(node.endpoint_url)
        workers = 8
        rounds = 4 if DEEP_MODE else 2
        barrier = threading.Barrier(workers)

        def _blast_413(tid: int) -> list[int]:
            barrier.wait()
            statuses: list[int] = []
            payload = b"\x00" * (MAX_ENVELOPE_BYTES + 16 + tid * 1024)
            for _ in range(rounds):
                conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10.0)
                try:
                    conn.request(
                        "POST",
                        "/valun/p2p/envelope",
                        body=payload,
                        headers={"Content-Type": CBOR_CONTENT_TYPE, "Connection": "close"},
                    )
                    resp = conn.getresponse()
                    resp.read()
                    statuses.append(resp.status)
                finally:
                    conn.close()
            return statuses

        with _tight_gil_switch(2e-5):
            with ThreadPoolExecutor(max_workers=workers) as pool:
                all_statuses = [s for sub in pool.map(_blast_413, range(workers)) for s in sub]

        assert all_statuses == [413] * (workers * rounds)
