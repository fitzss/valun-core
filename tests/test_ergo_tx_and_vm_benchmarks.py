"""Verify Ergo Sigma-constant serialization, exact boxId math, and Ergo 6.0.8 VM execution benchmarks."""

from __future__ import annotations

import json
import pathlib

from valun_core.avl import SCOREX_EMPTY_DIGEST_HEX
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ASSET_REF_ERG,
    build_v03r_descriptor,
    build_v19_demo2_avl_anchor_output,
    build_v19_demo3_atomic_settlement_outputs,
    compute_ergo_box_id,
    p2pk_ergo_tree_hex,
    pack_v03r_roster,
    sigma_avl_tree,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    sigma_long,
    vlq_encode,
    zigzag_encode,
)
from valun_core.schnorr import KeyPair

BENCHMARKS_PATH = pathlib.Path(__file__).resolve().parent.parent / "contracts" / "VM_EXECUTION_BENCHMARKS.json"
BASIS_CMP_PATH = pathlib.Path(__file__).resolve().parent.parent / "contracts" / "BASIS_VS_V03R_VM_PROOF.json"


def test_sigma_constant_and_ergo_tx_builders() -> None:
    assert zigzag_encode(0) == 0
    assert zigzag_encode(-1) == 1
    assert zigzag_encode(1) == 2
    assert vlq_encode(0) == b"\x00"
    assert vlq_encode(128) == b"\x80\x01"
    assert sigma_byte(1) == "0201"
    assert sigma_int(0) == "0400"
    assert sigma_long(1) == "0502"
    assert sigma_coll_byte(b"\xaa\xbb") == "0e02aabb"
    assert sigma_coll_int([1, 2]) == "10020204"
    assert sigma_coll_long([0, 1]) == "11020002"
    assert sigma_avl_tree(bytes.fromhex(SCOREX_EMPTY_DIGEST_HEX)).startswith("64" + SCOREX_EMPTY_DIGEST_HEX)

    kp = KeyPair.from_seed(b"ergo-tx-test")
    assert sigma_group_element(kp.pubkey) == "07" + kp.pubkey.hex()
    p2pk = p2pk_ergo_tree_hex(kp.pubkey)
    assert len(bytes.fromhex(p2pk)) == 36 and p2pk.startswith("0008cd")

    # V03R 16-slot roster packing & 99-byte descriptor
    roster = pack_v03r_roster([(KeyPair.from_seed(f"c{i}".encode()).pubkey, 1000 * (i + 1)) for i in range(16)])
    assert len(roster) == 16 * 41 == 656
    desc = build_v03r_descriptor(ASSET_REF_ERG, b"\x02" + blake2b256(b"trk"), blake2b256(b"cohort"))
    assert len(desc) == 99 and desc[0] == 0x03

    # Exact Ergo box ID is deterministic and changes on 1-byte mutation
    b1 = compute_ergo_box_id(value=1_000_000, ergo_tree_hex=p2pk, creation_height=1_500_000)
    b2 = compute_ergo_box_id(value=1_000_001, ergo_tree_hex=p2pk, creation_height=1_500_000)
    assert len(b1) == 32 and b1 != b2

    # V19 Demo 2 0.001 ERG AVL+ anchor output
    anchor_out = build_v19_demo2_avl_anchor_output(
        anchor_pubkey33=kp.pubkey,
        avl_digest33=bytes.fromhex(SCOREX_EMPTY_DIGEST_HEX),
        unsigned_round_hash32=blake2b256(b"round"),
        evidence_manifest_hash32=blake2b256(b"manifest"),
        epoch=1,
        prev_anchor_id32=b"\x00" * 32,
    )
    assert anchor_out["value"] == 1_000_000
    assert set(anchor_out["additionalRegisters"].keys()) == {"R4", "R5", "R6", "R7", "R8", "R9"}

    # V19 Demo 3 atomic 4-signer outputs conserve 16q + 8q + f == 8q + 9q + 7q + f
    q = 100_000_000
    outs = build_v19_demo3_atomic_settlement_outputs(
        supplier_pubkey33=KeyPair.from_seed(b"sup").pubkey,
        house_pubkey33=KeyPair.from_seed(b"house").pubkey,
        borrower_pubkey33=KeyPair.from_seed(b"bor").pubkey,
        q_nanoerg=q,
        delivery_commitment32=blake2b256(b"deliv"),
        creation_height=1_500_100,
    )
    assert [o["value"] for o in outs] == [8 * q, 9 * q, 7 * q, 1_000_000]
    assert sum(o["value"] for o in outs) == 24 * q + 1_000_000


def test_ergo6_vm_execution_benchmarks_all_14_passed() -> None:
    assert BENCHMARKS_PATH.exists(), "contracts/VM_EXECUTION_BENCHMARKS.json missing"
    data = json.loads(BENCHMARKS_PATH.read_text(encoding="utf-8"))
    assert "6.0.8" in data["vm"]
    assert data["cases_total"] == 14
    assert data["cases_passed"] == 14
    by_name = {b["case"]: b for b in data["benchmarks"]}
    assert all(b["passed"] is True for b in data["benchmarks"])
    # Verify V03R K=16 anti-omission tracker-free claim, real Scorex AVL fast path, and 3-input clearing costs
    assert by_name["v03r_k16_anti_omission_direct_claim_no_tracker"]["cost"] <= 30_000
    assert by_name["v03r_fast_path_real_scorex_avl_proof"]["cost"] <= 50_000
    assert by_name["v03r_3_input_atomic_multilateral_clearing_tx"]["cost"] <= 50_000
    assert by_name["v03r_clear_long_overflow_attack_rejected"]["passed"] is True
    assert by_name["v03r_atomic_cooperative_clear_zero_erg_moved"]["cost"] <= 25_000
    assert by_name["v03c_valid_voucher_claim"]["cost"] <= 25_000


def test_basis_vs_v03r_side_by_side_vm_proof() -> None:
    assert BASIS_CMP_PATH.exists(), "contracts/BASIS_VS_V03R_VM_PROOF.json missing"
    data = json.loads(BASIS_CMP_PATH.read_text(encoding="utf-8"))
    assert data["upstream_basis_es_bytes"] == 764
    assert data["valun_v03r_es_bytes"] == 869
    assert data["size_delta_bytes"] == 105
    cmp = data["comparisons"]
    assert cmp["upstream_basis_omitted_key_after_2160_blocks"]["creditor_trapped"] is True
    assert cmp["upstream_basis_vanished_tracker_after_2160_blocks"]["creditor_trapped"] is True
    assert "Index 0 out of bounds" in cmp["upstream_basis_vanished_tracker_after_2160_blocks"]["vm_detail"]
    assert cmp["valun_v03r_k16_direct_exit_zero_tracker_boxes"]["creditor_redeemed_freely"] is True
    assert cmp["valun_v03r_k16_direct_exit_zero_tracker_boxes"]["cost"] == 712
    assert cmp["valun_v03r_atomic_cooperative_clear_zero_erg_moved"]["clearing_supported_onchain"] is True
    assert cmp["valun_v03r_atomic_cooperative_clear_zero_erg_moved"]["cost"] == 332

