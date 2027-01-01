"""Universal Zero-TX Surety Kernel (`Sidecar Slot 3` + Predicates 1-4 + Z3 Theorem 7)."""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

import pytest

from valun_core import surety_kernel as S
from valun_core import v20_microkernel as v20
from valun_core.ergo_tx import (
    ERGO_MAX_BOX_BYTES,
    sigma_avl_tree,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
    worst_case_covenant_box_bytes,
)

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
DATA = ROOT / "valun_core" / "package_data"
RECEIPT = "WARRANTY_KERNEL_VM_PROOFS.json"

SURETY_P1_P4_SIZES = {
    "v20_microkernel_vault.es": (835, 1342, 1350),
    "v20_mod_predicate_claim.es": (2587, 2796, 3000),
    "pred_agent_mandate_breach.es": (894, 1082, 1200),
    "pred_btc_non_delivery.es": (653, 872, 1000),
    "pred_unpaid_bill.es": (530, 766, 1000),
    "pred_l2_equivocation.es": (890, 1094, 1200),
}
SURETY_P1_P4_V110_HISTORICAL_SIZES = {
    "v20_microkernel_vault.es": (835, 1342),
    "v20_mod_predicate_claim.es": (2477, 2686),
    "pred_agent_mandate_breach.es": (783, 971),
    "pred_btc_non_delivery.es": (653, 872),
    "pred_unpaid_bill.es": (530, 766),
    "pred_l2_equivocation.es": (779, 983),
}


def test_surety_kernel_zero_third_party_deps() -> None:
    stdlib = sys.stdlib_module_names
    local = {p.stem for p in (ROOT / "valun_core").glob("*.py")} | {"valun_core", "enclave"}
    for mod_name in ("v20_microkernel.py", "surety_kernel.py"):
        src = (ROOT / "valun_core" / mod_name).read_text(encoding="utf-8")
        assert "C:\\tmp" not in src
        tree = ast.parse(src, filename=mod_name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib or top in local, (mod_name, top)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib or top in local, (mod_name, top)


def test_slot3_and_predicates_1_to_4_manifest_and_box_bounds() -> None:
    all_meta = v20.load_v20_all_covenant_metadata()
    surety_meta = v20.load_v20_surety_metadata()
    assert set(surety_meta) == set(v20.V20_SURETY_CONTRACTS)

    receipt = json.loads((DATA / RECEIPT).read_bytes())
    assert (CONTRACTS / RECEIPT).read_bytes() == (DATA / RECEIPT).read_bytes()
    assert receipt["jar_sha256"] == S.EXPECTED_JAR_SHA256
    assert "ergo-6.0.8" in receipt["engine"]

    for name, (tree_b, full_b, ceiling_b) in SURETY_P1_P4_SIZES.items():
        assert (CONTRACTS / name).read_bytes() == (DATA / name).read_bytes()
        entry = all_meta[name]
        probe = receipt["contracts"][name]
        hist_tree_b, hist_full_b = SURETY_P1_P4_V110_HISTORICAL_SIZES[name]
        assert entry["ergo_tree_bytes"] == tree_b
        assert probe["ergo_tree_bytes"] == hist_tree_b
        assert probe["full_box_bytes"] == hist_full_b
        assert worst_case_covenant_box_bytes(name, entry["ergo_tree_hex"]) == full_b
        assert full_b <= ceiling_b <= ERGO_MAX_BOX_BYTES
        if tree_b == hist_tree_b:
            assert entry["ergo_tree_blake2b256"] == probe["ergo_tree_blake2b256"]


def test_warranty_kernel_vm_proofs_receipt_integrity() -> None:
    receipt = json.loads((DATA / RECEIPT).read_bytes())
    rows = {r["case"]: r for r in receipt["cases"]}
    assert receipt["cases_total"] == receipt["cases_passed"] == len(rows) == 114
    assert receipt["positive_cases"] == 42
    assert receipt["adversarial_rejections"] == 72
    assert receipt["unsigned_claimant_control"] == {
        "input": 1,
        "unsigned_rejected": True,
        "wrong_signer_rejected": True,
        "honest_control_verified": True,
    }

    pos = [r for r in rows.values() if r["expected"] == "accept"]
    neg = [r for r in rows.values() if r["expected"] == "reject"]
    assert len(pos) == 42 and len(neg) == 72

    for r in pos:
        assert r["passed"] is True
        v = r["verification"]
        assert 0 < v["transaction_bytes"] <= v["max_tx_bytes"]
        assert 0 < v["stateful_cost"] <= v["max_tx_cost"]

    script_false = 0
    avl_parse_errors = 0
    for r in neg:
        assert r["passed"] is True
        sr = r["sigma_result"]
        assert "dataBoxes do not correspond" not in str(sr), r["case"]
        if sr == {"op": -46, "condition": False}:
            script_false += 1
        elif isinstance(sr, dict) and "exception" in sr:
            avl_parse_errors += 1
        else:
            pytest.fail(f"Unexpected negative sigma_result for {r['case']}: {sr}")

    assert script_false == 70 and avl_parse_errors == 2
    assert {
        "slot3.valid_frost_claim",
        "slot3.frost_failover_pair_1_3",
        "slot3.frost_failover_pair_2_3",
        "slot3.hot_key_rotation_resilience",
        "slot3.reject.hybrid_pool_32nd_dust_warrant_lockout",
        "slot3.blind_warrant_role03_spend",
        "slot3.multi_warrant_surge.alice_w1_branch_b",
        "slot3.multi_warrant_surge.reject_early_treasury_sweep",
        "slot3.multi_warrant_surge.bob_w2_branch_c_register",
        "slot3.multi_warrant_surge.reject_bob_replay",
        "slot3.multi_warrant_surge.settle_both_alice_and_bob",
        "slot3.multi_warrant_surge.extreme_surge_senior_clamp_no_deadlock",
        "slot3.option_freeze.hybrid_vault_freeze",
        "slot3.option_freeze.warrant_branch_c_on_frozen_pool",
        "slot3.reject.premature_cold_retire_rugpull",
        "slot3.reject.sybil_merchant_warrant_burn",
        "slot3.reject.vault_live_32_overflow",
        "slot3.reject.partial_drain_griefing",
        "slot3.reject.box_stuffing_r9_mod",
        "slot3.reject.box_stuffing_r9_pool",
        "slot3.reject.epoch_edge_reset_abuse",
        "pred_btc_non_delivery.neg.wrong_relay_nft",
        "pred_btc_non_delivery.neg.settled_v14_debtor_p2pk_spoof",
        "pred_btc_non_delivery.neg.fake_relay_script_spoof",
        "pred_unpaid_bill.neg.double_recovery_unsubtracted_collateral",
        "pred_l2_equivocation.neg.two_honest_sequential_frost_receipts",
        "pred_l2_equivocation.neg.json_quote_injection_in_root",
    } <= set(rows)


def test_frost_quorum_bearer_warrant_and_anti_sybil_binding() -> None:
    vault_nft = bytes.fromhex("31" * 32)
    quorum = S.FrostQuorum.run_dkg(b"unit-test-quorum", vault_nft)
    _, merch_a = S.keypair_from_seed(b"merchant-honest")
    _, merch_sybil = S.keypair_from_seed(b"merchant-sybil")
    _, agent_pk = S.keypair_from_seed(b"agent-01")
    subject = agent_pk + b"\x42" * 16 + (10 * 10**9).to_bytes(8, "big")
    pred_hash = bytes.fromhex(v20.load_v20_surety_metadata()["pred_agent_mandate_breach.es"]["ergo_tree_blake2b256"])

    wid_a = S.compute_warrant_id(vault_nft, merch_a, subject)
    wid_sybil = S.compute_warrant_id(vault_nft, merch_sybil, subject)
    assert wid_a != wid_sybil

    for pair in ((1, 2), (1, 3), (2, 3)):
        w = S.ValunBearerWarrant.issue(
            quorum,
            vault_nft_id=vault_nft,
            warrant_id=wid_a,
            claimant_pk=merch_a,
            payout_cap=25 * 10**9,
            expiry_height=1_945_000,
            predicate_hash=pred_hash,
            pair=pair,
        )
        assert len(w.to_extension_bytes()) == 178
        hdr = w.to_http_header()
        assert len(hdr) == 280
        decoded = S.ValunBearerWarrant.from_http_header(hdr)
        assert decoded == w
        assert decoded.verify_offchain(
            quorum.group_pk,
            current_height=1_944_000,
            expected_subject=subject,
            vault_maturity=1_944_000,
        )
        # Expiry >= maturity + 2160 or past height must fail closed.
        assert not decoded.verify_offchain(quorum.group_pk, current_height=1_945_001, expected_subject=subject)
        assert not decoded.verify_offchain(
            quorum.group_pk,
            current_height=1_944_000,
            expected_subject=subject,
            vault_maturity=1_945_000 - 2160,
        )
        # Subject mismatch fails closed.
        assert not decoded.verify_offchain(quorum.group_pk, current_height=1_944_000, expected_subject=subject[:-1] + b"\xff")


def test_scorex_avl_insert_and_surety_series_genesis_validator() -> None:
    prover = S.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
    d0 = prover.digest()
    k1 = S.blake2b256(b"warrant-1")
    prover.insert(k1, b"\x01")
    proof = prover.generate_proof()
    assert len(proof) > 0 and prover.digest() != d0
    assert prover.lookup(k1) == b"\x01"

    meta = v20.load_v20_all_covenant_metadata()
    pins = tuple(
        bytes.fromhex(meta[n]["ergo_tree_blake2b256"])
        for n in (
            "v20_mod_underwrite_quota.es",
            "v20_mod_freeze_option.es",
            "v20_pair_clear.es",
            "v20_mod_predicate_claim.es",
            "v20_credit_tier_verifier.es",
        )
    )
    bill_h = bytes.fromhex(meta["v20_dark_bill.es"]["ergo_tree_blake2b256"])
    pool_h = bytes.fromhex(meta["v20_prorata_liquidation_pool.es"]["ergo_tree_blake2b256"])

    _, cold = S.keypair_from_seed(b"gen-cold")
    _, hot = S.keypair_from_seed(b"gen-hot")
    _, treas = S.keypair_from_seed(b"gen-treas")
    nft_hex = "31" * 32
    auth_hex = "32" * 32
    quorum = S.FrostQuorum.run_dkg(b"gen-quorum", bytes.fromhex(nft_hex))
    r0 = 73
    r6_pt = S.encode_point(S.point_mul(r0, S.G))

    vault_box = {
        "value": 500 * 10**9 + 2 * v20.V20_PAD,
        "assets": [{"tokenId": nft_hex, "amount": 1}, {"tokenId": auth_hex, "amount": 33}],
        "additionalRegisters": {
            "R4": sigma_coll_group_element([cold, hot, treas]),
            "R5": sigma_coll_long([2 * v20.V20_PAD, 1_944_000, 0, 0, 0, 0]),
            "R6": sigma_group_element(r6_pt),
            "R7": sigma_coll_byte(b"".join(pins)),
            "R8": sigma_coll_byte(bill_h),
            "R9": sigma_coll_byte(pool_h),
        },
    }
    slot3_box = {
        "value": 2 * v20.V20_PAD,
        "assets": [{"tokenId": auth_hex, "amount": 1}],
        "additionalRegisters": {
            "R4": sigma_coll_byte(bytes.fromhex(nft_hex)),
            "R5": sigma_avl_tree(d0, tree_flags=0x01, key_length=32, value_length_opt=1),
            "R6": sigma_coll_long([0, 0, 50 * 10**9]),
            "R7": sigma_group_element(quorum.group_pk),
        },
    }
    supplies = {nft_hex: 1, auth_hex: 34}

    res = v20.validate_surety_series_genesis(
        vault_box,
        slot3_box,
        minted_token_supplies=supplies,
        expected_quorum_pk=quorum.group_pk,
        expected_module_hashes=pins,
        expected_bill_hash=bill_h,
        expected_pool_hash=pool_h,
        genesis_blinding=r0,
        pure_surety=True,
    )
    assert res["ok"] is True and res["pure_surety"] is True and res["total_bill_auth_supply"] == 34

    # EIP-4 over-minting (>34 BILL_AUTH) fails closed.
    with pytest.raises(ValueError, match="34 BILL_AUTH"):
        v20.validate_surety_series_genesis(
            vault_box,
            slot3_box,
            minted_token_supplies={nft_hex: 1, auth_hex: 35},
            expected_quorum_pk=quorum.group_pk,
            pure_surety=True,
        )

    # Non-insert-only AVL flags (0x07) fails closed.
    bad_slot3 = {
        **slot3_box,
        "additionalRegisters": {
            **slot3_box["additionalRegisters"],
            "R5": sigma_avl_tree(d0, tree_flags=0x07, key_length=32, value_length_opt=1),
        },
    }
    with pytest.raises(ValueError, match="treeFlags"):
        v20.validate_surety_series_genesis(
            vault_box,
            bad_slot3,
            minted_token_supplies=supplies,
            expected_quorum_pk=quorum.group_pk,
            pure_surety=True,
        )


def test_t7_z3_all_35_unsat() -> None:
    python = [sys.executable] if find_spec("z3") else ["uv", "run", "--no-project", "--with", "z3-solver", "python"]
    script = """
from formal.z3.theorem7_predicate_warranty import run_theorem
rep = run_theorem()
assert rep.theorem_id == "T7"
assert len(rep.checks) == 35
assert rep.unsat_count == 35 and rep.sat_count == 0
assert rep.overall_verdict == "UNSAT (PROVEN)"
names = {c.check_id for c in rep.checks}
assert {
    "T7.warrant_replay.surge_freeze_preserves_sidecar_singleton",
    "T7.selgin_prorata_floor.multi_warrant_surge_conservation_and_no_deadlock",
    "T7.selgin_prorata_floor.multi_warrant_second_claimant_nonzero_recovery",
    "T7.selgin_prorata_floor.warrant_aware_forbids_early_treasury_sweep",
    "T7.selgin_prorata_floor.hybrid_pool_reserves_senior_dark_bill_slots",
    "T7.selgin_prorata_floor.option_freeze_preserves_slot3_and_warrant_window",
} <= names
"""
    subprocess.run([*python, "-B", "-c", script], cwd=ROOT, timeout=120, check=True)
