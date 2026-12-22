"""Verify Ergo 6.0.8 compiled ErgoScript covenant manifest integrity and size bounds (ADR-001 §5)."""

from __future__ import annotations

import hashlib
import json
import pathlib

from valun_core.ergo_tx import ERGO_MAX_BOX_BYTES, worst_case_covenant_box_bytes

CONTRACTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"

EXPECTED_CONTRACTS = (
    "v03c_prepaid_channel.es",
    "v03r_anti_omission_reserve.es",
    "v09_acceptance_vault.es",
    "v12_autonomous_bank_vault.es",
    "v12_discount_claim.es",
    "v13_clearing_syndicate_pool.es",
    "v13_work_escrow_bill.es",
    "v14_bitcoin_header_relay.es",
    "v14_btc_settled_real_bill.es",
    "v14b_relay_tip_bounty.es",
    "v15_zk_dark_pool_bill.es",
    "v15_zk_solvency_vault.es",
    "v16_dark_pool_clearing_bank.es",
    "v17_batchable_dark_pool_bill.es",
    "v17_btc_spv_batch_dark_bank.es",
    "v18_constant_shape_zeroleak_v2.es",
    "v18_zk_cycle_netting.es",
    "v19_demo1_backed_redemption.es",
    "v19_demo3_customer_order.es",
    "v19_demo3_house_guarantee.es",
    "v20_microkernel_vault.es",
    "v20_prorata_liquidation_pool.es",
    "v20_mod_underwrite_quota.es",
    "v20_mod_freeze_option.es",
    "v20_mod_predicate_claim.es",
    "v20_credit_tier_verifier.es",
    "v20_dark_bill.es",
    "v20_pair_clear.es",
    "v100_adaptor_lock.es",
    "pred_agent_mandate_breach.es",
    "pred_btc_non_delivery.es",
    "pred_unpaid_bill.es",
    "pred_l2_equivocation.es",
    "pred_zktls_attested_breach.es",
    "pred_btc_l2_equivocation.es",
)


def test_compiled_ergo6_manifest_matches_all_sources_and_size_bounds() -> None:
    assert MANIFEST_PATH.exists(), "contracts/COMPILED_MANIFEST.json missing"
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert "6.0.8" in manifest["compiler"]
    assert manifest["network"] == "mainnet"
    contracts = manifest["contracts"]
    assert len(contracts) == 35

    for name in EXPECTED_CONTRACTS:
        assert name in contracts, f"missing {name} in compiled manifest"
        entry = contracts[name]
        src_path = CONTRACTS_DIR / name
        src_bytes = src_path.read_bytes()
        assert hashlib.sha256(src_bytes).hexdigest() == entry["source_sha256"]
        tree_bytes = bytes.fromhex(entry["ergo_tree_hex"])
        assert len(tree_bytes) == entry["ergo_tree_bytes"]
        assert 0 < len(tree_bytes) <= ERGO_MAX_BOX_BYTES, f"{name} ErgoTree exceeds MaxPropositionBytes (4096 B)"
        assert hashlib.blake2b(tree_bytes, digest_size=32).hexdigest() == entry["ergo_tree_blake2b256"]
        assert entry["p2s_address"]
        # RC3 MaxBoxSize consensus gate: FULL serialized ErgoBox with worst-case registers/tokens <= 4,096 B!
        box_bytes = worst_case_covenant_box_bytes(name, entry["ergo_tree_hex"])
        assert box_bytes <= ERGO_MAX_BOX_BYTES, (
            f"{name} worst-case serialized ErgoBox ({box_bytes} B) exceeds Ergo MaxBoxSize ({ERGO_MAX_BOX_BYTES} B)"
        )

    # V03R K=16 anti-omission reserve must stay strictly under Smax = 3,072 bytes
    v03r = contracts["v03r_anti_omission_reserve.es"]
    assert v03r["ergo_tree_bytes"] <= 1200
    assert v03r["v03r_under_3072b_limit"] is True
    assert v03r["v03r_worst_case_k16_box_bytes"] <= 3072
    assert v03r["v03r_headroom_bytes"] > 1000

    # Structural verification that V03R short-circuits tracker dataInputs at HEIGHT >= M + 2160
    v03r_src = (CONTRACTS_DIR / "v03r_anti_omission_reserve.es").read_text(encoding="utf-8")
    assert "HEIGHT >= maturityHeight + 2160" in v03r_src
    assert "if (directWindowOpen)" in v03r_src
    assert "CONTEXT.dataInputs(0)" in v03r_src
    assert v03r_src.index("if (directWindowOpen)") < v03r_src.index("CONTEXT.dataInputs(0)")

    # Structural verification that V03C blocks stale-voucher griefing with proveDlog(payee)
    v03c_src = (CONTRACTS_DIR / "v03c_prepaid_channel.es").read_text(encoding="utf-8")
    assert "Coll(4.toByte) ++ SELF.id" in v03c_src
    assert "&& proveDlog(payee)" in v03c_src


def test_ergo6_full_chain_consensus_proofs_receipt() -> None:
    chain_path = CONTRACTS_DIR / "ERGO6_CHAIN_PROOFS.json"
    assert chain_path.exists(), "contracts/ERGO6_CHAIN_PROOFS.json missing"
    data = json.loads(chain_path.read_text(encoding="utf-8"))
    assert data["schema"] == "valun-ergo6-chain-proofs/1"
    assert data["evidence_honesty"]["is_mainnet"] is False
    assert data["evidence_honesty"]["mainnet_funds_spent_nanoerg"] == 0
    assert data["summary"]["all_invariants_passed"] is True
    assert data["summary"]["confirmed_protocol_transactions"] == 16
    assert data["summary"]["negative_attacks_rejected"] == 5

    # Verify compiled contracts in chain proof match COMPILED_MANIFEST.json byte sizes
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert data["compiled_contracts"]["v03c_prepaid_channel"]["ergo_tree_bytes"] == 310
    assert data["compiled_contracts"]["v03r_anti_omission_reserve"]["ergo_tree_bytes"] == 869
    assert (
        data["compiled_contracts"]["v03r_anti_omission_reserve"]["ergo_tree_bytes"]
        == manifest["contracts"]["v03r_anti_omission_reserve.es"]["ergo_tree_bytes"]
    )

    # Verify key on-chain economic invariants & real Sigma spending proofs (>= 56B)
    p = data["proofs"]
    assert p["v03r_anti_omission_shared_reserve"]["coop_clear_reserve_erg_delta"] == 0
    assert p["v03r_anti_omission_shared_reserve"]["omitted_direct_exit_data_inputs"] == 0
    assert p["v03r_3reserve_atomic_multilateral_cycle"]["reserves_cleared"] == 3
    assert p["v03r_3reserve_atomic_multilateral_cycle"]["total_reserve_erg_moved_nanoerg"] == 0
    assert p["v19_demo3_zero_capital_4signer"]["borrower_d_opening_nanoerg"] == 0
    assert p["v19_demo3_zero_capital_4signer"]["borrower_d_closing_nanoerg"] == 70_000_000
    assert p["v19_demo3_zero_capital_4signer"]["borrower_d_inputs_used"] == 0

    demo3_proofs = p["v19_demo3_zero_capital_4signer"]["atomic_4signer_settlement_tx"]["spending_proofs"]
    assert [sp["proof_bytes_len"] for sp in demo3_proofs] == [88, 88, 56]
    assert all(neg["rejected"] is True for neg in data["negative_consensus_rejections"])

    # Ensure package_data copy matches contracts/ERGO6_CHAIN_PROOFS.json byte-for-byte
    pkg_copy = CONTRACTS_DIR.parent / "valun_core" / "package_data" / "ERGO6_CHAIN_PROOFS.json"
    assert pkg_copy.read_bytes() == chain_path.read_bytes()


def test_celaut_711_r5_sigmaprop_benchmark_receipt() -> None:
    bench_path = CONTRACTS_DIR.parent / "integrations" / "celaut" / "CELAUT_711_R5_SIGMAPROP_BENCHMARK.json"
    assert bench_path.exists()
    b = json.loads(bench_path.read_text(encoding="utf-8"))
    assert b["p2pk_1of1"]["coop_cost"] == 32 and b["p2pk_1of1"]["claim_cost"] == 361
    assert b["multisig_2of2_CAND"]["coop_cost"] == 32 and b["multisig_2of2_CAND"]["claim_cost"] == 362
    assert b["threshold_2of3_CTHRESHOLD"]["coop_cost"] == 32 and b["threshold_2of3_CTHRESHOLD"]["claim_cost"] == 363
    assert b["context_reading_script_in_R5"]["rejected_at_deserialization"] is True
    assert b["unread_32b_deposit_token_register"]["cost_delta"] == 0
    assert b["unread_32b_deposit_token_register"]["min_box_value_delta_at_360_nanoerg_per_byte"] == 12240


def test_public_ergo_testnet_live_proofs_receipt() -> None:
    tn_path = CONTRACTS_DIR / "ERGO_TESTNET_LIVE_PROOFS.json"
    assert tn_path.exists(), "contracts/ERGO_TESTNET_LIVE_PROOFS.json missing"
    data = json.loads(tn_path.read_text(encoding="utf-8"))
    assert data["evidence_honesty"]["is_mainnet"] is False
    assert data["evidence_honesty"]["is_public_testnet"] is True
    assert data["evidence_honesty"]["mainnet_funds_spent_nanoerg"] == 0
    assert data["independent_public_peer_verification"]["all_match"] is True
    assert data["independent_public_peer_verification"]["transactions_independently_confirmed"] == 16
    assert data["summary"]["confirmed_protocol_transactions"] == 16
    assert data["summary"]["negative_attacks_rejected"] == 5
    p = data["proofs"]
    assert p["v03r_anti_omission_shared_reserve"]["coop_clear_reserve_erg_delta"] == 0
    assert p["v03r_anti_omission_shared_reserve"]["omitted_direct_exit_data_inputs"] == 0
    assert p["v03r_3reserve_atomic_multilateral_cycle"]["total_reserve_erg_moved_nanoerg"] == 0
    assert p["v19_demo3_zero_capital_4signer"]["borrower_d_opening_nanoerg"] == 0
    assert p["v19_demo3_zero_capital_4signer"]["borrower_d_closing_nanoerg"] == 70_000_000
    assert p["v19_demo3_zero_capital_4signer"]["borrower_d_inputs_used"] == 0
    pkg_copy = CONTRACTS_DIR.parent / "valun_core" / "package_data" / "ERGO_TESTNET_LIVE_PROOFS.json"
    assert pkg_copy.read_bytes() == tn_path.read_bytes()
