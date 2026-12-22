"""V20 Zero-Knowledge Blind Credit Bureau (`Sidecar Slot 4`, `R7[128..160]`, `18/18` VM Proofs & Z3 Theorem 8)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

import pytest

from valun_core import surety_kernel as S
from valun_core import v20_microkernel as v20
from valun_core import zk_credit_bureau as zk
from valun_core.ergo_tx import (
    ERGO_MAX_BOX_BYTES,
    sigma_avl_tree,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    worst_case_covenant_box_bytes,
)

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
DATA = ROOT / "valun_core" / "package_data"
RECEIPT = "V20_CREDIT_BUREAU_VM_PROOFS.json"


def test_zk_credit_bureau_zero_third_party_deps_and_no_tmp_paths() -> None:
    stdlib = sys.stdlib_module_names
    local = {p.stem for p in (ROOT / "valun_core").glob("*.py")} | {"valun_core", "enclave"}
    src = (ROOT / "valun_core" / "zk_credit_bureau.py").read_text(encoding="utf-8")
    assert "C:\\tmp" not in src
    tree = ast.parse(src, filename="zk_credit_bureau.py")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib or top in local, top
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib or top in local, top


def test_frost_2of3_blind_issuance_unlinkability_and_slash_revocation() -> None:
    bureau = zk.FrostCreditBureau.setup_2of3(b"valun-test-credit-bureau-seed")
    registry = zk.SlashRevocationRegistry()

    # 1-of-3 sub-threshold signing must fail closed; all three 2-of-3 quorums succeed.
    with pytest.raises(zk.CreditCryptoError, match="Sub-threshold"):
        bureau.sign_2of3(b"sub-threshold", (1,))
    for quorum in ((1, 2), (1, 3), (2, 3)):
        sig = bureau.sign_2of3(b"quorum-check", quorum, aux_rand=zk.blake2b256(b"q"))
        assert zk.verify_frost_schnorr(bureau.group_pubkey_bytes, b"quorum-check", sig)

    expiry_h = 2_100_000
    firms_sk = [
        zk.hedged_nonce_scalar(b"test-firm", i.to_bytes(4, "big"), aux_rand=zk.blake2b256(f"tf{i}".encode()))
        for i in range(4)
    ]
    firms_pk_rep = [zk.encode_point(zk.point_mul(sk, zk.G)) for sk in firms_sk]
    reqs = [
        bureau.create_blind_request(
            firms_sk[i],
            tier_bucket=1,
            clean_settlement_count=12 + i * 5,
            default_epoch_bitmap=0,
            expiry_height=expiry_h,
            aux_rand=zk.blake2b256(f"treq{i}".encode()),
        )
        for i in range(4)
    ]
    creds, cohort = bureau.issue_blind_batch_cohort(
        reqs, signer_ids=(2, 3), aux_rand=zk.blake2b256(b"tcoh")
    )
    assert len(creds[0].to_bytes()) == 149
    assert zk.verify_epoch_cohort(bureau.group_pubkey_bytes, cohort)

    # Set up L1-gated slash escrow key
    y_slash_sk = zk.hedged_nonce_scalar(b"test-slash", b"y", aux_rand=zk.blake2b256(b"ys"))
    y_slash_pk = zk.encode_point(zk.point_mul(y_slash_sk, zk.G))

    # Offline multi-show rerandomization across rival Bank A and Bank B
    pres_a = zk.present_credit_credential(
        creds[0],
        firms_sk[0],
        cohort,
        registry,
        verifier_context=b"BankA/v20/slot4",
        current_height=2_050_000,
        required_max_tier=1,
        min_clean_cycles=12,
        y_slash_pubkey33=y_slash_pk,
    )
    pres_b = zk.present_credit_credential(
        creds[0],
        firms_sk[0],
        cohort,
        registry,
        verifier_context=b"BankB/v20/slot4",
        current_height=2_050_000,
        required_max_tier=1,
        min_clean_cycles=12,
    )
    assert len(pres_b.to_compact_bytes()) == 822
    assert firms_pk_rep[0] not in pres_b.to_compact_bytes()

    assert zk.verify_credit_presentation(
        pres_a,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankA/v20/slot4",
        current_height=2_050_000,
        required_max_tier=1,
        required_min_clean_cycles=12,
        y_slash_pubkey33=y_slash_pk,
    )
    assert zk.verify_credit_presentation(
        pres_b,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankB/v20/slot4",
        current_height=2_050_000,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )

    # Zero shared static points between Bank A and Bank B presentations
    pts_a = {
        pres_a.c_cred_bytes, pres_a.c_count_bytes, pres_a.c_bmp_bytes, pres_a.d_prime_bytes,
        pres_a.u_bytes, pres_a.v_bytes, pres_a.e_bytes, pres_a.delta_bytes,
        pres_a.j_ctx_bytes, pres_a.w_ctx_bytes,
    }
    pts_b = {
        pres_b.c_cred_bytes, pres_b.c_count_bytes, pres_b.c_bmp_bytes, pres_b.d_prime_bytes,
        pres_b.u_bytes, pres_b.v_bytes, pres_b.e_bytes, pres_b.delta_bytes,
        pres_b.j_ctx_bytes, pres_b.w_ctx_bytes,
    }
    assert len(pts_a & pts_b) == 0

    # Non-transferability: wrong sk_rep must fail closed
    with pytest.raises(zk.CreditCryptoError):
        zk.present_credit_credential(
            creds[0],
            firms_sk[1],
            cohort,
            registry,
            verifier_context=b"BankB/v20/slot4",
            current_height=2_050_000,
        )

    # Expired credential fails closed
    assert not zk.verify_credit_presentation(
        pres_b,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankB/v20/slot4",
        current_height=expiry_h + 1,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )

    # L1 slash escrow decryption + AVL+ revocation invalidates Firm 0 across all banks while peer 1 passes
    assert pres_a.slash_escrow is not None
    q0 = zk.decrypt_slash_escrow_on_l1_default(pres_a.slash_escrow, y_slash_sk)
    assert q0 == zk.compute_revocation_point(firms_sk[0])
    tag0 = registry.register_l1_slash(q0, slash_height=2_060_000)
    assert len(tag0) == 32

    assert not zk.verify_credit_presentation(
        pres_b,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankB/v20/slot4",
        current_height=2_060_001,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )
    with pytest.raises(zk.CreditCryptoError, match="SLASHED_CREDENTIAL_REVOKED"):
        zk.present_credit_credential(
            creds[0],
            firms_sk[0],
            cohort,
            registry,
            verifier_context=b"BankC/v20/slot4",
            current_height=2_060_002,
        )

    # Honest peer Firm 1 continues passing against updated slash tree
    peer1 = zk.present_credit_credential(
        creds[1],
        firms_sk[1],
        cohort,
        registry,
        verifier_context=b"BankC/v20/slot4",
        current_height=2_060_002,
        required_max_tier=1,
        min_clean_cycles=12,
    )
    assert zk.verify_credit_presentation(
        peer1,
        bureau.group_pubkey_bytes,
        cohort,
        registry,
        expected_verifier_context=b"BankC/v20/slot4",
        current_height=2_060_002,
        required_max_tier=1,
        required_min_clean_cycles=12,
    )


def test_credit_bureau_vm_proofs_receipt_and_box_bounds() -> None:
    assert (CONTRACTS / RECEIPT).read_bytes() == (DATA / RECEIPT).read_bytes()
    assert (CONTRACTS / v20.V20_CREDIT_SLOT4_CONTRACT).read_bytes() == (
        DATA / v20.V20_CREDIT_SLOT4_CONTRACT
    ).read_bytes()

    all_meta = v20.load_v20_all_covenant_metadata()
    assert v20.V20_CREDIT_SLOT4_CONTRACT in all_meta
    slot4_entry = all_meta[v20.V20_CREDIT_SLOT4_CONTRACT]

    receipt = json.loads((DATA / RECEIPT).read_bytes())
    assert receipt["jar_sha256"] == S.EXPECTED_JAR_SHA256
    assert "ergo-6.0.8" in receipt["engine"]
    assert receipt["contract_file"] == v20.V20_CREDIT_SLOT4_CONTRACT
    assert receipt["ergo_tree_bytes"] == slot4_entry["ergo_tree_bytes"] == 818
    assert receipt["ergo_tree_blake2b256"] == slot4_entry["ergo_tree_blake2b256"]
    assert receipt["source_sha256"] == slot4_entry["source_sha256"]
    assert receipt["live_full_ergo_box_bytes"] == 968
    assert receipt["worst_case_full_ergo_box_bytes"] == worst_case_covenant_box_bytes(
        v20.V20_CREDIT_SLOT4_CONTRACT, slot4_entry["ergo_tree_hex"]
    ) == 990
    assert receipt["under_1000b_full_box_limit"] is True
    assert receipt["worst_case_full_ergo_box_bytes"] <= 1000 <= ERGO_MAX_BOX_BYTES
    assert receipt["size_probe"]["result"]["value"] == {"op": -45, "condition": True}

    rows = {r["case"]: r for r in receipt["cases"]}
    assert receipt["cases_total"] == receipt["cases_passed"] == len(rows) == 19
    assert receipt["positive_cases"] == 5
    assert receipt["adversarial_rejections"] == 14

    pos = [r for r in rows.values() if r["expected"] == "accept"]
    neg = [r for r in rows.values() if r["expected"] == "reject"]
    assert len(pos) == 5 and len(neg) == 14
    vault_sigma = rows["pos_action0_v20_sidecar_slot4_cospend"]["vault_slot4_dispatch_sigma"]
    assert isinstance(vault_sigma, dict) and vault_sigma.get("op") in (-105, 151)
    assert len(vault_sigma.get("args", [])) == 2
    assert rows["adv_wrong_v20_sidecar_slot4_digest_pin_rejected"]["vault_rejected_false"] is True
    assert rows["adv_wb_crit01_unprivileged_500erg_vault_drain_rejected"]["vault_drain_rejected"] is True
    assert rows["adv_wb_crit01_unprivileged_500erg_vault_drain_rejected"]["slot4_dummy_act1_rejected"] is True
    assert rows["adv_wb_crit01_unprivileged_500erg_vault_drain_rejected"]["vault_1nanoerg_shave_rejected"] is True
    assert rows["adv_wb_crit02_zero_secret_p1_tier1_forgery_post_slash_rejected"]["zero_secret_p1_forgery_rejected"] is True
    assert rows["adv_wb_crit02_zero_secret_p1_tier1_forgery_post_slash_rejected"]["forced_p3_delta_mismatch_rejected"] is True
    assert rows["adv_wb_med01_avl_keylength1_and_r7_box_stuffing_rejected"]["act0_keylength1_rejected"] is True
    assert rows["adv_wb_med01_avl_keylength1_and_r7_box_stuffing_rejected"]["act1_keylength1_rejected"] is True
    assert rows["adv_wb_med01_avl_keylength1_and_r7_box_stuffing_rejected"]["r7_2800b_stuffing_rejected"] is True
    assert rows["adv_wb_med01_avl_keylength1_and_r7_box_stuffing_rejected"]["r7_8b_stuffing_rejected"] is True
    assert rows["adv_final_high02_r6_overwrite_p_burn_via_r7_suffix_rejected"]["r6_p_burn_suffix_shift_rejected"] is True
    assert rows["adv_final_high02_r6_overwrite_p_burn_via_r7_suffix_rejected"]["r7_2b_sbyte_stuffing_rejected"] is True
    for r in neg:
        assert r["passed"] is True
        assert r["sigma_result"] == {"op": -46, "condition": False}


def test_five_slot_160b_r7_genesis_validation() -> None:
    meta = v20.load_v20_all_covenant_metadata()
    table_160 = S.build_v20_r7_table_160(meta)
    assert len(table_160) == 160
    pins5 = tuple(table_160[i : i + 32] for i in range(0, 160, 32))
    assert pins5[4] == bytes.fromhex(meta[v20.V20_CREDIT_SLOT4_CONTRACT]["ergo_tree_blake2b256"])

    bill_h = bytes.fromhex(meta["v20_dark_bill.es"]["ergo_tree_blake2b256"])
    pool_h = bytes.fromhex(meta["v20_prorata_liquidation_pool.es"]["ergo_tree_blake2b256"])
    _, cold = S.keypair_from_seed(b"s4-cold")
    _, hot = S.keypair_from_seed(b"s4-hot")
    _, treas = S.keypair_from_seed(b"s4-treas")
    nft_hex, auth_hex = "41" * 32, "42" * 32
    r0 = 73
    vault_box = {
        "value": 200 * 10**9 + 2 * v20.V20_PAD,
        "assets": [{"tokenId": nft_hex, "amount": 1}, {"tokenId": auth_hex, "amount": 33}],
        "additionalRegisters": {
            "R4": sigma_coll_group_element([cold, hot, treas]),
            "R5": sigma_coll_long([2 * v20.V20_PAD, 1_944_000, 0, 0, 0, 16]),
            "R6": sigma_group_element(S.encode_point(S.point_mul(r0, S.G))),
            "R7": sigma_coll_byte(table_160),
            "R8": sigma_coll_byte(bill_h),
            "R9": sigma_coll_byte(pool_h),
        },
    }
    res = v20.validate_v20_genesis(
        vault_box,
        expected_module_hashes=pins5,
        expected_bill_hash=bill_h,
        expected_pool_hash=pool_h,
        genesis_blinding=r0,
    )
    assert res["ok"] is True and len(res["module_hashes_hex"]) == 5

    # Legacy 4-slot 128B R7 must fail closed on 5-slot validator
    bad_128 = {
        **vault_box,
        "additionalRegisters": {
            **vault_box["additionalRegisters"],
            "R7": sigma_coll_byte(table_160[:128]),
        },
    }
    with pytest.raises(ValueError, match="160"):
        v20.validate_v20_genesis(bad_128)

    # Validate Sidecar Slot 4 genesis token/AVL/register binding (V110-WB-CRIT-01 & MED-01)
    bureau = zk.FrostCreditBureau.setup_2of3(b"s4-genesis-test")
    empty_digest = bytes.fromhex(zk.SCOREX_EMPTY_DIGEST_HEX)
    slot4_box = {
        "value": 2 * v20.V20_PAD,
        "assets": [{"tokenId": auth_hex, "amount": 1}],
        "additionalRegisters": {
            "R4": sigma_avl_tree(empty_digest, tree_flags=0x07, key_length=32),
            "R5": sigma_coll_int([1, 12, 0]),
            "R6": sigma_group_element(bureau.group_pubkey_bytes),
        },
    }
    s4_res = v20.validate_credit_slot4_genesis(
        vault_box,
        slot4_box,
        expected_bureau_pk=bureau.group_pubkey_bytes,
        expected_module_hashes=pins5,
        expected_bill_hash=bill_h,
        expected_pool_hash=pool_h,
        genesis_blinding=r0,
    )
    assert s4_res["ok"] is True and s4_res["bureau_pk_hex"] == bureau.group_pubkey_bytes.hex()

    # Foreign token, keyLength=1, or stuffed R7 must fail closed
    with pytest.raises(ValueError, match="BILL_AUTH"):
        v20.validate_credit_slot4_genesis(
            vault_box,
            {**slot4_box, "assets": [{"tokenId": "99" * 32, "amount": 1}]},
            expected_bureau_pk=bureau.group_pubkey_bytes,
        )
    with pytest.raises(ValueError, match="keyLength=32"):
        v20.validate_credit_slot4_genesis(
            vault_box,
            {
                **slot4_box,
                "additionalRegisters": {
                    **slot4_box["additionalRegisters"],
                    "R4": sigma_avl_tree(empty_digest, tree_flags=0x07, key_length=1),
                },
            },
            expected_bureau_pk=bureau.group_pubkey_bytes,
        )
    with pytest.raises(ValueError, match="R7..R9 empty"):
        v20.validate_credit_slot4_genesis(
            vault_box,
            {
                **slot4_box,
                "additionalRegisters": {
                    **slot4_box["additionalRegisters"],
                    "R7": sigma_coll_byte(b"\x01"),
                },
            },
            expected_bureau_pk=bureau.group_pubkey_bytes,
        )

    # 8-byte `longToByteArray(k.toLong)` slash keys must never wrap at 128 or 256 (V110-WB-MED-01)
    keys = {zk.compute_indexed_slash_key(idx) for idx in (0, 1, 127, 128, 255, 256, 500, 0x7FFFFFFF)}
    assert len(keys) == 8
    with pytest.raises(ValueError):
        zk.compute_indexed_slash_key(-1)


def test_t8_z3_all_15_unsat_zero_synthetic_axioms() -> None:
    t8_src = (ROOT / "formal" / "z3" / "theorem8_credit_revocation.py").read_text(encoding="utf-8")
    assert "agm_binding_eqs" not in t8_src
    python = [sys.executable] if find_spec("z3") else ["uv", "run", "--no-project", "--with", "z3-solver", "python"]
    script = """
from formal.z3.theorem8_credit_revocation import run_theorem, run_theorem8
raw = run_theorem8(quiet=True)
assert raw["all_unsat"] is True
assert raw["synthetic_p1_axioms"] == 0
assert raw["synthetic_p1_axiom_audit"]["method"] == "ast_and_z3_assertions"
assert raw["synthetic_p1_axiom_audit"]["measured_count"] == 0
assert raw["synthetic_p1_axiom_audit"]["total_assertions_inspected"] > 0
assert raw["credit_verifier_tree_bytes"] == 818
assert raw["credit_verifier_worst_case_box_bytes"] == 990
assert raw["vacuity_guards_all_sat"] is True
assert raw["unsat_count"] == 15 and raw["sat_count"] == 0 and raw["unknown_count"] == 0
rep = run_theorem()
assert rep.theorem_id == "T8"
assert len(rep.checks) == 15
assert rep.unsat_count == 15 and rep.sat_count == 0
assert rep.overall_verdict == "UNSAT (PROVEN)"
"""
    subprocess.run([*python, "-B", "-c", script], cwd=ROOT, timeout=120, check=True)
