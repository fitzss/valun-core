"""Offline builder invariants and replayable unmodified Ergo 6.0.8 receipts."""

from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from contracts._escape_hatch_vm import BEARER, BLIND, COLD, FACE, HEIGHT, HOT, MATURITY, cand, dlog, fixture
from contracts._vm_proof_helpers import assert_fixture_balanced, collect_dlogs, count_cor_nodes
from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import decode_sigma_coll_long, decode_sigma_group_element
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX, make_ergo_box, p2pk_ergo_tree_hex,
    sigma_coll_byte, sigma_coll_group_element, sigma_coll_long, sigma_group_element,
)
from valun_core.escape_hatch_l1 import MAX_FEE, build_unilateral_settlement, verify_v18_creditor_cover
from valun_core.schnorr import KeyPair, _point_add, decode_point, encode_point
from valun_core.zk_privacy import (
    ESCAPE_GRACE_BLOCKS, H_POINT, StealthIdentity, create_shielded_dark_pool_bill,
    decrypt_with_viewing_key, pedersen_commit, timed_spec_hash,
)

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
PACKAGE = ROOT / "valun_core" / "package_data"
RECEIPTS = {
    15: "V15_ZK_PRIVACY_VM_PROOFS.json", 16: "V16_DARK_BANK_VM_PROOFS.json",
    17: "V17_BATCH_BTC_VM_PROOFS.json", 18: "V18_CYCLE_NETTING_VM_PROOFS.json",
}


def token_totals(boxes):
    totals = Counter()
    for box in boxes:
        for token in box["assets"]:
            totals[token["tokenId"]] += token["amount"]
    return totals


@pytest.mark.parametrize("version", [15, 16, 17])
@pytest.mark.parametrize("mode", ["deposit", "funded", "no_change", "last_liability", "max_height"])
def test_unilateral_settlement_conserves_reserves_tokens_and_liabilities(version, mode):
    args = fixture(version)
    original = deepcopy(args)
    if mode == "funded":
        args["bill"]["value"] = MAX_FEE - 1
        args["funding"] = make_ergo_box(
            value=2_000_001, ergo_tree_hex=p2pk_ergo_tree_hex(BEARER.pubkey),
            creation_height=MATURITY, tx_id_hex="56" * 32,
        )
    elif mode == "no_change":
        args["bill"]["value"] = MAX_FEE
    elif mode == "last_liability":
        args["vault"]["additionalRegisters"]["R6"] = args["bill"]["additionalRegisters"]["R6"]
    elif mode == "max_height":
        args["height"] = (1 << 31) - 1
    saved = deepcopy(args)
    tx = build_unilateral_settlement(**args)
    assert args == saved  # callers retain their original UTXOs
    boxes = [args["vault"], args["bill"]] + ([args["funding"]] if "funding" in args else [])
    assert sum(b["value"] for b in boxes) == sum(b["value"] for b in tx["outputs"])
    assert token_totals(boxes) == token_totals(tx["outputs"])
    assert [b["boxId"] for b in tx["inputs"]] == [b["boxId"] for b in boxes]
    assert tx["inputs"][0]["extension"]["0"] == "0207"
    assert tx["inputs"][1]["extension"]["0"] == "0204"
    assert tx["inputs"][0]["extension"]["1"] == tx["inputs"][1]["extension"]["1"]
    successor, payout, fee = tx["outputs"][:3]
    assert args["vault"]["value"] - successor["value"] == payout["value"] == FACE
    assert payout["ergoTree"] == p2pk_ergo_tree_hex(BEARER.pubkey)
    assert fee["ergoTree"] == ERGO_MINER_FEE_TREE_HEX and fee["value"] == MAX_FEE
    assert all(not b["assets"] and not b["additionalRegisters"] for b in tx["outputs"][1:])
    assert len(tx["outputs"]) == (3 if mode == "no_change" else 4)
    old_regs, new_regs = args["vault"]["additionalRegisters"], successor["additionalRegisters"]
    active = 2 if version == 15 else 3
    meta = decode_sigma_coll_long(old_regs["R5"])
    meta[active] -= 1
    meta[active + 1] += 1
    assert decode_sigma_coll_long(new_regs["R5"]) == meta
    for register in ("R4", "R7", "R8"):
        assert new_regs.get(register) == old_regs.get(register)
    if mode == "last_liability":
        assert new_regs["R6"] == "07" + "00" * 33
    else:
        remainder = decode_point(decode_sigma_group_element(new_regs["R6"]))
        bill_c = decode_point(decode_sigma_group_element(args["bill"]["additionalRegisters"]["R6"]))
        assert _point_add(remainder, bill_c) == decode_point(decode_sigma_group_element(old_regs["R6"]))
    assert original["height"] == MATURITY + ESCAPE_GRACE_BLOCKS


BAD_CASES = [
    "bank_script", "bill_script", "vault_identity", "missing_auth", "double_auth", "pool_overflow",
    "pin", "key_layout", "early", "zero_maturity", "reset_maturity", "bearer", "opening_value",
    "opening_blind", "zero_blind", "no_active", "counter_overflow", "reserve_floor", "fee_zero",
    "fee_excess", "unfunded", "height_overflow", "face_overflow", "ephemeral_layout", "ring_layout", "note_layout",
]


@pytest.mark.parametrize("version", [15, 16, 17])
@pytest.mark.parametrize("case", BAD_CASES)
def test_builder_rejects_invalid_authority_opening_state_or_fee(version, case):
    args = fixture(version)
    vr, br = args["vault"]["additionalRegisters"], args["bill"]["additionalRegisters"]
    if case in ("bank_script", "bill_script"):
        args["vault" if case == "bank_script" else "bill"]["ergoTree"] = p2pk_ergo_tree_hex(BEARER.pubkey)
    elif case == "vault_identity":
        args["vault_nft_id"] = "ee" * 32
    elif case == "missing_auth":
        args["bill"]["assets"] = []
    elif case == "double_auth":
        args["bill"]["assets"][0]["amount"] = 2
    elif case == "pool_overflow":
        args["vault"]["assets"][1]["amount"] = (1 << 63) - 1
    elif case == "pin":
        vr["R7"] = sigma_coll_byte(bytes(96 if version == 17 else 32))
    elif case == "key_layout":
        vr["R4"] = sigma_coll_byte(bytes(33))
    elif case == "early":
        args["height"] -= 1
    elif case in ("zero_maturity", "reset_maturity"):
        maturity = 0 if case == "zero_maturity" else HEIGHT
        br["R8"] = sigma_coll_byte(maturity.to_bytes(8, "big") + bytes(24))
    elif case == "bearer":
        args["bearer_pk"] = KeyPair.from_seed(b"wrong-bearer").pubkey
    elif case == "opening_value":
        args["value"] += 1
    elif case == "opening_blind":
        args["blinding"] += 1
    elif case == "zero_blind":
        args["blinding"] = 0
    elif case in ("no_active", "counter_overflow"):
        meta = decode_sigma_coll_long(vr["R5"])
        meta[(2 if version == 15 else 3) + (case == "counter_overflow")] = 0 if case == "no_active" else (1 << 63) - 1
        vr["R5"] = sigma_coll_long(meta)
    elif case == "reserve_floor":
        args["vault"]["value"] -= 1
    elif case == "fee_zero":
        args["fee"] = 0
    elif case == "fee_excess":
        args["fee"] = MAX_FEE + 1
    elif case == "unfunded":
        args["bill"]["value"] = MAX_FEE - 1
    elif case == "height_overflow":
        args["height"] = 1 << 31
    elif case == "face_overflow":
        args["value"] = 1 << 63
    elif case == "ephemeral_layout":
        br["R4"] = sigma_coll_byte(bytes(32))
    elif case == "ring_layout":
        br["R7"] = sigma_coll_group_element([BEARER.pubkey] * 3)
    elif case == "note_layout":
        br["R9"] = sigma_coll_byte(bytes(71))
    with pytest.raises(ValueError):
        build_unilateral_settlement(**args)


@pytest.mark.parametrize("version", [15, 16, 17])
@pytest.mark.parametrize("bad_funding", ["foreign", "token", "duplicate"])
def test_fee_funding_is_exclusively_bearer_owned(version, bad_funding):
    args = fixture(version)
    funding = make_ergo_box(value=2_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(BEARER.pubkey), creation_height=MATURITY)
    if bad_funding == "foreign":
        funding["ergoTree"] = p2pk_ergo_tree_hex(KeyPair.from_seed(b"foreign").pubkey)
    elif bad_funding == "token":
        funding["assets"] = [{"tokenId": "ee" * 32, "amount": 1}]
    else:
        funding["boxId"] = args["bill"]["boxId"]
    with pytest.raises(ValueError):
        build_unilateral_settlement(**args, funding=funding)


def test_timed_terms_round_trip_with_read_only_viewing_key():
    alice = StealthIdentity.from_seed(b"timed-bill-viewer")
    bill = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=alice.spend_kp.pubkey, recipient_view_pubkey33=alice.view_kp.pubkey,
        amount_nanoerg=FACE, work_spec="timed-work", maturity_height=MATURITY,
    )
    registers = bill["public_onchain_box_registers"]
    assert int.from_bytes(bytes.fromhex(registers["R8_salted_spec_hash_hex"])[:8], "big") == MATURITY
    args = dict(view_secret_bytes=alice.view_kp.secret_bytes, spend_pubkey33=alice.spend_kp.pubkey,
                public_registers=registers, expected_work_spec="timed-work")
    opened = decrypt_with_viewing_key(**args, expected_maturity_height=MATURITY)
    assert opened["ok"] and opened["work_spec_matches"]
    assert not decrypt_with_viewing_key(**args, expected_maturity_height=MATURITY + 1)["work_spec_matches"]
    for height in (0, -1, (1 << 31) - ESCAPE_GRACE_BLOCKS):
        with pytest.raises(ValueError):
            timed_spec_hash(height, bytes(32))
    assert timed_spec_hash((1 << 31) - 1 - ESCAPE_GRACE_BLOCKS, bytes(32))


def test_all_compiled_sources_and_package_copies_are_synchronized():
    assert (CONTRACTS / "COMPILED_MANIFEST.json").read_bytes() == (PACKAGE / "COMPILED_MANIFEST.json").read_bytes()
    manifest = json.loads((CONTRACTS / "COMPILED_MANIFEST.json").read_text())
    for filename, entry in manifest["contracts"].items():
        source = CONTRACTS / filename
        assert source.read_bytes() == (PACKAGE / filename).read_bytes()
        assert hashlib.sha256(source.read_text(encoding="utf-8").encode()).hexdigest() == entry["source_sha256"]
        tree = bytes.fromhex(entry["ergo_tree_hex"])
        assert len(tree) == entry["ergo_tree_bytes"]
        assert blake2b256(tree).hex() == entry["ergo_tree_blake2b256"]
        if filename in {"v15_zk_solvency_vault.es", "v16_dark_pool_clearing_bank.es", "v17_btc_spv_batch_dark_bank.es"}:
            assert len(tree) <= 4096  # MaxPropositionBytes, including the Action 2 seal.


@pytest.mark.parametrize("version", [15, 16, 17, 18])
def test_vm_recovery_receipts_bind_exact_sources_contexts_costs_and_witnesses(version):
    path = CONTRACTS / RECEIPTS[version]
    assert path.read_bytes() == (PACKAGE / path.name).read_bytes()
    receipt = json.loads(path.read_text())["recovery"]
    manifest = json.loads((CONTRACTS / "COMPILED_MANIFEST.json").read_text())["contracts"]
    assert receipt["schema"] == "valun-unilateral-recovery-vm-proofs/1"
    assert receipt["version"] == version and "ergo-6.0.8" in receipt["engine"]
    assert len(receipt["ergo_jar_sha256"]) == 64
    rows = receipt["results"]
    assert (receipt["cases_total"], receipt["positive_cases"], receipt["adversarial_rejections"]) == {
        15: (135, 38, 97), 16: (100, 29, 71), 17: (111, 32, 79), 18: (10, 3, 7),
    }[version]
    assert len({r["name"] for r in rows}) == len(rows) == receipt["cases_total"] == receipt["cases_passed"]
    assert sum(r["expect_ok"] for r in rows) == receipt["positive_cases"]
    assert sum(not r["expect_ok"] for r in rows) == receipt["adversarial_rejections"]
    v171_hardened_scripts = {
        "v15_zk_dark_pool_bill.es",
        "v17_batchable_dark_pool_bill.es",
        "v17_btc_spv_batch_dark_bank.es",
    }
    for row in rows:
        assert row["passed"] and row["cost"] > 0
        contract = manifest[row["script"]]
        assert hashlib.sha256(json.dumps(row["context"], sort_keys=True).encode()).hexdigest() == row["context_sha256"]
        ctx = row["context"]
        self_tree_hex = ctx["boxesToSpend"][ctx["selfIndex"]]["ergoTree"]
        assert blake2b256(bytes.fromhex(self_tree_hex)).hex() == row["ergo_tree_blake2b256"]
        if row["script"] not in v171_hardened_scripts:
            assert row["source_sha256"] == contract["source_sha256"]
            assert row["ergo_tree_blake2b256"] == contract["ergo_tree_blake2b256"]
            assert self_tree_hex == contract["ergo_tree_hex"]
        assert ctx["spendingTransaction"]["inputs"][ctx["selfIndex"]]["spendingProof"]["extension"] == ctx["extension"]
        ast = row["sigma_result"]
        if row["expect_ok"]:
            assert_fixture_balanced(row["context"])
            if version != 18:
                assert token_totals(ctx["boxesToSpend"]) == token_totals(ctx["spendingTransaction"]["outputs"])
            if row["outcome"] == "unilateral":
                required = {BEARER.pubkey.hex()}
                if version != 18:
                    required.add(pedersen_commit(0, BLIND)[0].hex())
                assert collect_dlogs(ast) == required
            elif row["outcome"] == "owner_cold":
                assert ast == dlog(COLD)
            elif row["outcome"] == "solvency_attestation":
                assert len(collect_dlogs(ast)) == 2 and HOT.hex() in collect_dlogs(ast)
            else:
                bill_count = len(ctx["spendingTransaction"]["outputs"]) - 1
                assert count_cor_nodes(ast) == 24 * bill_count
        elif row["outcome"] == "bilateral_required":
            assert len(collect_dlogs(ast)) == 2
        else:
            assert ast.get("condition") is False
    names = {r["name"] for r in rows}
    if version != 18:
        assert {"bank_at_grace", "bill_at_grace", "bank_one_block_early", "bill_one_block_early",
                "bank_last_liability_identity", "bill_last_liability_identity", "authenticated_issue",
                "legacy_open_with_action7", "split_with_action7", "missing_subtraction", "excess_fee"} <= names


@pytest.mark.parametrize("version", [15, 16, 17])
def test_exit_needs_zero_operator_r_liab_and_zero_operator_signatures(version):
    """Use only public cLiab and the bill opening; the aggregate blind is unknown."""
    args = fixture(version)
    bill_c = decode_point(decode_sigma_group_element(args["bill"]["additionalRegisters"]["R6"]))
    args["vault"]["additionalRegisters"]["R6"] = sigma_group_element(
        encode_point(_point_add(bill_c, H_POINT)),
    )
    # H has no known G-discrete logarithm; no operator r_liab is supplied.
    tx = build_unilateral_settlement(**args)
    out_liab = decode_point(decode_sigma_group_element(tx["outputs"][0]["additionalRegisters"]["R6"]))
    assert out_liab == H_POINT
    assert _point_add(out_liab, bill_c) == decode_point(
        decode_sigma_group_element(args["vault"]["additionalRegisters"]["R6"]),
    )
    for inp in tx["inputs"]:
        assert set(inp["extension"]) == {"0", "1", "2"}
        assert inp["extension"]["1"] == sigma_group_element(pedersen_commit(0, BLIND)[0])
    rows = json.loads((CONTRACTS / RECEIPTS[version]).read_text())["recovery"]["results"]
    for label in ("bank", "bill"):
        row = next(r for r in rows if r["name"] == label + "_unknown_operator_r_liab")
        assert row["sigma_result"] == cand(BEARER.pubkey, pedersen_commit(0, BLIND)[0])
        assert not {COLD.hex(), HOT.hex()} & collect_dlogs(row["sigma_result"])
        early = next(r for r in rows if r["name"] == label + "_one_block_early")
        assert early["context"]["preHeader"]["height"] == MATURITY + 2160 - 1
        assert early["sigma_result"] == {"op": -46, "condition": False}


@pytest.mark.parametrize("version", [15, 16, 17])
def test_owner_cold_action2_is_false_while_any_bills_remain(version):
    rows = json.loads((CONTRACTS / RECEIPTS[version]).read_text())["recovery"]["results"]
    for layout in (("legacy", "tokenized") if version == 15 else ("tokenized",)):
        for active in (0, 1, 2, -1, (1 << 63) - 1):
            row = next(r for r in rows if r["name"] == f"owner_cold_{layout}_active_{active}")
            ctx = row["context"]
            assert_fixture_balanced(ctx)
            assert token_totals(ctx["boxesToSpend"]) == token_totals(ctx["spendingTransaction"]["outputs"])
            assert ctx["extension"] == {"0": "0202"}
            vault = ctx["boxesToSpend"][ctx["selfIndex"]]
            assert decode_sigma_coll_long(vault["additionalRegisters"]["R5"])[2 if version == 15 else 3] == active
            assert row["sigma_result"] == (dlog(COLD) if active == 0 else {"op": -46, "condition": False})
    after = next(r for r in rows if r["name"] == "owner_cold_after_last_bearer_exit")
    assert after["sigma_result"] == dlog(COLD)


@pytest.mark.parametrize("case", ["valid", "early", "underfunded", "wrong_creditor", "redirect", "auth", "opening", "malformed", "identity", "height"])
def test_v18_cover_requires_mature_funded_erg_return_to_creditor(case):
    receipt = json.loads((CONTRACTS / RECEIPTS[18]).read_text())["recovery"]
    row = next(r for r in receipt["results"] if r["name"] == "funded_creditor_at_maturity")
    obligation = deepcopy(row["context"]["boxesToSpend"][0])
    args = dict(obligation=obligation, creditor_pk=BEARER.pubkey, auth_id=obligation["assets"][0]["tokenId"],
                value=FACE, blinding=BLIND, height=MATURITY)
    if case == "early":
        args["height"] -= 1
    elif case == "underfunded":
        obligation["value"] -= 1
    elif case == "wrong_creditor":
        args["creditor_pk"] = KeyPair.from_seed(b"foreign-creditor").pubkey
    elif case == "redirect":
        obligation["additionalRegisters"]["R8"] = sigma_coll_byte(bytes(32))
    elif case == "auth":
        obligation["assets"] = []
    elif case == "opening":
        args["blinding"] += 1
    elif case == "malformed":
        obligation["additionalRegisters"].pop("R7")
    elif case == "identity":
        obligation["additionalRegisters"]["R4"] = sigma_coll_byte(bytes(33) + BEARER.pubkey)
    elif case == "height":
        args["height"] = 1 << 31
    assert verify_v18_creditor_cover(**args) is (case == "valid")
