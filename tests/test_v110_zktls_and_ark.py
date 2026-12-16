"""zkTLS Proxy-Mode Web2/Wire Surety & Bitcoin Ark/BitVM2 Equivocation Surety (Predicates 5-6 + Z3 Theorem 9)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

import pytest

from valun_core import surety_kernel as F
from valun_core import v20_microkernel as v20
from valun_core import zktls_verifier as Z
from valun_core.ergo_tx import ERGO_MAX_BOX_BYTES, worst_case_covenant_box_bytes

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
DATA = ROOT / "valun_core" / "package_data"
RECEIPT = "ZKTLS_ARK_VM_PROOFS.json"

FRONTIER_SIZES = {
    "pred_zktls_attested_breach.es": (751, 988, 1000),
    "pred_btc_l2_equivocation.es": (736, 949, 1000),
}


def test_zktls_verifier_zero_third_party_deps() -> None:
    stdlib = sys.stdlib_module_names
    local = {p.stem for p in (ROOT / "valun_core").glob("*.py")} | {"valun_core", "enclave"}
    src = (ROOT / "valun_core" / "zktls_verifier.py").read_text(encoding="utf-8")
    assert "C:\\tmp" not in src
    tree = ast.parse(src, filename="zktls_verifier.py")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib or top in local, top
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib or top in local, top


def test_predicates_5_and_6_manifest_and_box_bounds() -> None:
    surety_meta = v20.load_v20_surety_metadata()
    receipt = json.loads((DATA / RECEIPT).read_bytes())
    assert (CONTRACTS / RECEIPT).read_bytes() == (DATA / RECEIPT).read_bytes()
    assert receipt["jar_sha256"] == F.EXPECTED_JAR_SHA256
    assert "ergo-6.0.8" in receipt["engine"]
    assert len(bytes.fromhex(receipt["module_table_160_hex"])) == 160
    assert receipt["contracts"]["v20_microkernel_vault.es"]["full_box_bytes"] == 1269

    for name, (tree_b, full_b, ceiling_b) in FRONTIER_SIZES.items():
        assert (CONTRACTS / name).read_bytes() == (DATA / name).read_bytes()
        entry = surety_meta[name]
        probe = receipt["contracts"][name]
        assert entry["ergo_tree_bytes"] == probe["ergo_tree_bytes"] == tree_b
        assert entry["ergo_tree_blake2b256"] == probe["ergo_tree_blake2b256"]
        assert worst_case_covenant_box_bytes(name, entry["ergo_tree_hex"]) == probe["full_box_bytes"] == full_b
        assert full_b <= ceiling_b <= ERGO_MAX_BOX_BYTES


def test_zktls_ark_vm_proofs_receipt_integrity() -> None:
    receipt = json.loads((DATA / RECEIPT).read_bytes())
    rows = {r["case"]: r for r in receipt["cases"]}
    assert receipt["cases_total"] == receipt["cases_passed"] == len(rows) == 44
    assert receipt["positive_cases"] == 14
    assert receipt["adversarial_rejections"] == 30
    assert receipt["summary"]["cases_total"] == 44
    assert receipt["summary"]["positive_cases"] == 14
    assert receipt["summary"]["adversarial_rejections"] == 30

    for pred_name in FRONTIER_SIZES:
        assert receipt["unsigned_claimant_dlog_controls"][pred_name] == {
            "input": 1,
            "unsigned_rejected": True,
            "wrong_signer_rejected": True,
            "honest_control_verified": True,
        }

    pos = [r for r in rows.values() if r["expected"] == "accept"]
    neg = [r for r in rows.values() if r["expected"] == "reject"]
    assert len(pos) == 14 and len(neg) == 30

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
        if sr == {"op": -46, "condition": False}:
            script_false += 1
        elif isinstance(sr, dict) and "exception" in sr:
            avl_parse_errors += 1
        else:
            pytest.fail(f"Unexpected negative sigma_result for {r['case']}: {sr}")

    assert script_false == 28 and avl_parse_errors == 2


def test_nist_aes128_gcm_kat_and_zktls_enclave_self_audit() -> None:
    assert Z.run_nist_sp800_38d_self_test() is True
    report = Z.run_benchmark_and_self_audit(out_path=None)
    assert report["nist_aes128_gcm_kat_passed"] is True
    assert report["zero_external_dependencies"] is True
    assert report["positive_count"] == 4
    assert report["hostile_count"] == 19
    for row in report["positive_attestations"]:
        assert row["extension_bytes"] == 145
        assert row["redacted_secrets_hidden"] is True
        assert row["frost_2of3_verified"] is True


def test_btc_l2_ark_bitvm2_equivocation_and_domain_pin_codecs() -> None:
    assert F.normalize_fqdn(" API.Stripe.COM. ") == "api.stripe.com"
    assert F.compute_domain_pin("api.stripe.com") == F.compute_domain_pin("API.STRIPE.COM.")
    with pytest.raises(ValueError):
        F.normalize_fqdn("https://api.stripe.com/v1")

    vault_nft = bytes.fromhex("31" * 32)
    op_sk, op_pk = F.frontier_keypair_from_seed(b"ark-asp-unit")
    slot_id = F.blake2b256(b"ark-vtxo-slot-42")
    subj = F.pack_btc_l2_subject(
        operator_pk33=op_pk,
        proto_mode=F.BTC_L2_MODE_ARK_VTXO,
        round_or_graph_id=42081,
        slot_id32=slot_id,
        slash_cap=25 * 10**9,
    )
    assert len(subj) == 82

    dest_honest = F.blake2b256(b"merchant-vtxo-dest")
    dest_evil = F.blake2b256(b"attacker-vtxo-dest")
    c_a, _sig_a, rec_a = F.sign_btc_l2_transition(
        op_sk,
        vault_nft32=vault_nft,
        subject82=subj,
        dest_or_state_hash32=dest_honest,
        committed_amount=12 * 10**9,
        aux_seed=b"a",
    )
    c_b, _sig_b, rec_b = F.sign_btc_l2_transition(
        op_sk,
        vault_nft32=vault_nft,
        subject82=subj,
        dest_or_state_hash32=dest_evil,
        committed_amount=12 * 10**9,
        aux_seed=b"b",
    )
    assert len(rec_a + rec_b) == 210
    assert c_a != c_b
    assert F.verify_btc_l2_transition(rec_a, vault_nft32=vault_nft, subject82=subj) == (dest_honest, 12 * 10**9)
    assert F.verify_btc_l2_transition(rec_b, vault_nft32=vault_nft, subject82=subj) == (dest_evil, 12 * 10**9)

    tampered = rec_a[:-1] + bytes([rec_a[-1] ^ 0x01])
    with pytest.raises(ValueError, match="Schnorr"):
        F.verify_btc_l2_transition(tampered, vault_nft32=vault_nft, subject82=subj)


def test_t9_z3_all_24_unsat() -> None:
    python = [sys.executable] if find_spec("z3") else ["uv", "run", "--no-project", "--with", "z3-solver", "python"]
    script = """
from formal.z3.theorem9_zktls_and_ark import run_theorem
rep = run_theorem()
assert rep.theorem_id == "T9"
assert len(rep.checks) == 24
assert rep.unsat_count == 24 and rep.sat_count == 0
assert rep.overall_verdict == "UNSAT (PROVEN)"
"""
    subprocess.run([*python, "-B", "-c", script], cwd=ROOT, timeout=120, check=True)
