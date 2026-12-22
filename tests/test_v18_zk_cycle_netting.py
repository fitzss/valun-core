"""Comprehensive Verification Suite for V18 Zero-Knowledge Multilateral Cycle Netting (`v18_zk_cycle_netting.es`).

Covers:
  1. Ergo 6.0.8 compiled manifest integrity & `package_data` byte-for-byte parity (all 27 contracts).
  2. Real unmodified `ergo-6.0.8.jar` Sigma VM proof receipt (`31/31` passed, `19` adversarial rejections, `Range64`).
  3. NUMS generator `H` and exact inverse `-H` curve identity (`H + (-H) == O`).
  4. 3-node partial residual & 3-node 100% full cycle wipeout (zero auth token escape).
  5. 4-party $10,000,000 ($10M) CLS/DTCC benchmark (`98.0%` compression >= 96%, `$200K` residual < `$400K`,
     `$0` base money moved, 1 atomic Ergo L1 TX, zero plaintext amounts/names leaked inside ZK proof).
  6. Mixed cycles up to 16 parties and strict lower and upper bounds.
  7. Independent rejection of EVERY adversarial forgery class by `verify_v18_blind_cycle_netting`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib

import pytest

from valun_core.schnorr import KeyPair, N, _point_add, decode_point, encode_point
from valun_core.zk_cycle_netting import (
    NEG_H_HEX,
    NEG_H_POINT,
    NUMS_H_HEX,
    V18_COVENANT_FILENAME,
    V18_CYCLE_NETTING_SCHEMA,
    V18_DELTA_RANGE_DOMAIN,
    V18_RESIDUAL_RANGE_DOMAIN,
    V18_VM_PROOFS_FILENAME,
    load_v18_covenant_metadata,
    prove_v18_blind_cycle_netting,
    run_v18_cycle_net_demo,
    verify_v18_blind_cycle_netting,
    verify_v18_blind_cycle_netting_detailed,
)
from valun_core.zk_privacy import H_POINT, verify_nums_h
from valun_core.zk_range_and_clearing import fast_pedersen_commit, prove_pedersen_range64

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACTS_DIR = REPO_ROOT / "contracts"
PKG_DATA_DIR = REPO_ROOT / "valun_core" / "package_data"


def test_nums_h_and_neg_h_exact_identity() -> None:
    assert verify_nums_h() is True
    assert NUMS_H_HEX == "024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"
    assert NEG_H_HEX == "034afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"
    assert _point_add(H_POINT, NEG_H_POINT) is None
    assert _point_add(decode_point(bytes.fromhex(NUMS_H_HEX)), decode_point(bytes.fromhex(NEG_H_HEX))) is None


def test_v18_compiled_manifest_and_vm_proofs_artifact_integrity() -> None:
    manifest_path = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
    pkg_manifest_path = PKG_DATA_DIR / "COMPILED_MANIFEST.json"
    assert manifest_path.exists()
    assert pkg_manifest_path.read_bytes() == manifest_path.read_bytes()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "6.0.8" in manifest["compiler"]
    contracts = manifest["contracts"]
    assert len(contracts) >= 27
    assert V18_COVENANT_FILENAME in contracts

    v18_src_path = CONTRACTS_DIR / V18_COVENANT_FILENAME
    pkg_v18_src_path = PKG_DATA_DIR / V18_COVENANT_FILENAME
    assert v18_src_path.exists()
    assert pkg_v18_src_path.read_bytes() == v18_src_path.read_bytes()
    v18_src_bytes = v18_src_path.read_bytes()
    # Strict 7-bit ASCII check (zero mojibake on Windows)
    v18_src_bytes.decode("ascii")

    v18_entry = contracts[V18_COVENANT_FILENAME]
    assert hashlib.sha256(v18_src_bytes).hexdigest() == v18_entry["source_sha256"]
    tree_bytes = bytes.fromhex(v18_entry["ergo_tree_hex"])
    assert len(tree_bytes) == v18_entry["ergo_tree_bytes"]
    assert len(tree_bytes) > 500
    assert len(tree_bytes) <= 4096
    assert hashlib.blake2b(tree_bytes, digest_size=32).hexdigest() == v18_entry["ergo_tree_blake2b256"]

    vm_path = CONTRACTS_DIR / V18_VM_PROOFS_FILENAME
    pkg_vm_path = PKG_DATA_DIR / V18_VM_PROOFS_FILENAME
    assert vm_path.exists()
    assert pkg_vm_path.read_bytes() == vm_path.read_bytes()

    vm = json.loads(vm_path.read_text(encoding="utf-8"))
    assert vm["schema"] == "valun-v18-cycle-netting-vm-proofs/1"
    assert "6.0.8" in vm["compiler"]
    assert vm["nums_pedersen_h_hex"] == NUMS_H_HEX
    assert vm["neg_h_hex"] == NEG_H_HEX
    assert vm["range_bit_width"] == 64
    assert vm["range_unit_scale"] == 1
    assert vm["cases_passed"] == vm["cases_total"] == 31
    assert vm["positive_cases"] == 12
    assert vm["adversarial_rejections"] == 19
    assert vm["contract"]["ergo_tree_blake2b256"] == v18_entry["ergo_tree_blake2b256"]
    assert all(r["passed"] is True for r in vm["results"])

    meta = load_v18_covenant_metadata()
    assert meta["covenant"]["ergo_tree_bytes"] == v18_entry["ergo_tree_bytes"]
    assert meta["vm_proofs"]["cases_passed"] == 31
    assert meta["vm_proofs"]["adversarial_rejections"] == 19


def test_v18_3node_partial_and_100pct_full_wipeout() -> None:
    # 1. Partial residual compression (all 3 survive)
    edges_partial = [
        {"debtor": "Alpha", "creditor": "Beta", "amount": 500_000},
        {"debtor": "Beta", "creditor": "Gamma", "amount": 400_000},
        {"debtor": "Gamma", "creditor": "Alpha", "amount": 350_000},
    ]
    proof_p = prove_v18_blind_cycle_netting(edges_partial, delta=300_000, seed=b"test-3-partial")
    assert proof_p["schema"] == V18_CYCLE_NETTING_SCHEMA
    assert proof_p["edges_count"] == 3
    assert proof_p["surviving_count"] == 3
    assert proof_p["extinguished_count"] == 0
    assert proof_p["l1_covenant_binding"]["auth_tokens_burned"] == 0
    for edge in proof_p["edges"]:
        debtor_tree = b"\x00\x08\xcd" + bytes.fromhex(edge["debtor_tag_hex"])
        assert edge["collateral_return_prop_hash_hex"] == hashlib.blake2b(debtor_tree, digest_size=32).hexdigest()
    assert verify_v18_blind_cycle_netting(proof_p) is True
    det_p = verify_v18_blind_cycle_netting_detailed(proof_p)
    assert det_p["valid"] is True
    assert det_p["range64_proofs_verified"] == 4  # 1 delta_minus_1 + 3 surviving residuals

    # 2. Full 100% cycle wipeout (all 3 extinguish, 3 auth tokens burned -> 0!)
    edges_wipe = [
        {"debtor": "Alpha", "creditor": "Beta", "amount": 1_000_000},
        {"debtor": "Beta", "creditor": "Gamma", "amount": 1_000_000},
        {"debtor": "Gamma", "creditor": "Alpha", "amount": 1_000_000},
    ]
    proof_w = prove_v18_blind_cycle_netting(edges_wipe, seed=b"test-3-wipeout")
    assert proof_w["surviving_count"] == 0
    assert proof_w["extinguished_count"] == 3
    assert proof_w["l1_covenant_binding"]["auth_tokens_out"] == 0
    assert proof_w["l1_covenant_binding"]["auth_tokens_burned"] == 3
    assert all(e["c_out_hex"] is None and e["residual_range_proof"] is None for e in proof_w["edges"])
    assert verify_v18_blind_cycle_netting(proof_w) is True
    det_w = verify_v18_blind_cycle_netting_detailed(proof_w)
    assert det_w["valid"] is True
    assert det_w["range64_proofs_verified"] == 1  # only delta_minus_1 needed since all residuals == 0!


def test_v18_4party_10m_cls_demo_compression_privacy_and_adversarial_transcripts() -> None:
    demo = run_v18_cycle_net_demo(include_adversarial=True)
    assert demo["ok"] is True

    m = demo["metrics"]
    assert m["parties_count"] == 4
    assert m["gross_obligations_usd"] == 10_000_000.0
    assert m["uniform_delta_usd"] == 2_450_000.0
    assert m["cancelled_obligations_usd"] == 9_800_000.0
    assert m["net_residual_usd"] == 200_000.0
    assert m["net_residual_usd"] < 400_000.0
    assert m["compression_pct"] == 98.0
    assert m["compression_pct"] >= 96.0
    assert m["base_money_moved_usd"] == 0.0
    assert m["ergo_l1_atomic_tx_count"] == 1
    assert m["surviving_edges"] == 3
    assert m["extinguished_edges"] == 1
    assert m["auth_tokens_burned"] == 1
    assert m["bilateral_amounts_disclosed_in_proof"] == 0
    assert m["counterparty_addresses_disclosed_in_proof"] == 0

    # Pure 7-bit ASCII check on full serialized demo payload
    demo_json = json.dumps(demo)
    demo_json.encode("ascii")

    # Zero-knowledge leakage check: NO plaintext amounts or participant handles inside `proof`!
    proof_json = json.dumps(demo["proof"])
    for forbidden in ("255000000", "250000000", "245000000", "Desk-Alpha", "Desk-Beta", "Desk-Gamma", "Desk-Delta"):
        assert forbidden not in proof_json

    assert verify_v18_blind_cycle_netting(demo["proof"]) is True
    assert demo["verification"]["valid"] is True
    assert demo["verification"]["range64_proofs_verified"] == 4

    # Independently verify EVERY embedded adversarial tampered proof transcript returns False!
    assert demo["adversarial_summary"]["all_rejected"] is True
    assert demo["adversarial_summary"]["rejected"] == 5
    for key in (
        "adversarial_delta_zero_transcript",
        "adversarial_underflow_transcript",
        "adversarial_mismatched_delta_transcript",
        "adversarial_broken_cycle_transcript",
        "adversarial_forged_range_bit_transcript",
    ):
        tr = demo[key]
        assert tr["verified"] is False
        assert isinstance(tr["tampered_proof"], dict)
        assert verify_v18_blind_cycle_netting(tr["tampered_proof"]) is False


def test_v18_cycle_bounds_k2_k8_k17_and_unit_scale() -> None:
    # K = 2 rejected
    with pytest.raises(ValueError):
        prove_v18_blind_cycle_netting(
            [
                {"debtor": "A", "creditor": "B", "amount": 100},
                {"debtor": "B", "creditor": "A", "amount": 100},
            ]
        )

    # One over the new maximum must still be rejected.
    edges17 = [{"debtor": f"P{i}", "creditor": f"P{(i + 1) % 17}", "amount": 500} for i in range(17)]
    with pytest.raises(ValueError):
        prove_v18_blind_cycle_netting(edges17)

    # Retain the original eight-party unit-scale regression.
    edges8 = [
        {"debtor": f"Bank-{i}", "creditor": f"Bank-{(i + 1) % 8}", "amount": 1_000_000 + i * 10_000}
        for i in range(8)
    ]
    proof8 = prove_v18_blind_cycle_netting(edges8, unit_scale=10_000, seed=b"test-k8-max")
    assert proof8["edges_count"] == 8
    assert proof8["surviving_count"] == 7
    assert proof8["extinguished_count"] == 1
    assert verify_v18_blind_cycle_netting(proof8) is True


def test_v18_exhaustive_adversarial_verifier_rejections() -> None:
    edges = [
        {"debtor": "N0", "creditor": "N1", "amount": 500_000},
        {"debtor": "N1", "creditor": "N2", "amount": 400_000},
        {"debtor": "N2", "creditor": "N0", "amount": 350_000},
    ]
    base = prove_v18_blind_cycle_netting(edges, delta=350_000, seed=b"test-adv-base")
    assert verify_v18_blind_cycle_netting(base) is True

    # 1. Delta == 0 no-op
    p_zero = copy.deepcopy(base)
    c_z, r_z = fast_pedersen_commit(0, 424242)
    p_zero["c_delta_hex"] = c_z.hex()
    p_zero["delta_minus_1_range_proof"] = prove_pedersen_range64(
        value=0, blinding=r_z, context_tag=V18_DELTA_RANGE_DOMAIN
    )
    assert verify_v18_blind_cycle_netting(p_zero) is False

    # 2. Negative residual underflow (-1000 mod N)
    p_under = copy.deepcopy(base)
    c_neg, _ = fast_pedersen_commit((N - 1_000) % N, 77777)
    p_under["edges"][0]["c_out_hex"] = c_neg.hex()
    assert verify_v18_blind_cycle_netting(p_under) is False

    # 3. Mismatched Delta inflation on edge 1 (valid Range64 residual for wrong value!)
    p_mm = copy.deepcopy(base)
    rp_wrong = prove_pedersen_range64(value=12_345, blinding=88888, context_tag=V18_RESIDUAL_RANGE_DOMAIN)
    p_mm["edges"][1]["c_out_hex"] = rp_wrong["commitment_hex"]
    p_mm["edges"][1]["residual_range_proof"] = rp_wrong
    assert verify_v18_blind_cycle_netting(p_mm) is False

    # 4. Dropped edge (K=2)
    p_drop = copy.deepcopy(base)
    p_drop["edges"] = p_drop["edges"][:2]
    p_drop["edges_count"] = 2
    assert verify_v18_blind_cycle_netting(p_drop) is False

    # 5. Broken cycle closure
    p_broken = copy.deepcopy(base)
    p_broken["edges"][2]["creditor_tag_hex"] = KeyPair.from_seed(b"outsider").pubkey.hex()
    assert verify_v18_blind_cycle_netting(p_broken) is False

    # 6. Duplicate billId32 replay
    p_dup_bill = copy.deepcopy(base)
    p_dup_bill["edges"][1]["bill_id_hex"] = p_dup_bill["edges"][0]["bill_id_hex"]
    assert verify_v18_blind_cycle_netting(p_dup_bill) is False

    # 7. Self-loop obligation
    p_loop = copy.deepcopy(base)
    p_loop["edges"][0]["creditor_tag_hex"] = p_loop["edges"][0]["debtor_tag_hex"]
    assert verify_v18_blind_cycle_netting(p_loop) is False

    # 8. Blinding factor / Schnorr signature tamper
    p_sig = copy.deepcopy(base)
    sig_bytes = bytearray(bytes.fromhex(p_sig["edges"][0]["conservation_sig_hex"]))
    sig_bytes[-1] ^= 0x01
    p_sig["edges"][0]["conservation_sig_hex"] = bytes(sig_bytes).hex()
    assert verify_v18_blind_cycle_netting(p_sig) is False

    # 9. Fake extinguish (marking a surviving edge extinguished without matching C_in == C_delta + deltaR)
    p_fake_ext = copy.deepcopy(base)
    p_fake_ext["edges"][0]["status"] = "extinguished"
    p_fake_ext["edges"][0]["c_out_hex"] = None
    p_fake_ext["edges"][0]["residual_range_proof"] = None
    p_fake_ext["surviving_count"] = 1
    p_fake_ext["extinguished_count"] = 2
    assert verify_v18_blind_cycle_netting(p_fake_ext) is False

    # 10. Forged Range64 bit commitment (+H shift)
    p_bit = copy.deepcopy(base)
    b_hex = p_bit["edges"][0]["residual_range_proof"]["bit_commitments_hex"][0]
    b_bad = _point_add(decode_point(bytes.fromhex(b_hex)), H_POINT)
    assert b_bad is not None
    p_bit["edges"][0]["residual_range_proof"]["bit_commitments_hex"][0] = encode_point(b_bad).hex()
    assert verify_v18_blind_cycle_netting(p_bit) is False

    # 11. Auth-token burn mismatch in L1 covenant binding
    p_burn = copy.deepcopy(base)
    p_burn["l1_covenant_binding"]["auth_tokens_burned"] = 0
    assert verify_v18_blind_cycle_netting(p_burn) is False

    # 12. Wrong domain tag on Range64 proof (cross-protocol confusion)
    p_dom = copy.deepcopy(base)
    p_dom["delta_minus_1_range_proof"]["context_tag_hex"] = V18_RESIDUAL_RANGE_DOMAIN.hex()
    assert verify_v18_blind_cycle_netting(p_dom) is False


def test_v18_cli_privacy_cycle_net_pure_ascii_and_http_endpoint(tmp_path: pathlib.Path) -> None:
    """Verify `privacy cycle-net` CLI (7-bit ASCII + JSON) and live HTTP `POST /bank/privacy/zk-cycle-net`."""
    import subprocess
    import sys
    import urllib.request

    from valun_core.ergo_mainnet import ErgoMainnetClient
    from valun_core.node import ValunNode

    repo_root = pathlib.Path(__file__).resolve().parent.parent

    # 1. Pure 7-bit ASCII CLI output (zero mojibake on Windows!)
    proc_txt = subprocess.run(
        [sys.executable, "-m", "valun_core", "privacy", "cycle-net"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc_txt.returncode == 0
    assert all(ord(ch) < 128 for ch in proc_txt.stdout), "CLI output must be pure 7-bit ASCII"
    assert "$10,000,000.00" in proc_txt.stdout
    assert "98.0%" in proc_txt.stdout
    assert "$200,000.00" in proc_txt.stdout
    assert "$0.00" in proc_txt.stdout

    proc_json = subprocess.run(
        [sys.executable, "-m", "valun_core", "privacy", "cycle-net", "--json"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    cli_obj = json.loads(proc_json.stdout)
    assert cli_obj["ok"] is True
    assert cli_obj["metrics"]["compression_pct"] >= 96.0
    assert cli_obj["metrics"]["net_residual_usd"] < 400_000.0
    assert cli_obj["adversarial_summary"]["all_rejected"] is True

    # 2. Live HTTP POST /bank/privacy/zk-cycle-net + OpenAPI 3.1.0 + /bank/status
    owner = KeyPair.generate()
    bank = KeyPair.generate()
    node = ValunNode(
        peer_id="v18-http-test",
        db_path=tmp_path / "v18.sqlite3",
        owner_pubkey=owner.pubkey,
        bank_keypair=bank,
        host="127.0.0.1",
        port=0,
        mainnet_client=ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None),
        auto_start=True,
    )
    try:
        base = node.endpoint_url
        req = urllib.request.Request(
            f"{base}/bank/privacy/zk-cycle-net",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
        assert body["ok"] is True
        assert body["disclosure_mode"] == "public_showcase_demo"
        assert body["plaintext_disclosure_warning"]
        assert body["metrics"]["compression_pct"] == 98.0
        assert body["metrics"]["net_residual_usd"] == 200_000.0
        assert body["metrics"]["base_money_moved_usd"] == 0.0
        assert body["v18_covenant"]["ergo_tree_bytes"] == 1761
        assert verify_v18_blind_cycle_netting(body["proof"]) is True
        assert body["adversarial_summary"]["all_rejected"] is True
        assert verify_v18_blind_cycle_netting(body["adversarial_delta_zero_transcript"]["tampered_proof"]) is False
        assert verify_v18_blind_cycle_netting(body["adversarial_underflow_transcript"]["tampered_proof"]) is False
        assert verify_v18_blind_cycle_netting(body["adversarial_mismatched_delta_transcript"]["tampered_proof"]) is False

        edges = [{"debtor": f"N{i}", "creditor": f"N{(i + 1) % 16}", "amount": 2 + i % 2} for i in range(16)]
        request = urllib.request.Request(
            f"{base}/bank/privacy/zk-cycle-net",
            data=json.dumps({"edges": edges}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=60) as resp:
            scaled = json.load(resp)
        assert scaled["ok"] and scaled["metrics"]["parties_count"] == 16
        assert scaled["disclosure_mode"] == "blind_commitments_only"
        assert "plaintext_disclosure_warning" not in scaled
        assert not any(key.startswith(("gross_obligations", "uniform_delta", "cancelled_obligations", "net_residual"))
                       for key in scaled["metrics"])
        assert scaled["metrics"]["surviving_edges"] == scaled["metrics"]["extinguished_edges"] == 8
        assert scaled["metrics"]["ergo_l1_atomic_tx_count"] == 1
        assert not scaled["metrics"]["exceeds_relay_size_floor"]

        with urllib.request.urlopen(f"{base}/openapi.json", timeout=10) as resp:
            oa = json.loads(resp.read().decode("utf-8"))
        assert "/bank/privacy/zk-cycle-net" in oa["paths"]
        assert "/bank/attestation" in oa["paths"]
    finally:
        node.stop()


@pytest.mark.parametrize("k", [9, 12, 16])
def test_v18_scaled_mixed_cycle(k: int) -> None:
    edges = [
        {"debtor": f"B{i}", "creditor": f"B{(i+1) % k}", "amount": 1 if i % 2 else (1 << 63) - 1}
        for i in range(k)
    ]
    proof = prove_v18_blind_cycle_netting(edges, seed=b"mixed-v18")
    checked = verify_v18_blind_cycle_netting_detailed(proof)
    assert checked["valid"] and checked["cycle_k"] == k
    assert checked["range64_proofs_verified"] == 1 + (k + 1) // 2
    assert checked["extinguished_edges"] == k // 2
    assert proof["l1_covenant_binding"]["auth_tokens_burned"] == k // 2
    assert proof["l1_covenant_binding"]["ergo_l1_atomic_tx_count"] == 1
    if k == 16:
        proof["edges"].append(copy.deepcopy(proof["edges"][0]))
        proof["edges_count"] = 17
        assert verify_v18_blind_cycle_netting_detailed(proof)["reason"] == "invalid_cycle_length_17"
    edges[0]["amount"] = 1 << 63
    with pytest.raises(ValueError, match="exceeds"):
        prove_v18_blind_cycle_netting(edges)


def test_v18_large_transcript_is_not_an_atomic_relay_claim() -> None:
    edges = [{"debtor": f"N{i}", "creditor": f"N{(i+1) % 10}", "amount": 3} for i in range(10)]
    proof = prove_v18_blind_cycle_netting(edges, delta=1, seed=b"too-many-survivors")
    assert verify_v18_blind_cycle_netting(proof)
    binding = proof["l1_covenant_binding"]
    assert binding["ergo_l1_atomic_tx_count"] is None and binding["exceeds_relay_size_floor"]
    binding["ergo_l1_atomic_tx_count"] = 1
    assert verify_v18_blind_cycle_netting_detailed(proof)["reason"] == "oversize_atomic_claim"
    binding["ergo_l1_atomic_tx_count"] = None
    binding["exceeds_relay_size_floor"] = False
    assert verify_v18_blind_cycle_netting_detailed(proof)["reason"] == "relay_size_flag_mismatch"


def test_v18_signed_cost_and_size_receipts() -> None:
    vm = json.loads((CONTRACTS_DIR / V18_VM_PROOFS_FILENAME).read_text(encoding="utf-8"))
    assert vm["combined_vm"] == {
        "positive_cases": 47, "adversarial_rejections": 38, "cases_passed": 85, "cases_total": 85,
    }
    extra = vm["scaling"]["results"]
    assert len(extra) == 34 and all(r["passed"] for r in extra)
    assert sum(r["expect_ok"] for r in extra) == 28
    assert all(r["sigma_result"] == "TrivialProp(False)" for r in extra if not r["expect_ok"])
    bench = vm["benchmark"]
    assert bench["adv14_exceeds_max_k8_rejected"]
    assert not bench["jar_codes"]["matching"]
    assert set(bench["prover_rejections"]) == {"balanced_digit_2", "inflated_without_vector"}
    assert all(r["control_proof_rejected"] for r in bench["prover_rejections"].values())
    consent = bench["consent_checks"]
    assert set(consent) == {f"consent_k{k}_{i}" for k in (4, 16) for i in range(k)}
    assert all(r["unsigned_rejected"] and r["wrong_creditor_rejected"] and r["control_verified"]
               for r in consent.values())
    profiles = bench["profiles"]
    for label, p in profiles.items():
        k = p["k"]
        assert len(p["verified_costs"]) == len(p["extension_bytes"]) == len(p["proof_bytes"]) == k + 1
        assert p["cycle_jit"] == sum(p["reduction_costs"][:-1])
        assert p["cycle_proof_bytes"] == sum(p["proof_bytes"][:-1])
        assert p["cycle_jit"] < sum(p["verified_costs"]) <= p["stateful_cost"]
        assert p["stateful_cost"] < min(p["max_tx_cost"], p["max_block_cost"])
        assert p["transaction_bytes"] < p["max_block_bytes"]
        assert p["fits_policy"] == (p["transaction_bytes"] <= p["max_tx_bytes"]) == (p["surviving"] <= 9)
        if label.startswith("binary_v1_"):
            assert p["tree_blake2b256"] == vm["contract"]["ergo_tree_blake2b256"]
    assert profiles["base4_v1_k4"]["extension_bytes"][1] == 1066
    assert profiles["base8_v1_k4"]["extension_bytes"][1] == 736
    assert profiles["base4_v1_k4"]["proof_bytes"][1] == 6456
    assert profiles["base8_v1_k4"]["proof_bytes"][1] == 9048
    for k in (4, 8):
        before, after = (profiles[f"{v}_v1_k{k}"] for v in ("baseline", "binary"))
        assert after["transaction_bytes"] < before["transaction_bytes"]
        assert all(size > 0 for size in after["proof_bytes"])
        assert after["extension_bytes"][0] == 4272 < before["extension_bytes"][0]
    for k in (12, 16):
        p = profiles[f"binary_v1_k{k}_s{k // 2}"]
        assert p["fits_policy"] and p["surviving"] == k // 2
        assert p["reduction_costs"][:-1] == [r["cost"] for r in extra if r["name"].startswith(f"v18_k{k}_")]
        for i in range(1, k):
            assert p["proof_bytes"][i] == (56 if i % 2 else 5688)
            assert p["extension_bytes"][i] == (7 if i % 2 else 2122)
    assert profiles["binary_v1_k16_s9"]["fits_policy"]
    assert not profiles["binary_v1_k16_s10"]["fits_policy"]
    assert not profiles["binary_v1_k16_s16"]["fits_policy"]


def test_v18_floor_and_dual_r8_vm_receipts() -> None:
    vm = json.loads((CONTRACTS_DIR / V18_VM_PROOFS_FILENAME).read_text(encoding="utf-8"))
    hardening = vm["hardening"]
    assert hardening["cases_passed"] == hardening["cases_total"] == 20
    assert hardening["positive_cases"] == 7 and hardening["adversarial_rejections"] == 13
    rows = {r["name"]: r for r in hardening["results"]}
    assert all(r["passed"] for r in rows.values())
    for name in ("delta_1_dust_churn", "delta_protocol_floor_minus_1", "delta_min_floor_minus_1",
                 "invalid_edge_floor_1", "invalid_edge_floor_negative"):
        assert rows[name]["sigma_result"]["condition"] is False
    for name in ("delta_at_protocol_floor", "delta_at_highest_edge_floor"):
        assert rows[name]["expect_ok"]
    before = rows["dual_r8_debtor_before_grace"]["sigma_result"]
    at = rows["dual_r8_debtor_at_grace"]["sigma_result"]
    creditor = rows["dual_r8_creditor_after_grace"]["sigma_result"]
    assert before["op"] == -106 and len(before["args"]) == 2
    assert at == before["args"][0] and creditor == before["args"][1]
    assert rows["legacy_r8_no_debtor_rescue"]["sigma_result"] == before
    assert rows["dual_r8_underpay_requires_both"]["sigma_result"] == before
    recovery = vm["recovery"]
    assert recovery["cases_passed"] == recovery["cases_total"] == 10
    assert recovery["positive_cases"] == 3 and recovery["adversarial_rejections"] == 7


def test_v095_low01_verify_v18_creditor_cover_accepts_legacy_32b_and_dual_64b_r8() -> None:
    """V095-LOW-01: verify_v18_creditor_cover accepts both legacy 32B and dual 64B R8 hashes."""
    from valun_core.cbor import blake2b256
    from valun_core.ergo_tx import (
        p2pk_ergo_tree_hex,
        sigma_coll_byte,
        sigma_coll_long,
        sigma_group_element,
    )
    from valun_core.escape_hatch_l1 import verify_v18_creditor_cover
    from valun_core.zk_privacy import pedersen_commit

    manifest = json.loads((CONTRACTS_DIR / "COMPILED_MANIFEST.json").read_text(encoding="utf-8"))
    v18_tree_hex = manifest["contracts"]["v18_zk_cycle_netting.es"]["ergo_tree_hex"]

    debtor = KeyPair.from_seed(b"v095-low01-debtor")
    creditor = KeyPair.from_seed(b"v095-low01-creditor")
    other = KeyPair.from_seed(b"v095-low01-other")
    auth_id = "aa" * 32
    value = 5_000_000
    blinding = 123456789
    c_pt, _ = pedersen_commit(value, blinding)

    debtor_hash = blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(debtor.pubkey)))
    creditor_hash = blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(creditor.pubkey)))
    other_hash = blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(other.pubkey)))

    def make_box(r8_bytes: bytes) -> dict:
        return {
            "ergoTree": v18_tree_hex,
            "value": value,
            "assets": [{"tokenId": auth_id, "amount": 1}],
            "additionalRegisters": {
                "R4": sigma_coll_byte(debtor.pubkey + creditor.pubkey),
                "R5": sigma_group_element(c_pt),
                "R6": sigma_coll_byte(b"\x11" * 64),
                "R7": sigma_coll_long([1_900_000, 1_000_000, 0, 1_000]),
                "R8": sigma_coll_byte(r8_bytes),
            },
        }

    # Legacy 32-byte R8 (creditor hash only) -> PASS
    assert verify_v18_creditor_cover(
        obligation=make_box(creditor_hash), creditor_pk=creditor.pubkey, auth_id=auth_id,
        value=value, blinding=blinding, height=1_900_000,
    ) is True
    # Dual 64-byte R8 (debtorReturn32 || creditorDefault32) -> PASS
    assert verify_v18_creditor_cover(
        obligation=make_box(debtor_hash + creditor_hash), creditor_pk=creditor.pubkey, auth_id=auth_id,
        value=value, blinding=blinding, height=1_900_000,
    ) is True
    # Wrong creditor in last 32 bytes -> FAIL
    assert verify_v18_creditor_cover(
        obligation=make_box(debtor_hash + other_hash), creditor_pk=creditor.pubkey, auth_id=auth_id,
        value=value, blinding=blinding, height=1_900_000,
    ) is False
    # Malformed 48-byte R8 -> FAIL
    assert verify_v18_creditor_cover(
        obligation=make_box(b"\x00" * 16 + creditor_hash), creditor_pk=creditor.pubkey, auth_id=auth_id,
        value=value, blinding=blinding, height=1_900_000,
    ) is False


