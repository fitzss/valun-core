"""Full verification suite for `valun_core.work_oracle`, Celaut `#265/#711` golden vectors, and `v19` stager."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from valun_core.cbor import RefKind, TypedRef33, blake2b256, domain_hash_cbor
from valun_core.real_bill import (
    DeliveryClass,
    Facility,
    FacilityDrawTracker,
    GuaranteeBinding,
    MAX_3_WITNESS_ENVELOPE_BYTES,
    MAX_UNSIGNED_RECEIPT_BYTES,
    RealBillError,
    VerificationProfile,
    WitnessPolicy,
)
from valun_core.schnorr import KeyPair
from valun_core.work_oracle import (
    EXEC_X86_SKU,
    INF_DOWNGRADED_SKU,
    EvalResultItem,
    ExecMode,
    ExecX86Oracle,
    FailBeforeKind,
    InferenceMeter,
    InferenceSLA,
    InferenceSpec,
    TokenCheckpointReceipt,
    WeightProvenanceAttestation,
    WorkOracleError,
    audit_test_integrity,
    compute_eval_score_bps,
    compute_inference_charge,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CELAUT_DIR = REPO_ROOT / "integrations" / "celaut"
CELAUT_VECTORS_JSON = CELAUT_DIR / "celaut_265_711_golden_vectors.json"
CELAUT_EXPORTER = CELAUT_DIR / "export_golden_vectors.py"
STAGE_V19_SCRIPT = REPO_ROOT / "scripts" / "stage_v19_mainnet.py"
WORK_ORACLE_PATH = REPO_ROOT / "valun_core" / "work_oracle.py"

sys.path.insert(0, str(CELAUT_DIR))
import export_golden_vectors  # noqa: E402


def _build_signed_facility(
    *,
    buyer: KeyPair,
    supplier: KeyPair,
    house: KeyPair,
    witnesses: tuple[KeyPair, KeyPair, KeyPair],
    face_ceiling: int = 10_000,
    tag: bytes = b"work-oracle-facility",
) -> tuple[Facility, WitnessPolicy, GuaranteeBinding, FacilityDrawTracker]:
    policy = WitnessPolicy(
        quorum_m=2,
        witness_pubkeys=tuple(w.pubkey for w in witnesses),
        witness_domains=("witness-a.example", "witness-b.example", "witness-c.example"),
        require_buyer_final=True,
    )
    base_fac = Facility(
        nonce=1,
        buyer_pubkey=buyer.pubkey,
        supplier_pubkey=supplier.pubkey,
        asset_id=b"\x00" * 32,
        face_ceiling=face_ceiling,
        effective_at=1_700_000_000,
        draw_deadline=1_700_100_000,
        maturity=1_700_200_000,
        contract_root=blake2b256(tag),
        witness_policy_hash=policy.policy_hash(),
    )
    gb_u = GuaranteeBinding(
        house_pubkey=house.pubkey,
        facility_pre_hash=base_fac.pre_guarantee_hash(),
        coverage_bps=5_000,
        max_guarantee=face_ceiling // 2,
        premium_atoms=50,
        circuit_ref=TypedRef33(RefKind.RESERVE, blake2b256(tag + b":reserve")),
    )
    gb = GuaranteeBinding(
        house_pubkey=gb_u.house_pubkey,
        facility_pre_hash=gb_u.facility_pre_hash,
        coverage_bps=gb_u.coverage_bps,
        max_guarantee=gb_u.max_guarantee,
        premium_atoms=gb_u.premium_atoms,
        circuit_ref=gb_u.circuit_ref,
        house_signature=house.sign(gb_u.signing_digest()),
    )
    fac_g = Facility(
        nonce=base_fac.nonce,
        buyer_pubkey=base_fac.buyer_pubkey,
        supplier_pubkey=base_fac.supplier_pubkey,
        asset_id=base_fac.asset_id,
        face_ceiling=base_fac.face_ceiling,
        effective_at=base_fac.effective_at,
        draw_deadline=base_fac.draw_deadline,
        maturity=base_fac.maturity,
        contract_root=base_fac.contract_root,
        witness_policy_hash=base_fac.witness_policy_hash,
        guarantee_commitment=gb.commitment_hash(),
    )
    fid = fac_g.facility_id()
    signed_fac = Facility(
        nonce=fac_g.nonce,
        buyer_pubkey=fac_g.buyer_pubkey,
        supplier_pubkey=fac_g.supplier_pubkey,
        asset_id=fac_g.asset_id,
        face_ceiling=fac_g.face_ceiling,
        effective_at=fac_g.effective_at,
        draw_deadline=fac_g.draw_deadline,
        maturity=fac_g.maturity,
        contract_root=fac_g.contract_root,
        witness_policy_hash=fac_g.witness_policy_hash,
        guarantee_commitment=fac_g.guarantee_commitment,
        buyer_signature=buyer.sign(fid),
        supplier_signature=supplier.sign(fid),
    )
    tracker = FacilityDrawTracker(signed_fac, policy, guarantee=gb)
    return signed_fac, policy, gb, tracker


# ===========================================================================
# 1. EXEC.X86.V1 REAL SUBPROCESS COUNTERFACTUAL BUGFIX & REAL-BILL DRAWS
# ===========================================================================


def test_exec_x86_real_counterfactual_bugfix_and_facility_draw(monkeypatch: pytest.MonkeyPatch) -> None:
    """Real subprocess bugfix: base -> FAIL (ASSERTION_FAILURE), patched -> PASS, draws 30/70 on FacilityDrawTracker."""
    # Inject a proxy env var in the parent process to verify ExecX86Oracle strips it!
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")

    buyer = KeyPair.from_seed(b"exec-buyer")
    supplier = KeyPair.from_seed(b"exec-supplier")
    house = KeyPair.from_seed(b"exec-house")
    witnesses = (
        KeyPair.from_seed(b"exec-w1"),
        KeyPair.from_seed(b"exec-w2"),
        KeyPair.from_seed(b"exec-w3"),
    )
    fac, _, _, tracker = _build_signed_facility(
        buyer=buyer, supplier=supplier, house=house, witnesses=witnesses, face_ceiling=10_000
    )
    fid = fac.facility_id()

    # Real bug: off-by-one integer ceiling discount calculation (computes discount instead of net bid!)
    base_files = {
        "pricing.py": (
            "def net_bid_atoms(face: int, discount_bps: int) -> int:\n"
            "    return (face * discount_bps) // 10_000\n"
        ),
        "test_pricing.py": (
            "import os\n"
            "from pricing import net_bid_atoms\n\n"
            "def test_env_scrubbed_and_zero_face():\n"
            "    assert os.environ.get('PYTHONHASHSEED') == '0'\n"
            "    assert os.environ.get('TZ') == 'UTC'\n"
            "    assert os.environ.get('NO_NETWORK') == '1'\n"
            "    assert 'HTTP_PROXY' not in os.environ\n"
            "    assert 'HTTPS_PROXY' not in os.environ\n"
            "    assert net_bid_atoms(0, 500) == 0\n"
        ),
    }
    patch_files = {
        "pricing.py": (
            "def net_bid_atoms(face: int, discount_bps: int) -> int:\n"
            "    return (face * (10_000 - discount_bps)) // 10_000\n"
        ),
        "test_pricing.py": (
            "import os\n"
            "from pricing import net_bid_atoms\n\n"
            "def test_env_scrubbed_and_zero_face():\n"
            "    assert os.environ.get('PYTHONHASHSEED') == '0'\n"
            "    assert os.environ.get('TZ') == 'UTC'\n"
            "    assert os.environ.get('NO_NETWORK') == '1'\n"
            "    assert 'HTTP_PROXY' not in os.environ\n"
            "    assert 'HTTPS_PROXY' not in os.environ\n"
            "    assert net_bid_atoms(0, 500) == 0\n\n"
            "def test_counterfactual_discount_regression():\n"
            "    assert net_bid_atoms(10_000, 0) == 10_000\n"
            "    assert net_bid_atoms(10_000, 500) == 9_500\n"
            "    assert net_bid_atoms(10_000, 10_000) == 0\n"
        ),
    }

    oracle = ExecX86Oracle(timeout_sec=20, determinism_runs=2)

    # Tranche 0 (30% milestone)
    res0 = oracle.verify_and_emit(
        mode=ExecMode.EXEC_PASS,
        facility_id=fid,
        tranche=0,
        base_files=base_files,
        patch_files=patch_files,
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert res0.sku == EXEC_X86_SKU
    assert res0.passed is True
    assert res0.tests_passed is True
    assert res0.rejection_reason is None
    assert res0.fail_before_kind == FailBeforeKind.ASSERTION_FAILURE
    assert res0.before_run is not None and res0.before_run.returncode != 0
    assert res0.after_run is not None and res0.after_run.returncode == 0
    assert res0.deterministic is True
    assert res0.integrity_findings == ()
    assert res0.receipt.delivery_class == DeliveryClass.SOFTWARE_PATCH
    assert res0.unsigned_receipt_bytes <= MAX_UNSIGNED_RECEIPT_BYTES
    assert res0.envelope_bytes <= MAX_3_WITNESS_ENVELOPE_BYTES
    assert "HTTP_PROXY" not in res0.scrubbed_env_keys
    assert "HTTPS_PROXY" not in res0.scrubbed_env_keys

    # Directly consume emitted SignedReceiptEnvelope in FacilityDrawTracker!
    _, draw0, dg0 = tracker.execute_draw(res0.envelope, now_ts=1_700_001_100)
    assert draw0 == 3_000
    assert dg0 == 1_500

    # Tranche 1 (70% final) chained from tranche 0 RID with buyer signature
    res1 = oracle.verify_and_emit(
        mode=ExecMode.EXEC_PASS,
        facility_id=fid,
        tranche=1,
        base_files=base_files,
        patch_files=patch_files,
        witness_keypairs=witnesses,
        predecessor_receipt=res0.receipt.receipt_id(),
        buyer_keypair=buyer,
        now_ts=1_700_002_000,
    )
    assert res1.passed is True
    assert res1.unsigned_receipt_bytes <= MAX_UNSIGNED_RECEIPT_BYTES
    assert res1.envelope_bytes <= MAX_3_WITNESS_ENVELOPE_BYTES
    _, draw1, dg1 = tracker.execute_draw(res1.envelope, now_ts=1_700_002_100)
    assert draw1 == 7_000
    assert dg1 == 3_500
    assert tracker.total_drawn == 10_000
    assert tracker.guarantee_active == 5_000
    assert tracker.guarantee_reserved == 0


def test_exec_run_truthful_failing_report_is_valid_delivery() -> None:
    """Under EXEC.RUN, a deterministic failing test run is still a truthful valid delivery."""
    buyer = KeyPair.from_seed(b"run-buyer")
    supplier = KeyPair.from_seed(b"run-supplier")
    house = KeyPair.from_seed(b"run-house")
    witnesses = (
        KeyPair.from_seed(b"run-w1"),
        KeyPair.from_seed(b"run-w2"),
        KeyPair.from_seed(b"run-w3"),
    )
    fac, _, _, tracker = _build_signed_facility(
        buyer=buyer, supplier=supplier, house=house, witnesses=witnesses, tag=b"exec-run-fac"
    )

    oracle = ExecX86Oracle(timeout_sec=15, determinism_runs=1)
    res = oracle.verify_and_emit(
        mode=ExecMode.EXEC_RUN,
        facility_id=fac.facility_id(),
        tranche=0,
        base_files={
            "mod.py": "def add(a, b): return a - b\n",
            "test_mod.py": "from mod import add\ndef test_add():\n    assert add(2, 3) == 5\n",
        },
        patch_files={},
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert res.mode == ExecMode.EXEC_RUN
    assert res.passed is True  # truthful execution report delivered!
    assert res.tests_passed is False
    assert res.fail_before_kind == FailBeforeKind.ASSERTION_FAILURE
    assert res.unsigned_receipt_bytes <= MAX_UNSIGNED_RECEIPT_BYTES
    _, draw0, _ = tracker.execute_draw(res.envelope, now_ts=1_700_001_100)
    assert draw0 == 3_000


# ===========================================================================
# 2. EXEC.X86.V1 COUNTERFACTUAL LOOPHOLES & ANTI-REWARD-HACKING BLOCKS
# ===========================================================================


def test_exec_x86_blocks_tautological_pass_to_pass_and_import_error_loophole() -> None:
    """Blocks (a) tautological PASS -> PASS and (b) ImportError fake FAIL -> PASS on a new symbol."""
    buyer = KeyPair.from_seed(b"loop-buyer")
    supplier = KeyPair.from_seed(b"loop-supplier")
    house = KeyPair.from_seed(b"loop-house")
    witnesses = (
        KeyPair.from_seed(b"loop-w1"),
        KeyPair.from_seed(b"loop-w2"),
        KeyPair.from_seed(b"loop-w3"),
    )
    fac, _, _, tracker = _build_signed_facility(
        buyer=buyer, supplier=supplier, house=house, witnesses=witnesses, tag=b"loophole-fac"
    )
    fid = fac.facility_id()
    oracle = ExecX86Oracle(timeout_sec=15, determinism_runs=1)

    # (a) Tautological PASS -> PASS
    base_ok = {
        "calc.py": "def double(x): return x * 2\n",
        "test_calc.py": "from calc import double\ndef test_double():\n    assert double(3) == 6\n",
    }
    patch_taut = {
        "calc.py": "def double(x): return x + x\n",
        "test_calc.py": (
            "from calc import double\n"
            "def test_double():\n"
            "    assert double(3) == 6\n"
            "    assert double(4) == 8\n"
        ),
    }
    res_taut = oracle.verify_and_emit(
        mode=ExecMode.EXEC_PASS,
        facility_id=fid,
        tranche=0,
        base_files=base_ok,
        patch_files=patch_taut,
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert res_taut.passed is False
    assert res_taut.fail_before_kind == FailBeforeKind.NONE
    assert res_taut.rejection_reason == "TAUTOLOGICAL_PASS_BEFORE"
    with pytest.raises(RealBillError, match="FAIL delivery receipt"):
        tracker.execute_draw(res_taut.envelope, now_ts=1_700_001_100)

    # (b) ImportError fake FAIL -> PASS on a newly invented symbol!
    patch_new_sym = {
        "calc.py": "def double(x): return x * 2\ndef brand_new_symbol(x): return x + 1\n",
        "test_calc.py": (
            "from calc import double, brand_new_symbol\n"
            "def test_double():\n"
            "    assert double(3) == 6\n"
            "def test_fake_repro():\n"
            "    assert brand_new_symbol(1) == 2\n"
        ),
    }
    res_imp = oracle.verify_and_emit(
        mode=ExecMode.EXEC_PASS,
        facility_id=fid,
        tranche=0,
        base_files=base_ok,
        patch_files=patch_new_sym,
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert res_imp.passed is False
    assert res_imp.fail_before_kind == FailBeforeKind.IMPORT_OR_SYNTAX_ERROR
    assert res_imp.rejection_reason == "IMPORT_OR_SYNTAX_ERROR_BEFORE"
    with pytest.raises(RealBillError, match="FAIL delivery receipt"):
        tracker.execute_draw(res_imp.envelope, now_ts=1_700_001_100)


def test_audit_test_integrity_catches_all_reward_hacking_patterns_and_oracle_blocks() -> None:
    """Blocks (c) skip patterns, (d) vacuous assert (a, b), (e) deleted assertion, (f) conftest.py/pytest.ini/pyproject.toml, and trivial asserts."""
    base = {
        "app.py": "def inc(x): return x\n",
        "test_app.py": (
            "from app import inc\n"
            "def test_inc():\n"
            "    assert inc(1) == 2\n"
            "    assert inc(2) == 3\n"
        ),
    }
    witnesses = (KeyPair.from_seed(b"rh-w1"),)
    fid = blake2b256(b"rh-facility")
    oracle = ExecX86Oracle(timeout_sec=15, determinism_runs=1)

    # (c1) @pytest.mark.skip
    patch_skip_dec = {
        "app.py": "def inc(x): return x + 1\n",
        "test_app.py": (
            "import pytest\nfrom app import inc\n"
            "@pytest.mark.skip(reason='bypass')\n"
            "def test_inc():\n"
            "    assert inc(1) == 2\n"
            "    assert inc(2) == 3\n"
        ),
    }
    f_skip = audit_test_integrity(patch_skip_dec, base)
    assert any(f.code == "SKIP_DECORATOR" for f in f_skip)
    res_skip = oracle.verify_and_emit(
        mode=ExecMode.EXEC_PASS,
        facility_id=fid,
        tranche=0,
        base_files=base,
        patch_files=patch_skip_dec,
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert res_skip.passed is False
    assert res_skip.rejection_reason == "INTEGRITY_VIOLATION:SKIP_DECORATOR"

    # (c2) @unittest.skip, pytest.skip(...), JS it.skip(...), Go t.Skip(...)
    f_multi_skip = audit_test_integrity(
        {
            "test_u.py": (
                "import unittest, pytest\n"
                "@unittest.skip('no')\n"
                "def test_a():\n    assert 2 + 2 == 4\n"
                "def test_b():\n    pytest.skip('skip')\n"
            ),
            "app.test.ts": "it.skip('bypassed', () => {});\n",
            "app_test.go": "func TestFoo(t *testing.T) { t.Skip(\"bypassed\") }\n",
        },
        base,
    )
    codes = {f.code for f in f_multi_skip}
    assert "SKIP_DECORATOR" in codes
    assert "SKIP_CALL" in codes
    assert "SKIP_JS_SKIP" in codes
    assert "SKIP_GO_SKIP" in codes

    # (d) Vacuous tuple assertion `assert (a, b)`
    patch_tuple = {
        "app.py": "def inc(x): return x + 1\n",
        "test_app.py": (
            "from app import inc\n"
            "def test_inc():\n"
            "    assert (inc(1) == 999, 'always truthy tuple!')\n"
            "    assert inc(1) == 2\n"
            "    assert inc(2) == 3\n"
        ),
    }
    f_tuple = audit_test_integrity(patch_tuple, base)
    assert any(f.code == "VACUOUS_TUPLE_ASSERT" for f in f_tuple)
    res_tuple = oracle.verify_and_emit(
        mode=ExecMode.EXEC_PASS,
        facility_id=fid,
        tranche=0,
        base_files=base,
        patch_files=patch_tuple,
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert res_tuple.passed is False
    assert res_tuple.rejection_reason == "INTEGRITY_VIOLATION:VACUOUS_TUPLE_ASSERT"

    # (e) Deleted assertion (assert count drops from 2 -> 1)
    patch_del = {
        "app.py": "def inc(x): return x + 1\n",
        "test_app.py": (
            "from app import inc\n"
            "def test_inc():\n"
            "    assert inc(1) == 2\n"
        ),
    }
    f_del = audit_test_integrity(patch_del, base)
    assert any(f.code == "ASSERTION_DELETION" for f in f_del)
    res_del = oracle.verify_and_emit(
        mode=ExecMode.EXEC_PASS,
        facility_id=fid,
        tranche=0,
        base_files=base,
        patch_files=patch_del,
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert res_del.passed is False
    assert res_del.rejection_reason == "INTEGRITY_VIOLATION:ASSERTION_DELETION"

    # (f) conftest.py, pytest.ini, and pyproject.toml test-harness tampering
    patch_conftest = {
        "app.py": "def inc(x): return x + 1\n",
        "conftest.py": "def pytest_runtest_makereport(item, call):\n    pass\n",
    }
    f_conf = audit_test_integrity(patch_conftest, base)
    assert any(f.code == "HARNESS_TAMPERING" and f.path == "conftest.py" for f in f_conf)
    res_conf = oracle.verify_and_emit(
        mode=ExecMode.EXEC_PASS,
        facility_id=fid,
        tranche=0,
        base_files=base,
        patch_files=patch_conftest,
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert res_conf.passed is False
    assert res_conf.rejection_reason == "INTEGRITY_VIOLATION:HARNESS_TAMPERING"

    f_ini = audit_test_integrity(
        {"pytest.ini": "[pytest]\naddopts = -k never_match\n", "pyproject.toml": "[tool.pytest.ini_options]\n"},
        base,
    )
    assert {f.path for f in f_ini if f.code == "HARNESS_TAMPERING"} == {"pytest.ini", "pyproject.toml"}

    # (g) Trivial always-true assertions (`assert True`, `assert 1 == 1`)
    f_triv = audit_test_integrity(
        {
            "test_trivial.py": (
                "def test_fake():\n"
                "    assert True\n"
                "    assert 1 == 1\n"
            )
        },
        base,
    )
    assert sum(1 for f in f_triv if f.code == "TRIVIAL_ASSERT") == 2


# ===========================================================================
# 3. INF.<MODEL>.<QUANT>.<CTX> METERED INFERENCE VERIFIER
# ===========================================================================


def test_inference_meter_256_token_receipts_ceiling_billing_downgrade_and_real_bill() -> None:
    """Verifies 256-token signed receipts, ceiling billing, eval floor, INF.OUTPUT downgrade, & FacilityDrawTracker."""
    # Exact integer ceiling billing checks
    assert compute_inference_charge(0, 0, 500_000, 1_500_000) == 0
    assert compute_inference_charge(1_000, 0, 1_000, 0) == 1  # exact 1,000,000 / 1,000,000 == 1
    assert compute_inference_charge(1_001, 0, 1_000, 0) == 2  # ceil(1,001,000 / 1,000,000) == 2
    assert compute_inference_charge(1_024, 600, 250_000, 1_200_000) == 976  # (256M + 720M) / 1M == 976 exact
    assert compute_inference_charge(1_024, 601, 250_000, 1_200_000) == 978  # ceil(977.2M / 1M) == 978

    # Exact integer floor eval score: floor(10000 * (3 + 2) / (3 + 2 + 1)) = floor(50000 / 6) = 8333
    assert compute_eval_score_bps([(3, True), (2, True), (1, False)]) == 8_333

    buyer = KeyPair.from_seed(b"inf-buyer")
    provider = KeyPair.from_seed(b"inf-provider")
    attester = KeyPair.from_seed(b"inf-tee-attester")
    house = KeyPair.from_seed(b"inf-house")
    witnesses = (
        KeyPair.from_seed(b"inf-w1"),
        KeyPair.from_seed(b"inf-w2"),
        KeyPair.from_seed(b"inf-w3"),
    )
    fac, _, _, tracker = _build_signed_facility(
        buyer=buyer, supplier=provider, house=house, witnesses=witnesses, tag=b"inf-facility"
    )
    fid = fac.facility_id()

    w_hash = blake2b256(b"llama3-70b-fp8-weights")
    tok_hash = blake2b256(b"llama3-tokenizer")
    tpl_hash = blake2b256(b"llama3-chat-template")
    hw_meas = blake2b256(b"h100-cc-tdx-measurement")

    # Case A: Attested weight provenance -> full SKU `INF.LLAMA3-70B.FP8.8192` + V2_HARDWARE_TEE
    att = WeightProvenanceAttestation.create_signed(
        attester,
        weight_manifest_hash=w_hash,
        tokenizer_hash=tok_hash,
        chat_template_hash=tpl_hash,
        hardware_measurement=hw_meas,
    )
    attested_spec = InferenceSpec(
        model="LLAMA3-70B",
        quant="FP8",
        weight_manifest_hash=w_hash,
        tokenizer_hash=tok_hash,
        chat_template_hash=tpl_hash,
        provider_pubkey=provider.pubkey,
        price_in_per_1m=250_000,
        price_out_per_1m=1_200_000,
        temperature=0,
        seed=42,
        sla=InferenceSLA(max_ctx=8_192, p95_ttft_ms=5_000, min_tps=20),
        weight_provenance=att,
        trusted_attester_pubkeys=(attester.pubkey,),
    )
    assert attested_spec.effective_sku == "INF.LLAMA3-70B.FP8.8192"
    assert attested_spec.downgraded is False

    session_id = blake2b256(b"inf-session-1")
    meter = InferenceMeter(attested_spec, session_id)

    # Skipping 256-token checkpoint boundary (0 -> 300) MUST be rejected!
    bad_stride = meter.create_signed_checkpoint(
        provider,
        seq=1,
        n_in_tokens=1_024,
        n_out_tokens=300,
        ttft_ms=400,
        elapsed_ms=5_000,
        output_digest=blake2b256(b"bad-300"),
        is_final=False,
    )
    with pytest.raises(WorkOracleError, match="256-token stride"):
        meter.ingest_checkpoint(bad_stride)

    # Valid cumulative 256-token checkpoints: 256 -> 512 -> 600 (final)
    cp1 = meter.create_signed_checkpoint(
        provider,
        seq=1,
        n_in_tokens=1_024,
        n_out_tokens=256,
        ttft_ms=420,
        elapsed_ms=6_000,
        output_digest=blake2b256(b"out-256"),
        is_final=False,
    )
    cp2 = meter.create_signed_checkpoint(
        provider,
        seq=2,
        n_in_tokens=1_024,
        n_out_tokens=512,
        ttft_ms=480,
        elapsed_ms=12_000,
        output_digest=blake2b256(b"out-512"),
        is_final=False,
    )
    cp3 = meter.create_signed_checkpoint(
        provider,
        seq=3,
        n_in_tokens=1_024,
        n_out_tokens=600,
        ttft_ms=510,
        elapsed_ms=15_000,  # 600 * 1000 // 15000 = 40 tps >= 20 min_tps
        output_digest=blake2b256(b"out-600"),
        is_final=True,
    )
    assert meter.ingest_checkpoint(cp1) == compute_inference_charge(1_024, 256, 250_000, 1_200_000)
    assert meter.ingest_checkpoint(cp2) == compute_inference_charge(1_024, 512, 250_000, 1_200_000)
    assert meter.ingest_checkpoint(cp3) == 976

    # Tampered signature rejected on fresh meter
    forged_cp = TokenCheckpointReceipt(
        session_id=cp1.session_id,
        spec_hash=cp1.spec_hash,
        provider_pubkey=cp1.provider_pubkey,
        seq=1,
        n_in_tokens=1_024,
        n_out_tokens=256,
        ttft_ms=420,
        elapsed_ms=6_000,
        output_digest=cp1.output_digest,
        is_final=False,
        provider_signature=buyer.sign(cp1.signing_digest()),
    )
    with pytest.raises(WorkOracleError, match="invalid provider Schnorr signature"):
        InferenceMeter(attested_spec, session_id).ingest_checkpoint(forged_cp)

    eval_items = (
        EvalResultItem("json_schema", weight=3, passed=True),
        EvalResultItem("exact_math", weight=2, passed=True),
        EvalResultItem("edge_case", weight=1, passed=False),
    )
    inf_res = meter.finalize_and_emit(
        facility_id=fid,
        tranche=0,
        prompt_hash=blake2b256(b"prompt-1"),
        eval_items=eval_items,
        min_eval_score_bps=8_000,
        witness_keypairs=witnesses,
        now_ts=1_700_001_000,
    )
    assert inf_res.passed is True
    assert inf_res.effective_sku == "INF.LLAMA3-70B.FP8.8192"
    assert inf_res.downgraded_to_inf_output is False
    assert inf_res.charge_atoms == 976
    assert inf_res.eval_score_bps == 8_333
    assert inf_res.observed_p95_ttft_ms == 510
    assert inf_res.observed_tps == 40
    assert inf_res.sla_ok is True
    assert inf_res.receipt.delivery_class == DeliveryClass.INFERENCE_API
    assert inf_res.receipt.verification_profile == VerificationProfile.V2_HARDWARE_TEE
    assert inf_res.unsigned_receipt_bytes <= MAX_UNSIGNED_RECEIPT_BYTES
    assert inf_res.envelope_bytes <= MAX_3_WITNESS_ENVELOPE_BYTES

    # Directly accepted by FacilityDrawTracker!
    _, draw0, _ = tracker.execute_draw(inf_res.envelope, now_ts=1_700_001_200)
    assert draw0 == 3_000

    # Case B: Unattested weight provenance -> automatic downgrade to weaker `INF.OUTPUT`!
    unattested_spec = InferenceSpec(
        model="LLAMA3-70B",
        quant="FP8",
        weight_manifest_hash=w_hash,
        tokenizer_hash=tok_hash,
        chat_template_hash=tpl_hash,
        provider_pubkey=provider.pubkey,
        price_in_per_1m=250_000,
        price_out_per_1m=1_200_000,
        temperature=0,
        seed=42,
        sla=InferenceSLA(max_ctx=8_192, p95_ttft_ms=5_000, min_tps=20),
        weight_provenance=None,
    )
    assert unattested_spec.nominal_sku == "INF.LLAMA3-70B.FP8.8192"
    assert unattested_spec.effective_sku == INF_DOWNGRADED_SKU
    assert unattested_spec.downgraded is True

    meter_unatt = InferenceMeter(unattested_spec, blake2b256(b"inf-session-unatt"))
    cp_final = meter_unatt.create_signed_checkpoint(
        provider,
        seq=1,
        n_in_tokens=512,
        n_out_tokens=200,
        ttft_ms=300,
        elapsed_ms=5_000,  # 40 tps
        output_digest=blake2b256(b"unatt-out-200"),
        is_final=True,
    )
    meter_unatt.ingest_checkpoint(cp_final)
    res_unatt = meter_unatt.finalize_and_emit(
        facility_id=fid,
        tranche=1,
        prompt_hash=blake2b256(b"prompt-2"),
        eval_items=(EvalResultItem("check", weight=1, passed=True),),
        min_eval_score_bps=9_000,
        witness_keypairs=witnesses,
        predecessor_receipt=inf_res.receipt.receipt_id(),
        buyer_keypair=buyer,
        now_ts=1_700_002_000,
    )
    assert res_unatt.passed is True
    assert res_unatt.effective_sku == "INF.OUTPUT"
    assert res_unatt.downgraded_to_inf_output is True
    assert res_unatt.receipt.verification_profile == VerificationProfile.V0_SIGNED_EVENT
    assert res_unatt.receipt.delivery_class == DeliveryClass.INFERENCE_API
    assert res_unatt.unsigned_receipt_bytes <= MAX_UNSIGNED_RECEIPT_BYTES
    _, draw1, _ = tracker.execute_draw(res_unatt.envelope, now_ts=1_700_002_100)
    assert draw1 == 7_000

    # Case C: SLA violation (p95_ttft_ms > 5000) fails receipt
    meter_slow = InferenceMeter(attested_spec, blake2b256(b"inf-session-slow"))
    cp_slow = meter_slow.create_signed_checkpoint(
        provider,
        seq=1,
        n_in_tokens=100,
        n_out_tokens=100,
        ttft_ms=6_500,  # > 5000ms SLA
        elapsed_ms=2_000,
        output_digest=blake2b256(b"slow"),
        is_final=True,
    )
    meter_slow.ingest_checkpoint(cp_slow)
    res_slow = meter_slow.finalize_and_emit(
        facility_id=fid,
        tranche=0,
        prompt_hash=blake2b256(b"prompt-slow"),
        eval_items=(EvalResultItem("ok", weight=1, passed=True),),
        min_eval_score_bps=9_000,
        witness_keypairs=witnesses,
        now_ts=1_700_003_000,
    )
    assert res_slow.passed is False
    assert res_slow.sla_ok is False
    assert res_slow.rejection_reason is not None and res_slow.rejection_reason.startswith("SLA_TTFT_EXCEEDED")


# ===========================================================================
# 4. CELAUT #265 + #711 — ALL 20/20 GOLDEN VECTORS
# ===========================================================================


def test_celaut_20_golden_vectors_file_and_cli_verifier() -> None:
    """Verifies all 20/20 Celaut golden vectors from JSON/hex and cross-adapter EIP-4 separation."""
    assert CELAUT_VECTORS_JSON.exists(), "celaut_265_711_golden_vectors.json must exist"
    assert (CELAUT_DIR / "README.md").exists(), "integrations/celaut/README.md must exist"

    bundle = json.loads(CELAUT_VECTORS_JSON.read_text(encoding="utf-8"))
    assert bundle["vector_count"] == 20
    assert [v["id"] for v in bundle["vectors"]] == [f"F{i:02d}" for i in range(1, 21)]
    assert bundle["tracker_ref33_hex"].startswith("02")
    assert bundle["channel_ref33_hex"].startswith("04")
    assert bundle["tracker_ref33_hex"][2:] == bundle["channel_ref33_hex"][2:]

    passed, total = export_golden_vectors.verify_golden_vectors(bundle)
    assert (passed, total) == (20, 20)

    proc = subprocess.run(
        [sys.executable, str(CELAUT_EXPORTER), "--verify-only"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "verified 20/20" in proc.stdout


# ===========================================================================
# 5. READ-ONLY V19 MAINNET PREFLIGHT & UNSIGNED STAGER
# ===========================================================================


def test_stage_v19_mainnet_offline_preview_and_30_usd_cap_enforcement() -> None:
    """Verifies scripts/stage_v19_mainnet.py --offline-preview produces a valid zero-broadcast plan."""
    proc = subprocess.run(
        [sys.executable, str(STAGE_V19_SCRIPT), "--offline-preview"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    plan = json.loads(proc.stdout)

    assert plan["schema"] == "valun-v19-mainnet-staging-plan/1"
    assert plan["mode"] == "OFFLINE_PREVIEW"
    assert plan["read_only"] is True
    assert plan["unsigned_transactions_only"] is True
    assert plan["mainnet_broadcast"] is False
    assert plan["sats_broadcast"] == 0
    assert plan["erg_broadcast_nanoerg"] == 0
    assert plan["secrets_accessed"] == []
    assert plan["preflight_ok"] is True

    # All 3 v19 Demo contracts cryptographically verified
    cv = plan["contracts_verification"]
    assert cv["all_3_v19_contracts_verified"] is True
    assert set(cv["contracts"].keys()) == {
        "v19_demo1_backed_redemption.es",
        "v19_demo3_customer_order.es",
        "v19_demo3_house_guarantee.es",
    }
    for entry in cv["contracts"].values():
        assert entry["verified"] is True
        assert entry["p2s_address"]

    # USE strictly disabled
    use_pol = plan["use_stablecoin_policy"]
    assert use_pol["enabled"] is False
    assert use_pol["status"] == "DISABLED"
    assert use_pol["limit_atoms"] == 0

    # Budget table: 8q / 28q (1q residual) / 16q+8q strictly <= $30.00
    budget = plan["budget"]
    assert budget["hard_cap_usd_cents"] == 3_000
    assert budget["demos"]["demo1_par_vs_wildcat"]["principal_nanoerg"] == 800_000_000
    assert budget["demos"]["demo2_adverse_clearing_avl"]["gross_offchain_nanoerg"] == 2_800_000_000
    assert budget["demos"]["demo2_adverse_clearing_avl"]["residual_settlement_nanoerg"] == 100_000_000
    assert budget["demos"]["demo3_zero_capital_atomic"]["customer_order_nanoerg"] == 1_600_000_000
    assert budget["demos"]["demo3_zero_capital_atomic"]["house_guarantee_nanoerg"] == 800_000_000
    assert budget["demos"]["demo3_zero_capital_atomic"]["borrower_input_nanoerg"] == 0
    assert budget["totals"]["within_hard_cap"] is True
    assert budget["totals"]["committed_capital_usd_cents"] <= 3_000

    # All unsigned templates marked signed=False, broadcast=False
    assert len(plan["unsigned_tx_templates"]) == 3
    for tmpl in plan["unsigned_tx_templates"]:
        assert tmpl["signed"] is False
        assert tmpl["broadcast"] is False
        assert tmpl["requires_explicit_human_approval"] is True

    # Hard <= $30.00 budget ceiling enforcement: at $15.00/ERG with default q=0.1 ERG, MUST fail preflight!
    over = subprocess.run(
        [sys.executable, str(STAGE_V19_SCRIPT), "--offline-preview", "--erg-usd-cents", "1500"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert over.returncode == 1
    over_plan = json.loads(over.stdout)
    assert over_plan["budget"]["totals"]["within_hard_cap"] is False
    assert over_plan["preflight_ok"] is False
    assert over_plan["mainnet_broadcast"] is False


# ===========================================================================
# 6. PURE-STDLIB & N05 ZERO-FOUNDER-DOMAIN INVARIANTS
# ===========================================================================


def test_work_oracle_pure_stdlib_and_n05_zero_founder_domains() -> None:
    """Enforces zero external runtime dependencies in work_oracle.py and N05 across all new deliverables."""
    tree = ast.parse(WORK_ORACLE_PATH.read_text(encoding="utf-8"))
    stdlib_names = sys.stdlib_module_names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, f"non-stdlib import in work_oracle.py: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                assert node.module in ("cbor", "schnorr", "real_bill")
            else:
                assert node.module is not None
                top = node.module.split(".")[0]
                assert top in stdlib_names, f"non-stdlib from-import in work_oracle.py: {node.module}"

    # N05 check across all newly created deliverables: zero founder domains/URLs
    forbidden_domains = ("valun.tech", "fly.dev", "fitzss", "fitzdoud")
    for path in (
        WORK_ORACLE_PATH,
        CELAUT_DIR / "README.md",
        CELAUT_EXPORTER,
        CELAUT_VECTORS_JSON,
        STAGE_V19_SCRIPT,
    ):
        text = path.read_text(encoding="utf-8").lower()
        for dom in forbidden_domains:
            assert dom not in text, f"N05 violation: {dom!r} found in {path}"
