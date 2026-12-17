"""Exercise the packaged Valun CLI and its offline verification receipts."""

from __future__ import annotations

import hashlib
import json
import pathlib
import socket
import subprocess
import sys
import time

import pytest

from valun_core import valun_cli
from valun_core.valun_cli import run_live_demo, verify_bundled_contracts

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_valun_contracts_bundled_verification() -> None:
    res = verify_bundled_contracts()
    assert res["ok"] is True
    assert res["v03r_ergotree_bytes"] == 869
    assert res["v03c_ergotree_bytes"] == 310
    assert res["vm_proofs_passed"] == "14/14"
    assert res["covenants_verified"] == 35
    assert res["v20_microkernel_vm_proofs_passed"] == "254/254"
    assert res["v20_microkernel_adversarial_rejections"] == 169
    assert res["v20_pair_clear_vm_proofs_passed"] == "55/55"
    assert res["v20_pair_clear_adversarial_rejections"] == 48
    assert res["v182_zk_shuffle_vm_proofs_passed"] == "65/65"
    assert res["v182_zk_shuffle_adversarial_rejections"] == 49
    assert res["v182_max_k8_wire_bytes"] == 98_236
    assert res["v100_adaptor_lock_vm_proofs_passed"] == "40/40"
    assert res["v100_adaptor_lock_adversarial_rejections"] == 35
    assert res["warranty_kernel_vm_proofs_passed"] == "114/114"
    assert res["warranty_kernel_adversarial_rejections"] == 72
    assert res["zktls_ark_vm_proofs_passed"] == "44/44"
    assert res["zktls_ark_adversarial_rejections"] == 30
    assert res["v20_credit_bureau_vm_proofs_passed"] == "19/19"
    assert res["v20_credit_bureau_adversarial_rejections"] == 14
    assert res["v20_box_bytes"]["v20_prorata_liquidation_pool.es"] == 3140
    assert res["chain_proofs_mined_txs"] == 16
    assert res["chain_proofs_negative_rejected"] == 5
    assert res["v03r_tracker_free_exit_cost"] == 712
    assert res["v03r_atomic_clear_cost"] == 332
    assert res["celaut_golden_vectors"] == 20

    result = subprocess.run(
        [sys.executable, "-m", "valun_core", "contracts"],
        cwd=REPO_ROOT, capture_output=True, check=True,
    )
    assert (
        b"+ V17 144/144 + V18 95/95 + V18.2 65/65 + V20 254/254 + V20-Pair 55/55 "
        b"+ V100-Adaptor 40/40 + Warranty 114/114 + zkTLS-Ark 44/44 + Credit 19/19)" in result.stdout
    )


def test_verify_ascii_receipt() -> None:
    start = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "valun_core.valun_cli", "verify"],
        cwd=REPO_ROOT, capture_output=True, timeout=15,
    )
    assert time.perf_counter() - start < 15
    assert proc.returncode == 0 and not proc.stderr
    receipt = proc.stdout.decode("ascii")
    lines = receipt.splitlines()
    assert lines[0] == lines[-1] == "+" + "-" * (len(lines[0]) - 2) + "+"
    assert all(len(line) == len(lines[0]) <= 78 for line in lines)
    assert all(line.startswith("| ") and line.endswith(" |") for line in lines[1:-1])
    for value in (
        "OFFLINE", "3/3 PASS", "35/35 SHA-256 (all <= 4,096 B)", "1287/1287 unmodified ergo-6.0.8.jar",
        "870 hostile rejections", "843 script-false + 22 gated-sig + 5 parse-error",
        "5 base rejections", "1,166 B  8bd4bd92073d0747", "1,761 B  ae40797bf7bb7c85",
        "Bitcoin Mainnet Taproot SPV", "5,671 sats", "double-SHA256 PoW #978,288..#978,290",
        "SegWit Merkle depth 12", "CVE-2017-12842 coinbase", "Scorex AVL+",
        "$10,000,000 -> $200,000", "98.0% compression", "$0 base money moved", "1 atomic L1 TX",
        "4x 64-bit Range64 proofs", "5/5 live tamper transcripts rejected",
        "v0.9.4 V14B TX bac88f55", "valun verify-tee --url https://enclave.valun.tech",
    ):
        assert value in receipt


def test_verify_json_offline(monkeypatch, capsys) -> None:
    def forbid_network(*args, **kwargs):
        pytest.fail("verify attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", forbid_network)
    monkeypatch.setattr(socket.socket, "connect", forbid_network)
    monkeypatch.setattr(socket.socket, "connect_ex", forbid_network)
    monkeypatch.setattr(socket.socket, "sendto", forbid_network)
    assert valun_cli.main(["verify", "--json"]) == 0
    output = capsys.readouterr()
    assert output.out.isascii() and not output.err
    report = json.loads(output.out)
    assert report["schema"] == "valun-verify/1"
    assert report["ok"] is report["offline"] is True
    assert report["v14b_mainnet_txid"] == "bac88f554103b9209f3d6c8c1d3ffd1b41dfa8544aaa2b120fae964f42a63c0b"
    checks = report["checks"]
    assert set(checks) == {"ergo", "bitcoin_spv", "v18_cycle_net"}
    for check in checks.values():
        assert check["ok"] is True and 0 <= check["elapsed_ms"] <= report["elapsed_ms"]

    ergo = checks["ergo"]
    assert ergo["covenants_verified"] == 35 and ergo["vm_proofs_passed"] == "1287/1287"
    assert ergo["all_within_4096_bytes"] is True and ergo["max_covenant_bytes"] == 3425
    assert ergo["max_serialized_box_bytes"] == 3889
    assert ergo["hostile_rejections"] == 870 and ergo["base_rejections"] == 5
    assert ergo["rejection_breakdown"] == {"script_false": 843, "gated_sig": 22, "parse_error": 5}
    assert ergo["v14b"]["ergo_tree_blake2b256"].startswith("8bd4bd92073d0747")
    assert ergo["v18"]["ergo_tree_blake2b256"].startswith("ae40797bf7bb7c85")

    btc = checks["bitcoin_spv"]
    assert btc["txid"] == "8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41"
    assert (btc["btc_height"], btc["tip_height"], btc["pow_headers_verified"]) == (978288, 978290, 3)
    assert btc["value_sats"] == 5671 and btc["merkle_depth"] == 12
    assert btc["cve_2017_12842_coinbase_verified"] is True
    assert btc["ergo_relay_append_avl_proof_bytes"] == 149
    assert btc["ergo_v14_avl_lookup_proof_bytes"] == 183

    cycle = checks["v18_cycle_net"]
    metrics = cycle["metrics"]
    assert metrics["parties_count"] == 4 and metrics["gross_obligations_usd"] == 10_000_000
    assert metrics["net_residual_usd"] == 200_000 and metrics["compression_pct"] == 98
    assert metrics["base_money_moved_usd"] == 0 and metrics["ergo_l1_atomic_tx_count"] == 1
    assert cycle["range64_proofs_verified"] == 4 and metrics["range_bit_width"] == 64
    assert cycle["adversarial_summary"] == {"total": 5, "rejected": 5, "all_rejected": True}
    assert len(cycle["rejections"]) == 5 and all(cycle["rejections"].values())


def test_verify_checks_all_bundled_sources(monkeypatch) -> None:
    load = valun_cli._load_package_bytes
    manifest = json.loads((REPO_ROOT / "contracts" / "COMPILED_MANIFEST.json").read_bytes())
    assert manifest == valun_cli._load_package_json("COMPILED_MANIFEST.json")
    def corrupt_source(name):
        return load(name) + (b"!" if name == target else b"")

    monkeypatch.setattr(valun_cli, "_load_package_bytes", corrupt_source)
    for target in manifest["contracts"]:
        with pytest.raises(ValueError, match="source SHA-256 mismatch"):
            valun_cli._verify_manifest()


@pytest.mark.parametrize("corruption", ["tree", "vm_case", "vm_cost", "merkle", "avl"])
def test_verify_rejects_corrupt_evidence(corruption, monkeypatch, capsys) -> None:
    load = valun_cli._load_package_json

    def tamper(filename):
        data = load(filename)
        if corruption == "tree" and filename == "COMPILED_MANIFEST.json":
            entry = data["contracts"]["v09_acceptance_vault.es"]
            # A replacement tree with internally consistent metadata must still fail.
            tree = bytes(entry["ergo_tree_bytes"])
            entry["ergo_tree_hex"] = tree.hex()
            entry["ergo_tree_blake2b256"] = hashlib.blake2b(tree, digest_size=32).hexdigest()
        if corruption == "vm_case" and filename == "V18_CYCLE_NETTING_VM_PROOFS.json":
            data["results"][0]["passed"] = False  # aggregate still says 31/31
        if corruption == "vm_cost" and filename == "V18_CYCLE_NETTING_VM_PROOFS.json":
            data["results"][0]["cost"] += 1  # all verdicts still match
        if filename == "btc_mainnet_978288_fitz_taproot_spv.json":
            if corruption == "merkle":
                data["tx_merkle_branch"][0] = "00" * 32
            if corruption == "avl":
                data["ergo_v14_path1_extension"] = {}
        return data

    monkeypatch.setattr(valun_cli, "_load_package_json", tamper)
    assert valun_cli.main(["verify", "--json"]) == 2
    report = json.loads(capsys.readouterr().out)
    failed = "bitcoin_spv" if corruption in ("merkle", "avl") else "ergo"
    assert report["ok"] is report["checks"][failed]["ok"] is False
    assert report["checks"][failed]["error"]
    assert "v18_cycle_net" not in report["checks"]


def test_valun_live_demo_end_to_end_and_cli_json() -> None:
    res = run_live_demo()
    assert res["ok"] is True
    assert res["founder_endpoints_contacted"] == 0
    assert res["exec_x86_oracle"]["base_exit_code"] != 0
    assert res["exec_x86_oracle"]["patched_exit_code"] == 0
    assert res["exec_x86_oracle"]["unsigned_cbor_receipt_bytes"] <= 768
    assert res["par_vs_wildcat_p2p"]["wildcat_quote_bps"] == 0
    assert res["par_vs_wildcat_p2p"]["wildcat_bill_accepted"] is False
    assert res["par_vs_wildcat_p2p"]["disciplined_quote_bps"] == 10_000
    assert res["multilateral_adverse_clearing"]["extinguished"] == 240
    assert res["multilateral_adverse_clearing"]["all_3_nodes_identical_avl"] is True
    assert res["zero_capital_builder_node_d"]["opening_reserve"] == 0
    assert res["zero_capital_builder_node_d"]["net_liquid_proceeds_earned"] == 9_905
    assert all(res["sqlite_wal_double_entry_integrity"].values())

    # Subprocess CLI verification via `python -m valun_core contracts --json`
    out = subprocess.run(
        [sys.executable, "-m", "valun_core", "contracts", "--json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    parsed = json.loads(out.stdout)
    assert parsed["ok"] is True and parsed["vm_proofs_passed"] == "14/14"


def test_valun_connect_live_remote_peer_and_health_json(tmp_path: pathlib.Path) -> None:
    import urllib.request
    from valun_core.acceptance_house import AcceptanceCircuit, CircuitPolicy, PROOF_ACCEPTANCE
    from valun_core.cbor import blake2b256
    from valun_core.ledger import ERG_ASSET_ID
    from valun_core.node import ValunNode
    from valun_core.schnorr import KeyPair
    from valun_core.valun_cli import _make_signed_mandate, run_live_connect

    owner_kp = KeyPair.from_seed(b"test-connect-owner")
    bank_kp = KeyPair.from_seed(b"test-connect-bank")
    circuit = AcceptanceCircuit(
        house_id=blake2b256(bank_kp.pubkey),
        circuit_id=blake2b256(b"test-connect-circuit"),
        asset_id=bytes.fromhex(ERG_ASSET_ID),
        initial_capital=500_000,
        policy=CircuitPolicy(
            capital_floor=100_000,
            idle_floor=20_000,
            aggregate_limit=300_000,
            individual_limit=50_000,
            issuer_limit=50_000,
        ),
    )
    server = ValunNode(
        peer_id="test-public-house",
        db_path=tmp_path / "house.db",
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=bank_kp,
        host="127.0.0.1",
        port=0,
        acceptance_circuit=circuit,
        house_profile=PROOF_ACCEPTANCE,
        auto_start=True,
    )
    try:
        server.install_mandate(_make_signed_mandate(owner_kp, bank_kp, house_endorse_authorized=True))
        server.fund_reserve(ERG_ASSET_ID, 500_000)

        # Verify GET /health and GET /valun/p2p/card.json return CORS JSON
        with urllib.request.urlopen(f"{server.endpoint_url}/health", timeout=5) as resp:
            assert resp.headers.get("Access-Control-Allow-Origin") == "*"
            health = json.loads(resp.read().decode("utf-8"))
        assert health["ok"] is True
        assert health["acceptance_house_active"] is True
        assert health["use_enabled"] is False

        with urllib.request.urlopen(f"{server.endpoint_url}/valun/p2p/card.json", timeout=5) as resp:
            card_j = json.loads(resp.read().decode("utf-8"))
        assert card_j["signature_valid"] is True
        assert card_j["bank_pubkey"] == bank_kp.pubkey.hex()

        # Run full live `valun connect` P2P handshake + Par-vs-Wildcat + real-bill Acceptance House quote
        res = run_live_connect(server.endpoint_url)
        assert res["ok"] is True
        assert res["remote_peer"]["peer_card_signature_valid"] is True
        assert res["live_quotes"]["wildcat_zero_reserve_bid_bps"] == 0
        assert res["live_quotes"]["backed_full_reserve_bid_bps"] == 10_000
        assert res["acceptance_house_endorsement"]["house_signature_valid"] is True
        assert res["acceptance_house_endorsement"]["zero_reserve_endorsed_bid_bps"] == 10_000

        # Confirm telemetry incremented on remote node
        health_after = server.get_public_status()
        assert health_after["unique_external_senders"] >= 1
        assert health_after["inbound_envelopes"] >= 5
    finally:
        server.stop()


def test_node_seed_persists_random_and_respects_env(tmp_path: pathlib.Path, monkeypatch) -> None:
    import types
    from valun_core.valun_cli import _load_or_create_node_seed

    monkeypatch.delenv("VALUN_NODE_SEED", raising=False)
    args_a = types.SimpleNamespace(seed=None, db=str(tmp_path / "a.db"))
    args_b = types.SimpleNamespace(seed=None, db=str(tmp_path / "b.db"))
    seed_a1 = _load_or_create_node_seed(args_a)
    seed_a2 = _load_or_create_node_seed(args_a)
    seed_b = _load_or_create_node_seed(args_b)
    assert len(seed_a1) == 32
    assert seed_a1 == seed_a2  # persisted across restarts
    assert seed_a1 != seed_b   # non-guessable random per node

    env_hex = "ab" * 32
    monkeypatch.setenv("VALUN_NODE_SEED", env_hex)
    assert _load_or_create_node_seed(args_a) == bytes.fromhex(env_hex)


def test_valun_setup_and_mcp_persistent_identity(tmp_path: pathlib.Path, monkeypatch) -> None:
    from valun_core.mcp_server import _default_mcp_db_path, _load_or_create_seed_file
    from valun_core.valun_cli import run_setup_client

    # 1. `valun setup claude` merges non-destructively into .mcp.json
    existing = tmp_path / ".mcp.json"
    existing.write_text(json.dumps({"mcpServers": {"other": {"command": "echo"}}}), encoding="utf-8")
    res_c = run_setup_client("claude", project_dir=tmp_path, home_dir=tmp_path)
    assert res_c["ok"] is True and res_c["written"] is True
    saved = json.loads(existing.read_text(encoding="utf-8"))
    assert "other" in saved["mcpServers"]
    assert saved["mcpServers"]["valun-core"] == {"command": "uvx", "args": ["valun-core", "mcp"]}

    # 2. `valun setup cursor` writes .cursor/mcp.json
    res_cur = run_setup_client("cursor", project_dir=tmp_path, home_dir=tmp_path)
    assert res_cur["ok"] is True and (tmp_path / ".cursor" / "mcp.json").exists()

    # 3. `VALUN_DB` env var respected by MCP server & bank seed persists across restarts
    db_file = tmp_path / "custom" / "bank.sqlite3"
    monkeypatch.setenv("VALUN_DB", str(db_file))
    assert _default_mcp_db_path() == db_file
    s1 = _load_or_create_seed_file(tmp_path / "bank.seed")
    s2 = _load_or_create_seed_file(tmp_path / "bank.seed")
    assert len(s1) == 32 and s1 == s2


def test_pyproject_declares_all_required_package_data() -> None:
    """Codex F-03: pyproject.toml must declare all required valun_core and enclave runtime assets."""
    import fnmatch
    import tomllib

    cfg = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    st = cfg["tool"]["setuptools"]
    assert "valun_core*" in st["packages"]["find"]["include"]
    assert "enclave*" in st["packages"]["find"]["include"]
    pkg_data = st["package-data"]
    assert "package_data/*" in pkg_data.get("valun_core", [])

    enclave_patterns = list(pkg_data.get("enclave", []))
    required_enclave_assets = (
        "verify_attestation_browser.js",
        "nipopow_verifier.mjs",
        "valun_proof_viewer.html",
        "RELEASE_MEASUREMENTS.json",
        "requirements-enclave.lock",
        "Dockerfile.enclave",
        "build_reproducible.sh",
        ".dockerignore",
    )
    for asset in required_enclave_assets:
        assert (REPO_ROOT / "enclave" / asset).is_file(), f"missing enclave/{asset}"
        assert any(fnmatch.fnmatchcase(asset, pat) for pat in enclave_patterns), (
            f"enclave/{asset} not covered by [tool.setuptools.package-data].enclave"
        )

    # Codex F-04: enclave/verify_reproducible.py must stage valun_proof_viewer.html into OCI & manifest source tree.
    from enclave import verify_reproducible as vr

    staged = set(vr.list_staged_source_files(REPO_ROOT))
    assert "enclave/valun_proof_viewer.html" in staged
    assert "enclave/nipopow_verifier.mjs" in staged
    assert "enclave/verify_attestation_browser.js" in staged
