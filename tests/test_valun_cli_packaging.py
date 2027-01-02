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
    assert ergo["all_within_4096_bytes"] is True and ergo["max_covenant_bytes"] == 3606
    assert ergo["max_serialized_box_bytes"] == 4070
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
        "valun_owner_cockpit.html",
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
    assert "enclave/valun_owner_cockpit.html" in staged
    assert "enclave/nipopow_verifier.mjs" in staged
    assert "enclave/verify_attestation_browser.js" in staged
    assert "valun_core/swarm_demo.py" in staged
    assert "valun_core/cockpit_bridge.py" in staged
    assert not (REPO_ROOT / "valun_core" / "package_data" / "valun_owner_cockpit.html").exists()
    gate_src = (REPO_ROOT / "scripts" / "valun_gate.py").read_text(encoding="utf-8")
    assert '"tests/test_owner_cockpit.mjs"' in gate_src


def test_m05_swarm_demo_packaged_in_wheel_and_invocable(tmp_path: pathlib.Path) -> None:
    """M-05: valun_core.swarm_demo is pure stdlib, packaged in the wheel, and runs without examples/ or contracts/."""
    import ast
    import zipfile
    from valun_core import swarm_demo

    stdlib = set(sys.stdlib_module_names)
    allowed = {"valun_core", "enclave"}
    for rel in ("valun_core/swarm_demo.py", "examples/valun_swarm_demo.py"):
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "C:\\tmp" not in src and "c:\\tmp" not in src.lower()
        tree = ast.parse(src, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib or top in allowed, (rel, top)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib or top in allowed, (rel, top)

    # Embedded WarrantySigned.scala matches contracts/WarrantySigned.scala (LF-normalized)
    raw_scala = (REPO_ROOT / "contracts" / "WarrantySigned.scala").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw_scala).hexdigest() == swarm_demo.WARRANTY_SIGNED_SCALA_SHA256

    # Build a real wheel from checkout, extract it, and confirm `valun demo swarm --help` works without examples/ or contracts/
    wheel_dir = tmp_path / "wheels"
    wheel_dir.mkdir()
    build = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-build-isolation", "--no-deps", str(REPO_ROOT), "-w", str(wheel_dir)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert build.returncode == 0, build.stderr + build.stdout
    wheels = list(wheel_dir.glob("valun_core-*.whl"))
    assert len(wheels) == 1

    extract_dir = tmp_path / "site"
    extract_dir.mkdir()
    with zipfile.ZipFile(wheels[0]) as zf:
        names = set(zf.namelist())
        assert "valun_core/swarm_demo.py" in names
        assert "valun_core/cockpit_bridge.py" in names
        assert "enclave/valun_proof_viewer.html" in names
        assert "enclave/nipopow_verifier.mjs" in names
        assert "enclave/verify_attestation_browser.js" in names
        assert "enclave/valun_owner_cockpit.html" in names
        assert "valun_core/package_data/valun_owner_cockpit.html" not in names
        assert not any(n.startswith("examples/") for n in names)
        assert not any(n.startswith("contracts/") for n in names)
        zf.extractall(extract_dir)

    empty_cwd = tmp_path / "cwd"
    empty_cwd.mkdir()
    probe = "\n".join(
        [
            "import pathlib, sys",
            f"sys.path.insert(0, {str(extract_dir)!r})",
            "from valun_core import cockpit_bridge, swarm_demo, valun_cli",
            "assert 'site' in str(pathlib.Path(swarm_demo.__file__).resolve())",
            "cockpit_html = cockpit_bridge.resolve_cockpit_html_path()",
            "assert cockpit_html.is_file() and 'site' in str(cockpit_html.resolve())",
            "import urllib.request",
            "srv = cockpit_bridge.CockpitBridgeServer(host='127.0.0.1', port=0)",
            "srv.start_background()",
            "try:",
            "    for route in ('/valun_proof_viewer.html', '/nipopow_verifier.mjs', '/verify_attestation_browser.js', '/enclave/valun_proof_viewer.html', '/enclave/nipopow_verifier.mjs', '/enclave/verify_attestation_browser.js'):",
            "        with urllib.request.urlopen(srv.url + route, timeout=5) as r:",
            "            assert r.status == 200 and len(r.read()) > 100, route",
            "finally:",
            "    srv.stop()",
            "w = pathlib.Path.cwd() / 'w'",
            "w.mkdir()",
            "drv = swarm_demo._resolve_scala_driver(w)",
            "assert drv.is_file()",
            "with swarm_demo._resolve_enclave_assets() as assets:",
            "    assert all(p.is_file() for p in assets)",
            "try:",
            "    valun_cli.main(['demo', 'swarm', '--help'])",
            "except SystemExit as exc:",
            "    assert exc.code == 0, exc.code",
            "print('WHEEL_OK')",
        ]
    )
    res = subprocess.run([sys.executable, "-I", "-c", probe], cwd=str(empty_cwd), capture_output=True, text=True, timeout=30)
    assert res.returncode == 0 and "WHEEL_OK" in res.stdout, res.stderr + res.stdout


def test_m06_swarm_demo_http_delivery_proof_uses_response_bytes() -> None:
    """M-06: delivery proof and SHA-256 derive strictly from live HTTP 200 response bytes."""
    from valun_core.swarm_demo import extract_http_delivery_proof
    from valun_core.work_notes import PREDICATE_ARTIFACT, WorkNoteError, WorkNoteLedger, compute_artifact_sha256, compute_schema_hash

    sch = compute_schema_hash("v1")
    with pytest.raises(ValueError):
        extract_http_delivery_proof(b"", schema_hash=sch)

    expected_body = b"live-http-200-artifact-bytes"
    tampered_body = b"wrong-http-200-artifact-bytes"
    raw, digest, proof_ok = extract_http_delivery_proof(expected_body, schema_hash=sch)
    assert raw == expected_body
    assert digest == hashlib.sha256(expected_body).hexdigest()

    _, _, proof_bad = extract_http_delivery_proof(tampered_body, schema_hash=sch)

    ledger = WorkNoteLedger()
    ledger.register_agent("Buyer", seed=b"m06-b")
    ledger.register_agent("Seller", seed=b"m06-s")
    note = ledger.issue_note(
        issuer_id="Buyer",
        payee_id="Seller",
        face_sats=1_000,
        predicate_type=PREDICATE_ARTIFACT,
        predicate_terms={"expected_artifact_sha256": compute_artifact_sha256(expected_body), "expected_schema_hash": sch},
        maturity_height=100_000,
        maturity_ts=1_800_000_000,
    )
    with pytest.raises(WorkNoteError) as exc:
        ledger.submit_delivery_proof(note.note_id, proof_bad)
    assert exc.value.error_code == "E_DELIVERY_PROOF_INVALID"

    delivered = ledger.submit_delivery_proof(note.note_id, proof_ok)
    assert delivered.delivery_proof is not None
    assert delivered.delivery_proof["artifact_sha256"] == digest


def test_m07_spawned_proxy_deadline_and_malformed_ready_teardown(tmp_path: pathlib.Path, monkeypatch) -> None:
    """M-07: _SpawnedProxy never blocks past deadline on silent child and always terminates on malformed readiness."""
    import threading
    from valun_core import swarm_demo

    class _FakeStream:
        def __init__(self, line: str | None = None, block: bool = False) -> None:
            self._line = line
            self._block = block
            self._ev = threading.Event()
            self._read = False
            self.closed = False

        def readline(self) -> str:
            if self._block:
                self._ev.wait(timeout=5.0)
                return ""
            if not self._read and self._line is not None:
                self._read = True
                return self._line
            return ""

        def read(self) -> str:
            return ""

        def close(self) -> None:
            self.closed = True
            self._ev.set()

    class _FakeProc:
        def __init__(self, stdout: _FakeStream) -> None:
            self.stdout = stdout
            self.stderr = _FakeStream()
            self.returncode: int | None = None
            self.terminated = False
            self.pid = 999_999

        def poll(self) -> int | None:
            return self.returncode

        def send_signal(self, _sig: int) -> None:
            self.terminated = True
            self.returncode = -15

        def terminate(self) -> None:
            self.terminated = True
            self.returncode = -15

        def kill(self) -> None:
            self.terminated = True
            self.returncode = -9

        def wait(self, timeout: float | None = None) -> int:
            if self.returncode is None:
                self.returncode = -9
            return self.returncode

    # 1. Silent blocking child must time out within deadline and be terminated
    silent_proc = _FakeProc(_FakeStream(block=True))
    monkeypatch.setattr(swarm_demo.subprocess, "Popen", lambda *a, **kw: silent_proc)
    t0 = time.monotonic()
    with pytest.raises(RuntimeError, match="timed out"):
        swarm_demo._SpawnedProxy(tmp_path / "p.valun", tmp_path / "k", tmp_path / "db", ready_timeout_sec=0.25)
    assert time.monotonic() - t0 < 2.5
    assert silent_proc.terminated is True
    assert silent_proc.stdout.closed is True

    # 2. Malformed readiness JSON (`{}` or non-JSON) must raise RuntimeError and terminate child
    for bad_line in ("{}\n", "not-json\n", '{"host":"127.0.0.1","port":0,"root_agent_pubkey":"aa"}\n'):
        bad_proc = _FakeProc(_FakeStream(line=bad_line))
        monkeypatch.setattr(swarm_demo.subprocess, "Popen", lambda *a, **kw: bad_proc)
        with pytest.raises(RuntimeError, match="malformed"):
            swarm_demo._SpawnedProxy(tmp_path / "p.valun", tmp_path / "k", tmp_path / "db", ready_timeout_sec=1.0)
        assert bad_proc.terminated is True


def test_m08_valun_gate_rejects_restricted_pytest_runs(monkeypatch) -> None:
    """M-08: scripts/valun_gate.py check_pytest_full rejects restricted one-test/filtered runs."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("valun_gate_mod", str(REPO_ROOT / "scripts" / "valun_gate.py"))
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "valun_gate_mod", gate)
    spec.loader.exec_module(gate)

    assert gate.MIN_FULL_PYTEST_PASSED >= 850
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)
    runner = gate.GateRunner(REPO_ROOT, quiet=True)
    monkeypatch.setattr(runner, "run_cmd", lambda *a, **kw: (0, "1 passed in 0.10s\n", "", 0.1))

    # 1. File/nodeid filter rejected
    r1 = gate.check_pytest_full(runner, crypto_python=None, extra_args=["tests/test_valun_cli_packaging.py::test_verify_ascii_receipt"])
    assert r1.ok is False and "restricted" in r1.summary

    # 2. -k filter rejected
    r2 = gate.check_pytest_full(runner, crypto_python=None, extra_args=["-k", "test_one"])
    assert r2.ok is False and "restricted" in r2.summary

    # 3. PYTEST_ADDOPTS filter rejected
    monkeypatch.setenv("PYTEST_ADDOPTS", "-k test_one")
    r3 = gate.check_pytest_full(runner, crypto_python=None, extra_args=[])
    assert r3.ok is False and "PYTEST_ADDOPTS" in r3.summary
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

    # 4. Tiny passed count with clean args rejected
    r4 = gate.check_pytest_full(runner, crypto_python=None, extra_args=[])
    assert r4.ok is False and any("below required minimum" in e for e in r4.details["errors"])

    # 5. Deselected tests rejected even when passed >= min_tests
    monkeypatch.setattr(runner, "run_cmd", lambda *a, **kw: (0, "900 passed, 1 deselected in 5.00s\n", "", 5.0))
    r5 = gate.check_pytest_full(runner, crypto_python=None, extra_args=[])
    assert r5.ok is False and r5.details["deselected"] == 1

    # 6. Full passing run >= 850 with 0 deselected succeeds
    monkeypatch.setattr(runner, "run_cmd", lambda *a, **kw: (0, "920 passed in 10.00s\n", "", 10.0))
    r6 = gate.check_pytest_full(runner, crypto_python=None, extra_args=[])
    assert r6.ok is True and r6.details["passed"] == 920


def test_owner_cockpit_cli_proxy_start_and_fail_closed(tmp_path: pathlib.Path) -> None:
    """valun proxy start --cockpit serves Owner Cockpit alongside proxy and rejects non-loopback / stdio."""
    import secrets
    import urllib.request
    from valun_core import passport as P
    from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
    from valun_core.schnorr import KeyPair

    owner_kp = KeyPair.from_seed(b"cli-cockpit-owner")
    seal_seed = secrets.token_bytes(96)
    seal_kp = generate_hybrid_keypair(seed96=seal_seed)
    seal_path = tmp_path / "seal.key"
    seal_path.write_text(seal_seed.hex() + "\n", encoding="ascii")
    pp = P.create_passport(owner_kp, unit="SATS")
    pp_path = tmp_path / "agent.valun"
    P.export_passport_file(pp, pp_path, seal_kp)
    db_path = tmp_path / "state.sqlite"

    base_args = [
        sys.executable, "-m", "valun_core.valun_cli", "proxy", "start",
        "--passport", str(pp_path), "--seal-key", str(seal_path), "--state-db", str(db_path),
    ]
    # 1. --cockpit with --transport stdio must fail closed
    stdio_res = subprocess.run([*base_args, "--transport", "stdio", "--cockpit"], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=20)
    assert stdio_res.returncode == 2 and "--cockpit requires --transport http" in stdio_res.stderr

    # 2. --cockpit-host 0.0.0.0 must fail closed with E_NON_LOOPBACK_HOST
    bad_host = subprocess.run([*base_args, "--cockpit", "--cockpit-host", "0.0.0.0", "--cockpit-port", "0"], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=20)
    assert bad_host.returncode == 2 and "E_NON_LOOPBACK_HOST" in bad_host.stderr

    # 3. Live `valun proxy start --cockpit --cockpit-port 0` serves HTML, /health, and /cockpit/snapshot
    proc = subprocess.Popen(
        [*base_args, "--port", "0", "--cockpit", "--cockpit-port", "0", "--duration-sec", "15"],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline().strip()
        assert ready_line, proc.stderr.read() if proc.stderr else "empty stdout"
        ready = json.loads(ready_line)
        assert ready["ready"] is True and ready["cockpit_url"].startswith("http://127.0.0.1:")
        with urllib.request.urlopen(ready["cockpit_url"] + "/", timeout=5) as resp:
            assert resp.status == 200
            assert "default-src 'none'" in (resp.headers.get("Content-Security-Policy") or "")
            assert b"VALUN" in resp.read()
        with urllib.request.urlopen(ready["cockpit_url"] + "/health", timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["ok"] is True
        with urllib.request.urlopen(ready["cockpit_url"] + "/cockpit/snapshot", timeout=5) as resp:
            snap = json.loads(resp.read().decode("utf-8"))
            assert snap["ok"] is True and snap["proxy_live"] is True and snap["passport_id"] == pp.passport_id
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_m8_occupied_cockpit_port_tears_down_managed_proxy(tmp_path: pathlib.Path, monkeypatch) -> None:
    """M8: Any failure constructing CockpitBridgeServer (e.g. occupied port OSError) stops SpawnedValunProxy."""
    import os
    from valun_core import cockpit_bridge

    lifecycle = {"starts": 0, "stops": 0}

    class _FakeManagedProxy:
        def __init__(self, **_kwargs: object) -> None:
            lifecycle["starts"] += 1
            self.base_url = "http://127.0.0.1:18787"

        def stop(self) -> None:
            lifecycle["stops"] += 1

    monkeypatch.setattr(cockpit_bridge, "SpawnedValunProxy", _FakeManagedProxy)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        busy_port = int(occupied.getsockname()[1])

        # If platform allow_reuse_address allows co-bind without SO_EXCLUSIVEADDRUSE, also test injected OSError
        rc = cockpit_bridge.main(
            [
                "--host", "127.0.0.1",
                "--port", str(busy_port),
                "--passport", str(tmp_path / "p.valun"),
                "--seal-key", str(tmp_path / "s.key"),
                "--state-db", str(tmp_path / "state.sqlite"),
                "--duration-sec", "0.05",
            ]
        )
        assert lifecycle["starts"] == 1
        assert lifecycle["stops"] == 1
        if os.name == "nt":
            assert rc == 2

    # Deterministic OSError on CockpitBridgeServer.__init__ across all POSIX/Windows platforms
    lifecycle["starts"] = 0
    lifecycle["stops"] = 0

    def _boom_bridge(**_kwargs: object) -> object:
        raise OSError(98, "Address already in use")

    monkeypatch.setattr(cockpit_bridge, "CockpitBridgeServer", _boom_bridge)
    rc2 = cockpit_bridge.main(
        [
            "--host", "127.0.0.1",
            "--port", "0",
            "--passport", str(tmp_path / "p.valun"),
            "--seal-key", str(tmp_path / "s.key"),
            "--state-db", str(tmp_path / "state.sqlite"),
        ]
    )
    assert rc2 == 2
    assert lifecycle["starts"] == 1 and lifecycle["stops"] == 1


def test_m9_valun_gate_deduplicates_supplementary_crypto_pytest_runs(tmp_path: pathlib.Path, monkeypatch) -> None:
    """M9: check_pytest_full never double-counts tests that already passed in the primary pytest pass."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("valun_gate_m9", str(REPO_ROOT / "scripts" / "valun_gate.py"))
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "valun_gate_m9", gate)
    spec.loader.exec_module(gate)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

    fake_crypto_py = tmp_path / "fake_crypto_python.exe"
    fake_crypto_py.write_bytes(b"stub")

    scenarios = [
        # 1. Verbose (-v -rs) output with nodeids
        (
            "tests/test_mixed.py::test_a PASSED [ 33%]\n"
            "tests/test_mixed.py::test_b PASSED [ 66%]\n"
            "tests/test_mixed.py::test_c SKIPPED [100%]\n"
            "SKIPPED [1] tests/test_mixed.py:42: requires cryptography\n"
            "2 passed, 1 skipped in 0.20s\n",
            "tests/test_mixed.py::test_a PASSED [ 33%]\n"
            "tests/test_mixed.py::test_b PASSED [ 66%]\n"
            "tests/test_mixed.py::test_c PASSED [100%]\n"
            "3 passed in 0.15s\n",
        ),
        # 2. Quiet (-q -rs) output with per-file progress dots
        (
            "tests/test_mixed.py ..s [100%]\n"
            "SKIPPED [1] tests/test_mixed.py:42: requires cryptography\n"
            "2 passed, 1 skipped in 0.20s\n",
            "tests/test_mixed.py ... [100%]\n"
            "3 passed in 0.15s\n",
        ),
        # 3. Bare summary-only synthetic mock output
        (
            "SKIPPED [1] tests/test_mixed.py:42: requires cryptography\n"
            "2 passed, 1 skipped in 0.20s\n",
            "3 passed in 0.15s\n",
        ),
    ]
    for primary_out, supp_out in scenarios:
        runner = gate.GateRunner(REPO_ROOT, quiet=True)
        calls = [0]

        def _fake_run(cmd, **_kw):
            calls[0] += 1
            return (0, primary_out, "", 0.2) if calls[0] == 1 else (0, supp_out, "", 0.15)

        monkeypatch.setattr(runner, "run_cmd", _fake_run)
        ok_res = gate.check_pytest_full(runner, crypto_python=fake_crypto_py, extra_args=[], min_tests=3)
        assert ok_res.ok is True, ok_res.details
        assert ok_res.details["effective_passed"] == 3
        assert ok_res.details["crypto_venv_run"]["newly_passed"] == 1
        assert ok_res.details["crypto_venv_run"]["deduplicated_overlap"] == 2

        # Negative control: requiring 4 distinct tests MUST fail (previously passed falsely with 2 + 3 = 5)
        calls[0] = 0
        fail_res = gate.check_pytest_full(runner, crypto_python=fake_crypto_py, extra_args=[], min_tests=4)
        assert fail_res.ok is False
        assert fail_res.details["effective_passed"] == 3


def test_l2_l3_l4_cockpit_ipv6_stop_asset_exception_and_taskkill_timeout(monkeypatch) -> None:
    """L2, L3, L4 & V120-FINAL-04: IPv6 ::1 bind/brackets, non-deadlocking unstarted stop(), L3 exception propagation, L4 taskkill timeout."""
    import os
    import threading
    import urllib.request
    from valun_core import cockpit_bridge, swarm_demo

    # 1. Unstarted stop() must never deadlock
    unstarted = cockpit_bridge.CockpitBridgeServer(host="127.0.0.1", port=0, proxy_url="http://[::1]:8787")
    assert unstarted.proxy_url == "http://[::1]:8787"
    done_ev = threading.Event()
    t = threading.Thread(target=lambda: (unstarted.stop(), done_ev.set()), daemon=True)
    t.start()
    assert done_ev.wait(timeout=2.0), "CockpitBridgeServer.stop() deadlocked before start_background()"

    # 2. L2: Real AF_INET6 loopback bind on host="::1" + bracketed URL + 200 viewer ES modules
    has_ipv6 = False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe6:
            probe6.bind(("::1", 0))
            has_ipv6 = True
    except OSError:
        has_ipv6 = False

    if has_ipv6:
        srv6 = cockpit_bridge.CockpitBridgeServer(host="::1", port=0)
        assert srv6.address_family == socket.AF_INET6
        assert srv6.url == f"http://[::1]:{srv6.port}"
        srv6.start_background()
        try:
            for route in ("/valun_proof_viewer.html", "/nipopow_verifier.mjs", "/verify_attestation_browser.js"):
                with urllib.request.urlopen(f"{srv6.url}{route}", timeout=5) as resp:
                    assert resp.status == 200
        finally:
            srv6.stop()

    # 3. L3: _resolve_enclave_assets must never mask caller exceptions (both normal & fallback paths)
    with pytest.raises(subprocess.TimeoutExpired):
        with swarm_demo._resolve_enclave_assets() as assets:
            assert len(assets) == 3
            raise subprocess.TimeoutExpired(cmd="node", timeout=5.0)

    monkeypatch.setattr(
        swarm_demo.importlib_resources,
        "files",
        lambda _pkg: (_ for _ in ()).throw(FileNotFoundError("force repo fallback")),
    )
    with pytest.raises(subprocess.TimeoutExpired):
        with swarm_demo._resolve_enclave_assets() as assets2:
            assert len(assets2) == 3
            raise subprocess.TimeoutExpired(cmd="node", timeout=5.0)

    # 4. L4: Windows taskkill fallback in both swarm_demo and cockpit_bridge passes a finite timeout
    observed_timeouts: list[float | None] = []

    def _spy_run(cmd, **kwargs):
        if isinstance(cmd, list) and cmd and cmd[0] == "taskkill":
            observed_timeouts.append(kwargs.get("timeout"))
        return subprocess.CompletedProcess(cmd, 0)

    class _StubHungProc(subprocess.Popen):  # type: ignore[type-arg]
        def __init__(self) -> None:
            self.pid = 888_777
            self.stdout = None
            self.stderr = None
            self._killed = False

        def poll(self) -> int | None:
            return 0 if self._killed else None

        def send_signal(self, _sig: int) -> None:
            raise OSError("signal failed")

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            self._killed = True

        def wait(self, timeout: float | None = None) -> int:
            self._killed = True
            return 0

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(subprocess, "run", _spy_run)

    sp1 = object.__new__(swarm_demo._SpawnedProxy)
    sp1.proc = _StubHungProc()
    sp1.stop()

    sp2 = object.__new__(cockpit_bridge.SpawnedValunProxy)
    sp2.proc = _StubHungProc()
    sp2.stop()

    assert len(observed_timeouts) == 2
    assert all(isinstance(to, (int, float)) and 0 < to <= 15.0 for to in observed_timeouts), observed_timeouts


def test_r2_cross_lane_ipv6_proxy_cockpit_and_host_validation(tmp_path: pathlib.Path, monkeypatch) -> None:
    """Cross-lane R2 seam: ValunProxyHttpServer + CockpitBridgeServer IPv6 ::1 end-to-end, unstarted stop(), RFC 9110 Host bracket guard, and occupied --cockpit-port OSError teardown."""
    import secrets
    import threading
    import urllib.request
    from valun_core import cockpit_bridge, passport as P, runtime_proxy as RP
    from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
    from valun_core.schnorr import KeyPair

    # 1. RFC 9110 Host header: unbracketed IPv6 `::1:8080` (actually non-loopback 0:0:0:0:0:0:1:8080) must fail closed
    assert RP._validate_host_header("[::1]:8080") is True
    assert RP._validate_host_header("[::1]") is True
    assert RP._validate_host_header("::1:8080") is False
    assert RP._validate_host_header("::1") is False
    assert RP._validate_host_header("127.0.0.1:0") is False
    assert RP._validate_host_header("[::1]:0") is False

    owner_kp = KeyPair.from_seed(b"r2-seam-owner")
    seal_seed = secrets.token_bytes(96)
    seal_kp = generate_hybrid_keypair(seed96=seal_seed)
    seal_path = tmp_path / "seal.key"
    seal_path.write_text(seal_seed.hex() + "\n", encoding="ascii")
    pp = P.create_passport(owner_kp, unit="SATS")
    pp_path = tmp_path / "seam.valun"
    P.export_passport_file(pp, pp_path, seal_kp)
    db_path = tmp_path / "seam.sqlite"

    # 2. Unstarted ValunProxyHttpServer.stop() must never deadlock
    with RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path) as rt:
        unstarted_proxy = RP.ValunProxyHttpServer(rt, host="127.0.0.1", port=0)
        done_ev = threading.Event()
        t = threading.Thread(target=lambda: (unstarted_proxy.stop(), done_ev.set()), daemon=True)
        t.start()
        assert done_ev.wait(timeout=2.0), "ValunProxyHttpServer.stop() deadlocked before start_background()"

    # 3. End-to-end IPv6 ValunProxyHttpServer <-> CockpitBridgeServer bridge
    has_ipv6 = False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe6:
            probe6.bind(("::1", 0))
            has_ipv6 = True
    except OSError:
        has_ipv6 = False

    if has_ipv6:
        with RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path) as rt6:
            psrv6 = RP.ValunProxyHttpServer(rt6, host="[::1]", port=0)
            assert psrv6.address_family == socket.AF_INET6
            assert psrv6.url == f"http://[::1]:{psrv6.port}"
            psrv6.start_background()
            bsrv6 = cockpit_bridge.CockpitBridgeServer(host="::1", port=0, proxy_url=psrv6.url, state_db_path=db_path)
            bsrv6.start_background()
            try:
                with urllib.request.urlopen(f"{bsrv6.url}/health", timeout=5) as resp:
                    h_data = json.loads(resp.read().decode("utf-8"))
                    assert h_data["ok"] is True and h_data["passport_id"] == pp.passport_id
                rpc_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8")
                req = urllib.request.Request(
                    f"{bsrv6.url}/mcp",
                    data=rpc_body,
                    method="POST",
                    headers={"Content-Type": "application/json", "Content-Length": str(len(rpc_body))},
                )
                with urllib.request.urlopen(req, timeout=5) as m_resp:
                    m_data = json.loads(m_resp.read().decode("utf-8"))
                    assert len(m_data["result"]["tools"]) == 5
            finally:
                bsrv6.stop()
                psrv6.stop()

    # 4. Occupied --cockpit-port OSError in runtime_proxy.main returns exit 2 with E_BIND_FAILED and cleans up
    def _boom_cockpit(**_kwargs: object) -> object:
        raise OSError(98, "Address already in use")

    monkeypatch.setattr(cockpit_bridge, "CockpitBridgeServer", _boom_cockpit)
    rc = RP.main(
        [
            "--passport", str(pp_path),
            "--seal-key", str(seal_path),
            "--state-db", str(tmp_path / "seam_err.sqlite"),
            "--host", "127.0.0.1",
            "--port", "0",
            "--cockpit",
            "--cockpit-port", "0",
        ]
    )
    assert rc == 2


def test_r3_r11_valun_gate_exact_pytest_dedup_spaces_wrapped_and_junitxml(tmp_path: pathlib.Path, monkeypatch) -> None:
    """R11: valun_gate deduplicates supplementary crypto pytest via JUnit XML and space-safe nodeids without dot inflation."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("valun_gate_r11", str(REPO_ROOT / "scripts" / "valun_gate.py"))
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "valun_gate_r11", gate)
    spec.loader.exec_module(gate)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

    fake_crypto_py = tmp_path / "fake_crypto_python.exe"
    fake_crypto_py.write_bytes(b"stub")

    # 1. Verbose with whitespace inside parameter ID: 101 + 1 -> exact 102 (not 101)
    p_lines = [f"tests/test_big.py::test_reg[{i}] PASSED [ 50%]" for i in range(101)]
    p_out = "\n".join(p_lines) + "\ntests/test_big.py::test_dep[case with spaces] SKIPPED [100%]\nSKIPPED [1] tests/test_big.py:10: requires cryptography\n101 passed, 1 skipped in 0.2s\n"
    s_out = "\n".join(p_lines) + "\ntests/test_big.py::test_dep[case with spaces] PASSED [100%]\n102 passed in 0.2s\n"
    runner = gate.GateRunner(REPO_ROOT, quiet=True)
    idx = [0]
    monkeypatch.setattr(runner, "run_cmd", lambda _cmd, **_kw: (0, p_out if (idx.__setitem__(0, idx[0] + 1) or idx[0] == 1) else s_out, "", 0.1))
    r_sp = gate.check_pytest_full(runner, crypto_python=fake_crypto_py, extra_args=[], min_tests=102)
    assert r_sp.ok is True and r_sp.details["effective_passed"] == 102
    assert r_sp.details["crypto_venv_run"]["dedup_method"] == "verbose_nodeid"

    # 2. Wrapped per-file progress dots: must NOT inflate to 170; exact 102, min_tests=103 fails
    w_primary = f"tests/test_big.py {'.' * 33}\n{'.' * 68}s [100%]\nSKIPPED [1] tests/test_big.py:10: requires cryptography\n101 passed, 1 skipped in 0.2s\n"
    w_supp = f"tests/test_big.py {'.' * 102} [100%]\n102 passed in 0.2s\n"
    idx[0] = 0
    monkeypatch.setattr(runner, "run_cmd", lambda _cmd, **_kw: (0, w_primary if (idx.__setitem__(0, idx[0] + 1) or idx[0] == 1) else w_supp, "", 0.1))
    r_wrap = gate.check_pytest_full(runner, crypto_python=fake_crypto_py, extra_args=[], min_tests=103)
    assert r_wrap.ok is False and r_wrap.details["effective_passed"] == 102

    # 3. JUnit XML written via --junitxml=<path>: exact set difference including spaces
    def _write_junit_run(cmd, **_kw):
        xml_arg = next(tok.split("=", 1)[1] for tok in cmd if tok.startswith("--junitxml="))
        if xml_arg.endswith("primary.xml"):
            cases = "".join(f'<testcase classname="tests.test_big" name="test_reg[{i}]"/>' for i in range(101))
            cases += '<testcase classname="tests.test_big" name="test_dep[case with spaces]"><skipped message="cryptography"/></testcase>'
            pathlib.Path(xml_arg).write_text(f"<testsuites><testsuite>{cases}</testsuite></testsuites>", encoding="utf-8")
            return 0, "SKIPPED [1] tests/test_big.py:10: requires cryptography\n101 passed, 1 skipped in 0.2s\n", "", 0.1
        cases = "".join(f'<testcase classname="tests.test_big" name="test_reg[{i}]"/>' for i in range(101))
        cases += '<testcase classname="tests.test_big" name="test_dep[case with spaces]"/>'
        pathlib.Path(xml_arg).write_text(f"<testsuites><testsuite>{cases}</testsuite></testsuites>", encoding="utf-8")
        return 0, "102 passed in 0.2s\n", "", 0.1

    monkeypatch.setattr(runner, "run_cmd", _write_junit_run)
    r_xml = gate.check_pytest_full(runner, crypto_python=fake_crypto_py, extra_args=[], min_tests=102)
    assert r_xml.ok is True and r_xml.details["effective_passed"] == 102
    assert r_xml.details["crypto_venv_run"]["dedup_method"] == "junitxml"


def test_r3_r12_windows_taskkill_failure_timeout_and_bounded_communicate(monkeypatch) -> None:
    """R12: Nonzero/timed-out taskkill immediately calls proc.kill() with bounded wait; run_cmd drain communicate is bounded."""
    import importlib.util
    import os
    from valun_core import cockpit_bridge, swarm_demo

    spec = importlib.util.spec_from_file_location("valun_gate_r12", str(REPO_ROOT / "scripts" / "valun_gate.py"))
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "valun_gate_r12", gate)
    spec.loader.exec_module(gate)

    class _StubProc(subprocess.Popen):  # type: ignore[type-arg]
        def __init__(self) -> None:
            self.pid = 777_666
            self.stdout = None
            self.stderr = None
            self.killed = False
            self.wait_timeouts: list[float | None] = []
            self.comm_timeouts: list[float | None] = []
            self.returncode = None

        def poll(self) -> int | None:
            return 0 if self.killed else None

        def send_signal(self, _sig: int) -> None:
            raise OSError("signal failed")

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            self.killed = True
            self.returncode = -9

        def wait(self, timeout: float | None = None) -> int:
            self.wait_timeouts.append(timeout)
            return 0

        def communicate(self, input: object = None, timeout: float | None = None) -> tuple[str, str]:
            self.comm_timeouts.append(timeout)
            raise subprocess.TimeoutExpired(cmd="stub", timeout=timeout or 0, output=b"out", stderr=b"err")

    monkeypatch.setattr(os, "name", "nt")
    for mode in ("rc1", "timeout"):
        def _fake_tk(cmd, **kw):
            assert kw.get("timeout") is not None and kw["timeout"] > 0
            if mode == "timeout":
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=kw["timeout"])
            return subprocess.CompletedProcess(cmd, 1)

        monkeypatch.setattr(subprocess, "run", _fake_tk)
        p1, p2, p3 = _StubProc(), _StubProc(), _StubProc()
        cb = object.__new__(cockpit_bridge.SpawnedValunProxy)
        cb.proc = p1
        cb.stop()
        sd = object.__new__(swarm_demo._SpawnedProxy)
        sd.proc = p2
        sd.stop()
        gate.GateRunner._kill_tree(p3)
        for p in (p1, p2, p3):
            assert p.killed is True, f"proc not killed on taskkill {mode}"
            assert p.wait_timeouts and all(isinstance(t, (int, float)) and t > 0 for t in p.wait_timeouts)

    # GateRunner.run_cmd must never invoke unbounded communicate() after TimeoutExpired
    hung = _StubProc()
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: hung)
    monkeypatch.setattr(subprocess, "run", lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1))
    rc, out, err, _ = gate.GateRunner(REPO_ROOT, quiet=True).run_cmd(["stub"], timeout_s=1)
    assert rc == 124 and "TIMEOUT" in err and out == "out"
    assert hung.killed is True
    assert len(hung.comm_timeouts) == 2 and all(isinstance(t, (int, float)) and t > 0 for t in hung.comm_timeouts)


def test_r3_r13_primary_proxy_bind_failure_returns_e_bind_failed(tmp_path: pathlib.Path, monkeypatch, capsys) -> None:
    """R13: Occupied primary proxy port returns exit 2 with structured E_BIND_FAILED JSON."""
    from valun_core import passport as P, runtime_proxy as RP
    from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
    from valun_core.schnorr import KeyPair

    owner_kp, root_kp = KeyPair.from_seed(b"r3-r13-o"), KeyPair.from_seed(b"r3-r13-r")
    seal_seed = b"r3-r13-seal!" * 8
    seal_kp = generate_hybrid_keypair(seed96=seal_seed)
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS")
    pp_path = tmp_path / "r13.valun"
    seal_path = tmp_path / "r13.seal.key"
    P.export_passport_file(pp, pp_path, seal_kp)
    seal_path.write_text(seal_seed.hex() + "\n", encoding="ascii")

    def _boom_bind(*_a: object, **_kw: object) -> object:
        raise PermissionError(13, "Permission denied / port in use")

    monkeypatch.setattr(RP, "ValunProxyHttpServer", _boom_bind)
    rc = RP.main([
        "--passport", str(pp_path), "--seal-key", str(seal_path),
        "--state-db", str(tmp_path / "r13.sqlite"), "--host", "127.0.0.1", "--port", "0",
    ])
    assert rc == 2
    payload = json.loads(capsys.readouterr().err.strip())
    assert payload["ok"] is False and payload["error_code"] == "E_BIND_FAILED"




def test_r4_f10_f12_valun_gate_junit_prefix_and_hyphen_spelling(tmp_path: pathlib.Path, monkeypatch) -> None:
    """F10 & F12: check_pytest_full normalizes --junitprefix/--junit-prefix and recognizes --junit-xml for module-level skips."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("valun_gate_r4", str(REPO_ROOT / "scripts" / "valun_gate.py"))
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "valun_gate_r4", gate)
    spec.loader.exec_module(gate)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

    fake_crypto_py = tmp_path / "fake_crypto.exe"
    fake_crypto_py.write_bytes(b"stub")
    runner = gate.GateRunner(tmp_path, quiet=True)
    seen_cmds: list[list[str]] = []

    def _run_f10(cmd, **_kw):
        seen_cmds.append(list(cmd))
        xml_arg = next(t.split("=", 1)[1] for t in cmd if t.startswith("--junitxml="))
        if len(seen_cmds) == 1:
            pathlib.Path(xml_arg).write_text('<testsuite><testcase classname="CI.tests.test_x" name="test_shared"/><testcase classname="CI.tests.test_x" name="test_dep"><skipped message="cryptography"/></testcase></testsuite>', encoding="utf-8")
            return 0, "SKIPPED [1] tests/test_x.py:5: requires cryptography\n1 passed, 1 skipped in 0.1s\n", "", 0.1
        pathlib.Path(xml_arg).write_text('<testsuite><testcase classname="tests.test_x" name="test_shared"/><testcase classname="tests.test_x" name="test_dep"/></testsuite>', encoding="utf-8")
        return 0, "2 passed in 0.1s\n", "", 0.1

    monkeypatch.setattr(runner, "run_cmd", _run_f10)
    r10 = gate.check_pytest_full(runner, crypto_python=fake_crypto_py, extra_args=["--junitprefix=CI"], min_tests=3)
    assert r10.ok is False and r10.details["effective_passed"] == 2
    assert "--junitprefix=CI" in seen_cmds[1]

    # F12: -q --junit-xml=custom.xml with module-level skip hiding 2 tests yields exact 3 unique passes
    seen_cmds.clear()
    def _run_f12(cmd, **_kw):
        seen_cmds.append(list(cmd))
        if len(seen_cmds) == 1:
            (tmp_path / "custom.xml").write_text('<testsuite><testcase classname="tests.test_ok" name="test_one"/><testcase classname="tests.test_mod" name=""><skipped message="cryptography"/></testcase></testsuite>', encoding="utf-8")
            return 0, ".s\nSKIPPED [1] tests/test_mod.py:1: could not import cryptography\n1 passed, 1 skipped in 0.1s\n", "", 0.1
        xml_arg = next(t.split("=", 1)[1] for t in cmd if t.startswith("--junitxml="))
        pathlib.Path(xml_arg).write_text('<testsuite><testcase classname="tests.test_mod" name="test_a"/><testcase classname="tests.test_mod" name="test_b"/></testsuite>', encoding="utf-8")
        return 0, "..\n2 passed in 0.1s\n", "", 0.1

    monkeypatch.setattr(runner, "run_cmd", _run_f12)
    r12 = gate.check_pytest_full(runner, crypto_python=fake_crypto_py, extra_args=["-q", "--junit-xml=custom.xml"], min_tests=3)
    assert r12.ok is True and r12.details["effective_passed"] == 3
    assert r12.details["crypto_venv_run"]["dedup_method"] == "junitxml"


def test_r4_f11_bounded_pipe_close_on_hung_descendant(monkeypatch) -> None:
    """F11: GateRunner.run_cmd, SpawnedValunProxy.stop, and _SpawnedProxy.stop never block indefinitely closing hung pipes."""
    import importlib.util
    import time
    from valun_core import cockpit_bridge, swarm_demo

    spec = importlib.util.spec_from_file_location("valun_gate_r4_f11", str(REPO_ROOT / "scripts" / "valun_gate.py"))
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "valun_gate_r4_f11", gate)
    spec.loader.exec_module(gate)

    class _HungStream:
        def close(self) -> None:
            time.sleep(5.0)

    class _HungProc(subprocess.Popen):  # type: ignore[type-arg]
        def __init__(self) -> None:
            self.pid, self.returncode = 999_111, 0
            self.stdout, self.stderr = _HungStream(), _HungStream()
        def poll(self) -> int:
            return 0
        def communicate(self, input: object = None, timeout: float | None = None) -> tuple[str, str]:
            raise subprocess.TimeoutExpired(cmd="hung", timeout=timeout or 0, output=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: _HungProc())
    t0 = time.monotonic()
    rc, _, _, _ = gate.GateRunner(REPO_ROOT, quiet=True).run_cmd(["hung"], timeout_s=1)
    assert rc == 124
    cb = object.__new__(cockpit_bridge.SpawnedValunProxy); cb.proc = _HungProc(); cb.stop()
    sd = object.__new__(swarm_demo._SpawnedProxy); sd.proc = _HungProc(); sd.stop()
    assert time.monotonic() - t0 < 2.5


def test_r5_r4_03_valun_gate_zero_overlap_nodeids_and_prefix_rootdir(tmp_path: pathlib.Path, monkeypatch) -> None:
    """R4-03: check_pytest_full invokes supplementary pytest strictly on skipped nodeids with 0 overlap under empty-prefix override and --rootdir."""
    import importlib.util, os

    spec = importlib.util.spec_from_file_location("valun_gate_r5", str(REPO_ROOT / "scripts" / "valun_gate.py"))
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "valun_gate_r5", gate)
    spec.loader.exec_module(gate)

    tdir = tmp_path / "tests"
    tdir.mkdir()
    (tdir / "test_r5_sample.py").write_text(
        "import os, pytest\n"
        "def test_shared(): assert True\n"
        "class TestGrp:\n"
        "    def test_dep(self):\n"
        "        if os.environ.get('SIM_NO_CRYPTO') == '1': pytest.skip('requires cryptography')\n"
        "        assert True\n",
        encoding="utf-8",
    )
    fake_crypto_py = tmp_path / "crypto_py.exe"
    fake_crypto_py.write_bytes(b"stub")
    runner = gate.GateRunner(tmp_path, quiet=True)

    for env_add, extra in (("--junitprefix=CI", ["--junitprefix="]), ("", ["--rootdir=tests", "--junitprefix=CI", "--junit-xml=custom.xml"])):
        monkeypatch.setenv("PYTEST_ADDOPTS", env_add)
        seen: list[list[str]] = []
        def _real_run(cmd, **_kw):
            seen.append(list(cmd))
            env = dict(os.environ)
            env["SIM_NO_CRYPTO"] = "1" if len(seen) == 1 else "0"
            real_cmd = [sys.executable, *cmd[1:]]
            proc = subprocess.run(real_cmd, cwd=str(tmp_path), env=env, capture_output=True, text=True, timeout=30)
            return proc.returncode, proc.stdout, proc.stderr, 0.1
        monkeypatch.setattr(runner, "run_cmd", _real_run)
        res = gate.check_pytest_full(runner, crypto_python=fake_crypto_py, extra_args=extra, min_tests=3)
        assert res.ok is False and res.details["effective_passed"] == 2, res.details
        cr = res.details["crypto_venv_run"]
        assert cr["passed"] == 1 and cr["newly_passed"] == 1 and cr["deduplicated_overlap"] == 0
        assert cr["targets"] == ["tests/test_r5_sample.py::TestGrp::test_dep"]


def test_r5_r4_05_spawned_proxy_early_exit_bounded_stderr_read(tmp_path: pathlib.Path, monkeypatch) -> None:
    """R4-05: SpawnedValunProxy and _SpawnedProxy never stall on descendant-held stderr when child exits early."""
    import io, threading, time
    from valun_core import cockpit_bridge, swarm_demo

    gate_ev = threading.Event()
    class _BlockedStderr:
        def read(self, *_a: object) -> str:
            gate_ev.wait(timeout=5.0)
            return ""
        def close(self) -> None:
            gate_ev.set()

    class _ExitedProc:
        def __init__(self) -> None:
            self.pid, self.returncode = 999_222, 1
            self.stdout, self.stderr = io.StringIO(""), _BlockedStderr()
        def poll(self) -> int:
            return 1

    dummy = tmp_path / "d"
    dummy.write_bytes(b"")
    monkeypatch.setattr(subprocess, "Popen", lambda *_a, **_kw: _ExitedProc())
    try:
        t0 = time.monotonic()
        with pytest.raises(RuntimeError, match="exited early"):
            cockpit_bridge.SpawnedValunProxy(passport_path=dummy, seal_key_path=dummy, state_db_path=dummy, repo_root=REPO_ROOT, ready_timeout_sec=0.1)
        gate_ev.clear()
        with pytest.raises(RuntimeError, match="exited early"):
            swarm_demo._SpawnedProxy(dummy, dummy, dummy, ready_timeout_sec=0.1)
        assert time.monotonic() - t0 < 1.5
    finally:
        gate_ev.set()


def test_post_v122_manifest_registry_proxy_setup_and_env_fallback(tmp_path: pathlib.Path, monkeypatch) -> None:
    """Post-v1.2.2 reconciliation: server.json, README mcp-name, smithery.yaml, setup --proxy, and runtime_proxy env vars."""
    import os
    import tomllib
    from valun_core import __version__
    from valun_core.valun_cli import run_setup_client

    # 1. Manifest cross-file parity (server.json, glama.json, smithery.yaml, pyproject.toml, README.md)
    srv = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    glama = json.loads((REPO_ROOT / "glama.json").read_text(encoding="utf-8"))
    smithery = (REPO_ROOT / "smithery.yaml").read_text(encoding="utf-8")
    py = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    readme_lines = [ln.strip() for ln in (REPO_ROOT / "README.md").read_text(encoding="utf-8").splitlines()]

    assert srv["name"] == "io.github.fitzss/valun-proxy"
    assert srv["version"] == __version__ == py["project"]["version"]
    assert srv["packages"][0]["identifier"] == py["project"]["name"] == "valun-core"
    assert srv["packages"][0]["version"] == __version__
    assert f"mcp-name: {srv['name']}" in readme_lines
    assert "mcp-name: io.github.fitzss/valun-core" in readme_lines
    assert "fitzss" in glama["maintainers"]
    assert f"valun-core=={__version__}" in smithery
    assert "valun-proxy" in smithery and "--transport" in smithery
    assert py["project"]["urls"]["Homepage"] == srv["websiteUrl"]
    assert py["project"]["urls"]["Repository"] == srv["repository"]["url"]

    # 2. `run_setup_client(..., mode="proxy")` fails closed without all 3 paths and writes cleanly when provided
    with pytest.raises(ValueError, match="VALUN_PASSPORT"):
        run_setup_client("claude", mode="proxy", project_dir=tmp_path, home_dir=tmp_path)
    assert not (tmp_path / ".mcp.json").exists()

    pp = tmp_path / "agent.valun"
    sk = tmp_path / "seal.key"
    db = tmp_path / "state.db"
    res = run_setup_client(
        "claude",
        mode="proxy",
        passport=str(pp),
        seal_key=str(sk),
        state_db=str(db),
        project_dir=tmp_path,
        home_dir=tmp_path,
    )
    assert res["ok"] is True and res["registry_name"] == "io.github.fitzss/valun-proxy"
    saved = json.loads((tmp_path / ".mcp.json").read_text(encoding="utf-8"))
    assert saved["mcpServers"]["valun-proxy"] == {
        "command": "uvx",
        "args": ["--from", f"valun-core=={__version__}", "valun-proxy", "--transport", "stdio"],
        "env": {
            "VALUN_PASSPORT": str(pp),
            "VALUN_SEAL_KEY": str(sk),
            "VALUN_STATE_DB": str(db),
        },
    }

    # 3. `valun-proxy --transport stdio` resolves VALUN_PASSPORT / VALUN_SEAL_KEY / VALUN_STATE_DB from env
    init = subprocess.run(
        [
            sys.executable, "-B", "-m", "valun_core.valun_cli", "passport", "init",
            "--out", str(pp), "--seal-key", str(sk), "--state-db", str(db), "--json",
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=15,
    )
    assert init.returncode == 0, init.stderr
    env = {k: v for k, v in os.environ.items() if k not in ("VALUN_PASSPORT", "VALUN_SEAL_KEY", "VALUN_STATE_DB")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["VALUN_PASSPORT"] = str(pp)
    env["VALUN_SEAL_KEY"] = str(sk)
    env["VALUN_STATE_DB"] = str(db)
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}) + "\n"
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "valun_core.runtime_proxy", "--transport", "stdio"],
        input=req,
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    tools = json.loads(proc.stdout.strip())["result"]["tools"]
    assert len(tools) == 5


def test_post_v122_docs_and_quickstarts_reconciled() -> None:
    """Post-v1.2.2 reconciliation: README.md, docs/index.html, SECURITY.md, and docs/ have zero stale v1.2.1 quickstarts."""
    import re
    from valun_core import __version__

    assert __version__ == "1.2.2"

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "1.2.1" not in readme
    assert f"uvx --from valun-core=={__version__} valun passport init" in readme
    assert f"uvx --from valun-core=={__version__} valun-proxy" in readme
    assert f"## Architecture: Shipped Today (`v{__version__}`) vs. Open Research (`v2`)" in readme
    assert f"### Shipped Today — `v{__version__}` Local `$0`-Default Spend Firewall" in readme
    assert set(re.findall(r"valun-core==(\d+\.\d+\.\d+)", readme)) == {__version__}

    docs_index = (REPO_ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "1.2.1" not in docs_index
    assert f"<span>v{__version__} Live on PyPI ↗</span>" in docs_index
    assert docs_index.count(f"Current v{__version__} PyPI release uses 2-step valun passport init") >= 2
    assert f"superseded by v{__version__} 2-step <code>valun passport init</code>" in docs_index
    assert f"valun-core v0.9.4 snapshot (PyPI v{__version__} · MCP Registry 0.9.5)" in docs_index
    assert f'<a href="https://pypi.org/project/valun-core/">PyPI v{__version__} ↗</a>' in docs_index

    security = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert set(re.findall(r"valun-core==(\d+\.\d+\.\d+)", security)) <= {__version__}
    assert f"| **Core Proxy & Runtime** | `valun-core` (`valun-proxy`, Python `>= 3.12`) | `1.2.x` (`>= {__version__}`) |" in security
    assert f"| **Public Verification Edge** | `valun-public-edge` (self-hosted) & `valun.tech/verify/` | `{__version__}` |" in security
    assert f"Pre-`{__version__}` `valun-core` tags" in security
    assert "(`v1.2.1` sealed)" in security

    for doc_path in sorted((REPO_ROOT / "docs").glob("*.md")):
        assert "1.2.1" not in doc_path.read_text(encoding="utf-8"), f"stale 1.2.1 in {doc_path}"
