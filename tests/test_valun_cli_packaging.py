"""Verify unified `valun` CLI (`demo`, `contracts`, `manifest`, `audit`, `mcp`) end-to-end."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

from valun_core.valun_cli import run_live_demo, verify_bundled_contracts

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_valun_contracts_bundled_verification() -> None:
    res = verify_bundled_contracts()
    assert res["ok"] is True
    assert res["v03r_ergotree_bytes"] == 869
    assert res["v03c_ergotree_bytes"] == 310
    assert res["vm_proofs_passed"] == "14/14"
    assert res["chain_proofs_mined_txs"] == 16
    assert res["chain_proofs_negative_rejected"] == 5
    assert res["v03r_tracker_free_exit_cost"] == 712
    assert res["v03r_atomic_clear_cost"] == 332
    assert res["celaut_golden_vectors"] == 20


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
