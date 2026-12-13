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
