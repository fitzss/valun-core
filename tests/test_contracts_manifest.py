"""Verify Ergo 6.0.8 compiled ErgoScript covenant manifest integrity and size bounds (ADR-001 §5)."""

from __future__ import annotations

import hashlib
import json
import pathlib

CONTRACTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"

EXPECTED_CONTRACTS = (
    "v03c_prepaid_channel.es",
    "v03r_anti_omission_reserve.es",
    "v09_acceptance_vault.es",
    "v19_demo1_backed_redemption.es",
    "v19_demo3_customer_order.es",
    "v19_demo3_house_guarantee.es",
)


def test_compiled_ergo6_manifest_matches_all_sources_and_size_bounds() -> None:
    assert MANIFEST_PATH.exists(), "contracts/COMPILED_MANIFEST.json missing"
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert "6.0.8" in manifest["compiler"]
    assert manifest["network"] == "mainnet"
    contracts = manifest["contracts"]

    for name in EXPECTED_CONTRACTS:
        assert name in contracts, f"missing {name} in compiled manifest"
        entry = contracts[name]
        src_path = CONTRACTS_DIR / name
        src_bytes = src_path.read_bytes()
        assert hashlib.sha256(src_bytes).hexdigest() == entry["source_sha256"]
        tree_bytes = bytes.fromhex(entry["ergo_tree_hex"])
        assert len(tree_bytes) == entry["ergo_tree_bytes"]
        assert len(tree_bytes) > 0
        assert hashlib.blake2b(tree_bytes, digest_size=32).hexdigest() == entry["ergo_tree_blake2b256"]
        assert entry["p2s_address"]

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
