"""Tests for V16 64-Bit ZK Range Proofs, Confidential Multilateral Dark-Pool Clearing & Scale Health."""

from __future__ import annotations

import json
import pathlib
import urllib.request

import pytest

from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.node import ValunNode
from valun_core.schnorr import KeyPair
from valun_core.treasury import OWNER_TREASURY_ADDRESS
from valun_core.zk_range_and_clearing import (
    demonstrate_negative_wrap_attack_blocked,
    fast_pedersen_commit,
    prove_pedersen_range64,
    prove_zk_dark_pool_clearing,
    verify_pedersen_range64,
    verify_zk_dark_pool_clearing,
)


@pytest.mark.parametrize("val", [0, 1, 60_000_000, (1 << 62), (1 << 63) - 1])
def test_range64_boundary_values_and_tamper_rejection(val: int) -> None:
    proof = prove_pedersen_range64(value=val)
    assert verify_pedersen_range64(proof) is True
    assert proof["plaintext_value_disclosed"] is False

    # Mutate commitment -> MUST reject
    other_c, _ = fast_pedersen_commit(val + 1 if val < (1 << 63) - 1 else 42)
    tampered_c = dict(proof, commitment_hex=other_c.hex())
    assert verify_pedersen_range64(tampered_c) is False

    # Mutate a single response scalar -> MUST reject
    bad_z0 = list(proof["z0_hex"])
    bad_z0[0] = f"{(int(bad_z0[0], 16) ^ 1):064x}"
    tampered_z = dict(proof, z0_hex=bad_z0)
    assert verify_pedersen_range64(tampered_z) is False


def test_range64_rejects_above_signed_ergoscript_long_max() -> None:
    with pytest.raises(ValueError):
        prove_pedersen_range64(value=1 << 63)
    with pytest.raises(ValueError):
        prove_pedersen_range64(value=(1 << 64) - 1)


def test_negative_wrap_pedersen_inflation_exploit_is_blocked() -> None:
    res = demonstrate_negative_wrap_attack_blocked(v_in=50_000_000, inflate_by=50_000_000)
    assert res["naive_pedersen_sum_fooled"] is True
    assert res["v16_range64_blocked_inflation"] is True


def test_confidential_multilateral_dark_pool_clearing_and_forgery_rejection() -> None:
    edges = [
        {"debtor": "bank-alpha", "creditor": "bank-beta", "amount_nanoerg": 80_000_000},
        {"debtor": "bank-beta", "creditor": "bank-gamma", "amount_nanoerg": 50_000_000},
        {"debtor": "bank-gamma", "creditor": "bank-delta", "amount_nanoerg": 65_000_000},
        {"debtor": "bank-delta", "creditor": "bank-alpha", "amount_nanoerg": 55_000_000},
    ]
    # Min edge on the 4-cycle is 50M -> 4 * 50M = 200M extinguished with 0 reserve outflow!
    proof = prove_zk_dark_pool_clearing(edges=edges, toll_bps=10)
    assert proof["bilateral_amounts_disclosed"] == 0
    assert proof["reserve_erg_outflow_nanoerg"] == 0
    assert proof["disclosed_aggregate_extinguished_nanoerg"] == 200_000_000
    assert proof["clearing_toll_nanoerg"] == 200_000
    assert proof["treasury_routing"]["owner_treasury_address"] == OWNER_TREASURY_ADDRESS

    ver = verify_zk_dark_pool_clearing(proof)
    assert ver["valid"] is True
    assert ver["edges_verified"] == 4
    assert ver["range64_proofs_verified"] == 8
    assert ver["nodes_conserved"] == 4

    # Forgery 1: Lie about aggregate extinguished volume (inflate or deflate toll!) -> MUST reject
    bad_vol = dict(proof, disclosed_aggregate_extinguished_nanoerg=100_000_000, clearing_toll_nanoerg=100_000)
    assert verify_zk_dark_pool_clearing(bad_vol)["valid"] is False

    # Forgery 2: Drop a node conservation proof -> MUST reject
    bad_nodes = dict(proof, node_conservation_proofs=proof["node_conservation_proofs"][:-1])
    assert verify_zk_dark_pool_clearing(bad_nodes)["valid"] is False


def test_http_v16_privacy_and_scale_health_endpoints(tmp_path: pathlib.Path) -> None:
    kp = KeyPair.from_seed(b"valun-v16-http-seed")
    owner = KeyPair.from_seed(b"valun-v16-owner-seed")
    offline_mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")

    with ValunNode(
        db_path=tmp_path / "v16.db",
        owner_pubkey=owner.pubkey,
        bank_keypair=kp,
        peer_id="v16-scale-test",
        mainnet_client=offline_mn,
    ) as node:
        base = node.endpoint_url
        with urllib.request.urlopen(f"{base}/bank/scale/health", timeout=10) as resp:
            sh = json.loads(resp.read().decode("utf-8"))
        assert sh["ok"] is True
        assert sh["privacy_capabilities"]["v16_64bit_zk_range_proofs"] is True
        assert sh["privacy_capabilities"]["v16_confidential_multilateral_dark_pool_clearing"] is True

        req_rp = urllib.request.Request(
            f"{base}/bank/privacy/zk-range-proof",
            data=json.dumps({"value_nanoerg": 42_000_000}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_rp, timeout=15) as resp:
            rp = json.loads(resp.read().decode("utf-8"))
        assert rp["ok"] is True
        assert rp["range_proof_verified"] is True
        assert rp["negative_wrap_inflation_attack"]["v16_range64_blocked_inflation"] is True

        req_dc = urllib.request.Request(
            f"{base}/bank/privacy/zk-dark-clear",
            data=json.dumps({}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_dc, timeout=30) as resp:
            dc = json.loads(resp.read().decode("utf-8"))
        assert dc["ok"] is True
        assert dc["verification"]["valid"] is True
        assert dc["bilateral_amounts_disclosed"] == 0
