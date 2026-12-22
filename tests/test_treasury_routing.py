"""Tests for Immutable Owner Treasury Routing, Operating Float Preservation & High-Water-Mark Sweeps."""

from __future__ import annotations

import json
import pathlib
import urllib.request

import pytest

from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.ergo_tx import p2pk_ergo_tree_hex
from valun_core.node import ValunNode
from valun_core.schnorr import KeyPair
from valun_core.treasury import (
    HARD_MAX_SINGLE_SWEEP_NANOERG,
    HIGH_WATER_TRIGGER_NANOERG,
    OPERATING_FLOAT_FLOOR_NANOERG,
    OPERATING_HOT_WALLET_ADDRESS,
    OWNER_FEE_SPLIT_BPS,
    OWNER_TREASURY_ADDRESS,
    OWNER_TREASURY_ERGO_TREE_HEX,
    OWNER_TREASURY_PUBKEY_HEX,
    PROTECTED_TOKEN_IDS,
    TreasurySecurityError,
    append_payout_log_entry,
    build_mainnet_treasury_sweep_tx,
    compute_settlement_fee_split,
    get_live_treasury_status,
    load_payout_log,
    plan_treasury_sweep,
    validate_owner_treasury_address,
)


def _mock_utxo(box_id: str, value: int, assets: list[dict] | None = None) -> dict:
    from valun_core.ergo_mainnet import decode_mainnet_p2pk_address

    tree = p2pk_ergo_tree_hex(decode_mainnet_p2pk_address(OPERATING_HOT_WALLET_ADDRESS))
    return {
        "boxId": box_id,
        "transactionId": "a" * 64,
        "index": 0,
        "ergoTree": tree,
        "creationHeight": 1_937_802,
        "value": value,
        "assets": assets or [],
        "additionalRegisters": {},
    }


def test_owner_treasury_address_checksum_and_immutability(monkeypatch: pytest.MonkeyPatch) -> None:
    res = validate_owner_treasury_address(OWNER_TREASURY_ADDRESS)
    assert res["valid"] is True
    assert res["immutable"] is True
    assert res["owner_treasury_address"] == "9gbECjw7whGSfskdZyaHN42Qh7JMs3muXUozg6BW4kNXGR2Ghe4"
    assert res["owner_treasury_pubkey_hex"] == OWNER_TREASURY_PUBKEY_HEX
    assert res["owner_treasury_ergo_tree_hex"] == OWNER_TREASURY_ERGO_TREE_HEX

    # Reject any mismatched destination address
    with pytest.raises(TreasurySecurityError) as exc:
        validate_owner_treasury_address(OPERATING_HOT_WALLET_ADDRESS)
    assert exc.value.error_code == "E_TREASURY_DESTINATION_MISMATCH"

    # Fail closed if an attacker tries to override via environment variable
    monkeypatch.setenv("OWNER_TREASURY_ADDRESS", OPERATING_HOT_WALLET_ADDRESS)
    with pytest.raises(TreasurySecurityError) as env_exc:
        validate_owner_treasury_address()
    assert env_exc.value.error_code == "E_TREASURY_OVERRIDE_BLOCKED"

    monkeypatch.delenv("OWNER_TREASURY_ADDRESS")
    monkeypatch.setenv("VALUN_OWNER_TREASURY_ADDRESS", "9f9999999999999999999999999999999999999999999999999")
    with pytest.raises(TreasurySecurityError) as env_exc2:
        validate_owner_treasury_address()
    assert env_exc2.value.error_code == "E_TREASURY_OVERRIDE_BLOCKED"


def test_settlement_fee_split_exact_integer_rules() -> None:
    # Below floor: 70% owner / 30% float
    s1 = compute_settlement_fee_split(10_000_000, current_hot_float_nanoerg=10_000_000)
    assert s1["owner_treasury_nanoerg"] == 7_000_000
    assert s1["operating_float_retain_nanoerg"] == 3_000_000
    assert s1["direct_onchain_output_ready"] is True
    assert s1["owner_treasury_output_box"]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX

    # Partial deficit: caps float retention at exact OPERATING_FLOAT_FLOOR_NANOERG, routes overflow to owner
    s2 = compute_settlement_fee_split(10_000_000, current_hot_float_nanoerg=OPERATING_FLOAT_FLOOR_NANOERG - 1_000_000)
    assert s2["operating_float_retain_nanoerg"] == 1_000_000
    assert s2["owner_treasury_nanoerg"] == 9_000_000
    assert s2["projected_hot_float_nanoerg"] == OPERATING_FLOAT_FLOOR_NANOERG

    # At or above floor: 100% routes to owner treasury
    s3 = compute_settlement_fee_split(10_000_000, current_hot_float_nanoerg=OPERATING_FLOAT_FLOOR_NANOERG)
    assert s3["owner_treasury_nanoerg"] == 10_000_000
    assert s3["operating_float_retain_nanoerg"] == 0
    assert s3["routing_rule"] == "float_funded_100pct_to_owner"


def test_protected_nfts_never_touched_and_high_water_sweep_conservation(tmp_path: pathlib.Path) -> None:
    tracker_nft = next(iter(PROTECTED_TOKEN_IDS))
    reward_tok = "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0"  # rsBTC

    utxos = [
        _mock_utxo("1" * 64, 10_000_000, assets=[{"tokenId": tracker_nft, "amount": 1}]),
        _mock_utxo("2" * 64, 180_000_000, assets=[{"tokenId": reward_tok, "amount": 5000}]),
    ]

    # Before dust test is verified, high-water sweep MUST be blocked!
    empty_log = tmp_path / "payouts.jsonl"
    with pytest.raises(TreasurySecurityError) as gate_exc:
        build_mainnet_treasury_sweep_tx(
            provided_utxos=utxos,
            creation_height=1_937_810,
            log_path=empty_log,
        )
    assert gate_exc.value.error_code == "E_DUST_TEST_REQUIRED"

    # Log a verified dust test -> arms automated sweep!
    append_payout_log_entry(
        {
            "kind": "dust_test",
            "tx_id": "f" * 64,
            "inclusion_height": 1_937_805,
            "block_id": "b" * 64,
            "to_address": OWNER_TREASURY_ADDRESS,
            "amount_nanoerg": 2_000_000,
            "fee_nanoerg": 1_000_000,
            "remaining_float_nanoerg": 9_000_000,
            "verified_onchain": True,
        },
        log_path=empty_log,
        sync_package_data=False,
    )
    assert len(load_payout_log(empty_log)) == 1

    tx = build_mainnet_treasury_sweep_tx(
        provided_utxos=utxos,
        creation_height=1_937_810,
        log_path=empty_log,
    )
    assert tx["ok"] is True
    assert tx["kind"] == "high_water_sweep"
    assert tx["summary"]["payout_nanoerg"] == 79_000_000  # 180M - 100M float - 1M fee
    assert tx["summary"]["retained_float_nanoerg"] == OPERATING_FLOAT_FLOOR_NANOERG
    assert tx["summary"]["tokens_swept"] == [{"tokenId": reward_tok, "amount": 5000}]
    # Protected Tracker NFT box MUST NOT appear in inputs!
    input_ids = [i["boxId"] for i in tx["eip12_unsigned_tx"]["inputs"]]
    assert "1" * 64 not in input_ids
    assert input_ids == ["2" * 64]
    # Output 0 strictly locked to immutable OWNER_TREASURY_ERGO_TREE_HEX
    out0 = tx["eip12_unsigned_tx"]["outputs"][0]
    assert out0["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX
    assert out0["assets"] == [{"tokenId": reward_tok, "amount": "5000"}]


def test_dust_test_builder_preserves_operating_float_and_respects_cap() -> None:
    utxos = [
        _mock_utxo("1" * 64, 10_000_000, assets=[{"tokenId": next(iter(PROTECTED_TOKEN_IDS)), "amount": 1}]),
        _mock_utxo("2" * 64, 12_000_000),
    ]
    tx = build_mainnet_treasury_sweep_tx(
        provided_utxos=utxos,
        dust_test_mode=True,
        dust_amount_nanoerg=2_000_000,
        creation_height=1_937_810,
    )
    assert tx["kind"] == "dust_test"
    assert tx["summary"]["payout_nanoerg"] == 2_000_000
    assert tx["summary"]["retained_float_nanoerg"] == 9_000_000
    assert tx["eip12_unsigned_tx"]["outputs"][0]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX

    # Attempting to sweep hot wallet dry during dust test fails closed
    with pytest.raises(TreasurySecurityError) as dry_exc:
        build_mainnet_treasury_sweep_tx(
            provided_utxos=utxos,
            dust_test_mode=True,
            dust_amount_nanoerg=10_000_000,
            creation_height=1_937_810,
        )
    assert dry_exc.value.error_code == "E_INSUFFICIENT_FLOAT_FOR_DUST"


def test_single_sweep_hard_cap_and_below_trigger_hold() -> None:
    # Below high-water trigger -> holds float
    p_low = plan_treasury_sweep([_mock_utxo("a" * 64, 120_000_000)], dust_test_verified=True)
    assert p_low.should_sweep is False
    assert p_low.high_water_trigger_nanoerg == HIGH_WATER_TRIGGER_NANOERG

    # Huge balance (80 ERG) -> capped at HARD_MAX_SINGLE_SWEEP_NANOERG (50 ERG), rest stays safely in float
    p_big = plan_treasury_sweep([_mock_utxo("b" * 64, 80_000_000_000)], dust_test_verified=True)
    assert p_big.should_sweep is True
    assert p_big.sweep_erg_nanoerg == HARD_MAX_SINGLE_SWEEP_NANOERG
    assert p_big.retained_float_nanoerg == 80_000_000_000 - HARD_MAX_SINGLE_SWEEP_NANOERG - 1_000_000


def test_http_bank_treasury_endpoints_and_reserves_integration(tmp_path: pathlib.Path) -> None:
    kp = KeyPair.from_seed(b"valun-treasury-http-test-seed")
    owner = KeyPair.from_seed(b"valun-treasury-owner-seed")
    offline_mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")

    with ValunNode(
        db_path=tmp_path / "treasury.db",
        owner_pubkey=owner.pubkey,
        bank_keypair=kp,
        peer_id="treasury-test-node",
        mainnet_client=offline_mn,
    ) as node:
        base = node.endpoint_url
        with urllib.request.urlopen(f"{base}/bank/treasury", timeout=5) as resp:
            tr = json.loads(resp.read().decode("utf-8"))
        assert tr["ok"] is True
        assert tr["owner_treasury"]["owner_treasury_address"] == OWNER_TREASURY_ADDRESS
        assert tr["policy"]["operating_float_floor_nanoerg"] == OPERATING_FLOAT_FLOOR_NANOERG
        assert tr["policy"]["settlement_fee_split_owner_bps"] == OWNER_FEE_SPLIT_BPS

        with urllib.request.urlopen(f"{base}/bank/reserves.json", timeout=5) as resp:
            por = json.loads(resp.read().decode("utf-8"))
        assert por["attestation"]["owner_treasury_address"] == OWNER_TREASURY_ADDRESS

        # POST /bank/treasury/prepare-sweep rejects destination hijack
        bad_req = urllib.request.Request(
            f"{base}/bank/treasury/prepare-sweep",
            data=json.dumps({"destination_address": OPERATING_HOT_WALLET_ADDRESS, "dust_test_mode": True}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as http_exc:
            urllib.request.urlopen(bad_req, timeout=5)
        assert http_exc.value.code == 400
        err_body = json.loads(http_exc.value.read().decode("utf-8"))
        assert err_body["error"] == "E_TREASURY_DESTINATION_MISMATCH"

        # Valid bounded dust-test prepare over HTTP
        ok_req = urllib.request.Request(
            f"{base}/bank/treasury/prepare-sweep",
            data=json.dumps(
                {
                    "dust_test_mode": True,
                    "dust_amount_nanoerg": 2_000_000,
                    "creation_height": 1_937_815,
                    "utxos": [_mock_utxo("9" * 64, 12_000_000)],
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(ok_req, timeout=5) as resp:
            prep = json.loads(resp.read().decode("utf-8"))
        assert prep["ok"] is True
        assert prep["owner_treasury_address"] == OWNER_TREASURY_ADDRESS
        assert prep["summary"]["payout_nanoerg"] == 2_000_000
