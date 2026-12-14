"""Tests for pure-Python Bitcoin Mainnet SPV + ScorexBatchAVLProver, POST /bank/mainnet/spv-clear, and v0.9.0 CLI."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import urllib.request

import pytest

from valun_core import __version__
from valun_core.btc_spv import (
    BtcSpvError,
    ScorexBatchAVLProver,
    verify_and_build_ergo_spv_proofs,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import ErgoMainnetClient, decode_btc_header_relay_box
from valun_core.ergo_tx import (
    compute_ergo_box_id,
    p2pk_ergo_tree_hex,
    sigma_coll_byte,
    sigma_coll_long,
    sigma_group_element,
)
from valun_core.node import ValunNode
from valun_core.schnorr import KeyPair
from valun_core.treasury import OWNER_TREASURY_ADDRESS, OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import pedersen_commit

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "btc_mainnet_978288_fitz_taproot_spv.json"


def test_pure_python_btc_spv_batch_avl_and_adversarial_tamper_rejection() -> None:
    assert __version__ == "0.9.0"
    raw = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    ver = verify_and_build_ergo_spv_proofs(raw)
    assert ver["verified"] is True
    assert ver["txid"] == "8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41"
    assert ver["btc_height"] == 978288
    assert ver["tip_height"] == 978290
    assert ver["value_sats"] == 5671
    assert ver["cve_2017_12842_coinbase_verified"] is True
    assert len(bytes.fromhex(ver["ergo_relay_tip_digest_hex"])) == 33

    # Tampered Bitcoin PoW header MUST fail closed
    bad = json.loads(json.dumps(raw))
    h0 = bytearray(bytes.fromhex(bad["append_headers_hex"][0]))
    h0[-1] ^= 0x01
    bad["append_headers_hex"][0] = bytes(h0).hex()
    with pytest.raises(BtcSpvError):
        verify_and_build_ergo_spv_proofs(bad)

    # Direct ScorexBatchAVLProver lookup roundtrip
    avl = ScorexBatchAVLProver(key_length=8, value_length_opt=96)
    k = (978289).to_bytes(8, "big")
    v = b"\x42" * 96
    avl.insert(k, v)
    p1 = avl.generate_proof()
    assert len(p1) > 10
    assert avl.lookup(k) == v
    p2 = avl.generate_proof()
    assert len(p2) > 10


def test_http_spv_clear_endpoint_and_v090_cli_commands(tmp_path: pathlib.Path) -> None:
    raw_fix = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    ver = verify_and_build_ergo_spv_proofs(raw_fix)

    hot_kp = KeyPair.from_seed(b"v090-spv-hot")
    cold_kp = KeyPair.from_seed(b"v090-spv-cold")
    owner_treas_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    mn = ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None)

    with ValunNode(
        peer_id="v090-spv-test",
        db_path=str(tmp_path / "v090.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node:
        base = node.endpoint_url
        relay_nft = "ab" * 32
        relay_box = {
            "boxId": "11" * 32,
            "transactionId": "12" * 32,
            "value": 2_000_000,
            "ergoTree": mn.v14_btc_relay_meta["ergo_tree_hex"],
            "assets": [{"tokenId": relay_nft, "amount": 1}],
            "creationHeight": 1_938_220,
            "additionalRegisters": ver["ergo_relay_tip_registers"],
        }
        dec_relay = decode_btc_header_relay_box(relay_box)
        assert dec_relay["valid_btc_header_relay"] is True
        assert dec_relay["btc_tip_height"] == 978290
        assert dec_relay["relay_nft_id"] == relay_nft

        owner_hash = blake2b256(bytes.fromhex(OWNER_TREASURY_ERGO_TREE_HEX))
        cold_hash = blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(cold_kp.pubkey)))
        v14_box = {
            "boxId": "21" * 32,
            "value": 2_500_000,
            "ergoTree": mn.v14_btc_bill_meta["ergo_tree_hex"],
            "assets": [],
            "creationHeight": 1_938_220,
            "additionalRegisters": {
                "R4": sigma_coll_byte(bytes.fromhex(ver["scriptpubkey_hex"])),
                "R5": sigma_coll_long([5671, 3, 978288, 1_938_940, 0]),
                "R6": sigma_coll_byte(owner_treas_pk + cold_kp.pubkey),
                "R7": sigma_coll_byte(owner_hash + cold_hash),
                "R8": sigma_coll_byte(bytes.fromhex(relay_nft)),
                "R9": sigma_coll_byte(b"\x55" * 32),
            },
        }
        c0, _ = pedersen_commit(0)
        v17_regs = {
            "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey + owner_treas_pk),
            "R5": sigma_coll_long([2_000_000, 3_000_000, 100, 0, 2, 0]),
            "R6": sigma_group_element(c0),
            "R7": sigma_coll_byte(
                bytes.fromhex(mn.v17_batch_bill_meta["ergo_tree_blake2b256"])
                + bytes.fromhex(mn.v14_btc_bill_meta["ergo_tree_blake2b256"])
            ),
            "R8": sigma_coll_byte(b"\x00" * 32),
        }
        v17_box = {
            "boxId": compute_ergo_box_id(
                value=7_000_000, ergo_tree_hex=mn.v17_dark_bank_meta["ergo_tree_hex"], creation_height=1_938_220,
                assets=[{"tokenId": "df" * 32, "amount": 1}], registers=v17_regs, tx_id_hex="31" * 32, index=0,
            ).hex(),
            "value": 7_000_000,
            "ergoTree": mn.v17_dark_bank_meta["ergo_tree_hex"],
            "assets": [{"tokenId": "df" * 32, "amount": 1}],
            "creationHeight": 1_938_220,
            "additionalRegisters": v17_regs,
        }
        sponsor_box = {
            "boxId": "41" * 32,
            "value": 2_500_000,
            "ergoTree": p2pk_ergo_tree_hex(cold_kp.pubkey),
            "assets": [],
            "creationHeight": 1_938_220,
            "additionalRegisters": {},
        }

        # 1. POST /bank/mainnet/spv-clear (0B proof on both V14 and V17!)
        req = urllib.request.Request(
            f"{base}/bank/mainnet/spv-clear",
            data=json.dumps({
                "v14_bill_box": v14_box,
                "v17_vault_box": v17_box,
                "relay_box": relay_box,
                "spv_bundle": raw_fix,
                "sponsor_utxos": [sponsor_box],
                "creation_height": 1_938_225,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            spv_res = json.loads(resp.read().decode("utf-8"))
        assert spv_res["ok"] is True
        assert spv_res["v14_proof_bytes"] == 0 and spv_res["v17_proof_bytes"] == 0
        assert spv_res["owner_treasury_address"] == OWNER_TREASURY_ADDRESS
        assert spv_res["owner_treasury_release_nanoerg"] == 2_500_000
        assert spv_res["total_settled_after"] == 3 and spv_res["btc_spv_settled_after"] == 1
        assert spv_res["partially_signed_tx"]["outputs"][0]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX

        # 2. CLI: `valun keeper status --url <base> --json`
        p_k = subprocess.run(
            [sys.executable, "-m", "valun_core", "keeper", "status", "--url", base, "--json"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, check=True,
        )
        k_out = json.loads(p_k.stdout)
        assert k_out["ok"] is True and k_out["owner_treasury_address"] == OWNER_TREASURY_ADDRESS

        # 3. CLI: `valun bank batch-settle --url <base> --json`
        p_b = subprocess.run(
            [sys.executable, "-m", "valun_core", "bank", "batch-settle", "--url", base, "--json"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, check=True,
        )
        b_out = json.loads(p_b.stdout)
        assert b_out["ok"] is True and b_out["action5_spv_endpoint"].endswith("/bank/mainnet/spv-clear")

        # 4. CLI: `valun spv verify-btc --offline --json`
        p_s = subprocess.run(
            [sys.executable, "-m", "valun_core", "spv", "verify-btc", "--offline", "--json"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, check=True,
        )
        s_out = json.loads(p_s.stdout)
        assert s_out["ok"] is True and s_out["value_sats"] == 5671 and s_out["btc_height"] == 978288
