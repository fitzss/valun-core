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


@pytest.mark.parametrize("r9_form", ["raw", "explorer", "empty", "absent"])
def test_relay_append_preserves_nonempty_r9(r9_form: str) -> None:
    from valun_core.btc_spv import (
        CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
        CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
        build_relay_tip_advance_tx,
        reconstruct_relay_avl_prover,
    )
    from valun_core.ergo_sigma_prover import compute_tx_id

    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    verified = verify_and_build_ergo_spv_proofs(fixture)
    headers = {int(fixture["anchor_height"]): bytes.fromhex(fixture["anchor_header_hex"])}
    headers.update({int(fixture["anchor_height"]) + 1 + i: bytes.fromhex(raw)
                    for i, raw in enumerate(fixture["append_headers_hex"])})
    prover, work, _ = reconstruct_relay_avl_prover(
        anchor_height=CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
        tip_height=978290, init_cum_work=CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
        expected_r8_digest33=bytes.fromhex(verified["ergo_relay_tip_digest_hex"]),
        cached_headers=headers, allow_network=False,
    )
    registers = dict(verified["ergo_relay_tip_registers"])
    stage = ((978288).to_bytes(8, "big") + prover.digest() + work.to_bytes(32, "big") +
             (978290).to_bytes(8, "big") + (1_938_248).to_bytes(4, "big"))
    assert len(stage) == 85
    serialized = sigma_coll_byte(stage)
    if r9_form == "raw":
        registers["R9"] = serialized
    elif r9_form == "explorer":
        registers["R9"] = {"serializedValue": serialized}
    elif r9_form == "empty":
        registers["R9"] = sigma_coll_byte(b"")
    relay = {"boxId": "11" * 32, "value": 2_000_000,
             "assets": [{"tokenId": "ab" * 32, "amount": 1}],
             "ergoTree": ErgoMainnetClient(primary_url=None, secondary_url=None,
                                           explorer_api_url=None).v14_btc_relay_meta["ergo_tree_hex"],
             "additionalRegisters": registers}
    original_relay = json.loads(json.dumps(relay))
    receipt = json.loads((REPO_ROOT / "contracts/V14_V17_BTC_SPV_MAINNET_PROOFS.json").read_text("utf-8"))
    tx27 = receipt["confirmed_btc_spv_bridge_txs"]["tx27_permissionless_0b_6header_relay_tip_advance_978291_978296"]
    result = build_relay_tip_advance_tx(
        relay_box=relay, next_headers_raw80=[bytes.fromhex(tx27["appended_headers_raw80_hex"][0])],
        prover=prover, creation_height=1_938_268,
    )
    for box in (result["new_relay_box"], result["unsigned_tx"]["outputs"][0],
                result["eip12_unsigned_tx"]["outputs"][0], result["partially_signed_tx"]["outputs"][0]):
        if r9_form in ("raw", "explorer"):
            assert box["additionalRegisters"]["R9"] == serialized
        else:
            assert "R9" not in box["additionalRegisters"]
    assert result["tx_id"] == compute_tx_id(result["unsigned_tx"])
    assert relay == original_relay


def test_pure_python_btc_spv_batch_avl_and_adversarial_tamper_rejection() -> None:
    assert __version__ == "1.2.2"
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


def test_v091_cold_audit_receipts_relay_advancer_and_multi_peer_batch_pool(tmp_path: pathlib.Path) -> None:
    """Verify all v0.9.1 cold-audit fixes (adversarial transcripts, Chaum-Pedersen Fiat-Shamir spec,
    vault_migration_lineage + multi_output_tx_index, zero non-ASCII CLI) AND Phase 2 frontier upgrades
    (real TX #27 6-header BitcoinHeaderRelayTipAdvancer bit-exact AVL+ root, 4th keeper engine,
    and Multi-Peer V17 Dark-Pool Batch Clearing Coordinator).
    """
    import hashlib
    from valun_core.btc_spv import (
        CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
        CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
        CANONICAL_MAINNET_RELAY_NFT_ID,
        build_relay_tip_advance_tx,
        reconstruct_relay_avl_prover,
    )
    from valun_core.ergo_mainnet import CANONICAL_DARK_VAULT_NFT_ID
    from valun_core.schnorr import G, _point_add, _point_mul, decode_point
    from valun_core.zk_privacy import pedersen_verify_conservation, verify_dark_pool_solvency

    raw_fix = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    ver = verify_and_build_ergo_spv_proofs(raw_fix)
    mainnet_spv_proofs = json.loads((REPO_ROOT / "contracts" / "V14_V17_BTC_SPV_MAINNET_PROOFS.json").read_text(encoding="utf-8"))
    tx27 = mainnet_spv_proofs["confirmed_btc_spv_bridge_txs"]["tx27_permissionless_0b_6header_relay_tip_advance_978291_978296"]

    # 1. Bit-exact offline verification of real Mainnet TX #27 6-header BitcoinHeaderRelayTipAdvancer!
    cached_hdrs = {int(raw_fix["anchor_height"]): bytes.fromhex(raw_fix["anchor_header_hex"])}
    for i, hh in enumerate(raw_fix["append_headers_hex"]):
        cached_hdrs[int(raw_fix["anchor_height"]) + 1 + i] = bytes.fromhex(hh)

    mn = ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None)
    relay_box_978290 = {
        "boxId": "72193ea3d85a2c7e32c0d33b7eea030728e4288c479890aa78d9a8d6f9698eac",
        "transactionId": "67612719e2b41284fad0ad1472bd1a90330d7f753f3414c0a41f1557371d4f69",
        "index": 0,
        "value": 2_000_000,
        "ergoTree": mn.v14_btc_relay_meta["ergo_tree_hex"],
        "assets": [{"tokenId": CANONICAL_MAINNET_RELAY_NFT_ID, "amount": 1}],
        "creationHeight": 1_938_248,
        "additionalRegisters": ver["ergo_relay_tip_registers"],
    }
    prover, _, _ = reconstruct_relay_avl_prover(
        anchor_height=CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
        tip_height=978290,
        init_cum_work=CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
        expected_r8_digest33=bytes.fromhex(ver["ergo_relay_tip_digest_hex"]),
        cached_headers=cached_hdrs,
        allow_network=False,
    )
    next6_raw = [bytes.fromhex(h) for h in tx27["appended_headers_raw80_hex"]]
    cold_kp = KeyPair.from_seed(b"v091-cold")
    hot_kp = KeyPair.from_seed(b"v091-hot")
    adv_pkg = build_relay_tip_advance_tx(
        relay_box=relay_box_978290,
        next_headers_raw80=next6_raw,
        prover=prover,
        creation_height=1_938_268,
        sponsor_utxos=[{"boxId": "bf" * 32, "value": 1_500_000, "ergoTree": p2pk_ergo_tree_hex(cold_kp.pubkey), "assets": []}],
    )
    assert adv_pkg["ok"] is True
    assert adv_pkg["relay_proof_bytes"] == 0 and adv_pkg["permissionless"] is True
    assert adv_pkg["from_btc_height"] == 978290 and adv_pkg["to_btc_height"] == 978296
    assert adv_pkg["headers_appended"] == 6
    assert adv_pkg["new_avl_digest_hex"] == tx27["new_avl_digest_hex"]
    assert adv_pkg["avl_proof_bytes"] == tx27["avl_proof_bytes"]
    assert adv_pkg["new_relay_box"]["value"] == 2_500_000  # sub-dust 0.5M folded cleanly into relay box!

    # 2. HTTP tests for hardened /bank/privacy/* receipts, /bank/mainnet & /privacy lineage,
    #    POST /bank/mainnet/relay/advance, 4-engine Keeper, and Multi-Peer V17 Batch Pool!
    with ValunNode(
        peer_id="v091-audit-test",
        db_path=str(tmp_path / "v091.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node:
        base = node.endpoint_url

        def _req(path: str, body: dict | None = None) -> dict:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            hdrs = {"Accept": "application/json"}
            if data is not None:
                hdrs["Content-Type"] = "application/json"
            r = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method="POST" if data is not None else "GET")
            with urllib.request.urlopen(r, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))

        # 2a. Hardened /bank/privacy/zk-conservation returns real rejected adversarial transcript!
        cons = _req("/bank/privacy/zk-conservation", {"v_in_nanoerg": 100_000_000, "v_out0_nanoerg": 60_000_000})
        assert cons["ok"] is True and cons["conservation_verified"] is True
        adv_inf = cons["adversarial_inflation_transcript"]
        assert adv_inf["rejected"] is True and adv_inf["verifier_accepted"] is False
        assert pedersen_verify_conservation(adv_inf["tampered_proof"]) is False
        assert adv_inf["inflated_c_out0_hex"] != adv_inf["honest_c_out0_hex"]

        # 2b. Hardened /bank/privacy/zk-solvency returns BOTH real rejected FTX transcripts!
        solv = _req("/bank/privacy/zk-solvency", {"reserve_nanoerg": 10_000_000_000, "min_reserve_floor_nanoerg": 2_000_000_000})
        assert solv["ok"] is True and solv["solvency_verified"] is True
        ftx = solv["ftx_off_book_omission_transcript"]
        assert ftx["rejected"] is True and ftx["verifier_accepted"] is False
        assert verify_dark_pool_solvency(ftx["tampered_proof"]) is False
        assert ftx["dropped_commitment_attack"]["rejected"] is True
        assert verify_dark_pool_solvency(ftx["dropped_commitment_attack"]["tampered_proof"]) is False

        # 2c. Self-describing Chaum-Pedersen Fiat-Shamir spec in /bank/privacy/view-decrypt!
        sh = _req("/bank/privacy/shield-bill", {"amount_nanoerg": 50_000_000, "work_spec": "v091-fs-test"})
        vk = sh["demo_recipient_read_only_viewing_key"]
        vd = _req(
            "/bank/privacy/view-decrypt",
            {
                "view_secret_hex": vk["view_secret_hex"],
                "spend_pubkey_hex": vk["spend_pubkey_hex"],
                "public_registers": sh["public_onchain_box_registers"],
            },
        )
        dht = vd["selective_disclosure_audit_cert"]["dht_proof"]
        fs = dht["fiat_shamir"]
        preimage = (
            bytes.fromhex(dht["domain_hex"])
            + bytes([fs["counter_byte"]])
            + bytes.fromhex(dht["r_point_hex"])
            + bytes.fromhex(dht["p_view_hex"])
            + bytes.fromhex(dht["shared_s_hex"])
            + bytes.fromhex(dht["a1_hex"])
            + bytes.fromhex(dht["a2_hex"])
        )
        e_calc = int.from_bytes(hashlib.blake2b(preimage, digest_size=32).digest(), "big") % int(fs["curve_order_n_hex"], 16)
        assert e_calc == int(fs["challenge_e_hex"], 16)
        z_int = int(dht["z_hex"], 16)
        assert _point_mul(z_int, G) == _point_add(decode_point(bytes.fromhex(dht["a1_hex"])), _point_mul(e_calc, decode_point(bytes.fromhex(dht["p_view_hex"]))))

        # 2d. vault_migration_lineage + multi_output_tx_index exposed in BOTH /bank/mainnet AND /privacy JSON!
        for ep in ("/bank/mainnet", "/privacy"):
            doc = _req(ep)
            lin = doc["vault_migration_lineage"]
            assert len(lin) >= 6 and lin[0]["nft_id"] == CANONICAL_DARK_VAULT_NFT_ID
            assert lin[0]["tx_id"].startswith("eee4d96a") and lin[-1]["tx_id"].startswith("881ecf2a")
            mo = doc["multi_output_tx_index"]
            split_tx = next(x for x in mo if x["tx_id"].startswith("f797295e"))
            assert [o["output_ref"] for o in split_tx["outputs"]] == ["out[0]", "out[1]"]

        # 2e. POST /bank/mainnet/relay/advance (0B permissionless 6-header PoW advance over HTTP!)
        adv_http = _req(
            "/bank/mainnet/relay/advance",
            {
                "relay_box": relay_box_978290,
                "next_headers_hex": tx27["appended_headers_raw80_hex"],
                "creation_height": 1_938_268,
                "sponsor_utxos": [{"boxId": "bf" * 32, "value": 1_500_000, "ergoTree": p2pk_ergo_tree_hex(cold_kp.pubkey), "assets": []}],
            },
        )
        assert adv_http["ok"] is True and adv_http["relay_proof_bytes"] == 0
        assert adv_http["new_avl_digest_hex"] == tx27["new_avl_digest_hex"]

        # 2f. 4-Engine AutonomousBankKeeper tracks live BitcoinHeaderRelay lag!
        tick = node.keeper.run_tick(
            snapshot_override={
                "mainnet_height": 1_938_268,
                "consensus": {"sources_reachable": 3, "invariants_clean": True},
                "live_v17_dark_banks": [],
                "live_v16_dark_banks": [],
                "live_v15_dark_bills": [],
                "live_v17_dark_bills": [],
                "live_btc_header_relays": [
                    {
                        "valid_btc_header_relay": True,
                        "box_id": tx27["relay_tip_box_id"],
                        "relay_nft_id": CANONICAL_MAINNET_RELAY_NFT_ID,
                        "value_nanoerg": 2_500_000,
                        "btc_tip_height": 978296,
                        "btc_tip_hash": tx27["appended_block_hashes"][-1],
                        "avl_digest_hex": tx27["new_avl_digest_hex"],
                    }
                ],
            },
            btc_tip_override=978310,
        )
        rs = tick["bitcoin_header_relay_status"]
        assert rs["btc_blocks_behind"] == 14 and rs["ready_batch_size"] == 6 and rs["advance_proof_bytes"] == 0
        assert rs["cached_headers_count"] >= 10
        kstat = _req("/bank/keeper")
        assert "bitcoin_header_relay_advancer" in kstat["engines"]

        # 2g. Multi-Peer V17 Dark-Pool Batch Clearing Coordinator (`GET/POST /bank/mainnet/batch-pool/*`)!
        c1, r1 = pedersen_commit(10_000_000)
        c2, r2 = pedersen_commit(15_000_000)
        c0, r0 = pedersen_commit(0)
        c_liab2, _ = pedersen_commit(25_000_000, (r0 + r1 + r2) % int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16))

        sub1 = _req(
            "/bank/mainnet/batch-pool/submit",
            {
                "peer_id": "peer-alpha",
                "bill_box_id": "aa" * 32,
                "hidden_value_nanoerg": 10_000_000,
                "blinding_r_hex": f"{r1:064x}",
                "payout_address": OWNER_TREASURY_ADDRESS,
                "bill_box": {"boxId": "aa" * 32, "value": 1_500_000, "additionalRegisters": {"R6": sigma_group_element(c1)}},
            },
        )
        assert sub1["ok"] is True and sub1["pedersen_r6_verified"] is True
        sub2 = _req(
            "/bank/mainnet/batch-pool/submit",
            {
                "peer_id": "peer-beta",
                "bill_box_id": "bb" * 32,
                "hidden_value_nanoerg": 15_000_000,
                "blinding_r_hex": f"{r2:064x}",
                "payout_address": OWNER_TREASURY_ADDRESS,
                "bill_box": {"boxId": "bb" * 32, "value": 1_500_000, "additionalRegisters": {"R6": sigma_group_element(c2)}},
            },
        )
        assert sub2["ok"] is True and sub2["queued_intents_total"] == 2
        pool_st = _req("/bank/mainnet/batch-pool")
        assert pool_st["queued_intents_count"] == 2 and pool_st["unique_peers_queued"] == 2

        v17_batch_vault = {
            "boxId": "cc" * 32,
            "value": 7_000_000,
            "ergoTree": mn.v17_dark_bank_meta["ergo_tree_hex"],
            "assets": [{"tokenId": CANONICAL_DARK_VAULT_NFT_ID, "amount": 1}],
            "creationHeight": 1_938_268,
            "additionalRegisters": {
                "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey + bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)),
                "R5": sigma_coll_long([2_000_000, 3_000_000, 100, 2, 3, 1]),
                "R6": sigma_group_element(c_liab2),
                "R7": sigma_coll_byte(
                    bytes.fromhex(mn.v17_batch_bill_meta["ergo_tree_blake2b256"])
                    + bytes.fromhex(mn.v14_btc_bill_meta["ergo_tree_blake2b256"])
                ),
                "R8": sigma_coll_byte(b"\x00" * 32),
            },
        }
        built = _req(
            "/bank/mainnet/batch-pool/build",
            {"v17_vault_box": v17_batch_vault, "creation_height": 1_938_270, "consume_queue": True},
        )
        from valun_core.schnorr import encode_point as _enc_pt

        assert built["ok"] is True and built["batch_size_k"] == 2 and built["unique_peers"] == 2
        # T4-04 hardened Action 3: C_liab_cur == C_liab_after + C_1 + C_2 + deltaR  =>  C_liab_after + deltaR == C_0!
        recombined_c0 = _enc_pt(
            _point_add(
                decode_point(bytes.fromhex(built["c_liab_after_hex"])),
                decode_point(bytes.fromhex(built["delta_r_point_hex"])),
            )
        )
        assert recombined_c0 == c0
        assert "1" in built["unsigned_tx"]["inputs"][0]["extension"]
        assert "1" in built["unsigned_tx"]["inputs"][1]["extension"] and "2" in built["unsigned_tx"]["inputs"][1]["extension"]
        assert built["compounded_net_gain_nanoerg"] == 2_000_000
        assert built["post_batch_vault_reserve_nanoerg"] == 9_000_000
        assert built["active_bills_after"] == 0 and built["total_bills_settled_after"] == 5

        # 2h. CLI `bank batch-pool status` works cleanly with zero non-ASCII!
        p_bp = subprocess.run(
            [sys.executable, "-m", "valun_core", "bank", "batch-pool", "status", "--url", base],
            cwd=str(REPO_ROOT), capture_output=True, text=True, check=True,
        )
        assert not [c for c in p_bp.stdout if ord(c) > 127]
        assert "Multi-Peer V17 Dark-Pool Batch Queue" in p_bp.stdout
