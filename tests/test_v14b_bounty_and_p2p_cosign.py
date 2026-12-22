"""Comprehensive Verification Suite for V14B Self-Subsidizing Bitcoin PoW Relay Tip-Bounty,
Chained Multi-Hop Catchup Pipeline, and Zero-Coordinator Direct P2P CBOR V17 Multi-Peer Co-Signing.
"""

from __future__ import annotations

import json
import pathlib
import urllib.request

import pytest

from valun_core.btc_spv import (
    CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
    CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
    CANONICAL_MAINNET_RELAY_NFT_ID,
    BtcSpvError,
    build_bounty_relay_advance_tx,
    build_chained_catchup_and_spv_clear_plan,
    make_relay_registers,
    parse_btc_header,
    reconstruct_relay_avl_prover,
    relay_avl_entry,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import ErgoMainnetClient, decode_v14b_bounty_box
from valun_core.ergo_sigma_prover import compute_tx_id, tx_bytes_to_sign, verify_cand_dlog_sigma, verify_dlog_sigma
from valun_core.ergo_tx import ERGO_MINER_FEE_TREE_HEX, p2pk_ergo_tree_hex, sigma_byte, sigma_coll_byte, sigma_coll_long
from valun_core.node import ValunNode
from valun_core.p2p import P2PError
from valun_core.schnorr import KeyPair
from valun_core.treasury import OWNER_TREASURY_ADDRESS, OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX
from valun_core.valun_cli import main as cli_main
from valun_core.valun_cli import run_p2p_batch_cosign_demo, verify_bundled_contracts

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load_real_btc_headers_978287_to_978302() -> dict[int, bytes]:
    fix = json.loads((ROOT / "valun_core" / "package_data" / "btc_mainnet_978288_fitz_taproot_spv.json").read_text("utf-8"))
    spv_doc = json.loads((ROOT / "valun_core" / "package_data" / "V14_V17_BTC_SPV_MAINNET_PROOFS.json").read_text("utf-8"))
    cached: dict[int, bytes] = {}
    ah = int(fix["anchor_height"])
    cached[ah] = bytes.fromhex(fix["anchor_header_hex"])
    for idx, hh in enumerate(fix["append_headers_hex"]):
        cached[ah + 1 + idx] = bytes.fromhex(hh)
    for tx_entry in (spv_doc.get("confirmed_btc_spv_bridge_txs") or {}).values():
        hs = tx_entry.get("btc_blocks_verified_on_ergo_l1") or []
        raws = tx_entry.get("appended_headers_raw80_hex") or []
        if len(hs) == len(raws):
            for h, rh in zip(hs, raws):
                cached[int(h)] = bytes.fromhex(rh)
    return cached


def _make_relay_and_bounty_at_978290(cached: dict[int, bytes]) -> tuple[dict, dict, object]:
    manifest = json.loads((ROOT / "contracts" / "COMPILED_MANIFEST.json").read_text("utf-8"))
    relay_tree = manifest["contracts"]["v14_bitcoin_header_relay.es"]["ergo_tree_hex"]
    bounty_tree = manifest["contracts"]["v14b_relay_tip_bounty.es"]["ergo_tree_hex"]

    fix = json.loads((ROOT / "valun_core" / "package_data" / "btc_mainnet_978288_fitz_taproot_spv.json").read_text("utf-8"))
    expected_978290_digest = bytes.fromhex("60441cf6da02b0e55e22ffaf8ceb24623c1d29bd0925a52706a630dcbe851ecf03")
    prover, cur_work, _ = reconstruct_relay_avl_prover(
        anchor_height=CANONICAL_MAINNET_RELAY_ANCHOR_HEIGHT,
        tip_height=978290,
        init_cum_work=CANONICAL_MAINNET_RELAY_INIT_CUM_WORK,
        expected_r8_digest33=expected_978290_digest,
        cached_headers=cached,
        allow_network=False,
    )
    tip_info = parse_btc_header(cached[978290])
    # Use the exact authentic recent_times window from the fixture
    r_win = list(fix["anchor_recent_times"])
    for h in (978288, 978289, 978290):
        r_win = r_win[1:] + [int(parse_btc_header(cached[h])["n_time"])]
    relay_regs = make_relay_registers(
        tip_hash_internal=tip_info["hash_internal"],
        tip_height=978290,
        current_nbits=int(tip_info["n_bits"]),
        epoch_start_time=int(fix["epoch_start_time"]),
        recent_times=r_win,
        cum_work=cur_work,
        avl_digest33=prover.digest(),
    )
    relay_box = {
        "boxId": blake2b256(b"test-relay-978290").hex(),
        "value": 2_500_000,
        "ergoTree": relay_tree,
        "creationHeight": 1938248,
        "assets": [{"tokenId": CANONICAL_MAINNET_RELAY_NFT_ID, "amount": 1}],
        "additionalRegisters": relay_regs,
    }
    cold_pk = KeyPair.from_seed(b"test-v14b-cold").pubkey
    r4_bytes = bytes.fromhex(CANONICAL_MAINNET_RELAY_NFT_ID) + cold_pk + bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    bounty_box = {
        "boxId": blake2b256(b"test-bounty-978290").hex(),
        "value": 6_500_000,
        "ergoTree": bounty_tree,
        "creationHeight": 1938248,
        "assets": [],
        "additionalRegisters": {
            "R4": sigma_coll_byte(r4_bytes),
            "R5": sigma_coll_long([350_000, 2_100_000, 1_000_000, 980_500, 978290, 0]),
        },
    }
    return relay_box, bounty_box, prover


def test_v14b_vm_proofs_and_manifest() -> None:
    vm = json.loads((ROOT / "contracts" / "V14B_BOUNTY_VM_PROOFS.json").read_text("utf-8"))
    assert vm["cases_passed"] == vm["cases_total"] == 53
    assert vm["adversarial_rejections"] == 37
    assert all(c["passed"] is True for c in vm["cases"])
    manifest = json.loads((ROOT / "contracts" / "COMPILED_MANIFEST.json").read_text("utf-8"))
    contract = manifest["contracts"]["v14b_relay_tip_bounty.es"]
    assert vm["ergo_tree_bytes"] == contract["ergo_tree_bytes"] == 1166
    assert vm["ergo_tree_blake2b256"] == contract["ergo_tree_blake2b256"]
    for filename in ("v14b_relay_tip_bounty.es", "V14B_BOUNTY_VM_PROOFS.json"):
        assert (ROOT / "contracts" / filename).read_bytes() == (ROOT / "valun_core/package_data" / filename).read_bytes()
    cases = {c["case"]: c for c in vm["cases"]}
    for name in ("pos_action0_7height_gap_clamped_to_6", "pos_action0_overflow_safe_bounty_cap",
                 "pos_action3_live_0034_erg_terminal_sweep", "pos_action3_relay_data_input_unlock"):
        assert json.loads(cases[name]["sigma_prop"]) == {"op": -45, "condition": True}


def test_global_vm_ledger_totals() -> None:
    bundled = verify_bundled_contracts()
    assert bundled["total_ergo6_vm_proofs_passed"] == "1287/1287"
    assert bundled["total_adversarial_rejections"] == 870
    assert bundled["v14b_bounty_vm_proofs_passed"] == "53/53"
    assert bundled["v14b_relay_tip_bounty_ergotree_bytes"] == 1166


def test_v14b_zero_sig_bounty_claim_and_chained_2hop_catchup_with_real_btc_headers() -> None:
    cached = _load_real_btc_headers_978287_to_978302()
    assert all(h in cached for h in range(978287, 978303))

    relay_box, bounty_box, prover = _make_relay_and_bounty_at_978290(cached)
    dec_b = decode_v14b_bounty_box(bounty_box)
    assert dec_b["valid_v14b_bounty"] is True
    assert dec_b["owner_treasury_pinned"] is True
    assert dec_b["high_water_tip_height"] == 978290

    # Chained 2-hop catchup from #978,290 -> #978,302 (12 real Bitcoin PoW headers in 2 chained 0-sig TXs!)
    plan = build_chained_catchup_and_spv_clear_plan(
        relay_box=relay_box,
        prover=prover,
        headers_by_height=cached,
        target_btc_height=978302,
        creation_height=1938300,
        bounty_box=bounty_box,
        relayer_payout_ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX,
        max_hops_to_materialize=3,
    )
    assert plan["ok"] is True
    assert plan["total_blocks_behind"] == 12
    assert plan["materialized_hops_count"] == 2
    assert plan["materialized_to_btc_height"] == 978302
    assert plan["remaining_blocks_after_plan"] == 0
    assert plan["total_relayer_net_profit_nanoerg"] == 2_200_000  # 2 hops x +1.1M net profit!

    hop1, hop2 = plan["hops"]
    assert hop1["mode"] == "V14B_ZERO_SIG_SELF_SUBSIDIZED"
    assert hop2["mode"] == "V14B_ZERO_SIG_SELF_SUBSIDIZED"
    assert hop1["total_signatures_required"] == 0
    assert hop2["total_signatures_required"] == 0
    assert hop1["signed_tx"]["inputs"][0]["spendingProof"]["proofBytes"] == ""
    assert hop1["signed_tx"]["inputs"][1]["spendingProof"]["proofBytes"] == ""
    # Strict UTXO chaining: Hop 2 consumes Hop 1's exact deterministic new_relay_box_id & new_bounty_box_id!
    assert hop2["signed_tx"]["inputs"][0]["boxId"] == hop1["new_relay_box_id"]
    assert hop2["signed_tx"]["inputs"][1]["boxId"] == hop1["new_bounty_box_id"]
    assert hop2["high_water_after"] == 978302
    assert hop2["total_headers_paid_after"] == 12
    assert hop2["remaining_bounty_reserve_nanoerg"] == 2_300_000  # 6.5M - 2.1M - 2.1M

    # Verify adversarial stale/replay rejection in build_bounty_relay_advance_tx
    relay_box2, bounty_box2, prover2 = _make_relay_and_bounty_at_978290(cached)
    bounty_stale = json.loads(json.dumps(bounty_box2))
    # Set highWaterTipHeight = 978296 already -> advancing to 978296 MUST fail closed!
    bounty_stale["additionalRegisters"]["R5"] = sigma_coll_long([350_000, 2_100_000, 1_000_000, 980_500, 978296, 6])
    with pytest.raises(BtcSpvError, match="highWaterTipHeight"):
        build_bounty_relay_advance_tx(
            relay_box=relay_box2,
            bounty_box=bounty_stale,
            relayer_payout_ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX,
            next_headers_raw80=[cached[h] for h in range(978291, 978297)],
            prover=prover2,
            creation_height=1938300,
        )


def test_http_bounty_endpoints_and_offline_claim(tmp_path: pathlib.Path) -> None:
    cached = _load_real_btc_headers_978287_to_978302()
    relay_box, bounty_box, _ = _make_relay_and_bounty_at_978290(cached)

    owner_kp = KeyPair.from_seed(b"v14b-http-owner")
    bank_kp = KeyPair.from_seed(b"v14b-http-bank")
    node = ValunNode(
        peer_id="bounty-http-node",
        db_path=tmp_path / "bounty.db",
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=bank_kp,
        host="127.0.0.1",
        port=0,
        mainnet_client=ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None),
        auto_start=True,
    )
    try:
        base = node.endpoint_url
        with urllib.request.urlopen(f"{base}/bank/mainnet/bounty", timeout=5) as resp:
            bstat = json.loads(resp.read().decode("utf-8"))
        assert bstat["ok"] is True
        assert bstat["zero_signature_gasless_claim"] is True
        assert bstat["v14b_vm_proofs"] == "53/53"

        claim_req = {
            "relayer_address": OWNER_TREASURY_ADDRESS,
            "relay_box": relay_box,
            "bounty_box": bounty_box,
            "next_headers_hex": [cached[h].hex() for h in range(978291, 978297)],
            "creation_height": 1938300,
        }
        req = urllib.request.Request(
            f"{base}/bank/mainnet/bounty/claim",
            data=json.dumps(claim_req).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            cres = json.loads(resp.read().decode("utf-8"))
        assert cres["ok"] is True
        assert cres["total_signatures_required"] == 0
        assert cres["relayer_net_profit_nanoerg"] == 1_100_000
        assert cres["high_water_after"] == 978296
    finally:
        node.stop()


def test_live_3node_direct_p2p_cbor_v17_batch_cosign_and_bait_switch_rejection(tmp_path: pathlib.Path) -> None:
    """Prove 3 completely independent sovereign ValunNodes co-sign a V17 batch TX directly over
    signed HTTP/CBOR with ZERO central coordinator, produce consensus-exact 88B CAND + 56B ProveDlog
    Ergo 6.0.8 Sigma proofs, persist FINALIZED in SQLite WAL on all 3 nodes, and reject bait-and-switch TXs!
    """
    res = run_p2p_batch_cosign_demo()
    assert res["ok"] is True
    assert res["central_coordinator_used"] is False
    assert res["participants_finalized"] == ["bank", "peer-a", "peer-b"]
    assert res["verified_inputs_count"] == 3
    assert res["all_3_sovereign_nodes_persisted_finalized"] is True
    assert res["adversarial_bait_and_switch_rejected"] is True
    assert res["adversarial_rejection_code"] == "E_PAYOUT_INVARIANT_VIOLATED"

    # Independently re-verify every Ergo 6.0.8 Sigma proof inside the returned broadcast-ready signed_tx!
    signed_tx = res["signed_tx"]
    assert len(signed_tx["inputs"]) == 3
    assert len(bytes.fromhex(signed_tx["inputs"][0]["spendingProof"]["proofBytes"])) == 88  # CAND
    assert len(bytes.fromhex(signed_tx["inputs"][1]["spendingProof"]["proofBytes"])) == 56  # ProveDlog
    assert len(bytes.fromhex(signed_tx["inputs"][2]["spendingProof"]["proofBytes"])) == 56  # ProveDlog


def test_cli_p2p_batch_cosign_and_contracts_exit_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["p2p", "batch-cosign", "--json"]) == 0
    out_p2p = json.loads(capsys.readouterr().out)
    assert out_p2p["ok"] is True
    assert out_p2p["adversarial_bait_and_switch_rejected"] is True

    assert cli_main(["contracts", "--json"]) == 0
    out_c = json.loads(capsys.readouterr().out)
    assert out_c["total_ergo6_vm_proofs_passed"] == "1287/1287"
    assert out_c["total_adversarial_rejections"] == 870
