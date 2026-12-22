"""Regression tests for v0.9.4 Ironclad Re-Verification (`REDTEAM_REVERIFY_v093.md`).

Covers EVERY CRITICAL, NEW HIGH, and residual finding closed on `feat/v094-tee-v18`:
  - NEW-01 CRITICAL: V14B Action 3 `out2` miner-fee script/ratio hardening + dry-run Action 2 reclaim/upgrade script
  - T1-03 CRITICAL: V17 Action 6 & V16 Action 6 native 48x L1 COR range proofs + V17 Bill Path 1 reclaim exclusivity
                    + V15 Path 0/1 tokenized bill enforcement
  - T2-01 CRITICAL: V14 single-`OP_RETURN` anti-replay enforcement + proactive V18 identity-point `R4` guard
  - NEW-02 HIGH: O(1) `MAX_RELAY_SPAN_HEADERS` bound blocking `cur_tip=10**10` CPU deadlock + preview box override block
  - NEW-03 HIGH: SQLite `btc_relay_headers_cache` scoped by `relay_nft_id` & immune to unverified caller header poisoning
  - NEW-04 / T4-08 HIGH: `Fly-Client-IP` per-client rate limiting on `/bank/privacy/zk-solvency`, fast-reject solvency
                         verification, bounded bill counts, & hardened 7-long V17 `spv-clear` / `batch-pool/build`
  - T4-01 / T4-02 / T4-05 / T3-06: preview `hot_signer=None`, pre-RPC bounty auth, junk-NFT / spoofed-V14B filtering,
                                   `fly.toml` `[mounts]`, and zero `assert verify_*` in `node.py`.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

from scripts.reclaim_v14b_mainnet_bounty import (
    LIVE_LEGACY_V14B_BOX_ID,
    build_offline_synthetic_legacy_box,
    build_v14b_action2_plans,
)
from valun_core.btc_spv import (
    CANONICAL_MAINNET_RELAY_NFT_ID,
    ScorexBatchAVLProver,
    make_relay_registers,
    parse_btc_header,
    relay_avl_entry,
    verify_and_build_ergo_spv_proofs,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import (
    CANONICAL_MAINNET_DARK_BANK_NFT_ID,
    CANONICAL_MAINNET_V12_VAULT_NFT_ID,
    LEGACY_V092_V14B_BOUNTY_P2S,
    LEGACY_V092_V14B_BOUNTY_TREE_HASH,
    ErgoMainnetClient,
)
from valun_core.ergo_tx import (
    p2pk_ergo_tree_hex,
    sigma_coll_byte,
    sigma_coll_long,
    sigma_group_element,
)
from valun_core.node import ValunNode
from valun_core.schnorr import KeyPair
from valun_core.treasury import OWNER_TREASURY_ADDRESS, OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import pedersen_commit, prove_dark_pool_solvency, verify_dark_pool_solvency

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACTS_DIR = REPO_ROOT / "contracts"


def test_new01_v14b_vm_proofs_and_dry_run_reclaim_upgrade_script(tmp_path: pathlib.Path) -> None:
    proofs = json.loads((CONTRACTS_DIR / "V14B_BOUNTY_VM_PROOFS.json").read_text(encoding="utf-8"))
    assert proofs["cases_passed"] == 53 and proofs["cases_total"] == 53
    assert proofs["adversarial_rejections"] == 37
    assert proofs["ergo_tree_bytes"] == 1166
    names = {r["case"]: r["passed"] for r in proofs["cases"]}
    assert names["adv_action3_wrong_treasury_rejected"] is True
    assert names["adv_action3_repeated_continuation_siphon_rejected"] is True
    assert names["adv_action3_fee_over_1100000_rejected"] is True

    # Verify dry-run Action 2 reclaim & upgrade plans offline (NEVER broadcasts!)
    client = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    synth = build_offline_synthetic_legacy_box(owner_cold_pubkey_hex=OWNER_TREASURY_PUBKEY_HEX)
    plans = build_v14b_action2_plans(
        live_box=synth,
        creation_height=1_938_400,
        new_v14b_ergo_tree_hex=client.v14b_bounty_meta["ergo_tree_hex"],
        new_v14b_p2s_address=client.v14b_bounty_meta["p2s_address"],
    )
    assert plans["dry_run"] is True and plans["broadcast_executed"] is False
    assert plans["source_box"]["box_id"] == LIVE_LEGACY_V14B_BOX_ID
    assert plans["source_box"]["legacy_ergo_tree_blake2b256"] == LEGACY_V092_V14B_BOUNTY_TREE_HASH
    assert plans["target_v094_v14b_covenant"]["ergo_tree_bytes"] == 1166
    assert plans["plan_reclaim_to_treasury"]["treasury_payout_nanoerg"] == 3_400_000
    assert plans["plan_reclaim_to_treasury"]["unsigned_tx"]["outputs"][0]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX
    assert plans["plan_upgrade_to_hardened_v14b"]["hardened_v14b_reserve_nanoerg"] == 3_400_000
    assert plans["plan_upgrade_to_hardened_v14b"]["unsigned_tx"]["outputs"][0]["ergoTree"] == client.v14b_bounty_meta["ergo_tree_hex"]

    # CLI dry-run writes plan JSON; --broadcast without --confirm-mainnet-spend MUST refuse with exit code 2!
    out_file = tmp_path / "v14b_plan.json"
    ok_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "reclaim_v14b_mainnet_bounty.py"), "--offline-synthetic", "--out", str(out_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0
    assert out_file.exists()
    refuse_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "reclaim_v14b_mainnet_bounty.py"), "--broadcast"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert refuse_proc.returncode == 2
    assert "REFUSED" in refuse_proc.stderr


def test_t1_03_t2_01_and_v18_hardened_vm_proof_ledgers() -> None:
    v14 = json.loads((CONTRACTS_DIR / "V14_BTC_SPV_VM_PROOFS.json").read_text(encoding="utf-8"))
    assert v14["cases_passed"] == 20 and v14["cases_total"] == 20 and v14["adversarial_rejections"] == 13
    assert any(r["case"] == "v14_t2_01_reject_multi_op_return_15x_replay" and r["passed"] for r in v14["cases"])

    v15 = json.loads((CONTRACTS_DIR / "V15_ZK_PRIVACY_VM_PROOFS.json").read_text(encoding="utf-8"))
    assert v15["cases_passed"] == 20 and v15["cases_total"] == 20 and v15["adversarial_rejections"] == 13
    v15_names = {r["test"]: r["passed"] for r in v15["results"]}
    assert v15_names["v15_bill_adv_t1_03_tokenized_path0_token_leak_rejected"] is True
    assert v15_names["v15_bill_adv_t1_03_tokenized_path1_no_reclaim_rejected"] is True

    v16 = json.loads((CONTRACTS_DIR / "V16_DARK_BANK_VM_PROOFS.json").read_text(encoding="utf-8"))
    assert v16["cases_passed"] == 22 and v16["cases_total"] == 22 and v16["adversarial_rejections"] == 16
    v16_names = {r["name"]: r["passed"] for r in v16["results"]}
    assert v16_names["action6_cosigned_v15_bill_split_range48"] is True
    assert v16_names["adv15_t1_03_action6_negative_wrap_split_rejected"] is True
    assert v16_names["adv16_t1_03_action6_extra_output_rejected"] is True

    v17 = json.loads((CONTRACTS_DIR / "V17_BATCH_BTC_VM_PROOFS.json").read_text(encoding="utf-8"))
    assert v17["cases_passed"] == 33 and v17["cases_total"] == 33 and v17["adversarial_rejections"] == 21
    v17_names = {r["name"]: r["passed"] for r in v17["results"]}
    assert v17_names["v17_action5_external_debtor_btc_spv_bridge_t4_06"] is True
    assert v17_names["adv20_t1_03_action6_negative_wrap_bypass_bank_rejected"] is True
    assert v17_names["adv21_t1_03_bill_path1_cross_action_pidx3_with_action6_rejected"] is True

    v18 = json.loads((CONTRACTS_DIR / "V18_CYCLE_NETTING_VM_PROOFS.json").read_text(encoding="utf-8"))
    assert v18["cases_passed"] == 31 and v18["cases_total"] == 31 and v18["adversarial_rejections"] == 19
    assert any(r["name"] == "adv15_identity_point_r4_blocked" and r["passed"] for r in v18["results"])


def test_new02_and_t4_01_o1_cur_tip_deadlock_and_preview_lockdown(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = json.loads((REPO_ROOT / "valun_core" / "package_data" / "btc_mainnet_978288_fitz_taproot_spv.json").read_text())
    hdr0 = parse_btc_header(bytes.fromhex(fx["anchor_header_hex"]))
    prover = ScorexBatchAVLProver(key_length=8, value_length_opt=96)
    k8, v96 = relay_avl_entry(978287, hdr0, 1 << 80)
    prover.insert(k8, v96)
    prover.generate_proof()

    huge_tip_relay = {
        "boxId": "99" * 32,
        "value": 2_500_000,
        "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX,
        "assets": [{"tokenId": CANONICAL_MAINNET_RELAY_NFT_ID, "amount": 1}],
        "creationHeight": 1_938_000,
        "additionalRegisters": make_relay_registers(
            tip_hash_internal=hdr0["hash_internal"],
            tip_height=10_000_000_000,
            current_nbits=hdr0["n_bits"],
            epoch_start_time=fx["epoch_start_time"],
            recent_times=fx["anchor_recent_times"],
            cum_work=1 << 80,
            avl_digest33=prover.digest(),
        ),
    }

    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    hot_kp = KeyPair.from_seed(b"v094-new02-hot")
    cold_kp = KeyPair.from_seed(b"v094-new02-cold")
    monkeypatch.delenv("VALUN_PUBLIC_PREVIEW_ONLY", raising=False)
    monkeypatch.delenv("VALUN_OPERATOR_TOKEN", raising=False)
    monkeypatch.delenv("VALUN_TRUST_LOCAL_PROXY_HEADER", raising=False)
    monkeypatch.setenv("FLY_APP_NAME", "valun-peer")

    with ValunNode(
        peer_id="v094-new02-node",
        db_path=str(tmp_path / "new02.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
        auto_start=False,
    ) as node:
        t0 = time.monotonic()
        with pytest.raises(Exception) as exc:
            node.bank_engine.prepare_mainnet_relay_advance(
                {"relay_box": huge_tip_relay, "next_headers_hex": [fx["append_headers_hex"][0]]}
            )
        elapsed = time.monotonic() - t0
        assert getattr(exc.value, "error_code", "") == "E_RELAY_SPAN_TOO_LARGE"
        assert elapsed < 0.5

    # Preview mode defense-in-depth: hot_signer is None AND caller relay_box override is rejected immediately!
    monkeypatch.setenv("VALUN_PUBLIC_PREVIEW_ONLY", "1")
    with ValunNode(
        peer_id="v094-preview-node",
        db_path=str(tmp_path / "preview.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
        auto_start=False,
    ) as pnode:
        assert pnode.bank_engine._hot_signer is None
        with pytest.raises(Exception) as p_exc:
            pnode.bank_engine.prepare_mainnet_relay_advance({"relay_box": huge_tip_relay})
        assert getattr(p_exc.value, "error_code", "") == "E_PUBLIC_PREVIEW_ONLY"

        # T4-01: bounty/claim auto_broadcast rejects BEFORE any RPC calls!
        rpc_called = False

        def _boom(*_a, **_kw):
            nonlocal rpc_called
            rpc_called = True
            raise AssertionError("RPC should never be called before operator auth check!")

        monkeypatch.setattr(pnode.bank_engine.mainnet_client, "fetch_unspent_boxes", _boom)
        monkeypatch.setattr(pnode.bank_engine.mainnet_client, "fetch_unspent_boxes_by_token_id", _boom)
        with pytest.raises(Exception) as b_exc:
            pnode.bank_engine.prepare_mainnet_bounty_claim({"auto_broadcast": True})
        assert getattr(b_exc.value, "error_code", "") == "E_PUBLIC_PREVIEW_ONLY"
        assert rpc_called is False


def test_new03_sqlite_header_cache_isolation_and_anti_poisoning(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = json.loads((REPO_ROOT / "valun_core" / "package_data" / "btc_mainnet_978288_fitz_taproot_spv.json").read_text())
    ver = verify_and_build_ergo_spv_proofs(fx)
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    hot_kp = KeyPair.from_seed(b"v094-new03-hot")
    cold_kp = KeyPair.from_seed(b"v094-new03-cold")
    monkeypatch.delenv("VALUN_PUBLIC_PREVIEW_ONLY", raising=False)

    relay_box = {
        "boxId": "61" * 32,
        "value": 2_500_000,
        "ergoTree": mn.v14_btc_relay_meta["ergo_tree_hex"],
        "assets": [{"tokenId": CANONICAL_MAINNET_RELAY_NFT_ID, "amount": 1}],
        "creationHeight": 1_938_200,
        "additionalRegisters": ver["ergo_relay_tip_registers"],
    }
    poison_height = 978_999
    poison_hdr = "fe" * 80

    with ValunNode(
        peer_id="v094-new03-node",
        db_path=str(tmp_path / "new03.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
        auto_start=False,
    ) as node:
        # Attacker passes caller relay_box + poisoned future header in cached_headers_hex
        try:
            node.bank_engine.prepare_mainnet_relay_advance(
                {
                    "relay_box": relay_box,
                    "cached_headers_hex": {str(poison_height): poison_hdr},
                    "next_headers_hex": [fx["append_headers_hex"][0]],
                }
            )
        except Exception:
            pass
        rows = node.ledger._conn.execute(
            "SELECT btc_height, header_hex FROM btc_relay_headers_cache WHERE btc_height = ?",
            (poison_height,),
        ).fetchall()
        assert rows == [], "unverified caller-supplied future header MUST NOT persist into SQLite!"

        # Cross-NFT cache isolation: persisting for NFT B must NOT leak into NFT A seed!
        other_nft = "bb" * 32
        node.bank_engine._persist_btc_relay_headers_cache({978_555: bytes.fromhex("ab" * 80)}, relay_nft_id=other_nft)
        canon_seed = node.bank_engine._seed_btc_relay_header_cache(relay_nft_id=CANONICAL_MAINNET_RELAY_NFT_ID)
        other_seed = node.bank_engine._seed_btc_relay_header_cache(relay_nft_id=other_nft)
        assert 978_555 not in canon_seed
        assert 978_555 in other_seed


def test_new04_fast_solvency_reject_fly_client_ip_rate_limit_and_v17_builders(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. verify_dark_pool_solvency rejects tampered liability in < 50ms (BEFORE Range64 loop!)
    bills = [(10_000_000, pedersen_commit(10_000_000)[1]), (15_000_000, pedersen_commit(15_000_000)[1])]
    proof = prove_dark_pool_solvency(reserve_nanoerg=50_000_000, min_reserve_floor_nanoerg=5_000_000, shielded_bills=bills)
    assert verify_dark_pool_solvency(proof) is True
    tampered = dict(proof, disclosed_aggregate_liabilities_nanoerg=24_000_000)
    t0 = time.monotonic()
    assert verify_dark_pool_solvency(tampered) is False
    assert (time.monotonic() - t0) < 0.05

    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    hot_kp = KeyPair.from_seed(b"v094-new04-hot")
    cold_kp = KeyPair.from_seed(b"v094-new04-cold")
    monkeypatch.delenv("VALUN_PUBLIC_PREVIEW_ONLY", raising=False)
    monkeypatch.delenv("VALUN_OPERATOR_TOKEN", raising=False)
    monkeypatch.delenv("VALUN_TRUST_LOCAL_PROXY_HEADER", raising=False)
    monkeypatch.setenv("FLY_APP_NAME", "valun-peer")

    with ValunNode(
        peer_id="v094-new04-node",
        db_path=str(tmp_path / "new04.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
        auto_start=True,
    ) as node:
        base = node.endpoint_url
        # 2. >8 bills rejected with E_ZK_BILLS (prevents 35s DoS!)
        req_big = urllib.request.Request(
            f"{base}/bank/privacy/zk-solvency",
            data=json.dumps({"reserve_nanoerg": 500_000_000, "min_reserve_floor_nanoerg": 5_000_000, "hidden_bill_amounts_nanoerg": [1_000_000] * 12}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req_big, timeout=5)
        assert err.value.code == 400
        assert json.loads(err.value.read().decode())["error"] == "E_ZK_BILLS"

        # 3. Fly-Client-IP per-client rate limiting on /bank/privacy/zk-solvency (30/min per IP, independent IPs!)
        hit_429 = False
        for _ in range(32):
            req_ip1 = urllib.request.Request(
                f"{base}/bank/privacy/zk-solvency",
                data=json.dumps({"reserve_nanoerg": 100, "min_reserve_floor_nanoerg": 50, "hidden_bill_amounts_nanoerg": [1] * 20}).encode(),
                headers={"Content-Type": "application/json", "Fly-Client-IP": "203.0.113.41"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req_ip1, timeout=5)
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    hit_429 = True
                    assert json.loads(e.read().decode())["error"] == "E_RATE_LIMITED"
                    break
        assert hit_429 is True

        # Distinct Fly-Client-IP MUST NOT be blocked by IP #1's rate bucket!
        req_ip2 = urllib.request.Request(
            f"{base}/bank/privacy/zk-solvency",
            data=json.dumps({"reserve_nanoerg": 100, "min_reserve_floor_nanoerg": 50, "hidden_bill_amounts_nanoerg": [1] * 20}).encode(),
            headers={"Content-Type": "application/json", "Fly-Client-IP": "203.0.113.99"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as e2:
            urllib.request.urlopen(req_ip2, timeout=5)
        assert e2.value.code == 400  # Not 429!

        # 4. Hardened 7-long V17 batch_pool_build reclaims billAuthId & emits dedicated R4==bill_box_id payouts!
        bill_auth_id = "dc" * 32
        c_b1, r_b1 = pedersen_commit(1_000_000, 123456)
        c_b2, r_b2 = pedersen_commit(1_500_000, 654321)
        c_liab, _ = pedersen_commit(2_500_000, 123456 + 654321)
        v17_hardened = {
            "boxId": "71" * 32,
            "value": 7_500_000,
            "ergoTree": mn.v17_dark_bank_meta["ergo_tree_hex"],
            "assets": [{"tokenId": CANONICAL_MAINNET_DARK_BANK_NFT_ID, "amount": 1}, {"tokenId": bill_auth_id, "amount": 99}],
            "creationHeight": 1_938_200,
            "additionalRegisters": {
                "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey + bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)),
                "R5": sigma_coll_long([2_000_000, 3_000_000, 100, 2, 0, 0, 1_938_100]),
                "R6": sigma_group_element(c_liab),
                "R7": sigma_coll_byte(
                    bytes.fromhex(mn.v17_batch_bill_meta["ergo_tree_blake2b256"])
                    + bytes.fromhex(mn.v14_btc_bill_meta["ergo_tree_blake2b256"])
                    + bytes.fromhex(CANONICAL_MAINNET_RELAY_NFT_ID)
                ),
                "R8": sigma_coll_byte(b"\x00" * 32),
            },
        }
        node.bank_engine.batch_pool_submit(
            {
                "bill_box_id": "81" * 32,
                "hidden_value_nanoerg": 1_000_000,
                "blinding_r_hex": (123456).to_bytes(32, "big").hex(),
                "payout_address": OWNER_TREASURY_ADDRESS,
                "bill_collateral_nanoerg": 1_500_000,
            }
        )
        node.bank_engine.batch_pool_submit(
            {
                "bill_box_id": "82" * 32,
                "hidden_value_nanoerg": 1_500_000,
                "blinding_r_hex": (654321).to_bytes(32, "big").hex(),
                "payout_address": OWNER_TREASURY_ADDRESS,
                "bill_collateral_nanoerg": 1_500_000,
            }
        )
        built = node.bank_engine.batch_pool_build(
            {
                "v17_vault_box": v17_hardened,
                "sponsor_utxos": [{"boxId": "83" * 32, "value": 2_000_000, "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX, "assets": []}],
                "creation_height": 1_938_300,
            }
        )
        utx = built["unsigned_tx"]
        # out0 vault reclaimed +2 billAuthId (99 -> 101), out1 & out2 carry R4 == bill_box_id, bill inputs have ext #3!
        assert utx["outputs"][0]["assets"][1]["amount"] == 101
        assert len(utx["outputs"]) == 4  # vault + payout1 + payout2 + fee
        assert utx["outputs"][1]["additionalRegisters"]["R4"] == sigma_coll_byte(bytes.fromhex("81" * 32))
        assert utx["outputs"][2]["additionalRegisters"]["R4"] == sigma_coll_byte(bytes.fromhex("82" * 32))
        assert "3" in utx["inputs"][1]["extension"]
        assert "3" in utx["inputs"][2]["extension"]


def test_t4_02_junk_nft_filter_t4_05_fly_mounts_and_t3_06_no_asserts(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. T4-05: fly.toml mounts persistent volume at /var/lib/valun
    fly_toml = (REPO_ROOT / "deploy" / "public-peer" / "fly.toml").read_text(encoding="utf-8")
    assert "[mounts]" in fly_toml
    assert 'destination = "/var/lib/valun"' in fly_toml

    # 2. T3-06: zero production `assert verify_` statements in valun_core/node.py
    node_src = (REPO_ROOT / "valun_core" / "node.py").read_text(encoding="utf-8")
    assert "assert verify_dlog_sigma" not in node_src
    assert "assert verify_cand_dlog_sigma" not in node_src

    # 3. T4-02: Junk NFT (amount==1, arbitrary tokenId) on V12 P2S AND spoofed attacker-treasury V14B MUST be ignored!
    mn = ErgoMainnetClient(primary_url="http://mock-1", secondary_url="http://mock-2", explorer_api_url="")
    attacker_kp = KeyPair.from_seed(b"t4-02-attacker")
    cold_kp = KeyPair.from_seed(b"t4-02-cold")
    junk_v12_box = {
        "boxId": "f0" * 32,
        "value": 1_000_000,  # Below floor -> would trip BELOW_MIN_RESERVE_FLOOR if not filtered!
        "ergoTree": mn.v12_vault_meta["ergo_tree_hex"],
        "assets": [{"tokenId": "ee" * 32, "amount": 1}],  # Attacker junk NFT (NOT canonical V12 NFT!)
        "creationHeight": 1_938_000,
        "additionalRegisters": {
            "R4": sigma_coll_byte(cold_kp.pubkey + attacker_kp.pubkey),
            "R5": sigma_coll_byte(b"\x00" * 32),
            "R6": sigma_coll_long([50_000_000, 10_000_000, 10_000_000, 50, 10_000_000, 0, 0, 0]),
            "R7": sigma_coll_byte(b"\x00" * 32),
        },
    }
    spoof_v14b_box = {
        "boxId": "f1" * 32,
        "value": 5_000_000,
        "ergoTree": mn.v14b_bounty_meta["ergo_tree_hex"],
        "assets": [],
        "creationHeight": 1_938_000,
        "additionalRegisters": {
            "R4": sigma_coll_byte(bytes.fromhex(CANONICAL_MAINNET_RELAY_NFT_ID) + attacker_kp.pubkey + attacker_kp.pubkey),
            "R5": sigma_coll_long([350_000, 2_100_000, 1_000_000, 980_500, 978_302, 0]),
        },
    }
    canon_legacy_v14b = build_offline_synthetic_legacy_box(owner_cold_pubkey_hex=cold_kp.pubkey.hex())

    monkeypatch.setattr(mn, "fetch_node_info", lambda url: {"reachable": True, "network": "mainnet", "full_height": 1_938_500})
    monkeypatch.setattr(mn, "fetch_explorer_state", lambda: {"reachable": False})
    monkeypatch.setattr(mn, "fetch_unspent_boxes_by_token_id", lambda tid, limit=10: [])

    def _mock_boxes(addr: str, limit: int = 20):
        if addr == mn.v12_vault_meta["p2s_address"]:
            return [junk_v12_box]
        if addr == mn.v14b_bounty_meta["p2s_address"]:
            return [spoof_v14b_box]
        if addr == LEGACY_V092_V14B_BOUNTY_P2S:
            return [canon_legacy_v14b]
        return []

    monkeypatch.setattr(mn, "fetch_unspent_boxes", _mock_boxes)
    snap = mn.scan_live_state(force=True)
    assert snap["consensus"]["invariants_clean"] is True
    assert snap["consensus"]["alerts"] == []
    # Only the canonical treasury-pinned legacy V14B box appears; attacker spoof V14B is filtered out!
    live_bounties = snap["live_v14b_bounty_vaults"]
    assert len(live_bounties) == 1
    assert live_bounties[0]["box_id"] == LIVE_LEGACY_V14B_BOX_ID


def test_v094_01_custom_edge_and_100pct_wipeout_zk_cycle_net(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V094-01: Custom edges (both partial and 100%-wipeout) on POST /bank/privacy/zk-cycle-net succeed cleanly."""
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    hot_kp = KeyPair.from_seed(b"v094-01-hot")
    cold_kp = KeyPair.from_seed(b"v094-01-cold")
    monkeypatch.delenv("VALUN_PUBLIC_PREVIEW_ONLY", raising=False)
    monkeypatch.delenv("FLY_APP_NAME", raising=False)
    monkeypatch.delenv("VALUN_TRUST_LOCAL_PROXY_HEADER", raising=False)

    with ValunNode(
        peer_id="v094-01-node",
        db_path=str(tmp_path / "v094_01.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
        auto_start=True,
    ) as node:
        base = node.endpoint_url
        # 1. Partial custom 3-edge cycle using amount_usd_cents
        partial_req = urllib.request.Request(
            f"{base}/bank/privacy/zk-cycle-net",
            data=json.dumps(
                {
                    "edges": [
                        {"debtor": "Desk-1", "creditor": "Desk-2", "amount_usd_cents": 500_000},
                        {"debtor": "Desk-2", "creditor": "Desk-3", "amount_usd_cents": 400_000},
                        {"debtor": "Desk-3", "creditor": "Desk-1", "amount_usd_cents": 300_000},
                    ]
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(partial_req, timeout=30) as resp:
            assert resp.status == 200
            body_p = json.loads(resp.read().decode("utf-8"))
        assert body_p["ok"] is True
        assert body_p["adversarial_summary"]["total"] == 5
        assert body_p["adversarial_summary"]["all_rejected"] is True
        assert body_p["disclosure_mode"] == "blind_commitments_only"
        assert "plaintext_disclosure_warning" not in body_p
        prefixes = ("gross_obligations", "uniform_delta", "cancelled_obligations", "net_residual")
        assert not any(key.startswith(prefixes) for key in body_p["metrics"])
        assert "compression_pct" not in body_p["metrics"]

        # Aggregate plaintext needs the exact JSON boolean opt-in.
        disclosed = json.loads(partial_req.data)
        disclosed["disclose_demo_plaintext"] = True
        explicit_req = urllib.request.Request(
            f"{base}/bank/privacy/zk-cycle-net", data=json.dumps(disclosed).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(explicit_req, timeout=30) as resp:
            demo = json.load(resp)
        assert demo["disclosure_mode"] == "public_showcase_demo"
        assert demo["plaintext_disclosure_warning"]
        assert demo["metrics"]["gross_obligations"] == 1_200_000
        assert demo["metrics"]["uniform_delta"] == 300_000
        assert demo["metrics"]["cancelled_obligations"] == 900_000
        assert demo["metrics"]["net_residual"] == 300_000
        assert demo["metrics"]["compression_pct"] == 75.0

        # 2. 100%-wipeout custom 3-edge cycle (surviving_count == 0 -> NO StopIteration!)
        wipe_req = urllib.request.Request(
            f"{base}/bank/privacy/zk-cycle-net",
            data=json.dumps(
                {
                    "disclose_demo_plaintext": "true",
                    "edges": [
                        {"debtor": "Bank-X", "creditor": "Bank-Y", "amount_units": 750_000},
                        {"debtor": "Bank-Y", "creditor": "Bank-Z", "amount_units": 750_000},
                        {"debtor": "Bank-Z", "creditor": "Bank-X", "amount_units": 750_000},
                    ]
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(wipe_req, timeout=30) as resp:
            assert resp.status == 200
            body_w = json.loads(resp.read().decode("utf-8"))
        assert body_w["ok"] is True
        assert body_w["disclosure_mode"] == "blind_commitments_only"
        assert not any(key.startswith(prefixes) for key in body_w["metrics"])
        assert "compression_pct" not in body_w["metrics"]
        assert body_w["adversarial_summary"]["all_rejected"] is True
        assert body_w["metrics"]["surviving_edges"] == 0
        assert body_w["metrics"]["extinguished_edges"] == 3
        assert body_w["metrics"]["surviving_edges"] == 0
        assert body_w["metrics"]["extinguished_edges"] == 3


def test_v094_02_enclave_caddy_proxy_ip_attestation_throttle_and_root_mcp_dockerfile(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V094-02: Caddy strips Fly-Client-IP & sets X-Real-Client-IP; enclave throttles heavy POST + GET /bank/attestation."""
    caddyfile = (REPO_ROOT / "infra" / "gcp-enclave" / "Caddyfile").read_text(encoding="utf-8")
    assert "header_up -Fly-Client-IP" in caddyfile
    assert "header_up X-Real-Client-IP {remote_host}" in caddyfile

    root_dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert 'ENTRYPOINT ["valun-core", "mcp"]' in root_dockerfile
    assert "USER valun" in root_dockerfile

    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    hot_kp = KeyPair.from_seed(b"v094-02-hot")
    cold_kp = KeyPair.from_seed(b"v094-02-cold")
    monkeypatch.delenv("FLY_APP_NAME", raising=False)
    monkeypatch.setenv("VALUN_TRUST_LOCAL_PROXY_HEADER", "1")

    with ValunNode(
        peer_id="v094-02-enclave-node",
        db_path=str(tmp_path / "v094_02.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
        auto_start=True,
    ) as node:
        base = node.endpoint_url
        # 1. Heavy POST behind local Caddy 127.0.0.1 MUST rate-limit per X-Real-Client-IP
        #    AND ignore spoofed varying Fly-Client-IP headers!
        hit_post_429 = False
        for i in range(32):
            req = urllib.request.Request(
                f"{base}/bank/privacy/zk-solvency",
                data=json.dumps({"reserve_nanoerg": 100, "min_reserve_floor_nanoerg": 50, "hidden_bill_amounts_nanoerg": [1] * 20}).encode(),
                headers={
                    "Content-Type": "application/json",
                    "X-Real-Client-IP": "198.51.100.10",
                    "Fly-Client-IP": f"198.51.100.{100 + i}",  # Spoofed varying header MUST be ignored!
                },
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=5)
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    hit_post_429 = True
                    assert json.loads(exc.read().decode())["error"] == "E_RATE_LIMITED"
                    break
        assert hit_post_429 is True

        # Distinct real IP behind Caddy MUST NOT be blocked by IP #1
        req_other = urllib.request.Request(
            f"{base}/bank/privacy/zk-solvency",
            data=json.dumps({"reserve_nanoerg": 100, "min_reserve_floor_nanoerg": 50, "hidden_bill_amounts_nanoerg": [1] * 20}).encode(),
            headers={"Content-Type": "application/json", "X-Real-Client-IP": "198.51.100.22"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc2:
            urllib.request.urlopen(req_other, timeout=5)
        assert exc2.value.code == 400  # Not 429!

        # 2. GET /bank/attestation?nonce=... MUST throttle at 20 req/min per real client IP!
        hit_att_429 = False
        for i in range(22):
            nonce_hex = f"{i + 1:032x}"
            req_att = urllib.request.Request(
                f"{base}/bank/attestation?nonce={nonce_hex}",
                headers={"X-Real-Client-IP": "198.51.100.77"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req_att, timeout=5) as resp:
                    assert resp.status == 200
                    body = json.loads(resp.read().decode("utf-8"))
                    assert body["enclave_mode"] is False
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    hit_att_429 = True
                    assert json.loads(exc.read().decode())["error"] == "E_RATE_LIMITED"
                    break
        assert hit_att_429 is True

        # Distinct X-Real-Client-IP on /bank/attestation still succeeds with 200!
        req_att_other = urllib.request.Request(
            f"{base}/bank/attestation?nonce={'ab' * 16}",
            headers={"X-Real-Client-IP": "198.51.100.88"},
            method="GET",
        )
        with urllib.request.urlopen(req_att_other, timeout=5) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8"))["enclave_mode"] is False


def test_v094_persistent_volume_node_restart_is_idempotent(tmp_path: pathlib.Path) -> None:
    """Restarting `valun-core node start` against an already-initialized SQLite DB must not crash on mandate_seq=1."""
    from valun_core.schnorr import KeyPair
    from valun_core.valun_cli import main as cli_main

    cold_owner = KeyPair.from_seed(b"offline-cold-owner-v095-rc3-test")
    db_file = tmp_path / "persisted_peer.db"
    argv = [
        "node",
        "start",
        "--name",
        "persist-test-house",
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--acceptance-house",
        "--owner-pubkey",
        cold_owner.pubkey.hex(),
        "--db",
        str(db_file),
        "--duration-sec",
        "0.05",
    ]
    assert cli_main(argv) == 0
    assert cli_main(argv) == 0
    assert db_file.exists()
    assert (tmp_path / "persisted_peer.db.seed").exists()
