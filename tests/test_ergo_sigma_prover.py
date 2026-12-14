"""Tests for Pure-Python Ergo 6.0.8 L1 Sigma Prover & Protocol-Bounded Autonomous `bankHotPk` Signer."""

from __future__ import annotations

import json
import pathlib
import urllib.error
import urllib.request

import pytest

from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.ergo_sigma_prover import (
    ProtocolBoundedBankSigner,
    SigmaProverError,
    compute_tx_id,
    prove_cand_dlog_sigma,
    prove_dht_sigma,
    prove_dlog_sigma,
    verify_cand_dlog_sigma,
    verify_dlog_sigma,
)
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    compute_ergo_box_id,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_long,
    sigma_group_element,
    sigma_long,
)
from valun_core.node import ValunNode
from valun_core.schnorr import G, KeyPair, _point_mul, encode_point
from valun_core.treasury import OWNER_TREASURY_ADDRESS, OWNER_TREASURY_ERGO_TREE_HEX
from valun_core.zk_privacy import pedersen_commit


def test_pure_python_ergo_sigma_dlog_cand_and_dht_primitives() -> None:
    k1 = KeyPair.from_seed(b"ergo-sigma-k1")
    k2 = KeyPair.from_seed(b"ergo-sigma-k2")
    msg = b"valun-ergo-6.0.8-consensus-message"

    p_dlog = prove_dlog_sigma(k1.secret_bytes, msg)
    assert len(p_dlog) == 56
    assert verify_dlog_sigma(k1.pubkey, msg, p_dlog) is True
    assert verify_dlog_sigma(k2.pubkey, msg, p_dlog) is False
    assert verify_dlog_sigma(k1.pubkey, msg + b"x", p_dlog) is False

    p_cand = prove_cand_dlog_sigma([k1.secret_bytes, k2.secret_bytes], msg)
    assert len(p_cand) == 88
    assert verify_cand_dlog_sigma([k1.pubkey, k2.pubkey], msg, p_cand) is True
    assert verify_cand_dlog_sigma([k2.pubkey, k1.pubkey], msg, p_cand) is False

    # ProveDHTuple sanity check
    h_kp = KeyPair.from_seed(b"ergo-dht-h")
    x_int = int.from_bytes(k1.secret_bytes, "big")
    from valun_core.schnorr import decode_point

    v33 = encode_point(_point_mul(x_int, decode_point(h_kp.pubkey)))
    p_dht = prove_dht_sigma(k1.secret_bytes, encode_point(G), h_kp.pubkey, k1.pubkey, v33, msg)
    assert len(p_dht) == 56


def test_protocol_bounded_signer_blocks_cold_admin_and_vault_outflows() -> None:
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    hot_kp = KeyPair.from_seed(b"bounded-hot")
    cold_kp = KeyPair.from_seed(b"bounded-cold")
    signer = ProtocolBoundedBankSigner(
        bank_hot_secret32=hot_kp.secret_bytes,
        bank_hot_pubkey33=hot_kp.pubkey,
        v15_vault_ergo_tree_hex=mn.v15_solvency_vault_meta["ergo_tree_hex"],
        v15_bill_ergo_tree_hex=mn.v15_dark_bill_meta["ergo_tree_hex"],
        v12_vault_ergo_tree_hex=mn.v12_vault_meta["ergo_tree_hex"],
    )

    c0, r0 = pedersen_commit(0)
    r0_pt = encode_point(_point_mul(r0, G))
    nft = "aa" * 32
    v15_regs = {
        "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey),
        "R5": sigma_coll_long([5_000_000, 100, 0]),
        "R6": sigma_group_element(c0),
        "R7": sigma_coll_byte(signer.v15_bill_hash32),
    }
    v15_in = {
        "boxId": "11" * 32,
        "value": 25_000_000,
        "ergoTree": mn.v15_solvency_vault_meta["ergo_tree_hex"],
        "assets": [{"tokenId": nft, "amount": 1}],
        "creationHeight": 1_937_800,
        "additionalRegisters": v15_regs,
    }

    # Exploit 1: Attempt to drain even 1 nanoERG in V15 Action 1 -> MUST REJECT!
    drain_tx = {
        "inputs": [{"boxId": v15_in["boxId"], "extension": {"0": sigma_byte(1), "1": sigma_group_element(r0_pt), "2": sigma_long(0)}}],
        "dataInputs": [],
        "outputs": [{**v15_in, "value": 24_999_999}],
    }
    with pytest.raises(SigmaProverError) as exc1:
        signer.sign_v15_public_solvency_attest(
            vault_box=v15_in, unsigned_tx=drain_tx, r_liab_scalar=r0, disclosed_total_liabilities_nanoerg=0
        )
    assert exc1.value.error_code == "E_OUTFLOW_FORBIDDEN"

    # Exploit 2: Attempt cold-key Action 2 via hot signer -> MUST REJECT!
    cold_tx = {
        "inputs": [{"boxId": v15_in["boxId"], "extension": {"0": sigma_byte(2), "1": sigma_group_element(r0_pt), "2": sigma_long(0)}}],
        "dataInputs": [],
        "outputs": [{**v15_in}],
    }
    with pytest.raises(SigmaProverError) as exc2:
        signer.sign_v15_public_solvency_attest(
            vault_box=v15_in, unsigned_tx=cold_tx, r_liab_scalar=r0, disclosed_total_liabilities_nanoerg=0
        )
    assert exc2.value.error_code == "E_BAD_ACTION"

    # Exploit 3: Underpay clearing toll on V12 Action 3 -> MUST REJECT!
    v12_regs = {
        "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey),
        "R5": sigma_coll_byte(b"\x22" * 64),
        "R6": sigma_coll_long([5_000_000, 12_500_000, 20_000_000, 50, 5_000_000]),
        "R7": sigma_coll_long([0, 0, 0, 0]),
        "R8": sigma_coll_byte(b"\x00" * 32),
    }
    v12_in = {
        "boxId": "33" * 32,
        "value": 25_000_000,
        "ergoTree": mn.v12_vault_meta["ergo_tree_hex"],
        "assets": [{"tokenId": "bb" * 32, "amount": 1}],
        "creationHeight": 1_937_800,
        "additionalRegisters": v12_regs,
    }
    bad_toll_tx = {
        "inputs": [{"boxId": v12_in["boxId"], "extension": {"0": sigma_byte(3), "1": sigma_long(500_000), "2": sigma_long(3)}}],
        "dataInputs": [],
        "outputs": [
            {
                **v12_in,
                "value": 25_000_000,  # Missing +500_000 toll!
                "additionalRegisters": {**v12_regs, "R7": sigma_coll_long([0, 500_000, 0, 3])},
            }
        ],
    }
    with pytest.raises(SigmaProverError) as exc3:
        signer.sign_v12_clearing_toll_anchor(
            vault_box=v12_in, unsigned_tx=bad_toll_tx, toll_collected_nanoerg=500_000, cleared_count=3
        )
    assert exc3.value.error_code == "E_TOLL_UNDERPAID"


def test_http_autonomous_hot_sign_v15_action0_action1_and_v12_action3_with_owner_split(
    tmp_path: pathlib.Path,
) -> None:
    kp = KeyPair.from_seed(b"valun-autonomous-hot-http-seed")
    owner = KeyPair.from_seed(b"valun-autonomous-cold-owner-seed")
    sponsor = KeyPair.from_seed(b"valun-sponsor-seed")
    offline_mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")

    with ValunNode(
        db_path=tmp_path / "hot_sign.db",
        owner_pubkey=owner.pubkey,
        bank_keypair=kp,
        peer_id="hot-sign-test",
        mainnet_client=offline_mn,
    ) as node:
        base = node.endpoint_url
        nft_v15 = "cc" * 32
        c0 = node.bank_engine._derive_v15_genesis_c_liab(bytes.fromhex(nft_v15))
        v15_regs = {
            "R4": sigma_coll_byte(owner.pubkey + kp.pubkey),
            "R5": sigma_coll_long([5_000_000, 100, 0]),
            "R6": sigma_group_element(c0),
            "R7": sigma_coll_byte(node.bank_engine._hot_signer.v15_bill_hash32),  # type: ignore[union-attr]
        }
        v15_box_id = compute_ergo_box_id(
            value=25_000_000,
            ergo_tree_hex=offline_mn.v15_solvency_vault_meta["ergo_tree_hex"],
            creation_height=1_937_802,
            assets=[{"tokenId": nft_v15, "amount": 1}],
            registers=v15_regs,
            tx_id_hex="dd" * 32,
            index=0,
        ).hex()
        v15_genesis_box = {
            "boxId": v15_box_id,
            "transactionId": "dd" * 32,
            "index": 0,
            "value": 25_000_000,
            "ergoTree": offline_mn.v15_solvency_vault_meta["ergo_tree_hex"],
            "assets": [{"tokenId": nft_v15, "amount": 1}],
            "creationHeight": 1_937_802,
            "additionalRegisters": v15_regs,
        }

        def post(path: str, body: dict) -> dict:
            req = urllib.request.Request(
                f"{base}{path}",
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))

        # 1. Autonomous self-funded V15 Action 0 (Blinded Underwrite): 0 -> 1 active hidden bill (10M hidden face)
        a0 = post(
            "/bank/mainnet/hot-sign/v15-underwrite",
            {
                "vault_box": v15_genesis_box,
                "hidden_face_nanoerg": 10_000_000,
                "bill_collateral_nanoerg": 1_500_000,
                "creation_height": 1_937_850,
            },
        )
        assert a0["ok"] is True
        assert a0["fully_signed"] is True
        assert a0["active_bills_after"] == 1
        assert a0["v16_range64_verified"] is True
        assert len(bytes.fromhex(a0["sigma_proof"]["proof_bytes_hex"])) == 88
        assert compute_tx_id(a0["signed_tx"]) == a0["tx_id"]

        # 2. Autonomous V15 Action 1 (Public ZK Solvency Attestation) on the updated Action 0 vault box!
        sponsor_box = {
            "boxId": "ee" * 32,
            "value": 5_000_000,
            "ergoTree": p2pk_ergo_tree_hex(sponsor.pubkey),
            "assets": [],
            "creationHeight": 1_937_840,
            "additionalRegisters": {},
        }
        a1 = post(
            "/bank/mainnet/hot-sign/v15-solvency",
            {
                "vault_box": a0["new_vault_box"],
                "sponsor_utxos": [sponsor_box],
                "creation_height": 1_937_851,
            },
        )
        assert a1["ok"] is True
        assert a1["active_hidden_bills"] == 1
        assert a1["disclosed_total_liabilities_nanoerg"] == 10_000_000
        assert a1["excess_solvency_buffer_nanoerg"] == 22_500_000 - 10_000_000 - 5_000_000
        assert len(bytes.fromhex(a1["sigma_proof"]["proof_bytes_hex"])) == 88
        assert compute_tx_id(a1["partially_signed_tx"]) == a1["tx_id"]

        # 3. Autonomous V12 Action 3 (Clearing Toll + Scorex AVL+ Anchor + Atomic 70% Owner Treasury Output!)
        v12_regs = {
            "R4": sigma_coll_byte(owner.pubkey + kp.pubkey),
            "R5": sigma_coll_byte(b"\x22" * 64),
            "R6": sigma_coll_long([5_000_000, 12_500_000, 20_000_000, 50, 5_000_000]),
            "R7": sigma_coll_long([0, 0, 0, 0]),
            "R8": sigma_coll_byte(b"\x00" * 32),
        }
        v12_box = {
            "boxId": "ff" * 32,
            "value": 25_000_000,
            "ergoTree": offline_mn.v12_vault_meta["ergo_tree_hex"],
            "assets": [{"tokenId": "99" * 32, "amount": 1}],
            "creationHeight": 1_937_802,
            "additionalRegisters": v12_regs,
        }
        a3 = post(
            "/bank/mainnet/hot-sign/v12-toll-anchor",
            {
                "vault_box": v12_box,
                "toll_collected_nanoerg": 2_000_000,
                "cleared_count": 3,
                "sponsor_utxos": [sponsor_box],
                "creation_height": 1_937_852,
            },
        )
        assert a3["ok"] is True
        assert a3["owner_treasury_address"] == OWNER_TREASURY_ADDRESS
        assert a3["atomic_owner_treasury_payout_nanoerg"] == 1_400_000  # 70% of 2M!
        assert a3["vault_toll_compounded_nanoerg"] == 600_000  # 30% compounded in V12 vault!
        assert a3["total_deals_settled_after"] == 3
        assert len(bytes.fromhex(a3["sigma_proof"]["proof_bytes_hex"])) == 56
        # Verify Output 1 is strictly locked to immutable OWNER_TREASURY_ERGO_TREE_HEX!
        outs = a3["partially_signed_tx"]["outputs"]
        assert outs[1]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX
        assert outs[1]["value"] == 1_400_000
        assert compute_tx_id(a3["partially_signed_tx"]) == a3["tx_id"]
