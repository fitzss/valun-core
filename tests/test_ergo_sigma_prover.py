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
    prove_cand_cor_dlog_sigma,
    prove_cand_dlog_sigma,
    prove_cor_dlog_sigma,
    prove_dht_sigma,
    prove_dlog_sigma,
    verify_cand_cor_dlog_sigma,
    verify_cand_dlog_sigma,
    verify_cor_dlog_sigma,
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
from valun_core.treasury import OWNER_TREASURY_ADDRESS, OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import StealthIdentity, decrypt_with_viewing_key, pedersen_commit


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


def test_cor_1of4_cds_ring_prove_and_verify() -> None:
    ring = [KeyPair.from_seed(f"valun-cor-ring-{i}".encode()) for i in range(4)]
    pks = [k.pubkey for k in ring]
    msg = b"valun-v15-anonymous-1-of-4-cds-ring-factoring"

    for real_idx in range(4):
        proof = prove_cor_dlog_sigma(real_idx, ring[real_idx].secret_bytes, pks, msg)
        assert len(proof) == 56 * 4
        assert verify_cor_dlog_sigma(pks, msg, proof) is True
        assert verify_cor_dlog_sigma(pks, msg + b"x", proof) is False
        tampered = bytearray(proof)
        tampered[-1] ^= 0x01
        assert verify_cor_dlog_sigma(pks, msg, bytes(tampered)) is False


def test_v16_dark_bank_full_lifecycle_and_l1_treasury_hijack_rejections(tmp_path: pathlib.Path) -> None:
    hot_kp = KeyPair.from_seed(b"valun-v16-lifecycle-hot")
    cold_kp = KeyPair.from_seed(b"valun-v16-lifecycle-cold")
    attacker_kp = KeyPair.from_seed(b"valun-v16-attacker")
    owner_treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    mn = ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None)

    with ValunNode(
        peer_id="v16-test-bank",
        db_path=str(tmp_path / "v16.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node:
        base = node.endpoint_url

        def post(path: str, body: dict) -> dict:
            req = urllib.request.Request(
                f"{base}{path}",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))

        # Check 138/138 Ergo 6.0.8 VM proofs in live status!
        with urllib.request.urlopen(f"{base}/bank/status", timeout=10) as resp:
            st = json.loads(resp.read().decode("utf-8"))
        assert st["smart_contracts"]["v14b_vm_proofs_passed"] == "53/53"
        assert st["smart_contracts"]["v14b_adversarial_rejections"] == 37
        assert st["smart_contracts"]["v16_vm_proofs_passed"] == "122/122"
        assert st["smart_contracts"]["v16_adversarial_rejections"] == 87
        assert st["smart_contracts"]["v17_vm_proofs_passed"] == "144/144"
        assert st["smart_contracts"]["v17_adversarial_rejections"] == 100
        assert st["smart_contracts"]["total_ergo6_vm_proofs"] == "1287/1287"

        nft_hex = "c1" * 32
        gen_c = post("/bank/mainnet/hot-sign/v16-genesis-commitment", {"vault_nft_id": nft_hex})
        assert gen_c["ok"] is True and len(gen_c["c_liab_0_hex"]) == 66
        r0 = node.bank_engine._derive_scalar(b"valun/v16/vault-genesis-r0/1", bytes.fromhex(nft_hex))
        c0 = bytes.fromhex(gen_c["c_liab_0_hex"])
        v16_tree = mn.v16_dark_bank_meta["ergo_tree_hex"]
        v15_bill_hash = bytes.fromhex(mn.v15_dark_bill_meta["ergo_tree_blake2b256"])
        avl0 = b"\x00" * 32
        v16_regs = {
            "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey + owner_treasury_pk),
            "R5": sigma_coll_long([5_000_000, 10_000_000, 100, 0, 0]),
            "R6": sigma_group_element(c0),
            "R7": sigma_coll_byte(v15_bill_hash),
            "R8": sigma_coll_byte(avl0),
        }
        v16_box = {
            "boxId": compute_ergo_box_id(
                value=17_500_000, ergo_tree_hex=v16_tree, creation_height=1_938_100,
                assets=[{"tokenId": nft_hex, "amount": 1}], registers=v16_regs, tx_id_hex="77" * 32, index=0,
            ).hex(),
            "value": 17_500_000,
            "ergoTree": v16_tree,
            "assets": [{"tokenId": nft_hex, "amount": 1}],
            "creationHeight": 1_938_100,
            "additionalRegisters": v16_regs,
        }

        # 1. Action 4: 100% Autonomous L1-Enforced Surplus Sweep (17.5M -> 15.0M + 1.5M to Fitz + 1M fee)!
        sw = post("/bank/mainnet/hot-sign/v16-treasury-sweep", {"vault_box": v16_box, "creation_height": 1_938_101})
        assert sw["ok"] is True and sw["fully_signed"] is True
        assert sw["owner_treasury_address"] == OWNER_TREASURY_ADDRESS
        assert sw["swept_to_owner_treasury_nanoerg"] == 1_500_000
        assert sw["post_sweep_vault_reserve_nanoerg"] == 15_000_000
        assert sw["signed_tx"]["outputs"][1]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX
        assert len(bytes.fromhex(sw["sigma_proof"]["proof_bytes_hex"])) == 88
        assert compute_tx_id(sw["signed_tx"]) == sw["tx_id"]

        # 2. Action 0: Blinded Underwrite (0 -> 1 active hidden bills, strictly ZERO vault outflow!)
        bearer = StealthIdentity.generate()
        sponsor_box = {
            "boxId": "88" * 32,
            "value": 4_000_000,
            "ergoTree": p2pk_ergo_tree_hex(cold_kp.pubkey),
            "assets": [],
            "creationHeight": 1_938_100,
            "additionalRegisters": {},
        }
        uw = post(
            "/bank/mainnet/hot-sign/v16-underwrite",
            {
                "vault_box": sw["new_vault_box"],
                "sponsor_utxos": [sponsor_box],
                "hidden_face_nanoerg": 5_000_000,
                "bill_collateral_nanoerg": 1_500_000,
                "recipient_spend_pubkey_hex": bearer.spend_kp.pubkey.hex(),
                "recipient_view_pubkey_hex": bearer.view_kp.pubkey.hex(),
                "work_spec": "v16-test-underwrite-bill",
                "creation_height": 1_938_102,
            },
        )
        assert uw["ok"] is True and uw["active_bills_after"] == 1 and uw["v16_range64_verified"] is True
        assert uw["new_vault_box"]["value"] == 15_000_000  # strictly zero vault ERG outflow!
        assert len(bytes.fromhex(uw["sigma_proof"]["proof_bytes_hex"])) == 88

        # 3. Action 1: Public ZK Solvency + AVL+ Anchor
        sol = post(
            "/bank/mainnet/hot-sign/v16-solvency",
            {"vault_box": uw["new_vault_box"], "sponsor_utxos": [sponsor_box], "creation_height": 1_938_103},
        )
        assert sol["ok"] is True and sol["disclosed_total_liabilities_nanoerg"] == 5_000_000
        assert len(bytes.fromhex(sol["sigma_proof"]["proof_bytes_hex"])) == 88

        # 4. Bearer decrypts R9 with Zcash viewing key -> recovers r_bill -> Action 3 Atomic Blinded Settlement & Recycling!
        bill_box = uw["new_bill_box"]
        pub_bill_regs = {
            "R4_ephemeral_pubkey_hex": bytes.fromhex(bill_box["additionalRegisters"]["R4"])[2:].hex(),
            "R5_stealth_one_time_pubkey_hex": bytes.fromhex(bill_box["additionalRegisters"]["R5"])[1:].hex(),
            "R6_pedersen_commitment_hex": bytes.fromhex(bill_box["additionalRegisters"]["R6"])[1:].hex(),
            "R8_salted_spec_hash_hex": bytes.fromhex(bill_box["additionalRegisters"]["R8"])[2:].hex(),
            "R9_encrypted_viewing_note_hex": bytes.fromhex(bill_box["additionalRegisters"]["R9"])[2:].hex(),
        }
        decrypted = decrypt_with_viewing_key(
            view_secret_bytes=bearer.view_kp.secret_bytes,
            spend_pubkey33=bearer.spend_kp.pubkey,
            public_registers=pub_bill_regs,
        )
        assert decrypted["belongs_to_viewing_key"] is True
        assert decrypted["amount_nanoerg"] == 5_000_000

        settle_sponsor = {
            "boxId": "89" * 32,
            "value": 6_000_000,
            "ergoTree": p2pk_ergo_tree_hex(cold_kp.pubkey),
            "assets": [],
            "creationHeight": 1_938_100,
            "additionalRegisters": {},
        }
        stl = post(
            "/bank/mainnet/hot-sign/v16-settle",
            {
                "vault_box": uw["new_vault_box"],
                "settled_bill_box": bill_box,
                "settled_face_nanoerg": decrypted["amount_nanoerg"],
                "bill_blinding_r_hex": decrypted["blinding_r_hex"],
                "sponsor_utxos": [settle_sponsor],
                "vault_compound_gain_nanoerg": 500_000,
                "creation_height": 1_938_104,
            },
        )
        assert stl["ok"] is True
        assert stl["active_bills_after"] == 0
        assert stl["total_bills_settled_after"] == 1
        assert stl["aggregate_liabilities_after_nanoerg"] == 0
        assert stl["settlement_payout_nanoerg"] == 5_000_000
        assert stl["compounded_net_gain_nanoerg"] == 500_000
        assert stl["partially_signed_tx"]["outputs"][0]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX
        assert stl["sigma_proof"]["input_index"] == 1
        assert len(bytes.fromhex(stl["sigma_proof"]["proof_bytes_hex"])) == 88
        assert compute_tx_id(stl["partially_signed_tx"]) == stl["tx_id"]

        # 5. Adversarial ProtocolBoundedBankSigner hijack tests (ALL must fail closed!)
        signer = node.bank_engine._require_hot_signer()
        hijack_tx = json.loads(json.dumps(sw["unsigned_tx"]))
        hijack_tx["outputs"][1]["ergoTree"] = p2pk_ergo_tree_hex(attacker_kp.pubkey)
        with pytest.raises(SigmaProverError) as exc1:
            signer.sign_v16_l1_treasury_sweep(vault_box=v16_box, unsigned_tx=hijack_tx, r_liab_scalar=r0, disclosed_total_liabilities_nanoerg=0)
        assert exc1.value.error_code == "E_TREASURY_HIJACK_BLOCKED"

        rogue3_tx = json.loads(json.dumps(sw["unsigned_tx"]))
        rogue3_tx["outputs"][2]["ergoTree"] = p2pk_ergo_tree_hex(attacker_kp.pubkey)
        with pytest.raises(SigmaProverError) as exc2:
            signer.sign_v16_l1_treasury_sweep(vault_box=v16_box, unsigned_tx=rogue3_tx, r_liab_scalar=r0, disclosed_total_liabilities_nanoerg=0)
        assert exc2.value.error_code == "E_ROGUE_THIRD_OUTPUT"

        fee_burn_tx = json.loads(json.dumps(sw["unsigned_tx"]))
        fee_burn_tx["outputs"][2]["value"] = 6_000_000
        with pytest.raises(SigmaProverError) as exc3:
            signer.sign_v16_l1_treasury_sweep(vault_box=v16_box, unsigned_tx=fee_burn_tx, r_liab_scalar=r0, disclosed_total_liabilities_nanoerg=0)
        assert exc3.value.error_code == "E_EXCESSIVE_MINER_FEE"

        insolvent_tx = json.loads(json.dumps(sw["unsigned_tx"]))
        insolvent_tx["outputs"][0]["value"] = 14_999_999
        with pytest.raises(SigmaProverError) as exc4:
            signer.sign_v16_l1_treasury_sweep(vault_box=v16_box, unsigned_tx=insolvent_tx, r_liab_scalar=r0, disclosed_total_liabilities_nanoerg=0)
        assert exc4.value.error_code == "E_INSOLVENT_SWEEP"


def test_v17_batch_lifecycle_cor_ring_factor_and_autonomous_keeper_daemon(tmp_path: pathlib.Path) -> None:
    from valun_core.ergo_mainnet import decode_v15_dark_bill_box, decode_v17_dark_bank_box
    from valun_core.zk_privacy import recover_stealth_spend_keypair

    hot_kp = KeyPair.from_seed(b"valun-v17-lifecycle-hot")
    cold_kp = KeyPair.from_seed(b"valun-v17-lifecycle-cold")
    owner_treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    mn = ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None)

    with ValunNode(
        peer_id="v17-keeper-test",
        db_path=str(tmp_path / "v17.db"),
        bank_keypair=hot_kp,
        owner_pubkey=cold_kp.pubkey,
        host="127.0.0.1",
        port=0,
        mainnet_client=mn,
    ) as node:
        base = node.endpoint_url

        def post(path: str, body: dict) -> dict:
            req = urllib.request.Request(
                f"{base}{path}",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))

        # 1. V17 Genesis Commitment & Vault Box (7.5M reserve, minFloor=2M, sweepBuffer=3M)
        nft_hex = "d7" * 32
        gen_c = post("/bank/mainnet/hot-sign/v17-genesis-commitment", {"vault_nft_id": nft_hex})
        assert gen_c["ok"] is True and len(gen_c["c_liab_0_hex"]) == 66
        c0 = bytes.fromhex(gen_c["c_liab_0_hex"])
        v17_tree = mn.v17_dark_bank_meta["ergo_tree_hex"]
        r7_hashes = bytes.fromhex(mn.v17_batch_bill_meta["ergo_tree_blake2b256"]) + bytes.fromhex(mn.v14_btc_bill_meta["ergo_tree_blake2b256"])
        v17_regs = {
            "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey + owner_treasury_pk),
            "R5": sigma_coll_long([2_000_000, 3_000_000, 100, 0, 0, 0]),
            "R6": sigma_group_element(c0),
            "R7": sigma_coll_byte(r7_hashes),
            "R8": sigma_coll_byte(b"\x00" * 32),
        }
        v17_box = {
            "boxId": compute_ergo_box_id(
                value=7_500_000, ergo_tree_hex=v17_tree, creation_height=1_938_200,
                assets=[{"tokenId": nft_hex, "amount": 1}], registers=v17_regs, tx_id_hex="61" * 32, index=0,
            ).hex(),
            "value": 7_500_000,
            "ergoTree": v17_tree,
            "assets": [{"tokenId": nft_hex, "amount": 1}],
            "creationHeight": 1_938_200,
            "additionalRegisters": v17_regs,
        }
        dec0 = decode_v17_dark_bank_box(
            v17_box,
            expected_v17_bill_hash=mn.v17_batch_bill_meta["ergo_tree_blake2b256"],
            expected_v14_bill_hash=mn.v14_btc_bill_meta["ergo_tree_blake2b256"],
        )
        assert dec0["valid_v17_dark_bank"] is True and dec0["invariants_ok"] is True and dec0["owner_treasury_pinned"] is True

        # 2. V17 Action 0: K=2 Multi-Bill Atomic Batch Blinded Underwrite (0 vault outflow!)
        bearer_a = StealthIdentity.generate()
        bearer_b = StealthIdentity.generate()
        sponsor_box = {
            "boxId": "62" * 32,
            "value": 4_000_000,
            "ergoTree": p2pk_ergo_tree_hex(cold_kp.pubkey),
            "assets": [],
            "creationHeight": 1_938_200,
            "additionalRegisters": {},
        }
        uw = post(
            "/bank/mainnet/hot-sign/v17-batch-underwrite",
            {
                "vault_box": v17_box,
                "sponsor_utxos": [sponsor_box],
                "bills": [
                    {
                        "hidden_face_nanoerg": 1_000_000,
                        "bill_collateral_nanoerg": 1_500_000,
                        "recipient_spend_pubkey_hex": bearer_a.spend_kp.pubkey.hex(),
                        "recipient_view_pubkey_hex": bearer_a.view_kp.pubkey.hex(),
                        "work_spec": "v17-batch-bill-a",
                    },
                    {
                        "hidden_face_nanoerg": 1_500_000,
                        "bill_collateral_nanoerg": 1_500_000,
                        "recipient_spend_pubkey_hex": bearer_b.spend_kp.pubkey.hex(),
                        "recipient_view_pubkey_hex": bearer_b.view_kp.pubkey.hex(),
                        "work_spec": "v17-batch-bill-b",
                    },
                ],
                "creation_height": 1_938_201,
            },
        )
        assert uw["ok"] is True and uw["batch_size"] == 2 and uw["active_bills_after"] == 2
        assert uw["new_vault_box"]["value"] == 7_500_000
        assert len(uw["new_bill_boxes"]) == 2
        assert len(bytes.fromhex(uw["sigma_proof"]["proof_bytes_hex"])) == 88

        # 3. V15Path2CORRingFactorer: consensus-exact 256B CAND(COR(4), ProveDlog(stealthPk)) proof!
        bill_a, bill_b = uw["new_bill_boxes"]
        ephem_a = bytes.fromhex(bill_a["additionalRegisters"]["R4"])[2:]
        stealth_kp_a = recover_stealth_spend_keypair(
            spend_secret_bytes=bearer_a.spend_kp.secret_bytes,
            view_secret_bytes=bearer_a.view_kp.secret_bytes,
            ephemeral_r33=ephem_a,
        )
        ring_unsigned_tx = {
            "inputs": [{"boxId": bill_a["boxId"], "extension": {"0": sigma_byte(2)}}],
            "dataInputs": [],
            "outputs": [
                {
                    "value": 1_500_000,
                    "ergoTree": bill_a["ergoTree"],
                    "assets": [],
                    "creationHeight": 1_938_202,
                    "additionalRegisters": {
                        **bill_a["additionalRegisters"],
                        "R5": sigma_group_element(hot_kp.pubkey),
                    },
                }
            ],
        }
        rf = post(
            "/bank/mainnet/hot-sign/v15-ring-factor",
            {
                "bill_box": bill_a,
                "unsigned_tx": ring_unsigned_tx,
                "bearer_stealth_secret_hex": stealth_kp_a.secret_bytes.hex(),
            },
        )
        assert rf["ok"] is True and rf["proof_bytes_len"] == 256
        from valun_core.ergo_sigma_prover import tx_bytes_to_sign

        assert verify_cand_cor_dlog_sigma(
            [
                KeyPair.from_seed(b"valun/v15/live-house-ring/0").pubkey,
                KeyPair.from_seed(b"valun/v15/live-house-ring/1").pubkey,
                hot_kp.pubkey,
                KeyPair.from_seed(b"valun/v15/live-house-ring/3").pubkey,
            ],
            stealth_kp_a.pubkey,
            tx_bytes_to_sign(ring_unsigned_tx),
            bytes.fromhex(rf["sigma_proof"]["proof_bytes_hex"]),
        ) is True

        # 4. V17 Action 3: K=2 Multi-Bill Atomic Batch Settlement & Capital Recycling (7.5M -> 9.5M, active 2 -> 0!)
        settled_items = []
        for bbox, bearer in ((bill_a, bearer_a), (bill_b, bearer_b)):
            pub_regs = {
                "R4_ephemeral_pubkey_hex": bytes.fromhex(bbox["additionalRegisters"]["R4"])[2:].hex(),
                "R5_stealth_one_time_pubkey_hex": bytes.fromhex(bbox["additionalRegisters"]["R5"])[1:].hex(),
                "R6_pedersen_commitment_hex": bytes.fromhex(bbox["additionalRegisters"]["R6"])[1:].hex(),
                "R8_salted_spec_hash_hex": bytes.fromhex(bbox["additionalRegisters"]["R8"])[2:].hex(),
                "R9_encrypted_viewing_note_hex": bytes.fromhex(bbox["additionalRegisters"]["R9"])[2:].hex(),
            }
            dec_b = decrypt_with_viewing_key(
                view_secret_bytes=bearer.view_kp.secret_bytes,
                spend_pubkey33=bearer.spend_kp.pubkey,
                public_registers=pub_regs,
            )
            assert dec_b["belongs_to_viewing_key"] is True
            settled_items.append({
                "bill_box": bbox,
                "settled_face_nanoerg": dec_b["amount_nanoerg"],
                "bill_blinding_r_hex": dec_b["blinding_r_hex"],
            })
        stl = post(
            "/bank/mainnet/hot-sign/v17-batch-settle",
            {"vault_box": uw["new_vault_box"], "settled_bills": settled_items, "creation_height": 1_938_202},
        )
        assert stl["ok"] is True and stl["batch_size"] == 2
        assert stl["active_bills_after"] == 0 and stl["total_bills_settled_after"] == 2
        assert stl["compounded_net_gain_nanoerg"] == 2_000_000
        assert stl["new_vault_box"]["value"] == 9_500_000
        # Stateless restart recovery: active_bills==0 re-anchored R6 directly to C_liab_0!
        assert stl["new_vault_box"]["additionalRegisters"]["R6"] == sigma_group_element(c0)

        # 5. AutonomousBankKeeper: fail-closed on degraded quorum + detects 2 ring-factorable bills + dry-run sweep!
        dec_compounded = decode_v17_dark_bank_box(
            stl["new_vault_box"],
            expected_v17_bill_hash=mn.v17_batch_bill_meta["ergo_tree_blake2b256"],
            expected_v14_bill_hash=mn.v14_btc_bill_meta["ergo_tree_blake2b256"],
        )
        dec_bills = [decode_v15_dark_bill_box(bill_a), decode_v15_dark_bill_box(bill_b)]

        degraded_tick = node.keeper.run_tick(
            allow_broadcast=False,
            snapshot_override={
                "mainnet_height": 1_938_203,
                "consensus": {"sources_reachable": 1, "invariants_clean": True},
                "live_v17_dark_banks": [dec_compounded],
                "live_v17_dark_bills": dec_bills,
            },
        )
        assert degraded_tick["action_taken"] == "CIRCUIT_BREAKER_HOLD_QUORUM_OR_INVARIANT"

        ready_tick = node.keeper.run_tick(
            allow_broadcast=False,
            bypass_cooldown=True,
            override_cushion_nanoerg=2_000_000,
            snapshot_override={
                "mainnet_height": 1_938_203,
                "consensus": {"sources_reachable": 3, "invariants_clean": True},
                "live_v17_dark_banks": [dec_compounded],
                "live_v17_dark_bills": dec_bills,
            },
        )
        assert ready_tick["action_taken"] == "SWEEP_READY_DRY_RUN"
        assert ready_tick["ring_factorable_bills"] == 2
        assert ready_tick["sweep_detail"]["eligible_sweep_nanoerg"] == 1_500_000

        # 6. V17 Action 4 L1-Enforced Surplus Sweep (9.5M -> 7.0M + 1.5M to Fitz + 1.0M fee) + GET /bank/keeper
        sw17 = post(
            "/bank/mainnet/hot-sign/v17-treasury-sweep",
            {"vault_box": stl["new_vault_box"], "sweep_nanoerg": 1_500_000, "creation_height": 1_938_203},
        )
        assert sw17["ok"] is True and sw17["fully_signed"] is True
        assert sw17["swept_to_owner_treasury_nanoerg"] == 1_500_000
        assert sw17["post_sweep_vault_reserve_nanoerg"] == 7_000_000
        assert sw17["signed_tx"]["outputs"][1]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX

        with urllib.request.urlopen(f"{base}/bank/keeper", timeout=10) as resp:
            kstat = json.loads(resp.read().decode("utf-8"))
        assert kstat["ok"] is True and kstat["ticks_completed"] >= 2
        assert kstat["owner_treasury_address"] == OWNER_TREASURY_ADDRESS
