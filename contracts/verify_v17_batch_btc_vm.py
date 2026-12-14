"""Formal & Adversarial Ergo 6.0.8 Sigma VM Verification for V17 Multi-Bill Batch Dark-Pool Clearing Bank,
V17 Batchable Dark-Pool Bill, and On-Chain V14 <-> V17 Real Bitcoin-SPV Clearing Bridge!

Boots real unmodified `ergo-6.0.8.jar` offline (127.0.0.1, zero peers) and executes 20 real Sigma VM
scenarios (9 happy-path cross-contract proofs + 11 brutal adversarial exploit rejections):
  1.  V17 Action 0: 2-Bill Atomic Batch Blinded Underwrite (`0 -> 2` active hidden bills in 1 TX, 0 vault outflow!)
  2.  Adv 1       : Action 0 Off-Book Bill Omission (folding only 1 of 2 bills into R6) -> REJECTED
  3.  Adv 2       : Action 0 Vault Reserve Drain (`selfOut.value < SELF.value`) -> REJECTED
  4.  V17 Action 1: Public ZK Solvency + Scorex AVL+ Anchor over 2 hidden bills (`2.5M` aggregate hidden liab)
  5.  Adv 3       : Action 1 Insolvent Bank Attestation -> REJECTED
  6.  V17 Action 2: Owner Cold-Key Sovereign Custody (`ProveDlog(ownerColdPk)`)
  7.  V17 Action 3: 2-Bill Atomic Batch Blinded Settlement & Capital Recycling (`2 -> 0` active, `0 -> 2` settled, `+2.0M` gain!)
  8.  V17 Bill #A : Same Batch TX evaluating `v17_batchable_dark_pool_bill.es` Path 1 at `INPUTS(1)` w/ V17 Vault at `OUTPUTS(0)` -> CAND(2)!
  9.  V17 Bill #B : Same Batch TX evaluating `v17_batchable_dark_pool_bill.es` Path 1 at `INPUTS(2)` w/ V17 Vault at `OUTPUTS(0)` -> CAND(2)!
  10. Adv 4       : Action 3 Forged Batch Liability Erasure -> REJECTED
  11. Adv 5       : Action 3 Vault Drain (`selfOut.value < SELF.value`) -> REJECTED
  12. V17 Action 4: Autonomous L1-Enforced Surplus Sweep to Immutable `ownerTreasuryPk` (`9gbECjw7...R2Ghe4`)
  13. Adv 6       : Action 4 Compromised Hot Key Redirects Sweep to Attacker -> REJECTED
  14. Adv 7       : Action 4 Rogue 3rd Output -> REJECTED
  15. Adv 8       : Action 4 Fake 10 ERG Miner Fee Burn -> REJECTED
  16. Adv 9       : Action 4 Insolvent Sweep -> REJECTED
  17. V17 Action 5: REAL Bitcoin Mainnet Block #980,061 SPV Bridge (`INPUTS(1)` V17 Bank, 0B permissionless proof!)
  18. V14 Path 1  : SAME Atomic Bridge TX evaluating UNMODIFIED `v14_btc_settled_real_bill.es` (`treeVersion=3`, `INPUTS(0)`, 0B proof!)
  19. Adv 10      : Action 5 Fake BitcoinHeaderRelay NFT Spoof -> REJECTED
  20. Adv 11      : Action 5 Collateral Diverted Away From Immutable `ownerTreasuryPk` -> REJECTED

Writes `contracts/V17_BATCH_BTC_VM_PROOFS.json` and syncs V17 contracts + manifest + proofs into `valun_core/package_data/`.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_avl_tree,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
    sigma_long,
)
from valun_core.schnorr import G, KeyPair, N, _point_mul, encode_point
from valun_core.treasury import OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import StealthIdentity, create_shielded_dark_pool_bill, pedersen_commit

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
FIXTURE_PATH = CONTRACTS_DIR / "btc_mainnet_980061_spv_fixture.json"
PROOFS_OUT = CONTRACTS_DIR / "V17_BATCH_BTC_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = 19077
P2P_PORT = 19054
API_KEY = "valun-v17-batch-btc-vm"
RSBTC_TOKEN_ID = "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0"
USE_TOKEN_ID = "a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669"


def build_single_entry_scorex_avl(key8: bytes, val96: bytes) -> tuple[bytes, bytes]:
    neg_inf = b"\x00" * 8
    pos_inf = b"\xff" * 8
    left_label = blake2b256(b"\x00" + neg_inf + (b"\x00" * 96) + key8)
    right_label = blake2b256(b"\x00" + key8 + val96 + pos_inf)
    root_label = blake2b256(b"\x01\x00" + left_label + right_label)
    digest33 = root_label + b"\x01"
    proof = bytes([3]) + left_label + bytes([2]) + key8 + pos_inf + val96 + bytes([0, 4, 0])
    return digest33, proof


def http_json(method: str, path: str, payload: dict | None = None, timeout: float = 20.0) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"api_key": API_KEY, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw
    except (urllib.error.URLError, OSError) as exc:
        return 0, str(exc)


def sigma_kind(val: dict) -> str:
    if "condition" in val:
        return f"TrivialProp({val['condition']})"
    if "op" in val:
        op_map = {152: "CAND", -106: "CAND", 151: "COR", -105: "COR", -51: "ProveDlog", 205: "ProveDlog"}
        name = op_map.get(val["op"], str(val["op"]))
        if name == "ProveDlog" and "h" in val:
            return f"ProveDlog({val['h'][:12]}...)"
        return f"{name}({len(val.get('args', []))})"
    if "h" in val:
        return f"ProveDlog({val['h'][:12]}...)"
    return str(val)[:60]


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    c = manifest["contracts"]
    v17_bank_tree = c["v17_btc_spv_batch_dark_bank.es"]["ergo_tree_hex"]
    v17_bill_tree = c["v17_batchable_dark_pool_bill.es"]["ergo_tree_hex"]
    v14_bill_tree = c["v14_btc_settled_real_bill.es"]["ergo_tree_hex"]
    v17_bill_hash = blake2b256(bytes.fromhex(v17_bill_tree))
    v14_bill_hash = blake2b256(bytes.fromhex(v14_bill_tree))
    dual_pins64 = v17_bill_hash + v14_bill_hash

    v17_bank_src = (CONTRACTS_DIR / "v17_btc_spv_batch_dark_bank.es").read_text(encoding="utf-8")
    v17_bill_src = (CONTRACTS_DIR / "v17_batchable_dark_pool_bill.es").read_text(encoding="utf-8")
    v14_bill_src = (CONTRACTS_DIR / "v14_btc_settled_real_bill.es").read_text(encoding="utf-8")

    cold_kp = KeyPair.from_seed(b"v17-vm-owner-cold")
    hot_kp = KeyPair.from_seed(b"v17-vm-bank-hot")
    attacker_kp = KeyPair.from_seed(b"v17-vm-attacker")
    agent_kp = KeyPair.from_seed(b"v17-vm-btc-beneficiary")
    owner_treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    keys99 = cold_kp.pubkey + hot_kp.pubkey + owner_treasury_pk
    nft_id = "cd" * 32
    avl0 = blake2b256(b"v17-avl-0")
    avl1 = blake2b256(b"v17-avl-1")
    h_cur = 1_938_200

    # Two shielded batchable bills (Bill A = 1.0M face, Bill B = 1.5M face -> total hidden 2.5M)
    c0, r0 = pedersen_commit(0)
    r0_pt = encode_point(_point_mul(r0, G))

    def mk_bill(face: int, spec: str, tx_hex: str, idx: int) -> tuple[dict, bytes, int]:
        sid = StealthIdentity.generate()
        sh = create_shielded_dark_pool_bill(
            recipient_spend_pubkey33=sid.spend_kp.pubkey,
            recipient_view_pubkey33=sid.view_kp.pubkey,
            amount_nanoerg=face,
            work_spec=spec,
        )
        pub = sh["public_onchain_box_registers"]
        c_b = bytes.fromhex(pub["R6_pedersen_commitment_hex"])
        r_b = int(sh["sender_private_witness"]["blinding_r_hex"], 16)
        regs = {
            "R4": sigma_coll_byte(bytes.fromhex(pub["R4_ephemeral_pubkey_hex"])),
            "R5": sigma_group_element(bytes.fromhex(pub["R5_stealth_one_time_pubkey_hex"])),
            "R6": sigma_group_element(c_b),
            "R7": sigma_coll_group_element([bytes.fromhex(x) for x in pub["R7_acceptance_ring_pubkeys_hex"]]),
            "R8": sigma_coll_byte(bytes.fromhex(pub["R8_salted_spec_hash_hex"])),
            "R9": sigma_coll_byte(bytes.fromhex(pub["R9_encrypted_viewing_note_hex"])),
        }
        box = make_ergo_box(value=1_500_000, ergo_tree_hex=v17_bill_tree, creation_height=h_cur - 5, registers=regs, tx_id_hex=tx_hex, index=idx)
        return box, c_b, r_b

    bill_a, c_a, r_a = mk_bill(1_000_000, "v17-batch-bill-a", "31" * 32, 1)
    bill_b, c_b, r_b = mk_bill(1_500_000, "v17-batch-bill-b", "32" * 32, 2)
    r_a_pt = encode_point(_point_mul(r_a, G))
    r_b_pt = encode_point(_point_mul(r_b, G))

    dr_add_kp = KeyPair.from_seed(b"v17-dr-add")
    dr_add = int.from_bytes(dr_add_kp.secret_bytes, "big")
    r_batch = (r0 + r_a + r_b + dr_add) % N
    c_batch, _ = pedersen_commit(2_500_000, r_batch)
    r_batch_pt = encode_point(_point_mul(r_batch, G))

    c_only_a, _ = pedersen_commit(1_000_000, (r0 + r_a + dr_add) % N)

    dr_sub_kp = KeyPair.from_seed(b"v17-dr-sub")
    dr_sub = int.from_bytes(dr_sub_kp.secret_bytes, "big")
    r_after = (r_batch - r_a - r_b - dr_sub) % N
    c_after, _ = pedersen_commit(0, r_after)

    def make_v17_box(val: int, active: int, settled: int, btc_settled: int, c_liab: bytes, avl: bytes, tx_hex: str = "11" * 32, idx: int = 0) -> dict:
        return make_ergo_box(
            value=val,
            ergo_tree_hex=v17_bank_tree,
            creation_height=h_cur - 10,
            assets=[{"tokenId": nft_id, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(keys99),
                "R5": sigma_coll_long([2_000_000, 3_000_000, 100, active, settled, btc_settled]),
                "R6": sigma_group_element(c_liab),
                "R7": sigma_coll_byte(dual_pins64),
                "R8": sigma_coll_byte(avl),
            },
            tx_id_hex=tx_hex,
            index=idx,
        )

    v17_gen = make_v17_box(7_500_000, 0, 0, 0, c0, avl0, "10" * 32)
    v17_active2 = make_v17_box(7_500_000, 2, 0, 0, c_batch, avl0, "20" * 32)
    v17_compounded = make_v17_box(9_500_000, 0, 2, 0, c_after, avl1, "21" * 32)
    fee_box = make_ergo_box(value=1_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, tx_id_hex="44" * 32, index=3)
    treasury_out = make_ergo_box(value=1_500_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur, tx_id_hex="55" * 32, index=1)
    attacker_out = make_ergo_box(value=1_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, tx_id_hex="66" * 32, index=1)

    # Real Bitcoin Mainnet Block #980,061 SPV Bridge Fixture (`e6e78b76...`, 18,856 sats, depth 13)
    fix = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    btc_height = int(fix["btc_height"])
    tx_index = int(fix["tx_index"])
    target_vout = int(fix["target_vout"])
    paid_sats = int(fix["value_sats"])
    expected_spk = bytes.fromhex(fix["scriptpubkey_hex"])
    raw_header = bytes.fromhex(fix["header_hex"])
    block_hash_internal = hashlib.sha256(hashlib.sha256(raw_header).digest()).digest()
    merkle_root_internal = raw_header[36:68]
    stripped_tx = bytes.fromhex(fix["stripped_tx_hex"])
    tx_sibs = b"".join(bytes.fromhex(h)[::-1] for h in fix["tx_merkle_branch"])
    cb_stripped = bytes.fromhex(fix["coinbase_stripped_hex"])
    cb_sibs = b"".join(bytes.fromhex(h)[::-1] for h in fix["coinbase_merkle_branch"])
    cb_packed = struct.pack(">H", len(cb_stripped)) + cb_stripped + cb_sibs

    key8 = struct.pack(">Q", btc_height + 1)
    cum_work32 = (1 << 80).to_bytes(32, "big")
    val96 = block_hash_internal + merkle_root_internal + cum_work32
    avl_digest33, avl_lookup_proof = build_single_entry_scorex_avl(key8, val96)
    meta_and_avl = struct.pack(">QQQ", btc_height, tx_index, target_vout) + avl_lookup_proof

    relay_nft = blake2b256(b"valun-bitcoin-header-relay-nft-mainnet").hex()
    fake_relay_nft = blake2b256(b"fake-relay-nft").hex()
    relay_box = make_ergo_box(
        value=10_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(cold_kp.pubkey), creation_height=h_cur - 50,
        assets=[{"tokenId": relay_nft, "amount": 1}],
        registers={
            "R4": sigma_coll_byte(block_hash_internal),
            "R5": sigma_coll_long([btc_height + 6, 0x1702D0A3, 1796000000]),
            "R6": sigma_coll_long([1797200000]),
            "R7": sigma_coll_byte(cum_work32),
            "R8": sigma_avl_tree(avl_digest33, tree_flags=0x07, key_length=8, value_length_opt=96),
        },
        tx_id_hex="d1" * 32, index=0,
    )
    fake_relay_box = make_ergo_box(
        value=10_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur - 50,
        assets=[{"tokenId": fake_relay_nft, "amount": 1}],
        registers=relay_box["additionalRegisters"], tx_id_hex="d2" * 32, index=0,
    )
    v14_tokens = [{"tokenId": RSBTC_TOKEN_ID, "amount": paid_sats}, {"tokenId": USE_TOKEN_ID, "amount": 25_000}]
    owner_prop_hash = blake2b256(bytes.fromhex(OWNER_TREASURY_ERGO_TREE_HEX))
    agent_prop_hash = blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(agent_kp.pubkey)))
    v14_bill_box = make_ergo_box(
        value=5_000_000, ergo_tree_hex=v14_bill_tree, creation_height=h_cur - 20, assets=v14_tokens,
        registers={
            "R4": sigma_coll_byte(expected_spk),
            "R5": sigma_coll_long([paid_sats, 6, btc_height - 1, h_cur + 500, 0]),
            "R6": sigma_coll_byte(owner_treasury_pk + agent_kp.pubkey),
            "R7": sigma_coll_byte(owner_prop_hash + agent_prop_hash),
            "R8": sigma_coll_byte(bytes.fromhex(relay_nft)),
            "R9": sigma_coll_byte(blake2b256(b"valun/v17/btc-spv-bridge-bill")),
        },
        tx_id_hex="d3" * 32, index=0,
    )
    v14_owner_release_out = make_ergo_box(
        value=5_000_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur, assets=v14_tokens, tx_id_hex="d4" * 32, index=0
    )
    v14_attacker_release_out = make_ergo_box(
        value=5_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, assets=v14_tokens, tx_id_hex="d5" * 32, index=0
    )
    v17_after_btc = make_v17_box(7_500_000, 0, 1, 1, c0, avl0, "d6" * 32, idx=1)
    v14_spv_ext = {
        "0": sigma_coll_byte(stripped_tx),
        "1": sigma_coll_byte(tx_sibs),
        "2": sigma_coll_byte(cb_packed),
        "3": sigma_coll_byte(meta_and_avl),
        "4": sigma_byte(1),
    }

    def _ctx(*, self_box: dict, inputs: list[dict], outputs: list[dict], extension: dict, data_inputs: list[dict] | None = None) -> dict:
        idx = next(i for i, b in enumerate(inputs) if b["boxId"] == self_box["boxId"])
        return make_ergo_like_context(height=h_cur, boxes_to_spend=inputs, data_boxes=data_inputs or [], outputs=outputs, self_index=idx, extension=extension)

    # Tuple: (name, script_src, tree_ver, expect_ok, ctx)
    batch_settle_inputs = [v17_active2, bill_a, bill_b]
    batch_settle_outputs = [v17_compounded, fee_box]
    btc_bridge_inputs = [v14_bill_box, v17_gen]
    btc_bridge_outputs = [v14_owner_release_out, v17_after_btc, fee_box]

    scenarios: list[tuple[str, str, int, bool, dict]] = [
        # 1..3: Batch Underwrite (K=2 bills in 1 TX) + 2 exploits
        ("v17_action0_batch2_blinded_underwrite", v17_bank_src, 1, True, _ctx(
            self_box=v17_gen, inputs=[v17_gen], outputs=[v17_active2, bill_a, bill_b, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_add_kp.pubkey)},
        )),
        ("adv1_action0_batch_offbook_omission_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=[v17_gen], outputs=[make_v17_box(7_500_000, 2, 0, 0, c_only_a, avl0, "e1" * 32), bill_a, bill_b, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_add_kp.pubkey)},
        )),
        ("adv2_action0_batch_vault_drain_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=[v17_gen], outputs=[make_v17_box(6_500_000, 2, 0, 0, c_batch, avl0, "e2" * 32), bill_a, bill_b, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_add_kp.pubkey)},
        )),
        # 4..5: Public ZK Solvency + AVL+ over 2 hidden bills + exploit
        ("v17_action1_public_zk_solvency_over_batch2", v17_bank_src, 1, True, _ctx(
            self_box=v17_active2, inputs=[v17_active2], outputs=[make_v17_box(7_500_000, 2, 0, 0, c_batch, avl1, "e3" * 32)],
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_batch_pt), "2": sigma_long(2_500_000)},
        )),
        ("adv3_action1_insolvent_rejected", v17_bank_src, 1, False, _ctx(
            self_box=make_v17_box(4_000_000, 2, 0, 0, c_batch, avl0, "e4" * 32),
            inputs=[make_v17_box(4_000_000, 2, 0, 0, c_batch, avl0, "e4" * 32)],
            outputs=[make_v17_box(4_000_000, 2, 0, 0, c_batch, avl1, "e5" * 32)],
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_batch_pt), "2": sigma_long(2_500_000)},
        )),
        # 6: Owner cold key
        ("v17_action2_owner_cold_sovereign_control", v17_bank_src, 1, True, _ctx(
            self_box=v17_gen, inputs=[v17_gen],
            outputs=[make_ergo_box(value=6_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(cold_kp.pubkey), creation_height=h_cur, assets=[{"tokenId": nft_id, "amount": 1}], tx_id_hex="e6" * 32, index=0), fee_box],
            extension={"0": sigma_byte(2)},
        )),
        # 7..11: 2-Bill Atomic Batch Settlement & Recycling (ALL 3 INPUTS verified in real Scala ergo-6.0.8!) + 2 exploits
        ("v17_action3_batch2_atomic_settle_bank_input0", v17_bank_src, 1, True, _ctx(
            self_box=v17_active2, inputs=batch_settle_inputs, outputs=batch_settle_outputs,
            extension={"0": sigma_byte(3), "1": sigma_group_element(dr_sub_kp.pubkey)},
        )),
        ("v17_bill_path1_batch_member_A_input1_scala_safe", v17_bill_src, 1, True, _ctx(
            self_box=bill_a, inputs=batch_settle_inputs, outputs=batch_settle_outputs,
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_a_pt), "2": sigma_long(1_000_000)},
        )),
        ("v17_bill_path1_batch_member_B_input2_scala_safe", v17_bill_src, 1, True, _ctx(
            self_box=bill_b, inputs=batch_settle_inputs, outputs=batch_settle_outputs,
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_b_pt), "2": sigma_long(1_500_000)},
        )),
        ("adv4_action3_batch_forged_liability_erasure", v17_bank_src, 1, False, _ctx(
            self_box=v17_active2, inputs=batch_settle_inputs, outputs=[make_v17_box(9_500_000, 0, 2, 0, c0, avl1, "e7" * 32), fee_box],
            extension={"0": sigma_byte(3), "1": sigma_group_element(dr_sub_kp.pubkey)},
        )),
        ("adv5_action3_batch_vault_drain_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_active2, inputs=batch_settle_inputs, outputs=[make_v17_box(7_499_999, 0, 2, 0, c_after, avl1, "e8" * 32), fee_box],
            extension={"0": sigma_byte(3), "1": sigma_group_element(dr_sub_kp.pubkey)},
        )),
        # 12..16: Action 4 L1-Enforced Autonomous Treasury Sweep + 4 exploits
        ("v17_action4_autonomous_l1_treasury_sweep", v17_bank_src, 1, True, _ctx(
            self_box=v17_gen, inputs=[v17_gen], outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, "e9" * 32), treasury_out, fee_box],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        )),
        ("adv6_action4_attacker_redirect_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=[v17_gen], outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, "ea" * 32), attacker_out, fee_box],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        )),
        ("adv7_action4_rogue_third_output_rejected", v17_bank_src, 1, False, _ctx(
            self_box=make_v17_box(15_000_000, 0, 0, 0, c0, avl0, "eb" * 32),
            inputs=[make_v17_box(15_000_000, 0, 0, 0, c0, avl0, "eb" * 32)],
            outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, "ec" * 32), treasury_out, make_ergo_box(value=8_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, tx_id_hex="ed" * 32, index=2)],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        )),
        ("adv8_action4_excessive_fee_burn_rejected", v17_bank_src, 1, False, _ctx(
            self_box=make_v17_box(20_000_000, 0, 0, 0, c0, avl0, "ee" * 32),
            inputs=[make_v17_box(20_000_000, 0, 0, 0, c0, avl0, "ee" * 32)],
            outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, "ef" * 32), treasury_out, make_ergo_box(value=10_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, tx_id_hex="f0" * 32, index=2)],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        )),
        ("adv9_action4_insolvent_sweep_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_active2, inputs=[v17_active2], outputs=[make_v17_box(5_000_000, 2, 0, 0, c_batch, avl1, "f1" * 32), treasury_out, fee_box],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r_batch_pt), "2": sigma_long(2_500_000)},
        )),
        # 17..20: REAL Bitcoin Mainnet Block #980,061 V14 <-> V17 Atomic SPV Clearing Bridge (0B proofs!) + 2 exploits
        ("v17_action5_v14_btc_spv_bridge_bank_input1_0B", v17_bank_src, 1, True, _ctx(
            self_box=v17_gen, inputs=btc_bridge_inputs, outputs=btc_bridge_outputs, data_inputs=[relay_box],
            extension={"0": sigma_byte(5)},
        )),
        ("v14_path1_real_btc_980061_spv_bridge_input0_0B", v14_bill_src, 3, True, _ctx(
            self_box=v14_bill_box, inputs=btc_bridge_inputs, outputs=btc_bridge_outputs, data_inputs=[relay_box],
            extension=v14_spv_ext,
        )),
        ("adv10_action5_fake_btc_relay_nft_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=btc_bridge_inputs, outputs=btc_bridge_outputs, data_inputs=[fake_relay_box],
            extension={"0": sigma_byte(5)},
        )),
        ("adv11_action5_collateral_diverted_from_owner_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=btc_bridge_inputs, outputs=[v14_attacker_release_out, v17_after_btc, fee_box], data_inputs=[relay_box],
            extension={"0": sigma_byte(5)},
        )),
    ]

    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-v17-vm-") as tmp:
        tp = pathlib.Path(tmp)
        (tp / "data").mkdir(parents=True, exist_ok=True)
        conf_path = tp / "offline.conf"
        conf_path.write_text(
            f"""
ergo {{
  directory = "{(tp / 'data').as_posix()}"
  node {{
    mining = false
    offlineGeneration = true
    useExternalMiner = false
  }}
}}
scorex {{
  network {{
    bindAddress = "127.0.0.1:{P2P_PORT}"
    knownPeers = []
    maxConnections = 0
  }}
  restApi {{
    bindAddress = "127.0.0.1:{API_PORT}"
    apiKeyHash = "{api_key_hash}"
  }}
}}
""".strip(),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            ["java", "-Xmx1G", "-jar", str(ERGO_JAR), "--mainnet", "-c", str(conf_path)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            ready = False
            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    print(f"ERGO_NODE_EXITED_EARLY:\n{out[-1500:]}", file=sys.stderr)
                    return 2
                st, _ = http_json("GET", "/info", timeout=3.0)
                if st == 200:
                    ready = True
                    break
                time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo 6.0.8 offline VM did not boot", file=sys.stderr)
                return 2

            results = []
            passed = 0
            adv_rejected = 0
            for name, src, tree_ver, expect_ok, ctx in scenarios:
                payload = {"script": src, "env": {}, "namedConstants": {}, "context": ctx}
                if tree_ver != 1:
                    payload["treeVersion"] = tree_ver
                st, resp = http_json("POST", "/script/executeWithContext", payload)
                if st != 200 or not isinstance(resp, dict):
                    print(f"FAIL {name}: HTTP {st} {resp}")
                    return 1
                val = resp["value"]
                cost = int(resp["cost"])
                is_true = val.get("condition") is not False
                ok = (is_true is True) if expect_ok else (val.get("condition") is False)
                if ok:
                    passed += 1
                    if not expect_ok:
                        adv_rejected += 1
                print(f"[{'PASS' if ok else 'FAIL'}] {name:52s} cost={cost:4d} -> {sigma_kind(val)}")
                results.append({"name": name, "expect_ok": expect_ok, "passed": ok, "cost": cost, "sigma_result": sigma_kind(val)})
                if not ok:
                    return 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()

    report = {
        "schema": "valun-v17-batch-btc-vm-proofs/1",
        "compiler": "ergo-6.0.8 (/script/executeWithContext)",
        "contracts": {
            "v17_btc_spv_batch_dark_bank": {
                "ergo_tree_bytes": c["v17_btc_spv_batch_dark_bank.es"]["ergo_tree_bytes"],
                "ergo_tree_blake2b256": c["v17_btc_spv_batch_dark_bank.es"]["ergo_tree_blake2b256"],
                "p2s_address": c["v17_btc_spv_batch_dark_bank.es"]["p2s_address"],
            },
            "v17_batchable_dark_pool_bill": {
                "ergo_tree_bytes": c["v17_batchable_dark_pool_bill.es"]["ergo_tree_bytes"],
                "ergo_tree_blake2b256": c["v17_batchable_dark_pool_bill.es"]["ergo_tree_blake2b256"],
                "p2s_address": c["v17_batchable_dark_pool_bill.es"]["p2s_address"],
            },
        },
        "btc_mainnet_spv_bridge_block": btc_height,
        "btc_mainnet_spv_bridge_tx_id": fix.get("txid") or fix.get("btc_tx_id") or "e6e78b761482471dec8db1cfebae108be4aace8217cf99bd7ae408bac73db923",
        "cases_total": len(results),
        "cases_passed": passed,
        "adversarial_rejections": adv_rejected,
        "results": results,
    }
    PROOFS_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for fname in ("V17_BATCH_BTC_VM_PROOFS.json", "v17_btc_spv_batch_dark_bank.es", "v17_batchable_dark_pool_bill.es", "COMPILED_MANIFEST.json"):
        shutil.copy2(CONTRACTS_DIR / fname, PKG_DATA / fname)
    print(f"\nVERIFIED {passed}/{len(results)} V17 ERGO 6.0.8 VM PROOFS ({adv_rejected} ADVERSARIAL EXPLOITS REJECTED)!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
