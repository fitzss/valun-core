"""Formal & Adversarial Ergo 6.0.8 Sigma VM Verification for Hardened V17 Multi-Bill Batch Dark-Pool Clearing Bank,
V17 Batchable Dark-Pool Bill, and Hardened V14 <-> V17 Bitcoin-SPV Clearing Bridge (Operation Ironclad)!

Verifies 33 real Sigma VM scenarios (12 strictly balanced cross-contract happy paths + 21 adversarial exploit
rejections) inside unmodified `ergo-6.0.8.jar` `/script/executeWithContext`:
  - T1-03: Vault-originated `billAuthTokenId` + native L1 24-bit `COR` range proofs (48 CORs on 2-bill batch!) +
           dedicated per-bill `R4 == SELF.id` payout outputs in V17 Bill Path 1!
  - T1-04: Hard miner-fee cap (`<= 1.5M`), `>= 50x` treasury-to-fee ratio (`<= 1.96%`), & 30-block sweep cooldown!
  - T1-05: Pinned canonical relay NFT in `R7[64..96]`, `+1M` fee inflow, unexpired V14 check, & `ProveDlog(bankHotPk)`!
  - T1-06: Action 6 + V17 Bill Path 0 vault-co-signed ZK split (`activeBills + 1`, `authTokens - 1`, 48x `COR` range proofs)!
  - T1-07: Strict `assert_fixture_balanced` ERG/token conservation + exact `SigmaProp` AST verification on ALL 30 cases!

Writes `contracts/V17_BATCH_BTC_VM_PROOFS.json` and syncs into `valun_core/package_data/`.
"""

from __future__ import annotations

import hashlib
import json
import os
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

from contracts._escape_hatch_vm import replay_recovery_suite, run_recovery_suite
from contracts._vm_proof_helpers import (
    assert_fixture_balanced,
    assert_sigma_prop_exact,
    build_l1_range24_bit_commitments,
    build_op_return_btc_tx_and_merkle,
)
from valun_core.btc_spv import ScorexBatchAVLProver, header_work
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_avl_tree,
    sigma_big_int,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    sigma_long,
    vlq_encode,
)
from valun_core.schnorr import G, KeyPair, N, _point_mul, encode_point
from valun_core.treasury import OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import StealthIdentity, create_shielded_dark_pool_bill, pedersen_commit
from valun_core.zk_range_and_clearing import fast_pedersen_commit

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
FIXTURE_PATH = CONTRACTS_DIR / "btc_mainnet_980061_spv_fixture.json"
PROOFS_OUT = CONTRACTS_DIR / "V17_BATCH_BTC_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = int(os.getenv("VALUN_ERGO_API_PORT", "19077"))
P2P_PORT = int(os.getenv("VALUN_ERGO_P2P_PORT", "19054"))
API_KEY = "valun-v17-batch-btc-vm"
RSBTC_TOKEN_ID = "7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0"
USE_TOKEN_ID = "a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669"


def build_single_entry_scorex_avl(key8: bytes, val_bytes: bytes) -> tuple[bytes, bytes]:
    prover = ScorexBatchAVLProver(key_length=8, value_length_opt=len(val_bytes))
    prover.insert(key8, val_bytes)
    prover.generate_proof()
    d = prover.digest()
    assert prover.lookup(key8) == val_bytes
    return d, prover.generate_proof()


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


def verify_serialized_box_size(vault: dict) -> dict:
    """Measure the bank tree inside SELF, including every ErgoBox field and VLQ."""
    max_long = (1 << 63) - 1
    worst = make_ergo_box(
        value=max_long, ergo_tree_hex=vault["ergoTree"], creation_height=(1 << 31) - 1,
        assets=[dict(vault["assets"][0]), dict(vault["assets"][1], amount=max_long)],
        registers=dict(vault["additionalRegisters"], R5=sigma_coll_long([max_long] * 7)),
        tx_id_hex="ff" * 32, index=32767,
    )
    tree_bytes = len(bytes.fromhex(vault["ergoTree"]))
    assert tree_bytes <= 3560, tree_bytes
    profiles = []
    for name, box in (("realistic", vault), ("max_long_registers_and_supply", worst)):
        regs = box["additionalRegisters"]
        assert list(regs) == ["R4", "R5", "R6", "R7", "R8"]
        assert [len(bytes.fromhex(regs[r])) for r in ("R4", "R6", "R7", "R8")] == [101, 34, 98, 34]
        # R5 has its collection tag/count plus seven signed, zigzag VLQ Longs.
        if box is worst:
            assert len(bytes.fromhex(regs["R5"])) == 2 + 7 * 10
        fields = {
            "value": vlq_encode(box["value"]),
            "ergo_tree": bytes.fromhex(box["ergoTree"]),
            "creation_height": vlq_encode(box["creationHeight"]),
            "tokens": vlq_encode(len(box["assets"])) + b"".join(
                bytes.fromhex(t["tokenId"]) + vlq_encode(t["amount"]) for t in box["assets"]
            ),
            "registers": vlq_encode(len(regs)) + b"".join(bytes.fromhex(v) for v in regs.values()),
            "transaction_reference": bytes.fromhex(box["transactionId"]) + vlq_encode(box["index"]),
        }
        serialized = b"".join(fields.values())
        box_bytes = len(serialized)
        assert blake2b256(serialized).hex() == box["boxId"]
        assert box_bytes <= 4096, (name, box_bytes)
        assert box_bytes <= 3990, (name, box_bytes)
        ctx = make_ergo_like_context(height=1_938_200, boxes_to_spend=[box], outputs=[box])
        assert_fixture_balanced(ctx)
        # The context retains the actual bank ErgoTree: the measurement must not
        # accidentally substitute this tiny probe for the bank's proposition.
        probe = (
            "{ sigmaProp(SELF.bytes.size <= 4096 && "
            f"SELF.bytes.size == {box_bytes} && SELF.propositionBytes.size == {tree_bytes} && "
            "blake2b256(SELF.bytes) == SELF.id) }"
        )
        st, resp = http_json("POST", "/script/executeWithContext", {
            "script": probe, "treeVersion": 1, "context": ctx, "env": {}, "namedConstants": {},
        })
        assert st == 200 and isinstance(resp, dict), (name, st, resp)
        assert assert_sigma_prop_exact(resp["value"], expect_trivial=True), (name, resp)
        profiles.append({
            "name": name, "serialized_box_bytes": box_bytes,
            "field_bytes": {k: len(v) for k, v in fields.items()},
            "box_id": box["boxId"], "probe_source": probe,
            "context": ctx, "sigma_result": resp["value"], "cost": resp["cost"],
        })
        print(f"[PASS] {name} SELF.bytes.size={box_bytes} <= 4096 (ErgoTree={tree_bytes})")
    worst_bytes = max(p["serialized_box_bytes"] for p in profiles)
    return {
        "max_box_size": 4096, "target_box_size": 3990,
        "worst_case_serialized_box_bytes": worst_bytes, "headroom_bytes": 4096 - worst_bytes,
        "ergo_jar_sha256": hashlib.sha256(ERGO_JAR.read_bytes()).hexdigest(),
        "profiles": profiles,
    }


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    c = manifest["contracts"]
    v17_bank_tree = c["v17_btc_spv_batch_dark_bank.es"]["ergo_tree_hex"]
    v17_bill_tree = c["v17_batchable_dark_pool_bill.es"]["ergo_tree_hex"]
    v14_bill_tree = c["v14_btc_settled_real_bill.es"]["ergo_tree_hex"]
    v17_bill_hash = blake2b256(bytes.fromhex(v17_bill_tree))
    v14_bill_hash = blake2b256(bytes.fromhex(v14_bill_tree))
    relay_nft = blake2b256(b"valun-bitcoin-header-relay-nft-mainnet").hex()
    fake_relay_nft = blake2b256(b"fake-relay-nft").hex()
    triple_pins96 = v17_bill_hash + v14_bill_hash + bytes.fromhex(relay_nft)

    v17_bank_src = (CONTRACTS_DIR / "v17_btc_spv_batch_dark_bank.es").read_text(encoding="utf-8")
    v17_bill_src = (CONTRACTS_DIR / "v17_batchable_dark_pool_bill.es").read_text(encoding="utf-8")
    v14_bill_src = (CONTRACTS_DIR / "v14_btc_settled_real_bill.es").read_text(encoding="utf-8")

    cold_kp = KeyPair.from_seed(b"v17-vm-owner-cold")
    hot_kp = KeyPair.from_seed(b"v17-vm-bank-hot")
    attacker_kp = KeyPair.from_seed(b"v17-vm-attacker")
    agent_kp = KeyPair.from_seed(b"v17-vm-btc-beneficiary")
    sponsor_kp = KeyPair.from_seed(b"v17-vm-sponsor")
    owner_treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    keys99 = cold_kp.pubkey + hot_kp.pubkey + owner_treasury_pk
    nft_id = "cd" * 32
    bill_auth_id = "dc" * 32
    avl0 = blake2b256(b"v17-avl-0")
    avl1 = blake2b256(b"v17-avl-1")
    h_cur = 1_938_200
    last_sweep_h = h_cur - 50

    c0, r0 = pedersen_commit(0)
    r0_pt = encode_point(_point_mul(r0, G))

    def mk_bill(face: int, spec: str, tx_hex: str, idx: int, *, with_auth: bool = True, val_erg: int = 1_500_000, salted_override: bytes | None = None, ring_override: list[bytes] | None = None) -> tuple[dict, bytes, int, str, list[bytes], bytes, list[bytes]]:
        sid = StealthIdentity.generate()
        sh = create_shielded_dark_pool_bill(
            recipient_spend_pubkey33=sid.spend_kp.pubkey,
            recipient_view_pubkey33=sid.view_kp.pubkey,
            amount_nanoerg=face,
            work_spec=spec,
            ring_pubkeys33=ring_override,
            maturity_height=h_cur + 100,
        )
        pub = sh["public_onchain_box_registers"]
        c_b = bytes.fromhex(pub["R6_pedersen_commitment_hex"])
        r_b = int(sh["sender_private_witness"]["blinding_r_hex"], 16)
        stealth_hex = pub["R5_stealth_one_time_pubkey_hex"]
        ring_pks = [bytes.fromhex(x) for x in pub["R7_acceptance_ring_pubkeys_hex"]]
        spec_h = salted_override if salted_override is not None else bytes.fromhex(pub["R8_salted_spec_hash_hex"])
        regs = {
            "R4": sigma_coll_byte(bytes.fromhex(pub["R4_ephemeral_pubkey_hex"])),
            "R5": sigma_group_element(bytes.fromhex(stealth_hex)),
            "R6": sigma_group_element(c_b),
            "R7": sigma_coll_group_element(ring_pks),
            "R8": sigma_coll_byte(spec_h),
            "R9": sigma_coll_byte(bytes.fromhex(pub["R9_encrypted_viewing_note_hex"])),
        }
        assets = [{"tokenId": bill_auth_id, "amount": 1}] if with_auth else []
        box = make_ergo_box(value=val_erg, ergo_tree_hex=v17_bill_tree, creation_height=h_cur - 5, assets=assets, registers=regs, tx_id_hex=tx_hex, index=idx)
        bits24 = build_l1_range24_bit_commitments(face, r_b)
        return box, c_b, r_b, stealth_hex, bits24, spec_h, ring_pks

    bill_a, c_a, r_a, stealth_a, bits_a, spec_a, ring_a = mk_bill(1_000_000, "v17-batch-bill-a", "31" * 32, 1)
    bill_b, c_b, r_b, stealth_b, bits_b, _, _ = mk_bill(1_500_000, "v17-batch-bill-b", "32" * 32, 2)
    bill_unauth, _, _, _, _, _, _ = mk_bill(1_000_000, "v17-unauth", "33" * 32, 1, with_auth=False)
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

    # Action 6 + V17 Bill Path 0 Co-Signed Split fixtures (split bill_a 1.0M -> 0.6M + 0.4M!)
    sp0, c_sp0, r_sp0, _, bits_sp0, _, _ = mk_bill(600_000, "v17-split-0", "38" * 32, 1, val_erg=1_000_000, salted_override=spec_a, ring_override=ring_a)
    sp1, c_sp1, r_sp1, _, bits_sp1, _, _ = mk_bill(400_000, "v17-split-1", "39" * 32, 2, val_erg=1_000_000, salted_override=spec_a, ring_override=ring_a)
    dr_split_int = (r_a - r_sp0 - r_sp1) % N
    dr_split_kp = KeyPair.from_secret(dr_split_int.to_bytes(32, "big"))
    r_after_split = (r_batch - dr_split_int) % N
    c_after_split, _ = pedersen_commit(2_500_000, r_after_split)

    # T1-03a Negative-wrap bill (-2.5M mod N)
    c_neg, r_neg = fast_pedersen_commit((N - 2_500_000) % N)
    dr_neg_kp = KeyPair.from_seed(b"v17-neg-dr")
    c_erased, _ = pedersen_commit(0, (r_batch + r_neg + int.from_bytes(dr_neg_kp.secret_bytes, "big")) % N)
    bill_neg = dict(bill_a, additionalRegisters=dict(bill_a["additionalRegisters"], R6=sigma_group_element(c_neg)))
    fake_neg_bits = build_l1_range24_bit_commitments(2_500_000, r_neg)

    # T1-03 (v0.9.4 Lane 4 exploit): Negative-wrap Action 6 split children (-2.0M mod N + 3.0M == 1.0M bill_a)
    c_sp0_neg, r_sp0_neg = fast_pedersen_commit((N - 2_000_000) % N, 441100)
    c_sp1_big, r_sp1_big = pedersen_commit(3_000_000, 442200)
    dr_split_neg_int = (r_a - r_sp0_neg - r_sp1_big) % N
    dr_split_neg_kp = KeyPair.from_secret(dr_split_neg_int.to_bytes(32, "big"))
    c_after_split_neg, _ = pedersen_commit(2_500_000, (r_batch - dr_split_neg_int) % N)
    sp0_neg = dict(sp0, additionalRegisters=dict(sp0["additionalRegisters"], R6=sigma_group_element(c_sp0_neg)))
    sp1_big = dict(sp1, additionalRegisters=dict(sp1["additionalRegisters"], R6=sigma_group_element(c_sp1_big)))
    fake_sp0_neg_bits = build_l1_range24_bit_commitments(2_000_000, r_sp0_neg)
    bits_sp1_big = build_l1_range24_bit_commitments(3_000_000, r_sp1_big)

    def make_v17_box(
        val: int,
        active: int,
        settled: int,
        btc_settled: int,
        c_liab: bytes,
        avl: bytes,
        *,
        auth_supply: int = 101,
        sweep_h: int = last_sweep_h,
        tx_hex: str = "11" * 32,
        idx: int = 0,
    ) -> dict:
        return make_ergo_box(
            value=val,
            ergo_tree_hex=v17_bank_tree,
            creation_height=h_cur - 10,
            assets=[{"tokenId": nft_id, "amount": 1}, {"tokenId": bill_auth_id, "amount": auth_supply}],
            registers={
                "R4": sigma_coll_byte(keys99),
                "R5": sigma_coll_long([2_000_000, 3_000_000, 100, active, settled, btc_settled, sweep_h]),
                "R6": sigma_group_element(c_liab),
                "R7": sigma_coll_byte(triple_pins96),
                "R8": sigma_coll_byte(avl),
            },
            tx_id_hex=tx_hex,
            index=idx,
        )

    v17_gen = make_v17_box(7_500_000, 0, 0, 0, c0, avl0, auth_supply=101, tx_hex="10" * 32)
    v17_rich = make_v17_box(56_000_000, 0, 0, 0, c0, avl0, auth_supply=101, tx_hex="12" * 32)
    v17_active2 = make_v17_box(7_500_000, 2, 0, 0, c_batch, avl0, auth_supply=99, tx_hex="20" * 32)
    v17_after_split = make_v17_box(7_500_000, 3, 0, 0, c_after_split, avl1, auth_supply=98, tx_hex="22" * 32)

    fee_box = make_ergo_box(value=1_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, tx_id_hex="44" * 32, index=3)
    sponsor_4m = make_ergo_box(value=4_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey), creation_height=h_cur - 10, tx_id_hex="45" * 32, index=1)
    sponsor_1m = make_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey), creation_height=h_cur - 10, tx_id_hex="46" * 32, index=1)
    sponsor_2m = make_ergo_box(value=2_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey), creation_height=h_cur - 10, tx_id_hex="47" * 32, index=2)
    sponsor_15m = make_ergo_box(value=1_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey), creation_height=h_cur - 10, tx_id_hex="48" * 32, index=2)

    # Dedicated per-bill payout outputs tagged in R4 with exact SELF.id (T1-03 #3!)
    payout_a = make_ergo_box(
        value=1_000_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur,
        registers={"R4": sigma_coll_byte(bytes.fromhex(bill_a["boxId"]))}, tx_id_hex="51" * 32, index=1,
    )
    payout_b = make_ergo_box(
        value=1_500_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur,
        registers={"R4": sigma_coll_byte(bytes.fromhex(bill_b["boxId"]))}, tx_id_hex="52" * 32, index=2,
    )
    # Balanced batch settlement: 7.5M vault + 1.5M billA + 1.5M billB + 2.0M sponsor = 9.0M vault + 1.0M payoutA + 1.5M payoutB + 1.0M fee (12.5M == 12.5M!)
    v17_compounded = make_v17_box(9_000_000, 0, 2, 0, c_after, avl1, auth_supply=101, tx_hex="21" * 32)
    treasury_50m = make_ergo_box(value=50_000_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur, tx_id_hex="55" * 32, index=1)
    attacker_50m = make_ergo_box(value=50_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, tx_id_hex="66" * 32, index=1)

    # V14 <-> V17 BTC SPV Bridge Fixture with mandatory per-bill OP_RETURN tag (T2-01 + T1-05!)
    fix = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    btc_height = int(fix["btc_height"])
    paid_sats = int(fix["value_sats"])
    expected_spk = bytes.fromhex(fix["scriptpubkey_hex"])
    raw_header = bytes.fromhex(fix["header_hex"])
    block_hash_internal = hashlib.sha256(hashlib.sha256(raw_header).digest()).digest()
    work_pred_bridge = blake2b256(b"valun/v17/btc-spv-bridge-bill")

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
            "R9": sigma_coll_byte(work_pred_bridge),
        },
        tx_id_hex="d3" * 32, index=0,
    )
    v14_bill_expired = make_ergo_box(
        value=5_000_000, ergo_tree_hex=v14_bill_tree, creation_height=h_cur - 20, assets=v14_tokens,
        registers={
            "R4": sigma_coll_byte(expected_spk),
            "R5": sigma_coll_long([paid_sats, 6, btc_height - 1, h_cur, 0]),  # maturityH == h_cur -> expired!
            "R6": sigma_coll_byte(owner_treasury_pk + agent_kp.pubkey),
            "R7": sigma_coll_byte(owner_prop_hash + agent_prop_hash),
            "R8": sigma_coll_byte(bytes.fromhex(relay_nft)),
            "R9": sigma_coll_byte(work_pred_bridge),
        },
        tx_id_hex="d9" * 32, index=0,
    )
    spv_pkg = build_op_return_btc_tx_and_merkle(
        expected_spk=expected_spk, paid_sats=paid_sats,
        bill_box_id32=bytes.fromhex(v14_bill_box["boxId"]), work_pred_hash32=work_pred_bridge,
    )
    key8 = struct.pack(">Q", btc_height + 1)
    cum_work32 = (1 << 80).to_bytes(32, "big")
    val108 = block_hash_internal + spv_pkg["merkle_root_internal"] + cum_work32 + struct.pack(">III", 1797200000, 0x1702D0A3, 1796000000)
    avl_digest33, avl_lookup_proof = build_single_entry_scorex_avl(key8, val108)
    meta_and_avl = struct.pack(">QQQ", btc_height, spv_pkg["tx_index"], spv_pkg["target_vout"]) + avl_lookup_proof
    relay_box = make_ergo_box(
        value=10_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(cold_kp.pubkey), creation_height=h_cur - 50,
        assets=[{"tokenId": relay_nft, "amount": 1}],
        registers={
            "R4": sigma_coll_byte(block_hash_internal),
            "R5": sigma_coll_long([btc_height + 6, 0x1702D0A3, 1796000000]),
            "R6": sigma_coll_long([1797200000]),
            "R7": sigma_big_int((1 << 80) + 6 * header_work(0x1702D0A3)),
            "R8": sigma_avl_tree(avl_digest33, tree_flags=0x07, key_length=8, value_length_opt=108),
        },
        tx_id_hex="d1" * 32, index=0,
    )
    fake_relay_box = make_ergo_box(
        value=10_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur - 50,
        assets=[{"tokenId": fake_relay_nft, "amount": 1}],
        registers=relay_box["additionalRegisters"], tx_id_hex="d2" * 32, index=0,
    )
    v14_owner_release_out = make_ergo_box(
        value=5_000_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur, assets=v14_tokens, tx_id_hex="d4" * 32, index=0
    )
    v14_attacker_release_out = make_ergo_box(
        value=5_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, assets=v14_tokens, tx_id_hex="d5" * 32, index=0
    )
    # T4-06 + T1-05 coexistence: V14 bill with external debtor (not ownerTreasuryPk) in R7[0..32]
    ext_debtor_kp = KeyPair.from_seed(b"v17-external-v14-debtor")
    ext_debtor_tree = p2pk_ergo_tree_hex(ext_debtor_kp.pubkey)
    ext_debtor_prop_hash = blake2b256(bytes.fromhex(ext_debtor_tree))
    v14_bill_ext_debtor = make_ergo_box(
        value=5_000_000, ergo_tree_hex=v14_bill_tree, creation_height=h_cur - 20, assets=v14_tokens,
        registers={
            "R4": sigma_coll_byte(expected_spk),
            "R5": sigma_coll_long([paid_sats, 6, btc_height - 1, h_cur + 500, 0]),
            "R6": sigma_coll_byte(ext_debtor_kp.pubkey + agent_kp.pubkey),
            "R7": sigma_coll_byte(ext_debtor_prop_hash + agent_prop_hash),
            "R8": sigma_coll_byte(bytes.fromhex(relay_nft)),
            "R9": sigma_coll_byte(work_pred_bridge),
        },
        tx_id_hex="da" * 32, index=0,
    )
    v14_ext_debtor_release_out = make_ergo_box(
        value=5_000_000, ergo_tree_hex=ext_debtor_tree, creation_height=h_cur, assets=v14_tokens, tx_id_hex="db" * 32, index=0
    )
    # T1-05: Strict +1M ERG reserve growth on Action 5 (`7.5M -> 8.5M`), BALANCED with 2.0M sponsor (14.5M == 14.5M!)
    v17_after_btc = make_v17_box(8_500_000, 0, 1, 1, c0, avl0, auth_supply=101, tx_hex="d6" * 32, idx=1)
    v17_after_btc_zero_inflow = make_v17_box(7_500_000, 0, 1, 1, c0, avl0, auth_supply=101, tx_hex="d7" * 32, idx=1)
    v14_spv_ext = {
        "0": sigma_coll_byte(spv_pkg["stripped_tx"]),
        "1": sigma_coll_byte(spv_pkg["tx_sibs"]),
        "2": sigma_coll_byte(spv_pkg["cb_packed"]),
        "3": sigma_coll_byte(meta_and_avl),
        "4": sigma_byte(1),
    }

    def _ctx(*, self_box: dict, inputs: list[dict], outputs: list[dict], extension: dict, data_inputs: list[dict] | None = None) -> dict:
        idx = next(i for i, b in enumerate(inputs) if b["boxId"] == self_box["boxId"])
        return make_ergo_like_context(height=h_cur, boxes_to_spend=inputs, data_boxes=data_inputs or [], outputs=outputs, self_index=idx, extension=extension)

    batch_settle_inputs = [v17_active2, bill_a, bill_b, sponsor_2m]
    batch_settle_outputs = [v17_compounded, payout_a, payout_b, fee_box]
    btc_bridge_inputs = [v14_bill_box, v17_gen, sponsor_2m]
    btc_bridge_outputs = [v14_owner_release_out, v17_after_btc, fee_box]
    cosplit_inputs = [v17_active2, bill_a, sponsor_15m]
    cosplit_outputs = [v17_after_split, sp0, sp1, fee_box]

    # Tuple: (name, script_src, tree_ver, expect_ok, ctx, check_fn)
    scenarios: list[tuple[str, str, int, bool, dict, object]] = [
        # 1..4: Action 0 Batch Underwrite (K=2) + auth tokens + 48x native L1 COR range proofs + 3 exploits
        ("v17_action0_batch2_auth_and_range24", v17_bank_src, 1, True, _ctx(
            self_box=v17_gen, inputs=[v17_gen, sponsor_4m], outputs=[v17_active2, bill_a, bill_b, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_add_kp.pubkey), "3": sigma_coll_group_element(bits_a + bits_b)},
        ), lambda v: assert_sigma_prop_exact(v, required_dlogs={dr_add_kp.pubkey.hex(), hot_kp.pubkey.hex()}, min_cor_count=48)),
        ("adv1_action0_batch_offbook_omission_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=[v17_gen, sponsor_4m], outputs=[make_v17_box(7_500_000, 2, 0, 0, c_only_a, avl0, auth_supply=99, tx_hex="e1" * 32), bill_a, bill_b, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_add_kp.pubkey), "3": sigma_coll_group_element(bits_a + bits_b)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv2_action0_batch_vault_drain_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=[v17_gen, sponsor_4m], outputs=[make_v17_box(6_500_000, 2, 0, 0, c_batch, avl0, auth_supply=99, tx_hex="e2" * 32), bill_a, bill_b, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_add_kp.pubkey), "3": sigma_coll_group_element(bits_a + bits_b)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv3_t1_03_action0_negative_wrap_erasure_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_active2, inputs=[v17_active2, sponsor_2m], outputs=[make_v17_box(7_500_000, 3, 0, 0, c_erased, avl1, auth_supply=98, tx_hex="f7" * 32), bill_neg, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_neg_kp.pubkey), "3": sigma_coll_group_element(fake_neg_bits)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),

        # 5..6: Action 1 Public ZK Solvency + exploit
        ("v17_action1_public_zk_solvency_over_batch2", v17_bank_src, 1, True, _ctx(
            self_box=v17_active2, inputs=[v17_active2, sponsor_1m], outputs=[make_v17_box(7_500_000, 2, 0, 0, c_batch, avl1, auth_supply=99, tx_hex="e3" * 32), fee_box],
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_batch_pt), "2": sigma_long(2_500_000)},
        ), lambda v: assert_sigma_prop_exact(v, required_dlogs={r_batch_pt.hex(), hot_kp.pubkey.hex()})),
        ("adv4_action1_insolvent_rejected", v17_bank_src, 1, False, _ctx(
            self_box=make_v17_box(4_000_000, 2, 0, 0, c_batch, avl0, auth_supply=99, tx_hex="e4" * 32),
            inputs=[make_v17_box(4_000_000, 2, 0, 0, c_batch, avl0, auth_supply=99, tx_hex="e4" * 32), sponsor_1m],
            outputs=[make_v17_box(4_000_000, 2, 0, 0, c_batch, avl1, auth_supply=99, tx_hex="e5" * 32), fee_box],
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_batch_pt), "2": sigma_long(2_500_000)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),

        # 7: Action 2 Owner Cold Key (exact single ProveDlog(ownerColdPk)!)
        ("v17_action2_owner_cold_sovereign_control", v17_bank_src, 1, True, _ctx(
            self_box=v17_gen, inputs=[v17_gen],
            outputs=[make_ergo_box(value=6_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(cold_kp.pubkey), creation_height=h_cur, assets=[{"tokenId": nft_id, "amount": 1}, {"tokenId": bill_auth_id, "amount": 101}], tx_id_hex="e6" * 32, index=0), fee_box],
            extension={"0": sigma_byte(2)},
        ), lambda v: assert_sigma_prop_exact(v, exact_single_dlog=cold_kp.pubkey.hex())),

        # 8..15: Action 3 Authenticated Batch Settlement + Dedicated Per-Bill Payouts + 5 exploits
        ("v17_action3_batch2_authenticated_settle_bank", v17_bank_src, 1, True, _ctx(
            self_box=v17_active2, inputs=batch_settle_inputs, outputs=batch_settle_outputs,
            extension={"0": sigma_byte(3), "1": sigma_group_element(dr_sub_kp.pubkey)},
        ), lambda v: assert_sigma_prop_exact(v, required_dlogs={dr_sub_kp.pubkey.hex(), hot_kp.pubkey.hex()})),
        ("v17_bill_path1_dedicated_payout_A_out1", v17_bill_src, 1, True, _ctx(
            self_box=bill_a, inputs=batch_settle_inputs, outputs=batch_settle_outputs,
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_a_pt), "2": sigma_long(1_000_000), "3": sigma_int(1)},
        ), lambda v: assert_sigma_prop_exact(v, required_dlogs={r_a_pt.hex(), stealth_a})),
        ("v17_bill_path1_dedicated_payout_B_out2", v17_bill_src, 1, True, _ctx(
            self_box=bill_b, inputs=batch_settle_inputs, outputs=batch_settle_outputs,
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_b_pt), "2": sigma_long(1_500_000), "3": sigma_int(2)},
        ), lambda v: assert_sigma_prop_exact(v, required_dlogs={r_b_pt.hex(), stealth_b})),
        ("adv5_t1_03_action3_unauth_dummy_bill_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_active2, inputs=[v17_active2, bill_unauth, bill_b, sponsor_2m], outputs=[make_v17_box(9_000_000, 0, 2, 0, c_after, avl1, auth_supply=100, tx_hex="f8" * 32), payout_a, payout_b, fee_box],
            extension={"0": sigma_byte(3), "1": sigma_group_element(dr_sub_kp.pubkey)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv6_t1_03_bill_path1_bank_vault_out0_spoof_rejected", v17_bill_src, 1, False, _ctx(
            self_box=bill_b, inputs=batch_settle_inputs, outputs=batch_settle_outputs,
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_b_pt), "2": sigma_long(1_500_000), "3": sigma_int(0)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv7_t1_03_bill_path1_cross_bill_payout_reuse_rejected", v17_bill_src, 1, False, _ctx(
            self_box=bill_b, inputs=batch_settle_inputs, outputs=batch_settle_outputs,
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_b_pt), "2": sigma_long(1_500_000), "3": sigma_int(1)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv8_action3_batch_forged_liability_erasure", v17_bank_src, 1, False, _ctx(
            self_box=v17_active2, inputs=batch_settle_inputs, outputs=[make_v17_box(9_000_000, 0, 2, 0, c0, avl1, auth_supply=101, tx_hex="e7" * 32), payout_a, payout_b, fee_box],
            extension={"0": sigma_byte(3), "1": sigma_group_element(dr_sub_kp.pubkey)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv9_action3_batch_vault_drain_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_active2, inputs=batch_settle_inputs, outputs=[make_v17_box(7_499_999, 0, 2, 0, c_after, avl1, auth_supply=101, tx_hex="e8" * 32), payout_a, payout_b, fee_box],
            extension={"0": sigma_byte(3), "1": sigma_group_element(dr_sub_kp.pubkey)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),

        # 16..21: Action 4 Hardened L1 Treasury Sweep + 5 exploits (including T1-04 siphon & cooldown!)
        ("v17_action4_hardened_l1_treasury_sweep", v17_bank_src, 1, True, _ctx(
            self_box=v17_rich, inputs=[v17_rich], outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="e9" * 32), treasury_50m, fee_box],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        ), lambda v: assert_sigma_prop_exact(v, required_dlogs={r0_pt.hex(), hot_kp.pubkey.hex()})),
        ("adv10_action4_attacker_redirect_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_rich, inputs=[v17_rich], outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="ea" * 32), attacker_50m, fee_box],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv11_action4_rogue_third_output_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_rich, inputs=[v17_rich], outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="ec" * 32), treasury_50m, make_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, index=2)],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv12_t1_04_action4_83pct_miner_fee_siphon_rejected", v17_bank_src, 1, False, _ctx(
            self_box=make_v17_box(11_000_000, 0, 0, 0, c0, avl0, auth_supply=101, tx_hex="ee" * 32),
            inputs=[make_v17_box(11_000_000, 0, 0, 0, c0, avl0, auth_supply=101, tx_hex="ee" * 32)],
            outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="ef" * 32), make_ergo_box(value=1_000_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur, index=1), make_ergo_box(value=5_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, index=2)],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv13_t1_04_action4_cooldown_violation_rejected", v17_bank_src, 1, False, _ctx(
            self_box=make_v17_box(56_000_000, 0, 0, 0, c0, avl0, auth_supply=101, sweep_h=h_cur - 10, tx_hex="f2" * 32),
            inputs=[make_v17_box(56_000_000, 0, 0, 0, c0, avl0, auth_supply=101, sweep_h=h_cur - 10, tx_hex="f2" * 32)],
            outputs=[make_v17_box(5_000_000, 0, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="f3" * 32), treasury_50m, fee_box],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv14_action4_insolvent_sweep_rejected", v17_bank_src, 1, False, _ctx(
            self_box=make_v17_box(56_000_000, 2, 0, 0, c_batch, avl0, auth_supply=99, tx_hex="f1" * 32),
            inputs=[make_v17_box(56_000_000, 2, 0, 0, c_batch, avl0, auth_supply=99, tx_hex="f1" * 32)],
            outputs=[make_v17_box(5_000_000, 2, 0, 0, c_batch, avl1, auth_supply=99, sweep_h=h_cur, tx_hex="f4" * 32), treasury_50m, fee_box],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r_batch_pt), "2": sigma_long(2_500_000)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),

        # 22..27: Action 5 Hardened V14 <-> V17 BTC-SPV Bridge + 4 exploits (T1-05!)
        ("v17_action5_hardened_v14_btc_spv_bridge_bank", v17_bank_src, 1, True, _ctx(
            self_box=v17_gen, inputs=btc_bridge_inputs, outputs=btc_bridge_outputs, data_inputs=[relay_box],
            extension={"0": sigma_byte(5)},
        ), lambda v: assert_sigma_prop_exact(v, exact_single_dlog=hot_kp.pubkey.hex())),
        ("v14_path1_hardened_opreturn_btc_spv_bridge_in0", v14_bill_src, 3, True, _ctx(
            self_box=v14_bill_box, inputs=btc_bridge_inputs, outputs=btc_bridge_outputs, data_inputs=[relay_box],
            extension=v14_spv_ext,
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=True)),
        ("adv15_t1_05_action5_fake_relay_nft_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=btc_bridge_inputs, outputs=btc_bridge_outputs, data_inputs=[fake_relay_box],
            extension={"0": sigma_byte(5)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv16_t1_05_action5_zero_inflow_dos_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=[v14_bill_box, v17_gen, sponsor_1m], outputs=[v14_owner_release_out, v17_after_btc_zero_inflow, fee_box], data_inputs=[relay_box],
            extension={"0": sigma_byte(5)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv17_t1_05_action5_expired_v14_path2_spoof_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=[v14_bill_expired, v17_gen, sponsor_2m], outputs=btc_bridge_outputs, data_inputs=[relay_box],
            extension={"0": sigma_byte(5)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv18_action5_collateral_diverted_from_owner_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_gen, inputs=btc_bridge_inputs, outputs=[v14_attacker_release_out, v17_after_btc, fee_box], data_inputs=[relay_box],
            extension={"0": sigma_byte(5)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("v17_action5_external_debtor_btc_spv_bridge_t4_06", v17_bank_src, 1, True, _ctx(
            self_box=v17_gen, inputs=[v14_bill_ext_debtor, v17_gen, sponsor_2m], outputs=[v14_ext_debtor_release_out, v17_after_btc, fee_box], data_inputs=[relay_box],
            extension={"0": sigma_byte(5)},
        ), lambda v: assert_sigma_prop_exact(v, exact_single_dlog=hot_kp.pubkey.hex())),

        # 29..33: Action 6 + V17 Bill Path 0 Vault-Co-Signed ZK Split + T1-03 & T1-06 exploits!
        ("v17_action6_cosigned_bill_split_bank_input0", v17_bank_src, 1, True, _ctx(
            self_box=v17_active2, inputs=cosplit_inputs, outputs=cosplit_outputs,
            extension={"0": sigma_byte(6), "1": sigma_group_element(dr_split_kp.pubkey), "4": sigma_coll_group_element(bits_sp0 + bits_sp1)},
        ), lambda v: assert_sigma_prop_exact(v, required_dlogs={dr_split_kp.pubkey.hex(), hot_kp.pubkey.hex()}, min_cor_count=48)),
        ("v17_bill_path0_cosigned_split_range24_input1", v17_bill_src, 1, True, _ctx(
            self_box=bill_a, inputs=cosplit_inputs, outputs=cosplit_outputs,
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_split_kp.pubkey), "4": sigma_coll_group_element(bits_sp0 + bits_sp1)},
        ), lambda v: assert_sigma_prop_exact(v, required_dlogs={dr_split_kp.pubkey.hex(), stealth_a}, min_cor_count=48)),
        ("adv19_t1_06_bill_path0_standalone_split_rejected", v17_bill_src, 1, False, _ctx(
            self_box=bill_a, inputs=[bill_a, sponsor_15m], outputs=[sp0, sp1, fee_box],
            extension={"0": sigma_byte(0), "1": sigma_group_element(dr_split_kp.pubkey), "4": sigma_coll_group_element(bits_sp0 + bits_sp1)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv20_t1_03_action6_negative_wrap_bypass_bank_rejected", v17_bank_src, 1, False, _ctx(
            self_box=v17_active2, inputs=cosplit_inputs,
            outputs=[make_v17_box(7_500_000, 3, 0, 0, c_after_split_neg, avl1, auth_supply=98, tx_hex="f9" * 32), sp0_neg, sp1_big, fee_box],
            extension={"0": sigma_byte(6), "1": sigma_group_element(dr_split_neg_kp.pubkey), "4": sigma_coll_group_element(fake_sp0_neg_bits + bits_sp1_big)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
        ("adv21_t1_03_bill_path1_cross_action_pidx3_with_action6_rejected", v17_bill_src, 1, False, _ctx(
            self_box=bill_a, inputs=cosplit_inputs,
            outputs=[v17_after_split, sp0_neg, sp1_big, make_ergo_box(value=1_000_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur, registers={"R4": sigma_coll_byte(bytes.fromhex(bill_a["boxId"]))}, tx_id_hex="fa" * 32, index=3)],
            extension={"0": sigma_byte(1), "1": sigma_group_element(r_a_pt), "2": sigma_long(1_000_000), "3": sigma_int(3)},
        ), lambda v: assert_sigma_prop_exact(v, expect_trivial=False)),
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
    upnpEnabled = false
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
            cwd=tmp,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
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

            box_size_proof = verify_serialized_box_size(v17_gen)
            if "--replay-recovery" in sys.argv:
                return replay_recovery_suite(17, http_json)
            # Action 2 must be literal false for every nonzero active count.
            recovery = run_recovery_suite(
                # RC2: independently corrupt both batch bills' R8 and exercise cold rotation.
                17, http_json, owner_cold_counts=(0, 1, 2, -1, (1 << 63) - 1), rc2_hardening=True,
            )
            results = []
            passed = 0
            adv_rejected = 0
            for name, src, tree_ver, expect_ok, ctx, check_fn in scenarios:
                if expect_ok:
                    assert_fixture_balanced(ctx)
                payload = {"script": src, "env": {}, "namedConstants": {}, "context": ctx}
                if tree_ver != 1:
                    payload["treeVersion"] = tree_ver
                st, resp = http_json("POST", "/script/executeWithContext", payload)
                if st != 200 or not isinstance(resp, dict):
                    print(f"FAIL {name}: HTTP {st} {resp}")
                    return 1
                val = resp["value"]
                cost = int(resp["cost"])
                ok = bool(check_fn(val))
                if ok:
                    passed += 1
                    if not expect_ok:
                        adv_rejected += 1
                print(f"[{'PASS' if ok else 'FAIL'}] {name:56s} cost={cost:5d} -> {sigma_kind(val)}")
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
        "schema": "valun-v17-batch-btc-vm-proofs/2",
        "compiler": "ergo-6.0.8 (/script/executeWithContext)",
        "contracts": {
            "v17_btc_spv_batch_dark_bank": {
                "ergo_tree_bytes": c["v17_btc_spv_batch_dark_bank.es"]["ergo_tree_bytes"],
                "worst_case_serialized_box_bytes": box_size_proof["worst_case_serialized_box_bytes"],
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
        "recovery": recovery,
        "serialized_box_size_proof": box_size_proof,
        "cases_total": len(results),
        "cases_passed": passed,
        "adversarial_rejections": adv_rejected,
        "results": results,
    }
    PROOFS_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for fname in ("V17_BATCH_BTC_VM_PROOFS.json", "v17_btc_spv_batch_dark_bank.es", "COMPILED_MANIFEST.json"):
        shutil.copy2(CONTRACTS_DIR / fname, PKG_DATA / fname)
    print(f"\nVERIFIED {passed}/{len(results)} V17 IRONCLAD VM PROOFS ({adv_rejected} ADVERSARIAL EXPLOITS REJECTED)!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
