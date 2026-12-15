"""Formal & Adversarial Ergo 6.0.8 Sigma VM Verification for Hardened V16 Dark-Pool Clearing Bank (Operation Ironclad).

Verifies 22 real Sigma VM scenarios (6 balanced positive paths + 16 adversarial exploit rejections) inside
unmodified `ergo-6.0.8.jar` `/script/executeWithContext` with:
  - T1-03: Vault-originated `billAuthTokenId` + native L1 24-bit `COR` Pedersen range proofs on Action 0 & Action 6!
  - T1-04: Hard miner-fee cap (`<= 1.5M`), proportional `>= 50x` treasury-to-fee ratio (`<= 1.96%`), & 30-block cooldown!
  - T1-07: Strict `assert_fixture_balanced` ERG/token conservation + exact `SigmaProp` AST verification!

Writes `contracts/V16_DARK_BANK_VM_PROOFS.json` and syncs into `valun_core/package_data/`.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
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
)
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ERGO_MINER_FEE_TREE_HEX,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
    sigma_long,
)
from valun_core.schnorr import G, KeyPair, N, _point_mul, encode_point
from valun_core.treasury import OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import StealthIdentity, create_shielded_dark_pool_bill, pedersen_commit
from valun_core.zk_range_and_clearing import fast_pedersen_commit

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PROOFS_OUT = CONTRACTS_DIR / "V16_DARK_BANK_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = int(os.getenv("VALUN_ERGO_API_PORT", "19076"))
P2P_PORT = int(os.getenv("VALUN_ERGO_P2P_PORT", "19053"))
API_KEY = "valun-v16-dark-bank-vm"


def http_json(method: str, path: str, payload: dict | None = None, timeout: float = 15.0) -> tuple[int, dict | str]:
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
    if not ERGO_JAR.exists():
        print(f"ERROR: Ergo jar not found at {ERGO_JAR}", file=sys.stderr)
        return 2

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    v16_tree = manifest["contracts"]["v16_dark_pool_clearing_bank.es"]["ergo_tree_hex"]
    v15_bill_tree = manifest["contracts"]["v15_zk_dark_pool_bill.es"]["ergo_tree_hex"]
    v15_bill_hash = blake2b256(bytes.fromhex(v15_bill_tree))
    v16_source = (CONTRACTS_DIR / "v16_dark_pool_clearing_bank.es").read_text(encoding="utf-8")

    cold_kp = KeyPair.from_seed(b"v16-vm-owner-cold")
    hot_kp = KeyPair.from_seed(b"v16-vm-bank-hot")
    attacker_kp = KeyPair.from_seed(b"v16-vm-attacker")
    sponsor_kp = KeyPair.from_seed(b"v16-vm-sponsor")
    owner_treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    keys99 = cold_kp.pubkey + hot_kp.pubkey + owner_treasury_pk
    nft_id = "ab" * 32
    bill_auth_id = "ba" * 32
    avl0 = blake2b256(b"v16-avl-root-0")
    avl1 = blake2b256(b"v16-avl-root-1")
    h_cur = 1_938_100
    last_sweep_h = h_cur - 50  # >= 30 blocks ago!

    c0, r0 = pedersen_commit(0)
    bill_id_obj = StealthIdentity.generate()
    bill_face = 5_000_000
    shield = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=bill_id_obj.spend_kp.pubkey,
        recipient_view_pubkey33=bill_id_obj.view_kp.pubkey,
        amount_nanoerg=bill_face,
        work_spec="v16-vm-dark-pool-test-bill",
        maturity_height=h_cur + 100,
    )
    b_regs_pub = shield["public_onchain_box_registers"]
    c_bill = bytes.fromhex(b_regs_pub["R6_pedersen_commitment_hex"])
    r_bill = int(shield["sender_private_witness"]["blinding_r_hex"], 16)
    bill_bits24 = build_l1_range24_bit_commitments(bill_face, r_bill)
    bill_regs = {
        "R4": sigma_coll_byte(bytes.fromhex(b_regs_pub["R4_ephemeral_pubkey_hex"])),
        "R5": sigma_group_element(bytes.fromhex(b_regs_pub["R5_stealth_one_time_pubkey_hex"])),
        "R6": sigma_group_element(c_bill),
        "R7": sigma_coll_group_element([bytes.fromhex(h) for h in b_regs_pub["R7_acceptance_ring_pubkeys_hex"]]),
        "R8": sigma_coll_byte(bytes.fromhex(b_regs_pub["R8_salted_spec_hash_hex"])),
        "R9": sigma_coll_byte(bytes.fromhex(b_regs_pub["R9_encrypted_viewing_note_hex"])),
    }

    delta_r_add = KeyPair.from_seed(b"v16-vm-delta-add")
    dr_add_int = int.from_bytes(delta_r_add.secret_bytes, "big")
    r1 = (r0 + r_bill + dr_add_int) % N
    c1, _ = pedersen_commit(bill_face, r1)
    r1_pt = encode_point(_point_mul(r1, G))
    r0_pt = encode_point(_point_mul(r0, G))

    delta_r_sub = KeyPair.from_seed(b"v16-vm-delta-sub")
    dr_sub_int = int.from_bytes(delta_r_sub.secret_bytes, "big")
    r2 = (r1 - r_bill - dr_sub_int) % N
    c2, _ = pedersen_commit(0, r2)

    def make_v16_box(
        val: int,
        active: int,
        settled: int,
        c_liab: bytes,
        avl: bytes,
        *,
        auth_supply: int = 101,
        sweep_h: int = last_sweep_h,
        tx_hex: str = "11" * 32,
        index: int = 0,
    ) -> dict:
        return make_ergo_box(
            value=val,
            ergo_tree_hex=v16_tree,
            creation_height=h_cur - 10,
            assets=[{"tokenId": nft_id, "amount": 1}, {"tokenId": bill_auth_id, "amount": auth_supply}],
            registers={
                "R4": sigma_coll_byte(keys99),
                "R5": sigma_coll_long([5_000_000, 10_000_000, 100, active, settled, sweep_h]),
                "R6": sigma_group_element(c_liab),
                "R7": sigma_coll_byte(v15_bill_hash),
                "R8": sigma_coll_byte(avl),
            },
            tx_id_hex=tx_hex,
            index=index,
        )

    v16_bill_auth = make_ergo_box(
        value=1_500_000,
        ergo_tree_hex=v15_bill_tree,
        creation_height=h_cur - 5,
        assets=[{"tokenId": bill_auth_id, "amount": 1}],
        registers=bill_regs,
        tx_id_hex="33" * 32,
        index=1,
    )
    v16_bill_unauth = make_ergo_box(
        value=1_500_000,
        ergo_tree_hex=v15_bill_tree,
        creation_height=h_cur - 5,
        assets=[],
        registers=bill_regs,
        tx_id_hex="34" * 32,
        index=1,
    )
    fee_box = make_ergo_box(value=1_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, tx_id_hex="44" * 32, index=2)
    sponsor_25 = make_ergo_box(value=2_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey), creation_height=h_cur - 10, tx_id_hex="45" * 32, index=1)
    sponsor_10 = make_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey), creation_height=h_cur - 10, tx_id_hex="46" * 32, index=1)
    sponsor_15 = make_ergo_box(value=1_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey), creation_height=h_cur - 10, tx_id_hex="47" * 32, index=2)

    treasury_50m = make_ergo_box(value=50_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(owner_treasury_pk), creation_height=h_cur, tx_id_hex="55" * 32, index=1)
    treasury_15 = make_ergo_box(value=1_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(owner_treasury_pk), creation_height=h_cur, tx_id_hex="56" * 32, index=0)
    attacker_50m = make_ergo_box(value=50_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, tx_id_hex="66" * 32, index=1)

    v16_gen = make_v16_box(17_500_000, 0, 0, c0, avl0, auth_supply=101, tx_hex="10" * 32)
    v16_rich = make_v16_box(66_000_000, 0, 0, c0, avl0, auth_supply=101, tx_hex="12" * 32)
    v16_active = make_v16_box(15_000_000, 1, 0, c1, avl0, auth_supply=100, tx_hex="20" * 32)

    # T1-03 negative-wrap erasure bill (-5M mod N)
    c_neg, r_neg = fast_pedersen_commit((N - bill_face) % N)
    dr_neg = KeyPair.from_seed(b"v16-neg-dr")
    c_erased, _ = pedersen_commit(0, (r1 + r_neg + int.from_bytes(dr_neg.secret_bytes, "big")) % N)
    v16_bill_neg = make_ergo_box(
        value=1_500_000, ergo_tree_hex=v15_bill_tree, creation_height=h_cur - 5,
        assets=[{"tokenId": bill_auth_id, "amount": 1}],
        registers=dict(bill_regs, R6=sigma_group_element(c_neg)), tx_id_hex="35" * 32, index=1,
    )
    fake_neg_bits = build_l1_range24_bit_commitments(bill_face, r_neg)

    # Action 6 co-signed V15 split fixtures (T1-03 / T1-06 v0.9.4: split 5.0M -> 3.0M + 2.0M + 48x COR range proofs!)
    c_sp0, r_sp0 = pedersen_commit(3_000_000, 777111)
    c_sp1, r_sp1 = pedersen_commit(2_000_000, 777222)
    bits_sp0 = build_l1_range24_bit_commitments(3_000_000, r_sp0)
    bits_sp1 = build_l1_range24_bit_commitments(2_000_000, r_sp1)
    dr_split_int = (r_bill - r_sp0 - r_sp1) % N
    dr_split_kp = KeyPair.from_secret(dr_split_int.to_bytes(32, "big"))
    c1_after_split, _ = pedersen_commit(bill_face, (r1 - dr_split_int) % N)
    v16_sp0 = make_ergo_box(
        value=1_000_000, ergo_tree_hex=v15_bill_tree, creation_height=h_cur,
        assets=[{"tokenId": bill_auth_id, "amount": 1}],
        registers=dict(bill_regs, R6=sigma_group_element(c_sp0)), tx_id_hex="36" * 32, index=1,
    )
    v16_sp1 = make_ergo_box(
        value=1_000_000, ergo_tree_hex=v15_bill_tree, creation_height=h_cur,
        assets=[{"tokenId": bill_auth_id, "amount": 1}],
        registers=dict(bill_regs, R6=sigma_group_element(c_sp1)), tx_id_hex="37" * 32, index=2,
    )
    v16_after_split = make_v16_box(15_000_000, 2, 0, c1_after_split, avl1, auth_supply=99, tx_hex="38" * 32)
    # T1-03 negative-wrap Action 6 split attempt (-10M mod N + 15M == 5M)
    c_sp0_neg, r_sp0_neg = fast_pedersen_commit((N - 10_000_000) % N, 888111)
    c_sp1_big, r_sp1_big = pedersen_commit(15_000_000, 888222)
    dr_neg_split = (r_bill - r_sp0_neg - r_sp1_big) % N
    dr_neg_split_kp = KeyPair.from_secret(dr_neg_split.to_bytes(32, "big"))
    c1_after_neg_split, _ = pedersen_commit(bill_face, (r1 - dr_neg_split) % N)
    v16_sp0_neg = make_ergo_box(
        value=1_000_000, ergo_tree_hex=v15_bill_tree, creation_height=h_cur,
        assets=[{"tokenId": bill_auth_id, "amount": 1}],
        registers=dict(bill_regs, R6=sigma_group_element(c_sp0_neg)), tx_id_hex="39" * 32, index=1,
    )
    v16_sp1_big = make_ergo_box(
        value=1_000_000, ergo_tree_hex=v15_bill_tree, creation_height=h_cur,
        assets=[{"tokenId": bill_auth_id, "amount": 1}],
        registers=dict(bill_regs, R6=sigma_group_element(c_sp1_big)), tx_id_hex="3a" * 32, index=2,
    )
    fake_sp0_neg_bits = build_l1_range24_bit_commitments(10_000_000, r_sp0_neg)
    bits_sp1_big = build_l1_range24_bit_commitments(15_000_000, r_sp1_big)

    def _ctx(*, self_box: dict, inputs: list[dict], outputs: list[dict], height: int, extension: dict) -> dict:
        idx = next(i for i, b in enumerate(inputs) if b["boxId"] == self_box["boxId"])
        return make_ergo_like_context(height=height, boxes_to_spend=inputs, outputs=outputs, self_index=idx, extension=extension)

    # Tuple: (name, expect_ok, ctx, check_fn)
    scenarios: list[tuple[str, bool, dict, object]] = [
        # 1. Action 0 happy path: BALANCED (17.5M + 2.5M sponsor = 17.5M + 1.5M bill + 1.0M fee) + auth token + 24x COR range proof!
        (
            "action0_blinded_underwrite_auth_and_range24",
            True,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen, sponsor_25],
                outputs=[make_v16_box(17_500_000, 1, 0, c1, avl1, auth_supply=100, tx_hex="a0" * 32), v16_bill_auth, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(0), "1": sigma_group_element(delta_r_add.pubkey), "3": sigma_coll_group_element(bill_bits24)},
            ),
            lambda v: assert_sigma_prop_exact(v, required_dlogs={delta_r_add.pubkey.hex(), hot_kp.pubkey.hex()}, min_cor_count=24),
        ),
        # 2. Adv 1: Off-book liability omission
        (
            "adv1_action0_off_book_omission",
            False,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen, sponsor_25],
                outputs=[make_v16_box(17_500_000, 1, 0, c0, avl1, auth_supply=100, tx_hex="a1" * 32), v16_bill_auth, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(0), "1": sigma_group_element(delta_r_add.pubkey), "3": sigma_coll_group_element(bill_bits24)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 3. Adv 2 (T1-03a): Negative-wrap liability erasure bill (-5M mod N) -> REJECTED by L1 24-bit range proof!
        (
            "adv2_t1_03_action0_negative_wrap_erasure_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_active, sponsor_25],
                outputs=[make_v16_box(15_000_000, 2, 0, c_erased, avl1, auth_supply=99, tx_hex="b8" * 32), v16_bill_neg, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(0), "1": sigma_group_element(dr_neg.pubkey), "3": sigma_coll_group_element(fake_neg_bits)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 4. Adv 3: Vault reserve drain via Action 0
        (
            "adv3_action0_vault_drain_rejected",
            False,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen, sponsor_25],
                outputs=[make_v16_box(15_000_000, 1, 0, c1, avl1, auth_supply=100, tx_hex="b5" * 32), v16_bill_auth, make_ergo_box(value=2_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, index=2), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(0), "1": sigma_group_element(delta_r_add.pubkey), "3": sigma_coll_group_element(bill_bits24)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 5. Action 1 happy path: BALANCED (15M + 1M sponsor = 15M + 1M fee)
        (
            "action1_public_zk_solvency_and_avl",
            True,
            _ctx(
                self_box=v16_active,
                inputs=[v16_active, sponsor_10],
                outputs=[make_v16_box(15_000_000, 1, 0, c1, avl1, auth_supply=100, tx_hex="a2" * 32), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(1), "1": sigma_group_element(r1_pt), "2": sigma_long(bill_face)},
            ),
            lambda v: assert_sigma_prop_exact(v, required_dlogs={r1_pt.hex(), hot_kp.pubkey.hex()}),
        ),
        # 6. Adv 4: Insolvent Action 1
        (
            "adv4_action1_insolvent_rejected",
            False,
            _ctx(
                self_box=make_v16_box(9_000_000, 1, 0, c1, avl0, auth_supply=100, tx_hex="a3" * 32),
                inputs=[make_v16_box(9_000_000, 1, 0, c1, avl0, auth_supply=100, tx_hex="a3" * 32), sponsor_10],
                outputs=[make_v16_box(9_000_000, 1, 0, c1, avl1, auth_supply=100, tx_hex="a4" * 32), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(1), "1": sigma_group_element(r1_pt), "2": sigma_long(bill_face)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 7. Action 2 happy path: Owner cold-key sovereign control (BALANCED: 17.5M = 16.5M + 1.0M fee, exact ProveDlog(ownerColdPk)!)
        (
            "action2_owner_cold_sovereign_control",
            True,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen],
                outputs=[make_ergo_box(value=16_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(cold_kp.pubkey), creation_height=h_cur, assets=[{"tokenId": nft_id, "amount": 1}, {"tokenId": bill_auth_id, "amount": 101}], tx_id_hex="a5" * 32, index=0), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(2)},
            ),
            lambda v: assert_sigma_prop_exact(v, exact_single_dlog=cold_kp.pubkey.hex()),
        ),
        # 8. Action 3 happy path: BALANCED (1.5M bill + 15M vault + 1.5M sponsor = 1.5M payout + 15.5M vault + 1.0M fee) + auth token reclaimed!
        (
            "action3_authenticated_blinded_settlement_recycle",
            True,
            _ctx(
                self_box=v16_active,
                inputs=[v16_bill_auth, v16_active, sponsor_15],
                outputs=[treasury_15, make_v16_box(15_500_000, 0, 1, c2, avl1, auth_supply=101, tx_hex="a6" * 32, index=1), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
            lambda v: assert_sigma_prop_exact(v, required_dlogs={delta_r_sub.pubkey.hex(), hot_kp.pubkey.hex()}),
        ),
        # 9. Adv 5 (T1-03b): Unauthenticated dummy V15 bill (lacking billAuthTokenId) -> REJECTED!
        (
            "adv5_t1_03_action3_unauth_dummy_bill_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_bill_unauth, v16_active, sponsor_15],
                outputs=[treasury_15, make_v16_box(15_500_000, 0, 1, c2, avl1, auth_supply=100, tx_hex="b9" * 32, index=1), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 10. Adv 6: Spoofed non-V15 bill input
        (
            "adv6_action3_fake_bill_input_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[make_ergo_box(value=1_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur - 5, assets=[{"tokenId": bill_auth_id, "amount": 1}], registers=bill_regs, tx_id_hex="a7" * 32, index=0), v16_active, sponsor_15],
                outputs=[treasury_15, make_v16_box(15_500_000, 0, 1, c2, avl1, auth_supply=101, tx_hex="a8" * 32, index=1), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 11. Adv 7: Forged liability erasure
        (
            "adv7_action3_forged_liability_erasure_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_bill_auth, v16_active, sponsor_15],
                outputs=[treasury_15, make_v16_box(15_500_000, 0, 1, c0, avl1, auth_supply=101, tx_hex="a9" * 32, index=1), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 12. Adv 8: Action 3 vault drain
        (
            "adv8_action3_vault_drain_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_bill_auth, v16_active, sponsor_15],
                outputs=[treasury_15, make_v16_box(14_999_999, 0, 1, c2, avl1, auth_supply=101, tx_hex="aa" * 32, index=1), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 13. Action 4 happy path: BALANCED (66M = 15M vault + 50M treasury + 1M fee -> 1.96% fee ratio, >=30-block cooldown!)
        (
            "action4_hardened_l1_treasury_sweep",
            True,
            _ctx(
                self_box=v16_rich,
                inputs=[v16_rich],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="ab" * 32), treasury_50m, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
            lambda v: assert_sigma_prop_exact(v, required_dlogs={r0_pt.hex(), hot_kp.pubkey.hex()}),
        ),
        # 14. Adv 9: Compromised hot key redirects sweep to attacker
        (
            "adv9_action4_attacker_redirect_rejected",
            False,
            _ctx(
                self_box=v16_rich,
                inputs=[v16_rich],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="ac" * 32), attacker_50m, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 15. Adv 10: Rogue 3rd output
        (
            "adv10_action4_rogue_third_output_rejected",
            False,
            _ctx(
                self_box=v16_rich,
                inputs=[v16_rich],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="ae" * 32), treasury_50m, make_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, index=2)],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 16. Adv 11 (T1-04a): 83.33% Miner-fee siphoning attack (1M treasury + 5M fee) -> REJECTED!
        (
            "adv11_t1_04_action4_83pct_miner_fee_siphon_rejected",
            False,
            _ctx(
                self_box=make_v16_box(21_000_000, 0, 0, c0, avl0, auth_supply=101, tx_hex="b0" * 32),
                inputs=[make_v16_box(21_000_000, 0, 0, c0, avl0, auth_supply=101, tx_hex="b0" * 32)],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="b1" * 32), make_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(owner_treasury_pk), creation_height=h_cur, index=1), make_ergo_box(value=5_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, index=2)],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 17. Adv 12 (T1-04b): Proportional ratio breach (10M treasury + 1M fee < 50x) -> REJECTED!
        (
            "adv12_t1_04_action4_ratio_breach_10x_rejected",
            False,
            _ctx(
                self_box=make_v16_box(26_000_000, 0, 0, c0, avl0, auth_supply=101, tx_hex="c2" * 32),
                inputs=[make_v16_box(26_000_000, 0, 0, c0, avl0, auth_supply=101, tx_hex="c2" * 32)],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="c3" * 32), make_ergo_box(value=10_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(owner_treasury_pk), creation_height=h_cur, index=1), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 18. Adv 13 (T1-04c): Chained sweep violating 30-block cooldown (`HEIGHT < lastSweepHeight + 30`) -> REJECTED!
        (
            "adv13_t1_04_action4_cooldown_bypass_rejected",
            False,
            _ctx(
                self_box=make_v16_box(66_000_000, 0, 0, c0, avl0, auth_supply=101, sweep_h=h_cur - 5, tx_hex="c4" * 32),
                inputs=[make_v16_box(66_000_000, 0, 0, c0, avl0, auth_supply=101, sweep_h=h_cur - 5, tx_hex="c4" * 32)],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, auth_supply=101, sweep_h=h_cur, tx_hex="c5" * 32), treasury_50m, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 19. Adv 14: Insolvent sweep
        (
            "adv14_action4_insolvent_sweep_rejected",
            False,
            _ctx(
                self_box=make_v16_box(66_000_000, 1, 0, c1, avl0, auth_supply=100, tx_hex="b3" * 32),
                inputs=[make_v16_box(66_000_000, 1, 0, c1, avl0, auth_supply=100, tx_hex="b3" * 32)],
                outputs=[make_v16_box(15_000_000, 1, 0, c1, avl1, auth_supply=100, sweep_h=h_cur, tx_hex="b4" * 32), treasury_50m, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r1_pt), "2": sigma_long(bill_face)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 20. Action 6 happy path (T1-03 / T1-06 v0.9.4): BALANCED (15M vault + 1.5M bill + 1.5M sponsor = 15M + 1M + 1M + 1M fee) + 48x COR range proofs!
        (
            "action6_cosigned_v15_bill_split_range48",
            True,
            _ctx(
                self_box=v16_active,
                inputs=[v16_active, v16_bill_auth, sponsor_15],
                outputs=[v16_after_split, v16_sp0, v16_sp1, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(6), "1": sigma_group_element(dr_split_kp.pubkey), "4": sigma_coll_group_element(bits_sp0 + bits_sp1)},
            ),
            lambda v: assert_sigma_prop_exact(v, required_dlogs={dr_split_kp.pubkey.hex(), hot_kp.pubkey.hex()}, min_cor_count=48),
        ),
        # 21. Adv 15 (T1-03): Negative-wrap child commitment in Action 6 (-10M mod N + 15M = 5M) -> REJECTED by Bank L1 48x COR range proofs!
        (
            "adv15_t1_03_action6_negative_wrap_split_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_active, v16_bill_auth, sponsor_15],
                outputs=[make_v16_box(15_000_000, 2, 0, c1_after_neg_split, avl1, auth_supply=99, tx_hex="3b" * 32), v16_sp0_neg, v16_sp1_big, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(6), "1": sigma_group_element(dr_neg_split_kp.pubkey), "4": sigma_coll_group_element(fake_sp0_neg_bits + bits_sp1_big)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
        # 22. Adv 16 (T1-03): Extra rogue 5th output in Action 6 -> REJECTED by OUTPUTS.size <= 4!
        (
            "adv16_t1_03_action6_extra_output_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_active, v16_bill_auth, sponsor_25],
                outputs=[v16_after_split, v16_sp0, v16_sp1, make_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, index=3), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(6), "1": sigma_group_element(dr_split_kp.pubkey), "4": sigma_coll_group_element(bits_sp0 + bits_sp1)},
            ),
            lambda v: assert_sigma_prop_exact(v, expect_trivial=False),
        ),
    ]

    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-v16-vm-") as tmp:
        tmp_path = pathlib.Path(tmp)
        (tmp_path / "data").mkdir(parents=True, exist_ok=True)
        conf_path = tmp_path / "offline.conf"
        conf_path.write_text(
            f"""
ergo {{
  directory = "{(tmp_path / 'data').as_posix()}"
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
                    print(f"ERGO_NODE_EXITED_EARLY code={proc.returncode}:\n{out[-1500:]}", file=sys.stderr)
                    return 2
                st, _ = http_json("GET", "/info", timeout=3.0)
                if st == 200:
                    ready = True
                    break
                time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo 6.0.8 offline VM did not boot within 45s", file=sys.stderr)
                return 2

            if "--replay-recovery" in sys.argv:
                return replay_recovery_suite(16, http_json)
            # Action 2 must be literal false for every nonzero active count.
            recovery = run_recovery_suite(
                # RC2: reject backdated/equal/overflow/malformed R8 and exercise cold rotation.
                16, http_json, owner_cold_counts=(0, 1, 2, -1, (1 << 63) - 1), rc2_hardening=True,
            )
            results = []
            passed = 0
            adv_rejected = 0
            for name, expect_ok, ctx, check_fn in scenarios:
                if expect_ok:
                    assert_fixture_balanced(ctx)
                st, resp = http_json(
                    "POST",
                    "/script/executeWithContext",
                    {"script": v16_source, "env": {}, "namedConstants": {}, "context": ctx},
                )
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
                print(f"[{'PASS' if ok else 'FAIL'}] {name:52s} cost={cost:5d} -> {sigma_kind(val)}")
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
        "schema": "valun-v16-dark-bank-vm-proofs/2",
        "compiler": "ergo-6.0.8 (/script/executeWithContext)",
        "contract": "v16_dark_pool_clearing_bank.es",
        "ergo_tree_bytes": manifest["contracts"]["v16_dark_pool_clearing_bank.es"]["ergo_tree_bytes"],
        "ergo_tree_blake2b256": manifest["contracts"]["v16_dark_pool_clearing_bank.es"]["ergo_tree_blake2b256"],
        "p2s_address": manifest["contracts"]["v16_dark_pool_clearing_bank.es"]["p2s_address"],
        "recovery": recovery,
        "cases_total": len(results),
        "cases_passed": passed,
        "adversarial_rejections": adv_rejected,
        "results": results,
    }
    PROOFS_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    shutil.copy2(PROOFS_OUT, PKG_DATA / PROOFS_OUT.name)
    shutil.copy2(CONTRACTS_DIR / "v16_dark_pool_clearing_bank.es", PKG_DATA / "v16_dark_pool_clearing_bank.es")
    shutil.copy2(MANIFEST_PATH, PKG_DATA / MANIFEST_PATH.name)
    print(f"\nVERIFIED {passed}/{len(results)} V16 IRONCLAD VM PROOFS ({adv_rejected} ADVERSARIAL EXPLOITS REJECTED)!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
