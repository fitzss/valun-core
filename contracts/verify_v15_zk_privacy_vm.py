"""Formal & Adversarial Ergo 6.0.8 Sigma VM Verification for V15 Zero-Knowledge Dark-Pool Clearing & Public Solvency.

Boots real unmodified `ergo-6.0.8.jar` offline (127.0.0.1, zero peers) and executes 20 real Sigma VM
scenarios (7 happy paths + 13 adversarial exploit rejections) directly inside `/script/executeWithContext`:

V15 Dark-Pool Commercial Bill (`v15_zk_dark_pool_bill.es` — 11 proofs):
  1. Path 0: Zero-Knowledge Confidential Split (`1.0 ERG -> 0.6 + 0.4 ERG` with ZERO amounts on-chain!)
  2. Adv  1: Pedersen Inflation Attack (`1.0 ERG -> 0.7 + 0.4 = 1.1 ERG`) -> REJECTED
  3. Path 1: Selective Pedersen Opening (`C_in == 1.0*H + R_blind`) against L1 payout
  4. Adv  2: Open Wrong Amount (`1.0 ERG` opened as `0.5 ERG`) -> REJECTED
  5. Path 2: Anonymous 1-of-4 Acceptance House Ring Factoring (`anyOf(h0..h3)`) rotating stealth key
  6. Adv  3: Ring Factor Tamper (`pedersenC` mutated during factoring) -> REJECTED
  7. Path 3: Native Chaum-Pedersen Viewing-Key Audit (`proveDHTuple(G, ephemR, viewPk, sharedS)`)
  8. Adv  4: Audit Tamper (mutating bill registers during Path 3) -> REJECTED

V15 Dark-Pool Bank Solvency Vault (`v15_zk_solvency_vault.es` — 9 proofs):
  9. Action 0: Reserve-preserving, range24-proved underwriting (`R6_out == R6_in * C_newBill * deltaR`)
 10. Adv    5: FTX Off-Book Liability Omission (spawning bill without adding `C_newBill` to `R6`) -> REJECTED
 11. Adv    6: Non-V15 Bill Output Spoof (pointing `OUTPUTS(1)` to attacker P2PK) -> REJECTED
 12. Action 1: Public Zero-Knowledge Solvency Attestation (`10 ERG >= 4 ERG hidden liab + 2 ERG floor`)
 13. Adv    7: Insolvent Bank Rejection (`5 ERG < 4 ERG liab + 2 ERG floor`) -> REJECTED
 14. Action 2: Owner Cold-Key Control with zero active bills (plain P2PK withdrawal).
 RC3 also rejects legacy Action 0 reserve drains, missing range24, and bad range24 reconstruction.
 Recovery also checks cold sweeps with active counts 1, 2, -1, and Long.MaxValue.

Writes `contracts/V15_ZK_PRIVACY_VM_PROOFS.json` and syncs all V15 contracts + manifest into
`valun_core/package_data/`.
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
    count_cor_nodes,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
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
from valun_core.schnorr import KeyPair, N
from valun_core.zk_privacy import (
    NUMS_H_HEX,
    StealthIdentity,
    create_shielded_dark_pool_bill,
    pedersen_commit,
    verify_nums_h,
)

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PROOFS_OUT = CONTRACTS_DIR / "V15_ZK_PRIVACY_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = int(os.environ.get("VALUN_ERGO_API_PORT", "19120"))
P2P_PORT = int(os.environ.get("VALUN_ERGO_P2P_PORT", "19121"))
API_KEY = "valun-v15-zk-privacy-vm"


def http_json(method: str, path: str, payload: dict | None = None) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"api_key": API_KEY, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw


def sigma_kind(val: dict) -> str:
    if "condition" in val:
        return f"TrivialProp({val['condition']})"
    if "g" in val and "h" in val and "u" in val and "v" in val:
        return f"ProveDHTuple(u={val['u'][:12]}...,v={val['v'][:12]}...)"
    if val.get("op") == -51 and "h" in val:
        return f"ProveDlog({val['h'][:16]}...)"
    if "args" in val:
        return f"Compound({val.get('op')}; {','.join(sigma_kind(a) for a in val['args'])})"
    return json.dumps(val)


def fmt_res(st: int, r: dict | str) -> tuple[dict, int | None, str]:
    if st == 200 and isinstance(r, dict) and "value" in r:
        return r["value"], r.get("cost"), sigma_kind(r["value"])
    return {}, None, f"HTTP_{st}:{str(r)[:260]}"


def exec_v1(script_src: str, ctx: dict) -> tuple[int, dict | str]:
    return http_json(
        "POST",
        "/script/executeWithContext",
        {"script": script_src, "namedConstants": {}, "treeVersion": 1, "context": ctx},
    )


def find_dlog_pubkeys(val: dict) -> set[str]:
    out: set[str] = set()
    if not isinstance(val, dict):
        return out
    if val.get("op") == -51 and "h" in val and "u" not in val:
        out.add(val["h"])
    for a in val.get("args", []):
        out.update(find_dlog_pubkeys(a))
    return out


def find_dh_tuples(val: dict) -> list[dict]:
    out: list[dict] = []
    if not isinstance(val, dict):
        return out
    if "g" in val and "h" in val and "u" in val and "v" in val:
        out.append(val)
    for a in val.get("args", []):
        out.extend(find_dh_tuples(a))
    return out


def has_op(val: dict, op_code: int) -> bool:
    if not isinstance(val, dict):
        return False
    if val.get("op") == op_code:
        return True
    return any(has_op(a, op_code) for a in val.get("args", []))


def run_suite() -> dict:
    assert verify_nums_h(), "NUMS generator H self-check failed"
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    bill_meta = manifest["contracts"]["v15_zk_dark_pool_bill.es"]
    vault_meta = manifest["contracts"]["v15_zk_solvency_vault.es"]
    bill_tree = bill_meta["ergo_tree_hex"]
    vault_tree = vault_meta["ergo_tree_hex"]
    bill_hash = bytes.fromhex(bill_meta["ergo_tree_blake2b256"])
    bill_src = (CONTRACTS_DIR / "v15_zk_dark_pool_bill.es").read_text(encoding="utf-8")
    vault_src = (CONTRACTS_DIR / "v15_zk_solvency_vault.es").read_text(encoding="utf-8")

    # Deterministic identities & 4-house Acceptance Ring
    recipient = StealthIdentity.from_seed(b"v15-recipient-alpha")
    recipient2 = StealthIdentity.from_seed(b"v15-recipient-beta")
    recipient3 = StealthIdentity.from_seed(b"v15-recipient-gamma")
    houses = [KeyPair.from_seed(f"v15-acceptance-house-{i}".encode()) for i in range(4)]
    house_pks = [h.pubkey for h in houses]

    owner_cold = KeyPair.from_seed(b"v15-bank-owner-cold")
    bank_hot = KeyPair.from_seed(b"v15-bank-hot-agent")
    attacker = KeyPair.from_seed(b"v15-attacker")

    vault_nft = blake2b256(b"valun-v15-dark-pool-vault-nft").hex()
    height = 1_938_000

    # Create primary shielded 1.0 ERG bill
    v_in = 1_000_000_000
    bill_in = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=recipient.spend_kp.pubkey,
        recipient_view_pubkey33=recipient.view_kp.pubkey,
        amount_nanoerg=v_in,
        work_spec="confidential-gpu-cluster-settlement-epoch-15",
        ring_pubkeys33=house_pks,
    )
    regs_in = bill_in["public_onchain_box_registers"]
    r_in = int(bill_in["sender_private_witness"]["blinding_r_hex"], 16)
    ephem_r_in = bytes.fromhex(regs_in["R4_ephemeral_pubkey_hex"])
    stealth_pk_in = bytes.fromhex(regs_in["R5_stealth_one_time_pubkey_hex"])
    pedersen_c_in = bytes.fromhex(regs_in["R6_pedersen_commitment_hex"])
    salted_spec_in = bytes.fromhex(regs_in["R8_salted_spec_hash_hex"])
    enc_note_in = bytes.fromhex(regs_in["R9_encrypted_viewing_note_hex"])
    shared_s_in = bytes.fromhex(bill_in["sender_private_witness"]["shared_s_hex"])

    def make_bill_box(
        *,
        ephem_r: bytes,
        stealth_pk: bytes,
        pedersen_c: bytes,
        ring_pks: list[bytes],
        salted_spec: bytes,
        enc_note: bytes,
        value: int = 1_000_000_000,
        index: int = 0,
        tx_id_hex: str = "aa" * 32,
    ) -> dict:
        return make_ergo_box(
            value=value,
            ergo_tree_hex=bill_tree,
            creation_height=height - 5,
            registers={
                "R4": sigma_coll_byte(ephem_r),
                "R5": sigma_group_element(stealth_pk),
                "R6": sigma_group_element(pedersen_c),
                "R7": sigma_coll_group_element(ring_pks),
                "R8": sigma_coll_byte(salted_spec),
                "R9": sigma_coll_byte(enc_note),
            },
            index=index,
            tx_id_hex=tx_id_hex,
        )

    self_bill_box = make_bill_box(
        ephem_r=ephem_r_in,
        stealth_pk=stealth_pk_in,
        pedersen_c=pedersen_c_in,
        ring_pks=house_pks,
        salted_spec=salted_spec_in,
        enc_note=enc_note_in,
        value=v_in,
    )

    results: list[dict] = []

    def record(name: str, expected: str, st: int, raw: dict | str, ok: bool, detail: str) -> None:
        _, cost, summary = fmt_res(st, raw)
        results.append(
            {
                "test": name,
                "expected": expected,
                "passed": bool(ok),
                "http_status": st,
                "sigma_cost": cost,
                "sigma_result": summary,
                "detail": detail,
            }
        )
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}: cost={cost} | {summary}")

    # ------------------------------------------------------------------
    # TEST 1: V15 Bill Path 0 — ZK Confidential Split (1.0 -> 0.6 + 0.4 ERG)
    # ------------------------------------------------------------------
    b_split0 = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=recipient2.spend_kp.pubkey,
        recipient_view_pubkey33=recipient2.view_kp.pubkey,
        amount_nanoerg=600_000_000,
        work_spec="split-part-0",
        ring_pubkeys33=house_pks,
    )
    b_split1 = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=recipient3.spend_kp.pubkey,
        recipient_view_pubkey33=recipient3.view_kp.pubkey,
        amount_nanoerg=400_000_000,
        work_spec="split-part-1",
        ring_pubkeys33=house_pks,
    )
    r0 = int(b_split0["sender_private_witness"]["blinding_r_hex"], 16)
    r1 = int(b_split1["sender_private_witness"]["blinding_r_hex"], 16)
    delta_r_split = (r_in - r0 - r1) % N
    delta_kp_split = KeyPair.from_secret(delta_r_split.to_bytes(32, "big"))

    out_split0 = make_bill_box(
        ephem_r=bytes.fromhex(b_split0["public_onchain_box_registers"]["R4_ephemeral_pubkey_hex"]),
        stealth_pk=bytes.fromhex(b_split0["public_onchain_box_registers"]["R5_stealth_one_time_pubkey_hex"]),
        pedersen_c=bytes.fromhex(b_split0["public_onchain_box_registers"]["R6_pedersen_commitment_hex"]),
        ring_pks=house_pks,
        salted_spec=salted_spec_in,
        enc_note=bytes.fromhex(b_split0["public_onchain_box_registers"]["R9_encrypted_viewing_note_hex"]),
        value=500_000_000,
        index=0,
        tx_id_hex="bb" * 32,
    )
    out_split1 = make_bill_box(
        ephem_r=bytes.fromhex(b_split1["public_onchain_box_registers"]["R4_ephemeral_pubkey_hex"]),
        stealth_pk=bytes.fromhex(b_split1["public_onchain_box_registers"]["R5_stealth_one_time_pubkey_hex"]),
        pedersen_c=bytes.fromhex(b_split1["public_onchain_box_registers"]["R6_pedersen_commitment_hex"]),
        ring_pks=house_pks,
        salted_spec=salted_spec_in,
        enc_note=bytes.fromhex(b_split1["public_onchain_box_registers"]["R9_encrypted_viewing_note_hex"]),
        value=500_000_000,
        index=1,
        tx_id_hex="bb" * 32,
    )
    bits_split0 = build_l1_range24_bit_commitments(600_000_000, r0)
    bits_split1 = build_l1_range24_bit_commitments(400_000_000, r1)
    ctx1 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[out_split0, out_split1],
        extension={
            "0": sigma_byte(0),
            "1": sigma_group_element(delta_kp_split.pubkey),
            "4": sigma_coll_group_element(bits_split0 + bits_split1),
        },
    )
    assert_fixture_balanced(ctx1)
    st1, r1_res = exec_v1(bill_src, ctx1)
    v1_val, _, _ = fmt_res(st1, r1_res)
    record(
        "v15_bill_path0_zk_confidential_split",
        "48x COR(2) native L1 range proofs && ProveDlog(deltaR) && ProveDlog(stealthBenefPk)",
        st1,
        r1_res,
        st1 == 200
        and assert_sigma_prop_exact(
            v1_val,
            required_dlogs={delta_kp_split.pubkey.hex(), stealth_pk_in.hex()},
            min_cor_count=48,
        ),
        "1.0 ERG -> 0.6 + 0.4 ERG proved in 100% zero knowledge via Pedersen conservation + 48 native L1 COR bit-range proofs",
    )

    # T1-06 Adversarial: Negative-wrap split (v0=1.5 ERG, v1=-0.5 ERG mod N) passing naive Pedersen sum -> REJECTED by L1 range proof!
    from valun_core.zk_range_and_clearing import fast_pedersen_commit

    c_wrap0, r_wrap0 = fast_pedersen_commit(1_500_000_000)
    c_wrap1, r_wrap1 = fast_pedersen_commit((N - 500_000_000) % N)
    dr_wrap = (r_in - r_wrap0 - r_wrap1) % N
    dr_wrap_kp = KeyPair.from_secret(dr_wrap.to_bytes(32, "big"))
    out_w0 = dict(out_split0, additionalRegisters=dict(out_split0["additionalRegisters"], R6=sigma_group_element(c_wrap0)))
    out_w1 = dict(out_split1, additionalRegisters=dict(out_split1["additionalRegisters"], R6=sigma_group_element(c_wrap1)))
    bits_w0 = build_l1_range24_bit_commitments(1_500_000_000, r_wrap0)
    bits_w1_fake = build_l1_range24_bit_commitments(500_000_000, r_wrap1)
    ctx_wrap = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[out_w0, out_w1],
        extension={
            "0": sigma_byte(0),
            "1": sigma_group_element(dr_wrap_kp.pubkey),
            "4": sigma_coll_group_element(bits_w0 + bits_w1_fake),
        },
    )
    st_w, r_w = exec_v1(bill_src, ctx_wrap)
    vw_val, _, _ = fmt_res(st_w, r_w)
    record(
        "v15_bill_adv_t1_06_negative_wrap_split_rejected",
        "REJECTED (TrivialProp(False))",
        st_w,
        r_w,
        st_w == 200 and vw_val.get("condition") is False,
        "T1-06 negative-wrap split (1.5 ERG + (-0.5 ERG mod N)) rejected by native L1 24-bit Pedersen range proof!",
    )

    # T1-03 CRITICAL Adversarial: Tokenized V15 bill carrying `(billAuthId, 1L)` trying standalone Path 0 split to leak `billAuthId` into unranged OUTPUTS(2) -> REJECTED!
    auth_tid = blake2b256(b"v16-bill-auth-token").hex()
    tok_bill_box = dict(self_bill_box, assets=[{"tokenId": auth_tid, "amount": 1}])
    fake_unranged_out2 = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(recipient.spend_kp.pubkey),
        creation_height=height,
        assets=[{"tokenId": auth_tid, "amount": 1}],
        tx_id_hex="bc" * 32,
        index=2,
    )
    ctx_tok_leak = make_ergo_like_context(
        height=height,
        boxes_to_spend=[tok_bill_box],
        outputs=[out_split0, out_split1, fake_unranged_out2],
        extension={
            "0": sigma_byte(0),
            "1": sigma_group_element(delta_kp_split.pubkey),
            "4": sigma_coll_group_element(bits_split0 + bits_split1),
        },
    )
    st_tl, r_tl = exec_v1(bill_src, ctx_tok_leak)
    vtl_val, _, _ = fmt_res(st_tl, r_tl)
    record(
        "v15_bill_adv_t1_03_tokenized_path0_token_leak_rejected",
        "REJECTED (TrivialProp(False))",
        st_tl,
        r_tl,
        st_tl == 200 and vtl_val.get("condition") is False,
        "T1-03 tokenized V15 bill Path 0 standalone split leaking billAuthId into OUTPUTS(2) rejected in L1 consensus!",
    )

    # T1-03 Adversarial: Tokenized V15 bill attempting Path 1 settlement without V16 vault reclaiming billAuthId -> REJECTED!
    r_blind_kp_adv = KeyPair.from_secret(r_in.to_bytes(32, "big"))
    payout_adv = make_ergo_box(
        value=v_in,
        ergo_tree_hex=p2pk_ergo_tree_hex(recipient.spend_kp.pubkey),
        creation_height=height,
        index=0,
        tx_id_hex="bd" * 32,
    )
    ctx_tok_p1 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[tok_bill_box],
        outputs=[payout_adv],
        extension={"0": sigma_byte(1), "1": sigma_group_element(r_blind_kp_adv.pubkey), "2": sigma_long(v_in)},
    )
    st_tp1, r_tp1 = exec_v1(bill_src, ctx_tok_p1)
    vtp1_val, _, _ = fmt_res(st_tp1, r_tp1)
    record(
        "v15_bill_adv_t1_03_tokenized_path1_no_reclaim_rejected",
        "REJECTED (TrivialProp(False))",
        st_tp1,
        r_tp1,
        st_tp1 == 200 and vtp1_val.get("condition") is False,
        "T1-03 tokenized V15 bill Path 1 without V16 vault reclaiming billAuthId rejected in L1 consensus!",
    )

    # ------------------------------------------------------------------
    # TEST 2: Adversarial — Pedersen Inflation Attack (1.0 -> 0.7 + 0.4 = 1.1 ERG)
    # ------------------------------------------------------------------
    c_inf0, r_inf0 = pedersen_commit(700_000_000)
    c_inf1, r_inf1 = pedersen_commit(400_000_000)
    delta_inf = (r_in - r_inf0 - r_inf1) % N
    delta_kp_inf = KeyPair.from_secret(delta_inf.to_bytes(32, "big"))
    out_inf0 = dict(out_split0, additionalRegisters=dict(out_split0["additionalRegisters"], R6=sigma_group_element(c_inf0)))
    out_inf1 = dict(out_split1, additionalRegisters=dict(out_split1["additionalRegisters"], R6=sigma_group_element(c_inf1)))
    ctx2 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[out_inf0, out_inf1],
        extension={"0": sigma_byte(0), "1": sigma_group_element(delta_kp_inf.pubkey)},
    )
    st2, r2_res = exec_v1(bill_src, ctx2)
    v2_val, _, _ = fmt_res(st2, r2_res)
    record(
        "v15_bill_adv_pedersen_inflation_attack",
        "REJECTED (TrivialProp(False))",
        st2,
        r2_res,
        st2 == 200 and v2_val.get("condition") is False,
        "Attacker attempted 1.0 -> 0.7 + 0.4 = 1.1 ERG inflation; NUMS generator H binding rejected inflation in Sigma VM",
    )

    # ------------------------------------------------------------------
    # TEST 3: V15 Bill Path 1 — Selective Pedersen Opening & L1 Settlement
    # ------------------------------------------------------------------
    r_blind_kp = KeyPair.from_secret(r_in.to_bytes(32, "big"))
    payout_box = make_ergo_box(
        value=v_in,
        ergo_tree_hex=p2pk_ergo_tree_hex(recipient.spend_kp.pubkey),
        creation_height=height,
        index=0,
        tx_id_hex="cc" * 32,
    )
    ctx3 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[payout_box],
        extension={
            "0": sigma_byte(1),
            "1": sigma_group_element(r_blind_kp.pubkey),
            "2": sigma_long(v_in),
        },
    )
    st3, r3_res = exec_v1(bill_src, ctx3)
    v3_val, _, _ = fmt_res(st3, r3_res)
    dlogs3 = find_dlog_pubkeys(v3_val)
    record(
        "v15_bill_path1_selective_pedersen_opening",
        "ProveDlog(rBlind) && ProveDlog(stealthBenefPk)",
        st3,
        r3_res,
        st3 == 200 and r_blind_kp.pubkey.hex() in dlogs3 and stealth_pk_in.hex() in dlogs3,
        "Selectively opened C_in == H.exp(1000000000) * R_blind against 1.0 ERG L1 payout box",
    )

    # ------------------------------------------------------------------
    # TEST 4: Adversarial — Open Wrong Amount (1.0 ERG opened as 0.5 ERG)
    # ------------------------------------------------------------------
    ctx4 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[payout_box],
        extension={
            "0": sigma_byte(1),
            "1": sigma_group_element(r_blind_kp.pubkey),
            "2": sigma_long(500_000_000),
        },
    )
    st4, r4_res = exec_v1(bill_src, ctx4)
    v4_val, _, _ = fmt_res(st4, r4_res)
    record(
        "v15_bill_adv_open_wrong_amount",
        "REJECTED (TrivialProp(False))",
        st4,
        r4_res,
        st4 == 200 and v4_val.get("condition") is False,
        "Opening 1.0 ERG Pedersen commitment as 0.5 ERG rejected by H.exp(v) * R_blind equality check",
    )

    # ------------------------------------------------------------------
    # TEST 5: V15 Bill Path 2 — Anonymous 1-of-4 Acceptance House Ring Factoring
    # ------------------------------------------------------------------
    rotated_bill = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=recipient2.spend_kp.pubkey,
        recipient_view_pubkey33=recipient2.view_kp.pubkey,
        amount_nanoerg=v_in,
        work_spec="confidential-gpu-cluster-settlement-epoch-15",
        ring_pubkeys33=house_pks,
    )
    out_factored = make_bill_box(
        ephem_r=bytes.fromhex(rotated_bill["public_onchain_box_registers"]["R4_ephemeral_pubkey_hex"]),
        stealth_pk=bytes.fromhex(rotated_bill["public_onchain_box_registers"]["R5_stealth_one_time_pubkey_hex"]),
        pedersen_c=pedersen_c_in,
        ring_pks=house_pks,
        salted_spec=salted_spec_in,
        enc_note=bytes.fromhex(rotated_bill["public_onchain_box_registers"]["R9_encrypted_viewing_note_hex"]),
        value=v_in,
        index=0,
        tx_id_hex="dd" * 32,
    )
    ctx5 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[out_factored],
        extension={"0": sigma_byte(2)},
    )
    st5, r5_res = exec_v1(bill_src, ctx5)
    v5_val, _, _ = fmt_res(st5, r5_res)
    dlogs5 = find_dlog_pubkeys(v5_val)
    all_4_houses_in_ring = all(h.hex() in dlogs5 for h in house_pks)
    record(
        "v15_bill_path2_anonymous_1of4_ring_factoring",
        "anyOf(h0..h3) && ProveDlog(stealthBenefPk)",
        st5,
        r5_res,
        st5 == 200 and all_4_houses_in_ring and stealth_pk_in.hex() in dlogs5 and has_op(v5_val, -105),
        "Native Ergo Sigma 1-of-4 OR-ring (op=-105) hides which Acceptance House factored the bill while rotating stealth key",
    )

    # ------------------------------------------------------------------
    # TEST 6: Adversarial — Mutate Pedersen Commitment During Ring Factoring
    # ------------------------------------------------------------------
    c_tampered, _ = pedersen_commit(9_999_999_999)
    out_tampered = dict(
        out_factored,
        additionalRegisters=dict(out_factored["additionalRegisters"], R6=sigma_group_element(c_tampered)),
    )
    ctx6 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[out_tampered],
        extension={"0": sigma_byte(2)},
    )
    st6, r6_res = exec_v1(bill_src, ctx6)
    v6_val, _, _ = fmt_res(st6, r6_res)
    record(
        "v15_bill_adv_ring_tamper_pedersen",
        "REJECTED (TrivialProp(False))",
        st6,
        r6_res,
        st6 == 200 and v6_val.get("condition") is False,
        "Mutating hidden Pedersen face value R6 during ring factoring rejected in Sigma VM",
    )

    # ------------------------------------------------------------------
    # TEST 7: V15 Bill Path 3 — Native Chaum-Pedersen Viewing-Key Audit (`proveDHTuple`)
    # ------------------------------------------------------------------
    out_audit_same = make_bill_box(
        ephem_r=ephem_r_in,
        stealth_pk=stealth_pk_in,
        pedersen_c=pedersen_c_in,
        ring_pks=house_pks,
        salted_spec=salted_spec_in,
        enc_note=enc_note_in,
        value=v_in,
        index=0,
        tx_id_hex="ee" * 32,
    )
    ctx7 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[out_audit_same],
        extension={
            "0": sigma_byte(3),
            "1": sigma_group_element(recipient.view_kp.pubkey),
            "3": sigma_group_element(shared_s_in),
        },
    )
    st7, r7_res = exec_v1(bill_src, ctx7)
    v7_val, _, _ = fmt_res(st7, r7_res)
    dhts7 = find_dh_tuples(v7_val)
    dht_ok = any(
        d.get("h") == ephem_r_in.hex()
        and d.get("u") == recipient.view_kp.pubkey.hex()
        and d.get("v") == shared_s_in.hex()
        for d in dhts7
    )
    record(
        "v15_bill_path3_chaum_pedersen_viewing_key_audit",
        "ProveDHTuple(G, ephemR, viewPk, sharedS)",
        st7,
        r7_res,
        st7 == 200 and dht_ok,
        "Native Ergo L1 Chaum-Pedersen proveDHTuple verified selective viewing-key disclosure without revealing view_sk!",
    )

    # ------------------------------------------------------------------
    # TEST 8: Adversarial — Audit Path Mutates Stealth Beneficiary Key
    # ------------------------------------------------------------------
    out_audit_steal = dict(
        out_audit_same,
        additionalRegisters=dict(out_audit_same["additionalRegisters"], R5=sigma_group_element(attacker.pubkey)),
    )
    ctx8 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[self_bill_box],
        outputs=[out_audit_steal],
        extension={
            "0": sigma_byte(3),
            "1": sigma_group_element(recipient.view_kp.pubkey),
            "3": sigma_group_element(shared_s_in),
        },
    )
    st8, r8_res = exec_v1(bill_src, ctx8)
    v8_val, _, _ = fmt_res(st8, r8_res)
    record(
        "v15_bill_adv_audit_mutates_box",
        "REJECTED (TrivialProp(False))",
        st8,
        r8_res,
        st8 == 200 and v8_val.get("condition") is False,
        "Attempt to redirect R5 beneficiary during Path 3 viewing-key audit rejected in Sigma VM",
    )

    # ------------------------------------------------------------------
    # V15 DARK-POOL BANK SOLVENCY VAULT (`v15_zk_solvency_vault.es`)
    # ------------------------------------------------------------------
    min_floor = 2_000_000_000  # 2.0 ERG solvency cushion
    max_bills = 100
    prior_liab_val = 3_000_000_000  # 3.0 ERG hidden prior liabilities across 2 bills
    c_liab_in, r_liab_in = pedersen_commit(prior_liab_val)
    keys66 = owner_cold.pubkey + bank_hot.pubkey

    def make_vault_box(
        *,
        value: int,
        active_bills: int,
        c_liab: bytes,
        index: int = 0,
        tx_id_hex: str = "11" * 32,
    ) -> dict:
        return make_ergo_box(
            value=value,
            ergo_tree_hex=vault_tree,
            creation_height=height - 10,
            assets=[{"tokenId": vault_nft, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(keys66),
                "R5": sigma_coll_long([min_floor, max_bills, active_bills]),
                "R6": sigma_group_element(c_liab),
                "R7": sigma_coll_byte(bill_hash),
            },
            index=index,
            tx_id_hex=tx_id_hex,
        )

    vault_in = make_vault_box(value=10_000_000_000, active_bills=2, c_liab=c_liab_in)

    # ------------------------------------------------------------------
    # TEST 9: Vault Action 0 — Homomorphic Blinded Underwriting
    # ------------------------------------------------------------------
    new_total_liab = prior_liab_val + v_in  # 4.0 ERG hidden aggregate!
    r_vault_delta = 777_777_777
    r_liab_out = (r_liab_in + r_in + r_vault_delta) % N
    c_liab_out, _ = pedersen_commit(new_total_liab, r_liab_out)
    delta_vault_kp = KeyPair.from_secret(r_vault_delta.to_bytes(32, "big"))

    vault_out_ok = make_vault_box(value=10_000_000_000, active_bills=3, c_liab=c_liab_out, index=0, tx_id_hex="22" * 32)
    spawned_bill_out = make_bill_box(
        ephem_r=ephem_r_in,
        stealth_pk=stealth_pk_in,
        pedersen_c=pedersen_c_in,
        ring_pks=house_pks,
        salted_spec=salted_spec_in,
        enc_note=enc_note_in,
        value=10_000_000,
        index=1,
        tx_id_hex="22" * 32,
    )
    # A sponsor funds the bill deposit; underwriting preserves every vault nanoERG.
    underwrite_sponsor = make_ergo_box(
        value=spawned_bill_out["value"],
        ergo_tree_hex=p2pk_ergo_tree_hex(bank_hot.pubkey),
        creation_height=height - 10,
        tx_id_hex="23" * 32,
    )
    issue_bits = build_l1_range24_bit_commitments(v_in, r_in)
    action0_ext = {
        "0": sigma_byte(0),
        "1": sigma_group_element(delta_vault_kp.pubkey),
        "3": sigma_coll_group_element(issue_bits),
    }

    def legacy_underwrite_context(vault_out, bill_out, *, extension=None, extra_outputs=()):
        ctx = make_ergo_like_context(
            height=height,
            boxes_to_spend=[vault_in, underwrite_sponsor],
            outputs=[vault_out, bill_out, *extra_outputs],
            extension=action0_ext if extension is None else extension,
        )
        assert_fixture_balanced(ctx)
        return ctx

    ctx9 = legacy_underwrite_context(vault_out_ok, spawned_bill_out)
    st9, r9_res = exec_v1(vault_src, ctx9)
    v9_val, _, _ = fmt_res(st9, r9_res)
    dlogs9 = find_dlog_pubkeys(v9_val)
    record(
        "v15_vault_action0_homomorphic_blinded_underwrite",
        "24x COR(2) native L1 range proofs && ProveDlog(deltaR) && ProveDlog(bankHotPk)",
        st9,
        r9_res,
        st9 == 200
        and assert_sigma_prop_exact(
            v9_val,
            required_dlogs={delta_vault_kp.pubkey.hex(), bank_hot.pubkey.hex()},
            min_cor_count=24,
        )
        and count_cor_nodes(v9_val) == 24 and len(dlogs9) == 50,
        "Sponsored legacy issuance preserves reserves and proves the bill's 24-bit, 100000 nanoERG-quantized range",
    )

    # RC3: isolate each missing invariant while preserving all other issuance conditions.
    drained_vault_out = make_vault_box(
        value=min_floor, active_bills=3, c_liab=c_liab_out, tx_id_hex="24" * 32,
    )
    drain_payout = make_ergo_box(
        value=vault_in["value"] - drained_vault_out["value"],
        ergo_tree_hex=p2pk_ergo_tree_hex(attacker.pubkey),
        creation_height=height, index=2, tx_id_hex="24" * 32,
    )
    missing_range_ext = {k: v for k, v in action0_ext.items() if k != "3"}
    bad_range_ext = dict(action0_ext, **{
        "3": sigma_coll_group_element(build_l1_range24_bit_commitments(v_in + 100_000, r_in)),
    })
    rc3_cases = (
        (
            "v15_vault_adv_rc3_action0_reserve_drain_rejected",
            legacy_underwrite_context(drained_vault_out, spawned_bill_out, extra_outputs=[drain_payout]),
            "Legacy Action 0 reserve drain to the floor rejected despite valid range24 and liability update",
        ),
        (
            "v15_vault_adv_rc3_action0_missing_range24_rejected",
            legacy_underwrite_context(vault_out_ok, spawned_bill_out, extension=missing_range_ext),
            "Legacy Action 0 without var #3 rejected despite preserved reserves and correct liability update",
        ),
        (
            "v15_vault_adv_rc3_action0_bad_range24_recon_rejected",
            legacy_underwrite_context(vault_out_ok, spawned_bill_out, extension=bad_range_ext),
            "Legacy Action 0 with 24 valid bit commitments reconstructing a different bill amount rejected",
        ),
    )
    for name, ctx, detail in rc3_cases:
        status, response = exec_v1(vault_src, ctx)
        value, _, _ = fmt_res(status, response)
        record(
            name, "REJECTED (TrivialProp(False))", status, response,
            status == 200 and value == {"op": -46, "condition": False}, detail,
        )

    # ------------------------------------------------------------------
    # TEST 10: Adversarial — FTX Off-Book Liability Omission Attack
    # ------------------------------------------------------------------
    # Dishonest bank tries to keep old C_liab (3.0 ERG) instead of adding C_newBill (1.0 ERG)!
    vault_out_omitted = make_vault_box(value=10_000_000_000, active_bills=3, c_liab=c_liab_in, index=0, tx_id_hex="33" * 32)
    ctx10 = legacy_underwrite_context(vault_out_omitted, spawned_bill_out)
    st10, r10_res = exec_v1(vault_src, ctx10)
    v10_val, _, _ = fmt_res(st10, r10_res)
    record(
        "v15_vault_adv_ftx_off_book_omission",
        "REJECTED (TrivialProp(False))",
        st10,
        r10_res,
        st10 == 200 and v10_val.get("condition") is False,
        "Dishonest bank attempted to spawn dark-pool bill without adding C_newBill to aggregate R6; rejected in Sigma VM",
    )

    # ------------------------------------------------------------------
    # TEST 11: Adversarial — Spoof Non-V15 Bill Output
    # ------------------------------------------------------------------
    fake_bill_out = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(attacker.pubkey),
        creation_height=height,
        registers={
            "R4": sigma_coll_byte(ephem_r_in),
            "R5": sigma_group_element(attacker.pubkey),
            "R6": sigma_group_element(pedersen_c_in),
        },
        index=1,
        tx_id_hex="44" * 32,
    )
    ctx11 = legacy_underwrite_context(vault_out_ok, fake_bill_out)
    st11, r11_res = exec_v1(vault_src, ctx11)
    v11_val, _, _ = fmt_res(st11, r11_res)
    record(
        "v15_vault_adv_spoof_non_v15_bill",
        "REJECTED (TrivialProp(False))",
        st11,
        r11_res,
        st11 == 200 and v11_val.get("condition") is False,
        "Blake2b256 covenant pin rejected spoofed P2PK output disguised as V15 bill",
    )

    # ------------------------------------------------------------------
    # TEST 12: Vault Action 1 — Public Zero-Knowledge Solvency Attestation
    # ------------------------------------------------------------------
    vault_post = make_vault_box(value=10_000_000_000, active_bills=3, c_liab=c_liab_out, tx_id_hex="55" * 32)
    vault_post_out = make_vault_box(value=10_000_000_000, active_bills=3, c_liab=c_liab_out, tx_id_hex="56" * 32)
    r_total_kp = KeyPair.from_secret(r_liab_out.to_bytes(32, "big"))
    ctx12 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[vault_post],
        outputs=[vault_post_out],
        extension={
            "0": sigma_byte(1),
            "1": sigma_group_element(r_total_kp.pubkey),
            "2": sigma_long(new_total_liab),
        },
    )
    st12, r12_res = exec_v1(vault_src, ctx12)
    v12_val, _, _ = fmt_res(st12, r12_res)
    dlogs12 = find_dlog_pubkeys(v12_val)
    record(
        "v15_vault_action1_public_zk_solvency_attest",
        "ProveDlog(rLiabTotal) && ProveDlog(bankHotPk)",
        st12,
        r12_res,
        st12 == 200 and r_total_kp.pubkey.hex() in dlogs12 and bank_hot.pubkey.hex() in dlogs12,
        "Publicly proved 10.0 ERG reserve >= 4.0 ERG homomorphic hidden liabilities + 2.0 ERG floor with ZERO individual bill leakage",
    )

    # ------------------------------------------------------------------
    # TEST 13: Adversarial — Insolvent Bank Rejection (5.0 ERG < 4.0 + 2.0 ERG)
    # ------------------------------------------------------------------
    vault_insolvent = make_vault_box(value=5_000_000_000, active_bills=3, c_liab=c_liab_out, tx_id_hex="66" * 32)
    vault_insolvent_out = make_vault_box(value=5_000_000_000, active_bills=3, c_liab=c_liab_out, tx_id_hex="67" * 32)
    ctx13 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[vault_insolvent],
        outputs=[vault_insolvent_out],
        extension={
            "0": sigma_byte(1),
            "1": sigma_group_element(r_total_kp.pubkey),
            "2": sigma_long(new_total_liab),
        },
    )
    st13, r13_res = exec_v1(vault_src, ctx13)
    v13_val, _, _ = fmt_res(st13, r13_res)
    record(
        "v15_vault_adv_insolvent_bank_rejected",
        "REJECTED (TrivialProp(False))",
        st13,
        r13_res,
        st13 == 200 and v13_val.get("condition") is False,
        "Insolvent bank (5.0 ERG < 4.0 ERG hidden liabilities + 2.0 ERG floor) rejected in Sigma VM",
    )

    # ------------------------------------------------------------------
    # TEST 14: Vault Action 2 — Owner Cold-Key Sovereign Exit (plain P2PK output!)
    # ------------------------------------------------------------------
    cold_withdraw_out = make_ergo_box(
        value=9_999_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(owner_cold.pubkey),
        creation_height=height,
        assets=[{"tokenId": vault_nft, "amount": 1}],
        index=0,
        tx_id_hex="77" * 32,
    )
    empty_vault = make_vault_box(
        value=cold_withdraw_out["value"], active_bills=0, c_liab=pedersen_commit(0, 19)[0],
    )
    ctx14 = make_ergo_like_context(
        height=height,
        boxes_to_spend=[empty_vault],
        outputs=[cold_withdraw_out],
        extension={"0": sigma_byte(2)},
    )
    st14, r14_res = exec_v1(vault_src, ctx14)
    v14_val, _, _ = fmt_res(st14, r14_res)
    assert_fixture_balanced(ctx14)
    record(
        "v15_vault_action2_owner_cold_sovereign_control",
        "ProveDlog(ownerColdPk)",
        st14,
        r14_res,
        st14 == 200 and assert_sigma_prop_exact(v14_val, exact_single_dlog=owner_cold.pubkey.hex()),
        "Zero-active-bill cold withdrawal reduces to exactly the owner key",
    )

    passed = sum(1 for r in results if r["passed"])
    adversarial_rejected = sum(1 for r in results if "_adv_" in r["test"] and r["passed"])
    return {
        "schema": "valun-v15-zk-privacy-vm-proofs/1",
        "engine": "ergo-6.0.8 (unmodified sigmastate /script/executeWithContext, treeVersion=1)",
        "nums_pedersen_h_hex": NUMS_H_HEX,
        "v15_bill_ergo_tree_bytes": bill_meta["ergo_tree_bytes"],
        "v15_bill_p2s_address": bill_meta["p2s_address"],
        "v15_bill_ergo_tree_blake2b256": bill_meta["ergo_tree_blake2b256"],
        "v15_vault_ergo_tree_bytes": vault_meta["ergo_tree_bytes"],
        "v15_vault_p2s_address": vault_meta["p2s_address"],
        "v15_vault_ergo_tree_blake2b256": vault_meta["ergo_tree_blake2b256"],
        "passed": passed,
        "total": len(results),
        "cases_passed": passed,
        "cases_total": len(results),
        "adversarial_rejections": adversarial_rejected,
        "adversarial_exploits_rejected": adversarial_rejected,
        "results": results,
    }


def main() -> int:
    if not ERGO_JAR.exists():
        print(f"ERROR: Ergo jar not found at {ERGO_JAR}", file=sys.stderr)
        return 2
    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-v15-zk-vm-") as tmp:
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
            deadline = time.monotonic() + 45.0
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    print(f"ERGO_NODE_EXITED_EARLY:\n{out[-1500:]}", file=sys.stderr)
                    return 1
                try:
                    st, info = http_json("GET", "/info")
                    if st == 200 and isinstance(info, dict):
                        ready = True
                        print(f"Ergo 6.0.8 Sigma VM ready: appVersion={info.get('appVersion')}")
                        break
                except Exception:
                    time.sleep(0.5)
            if not ready:
                print("ERROR: Timed out waiting for Ergo 6.0.8 REST API", file=sys.stderr)
                return 1

            if "--replay-recovery" in sys.argv:
                return replay_recovery_suite(15, http_json)
            report = run_suite()
            report["recovery"] = run_recovery_suite(
                # RC2: tokenized Action 1, non-custodial Action 8, issuance boundaries.
                15, http_json, owner_cold_counts=(0, 1, 2, -1, (1 << 63) - 1), rc2_hardening=True,
            )
            PROOFS_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            # Sync contracts, manifest, and proofs into valun_core/package_data/
            PKG_DATA.mkdir(parents=True, exist_ok=True)
            for fname in (
                "COMPILED_MANIFEST.json",
                "v15_zk_dark_pool_bill.es",
                "v15_zk_solvency_vault.es",
                "V15_ZK_PRIVACY_VM_PROOFS.json",
            ):
                shutil.copy2(CONTRACTS_DIR / fname, PKG_DATA / fname)
            print(
                f"V15 ZK PRIVACY VM SUITE: {report['passed']}/{report['total']} PASSED "
                f"({report['adversarial_exploits_rejected']} adversarial exploits rejected!)"
            )
            return 0 if report["passed"] == report["total"] else 1
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
