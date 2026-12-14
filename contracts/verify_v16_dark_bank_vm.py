"""Formal & Adversarial Ergo 6.0.8 Sigma VM Verification for V16 Dark-Pool Clearing Bank & L1-Enforced Treasury.

Boots real unmodified `ergo-6.0.8.jar` offline (127.0.0.1, zero peers) and executes 14 real Sigma VM
scenarios (5 happy paths + 9 brutal adversarial exploit rejections) directly inside `/script/executeWithContext`:

  1. Action 0: Homomorphic Blinded Underwrite (`0 -> 1` active hidden bills, `C_liab_out == C_liab * C_bill * deltaR`)
  2. Adv    1: Off-Book Liability Omission (`C_liab_out == C_liab` without adding `C_bill`) -> REJECTED
  3. Action 1: Public ZK Aggregate Solvency + Scorex AVL+ Anchor (`0` ERG outflow)
  4. Adv    2: Insolvent Bank Solvency Attestation (`reserve < liab + floor`) -> REJECTED
  5. Action 2: Owner Cold-Key Sovereign Control (`proveDlog(ownerColdPk)`, zero CSE hoist crash!)
  6. Action 3: Blinded Settlement & Homomorphic Capital Recycling (`1 -> 0` active bills, `C_liab == C_out * C_bill * deltaR`, `totalSettled: 0 -> 1`)
  7. Adv    3: Fake Non-V15 Bill Settlement Input Spoof -> REJECTED
  8. Adv    4: Homomorphic Subtraction Forgery (dropping liability without real `C_settled`) -> REJECTED
  9. Adv    5: Settlement Vault Drain (`selfOut.value < SELF.value`) -> REJECTED
 10. Action 4: Autonomous L1-Enforced Surplus Sweep to Immutable `ownerTreasuryPk` (`9gbECjw7...R2Ghe4`) with ZK Solvency Proof!
 11. Adv    6: Compromised Hot Key Redirects Sweep to Attacker P2PK (`OUTPUTS(1) != ownerTreasuryPk`) -> REJECTED
 12. Adv    7: Compromised Hot Key Sneaks Excess Into Rogue 3rd Output (`OUTPUTS(2) != minerFee`) -> REJECTED
 13. Adv    8: Compromised Hot Key Burns Excess as Fake 10 ERG Miner Fee (`OUTPUTS(2).value > 0.005 ERG`) -> REJECTED
 14. Adv    9: Insolvent Owner Sweep Breaching `minFloor + sweepBuffer + disclosedLiab` -> REJECTED

Writes `contracts/V16_DARK_BANK_VM_PROOFS.json` and syncs into `valun_core/package_data/`.
"""

from __future__ import annotations

import hashlib
import json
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
from valun_core.schnorr import G, KeyPair, N, _point_add, _point_mul, decode_point, encode_point
from valun_core.treasury import OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import StealthIdentity, create_shielded_dark_pool_bill, pedersen_commit

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PROOFS_OUT = CONTRACTS_DIR / "V16_DARK_BANK_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
API_PORT = 19076
P2P_PORT = 19053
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
    owner_treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    keys99 = cold_kp.pubkey + hot_kp.pubkey + owner_treasury_pk
    nft_id = "ab" * 32
    avl0 = blake2b256(b"v16-avl-root-0")
    avl1 = blake2b256(b"v16-avl-root-1")
    h_cur = 1_938_100

    # Pedersen commitments: genesis C0 (0), Bill (5M), C1 (5M = C0 * C_bill * deltaR_add), C2 (0 = retired!)
    c0, r0 = pedersen_commit(0)
    bill_id_obj = StealthIdentity.generate()
    bill_face = 5_000_000
    shield = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=bill_id_obj.spend_kp.pubkey,
        recipient_view_pubkey33=bill_id_obj.view_kp.pubkey,
        amount_nanoerg=bill_face,
        work_spec="v16-vm-dark-pool-test-bill",
    )
    b_regs_pub = shield["public_onchain_box_registers"]
    c_bill = bytes.fromhex(b_regs_pub["R6_pedersen_commitment_hex"])
    r_bill = int(shield["sender_private_witness"]["blinding_r_hex"], 16)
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
    # C1 == C2 * C_bill * deltaR_sub  =>  r2 = (r1 - r_bill - dr_sub) mod N
    r2 = (r1 - r_bill - dr_sub_int) % N
    c2, _ = pedersen_commit(0, r2)

    def make_v16_box(val: int, active: int, settled: int, c_liab: bytes, avl: bytes, tx_hex: str = "11" * 32) -> dict:
        return make_ergo_box(
            value=val,
            ergo_tree_hex=v16_tree,
            creation_height=h_cur - 10,
            assets=[{"tokenId": nft_id, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(keys99),
                "R5": sigma_coll_long([5_000_000, 10_000_000, 100, active, settled]),
                "R6": sigma_group_element(c_liab),
                "R7": sigma_coll_byte(v15_bill_hash),
                "R8": sigma_coll_byte(avl),
            },
            tx_id_hex=tx_hex,
            index=0,
        )

    v16_bill_box = make_ergo_box(
        value=1_500_000,
        ergo_tree_hex=v15_bill_tree,
        creation_height=h_cur - 5,
        registers=bill_regs,
        tx_id_hex="33" * 32,
        index=1,
    )
    fee_box = make_ergo_box(value=1_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, tx_id_hex="44" * 32, index=2)
    treasury_out = make_ergo_box(value=1_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(owner_treasury_pk), creation_height=h_cur, tx_id_hex="55" * 32, index=1)
    attacker_out = make_ergo_box(value=1_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, tx_id_hex="66" * 32, index=1)

    v16_gen = make_v16_box(17_500_000, 0, 0, c0, avl0, "10" * 32)
    v16_active = make_v16_box(15_000_000, 1, 0, c1, avl0, "20" * 32)

    def _ctx(*, self_box: dict, inputs: list[dict], outputs: list[dict], height: int, extension: dict) -> dict:
        idx = next(i for i, b in enumerate(inputs) if b["boxId"] == self_box["boxId"])
        return make_ergo_like_context(height=height, boxes_to_spend=inputs, outputs=outputs, self_index=idx, extension=extension)

    scenarios: list[tuple[str, bool, dict]] = [
        # 1. Action 0 happy path: blinded underwrite 0 -> 1 (strictly 0 ERG outflow from vault!)
        (
            "action0_blinded_underwrite",
            True,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen],
                outputs=[make_v16_box(17_500_000, 1, 0, c1, avl1, "a0" * 32), v16_bill_box, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(0), "1": sigma_group_element(delta_r_add.pubkey)},
            ),
        ),
        # 2. Adv 1: Action 0 off-book liability omission -> REJECTED
        (
            "adv1_action0_off_book_omission",
            False,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen],
                outputs=[make_v16_box(17_500_000, 1, 0, c0, avl1, "a1" * 32), v16_bill_box, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(0), "1": sigma_group_element(delta_r_add.pubkey)},
            ),
        ),
        # 2b. Adv 10: Compromised hot key drains vault reserve via Action 0 underwrite -> REJECTED
        (
            "adv10_action0_vault_drain_rejected",
            False,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen],
                outputs=[make_v16_box(15_000_000, 1, 0, c1, avl1, "b5" * 32), v16_bill_box, attacker_out, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(0), "1": sigma_group_element(delta_r_add.pubkey)},
            ),
        ),
        # 3. Action 1 happy path: public ZK solvency + AVL+ anchor
        (
            "action1_public_zk_solvency_and_avl",
            True,
            _ctx(
                self_box=v16_active,
                inputs=[v16_active],
                outputs=[make_v16_box(15_000_000, 1, 0, c1, avl1, "a2" * 32)],
                height=h_cur,
                extension={"0": sigma_byte(1), "1": sigma_group_element(r1_pt), "2": sigma_long(bill_face)},
            ),
        ),
        # 4. Adv 2: Action 1 insolvent bank (9M < 5M liab + 5M floor) -> REJECTED
        (
            "adv2_action1_insolvent_rejected",
            False,
            _ctx(
                self_box=make_v16_box(9_000_000, 1, 0, c1, avl0, "a3" * 32),
                inputs=[make_v16_box(9_000_000, 1, 0, c1, avl0, "a3" * 32)],
                outputs=[make_v16_box(9_000_000, 1, 0, c1, avl1, "a4" * 32)],
                height=h_cur,
                extension={"0": sigma_byte(1), "1": sigma_group_element(r1_pt), "2": sigma_long(bill_face)},
            ),
        ),
        # 5. Action 2 happy path: owner cold-key sovereign control (plain P2PK output)
        (
            "action2_owner_cold_sovereign_control",
            True,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen],
                outputs=[make_ergo_box(value=16_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(cold_kp.pubkey), creation_height=h_cur, assets=[{"tokenId": nft_id, "amount": 1}], tx_id_hex="a5" * 32, index=0), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(2)},
            ),
        ),
        # 6. Action 3 happy path: atomic V15 Bill Path 1 (INPUTS 0 -> plain P2PK OUTPUTS 0) + V16 Vault (INPUTS 1 -> OUTPUTS 1) settlement & capital recycling!
        (
            "action3_blinded_settlement_and_capital_recycling",
            True,
            _ctx(
                self_box=v16_active,
                inputs=[v16_bill_box, v16_active],
                outputs=[treasury_out, make_v16_box(15_500_000, 0, 1, c2, avl1, "a6" * 32), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
        ),
        # 7. Adv 3: Action 3 spoofed non-V15 bill input -> REJECTED
        (
            "adv3_action3_fake_bill_input_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[make_ergo_box(value=1_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur - 5, registers=bill_regs, tx_id_hex="a7" * 32, index=0), v16_active],
                outputs=[treasury_out, make_v16_box(15_500_000, 0, 1, c2, avl1, "a8" * 32), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
        ),
        # 8. Adv 4: Action 3 forged liability erasure (`c_out` wrong) -> REJECTED
        (
            "adv4_action3_forged_liability_erasure_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_bill_box, v16_active],
                outputs=[treasury_out, make_v16_box(15_500_000, 0, 1, c0, avl1, "a9" * 32), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
        ),
        # 9. Adv 5: Action 3 drains vault (`selfOut.value < SELF.value`) -> REJECTED
        (
            "adv5_action3_vault_drain_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_bill_box, v16_active],
                outputs=[treasury_out, make_v16_box(14_999_999, 0, 1, c2, avl1, "aa" * 32), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
        ),
        # 9b. Adv 11: Action 3 tries to retire liability using V15 Path 2/3 bill continuation at OUTPUTS(0) -> REJECTED
        (
            "adv11_action3_v15_path2_path3_spoof_rejected",
            False,
            _ctx(
                self_box=v16_active,
                inputs=[v16_bill_box, v16_active],
                outputs=[v16_bill_box, make_v16_box(15_500_000, 0, 1, c2, avl1, "b6" * 32), fee_box],
                height=h_cur,
                extension={"0": sigma_byte(3), "1": sigma_group_element(delta_r_sub.pubkey)},
            ),
        ),
        # 10. Action 4 happy path: autonomous L1-enforced surplus sweep to immutable ownerTreasuryPk!
        (
            "action4_autonomous_l1_treasury_sweep",
            True,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, "ab" * 32), treasury_out, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
        ),
        # 11. Adv 6: Compromised hot key redirects sweep to attacker address -> REJECTED
        (
            "adv6_action4_attacker_redirect_rejected",
            False,
            _ctx(
                self_box=v16_gen,
                inputs=[v16_gen],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, "ac" * 32), attacker_out, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
        ),
        # 12. Adv 7: Compromised hot key sneaks funds into rogue 3rd output -> REJECTED
        (
            "adv7_action4_rogue_third_output_rejected",
            False,
            _ctx(
                self_box=make_v16_box(30_000_000, 0, 0, c0, avl0, "ad" * 32),
                inputs=[make_v16_box(30_000_000, 0, 0, c0, avl0, "ad" * 32)],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, "ae" * 32), treasury_out, make_ergo_box(value=13_500_000, ergo_tree_hex=p2pk_ergo_tree_hex(attacker_kp.pubkey), creation_height=h_cur, tx_id_hex="af" * 32, index=2)],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
        ),
        # 13. Adv 8: Compromised hot key burns excess as fake 10 ERG miner fee -> REJECTED
        (
            "adv8_action4_excessive_miner_fee_burn_rejected",
            False,
            _ctx(
                self_box=make_v16_box(30_000_000, 0, 0, c0, avl0, "b0" * 32),
                inputs=[make_v16_box(30_000_000, 0, 0, c0, avl0, "b0" * 32)],
                outputs=[make_v16_box(15_000_000, 0, 0, c0, avl1, "b1" * 32), treasury_out, make_ergo_box(value=10_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, tx_id_hex="b2" * 32, index=2)],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r0_pt), "2": sigma_long(0)},
            ),
        ),
        # 14. Adv 9: Sweep breaches minFloor + sweepBuffer + disclosedLiab (15M < 5M + 10M + 5M) -> REJECTED
        (
            "adv9_action4_insolvent_sweep_rejected",
            False,
            _ctx(
                self_box=make_v16_box(17_500_000, 1, 0, c1, avl0, "b3" * 32),
                inputs=[make_v16_box(17_500_000, 1, 0, c1, avl0, "b3" * 32)],
                outputs=[make_v16_box(15_000_000, 1, 0, c1, avl1, "b4" * 32), treasury_out, fee_box],
                height=h_cur,
                extension={"0": sigma_byte(4), "1": sigma_group_element(r1_pt), "2": sigma_long(bill_face)},
            ),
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
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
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

            results = []
            passed = 0
            adv_rejected = 0
            for name, expect_ok, ctx in scenarios:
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
                is_true = val.get("condition") is not False
                ok = (is_true is True) if expect_ok else (val.get("condition") is False)
                if ok:
                    passed += 1
                    if not expect_ok:
                        adv_rejected += 1
                print(f"[{'PASS' if ok else 'FAIL'}] {name:50s} cost={cost:4d} -> {sigma_kind(val)}")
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
        "schema": "valun-v16-dark-bank-vm-proofs/1",
        "compiler": "ergo-6.0.8 (/script/executeWithContext)",
        "contract": "v16_dark_pool_clearing_bank.es",
        "ergo_tree_bytes": manifest["contracts"]["v16_dark_pool_clearing_bank.es"]["ergo_tree_bytes"],
        "ergo_tree_blake2b256": manifest["contracts"]["v16_dark_pool_clearing_bank.es"]["ergo_tree_blake2b256"],
        "p2s_address": manifest["contracts"]["v16_dark_pool_clearing_bank.es"]["p2s_address"],
        "cases_total": len(results),
        "cases_passed": passed,
        "adversarial_rejections": adv_rejected,
        "results": results,
    }
    PROOFS_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    shutil.copy2(PROOFS_OUT, PKG_DATA / PROOFS_OUT.name)
    shutil.copy2(CONTRACTS_DIR / "v16_dark_pool_clearing_bank.es", PKG_DATA / "v16_dark_pool_clearing_bank.es")
    shutil.copy2(MANIFEST_PATH, PKG_DATA / MANIFEST_PATH.name)
    print(f"\nVERIFIED {passed}/{len(results)} V16 ERGO 6.0.8 VM PROOFS ({adv_rejected} ADVERSARIAL EXPLOITS REJECTED)!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
