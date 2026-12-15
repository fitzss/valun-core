"""Compile and evaluate RC3 V14B claims, top-ups, governance and terminal sweeps
in unmodified `ergo-6.0.8.jar`. Relay inputs here are synthetic covenant fixtures;
the V14 verifier separately validates linked mainnet headers and staged recovery.

Persists:
  - `contracts/V14B_BOUNTY_VM_PROOFS.json` (+ `valun_core/package_data/V14B_BOUNTY_VM_PROOFS.json`)
  - Updates `contracts/COMPILED_MANIFEST.json` (+ `valun_core/package_data/COMPILED_MANIFEST.json`)
  - Mirrors `contracts/v14b_relay_tip_bounty.es` -> `valun_core/package_data/v14b_relay_tip_bounty.es`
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
    sigma_coll_long,
)
from valun_core.schnorr import KeyPair
from valun_core.treasury import OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
PROOFS_PATH = CONTRACTS_DIR / "V14B_BOUNTY_VM_PROOFS.json"
API_PORT = int(os.environ.get("VALUN_ERGO_API_PORT", "19180"))
P2P_PORT = int(os.environ.get("VALUN_ERGO_P2P_PORT", "19181"))
API_KEY = "valun-v14b-bounty-vm"


def http_json(method: str, path: str, payload: dict | None = None, timeout: float = 25.0) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"api_key": API_KEY, "Content-Type": "application/json"})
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


def main() -> int:
    src_path = CONTRACTS_DIR / "v14b_relay_tip_bounty.es"
    src = src_path.read_text(encoding="utf-8")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    relay_tree = manifest["contracts"]["v14_bitcoin_header_relay.es"]["ergo_tree_hex"]

    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-v14b-vm-") as tmp:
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
            cwd=tmp,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            ready = False
            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    print(proc.stdout.read() if proc.stdout else "", file=sys.stderr)
                    return 2
                st, info = http_json("GET", "/info", timeout=3.0)
                if st == 200 and isinstance(info, dict) and info.get("appVersion") == "6.0.8":
                    ready = True
                    break
                time.sleep(0.5)
            if not ready:
                print("ergo-6.0.8.jar did not boot in 45s", file=sys.stderr)
                return 2

            # 1. Compile v14b_relay_tip_bounty.es
            st, comp = http_json("POST", "/script/p2sAddress", {"source": src, "treeVersion": 1})
            if st != 200 or not isinstance(comp, dict) or not comp.get("address"):
                print("COMPILE FAILED:", st, comp, file=sys.stderr)
                return 3
            p2s_addr = comp["address"]
            st2, tree_resp = http_json("GET", f"/script/addressToTree/{p2s_addr}")
            assert st2 == 200 and isinstance(tree_resp, dict)
            ergo_tree_hex = tree_resp["tree"]
            ergo_tree_bytes = len(bytes.fromhex(ergo_tree_hex))
            ergo_tree_hash = blake2b256(bytes.fromhex(ergo_tree_hex)).hex()
            src_sha256 = hashlib.sha256(src.encode("utf-8")).hexdigest()
            print(f"Compiled v14b_relay_tip_bounty.es: {ergo_tree_bytes} B | hash={ergo_tree_hash[:16]} | P2S={p2s_addr[:24]}...")

            # Build deterministic test actors
            relay_nft = bytes.fromhex("18ebfc4778bddb89f8abcd180fb3c1d355bffb69ce0c9509f5b4d6c8a8d00e1f")
            wrong_nft = bytes.fromhex("ff" * 32)
            cold_kp = KeyPair.from_seed(b"v14b-owner-cold")
            relayer_kp = KeyPair.from_seed(b"v14b-external-relayer")
            attacker_kp = KeyPair.from_seed(b"v14b-attacker")
            treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)

            r4_hex = sigma_coll_byte(relay_nft + cold_kp.pubkey + treasury_pk)
            bounty_per_hdr = 350_000
            max_per_tx = 2_100_000
            min_floor = 1_000_000
            max_target = 980_500
            hw = 978_296
            base_work = (1 << 80) + 10_000_000

            def _relay_box(h: int, work: int, *, nft: bytes = relay_nft, val: int = 2_500_000, tx_id_hex: str = "11" * 32) -> dict:
                return make_ergo_box(
                    value=val,
                    ergo_tree_hex=relay_tree,
                    creation_height=1_938_268,
                    assets=[{"tokenId": nft.hex(), "amount": 1}],
                    registers={
                        "R4": sigma_coll_byte(b"\xaa" * 32),
                        "R5": sigma_coll_long([h, 0x1701B000, 1_760_000_000]),
                        "R6": sigma_coll_long([1_760_000_000 + i * 600 for i in range(11)]),
                        "R7": sigma_big_int(work),
                        "R8": sigma_avl_tree(b"\x11" * 32 + b"\x04", tree_flags=0x07, key_length=8, value_length_opt=96),
                    },
                    tx_id_hex=tx_id_hex,
                )

            def _bounty_box(
                val: int,
                *,
                hw_h: int = hw,
                paid: int = 0,
                target_h: int = max_target,
                per_header: int = bounty_per_hdr,
                per_tx: int = max_per_tx,
                assets: list[dict] | None = None,
                tx_id_hex: str = "22" * 32,
            ) -> dict:
                return make_ergo_box(
                    value=val,
                    ergo_tree_hex=ergo_tree_hex,
                    creation_height=1_938_268,
                    assets=assets,
                    registers={
                        "R4": r4_hex,
                        "R5": sigma_coll_long([per_header, per_tx, min_floor, target_h, hw_h, paid]),
                    },
                    tx_id_hex=tx_id_hex,
                )

            def _eval(name: str, inputs: list[dict], outputs: list[dict], self_idx: int, ext: dict[str, str], expect: str,
                      *, data_boxes: list[dict] | None = None) -> dict:
                ctx = make_ergo_like_context(
                    height=1_938_270,
                    boxes_to_spend=inputs,
                    outputs=outputs,
                    self_index=self_idx,
                    extension=ext,
                    data_boxes=data_boxes,
                )
                st_e, res = http_json("POST", "/script/executeWithContext", {"script": src, "env": {}, "namedConstants": {}, "context": ctx})
                if st_e != 200 or not isinstance(res, dict):
                    raise RuntimeError(f"VM error on {name}: {st_e} {res}")
                val_obj = res.get("value")
                prop_str = json.dumps(val_obj) if isinstance(val_obj, dict) else str(val_obj)
                cost = int(res.get("cost", -1))
                passed = (
                    (expect == "TRUE" and val_obj == {"op": -45, "condition": True})
                    or (expect == "FALSE" and val_obj == {"op": -46, "condition": False})
                    or (expect == "PROVE_DLOG_COLD" and cold_kp.pubkey.hex() in prop_str)
                )
                print(f"  [{'PASS' if passed else 'FAIL'}] {name:46s} cost={cost:4d} -> {prop_str[:64]}")
                if not passed:
                    raise AssertionError(f"Case {name} expected {expect}, got {prop_str}")
                return {"case": name, "expected": expect, "passed": passed, "cost": cost, "sigma_prop": prop_str,
                        "http_status": st_e,
                        "context_sha256": hashlib.sha256(json.dumps(ctx, sort_keys=True).encode()).hexdigest()}

            cases: list[dict] = []

            def _box(val: int, tree: str, h: int, tid: str) -> dict:
                return make_ergo_box(value=val, ergo_tree_hex=tree, creation_height=h, tx_id_hex=tid)

            # --- 5 POSITIVE CASES ---
            # 1. Action 0: 6-header gasless $0 ERG claim (2.1M allowed: 1.1M relayer net profit + 1.0M miner fee, 0B proof!)
            cases.append(_eval(
                "pos_action0_6header_gasless_claim_0B",
                [_relay_box(978_296, base_work), _bounty_box(6_500_000)],
                [
                    _relay_box(978_302, base_work + 600, tx_id_hex="31" * 32),
                    _bounty_box(4_400_000, hw_h=978_302, paid=6, tx_id_hex="32" * 32),
                    _box(1_100_000, p2pk_ergo_tree_hex(relayer_kp.pubkey), 1_938_270, "33" * 32),
                    _box(1_000_000, ERGO_MINER_FEE_TREE_HEX, 1_938_270, "34" * 32),
                ],
                1, {"0": sigma_byte(0)}, "TRUE",
            ))

            # 2. Action 0: Partial 3-header claim (3 * 350k = 1.05M)
            cases.append(_eval(
                "pos_action0_3header_partial_claim_0B",
                [_relay_box(978_296, base_work), _bounty_box(6_500_000)],
                [
                    _relay_box(978_299, base_work + 300, tx_id_hex="31" * 32),
                    _bounty_box(5_450_000, hw_h=978_299, paid=3, tx_id_hex="32" * 32),
                    _box(1_050_000, ERGO_MINER_FEE_TREE_HEX, 1_938_270, "33" * 32),
                ],
                1, {"0": sigma_byte(0)}, "TRUE",
            ))

            # 3. Action 1: Permissionless top-up (+2.0M ERG refill, 0B proof!)
            cases.append(_eval(
                "pos_action1_permissionless_topup_0B",
                [_bounty_box(4_400_000), _box(3_000_000, p2pk_ergo_tree_hex(relayer_kp.pubkey), 1_938_270, "41" * 32)],
                [
                    _bounty_box(6_400_000, tx_id_hex="42" * 32),
                    _box(1_000_000, ERGO_MINER_FEE_TREE_HEX, 1_938_270, "43" * 32),
                ],
                0, {"0": sigma_byte(1)}, "TRUE",
            ))

            # 4. Action 2: Sovereign cold-key reclaim
            cases.append(_eval(
                "pos_action2_cold_key_reclaim",
                [_bounty_box(4_400_000)],
                [
                    _box(3_400_000, p2pk_ergo_tree_hex(cold_kp.pubkey), 1_938_270, "51" * 32),
                    _box(1_000_000, ERGO_MINER_FEE_TREE_HEX, 1_938_270, "52" * 32),
                ],
                0, {"0": sigma_byte(2)}, "PROVE_DLOG_COLD",
            ))

            # --- 9 ADVERSARIAL EXPLOIT REJECTIONS ---
            # 6. Stale-branch griefing: oldTipH < highWaterTipHeight rejected!
            cases.append(_eval(
                "adv1_stale_branch_below_high_water_rejected",
                [_relay_box(978_294, base_work), _bounty_box(6_500_000, hw_h=978_296)],
                [
                    _relay_box(978_298, base_work + 400, tx_id_hex="71" * 32),
                    _bounty_box(5_800_000, hw_h=978_298, paid=2, tx_id_hex="72" * 32),
                ],
                1, {"0": sigma_byte(0)}, "FALSE",
            ))

            # 7. Duplicate replay at same height (newTipH == highWaterTipHeight) rejected!
            cases.append(_eval(
                "adv2_duplicate_replay_same_height_rejected",
                [_relay_box(978_296, base_work), _bounty_box(6_500_000, hw_h=978_296)],
                [
                    _relay_box(978_296, base_work + 100, tx_id_hex="71" * 32),
                    _bounty_box(6_150_000, hw_h=978_296, paid=0, tx_id_hex="72" * 32),
                ],
                1, {"0": sigma_byte(0)}, "FALSE",
            ))

            # 8. Empty-loop spam (0 headers advanced, same work) rejected!
            cases.append(_eval(
                "adv3_empty_loop_spam_zero_headers_rejected",
                [_relay_box(978_296, base_work), _bounty_box(6_500_000, hw_h=978_296)],
                [
                    _relay_box(978_296, base_work, tx_id_hex="71" * 32),
                    _bounty_box(6_500_000, hw_h=978_296, paid=0, tx_id_hex="72" * 32),
                ],
                1, {"0": sigma_byte(0)}, "FALSE",
            ))

            # 9. Non-increasing PoW chainwork (`newWork == oldWork`) rejected!
            cases.append(_eval(
                "adv4_non_increasing_chainwork_rejected",
                [_relay_box(978_296, base_work), _bounty_box(6_500_000, hw_h=978_296)],
                [
                    _relay_box(978_302, base_work, tx_id_hex="71" * 32),
                    _bounty_box(4_400_000, hw_h=978_302, paid=6, tx_id_hex="72" * 32),
                ],
                1, {"0": sigma_byte(0)}, "FALSE",
            ))

            # 10. Over-claiming bounty by even 1 single nanoERG rejected!
            cases.append(_eval(
                "adv5_overclaim_by_1_nanoerg_rejected",
                [_relay_box(978_296, base_work), _bounty_box(6_500_000, hw_h=978_296)],
                [
                    _relay_box(978_302, base_work + 600, tx_id_hex="71" * 32),
                    _bounty_box(4_399_999, hw_h=978_302, paid=6, tx_id_hex="72" * 32),
                ],
                1, {"0": sigma_byte(0)}, "FALSE",
            ))

            # 11. Breaching hard minReserveFloor (`< 1,000,000`) rejected!
            cases.append(_eval(
                "adv6_breach_min_reserve_floor_rejected",
                [_relay_box(978_296, base_work), _bounty_box(2_500_000, hw_h=978_296)],
                [
                    _relay_box(978_302, base_work + 600, tx_id_hex="71" * 32),
                    _bounty_box(400_000, hw_h=978_302, paid=6, tx_id_hex="72" * 32),
                ],
                1, {"0": sigma_byte(0)}, "FALSE",
            ))

            # 12. Spoofing a fake relay NFT rejected!
            cases.append(_eval(
                "adv7_spoofed_relay_nft_rejected",
                [_relay_box(978_296, base_work, nft=wrong_nft), _bounty_box(6_500_000, hw_h=978_296)],
                [
                    _relay_box(978_302, base_work + 600, nft=wrong_nft, tx_id_hex="71" * 32),
                    _bounty_box(4_400_000, hw_h=978_302, paid=6, tx_id_hex="72" * 32),
                ],
                1, {"0": sigma_byte(0)}, "FALSE",
            ))

            # 13. Tampering with highWaterTipHeight (trying not to advance watermark to farm again!) rejected!
            cases.append(_eval(
                "adv8_tampered_high_water_counter_rejected",
                [_relay_box(978_296, base_work), _bounty_box(6_500_000, hw_h=978_296)],
                [
                    _relay_box(978_302, base_work + 600, tx_id_hex="71" * 32),
                    _bounty_box(4_400_000, hw_h=978_296, paid=6, tx_id_hex="72" * 32),
                ],
                1, {"0": sigma_byte(0)}, "FALSE",
            ))

            # RC3 Action 0: a solo relay advance leaves a seven-height gap.
            def claim_case(name: str, accept: bool, *, delta: int = 7, paid: int = 6,
                           payout: int = 2_100_000, per_header: int = bounty_per_hdr,
                           per_tx: int = max_per_tx, target: int = max_target) -> None:
                cases.append(_eval(
                    name,
                    [_relay_box(hw + delta - 1, base_work),
                     _bounty_box(6_500_000, per_header=per_header, per_tx=per_tx, target_h=target)],
                    [_relay_box(hw + delta, base_work + 100, tx_id_hex="91" * 32),
                     _bounty_box(6_500_000 - payout, hw_h=min(hw + delta, target), paid=paid,
                                 per_header=per_header, per_tx=per_tx, target_h=target, tx_id_hex="92" * 32)],
                    1, {"0": sigma_byte(0)}, "TRUE" if accept else "FALSE",
                ))

            claim_case("pos_action0_7height_gap_clamped_to_6", True)
            claim_case("adv_action0_7height_gap_overclaim_rejected", False, payout=2_100_001)
            claim_case("adv_action0_7height_gap_paid_counter_7_rejected", False, paid=7)
            claim_case("pos_action0_target_cap_pays_only_2", True, paid=2, payout=700_000, target=hw + 2)
            claim_case("adv_action0_after_target_no_payment_rejected", False, delta=1, paid=0,
                       payout=0, target=hw)
            claim_case("pos_action0_overflow_safe_bounty_cap", True, delta=6,
                       per_header=1 << 61, per_tx=1 << 61)
            claim_case("pos_action0_nondivisible_per_tx_cap", True, delta=6, per_tx=2_100_001)
            claim_case("adv_action0_per_tx_cap_plus_one_rejected", False, delta=6,
                       per_tx=2_100_001, payout=2_100_002)

            # Action 1 must add at least 1M and preserve immutable parameters.
            topup_in = _bounty_box(4_400_000)
            cases.append(_eval("adv_action1_insufficient_topup_rejected", [topup_in],
                               [_bounty_box(5_399_999)], 0, {"0": sigma_byte(1)}, "FALSE"))
            cases.append(_eval("adv_action1_parameter_mutation_rejected", [topup_in],
                               [_bounty_box(6_400_000, target_h=max_target + 1)],
                               0, {"0": sigma_byte(1)}, "FALSE"))
            malformed = _bounty_box(4_400_000, per_header=0)
            cases.append(_eval("pos_action2_cold_rescue_invalid_economic_params", [malformed],
                               [_box(4_400_000, OWNER_TREASURY_ERGO_TREE_HEX, 1_938_270, "93" * 32)],
                               0, {"0": sigma_byte(2)}, "PROVE_DLOG_COLD"))
            malformed = _bounty_box(4_400_000)
            malformed["additionalRegisters"]["R4"] = sigma_coll_byte(relay_nft + b"\x00" * 33 + treasury_pk)
            cases.append(_eval("adv_action2_invalid_cold_sec1_rejected", [malformed],
                               [_box(4_400_000, OWNER_TREASURY_ERGO_TREE_HEX, 1_938_270, "93" * 32)],
                               0, {"0": sigma_byte(2)}, "FALSE"))

            # Action 3 retires SELF completely: treasury first, optional canonical fee second.
            def treasury(value: int, *, tree: str = OWNER_TREASURY_ERGO_TREE_HEX,
                         assets: list[dict] | None = None) -> dict:
                return make_ergo_box(value=value, ergo_tree_hex=tree, creation_height=1_938_270,
                                     assets=assets, tx_id_hex="a1" * 32)

            def fee(value: int = 1_000_000, *, tree: str = ERGO_MINER_FEE_TREE_HEX,
                    assets: list[dict] | None = None) -> dict:
                return make_ergo_box(value=value, ergo_tree_hex=tree, creation_height=1_938_270,
                                     assets=assets, tx_id_hex="a2" * 32)

            def sweep(name: str, accept: bool, outputs: list[dict], *, value: int = 3_400_000,
                      watermark: int = max_target, data: list[dict] | None = None,
                      assets: list[dict] | None = None, self_idx: int = 0) -> None:
                box = _bounty_box(value, hw_h=watermark, assets=assets)
                inputs = [box] if self_idx == 0 else [fee(), box]
                cases.append(_eval(name, inputs, outputs, self_idx, {"0": sigma_byte(3)},
                                   "TRUE" if accept else "FALSE", data_boxes=data))

            sweep("pos_action3_live_0034_erg_terminal_sweep", True, [treasury(2_400_000), fee()])
            sweep("pos_action3_one_output_full_recovery", True, [treasury(3_400_000)])
            sweep("pos_action3_small_1m_one_output_recovery", True, [treasury(1_000_000)], value=1_000_000)
            sweep("pos_action3_small_1m_sponsored_fee", True, [treasury(1_000_000), fee()], value=1_000_000)
            sweep("pos_action3_fee_at_1100000_cap", True, [treasury(2_300_000), fee(1_100_000)])
            sweep("pos_action3_relay_data_input_unlock", True, [treasury(2_400_000), fee()],
                  watermark=hw, data=[_relay_box(max_target, base_work)])
            sweep("pos_action3_relay_above_target_unlock", True, [treasury(2_400_000), fee()],
                  watermark=hw, data=[_relay_box(max_target + 1, base_work)])
            sweep("adv_action3_before_target_rejected", False, [treasury(2_400_000), fee()], watermark=hw)
            sweep("adv_action3_relay_below_target_rejected", False, [treasury(2_400_000), fee()],
                  watermark=hw, data=[_relay_box(max_target - 1, base_work)])
            sweep("adv_action3_fake_relay_nft_rejected", False, [treasury(2_400_000), fee()],
                  watermark=hw, data=[_relay_box(max_target, base_work, nft=wrong_nft)])
            for label, tokens, meta in (
                ("relay_nft_amount_2", [{"tokenId": relay_nft.hex(), "amount": 2}], [max_target, 1, 1]),
                ("relay_extra_token", [{"tokenId": relay_nft.hex(), "amount": 1},
                                       {"tokenId": wrong_nft.hex(), "amount": 1}], [max_target, 1, 1]),
                ("relay_no_token", [], [max_target, 1, 1]),
                ("relay_meta_short", [{"tokenId": relay_nft.hex(), "amount": 1}], [max_target]),
                ("relay_meta_long", [{"tokenId": relay_nft.hex(), "amount": 1}], [max_target, 1, 1, 1]),
            ):
                rd = _relay_box(max_target, base_work)
                rd["additionalRegisters"]["R5"] = sigma_coll_long(meta)
                rd = make_ergo_box(value=rd["value"], ergo_tree_hex=rd["ergoTree"],
                                   creation_height=rd["creationHeight"], assets=tokens,
                                   registers=rd["additionalRegisters"], tx_id_hex=rd["transactionId"])
                sweep("adv_action3_" + label + "_rejected", False, [treasury(2_400_000), fee()],
                      watermark=hw, data=[rd])
            sweep("adv_action3_only_data_input_zero_can_unlock", False, [treasury(2_400_000), fee()],
                  watermark=hw, data=[_relay_box(max_target - 1, base_work), _relay_box(max_target, base_work)])
            sweep("adv_action3_wrong_treasury_rejected", False,
                  [treasury(2_400_000, tree=p2pk_ergo_tree_hex(attacker_kp.pubkey)), fee()])
            sweep("adv_action3_wrong_fee_script_rejected", False,
                  [treasury(2_400_000), fee(tree=p2pk_ergo_tree_hex(attacker_kp.pubkey))])
            sweep("adv_action3_fee_over_1100000_rejected", False, [treasury(2_299_999), fee(1_100_001)])
            sweep("adv_action3_zero_fee_rejected", False, [treasury(3_400_000), fee(0)])
            sweep("adv_action3_short_treasury_by_one_rejected", False, [treasury(2_399_999), fee()])
            sweep("adv_action3_one_output_short_by_one_rejected", False, [treasury(3_399_999)])
            sweep("adv_action3_treasury_below_dust_rejected", False, [treasury(999_999)], value=999_999)
            token = [{"tokenId": wrong_nft.hex(), "amount": 1}]
            sweep("adv_action3_tokenized_self_rejected", False, [treasury(2_400_000), fee()], assets=token)
            sweep("adv_action3_tokenized_treasury_rejected", False, [treasury(2_400_000, assets=token), fee()])
            sweep("adv_action3_tokenized_fee_rejected", False, [treasury(2_400_000), fee(assets=token)])
            sweep("adv_action3_self_not_first_input_rejected", False, [treasury(2_400_000), fee()], self_idx=1)
            sweep("adv_action3_repeated_continuation_siphon_rejected", False,
                  [_bounty_box(1_000_000, hw_h=max_target), treasury(1_400_000), fee()])
            sweep("adv_action3_continuation_as_out0_rejected", False,
                  [_bounty_box(2_400_000, hw_h=max_target), fee()])

            # Persist proof receipt + manifest + package_data mirror!
            receipt = {
                "schema": "valun-v14b-bounty-vm-proofs/2",
                "ergo_jar_sha256": hashlib.sha256(ERGO_JAR.read_bytes()).hexdigest(),
                "compiler": manifest["compiler"],
                "contract": "v14b_relay_tip_bounty.es",
                "ergo_tree_bytes": ergo_tree_bytes,
                "ergo_tree_blake2b256": ergo_tree_hash,
                "p2s_address": p2s_addr,
                "cases_passed": sum(1 for c in cases if c["passed"]),
                "cases_total": len(cases),
                "adversarial_rejections": sum(1 for c in cases if c["case"].startswith("adv") and c["passed"]),
                "cases": cases,
            }
            rec_txt = json.dumps(receipt, indent=2) + "\n"
            PROOFS_PATH.write_text(rec_txt, encoding="utf-8")
            (PKG_DATA / PROOFS_PATH.name).write_text(rec_txt, encoding="utf-8")
            shutil.copy2(src_path, PKG_DATA / src_path.name)

            manifest["contracts"]["v14b_relay_tip_bounty.es"] = {
                "file": "v14b_relay_tip_bounty.es",
                "source_sha256": src_sha256,
                "ergo_tree_hex": ergo_tree_hex,
                "ergo_tree_bytes": ergo_tree_bytes,
                "ergo_tree_blake2b256": ergo_tree_hash,
                "p2s_address": p2s_addr,
                "notes": (f"RC3 V14B clamped claims, overflow-safe payout cap and terminal treasury sweep; "
                          f"{receipt['cases_passed']}/{receipt['cases_total']} Ergo 6.0.8 VM proofs, "
                          f"{receipt['adversarial_rejections']} exploits rejected"),
            }
            man_txt = json.dumps(manifest, indent=2) + "\n"
            MANIFEST_PATH.write_text(man_txt, encoding="utf-8")
            (PKG_DATA / "COMPILED_MANIFEST.json").write_text(man_txt, encoding="utf-8")
            print(f"ALL {receipt['cases_passed']}/{receipt['cases_total']} V14B ERGO 6.0.8 VM PROOFS PASSED ({receipt['adversarial_rejections']} exploits rejected)!")
            return 0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
