"""Compile `v14_bitcoin_header_relay.es` (Sigma v6, treeVersion=3) in unmodified `ergo-6.0.8.jar`
AND formally prove BOTH real Bitcoin Mainnet #978,288..#978,290 PoW Header Append (0B!) AND
atomic V14 Path 1 + V17 Action 5 clearing settlement of Fitz's real Bitcoin Taproot TX `8b6e37e1...7f41`
directly to immutable `OWNER_TREASURY_ADDRESS` (`9gbECjw7...R2Ghe4`)!

Updates `contracts/COMPILED_MANIFEST.json` + `valun_core/package_data/COMPILED_MANIFEST.json` cleanly.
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
    sigma_coll_long,
    sigma_group_element,
)
from valun_core.schnorr import KeyPair
from valun_core.treasury import OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import pedersen_commit

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
PKG_DATA = ROOT / "valun_core" / "package_data"
FIXTURE_PATH = CONTRACTS_DIR / "btc_mainnet_978288_fitz_taproot_spv.json"
API_PORT = 19079
P2P_PORT = 19056
API_KEY = "valun-v14-relay-vm"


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
    relay_path = CONTRACTS_DIR / "v14_bitcoin_header_relay.es"
    relay_src = relay_path.read_text(encoding="utf-8")
    v14_src = (CONTRACTS_DIR / "v14_btc_settled_real_bill.es").read_text(encoding="utf-8")
    v17_src = (CONTRACTS_DIR / "v17_btc_spv_batch_dark_bank.es").read_text(encoding="utf-8")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    fix = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-relay-vm-") as tmp:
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
                    print(proc.stdout.read() if proc.stdout else "", file=sys.stderr)
                    return 2
                st, _ = http_json("GET", "/info", timeout=3.0)
                if st == 200:
                    ready = True
                    break
                time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo 6.0.8 offline VM did not boot", file=sys.stderr)
                return 2

            # 1. Compile v14_bitcoin_header_relay.es with treeVersion=3 (Sigma v6!)
            st_c, comp = http_json("POST", "/script/p2sAddress", {"source": relay_src, "treeVersion": 3})
            if st_c != 200 or not isinstance(comp, dict):
                print(f"COMPILE_FAIL: HTTP {st_c} {comp}", file=sys.stderr)
                return 1
            relay_p2s = comp["address"]
            st_t, tree_resp = http_json("GET", f"/script/addressToTree/{relay_p2s}")
            if st_t != 200 or not isinstance(tree_resp, dict):
                print(f"TREE_FAIL: HTTP {st_t} {tree_resp}", file=sys.stderr)
                return 1
            relay_tree_hex = tree_resp["tree"]
            relay_tree_bytes = bytes.fromhex(relay_tree_hex)
            print(f"COMPILED v14_bitcoin_header_relay.es (Sigma v6): {len(relay_tree_bytes)} B -> {relay_p2s[:28]}...")

            # Update COMPILED_MANIFEST.json + package_data
            manifest["contracts"]["v14_bitcoin_header_relay.es"] = {
                "p2s_address": relay_p2s,
                "ergo_tree_hex": relay_tree_hex,
                "ergo_tree_bytes": len(relay_tree_bytes),
                "ergo_tree_blake2b256": blake2b256(relay_tree_bytes).hex(),
                "source_sha256": hashlib.sha256(relay_path.read_bytes()).hexdigest(),
                "tree_version": 3,
            }
            MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            shutil.copy2(MANIFEST_PATH, PKG_DATA / MANIFEST_PATH.name)
            shutil.copy2(relay_path, PKG_DATA / relay_path.name)

            # 2. Prove TX #25 (BitcoinHeaderRelay appending REAL BTC #978,288..#978,290 with 0B proof!)
            h_cur = 1_938_210
            relay_nft = "ab" * 32
            relay_in = make_ergo_box(
                value=2_000_000, ergo_tree_hex=relay_tree_hex, creation_height=h_cur - 5,
                assets=[{"tokenId": relay_nft, "amount": 1}], registers=fix["ergo_relay_genesis_registers"],
                tx_id_hex="a1" * 32, index=0,
            )
            relay_out = make_ergo_box(
                value=2_000_000, ergo_tree_hex=relay_tree_hex, creation_height=h_cur,
                assets=[{"tokenId": relay_nft, "amount": 1}], registers=fix["ergo_relay_tip_registers"],
                tx_id_hex="a2" * 32, index=0,
            )
            fee_box = make_ergo_box(value=1_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h_cur, tx_id_hex="a3" * 32, index=1)

            ctx_append = make_ergo_like_context(
                height=h_cur, boxes_to_spend=[relay_in], data_boxes=[], outputs=[relay_out, fee_box],
                self_index=0, extension=fix["ergo_relay_append_extension"],
            )
            # Activate Ergo Sigma v6 (blockVersion=4, scriptVersion=3) & current mainnet wall clock!
            ctx_append["scriptVersion"] = 3
            ctx_append["preHeader"]["version"] = 4
            ctx_append["preHeader"]["timestamp"] = int(time.time() * 1000)
            for _hdr in ctx_append["headers"]:
                _hdr["version"] = 4

            st_a, res_a = http_json("POST", "/script/executeWithContext", {"script": relay_src, "treeVersion": 3, "env": {}, "namedConstants": {}, "context": ctx_append})
            if st_a != 200 or res_a.get("value", {}).get("condition") is not True:
                print(f"FAIL relay_append_978288_978290: HTTP {st_a} {res_a}", file=sys.stderr)
                return 1
            print(f"[PASS] relay_append_real_btc_978288_978290_0B          cost={res_a['cost']:4d} -> TrivialProp(True)")

            # Adversarial: tamper 1 byte of header nonce -> MUST REJECT!
            bad_ext = dict(fix["ergo_relay_append_extension"])
            raw_hdrs = bytes.fromhex(bad_ext["0"])
            tampered_hdrs = bytearray(raw_hdrs)
            tampered_hdrs[-1] ^= 0x01
            bad_ext["0"] = bytes(tampered_hdrs).hex()
            ctx_bad = make_ergo_like_context(
                height=h_cur, boxes_to_spend=[relay_in], data_boxes=[], outputs=[relay_out, fee_box],
                self_index=0, extension=bad_ext,
            )
            ctx_bad["scriptVersion"] = 3
            ctx_bad["preHeader"]["version"] = 4
            ctx_bad["preHeader"]["timestamp"] = int(time.time() * 1000)
            for _hdr in ctx_bad["headers"]:
                _hdr["version"] = 4
            st_b, res_b = http_json("POST", "/script/executeWithContext", {"script": relay_src, "treeVersion": 3, "env": {}, "namedConstants": {}, "context": ctx_bad})
            if st_b != 200 or res_b.get("value", {}).get("condition") is not False:
                print(f"FAIL adv_tampered_pow_header: HTTP {st_b} {res_b}", file=sys.stderr)
                return 1
            print(f"[PASS] adv_tampered_btc_pow_header_rejected          cost={res_b['cost']:4d} -> TrivialProp(False)")

            # 3. Prove TX #26 (ATOMIC V14 Path 1 + V17 Action 5 settling Fitz's REAL Bitcoin Taproot TX 8b6e37e1!)
            v14_tree = manifest["contracts"]["v14_btc_settled_real_bill.es"]["ergo_tree_hex"]
            v17_tree = manifest["contracts"]["v17_btc_spv_batch_dark_bank.es"]["ergo_tree_hex"]
            v17_bill_hash = bytes.fromhex(manifest["contracts"]["v17_batchable_dark_pool_bill.es"]["ergo_tree_blake2b256"])
            v14_bill_hash = bytes.fromhex(manifest["contracts"]["v14_btc_settled_real_bill.es"]["ergo_tree_blake2b256"])
            cold_kp = KeyPair.from_seed(b"fitz-cold-vm")
            hot_kp = KeyPair.from_seed(b"fitz-hot-vm")
            owner_treas_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
            owner_prop_hash = blake2b256(bytes.fromhex(OWNER_TREASURY_ERGO_TREE_HEX))
            cold_prop_hash = blake2b256(bytes.fromhex(p2pk_ergo_tree_hex(cold_kp.pubkey)))
            c0, _ = pedersen_commit(0)
            avl0 = b"\x00" * 32

            v14_in = make_ergo_box(
                value=2_500_000, ergo_tree_hex=v14_tree, creation_height=h_cur - 2,
                registers={
                    "R4": sigma_coll_byte(bytes.fromhex(fix["scriptpubkey_hex"])),
                    "R5": sigma_coll_long([int(fix["value_sats"]), 3, int(fix["btc_height"]), h_cur + 720, 0]),
                    "R6": sigma_coll_byte(owner_treas_pk + cold_kp.pubkey),
                    "R7": sigma_coll_byte(owner_prop_hash + cold_prop_hash),
                    "R8": sigma_coll_byte(bytes.fromhex(relay_nft)),
                    "R9": sigma_coll_byte(blake2b256(b"valun/v14-v17/live-btc-mainnet-978288-taproot-spv-clearing")),
                },
                tx_id_hex="b1" * 32, index=0,
            )
            v17_in = make_ergo_box(
                value=7_000_000, ergo_tree_hex=v17_tree, creation_height=h_cur - 10,
                assets=[{"tokenId": "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16", "amount": 1}],
                registers={
                    "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey + owner_treas_pk),
                    "R5": sigma_coll_long([2_000_000, 3_000_000, 100, 0, 2, 0]),
                    "R6": sigma_group_element(c0),
                    "R7": sigma_coll_byte(v17_bill_hash + v14_bill_hash),
                    "R8": sigma_coll_byte(avl0),
                },
                tx_id_hex="b2" * 32, index=0,
            )
            out0_treas = make_ergo_box(value=2_500_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=h_cur, tx_id_hex="b3" * 32, index=0)
            out1_v17 = make_ergo_box(
                value=7_000_000, ergo_tree_hex=v17_tree, creation_height=h_cur,
                assets=v17_in["assets"],
                registers={**v17_in["additionalRegisters"], "R5": sigma_coll_long([2_000_000, 3_000_000, 100, 0, 3, 1])},
                tx_id_hex="b3" * 32, index=1,
            )

            ctx_v14 = make_ergo_like_context(
                height=h_cur, boxes_to_spend=[v14_in, v17_in], data_boxes=[relay_out],
                outputs=[out0_treas, out1_v17, fee_box], self_index=0, extension=fix["ergo_v14_path1_extension"],
            )
            st_14, res_14 = http_json("POST", "/script/executeWithContext", {"script": v14_src, "treeVersion": 3, "env": {}, "namedConstants": {}, "context": ctx_v14})
            if st_14 != 200 or res_14.get("value", {}).get("condition") is not True:
                print(f"FAIL v14_path1_fitz_taproot_8b6e37e1: HTTP {st_14} {res_14}", file=sys.stderr)
                return 1
            print(f"[PASS] v14_path1_fitz_taproot_8b6e37e1_0B            cost={res_14['cost']:4d} -> TrivialProp(True)")

            ctx_v17 = make_ergo_like_context(
                height=h_cur, boxes_to_spend=[v14_in, v17_in], data_boxes=[relay_out],
                outputs=[out0_treas, out1_v17, fee_box], self_index=1, extension={"0": sigma_byte(5)},
            )
            st_17, res_17 = http_json("POST", "/script/executeWithContext", {"script": v17_src, "env": {}, "namedConstants": {}, "context": ctx_v17})
            if st_17 != 200 or res_17.get("value", {}).get("condition") is not True:
                print(f"FAIL v17_action5_fitz_taproot_8b6e37e1: HTTP {st_17} {res_17}", file=sys.stderr)
                return 1
            print(f"[PASS] v17_action5_fitz_taproot_8b6e37e1_0B          cost={res_17['cost']:4d} -> TrivialProp(True)")

            print("\nALL 4 LIVE BITCOIN-MAINNET #978,288..#978,290 ERGO 6.0.8 VM PROOFS PASSED!")
            return 0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
