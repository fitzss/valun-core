"""Offline Ergo 6.0.8 ErgoScript Compiler & Byte-Size Benchmarker.

Starts an isolated local Ergo 6.0.8 node (`ergo-6.0.8.jar`) bound strictly to 127.0.0.1 with zero
network peers, compiles every `.es` covenant via `/script/p2sAddress` + `/script/addressToTree`,
computes exact serialized ErgoTree bytes and V03R worst-case box size vs. `Smax = 3,072B`, writes
`contracts/COMPILED_MANIFEST.json`, and terminates the JVM cleanly.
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

def _resolve_ergo_jar() -> pathlib.Path:
    env_jar = os.getenv("ERGO_JAR")
    if env_jar:
        return pathlib.Path(env_jar)
    for candidate in (
        pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar"),
        pathlib.Path("/home/fitzd/ergo-mainnet/ergo-6.0.8.jar"),
    ):
        if candidate.exists():
            return candidate
    return pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")


ERGO_JAR = _resolve_ergo_jar()
CONTRACTS_DIR = pathlib.Path(__file__).resolve().parent
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
API_PORT = int(os.getenv("VALUN_ERGO_API_PORT", "19053"))
P2P_PORT = int(os.getenv("VALUN_ERGO_P2P_PORT", "19030"))
API_KEY = "valun-offline-compile"
SMAX_V03R_BYTES = 3072
REQUIRED_CONTRACTS = (
    "v03c_prepaid_channel.es",
    "v03r_anti_omission_reserve.es",
    "v09_acceptance_vault.es",
    "v12_autonomous_bank_vault.es",
    "v12_discount_claim.es",
    "v13_clearing_syndicate_pool.es",
    "v13_work_escrow_bill.es",
    "v14_bitcoin_header_relay.es",
    "v14_btc_settled_real_bill.es",
    "v14b_relay_tip_bounty.es",
    "v15_zk_dark_pool_bill.es",
    "v15_zk_solvency_vault.es",
    "v16_dark_pool_clearing_bank.es",
    "v17_batchable_dark_pool_bill.es",
    "v17_btc_spv_batch_dark_bank.es",
    "v18_constant_shape_zeroleak_v2.es",
    "v18_zk_cycle_netting.es",
    "v19_demo1_backed_redemption.es",
    "v19_demo3_customer_order.es",
    "v19_demo3_house_guarantee.es",
    "v20_microkernel_vault.es",
    "v20_prorata_liquidation_pool.es",
    "v20_mod_underwrite_quota.es",
    "v20_mod_freeze_option.es",
    "v20_mod_predicate_claim.es",
    "v20_credit_tier_verifier.es",
    "v20_dark_bill.es",
    "v20_pair_clear.es",
    "v100_adaptor_lock.es",
    "pred_agent_mandate_breach.es",
    "pred_btc_non_delivery.es",
    "pred_unpaid_bill.es",
    "pred_l2_equivocation.es",
    "pred_zktls_attested_breach.es",
    "pred_btc_l2_equivocation.es",
)


def http_json(method: str, path: str, payload: dict | None = None) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"api_key": API_KEY, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw


def main() -> int:
    if not ERGO_JAR.exists():
        print(f"ERROR: Ergo jar not found at {ERGO_JAR}", file=sys.stderr)
        return 2

    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    # Compile the two digest dependencies before checking the bill's source pins.
    es_files = sorted(CONTRACTS_DIR.glob("*.es"), key=lambda f: (f.name == "v20_dark_bill.es", f.name))
    if not es_files:
        print("ERROR: No .es files found", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="valun-ergo6-compile-") as tmp:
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
            [
                "java",
                "-Xmx1G",
                "-jar",
                str(ERGO_JAR),
                "--mainnet",
                "-c",
                str(conf_path),
            ],
            cwd=tmp,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            # Wait up to 45s for REST API to accept /info
            ready = False
            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    print(f"ERGO_NODE_EXITED_EARLY code={proc.returncode}", file=sys.stderr)
                    return 1
                try:
                    code, info = http_json("GET", "/info")
                    if code == 200 and isinstance(info, dict):
                        node_version = str(info.get("appVersion") or "").strip()
                        if node_version != "6.0.8":
                            print(f"ERROR: expected Ergo appVersion 6.0.8, got {node_version!r}", file=sys.stderr)
                            return 1
                        ready = True
                        print(f"Ergo offline compiler ready: appVersion={node_version}")
                        break
                except Exception:
                    time.sleep(0.5)
            if not ready:
                print("ERROR: Ergo offline compiler timed out waiting for /info", file=sys.stderr)
                return 1

            previous = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")) if MANIFEST_PATH.exists() else {}
            compiled = {}
            previous = (json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))["contracts"]
                        if MANIFEST_PATH.exists() else {})
            failed = []
            for es_file in es_files:
                src = es_file.read_text(encoding="utf-8")
                if es_file.name == "v20_dark_bill.es":
                    for field, name in (("kernel", "v20_microkernel_vault.es"),
                                        ("pool", "v20_prorata_liquidation_pool.es")):
                        pin = compiled.get(name, {}).get("ergo_tree_blake2b256")
                        if not pin or f'val {field} = fromBase16("{pin}")' not in src:
                            raise ValueError(f"missing or stale V20 {field} pin")
                src_sha256 = hashlib.sha256(src.encode("utf-8")).hexdigest()
                tree_ver = 3 if es_file.name.startswith("v14_") else 1
                code, res = http_json("POST", "/script/p2sAddress", {"source": src, "treeVersion": tree_ver})
                if code != 200 or not isinstance(res, dict) or "address" not in res:
                    print(f"COMPILE_FAIL {es_file.name}: HTTP {code} -> {res}", file=sys.stderr)
                    failed.append((es_file.name, code, res))
                    continue
                p2s_addr = res["address"]
                code2, tree_res = http_json("GET", f"/script/addressToTree/{p2s_addr}")
                if code2 != 200 or not isinstance(tree_res, dict) or "tree" not in tree_res:
                    print(f"TREE_FAIL {es_file.name}: HTTP {code2} -> {tree_res}", file=sys.stderr)
                    failed.append((es_file.name, code2, tree_res))
                    continue
                ergo_tree_hex = tree_res["tree"]
                ergo_tree_bytes = len(bytes.fromhex(ergo_tree_hex))
                entry = {
                    "file": es_file.name,
                    "source_sha256": src_sha256,
                    "p2s_address": p2s_addr,
                    "ergo_tree_hex": ergo_tree_hex,
                    "ergo_tree_bytes": ergo_tree_bytes,
                    "ergo_tree_blake2b256": hashlib.blake2b(bytes.fromhex(ergo_tree_hex), digest_size=32).hexdigest(),
                }
                prior = previous.get("contracts", {}).get(es_file.name, {})
                if prior.get("source_sha256") == src_sha256 and "notes" in prior:
                    entry["notes"] = prior["notes"]
                if es_file.name == "v03r_anti_omission_reserve.es":
                    # Worst-case V03R box size with K=16 roster (R5=656B, R6=16*8=128B, R7=99B, R4=33B, R8=12B, hdr/tokens~120B)
                    worst_case_k16_box_bytes = ergo_tree_bytes + 656 + 128 + 99 + 33 + 12 + 120
                    entry["v03r_worst_case_k16_box_bytes"] = worst_case_k16_box_bytes
                    entry["v03r_under_3072b_limit"] = worst_case_k16_box_bytes <= SMAX_V03R_BYTES
                    entry["v03r_headroom_bytes"] = SMAX_V03R_BYTES - worst_case_k16_box_bytes
                # Keep the V14B verification note only while its source and compiled tree match.
                old = previous.get(es_file.name, {})
                if "notes" in old and all(old.get(k) == v for k, v in entry.items()):
                    entry = {**old, **entry}
                compiled[es_file.name] = entry
                print(
                    f"COMPILED_OK {es_file.name}: {ergo_tree_bytes}B ErgoTree | p2s={p2s_addr[:24]}..."
                )

            if failed:
                print(f"FAILED {len(failed)} contracts", file=sys.stderr)
                return 1
            missing_req = [name for name in REQUIRED_CONTRACTS if name not in compiled]
            if missing_req:
                print(f"MISSING_REQUIRED_CONTRACTS: {missing_req}", file=sys.stderr)
                return 1

            manifest = {
                "compiler": f"ergo-{node_version} (sigmastate offline /script/p2sAddress)",
                "network": "mainnet",
                "smax_v03r_bytes": SMAX_V03R_BYTES,
                "contracts": compiled,
            }
            MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            package_data = CONTRACTS_DIR.parent / "valun_core" / "package_data"
            package_data.mkdir(parents=True, exist_ok=True)
            for source in (*es_files, MANIFEST_PATH):
                target = package_data / source.name
                if not target.exists() or target.read_bytes() != source.read_bytes():
                    shutil.copy2(source, target)
            print(f"WROTE {MANIFEST_PATH} ({len(compiled)} contracts compiled cleanly!)")
            return 0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
