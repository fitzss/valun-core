#!/usr/bin/env python3
"""Reproducible Ergo 6.0.8 Sigma VM benchmark for celaut-project/nodo#711 open questions.

Verifies empirically on an offline local `ergo-6.0.8.jar` (treeVersion=1, zero network):
  1. R5: SigmaProp supports 1-of-1 ProveDlog, 2-of-2 CAND multisig, and 2-of-3 CTHRESHOLD
     in both 1-line cooperative close (`proveDlog(payer) && payeeProp`) and voucher claim
     (`sigmaProp(...) && payeeProp`), signing over `payeeProp.propBytes` (`0x00 || R5`).
  2. Context-reading ErgoTrees (e.g. `{ HEIGHT > 100 }`, header `0x19`) cannot be stored
     in `R5[SigmaProp]` — Ergo 6.0.8 rejects them at deserialization (`MatchError: 25`).
  3. An unread 32-byte `Coll[Byte]` deposit-token register adds +0 Sigma execution cost
     and +34 serialized bytes (+12,240 nanoERG min box value at 360 nanoERG/byte).

Usage:
  ERGO_JAR=/path/to/ergo-6.0.8.jar python integrations/celaut/verify_r5_sigmaprop_ergo6.py
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from valun_core.cbor import blake2b256
from valun_core.ergo_tx import (
    ASSET_REF_ERG,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_int,
    sigma_group_element,
    sigma_int,
    sigma_long,
    v03c_voucher_message,
    vlq_encode,
)
from valun_core.schnorr import KeyPair

OUT_PATH = pathlib.Path(__file__).resolve().parent / "CELAUT_711_R5_SIGMAPROP_BENCHMARK.json"
API_PORT = 19069
P2P_PORT = 19049
API_KEY = "valun-celaut711-bench"

CHANNEL_SIGMAPROP_ES = """{
  val action = getVar[Byte](0).get
  val payer = SELF.R4[GroupElement].get
  val payeeProp = SELF.R5[SigmaProp].get
  val expiryHeight = SELF.R6[Int].get

  if (action == 0.toByte) {
    proveDlog(payer) && payeeProp
  } else if (action == 1.toByte) {
    val amount = getVar[Long](1).get
    val sigBytes = getVar[Coll[Byte]](2).get
    val msg = blake2b256(SELF.id ++ payer.getEncoded ++ payeeProp.propBytes ++ longToByteArray(amount))
    val g: GroupElement = groupGenerator
    val aBytes = sigBytes.slice(0, 33)
    val zBytes = sigBytes.slice(33, 65)
    val aPoint = decodePoint(aBytes)
    val zInt = byteArrayToBigInt(zBytes)
    val eBytes = blake2b256(aBytes ++ msg ++ payer.getEncoded)
    val eInt = byteArrayToBigInt(eBytes)
    val validVoucher = (sigBytes.size == 65) && (g.exp(zInt) == aPoint.multiply(payer.exp(eInt)))
    sigmaProp(HEIGHT < expiryHeight && amount > 0L && amount <= SELF.value && validVoucher) && payeeProp
  } else {
    sigmaProp(HEIGHT >= expiryHeight) && proveDlog(payer)
  }
}"""


def http_json(method: str, path: str, payload: dict | None = None) -> tuple[int, dict | str]:
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"api_key": API_KEY, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, raw


def sigma_prop_prove_dlog(pk33: bytes) -> str:
    return (b"\x08\xcd" + pk33).hex()


def sigma_prop_cand(pks: list[bytes]) -> str:
    out = bytearray([0x08, 0x96])
    out.extend(vlq_encode(len(pks)))
    for pk in pks:
        out.append(0xCD)
        out.extend(pk)
    return out.hex()


def sigma_prop_cthreshold(k: int, pks: list[bytes]) -> str:
    out = bytearray([0x08, 0x98])
    out.extend(vlq_encode(k))
    out.extend(vlq_encode(len(pks)))
    for pk in pks:
        out.append(0xCD)
        out.extend(pk)
    return out.hex()


def main() -> int:
    jar_env = os.environ.get("ERGO_JAR")
    if not jar_env or not pathlib.Path(jar_env).exists():
        print("Set ERGO_JAR=/path/to/ergo-6.0.8.jar to run live Ergo 6.0.8 benchmark.", file=sys.stderr)
        return 2
    ergo_jar = pathlib.Path(jar_env)

    with tempfile.TemporaryDirectory(prefix="ergo6-celaut711-") as tmp:
        tmp_path = pathlib.Path(tmp)
        (tmp_path / "data").mkdir(parents=True, exist_ok=True)
        api_hash = hashlib.blake2b(API_KEY.encode(), digest_size=32).hexdigest()
        conf = tmp_path / "offline.conf"
        conf.write_text(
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
    apiKeyHash = "{api_hash}"
  }}
}}
""",
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            ["java", "-Xmx1G", "-jar", str(ergo_jar), "--mainnet", "-c", str(conf)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(90):
                try:
                    st, _ = http_json("GET", "/info")
                    if st == 200:
                        break
                except Exception:
                    pass
                time.sleep(0.5)

            payer = KeyPair.from_seed(b"celaut711-payer")
            pk1 = KeyPair.from_seed(b"celaut711-payee-1")
            pk2 = KeyPair.from_seed(b"celaut711-payee-2")
            pk3 = KeyPair.from_seed(b"celaut711-payee-3")

            st_c, p2s_c = http_json("POST", "/script/p2sAddress", {"source": CHANNEL_SIGMAPROP_ES, "treeVersion": 1})
            assert st_c == 200, p2s_c
            _, tree_c = http_json("GET", f"/script/addressToTree/{p2s_c['address']}")
            chan_tree = tree_c["tree"]

            _, p2s_h = http_json("POST", "/script/p2sAddress", {"source": "{ HEIGHT > 100 }", "treeVersion": 1})
            _, tree_h = http_json("GET", f"/script/addressToTree/{p2s_h['address']}")
            height_tree_bytes = bytes.fromhex(tree_h["tree"])

            results: dict = {
                "vm": "ergo-6.0.8 (/script/executeWithContext, treeVersion=1, offline)",
                "compiled_sigmaprop_channel_bytes": len(bytes.fromhex(chan_tree)),
            }

            for label, r5_hex in [
                ("p2pk_1of1", sigma_prop_prove_dlog(pk1.pubkey)),
                ("multisig_2of2_CAND", sigma_prop_cand([pk1.pubkey, pk2.pubkey])),
                ("threshold_2of3_CTHRESHOLD", sigma_prop_cthreshold(2, [pk1.pubkey, pk2.pubkey, pk3.pubkey])),
            ]:
                box = make_ergo_box(
                    value=50_000_000,
                    ergo_tree_hex=chan_tree,
                    creation_height=1000,
                    registers={
                        "R4": sigma_group_element(payer.pubkey),
                        "R5": r5_hex,
                        "R6": sigma_int(2000),
                    },
                )
                out_box = make_ergo_box(value=50_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(pk1.pubkey), creation_height=1100)
                ctx_coop = make_ergo_like_context(
                    height=1100,
                    boxes_to_spend=[box],
                    outputs=[out_box],
                    extension={"0": sigma_byte(0)},
                )
                st_coop, res_coop = http_json(
                    "POST",
                    "/script/executeWithContext",
                    {"script": CHANNEL_SIGMAPROP_ES, "env": {}, "namedConstants": {}, "treeVersion": 1, "context": ctx_coop},
                )
                prop_bytes = b"\x00" + bytes.fromhex(r5_hex)
                amount = 20_000_000
                msg = blake2b256(bytes.fromhex(box["boxId"]) + payer.pubkey + prop_bytes + amount.to_bytes(8, "big"))
                sig = payer.sign(msg)
                ctx_claim = make_ergo_like_context(
                    height=1100,
                    boxes_to_spend=[box],
                    outputs=[out_box],
                    extension={"0": sigma_byte(1), "1": sigma_long(amount), "2": sigma_coll_byte(sig)},
                )
                st_claim, res_claim = http_json(
                    "POST",
                    "/script/executeWithContext",
                    {"script": CHANNEL_SIGMAPROP_ES, "env": {}, "namedConstants": {}, "treeVersion": 1, "context": ctx_claim},
                )
                assert st_coop == 200 and st_claim == 200
                results[label] = {
                    "r5_constant_bytes": len(bytes.fromhex(r5_hex)),
                    "coop_status": st_coop,
                    "coop_cost": res_coop["cost"],
                    "coop_op": res_coop["value"]["op"],
                    "claim_status": st_claim,
                    "claim_cost": res_claim["cost"],
                    "claim_op": res_claim["value"]["op"],
                }

            bad_r5_hex = (b"\x08" + height_tree_bytes).hex()
            bad_box = make_ergo_box(
                value=50_000_000,
                ergo_tree_hex=chan_tree,
                creation_height=1000,
                registers={"R4": sigma_group_element(payer.pubkey), "R5": bad_r5_hex, "R6": sigma_int(2000)},
            )
            ctx_bad = make_ergo_like_context(
                height=1100,
                boxes_to_spend=[bad_box],
                outputs=[make_ergo_box(value=50_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(pk1.pubkey), creation_height=1100)],
                extension={"0": sigma_byte(0)},
            )
            st_bad, res_bad = http_json(
                "POST",
                "/script/executeWithContext",
                {"script": CHANNEL_SIGMAPROP_ES, "env": {}, "namedConstants": {}, "treeVersion": 1, "context": ctx_bad},
            )
            assert st_bad == 400
            results["context_reading_script_in_R5"] = {
                "rejected_at_deserialization": True,
                "status": st_bad,
                "detail": res_bad.get("detail") if isinstance(res_bad, dict) else str(res_bad)[:200],
            }

            v03c_src = (ROOT / "contracts" / "v03c_prepaid_channel.es").read_text(encoding="utf-8")
            _, p2s_v = http_json("POST", "/script/p2sAddress", {"source": v03c_src, "treeVersion": 1})
            _, tree_v = http_json("GET", f"/script/addressToTree/{p2s_v['address']}")
            v03c_tree = tree_v["tree"]

            base_regs = {
                "R4": sigma_group_element(payer.pubkey),
                "R5": sigma_group_element(pk1.pubkey),
                "R6": sigma_coll_byte(ASSET_REF_ERG),
                "R7": sigma_long(50_000_000),
                "R8": sigma_coll_int([1000, 2000]),
            }
            regs_with_unread = dict(base_regs, R9=sigma_coll_byte(b"\xab" * 32))

            def run_v03c(regs: dict[str, str]) -> int:
                b = make_ergo_box(value=50_000_000, ergo_tree_hex=v03c_tree, creation_height=1000, registers=regs)
                msg = v03c_voucher_message(bytes.fromhex(b["boxId"]), ASSET_REF_ERG, payer.pubkey, pk1.pubkey, 30_000_000, 2000)
                sig = payer.sign(msg)
                o0 = make_ergo_box(value=30_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(pk1.pubkey), creation_height=1100)
                o1 = make_ergo_box(value=20_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(payer.pubkey), creation_height=1100)
                ctx = make_ergo_like_context(
                    height=1100,
                    boxes_to_spend=[b],
                    outputs=[o0, o1],
                    extension={"0": sigma_byte(1), "1": sigma_long(30_000_000), "2": sigma_coll_byte(sig)},
                )
                st, res = http_json(
                    "POST",
                    "/script/executeWithContext",
                    {"script": v03c_src, "env": {}, "namedConstants": {}, "treeVersion": 1, "context": ctx},
                )
                assert st == 200, res
                return int(res["cost"])

            cost_no = run_v03c(base_regs)
            cost_yes = run_v03c(regs_with_unread)
            r_bytes = len(bytes.fromhex(regs_with_unread["R9"]))
            results["unread_32b_deposit_token_register"] = {
                "without_unread_reg_cost": cost_no,
                "with_unread_32b_reg_cost": cost_yes,
                "cost_delta": cost_yes - cost_no,
                "register_serialized_bytes": r_bytes,
                "min_box_value_delta_at_360_nanoerg_per_byte": r_bytes * 360,
            }
            OUT_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(results, indent=2))
            return 0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
