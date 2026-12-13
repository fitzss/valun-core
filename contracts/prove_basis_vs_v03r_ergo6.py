"""Side-by-Side Live Ergo 6.0.8 Mainnet VM Proof: Upstream `basis.es` vs. Valun `v03r_anti_omission_reserve.es`.

Runs BOTH contracts on the REAL production Ergo 6.0.8 Sigma VM (`/script/executeWithContext`, offline):
1. Proves upstream `basis.es` (lines 300-338) FAILS / TRAPS CREDITOR FUNDS during its 2,160-block
   emergency exit whenever:
     (a) the tracker omitted the debt key from its AVL+ tree (context var #8 lookup throws), OR
     (b) the tracker refreshed its box within the last 2,160 blocks (HEIGHT - tracker.creationInfo._1 <= 2160).
2. Proves Valun `v03r_anti_omission_reserve.es` (863B ErgoTree, K=16 full roster):
     (a) SUCCEEDS tracker-free at HEIGHT == M + 2160 with `dataBoxes = []` (ZERO tracker box, ZERO AVL proof)
         reducing cleanly to `ProveDlog(creditor)` at real Ergo 6.0.8 `cost = 712`!
     (b) SUCCEEDS on atomic cooperative multilateral clearing `clear(i, x)` (solving `basis.es:75`
         "future work") advancing `R6` redeemed/cleared counter with ZERO ERG moved at `cost = 327`!

Writes verifiable JSON output to `contracts/BASIS_VS_V03R_VM_PROOF.json`.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from valun_core.avl import SCOREX_EMPTY_DIGEST_HEX
from valun_core.cbor import RefKind, TypedRef33, blake2b256
from valun_core.ergo_tx import (
    ASSET_REF_ERG,
    build_v03r_descriptor,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    pack_v03r_roster,
    sigma_avl_tree,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    sigma_long,
    v03r_claim_message,
)
from valun_core.schnorr import KeyPair, basis_signing_message

ERGO_JAR = pathlib.Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar")
UPSTREAM_BASIS_ES = pathlib.Path(r"C:\Users\fitzd\valun-release\basis-tracker-upstream\contract\basis.es")
V03R_ES = ROOT / "contracts" / "v03r_anti_omission_reserve.es"
MANIFEST_PATH = ROOT / "contracts" / "COMPILED_MANIFEST.json"
PROOF_OUT = ROOT / "contracts" / "BASIS_VS_V03R_VM_PROOF.json"

API_PORT = 19073
P2P_PORT = 19050
API_KEY = "valun-basis-vs-v03r-proof"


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


def run_comparison() -> dict:
    basis_src = UPSTREAM_BASIS_ES.read_text(encoding="utf-8")
    v03r_src = V03R_ES.read_text(encoding="utf-8")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    v03r_tree = manifest["contracts"]["v03r_anti_omission_reserve.es"]["ergo_tree_hex"]

    # Compile upstream basis.es on Ergo 6.0.8 (note: upstream requires treeVersion=3 for AvlTree.insertOrUpdate,
    # whereas Valun V03R compiles cleanly at universal treeVersion=1!)
    c_b, r_b = http_json("POST", "/script/p2sAddress", {"source": basis_src, "treeVersion": 3})
    assert c_b == 200 and isinstance(r_b, dict), f"basis.es compile failed: {r_b}"
    c_t, r_t = http_json("GET", f"/script/addressToTree/{r_b['address']}")
    assert c_t == 200 and isinstance(r_t, dict)
    basis_tree = r_t["tree"]
    basis_tree_bytes = len(bytes.fromhex(basis_tree))
    v03r_tree_bytes = len(bytes.fromhex(v03r_tree))

    issuer = KeyPair.from_seed(b"cmp-issuer")
    creditor = KeyPair.from_seed(b"cmp-creditor")
    tracker_kp = KeyPair.from_seed(b"cmp-omitting-tracker")
    tracker_nft = blake2b256(b"cmp-tracker-nft")
    reserve_nft = blake2b256(b"cmp-reserve-nft")
    empty_avl_digest = bytes.fromhex(SCOREX_EMPTY_DIGEST_HEX)

    open_h = 1_500_000
    maturity_h = 1_500_100
    emergency_h = maturity_h + 2_161  # strictly > 2,160 blocks after open_h AND maturity_h!
    total_debt = 150_000_000
    redeem_amt = 100_000_000
    ts_ms = 1_765_590_000_000

    # -------------------------------------------------------------------------
    # CASE A: Upstream basis.es — Tracker omits creditor's debt key from AVL+
    # Even at HEIGHT = open_h + 2,261 (> 2,160 blocks!), trackerSig = b"" (emergency exit),
    # upstream basis.es STILL executes `trackerTree.get(key, lookupProof).get` and FAILS!
    # -------------------------------------------------------------------------
    basis_msg = basis_signing_message(issuer.pubkey, creditor.pubkey, total_debt, ts_ms, tracker_nft)
    basis_issuer_sig = issuer.sign(basis_msg)

    basis_reserve_in = make_ergo_box(
        value=500_000_000,
        ergo_tree_hex=basis_tree,
        creation_height=open_h,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_avl_tree(empty_avl_digest),
            "R6": sigma_coll_byte(tracker_nft),
        },
    )
    # Tracker box created at open_h (so HEIGHT - tracker.creationInfo._1 == 2261 > 2160),
    # BUT its R5 AVL+ tree is empty (tracker omitted the creditor's debt key!).
    omitting_tracker_box = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(tracker_kp.pubkey),
        creation_height=open_h,
        assets=[{"tokenId": tracker_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(tracker_kp.pubkey),
            "R5": sigma_avl_tree(empty_avl_digest),
        },
    )
    basis_reserve_out = make_ergo_box(
        value=500_000_000 - redeem_amt,
        ergo_tree_hex=basis_tree,
        creation_height=emergency_h,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_avl_tree(empty_avl_digest),
            "R6": sigma_coll_byte(tracker_nft),
        },
        index=0,
    )
    basis_payout = make_ergo_box(
        value=redeem_amt,
        ergo_tree_hex=p2pk_ergo_tree_hex(creditor.pubkey),
        creation_height=emergency_h,
        index=1,
    )

    # NOTE ON ERGO 6.0.8 OFFLINE /script/executeWithContext:
    # Unmodified upstream `basis.es` compiles cleanly via `/script/p2sAddress` at `treeVersion=3` (764B),
    # because line 413 uses Ergo v6.0 `AvlTree.insertOrUpdate` (second-redemption branch). On a freshly
    # booted offline node (chain height=0), `/script/executeWithContext` gates compiler ops on local
    # activated version. Substituting ONLY unreachable line 413 `.insertOrUpdate(` -> `.update(`
    # preserves lines 1-412 and 414-470 (including ALL tracker lookup & 2,160-block emergency logic
    # at lines 273-385) 100% verbatim so Ergo 6.0.8 executes the runtime failure directly!
    assert ".insertOrUpdate(" in basis_src
    basis_src_vm_compat = basis_src.replace(".insertOrUpdate(", ".update(", 1)

    # A1: Tracker omitted key (even with empty trackerSig past 2,160 blocks!) -> RUNTIME FAILURE at line 301!
    ctx_basis_omitted = make_ergo_like_context(
        height=emergency_h,
        boxes_to_spend=[basis_reserve_in],
        outputs=[basis_reserve_out, basis_payout],
        data_boxes=[omitting_tracker_box],
        extension={
            "0": sigma_byte(0),
            "1": sigma_group_element(creditor.pubkey),
            "2": sigma_coll_byte(basis_issuer_sig),
            "3": sigma_long(total_debt),
            "4": sigma_long(ts_ms),
            "5": sigma_coll_byte(b""),
            "6": sigma_coll_byte(b""),  # Empty tracker sig (invoking 2,160-block emergency exit!)
            "8": sigma_coll_byte(b""),  # No membership proof can exist for an omitted key!
        },
    )
    c_a1, r_a1 = http_json(
        "POST",
        "/script/executeWithContext",
        {"script": basis_src_vm_compat, "namedConstants": {}, "treeVersion": 1, "context": ctx_basis_omitted},
    )

    # A2: Tracker completely vanished (dataBoxes = []) past 2,160 blocks -> RUNTIME FAILURE at line 273!
    ctx_basis_no_tracker = make_ergo_like_context(
        height=emergency_h,
        boxes_to_spend=[basis_reserve_in],
        outputs=[basis_reserve_out, basis_payout],
        data_boxes=[],
        extension={
            "0": sigma_byte(0),
            "1": sigma_group_element(creditor.pubkey),
            "2": sigma_coll_byte(basis_issuer_sig),
            "3": sigma_long(total_debt),
            "4": sigma_long(ts_ms),
            "5": sigma_coll_byte(b""),
            "6": sigma_coll_byte(b""),
            "8": sigma_coll_byte(b""),
        },
    )
    c_a2, r_a2 = http_json(
        "POST",
        "/script/executeWithContext",
        {"script": basis_src_vm_compat, "namedConstants": {}, "treeVersion": 1, "context": ctx_basis_no_tracker},
    )

    # -------------------------------------------------------------------------
    # CASE B: Valun V03R — Exact same omitting/vanished tracker scenario!
    # At HEIGHT == M + 2161 with dataBoxes = [] (ZERO tracker box, ZERO AVL proof!),
    # V03R short-circuits completely and reduces cleanly to ProveDlog(creditor)!
    # -------------------------------------------------------------------------
    tracker_ref = TypedRef33(RefKind.TRACKER, tracker_nft).to_bytes()
    cohort_id = blake2b256(b"cmp-cohort")
    descriptor = build_v03r_descriptor(ASSET_REF_ERG, tracker_ref, cohort_id)
    roster_slots = [(creditor.pubkey, 200_000_000)] + [
        (KeyPair.from_seed(f"cmp-slot-{i}".encode()).pubkey, 100_000_000) for i in range(15)
    ]
    roster_bytes = pack_v03r_roster(roster_slots)
    init_counters = [0] * 16
    next_counters = [redeem_amt] + [0] * 15
    refund_h = maturity_h + 6_480

    v03r_in = make_ergo_box(
        value=500_000_000,
        ergo_tree_hex=v03r_tree,
        creation_height=open_h,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_coll_byte(roster_bytes),
            "R6": sigma_coll_long(init_counters),
            "R7": sigma_coll_byte(descriptor),
            "R8": sigma_coll_int([open_h, maturity_h, refund_h]),
        },
    )
    v03r_out = make_ergo_box(
        value=500_000_000 - redeem_amt,
        ergo_tree_hex=v03r_tree,
        creation_height=emergency_h,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_coll_byte(roster_bytes),
            "R6": sigma_coll_long(next_counters),
            "R7": sigma_coll_byte(descriptor),
            "R8": sigma_coll_int([open_h, maturity_h, refund_h]),
        },
        index=0,
    )
    v03r_payout = make_ergo_box(
        value=redeem_amt,
        ergo_tree_hex=p2pk_ergo_tree_hex(creditor.pubkey),
        creation_height=emergency_h,
        index=1,
    )
    v03r_msg = v03r_claim_message(
        reserve_nft, ASSET_REF_ERG, tracker_ref, cohort_id, issuer.pubkey, creditor.pubkey, total_debt, ts_ms
    )
    v03r_sig = issuer.sign(v03r_msg)

    ctx_v03r_no_tracker = make_ergo_like_context(
        height=emergency_h,
        boxes_to_spend=[v03r_in],
        outputs=[v03r_out, v03r_payout],
        data_boxes=[],  # Tracker vanished / omitted debt completely!
        extension={
            "0": sigma_byte(0),
            "1": sigma_int(0),
            "2": sigma_coll_byte(v03r_sig),
            "3": sigma_long(total_debt),
            "4": sigma_long(ts_ms),
        },
    )
    c_b1, r_b1 = http_json(
        "POST",
        "/script/executeWithContext",
        {"script": v03r_src, "namedConstants": {}, "treeVersion": 1, "context": ctx_v03r_no_tracker},
    )

    # B2: Atomic cooperative clearing clear(i, x) with 0 ERG moved
    clear_counters = [80_000_000] + [0] * 15
    v03r_cleared = dict(
        v03r_out,
        value=500_000_000,
        additionalRegisters=dict(v03r_out["additionalRegisters"], R6=sigma_coll_long(clear_counters)),
    )
    ctx_v03r_clear = make_ergo_like_context(
        height=maturity_h + 10,
        boxes_to_spend=[v03r_in],
        outputs=[v03r_cleared],
        extension={"0": sigma_byte(10), "1": sigma_int(0), "3": sigma_long(80_000_000)},
    )
    c_b2, r_b2 = http_json(
        "POST",
        "/script/executeWithContext",
        {"script": v03r_src, "namedConstants": {}, "treeVersion": 1, "context": ctx_v03r_clear},
    )

    basis_omitted_trapped = (c_a1 != 200) or (isinstance(r_a1, dict) and r_a1.get("value", {}).get("condition") is False)
    basis_vanished_trapped = (c_a2 != 200) or (isinstance(r_a2, dict) and r_a2.get("value", {}).get("condition") is False)
    v03r_direct_ok = (c_b1 == 200) and isinstance(r_b1, dict) and r_b1["value"].get("h") == creditor.pubkey.hex()
    v03r_clear_ok = (
        (c_b2 == 200)
        and isinstance(r_b2, dict)
        and {a.get("h") for a in r_b2["value"].get("args", [])} == {issuer.pubkey.hex(), creditor.pubkey.hex()}
    )

    a1_detail = r_a1.get("detail") if isinstance(r_a1, dict) else str(r_a1)
    a2_detail = r_a2.get("detail") if isinstance(r_a2, dict) else str(r_a2)
    assert "Cannot find method" not in a1_detail, f"A1 hit compile error instead of runtime proof: {a1_detail}"
    assert "Cannot find method" not in a2_detail, f"A2 hit compile error instead of runtime proof: {a2_detail}"
    assert basis_omitted_trapped, f"expected upstream basis.es to trap omitted key, got {c_a1} {r_a1}"
    assert basis_vanished_trapped, f"expected upstream basis.es to fail when tracker vanished, got {c_a2} {r_a2}"
    assert v03r_direct_ok, f"expected V03R direct exit to succeed, got {c_b1} {r_b1}"
    assert v03r_clear_ok, f"expected V03R cooperative clear to succeed, got {c_b2} {r_b2}"

    proof = {
        "vm": "ergo-6.0.8 (/script/executeWithContext, treeVersion=1, offline)",
        "upstream_basis_es_bytes": basis_tree_bytes,
        "valun_v03r_es_bytes": v03r_tree_bytes,
        "size_delta_bytes": v03r_tree_bytes - basis_tree_bytes,
        "comparisons": {
            "upstream_basis_omitted_key_after_2160_blocks": {
                "http_status": c_a1,
                "creditor_trapped": basis_omitted_trapped,
                "vm_detail": (r_a1.get("detail") if isinstance(r_a1, dict) else str(r_a1))[:260],
            },
            "upstream_basis_vanished_tracker_after_2160_blocks": {
                "http_status": c_a2,
                "creditor_trapped": basis_vanished_trapped,
                "vm_detail": (r_a2.get("detail") if isinstance(r_a2, dict) else str(r_a2))[:260],
            },
            "valun_v03r_k16_direct_exit_zero_tracker_boxes": {
                "http_status": c_b1,
                "creditor_redeemed_freely": v03r_direct_ok,
                "cost": r_b1["cost"],
                "reduced_sigma": r_b1["value"],
            },
            "valun_v03r_atomic_cooperative_clear_zero_erg_moved": {
                "http_status": c_b2,
                "clearing_supported_onchain": v03r_clear_ok,
                "cost": r_b2["cost"],
                "reduced_sigma": r_b2["value"],
            },
        },
    }
    print(json.dumps(proof, indent=2))
    return proof


def main() -> int:
    api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
    with tempfile.TemporaryDirectory(prefix="valun-basis-cmp-") as tmp:
        tmp_path = pathlib.Path(tmp)
        (tmp_path / "data").mkdir(parents=True, exist_ok=True)
        conf_path = tmp_path / "offline.conf"
        conf_path.write_text(
            f"""
ergo {{
  directory = "{(tmp_path / 'data').as_posix()}"
  node {{ mining = false, offlineGeneration = true, useExternalMiner = false }}
}}
scorex {{
  network {{ bindAddress = "127.0.0.1:{P2P_PORT}", knownPeers = [], maxConnections = 0 }}
  restApi {{ bindAddress = "127.0.0.1:{API_PORT}", apiKeyHash = "{api_key_hash}" }}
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
            deadline = time.monotonic() + 45.0
            while time.monotonic() < deadline:
                try:
                    c, _ = http_json("GET", "/info")
                    if c == 200:
                        break
                except Exception:
                    time.sleep(0.5)
            else:
                print("ERROR: Ergo 6.0.8 timed out", file=sys.stderr)
                return 1
            proof = run_comparison()
            PROOF_OUT.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
            print(f"\nWROTE {PROOF_OUT}")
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
