"""Theorem 5: SMT-to-Real-VM Counterexample Loop against unmodified `ergo-6.0.8.jar`.

Consumes the concrete SAT counterexample witnesses emitted by Theorems 1-4, synthesizes
exact Ergo 6.0.8 boxes and execution contexts, executes every single real-semantics
counterexample via `/script/executeWithContext` on an isolated offline loopback-only
`ergo-6.0.8.jar` instance (`maxConnections = 0`), and classifies each witness as:

  - CONFIRMED 0-DAY (REAL L1 EXPLOIT)
  - CONFIRMED SECONDARY L1 FINDING
  - CONFIRMED DUST-LOCK STATE
  - CONFIRMED OVERFLOW TRAP (VM REJECTS)
  - CONFIRMED ARITHMETIC TRAP (POW-GUARDED)
  - CONFIRMED BEHAVIORAL / ORIGINATION BOUNDARY
  - MODELING ARTIFACT (VM DISAGREED)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.error
import urllib.request

_THIS_DIR = pathlib.Path(__file__).resolve().parent
_PARENT_DIR = _THIS_DIR.parent


def locate_repo_root() -> pathlib.Path:
    """Locate valun-core root whether running from C:\\tmp\\valun-formal-z3\\formal_z3 or valun-core\\formal."""
    for cand in (_PARENT_DIR.parent, _PARENT_DIR, _PARENT_DIR / "valun-core"):
        if (cand / "contracts" / "COMPILED_MANIFEST.json").exists() and (cand / "valun_core").is_dir():
            return cand
    raise FileNotFoundError("Could not locate valun-core root containing contracts/COMPILED_MANIFEST.json")


REPO_ROOT = locate_repo_root()
if str(_PARENT_DIR) not in sys.path:
    sys.path.insert(0, str(_PARENT_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from contracts._vm_proof_helpers import (
    assert_sigma_prop_exact,
    build_l1_range24_bit_commitments,
    collect_dlogs,
    count_cor_nodes,
    dsha256,
)
from formal.z3.common import CheckResult, TheoremReport
from valun_core.avl import SCOREX_EMPTY_DIGEST_HEX
from valun_core.btc_spv import BtcSpvError, ScorexBatchAVLProver, parse_btc_header
from valun_core.cbor import RefKind, TypedRef33, blake2b256
from valun_core.ergo_tx import (
    ASSET_REF_ERG,
    ERGO_MINER_FEE_TREE_HEX,
    build_v03r_descriptor,
    make_ergo_box,
    make_ergo_like_context,
    p2pk_ergo_tree_hex,
    pack_v03r_roster,
    sigma_avl_tree,
    sigma_big_int,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    sigma_long,
    v03r_claim_message,
)
from valun_core.schnorr import G, KeyPair, N, _point_add, _point_mul, decode_point, encode_point
from valun_core.treasury import OWNER_TREASURY_ERGO_TREE_HEX, OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import H_POINT, _rand_scalar, pedersen_commit

CONTRACTS_DIR = REPO_ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
RETARGET_FIXTURE_PATH = CONTRACTS_DIR / "btc_mainnet_977760_retarget_fixture.json"
DEFAULT_ERGO_JAR = pathlib.Path(os.environ.get("VALUN_ERGO_JAR", r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar"))
API_PORT = int(os.environ.get("VALUN_Z3_ERGO_API_PORT", "19295"))
P2P_PORT = int(os.environ.get("VALUN_Z3_ERGO_P2P_PORT", "19296"))
API_KEY = "valun-z3-vm-loop"


@dataclass
class VmCaseOutcome:
    check_id: str
    contract: str
    classification: str
    confirmed: bool
    http_status: int
    vm_summary: str
    z3_model: dict[str, Any]
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class OfflineErgo6VM:
    """Loopback-only offline Ergo 6.0.8 node for `/script/executeWithContext`."""

    def __init__(self, jar_path: pathlib.Path = DEFAULT_ERGO_JAR) -> None:
        self.jar_path = jar_path
        self.jar_sha256 = hashlib.sha256(jar_path.read_bytes()).hexdigest()
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[bytes] | None = None

    def http_json(self, method: str, path: str, payload: dict | None = None, timeout: float = 25.0) -> tuple[int, Any]:
        url = f"http://127.0.0.1:{API_PORT}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url, data=data, method=method, headers={"api_key": API_KEY, "Content-Type": "application/json"}
        )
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

    def execute(self, script_src: str, ctx: dict, *, tree_version: int = 1) -> tuple[int, Any]:
        return self.http_json(
            "POST",
            "/script/executeWithContext",
            {"script": script_src, "namedConstants": {}, "treeVersion": tree_version, "context": ctx},
        )

    def __enter__(self) -> "OfflineErgo6VM":
        if not self.jar_path.exists():
            raise FileNotFoundError(f"Ergo jar not found at {self.jar_path}")
        self._tmpdir = tempfile.TemporaryDirectory(prefix="valun-z3-ergo6-")
        tp = pathlib.Path(self._tmpdir.name)
        (tp / "data").mkdir(parents=True, exist_ok=True)
        api_key_hash = hashlib.blake2b(API_KEY.encode("utf-8"), digest_size=32).hexdigest()
        conf = tp / "offline.conf"
        conf.write_text(
            f"""
ergo {{
  directory = "{(tp / 'data').as_posix()}"
  node {{ mining = false, offlineGeneration = true, useExternalMiner = false }}
}}
scorex {{
  network {{ bindAddress = "127.0.0.1:{P2P_PORT}", knownPeers = [], upnpEnabled = false, maxConnections = 0 }}
  restApi {{ bindAddress = "127.0.0.1:{API_PORT}", apiKeyHash = "{api_key_hash}" }}
}}
""".strip(),
            encoding="utf-8",
        )
        self._proc = subprocess.Popen(
            ["java", "-Xmx1G", "-jar", str(self.jar_path), "--mainnet", "-c", str(conf)],
            cwd=str(tp),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            st, info = self.http_json("GET", "/info", timeout=3.0)
            if st == 200 and isinstance(info, dict) and info.get("appVersion") == "6.0.8":
                return self
            time.sleep(0.4)
        self.__exit__(None, None, None)
        raise RuntimeError("ergo-6.0.8.jar did not boot within 45s")

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
            self._proc = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None


def _err_detail(resp: Any) -> str:
    if isinstance(resp, dict):
        return str(resp.get("detail") or resp.get("reason") or resp)
    return str(resp)


def _summarize_resp(st: int, resp: Any) -> str:
    if st == 200 and isinstance(resp, dict) and "value" in resp:
        v = resp["value"]
        cost = resp.get("cost")
        if "condition" in v:
            return f"200 TrivialProp({v['condition']}) cost={cost}"
        dlogs = len(collect_dlogs(v))
        cors = count_cor_nodes(v)
        return f"200 SigmaProp(op={v.get('op')}, dlogs={dlogs}, cors={cors}) cost={cost}"
    return f"HTTP_{st}: {_err_detail(resp)[:140]}"


def _neg_point(pt_bytes: bytes) -> bytes:
    p = decode_point(pt_bytes)
    assert p is not None
    # secp256k1 field prime P
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    return encode_point((p[0], (P - p[1]) % P))


def _mul_pts(a_bytes: bytes, b_bytes: bytes) -> bytes:
    pt = _point_add(decode_point(a_bytes), decode_point(b_bytes))
    if pt is None:
        return b"\x00" * 33
    return encode_point(pt)


def _pedersen_any(value: int, blind: int) -> bytes:
    """Pedersen commitment v*H + r*G for arbitrary scalar v (including v >= 2^64)."""
    v_mod = value % N
    r_mod = blind % N
    p_r = _point_mul(r_mod, G) if r_mod != 0 else None
    p_v = _point_mul(v_mod, H_POINT) if v_mod != 0 else None
    if p_v is None and p_r is None:
        return b"\x00" * 33
    if p_v is None:
        return encode_point(p_r)
    if p_r is None:
        return encode_point(p_v)
    pt = _point_add(p_v, p_r)
    return b"\x00" * 33 if pt is None else encode_point(pt)


def _build_range64_bits(value: int, blind: int) -> list[bytes]:
    """Build 64 MSB-first Pedersen bit commitments for value in [0, 2^64 - 1], unit = 1."""
    assert 0 <= value < (1 << 64)
    bit_r = [((i + 1) * 7919 + 13) % N for i in range(63)]
    weighted = sum((ri << i) for i, ri in enumerate(bit_r)) % N
    inv_top = pow(1 << 63, N - 2, N)
    r63 = ((blind - weighted) * inv_top) % N
    if r63 == 0:
        bit_r[0] = (bit_r[0] + 1) % N
        weighted = sum((ri << i) for i, ri in enumerate(bit_r)) % N
        r63 = ((blind - weighted) * inv_top) % N
    bit_r.append(r63)

    lsb = []
    for i in range(64):
        bi = (value >> i) & 1
        pt = _point_mul(bit_r[i], G)
        if bi == 1:
            pt = _point_add(pt, H_POINT)
        assert pt is not None
        lsb.append(encode_point(pt))
    msb = list(reversed(lsb))
    # Self-verify Horner reconstruction
    acc = decode_point(msb[0])
    for cb in msb[1:]:
        acc = _point_add(_point_add(acc, acc), decode_point(cb))
    expected = _pedersen_any(value, blind)
    assert acc is not None and encode_point(acc) == expected
    return msb


def _load_contracts() -> tuple[dict[str, str], dict[str, str]]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))["contracts"]
    srcs: dict[str, str] = {}
    trees: dict[str, str] = {}
    for name in (
        "v03r_anti_omission_reserve.es",
        "v14_bitcoin_header_relay.es",
        "v14_btc_settled_real_bill.es",
        "v14b_relay_tip_bounty.es",
        "v15_zk_solvency_vault.es",
        "v15_zk_dark_pool_bill.es",
        "v16_dark_pool_clearing_bank.es",
        "v17_btc_spv_batch_dark_bank.es",
        "v17_batchable_dark_pool_bill.es",
        "v18_zk_cycle_netting.es",
    ):
        srcs[name] = (CONTRACTS_DIR / name).read_text(encoding="utf-8")
        trees[name] = manifest[name]["ergo_tree_hex"]
    return srcs, trees


def _run_t1_vm_cases(
    vm: OfflineErgo6VM,
    checks: dict[str, CheckResult],
    srcs: dict[str, str],
    trees: dict[str, str],
) -> list[VmCaseOutcome]:
    outcomes: list[VmCaseOutcome] = []
    cold = KeyPair.from_seed(b"z3-t1-cold")
    hot = KeyPair.from_seed(b"z3-t1-hot")
    treasury = KeyPair.from_seed(b"z3-t1-treasury")
    bearer = KeyPair.from_seed(b"z3-t1-bearer")
    ring = [KeyPair.from_seed(f"z3-t1-ring-{i}".encode()).pubkey for i in range(4)]
    nft = "11" * 32
    auth = "22" * 32
    v15_bill_hash = blake2b256(bytes.fromhex(trees["v15_zk_dark_pool_bill.es"]))
    v17_bill_hash = blake2b256(bytes.fromhex(trees["v17_batchable_dark_pool_bill.es"]))
    v14_bill_hash = blake2b256(bytes.fromhex(trees["v14_btc_settled_real_bill.es"]))
    canon_relay = b"\x33" * 32

    # --- T1.2.v15.a0.reserve & T1.2.v15.a0.range ---
    for cid, kind_label in (
        ("T1.2.v15.a0.reserve", "CONFIRMED SECONDARY L1 FINDING"),
        ("T1.2.v15.a0.range", "CONFIRMED SECONDARY L1 FINDING"),
    ):
        m = checks[cid].model or {}
        self_val = int(m.get("SELF", 10_000_000))
        out_val = int(m.get("selfOut", 10_000_000))
        min_floor = int(m.get("minFloor", 2_000_000))
        bill_face = int(m.get("newBillValue", 1_000_000))
        r_liab, r_bill, r_delta = 101, 202, 303
        c_liab = _pedersen_any(0, r_liab)
        c_bill = _pedersen_any(bill_face, r_bill)
        delta_pt = _pedersen_any(0, r_delta)
        c_out = _mul_pts(_mul_pts(c_liab, c_bill), delta_pt)
        v_in = make_ergo_box(
            value=self_val,
            ergo_tree_hex=trees["v15_zk_solvency_vault.es"],
            creation_height=1000,
            assets=[{"tokenId": nft, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(cold.pubkey + hot.pubkey),
                "R5": sigma_coll_long([min_floor, 100, 0]),
                "R6": sigma_group_element(c_liab),
                "R7": sigma_coll_byte(v15_bill_hash),
            },
            tx_id_hex="a1" * 32,
        )
        v_out = make_ergo_box(
            value=out_val,
            ergo_tree_hex=trees["v15_zk_solvency_vault.es"],
            creation_height=1005,
            assets=[{"tokenId": nft, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(cold.pubkey + hot.pubkey),
                "R5": sigma_coll_long([min_floor, 100, 1]),
                "R6": sigma_group_element(c_out),
                "R7": sigma_coll_byte(v15_bill_hash),
            },
            tx_id_hex="a2" * 32,
            index=0,
        )
        b_out = make_ergo_box(
            value=1_000_000,
            ergo_tree_hex=trees["v15_zk_dark_pool_bill.es"],
            creation_height=1005,
            assets=[],
            registers={
                "R4": sigma_coll_byte(hot.pubkey),
                "R5": sigma_group_element(bearer.pubkey),
                "R6": sigma_group_element(c_bill),
                "R7": sigma_coll_group_element(ring),
                "R8": sigma_coll_byte(struct.pack(">q", 5000) + b"\x44" * 24),
                "R9": sigma_coll_byte(bytes(72)),
            },
            tx_id_hex="a2" * 32,
            index=1,
        )
        ctx = make_ergo_like_context(
            height=1005,
            boxes_to_spend=[v_in],
            outputs=[v_out, b_out],
            extension={"0": sigma_byte(0), "1": sigma_group_element(delta_pt)},
        )
        st, resp = vm.execute(srcs["v15_zk_solvency_vault.es"], ctx, tree_version=1)
        ok = st == 200 and assert_sigma_prop_exact(
            resp["value"], required_dlogs={delta_pt.hex(), hot.pubkey.hex()}
        )
        outcomes.append(
            VmCaseOutcome(
                check_id=cid,
                contract="v15_zk_solvency_vault.es",
                classification=kind_label if ok else "MODELING ARTIFACT",
                confirmed=ok,
                http_status=st,
                vm_summary=_summarize_resp(st, resp),
                z3_model=m,
                detail="Legacy V15 Action 0 accepted without selfOut>=SELF or 24-bit range proof" if ok else _err_detail(resp),
            )
        )

    # --- RC2 Closure Regression: V16/V17 Action 0 maturity bounds now REJECT zero/late/immediate! ---
    for ver in (16, 17):
        bank_name = "v16_dark_pool_clearing_bank.es" if ver == 16 else "v17_btc_spv_batch_dark_bank.es"
        bill_name = "v15_zk_dark_pool_bill.es" if ver == 16 else "v17_batchable_dark_pool_bill.es"
        bill_hash = v15_bill_hash if ver == 16 else v17_bill_hash
        pins = bill_hash if ver == 16 else (v17_bill_hash + v14_bill_hash + canon_relay)
        for mode, mat in (("zero", 0), ("late", 2_147_481_488), ("immediate", 97_840)):
            cid = f"T1.2.v{ver}.a0.{mode}"
            h_issue = 100_000
            face = 1_000_000
            r_liab, r_bill, r_delta = 17, 29, 43
            c_liab = _pedersen_any(0, r_liab)
            c_bill = _pedersen_any(face, r_bill)
            delta_pt = _pedersen_any(0, r_delta)
            c_out = _mul_pts(_mul_pts(c_liab, c_bill), delta_pt)
            bits24 = build_l1_range24_bit_commitments(face, r_bill)

            meta_in = [2_000_000, 1_000_000, 100, 0, 0, 0] if ver == 16 else [2_000_000, 1_000_000, 100, 0, 0, 0, 0]
            meta_out = list(meta_in)
            meta_out[3] = 1
            v_in = make_ergo_box(
                value=10_000_000,
                ergo_tree_hex=trees[bank_name],
                creation_height=h_issue - 10,
                assets=[{"tokenId": nft, "amount": 1}, {"tokenId": auth, "amount": 2}],
                registers={
                    "R4": sigma_coll_byte(cold.pubkey + hot.pubkey + treasury.pubkey),
                    "R5": sigma_coll_long(meta_in),
                    "R6": sigma_group_element(c_liab),
                    "R7": sigma_coll_byte(pins),
                    "R8": sigma_coll_byte(b"\x55" * 32),
                },
                tx_id_hex=f"{ver:02x}" + "10" * 31,
            )
            v_out = make_ergo_box(
                value=10_000_000,
                ergo_tree_hex=trees[bank_name],
                creation_height=h_issue,
                assets=[{"tokenId": nft, "amount": 1}, {"tokenId": auth, "amount": 1}],
                registers={
                    "R4": sigma_coll_byte(cold.pubkey + hot.pubkey + treasury.pubkey),
                    "R5": sigma_coll_long(meta_out),
                    "R6": sigma_group_element(c_out),
                    "R7": sigma_coll_byte(pins),
                    "R8": sigma_coll_byte(b"\x55" * 32),
                },
                tx_id_hex=f"{ver:02x}" + "20" * 31,
                index=0,
            )
            b_out = make_ergo_box(
                value=2_000_000,
                ergo_tree_hex=trees[bill_name],
                creation_height=h_issue,
                assets=[{"tokenId": auth, "amount": 1}],
                registers={
                    "R4": sigma_coll_byte(hot.pubkey),
                    "R5": sigma_group_element(bearer.pubkey),
                    "R6": sigma_group_element(c_bill),
                    "R7": sigma_coll_group_element(ring),
                    "R8": sigma_coll_byte(struct.pack(">q", mat) + b"\x66" * 24),
                    "R9": sigma_coll_byte(bytes(72)),
                },
                tx_id_hex=f"{ver:02x}" + "20" * 31,
                index=1,
            )
            ctx_a0 = make_ergo_like_context(
                height=h_issue,
                boxes_to_spend=[v_in],
                outputs=[v_out, b_out],
                extension={
                    "0": sigma_byte(0),
                    "1": sigma_group_element(delta_pt),
                    "3": sigma_coll_group_element(bits24),
                },
            )
            st0, r0 = vm.execute(srcs[bank_name], ctx_a0, tree_version=1)
            closed_ok = st0 == 200 and assert_sigma_prop_exact(r0["value"], expect_trivial=False)
            outcomes.append(
                VmCaseOutcome(
                    check_id=cid + ".rc2_closed",
                    contract=bank_name,
                    classification="CONFIRMED RC2 CLOSURE (NOW REJECTED)" if closed_ok else "MODELING ARTIFACT",
                    confirmed=closed_ok,
                    http_status=st0,
                    vm_summary=_summarize_resp(st0, r0),
                    z3_model={"HEIGHT": h_issue, "maturity": mat},
                    detail=f"RC2 V{ver} Action 0 now rejects maturity={mat} at HEIGHT={h_issue}",
                )
            )

    # --- RC2 Action 8 VM Sanity: ownerColdPk rotation succeeds with activeBills > 0 & rejects reserve drop ---
    new_hot = KeyPair.from_seed(b"z3-t1-new-hot")
    for ver in (15, 16, 17):
        bank_name = {15: "v15_zk_solvency_vault.es", 16: "v16_dark_pool_clearing_bank.es", 17: "v17_btc_spv_batch_dark_bank.es"}[ver]
        pins = v15_bill_hash if ver in (15, 16) else (v17_bill_hash + v14_bill_hash + canon_relay)
        k_in = (cold.pubkey + hot.pubkey) if ver == 15 else (cold.pubkey + hot.pubkey + treasury.pubkey)
        k_out = (cold.pubkey + new_hot.pubkey) if ver == 15 else (cold.pubkey + new_hot.pubkey + treasury.pubkey)
        r5 = [2_000_000, 100, 3, 0] if ver == 15 else ([2_000_000, 1_000_000, 100, 3, 0, 0] if ver == 16 else [2_000_000, 1_000_000, 100, 3, 0, 0, 0])
        c_pt = _pedersen_any(1_000_000, 33)
        regs_in = {"R4": sigma_coll_byte(k_in), "R5": sigma_coll_long(r5), "R6": sigma_group_element(c_pt), "R7": sigma_coll_byte(pins)}
        regs_out = {"R4": sigma_coll_byte(k_out), "R5": sigma_coll_long(r5), "R6": sigma_group_element(c_pt), "R7": sigma_coll_byte(pins)}
        if ver != 15:
            regs_in["R8"] = regs_out["R8"] = sigma_coll_byte(b"\x55" * 32)
        b_in = make_ergo_box(value=10_000_000, ergo_tree_hex=trees[bank_name], creation_height=100, assets=[{"tokenId": nft, "amount": 1}, {"tokenId": auth, "amount": 5}], registers=regs_in, tx_id_hex=f"8{ver % 10}" * 32)
        b_ok = make_ergo_box(value=10_000_000, ergo_tree_hex=trees[bank_name], creation_height=105, assets=[{"tokenId": nft, "amount": 1}, {"tokenId": auth, "amount": 5}], registers=regs_out, tx_id_hex=f"9{ver % 10}" * 32)
        b_drop = make_ergo_box(value=9_999_999, ergo_tree_hex=trees[bank_name], creation_height=105, assets=[{"tokenId": nft, "amount": 1}, {"tokenId": auth, "amount": 5}], registers=regs_out, tx_id_hex=f"9{ver % 10}" * 32)
        st_ok, r_ok = vm.execute(srcs[bank_name], make_ergo_like_context(height=105, boxes_to_spend=[b_in], outputs=[b_ok], extension={"0": sigma_byte(8)}), tree_version=1)
        st_dr, r_dr = vm.execute(srcs[bank_name], make_ergo_like_context(height=105, boxes_to_spend=[b_in], outputs=[b_drop], extension={"0": sigma_byte(8)}), tree_version=1)
        a8_ok = (
            st_ok == 200 and assert_sigma_prop_exact(r_ok["value"], exact_single_dlog=cold.pubkey.hex())
            and st_dr == 200 and assert_sigma_prop_exact(r_dr["value"], expect_trivial=False)
        )
        outcomes.append(
            VmCaseOutcome(
                f"T1.5.v{ver}.a8.vm_check",
                bank_name,
                "CONFIRMED RC2 ACTION 8 CLEAN" if a8_ok else "MODELING ARTIFACT",
                a8_ok,
                st_ok,
                f"rot={_summarize_resp(st_ok, r_ok)} | drop={_summarize_resp(st_dr, r_dr)}",
                {"activeBills": 3},
                f"V{ver} Action 8 reduces solely to ProveDlog(ownerColdPk) with activeBills=3 and rejects 1-nanoERG reserve drop",
            )
        )

    # --- T1.3.v03r.trap ---
    m_v03r = checks["T1.3.v03r.trap"].model or {}
    issuer = KeyPair.from_seed(b"z3-v03r-issuer")
    cred = KeyPair.from_seed(b"z3-v03r-cred")
    tracker_nft = blake2b256(b"z3-v03r-tracker")
    reserve_nft = blake2b256(b"z3-v03r-reserve")
    tracker_ref = TypedRef33(RefKind.TRACKER, tracker_nft).to_bytes()
    cohort_id = blake2b256(b"z3-v03r-cohort")
    desc_bytes = build_v03r_descriptor(ASSET_REF_ERG, tracker_ref, cohort_id)
    roster_bytes = pack_v03r_roster([(cred.pubkey, 200_000_000)])
    v03r_mat = int(m_v03r["maturityHeight"])
    v03r_ref = int(m_v03r["refundHeight"])
    v03r_h = int(m_v03r["HEIGHT"])
    v03r_sig = issuer.sign(
        v03r_claim_message(reserve_nft, ASSET_REF_ERG, tracker_ref, cohort_id, issuer.pubkey, cred.pubkey, 50_000_000, 1000)
    )
    v03r_in = make_ergo_box(
        value=100_000_000,
        ergo_tree_hex=trees["v03r_anti_omission_reserve.es"],
        creation_height=1000,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_coll_byte(roster_bytes),
            "R6": sigma_coll_long([0]),
            "R7": sigma_coll_byte(desc_bytes),
            "R8": sigma_coll_int([1000, v03r_mat, v03r_ref]),
        },
        tx_id_hex="b1" * 32,
    )
    v03r_out = make_ergo_box(
        value=50_000_000,
        ergo_tree_hex=trees["v03r_anti_omission_reserve.es"],
        creation_height=v03r_h,
        assets=[{"tokenId": reserve_nft.hex(), "amount": 1}],
        registers={
            "R4": sigma_group_element(issuer.pubkey),
            "R5": sigma_coll_byte(roster_bytes),
            "R6": sigma_coll_long([50_000_000]),
            "R7": sigma_coll_byte(desc_bytes),
            "R8": sigma_coll_int([1000, v03r_mat, v03r_ref]),
        },
        tx_id_hex="b2" * 32,
        index=0,
    )
    v03r_pay = make_ergo_box(
        value=50_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(cred.pubkey),
        creation_height=v03r_h,
        tx_id_hex="b2" * 32,
        index=1,
    )
    ctx_v03r = make_ergo_like_context(
        height=v03r_h,
        boxes_to_spend=[v03r_in],
        outputs=[v03r_out, v03r_pay],
        extension={
            "0": sigma_byte(0),
            "1": sigma_int(0),
            "2": sigma_coll_byte(v03r_sig),
            "3": sigma_long(50_000_000),
            "4": sigma_long(1000),
        },
    )
    st_v03r, r_v03r = vm.execute(srcs["v03r_anti_omission_reserve.es"], ctx_v03r, tree_version=1)
    ok_v03r = st_v03r == 400 and "integer overflow" in _err_detail(r_v03r).lower()
    outcomes.append(
        VmCaseOutcome(
            check_id="T1.3.v03r.trap",
            contract="v03r_anti_omission_reserve.es",
            classification="CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok_v03r else "MODELING ARTIFACT",
            confirmed=ok_v03r,
            http_status=st_v03r,
            vm_summary=_summarize_resp(st_v03r, r_v03r),
            z3_model=m_v03r,
            detail="Ergo 6.0.8 throws integer overflow at line 118 (blocks wrap-around drain; traps tracked claims)",
        )
    )

    # --- T1.4 Overflow Traps & Fee Ratio Precision ---
    def _v16_vault(val: int, r5: list[int], c_pt: bytes, auth_amt: int = 10, tx: str = "c1" * 32, idx: int = 0) -> dict:
        return make_ergo_box(
            value=val,
            ergo_tree_hex=trees["v16_dark_pool_clearing_bank.es"],
            creation_height=50,
            assets=[{"tokenId": nft, "amount": 1}, {"tokenId": auth, "amount": auth_amt}],
            registers={
                "R4": sigma_coll_byte(cold.pubkey + hot.pubkey + treasury.pubkey),
                "R5": sigma_coll_long(r5),
                "R6": sigma_group_element(c_pt),
                "R7": sigma_coll_byte(v15_bill_hash),
                "R8": sigma_coll_byte(b"\x77" * 32),
            },
            tx_id_hex=tx,
            index=idx,
        )

    def _v17_vault(val: int, r5: list[int], c_pt: bytes, auth_amt: int = 10, tx: str = "d1" * 32, idx: int = 0) -> dict:
        return make_ergo_box(
            value=val,
            ergo_tree_hex=trees["v17_btc_spv_batch_dark_bank.es"],
            creation_height=50,
            assets=[{"tokenId": nft, "amount": 1}, {"tokenId": auth, "amount": auth_amt}],
            registers={
                "R4": sigma_coll_byte(cold.pubkey + hot.pubkey + treasury.pubkey),
                "R5": sigma_coll_long(r5),
                "R6": sigma_group_element(c_pt),
                "R7": sigma_coll_byte(v17_bill_hash + v14_bill_hash + canon_relay),
                "R8": sigma_coll_byte(b"\x77" * 32),
            },
            tx_id_hex=tx,
            index=idx,
        )

    # T1.4.a1.trap
    m_a1 = checks["T1.4.a1.trap"].model or {}
    r_pt = _pedersen_any(0, 77)
    c_a1 = _pedersen_any(int(m_a1["var2Long"]), 77)
    r5_a1 = [int(m_a1["minFloor"]), 0, 100, 0, 0, 0]
    vin = _v16_vault(int(m_a1["SELF"]), r5_a1, c_a1)
    vout = _v16_vault(int(m_a1["selfOut"]), r5_a1, c_a1, tx="c2" * 32)
    ctx_a1 = make_ergo_like_context(
        height=100,
        boxes_to_spend=[vin],
        outputs=[vout],
        extension={"0": sigma_byte(1), "1": sigma_group_element(r_pt), "2": sigma_long(int(m_a1["var2Long"]))},
    )
    st, resp = vm.execute(srcs["v16_dark_pool_clearing_bank.es"], ctx_a1, tree_version=1)
    ok = st == 400 and "long overflow" in _err_detail(resp).lower()
    outcomes.append(
        VmCaseOutcome(
            "T1.4.a1.trap",
            "v16_dark_pool_clearing_bank.es",
            "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok else "MODELING ARTIFACT",
            ok,
            st,
            _summarize_resp(st, resp),
            m_a1,
            "Action 1 var2Long + minFloor throws long overflow in Ergo 6.0.8",
        )
    )

    # T1.4.a4.{subtotal,sum,time}.trap & T1.4.a4.fee.percent.checked
    for cid in ("T1.4.a4.subtotal.trap", "T1.4.a4.sum.trap", "T1.4.a4.time.trap", "T1.4.a4.fee.percent.checked"):
        m = checks[cid].model or {}
        is_trap = cid.endswith(".trap")
        min_f = int(m.get("minFloor", 2_000_000))
        buf = int(m.get("sweepBuffer", 1_000_000))
        liab = int(m.get("var2Long", 0))
        h = int(m.get("HEIGHT", 100))
        last_h = int(m.get("lastSweepHeight", 0))
        out1_v = int(m.get("out1", 50_000_000))
        out2_v = int(m.get("out2", 1_000_000))
        self_v = int(m.get("SELF", out1_v + out2_v + 4_000_000))
        sout_v = int(m.get("selfOut", 4_000_000))
        r_p = _pedersen_any(0, 88)
        c_p = _pedersen_any(liab, 88)
        vin = _v16_vault(self_v, [min_f, buf, 100, 0, 0, last_h], c_p)
        vout = _v16_vault(sout_v, [min_f, buf, 100, 0, 0, h], c_p, tx="c3" * 32, idx=0)
        t_out = make_ergo_box(value=out1_v, ergo_tree_hex=p2pk_ergo_tree_hex(treasury.pubkey), creation_height=h, tx_id_hex="c3" * 32, index=1)
        f_out = make_ergo_box(value=out2_v, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=h, tx_id_hex="c3" * 32, index=2)
        ctx_a4 = make_ergo_like_context(
            height=h,
            boxes_to_spend=[vin],
            outputs=[vout, t_out, f_out],
            extension={"0": sigma_byte(4), "1": sigma_group_element(r_p), "2": sigma_long(liab)},
        )
        st, resp = vm.execute(srcs["v16_dark_pool_clearing_bank.es"], ctx_a4, tree_version=1)
        if is_trap:
            ok = st == 400 and "long overflow" in _err_detail(resp).lower()
            cls = "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok else "MODELING ARTIFACT"
            det = "Action 4 arithmetic throws long overflow in Ergo 6.0.8 (blocks counterfactual wrap)"
        else:
            ok = st == 200 and assert_sigma_prop_exact(resp["value"], required_dlogs={r_p.hex(), hot.pubkey.hex()})
            cls = "CONFIRMED BEHAVIORAL / ORIGINATION BOUNDARY" if ok else "MODELING ARTIFACT"
            det = "out1=50M, out2=1M accepted: exact fee share is 1/51 (1.960784%); comment <=1.96% is 2dp rounding"
        outcomes.append(VmCaseOutcome(cid, "v16_dark_pool_clearing_bank.es", cls, ok, st, _summarize_resp(st, resp), m, det))

    # T1.4.v16.a6.trap, T1.4.v17.a6.trap, T1.4.v17.a0.trap
    for cid, ver, act in (
        ("T1.4.v16.a6.trap", 16, 6),
        ("T1.4.v17.a6.trap", 17, 6),
        ("T1.4.v17.a0.trap", 17, 0),
    ):
        m = checks[cid].model or {}
        bank_name = "v16_dark_pool_clearing_bank.es" if ver == 16 else "v17_btc_spv_batch_dark_bank.es"
        bill_name = "v15_zk_dark_pool_bill.es" if ver == 16 else "v17_batchable_dark_pool_bill.es"
        act_cnt = int(m["activeBills"])
        max_b = int(m["maxBills"])
        auth_in = int(m["authSupplyIn"])
        k = int(m["k"])
        r_b0, r_b1, r_d = 11, 13, 19
        bits0 = build_l1_range24_bit_commitments(1_000_000, r_b0)
        bits1 = build_l1_range24_bit_commitments(1_000_000, r_b1)
        c0 = _pedersen_any(1_000_000, r_b0)
        c1 = _pedersen_any(1_000_000, r_b1)
        dpt = _pedersen_any(0, r_d)
        if act == 6:
            c_in = _mul_pts(_mul_pts(c0, c1), dpt)
            c_liab = c_in
            c_liab_out = _mul_pts(c_liab, _neg_point(dpt))
            r5_in = [2_000_000, 1_000_000, max_b, act_cnt, 0, 0] if ver == 16 else [2_000_000, 1_000_000, max_b, act_cnt, 0, 0, 0]
            r5_out = list(r5_in)
            vin = _v16_vault(10_000_000, r5_in, c_liab, auth_amt=auth_in) if ver == 16 else _v17_vault(10_000_000, r5_in, c_liab, auth_amt=auth_in)
            vout = _v16_vault(10_000_000, r5_out, c_liab_out, auth_amt=auth_in - 1, tx="e2" * 32) if ver == 16 else _v17_vault(10_000_000, r5_out, c_liab_out, auth_amt=auth_in - 1, tx="e2" * 32)
            def _mk_bill(c_pt: bytes, tx: str, idx: int) -> dict:
                return make_ergo_box(
                    value=2_000_000, ergo_tree_hex=trees[bill_name], creation_height=100,
                    assets=[{"tokenId": auth, "amount": 1}],
                    registers={"R4": sigma_coll_byte(hot.pubkey), "R5": sigma_group_element(bearer.pubkey), "R6": sigma_group_element(c_pt), "R7": sigma_coll_group_element(ring), "R8": sigma_coll_byte(struct.pack(">q", 5000) + b"\x11" * 24), "R9": sigma_coll_byte(bytes(72))},
                    tx_id_hex=tx, index=idx,
                )
            b_in = _mk_bill(c_in, "e1" * 32, 1)
            ch0 = _mk_bill(c0, "e2" * 32, 1)
            ch1 = _mk_bill(c1, "e2" * 32, 2)
            ctx = make_ergo_like_context(
                height=100, boxes_to_spend=[vin, b_in], outputs=[vout, ch0, ch1],
                extension={"0": sigma_byte(6), "1": sigma_group_element(dpt), "4": sigma_coll_group_element(bits0 + bits1)},
            )
        else:
            c_liab = _pedersen_any(0, 5)
            r5_in = [2_000_000, 1_000_000, max_b, act_cnt, 0, 0, 0]
            all_bits: list[bytes] = []
            bill_outs: list[dict] = []
            acc_c = c_liab
            for idx in range(k):
                rb = 100 + idx
                bs = build_l1_range24_bit_commitments(1_000_000, rb)
                all_bits.extend(bs)
                cb = _pedersen_any(1_000_000, rb)
                acc_c = _mul_pts(acc_c, cb)
                bill_outs.append(
                    make_ergo_box(
                        value=1_000_000, ergo_tree_hex=trees[bill_name], creation_height=100,
                        assets=[{"tokenId": auth, "amount": 1}],
                        registers={"R4": sigma_coll_byte(hot.pubkey), "R5": sigma_group_element(bearer.pubkey), "R6": sigma_group_element(cb), "R7": sigma_coll_group_element(ring), "R8": sigma_coll_byte(struct.pack(">q", 5000) + b"\x11" * 24), "R9": sigma_coll_byte(bytes(72))},
                        tx_id_hex="f2" * 32, index=idx + 1,
                    )
                )
            c_out = _mul_pts(acc_c, dpt)
            vin = _v17_vault(10_000_000, r5_in, c_liab, auth_amt=auth_in)
            vout = _v17_vault(10_000_000, r5_in, c_out, auth_amt=auth_in - k, tx="f2" * 32)
            ctx = make_ergo_like_context(
                height=100, boxes_to_spend=[vin], outputs=[vout, *bill_outs],
                extension={"0": sigma_byte(0), "1": sigma_group_element(dpt), "3": sigma_coll_group_element(all_bits)},
            )
        st, resp = vm.execute(srcs[bank_name], ctx, tree_version=1)
        ok = st == 400 and "long overflow" in _err_detail(resp).lower()
        outcomes.append(
            VmCaseOutcome(
                cid,
                bank_name,
                "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok else "MODELING ARTIFACT",
                ok,
                st,
                _summarize_resp(st, resp),
                m,
                f"Action {act} activeBills + k throws long overflow in Ergo 6.0.8",
            )
        )

    return outcomes


def _run_t2_vm_cases(
    vm: OfflineErgo6VM,
    checks: dict[str, CheckResult],
    srcs: dict[str, str],
    trees: dict[str, str],
) -> list[VmCaseOutcome]:
    outcomes: list[VmCaseOutcome] = []
    rfx = json.loads(RETARGET_FIXTURE_PATH.read_text(encoding="utf-8"))
    ep484_start = int(rfx["epoch_484_start_time"])
    hdrs_raw = {int(h): bytes.fromhex(hx) for h, hx in rfx["headers_hex"].items()}
    history = {h: parse_btc_header(raw) for h, raw in hdrs_raw.items()}
    relay_tree = trees["v14_bitcoin_header_relay.es"]
    bill_tree = trees["v14_btc_settled_real_bill.es"]
    relay_src = srcs["v14_bitcoin_header_relay.es"]
    bill_src = srcs["v14_btc_settled_real_bill.es"]
    relay_nft = "44" * 32

    first, fork, split, old_tip, winner = 977749, 977752, 977758, 977760, 977761
    records: dict[int, bytes] = {}
    work = 1 << 70
    for h in range(first, winner + 1):
        hdr = history[h]
        work += hdr["work"]
        ep = ep484_start if h < old_tip else history[old_tip]["n_time"]
        records[h] = (
            hdr["hash_internal"]
            + hdr["merkle_root_internal"]
            + work.to_bytes(32, "big")
            + struct.pack(">III", hdr["n_time"], hdr["n_bits"], ep)
        )

    def _key(h: int) -> bytes:
        return struct.pack(">Q", h + 1)

    def _build_canonical_tree(up_to: int = old_tip) -> ScorexBatchAVLProver:
        t = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
        for h in range(first, up_to + 1):
            t.insert(_key(h), records[h])
        t.generate_proof()
        return t

    def _relay_box(digest: bytes, pending: bytes, height: int = old_tip, *, creation_h: int = 1_937_800, tx: str = "11" * 32) -> dict:
        rec = records[height]
        return make_ergo_box(
            value=10_000_000,
            ergo_tree_hex=relay_tree,
            creation_height=creation_h,
            assets=[{"tokenId": relay_nft, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(rec[:32]),
                "R5": sigma_coll_long([height, *struct.unpack(">II", rec[100:])]),
                "R6": sigma_coll_long([history[h]["n_time"] for h in range(max(first, height - 10), height + 1)]),
                "R7": sigma_big_int(int.from_bytes(rec[64:96], "big")),
                "R8": sigma_avl_tree(digest, tree_flags=7, key_length=8, value_length_opt=108),
                "R9": sigma_coll_byte(pending),
            },
            tx_id_hex=tx,
        )

    def _stage_batch(
        tree: ScorexBatchAVLProver,
        parent: int,
        last: int,
        *,
        cur_tip: int = old_tip,
        is_start: bool = True,
    ) -> tuple[dict, bytes]:
        oldest = max(first, parent - 10)
        win_len = parent - oldest + 1
        for h in range(oldest, parent + 1):
            assert tree.lookup(_key(h)) is not None
        if win_len < 11:
            tree.lookup(_key(oldest - 1))
        if is_start:
            assert tree.lookup(_key(parent + 1)) is not None
        lp = tree.generate_proof()
        raw = b"".join(hdrs_raw[h] for h in range(parent + 1, last + 1))
        for h in range(parent + 1, min(cur_tip, last) + 1):
            tree.update(_key(h), records[h])
        up = tree.generate_proof() if parent < cur_tip else b""
        for h in range(max(cur_tip, parent) + 1, last + 1):
            tree.insert(_key(h), records[h])
        ins = tree.generate_proof() if last > cur_tip else b""
        packed = struct.pack(">H", len(lp)) + lp + struct.pack(">H", len(up)) + up + ins
        ext = {
            "0": sigma_coll_byte(raw),
            "1": sigma_coll_byte(packed),
            "2": sigma_coll_long([2, parent, win_len] if is_start else [2, win_len]),
        }
        return ext, struct.pack(">Q", last) + tree.digest() + records[last][64:96]

    def _incumbent_tree(up_to: int = old_tip, *, orphan_after: int = fork) -> ScorexBatchAVLProver:
        t = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
        for h in range(first, up_to + 1):
            rec = records[h]
            if h > orphan_after:
                rec = dsha256(b"orphan" + _key(h)) + rec[32:]
            t.insert(_key(h), rec)
        t.generate_proof()
        return t

    # --- RC2 Closure Regressions: T2.3.a, T2.3.b.prefix, T2.3.b.tip NOW REJECTED on 774b4c2! ---
    canon_tree = _build_canonical_tree(old_tip)
    canon_digest = canon_tree.digest()
    now_ms = (history[winner]["n_time"] + 600) * 1000
    occ_stage_73 = struct.pack(">Q", split) + blake2b256(b"honest-challenger") + b"\x04" + records[split][64:96]
    occupied_canon = _relay_box(canon_digest, occ_stage_73, old_tip, tx="21" * 32)

    for cid, parent, last, use_orphan, label in (
        ("T2.3.a.rc2_closed", fork, fork + 4, True, "RC2 rejects lower-work 4-header fresh start overwriting 6-block R9"),
        ("T2.3.b.prefix.rc2_closed", old_tip - 2, old_tip - 1, False, "RC2 rejects 1-header canonical prefix replay (diverges==False)"),
        ("T2.3.b.tip.rc2_closed", old_tip - 1, old_tip, False, "RC2 rejects 1-header canonical tip replay (diverges==False)"),
    ):
        t_try = _incumbent_tree(old_tip) if use_orphan else _build_canonical_tree(old_tip)
        orig_dig = t_try.digest()
        before_box = _relay_box(orig_dig, occ_stage_73, old_tip, tx="21" * 32)
        ext, new_stage = _stage_batch(t_try, parent, last, is_start=True)
        after_box = _relay_box(orig_dig, new_stage, old_tip, tx="22" * 32)
        ctx = make_ergo_like_context(
            height=1_937_800, timestamp_ms=now_ms, boxes_to_spend=[before_box], outputs=[after_box], extension=ext
        )
        st, resp = vm.execute(relay_src, ctx, tree_version=3)
        ok = st == 200 and assert_sigma_prop_exact(resp["value"], expect_trivial=False)
        outcomes.append(
            VmCaseOutcome(
                cid,
                "v14_bitcoin_header_relay.es",
                "CONFIRMED RC2 CLOSURE (NOW REJECTED)" if ok else "MODELING ARTIFACT",
                ok,
                st,
                _summarize_resp(st, resp),
                {"parent": parent, "last": last},
                label if ok else _err_detail(resp),
            )
        )

    # --- BRAND-NEW RC2 0-DAY (T2.3.e.append_desync): mode-0 append preserving R9 bricks resume on missing AVL key! ---
    # Step 1: Canonical R8 at tip0 = 977760 with synthetic orphan suffix 977753..977760 (so challenger diverges!).
    #         Challenger stages 6 real mainnet headers 977753..977758 into 73B R9.
    t_chall = _incumbent_tree(old_tip, orphan_after=fork)
    dig_tip0 = t_chall.digest()
    r_tip0 = _relay_box(dig_tip0, b"", old_tip, tx="41" * 32)
    ext_stage1, stage_73 = _stage_batch(t_chall, fork, split, cur_tip=old_tip, is_start=True)
    dig_staged = t_chall.digest()  # Highest key in dig_staged is key(977760) = 977761; key(977761) = 977762 IS ABSENT!
    r_staged = _relay_box(dig_tip0, stage_73, old_tip, tx="42" * 32)
    st_s1, resp_s1 = vm.execute(
        relay_src,
        make_ergo_like_context(height=1_937_800, timestamp_ms=now_ms, boxes_to_spend=[r_tip0], outputs=[r_staged], extension=ext_stage1),
        tree_version=3,
    )
    s1_ok = st_s1 == 200 and assert_sigma_prop_exact(resp_s1["value"], expect_trivial=True)

    # Step 2: Canonical mode-0 append advances tip0 (977760) -> tip1 (977761) while RC2 line 274 PRESERVES stage_73!
    #         (Use canonical real header 977760 as tip0 so real header 977761 links to tip0 cleanly!)
    t_app = _incumbent_tree(old_tip, orphan_after=fork)
    # Build canonical box whose tip at 977760 has hash = history[977760] so real header 977761 appends cleanly:
    t_canon_app = _build_canonical_tree(old_tip)
    dig_c0 = t_canon_app.digest()
    r_c0_occ = _relay_box(dig_c0, stage_73, old_tip, tx="43" * 32)
    t_canon_app.insert(_key(winner), records[winner])
    ins_61 = t_canon_app.generate_proof()
    dig_c1 = t_canon_app.digest()
    r_c1_occ = _relay_box(dig_c1, stage_73, winner, tx="44" * 32)  # RC2 line 274 preserves stage_73!
    ext_app = {"0": sigma_coll_byte(hdrs_raw[winner]), "1": sigma_coll_byte(ins_61), "2": sigma_coll_long([0])}
    st_app, resp_app = vm.execute(
        relay_src,
        make_ergo_like_context(height=1_937_805, timestamp_ms=now_ms, boxes_to_spend=[r_c0_occ], outputs=[r_c1_occ], extension=ext_app),
        tree_version=3,
    )
    app_ok = st_app == 200 and assert_sigma_prop_exact(resp_app["value"], expect_trivial=True)

    # Step 3: Challenger resumes stage_73 (stagedH=977758, dig_staged lacks key 977762!) across tip1=977761!
    #         Line 253 computes overlap = min(count=3, tip1 - stagedH = 3) = 3 -> calls tree.update on
    #         keys [977760, 977761, 977762], where 977762 DOES NOT EXIST in dig_staged!
    #         Prove that EVEN updating [977760, 977761] + inserting 977762 fails because line 257 forces update on all 3!
    t_res_bad = _incumbent_tree(old_tip, orphan_after=fork)
    _stage_batch(t_res_bad, fork, split, cur_tip=old_tip, is_start=True)  # advance to exact dig_staged!
    assert t_res_bad.digest() == dig_staged
    oldest_r = max(first, split - 10)
    win_r = split - oldest_r + 1
    for h in range(oldest_r, split + 1):
        assert t_res_bad.lookup(_key(h)) is not None
    if win_r < 11:
        t_res_bad.lookup(_key(oldest_r - 1))
    lp_r = t_res_bad.generate_proof()
    # Prover confirms NO 3-key update proof can exist on dig_staged (key 977762 is absent -> E_AVL_NOT_FOUND).
    # Build the ONLY true AVL transition (2 updates + 1 insert) and pass it to unmodified ergo-6.0.8.jar:
    # RC2 line 253 forces overlap=3, so line 257 tree.update(3 ops, ...) throws None.get in Ergo 6.0.8!
    t_res_bad.update(_key(977759), records[977759])
    t_res_bad.update(_key(977760), records[977760])
    avl_not_found = False
    try:
        t_res_bad.update(_key(977761), records[977761])
    except BtcSpvError:
        avl_not_found = True
    up_r = t_res_bad.generate_proof()
    t_res_bad.insert(_key(977761), records[977761])
    ins_r = t_res_bad.generate_proof()
    packed_r = struct.pack(">H", len(lp_r)) + lp_r + struct.pack(">H", len(up_r)) + up_r + ins_r
    ext_res = {
        "0": sigma_coll_byte(hdrs_raw[977759] + hdrs_raw[977760] + hdrs_raw[977761]),
        "1": sigma_coll_byte(packed_r),
        "2": sigma_coll_long([2, win_r]),
    }
    r_res_out = _relay_box(dig_c1, struct.pack(">Q", winner) + t_res_bad.digest() + records[winner][64:96], winner, tx="45" * 32)
    st_res, resp_res = vm.execute(
        relay_src,
        make_ergo_like_context(height=1_937_810, timestamp_ms=now_ms, boxes_to_spend=[r_c1_occ], outputs=[r_res_out], extension=ext_res),
        tree_version=3,
    )
    res_crashed = avl_not_found and (st_res != 200 or assert_sigma_prop_exact(resp_res["value"], expect_trivial=False))
    ok_desync = s1_ok and app_ok and res_crashed
    outcomes.append(
        VmCaseOutcome(
            "T2.3.e.append_desync",
            "v14_bitcoin_header_relay.es",
            "CONFIRMED 0-DAY (REAL L1 EXPLOIT)" if ok_desync else "MODELING ARTIFACT",
            ok_desync,
            st_res,
            f"Stage={_summarize_resp(st_s1, resp_s1)} | Append={_summarize_resp(st_app, resp_app)} | Resume={_summarize_resp(st_res, resp_res)}",
            checks["T2.3.e.append_desync"].model or {},
            "RC2 line 274 preserves R9 across mode-0 append; resuming across tip1 crashes tree.update on absent key(tip1)!",
        )
    )

    # --- BRAND-NEW RC2 LIVENESS LOCKOUT (T2.3.f.stalled_lockout): stalled 7-block R9 blocks fresh 6-header mode-2 start! ---
    t_dead = _incumbent_tree(old_tip, orphan_after=fork)
    dig_dead_base = t_dead.digest()
    # Stage 7 blocks (977753..977759) in two steps so stagedWork = records[977759][64:96] (< cumWork at 977760)
    _stage_batch(t_dead, fork, split, cur_tip=old_tip, is_start=True)
    _, dead_stage_73 = _stage_batch(t_dead, split, 977759, cur_tip=old_tip, is_start=False)
    r_dead_occ = _relay_box(dig_dead_base, dead_stage_73, old_tip, tx="46" * 32)
    # Now an honest challenger tries a fresh max-batch (6-header) mode-2 start off 977752 (977753..977758):
    t_fresh = _incumbent_tree(old_tip, orphan_after=fork)
    ext_fresh, fresh_stage_73 = _stage_batch(t_fresh, fork, split, cur_tip=old_tip, is_start=True)
    r_fresh_out = _relay_box(dig_dead_base, fresh_stage_73, old_tip, tx="47" * 32)
    st_lock, resp_lock = vm.execute(
        relay_src,
        make_ergo_like_context(height=1_937_810, timestamp_ms=now_ms, boxes_to_spend=[r_dead_occ], outputs=[r_fresh_out], extension=ext_fresh),
        tree_version=3,
    )
    ok_lock = st_lock == 200 and assert_sigma_prop_exact(resp_lock["value"], expect_trivial=False)
    outcomes.append(
        VmCaseOutcome(
            "T2.3.f.stalled_lockout",
            "v14_bitcoin_header_relay.es",
            "CONFIRMED 0-DAY (REAL L1 EXPLOIT)" if ok_lock else "MODELING ARTIFACT",
            ok_lock,
            st_lock,
            _summarize_resp(st_lock, resp_lock),
            checks["T2.3.f.stalled_lockout"].model or {},
            "Stalled 7-block R9 stage blocks fresh 6-header mode-2 challenge (TrivialProp(False)) indefinitely with no expiry!",
        )
    )

    # --- T2.2.b (target == 1 signed 256-bit BigInt overflow on q * 4) ---
    m_22b = checks["T2.2.b"].model or {}
    # 1. Direct execution of exact lines 194-197 work formula on Ergo 6.0.8 treeVersion=3
    formula_src = """{
      val twoTo254 = byteArrayToBigInt(fromBase16("4000000000000000000000000000000000000000000000000000000000000000"))
      val target = 1.toBigInt
      val denom = target + 1.toBigInt
      val q = twoTo254 / denom
      val r = twoTo254 % denom
      val work = q * 4.toBigInt + (r * 4.toBigInt) / denom
      sigmaProp(work > 0.toBigInt)
    }"""
    dummy_box = make_ergo_box(value=10_000_000, ergo_tree_hex=p2pk_ergo_tree_hex(KeyPair.from_seed(b"z3-d").pubkey), creation_height=100)
    st_f, r_f = vm.execute(formula_src, make_ergo_like_context(height=100, boxes_to_spend=[dummy_box], outputs=[dummy_box]), tree_version=3)
    ok_22b = st_f == 400 and "256 bit range" in _err_detail(r_f).lower()
    outcomes.append(
        VmCaseOutcome(
            "T2.2.b",
            "v14_bitcoin_header_relay.es",
            "CONFIRMED ARITHMETIC TRAP (POW-GUARDED)" if ok_22b else "MODELING ARTIFACT",
            ok_22b,
            st_f,
            _summarize_resp(st_f, r_f),
            m_22b,
            "At target=1 (nBits=0x03000001), q*4 = 2^255 throws BigInteger out of 256 bit range; unreachable on Bitcoin due to powOk (hashNum<=1)",
        )
    )

    # --- T2.3.c.remove ((tipHeight - newH).toInt Int overflow in unmodified v14_bitcoin_header_relay.es!) ---
    m_rem = checks["T2.3.c.remove"].model or {}
    tip_h_huge = int(m_rem["tipHeight"])      # 4_294_969_312
    new_h_huge = int(m_rem["newH"])           # 2_147_485_664 (1792 mod 2016 != 0 -> non-retarget!)
    fork_h_huge = new_h_huge - 1
    assert new_h_huge % 2016 != 0 and tip_h_huge - new_h_huge == (1 << 31)
    # Build synthetic relay tree holding authentic BTC header 977750 at fork_h_huge and a dummy canonical key at new_h_huge
    hdr_parent = history[977750]
    hdr_child = history[977751]
    assert hdr_child["prev_hash_internal"] == hdr_parent["hash_internal"] and hdr_child["pow_ok"]
    anc_work = 1 << 80
    final_work = anc_work + hdr_child["work"]
    cum_work_in = final_work - 1  # Strictly smaller so promote == True!
    rec_anc = (
        hdr_parent["hash_internal"]
        + hdr_parent["merkle_root_internal"]
        + anc_work.to_bytes(32, "big")
        + struct.pack(">III", hdr_parent["n_time"], hdr_parent["n_bits"], ep484_start)
    )
    rec_child = (
        hdr_child["hash_internal"]
        + hdr_child["merkle_root_internal"]
        + final_work.to_bytes(32, "big")
        + struct.pack(">III", hdr_child["n_time"], hdr_child["n_bits"], ep484_start)
    )
    t_rem = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
    t_rem.insert(struct.pack(">Q", fork_h_huge + 1), rec_anc)
    t_rem.insert(struct.pack(">Q", new_h_huge + 1), rec_anc)
    t_rem.generate_proof()
    dig_in = t_rem.digest()
    # Lookup fork_h_huge (winLen=1) and check absence of fork_h_huge - 1
    assert t_rem.lookup(struct.pack(">Q", fork_h_huge + 1)) is not None
    assert t_rem.lookup(struct.pack(">Q", fork_h_huge)) is None
    lp_rem = t_rem.generate_proof()
    t_rem.update(struct.pack(">Q", new_h_huge + 1), rec_child)
    up_rem = t_rem.generate_proof()
    packed_rem = struct.pack(">H", len(lp_rem)) + lp_rem + struct.pack(">H", len(up_rem)) + up_rem
    box_rem_in = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=relay_tree,
        creation_height=100,
        assets=[{"tokenId": relay_nft, "amount": 1}],
        registers={
            "R4": sigma_coll_byte(hdr_parent["hash_internal"]),
            "R5": sigma_coll_long([tip_h_huge, hdr_parent["n_bits"], ep484_start]),
            "R6": sigma_coll_long([hdr_parent["n_time"]]),
            "R7": sigma_big_int(cum_work_in),
            "R8": sigma_avl_tree(dig_in, tree_flags=7, key_length=8, value_length_opt=108),
            "R9": sigma_coll_byte(b""),
        },
        tx_id_hex="25" * 32,
    )
    box_rem_out = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=relay_tree,
        creation_height=100,
        assets=[{"tokenId": relay_nft, "amount": 1}],
        registers={
            "R4": sigma_coll_byte(hdr_child["hash_internal"]),
            "R5": sigma_coll_long([new_h_huge, hdr_child["n_bits"], ep484_start]),
            "R6": sigma_coll_long([hdr_parent["n_time"], hdr_child["n_time"]]),
            "R7": sigma_big_int(final_work),
            "R8": sigma_avl_tree(t_rem.digest(), tree_flags=7, key_length=8, value_length_opt=108),
            "R9": sigma_coll_byte(b""),
        },
        tx_id_hex="26" * 32,
    )
    ctx_rem = make_ergo_like_context(
        height=100,
        timestamp_ms=(hdr_child["n_time"] + 600) * 1000,
        boxes_to_spend=[box_rem_in],
        outputs=[box_rem_out],
        extension={
            "0": sigma_coll_byte(hdrs_raw[977751]),
            "1": sigma_coll_byte(packed_rem),
            "2": sigma_coll_long([1, fork_h_huge, 1]),
        },
    )
    st_rem, r_rem = vm.execute(relay_src, ctx_rem, tree_version=3)
    ok_rem = st_rem == 400 and "int overflow" in _err_detail(r_rem).lower()
    outcomes.append(
        VmCaseOutcome(
            "T2.3.c.remove",
            "v14_bitcoin_header_relay.es",
            "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok_rem else "MODELING ARTIFACT",
            ok_rem,
            st_rem,
            _summarize_resp(st_rem, r_rem),
            m_rem,
            "Unmodified v14_bitcoin_header_relay.es hit line 251 (tipHeight - newH).toInt -> Int overflow",
        )
    )

    # --- T2.3.d (refresh age addition 32-bit Int overflow at line 59) ---
    m_ref = checks["T2.3.d"].model or {}
    ch_ref = int(m_ref["creationHeight"])
    h_ref = int(m_ref["HEIGHT"])
    ref_in = _relay_box(canon_digest, b"", old_tip, creation_h=ch_ref, tx="27" * 32)
    ref_out = _relay_box(canon_digest, b"", old_tip, creation_h=h_ref, tx="28" * 32)
    ctx_ref = make_ergo_like_context(height=h_ref, boxes_to_spend=[ref_in], outputs=[ref_out], extension={})
    st_ref, r_ref = vm.execute(relay_src, ctx_ref, tree_version=3)
    ok_ref = st_ref == 400 and "integer overflow" in _err_detail(r_ref).lower()
    outcomes.append(
        VmCaseOutcome(
            "T2.3.d",
            "v14_bitcoin_header_relay.es",
            "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok_ref else "MODELING ARTIFACT",
            ok_ref,
            st_ref,
            _summarize_resp(st_ref, r_ref),
            m_ref,
            "Line 59 SELF.creationInfo._1 + 788400 throws integer overflow (blocks wrap counterfactual)",
        )
    )

    # --- T2.1.e (v14_btc_settled_real_bill.es line 210 btcHeight + 1L overflow) & T2.4.d (line 119 endorseCnt + 1L overflow) ---
    debtor = KeyPair.from_seed(b"z3-v14-debtor")
    benef = KeyPair.from_seed(b"z3-v14-benef")
    next_benef = KeyPair.from_seed(b"z3-v14-next-benef")
    debtor_tree = p2pk_ergo_tree_hex(debtor.pubkey)
    benef_tree = p2pk_ergo_tree_hex(benef.pubkey)
    next_benef_tree = p2pk_ergo_tree_hex(next_benef.pubkey)
    spk = bytes.fromhex("0014" + "aa" * 20)
    work_pred = blake2b256(b"z3-v14-work")
    relay_nft_bytes = bytes.fromhex(relay_nft)

    # T2.1.e
    m_21e = checks["T2.1.e"].model or {}
    max_h = int(m_21e["btcHeight"])
    bill_21e_in = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=bill_tree,
        creation_height=100,
        registers={
            "R4": sigma_coll_byte(spk),
            "R5": sigma_coll_long([10_000, int(m_21e["minConfs"]), int(m_21e["minBtcHeight"]), 50_000, 0]),
            "R6": sigma_coll_byte(debtor.pubkey + benef.pubkey),
            "R7": sigma_coll_byte(blake2b256(bytes.fromhex(debtor_tree)) + blake2b256(bytes.fromhex(benef_tree))),
            "R8": sigma_coll_byte(relay_nft_bytes),
            "R9": sigma_coll_byte(work_pred),
        },
        tx_id_hex="31" * 32,
    )
    bill_21e_out = make_ergo_box(value=10_000_000, ergo_tree_hex=debtor_tree, creation_height=100, tx_id_hex="32" * 32)
    relay_di = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=relay_tree,
        creation_height=100,
        assets=[{"tokenId": relay_nft, "amount": 1}],
        registers={
            "R4": sigma_coll_byte(b"\x01" * 32),
            "R5": sigma_coll_long([int(m_21e["tipHeight"]), 0x1701B000, 1_760_000_000]),
            "R6": sigma_coll_long([1_760_000_000]),
            "R7": sigma_big_int(1 << 80),
            "R8": sigma_avl_tree(canon_digest, tree_flags=7, key_length=8, value_length_opt=108),
        },
        tx_id_hex="33" * 32,
    )
    meta_avl = struct.pack(">qqq", max_h, int(m_21e["txIndex"]), 0) + b"\x00"
    ctx_21e = make_ergo_like_context(
        height=100,
        boxes_to_spend=[bill_21e_in],
        outputs=[bill_21e_out],
        data_boxes=[relay_di],
        extension={
            "0": sigma_coll_byte(b"\x02" * 20),
            "1": sigma_coll_byte(b"\x00" * 32),
            "2": sigma_coll_byte(b"\x00" * 44),
            "3": sigma_coll_byte(meta_avl),
            "4": sigma_byte(1),
        },
    )
    st_21e, r_21e = vm.execute(bill_src, ctx_21e, tree_version=3)
    ok_21e = st_21e == 400 and "long overflow" in _err_detail(r_21e).lower()
    outcomes.append(
        VmCaseOutcome(
            "T2.1.e",
            "v14_btc_settled_real_bill.es",
            "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok_21e else "MODELING ARTIFACT",
            ok_21e,
            st_21e,
            _summarize_resp(st_21e, r_21e),
            m_21e,
            "Line 210 btcHeight + 1L throws long overflow at btcHeight == Long.MaxValue",
        )
    )

    # T2.4.d
    m_24d = checks["T2.4.d"].model or {}
    h_24d = int(m_24d["HEIGHT"])
    mat_24d = int(m_24d["maturityH"])
    ec_24d = int(m_24d["endorseCnt"])
    bill_24d_in = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=bill_tree,
        creation_height=100,
        registers={
            "R4": sigma_coll_byte(spk),
            "R5": sigma_coll_long([10_000, 1, 0, mat_24d, ec_24d]),
            "R6": sigma_coll_byte(debtor.pubkey + benef.pubkey),
            "R7": sigma_coll_byte(blake2b256(bytes.fromhex(debtor_tree)) + blake2b256(bytes.fromhex(benef_tree))),
            "R8": sigma_coll_byte(relay_nft_bytes),
            "R9": sigma_coll_byte(work_pred),
        },
        tx_id_hex="34" * 32,
    )
    bill_24d_out = make_ergo_box(
        value=10_000_000,
        ergo_tree_hex=bill_tree,
        creation_height=h_24d,
        registers={
            "R4": sigma_coll_byte(spk),
            "R5": sigma_coll_long([10_000, 1, 0, mat_24d, ec_24d]),
            "R6": sigma_coll_byte(debtor.pubkey + next_benef.pubkey),
            "R7": sigma_coll_byte(blake2b256(bytes.fromhex(debtor_tree)) + blake2b256(bytes.fromhex(next_benef_tree))),
            "R8": sigma_coll_byte(relay_nft_bytes),
            "R9": sigma_coll_byte(work_pred),
        },
        tx_id_hex="35" * 32,
    )
    ctx_24d = make_ergo_like_context(
        height=h_24d, boxes_to_spend=[bill_24d_in], outputs=[bill_24d_out], extension={"4": sigma_byte(0)}
    )
    st_24d, r_24d = vm.execute(bill_src, ctx_24d, tree_version=3)
    ok_24d = st_24d == 400 and "long overflow" in _err_detail(r_24d).lower()
    outcomes.append(
        VmCaseOutcome(
            "T2.4.d",
            "v14_btc_settled_real_bill.es",
            "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok_24d else "MODELING ARTIFACT",
            ok_24d,
            st_24d,
            _summarize_resp(st_24d, r_24d),
            m_24d,
            "Line 119 endorseCnt + 1L throws long overflow at endorseCnt == Long.MaxValue",
        )
    )

    return outcomes


def _run_t3_vm_cases(
    vm: OfflineErgo6VM,
    checks: dict[str, CheckResult],
    srcs: dict[str, str],
    trees: dict[str, str],
) -> list[VmCaseOutcome]:
    outcomes: list[VmCaseOutcome] = []
    v18_src = srcs["v18_zk_cycle_netting.es"]
    v18_tree = trees["v18_zk_cycle_netting.es"]
    auth_id = "88" * 32
    parties = [KeyPair.from_seed(f"z3-v18-p-{i}".encode()) for i in range(3)]
    ret_trees = [p2pk_ergo_tree_hex(p.pubkey) for p in parties]
    ret_hashes = [blake2b256(bytes.fromhex(rt)) for rt in ret_trees]

    def _run_cycle(
        cid: str,
        faces: list[int],
        residuals: list[int],
        active: list[bool],
        delta: int,
        min_floor: int,
        *,
        cycle_count: int = 0,
        expect_overflow: bool = False,
        desc: str = "",
    ) -> VmCaseOutcome:
        k = 3
        r_in = [111, 222, 333]
        r_delta = 555
        r_out = [41, 42, 43]
        c_delta = _pedersen_any(delta, r_delta)
        d_shift = delta - min_floor
        bits_delta = _build_range64_bits(d_shift, r_delta)
        bits_out0 = _build_range64_bits(residuals[0], r_out[0]) if active[0] else []

        in_boxes = []
        out_boxes = []
        expected_dlogs = {parties[1].pubkey.hex()}  # Leader's creditor is party 1
        for i in range(k):
            deb_pk = parties[i].pubkey
            cred_pk = parties[(i + 1) % k].pubkey
            c_i = _pedersen_any(faces[i], r_in[i])
            bill_id = blake2b256(f"z3-v18-{cid}-bill-{i}".encode())
            r8 = ret_hashes[i] + ret_hashes[(i + 1) % k]
            r7 = [500_000, 1_000_000, cycle_count, min_floor if i == 0 else 1000]
            in_boxes.append(
                make_ergo_box(
                    value=2_000_000,
                    ergo_tree_hex=v18_tree,
                    creation_height=100,
                    assets=[{"tokenId": auth_id, "amount": 1}],
                    registers={
                        "R4": sigma_coll_byte(deb_pk + cred_pk),
                        "R5": sigma_group_element(c_i),
                        "R6": sigma_coll_byte(bill_id + b"\x99" * 32),
                        "R7": sigma_coll_long(r7),
                        "R8": sigma_coll_byte(r8),
                    },
                    tx_id_hex=f"7{i}" * 32,
                    index=i,
                )
            )
            if active[i]:
                c_oi = _pedersen_any(residuals[i], r_out[i])
                dr_scalar = (r_in[i] - r_delta - r_out[i]) % N
                dr_pt = _pedersen_any(0, dr_scalar)
                expected_dlogs.add(dr_pt.hex())
                r7_out = [500_000, 1_000_000, cycle_count if expect_overflow else cycle_count + 1, r7[3]]
                out_boxes.append(
                    make_ergo_box(
                        value=2_000_000,
                        ergo_tree_hex=v18_tree,
                        creation_height=105,
                        assets=[{"tokenId": auth_id, "amount": 1}],
                        registers={
                            "R4": sigma_coll_byte(deb_pk + cred_pk),
                            "R5": sigma_group_element(c_oi),
                            "R6": sigma_coll_byte(bill_id + b"\x99" * 32),
                            "R7": sigma_coll_long(r7_out),
                            "R8": sigma_coll_byte(r8),
                        },
                        tx_id_hex="79" * 32,
                        index=i,
                    )
                )
            else:
                dr_scalar = (r_in[i] - r_delta) % N
                dr_pt = _pedersen_any(0, dr_scalar)
                expected_dlogs.add(dr_pt.hex())
                out_boxes.append(
                    make_ergo_box(
                        value=2_000_000,
                        ergo_tree_hex=ret_trees[i],
                        creation_height=105,
                        assets=[],
                        tx_id_hex="79" * 32,
                        index=i,
                    )
                )

        ext: dict[str, str] = {
            "0": sigma_byte(0),
            "1": sigma_int(k),
            "2": sigma_group_element(c_delta),
            "4": sigma_coll_group_element(bits_delta),
        }
        if active[0]:
            ext["5"] = sigma_coll_group_element(bits_out0)
        ctx = make_ergo_like_context(height=105, boxes_to_spend=in_boxes, outputs=out_boxes, extension=ext)
        st, resp = vm.execute(v18_src, ctx, tree_version=1)
        if expect_overflow:
            ok = st == 400 and "long overflow" in _err_detail(resp).lower()
            cls = "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok else "MODELING ARTIFACT"
        else:
            min_cors = 128 if active[0] else 64
            ok = st == 200 and assert_sigma_prop_exact(resp["value"], required_dlogs=expected_dlogs, min_cor_count=min_cors)
            cls = "CONFIRMED BEHAVIORAL / ORIGINATION BOUNDARY" if ok else "MODELING ARTIFACT"
        return VmCaseOutcome(
            cid,
            "v18_zk_cycle_netting.es",
            cls,
            ok,
            st,
            _summarize_resp(st, resp),
            checks[cid].model if cid in checks and checks[cid].model else {"cycleCount": cycle_count},
            desc if ok else _err_detail(resp),
        )

    # T3.2.zero, T3.2.unchecked, T3.2.wide
    m_z = checks["T3.2.zero"].model or {}
    outcomes.append(
        _run_cycle(
            "T3.2.zero",
            [int(m_z["face_0"]), 2000, 2000],
            [int(m_z["residual_0"]), 1000, 1000],
            [True, True, True],
            int(m_z["Delta"]),
            int(m_z["minFloor"]),
            desc="Zero-residual survivor accepted with 1 auth token; net party balances strictly conserved (0 value created)",
        )
    )
    m_u = checks["T3.2.unchecked"].model or {}
    outcomes.append(
        _run_cycle(
            "T3.2.unchecked",
            [int(m_u["face_0"]), 2000, 2000],
            [int(m_u["residual_0"]), 1000, 1000],
            [True, True, True],
            int(m_u["Delta"]),
            int(m_u["minFloor"]),
            desc="Unranged >2^64 origination input accepted without mod-N wrap; residual fits u64 and balances conserved",
        )
    )
    m_w = checks["T3.2.wide"].model or {}
    outcomes.append(
        _run_cycle(
            "T3.2.wide",
            [int(m_w["face_0"])] * 3,
            [0, 0, 0],
            [False, False, False],
            int(m_w["Delta"]),
            int(m_w["minFloor"]),
            desc="Shifted Delta >= 2^64 full wipeout accepted with all 3 auth tokens burned; zero mod-N wrap (2^65 << N)",
        )
    )

    # T3.4.shared.deb, T3.4.shared.cred, T3.4.minusOne, T3.4.minLong (Action 1)
    deb_kp, cred_kp = parties[0], parties[1]
    deb_tree, cred_tree = ret_trees[0], ret_trees[1]
    deb_h, cred_h = ret_hashes[0], ret_hashes[1]
    for cid in ("T3.4.shared.deb", "T3.4.shared.cred", "T3.4.minusOne", "T3.4.minLong"):
        m = checks[cid].model or {}
        h = int(m["HEIGHT"])
        mat = int(m["maturity"])
        same_dest = bool(m["same_dest"])
        r8 = (deb_h + deb_h) if same_dest else (deb_h + cred_h)
        out_tree = deb_tree if (same_dest or cid == "T3.4.minLong") else cred_tree
        b_in = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=v18_tree,
            creation_height=0,
            assets=[{"tokenId": auth_id, "amount": 1}],
            registers={
                "R4": sigma_coll_byte(deb_kp.pubkey + cred_kp.pubkey),
                "R5": sigma_group_element(_pedersen_any(10_000, 7)),
                "R6": sigma_coll_byte(blake2b256(cid.encode()) + b"\xaa" * 32),
                "R7": sigma_coll_long([mat, 1_000_000, 0, 1000]),
                "R8": sigma_coll_byte(r8),
            },
            tx_id_hex="81" * 32,
        )
        b_out = make_ergo_box(value=2_000_000, ergo_tree_hex=out_tree, creation_height=max(0, h), assets=[], tx_id_hex="82" * 32)
        ctx = make_ergo_like_context(height=h, boxes_to_spend=[b_in], outputs=[b_out], extension={"0": sigma_byte(1)})
        st, resp = vm.execute(v18_src, ctx, tree_version=1)
        if cid.startswith("T3.4.shared"):
            ok = (
                st == 200
                and count_cor_nodes(resp["value"]) == 1
                and collect_dlogs(resp["value"]) == {deb_kp.pubkey.hex(), cred_kp.pubkey.hex()}
            )
            det = "Shared R8 destination at rescue deadline reduces to COR(deb, cred) as specified"
        elif cid == "T3.4.minusOne":
            ok = st == 200 and assert_sigma_prop_exact(resp["value"], exact_single_dlog=cred_kp.pubkey.hex())
            det = "Negative maturity (-1) passes hasShape and opens immediate creditor claim at HEIGHT=0"
        else:
            ok = st == 200 and assert_sigma_prop_exact(resp["value"], exact_single_dlog=deb_kp.pubkey.hex())
            det = "Long.MinValue maturity passes hasShape and opens immediate debtor rescue at HEIGHT=0"
        outcomes.append(
            VmCaseOutcome(
                cid,
                "v18_zk_cycle_netting.es",
                "CONFIRMED BEHAVIORAL / ORIGINATION BOUNDARY" if ok else "MODELING ARTIFACT",
                ok,
                st,
                _summarize_resp(st, resp),
                m,
                det if ok else _err_detail(resp),
            )
        )

    # Bonus T3.4.increment.trap: cycleCount == Long.MaxValue throws long overflow on real Ergo 6.0.8
    outcomes.append(
        _run_cycle(
            "T3.4.increment.trap",
            [2000, 2000, 2000],
            [1000, 1000, 1000],
            [True, True, True],
            1000,
            1000,
            cycle_count=(1 << 63) - 1,
            expect_overflow=True,
            desc="Line 152 info(2) + 1L throws long overflow at cycleCount == Long.MaxValue (blocks wrap counterfactual)",
        )
    )

    return outcomes


def _run_t4_vm_cases(
    vm: OfflineErgo6VM,
    checks: dict[str, CheckResult],
    srcs: dict[str, str],
    trees: dict[str, str],
) -> list[VmCaseOutcome]:
    outcomes: list[VmCaseOutcome] = []
    bounty_src = srcs["v14b_relay_tip_bounty.es"]
    bounty_tree = trees["v14b_relay_tip_bounty.es"]
    relay_src = srcs["v14_bitcoin_header_relay.es"]
    relay_tree = trees["v14_bitcoin_header_relay.es"]
    rfx = json.loads(RETARGET_FIXTURE_PATH.read_text(encoding="utf-8"))
    ep484_start = int(rfx["epoch_484_start_time"])
    hdrs_raw = {int(h): bytes.fromhex(hx) for h, hx in rfx["headers_hex"].items()}
    history = {h: parse_btc_header(raw) for h, raw in hdrs_raw.items()}

    relay_nft = bytes.fromhex("55" * 32)
    cold = KeyPair.from_seed(b"z3-v14b-cold")
    treasury_pk = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
    r4_bytes = relay_nft + cold.pubkey + treasury_pk

    def _relay_dummy(h: int, work: int, tx: str = "61" * 32) -> dict:
        return make_ergo_box(
            value=2_500_000,
            ergo_tree_hex=relay_tree,
            creation_height=1_938_000,
            assets=[{"tokenId": relay_nft.hex(), "amount": 1}],
            registers={
                "R4": sigma_coll_byte(b"\xaa" * 32),
                "R5": sigma_coll_long([h, 0x1701B000, 1_760_000_000]),
                "R6": sigma_coll_long([1_760_000_000 + i * 600 for i in range(11)]),
                "R7": sigma_big_int(work),
                "R8": sigma_avl_tree(bytes.fromhex(SCOREX_EMPTY_DIGEST_HEX), tree_flags=7, key_length=8, value_length_opt=108),
            },
            tx_id_hex=tx,
        )

    def _bounty_box(val: int, r5: list[int], tx: str = "62" * 32, idx: int = 1) -> dict:
        return make_ergo_box(
            value=val,
            ergo_tree_hex=bounty_tree,
            creation_height=1_938_000,
            assets=[],
            registers={"R4": sigma_coll_byte(r4_bytes), "R5": sigma_coll_long(r5)},
            tx_id_hex=tx,
            index=idx,
        )

    # --- T4.2a: FULL 3-TX CROSS-COVENANT PERMISSIONLESS 6-HEADER GRIEFING DEADLOCK ---
    m_42 = checks["T4.2a"].model or {}
    hw = int(m_42["highWater"])        # 977752
    mid_tip = int(m_42["oldTipH"])     # 977758 (after 6-header solo relay advance!)
    nxt_tip = int(m_42["newTipH"])     # 977759
    target = int(m_42["maxTargetHeight"])
    first = 977749

    # Step 1: Real v14_bitcoin_header_relay.es solo 6-header append (977752 -> 977758) WITHOUT v14b!
    t_rel = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
    cw = 1 << 70
    recs: dict[int, bytes] = {}
    for h in range(first, nxt_tip + 1):
        hd = history[h]
        cw += hd["work"]
        recs[h] = hd["hash_internal"] + hd["merkle_root_internal"] + cw.to_bytes(32, "big") + struct.pack(">III", hd["n_time"], hd["n_bits"], ep484_start)
    for h in range(first, hw + 1):
        t_rel.insert(struct.pack(">Q", h + 1), recs[h])
    t_rel.generate_proof()
    dig_hw = t_rel.digest()
    for h in range(hw + 1, mid_tip + 1):
        t_rel.insert(struct.pack(">Q", h + 1), recs[h])
    ins_proof_6 = t_rel.generate_proof()
    dig_mid = t_rel.digest()

    def _real_relay_box(h: int, dig: bytes, tx: str) -> dict:
        r = recs[h]
        return make_ergo_box(
            value=10_000_000,
            ergo_tree_hex=relay_tree,
            creation_height=1_938_000,
            assets=[{"tokenId": relay_nft.hex(), "amount": 1}],
            registers={
                "R4": sigma_coll_byte(r[:32]),
                "R5": sigma_coll_long([h, *struct.unpack(">II", r[100:])]),
                "R6": sigma_coll_long([history[x]["n_time"] for x in range(max(first, h - 10), h + 1)]),
                "R7": sigma_big_int(int.from_bytes(r[64:96], "big")),
                "R8": sigma_avl_tree(dig, tree_flags=7, key_length=8, value_length_opt=108),
                "R9": sigma_coll_byte(b""),
            },
            tx_id_hex=tx,
        )

    rel_hw = _real_relay_box(hw, dig_hw, "63" * 32)
    rel_mid = _real_relay_box(mid_tip, dig_mid, "64" * 32)
    ctx_solo = make_ergo_like_context(
        height=1_938_005,
        timestamp_ms=(history[mid_tip]["n_time"] + 600) * 1000,
        boxes_to_spend=[rel_hw],
        outputs=[rel_mid],
        extension={
            "0": sigma_coll_byte(b"".join(hdrs_raw[h] for h in range(hw + 1, mid_tip + 1))),
            "1": sigma_coll_byte(ins_proof_6),
            "2": sigma_coll_long([0]),
        },
    )
    st_solo, r_solo = vm.execute(relay_src, ctx_solo, tree_version=3)
    solo_ok = st_solo == 200 and assert_sigma_prop_exact(r_solo["value"], expect_trivial=True)

    # Step 2: Now attempt v14b Action 0 paired with next header (977758 -> 977759, paidHeaders = 7 > 6!) -> REJECTED!
    t_rel.insert(struct.pack(">Q", nxt_tip + 1), recs[nxt_tip])
    t_rel.generate_proof()
    rel_nxt = _real_relay_box(nxt_tip, t_rel.digest(), "65" * 32)
    b_locked = _bounty_box(10_000_000, [350_000, 2_100_000, 1_000_000, target, hw, 0], tx="66" * 32, idx=1)
    b_attempt = _bounty_box(7_900_000, [350_000, 2_100_000, 1_000_000, target, nxt_tip, 7], tx="65" * 32, idx=1)
    ctx_claim_dead = make_ergo_like_context(
        height=1_938_010,
        boxes_to_spend=[rel_mid, b_locked],
        outputs=[rel_nxt, b_attempt],
        self_index=1,
        extension={"0": sigma_byte(0)},
    )
    st_c0, r_c0 = vm.execute(bounty_src, ctx_claim_dead, tree_version=1)
    a0_dead = st_c0 == 200 and assert_sigma_prop_exact(r_c0["value"], expect_trivial=False)

    # Step 3: Attempt v14b Action 3 treasury sweep -> ALSO REJECTED because highWater (977752) < target (977759)!
    b_locked_0 = _bounty_box(60_000_000, [350_000, 2_100_000, 1_000_000, target, hw, 0], tx="67" * 32, idx=0)
    b_floor_0 = _bounty_box(1_000_000, [350_000, 2_100_000, 1_000_000, target, hw, 0], tx="68" * 32, idx=0)
    t_out = make_ergo_box(value=58_000_000, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=1_938_010, tx_id_hex="68" * 32, index=1)
    f_out = make_ergo_box(value=1_000_000, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=1_938_010, tx_id_hex="68" * 32, index=2)
    ctx_sw_dead = make_ergo_like_context(
        height=1_938_010, boxes_to_spend=[b_locked_0], outputs=[b_floor_0, t_out, f_out], extension={"0": sigma_byte(3)}
    )
    st_a3, r_a3 = vm.execute(bounty_src, ctx_sw_dead, tree_version=1)
    a3_dead = st_a3 == 200 and assert_sigma_prop_exact(r_a3["value"], expect_trivial=False)

    ok_42 = solo_ok and a0_dead and a3_dead
    outcomes.append(
        VmCaseOutcome(
            "T4.2a",
            "v14b_relay_tip_bounty.es",
            "CONFIRMED 0-DAY (REAL L1 EXPLOIT)" if ok_42 else "MODELING ARTIFACT",
            ok_42,
            st_solo,
            f"RelaySolo6={_summarize_resp(st_solo, r_solo)} | A0(paid=7)={_summarize_resp(st_c0, r_c0)} | A3={_summarize_resp(st_a3, r_a3)}",
            m_42,
            "Permissionless 6-header solo relay append accepted (TrivialProp(true)), permanently locking BOTH Action 0 and Action 3 (TrivialProp(false))!",
        )
    )

    # --- T4.1f & T4.4d (Action 0 overflow traps) ---
    for cid, rate, paid_in, desc in (
        ("T4.1f", int(checks["T4.1f"].model["bountyPerHeader"]), 0, "Line 87 paidHeaders * bountyPerHeader throws long overflow"),
        ("T4.4d", 350_000, int(checks["T4.4d"].model["totalHeadersPaid"]), "Line 95 totalHeadersPaid + paidHeaders throws long overflow"),
    ):
        m = checks[cid].model or {}
        r_in = _relay_dummy(977752, 1 << 80, tx="71" * 32)
        r_out = _relay_dummy(977758, (1 << 80) + 1000, tx="72" * 32)
        b_in = _bounty_box(10_000_000, [rate, max(rate, 2_100_000), 1_000_000, 977760, 977752, paid_in], tx="71" * 32, idx=1)
        b_out = _bounty_box(10_000_000, [rate, max(rate, 2_100_000), 1_000_000, 977760, 977758, paid_in], tx="72" * 32, idx=1)
        ctx = make_ergo_like_context(
            height=1_938_010, boxes_to_spend=[r_in, b_in], outputs=[r_out, b_out], self_index=1, extension={"0": sigma_byte(0)}
        )
        st, resp = vm.execute(bounty_src, ctx, tree_version=1)
        ok = st == 400 and "long overflow" in _err_detail(resp).lower()
        outcomes.append(
            VmCaseOutcome(
                cid,
                "v14b_relay_tip_bounty.es",
                "CONFIRMED OVERFLOW TRAP (VM REJECTS)" if ok else "MODELING ARTIFACT",
                ok,
                st,
                _summarize_resp(st, resp),
                m,
                desc,
            )
        )

    # --- T4.3e3 & T4.3f3 (exact post-target self-funded dust-lock boundaries) ---
    for cid in ("T4.3e3", "T4.3f3"):
        m = checks[cid].model or {}
        floor = int(m["floor"])
        fee_min = int(m["feeMin"])
        surplus_stuck = int(m["surplus"])
        surplus_ok = int(m["firstFeasible"])
        hw_t = int(m["highWater"])
        tgt = int(m["target"])
        r5 = [350_000, 2_100_000, floor, tgt, hw_t, 10]

        def _try_sweep(surplus: int) -> tuple[int, Any]:
            b_i = _bounty_box(floor + surplus, r5, tx="81" * 32, idx=0)
            b_o = _bounty_box(floor, r5, tx="82" * 32, idx=0)
            tr = make_ergo_box(value=surplus - fee_min, ergo_tree_hex=OWNER_TREASURY_ERGO_TREE_HEX, creation_height=1_938_010, tx_id_hex="82" * 32, index=1)
            fe = make_ergo_box(value=fee_min, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=1_938_010, tx_id_hex="82" * 32, index=2)
            ctx = make_ergo_like_context(height=1_938_010, boxes_to_spend=[b_i], outputs=[b_o, tr, fe], extension={"0": sigma_byte(3)})
            return vm.execute(bounty_src, ctx, tree_version=1)

        st_s, r_s = _try_sweep(surplus_stuck)
        st_k, r_k = _try_sweep(surplus_ok)
        ok = (
            st_s == 200
            and assert_sigma_prop_exact(r_s["value"], expect_trivial=False)
            and st_k == 200
            and assert_sigma_prop_exact(r_k["value"], expect_trivial=True)
        )
        outcomes.append(
            VmCaseOutcome(
                cid,
                "v14b_relay_tip_bounty.es",
                "CONFIRMED DUST-LOCK STATE" if ok else "MODELING ARTIFACT",
                ok,
                st_s,
                f"surplus={surplus_stuck}: {_summarize_resp(st_s, r_s)} | surplus={surplus_ok}: {_summarize_resp(st_k, r_k)}",
                m,
                f"Self-funded Action 3 REJECTED at surplus={surplus_stuck} (fee={fee_min}), ACCEPTED at exact boundary {surplus_ok}",
            )
        )

    # --- T4.4e (behavioral 5+1 catch-up payout bounded by maxBountyPerTx) ---
    m_4e = checks["T4.4e"].model or {}
    r_in = _relay_dummy(int(m_4e["oldTipH"]), 1 << 80, tx="91" * 32)
    r_out = _relay_dummy(int(m_4e["newTipH"]), (1 << 80) + 1000, tx="92" * 32)
    b_in = _bounty_box(10_000_000, [350_000, 2_100_000, 1_000_000, 977760, int(m_4e["highWater"]), 0], tx="91" * 32, idx=1)
    b_out = _bounty_box(10_000_000 - int(m_4e["extracted"]), [350_000, 2_100_000, 1_000_000, 977760, int(m_4e["newHighWater"]), 6], tx="92" * 32, idx=1)
    ctx_4e = make_ergo_like_context(
        height=1_938_010, boxes_to_spend=[r_in, b_in], outputs=[r_out, b_out], self_index=1, extension={"0": sigma_byte(0)}
    )
    st_4e, r_4e = vm.execute(bounty_src, ctx_4e, tree_version=1)
    ok_4e = st_4e == 200 and assert_sigma_prop_exact(r_4e["value"], expect_trivial=True)
    outcomes.append(
        VmCaseOutcome(
            "T4.4e",
            "v14b_relay_tip_bounty.es",
            "CONFIRMED BEHAVIORAL / ORIGINATION BOUNDARY" if ok_4e else "MODELING ARTIFACT",
            ok_4e,
            st_4e,
            _summarize_resp(st_4e, r_4e),
            m_4e,
            "1 appended header after 5-block gap credits 6 unpaid heights bounded by maxBountyPerTx (zero double payment)",
        )
    )

    return outcomes


def run_vm_counterexample_loop(reports: list[TheoremReport] | None = None) -> dict[str, Any]:
    """Execute Theorem 5 against unmodified ergo-6.0.8.jar for every real-semantics Z3 SAT witness."""
    if reports is None:
        from formal.z3.verify_all_invariants import run_all_theorems

        reports, _ = run_all_theorems()

    all_checks: dict[str, CheckResult] = {}
    for rep in reports:
        for c in rep.checks:
            all_checks[c.check_id] = c

    expected_vm_ids = {cid for cid, c in all_checks.items() if c.status == "SAT" and c.vm_target}
    srcs, trees = _load_contracts()

    t0 = time.perf_counter()
    with OfflineErgo6VM() as vm:
        outcomes: list[VmCaseOutcome] = []
        outcomes.extend(_run_t1_vm_cases(vm, all_checks, srcs, trees))
        outcomes.extend(_run_t2_vm_cases(vm, all_checks, srcs, trees))
        outcomes.extend(_run_t3_vm_cases(vm, all_checks, srcs, trees))
        outcomes.extend(_run_t4_vm_cases(vm, all_checks, srcs, trees))
        jar_sha = vm.jar_sha256
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    executed_ids = {o.check_id for o in outcomes}
    missing = sorted(expected_vm_ids - executed_ids)
    artifacts = [o for o in outcomes if not o.confirmed]
    zero_days = [o for o in outcomes if o.classification == "CONFIRMED 0-DAY (REAL L1 EXPLOIT)"]
    dust_locks = [o for o in outcomes if o.classification == "CONFIRMED DUST-LOCK STATE"]
    secondary = [o for o in outcomes if o.classification == "CONFIRMED SECONDARY L1 FINDING"]
    traps = [o for o in outcomes if "TRAP" in o.classification]
    behavioral = [o for o in outcomes if o.classification == "CONFIRMED BEHAVIORAL / ORIGINATION BOUNDARY"]

    print(f"Ergo VM        : unmodified ergo-6.0.8.jar (sha256={jar_sha[:16]}...)")
    print(f"VM targets hit : {len(expected_vm_ids & executed_ids)}/{len(expected_vm_ids)} (total vectors executed: {len(outcomes)})")
    print(f"Confirmed      : {sum(o.confirmed for o in outcomes)}/{len(outcomes)} | Modeling artifacts: {len(artifacts)} | Runtime: {elapsed_ms:.1f} ms")
    print("-" * 108)
    print(f"{'CHECK_ID':<26} {'STATUS':<4} {'CLASSIFICATION':<44} {'ERGO 6.0.8 RESULT'}")
    print("-" * 108)
    for o in outcomes:
        mark = "OK" if o.confirmed else "FAIL"
        print(f"{o.check_id:<26} {mark:<4} {o.classification:<44} {o.vm_summary[:52]}")
    print("-" * 108)
    if missing:
        print(f"WARNING: missing vm_target checks: {missing}")

    return {
        "ergo_jar": str(DEFAULT_ERGO_JAR),
        "ergo_jar_sha256": jar_sha,
        "vm_targets_expected": len(expected_vm_ids),
        "vm_targets_executed": len(expected_vm_ids & executed_ids),
        "total_vectors_executed": len(outcomes),
        "confirmed_count": sum(o.confirmed for o in outcomes),
        "modeling_artifacts": len(artifacts),
        "missing_vm_targets": missing,
        "counts_by_class": {
            "confirmed_0day_vectors": len(zero_days),
            "confirmed_secondary_l1_findings": len(secondary),
            "confirmed_dust_lock_vectors": len(dust_locks),
            "confirmed_overflow_traps": len(traps),
            "confirmed_behavioral_boundaries": len(behavioral),
        },
        "elapsed_ms": round(elapsed_ms, 2),
        "outcomes": [o.to_dict() for o in outcomes],
    }


def main() -> int:
    summary = run_vm_counterexample_loop()
    return 0 if summary["modeling_artifacts"] == 0 and not summary["missing_vm_targets"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
