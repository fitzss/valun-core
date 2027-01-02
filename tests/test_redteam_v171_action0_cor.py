"""Red-team Ergo 6.0.8 Sigma-VM audit of V17 Action 0 patch 04 (29-bit COR surplus proof & tenor cap).

Exercises `contracts/v17_btc_spv_batch_dark_bank.es` directly against the real unmodified
`/home/fitz/ergo-mainnet/ergo-6.0.8.jar` offline Sigma VM (`/script/executeWithContext`,
`treeVersion=1`), verifying:
  - Strict ERG and token conservation on every positive fixture (`assert_fixture_balanced`).
  - Exact SigmaProp AST structure (exact `COR` counts, exact `ProveDlog` leaf pubkeys,
    and real pure-Python Ergo L1 Sigma proving/verifying over `tx_bytes_to_sign`).
  - Valid positive solvency proofs across single-bill, multi-bill batch, zero-surplus,
    zero-free-reserve, max 29-bit surplus, `bigSolvent` boundary, max batch `k=8`,
    and exact `HEIGHT + 21600` tenor cap.
  - Adversarial bypass rejections: under-collateralized negative surplus (both direct
    equation failures and equation-balanced `H`-contaminated `rSumPt` / `surpBits`
    attacks), wrong `surpBits` count (`0`, `24`, `28`, `30`), forged out-of-range
    `surpBits` bit (both unbalanced and carry-compensated `b=2` / `b=-5`), `freeRes < 0`
    (including `-1` division-truncation trap), sub-100,000 nanoERG quantization rounding
    edge cases (`freeQuant`), `bigSolvent` boundary minus 1 and `Long` overflow,
    forged/missing `rSumPt`, maturity `== HEIGHT` / `HEIGHT - 1` / `HEIGHT + 21601` /
    `2147481488` / negative signed-long / mixed-batch poisoning, and backdated
    `selfOut.creationInfo._1` zero-block Action 2 abandonment bypass via Action 0 & Action 8.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from copy import deepcopy
from typing import Any

import pytest

from contracts._vm_proof_helpers import (
    RANGE24_UNIT_NANOERG,
    assert_fixture_balanced,
    assert_sigma_prop_exact,
    build_l1_range24_bit_commitments,
    collect_dlogs,
    count_cor_nodes,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_sigma_prover import (
    compute_tx_id,
    prove_cand_dlog_sigma,
    prove_cor_dlog_sigma,
    prove_dlog_sigma,
    tx_bytes_to_sign,
    verify_cand_dlog_sigma,
    verify_cor_dlog_sigma,
    verify_dlog_sigma,
)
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
from valun_core.schnorr import G, KeyPair, N, P, _point_add, _point_mul, decode_point, encode_point
from valun_core.treasury import OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import (
    H_POINT,
    StealthIdentity,
    create_shielded_dark_pool_bill,
    pedersen_commit,
    recover_stealth_spend_keypair,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
V17_BANK_PATH = CONTRACTS_DIR / "v17_btc_spv_batch_dark_bank.es"

UNIT = RANGE24_UNIT_NANOERG  # 100_000 nanoERG
MAX_BILL_FACE = ((1 << 24) - 1) * UNIT  # 1_677_721_500_000 nanoERG
MAX_SURP_29 = ((1 << 29) - 1) * UNIT  # 53_687_091_100_000 nanoERG
MAX_TENOR = 21_600
MAX_SAFE_MATURITY = 2_147_481_487
ABANDON_BLOCKS = 43_200
CREATION_HEIGHT_TOLERANCE = 5

H_UNIT = _point_mul(UNIT, H_POINT)
assert H_UNIT is not None
NEG_H_UNIT = (H_UNIT[0], (-H_UNIT[1]) % P)
IDENTITY_HEX = "00" * 33

# Deterministic synthetic fixture keys & IDs (zero live box IDs or real secrets).
COLD_KP = KeyPair.from_seed(b"rt08-v171-owner-cold")
HOT_KP = KeyPair.from_seed(b"rt08-v171-bank-hot")
ALT_HOT_KP = KeyPair.from_seed(b"rt08-v171-bank-hot-rotated")
SPONSOR_KP = KeyPair.from_seed(b"rt08-v171-sponsor")
DR_KP = KeyPair.from_seed(b"rt08-v171-delta-r")
TREASURY_PK = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
KEYS_99 = COLD_KP.pubkey + HOT_KP.pubkey + TREASURY_PK

VAULT_NFT_ID = "a1" * 32
BILL_AUTH_ID = "b2" * 32
RELAY_NFT_ID = "c3" * 32
AVL_0 = blake2b256(b"rt08-v171-avl-0")
AVL_1 = blake2b256(b"rt08-v171-avl-1")
DEFAULT_HEIGHT = 1_940_000
MIN_FLOOR = 2_000_000
SWEEP_BUFFER = 3_000_000
MAX_ACTIVE_BILLS = 100
BILL_DEPOSIT = 1_500_000
MINER_FEE = 1_000_000


def _resolve_ergo_jar() -> pathlib.Path:
    env_jar = os.getenv("ERGO_JAR")
    if env_jar:
        return pathlib.Path(env_jar)
    return pathlib.Path("/home/fitz/ergo-mainnet/ergo-6.0.8.jar")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Ergo6OfflineVM:
    """Isolated loopback-only Ergo 6.0.8 Sigma VM harness."""

    def __init__(self, jar_path: pathlib.Path) -> None:
        self.jar_path = jar_path
        self.api_port = _free_port()
        self.p2p_port = _free_port()
        self.api_key = "rt08-offline-ergo6-vm"
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self.app_version: str = ""

    def http_json(self, method: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 20.0) -> tuple[int, Any]:
        url = f"http://127.0.0.1:{self.api_port}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"api_key": self.api_key, "Content-Type": "application/json"}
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

    def start(self) -> None:
        if not self.jar_path.exists():
            raise RuntimeError(f"Real Ergo 6.0.8 JAR required at {self.jar_path}")
        self._tmpdir = tempfile.TemporaryDirectory(prefix="rt08-ergo6-vm-")
        tp = pathlib.Path(self._tmpdir.name)
        (tp / "data").mkdir(parents=True, exist_ok=True)
        api_key_hash = hashlib.blake2b(self.api_key.encode("utf-8"), digest_size=32).hexdigest()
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
    bindAddress = "127.0.0.1:{self.p2p_port}"
    knownPeers = []
    upnpEnabled = false
    maxConnections = 0
  }}
  restApi {{
    bindAddress = "127.0.0.1:{self.api_port}"
    apiKeyHash = "{api_key_hash}"
  }}
}}
""".strip(),
            encoding="utf-8",
        )
        self._proc = subprocess.Popen(
            ["java", "-Xmx1G", "-jar", str(self.jar_path), "--mainnet", "-c", str(conf_path)],
            cwd=str(tp),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                raise RuntimeError(f"Ergo 6.0.8 node exited early with code {self._proc.returncode}")
            st, info = self.http_json("GET", "/info", timeout=3.0)
            if st == 200 and isinstance(info, dict):
                self.app_version = str(info.get("appVersion") or "").strip()
                if self.app_version != "6.0.8":
                    raise RuntimeError(f"Expected Ergo appVersion 6.0.8, got {self.app_version!r}")
                return
            time.sleep(0.4)
        raise RuntimeError("Timed out waiting for offline Ergo 6.0.8 REST API")

    def stop(self) -> None:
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

    def execute(self, script_src: str, ctx: dict[str, Any], *, tree_version: int = 1) -> tuple[int, Any]:
        return self.http_json(
            "POST",
            "/script/executeWithContext",
            {
                "script": script_src,
                "treeVersion": tree_version,
                "context": ctx,
                "env": {},
                "namedConstants": {},
            },
        )


@pytest.fixture(scope="module")
def ergo_vm() -> Ergo6OfflineVM:
    vm = Ergo6OfflineVM(_resolve_ergo_jar())
    vm.start()
    try:
        yield vm
    finally:
        vm.stop()


@pytest.fixture(scope="module")
def v17_env() -> dict[str, Any]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    contracts = manifest["contracts"]
    bank_entry = contracts["v17_btc_spv_batch_dark_bank.es"]
    bill_entry = contracts["v17_batchable_dark_pool_bill.es"]
    v14_entry = contracts["v14_btc_settled_real_bill.es"]
    v17_bill_hash = blake2b256(bytes.fromhex(bill_entry["ergo_tree_hex"]))
    v14_bill_hash = blake2b256(bytes.fromhex(v14_entry["ergo_tree_hex"]))
    triple_pins96 = v17_bill_hash + v14_bill_hash + bytes.fromhex(RELAY_NFT_ID)
    bank_src = V17_BANK_PATH.read_text(encoding="utf-8")
    return {
        "bank_src": bank_src,
        "bank_tree": bank_entry["ergo_tree_hex"],
        "bill_tree": bill_entry["ergo_tree_hex"],
        "triple_pins96": triple_pins96,
    }


def _bit_commitments_with_secrets(
    value_nanoerg: int,
    blinding_r: int,
    *,
    bit_length: int,
    seed_tag: bytes,
) -> tuple[list[bytes], list[tuple[int, int]]]:
    """Deterministic MSB-first Pedersen bit commitments + (bit_val, bit_blinding) witness pairs."""
    if value_nanoerg < 0 or (value_nanoerg % UNIT) != 0:
        raise ValueError(f"value_nanoerg ({value_nanoerg}) must be non-negative multiple of {UNIT}")
    q = value_nanoerg // UNIT
    if q >= (1 << bit_length):
        raise ValueError(f"quantized value {q} exceeds 2^{bit_length}")

    bit_r: list[int] = []
    for i in range(bit_length - 1):
        h = blake2b256(seed_tag + i.to_bytes(4, "big"))
        ri = (int.from_bytes(h, "big") % (N - 1)) + 1
        bit_r.append(ri)
    weighted = sum((ri << i) for i, ri in enumerate(bit_r)) % N
    inv_top = pow(1 << (bit_length - 1), N - 2, N)
    r_last = ((blinding_r - weighted) * inv_top) % N
    if r_last == 0:
        bit_r[0] = (bit_r[0] + 1) % (N - 1) + 1
        weighted = sum((ri << i) for i, ri in enumerate(bit_r)) % N
        r_last = ((blinding_r - weighted) * inv_top) % N
    bit_r.append(r_last)

    lsb_pts: list[bytes] = []
    lsb_wit: list[tuple[int, int]] = []
    for i in range(bit_length):
        bi = (q >> i) & 1
        pt = _point_mul(bit_r[i], G)
        if bi == 1:
            pt = _point_add(pt, H_UNIT)
        assert pt is not None
        lsb_pts.append(encode_point(pt))
        lsb_wit.append((bi, bit_r[i]))

    msb_pts = list(reversed(lsb_pts))
    msb_wit = list(reversed(lsb_wit))

    # Self-verify exact Horner reconstruction matches pedersen_commit(value_nanoerg, blinding_r).
    acc = decode_point(msb_pts[0])
    for cb in msb_pts[1:]:
        acc = _point_add(_point_add(acc, acc), decode_point(cb))
    c_expected, _ = pedersen_commit(value_nanoerg, blinding_r)
    assert acc is not None and encode_point(acc) == c_expected
    return msb_pts, msb_wit


def _extract_cor_pairs(ast: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract all binary COR(ProveDlog(left), ProveDlog(right)) hex pubkey pairs from a SigmaProp AST."""
    pairs: list[tuple[str, str]] = []
    if not isinstance(ast, dict):
        return pairs
    op = ast.get("op")
    args = ast.get("args", [])
    if op in (151, -105) and len(args) == 2 and all(isinstance(a, dict) and "h" in a for a in args):
        pairs.append((str(args[0]["h"]).lower(), str(args[1]["h"]).lower()))
        return pairs
    for a in args:
        pairs.extend(_extract_cor_pairs(a))
    return pairs


def _extract_top_level_dlogs(ast: dict[str, Any]) -> set[str]:
    """Extract standalone ProveDlog pubkeys outside COR clauses."""
    out: set[str] = set()
    if not isinstance(ast, dict):
        return out
    op = ast.get("op")
    if op in (151, -105):
        return out
    if op in (-51, 205) and "h" in ast and "u" not in ast:
        out.add(str(ast["h"]).lower())
        return out
    for a in ast.get("args", []):
        out.update(_extract_top_level_dlogs(a))
    return out


def _make_vault_box(
    env: dict[str, Any],
    *,
    value: int,
    active: int,
    c_liab: bytes,
    auth_supply: int,
    creation_height: int,
    min_floor: int = MIN_FLOOR,
    max_bills: int = MAX_ACTIVE_BILLS,
    settled: int = 0,
    btc_settled: int = 0,
    last_sweep_h: int = DEFAULT_HEIGHT - 50,
    avl: bytes = AVL_0,
    keys99: bytes = KEYS_99,
    tx_hex: str = "11" * 32,
    index: int = 0,
) -> dict[str, Any]:
    return make_ergo_box(
        value=value,
        ergo_tree_hex=env["bank_tree"],
        creation_height=creation_height,
        assets=[
            {"tokenId": VAULT_NFT_ID, "amount": 1},
            {"tokenId": BILL_AUTH_ID, "amount": auth_supply},
        ],
        registers={
            "R4": sigma_coll_byte(keys99),
            "R5": sigma_coll_long([min_floor, SWEEP_BUFFER, max_bills, active, settled, btc_settled, last_sweep_h]),
            "R6": sigma_group_element(c_liab),
            "R7": sigma_coll_byte(env["triple_pins96"]),
            "R8": sigma_coll_byte(avl),
        },
        tx_id_hex=tx_hex,
        index=index,
    )


def _make_bill_box(
    env: dict[str, Any],
    *,
    face: int,
    blinding: int,
    maturity: int,
    creation_height: int,
    seed: bytes,
    tx_hex: str,
    index: int,
    r8_override: bytes | None = None,
) -> tuple[dict[str, Any], bytes, list[bytes], list[tuple[int, int]]]:
    sid = StealthIdentity.from_seed(seed)
    safe_mat = maturity if 0 < maturity <= MAX_SAFE_MATURITY else DEFAULT_HEIGHT + 100
    sh = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=sid.spend_kp.pubkey,
        recipient_view_pubkey33=sid.view_kp.pubkey,
        amount_nanoerg=face if face > 0 else UNIT,
        work_spec=f"rt08-{seed.hex()}",
        maturity_height=safe_mat,
    )
    pub = sh["public_onchain_box_registers"]
    c_b, _ = pedersen_commit(face, blinding)
    ring_pks = [bytes.fromhex(x) for x in pub["R7_acceptance_ring_pubkeys_hex"]]
    if r8_override is not None:
        r8_bytes = r8_override
    else:
        tail24 = bytes.fromhex(pub["R8_salted_spec_hash_hex"])[8:]
        r8_bytes = maturity.to_bytes(8, "big", signed=True) + tail24
    regs = {
        "R4": sigma_coll_byte(bytes.fromhex(pub["R4_ephemeral_pubkey_hex"])),
        "R5": sigma_group_element(bytes.fromhex(pub["R5_stealth_one_time_pubkey_hex"])),
        "R6": sigma_group_element(c_b),
        "R7": sigma_coll_group_element(ring_pks),
        "R8": sigma_coll_byte(r8_bytes),
        "R9": sigma_coll_byte(bytes.fromhex(pub["R9_encrypted_viewing_note_hex"])),
    }
    box = make_ergo_box(
        value=BILL_DEPOSIT,
        ergo_tree_hex=env["bill_tree"],
        creation_height=creation_height,
        assets=[{"tokenId": BILL_AUTH_ID, "amount": 1}],
        registers=regs,
        tx_id_hex=tx_hex,
        index=index,
    )
    bits24, wit24 = _bit_commitments_with_secrets(face, blinding, bit_length=24, seed_tag=b"bill:" + seed)
    return box, c_b, bits24, wit24


def _build_action0_fixture(
    env: dict[str, Any],
    *,
    vault_value: int,
    bill_faces: list[int],
    existing_active: int = 0,
    existing_liab: int = 0,
    min_floor: int = MIN_FLOOR,
    max_bills: int = MAX_ACTIVE_BILLS,
    height: int = DEFAULT_HEIGHT,
    vault_in_creation_height: int | None = None,
    vault_out_creation_height: int | None = None,
    maturities: list[int] | None = None,
    r8_overrides: list[bytes | None] | None = None,
    include_surp_vars: bool | None = None,
    surp_bit_length: int = 29,
    surp_value_override: int | None = None,
    rsum_pt_override: bytes | None = None,
    vault_out_value: int | None = None,
) -> dict[str, Any]:
    """Build a strictly balanced Action 0 Ergo 6.0.8 execution context + prover witnesses."""
    k = len(bill_faces)
    assert k >= 1
    in_ch = height - 10 if vault_in_creation_height is None else vault_in_creation_height
    out_ch = height if vault_out_creation_height is None else vault_out_creation_height
    out_val = vault_value if vault_out_value is None else vault_out_value

    r_old = (int.from_bytes(blake2b256(b"rt08-r-old"), "big") % (N - 1)) + 1
    c_old, _ = pedersen_commit(existing_liab, r_old)
    dr_scalar = int.from_bytes(DR_KP.secret_bytes, "big")

    auth_in = max(100, existing_active + k + 10)
    vault_in = _make_vault_box(
        env,
        value=vault_value,
        active=existing_active,
        c_liab=c_old,
        auth_supply=auth_in,
        creation_height=in_ch,
        min_floor=min_floor,
        max_bills=max_bills,
        last_sweep_h=max(0, height - 50),
        avl=AVL_0,
        tx_hex="10" * 32,
        index=0,
    )

    bill_boxes: list[dict[str, Any]] = []
    range_bits: list[bytes] = []
    range_wits: list[tuple[int, int]] = []
    r_bills_sum = 0
    for idx, face in enumerate(bill_faces):
        seed = f"rt08-bill-{idx}-{face}".encode("utf-8")
        r_b = (int.from_bytes(blake2b256(b"rb:" + seed), "big") % (N - 1)) + 1
        mat = (height + 100) if maturities is None else maturities[idx]
        r8_ov = None if r8_overrides is None else r8_overrides[idx]
        b_box, _, b_bits, b_wits = _make_bill_box(
            env,
            face=face,
            blinding=r_b,
            maturity=mat,
            creation_height=out_ch,
            seed=seed,
            tx_hex=f"{0x30 + idx:02x}" * 32,
            index=idx + 1,
            r8_override=r8_ov,
        )
        bill_boxes.append(b_box)
        range_bits.extend(b_bits)
        range_wits.extend(b_wits)
        r_bills_sum = (r_bills_sum + r_b) % N

    total_liab = existing_liab + sum(bill_faces)
    r_out = (r_old + r_bills_sum + dr_scalar) % N
    c_out, _ = pedersen_commit(total_liab, r_out)

    vault_out = _make_vault_box(
        env,
        value=out_val,
        active=existing_active + k,
        c_liab=c_out,
        auth_supply=auth_in - k,
        creation_height=out_ch,
        min_floor=min_floor,
        max_bills=max_bills,
        last_sweep_h=max(0, height - 50),
        avl=AVL_1,
        tx_hex="20" * 32,
        index=0,
    )

    fee_box = make_ergo_box(
        value=MINER_FEE,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=out_ch,
        tx_id_hex="44" * 32,
        index=k + 1,
    )
    sponsor_needed = (out_val - vault_value) + k * BILL_DEPOSIT + MINER_FEE
    assert sponsor_needed > 0
    sponsor_box = make_ergo_box(
        value=sponsor_needed,
        ergo_tree_hex=p2pk_ergo_tree_hex(SPONSOR_KP.pubkey),
        creation_height=max(0, height - 10),
        tx_id_hex="45" * 32,
        index=1,
    )

    free_res = out_val - min_floor
    free_quant = int(free_res / UNIT) * UNIT  # Scala/JVM truncates toward zero
    big_solvent = free_res >= (existing_active + k) * MAX_BILL_FACE
    add_surp = (not big_solvent) if include_surp_vars is None else include_surp_vars

    ext: dict[str, str] = {
        "0": sigma_byte(0),
        "1": sigma_group_element(DR_KP.pubkey),
        "3": sigma_coll_group_element(range_bits),
    }

    surp_bits: list[bytes] = []
    surp_wits: list[tuple[int, int]] = []
    r_sum_scalar: int | None = None
    r_sum_pt: bytes | None = None

    if add_surp:
        surp_val = (free_quant - total_liab) if surp_value_override is None else surp_value_override
        r_surp = (int.from_bytes(blake2b256(b"rt08-r-surp" + str(surp_val).encode()), "big") % (N - 1)) + 1
        if surp_bit_length == 0:
            surp_bits = []
            surp_wits = []
            r_sum_scalar = r_out
        else:
            surp_bits, surp_wits = _bit_commitments_with_secrets(
                surp_val, r_surp, bit_length=surp_bit_length, seed_tag=b"surp:" + str(surp_val).encode()
            )
            r_sum_scalar = (r_out + r_surp) % N
            if r_sum_scalar == 0:
                r_sum_scalar = 1
        r_sum_pt = rsum_pt_override if rsum_pt_override is not None else encode_point(_point_mul(r_sum_scalar, G))
        ext["4"] = sigma_coll_group_element(surp_bits)
        ext["5"] = sigma_group_element(r_sum_pt)

    inputs = [vault_in, sponsor_box]
    outputs = [vault_out, *bill_boxes, fee_box]
    ctx = make_ergo_like_context(
        height=height,
        boxes_to_spend=inputs,
        outputs=outputs,
        self_index=0,
        extension=ext,
    )
    return {
        "ctx": ctx,
        "vault_in": vault_in,
        "vault_out": vault_out,
        "inputs": inputs,
        "outputs": outputs,
        "ext": ext,
        "big_solvent": big_solvent,
        "free_res": free_res,
        "free_quant": free_quant,
        "total_liab": total_liab,
        "r_out": r_out,
        "range_bits": range_bits,
        "range_wits": range_wits,
        "surp_bits": surp_bits,
        "surp_wits": surp_wits,
        "r_sum_scalar": r_sum_scalar,
        "r_sum_pt": r_sum_pt,
        "c_out": c_out,
    }


def _assert_vm_rejected(vm: Ergo6OfflineVM, src: str, ctx: dict[str, Any], *, allow_vm_error: bool = False) -> dict[str, Any]:
    st, resp = vm.execute(src, ctx)
    if allow_vm_error and st == 400:
        return {"status": st, "error": resp}
    assert st == 200 and isinstance(resp, dict), f"Unexpected VM HTTP {st}: {resp}"
    ast = resp["value"]
    assert ast == {"op": -46, "condition": False}, f"Expected TrivialProp(False), got: {str(ast)[:400]}"
    return resp


def _assert_positive_and_sign(vm: Ergo6OfflineVM, src: str, fx: dict[str, Any]) -> dict[str, Any]:
    """Execute on real Ergo 6.0.8 VM, check exact AST, and verify real L1 Sigma proofs for every leaf."""
    ctx = fx["ctx"]
    assert_fixture_balanced(ctx)
    st, resp = vm.execute(src, ctx)
    assert st == 200 and isinstance(resp, dict), f"VM HTTP {st}: {resp}"
    ast = resp["value"]
    k = len(fx["outputs"]) - 2
    expected_cors = 24 * k + (0 if fx["big_solvent"] else 29)
    required_dlogs = {HOT_KP.pubkey.hex(), DR_KP.pubkey.hex()}
    if not fx["big_solvent"]:
        assert fx["r_sum_pt"] is not None
        required_dlogs.add(fx["r_sum_pt"].hex())

    assert assert_sigma_prop_exact(ast, required_dlogs=required_dlogs, min_cor_count=expected_cors)
    assert count_cor_nodes(ast) == expected_cors
    assert _extract_top_level_dlogs(ast) == required_dlogs

    # Cryptographically prove and verify every standalone ProveDlog and every COR bit clause!
    tx_obj = {
        "inputs": [
            {"boxId": b["boxId"], "extension": fx["ext"] if i == 0 else {}}
            for i, b in enumerate(fx["inputs"])
        ],
        "dataInputs": [],
        "outputs": fx["outputs"],
    }
    msg = tx_bytes_to_sign(tx_obj)
    assert len(compute_tx_id(tx_obj)) == 64

    dlog_secrets = [HOT_KP.secret_bytes, DR_KP.secret_bytes]
    dlog_pks = [HOT_KP.pubkey, DR_KP.pubkey]
    if not fx["big_solvent"]:
        assert fx["r_sum_scalar"] is not None and fx["r_sum_pt"] is not None
        dlog_secrets.append(fx["r_sum_scalar"].to_bytes(32, "big"))
        dlog_pks.append(fx["r_sum_pt"])
    cand_sig = prove_cand_dlog_sigma(dlog_secrets, msg)
    assert verify_cand_dlog_sigma(dlog_pks, msg, cand_sig) is True

    cor_pairs = _extract_cor_pairs(ast)
    assert len(cor_pairs) == expected_cors
    all_wits = fx["range_wits"] + ([] if fx["big_solvent"] else fx["surp_wits"])
    assert len(all_wits) == expected_cors
    for (left_hex, right_hex), (bit_val, r_scalar) in zip(cor_pairs, all_wits, strict=True):
        ring = [bytes.fromhex(left_hex), bytes.fromhex(right_hex)]
        cor_sig = prove_cor_dlog_sigma(bit_val, r_scalar.to_bytes(32, "big"), ring, msg)
        assert verify_cor_dlog_sigma(ring, msg, cor_sig) is True
    return resp


def _assert_dlog_or_cand_signed(
    ctx: dict[str, Any],
    ast: dict[str, Any],
    secrets: list[bytes],
    pubkeys: list[bytes],
) -> None:
    """Verify exact ProveDlog/CAND AST leaves and sign/verify over consensus tx_bytes_to_sign."""
    assert count_cor_nodes(ast) == 0
    assert _extract_top_level_dlogs(ast) == {pk.hex() for pk in pubkeys}
    tx_obj = ctx["spendingTransaction"]
    msg = tx_bytes_to_sign(tx_obj)
    assert len(compute_tx_id(tx_obj)) == 64
    wrong_pk = HOT_KP.pubkey if pubkeys[0] != HOT_KP.pubkey else COLD_KP.pubkey
    if len(secrets) == 1:
        sig = prove_dlog_sigma(secrets[0], msg)
        assert verify_dlog_sigma(pubkeys[0], msg, sig) is True
        assert verify_dlog_sigma(wrong_pk, msg, sig) is False
    else:
        sig = prove_cand_dlog_sigma(secrets, msg)
        assert verify_cand_dlog_sigma(pubkeys, msg, sig) is True
        assert verify_cand_dlog_sigma([wrong_pk, *pubkeys[1:]], msg, sig) is False


# ---------------------------------------------------------------------------
# 1. Valid Positive Solvency Proofs (Real Ergo 6.0.8 VM + Real Sigma Signing)
# ---------------------------------------------------------------------------


def test_pos_valid_single_and_batch_solvency_proofs(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]) -> None:
    """Valid 29-bit COR surplus proofs pass for k=1, k=2 with prior liabilities, zero surplus, and k=8."""
    # Single bill: freeRes = 5.5M, L_total = 1.0M, surplus = 4.5M -> 24 + 29 = 53 CORs
    fx1 = _build_action0_fixture(v17_env, vault_value=7_500_000, bill_faces=[1_000_000])
    assert fx1["big_solvent"] is False
    r1 = _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx1)
    assert r1["cost"] > 0

    # Batch k=2 on top of existing activeBills=1 (L_old=1.5M), L_new=4.5M, surplus=1.0M -> 48 + 29 = 77 CORs
    fx2 = _build_action0_fixture(
        v17_env,
        vault_value=7_500_000,
        existing_active=1,
        existing_liab=1_500_000,
        bill_faces=[1_000_000, 2_000_000],
    )
    assert fx2["big_solvent"] is False
    r2 = _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx2)
    assert r2["cost"] > r1["cost"]

    # Zero exact surplus (freeRes == L_total == 2.5M, surplus == 0 -> all 29 surplus bits are 0)
    fx_zero = _build_action0_fixture(v17_env, vault_value=4_500_000, bill_faces=[2_500_000])
    assert fx_zero["free_quant"] - fx_zero["total_liab"] == 0
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_zero)

    # Max batch k=8 + 29-bit surplus (192 + 29 = 221 CORs) stays well under Ergo block cost ceiling
    fx8 = _build_action0_fixture(v17_env, vault_value=12_000_000, bill_faces=[1_000_000] * 8)
    assert fx8["big_solvent"] is False
    r8 = _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx8)
    assert r8["cost"] < 500_000


def test_pos_max_29bit_surplus_and_zero_free_res(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]) -> None:
    """Exercise 0-surplus/0-freeQuant (pedersenH.exp(0)) and exact max 29-bit surplus (2^29 - 1) * 100_000."""
    # freeRes == 0, L_total == 0 -> pedersenH.exp(0.toBigInt) identity branch
    fx_zero_res = _build_action0_fixture(v17_env, vault_value=MIN_FLOOR, bill_faces=[0])
    assert fx_zero_res["free_res"] == 0 and fx_zero_res["free_quant"] == 0
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_zero_res)

    # Exact max 29-bit surplus: activeBills=32, k=1 => 33 * MAX_BILL = 55,364.8095 ERG > freeRes = 53,687.1911 ERG
    # so bigSolvent is False and surplus == (2^29 - 1) * 100_000 (all 29 bits = 1).
    free_res_max = MAX_SURP_29 + 1_000_000
    assert free_res_max < 33 * MAX_BILL_FACE
    fx_max29 = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + free_res_max,
        existing_active=32,
        existing_liab=500_000,
        bill_faces=[500_000],
    )
    assert fx_max29["big_solvent"] is False
    assert fx_max29["free_quant"] - fx_max29["total_liab"] == MAX_SURP_29
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_max29)


# ---------------------------------------------------------------------------
# 2. Adversarial Vector 1: Under-Collateralized Underwriting (Negative Surplus)
# ---------------------------------------------------------------------------


def test_adv_undercollateralized_negative_surplus_rejected(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]) -> None:
    """Under-collateralized issuance (L_total > freeQuant) cannot pass or be signed under any witness strategy."""
    # freeRes = 5_500_000, bill = 6_000_000 => deficit = 500_000 (negative surplus)
    # 1a: Missing var #4 / var #5
    fx_missing = _build_action0_fixture(
        v17_env, vault_value=7_500_000, bill_faces=[6_000_000], include_surp_vars=False
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_missing["ctx"])

    # 1b: Honest rSumPt with mismatched non-negative surplus values (0, +500_000, 2^29 - 5 wrap attempt)
    for bad_surp in (0, 500_000, MAX_SURP_29 - 400_000):
        fx_bad = _build_action0_fixture(
            v17_env,
            vault_value=7_500_000,
            bill_faces=[6_000_000],
            include_surp_vars=True,
            surp_value_override=bad_surp,
        )
        _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_bad["ctx"])

    # 1c: Equation-balanced forged rSumPt absorbing deficit (+500_000 * H + (r_out + r_S) * G)
    # Algebraically satisfies outLiab * recon(surpBits) == freeQuant*H + rSumPt,
    # BUT the real Ergo 6.0.8 VM reduces to ProveDlog(forged_rSumPt) where forged_rSumPt
    # has nonzero NUMS H-component (unknown discrete log w.r.t. G -> impossible to sign!).
    fx_rsum = _build_action0_fixture(
        v17_env,
        vault_value=7_500_000,
        bill_faces=[6_000_000],
        include_surp_vars=True,
        surp_value_override=0,
    )
    deficit = 500_000
    honest_rsum_pt = decode_point(fx_rsum["r_sum_pt"])
    forged_rsum_pt = encode_point(_point_add(_point_mul(deficit, H_POINT), honest_rsum_pt))
    assert forged_rsum_pt != fx_rsum["r_sum_pt"]
    ctx_rsum = deepcopy(fx_rsum["ctx"])
    ctx_rsum["extension"]["5"] = sigma_group_element(forged_rsum_pt)
    ctx_rsum["spendingTransaction"]["inputs"][0]["spendingProof"]["extension"]["5"] = sigma_group_element(forged_rsum_pt)
    st, resp = ergo_vm.execute(v17_env["bank_src"], ctx_rsum)
    assert st == 200 and isinstance(resp, dict)
    top_dlogs = _extract_top_level_dlogs(resp["value"])
    assert forged_rsum_pt.hex() in top_dlogs
    # Non-tautological check: honest scalar verifies True for honest r_sum_pt and False for forged_rSumPt
    rsum_msg = tx_bytes_to_sign(ctx_rsum["spendingTransaction"])
    honest_dlog_sig = prove_dlog_sigma(fx_rsum["r_sum_scalar"].to_bytes(32, "big"), rsum_msg)
    assert verify_dlog_sigma(fx_rsum["r_sum_pt"], rsum_msg, honest_dlog_sig) is True
    assert verify_dlog_sigma(forged_rsum_pt, rsum_msg, honest_dlog_sig) is False
    honest_cand_sig = prove_cand_dlog_sigma(
        [HOT_KP.secret_bytes, DR_KP.secret_bytes, fx_rsum["r_sum_scalar"].to_bytes(32, "big")],
        rsum_msg,
    )
    assert verify_cand_dlog_sigma([HOT_KP.pubkey, DR_KP.pubkey, fx_rsum["r_sum_pt"]], rsum_msg, honest_cand_sig) is True
    assert verify_cand_dlog_sigma([HOT_KP.pubkey, DR_KP.pubkey, forged_rsum_pt], rsum_msg, honest_cand_sig) is False

    # 1d: Equation-balanced forged negative bit inside surpBits:
    # Set LSB c_28 = (-500_000)*H + r_28*G while bits 0..27 are 0-bits, keeping honest rSumPt!
    # Equation holds with known dlog for rSumPt, BUT Ergo 6.0.8 VM demands
    # COR(ProveDlog(c_28), ProveDlog(c_28 * negHu)) where BOTH leaves carry nonzero H-components
    # (-500_000*H and -600_000*H), making the COR unsatisfiable!
    fx_negbit = _build_action0_fixture(
        v17_env,
        vault_value=7_500_000,
        bill_faces=[6_000_000],
        include_surp_vars=True,
        surp_value_override=0,
    )
    surp_bits_mut = list(fx_negbit["surp_bits"])
    r_lsb = fx_negbit["surp_wits"][-1][1]
    neg_deficit_h = _point_mul(N - deficit, H_POINT)
    c_lsb_forged = encode_point(_point_add(neg_deficit_h, _point_mul(r_lsb, G)))
    c_lsb_forged_minus_hu = encode_point(_point_add(decode_point(c_lsb_forged), NEG_H_UNIT))
    surp_bits_mut[-1] = c_lsb_forged
    ctx_negbit = deepcopy(fx_negbit["ctx"])
    ctx_negbit["extension"]["4"] = sigma_coll_group_element(surp_bits_mut)
    ctx_negbit["spendingTransaction"]["inputs"][0]["spendingProof"]["extension"]["4"] = sigma_coll_group_element(
        surp_bits_mut
    )
    st2, resp2 = ergo_vm.execute(v17_env["bank_src"], ctx_negbit)
    assert st2 == 200 and isinstance(resp2, dict)
    cor_pairs = _extract_cor_pairs(resp2["value"])
    assert (c_lsb_forged.hex(), c_lsb_forged_minus_hu.hex()) in cor_pairs
    # Neither branch equals r_lsb*G (both have nonzero H-component: -5*H_u and -6*H_u)
    r_lsb_g = encode_point(_point_mul(r_lsb, G))
    assert c_lsb_forged != r_lsb_g and c_lsb_forged_minus_hu != r_lsb_g
    # Any attempt to verify a proof generated for (r_lsb*G) against the forged COR pair fails!
    honest_lsb_ring = [r_lsb_g, encode_point(_point_add(decode_point(r_lsb_g), NEG_H_UNIT))]
    negbit_msg = tx_bytes_to_sign(ctx_negbit["spendingTransaction"])
    bogus_cor = prove_cor_dlog_sigma(0, r_lsb.to_bytes(32, "big"), honest_lsb_ring, negbit_msg)
    assert verify_cor_dlog_sigma(honest_lsb_ring, negbit_msg, bogus_cor) is True
    assert verify_cor_dlog_sigma([c_lsb_forged, c_lsb_forged_minus_hu], negbit_msg, bogus_cor) is False


# ---------------------------------------------------------------------------
# 3. Adversarial Vector 2: Wrong `surpBits` Count (0, 24, 28, 30)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_len", [0, 24, 28, 30])
def test_adv_wrong_surpbits_count_rejected(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any], bad_len: int) -> None:
    """Even when surpBits of length 24/28/30 reconstruct to the EXACT honest surplus, VM rejects with False."""
    fx = _build_action0_fixture(
        v17_env,
        vault_value=7_500_000,
        bill_faces=[1_000_000],
        include_surp_vars=True,
        surp_bit_length=bad_len,
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx["ctx"])


# ---------------------------------------------------------------------------
# 4. Adversarial Vector 3: Forged `surpBits` Out-of-Range Bit
# ---------------------------------------------------------------------------


def test_adv_forged_surpbits_out_of_range_bit(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]) -> None:
    """Out-of-range bit commitments (b=2, b=-1) either fail equation directly or yield unsatisfiable COR."""
    # Surplus = 200_000 (quantized = 2 => bit_27 = 1, bit_28 = 0)
    fx = _build_action0_fixture(v17_env, vault_value=3_200_000, bill_faces=[1_000_000])
    assert fx["free_quant"] - fx["total_liab"] == 200_000

    # 3a: Uncompensated mutation of bit_28 to 2*H_u + r_28*G => equation mismatch => TrivialProp(False)
    for bad_mult in (2, N - 1):
        surp_mut = list(fx["surp_bits"])
        r_28 = fx["surp_wits"][-1][1]
        c_bad = encode_point(_point_add(_point_mul(bad_mult * UNIT % N, H_POINT), _point_mul(r_28, G)))
        surp_mut[-1] = c_bad
        ctx_mut = deepcopy(fx["ctx"])
        ctx_mut["extension"]["4"] = sigma_coll_group_element(surp_mut)
        ctx_mut["spendingTransaction"]["inputs"][0]["spendingProof"]["extension"]["4"] = sigma_coll_group_element(
            surp_mut
        )
        _assert_vm_rejected(ergo_vm, v17_env["bank_src"], ctx_mut)

    # 3b: Carry-compensated out-of-range bit: replace (bit_27=1, bit_28=0) with (bit_27=0, bit_28=2).
    # Horner weight 2*0 + 1*2 == 2*1 + 1*0 == 2, so outLiab * recon(surpBits) == freeQuant*H + rSumPt HOLDS!
    # Verify Ergo 6.0.8 VM emits COR(ProveDlog(2*H_u + r_28*G), ProveDlog(1*H_u + r_28*G)) -> unsatisfiable!
    surp_carry = list(fx["surp_bits"])
    r_27 = fx["surp_wits"][-2][1]
    r_28 = fx["surp_wits"][-1][1]
    c_27_zero = encode_point(_point_mul(r_27, G))
    c_28_two = encode_point(_point_add(_point_mul(2 * UNIT, H_POINT), _point_mul(r_28, G)))
    c_28_two_minus_hu = encode_point(_point_add(decode_point(c_28_two), NEG_H_UNIT))
    surp_carry[-2] = c_27_zero
    surp_carry[-1] = c_28_two
    ctx_carry = deepcopy(fx["ctx"])
    ctx_carry["extension"]["4"] = sigma_coll_group_element(surp_carry)
    ctx_carry["spendingTransaction"]["inputs"][0]["spendingProof"]["extension"]["4"] = sigma_coll_group_element(
        surp_carry
    )
    st, resp = ergo_vm.execute(v17_env["bank_src"], ctx_carry)
    assert st == 200 and isinstance(resp, dict)
    cor_pairs = _extract_cor_pairs(resp["value"])
    assert (c_28_two.hex(), c_28_two_minus_hu.hex()) in cor_pairs
    r_28_g = encode_point(_point_mul(r_28, G))
    assert c_28_two != r_28_g and c_28_two_minus_hu != r_28_g
    # Verify COR proof forged using r_28 verifies True on the honest ring and False on the forged ring
    honest_r28_ring = [r_28_g, encode_point(_point_add(decode_point(r_28_g), NEG_H_UNIT))]
    carry_msg = tx_bytes_to_sign(ctx_carry["spendingTransaction"])
    fake_cor = prove_cor_dlog_sigma(0, r_28.to_bytes(32, "big"), honest_r28_ring, carry_msg)
    assert verify_cor_dlog_sigma(honest_r28_ring, carry_msg, fake_cor) is True
    assert verify_cor_dlog_sigma([c_28_two, c_28_two_minus_hu], carry_msg, fake_cor) is False


# ---------------------------------------------------------------------------
# 5. Adversarial Vector 4: `freeRes < 0` (Including `-1` Truncation Trap)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("below_floor", [1, 99_999, 1_000_000])
def test_adv_free_res_negative_rejected(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any], below_floor: int) -> None:
    """When selfOut.value < minFloor (freeRes < 0), including freeRes=-1 where (freeRes/100000)*100000==0, VM rejects."""
    bad_vault_val = MIN_FLOOR - below_floor
    fx = _build_action0_fixture(
        v17_env,
        vault_value=bad_vault_val,
        bill_faces=[0],
        include_surp_vars=True,
        surp_value_override=0,
    )
    assert fx["free_res"] == -below_floor
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx["ctx"])


# ---------------------------------------------------------------------------
# 6. Adversarial Vector 5: Sub-100,000 nanoERG Quantization (`freeQuant`) Edge Cases
# ---------------------------------------------------------------------------


def test_sub100k_quantization_edge_cases(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]) -> None:
    """Verify conservative floor quantization: dust < 100,000 nanoERG cannot be underwritten or rounded up."""
    # Positive: freeRes = 99_999 -> freeQuant = 0, L_total = 0, surplus = 0 -> PASS
    fx_dust0 = _build_action0_fixture(v17_env, vault_value=MIN_FLOOR + 99_999, bill_faces=[0])
    assert fx_dust0["free_res"] == 99_999 and fx_dust0["free_quant"] == 0
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_dust0)

    # Adversarial: freeRes = 99_999 -> attempt to issue 100_000 bill (borrowing 1 nanoERG from minFloor) -> REJECT
    fx_dust_over = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + 99_999,
        bill_faces=[100_000],
        include_surp_vars=True,
        surp_value_override=0,
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_dust_over["ctx"])

    # Positive: freeRes = 100_000 -> exact 1 unit fits -> PASS
    fx_100k = _build_action0_fixture(v17_env, vault_value=MIN_FLOOR + 100_000, bill_faces=[100_000])
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_100k)

    # Positive: freeRes = 1_099_999 (10*unit + 99,999 dust) -> freeQuant = 1_000_000, L = 1_000_000, surp = 0 -> PASS
    fx_1m_dust = _build_action0_fixture(v17_env, vault_value=MIN_FLOOR + 1_099_999, bill_faces=[1_000_000])
    assert fx_1m_dust["free_quant"] == 1_000_000
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_1m_dust)

    # Adversarial: freeRes = 1_099_999 -> attempt L = 1_100_000 (rounding up dust!) -> REJECT
    fx_1m_roundup = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + 1_099_999,
        bill_faces=[1_100_000],
        include_surp_vars=True,
        surp_value_override=0,
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_1m_roundup["ctx"])

    # Adversarial: freeRes = 1_099_999, L = 1_000_000 -> attempt claiming surplus = 100_000 -> REJECT
    fx_1m_bad_surp = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + 1_099_999,
        bill_faces=[1_000_000],
        include_surp_vars=True,
        surp_value_override=100_000,
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_1m_bad_surp["ctx"])


# ---------------------------------------------------------------------------
# 7. Adversarial Vector 6: `bigSolvent` Boundary & Long-Overflow Protection
# ---------------------------------------------------------------------------


def test_big_solvent_boundary_and_overflow_safety(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]) -> None:
    """Exact bigSolvent boundary passes without surpBits; boundary-1 rejects without surpBits; overflow fails closed."""
    # Positive: active=0, k=1, freeRes == 1 * MAX_BILL_FACE (1_677_721_500_000) without var #4/#5 -> PASS
    fx_exact = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + MAX_BILL_FACE,
        bill_faces=[MAX_BILL_FACE],
        include_surp_vars=False,
    )
    assert fx_exact["big_solvent"] is True
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_exact)

    # Positive: active=1, k=2, freeRes == 3 * MAX_BILL_FACE without var #4/#5 -> PASS (48 CORs)
    fx_batch_big = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + 3 * MAX_BILL_FACE,
        existing_active=1,
        existing_liab=MAX_BILL_FACE,
        bill_faces=[1_000_000, 2_000_000],
        include_surp_vars=False,
    )
    assert fx_batch_big["big_solvent"] is True
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_batch_big)

    # Adversarial: freeRes == MAX_BILL_FACE - 1 WITHOUT var #4/#5 -> REJECT
    fx_minus1_nosurp = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + MAX_BILL_FACE - 1,
        bill_faces=[1_000_000],
        include_surp_vars=False,
    )
    assert fx_minus1_nosurp["big_solvent"] is False
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_minus1_nosurp["ctx"])

    # Adversarial: active=1, k=2, freeRes == 3 * MAX_BILL_FACE - 1 WITHOUT var #4/#5 -> REJECT
    fx_batch_minus1 = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + 3 * MAX_BILL_FACE - 1,
        existing_active=1,
        existing_liab=1_000_000,
        bill_faces=[1_000_000, 2_000_000],
        include_surp_vars=False,
    )
    assert fx_batch_minus1["big_solvent"] is False
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_batch_minus1["ctx"])

    # Positive: freeRes == MAX_BILL_FACE - 1 (freeQuant = 1_677_721_400_000) WITH valid 29-bit surpBits -> PASS
    fx_minus1_valid = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + MAX_BILL_FACE - 1,
        bill_faces=[MAX_BILL_FACE - UNIT],
        include_surp_vars=True,
    )
    assert fx_minus1_valid["big_solvent"] is False
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_minus1_valid)

    # Adversarial: freeRes == MAX_BILL_FACE - 1 trying to issue MAX_BILL_FACE (> freeQuant) -> REJECT
    fx_minus1_over = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + MAX_BILL_FACE - 1,
        bill_faces=[MAX_BILL_FACE],
        include_surp_vars=True,
        surp_value_override=0,
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_minus1_over["ctx"])

    # Adversarial: Long multiplication overflow probe in `(activeBills + k) * 1677721500000L`
    # 5_497_559 * 1_677_721_500_000 > Long.MaxValue (9_223_372_036_854_775_807).
    # Must NEVER wrap to a negative Long and falsely set bigSolvent = true!
    fx_overflow = _build_action0_fixture(
        v17_env,
        vault_value=7_500_000,
        existing_active=5_497_558,
        existing_liab=0,
        max_bills=10_000_000,
        bill_faces=[6_000_000],
        include_surp_vars=False,
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_overflow["ctx"], allow_vm_error=True)

    # Adversarial: Negative activeBills (-2 + 1 = -1) must NEVER bypass bigSolvent even with tiny freeRes!
    fx_neg_active = _build_action0_fixture(
        v17_env,
        vault_value=7_500_000,
        existing_active=-2,
        existing_liab=0,
        bill_faces=[6_000_000],
        include_surp_vars=False,
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_neg_active["ctx"])


# ---------------------------------------------------------------------------
# 8. Adversarial Vector 7: Forged / Missing `rSumPt`
# ---------------------------------------------------------------------------


def test_adv_forged_or_missing_rsumpt_rejected(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]) -> None:
    """Wrong, identity, or missing var #5 (`rSumPt`) is rejected by Ergo 6.0.8 VM."""
    # 7a: Random wrong rSumPt (e.g. DR_KP.pubkey instead of (r_out + r_surp)*G)
    fx_wrong = _build_action0_fixture(
        v17_env, vault_value=7_500_000, bill_faces=[1_000_000], rsum_pt_override=DR_KP.pubkey
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_wrong["ctx"])

    # 7b: Group identity ("07" + 33 zero bytes) when r_out + r_surp != 0
    fx_id = _build_action0_fixture(v17_env, vault_value=7_500_000, bill_faces=[1_000_000])
    ctx_id = deepcopy(fx_id["ctx"])
    ctx_id["extension"]["5"] = "07" + IDENTITY_HEX
    ctx_id["spendingTransaction"]["inputs"][0]["spendingProof"]["extension"]["5"] = "07" + IDENTITY_HEX
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], ctx_id)

    # 7c: Missing var #5 when var #4 is present and !bigSolvent
    fx_no5 = _build_action0_fixture(v17_env, vault_value=7_500_000, bill_faces=[1_000_000])
    ctx_no5 = deepcopy(fx_no5["ctx"])
    ctx_no5["extension"].pop("5", None)
    ctx_no5["spendingTransaction"]["inputs"][0]["spendingProof"]["extension"].pop("5", None)
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], ctx_no5)

    # 7d: Surplus exceeding 29 bits (2^29 * 100_000 = 53,687.0912 ERG) while !bigSolvent
    # must fail closed (cannot wrap mod 2^29 to a zero-surplus 29-bit commitment).
    free_res_over29 = MAX_SURP_29 + UNIT + 1_000_000
    assert free_res_over29 < 33 * MAX_BILL_FACE
    fx_over29 = _build_action0_fixture(
        v17_env,
        vault_value=MIN_FLOOR + free_res_over29,
        existing_active=32,
        existing_liab=500_000,
        bill_faces=[500_000],
        include_surp_vars=True,
        surp_value_override=0,
    )
    assert fx_over29["big_solvent"] is False
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_over29["ctx"])


# ---------------------------------------------------------------------------
# 9. Adversarial Vector 8: Maturity & 21,600-Block Max Tenor Cap
# ---------------------------------------------------------------------------


def test_maturity_and_21600_block_tenor_cap(ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]) -> None:
    """Enforce HEIGHT < maturity <= HEIGHT + 21600 && maturity <= 2147481487 on every bill in batch."""
    # Positive boundaries: HEIGHT + 1 and exact HEIGHT + 21600
    for mat in (DEFAULT_HEIGHT + 1, DEFAULT_HEIGHT + MAX_TENOR):
        fx_ok = _build_action0_fixture(v17_env, vault_value=7_500_000, bill_faces=[1_000_000], maturities=[mat])
        _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_ok)

    # Positive near Int.MaxValue ceiling: HEIGHT = MAX_SAFE_MATURITY - 100, mat = MAX_SAFE_MATURITY
    fx_max_safe = _build_action0_fixture(
        v17_env,
        vault_value=7_500_000,
        bill_faces=[1_000_000],
        height=MAX_SAFE_MATURITY - 100,
        maturities=[MAX_SAFE_MATURITY],
    )
    _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_max_safe)

    # Reject: mat == HEIGHT, mat == HEIGHT - 1, mat == 0, mat == HEIGHT + 21601
    for bad_mat in (0, DEFAULT_HEIGHT - 1, DEFAULT_HEIGHT, DEFAULT_HEIGHT + MAX_TENOR + 1):
        fx_bad = _build_action0_fixture(v17_env, vault_value=7_500_000, bill_faces=[1_000_000], maturities=[bad_mat])
        _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_bad["ctx"])

    # Reject: mat == 2147481488 (> MAX_SAFE_MATURITY even though <= HEIGHT + 21600)
    fx_over_safe = _build_action0_fixture(
        v17_env,
        vault_value=7_500_000,
        bill_faces=[1_000_000],
        height=MAX_SAFE_MATURITY - 100,
        maturities=[MAX_SAFE_MATURITY + 1],
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_over_safe["ctx"])

    # Reject: negative signed 64-bit maturity (high bit set in R8[0..8])
    neg_r8 = (b"\x80" + b"\x00" * 7) + b"\xaa" * 24
    fx_neg_mat = _build_action0_fixture(
        v17_env, vault_value=7_500_000, bill_faces=[1_000_000], r8_overrides=[neg_r8]
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_neg_mat["ctx"])

    # Reject: batch of 2 bills where bill 0 is valid and bill 1 violates tenor cap (HEIGHT or HEIGHT + 21601)
    for bad_second in (DEFAULT_HEIGHT, DEFAULT_HEIGHT + MAX_TENOR + 1):
        fx_mix = _build_action0_fixture(
            v17_env,
            vault_value=7_500_000,
            bill_faces=[1_000_000, 1_500_000],
            maturities=[DEFAULT_HEIGHT + 100, bad_second],
        )
        _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_mix["ctx"])


# ---------------------------------------------------------------------------
# 10. Adversarial Vector 9: Backdated `creationInfo._1` Zero-Block Action 2 Bypass
# ---------------------------------------------------------------------------


def test_adv_backdated_creation_height_zero_block_action2_bypass_blocked(
    ergo_vm: Ergo6OfflineVM, v17_env: dict[str, Any]
) -> None:
    """Action 0 and Action 8 must reject backdated successor creationHeight that would immediately unlock Action 2.

    In Ergo L1 consensus, outputs may legally declare any `creationHeight <= HEIGHT`.
    Because patch 04 unlocked Action 2 abandonment at `HEIGHT >= SELF.creationInfo._1 + 43200`,
    any vault transition that fails to bound `selfOut.creationInfo._1 >= HEIGHT - 5` lets
    Action 0 (or `ownerColdPk` ALONE via Action 8) mint a vault successor with
    `creationHeight = HEIGHT - 43200` and drain 100% of reserves via Action 2 in 0 blocks
    while active bills are live.
    """
    backdated_ch = DEFAULT_HEIGHT - ABANDON_BLOCKS

    # 9a: Action 0 MUST reject backdated `selfOut.creationHeight = HEIGHT - 43200` and `HEIGHT - 6`.
    for bad_ch in (backdated_ch, DEFAULT_HEIGHT - CREATION_HEIGHT_TOLERANCE - 1):
        fx_backdated = _build_action0_fixture(
            v17_env,
            vault_value=7_500_000,
            bill_faces=[1_000_000],
            height=DEFAULT_HEIGHT,
            vault_out_creation_height=bad_ch,
        )
        _assert_vm_rejected(ergo_vm, v17_env["bank_src"], fx_backdated["ctx"])

    # 9b: Action 0 MUST accept normal mempool tolerance `HEIGHT - 5` and `HEIGHT`.
    for ok_ch in (DEFAULT_HEIGHT - CREATION_HEIGHT_TOLERANCE, DEFAULT_HEIGHT):
        fx_ok = _build_action0_fixture(
            v17_env,
            vault_value=7_500_000,
            bill_faces=[1_000_000],
            height=DEFAULT_HEIGHT,
            vault_out_creation_height=ok_ch,
        )
        _assert_positive_and_sign(ergo_vm, v17_env["bank_src"], fx_ok)

    # 9c: Action 8 (cold hot-key rotation) MUST reject backdated `out.creationHeight = HEIGHT - 43200` & `HEIGHT - 6`.
    c_active, _ = pedersen_commit(1_000_000, 777)
    vault_active = _make_vault_box(
        v17_env,
        value=7_500_000,
        active=1,
        c_liab=c_active,
        auth_supply=99,
        creation_height=DEFAULT_HEIGHT,
        tx_hex="61" * 32,
    )
    sponsor_fee = make_ergo_box(
        value=MINER_FEE,
        ergo_tree_hex=p2pk_ergo_tree_hex(COLD_KP.pubkey),
        creation_height=DEFAULT_HEIGHT,
        tx_id_hex="62" * 32,
        index=1,
    )
    fee_out = make_ergo_box(
        value=MINER_FEE,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=DEFAULT_HEIGHT,
        tx_id_hex="63" * 32,
        index=1,
    )
    rotated_keys = COLD_KP.pubkey + ALT_HOT_KP.pubkey + TREASURY_PK

    for bad_ch in (backdated_ch, DEFAULT_HEIGHT - CREATION_HEIGHT_TOLERANCE - 1):
        rotated_bad = _make_vault_box(
            v17_env,
            value=7_500_000,
            active=1,
            c_liab=c_active,
            auth_supply=99,
            creation_height=bad_ch,
            keys99=rotated_keys,
            tx_hex="64" * 32,
        )
        ctx_rot_bad = make_ergo_like_context(
            height=DEFAULT_HEIGHT,
            boxes_to_spend=[vault_active, sponsor_fee],
            outputs=[rotated_bad, fee_out],
            self_index=0,
            extension={"0": sigma_byte(8)},
        )
        _assert_vm_rejected(ergo_vm, v17_env["bank_src"], ctx_rot_bad)

    # 9d: Action 8 with fresh creationHeight (`HEIGHT` and `HEIGHT - 5`) still passes with ProveDlog(ownerColdPk).
    for ok_ch in (DEFAULT_HEIGHT - CREATION_HEIGHT_TOLERANCE, DEFAULT_HEIGHT):
        rotated_ok = _make_vault_box(
            v17_env,
            value=7_500_000,
            active=1,
            c_liab=c_active,
            auth_supply=99,
            creation_height=ok_ch,
            keys99=rotated_keys,
            tx_hex="65" * 32,
        )
        ctx_rot_ok = make_ergo_like_context(
            height=DEFAULT_HEIGHT,
            boxes_to_spend=[vault_active, sponsor_fee],
            outputs=[rotated_ok, fee_out],
            self_index=0,
            extension={"0": sigma_byte(8)},
        )
        assert_fixture_balanced(ctx_rot_ok)
        st, resp = ergo_vm.execute(v17_env["bank_src"], ctx_rot_ok)
        assert st == 200 and assert_sigma_prop_exact(resp["value"], exact_single_dlog=COLD_KP.pubkey.hex())
        _assert_dlog_or_cand_signed(ctx_rot_ok, resp["value"], [COLD_KP.secret_bytes], [COLD_KP.pubkey])

    # 9e: Honest Action 2 abandonment window still rejects at creationHeight + 43199 and passes at + 43200.
    cold_sweep_out = make_ergo_box(
        value=vault_active["value"] - MINER_FEE,
        ergo_tree_hex=p2pk_ergo_tree_hex(COLD_KP.pubkey),
        creation_height=DEFAULT_HEIGHT + ABANDON_BLOCKS,
        assets=deepcopy(vault_active["assets"]),
        tx_id_hex="66" * 32,
        index=0,
    )
    ctx_early_abandon = make_ergo_like_context(
        height=DEFAULT_HEIGHT + ABANDON_BLOCKS - 1,
        boxes_to_spend=[vault_active],
        outputs=[cold_sweep_out, fee_out],
        self_index=0,
        extension={"0": sigma_byte(2)},
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], ctx_early_abandon)

    ctx_valid_abandon = make_ergo_like_context(
        height=DEFAULT_HEIGHT + ABANDON_BLOCKS,
        boxes_to_spend=[vault_active],
        outputs=[cold_sweep_out, fee_out],
        self_index=0,
        extension={"0": sigma_byte(2)},
    )
    assert_fixture_balanced(ctx_valid_abandon)
    st_ab, resp_ab = ergo_vm.execute(v17_env["bank_src"], ctx_valid_abandon)
    assert st_ab == 200 and assert_sigma_prop_exact(resp_ab["value"], exact_single_dlog=COLD_KP.pubkey.hex())
    _assert_dlog_or_cand_signed(ctx_valid_abandon, resp_ab["value"], [COLD_KP.secret_bytes], [COLD_KP.pubkey])

    # 9f: Action 7 (unilateral escape hatch) MUST also reject backdated `selfOut.creationHeight`
    # so a bearer exiting one bill cannot unlock Action 2 abandonment early against other active bills.
    esc_height = DEFAULT_HEIGHT + 5000
    esc_maturity = DEFAULT_HEIGHT + 100
    esc_bill_box, esc_c_bill, _, _ = _make_bill_box(
        v17_env,
        face=1_000_000,
        blinding=777,
        maturity=esc_maturity,
        creation_height=DEFAULT_HEIGHT,
        seed=b"rt08-esc-bill",
        tx_hex="67" * 32,
        index=1,
    )
    c_vault_2, _ = pedersen_commit(2_000_000, 999)
    c_vault_rem, _ = pedersen_commit(1_000_000, 999 - 777)
    esc_vault_in = _make_vault_box(
        v17_env,
        value=7_500_000,
        active=2,
        c_liab=c_vault_2,
        auth_supply=98,
        creation_height=DEFAULT_HEIGHT,
        tx_hex="68" * 32,
        index=0,
    )
    esc_vault_out_bad = _make_vault_box(
        v17_env,
        value=6_500_000,
        active=1,
        c_liab=c_vault_rem,
        auth_supply=99,
        settled=1,
        creation_height=esc_height - ABANDON_BLOCKS,
        tx_hex="69" * 32,
        index=0,
    )
    bearer_pk = bytes.fromhex(esc_bill_box["additionalRegisters"]["R5"][2:])
    esc_payout = make_ergo_box(
        value=1_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(bearer_pk),
        creation_height=esc_height,
        tx_id_hex="6a" * 32,
        index=1,
    )
    esc_fee = make_ergo_box(
        value=BILL_DEPOSIT,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=esc_height,
        tx_id_hex="6b" * 32,
        index=2,
    )
    esc_ext = {
        "0": sigma_byte(7),
        "1": sigma_group_element(encode_point(_point_mul(777, G))),
        "2": sigma_long(1_000_000),
    }
    ctx_esc_bad = make_ergo_like_context(
        height=esc_height,
        boxes_to_spend=[esc_vault_in, esc_bill_box],
        outputs=[esc_vault_out_bad, esc_payout, esc_fee],
        self_index=0,
        extension=esc_ext,
    )
    _assert_vm_rejected(ergo_vm, v17_env["bank_src"], ctx_esc_bad)

    esc_vault_out_ok = deepcopy(esc_vault_out_bad)
    esc_vault_out_ok["creationHeight"] = esc_height
    ctx_esc_ok = make_ergo_like_context(
        height=esc_height,
        boxes_to_spend=[esc_vault_in, esc_bill_box],
        outputs=[esc_vault_out_ok, esc_payout, esc_fee],
        self_index=0,
        extension=esc_ext,
    )
    assert_fixture_balanced(ctx_esc_ok)
    st_eok, resp_eok = ergo_vm.execute(v17_env["bank_src"], ctx_esc_ok)
    esc_sid = StealthIdentity.from_seed(b"rt08-esc-bill")
    esc_ephem_r33 = bytes.fromhex(esc_bill_box["additionalRegisters"]["R4"][4:])
    bearer_kp = recover_stealth_spend_keypair(
        spend_secret_bytes=esc_sid.spend_kp.secret_bytes,
        view_secret_bytes=esc_sid.view_kp.secret_bytes,
        ephemeral_r33=esc_ephem_r33,
    )
    assert bearer_kp.pubkey == bearer_pk
    esc_r_pt = encode_point(_point_mul(777, G))
    assert st_eok == 200 and assert_sigma_prop_exact(
        resp_eok["value"],
        required_dlogs={bearer_pk.hex(), esc_r_pt.hex()},
    )
    _assert_dlog_or_cand_signed(
        ctx_esc_ok,
        resp_eok["value"],
        [bearer_kp.secret_bytes, (777).to_bytes(32, "big")],
        [bearer_pk, esc_r_pt],
    )
