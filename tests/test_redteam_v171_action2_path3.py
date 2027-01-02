"""Red-team Ergo 6.0.8 Sigma-VM audit of valun-core PR #13: V17 Action 2 & V17/V15 Path 3.

Exercises `contracts/v17_btc_spv_batch_dark_bank.es` (Action 2: 43,200-block abandonment
recovery window), `contracts/v17_batchable_dark_pool_bill.es` (Path 3: `proveDlog(stealthBenefPk)`
bearer binding, patch 01), and `contracts/v15_zk_dark_pool_bill.es` (Path 3: bearer binding,
patch 01) directly against the real unmodified `/home/fitz/ergo-mainnet/ergo-6.0.8.jar` offline
Sigma VM (`/script/executeWithContext`, `treeVersion=1`).

Verifies:
  - Strict ERG and token conservation on every positive fixture (`assert_fixture_balanced`).
  - Exact SigmaProp AST shape (exact single `ProveDlog(ownerColdPk)` for Action 2; exact
    `CAND(ProveDHTuple(G, ephemR, viewPk, sharedS), ProveDlog(stealthBenefPk))` for Path 3).
  - Real consensus-exact Ergo L1 Sigma proofs over `tx_bytes_to_sign` (56B `ProveDlog` for
    Action 2; 88B `CAND(ProveDHTuple, ProveDlog)` for Path 3, plus 56B bare `ProveDHTuple`
    before-vs-after reproduction of the closed 0.001 ERG third-party rotation DoS).
  - Action 2 abandonment window boundaries (`+0`, `+21600`, `+23760`, `+43199` rejected when
    `activeBills > 0`; `+43200` and beyond accepted; immediate exit when `activeBills == 0`
    including immediately post-Action-7; duplicate vault input rejections; negative `activeBills`,
    Int32 overflow probe, malformed registers, and Action 1/8 clock-backdating rejections).
  - Path 3 bearer binding on V17, tokenized V15, and standalone V15 (old 0.001 ERG DoS closed,
    read-only viewing-key holder blocked from rotating, valid bearer-signed audit passes, forged
    Chaum-Pedersen DH tuple unsatisfiable even with bearer spend key, and every mutated register
    `R4..R9`, missing/wrong-type register, reduced value, token strip/swap/inject/inflate, script
    swap, input-index/merge attack, and malformed context variable rejected).
"""

from __future__ import annotations

import hashlib
import hmac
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
    assert_fixture_balanced,
    assert_sigma_prop_exact,
    collect_dlogs,
    count_cor_nodes,
)
from valun_core.cbor import blake2b256
from valun_core.ergo_sigma_prover import (
    SOUNDNESS_BYTES,
    _ergo_prop_prove_dht,
    _ergo_prop_prove_dlog,
    _fs_cand,
    _fs_leaf,
    compute_tx_id,
    prove_cand_dlog_sigma,
    prove_dht_sigma,
    prove_dlog_sigma,
    tx_bytes_to_sign,
    verify_cand_dlog_sigma,
    verify_dht_sigma,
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
from valun_core.schnorr import (
    G,
    KeyPair,
    N,
    P,
    _nonce_aux_rand,
    _point_add,
    _point_mul,
    decode_point,
    encode_point,
    hedged_nonce_scalar,
    validate_pubkey,
)
from valun_core.treasury import OWNER_TREASURY_PUBKEY_HEX
from valun_core.zk_privacy import (
    StealthIdentity,
    create_shielded_dark_pool_bill,
    decrypt_with_viewing_key,
    pedersen_commit,
    recover_stealth_spend_keypair,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACTS_DIR = ROOT / "contracts"
MANIFEST_PATH = CONTRACTS_DIR / "COMPILED_MANIFEST.json"
V17_BANK_PATH = CONTRACTS_DIR / "v17_btc_spv_batch_dark_bank.es"
V17_BILL_PATH = CONTRACTS_DIR / "v17_batchable_dark_pool_bill.es"
V15_BILL_PATH = CONTRACTS_DIR / "v15_zk_dark_pool_bill.es"

ABANDON_BLOCKS = 43_200
MAX_TENOR = 21_600
ACTION7_GRACE = 2_160
CREATION_HEIGHT_TOLERANCE = 5
INT32_MAX = 2_147_483_647

G_HEX = encode_point(G).hex()
G_BYTES = encode_point(G)

# Deterministic synthetic fixture keys & IDs (zero live box IDs or real secrets).
COLD_KP = KeyPair.from_seed(b"rt09-v171-owner-cold")
HOT_KP = KeyPair.from_seed(b"rt09-v171-bank-hot")
ALT_HOT_KP = KeyPair.from_seed(b"rt09-v171-bank-hot-alt")
ATTACKER_KP = KeyPair.from_seed(b"rt09-v171-third-party-attacker")
SPONSOR_KP = KeyPair.from_seed(b"rt09-v171-fee-sponsor")
TREASURY_KP = KeyPair.from_seed(b"rt09-v171-treasury-alt")
TREASURY_PK = bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
KEYS_99 = COLD_KP.pubkey + HOT_KP.pubkey + TREASURY_PK

VAULT_NFT_ID = "d1" * 32
BILL_AUTH_ID = "e2" * 32
FAKE_TOKEN_ID = "f3" * 32
DUST_TOKEN_ID = "c4" * 32
RELAY_NFT_ID = "a5" * 32
AVL_0 = blake2b256(b"rt09-v171-avl-0")
AVL_1 = blake2b256(b"rt09-v171-avl-1")

CREATION_H = 1_900_000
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
    """Isolated loopback-only Ergo 6.0.8 Sigma VM harness (`maxConnections = 0`)."""

    def __init__(self, jar_path: pathlib.Path) -> None:
        self.jar_path = jar_path
        self.api_port = _free_port()
        self.p2p_port = _free_port()
        self.api_key = "rt09-offline-ergo6-vm"
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self.app_version: str = ""

    def http_json(
        self, method: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 20.0
    ) -> tuple[int, Any]:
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
        self._tmpdir = tempfile.TemporaryDirectory(prefix="rt09-ergo6-vm-")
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
def audit_env() -> dict[str, Any]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    contracts = manifest["contracts"]

    bank_src = V17_BANK_PATH.read_text(encoding="utf-8")
    v17_bill_src = V17_BILL_PATH.read_text(encoding="utf-8")
    v15_bill_src = V15_BILL_PATH.read_text(encoding="utf-8")

    # Verify sources tested match COMPILED_MANIFEST.json byte-for-byte.
    assert hashlib.sha256(bank_src.encode("utf-8")).hexdigest() == contracts["v17_btc_spv_batch_dark_bank.es"]["source_sha256"]
    assert hashlib.sha256(v17_bill_src.encode("utf-8")).hexdigest() == contracts["v17_batchable_dark_pool_bill.es"]["source_sha256"]
    assert hashlib.sha256(v15_bill_src.encode("utf-8")).hexdigest() == contracts["v15_zk_dark_pool_bill.es"]["source_sha256"]

    # Exact pre-PR-#13 Patch 01 Path 3 sources (removing ONLY `&& proveDlog(stealthBenefPk)` on Path 3)
    # to prove on the real Ergo 6.0.8 VM that the old 0.001 ERG third-party rotation DoS was exploitable
    # prior to Patch 01 and is closed now.
    v17_patch01_line = (
        "sigmaProp(unchanged) && proveDHTuple(groupGenerator, ephemPt, var1Pt, var3Pt) && proveDlog(stealthBenefPk)"
    )
    v17_pre_patch01_line = "sigmaProp(unchanged) && proveDHTuple(groupGenerator, ephemPt, var1Pt, var3Pt)"
    assert v17_bill_src.count(v17_patch01_line) == 1
    v17_bill_pre_patch01 = v17_bill_src.replace(v17_patch01_line, v17_pre_patch01_line, 1)

    v15_patch01_line = (
        "sigmaProp(unchanged) && proveDHTuple(groupGenerator, decodePoint(ephemR), var1Pt, var3Pt) && proveDlog(stealthBenefPk)"
    )
    v15_pre_patch01_line = "sigmaProp(unchanged) && proveDHTuple(groupGenerator, decodePoint(ephemR), var1Pt, var3Pt)"
    assert v15_bill_src.count(v15_patch01_line) == 1
    v15_bill_pre_patch01 = v15_bill_src.replace(v15_patch01_line, v15_pre_patch01_line, 1)

    v17_bill_tree = contracts["v17_batchable_dark_pool_bill.es"]["ergo_tree_hex"]
    v15_bill_tree = contracts["v15_zk_dark_pool_bill.es"]["ergo_tree_hex"]
    v14_bill_tree = contracts["v14_btc_settled_real_bill.es"]["ergo_tree_hex"]
    triple_pins96 = (
        blake2b256(bytes.fromhex(v17_bill_tree))
        + blake2b256(bytes.fromhex(v14_bill_tree))
        + bytes.fromhex(RELAY_NFT_ID)
    )
    return {
        "bank_src": bank_src,
        "bank_tree": contracts["v17_btc_spv_batch_dark_bank.es"]["ergo_tree_hex"],
        "v17_bill_src": v17_bill_src,
        "v17_bill_pre_patch01": v17_bill_pre_patch01,
        "v17_bill_tree": v17_bill_tree,
        "v15_bill_src": v15_bill_src,
        "v15_bill_pre_patch01": v15_bill_pre_patch01,
        "v15_bill_tree": v15_bill_tree,
        "triple_pins96": triple_pins96,
    }


# ---------------------------------------------------------------------------
# Consensus-Exact Ergo L1 `CAND(ProveDHTuple, ProveDlog)` Prover & Verifier
# ---------------------------------------------------------------------------


def prove_cand_dht_dlog_sigma(
    dht_secret32: bytes,
    g33: bytes,
    h33: bytes,
    u33: bytes,
    v33: bytes,
    dlog_secret32: bytes,
    message: bytes,
    *,
    aux_rand: bytes | None = None,
) -> bytes:
    """Produce a consensus-exact 88-byte Ergo L1 `CAND(ProveDHTuple(g,h,u,v), ProveDlog(pk))` proof."""
    if len(dht_secret32) != 32 or len(dlog_secret32) != 32:
        raise ValueError("secret scalars must be 32 bytes")
    x_dht = int.from_bytes(dht_secret32, "big")
    x_dlog = int.from_bytes(dlog_secret32, "big")
    if not (1 <= x_dht < N and 1 <= x_dlog < N):
        raise ValueError("secret scalar out of secp256k1 range")

    g_pt, h_pt = decode_point(g33), decode_point(h33)
    if encode_point(_point_mul(x_dht, g_pt)) != u33 or encode_point(_point_mul(x_dht, h_pt)) != v33:
        raise ValueError("DHT secret does not satisfy u=x*g and v=x*h")
    pk33 = encode_point(_point_mul(x_dlog, G))

    prop_dht = _ergo_prop_prove_dht(g33, h33, u33, v33)
    prop_dlog = _ergo_prop_prove_dlog(pk33)
    statement = blake2b256(prop_dht + prop_dlog)
    aux = _nonce_aux_rand(aux_rand)
    msg = bytes(message)

    r_dht = hedged_nonce_scalar(
        x_dht.to_bytes(32, "big"), u33, msg, domain=b"valun/ergo/cand-dht-dlog/dht/1", aux_rand=aux, salt=statement + b"\x00"
    )
    r_dlog = hedged_nonce_scalar(
        x_dlog.to_bytes(32, "big"), pk33, msg, domain=b"valun/ergo/cand-dht-dlog/dlog/1", aux_rand=aux, salt=statement + b"\x01"
    )

    a_dht = encode_point(_point_mul(r_dht, g_pt))
    b_dht = encode_point(_point_mul(r_dht, h_pt))
    a_dlog = encode_point(_point_mul(r_dlog, G))

    fs = _fs_cand([_fs_leaf(prop_dht, a_dht + b_dht), _fs_leaf(prop_dlog, a_dlog)])
    e_bytes = blake2b256(fs + msg)[:SOUNDNESS_BYTES]
    e = int.from_bytes(e_bytes, "big")
    z_dht = (r_dht + e * x_dht) % N
    z_dlog = (r_dlog + e * x_dlog) % N
    return e_bytes + z_dht.to_bytes(32, "big") + z_dlog.to_bytes(32, "big")


def verify_cand_dht_dlog_sigma(
    g33: bytes,
    h33: bytes,
    u33: bytes,
    v33: bytes,
    dlog_pubkey33: bytes,
    message: bytes,
    proof: bytes,
) -> bool:
    """Statelessly verify a consensus-exact 88-byte Ergo L1 `CAND(ProveDHTuple(g,h,u,v), ProveDlog(pk))` proof."""
    if not isinstance(proof, (bytes, bytearray)) or len(proof) != SOUNDNESS_BYTES + 64:
        return False
    e_bytes = bytes(proof[:SOUNDNESS_BYTES])
    e = int.from_bytes(e_bytes, "big")
    z_dht = int.from_bytes(proof[SOUNDNESS_BYTES : SOUNDNESS_BYTES + 32], "big")
    z_dlog = int.from_bytes(proof[SOUNDNESS_BYTES + 32 :], "big")
    if z_dht >= N or z_dlog >= N:
        return False
    try:
        validate_pubkey(dlog_pubkey33)
        prop_dht = _ergo_prop_prove_dht(g33, h33, u33, v33)
        prop_dlog = _ergo_prop_prove_dlog(dlog_pubkey33)

        a_dht = _point_add(_point_mul(z_dht, decode_point(g33)), _point_mul((-e) % N, decode_point(u33)))
        b_dht = _point_add(_point_mul(z_dht, decode_point(h33)), _point_mul((-e) % N, decode_point(v33)))
        a_dlog = _point_add(_point_mul(z_dlog, G), _point_mul((-e) % N, decode_point(dlog_pubkey33)))
        if a_dht is None or b_dht is None or a_dlog is None:
            return False

        fs = _fs_cand(
            [
                _fs_leaf(prop_dht, encode_point(a_dht) + encode_point(b_dht)),
                _fs_leaf(prop_dlog, encode_point(a_dlog)),
            ]
        )
        expected_e = blake2b256(fs + bytes(message))[:SOUNDNESS_BYTES]
        return hmac.compare_digest(expected_e, e_bytes)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# AST Inspection & Fixture Builders
# ---------------------------------------------------------------------------


def _find_dh_tuples(ast: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(ast, dict):
        return out
    if "g" in ast and "h" in ast and "u" in ast and "v" in ast:
        out.append(ast)
    for a in ast.get("args", []):
        out.extend(_find_dh_tuples(a))
    return out


def _assert_vm_rejected(
    vm: Ergo6OfflineVM,
    src: str,
    ctx: dict[str, Any],
    *,
    allow_vm_error: bool = False,
    label: str = "",
) -> dict[str, Any]:
    st, resp = vm.execute(src, ctx)
    prefix = f"[{label}] " if label else ""
    if allow_vm_error and st == 400:
        return {"status": st, "error": resp}
    assert st == 200 and isinstance(resp, dict), f"{prefix}Unexpected VM HTTP {st}: {resp}"
    ast = resp["value"]
    assert ast == {"op": -46, "condition": False}, f"{prefix}Expected TrivialProp(False), got: {str(ast)[:400]}"
    return resp


def _assert_cand_dht_dlog_ast(
    ast: dict[str, Any],
    *,
    expected_h_hex: str,
    expected_u_hex: str,
    expected_v_hex: str,
    expected_dlog_hex: str,
) -> None:
    """Assert exact top-level CAND(ProveDHTuple(G, h, u, v), ProveDlog(pk)) SigmaProp AST topology."""
    assert ast.get("op") in (-106, 150), f"Expected CAND op (-106/150), got: {ast}"
    args = ast.get("args") or []
    assert len(args) == 2, f"Expected 2 CAND children, got {len(args)}: {ast}"
    dht_node, dlog_node = args[0], args[1]
    assert dht_node.get("op") in (-50, 206), f"Expected ProveDHTuple as args[0], got: {dht_node}"
    assert dht_node["g"].lower() == G_HEX
    assert dht_node["h"].lower() == expected_h_hex.lower()
    assert dht_node["u"].lower() == expected_u_hex.lower()
    assert dht_node["v"].lower() == expected_v_hex.lower()
    assert dlog_node.get("op") in (-51, 205) and "u" not in dlog_node, f"Expected ProveDlog as args[1], got: {dlog_node}"
    assert dlog_node["h"].lower() == expected_dlog_hex.lower()
    assert count_cor_nodes(ast) == 0
    assert collect_dlogs(ast) == {expected_dlog_hex.lower()}
    assert len(_find_dh_tuples(ast)) == 1


def _assert_single_dlog_and_sign(
    vm: Ergo6OfflineVM,
    src: str,
    ctx: dict[str, Any],
    signer_kp: KeyPair,
    *,
    rejected_kps: list[KeyPair] | None = None,
) -> dict[str, Any]:
    """Assert balanced fixture, exact single ProveDlog AST, and real 56B Ergo L1 Sigma verification."""
    assert_fixture_balanced(ctx)
    st, resp = vm.execute(src, ctx)
    assert st == 200 and isinstance(resp, dict), f"VM HTTP {st}: {resp}"
    ast = resp["value"]
    assert count_cor_nodes(ast) == 0
    assert _find_dh_tuples(ast) == []
    assert assert_sigma_prop_exact(ast, exact_single_dlog=signer_kp.pubkey.hex())

    tx_obj = ctx["spendingTransaction"]
    msg = tx_bytes_to_sign(tx_obj)
    assert len(compute_tx_id(tx_obj)) == 64

    sig = prove_dlog_sigma(signer_kp.secret_bytes, msg)
    assert len(sig) == 56
    assert verify_dlog_sigma(signer_kp.pubkey, msg, sig) is True
    assert verify_dlog_sigma(signer_kp.pubkey, msg + b"\x01", sig) is False

    for bad_kp in (rejected_kps or [HOT_KP, ATTACKER_KP]):
        bad_sig = prove_dlog_sigma(bad_kp.secret_bytes, msg)
        assert verify_dlog_sigma(bad_kp.pubkey, msg, bad_sig) is True
        assert verify_dlog_sigma(signer_kp.pubkey, msg, bad_sig) is False
    return resp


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
    last_sweep_h: int = CREATION_H - 50,
    avl: bytes = AVL_0,
    keys99: bytes = KEYS_99,
    vault_nft_id: str = VAULT_NFT_ID,
    bill_auth_id: str = BILL_AUTH_ID,
    assets_override: list[dict[str, Any]] | None = None,
    r5_override: str | None = None,
    tx_hex: str = "11" * 32,
    index: int = 0,
) -> dict[str, Any]:
    assets = (
        assets_override
        if assets_override is not None
        else [
            {"tokenId": vault_nft_id, "amount": 1},
            {"tokenId": bill_auth_id, "amount": auth_supply},
        ]
    )
    r5_hex = (
        r5_override
        if r5_override is not None
        else sigma_coll_long([min_floor, SWEEP_BUFFER, max_bills, active, settled, btc_settled, last_sweep_h])
    )
    return make_ergo_box(
        value=value,
        ergo_tree_hex=env["bank_tree"],
        creation_height=creation_height,
        assets=assets,
        registers={
            "R4": sigma_coll_byte(keys99),
            "R5": r5_hex,
            "R6": sigma_group_element(c_liab),
            "R7": sigma_coll_byte(env["triple_pins96"]),
            "R8": sigma_coll_byte(avl),
        },
        tx_id_hex=tx_hex,
        index=index,
    )


def _make_action2_ctx(
    vault_box: dict[str, Any],
    *,
    height: int,
    extra_inputs: list[dict[str, Any]] | None = None,
    extension: dict[str, str] | None = None,
    payout_pk: bytes = COLD_KP.pubkey,
) -> dict[str, Any]:
    inputs = [vault_box, *(extra_inputs or [])]
    total_in_val = sum(int(b["value"]) for b in inputs)
    all_assets: list[dict[str, Any]] = []
    agg_tokens: dict[str, int] = {}
    for b in inputs:
        for a in b.get("assets") or []:
            tid = str(a["tokenId"])
            agg_tokens[tid] = agg_tokens.get(tid, 0) + int(a["amount"])
    for tid, amt in agg_tokens.items():
        all_assets.append({"tokenId": tid, "amount": amt})

    payout = make_ergo_box(
        value=total_in_val - MINER_FEE,
        ergo_tree_hex=p2pk_ergo_tree_hex(payout_pk),
        creation_height=height,
        assets=all_assets,
        tx_id_hex="22" * 32,
        index=0,
    )
    fee = make_ergo_box(
        value=MINER_FEE,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=height,
        tx_id_hex="22" * 32,
        index=1,
    )
    ext = {"0": sigma_byte(2)} if extension is None else extension
    return make_ergo_like_context(
        height=height,
        boxes_to_spend=inputs,
        outputs=[payout, fee],
        self_index=0,
        extension=ext,
    )


def _make_dark_bill_fixture(
    env: dict[str, Any],
    *,
    variant: str,
    face_nanoerg: int = 2_000_000,
    maturity_height: int = CREATION_H + 1_000,
    box_value: int = BILL_DEPOSIT,
    creation_height: int = CREATION_H,
    seed_tag: bytes = b"rt09-bearer-alice",
    tx_hex: str = "71" * 32,
    index: int = 0,
) -> dict[str, Any]:
    """Build a canonical V17, V15-tokenized, or V15-standalone dark-pool bill box + bearer keys."""
    assert variant in ("v17", "v15_tokenized", "v15_standalone")
    is_v17 = variant == "v17"
    tokenized = variant in ("v17", "v15_tokenized")

    sid = StealthIdentity.from_seed(seed_tag)
    sh = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=sid.spend_kp.pubkey,
        recipient_view_pubkey33=sid.view_kp.pubkey,
        amount_nanoerg=face_nanoerg,
        work_spec=f"rt09-{variant}-{seed_tag.hex()}",
        maturity_height=maturity_height,
    )
    pub = sh["public_onchain_box_registers"]
    ephem_r33 = bytes.fromhex(pub["R4_ephemeral_pubkey_hex"])
    stealth_pk33 = bytes.fromhex(pub["R5_stealth_one_time_pubkey_hex"])
    pedersen_c33 = bytes.fromhex(pub["R6_pedersen_commitment_hex"])
    ring_pks = [bytes.fromhex(x) for x in pub["R7_acceptance_ring_pubkeys_hex"]]
    salted_spec32 = bytes.fromhex(pub["R8_salted_spec_hash_hex"])
    enc_note = bytes.fromhex(pub["R9_encrypted_viewing_note_hex"])

    stealth_spend_kp = recover_stealth_spend_keypair(
        spend_secret_bytes=sid.spend_kp.secret_bytes,
        view_secret_bytes=sid.view_kp.secret_bytes,
        ephemeral_r33=ephem_r33,
    )
    assert stealth_spend_kp.pubkey == stealth_pk33

    view_sk_int = int.from_bytes(sid.view_kp.secret_bytes, "big")
    shared_s33 = encode_point(_point_mul(view_sk_int, decode_point(ephem_r33)))

    regs = {
        "R4": sigma_coll_byte(ephem_r33),
        "R5": sigma_group_element(stealth_pk33),
        "R6": sigma_group_element(pedersen_c33),
        "R7": sigma_coll_group_element(ring_pks),
        "R8": sigma_coll_byte(salted_spec32),
        "R9": sigma_coll_byte(enc_note),
    }
    tree_hex = env["v17_bill_tree"] if is_v17 else env["v15_bill_tree"]
    assets = [{"tokenId": BILL_AUTH_ID, "amount": 1}] if tokenized else []
    bill_box = make_ergo_box(
        value=box_value,
        ergo_tree_hex=tree_hex,
        creation_height=creation_height,
        assets=assets,
        registers=regs,
        tx_id_hex=tx_hex,
        index=index,
    )
    dec = decrypt_with_viewing_key(
        view_secret_bytes=sid.view_kp.secret_bytes,
        spend_pubkey33=sid.spend_kp.pubkey,
        public_registers=pub,
    )
    assert dec["ok"] is True and dec["pedersen_commitment_verified"] is True

    return {
        "variant": variant,
        "script_src": env["v17_bill_src"] if is_v17 else env["v15_bill_src"],
        "pre_patch01_src": env["v17_bill_pre_patch01"] if is_v17 else env["v15_bill_pre_patch01"],
        "tree_hex": tree_hex,
        "tokenized": tokenized,
        "bill_box": bill_box,
        "sid": sid,
        "stealth_spend_kp": stealth_spend_kp,
        "ephem_r33": ephem_r33,
        "stealth_pk33": stealth_pk33,
        "pedersen_c33": pedersen_c33,
        "ring_pks": ring_pks,
        "salted_spec32": salted_spec32,
        "enc_note": enc_note,
        "view_pk33": sid.view_kp.pubkey,
        "shared_s33": shared_s33,
        "blinding_r": int(dec["blinding_r_hex"], 16),
    }


def _make_path3_ctx(
    bill_fx: dict[str, Any],
    *,
    height: int = CREATION_H + 10,
    var1_pt: bytes | None = None,
    var3_pt: bytes | None = None,
    out0_override: dict[str, Any] | None = None,
    sponsor_kp: KeyPair = SPONSOR_KP,
    extra_inputs: list[dict[str, Any]] | None = None,
    bill_at_index: int = 0,
    extension_override: dict[str, str] | None = None,
    fee_value: int = MINER_FEE,
) -> dict[str, Any]:
    bill_in = bill_fx["bill_box"]
    out0 = (
        deepcopy(out0_override)
        if out0_override is not None
        else make_ergo_box(
            value=int(bill_in["value"]),
            ergo_tree_hex=str(bill_in["ergoTree"]),
            creation_height=height,
            assets=deepcopy(bill_in["assets"]),
            registers=deepcopy(bill_in["additionalRegisters"]),
            tx_id_hex="72" * 32,
            index=0,
        )
    )
    val_delta = int(out0["value"]) - int(bill_in["value"])
    sponsor_val = max(MINER_FEE, fee_value + max(0, val_delta))
    sponsor_in = make_ergo_box(
        value=sponsor_val,
        ergo_tree_hex=p2pk_ergo_tree_hex(sponsor_kp.pubkey),
        creation_height=height - 5,
        tx_id_hex="73" * 32,
        index=1,
    )

    if bill_at_index == 0:
        inputs = [bill_in, sponsor_in, *(extra_inputs or [])]
    else:
        inputs = [sponsor_in, bill_in, *(extra_inputs or [])]

    total_in = sum(int(b["value"]) for b in inputs)
    rem_fee = total_in - int(out0["value"])
    if rem_fee <= 0:
        rem_fee = fee_value
    fee_out = make_ergo_box(
        value=rem_fee,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=height,
        tx_id_hex="72" * 32,
        index=1,
    )

    v1 = bill_fx["view_pk33"] if var1_pt is None else var1_pt
    v3 = bill_fx["shared_s33"] if var3_pt is None else var3_pt
    ext = (
        deepcopy(extension_override)
        if extension_override is not None
        else {
            "0": sigma_byte(3),
            "1": sigma_group_element(v1),
            "3": sigma_group_element(v3),
        }
    )
    return make_ergo_like_context(
        height=height,
        boxes_to_spend=inputs,
        outputs=[out0, fee_out],
        self_index=bill_at_index,
        extension=ext,
    )


# ===========================================================================
# SECTION A: V17 Bank Action 2 (43,200-Block Abandonment Recovery Window)
# ===========================================================================


@pytest.mark.parametrize("active_bills", [1, 5, 100])
@pytest.mark.parametrize("elapsed", [0, MAX_TENOR, MAX_TENOR + ACTION7_GRACE, ABANDON_BLOCKS - 1])
def test_action2_early_drain_rejected_when_active_bills_positive(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any], active_bills: int, elapsed: int
) -> None:
    """Action 2 MUST reject at creationHeight + 0, +21600, +23760, and +43199 whenever activeBills > 0."""
    c_liab, _ = pedersen_commit(active_bills * 1_000_000, 12345 + active_bills)
    vault_in = _make_vault_box(
        audit_env,
        value=150_000_000,
        active=active_bills,
        c_liab=c_liab,
        auth_supply=200 - active_bills,
        creation_height=CREATION_H,
        tx_hex="a1" * 32,
    )
    ctx = _make_action2_ctx(vault_in, height=CREATION_H + elapsed)
    assert_fixture_balanced(ctx)
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx)


@pytest.mark.parametrize("active_bills,elapsed", [(1, ABANDON_BLOCKS), (7, ABANDON_BLOCKS), (1, ABANDON_BLOCKS + 1), (10, ABANDON_BLOCKS + 50_000)])
def test_action2_valid_abandonment_at_43200_and_beyond(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any], active_bills: int, elapsed: int
) -> None:
    """Action 2 accepts at creationHeight + 43200 (and beyond) with exact ProveDlog(ownerColdPk)."""
    c_liab, _ = pedersen_commit(active_bills * 1_000_000, 54321 + active_bills)
    vault_in = _make_vault_box(
        audit_env,
        value=25_000_000,
        active=active_bills,
        c_liab=c_liab,
        auth_supply=100 - active_bills,
        creation_height=CREATION_H,
        tx_hex="a2" * 32,
    )
    ctx = _make_action2_ctx(vault_in, height=CREATION_H + elapsed)
    resp = _assert_single_dlog_and_sign(
        ergo_vm,
        audit_env["bank_src"],
        ctx,
        COLD_KP,
        rejected_kps=[HOT_KP, TREASURY_KP, ATTACKER_KP],
    )
    assert resp["cost"] > 0

    if active_bills == 1 and elapsed == ABANDON_BLOCKS:
        # Vault at INPUTS(1) with fee sponsor at INPUTS(0) still validates cleanly via uniqueVaultInput.
        sponsor = make_ergo_box(
            value=MINER_FEE,
            ergo_tree_hex=p2pk_ergo_tree_hex(SPONSOR_KP.pubkey),
            creation_height=CREATION_H,
            tx_id_hex="a9" * 32,
            index=0,
        )
        payout_idx1 = make_ergo_box(
            value=25_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(COLD_KP.pubkey),
            creation_height=CREATION_H + ABANDON_BLOCKS,
            assets=deepcopy(vault_in["assets"]),
            tx_id_hex="aa" * 32,
            index=0,
        )
        fee_idx1 = make_ergo_box(
            value=MINER_FEE,
            ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
            creation_height=CREATION_H + ABANDON_BLOCKS,
            tx_id_hex="aa" * 32,
            index=1,
        )
        ctx_idx1 = make_ergo_like_context(
            height=CREATION_H + ABANDON_BLOCKS,
            boxes_to_spend=[sponsor, vault_in],
            outputs=[payout_idx1, fee_idx1],
            self_index=1,
            extension={"0": sigma_byte(2)},
        )
        _assert_single_dlog_and_sign(ergo_vm, audit_env["bank_src"], ctx_idx1, COLD_KP)

        # Worst-case RT-08 `minCh = HEIGHT - 5` mempool tolerance: a vault minted with
        # `creationHeight = CREATION_H - 5` rejects at `CREATION_H + 43194` and accepts at `CREATION_H + 43195`,
        # still preserving >= 19,435 blocks (~27 days) past max tenor (21,600) + Action 7 grace (2,160).
        v_tol = _make_vault_box(
            audit_env,
            value=25_000_000,
            active=1,
            c_liab=c_liab,
            auth_supply=99,
            creation_height=CREATION_H - CREATION_HEIGHT_TOLERANCE,
            tx_hex="ab" * 32,
        )
        _assert_vm_rejected(
            ergo_vm,
            audit_env["bank_src"],
            _make_action2_ctx(v_tol, height=CREATION_H + ABANDON_BLOCKS - CREATION_HEIGHT_TOLERANCE - 1),
            label="minCh_tolerance_early_43194",
        )
        _assert_single_dlog_and_sign(
            ergo_vm,
            audit_env["bank_src"],
            _make_action2_ctx(v_tol, height=CREATION_H + ABANDON_BLOCKS - CREATION_HEIGHT_TOLERANCE),
            COLD_KP,
        )


def test_action2_valid_immediate_when_active_bills_zero(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any]
) -> None:
    """Action 2 accepts immediately (0 blocks elapsed) when activeBills == 0, including post-Action-7 exit."""
    c_zero, _ = pedersen_commit(0, 99991)
    vault_zero = _make_vault_box(
        audit_env,
        value=12_000_000,
        active=0,
        c_liab=c_zero,
        auth_supply=100,
        creation_height=CREATION_H,
        tx_hex="a3" * 32,
    )
    for elapsed in (0, 1, ABANDON_BLOCKS - 1, ABANDON_BLOCKS):
        ctx = _make_action2_ctx(vault_zero, height=CREATION_H + elapsed)
        _assert_single_dlog_and_sign(
            ergo_vm,
            audit_env["bank_src"],
            ctx,
            COLD_KP,
            rejected_kps=[HOT_KP, TREASURY_KP, ATTACKER_KP],
        )

    # Full lifecycle transition: last active bill exits via Action 7 (activeBills: 1 -> 0),
    # then ownerColdPk immediately reclaims remaining reserve via Action 2 in the very same block!
    esc_mat = CREATION_H + 100
    esc_h = esc_mat + ACTION7_GRACE
    bill_fx = _make_dark_bill_fixture(
        audit_env,
        variant="v17",
        face_nanoerg=2_000_000,
        maturity_height=esc_mat,
        creation_height=CREATION_H,
        seed_tag=b"rt09-last-bearer",
        tx_hex="a4" * 32,
        index=1,
    )
    r_rem = 77_777
    r_vault_in = (bill_fx["blinding_r"] + r_rem) % N
    c_vault_in, _ = pedersen_commit(2_000_000, r_vault_in)
    c_vault_out, _ = pedersen_commit(0, r_rem)

    vault_before_esc = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=1,
        c_liab=c_vault_in,
        auth_supply=99,
        creation_height=CREATION_H,
        tx_hex="a5" * 32,
    )
    vault_after_esc = _make_vault_box(
        audit_env,
        value=8_000_000,
        active=0,
        c_liab=c_vault_out,
        auth_supply=100,
        settled=1,
        creation_height=esc_h,
        tx_hex="a6" * 32,
    )
    payout_esc = make_ergo_box(
        value=2_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(bill_fx["stealth_pk33"]),
        creation_height=esc_h,
        tx_id_hex="a6" * 32,
        index=1,
    )
    fee_esc = make_ergo_box(
        value=BILL_DEPOSIT,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=esc_h,
        tx_id_hex="a6" * 32,
        index=2,
    )
    r_bill_pt = encode_point(_point_mul(bill_fx["blinding_r"], G))
    esc_ext = {
        "0": sigma_byte(7),
        "1": sigma_group_element(r_bill_pt),
        "2": sigma_long(2_000_000),
    }
    ctx_esc = make_ergo_like_context(
        height=esc_h,
        boxes_to_spend=[vault_before_esc, bill_fx["bill_box"]],
        outputs=[vault_after_esc, payout_esc, fee_esc],
        self_index=0,
        extension=esc_ext,
    )
    assert_fixture_balanced(ctx_esc)
    st_esc, resp_esc = ergo_vm.execute(audit_env["bank_src"], ctx_esc)
    assert st_esc == 200 and assert_sigma_prop_exact(
        resp_esc["value"], required_dlogs={bill_fx["stealth_pk33"].hex(), r_bill_pt.hex()}
    )
    esc_msg = tx_bytes_to_sign(ctx_esc["spendingTransaction"])
    esc_sig = prove_cand_dlog_sigma(
        [bill_fx["stealth_spend_kp"].secret_bytes, bill_fx["blinding_r"].to_bytes(32, "big")], esc_msg
    )
    assert verify_cand_dlog_sigma([bill_fx["stealth_pk33"], r_bill_pt], esc_msg, esc_sig) is True

    # Now activeBills == 0 on `vault_after_esc` at `esc_h + 0` -> Action 2 immediately succeeds!
    ctx_a2_post_esc = _make_action2_ctx(vault_after_esc, height=esc_h)
    _assert_single_dlog_and_sign(ergo_vm, audit_env["bank_src"], ctx_a2_post_esc, COLD_KP)


def test_action2_duplicate_vault_input_attack_rejected(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any]
) -> None:
    """Duplicate vault inputs carrying the same vaultNftId at tokens(0) are rejected in every Action 2 mode."""
    c_zero, _ = pedersen_commit(0, 111)
    c_one, _ = pedersen_commit(1_000_000, 222)

    # 1. Duplicate vault input when activeBills == 0
    v_zero_a = _make_vault_box(
        audit_env, value=10_000_000, active=0, c_liab=c_zero, auth_supply=100, creation_height=CREATION_H, tx_hex="b1" * 32
    )
    v_zero_b = _make_vault_box(
        audit_env, value=10_000_000, active=0, c_liab=c_zero, auth_supply=100, creation_height=CREATION_H, tx_hex="b2" * 32
    )
    ctx_dup_zero = _make_action2_ctx(v_zero_a, height=CREATION_H, extra_inputs=[v_zero_b])
    assert_fixture_balanced(ctx_dup_zero)
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_dup_zero)

    # 2. Duplicate vault input when activeBills > 0 at exact abandonment boundary +43200
    v_act_a = _make_vault_box(
        audit_env, value=10_000_000, active=2, c_liab=c_one, auth_supply=98, creation_height=CREATION_H, tx_hex="b3" * 32
    )
    v_act_b = _make_vault_box(
        audit_env, value=10_000_000, active=2, c_liab=c_one, auth_supply=98, creation_height=CREATION_H, tx_hex="b4" * 32
    )
    ctx_dup_abandon = _make_action2_ctx(v_act_a, height=CREATION_H + ABANDON_BLOCKS, extra_inputs=[v_act_b])
    assert_fixture_balanced(ctx_dup_abandon)
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_dup_abandon)

    # 3. Decoy P2PK input carrying vaultNftId at tokens(0) alongside the vault
    decoy_nft_box = make_ergo_box(
        value=2_000_000,
        ergo_tree_hex=p2pk_ergo_tree_hex(ATTACKER_KP.pubkey),
        creation_height=CREATION_H,
        assets=[{"tokenId": VAULT_NFT_ID, "amount": 1}],
        tx_id_hex="b5" * 32,
        index=1,
    )
    ctx_dup_decoy = _make_action2_ctx(v_zero_a, height=CREATION_H, extra_inputs=[decoy_nft_box])
    assert_fixture_balanced(ctx_dup_decoy)
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_dup_decoy)

    # 4. Cross-piggyback attempt: active vault (early, +10 blocks) paired with an empty duplicate vault
    # carrying the same vaultNftId -> BOTH inputs evaluate to TrivialProp(False)!
    ctx_piggy = _make_action2_ctx(v_act_a, height=CREATION_H + 10, extra_inputs=[v_zero_b])
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_piggy)
    ctx_piggy_idx1 = deepcopy(ctx_piggy)
    ctx_piggy_idx1["selfIndex"] = 1
    ctx_piggy_idx1["spendingTransaction"]["inputs"][1]["spendingProof"]["extension"] = {"0": sigma_byte(2)}
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_piggy_idx1)

    # 5. Reversed input order (`[decoy_nft_box, vault]` with vault at INPUTS(1)) MUST still reject!
    payout_rev = make_ergo_box(
        value=int(v_zero_a["value"]) + int(decoy_nft_box["value"]) - MINER_FEE,
        ergo_tree_hex=p2pk_ergo_tree_hex(COLD_KP.pubkey),
        creation_height=CREATION_H,
        assets=[{"tokenId": VAULT_NFT_ID, "amount": 2}, {"tokenId": BILL_AUTH_ID, "amount": 100}],
        tx_id_hex="b6" * 32,
        index=0,
    )
    fee_rev = make_ergo_box(
        value=MINER_FEE,
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=CREATION_H,
        tx_id_hex="b6" * 32,
        index=1,
    )
    ctx_rev_decoy = make_ergo_like_context(
        height=CREATION_H,
        boxes_to_spend=[decoy_nft_box, v_zero_a],
        outputs=[payout_rev, fee_rev],
        self_index=1,
        extension={"0": sigma_byte(2)},
    )
    assert_fixture_balanced(ctx_rev_decoy)
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_rev_decoy, label="reversed_decoy_idx0_vault_idx1")

    # 6. Distinct-NFT co-spend: pairing an early active vault with an unrelated empty vault (different NFT)
    # MUST still reject the early active vault!
    v_other_empty = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=0,
        c_liab=c_zero,
        auth_supply=100,
        creation_height=CREATION_H,
        vault_nft_id=DUST_TOKEN_ID,
        tx_hex="b7" * 32,
        index=1,
    )
    ctx_distinct_piggy = _make_action2_ctx(v_act_a, height=CREATION_H + ABANDON_BLOCKS - 1, extra_inputs=[v_other_empty])
    assert_fixture_balanced(ctx_distinct_piggy)
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_distinct_piggy, label="distinct_nft_empty_co_spend")


def test_action2_boundary_overflow_negative_active_and_clock_manipulation(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any]
) -> None:
    """Negative activeBills, Int32 creationHeight overflow, malformed registers, and Action 1/8 backdating fail closed."""
    c_one, r_one = pedersen_commit(1_000_000, 314159)

    # 1. Negative activeBills (-1, -100, Long.MinValue) MUST reject even past +43200!
    for neg_active in (-1, -100, -(1 << 63)):
        v_neg = _make_vault_box(
            audit_env,
            value=10_000_000,
            active=neg_active,
            c_liab=c_one,
            auth_supply=100,
            creation_height=CREATION_H,
            tx_hex="c1" * 32,
        )
        ctx_neg = _make_action2_ctx(v_neg, height=CREATION_H + ABANDON_BLOCKS + 10_000)
        _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_neg)

    # 2. Int32 overflow probe: creationHeight = INT32_MAX - 3647, HEIGHT = INT32_MAX.
    # If contract used 32-bit Int addition (`creationHeight + 43200`), it would wrap negative and pass!
    # Because contract uses `.toLong + 43200L`, this MUST reject.
    v_int32 = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=1,
        c_liab=c_one,
        auth_supply=99,
        creation_height=INT32_MAX - 3_647,
        last_sweep_h=INT32_MAX - 4_000,
        tx_hex="c2" * 32,
    )
    ctx_int32 = _make_action2_ctx(v_int32, height=INT32_MAX)
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_int32, label="int32_overflow_probe")

    # 2b. Long.MaxValue activeBills boundary: still rejects at +43199 and accepts at +43200!
    v_max_active = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=(1 << 63) - 1,
        c_liab=c_one,
        auth_supply=1,
        creation_height=CREATION_H,
        tx_hex="c2" * 32,
    )
    _assert_vm_rejected(
        ergo_vm,
        audit_env["bank_src"],
        _make_action2_ctx(v_max_active, height=CREATION_H + ABANDON_BLOCKS - 1),
        label="max_long_active_early",
    )
    _assert_single_dlog_and_sign(
        ergo_vm,
        audit_env["bank_src"],
        _make_action2_ctx(v_max_active, height=CREATION_H + ABANDON_BLOCKS),
        COLD_KP,
    )

    # 3. Malformed R4 (`keys.size == 100` -> TrivialProp(False); `keys.size == 66` -> HTTP 400),
    # short R5 (3 longs -> HTTP 400), empty tokens (HTTP 400), invalid action bytes (-1, 9, omitted).
    v_keys100 = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=0,
        c_liab=c_one,
        auth_supply=100,
        creation_height=CREATION_H,
        keys99=KEYS_99 + b"\x00",
        tx_hex="c3" * 32,
    )
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], _make_action2_ctx(v_keys100, height=CREATION_H))

    v_keys66 = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=0,
        c_liab=c_one,
        auth_supply=100,
        creation_height=CREATION_H,
        keys99=KEYS_99[:66],
        tx_hex="c4" * 32,
    )
    _assert_vm_rejected(
        ergo_vm, audit_env["bank_src"], _make_action2_ctx(v_keys66, height=CREATION_H), allow_vm_error=True
    )

    v_short_r5 = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=0,
        c_liab=c_one,
        auth_supply=100,
        creation_height=CREATION_H,
        r5_override=sigma_coll_long([MIN_FLOOR, SWEEP_BUFFER, MAX_ACTIVE_BILLS]),
        tx_hex="c5" * 32,
    )
    _assert_vm_rejected(
        ergo_vm, audit_env["bank_src"], _make_action2_ctx(v_short_r5, height=CREATION_H), allow_vm_error=True
    )

    v_no_tok = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=0,
        c_liab=c_one,
        auth_supply=100,
        creation_height=CREATION_H,
        assets_override=[],
        tx_hex="c6" * 32,
    )
    _assert_vm_rejected(
        ergo_vm, audit_env["bank_src"], _make_action2_ctx(v_no_tok, height=CREATION_H), allow_vm_error=True
    )

    v_valid_zero = _make_vault_box(
        audit_env, value=10_000_000, active=0, c_liab=c_one, auth_supply=100, creation_height=CREATION_H, tx_hex="c7" * 32
    )
    for bad_ext in ({}, {"0": sigma_byte(-1)}, {"0": sigma_byte(9)}):
        _assert_vm_rejected(
            ergo_vm, audit_env["bank_src"], _make_action2_ctx(v_valid_zero, height=CREATION_H, extension=bad_ext)
        )

    # 4. Clock-acceleration attack via Action 1 (solvency attestation) & Action 8 (rotate_hot):
    # Backdating `selfOut.creationHeight = HEIGHT - 43200` MUST fail on both Action 1 and Action 8,
    # while honest Action 8 at `HEIGHT` resets the abandonment clock so Action 2 stays locked for 43,200 more blocks!
    rot_h = CREATION_H + 10_000
    v_live = _make_vault_box(
        audit_env, value=10_000_000, active=1, c_liab=c_one, auth_supply=99, creation_height=CREATION_H, tx_hex="c8" * 32
    )
    fee_sponsor = make_ergo_box(
        value=MINER_FEE,
        ergo_tree_hex=p2pk_ergo_tree_hex(SPONSOR_KP.pubkey),
        creation_height=rot_h - 5,
        tx_id_hex="c9" * 32,
        index=1,
    )
    fee_out = make_ergo_box(
        value=MINER_FEE, ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX, creation_height=rot_h, tx_id_hex="ca" * 32, index=1
    )

    # Action 1 backdated creationHeight -> REJECTED
    v_a1_bad = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=1,
        c_liab=c_one,
        auth_supply=99,
        creation_height=rot_h - ABANDON_BLOCKS,
        avl=AVL_1,
        tx_hex="ca" * 32,
    )
    r_one_pt = encode_point(_point_mul(r_one, G))
    ctx_a1_bad = make_ergo_like_context(
        height=rot_h,
        boxes_to_spend=[v_live, fee_sponsor],
        outputs=[v_a1_bad, fee_out],
        self_index=0,
        extension={"0": sigma_byte(1), "1": sigma_group_element(r_one_pt), "2": sigma_long(1_000_000)},
    )
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_a1_bad)

    # Honest Action 8 at `rot_h` resets creationHeight to `rot_h` (cannot inherit old CREATION_H!)
    rot_keys = COLD_KP.pubkey + ALT_HOT_KP.pubkey + TREASURY_PK
    v_a8_old_ch = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=1,
        c_liab=c_one,
        auth_supply=99,
        creation_height=CREATION_H,  # Attempting to preserve old creationHeight across Action 8!
        keys99=rot_keys,
        tx_hex="cb" * 32,
    )
    ctx_a8_old = make_ergo_like_context(
        height=rot_h,
        boxes_to_spend=[v_live, fee_sponsor],
        outputs=[v_a8_old_ch, fee_out],
        self_index=0,
        extension={"0": sigma_byte(8)},
    )
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_a8_old)

    v_a8_fresh = deepcopy(v_a8_old_ch)
    v_a8_fresh["creationHeight"] = rot_h
    ctx_a8_ok = make_ergo_like_context(
        height=rot_h,
        boxes_to_spend=[v_live, fee_sponsor],
        outputs=[v_a8_fresh, fee_out],
        self_index=0,
        extension={"0": sigma_byte(8)},
    )
    _assert_single_dlog_and_sign(ergo_vm, audit_env["bank_src"], ctx_a8_ok, COLD_KP)

    # After honest Action 8 at `rot_h`, old `CREATION_H + 43200` is NO LONGER sufficient;
    # Action 2 rejects at `rot_h + 43199` and accepts at `rot_h + 43200`!
    v_post_a8 = _make_vault_box(
        audit_env,
        value=10_000_000,
        active=1,
        c_liab=c_one,
        auth_supply=99,
        creation_height=rot_h,
        keys99=rot_keys,
        tx_hex="cc" * 32,
    )
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], _make_action2_ctx(v_post_a8, height=CREATION_H + ABANDON_BLOCKS))
    _assert_vm_rejected(ergo_vm, audit_env["bank_src"], _make_action2_ctx(v_post_a8, height=rot_h + ABANDON_BLOCKS - 1))
    _assert_single_dlog_and_sign(
        ergo_vm, audit_env["bank_src"], _make_action2_ctx(v_post_a8, height=rot_h + ABANDON_BLOCKS), COLD_KP
    )


# ===========================================================================
# SECTION B: V17 & V15 Bill Path 3 (`proveDlog(stealthBenefPk)` Bearer Binding)
# ===========================================================================


@pytest.mark.parametrize("variant", ["v17", "v15_tokenized", "v15_standalone"])
def test_path3_unauthenticated_third_party_dos_closed_on_v17_and_v15(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any], variant: str
) -> None:
    """Prove old 0.001 ERG third-party Path 3 rotation DoS succeeds pre-PR-#13 and is CLOSED post-PR-#13."""
    bill_fx = _make_dark_bill_fixture(audit_env, variant=variant, seed_tag=f"rt09-dos-{variant}".encode())

    # Attacker knows ZERO secrets of the victim (neither viewing key nor stealth spend key).
    # Attacker picks arbitrary scalar w (ATTACKER_KP), computes u = w*G, v = w*ephemR,
    # pays 0.001 ERG miner fee from attacker's own UTXO, and copies victim's bill identically to OUTPUTS(0).
    w_scalar = int.from_bytes(ATTACKER_KP.secret_bytes, "big")
    attacker_u33 = ATTACKER_KP.pubkey
    attacker_v33 = encode_point(_point_mul(w_scalar, decode_point(bill_fx["ephem_r33"])))

    dos_ctx = _make_path3_ctx(
        bill_fx,
        var1_pt=attacker_u33,
        var3_pt=attacker_v33,
        sponsor_kp=ATTACKER_KP,
        fee_value=MINER_FEE,  # 0.001 ERG
    )
    assert_fixture_balanced(dos_ctx)
    dos_msg = tx_bytes_to_sign(dos_ctx["spendingTransaction"])

    # 1. BEFORE PR #13 Patch 01: Real Ergo 6.0.8 VM reduces to bare ProveDHTuple with ZERO stealthBenefPk!
    # Attacker produces a valid 56-byte ProveDHTuple proof using their arbitrary scalar w -> DoS SUCCEEDS!
    st_pre, resp_pre = ergo_vm.execute(bill_fx["pre_patch01_src"], dos_ctx)
    assert st_pre == 200 and isinstance(resp_pre, dict)
    ast_pre = resp_pre["value"]
    assert collect_dlogs(ast_pre) == set(), "Pre-PR-#13 Path 3 lacked ProveDlog(stealthBenefPk)"
    dhts_pre = _find_dh_tuples(ast_pre)
    assert len(dhts_pre) == 1
    assert dhts_pre[0]["u"].lower() == attacker_u33.hex()
    assert dhts_pre[0]["v"].lower() == attacker_v33.hex()
    attacker_bare_dht = prove_dht_sigma(
        ATTACKER_KP.secret_bytes, G_BYTES, bill_fx["ephem_r33"], attacker_u33, attacker_v33, dos_msg
    )
    assert len(attacker_bare_dht) == 56
    assert verify_dht_sigma(G_BYTES, bill_fx["ephem_r33"], attacker_u33, attacker_v33, dos_msg, attacker_bare_dht) is True

    # 2. AFTER PR #13 Patch 01 (CURRENT HARDENED CONTRACT):
    # Real Ergo 6.0.8 VM MUST require CAND(ProveDHTuple(G, ephemR, attacker_u, attacker_v), ProveDlog(stealthBenefPk))!
    st_cur, resp_cur = ergo_vm.execute(bill_fx["script_src"], dos_ctx)
    assert st_cur == 200 and isinstance(resp_cur, dict)
    ast_cur = resp_cur["value"]
    _assert_cand_dht_dlog_ast(
        ast_cur,
        expected_h_hex=bill_fx["ephem_r33"].hex(),
        expected_u_hex=attacker_u33.hex(),
        expected_v_hex=attacker_v33.hex(),
        expected_dlog_hex=bill_fx["stealth_pk33"].hex(),
    )

    # Attacker's bare 56B ProveDHTuple proof is rejected by the hardened CAND verifier!
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES, bill_fx["ephem_r33"], attacker_u33, attacker_v33, bill_fx["stealth_pk33"], dos_msg, attacker_bare_dht
        )
        is False
    )
    # Attacker forging an 88B CAND using their own key instead of victim's stealthBenefPk verifies True for
    # attacker's pubkey (non-tautological positive control) and False for victim's stealthBenefPk!
    attacker_cand = prove_cand_dht_dlog_sigma(
        ATTACKER_KP.secret_bytes,
        G_BYTES,
        bill_fx["ephem_r33"],
        attacker_u33,
        attacker_v33,
        ATTACKER_KP.secret_bytes,
        dos_msg,
    )
    assert len(attacker_cand) == 88
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES, bill_fx["ephem_r33"], attacker_u33, attacker_v33, ATTACKER_KP.pubkey, dos_msg, attacker_cand
        )
        is True
    )
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES, bill_fx["ephem_r33"], attacker_u33, attacker_v33, bill_fx["stealth_pk33"], dos_msg, attacker_cand
        )
        is False
    )

    # 2b. Degenerate identity point (O, O) in var #1 & var #3 by unauthenticated attacker:
    # Pre-Patch-01 reduced to bare ProveDHTuple(G, ephemR, O, O) (zero ProveDlog, trivially satisfied by w=0);
    # Post-Patch-01 MUST still emit exact CAND(ProveDHTuple(G, ephemR, O, O), ProveDlog(stealthBenefPk))!
    id_ext = {"0": sigma_byte(3), "1": "07" + ("00" * 33), "3": "07" + ("00" * 33)}
    id_ctx = _make_path3_ctx(
        bill_fx,
        sponsor_kp=ATTACKER_KP,
        extension_override=id_ext,
    )
    st_id_pre, resp_id_pre = ergo_vm.execute(bill_fx["pre_patch01_src"], id_ctx)
    assert st_id_pre == 200 and collect_dlogs(resp_id_pre["value"]) == set()
    dhts_id_pre = _find_dh_tuples(resp_id_pre["value"])
    assert len(dhts_id_pre) == 1 and dhts_id_pre[0]["u"] == "00" * 33 and dhts_id_pre[0]["v"] == "00" * 33

    st_id, resp_id = ergo_vm.execute(bill_fx["script_src"], id_ctx)
    assert st_id == 200 and isinstance(resp_id, dict)
    _assert_cand_dht_dlog_ast(
        resp_id["value"],
        expected_h_hex=bill_fx["ephem_r33"].hex(),
        expected_u_hex="00" * 33,
        expected_v_hex="00" * 33,
        expected_dlog_hex=bill_fx["stealth_pk33"].hex(),
    )

    # 3. Read-only viewing-key holder (e.g., an external auditor holding genuine `view_sk`,
    # WITHOUT the bearer's `spend_sk` / `stealth_spend_sk`) is ALSO blocked from rotating the bill!
    ro_ctx = _make_path3_ctx(bill_fx, sponsor_kp=ATTACKER_KP)
    assert_fixture_balanced(ro_ctx)
    st_ro, resp_ro = ergo_vm.execute(bill_fx["script_src"], ro_ctx)
    assert st_ro == 200 and collect_dlogs(resp_ro["value"]) == {bill_fx["stealth_pk33"].hex()}
    ro_msg = tx_bytes_to_sign(ro_ctx["spendingTransaction"])
    ro_forged_cand = prove_cand_dht_dlog_sigma(
        bill_fx["sid"].view_kp.secret_bytes,
        G_BYTES,
        bill_fx["ephem_r33"],
        bill_fx["view_pk33"],
        bill_fx["shared_s33"],
        bill_fx["sid"].view_kp.secret_bytes,  # Only has view_sk, not stealth_spend_sk!
        ro_msg,
    )
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES,
            bill_fx["ephem_r33"],
            bill_fx["view_pk33"],
            bill_fx["shared_s33"],
            bill_fx["view_pk33"],
            ro_msg,
            ro_forged_cand,
        )
        is True
    )
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES,
            bill_fx["ephem_r33"],
            bill_fx["view_pk33"],
            bill_fx["shared_s33"],
            bill_fx["stealth_pk33"],
            ro_msg,
            ro_forged_cand,
        )
        is False
    )


@pytest.mark.parametrize("variant", ["v17", "v15_tokenized", "v15_standalone"])
def test_path3_valid_bearer_signed_audit_v17_and_v15(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any], variant: str
) -> None:
    """Valid bearer-signed Path 3 audit passes on V17 and V15 (exact value & top-up); false DH tuple is unsatisfiable."""
    bill_fx = _make_dark_bill_fixture(audit_env, variant=variant, seed_tag=f"rt09-valid-{variant}".encode())

    # 1. Standard value-preserving Path 3 audit (`out0.value == SELF.value`)
    ctx_ok = _make_path3_ctx(bill_fx)
    assert_fixture_balanced(ctx_ok)
    st, resp = ergo_vm.execute(bill_fx["script_src"], ctx_ok)
    assert st == 200 and isinstance(resp, dict), f"VM HTTP {st}: {resp}"
    ast = resp["value"]
    assert resp["cost"] > 0
    _assert_cand_dht_dlog_ast(
        ast,
        expected_h_hex=bill_fx["ephem_r33"].hex(),
        expected_u_hex=bill_fx["view_pk33"].hex(),
        expected_v_hex=bill_fx["shared_s33"].hex(),
        expected_dlog_hex=bill_fx["stealth_pk33"].hex(),
    )

    msg = tx_bytes_to_sign(ctx_ok["spendingTransaction"])
    assert len(compute_tx_id(ctx_ok["spendingTransaction"])) == 64
    proof88 = prove_cand_dht_dlog_sigma(
        bill_fx["sid"].view_kp.secret_bytes,
        G_BYTES,
        bill_fx["ephem_r33"],
        bill_fx["view_pk33"],
        bill_fx["shared_s33"],
        bill_fx["stealth_spend_kp"].secret_bytes,
        msg,
    )
    assert len(proof88) == 88
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES,
            bill_fx["ephem_r33"],
            bill_fx["view_pk33"],
            bill_fx["shared_s33"],
            bill_fx["stealth_pk33"],
            msg,
            proof88,
        )
        is True
    )
    # Tampered proof byte and mutated message MUST fail verification
    tampered = bytearray(proof88)
    tampered[-1] ^= 0x01
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES,
            bill_fx["ephem_r33"],
            bill_fx["view_pk33"],
            bill_fx["shared_s33"],
            bill_fx["stealth_pk33"],
            msg,
            bytes(tampered),
        )
        is False
    )
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES,
            bill_fx["ephem_r33"],
            bill_fx["view_pk33"],
            bill_fx["shared_s33"],
            bill_fx["stealth_pk33"],
            msg + b"\x00",
            proof88,
        )
        is False
    )

    # 2. Positive boundary: ERG top-up (`out0.value > SELF.value`) is permitted by `out0.value >= SELF.value`
    out_topup = deepcopy(bill_fx["bill_box"])
    out_topup["value"] = int(bill_fx["bill_box"]["value"]) + 500_000
    out_topup["creationHeight"] = CREATION_H + 10
    ctx_topup = _make_path3_ctx(bill_fx, out0_override=out_topup)
    assert_fixture_balanced(ctx_topup)
    st_tu, resp_tu = ergo_vm.execute(bill_fx["script_src"], ctx_topup)
    assert st_tu == 200 and collect_dlogs(resp_tu["value"]) == {bill_fx["stealth_pk33"].hex()}
    msg_tu = tx_bytes_to_sign(ctx_topup["spendingTransaction"])
    proof_tu = prove_cand_dht_dlog_sigma(
        bill_fx["sid"].view_kp.secret_bytes,
        G_BYTES,
        bill_fx["ephem_r33"],
        bill_fx["view_pk33"],
        bill_fx["shared_s33"],
        bill_fx["stealth_spend_kp"].secret_bytes,
        msg_tu,
    )
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES,
            bill_fx["ephem_r33"],
            bill_fx["view_pk33"],
            bill_fx["shared_s33"],
            bill_fx["stealth_pk33"],
            msg_tu,
            proof_tu,
        )
        is True
    )

    # 3. Adversarial false Chaum-Pedersen DH tuple: even the legitimate bearer (holding `stealth_spend_sk`)
    # CANNOT claim a false `sharedS' != view_sk * ephemR` for `viewPk`!
    forged_s33 = encode_point(_point_add(decode_point(bill_fx["shared_s33"]), G))
    assert forged_s33 != bill_fx["shared_s33"]
    ctx_bad_dht = _make_path3_ctx(bill_fx, var1_pt=bill_fx["view_pk33"], var3_pt=forged_s33)
    st_bd, resp_bd = ergo_vm.execute(bill_fx["script_src"], ctx_bad_dht)
    assert st_bd == 200
    dhts_bd = _find_dh_tuples(resp_bd["value"])
    assert len(dhts_bd) == 1 and dhts_bd[0]["v"].lower() == forged_s33.hex()
    msg_bd = tx_bytes_to_sign(ctx_bad_dht["spendingTransaction"])
    # Honest proof verifies on the genuine sharedS and MUST fail on forged_s33!
    honest_bd_proof = prove_cand_dht_dlog_sigma(
        bill_fx["sid"].view_kp.secret_bytes,
        G_BYTES,
        bill_fx["ephem_r33"],
        bill_fx["view_pk33"],
        bill_fx["shared_s33"],
        bill_fx["stealth_spend_kp"].secret_bytes,
        msg_bd,
    )
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES,
            bill_fx["ephem_r33"],
            bill_fx["view_pk33"],
            bill_fx["shared_s33"],
            bill_fx["stealth_pk33"],
            msg_bd,
            honest_bd_proof,
        )
        is True
    )
    assert (
        verify_cand_dht_dlog_sigma(
            G_BYTES,
            bill_fx["ephem_r33"],
            bill_fx["view_pk33"],
            forged_s33,
            bill_fx["stealth_pk33"],
            msg_bd,
            honest_bd_proof,
        )
        is False
    )


@pytest.mark.parametrize("variant", ["v17", "v15_tokenized", "v15_standalone"])
def test_path3_mutated_registers_rejected_v17_and_v15(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any], variant: str
) -> None:
    """Path 3 MUST reject ANY mutation, deletion, or type change on registers R4, R5, R6, R7, R8, or R9."""
    bill_fx = _make_dark_bill_fixture(audit_env, variant=variant, seed_tag=f"rt09-regs-{variant}".encode())
    base_regs = bill_fx["bill_box"]["additionalRegisters"]

    # Prepare one clean single-register mutation for every register R4..R9
    alt_c, _ = pedersen_commit(9_000_000, 424242)
    alt_ring = [ATTACKER_KP.pubkey, *bill_fx["ring_pks"][1:]]
    # R8 maturity +1 (extending maturity) and tail byte flip (spec hash tamper)
    orig_mat = int.from_bytes(bill_fx["salted_spec32"][:8], "big", signed=True)
    r8_mat_plus1 = (orig_mat + 1).to_bytes(8, "big", signed=True) + bill_fx["salted_spec32"][8:]
    r8_tail_flip = bill_fx["salted_spec32"][:-1] + bytes([bill_fx["salted_spec32"][-1] ^ 0xFF])
    # R9 single byte flip, truncation (-1 byte), and extension (+1 byte)
    r9_flip = bill_fx["enc_note"][:-1] + bytes([bill_fx["enc_note"][-1] ^ 0x01])
    r9_trunc = bill_fx["enc_note"][:-1]
    r9_extend = bill_fx["enc_note"] + b"\x00"
    assert r9_trunc != bill_fx["enc_note"] and r9_extend != bill_fx["enc_note"]

    mutations: list[tuple[str, dict[str, str], bool]] = [
        ("R4_ephemR_mutated", {**base_regs, "R4": sigma_coll_byte(ATTACKER_KP.pubkey)}, False),
        ("R5_stealthBenefPk_hijacked", {**base_regs, "R5": sigma_group_element(ATTACKER_KP.pubkey)}, False),
        ("R6_pedersenC_inflated", {**base_regs, "R6": sigma_group_element(alt_c)}, False),
        ("R7_houseRing_tampered", {**base_regs, "R7": sigma_coll_group_element(alt_ring)}, False),
        ("R8_maturity_altered", {**base_regs, "R8": sigma_coll_byte(r8_mat_plus1)}, False),
        ("R8_spec_tail_flipped", {**base_regs, "R8": sigma_coll_byte(r8_tail_flip)}, False),
        ("R9_encNote_bitflip", {**base_regs, "R9": sigma_coll_byte(r9_flip)}, False),
        ("R9_encNote_truncated", {**base_regs, "R9": sigma_coll_byte(r9_trunc)}, False),
        ("R9_encNote_extended", {**base_regs, "R9": sigma_coll_byte(r9_extend)}, False),
        ("R9_dropped", {k: v for k, v in base_regs.items() if k != "R9"}, False),
        ("R5_to_R9_dropped", {"R4": base_regs["R4"]}, False),
        ("R4_wrong_type_long", {**base_regs, "R4": sigma_long(12345)}, True),
        ("R5_wrong_type_coll_byte", {**base_regs, "R5": sigma_coll_byte(bill_fx["stealth_pk33"])}, True),
        ("R6_wrong_type_coll_byte", {**base_regs, "R6": sigma_coll_byte(bill_fx["pedersen_c33"])}, True),
    ]

    for label, bad_regs, allow_err in mutations:
        out_bad = make_ergo_box(
            value=int(bill_fx["bill_box"]["value"]),
            ergo_tree_hex=bill_fx["tree_hex"],
            creation_height=CREATION_H + 10,
            assets=deepcopy(bill_fx["bill_box"]["assets"]),
            registers=bad_regs,
            tx_id_hex="81" * 32,
            index=0,
        )
        ctx_bad = _make_path3_ctx(bill_fx, out0_override=out_bad)
        _assert_vm_rejected(ergo_vm, bill_fx["script_src"], ctx_bad, allow_vm_error=allow_err, label=label)

    # Extra `.isDefined` sentinel check: if SELF.R5 == groupGenerator (or SELF.R6 == groupGenerator),
    # dropping R5/R6 on OUTPUTS(0) MUST NOT match via `.getOrElse(groupGenerator)`!
    for reg_key in ("R5", "R6"):
        self_g_regs = {**base_regs, reg_key: sigma_group_element(G_BYTES)}
        self_g_box = make_ergo_box(
            value=int(bill_fx["bill_box"]["value"]),
            ergo_tree_hex=bill_fx["tree_hex"],
            creation_height=CREATION_H,
            assets=deepcopy(bill_fx["bill_box"]["assets"]),
            registers=self_g_regs,
            tx_id_hex="85" * 32,
            index=0,
        )
        # Drop target register and all higher registers (Ergo contiguous register rule)
        drop_from = int(reg_key[1:])
        out_missing_regs = {k: v for k, v in self_g_regs.items() if int(k[1:]) < drop_from}
        out_missing = make_ergo_box(
            value=int(bill_fx["bill_box"]["value"]),
            ergo_tree_hex=bill_fx["tree_hex"],
            creation_height=CREATION_H + 10,
            assets=deepcopy(bill_fx["bill_box"]["assets"]),
            registers=out_missing_regs,
            tx_id_hex="86" * 32,
            index=0,
        )
        fx_g = {**bill_fx, "bill_box": self_g_box}
        _assert_vm_rejected(
            ergo_vm,
            bill_fx["script_src"],
            _make_path3_ctx(fx_g, out0_override=out_missing),
            label=f"groupGenerator_missing_{reg_key}",
        )


@pytest.mark.parametrize("variant", ["v17", "v15_tokenized", "v15_standalone"])
def test_path3_mutated_value_tokens_script_and_input_position_rejected_v17_and_v15(
    ergo_vm: Ergo6OfflineVM, audit_env: dict[str, Any], variant: str
) -> None:
    """Path 3 MUST reject reduced ERG value, token changes, script swaps, input-index/merge attacks, and bad vars."""
    bill_fx = _make_dark_bill_fixture(audit_env, variant=variant, seed_tag=f"rt09-vts-{variant}".encode())
    base_box = bill_fx["bill_box"]

    # 1. Reduced ERG value (-1 nanoERG and -500_000 nanoERG)
    for drop in (1, 500_000):
        out_low = deepcopy(base_box)
        out_low["value"] = int(base_box["value"]) - drop
        out_low["creationHeight"] = CREATION_H + 10
        _assert_vm_rejected(ergo_vm, bill_fx["script_src"], _make_path3_ctx(bill_fx, out0_override=out_low))

    # 2. Mutated tokens
    if bill_fx["tokenized"]:
        bad_token_lists: list[list[dict[str, Any]]] = [
            [],  # Stripped billAuthId!
            [{"tokenId": FAKE_TOKEN_ID, "amount": 1}],  # Swapped token ID!
            [{"tokenId": BILL_AUTH_ID, "amount": 2}],  # Inflated token amount!
            [{"tokenId": BILL_AUTH_ID, "amount": 1}, {"tokenId": DUST_TOKEN_ID, "amount": 1}],  # Extra dust token!
        ]
    else:
        bad_token_lists = [
            [{"tokenId": DUST_TOKEN_ID, "amount": 1}],  # Injected token onto untokenized bill!
            [{"tokenId": BILL_AUTH_ID, "amount": 1}],  # Injected auth token onto untokenized bill!
        ]
    for bad_assets in bad_token_lists:
        out_tok = deepcopy(base_box)
        out_tok["assets"] = bad_assets
        out_tok["creationHeight"] = CREATION_H + 10
        _assert_vm_rejected(ergo_vm, bill_fx["script_src"], _make_path3_ctx(bill_fx, out0_override=out_tok))

    # 3. Mutated script (`propositionBytes`): P2PK hijack & V17<->V15 cross-version swap
    other_bill_tree = audit_env["v15_bill_tree"] if variant == "v17" else audit_env["v17_bill_tree"]
    for bad_tree in (p2pk_ergo_tree_hex(ATTACKER_KP.pubkey), other_bill_tree):
        out_script = deepcopy(base_box)
        out_script["ergoTree"] = bad_tree
        out_script["creationHeight"] = CREATION_H + 10
        _assert_vm_rejected(ergo_vm, bill_fx["script_src"], _make_path3_ctx(bill_fx, out0_override=out_script))

    # 4. Input position attack (`INPUTS(0).id != SELF.id`) & 2-bill merge attack
    ctx_idx1 = _make_path3_ctx(bill_fx, bill_at_index=1)
    _assert_vm_rejected(ergo_vm, bill_fx["script_src"], ctx_idx1)

    bill_fx2 = _make_dark_bill_fixture(
        audit_env, variant=variant, seed_tag=f"rt09-merge2-{variant}".encode(), tx_hex="82" * 32, index=1
    )
    out_merged = deepcopy(base_box)
    out_merged["creationHeight"] = CREATION_H + 10
    fee_merge = make_ergo_box(
        value=int(bill_fx2["bill_box"]["value"]),
        ergo_tree_hex=ERGO_MINER_FEE_TREE_HEX,
        creation_height=CREATION_H + 10,
        tx_id_hex="83" * 32,
        index=1,
    )
    ctx_merge_b2 = make_ergo_like_context(
        height=CREATION_H + 10,
        boxes_to_spend=[base_box, bill_fx2["bill_box"]],
        outputs=[out_merged, fee_merge],
        self_index=1,
        extension={
            "0": sigma_byte(3),
            "1": sigma_group_element(bill_fx2["view_pk33"]),
            "3": sigma_group_element(bill_fx2["shared_s33"]),
        },
    )
    _assert_vm_rejected(ergo_vm, bill_fx2["script_src"], ctx_merge_b2)

    # 5. Missing or wrong-typed context variables & invalid action bytes
    bad_extensions: list[tuple[dict[str, str], bool]] = [
        ({"0": sigma_byte(3), "3": sigma_group_element(bill_fx["shared_s33"])}, False),  # Missing var #1
        ({"0": sigma_byte(3), "1": sigma_group_element(bill_fx["view_pk33"])}, False),  # Missing var #3
        (
            {"0": sigma_byte(3), "1": sigma_coll_byte(bill_fx["view_pk33"]), "3": sigma_group_element(bill_fx["shared_s33"])},
            True,  # Wrong type var #1
        ),
        (
            {"0": sigma_byte(3), "1": sigma_group_element(bill_fx["view_pk33"]), "3": sigma_long(123)},
            True,  # Wrong type var #3
        ),
        ({"0": sigma_byte(5), "1": sigma_group_element(bill_fx["view_pk33"]), "3": sigma_group_element(bill_fx["shared_s33"])}, False),
        ({}, False),
    ]
    for bad_ext, allow_err in bad_extensions:
        _assert_vm_rejected(
            ergo_vm, bill_fx["script_src"], _make_path3_ctx(bill_fx, extension_override=bad_ext), allow_vm_error=allow_err
        )

    # 6. Malformed SELF shape (`houseRing.size == 3`, `saltedSpec.size == 31`, `encNote.size == 71`)
    # and invalid non-curve 33B `ephemR` (decodePoint fail-closed HTTP 400).
    bad_self_regs: list[tuple[dict[str, str], bool]] = [
        ({**base_box["additionalRegisters"], "R7": sigma_coll_group_element(bill_fx["ring_pks"][:3])}, False),
        ({**base_box["additionalRegisters"], "R8": sigma_coll_byte(bill_fx["salted_spec32"][:31])}, False),
        ({**base_box["additionalRegisters"], "R9": sigma_coll_byte(bill_fx["enc_note"][:71])}, False),
        ({**base_box["additionalRegisters"], "R4": sigma_coll_byte(b"\x04" + b"\x11" * 32)}, True),
    ]
    for regs_bad, allow_err in bad_self_regs:
        bad_self = make_ergo_box(
            value=int(base_box["value"]),
            ergo_tree_hex=bill_fx["tree_hex"],
            creation_height=CREATION_H,
            assets=deepcopy(base_box["assets"]),
            registers=regs_bad,
            tx_id_hex="84" * 32,
            index=0,
        )
        bad_fx = {**bill_fx, "bill_box": bad_self}
        _assert_vm_rejected(ergo_vm, bill_fx["script_src"], _make_path3_ctx(bad_fx), allow_vm_error=allow_err)

    # 7. Cross-contract co-spend confusion between V17 Bank and Bill Path 3 MUST fail closed!
    if variant == "v17":
        c_one, _ = pedersen_commit(2_000_000, 999)
        v_bank = _make_vault_box(
            audit_env, value=10_000_000, active=1, c_liab=c_one, auth_supply=99, creation_height=CREATION_H, tx_hex="87" * 32
        )
        out_bill_copy = deepcopy(base_box)
        out_bill_copy["creationHeight"] = CREATION_H + 10
        out_bank_copy = deepcopy(v_bank)
        out_bank_copy["creationHeight"] = CREATION_H + 10
        # 7a: [V17_Bank (idx 0), V17_Bill Path 3 (idx 1)] -> Bill rejects because INPUTS(0).id != SELF.id!
        ctx_cross_bill = make_ergo_like_context(
            height=CREATION_H + 10,
            boxes_to_spend=[v_bank, base_box],
            outputs=[out_bank_copy, out_bill_copy],
            self_index=1,
            extension={
                "0": sigma_byte(3),
                "1": sigma_group_element(bill_fx["view_pk33"]),
                "3": sigma_group_element(bill_fx["shared_s33"]),
            },
        )
        _assert_vm_rejected(
            ergo_vm, bill_fx["script_src"], ctx_cross_bill, allow_vm_error=True, label="cross_bank_idx0_bill_path3"
        )

        # 7b: [V17_Bill Path 3 (idx 0), V17_Bank Action 8 (idx 1)] -> Bank rejects because OUTPUTS(0) is Bill, not Bank!
        ctx_cross_bank = make_ergo_like_context(
            height=CREATION_H + 10,
            boxes_to_spend=[base_box, v_bank],
            outputs=[out_bill_copy, out_bank_copy],
            self_index=1,
            extension={"0": sigma_byte(8)},
        )
        _assert_vm_rejected(ergo_vm, audit_env["bank_src"], ctx_cross_bank, label="cross_bill_path3_bank_idx1")
