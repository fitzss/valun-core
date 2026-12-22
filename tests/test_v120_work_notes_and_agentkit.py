"""End-to-End Empirical Tests for Lane 4: Zero-Arbiter Work-Backed Notes & AgentKit Provider.

Covers:
  1. Zero third-party imports (AST + isolated `python -I`), hedged-nonce non-reuse under frozen RNG,
     and protocol spec integrity.
  2. Exact 6-action schema export across Coinbase AgentKit, MCP (including JSON-RPC 2.0), OpenAI,
     Anthropic, Gemini, and Hermes Agent — with strict zero-Ergo-leakage audit across schemas,
     responses, and errors, plus closed-schema / float / duplicate-key / idempotency checks.
  3. 3-agent real work loop (`Coder` + `Auditor` + `Data-Scraper`) executed strictly through
     `WorkNoteActionProvider`, verifying deterministic delivery predicates (including real
     TLS 1.2 + P-256 + AES-128-GCM 2-of-3 FROST `zkTLS` receipt), netting >= 80% of gross debt
     off-chain (`V18.2` constant-shape k=8 shuffle + quaternary Range64), and settling surviving
     residuals on live WSL `bitcoind v28.1.0` regtest with real Taproot SPV inclusion verification
     and strict `try/finally` daemon teardown.
  4. Zero-arbiter breach slashing on unmodified `ergo-6.0.8.jar` (`EXIT 0`) for BOTH
     `pred_zktls_attested_breach.es` (forged/failed deliverable) and `pred_unpaid_bill.es`
     (unpaid residual past maturity), plus adversarial VM rejections and replay blocking.
  5. Selective-disclosure viewing-key Pedersen solvency privacy (`reserves >= liabilities`)
     with zero leaked counterparty identities or individual note amounts (including 1-note books,
     0-note books, post-netting solvency, insolvency rejection, and tampered-proof rejection).
  6. `bitcoin_spv_finality` predicate hardening and fail-closed mainnet activation gate.
"""

from __future__ import annotations

import ast
from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Iterator

import pytest

from valun_core import surety_kernel as F
from valun_core import taproot as btc
from valun_core import zktls_verifier as Z
from valun_core.agentkit_provider import (
    ACTION_NAMES,
    PROVIDER_NAME,
    WorkNoteActionProvider,
)
from valun_core.cbor import blake2b256
from valun_core.schnorr import KeyPair
from valun_core.taproot_adaptor import MainnetActivationBlockedError
from valun_core.work_notes import (
    DEFAULT_NETTING_EPOCH_SEC,
    L1_CHECKPOINT_CADENCE_SEC,
    PREDICATE_ARTIFACT,
    PREDICATE_BTC_SPV,
    PREDICATE_GIT_CI,
    STATE_BREACHED_SLASHED,
    STATE_DELIVERED,
    STATE_EXTINGUISHED,
    STATE_ISSUED,
    STATE_PENDING_BTC_SETTLEMENT,
    STATE_SETTLED_BTC,
    WorkNoteError,
    WorkNoteLedger,
    build_taproot_settlement_tx,
    compute_artifact_sha256,
    compute_git_ci_policy_id,
    compute_merkle_branch,
    compute_schema_hash,
    execute_breach_warranty_on_vm,
    find_free_loopback_port,
    sign_work_note_digest,
    verify_solvency_selective,
    verify_work_note_signature,
)

ROOT = Path(__file__).resolve().parents[1]

# Strict zero-Ergo-jargon audit patterns for all model-facing AgentKit/MCP/LLM outputs.
# None of these can false-positive on lowercase hex digests ([0-9a-f]) or Bech32m addresses.
FORBIDDEN_ERGO_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ergo*", re.compile(r"\bergo\w*", re.IGNORECASE)),
    ("erg/nanoerg", re.compile(r"\b(?:nano)?ergs?\b", re.IGNORECASE)),
    ("sigma*", re.compile(r"\bsigma\w*", re.IGNORECASE)),
    ("eutxo", re.compile(r"\beutxo\b", re.IGNORECASE)),
    ("provedlog/dht", re.compile(r"\bprove(?:dlog|dhtuple)\b", re.IGNORECASE)),
    ("avl/avltree", re.compile(r"\bavl(?:tree)?\b", re.IGNORECASE)),
    ("scorex", re.compile(r"\bscorex\b", re.IGNORECASE)),
    ("nipopow", re.compile(r"\bnipopow\b", re.IGNORECASE)),
    ("autolykos", re.compile(r"\bautolykos\b", re.IGNORECASE)),
    ("eip-4/17", re.compile(r"\beip-?0*(?:4|17)\b", re.IGNORECASE)),
    ("p2s/p2pk", re.compile(r"\bp2(?:s|pk)\b", re.IGNORECASE)),
    ("box_id", re.compile(r"\bbox_?id\b", re.IGNORECASE)),
    ("vault_nft", re.compile(r"\bvault_?nft\b", re.IGNORECASE)),
    ("bill_auth", re.compile(r"\bbill_?auth\b", re.IGNORECASE)),
    ("slot3", re.compile(r"\bslot\s*3\b", re.IGNORECASE)),
    ("sidecar", re.compile(r"\bsidecar\b", re.IGNORECASE)),
    ("appkit", re.compile(r"\bappkit\b", re.IGNORECASE)),
    ("chaincash", re.compile(r"\bchaincash\b", re.IGNORECASE)),
    ("registers", re.compile(r"\b(?:additionalregisters|propositionbytes|creationheight|treeversion|r[4-9])\b", re.IGNORECASE)),
    ("es_file", re.compile(r"\.es\b", re.IGNORECASE)),
    ("internal_ver_prefix", re.compile(r"\b(?:v20_|v18_|v14_|pred_)", re.IGNORECASE)),
    ("covenant", re.compile(r"\bcovenant\b", re.IGNORECASE)),
    ("ergo_jar", re.compile(r"\bjar_sha256\b", re.IGNORECASE)),
)


def find_ergo_jargon(obj: Any) -> list[str]:
    """Scan serialized JSON (or string) for any forbidden Ergo-specific jargon."""
    text = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True)
    hits: list[str] = []
    for label, pat in FORBIDDEN_ERGO_PATTERNS:
        found = pat.findall(text)
        if found:
            hits.append(f"{label}:{found[:3]}")
    return hits


def assert_zero_ergo_jargon(obj: Any, context: str = "") -> None:
    hits = find_ergo_jargon(obj)
    assert not hits, f"Ergo jargon leaked in {context}: {hits}"


# ---------------------------------------------------------------------------
# Live WSL / Native `bitcoind v28.1.0` Regtest Harness (Clean Teardown)
# ---------------------------------------------------------------------------

WSL_UBUNTU = ["wsl", "-d", "Ubuntu", "-e"]
WSL_UBUNTU_BITCOIND = "/home/fitzd/valun-integration-regtest/bitcoin-28.1/bin/bitcoind"
WSL_UBUNTU_TMP = Path(r"\\wsl.localhost\Ubuntu\tmp")

WSL_IC1 = ["wsl", "-d", "valun-ic1", "-e"]
WSL_IC1_BITCOIND = "/home/valun/valun-integration-regtest/bitcoin-28.1/bin/bitcoind"
WSL_IC1_TMP = Path(r"\\wsl.localhost\valun-ic1\tmp")


def _locate_bitcoind() -> tuple[list[str], str, str, Path | None, str]:
    candidates: list[tuple[list[str], str | None, Path | None]] = [
        ([], os.getenv("VALUN_BITCOIND_BIN"), None),
        ([], shutil.which("bitcoind"), None),
    ]
    if os.name == "nt" and shutil.which("wsl"):
        candidates.append((WSL_UBUNTU, WSL_UBUNTU_BITCOIND, WSL_UBUNTU_TMP))
        candidates.append((WSL_IC1, WSL_IC1_BITCOIND, WSL_IC1_TMP))
    for prefix, binary, wsl_tmp in candidates:
        if not binary:
            continue
        try:
            banner = subprocess.check_output([*prefix, binary, "--version"], timeout=15, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            continue
        m = re.search(rb"Bitcoin Core version v(\d+)\.(\d+)\.(\d+)", banner)
        if m and (int(m[1]), int(m[2])) >= (28, 1):
            ver_str = f"v{int(m[1])}.{int(m[2])}.{int(m[3])}"
            if prefix:
                cli = str(PurePosixPath(binary).with_name("bitcoin-cli"))
            else:
                sib = Path(binary).with_name("bitcoin-cli" + Path(binary).suffix)
                cli = str(sib) if sib.is_file() else (shutil.which("bitcoin-cli") or "")
                assert cli, "bitcoin-cli required alongside bitcoind"
            return prefix, binary, cli, wsl_tmp, ver_str
    raise AssertionError("bitcoind v28.1.0+ is required and was not found")


def _free_port(prefix: list[str]) -> int:
    if prefix:
        probe = "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"
        return int(subprocess.check_output([*prefix, "python3", "-c", probe], timeout=10))
    return find_free_loopback_port()


class _RegtestNode:
    def __init__(self, cli_cmd: list[str], version_str: str) -> None:
        self.cli_cmd = cli_cmd
        self.version_str = version_str
        self.miner_address = ""

    def rpc(self, method: str, *args: Any) -> Any:
        payload = "".join((a if isinstance(a, str) else json.dumps(a)) + "\n" for a in args)
        opts = ["-rpcwait", "-rpcwaittimeout=25"] if method == "getblockchaininfo" else []
        res = subprocess.run(
            [*self.cli_cmd, *opts, "-stdin", method],
            input=payload.encode("utf-8"),
            capture_output=True,
            timeout=45,
        )
        if res.returncode != 0:
            raise RuntimeError(f"bitcoind RPC {method} failed: {res.stderr.decode(errors='replace').strip()}")
        raw = res.stdout.decode("utf-8").strip()
        if raw.startswith(("{", "[")) or method == "getblockcount":
            return json.loads(raw)
        return raw

    def mine(self, count: int = 1) -> list[str]:
        return list(self.rpc("generatetoaddress", count, self.miner_address))

    def fund_rawtr(self, xonly32: bytes, sats: int) -> tuple[str, int]:
        desc = self.rpc("getdescriptorinfo", f"rawtr({xonly32.hex()})")["descriptor"]
        (addr,) = self.rpc("deriveaddresses", desc)
        assert addr.startswith("bcrt1p")
        txid = self.rpc("sendtoaddress", addr, f"{sats / 100_000_000:.8f}")
        tx = self.rpc("getrawtransaction", txid, True)
        spk = btc.p2tr_scriptpubkey(xonly32).hex()
        (out,) = [o for o in tx["vout"] if o["scriptPubKey"]["hex"] == spk]
        assert round(out["value"] * 100_000_000) == sats
        self.mine(1)
        return str(txid), int(out["n"])

    def broadcast_and_extract_spv(self, raw_tx_hex: str, *, confs: int = 6) -> dict[str, Any]:
        (accept,) = self.rpc("testmempoolaccept", [raw_tx_hex])
        assert accept["allowed"] is True, f"regtest rejected tx: {accept}"
        txid = str(self.rpc("sendrawtransaction", raw_tx_hex))
        mined_hashes = self.mine(confs)
        block_hash = mined_hashes[0]
        block = self.rpc("getblock", block_hash, 2)
        txids = [str(t["txid"]) for t in block["tx"]]
        tx_index = txids.index(txid)
        assert tx_index >= 1, "settlement tx must not be coinbase"
        block_header_hex = str(self.rpc("getblockheader", block_hash, False))
        conf_headers = [str(self.rpc("getblockheader", h, False)) for h in mined_hashes[1:]]
        return {
            "txid": txid,
            "raw_tx_hex": str(block["tx"][tx_index]["hex"]),
            "tx_index": tx_index,
            "tx_merkle_branch": compute_merkle_branch(txids, tx_index),
            "coinbase_raw_tx_hex": str(block["tx"][0]["hex"]),
            "coinbase_merkle_branch": compute_merkle_branch(txids, 0),
            "block_header_hex": block_header_hex,
            "btc_height": int(block["height"]),
            "confirming_headers_hex": conf_headers,
        }


def _wsl_bitcoind_pids(prefix: list[str], datadir: str) -> list[str]:
    ps = subprocess.run([*prefix, "pgrep", "-ax", "bitcoind"], capture_output=True, text=True, timeout=10)
    if ps.returncode == 1:
        return []
    assert ps.returncode == 0, ps.stderr
    return [line.split()[0] for line in ps.stdout.splitlines() if f"-datadir={datadir}" in line.split()]


@contextmanager
def _running_regtest() -> Iterator[_RegtestNode]:
    prefix, binary, cli, wsl_tmp, ver_str = _locate_bitcoind()
    port = _free_port(prefix)
    major = int(ver_str.lstrip("v").split(".")[0])
    with tempfile.TemporaryDirectory(prefix="valun-wn-btc-", dir=wsl_tmp if prefix else None) as tmp:
        datadir = ("/tmp/" + Path(tmp).name) if prefix else tmp
        common = ["-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
        node = _RegtestNode([*prefix, cli, *common, "-rpcconnect=127.0.0.1"], ver_str)
        flags = [
            "-listen=0",
            "-connect=0",
            "-dnsseed=0",
            "-discover=0",
            "-natpmp=0",
            "-networkactive=0",
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
            "-txindex=0",
            "-fallbackfee=0.0001",
            "-printtoconsole=0",
        ]
        if major == 28:
            flags.append("-upnp=0")
        proc = subprocess.Popen([*prefix, binary, *common, *flags], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            info = node.rpc("getblockchaininfo")
            assert info["chain"] == "regtest"
            net = node.rpc("getnetworkinfo")
            assert net["networkactive"] is False and net["connections"] == 0
            assert net["version"] >= 280100
            node.rpc("createwallet", "valun_work_notes")
            node.miner_address = str(node.rpc("getnewaddress", "miner", "bech32m"))
            node.mine(105)
            yield node
        finally:
            try:
                if proc.poll() is None:
                    node.rpc("stop")
            finally:
                for timeout, sig in ((30, "-TERM"), (10, "-KILL")):
                    try:
                        proc.wait(timeout=timeout)
                        break
                    except subprocess.TimeoutExpired:
                        if prefix:
                            for pid in _wsl_bitcoind_pids(prefix, datadir):
                                subprocess.run([*prefix, "kill", sig, pid], check=False, timeout=5)
                        elif sig == "-TERM":
                            proc.terminate()
                        else:
                            proc.kill()
                proc.wait(timeout=10)
                if prefix:
                    assert not _wsl_bitcoind_pids(prefix, datadir)
    assert not Path(tmp).exists()


@contextmanager
def _make_zktls_fixture(vault_nft: bytes) -> Iterator[tuple[int, int, Z.AttestedZkTlsQuorumVerifier, F.FrostQuorum]]:
    root_ca_sk, root_ca_pub = Z.p256_keypair(b"valun-worknote-root-ca-g1")
    proxy_sk, proxy_pub = Z.p256_keypair(b"valun-worknote-tlsn-proxy")
    quorum = F.FrostQuorum.run_dkg(b"valun-worknote-zktls-quorum", vault_nft)
    try:
        verifier = Z.AttestedZkTlsQuorumVerifier(
            root_ca_pub_p256=root_ca_pub,
            proxy_notary_pub_p256=proxy_pub,
            frost_quorum=quorum,
        )
        yield root_ca_sk, proxy_sk, verifier, quorum
    finally:
        quorum.close()


# ---------------------------------------------------------------------------
# Test 1: Zero Third-Party Imports, Hedged Nonces, Spec Presence
# ---------------------------------------------------------------------------

def test_zero_third_party_imports_hedged_nonces_and_spec(monkeypatch: pytest.MonkeyPatch) -> None:
    stdlib = sys.stdlib_module_names
    local = {p.stem for p in (ROOT / "valun_core").glob("*.py")} | {"valun_core", "enclave"}
    for mod_name in ("work_notes.py", "agentkit_provider.py"):
        src = (ROOT / "valun_core" / mod_name).read_text(encoding="utf-8")
        assert "C:\\tmp" not in src
        tree = ast.parse(src, filename=mod_name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib or top in local, (mod_name, top)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib or top in local, (mod_name, top)

    # Confirm isolated-mode import succeeds with zero site-packages
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r}); import valun_core.work_notes, valun_core.agentkit_provider; print('OK')"
    res = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0 and res.stdout.strip() == "OK", res.stderr

    # Confirm hedged_nonce_scalar prevents nonce reuse even when os.urandom returns all zeros
    monkeypatch.setattr(os, "urandom", lambda n: bytes(n))
    kp1 = KeyPair.from_seed(b"worknote-nonce-1")
    kp2 = KeyPair.from_seed(b"worknote-nonce-2")
    seen_r: set[bytes] = set()
    for i in range(25):
        d = blake2b256(f"msg-{i}".encode("ascii"))
        s1 = sign_work_note_digest(kp1.secret_bytes, kp1.pubkey, d)
        s2 = sign_work_note_digest(kp2.secret_bytes, kp2.pubkey, d)
        assert s1[:33] not in seen_r and s2[:33] not in seen_r and s1[:33] != s2[:33]
        seen_r.add(s1[:33])
        seen_r.add(s2[:33])

    # Confirm spec exists and documents all core sections
    spec_text = (ROOT / "docs" / "WORK_BACKED_NOTES_SPEC.md").read_text(encoding="utf-8")
    for required in (
        "valun-worknote/1",
        "git_commit_ci_receipt",
        "content_addressed_artifact",
        "bitcoin_spv_finality",
        "V18.2",
        "pred_zktls_attested_breach.es",
        "pred_unpaid_bill.es",
        "pred_btc_non_delivery.es",
        "v14_bitcoin_header_relay.es",
        "hedged_nonce_scalar",
        "agentkit_provider.py",
    ):
        assert required in spec_text, f"missing {required!r} in WORK_BACKED_NOTES_SPEC.md"


# ---------------------------------------------------------------------------
# Test 2: AgentKit / MCP / LLM Action Schemas & Zero-Ergo-Leakage Audit
# ---------------------------------------------------------------------------

def test_agentkit_schemas_adapters_and_zero_ergo_leakage() -> None:
    ledger = WorkNoteLedger()
    ledger.register_agent("Alice", seed=b"alice-schema")
    ledger.register_agent("Bob", seed=b"bob-schema")
    provider = WorkNoteActionProvider(ledger)

    assert provider.name == PROVIDER_NAME
    assert provider.supports_network("bitcoin-regtest") is True
    assert provider.supports_network({"protocol_family": "bitcoin"}) is True
    assert provider.supports_network("ethereum-mainnet") is False

    # 1. Coinbase AgentKit
    ak = provider.get_actions()
    assert [a.name for a in ak] == list(ACTION_NAMES)
    assert len(ak) == 6
    ak_serializable = [{"name": a.name, "description": a.description, "args_schema": a.args_schema} for a in ak]
    assert_zero_ergo_jargon(ak_serializable, "agentkit")

    # 2. MCP tools + JSON-RPC 2.0
    mcp = provider.to_mcp_tools()
    assert [t["name"] for t in mcp] == list(ACTION_NAMES)
    assert_zero_ergo_jargon(mcp, "mcp")
    init_resp = provider.handle_mcp_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["serverInfo"]["name"] == PROVIDER_NAME
    assert_zero_ergo_jargon(init_resp, "mcp-initialize")
    list_resp = provider.handle_mcp_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert [t["name"] for t in list_resp["result"]["tools"]] == list(ACTION_NAMES)
    assert_zero_ergo_jargon(list_resp, "mcp-tools-list")

    # 3. OpenAI
    oai = provider.to_openai_tools()
    assert len(oai) == 6 and [t["function"]["name"] for t in oai] == list(ACTION_NAMES)
    assert all(t["type"] == "function" for t in oai)
    assert_zero_ergo_jargon(oai, "openai")

    # 4. Anthropic
    ant = provider.to_anthropic_tools()
    assert len(ant) == 6 and [t["name"] for t in ant] == list(ACTION_NAMES)
    assert all("input_schema" in t for t in ant)
    assert_zero_ergo_jargon(ant, "anthropic")

    # 5. Gemini (no additionalProperties)
    gem = provider.to_gemini_tools()
    assert len(gem) == 6 and [t["name"] for t in gem] == list(ACTION_NAMES)
    assert "additionalProperties" not in json.dumps(gem)
    assert_zero_ergo_jargon(gem, "gemini")

    # 6. Hermes Agent
    herm = provider.to_hermes_tools()
    assert len(herm) == 6 and [t["name"] for t in herm] == list(ACTION_NAMES)
    assert all(callable(t["handler"]) for t in herm)
    assert_zero_ergo_jargon([{k: v for k, v in t.items() if k != "handler"} for t in herm], "hermes")

    # Strict boundary checks: unknown action, unknown field, float, duplicate key, idempotency
    for bad_resp in (
        provider.invoke("nonexistent_tool", {}),
        provider.invoke("clear_mutual_credit", {"bogus": 1}),
        provider.invoke("clear_mutual_credit", {"apply": 1.5}),
        provider.dispatch("clear_mutual_credit", '{"apply": true, "apply": false}'),
        provider.dispatch("clear_mutual_credit", '{"apply": NaN}'),
        provider.handle_mcp_jsonrpc('{"jsonrpc":"2.0","id":3,"method":"tools/list","extra":1}'),
    ):
        assert_zero_ergo_jargon(bad_resp, "error-response")
        if "ok" in bad_resp:
            assert bad_resp["ok"] is False
        else:
            assert "error" in bad_resp

    # Idempotent replay & conflict via AgentKit ActionDefinition callable
    art_hash = compute_artifact_sha256(b"hello")
    sch_hash = compute_schema_hash({"type": "string"})
    issue_args = {
        "issuer_id": "Alice",
        "payee_id": "Bob",
        "amount_sats": 5_000,
        "predicate_type": PREDICATE_ARTIFACT,
        "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash},
        "maturity_height": 100_000,
        "maturity_ts": 1_800_000_000,
        "request_id": "req-issue-1",
    }
    r1 = ak[0](issue_args)
    r2 = ak[0](issue_args)
    assert r1["ok"] is True and r2["ok"] is True and r2.get("idempotent_replay") is True
    assert r1["note"]["note_id"] == r2["note"]["note_id"]
    conflict = ak[0]({**issue_args, "amount_sats": 6_000})
    assert conflict["ok"] is False and conflict["error_code"] == "E_IDEMPOTENCY"
    assert_zero_ergo_jargon([r1, r2, conflict], "idempotency")


# ---------------------------------------------------------------------------
# Test 3: 3-Agent Real Work Loop + Live WSL `bitcoind v28.1.0` Regtest SPV
# ---------------------------------------------------------------------------

def test_three_agent_work_loop_and_live_bitcoind_regtest_spv() -> None:
    vault_nft = bytes.fromhex("31" * 32)
    base_ts = 1_797_400_000
    maturity_ts = base_ts + 86_400
    maturity_h = 1_900_000

    with _make_zktls_fixture(vault_nft) as (root_ca_sk, proxy_sk, verifier, quorum):
        ledger = WorkNoteLedger(network="regtest", vault_nft_id=vault_nft, zktls_verifier=verifier)
        ledger.register_agent("Coder", reserve_sats=200_000, seed=b"agent-coder-v120")
        ledger.register_agent("Auditor", reserve_sats=200_000, seed=b"agent-auditor-v120")
        ledger.register_agent("Data-Scraper", reserve_sats=200_000, seed=b"agent-scraper-v120")
        provider = WorkNoteActionProvider(ledger)

        # Prepare deterministic work deliverables
        commit_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        suite_hash = compute_artifact_sha256(b"pytest-suite-v1.2.0-deterministic")
        ci_policy16 = compute_git_ci_policy_id("valun-org/security-audit", commit_sha, suite_hash)
        ci_secret = "Bearer ghp_SuperSecretCiTokenMustStayRedacted999"

        audit_artifact = b'{"findings":[],"verified_commits":1,"score":100}'
        audit_schema = {"type": "object", "required": ["findings", "verified_commits", "score"]}
        audit_sha = compute_artifact_sha256(audit_artifact)
        audit_sch_hash = compute_schema_hash(audit_schema)

        data_artifact = b"ts,price_sats\n1797400000,100000\n1797400060,100250\n"
        data_schema = "csv:ts:int,price_sats:int"
        data_sha = compute_artifact_sha256(data_artifact)
        data_sch_hash = compute_schema_hash(data_schema)

        # 1. Issue circular work notes strictly via `agentkit_provider.py`
        # Gross = 100,000 + 95,000 + 90,000 = 285,000 sats
        # Cycle delta = 90,000 -> cancelled = 270,000 (94.73% / 9473 bps >= 80%)
        # Surviving residuals: Coder->Auditor 10,000, Auditor->Data-Scraper 5,000 (total 15,000)
        n1_resp = provider.invoke(
            "issue_work_note",
            {
                "issuer_id": "Coder",
                "payee_id": "Auditor",
                "amount_sats": 100_000,
                "predicate_type": PREDICATE_GIT_CI,
                "predicate_terms": {
                    "repo_id": "valun-org/security-audit",
                    "expected_commit_sha": commit_sha,
                    "expected_test_suite_hash": suite_hash,
                    "api_domain": "api.github.com",
                    "min_tls_ts": base_ts - 600,
                    "max_tls_ts": base_ts + 3_600,
                    "policy_id_hex": ci_policy16.hex(),
                    "min_passed_checks": 12,
                    "zktls_quorum_pubkey_hex": quorum.group_pk.hex(),
                },
                "maturity_height": maturity_h,
                "maturity_ts": maturity_ts,
                "work_spec": "Audit PR #42 and publish passing CI receipt",
            },
        )
        n2_resp = provider.invoke(
            "issue_work_note",
            {
                "issuer_id": "Auditor",
                "payee_id": "Data-Scraper",
                "amount_sats": 95_000,
                "predicate_type": PREDICATE_ARTIFACT,
                "predicate_terms": {
                    "expected_artifact_sha256": audit_sha,
                    "expected_schema_hash": audit_sch_hash,
                    "max_size_bytes": 4096,
                },
                "maturity_height": maturity_h,
                "maturity_ts": maturity_ts,
                "work_spec": "Deliver deterministic audit report JSON",
            },
        )
        n3_resp = provider.invoke(
            "issue_work_note",
            {
                "issuer_id": "Data-Scraper",
                "payee_id": "Coder",
                "amount_sats": 90_000,
                "predicate_type": PREDICATE_ARTIFACT,
                "predicate_terms": {
                    "expected_artifact_sha256": data_sha,
                    "expected_schema_hash": data_sch_hash,
                },
                "maturity_height": maturity_h,
                "maturity_ts": maturity_ts,
                "work_spec": "Deliver cleaned market telemetry CSV",
            },
        )
        for resp in (n1_resp, n2_resp, n3_resp):
            assert resp["ok"] is True, resp
            assert_zero_ergo_jargon(resp, "issue_work_note")

        nid1 = n1_resp["note"]["note_id"]
        nid2 = n2_resp["note"]["note_id"]
        nid3 = n3_resp["note"]["note_id"]
        for nid in (nid1, nid2, nid3):
            assert verify_work_note_signature(ledger.get_note(nid)) is True
            assert ledger.get_note(nid).state == STATE_ISSUED

        # Delivery-gated netting: undelivered notes cannot be cleared
        premature_clear = provider.invoke("clear_mutual_credit", {"note_ids": [nid1, nid2, nid3]})
        assert premature_clear["ok"] is False and premature_clear["error_code"] == "E_NOT_ELIGIBLE"

        # 2. Submit delivery proofs (first verify forged artifact is rejected)
        bad_proof = provider.invoke(
            "submit_deliverable_proof",
            {
                "note_id": nid2,
                "proof": {"artifact_text": '{"findings":["FAKE"]}', "schema_hash": audit_sch_hash},
                "now_ts": base_ts,
            },
        )
        assert bad_proof["ok"] is False and bad_proof["error_code"] == "E_DELIVERY_PROOF_INVALID"
        assert ledger.get_note(nid2).state == STATE_ISSUED

        # Build real TLS 1.2 + P-256 + AES-128-GCM proxy-mode proof for note 1
        ci_web_proof = Z.build_proxy_web_proof(
            root_ca_sk=root_ca_sk,
            proxy_notary_sk=proxy_sk,
            server_domain="api.github.com",
            tls_timestamp_sec=base_ts,
            policy_id16=ci_policy16,
            mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
            observed_amount_nanoerg=15,  # 15 passing checks >= min_passed_checks (12)
            redacted_secret_header_value=ci_secret,
        )
        assert ci_secret not in json.dumps(ci_web_proof)

        d1 = provider.invoke(
            "submit_deliverable_proof",
            {
                "note_id": nid1,
                "proof": {
                    "commit_sha": commit_sha,
                    "test_suite_hash": suite_hash,
                    "ci_passed": True,
                    "web_proof": ci_web_proof,
                    "signer_pair": [1, 2],
                },
                "now_ts": base_ts,
            },
        )
        d2 = provider.invoke(
            "submit_deliverable_proof",
            {
                "note_id": nid2,
                "proof": {"artifact_hex": audit_artifact.hex(), "schema": audit_schema},
                "now_ts": base_ts,
            },
        )
        d3 = provider.invoke(
            "submit_deliverable_proof",
            {
                "note_id": nid3,
                "proof": {"artifact_text": data_artifact.decode("utf-8"), "schema": data_schema},
                "now_ts": base_ts,
            },
        )
        for resp in (d1, d2, d3):
            assert resp["ok"] is True and resp["state"] == STATE_DELIVERED, resp
            assert_zero_ergo_jargon(resp, "submit_deliverable_proof")
        assert d1["receipt"]["attestation_bytes"] == 145
        assert d1["receipt"]["observed_passed_checks"] == 15

        # 3. Multilateral cycle netting via `clear_mutual_credit`
        clear_resp = provider.invoke(
            "clear_mutual_credit",
            {"apply": True, "include_zero_knowledge_proofs": True, "request_id": "req-net-1"},
        )
        assert clear_resp["ok"] is True, clear_resp
        assert clear_resp["gross_sats"] == 285_000
        assert clear_resp["cancelled_sats"] == 270_000
        assert clear_resp["residual_sats"] == 15_000
        assert clear_resp["compression_bps"] == 9_473
        assert clear_resp["compression_bps"] >= 8_000
        assert clear_resp["base_money_moved_sats"] == 0
        assert clear_resp["gas_fee_sats"] == 0
        assert clear_resp["cycles_cleared"] == 1
        zk_sum = clear_resp["cycles"][0]["zk_proof_summary"]
        assert zk_sum["enabled"] is True
        assert zk_sum["real_edges_k"] == 3 and zk_sum["padded_bucket_k"] == 8 and zk_sum["dummy_self_edges"] == 5
        assert zk_sum["shuffle_verified"] is True
        assert zk_sum["delta_range64_verified"] is True
        assert zk_sum["residual_range64_verified"] is True
        assert clear_resp["net_positions"] == {"Auditor": -5_000, "Coder": 10_000, "Data-Scraper": -5_000}
        assert_zero_ergo_jargon(clear_resp, "clear_mutual_credit")

        assert ledger.get_note(nid1).residual_sats == 10_000
        assert ledger.get_note(nid2).residual_sats == 5_000
        assert ledger.get_note(nid3).residual_sats == 0 and ledger.get_note(nid3).state == STATE_EXTINGUISHED

        # 4. Settle both surviving residuals on live WSL `bitcoind v28.1.0` regtest + SPV verification
        settled_txids: list[tuple[str, int, int, int]] = []
        with _running_regtest() as regtest:
            assert regtest.version_str == "v28.1.0"
            for payer_id, payee_id, nid, amt_sats in (
                ("Coder", "Auditor", nid1, 10_000),
                ("Auditor", "Data-Scraper", nid2, 5_000),
            ):
                payer = ledger.get_agent(payer_id)
                f_txid, f_vout = regtest.fund_rawtr(payer.btc_xonly32, 50_000)
                build_resp = provider.invoke(
                    "settle_net_bitcoin",
                    {
                        "mode": "build",
                        "payer_id": payer_id,
                        "payee_id": payee_id,
                        "amount_sats": amt_sats,
                        "funding_txid": f_txid,
                        "funding_vout": f_vout,
                        "funding_amount_sats": 50_000,
                        "fee_sats": 500,
                        "note_ids": [nid],
                        "expiry_height": maturity_h,
                        "network": "regtest",
                        "funding_is_tweaked": True,
                    },
                )
                assert build_resp["ok"] is True, build_resp
                assert_zero_ergo_jargon(build_resp, "settle_build")
                stx = build_resp["settlement"]
                assert stx["recipient_address"].startswith("bcrt1p")
                assert stx["amount_sats"] == amt_sats and stx["change_sats"] == 50_000 - amt_sats - 500

                spv_bundle = regtest.broadcast_and_extract_spv(stx["raw_tx_hex"], confs=6)
                assert spv_bundle["txid"] == stx["txid"]

                conf_resp = provider.invoke(
                    "settle_net_bitcoin",
                    {
                        "mode": "confirm",
                        "settlement_id": stx["settlement_id"],
                        "spv_proof": spv_bundle,
                        "min_confs": 6,
                    },
                )
                assert conf_resp["ok"] is True and conf_resp["status"] == "CONFIRMED_SPV", conf_resp
                assert conf_resp["spv_inclusion"]["verified"] is True
                assert conf_resp["spv_inclusion"]["confirmations"] == 6
                assert conf_resp["spv_inclusion"]["paid_sats"] == amt_sats
                assert_zero_ergo_jargon(conf_resp, "settle_confirm")

                assert ledger.get_note(nid).state == STATE_SETTLED_BTC
                assert ledger.get_note(nid).residual_sats == 0
                settled_txids.append(
                    (
                        conf_resp["txid"],
                        conf_resp["spv_inclusion"]["block_height"],
                        conf_resp["spv_inclusion"]["merkle_depth"],
                        amt_sats,
                    )
                )

        print(
            f"\n[LANE4-REGTEST] gross=285000 cancelled=270000 residual=15000 "
            f"compression_bps={clear_resp['compression_bps']} ({clear_resp['compression_pct']}%) "
            f"txs={settled_txids}"
        )


# ---------------------------------------------------------------------------
# Test 4: Zero-Arbiter Breach Slashing on Unmodified `ergo-6.0.8.jar`
# ---------------------------------------------------------------------------

def test_zero_arbiter_breach_slashing_live_ergo6_vm() -> None:
    vault_nft = bytes.fromhex("31" * 32)
    base_ts = 1_797_400_000
    vault_maturity = 1_944_000
    base_h = vault_maturity - 10_000  # 1_934_000

    api_port = find_free_loopback_port()
    p2p_port = find_free_loopback_port()
    while p2p_port == api_port:
        p2p_port = find_free_loopback_port()

    warrant_quorum = F.FrostQuorum.run_dkg(b"valun-worknote-warrant-vm", vault_nft)
    try:
        with (
            _make_zktls_fixture(vault_nft) as (root_ca_sk, proxy_sk, verifier, zktls_quorum),
            F.OfflineErgo6VM(api_port=api_port, p2p_port=p2p_port) as vm,
        ):
            assert vm.version == "6.0.8"
            ledger = WorkNoteLedger(
                network="regtest",
                vault_nft_id=vault_nft,
                zktls_verifier=verifier,
                warrant_quorum=warrant_quorum,
                vault_maturity_height=vault_maturity,
            )
            ledger.register_agent("Mallory", seed=b"mallory-breach")
            ledger.register_agent("Alice", seed=b"alice-breach")
            ledger.register_agent("Bob", seed=b"bob-breach")
            ledger.register_agent("Carol", seed=b"carol-breach")
            provider = WorkNoteActionProvider(ledger, vm=vm)

            # --- Case A: `pred_zktls_attested_breach.es` (forged deliverable / CI shortfall) ---
            expected_commit = "11" * 20
            suite_hash = compute_artifact_sha256(b"strict-ci-suite")
            policy_a = compute_git_ci_policy_id("valun-org/critical-fix", expected_commit, suite_hash)
            note_a = provider.invoke(
                "issue_work_note",
                {
                    "issuer_id": "Mallory",
                    "payee_id": "Alice",
                    "amount_sats": 65_000,  # 6.5 ERG at 100,000 nanoERG/sat
                    "predicate_type": PREDICATE_GIT_CI,
                    "predicate_terms": {
                        "repo_id": "valun-org/critical-fix",
                        "expected_commit_sha": expected_commit,
                        "expected_test_suite_hash": suite_hash,
                        "api_domain": "api.github.com",
                        "min_tls_ts": base_ts - 600,
                        "max_tls_ts": base_ts + 3_600,
                        "policy_id_hex": policy_a.hex(),
                        "min_passed_checks": 10,
                        "zktls_quorum_pubkey_hex": zktls_quorum.group_pk.hex(),
                    },
                    "maturity_height": base_h + 50,
                    "maturity_ts": base_ts + 3_600,
                },
            )
            assert note_a["ok"] is True
            nid_a = note_a["note"]["note_id"]

            # Mallory submits forged commit SHA -> deterministically rejected
            forged = provider.invoke(
                "submit_deliverable_proof",
                {
                    "note_id": nid_a,
                    "proof": {"commit_sha": "ff" * 20, "test_suite_hash": suite_hash, "ci_passed": True},
                    "now_ts": base_ts,
                },
            )
            assert forged["ok"] is False and forged["error_code"] == "E_DELIVERY_PROOF_INVALID"
            assert ledger.get_note(nid_a).rejected_delivery_attempts == 1

            # Build real TLS 1.2 shortfall transcript (observed = 0 < target = 6.5 ERG)
            shortfall_proof = Z.build_proxy_web_proof(
                root_ca_sk=root_ca_sk,
                proxy_notary_sk=proxy_sk,
                server_domain="api.github.com",
                tls_timestamp_sec=base_ts,
                policy_id16=policy_a,
                mode=F.ZKTLS_MODE_BANK_WIRE,
                observed_amount_nanoerg=0,
                redacted_secret_header_value="Bearer ghp_RedactedShortfallSecret001",
            )
            slash_a = provider.invoke(
                "claim_breach_warranty",
                {
                    "note_id": nid_a,
                    "claimant_id": "Alice",
                    "breach_type": "attested_transcript",
                    "current_height": base_h + 1,
                    "evidence": {
                        "web_proof": shortfall_proof,
                        "domain": "api.github.com",
                        "policy_id_hex": policy_a.hex(),
                        "min_tls_ts": base_ts - 600,
                        "max_tls_ts": base_ts + 3_600,
                        "mode": F.ZKTLS_MODE_BANK_WIRE,
                        "target_amount_units": 65_000 * 100_000,
                        "signer_pair": [1, 3],
                    },
                    "execute_verification": True,
                },
            )
            assert slash_a["ok"] is True, slash_a
            assert slash_a["slashed"] is True and slash_a["layer1_verified"] is True
            assert slash_a["verification_status"] == "EXIT_0"
            assert slash_a["inputs_verified"] == 3
            assert slash_a["verification_cost_units"] > 0
            assert slash_a["note_state"] == STATE_BREACHED_SLASHED
            assert_zero_ergo_jargon(slash_a, "claim_breach_warranty_zktls")

            raw_a = ledger.get_breach_receipt(slash_a["claim_id"])
            assert raw_a["vm_execution"]["ergo_version"] == "6.0.8"
            assert raw_a["vm_execution"]["jar_sha256"] == F.EXPECTED_JAR_SHA256
            assert all(r["accepted"] is True for r in raw_a["vm_execution"]["reductions"])
            cost_a = raw_a["vm_execution"]["total_cost"]

            # Double-claim replay is blocked
            replay_a = provider.invoke(
                "claim_breach_warranty",
                {
                    "note_id": nid_a,
                    "claimant_id": "Alice",
                    "breach_type": "attested_transcript",
                    "current_height": base_h + 2,
                    "evidence": {"web_proof": shortfall_proof, "domain": "api.github.com", "policy_id_hex": policy_a.hex(), "min_tls_ts": base_ts - 600, "max_tls_ts": base_ts + 3_600},
                },
            )
            assert replay_a["ok"] is False and replay_a["error_code"] == "E_ALREADY_SLASHED"

            # --- Case B: `pred_unpaid_bill.es` (unpaid residual past maturity + grace) ---
            bill_mat = base_h + 500  # 1_934_500; + 2_160 grace = 1_936_660 <= claim height 1_937_000
            art_bytes = b"verified-deliverable-unpaid"
            sch_h = compute_schema_hash("raw:bytes")
            note_b = provider.invoke(
                "issue_work_note",
                {
                    "issuer_id": "Bob",
                    "payee_id": "Carol",
                    "amount_sats": 50_000,  # 5.0 ERG residual
                    "predicate_type": PREDICATE_ARTIFACT,
                    "predicate_terms": {
                        "expected_artifact_sha256": compute_artifact_sha256(art_bytes),
                        "expected_schema_hash": sch_h,
                    },
                    "maturity_height": bill_mat,
                    "maturity_ts": base_ts + 3_600,
                },
            )
            assert note_b["ok"] is True
            nid_b = note_b["note"]["note_id"]
            deliv_b = provider.invoke(
                "submit_deliverable_proof",
                {"note_id": nid_b, "proof": {"artifact_hex": art_bytes.hex(), "schema_hash": sch_h}, "now_ts": base_ts},
            )
            assert deliv_b["ok"] is True

            # Adversarial VM probe 1: premature claim (before maturity + grace) rejected by Ergo 6.0.8 VM
            premature_tx = ledger.build_breach_warranty_tx(
                note_id=nid_b,
                claimant_id="Carol",
                predicate_kind="unpaid_bill",
                current_height=bill_mat + 100,
                evidence={},
                payout_sats=49_950,
                grace_blocks=2_160,
                allow_adversarial=True,
            )
            premature_res = execute_breach_warranty_on_vm(premature_tx, vm=vm)
            assert premature_res["verified"] is False and premature_res["exit_code"] == 1
            assert premature_res["reductions"][1]["accepted"] is True
            assert premature_res["reductions"][2]["accepted"] is False

            # Adversarial VM probe 2: domain-mismatched zkTLS attestation rejected by Ergo 6.0.8 VM
            evil_tx = ledger.build_breach_warranty_tx(
                note_id=nid_b,
                claimant_id="Carol",
                predicate_kind="zktls",
                current_height=base_h + 1_000,
                evidence={
                    "web_proof": shortfall_proof,
                    "domain": "api.github.com",
                    "policy_id_hex": policy_a.hex(),
                    "min_tls_ts": base_ts - 600,
                    "max_tls_ts": base_ts + 3_600,
                    "mode": F.ZKTLS_MODE_BANK_WIRE,
                    "target_amount_units": 50_000 * 100_000,
                },
                payout_sats=50_000,
                allow_adversarial=True,
                override_obs_domain32=F.compute_domain_pin("api.evil.io"),
            )
            evil_res = execute_breach_warranty_on_vm(evil_tx, vm=vm)
            assert evil_res["verified"] is False and evil_res["exit_code"] == 1
            assert evil_res["reductions"][1]["accepted"] is True
            assert evil_res["reductions"][2]["accepted"] is False

            # Honest chained second claim on updated AVL+ tree & vault after maturity + grace
            # 50,000 sats * 100,000 = 5,000,000,000 nanoERG; minus 5,000,000 collateral = 4,995,000,000 = 49,950 sats
            slash_b = provider.invoke(
                "claim_breach_warranty",
                {
                    "note_id": nid_b,
                    "claimant_id": "Carol",
                    "breach_type": "unpaid_maturity",
                    "current_height": base_h + 3_000,  # 1_937_000 >= 1_936_660
                    "evidence": {},
                    "payout_sats": 49_950,
                    "grace_blocks": 2_160,
                    "execute_verification": True,
                },
            )
            assert slash_b["ok"] is True, slash_b
            assert slash_b["slashed"] is True and slash_b["layer1_verified"] is True
            assert slash_b["verification_status"] == "EXIT_0"
            assert slash_b["inputs_verified"] == 3
            assert_zero_ergo_jargon(slash_b, "claim_breach_warranty_unpaid_bill")

            raw_b = ledger.get_breach_receipt(slash_b["claim_id"])
            assert all(r["accepted"] is True for r in raw_b["vm_execution"]["reductions"])
            cost_b = raw_b["vm_execution"]["total_cost"]

            print(
                f"\n[LANE4-ERGO6] version={vm.version} "
                f"zktls_cost={cost_a} (per_in={[r['cost'] for r in raw_a['vm_execution']['reductions']]}) "
                f"unpaid_bill_cost={cost_b} (per_in={[r['cost'] for r in raw_b['vm_execution']['reductions']]})"
            )
    finally:
        warrant_quorum.close()


# ---------------------------------------------------------------------------
# Test 5: Selective-Disclosure Viewing-Key Pedersen Solvency Privacy
# ---------------------------------------------------------------------------

def test_selective_disclosure_solvency_privacy() -> None:
    ledger = WorkNoteLedger()
    issuer_pub = ledger.register_agent("IssuerBank", reserve_sats=500_000, min_reserve_floor_sats=20_000, seed=b"iss-priv")
    secret_parties = [
        ("Counterparty_Secret_Omega", 123_457, b"cp-omega", "classified-project-omega-roadmap"),
        ("Counterparty_Secret_Kappa", 77_773, b"cp-kappa", "classified-project-kappa-audit"),
        ("Counterparty_Secret_Zeta", 45_679, b"cp-zeta", "classified-project-zeta-feed"),
    ]
    for name, _amt, seed, _spec in secret_parties:
        ledger.register_agent(name, seed=seed)

    provider = WorkNoteActionProvider(ledger)
    sch_h = compute_schema_hash("v1")
    note_ids: list[str] = []
    for name, amt, _seed, spec in secret_parties:
        resp = provider.invoke(
            "issue_work_note",
            {
                "issuer_id": "IssuerBank",
                "payee_id": name,
                "amount_sats": amt,
                "predicate_type": PREDICATE_ARTIFACT,
                "predicate_terms": {"expected_artifact_sha256": compute_artifact_sha256(name.encode()), "expected_schema_hash": sch_h},
                "maturity_height": 1_000_000,
                "maturity_ts": 1_800_000_000,
                "work_spec": spec,
            },
        )
        assert resp["ok"] is True
        note_ids.append(resp["note"]["note_id"])

    nonce = "external-auditor-challenge-20261217"
    sol_resp = provider.invoke(
        "prove_solvency_selective",
        {"agent_id": "IssuerBank", "auditor_nonce": nonce, "reveal_aggregate_total": False},
    )
    assert sol_resp["ok"] is True and sol_resp["solvent"] is True
    assert_zero_ergo_jargon(sol_resp, "prove_solvency_selective")

    proof = sol_resp["proof"]
    anchor = ledger.get_solvency_anchor("IssuerBank")
    assert anchor["state_root_hex"] == proof["state_root_hex"]
    # External verifier (zero secrets) accepts proof when pinned to signed ledger anchor
    assert provider.verify_solvency_proof(
        proof,
        expected_view_pubkey_hex=issuer_pub["view_pubkey_hex"],
        expected_auditor_nonce=nonce,
        expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
        expected_state_root_hex=anchor["state_root_hex"],
    ) is True

    # Strict zero-flake privacy leakage audit across entire serialized response:
    # 1. Exact key whitelist on proof & Range64 structures (no hidden totals or labels)
    assert set(proof.keys()) == {
        "schema",
        "solvent",
        "nums_h_hex",
        "auditor_nonce",
        "reserve_sats",
        "min_reserve_floor_sats",
        "note_count",
        "counterparties_disclosed",
        "individual_amounts_disclosed",
        "aggregate_total_disclosed",
        "liability_commitments_hex",
        "liability_range_proofs",
        "aggregate_liability_commitment_hex",
        "surplus_commitment_hex",
        "surplus_range_proof",
        "liability_root_hex",
        "reserve_commitment_hex",
        "state_root_hex",
        "ledger_anchor_pubkey_hex",
        "ledger_anchor_signature_hex",
        "viewing_key_binding",
    }
    expected_rp_keys = {
        "schema",
        "nums_h_hex",
        "context_tag_hex",
        "bit_length",
        "commitment_hex",
        "e_root_hex",
        "bit_commitments_hex",
        "e0_hex",
        "z0_hex",
        "z1_hex",
        "plaintext_value_disclosed",
    }
    for rp in [*proof["liability_range_proofs"], proof["surplus_range_proof"]]:
        assert set(rp.keys()) == expected_rp_keys
        assert rp["plaintext_value_disclosed"] is False

    # 2. Collect all integer and non-random-hex string leaves (avoids false positives from
    #    random 6-digit substrings inside 74 KB of uniform hex Range64 scalars).
    int_leaves: list[int] = []
    text_leaves: list[str] = []
    hex64_re = re.compile(r"^[0-9a-f]{64,}$")

    def _collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for v in obj.values():
                _collect(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect(item)
        elif isinstance(obj, bool):
            return
        elif isinstance(obj, int):
            int_leaves.append(obj)
        elif isinstance(obj, str) and not hex64_re.match(obj):
            text_leaves.append(obj)

    _collect(sol_resp)
    total_liab = sum(amt for _, amt, _, _ in secret_parties)  # 246_909
    surplus = 500_000 - 20_000 - total_liab  # 233_091
    forbidden_ints = {amt for _, amt, _, _ in secret_parties} | {total_liab, surplus}
    assert forbidden_ints.isdisjoint(int_leaves), f"leaked integer amount(s): {forbidden_ints & set(int_leaves)}"
    non_hex_blob = "\n".join(text_leaves)
    for val in forbidden_ints:
        assert str(val) not in non_hex_blob

    # 3. Full serialized blob scan for all high-entropy identifiers, names, specs, & secrets
    blob = json.dumps(sol_resp)
    blob_lower = blob.lower()
    assert "IssuerBank" not in blob

    issuer_acct = ledger.get_agent("IssuerBank")
    assert issuer_acct.view_kp.secret_bytes.hex() not in blob_lower
    assert issuer_acct.spend_kp.secret_bytes.hex() not in blob_lower
    assert issuer_acct.btc_secret32.hex() not in blob_lower

    for name, amt, _seed, spec in secret_parties:
        acct = ledger.get_agent(name)
        assert name not in blob
        assert name.split("_")[-1] not in blob
        assert acct.spend_pubkey_hex not in blob_lower
        assert acct.view_pubkey_hex not in blob_lower
        assert acct.btc_xonly_hex() not in blob_lower
        assert f"{amt:016x}" not in blob_lower
        assert spec not in blob
    for nid in note_ids:
        assert nid not in blob_lower
        assert f"{ledger.get_note(nid)._blinding_r:064x}" not in blob_lower

    # Tampered proof rejections
    bad_reserve = deepcopy(proof)
    bad_reserve["reserve_sats"] = 500_001
    assert verify_solvency_selective(bad_reserve, expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex) is False

    bad_nonce = deepcopy(proof)
    bad_nonce["auditor_nonce"] = "wrong-nonce"
    assert verify_solvency_selective(bad_nonce, expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex) is False

    assert verify_solvency_selective(
        proof,
        expected_view_pubkey_hex=KeyPair.from_seed(b"wrong-vk").pubkey.hex(),
        expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
    ) is False

    bad_rp = deepcopy(proof)
    bad_rp["surplus_range_proof"]["e0_hex"][0] = "0" * 64
    assert verify_solvency_selective(bad_rp, expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex) is False

    # 1-note book hides even the single note amount when reveal_aggregate_total=False
    one_pub = ledger.register_agent("IssuerOne", reserve_sats=200_000, seed=b"iss-one")
    ledger.register_agent("OnlyCounterparty_Alpha", seed=b"cp-alpha")
    r_one = provider.invoke(
        "issue_work_note",
        {
            "issuer_id": "IssuerOne",
            "payee_id": "OnlyCounterparty_Alpha",
            "amount_sats": 87_653,
            "predicate_type": PREDICATE_ARTIFACT,
            "predicate_terms": {"expected_artifact_sha256": compute_artifact_sha256(b"one"), "expected_schema_hash": sch_h},
            "maturity_height": 1_000_000,
            "maturity_ts": 1_800_000_000,
        },
    )
    assert r_one["ok"] is True
    sol_one = provider.invoke("prove_solvency_selective", {"agent_id": "IssuerOne", "auditor_nonce": "n-one"})
    assert sol_one["ok"] is True
    assert verify_solvency_selective(
        sol_one["proof"],
        expected_view_pubkey_hex=one_pub["view_pubkey_hex"],
        expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
    ) is True
    blob_one = json.dumps(sol_one)
    assert "total_liabilities_sats" not in sol_one["proof"]
    assert "surplus_sats" not in sol_one["proof"]
    assert f"{87_653:016x}" not in blob_one.lower() and "Alpha" not in blob_one
    one_ints: list[int] = []

    def _collect_ints(obj: Any) -> None:
        if isinstance(obj, dict):
            for v in obj.values():
                _collect_ints(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect_ints(item)
        elif isinstance(obj, int) and not isinstance(obj, bool):
            one_ints.append(obj)

    _collect_ints(sol_one)
    assert 87_653 not in one_ints and 112_347 not in one_ints

    # 0-note book proves solvency cleanly
    zero_pub = ledger.register_agent("IssuerZero", reserve_sats=10_000, seed=b"iss-zero")
    sol_zero = provider.invoke("prove_solvency_selective", {"agent_id": "IssuerZero", "auditor_nonce": "n-zero"})
    assert sol_zero["ok"] is True
    zero_anchor = ledger.get_solvency_anchor("IssuerZero")
    assert zero_anchor["state_root_hex"] == sol_zero["proof"]["state_root_hex"]
    assert verify_solvency_selective(
        sol_zero["proof"],
        expected_view_pubkey_hex=zero_pub["view_pubkey_hex"],
        expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
        expected_state_root_hex=zero_anchor["state_root_hex"],
    ) is True

    # Insolvent issuer rejected, then becomes solvent after cycle netting shrinks residual!
    l2 = WorkNoteLedger()
    l2.register_agent("A", reserve_sats=30_000, seed=b"net-a")
    l2.register_agent("B", reserve_sats=30_000, seed=b"net-b")
    l2.register_agent("C", reserve_sats=30_000, seed=b"net-c")
    p2 = WorkNoteActionProvider(l2)
    h_ok = compute_artifact_sha256(b"ok")
    for u, v, amt in (("A", "B", 100_000), ("B", "C", 95_000), ("C", "A", 90_000)):
        ir = p2.invoke(
            "issue_work_note",
            {
                "issuer_id": u,
                "payee_id": v,
                "amount_sats": amt,
                "predicate_type": PREDICATE_ARTIFACT,
                "predicate_terms": {"expected_artifact_sha256": h_ok, "expected_schema_hash": sch_h},
                "maturity_height": 1_000_000,
                "maturity_ts": 1_800_000_000,
            },
        )
        dr = p2.invoke("submit_deliverable_proof", {"note_id": ir["note"]["note_id"], "proof": {"artifact_text": "ok", "schema": "v1"}})
        assert dr["ok"] is True
    # Before netting: A owes 100,000 > reserve 30,000 -> insolvent
    insol = p2.invoke("prove_solvency_selective", {"agent_id": "A"})
    assert insol["ok"] is False and insol["error_code"] == "E_INSOLVENT"
    # Net cycle: A's residual drops from 100,000 to 10,000 <= reserve 30,000 -> solvent!
    cr = p2.invoke("clear_mutual_credit", {"apply": True, "include_zero_knowledge_proofs": False})
    assert cr["ok"] is True and cr["cancelled_sats"] == 270_000
    post_sol = p2.invoke("prove_solvency_selective", {"agent_id": "A", "auditor_nonce": "post-net", "reveal_aggregate_total": True})
    assert post_sol["ok"] is True and post_sol["proof"]["total_liabilities_sats"] == 10_000
    assert verify_solvency_selective(
        post_sol["proof"],
        expected_auditor_nonce="post-net",
        expected_anchor_pubkey_hex=l2.anchor_pubkey_hex,
    ) is True


# ---------------------------------------------------------------------------
# Test 6: Mainnet Gate & `bitcoin_spv_finality` Adversarial Checks
# ---------------------------------------------------------------------------

def test_mainnet_gate_and_spv_predicate_hardening() -> None:
    sk = (77).to_bytes(32, "big")
    xonly = btc.bip340_pubkey(sk)
    with pytest.raises(MainnetActivationBlockedError):
        build_taproot_settlement_tx(
            settlement_id32=bytes.fromhex("01" * 32),
            vault_nft_id32=bytes.fromhex("02" * 32),
            predicate_hash32=bytes.fromhex("03" * 32),
            payer_id="P",
            payee_id="Q",
            recipient_internal_xonly32=xonly,
            amount_sats=10_000,
            expiry_height=900_000,
            funding_txid="aa" * 32,
            funding_vout=0,
            funding_amount_sats=50_000,
            funding_secret32=sk,
            fee_sats=500,
            network="mainnet",
        )

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("P", seed=b"p-gate")
    ledger.register_agent("Q", seed=b"q-gate")
    provider = WorkNoteActionProvider(ledger)
    resp = provider.invoke(
        "settle_net_bitcoin",
        {
            "mode": "build",
            "payer_id": "P",
            "payee_id": "Q",
            "amount_sats": 10_000,
            "funding_txid": "aa" * 32,
            "funding_vout": 0,
            "funding_amount_sats": 50_000,
            "fee_sats": 500,
            "network": "mainnet",
        },
    )
    assert resp["ok"] is False and resp["error_code"] == "E_MAINNET_GATED"
    assert_zero_ergo_jargon(resp, "mainnet-gate")

    # `bitcoin_spv_finality` predicate rejects forged Merkle branch & coinbase tx_index=0
    stx = build_taproot_settlement_tx(
        settlement_id32=bytes.fromhex("11" * 32),
        vault_nft_id32=bytes.fromhex("22" * 32),
        predicate_hash32=bytes.fromhex("33" * 32),
        payer_id="P",
        payee_id="Q",
        recipient_internal_xonly32=ledger.get_agent("Q").btc_xonly32,
        amount_sats=10_000,
        expiry_height=500,
        funding_txid="bb" * 32,
        funding_vout=0,
        funding_amount_sats=50_000,
        funding_secret32=sk,
        fee_sats=500,
        network="regtest",
    )
    note_r = provider.invoke(
        "issue_work_note",
        {
            "issuer_id": "P",
            "payee_id": "Q",
            "amount_sats": 10_000,
            "predicate_type": PREDICATE_BTC_SPV,
            "predicate_terms": {
                "recipient_scriptpubkey_hex": stx.recipient_scriptpubkey_hex,
                "expected_amount_sats": 10_000,
                "op_return_tag_hex": stx.op_return_tag_hex,
                "min_confs": 1,
                "deadline_btc_height": 500,
                "network": "regtest",
            },
            "maturity_height": 500,
            "maturity_ts": 1_800_000_000,
        },
    )
    assert note_r["ok"] is True
    bad_spv = provider.invoke(
        "submit_deliverable_proof",
        {
            "note_id": note_r["note"]["note_id"],
            "proof": {
                "raw_tx_hex": stx.raw_tx_hex,
                "txid": stx.txid,
                "tx_index": 0,  # coinbase forbidden
                "tx_merkle_branch": ["00" * 32],
                "coinbase_raw_tx_hex": stx.raw_tx_hex,
                "coinbase_merkle_branch": ["00" * 32],
                "block_header_hex": "00" * 80,
                "btc_height": 120,
            },
        },
    )
    assert bad_spv["ok"] is False
    assert_zero_ergo_jargon(bad_spv, "bad-spv")


# ---------------------------------------------------------------------------
# Test 7: V120-02 + H-01 — Duplicate note_ids, Pending Reservation & State Machine
# ---------------------------------------------------------------------------

def _issue_and_deliver_artifact(ledger: WorkNoteLedger, issuer: str, payee: str, sats: int, tag: bytes) -> str:
    sch = compute_schema_hash("v1")
    note = ledger.issue_note(
        issuer_id=issuer,
        payee_id=payee,
        face_sats=sats,
        predicate_type=PREDICATE_ARTIFACT,
        predicate_terms={"expected_artifact_sha256": compute_artifact_sha256(tag), "expected_schema_hash": sch},
        maturity_height=1_934_500,
        maturity_ts=1_800_000_000,
    )
    ledger.submit_delivery_proof(note.note_id, {"artifact_bytes": tag, "schema_hash": sch}, now_ts=1_797_400_000)
    return note.note_id


def test_v120_02_and_h01_duplicate_note_ids_reservation_and_state_machine() -> None:
    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Alice", reserve_sats=5_000, seed=b"h01-alice")
    ledger.register_agent("Bob", reserve_sats=50_000, seed=b"h01-bob")

    nid_ab = _issue_and_deliver_artifact(ledger, "Alice", "Bob", 10_000, b"ab-work")

    # V120-02: Duplicate note_ids with 2x amount_sats MUST be rejected
    with pytest.raises(WorkNoteError) as dup_exc:
        ledger.build_residual_bitcoin_settlement(
            payer_id="Alice",
            payee_id="Bob",
            amount_sats=20_000,
            funding_txid="11" * 32,
            funding_vout=0,
            funding_amount_sats=50_000,
            fee_sats=500,
            note_ids=[nid_ab, nid_ab],
        )
    assert dup_exc.value.error_code == "E_INVALID_PARAM"
    assert ledger.get_note(nid_ab).state == STATE_DELIVERED

    # Build a valid 10,000-sat settlement -> note transitions to PENDING_BTC_SETTLEMENT
    stx = ledger.build_residual_bitcoin_settlement(
        payer_id="Alice",
        payee_id="Bob",
        amount_sats=10_000,
        funding_txid="22" * 32,
        funding_vout=0,
        funding_amount_sats=50_000,
        fee_sats=500,
        note_ids=[nid_ab],
        expiry_height=900_000,
    )
    assert ledger.get_note(nid_ab).state == STATE_PENDING_BTC_SETTLEMENT
    assert ledger.get_note(nid_ab).reserved_settlement_id == stx.settlement_id
    assert stx.locked_residuals == {nid_ab: 10_000}

    # Pending BTC settlement is still an active liability until confirmed on L1
    with pytest.raises(WorkNoteError) as insol_exc:
        ledger.prove_solvency_selective("Alice")
    assert insol_exc.value.error_code == "E_INSOLVENT"

    # H-01: Concurrent re-settlement on already-pending note is rejected
    with pytest.raises(WorkNoteError) as res_exc:
        ledger.build_residual_bitcoin_settlement(
            payer_id="Alice",
            payee_id="Bob",
            amount_sats=10_000,
            funding_txid="33" * 32,
            funding_vout=0,
            funding_amount_sats=50_000,
            fee_sats=500,
            note_ids=[nid_ab],
        )
    assert res_exc.value.error_code == "E_INVALID_STATE"

    # H-01: Deliver B->A 3,000 and attempt netting -> reserved A->B is NOT netted
    nid_ba = _issue_and_deliver_artifact(ledger, "Bob", "Alice", 3_000, b"ba-work")
    plan = ledger.compute_netting_plan(include_v182_proofs=False, apply=True)
    assert plan.cancelled_sats == 0
    assert ledger.get_note(nid_ab).residual_sats == 10_000
    assert ledger.get_note(nid_ab).state == STATE_PENDING_BTC_SETTLEMENT
    with pytest.raises(WorkNoteError) as elig_exc:
        ledger.compute_netting_plan(note_ids=[nid_ab, nid_ba], include_v182_proofs=False)
    assert elig_exc.value.error_code == "E_NOT_ELIGIBLE"

    # V120-02: Concurrent Slot 3 breach warranty claim while pending BTC settlement is rejected
    with pytest.raises(WorkNoteError) as breach_exc:
        ledger.claim_breach_warranty(
            note_id=nid_ab,
            claimant_id="Bob",
            predicate_kind="unpaid_bill",
            current_height=1_937_000,
            evidence={},
            payout_sats=9_900,
            execute_vm=False,
        )
    assert breach_exc.value.error_code == "E_INVALID_STATE"

    # V120-02: confirm_bitcoin_settlement strictly rejects tampered/terminal note states
    dummy_spv = {
        "tx_index": 1,
        "tx_merkle_branch": ["00" * 32],
        "coinbase_raw_tx_hex": stx.raw_tx_hex,
        "coinbase_merkle_branch": ["00" * 32],
        "block_header_hex": "00" * 80,
        "btc_height": 120,
    }
    note_obj = ledger.get_note(nid_ab)
    for bad_state in (STATE_BREACHED_SLASHED, STATE_EXTINGUISHED, STATE_SETTLED_BTC, STATE_DELIVERED):
        note_obj.state = bad_state
        with pytest.raises(WorkNoteError) as conf_exc:
            ledger.confirm_bitcoin_settlement(stx.settlement_id, dummy_spv)
        assert conf_exc.value.error_code == "E_INVALID_STATE"
    note_obj.state = STATE_PENDING_BTC_SETTLEMENT

    # Premature cancel rejected before expiry_height; post-expiry cancel releases note & invalidates tx
    with pytest.raises(WorkNoteError) as prec_exc:
        ledger.cancel_bitcoin_settlement(stx.settlement_id, current_btc_height=899_999)
    assert prec_exc.value.error_code == "E_INVALID_STATE"

    cancel_res = ledger.cancel_bitcoin_settlement(stx.settlement_id, current_btc_height=900_000)
    assert cancel_res["cancelled"] is True and cancel_res["released_note_ids"] == [nid_ab]
    assert ledger.get_note(nid_ab).state == STATE_DELIVERED
    assert ledger.get_note(nid_ab).reserved_settlement_id is None

    with pytest.raises(WorkNoteError) as after_c_exc:
        ledger.confirm_bitcoin_settlement(stx.settlement_id, dummy_spv)
    assert after_c_exc.value.error_code == "E_INVALID_STATE"

    # Slashing after release clears residual_sats to 0 and blocks re-settlement
    slash_res = ledger.claim_breach_warranty(
        note_id=nid_ab,
        claimant_id="Bob",
        predicate_kind="unpaid_bill",
        current_height=1_937_000,
        evidence={},
        payout_sats=9_900,
        execute_vm=False,
    )
    assert slash_res["slashed"] is True
    assert ledger.get_note(nid_ab).state == STATE_BREACHED_SLASHED
    assert ledger.get_note(nid_ab).residual_sats == 0
    with pytest.raises(WorkNoteError) as post_s_exc:
        ledger.build_residual_bitcoin_settlement(
            payer_id="Alice",
            payee_id="Bob",
            amount_sats=10_000,
            funding_txid="44" * 32,
            funding_vout=0,
            funding_amount_sats=50_000,
            fee_sats=500,
            note_ids=[nid_ab],
        )
    assert post_s_exc.value.error_code == "E_INVALID_STATE"


# ---------------------------------------------------------------------------
# Test 8: H-02 — Stale Netting Plan Accounting Drift Rejection
# ---------------------------------------------------------------------------

def test_h02_stale_netting_plan_rejected_and_totals_match_delta() -> None:
    ledger = WorkNoteLedger(network="regtest")
    for name in ("A", "B", "C"):
        ledger.register_agent(name, seed=f"h02-{name}".encode())

    ab = _issue_and_deliver_artifact(ledger, "A", "B", 10_000, b"ab")
    ba = _issue_and_deliver_artifact(ledger, "B", "A", 3_000, b"ba")
    bc = _issue_and_deliver_artifact(ledger, "B", "C", 2_000, b"bc")
    ca = _issue_and_deliver_artifact(ledger, "C", "A", 2_000, b"ca")

    plan_p = ledger.compute_netting_plan(note_ids=[ab, ba], include_v182_proofs=False, apply=False)
    assert plan_p.gross_sats == 13_000 and plan_p.cancelled_sats == 6_000 and plan_p.residual_sats == 7_000
    assert plan_p.ledger_version == ledger.ledger_version
    assert len(plan_p.active_notes_digest) == 64

    # Apply overlapping 3-cycle cancelling 2,000 from A->B (leaving 8,000)
    ledger.compute_netting_plan(note_ids=[ab, bc, ca], include_v182_proofs=False, apply=True)
    assert ledger.get_note(ab).residual_sats == 8_000

    # Stale plan P MUST fail closed (ValueError / E_STALE_PLAN) without mutating residuals
    with pytest.raises(ValueError) as stale_exc:
        ledger.apply_netting_plan(plan_p)
    assert isinstance(stale_exc.value, WorkNoteError) and stale_exc.value.error_code == "E_STALE_PLAN"
    assert ledger.get_note(ab).residual_sats == 8_000
    assert ledger.get_note(ba).residual_sats == 3_000

    # Tampered digest at matching ledger_version is also rejected
    from dataclasses import replace

    fresh = ledger.compute_netting_plan(note_ids=[ab, ba], include_v182_proofs=False, apply=False)
    bad_digest = replace(fresh, active_notes_digest="ff" * 32)
    with pytest.raises(WorkNoteError) as dig_exc:
        ledger.apply_netting_plan(bad_digest)
    assert dig_exc.value.error_code == "E_STALE_PLAN"

    # Applying the fresh plan succeeds and matches committed ledger delta exactly
    before_sum = ledger.get_note(ab).residual_sats + ledger.get_note(ba).residual_sats
    applied = ledger.apply_netting_plan(fresh)
    after_sum = ledger.get_note(ab).residual_sats + ledger.get_note(ba).residual_sats
    assert applied.gross_sats == before_sum == 11_000
    assert applied.cancelled_sats == before_sum - after_sum == 6_000
    assert applied.residual_sats == after_sum == 5_000


# ---------------------------------------------------------------------------
# Test 9: H-03 — Proxy Spend Never Consumed Before Ledger Validation
# ---------------------------------------------------------------------------

def test_h03_proxy_spend_not_consumed_on_invalid_note_or_settlement() -> None:
    from valun_core import passport as P
    from valun_core import runtime_proxy as RP

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Coder", seed=b"h03-coder")
    ledger.register_agent("Auditor", seed=b"h03-auditor")
    owner_kp = KeyPair.from_seed(b"h03-owner")
    root_kp = KeyPair.from_seed(b"h03-root")
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=10_000, allowed_domains=["worknotes.local"])

    hook_calls: list[str] = []

    def counting_hook(action: str, _args: dict[str, Any]) -> None:
        hook_calls.append(action)
        return None

    art_hash = compute_artifact_sha256(b"payload")
    sch_hash = compute_schema_hash("v1")

    with P.PassportStateStore(":memory:") as store, RP.PassportRuntime(pp, store) as rt:
        prov = WorkNoteActionProvider(ledger, proxy=rt, proxy_domain="worknotes.local", cap_hook=counting_hook)

        # Invalid issue_work_note calls MUST fail without consuming proxy budget or calling hook
        invalid_issues = [
            ({"issuer_id": "Coder", "payee_id": "Ghost", "amount_sats": 1_200, "predicate_type": PREDICATE_ARTIFACT, "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash}, "maturity_height": 100_000, "maturity_ts": 1_800_000_000}, "E_UNKNOWN_AGENT"),
            ({"issuer_id": "Coder", "payee_id": "Coder", "amount_sats": 1_200, "predicate_type": PREDICATE_ARTIFACT, "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash}, "maturity_height": 100_000, "maturity_ts": 1_800_000_000}, "E_SELF_NOTE"),
            ({"issuer_id": "Coder", "payee_id": "Auditor", "amount_sats": 1_200, "predicate_type": PREDICATE_ARTIFACT, "predicate_terms": {"expected_artifact_sha256": "not-hex"}, "maturity_height": 100_000, "maturity_ts": 1_800_000_000}, "E_INVALID_PARAM"),
            ({"issuer_id": "Coder", "payee_id": "Auditor", "amount_sats": 1_200, "predicate_type": "bogus_pred", "predicate_terms": {}, "maturity_height": 100_000, "maturity_ts": 1_800_000_000}, "E_INVALID_PREDICATE"),
            ({"issuer_id": "Coder", "payee_id": "Auditor", "amount_sats": 1_200, "predicate_type": PREDICATE_ARTIFACT, "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash}, "maturity_height": 0, "maturity_ts": 1_800_000_000}, "E_INVALID_PARAM"),
        ]
        for args, expected_code in invalid_issues:
            res = prov.invoke("issue_work_note", args)
            assert res["ok"] is False and res["error_code"] == expected_code, res
        assert rt.health()["total_spent"] == 0
        assert len(hook_calls) == 0
        assert len(ledger.list_notes()) == 0

        # One valid issuance spends 1,000 sats
        valid_args = {
            "issuer_id": "Coder",
            "payee_id": "Auditor",
            "amount_sats": 1_000,
            "predicate_type": PREDICATE_ARTIFACT,
            "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash},
            "maturity_height": 100_000,
            "maturity_ts": 1_800_000_000,
            "request_id": "h03-req-1",
        }
        ok_res = prov.invoke("issue_work_note", valid_args)
        assert ok_res["ok"] is True
        nid = ok_res["note"]["note_id"]
        assert rt.health()["total_spent"] == 1_000
        assert len(hook_calls) == 1

        # Conflicting duplicate request_id spends 0 additional sats
        dup_res = prov.invoke("issue_work_note", {**valid_args, "amount_sats": 2_000})
        assert dup_res["ok"] is False and dup_res["error_code"] == "E_IDEMPOTENCY"
        assert rt.health()["total_spent"] == 1_000
        assert len(hook_calls) == 1

        # Invalid settle_net_bitcoin calls spend 0 additional sats
        invalid_settles = [
            ({"mode": "build", "payer_id": "Coder", "payee_id": "Ghost", "amount_sats": 1_000, "funding_txid": "aa" * 32, "funding_vout": 0, "funding_amount_sats": 5_000, "fee_sats": 500}, "E_UNKNOWN_AGENT"),
            ({"mode": "build", "payer_id": "Coder", "payee_id": "Auditor", "amount_sats": 1_000, "funding_txid": "aa" * 32, "funding_vout": 0, "funding_amount_sats": 5_000, "fee_sats": 500, "note_ids": [nid]}, "E_INVALID_STATE"),
            ({"mode": "build", "payer_id": "Coder", "payee_id": "Auditor", "amount_sats": 1_000, "funding_txid": "aa" * 32, "funding_vout": 0, "funding_amount_sats": 1_200, "fee_sats": 500}, "E_INSUFFICIENT_FUNDS"),
            ({"mode": "build", "payer_id": "Coder", "payee_id": "Auditor", "amount_sats": 1_000, "funding_txid": "aa" * 32, "funding_vout": 0, "funding_amount_sats": 5_000, "fee_sats": 500, "network": "mainnet"}, "E_MAINNET_GATED"),
            ({"mode": "build_and_confirm", "payer_id": "Coder", "payee_id": "Auditor", "amount_sats": 1_000, "funding_txid": "aa" * 32, "funding_vout": 0, "funding_amount_sats": 5_000, "fee_sats": 500}, "E_INVALID_PARAM"),
        ]
        for args, expected_code in invalid_settles:
            res = prov.invoke("settle_net_bitcoin", args)
            assert res["ok"] is False and res["error_code"] == expected_code, res
        assert rt.health()["total_spent"] == 1_000
        assert len(hook_calls) == 1


# ---------------------------------------------------------------------------
# Test 10: V120-04 — Artifact Preimage, Git/CI Binding & Solvency Anchoring
# ---------------------------------------------------------------------------

def test_v120_04_delivery_preimage_git_ci_binding_and_solvency_anchoring() -> None:
    vault_nft = bytes.fromhex("51" * 32)
    base_ts = 1_797_400_000

    with _make_zktls_fixture(vault_nft) as (root_ca_sk, proxy_sk, verifier, quorum):
        ledger = WorkNoteLedger(network="regtest", vault_nft_id=vault_nft, zktls_verifier=verifier)
        iss_pub = ledger.register_agent("Issuer", reserve_sats=100_000, seed=b"v04-iss")
        ledger.register_agent("Worker", seed=b"v04-wrk")
        sch_h = compute_schema_hash("v1")

        # 1. Artifact delivery rejects bare echoed SHA-256 and enforces max_size_bytes
        big_data = b"X" * 64
        small_data = b"Y" * 16
        big_sha = compute_artifact_sha256(big_data)
        small_sha = compute_artifact_sha256(small_data)
        n_big = ledger.issue_note(
            issuer_id="Issuer", payee_id="Worker", face_sats=1_000, predicate_type=PREDICATE_ARTIFACT,
            predicate_terms={"expected_artifact_sha256": big_sha, "expected_schema_hash": sch_h, "max_size_bytes": 32},
            maturity_height=100_000, maturity_ts=base_ts + 3600,
        )
        # Bare echoed hash (with or without forged byte_length) is rejected
        for bad_payload in (
            {"artifact_sha256": big_sha, "schema_hash": sch_h},
            {"artifact_sha256": big_sha, "byte_length": 1, "schema_hash": sch_h},
            {"artifact_bytes": big_data, "schema_hash": sch_h},  # exceeds max_size_bytes=32
        ):
            with pytest.raises(WorkNoteError) as exc:
                ledger.submit_delivery_proof(n_big.note_id, bad_payload, now_ts=base_ts)
            assert exc.value.error_code == "E_DELIVERY_PROOF_INVALID"

        n_small = ledger.issue_note(
            issuer_id="Issuer", payee_id="Worker", face_sats=1_000, predicate_type=PREDICATE_ARTIFACT,
            predicate_terms={"expected_artifact_sha256": small_sha, "expected_schema_hash": sch_h, "max_size_bytes": 32},
            maturity_height=100_000, maturity_ts=base_ts + 3600,
        )
        # Conflicting artifact_sha256 alongside valid preimage rejected
        with pytest.raises(WorkNoteError):
            ledger.submit_delivery_proof(
                n_small.note_id, {"artifact_bytes": small_data, "artifact_sha256": big_sha, "schema_hash": sch_h}, now_ts=base_ts
            )
        ledger.submit_delivery_proof(n_small.note_id, {"artifact_bytes": small_data, "schema_hash": sch_h}, now_ts=base_ts)

        # 2. Git/CI delivery requires canonical (repo_id, commit_sha, test_suite_hash) policy binding & blocks replay
        c_a = "aa" * 20
        c_b = "bb" * 20
        s_a = compute_artifact_sha256(b"suite-a")
        s_b = compute_artifact_sha256(b"suite-b")
        pid_a = compute_git_ci_policy_id("org/repo-a", c_a, s_a)

        # Unbound policy_id_hex rejected at issuance
        with pytest.raises(WorkNoteError) as ub_exc:
            ledger.issue_note(
                issuer_id="Issuer", payee_id="Worker", face_sats=1_000, predicate_type=PREDICATE_GIT_CI,
                predicate_terms={
                    "repo_id": "org/repo-a", "expected_commit_sha": c_a, "expected_test_suite_hash": s_a,
                    "api_domain": "api.github.com", "min_tls_ts": base_ts - 60, "max_tls_ts": base_ts + 60,
                    "policy_id_hex": ("99" * 16), "min_passed_checks": 5, "zktls_quorum_pubkey_hex": quorum.group_pk.hex(),
                },
                maturity_height=100_000, maturity_ts=base_ts + 3600,
            )
        assert ub_exc.value.error_code == "E_INVALID_PREDICATE"

        # Produce a valid 145 B attestation for (org/repo-a, c_a, s_a)
        wp = Z.build_proxy_web_proof(
            root_ca_sk=root_ca_sk, proxy_notary_sk=proxy_sk, server_domain="api.github.com",
            tls_timestamp_sec=base_ts, policy_id16=pid_a, mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
            observed_amount_nanoerg=8, redacted_secret_header_value="Bearer secret",
        )
        n_ci_1 = ledger.issue_note(
            issuer_id="Issuer", payee_id="Worker", face_sats=1_000, predicate_type=PREDICATE_GIT_CI,
            predicate_terms={
                "repo_id": "org/repo-a", "expected_commit_sha": c_a, "expected_test_suite_hash": s_a,
                "api_domain": "api.github.com", "min_tls_ts": base_ts - 60, "max_tls_ts": base_ts + 60,
                "policy_id_hex": pid_a.hex(), "min_passed_checks": 5, "zktls_quorum_pubkey_hex": quorum.group_pk.hex(),
            },
            maturity_height=100_000, maturity_ts=base_ts + 3600,
        )
        # Try transplanting attestation to a different repo / commit / test_suite_hash
        for bad_repo, bad_commit, bad_suite in (
            ("org/repo-b", c_a, s_a),
            ("org/repo-a", c_b, s_a),
            ("org/repo-a", c_a, s_b),
        ):
            bad_pid = compute_git_ci_policy_id(bad_repo, bad_commit, bad_suite)
            n_other = ledger.issue_note(
                issuer_id="Issuer", payee_id="Worker", face_sats=1_000, predicate_type=PREDICATE_GIT_CI,
                predicate_terms={
                    "repo_id": bad_repo, "expected_commit_sha": bad_commit, "expected_test_suite_hash": bad_suite,
                    "api_domain": "api.github.com", "min_tls_ts": base_ts - 60, "max_tls_ts": base_ts + 60,
                    "policy_id_hex": bad_pid.hex(), "min_passed_checks": 5, "zktls_quorum_pubkey_hex": quorum.group_pk.hex(),
                },
                maturity_height=100_000, maturity_ts=base_ts + 3600,
            )
            with pytest.raises(WorkNoteError) as tr_exc:
                ledger.submit_delivery_proof(
                    n_other.note_id,
                    {"commit_sha": bad_commit, "test_suite_hash": bad_suite, "ci_passed": True, "web_proof": wp},
                    now_ts=base_ts,
                )
            assert tr_exc.value.error_code == "E_DELIVERY_PROOF_INVALID"

        # Open-commit note cannot accept a commit SHA not matching its policy_id
        n_open = ledger.issue_note(
            issuer_id="Issuer", payee_id="Worker", face_sats=1_000, predicate_type=PREDICATE_GIT_CI,
            predicate_terms={
                "repo_id": "org/repo-a", "expected_test_suite_hash": s_a,
                "api_domain": "api.github.com", "min_tls_ts": base_ts - 60, "max_tls_ts": base_ts + 60,
                "policy_id_hex": pid_a.hex(), "min_passed_checks": 5, "zktls_quorum_pubkey_hex": quorum.group_pk.hex(),
            },
            maturity_height=100_000, maturity_ts=base_ts + 3600,
        )
        with pytest.raises(WorkNoteError):
            ledger.submit_delivery_proof(
                n_open.note_id,
                {"commit_sha": c_b, "test_suite_hash": s_a, "ci_passed": True, "web_proof": wp},
                now_ts=base_ts,
            )

        # Deliver n_ci_1 legitimately, then replay its 145 B attestation on n_open -> blocked!
        delivered_ci = ledger.submit_delivery_proof(
            n_ci_1.note_id,
            {"commit_sha": c_a, "test_suite_hash": s_a, "ci_passed": True, "web_proof": wp},
            now_ts=base_ts,
        )
        att_hex = delivered_ci.delivery_proof["attestation_hex"]
        assert len(bytes.fromhex(att_hex)) == 145
        with pytest.raises(WorkNoteError) as rep_exc:
            ledger.submit_delivery_proof(
                n_open.note_id,
                {"commit_sha": c_a, "test_suite_hash": s_a, "ci_passed": True, "attestation_hex": att_hex},
                now_ts=base_ts,
            )
        assert rep_exc.value.error_code == "E_DELIVERY_PROOF_INVALID"

        # 3. Solvency anchoring: unanchored, omitted note, inflated reserve, duplicate commit, rogue anchor
        honest_proof = ledger.prove_solvency_selective("Issuer", auditor_nonce="v04-n1")
        honest_anchor = ledger.get_solvency_anchor("Issuer")

        # Unanchored verification MUST fail closed
        assert verify_solvency_selective(honest_proof, expected_view_pubkey_hex=iss_pub["view_pubkey_hex"]) is False
        # Partial anchor (only liability root without reserve commitment) MUST fail closed
        assert verify_solvency_selective(honest_proof, expected_liability_root_hex=honest_anchor["liability_root_hex"]) is False
        # Both liability root and reserve commitment succeed
        assert verify_solvency_selective(
            honest_proof,
            expected_liability_root_hex=honest_anchor["liability_root_hex"],
            expected_reserve_commitment_hex=honest_anchor["reserve_commitment_hex"],
        ) is True

        # Rogue issuer holds view_sk and runs a shadow ledger omitting notes & inflating reserve
        rogue_anchor_kp = KeyPair.from_seed(b"rogue-anchor")
        shadow = WorkNoteLedger(network="regtest", vault_nft_id=vault_nft, anchor_keypair=rogue_anchor_kp)
        shadow.register_agent("Issuer", reserve_sats=999_999_999, seed=b"v04-iss")
        forged_proof = shadow.prove_solvency_selective("Issuer", auditor_nonce="v04-n1")
        # Even though view_pubkey matches identically, pinned honest anchor / roots / creditor commitment reject it!
        assert verify_solvency_selective(
            forged_proof,
            expected_view_pubkey_hex=iss_pub["view_pubkey_hex"],
            expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
        ) is False
        assert verify_solvency_selective(
            forged_proof,
            expected_state_root_hex=honest_anchor["state_root_hex"],
        ) is False
        assert verify_solvency_selective(
            forged_proof,
            expected_anchor_pubkey_hex=rogue_anchor_kp.pubkey.hex(),
            required_commitment_hexes=[n_small.pedersen_commitment_hex],
        ) is False
        assert verify_solvency_selective(
            forged_proof,
            expected_anchor_pubkey_hex=rogue_anchor_kp.pubkey.hex(),
            max_attested_reserve_sats=100_000,
        ) is False

        # Duplicate liability commitment entry rejected
        dup_proof = deepcopy(honest_proof)
        dup_proof["liability_commitments_hex"].append(dup_proof["liability_commitments_hex"][0])
        dup_proof["liability_range_proofs"].append(dup_proof["liability_range_proofs"][0])
        dup_proof["note_count"] += 1
        assert verify_solvency_selective(dup_proof, expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex) is False


# ---------------------------------------------------------------------------
# Test 11: V120-08 — Active Lane 5 Cadence & Exact Integer Threshold
# ---------------------------------------------------------------------------

def test_v120_08_active_cadence_enforcement_and_exact_integer_threshold() -> None:
    # Exact integer threshold: float 45e15 / (90e15 + 1) == 0.5 in IEEE-754, but 2*used < cap!
    huge_cap = 90_000_000_000_000_001
    ledger_big = WorkNoteLedger(slot3_epoch_cap_nanoerg=huge_cap)
    assert ledger_big.should_flush_netting_epoch(elapsed_sec=0, surety_utilized_nanoerg=45_000_000_000_000_000) is False
    assert ledger_big.should_flush_netting_epoch(elapsed_sec=0, surety_utilized_nanoerg=45_000_000_000_000_001) is True

    # Controllable clock + auto_flush_netting
    now = [1_000.0]
    ledger = WorkNoteLedger(
        slot3_epoch_cap_nanoerg=2_000_000_000,  # 2 ERG cap -> 1 ERG (10,000 sats) triggers 50% early flush
        clock_fn=lambda: now[0],
        auto_flush_netting=True,
    )
    ledger.register_agent("A", seed=b"v08-a")
    ledger.register_agent("B", seed=b"v08-b")
    assert ledger.netting_epoch_sec == DEFAULT_NETTING_EPOCH_SEC == 30
    assert ledger.l1_checkpoint_cadence_sec == L1_CHECKPOINT_CADENCE_SEC == 120

    ab = _issue_and_deliver_artifact(ledger, "A", "B", 1_000, b"c-ab")
    ba = _issue_and_deliver_artifact(ledger, "B", "A", 1_000, b"c-ba")
    assert ledger.netting_flush_due is False and ledger.l1_checkpoint_due is False

    # Advance 29s: still below 30s cadence
    now[0] = 1_029.0
    sch = compute_schema_hash("v1")
    ledger.issue_note(
        issuer_id="A", payee_id="B", face_sats=10_000, predicate_type=PREDICATE_ARTIFACT,
        predicate_terms={"expected_artifact_sha256": compute_artifact_sha256(b"keep"), "expected_schema_hash": sch},
        maturity_height=1_934_500, maturity_ts=1_800_000_000,
    )
    assert ledger.netting_flush_due is False
    assert ledger.get_note(ab).state == STATE_DELIVERED

    # Advance to 30s: next runtime transition triggers automatic netting flush of A<->B cycle!
    now[0] = 1_030.0
    n_slash = ledger.issue_note(
        issuer_id="A", payee_id="B", face_sats=12_000, predicate_type=PREDICATE_ARTIFACT,
        predicate_terms={"expected_artifact_sha256": compute_artifact_sha256(b"slash"), "expected_schema_hash": sch},
        maturity_height=1_934_500, maturity_ts=1_800_000_000,
    )
    kinds = [e["kind"] for e in ledger.cadence_events]
    assert "NETTING_FLUSH_DUE" in kinds and "NETTING_AUTO_FLUSHED" in kinds
    assert ledger.get_note(ab).state == STATE_EXTINGUISHED
    assert ledger.get_note(ba).state == STATE_EXTINGUISHED
    assert ledger.l1_checkpoint_due is False

    # Advance to 120s: checkpoint due emitted and reset upon mark_l1_checkpoint_anchored()
    now[0] = 1_120.0
    ledger.submit_delivery_proof(n_slash.note_id, {"artifact_bytes": b"slash", "schema_hash": sch})
    assert ledger.l1_checkpoint_due is True
    assert any(e["kind"] == "L1_CHECKPOINT_DUE" for e in ledger.cadence_events)
    ledger.mark_l1_checkpoint_anchored()
    assert ledger.l1_checkpoint_due is False

    # Slashing >= 50% of Slot 3 epoch cap (1.0 ERG >= 50% of 2.0 ERG) immediately flags surety_utilization early flush
    now[0] = 1_121.0
    rec = ledger.claim_breach_warranty(
        note_id=n_slash.note_id,
        claimant_id="B",
        predicate_kind="unpaid_bill",
        current_height=1_937_000,
        evidence={},
        payout_sats=10_000,  # 1.0 ERG
        execute_vm=False,
    )
    assert rec["netting_flush_due"] is True
    assert ledger.flush_due_reason == "surety_utilization"


# ---------------------------------------------------------------------------
# Test 12: Final R2 Red-Team Regressions (H1, H2, M2, M3, M4, L1)
# ---------------------------------------------------------------------------


def test_h1_breach_settlement_conserves_principal_and_tracks_unrecovered() -> None:
    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Debtor", seed=b"h1-debtor")
    ledger.register_agent("Creditor", seed=b"h1-creditor")
    provider = WorkNoteActionProvider(ledger)

    # 15,000-sat note partially netted by 3,000 -> 12,000 residual, then slashed for 10,000 warranty payout
    nid_ab = _issue_and_deliver_artifact(ledger, "Debtor", "Creditor", 15_000, b"h1-ab")
    nid_ba = _issue_and_deliver_artifact(ledger, "Creditor", "Debtor", 3_000, b"h1-ba")
    ledger.compute_netting_plan(note_ids=[nid_ab, nid_ba], include_v182_proofs=False, apply=True)
    assert ledger.get_note(nid_ab).residual_sats == 12_000
    assert ledger.get_note(nid_ab).cancelled_sats == 3_000

    # Negative control: payout exceeding remaining residual (minus collateral) rejected without mutating note
    bad_slash = provider.invoke(
        "claim_breach_warranty",
        {
            "note_id": nid_ab,
            "claimant_id": "Creditor",
            "breach_type": "unpaid_maturity",
            "current_height": 1_937_000,
            "evidence": {},
            "payout_sats": 12_000,  # exceeds 12,000 - 50 sat bill collateral
            "execute_verification": False,
        },
    )
    assert bad_slash["ok"] is False and bad_slash["error_code"] == "E_PAYOUT_EXCEEDS_RESIDUAL"
    assert ledger.get_note(nid_ab).residual_sats == 12_000
    assert ledger.get_note(nid_ab).breached_sats == 0

    slash_resp = provider.invoke(
        "claim_breach_warranty",
        {
            "note_id": nid_ab,
            "claimant_id": "Creditor",
            "breach_type": "unpaid_maturity",
            "current_height": 1_937_000,
            "evidence": {},
            "payout_sats": 10_000,
            "execute_verification": False,
        },
    )
    assert slash_resp["ok"] is True, slash_resp
    assert_zero_ergo_jargon(slash_resp, "h1_claim_breach_warranty")
    assert slash_resp["eliminated_residual_sats"] == 12_000
    assert slash_resp["warranty_payout_sats"] == 10_000
    assert slash_resp["unrecovered_principal_sats"] == 2_000

    note = ledger.get_note(nid_ab)
    assert note.state == STATE_BREACHED_SLASHED
    assert note.face_sats == 15_000
    assert note.cancelled_sats == 3_000
    assert note.settled_sats == 0
    assert note.residual_sats == 0
    assert note.breached_sats == 12_000
    assert note.warranty_payout_sats == 10_000
    assert note.breach_unrecovered_sats == 2_000
    assert note.principal_conserved() is True
    note.assert_principal_conserved()

    acct = ledger.accounting_summary()
    assert acct == {
        "note_count": 2,
        "gross_face_sats": 18_000,
        "cancelled_sats": 6_000,
        "settled_sats": 0,
        "breached_sats": 12_000,
        "warranty_payout_sats": 10_000,
        "breach_unrecovered_sats": 2_000,
        "active_residual_sats": 0,
        "conserved": True,
    }

    # Negative control: corrupting breach_unrecovered_sats trips E_CONSERVATION
    note.breach_unrecovered_sats = 1_999
    assert note.principal_conserved() is False
    with pytest.raises(WorkNoteError) as cons_exc:
        ledger.accounting_summary()
    assert cons_exc.value.error_code == "E_CONSERVATION"
    note.breach_unrecovered_sats = 2_000


def test_h2_failed_auto_netting_never_aborts_or_duplicates_issued_note() -> None:
    from valun_core.work_notes import MAX_NOTE_SATS

    now = [1_000.0]
    ledger = WorkNoteLedger(network="regtest", clock_fn=lambda: now[0], auto_flush_netting=True)
    for name in ("A", "B", "C"):
        ledger.register_agent(name, seed=f"h2-{name}".encode())
    provider = WorkNoteActionProvider(ledger)

    # Two delivered MAX_NOTE_SATS notes from A -> B overflow direct_net_invoices' u63 ceiling (2 * 2^62 == 2^63 > 2^63 - 1)
    _issue_and_deliver_artifact(ledger, "A", "B", MAX_NOTE_SATS, b"h2-max-1")
    _issue_and_deliver_artifact(ledger, "A", "B", MAX_NOTE_SATS, b"h2-max-2")
    assert len(ledger.list_notes()) == 2

    # Advance clock to 30s auto-flush boundary and issue a 3rd note with request_id (and retry identically)
    now[0] = 1_030.0
    sch_h = compute_schema_hash("v1")
    art_h = compute_artifact_sha256(b"h2-note-3")
    req = {
        "issuer_id": "B",
        "payee_id": "C",
        "amount_sats": 1_000,
        "predicate_type": PREDICATE_ARTIFACT,
        "predicate_terms": {"expected_artifact_sha256": art_h, "expected_schema_hash": sch_h},
        "maturity_height": 100_000,
        "maturity_ts": 1_800_000_000,
        "request_id": "h2-idempotent-issue-1",
    }
    first = provider.invoke("issue_work_note", req)
    retry = provider.invoke("issue_work_note", req)
    assert first["ok"] is True, first
    assert retry["ok"] is True and retry.get("idempotent_replay") is True
    assert first["note"]["note_id"] == retry["note"]["note_id"]
    assert len(ledger.list_notes()) == 3
    assert any(e["kind"] == "NETTING_AUTO_FLUSH_FAILED" and e["error_code"] == "E_NETTING_OVERFLOW" for e in ledger.cadence_events)
    assert_zero_ergo_jargon([first, retry], "h2_issue_under_auto_flush_overflow")

    # Direct clearing invocation still surfaces clean E_NETTING_OVERFLOW without Ergo jargon
    direct_clear = provider.invoke("clear_mutual_credit", {"apply": True, "include_zero_knowledge_proofs": False})
    assert direct_clear["ok"] is False and direct_clear["error_code"] == "E_NETTING_OVERFLOW"
    assert_zero_ergo_jargon(direct_clear, "h2_direct_clear_overflow")


def test_m2_netting_prepare_is_all_or_nothing_on_commitment_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    import valun_core.work_notes as wn_mod

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("A", seed=b"m2-a")
    ledger.register_agent("B", seed=b"m2-b")
    n1 = _issue_and_deliver_artifact(ledger, "A", "B", 1_000, b"m2-ab")
    n2 = _issue_and_deliver_artifact(ledger, "B", "A", 1_000, b"m2-ba")

    before_ver = ledger.ledger_version
    before_c1 = ledger.get_note(n1).pedersen_commitment_hex
    before_c2 = ledger.get_note(n2).pedersen_commitment_hex
    before_r1 = ledger.get_note(n1)._blinding_r
    before_r2 = ledger.get_note(n2)._blinding_r

    plan = ledger.compute_netting_plan(include_v182_proofs=False, apply=False)
    real_rand = wn_mod._rand_scalar
    calls = [0]

    def failing_second_scalar() -> int:
        calls[0] += 1
        if calls[0] == 2:
            raise RuntimeError("injected entropy source failure on 2nd commitment")
        return real_rand()

    monkeypatch.setattr(wn_mod, "_rand_scalar", failing_second_scalar)
    with pytest.raises(RuntimeError, match="injected entropy source failure"):
        ledger.apply_netting_plan(plan)

    # Zero partial mutation: both notes remain DELIVERED at 1,000 sats with original commitments & version
    assert ledger.ledger_version == before_ver
    assert [ledger.get_note(n1).residual_sats, ledger.get_note(n2).residual_sats] == [1_000, 1_000]
    assert [ledger.get_note(n1).cancelled_sats, ledger.get_note(n2).cancelled_sats] == [0, 0]
    assert [ledger.get_note(n1).state, ledger.get_note(n2).state] == [STATE_DELIVERED, STATE_DELIVERED]
    assert ledger.get_note(n1).pedersen_commitment_hex == before_c1 and ledger.get_note(n1)._blinding_r == before_r1
    assert ledger.get_note(n2).pedersen_commitment_hex == before_c2 and ledger.get_note(n2)._blinding_r == before_r2

    # Once entropy is restored, the exact same plan applies cleanly and conserves principal
    monkeypatch.setattr(wn_mod, "_rand_scalar", real_rand)
    applied = ledger.apply_netting_plan(plan)
    assert applied.applied is True and applied.cancelled_sats == 2_000
    assert [ledger.get_note(n1).residual_sats, ledger.get_note(n2).residual_sats] == [0, 0]
    assert [ledger.get_note(n1).state, ledger.get_note(n2).state] == [STATE_EXTINGUISHED, STATE_EXTINGUISHED]
    assert ledger.accounting_summary()["conserved"] is True


def test_m3_rejected_reserve_update_never_mutates_balance_or_solvency_anchor() -> None:
    from valun_core.work_notes import MAX_NOTE_SATS

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("A", reserve_sats=0, min_reserve_floor_sats=0, seed=b"m3-a")
    v0 = ledger.ledger_version
    anchor0 = ledger.get_solvency_anchor("A")

    for bad_reserve, bad_floor, expected_code in (
        (500, -1, "E_INVALID_PARAM"),
        (500, True, "E_INVALID_PARAM"),
        (500, MAX_NOTE_SATS + 1, "E_INVALID_PARAM"),
        (-5, 0, "E_INVALID_PARAM"),
    ):
        with pytest.raises(WorkNoteError) as exc:
            ledger.update_agent_reserve("A", bad_reserve, min_reserve_floor_sats=bad_floor)  # type: ignore[arg-type]
        assert exc.value.error_code == expected_code

    assert ledger.ledger_version == v0
    assert ledger.get_agent("A").reserve_sats == 0
    assert ledger.get_agent("A").min_reserve_floor_sats == 0
    assert ledger.get_solvency_anchor("A")["state_root_hex"] == anchor0["state_root_hex"]


def test_m4_broadcaster_failure_returns_pending_settlement_id_and_recovers() -> None:
    from valun_core import passport as P, runtime_proxy as RP

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"m4-payer")
    ledger.register_agent("Payee", seed=b"m4-payee")
    nid1 = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"m4-work-1")
    nid2 = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 3_500, b"m4-work-2")

    owner_kp = KeyPair.from_seed(b"m4-owner")
    root_kp = KeyPair.from_seed(b"m4-root")
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=20_000, allowed_domains=["worknotes.local"])

    attempts = [0]

    def flaky_broadcaster(tx: Any) -> dict[str, Any]:
        attempts[0] += 1
        if attempts[0] == 1:
            raise TimeoutError("simulated Bitcoin RPC broadcast timeout")
        raise WorkNoteError("insufficient confirmations: 0 < min_confs=1", "E_INSUFFICIENT_CONFS")

    with P.PassportStateStore(":memory:") as store, RP.PassportRuntime(pp, store) as rt:
        prov = WorkNoteActionProvider(ledger, broadcaster=flaky_broadcaster, proxy=rt, proxy_domain="worknotes.local")
        args1 = {
            "mode": "build_and_confirm",
            "payer_id": "Payer",
            "payee_id": "Payee",
            "amount_sats": 4_000,
            "funding_txid": "ab" * 32,
            "funding_vout": 0,
            "funding_amount_sats": 10_000,
            "fee_sats": 500,
            "note_ids": [nid1],
            "expiry_height": 900_000,
            "request_id": "m4-settle-req-1",
        }
        r1 = prov.invoke("settle_net_bitcoin", args1)
        assert r1["ok"] is False
        assert r1["error_code"] == "E_BROADCAST_FAILED"
        assert r1["status"] == "PENDING_CONFIRMATION"
        sid1 = r1["settlement_id"]
        assert len(sid1) == 64 and r1["txid"] == r1["settlement"]["txid"]
        assert ledger.get_note(nid1).state == STATE_PENDING_BTC_SETTLEMENT
        assert ledger.get_note(nid1).reserved_settlement_id == sid1
        assert rt.health()["total_spent"] == 4_500  # 4,000 + 500 max_fee charged once
        assert_zero_ergo_jargon(r1, "m4_pending_error_1")

        # Identical retry with same request_id does NOT double-charge proxy or fail with E_INVALID_STATE;
        # it re-attempts broadcast on the existing pending tx and returns the same settlement_id!
        r2 = prov.invoke("settle_net_bitcoin", args1)
        assert r2["ok"] is False and r2["error_code"] == "E_INSUFFICIENT_CONFS"
        assert r2["settlement_id"] == sid1
        assert rt.health()["total_spent"] == 4_500
        assert_zero_ergo_jargon(r2, "m4_pending_error_2")

        # Conflicting args under the pending request_id fail closed with E_IDEMPOTENCY
        conflict = prov.invoke("settle_net_bitcoin", {**args1, "fee_sats": 600})
        assert conflict["ok"] is False and conflict["error_code"] == "E_IDEMPOTENCY"

        # Caller can also cancel after expiry using the returned settlement_id to release the note cleanly
        cancel_info = ledger.cancel_bitcoin_settlement(sid1, current_btc_height=900_000)
        assert cancel_info["cancelled"] is True and cancel_info["released_note_ids"] == [nid1]
        assert ledger.get_note(nid1).state == STATE_DELIVERED

        # Also verify no-request_id build_and_confirm failure returns recoverable settlement_id
        r_noreq = prov.invoke(
            "settle_net_bitcoin",
            {
                "mode": "build_and_confirm",
                "payer_id": "Payer",
                "payee_id": "Payee",
                "amount_sats": 3_500,
                "funding_txid": "cd" * 32,
                "funding_vout": 1,
                "funding_amount_sats": 10_000,
                "fee_sats": 500,
                "note_ids": [nid2],
                "expiry_height": 900_000,
            },
        )
        assert r_noreq["ok"] is False and len(r_noreq["settlement_id"]) == 64
        assert ledger.get_note(nid2).reserved_settlement_id == r_noreq["settlement_id"]
        assert_zero_ergo_jargon(r_noreq, "m4_noreq_pending_error")


def test_l1_empty_ledger_aggregate_commitment_pin_matches_generated_proof() -> None:
    ledger = WorkNoteLedger(network="regtest")
    empty_pub = ledger.register_agent("EmptyAgent", reserve_sats=25_000, min_reserve_floor_sats=5_000, seed=b"l1-empty")
    ledger.register_agent("PeerAgent", seed=b"l1-peer")
    provider = WorkNoteActionProvider(ledger)

    anchor = ledger.get_solvency_anchor("EmptyAgent")
    assert anchor["note_count"] == 0
    assert anchor["aggregate_liability_commitment_hex"] == "00" * 33

    proof = ledger.prove_solvency_selective("EmptyAgent", auditor_nonce="l1-empty-check", reveal_aggregate_total=True)
    # Pinning ALL anchor fields — including aggregate_liability_commitment_hex == "00"*33 — MUST verify True
    assert provider.verify_solvency_proof(
        proof,
        expected_view_pubkey_hex=empty_pub["view_pubkey_hex"],
        expected_auditor_nonce="l1-empty-check",
        expected_liability_root_hex=anchor["liability_root_hex"],
        expected_reserve_commitment_hex=anchor["reserve_commitment_hex"],
        expected_state_root_hex=anchor["state_root_hex"],
        expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
        expected_aggregate_liability_commitment_hex=anchor["aggregate_liability_commitment_hex"],
    ) is True
    # Pinning the proof's own blinded 0-value commitment point also verifies True
    assert provider.verify_solvency_proof(
        proof,
        expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
        expected_aggregate_liability_commitment_hex=proof["aggregate_liability_commitment_hex"],
    ) is True
    # Negative control 1: wrong non-zero point pin on 0-note proof fails closed
    assert provider.verify_solvency_proof(
        proof,
        expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
        expected_aggregate_liability_commitment_hex=KeyPair.from_seed(b"l1-wrong-pt").pubkey.hex(),
    ) is False

    # Negative control 2: empty-ledger sentinel "00"*33 pin MUST reject a non-empty (1-note) proof
    _issue_and_deliver_artifact(ledger, "EmptyAgent", "PeerAgent", 1_000, b"l1-note")
    non_empty_proof = ledger.prove_solvency_selective("EmptyAgent", auditor_nonce="l1-nonempty")
    assert provider.verify_solvency_proof(
        non_empty_proof,
        expected_anchor_pubkey_hex=ledger.anchor_pubkey_hex,
        expected_aggregate_liability_commitment_hex="00" * 33,
    ) is False


def test_r3_v120_r2_03_r3_pending_retry_purged_after_cancel_slash_or_net() -> None:
    """V120-R2-03 / R3: Cancelled/slashed/extinguished pending settlement is purged on retry with 0 broadcaster calls."""
    for scenario in ("cancel_only", "breach_slash", "cancel_and_net"):
        ledger = WorkNoteLedger(network="regtest")
        ledger.register_agent("Payer", seed=b"r3-03-payer")
        ledger.register_agent("Payee", seed=b"r3-03-payee")
        calls: list[str] = []
        should_fail = [True]

        def _broadcaster(tx: Any) -> dict[str, Any]:
            if should_fail[0]:
                raise TimeoutError("RPC timeout before mempool")
            calls.append(tx.txid)
            return {"dummy": True}

        prov = WorkNoteActionProvider(ledger, broadcaster=_broadcaster)
        nid = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r3-03-w1")
        args = {
            "mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000,
            "funding_txid": "ab" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500,
            "note_ids": [nid], "expiry_height": 900_000, "request_id": f"r3-req-{scenario}",
        }
        r1 = prov.invoke("settle_net_bitcoin", args)
        assert r1["ok"] is False and r1["status"] == "PENDING_CONFIRMATION"
        ledger.cancel_bitcoin_settlement(r1["settlement_id"], current_btc_height=900_000)
        if scenario == "breach_slash":
            prov.invoke("claim_breach_warranty", {"note_id": nid, "claimant_id": "Payee", "breach_type": "unpaid_maturity", "current_height": 1_937_000, "evidence": {}, "payout_sats": 3_500, "execute_verification": False})
        elif scenario == "cancel_and_net":
            _issue_and_deliver_artifact(ledger, "Payee", "Payer", 4_000, b"r3-03-w2")
            prov.invoke("clear_mutual_credit", {"apply": True, "include_zero_knowledge_proofs": False})

        should_fail[0] = False
        r2 = prov.invoke("settle_net_bitcoin", args)
        assert r2["ok"] is False and r2["error_code"] == "E_INVALID_STATE"
        assert "status" not in r2
        assert f"r3-req-{scenario}" not in prov._pending_broadcasts
        assert calls == []
        # Subsequent replay also fails closed with 0 broadcasts
        r3 = prov.invoke("settle_net_bitcoin", args)
        assert r3["ok"] is False and r3["error_code"] == "E_INVALID_STATE"
        assert calls == []


def test_r3_r7_sub_dust_btc_change_included_in_proxy_debit() -> None:
    """R7: Sub-dust BTC change absorbed into miner fee is included in valun-proxy spend debit."""
    from valun_core import passport as P, runtime_proxy as RP

    owner_kp, root_kp = KeyPair.from_seed(b"r3-r7-o"), KeyPair.from_seed(b"r3-r7-r")
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=10_000, per_tx_cap=10_000, allowed_domains=["agentkit.local"], allowed_schemes=["https"])
    with P.PassportStateStore(":memory:") as st, RP.PassportRuntime(pp, st) as rt:
        ledger = WorkNoteLedger(network="regtest")
        ledger.register_agent("Payer", seed=b"r3-r7-payer")
        ledger.register_agent("Payee", seed=b"r3-r7-payee")
        prov = WorkNoteActionProvider(ledger, proxy=rt, proxy_domain="agentkit.local", proxy_scheme="https")
        nid1 = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r3-r7-w1")
        # 4600 - 4000 - 500 = 100 (< 330 dust) -> absorbed into fee (actual_fee = 600, total outflow = 4600)
        res = prov.invoke("settle_net_bitcoin", {
            "mode": "build", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000,
            "funding_txid": "11" * 32, "funding_vout": 0, "funding_amount_sats": 4_600, "fee_sats": 500,
            "note_ids": [nid1], "request_id": "r7-dust",
        })
        assert res["ok"] is True
        assert res["settlement"]["fee_sats"] == 600
        assert rt.public_summary()["total_spent"] == 4_600

        # 4830 - 4000 - 500 = 330 (== P2TR_DUST_SATS, creates change output) -> fee stays 500, debit = 4500
        nid2 = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r3-r7-w2")
        res2 = prov.invoke("settle_net_bitcoin", {
            "mode": "build", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000,
            "funding_txid": "22" * 32, "funding_vout": 0, "funding_amount_sats": 4_830, "fee_sats": 500,
            "note_ids": [nid2], "request_id": "r7-change",
        })
        assert res2["ok"] is True
        assert res2["settlement"]["fee_sats"] == 500
        assert rt.public_summary()["total_spent"] == 9_100

    # Tight cap 4550 must deny 4000 + 500 + 100 absorbed dust BEFORE building
    pp_tight = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=4_550, per_tx_cap=4_550, allowed_domains=["agentkit.local"], allowed_schemes=["https"])
    with P.PassportStateStore(":memory:") as st2, RP.PassportRuntime(pp_tight, st2) as rt2:
        ledger2 = WorkNoteLedger(network="regtest")
        ledger2.register_agent("Payer", seed=b"r3-r7-payer")
        ledger2.register_agent("Payee", seed=b"r3-r7-payee")
        prov2 = WorkNoteActionProvider(ledger2, proxy=rt2, proxy_domain="agentkit.local", proxy_scheme="https")
        nid3 = _issue_and_deliver_artifact(ledger2, "Payer", "Payee", 4_000, b"r3-r7-w3")
        denied = prov2.invoke("settle_net_bitcoin", {
            "mode": "build", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000,
            "funding_txid": "33" * 32, "funding_vout": 0, "funding_amount_sats": 4_600, "fee_sats": 500,
            "note_ids": [nid3], "request_id": "r7-tight",
        })
        assert denied["ok"] is False and denied["error_code"] == "E_PER_TX_CAP"
        assert rt2.public_summary()["total_spent"] == 0
        assert ledger2.get_note(nid3).state == STATE_DELIVERED


def test_r3_r8_manual_confirm_completes_pending_idempotency_record(monkeypatch) -> None:
    """R8: Manual settle_net_bitcoin(mode='confirm') completes matching pending build_and_confirm idempotency record."""
    from valun_core import work_notes as wn

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"r3-r8-payer")
    ledger.register_agent("Payee", seed=b"r3-r8-payee")
    bcast_count = [0]

    def _fail_bcast(_tx: Any) -> dict[str, Any]:
        bcast_count[0] += 1
        raise TimeoutError("temporary RPC timeout")

    prov = WorkNoteActionProvider(ledger, broadcaster=_fail_bcast)
    nid = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r3-r8-w1")
    args = {
        "mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000,
        "funding_txid": "cd" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500,
        "note_ids": [nid], "request_id": "r8-orig",
    }
    r1 = prov.invoke("settle_net_bitcoin", args)
    assert r1["ok"] is False and r1["status"] == "PENDING_CONFIRMATION"
    assert bcast_count[0] == 1

    monkeypatch.setattr(wn, "verify_taproot_spv_inclusion", lambda **_kw: {
        "verified": True, "network": "regtest", "block_hash": "11" * 32, "block_height": 105,
        "tip_height": 105, "confirmations": 1, "tx_index": 0, "merkle_depth": 1,
        "merkle_root_hex": "22" * 32, "coinbase_txid": "33" * 32, "target_vout": 0,
        "paid_sats": 4_000, "scriptpubkey_hex": "5120" + "44" * 32, "op_return_tag_hex": "55" * 32,
    })
    rc = prov.invoke("settle_net_bitcoin", {
        "mode": "confirm", "settlement_id": r1["settlement_id"],
        "spv_proof": {
            "tx_index": 0, "tx_merkle_branch": [], "coinbase_raw_tx_hex": "00",
            "coinbase_merkle_branch": [], "block_header_hex": "00" * 80, "btc_height": 105,
        },
        "request_id": "r8-confirm",
    })
    assert rc["ok"] is True and rc["status"] == "CONFIRMED_SPV"
    assert "r8-orig" not in prov._pending_broadcasts

    replay = prov.invoke("settle_net_bitcoin", args)
    assert replay["ok"] is True and replay["status"] == "CONFIRMED_SPV"
    assert replay["idempotent_replay"] is True
    assert replay["settlement_id"] == r1["settlement_id"]
    assert bcast_count[0] == 1


def test_r3_r9_issue_note_isolates_post_commit_clock_failure() -> None:
    """R9: Post-commit cadence clock_fn failure does not fail issue_note or cause duplicate retry issuance."""
    calls = [0]
    def _flaky_clock() -> float:
        calls[0] += 1
        if calls[0] == 2:
            raise RuntimeError("transient monotonic clock glitch")
        return 1000.0 + calls[0]

    ledger = WorkNoteLedger(network="regtest", clock_fn=_flaky_clock)
    ledger.register_agent("Alice", seed=b"r3-r9-a")
    ledger.register_agent("Bob", seed=b"r3-r9-b")
    prov = WorkNoteActionProvider(ledger)
    req = {
        "issuer_id": "Alice", "payee_id": "Bob", "amount_sats": 1_000,
        "predicate_type": PREDICATE_ARTIFACT,
        "predicate_terms": {"expected_artifact_sha256": compute_artifact_sha256(b"r9"), "expected_schema_hash": compute_schema_hash("v1")},
        "maturity_height": 1_940_000, "maturity_ts": 1_800_000_000, "work_spec": "r9 spec", "request_id": "r9-req-1",
    }
    r1 = prov.invoke("issue_work_note", req)
    assert r1["ok"] is True
    assert ledger.accounting_summary()["note_count"] == 1
    assert any(ev["kind"] == "CADENCE_CLOCK_FAILED" and ev["trigger"] == "issue_note" for ev in ledger._cadence_events)

    r2 = prov.invoke("issue_work_note", req)
    assert r2["ok"] is True and r2["idempotent_replay"] is True
    assert r2["note"]["note_id"] == r1["note"]["note_id"]
    assert ledger.accounting_summary()["note_count"] == 1



def test_r4_f02_atomic_btc_broadcast_lock_blocks_concurrent_cancel_and_slash(monkeypatch) -> None:
    """F02: Atomic broadcast guard blocks cancel-before-dispatch races and concurrent cancel/slash while broadcaster runs."""
    import threading

    # (a) Cancel inserted right after validate_pending_bitcoin_settlement completes before broadcast -> 0 retry calls
    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"r4-f02-a"); ledger.register_agent("Payee", seed=b"r4-f02-b")
    fail_first, calls = [True], [0]
    def _bcast(_tx: Any) -> dict[str, Any]:
        calls[0] += 1
        if fail_first[0]:
            raise TimeoutError("tmp")
        return {"dummy": True}
    prov = WorkNoteActionProvider(ledger, broadcaster=_bcast)
    nid = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r4-f02-w1")
    args = {"mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000, "funding_txid": "ab" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500, "note_ids": [nid], "request_id": "f02-1"}
    r1 = prov.invoke("settle_net_bitcoin", args)
    assert r1["status"] == "PENDING_CONFIRMATION" and calls[0] == 1
    orig_val = ledger.validate_pending_bitcoin_settlement
    def _race_cancel(sid: str) -> Any:
        tx = orig_val(sid)
        t = threading.Thread(target=lambda: ledger.cancel_bitcoin_settlement(sid))
        t.start(); t.join(timeout=5.0)
        return tx
    monkeypatch.setattr(ledger, "validate_pending_bitcoin_settlement", _race_cancel)
    fail_first[0] = False
    r2 = prov.invoke("settle_net_bitcoin", args)
    assert r2["ok"] is False and r2["error_code"] == "E_INVALID_STATE" and calls[0] == 1 and "f02-1" not in prov._pending_broadcasts

    # (b) Concurrent cancel & slash while broadcaster is actively executing inside guard fail closed with E_INVALID_STATE
    ledger2 = WorkNoteLedger(network="regtest")
    ledger2.register_agent("Payer", seed=b"r4-f02-c"); ledger2.register_agent("Payee", seed=b"r4-f02-d")
    nid2 = _issue_and_deliver_artifact(ledger2, "Payer", "Payee", 4_000, b"r4-f02-w2")
    probe_errs: list[str] = []
    def _blocking_bcast(tx: Any) -> dict[str, Any]:
        for fn in (
            lambda: ledger2.cancel_bitcoin_settlement(tx.settlement_id),
            lambda: ledger2.claim_breach_warranty(note_id=nid2, claimant_id="Payee", predicate_kind="unpaid_maturity", current_height=1_937_000, evidence={}, payout_sats=3_500, execute_vm=False),
        ):
            def _run(f: Any = fn) -> None:
                try:
                    f()
                except WorkNoteError as exc:
                    probe_errs.append(exc.error_code)
            t = threading.Thread(target=_run); t.start(); t.join(timeout=5.0)
        raise TimeoutError("done")
    prov2 = WorkNoteActionProvider(ledger2, broadcaster=_blocking_bcast)
    prov2.invoke("settle_net_bitcoin", {**args, "note_ids": [nid2], "request_id": "f02-2"})
    assert probe_errs == ["E_INVALID_STATE", "E_INVALID_STATE"]


def test_r4_f03_manual_confirm_enforces_pending_min_confs(monkeypatch) -> None:
    """F03: Manual confirm and existing-receipt replay only promote pending requests when confirmed depth >= original min_confs."""
    from valun_core import work_notes as wn

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"r4-f03-a"); ledger.register_agent("Payee", seed=b"r4-f03-b")
    bcast_calls = [0]
    def _fail(_tx: Any) -> dict[str, Any]:
        bcast_calls[0] += 1
        raise TimeoutError("tmp")
    prov = WorkNoteActionProvider(ledger, broadcaster=_fail)
    nid = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r4-f03-w1")
    args = {"mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000, "funding_txid": "cd" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500, "note_ids": [nid], "min_confs": 6, "request_id": "f03-6"}
    r1 = prov.invoke("settle_net_bitcoin", args)
    assert r1["status"] == "PENDING_CONFIRMATION" and bcast_calls[0] == 1
    monkeypatch.setattr(wn, "verify_taproot_spv_inclusion", lambda **kw: (_ for _ in ()).throw(WorkNoteError("insufficient confs", "E_INSUFFICIENT_CONFS")) if kw["min_confs"] > 1 else {"verified": True, "network": "regtest", "block_hash": "11" * 32, "block_height": 105, "tip_height": 105, "confirmations": 1, "tx_index": 0, "merkle_depth": 1, "merkle_root_hex": "22" * 32, "coinbase_txid": "33" * 32, "target_vout": 0, "paid_sats": 4_000, "scriptpubkey_hex": "5120" + "44" * 32, "op_return_tag_hex": "55" * 32})
    rc = prov.invoke("settle_net_bitcoin", {"mode": "confirm", "settlement_id": r1["settlement_id"], "spv_proof": {"tx_index": 0, "tx_merkle_branch": [], "coinbase_raw_tx_hex": "00", "coinbase_merkle_branch": [], "block_header_hex": "00" * 80, "btc_height": 105}, "request_id": "f03-c1"})
    assert rc["ok"] is False and rc["error_code"] == "E_INSUFFICIENT_CONFS"
    assert ledger.get_note(nid).state == wn.STATE_PENDING_BTC_SETTLEMENT
    assert "f03-6" not in prov._idempotency and "f03-6" in prov._pending_broadcasts


def test_r4_f08_v120_r3_02_netting_isolates_post_commit_clock_failure_and_nan() -> None:
    """F08 / V120-R3-02: Post-commit clock errors/NaN during clear_mutual_credit/apply_netting_plan record CADENCE_CLOCK_FAILED and preserve idempotency."""
    mode = ["ok"]
    def _clock() -> float:
        if mode[0] == "raise":
            raise RuntimeError("clock boom")
        if mode[0] == "nan":
            return float("nan")
        return 1234.0
    ledger = WorkNoteLedger(network="regtest", clock_fn=_clock)
    ledger.register_agent("Alice", seed=b"r4-f08-a"); ledger.register_agent("Bob", seed=b"r4-f08-b")
    prov = WorkNoteActionProvider(ledger)
    # Empty-selection branch with NaN
    mode[0] = "nan"
    re = prov.invoke("clear_mutual_credit", {"apply": True, "include_zero_knowledge_proofs": False, "request_id": "f08-empty"})
    assert re["ok"] is True and ledger._last_netting_epoch_ts == 1234.0
    mode[0] = "ok"
    _issue_and_deliver_artifact(ledger, "Alice", "Bob", 2_000, b"r4-f08-w1")
    _issue_and_deliver_artifact(ledger, "Bob", "Alice", 2_000, b"r4-f08-w2")
    mode[0] = "raise"
    r1 = prov.invoke("clear_mutual_credit", {"apply": True, "include_zero_knowledge_proofs": False, "request_id": "f08-net"})
    assert r1["ok"] is True and r1["cancelled_sats"] == 4_000
    assert any(ev["kind"] == "CADENCE_CLOCK_FAILED" and ev["trigger"] == "apply_netting_plan" for ev in ledger._cadence_events)
    assert ledger._last_netting_epoch_ts == 1234.0
    r2 = prov.invoke("clear_mutual_credit", {"apply": True, "include_zero_knowledge_proofs": False, "request_id": "f08-net"})
    assert r2["ok"] is True and r2["idempotent_replay"] is True and r2["cancelled_sats"] == 4_000


def _make_real_regtest_spv_pair(raw_tx_hex: str) -> tuple[dict[str, Any], dict[str, Any]]:
    import hashlib, struct
    from valun_core import work_notes as wn

    def _mine(prev_h: bytes, mroot: bytes, n_time: int) -> tuple[bytes, bytes]:
        nb = 0x207FFFFF
        target = (nb & 0x007FFFFF) << (8 * ((nb >> 24) - 3))
        nonce = 0
        while True:
            hdr = struct.pack("<I32s32sIII", 0x20000000, prev_h, mroot, n_time, nb, nonce)
            h = wn.dbl_sha256(hdr)
            if int.from_bytes(h, "little") <= target:
                return hdr, h
            nonce += 1

    stripped = wn.strip_segwit_tx(bytes.fromhex(raw_tx_hex))
    cb_sc = b"\x03\x69\x00\x00" + b"valun-r5-regtest-coinbase-padding-cve-2017-12842-ok"
    cb_tx = struct.pack("<I", 1) + b"\x01" + (b"\x00" * 32) + b"\xff\xff\xff\xff" + bytes([len(cb_sc)]) + cb_sc + b"\xff\xff\xff\xff\x01" + struct.pack("<Q", 5_000_000_000) + b"\x16\x00\x14" + (b"\x11" * 20) + struct.pack("<I", 0)
    txids = [wn.dbl_sha256(cb_tx)[::-1].hex(), wn.dbl_sha256(stripped)[::-1].hex()]
    tx_br, cb_br = wn.compute_merkle_branch(txids, 1), wn.compute_merkle_branch(txids, 0)
    hdr0, prev_h = _mine(b"\x00" * 32, wn.compute_merkle_root(wn.dbl_sha256(stripped), 1, tx_br), 1_700_000_000)
    succ = []
    for i in range(1, 6):
        chdr, prev_h = _mine(prev_h, hashlib.sha256(b"empty").digest(), 1_700_000_000 + i * 600)
        succ.append(chdr.hex())
    base = {"raw_tx_hex": raw_tx_hex, "tx_index": 1, "tx_merkle_branch": tx_br, "coinbase_raw_tx_hex": cb_tx.hex(), "coinbase_merkle_branch": cb_br, "block_header_hex": hdr0.hex(), "btc_height": 105}
    return {**base, "confirming_headers_hex": []}, {**base, "confirming_headers_hex": succ}


def test_r5_r4_01_v120_r4_02_real_6conf_spv_confirm_and_upgrade() -> None:
    """R4-01 / V120-R4-02: Real 6-conf PoW SPV rejects premature 1-conf manual confirm, recovers cleanly on retry/confirm, and upgrades direct ledger 1-conf."""
    from valun_core import work_notes as wn

    # (a) Provider blocks 1-conf manual confirm, then retry succeeds at 6 confs
    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"r5-01-a"); ledger.register_agent("Payee", seed=b"r5-01-b")
    nid = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r5-01-w1")
    latest: list[dict[str, Any] | None] = [None]
    prov = WorkNoteActionProvider(ledger, broadcaster=lambda _tx: (_ for _ in ()).throw(TimeoutError("wait")) if latest[0] is None else latest[0])
    args = {"mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000, "funding_txid": "cd" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500, "note_ids": [nid], "min_confs": 6, "request_id": "r5-6c"}
    r1 = prov.invoke("settle_net_bitcoin", args)
    p1, p6 = _make_real_regtest_spv_pair(r1["settlement"]["raw_tx_hex"])
    rm1 = prov.invoke("settle_net_bitcoin", {"mode": "confirm", "settlement_id": r1["settlement_id"], "spv_proof": p1, "request_id": "m1"})
    assert rm1["ok"] is False and rm1["error_code"] == "E_INSUFFICIENT_CONFS" and ledger.get_note(nid).state == wn.STATE_PENDING_BTC_SETTLEMENT
    latest[0] = p6
    rr6 = prov.invoke("settle_net_bitcoin", args)
    assert rr6["ok"] is True and rr6["status"] == "CONFIRMED_SPV" and rr6["spv_inclusion"]["confirmations"] == 6 and "r5-6c" not in prov._pending_broadcasts
    # (b) Direct ledger 1-conf confirm can be upgraded strictly monotonically to 6 confs without double-settling; equal depth stays E_ALREADY_SETTLED
    ledger2 = WorkNoteLedger(network="regtest")
    ledger2.register_agent("Payer", seed=b"r5-01-c"); ledger2.register_agent("Payee", seed=b"r5-01-d")
    nid2 = _issue_and_deliver_artifact(ledger2, "Payer", "Payee", 4_000, b"r5-01-w2")
    prov2 = WorkNoteActionProvider(ledger2, broadcaster=lambda _tx: (_ for _ in ()).throw(TimeoutError("wait")))
    args2 = {**args, "note_ids": [nid2], "request_id": "r5-6c-2"}
    r2 = prov2.invoke("settle_net_bitcoin", args2)
    q1, q6 = _make_real_regtest_spv_pair(r2["settlement"]["raw_tx_hex"])
    ledger2.confirm_bitcoin_settlement(r2["settlement_id"], q1, min_confs=1)
    with pytest.raises(WorkNoteError) as dup_e:
        ledger2.confirm_bitcoin_settlement(r2["settlement_id"], q1, min_confs=1)
    assert dup_e.value.error_code == "E_ALREADY_SETTLED"
    up = prov2.invoke("settle_net_bitcoin", {"mode": "confirm", "settlement_id": r2["settlement_id"], "spv_proof": q6, "request_id": "m6"})
    assert up["ok"] is True and up["spv_inclusion"]["confirmations"] == 6 and "r5-6c-2" not in prov2._pending_broadcasts
    assert ledger2.get_note(nid2).settled_sats == 4_000 and ledger2.get_note(nid2).residual_sats == 0
    assert prov2.invoke("settle_net_bitcoin", args2)["idempotent_replay"] is True


def test_r5_r4_02_broadcaster_releases_provider_lock_without_deadlock() -> None:
    """R4-02: External broadcaster runs outside provider self._lock on initial and retry calls while ledger guard blocks concurrent slash and duplicate broadcast."""
    import threading

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"r5-02-a"); ledger.register_agent("Payee", seed=b"r5-02-b")
    nid = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r5-02-w1")
    args = {"mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000, "funding_txid": "ef" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500, "note_ids": [nid], "request_id": "r5-lock"}
    observed: list[tuple[str | None, str | None]] = []
    prov_box: list[WorkNoteActionProvider] = []

    def _bcast(_tx: Any) -> dict[str, Any]:
        p = prov_box[0]
        slash_res: list[dict[str, Any]] = []
        dup_res: list[dict[str, Any]] = []
        t1 = threading.Thread(target=lambda: slash_res.append(p.invoke("claim_breach_warranty", {"note_id": nid, "claimant_id": "Payee", "breach_type": "unpaid_maturity", "current_height": 1_937_000, "evidence": {}, "payout_sats": 3_500, "execute_verification": False})))
        t2 = threading.Thread(target=lambda: dup_res.append(p.invoke("settle_net_bitcoin", args)))
        t1.start(); t2.start(); t1.join(timeout=3.0); t2.join(timeout=3.0)
        assert not t1.is_alive() and not t2.is_alive(), "cross-thread deadlock inside broadcaster"
        observed.append((slash_res[0].get("error_code"), dup_res[0].get("error_code")))
        raise TimeoutError("done")

    prov = WorkNoteActionProvider(ledger, broadcaster=_bcast)
    prov_box.append(prov)
    prov.invoke("settle_net_bitcoin", args)
    prov.invoke("settle_net_bitcoin", args)
    assert observed == [("E_INVALID_STATE", "E_BROADCAST_FAILED"), ("E_INVALID_STATE", "E_BROADCAST_FAILED")]


def test_r6_f01_f02_pending_min_confs_without_request_id_and_case_normalization() -> None:
    """F01 & F02: Pending min_confs survives omitted request_id and matches mixed-case/uppercase settlement_id."""
    from valun_core import work_notes as wn

    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"r6-f01-a"); ledger.register_agent("Payee", seed=b"r6-f01-b")
    prov = WorkNoteActionProvider(ledger, broadcaster=lambda _tx: (_ for _ in ()).throw(TimeoutError("wait")))
    # F01: omitted request_id still retains min_confs=6 keyed by normalized settlement_id
    nid1 = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r6-f01-w1")
    r1 = prov.invoke("settle_net_bitcoin", {"mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000, "funding_txid": "11" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500, "note_ids": [nid1], "min_confs": 6})
    assert r1["status"] == "PENDING_CONFIRMATION"
    p1, p6 = _make_real_regtest_spv_pair(r1["settlement"]["raw_tx_hex"])
    rm1 = prov.invoke("settle_net_bitcoin", {"mode": "confirm", "settlement_id": r1["settlement_id"], "spv_proof": p1})
    assert rm1["ok"] is False and rm1["error_code"] == "E_INSUFFICIENT_CONFS" and ledger.get_note(nid1).state == wn.STATE_PENDING_BTC_SETTLEMENT
    rm6 = prov.invoke("settle_net_bitcoin", {"mode": "confirm", "settlement_id": r1["settlement_id"], "spv_proof": p6})
    assert rm6["ok"] is True and rm6["status"] == "CONFIRMED_SPV" and r1["settlement_id"] not in prov._pending_min_confs
    # F02: uppercase settlement_id enforces min_confs=6 and promotes pending request on 6-conf confirm
    nid2 = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r6-f02-w2")
    r2 = prov.invoke("settle_net_bitcoin", {"mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000, "funding_txid": "22" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500, "note_ids": [nid2], "min_confs": 6, "request_id": "r6-f02"})
    q1, q6 = _make_real_regtest_spv_pair(r2["settlement"]["raw_tx_hex"])
    sid_up = r2["settlement_id"].upper()
    ru1 = prov.invoke("settle_net_bitcoin", {"mode": "confirm", "settlement_id": sid_up, "spv_proof": q1})
    assert ru1["ok"] is False and ru1["error_code"] == "E_INSUFFICIENT_CONFS"
    ru6 = prov.invoke("settle_net_bitcoin", {"mode": "confirm", "settlement_id": sid_up, "spv_proof": q6})
    assert ru6["ok"] is True and ru6["spv_inclusion"]["confirmations"] == 6
    assert "r6-f02" not in prov._pending_broadcasts and "r6-f02" in prov._idempotency and r2["settlement_id"] not in prov._pending_min_confs


def test_r6_f03_v120_r5_03_f04_confirm_race_depth_upgrade_and_detached_receipt(monkeypatch) -> None:
    """F03, V120-R5-03 & F04: Confirmation race never caches E_ALREADY_SETTLED; 1-conf upgrades via retry; receipts are detached."""
    # F03: concurrent confirmation between _reconcile_settled_pending and validate_pending_bitcoin_settlement
    ledger = WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"r6-f03-a"); ledger.register_agent("Payee", seed=b"r6-f03-b")
    nid = _issue_and_deliver_artifact(ledger, "Payer", "Payee", 4_000, b"r6-f03-w1")
    prov = WorkNoteActionProvider(ledger, broadcaster=lambda _tx: (_ for _ in ()).throw(TimeoutError("wait")))
    args = {"mode": "build_and_confirm", "payer_id": "Payer", "payee_id": "Payee", "amount_sats": 4_000, "funding_txid": "33" * 32, "funding_vout": 0, "funding_amount_sats": 10_000, "fee_sats": 500, "note_ids": [nid], "min_confs": 6, "request_id": "r6-f03"}
    r1 = prov.invoke("settle_net_bitcoin", args)
    _, p6 = _make_real_regtest_spv_pair(r1["settlement"]["raw_tx_hex"])
    orig_val, fired = ledger.validate_pending_bitcoin_settlement, [False]
    def _race_confirm(sid: str) -> Any:
        if not fired[0]:
            fired[0] = True
            monkeypatch.setattr(ledger, "validate_pending_bitcoin_settlement", orig_val)
            ledger.confirm_bitcoin_settlement(sid, p6, min_confs=6)
        return orig_val(sid)
    monkeypatch.setattr(ledger, "validate_pending_bitcoin_settlement", _race_confirm)
    r_retry = prov.invoke("settle_net_bitcoin", args)
    assert r_retry["ok"] is True and r_retry["status"] == "CONFIRMED_SPV" and r_retry["idempotent_replay"] is True
    r_replay = prov.invoke("settle_net_bitcoin", args)
    assert r_replay["ok"] is True and r_replay["idempotent_replay"] is True

    # V120-R5-03: peer-provider 1-conf confirm allows payer build_and_confirm retry to call _broadcaster and upgrade to 6 confs
    ledger2 = WorkNoteLedger(network="regtest")
    ledger2.register_agent("Payer", seed=b"r6-r503-a"); ledger2.register_agent("Payee", seed=b"r6-r503-b")
    nid2 = _issue_and_deliver_artifact(ledger2, "Payer", "Payee", 4_000, b"r6-r503-w1")
    bcast_calls, next_spv = [0], [None]
    def _bcast(_tx: Any) -> dict[str, Any]:
        bcast_calls[0] += 1
        if next_spv[0] is None:
            raise TimeoutError("wait")
        return next_spv[0]
    prov_payer = WorkNoteActionProvider(ledger2, broadcaster=_bcast)
    prov_payee = WorkNoteActionProvider(ledger2)
    bargs = {**args, "note_ids": [nid2], "request_id": "r6-r503"}
    rp1 = prov_payer.invoke("settle_net_bitcoin", bargs)
    q1, q6 = _make_real_regtest_spv_pair(rp1["settlement"]["raw_tx_hex"])
    assert prov_payee.invoke("settle_net_bitcoin", {"mode": "confirm", "settlement_id": rp1["settlement_id"], "spv_proof": q1, "min_confs": 1})["ok"] is True
    next_spv[0] = q1
    r_still_low = prov_payer.invoke("settle_net_bitcoin", bargs)
    assert r_still_low["ok"] is False and r_still_low["error_code"] == "E_INSUFFICIENT_CONFS" and bcast_calls[0] == 2
    assert "r6-r503" in prov_payer._pending_broadcasts and "r6-r503" not in prov_payer._idempotency
    next_spv[0] = q6
    r_up = prov_payer.invoke("settle_net_bitcoin", bargs)
    assert r_up["ok"] is True and r_up["spv_inclusion"]["confirmations"] == 6 and bcast_calls[0] == 3
    assert "r6-r503" not in prov_payer._pending_broadcasts and ledger2.get_note(nid2).settled_sats == 4_000

    # F04: confirm_bitcoin_settlement returns detached deepcopies on both initial confirm and SPV depth upgrade
    ledger3 = WorkNoteLedger(network="regtest")
    ledger3.register_agent("Payer", seed=b"r6-f04-a"); ledger3.register_agent("Payee", seed=b"r6-f04-b")
    nid3 = _issue_and_deliver_artifact(ledger3, "Payer", "Payee", 4_000, b"r6-f04-w1")
    tx3 = ledger3.build_residual_bitcoin_settlement(payer_id="Payer", payee_id="Payee", amount_sats=4_000, funding_txid="44" * 32, funding_vout=0, funding_amount_sats=10_000, fee_sats=500, note_ids=[nid3])
    s1, s6 = _make_real_regtest_spv_pair(tx3.raw_tx_hex)
    rec1 = ledger3.confirm_bitcoin_settlement(tx3.settlement_id, s1, min_confs=1)
    rec1["spv"]["confirmations"] = 99
    assert ledger3.get_settlement_receipt(tx3.settlement_id)["spv"]["confirmations"] == 1
    rec6 = ledger3.confirm_bitcoin_settlement(tx3.settlement_id, s6, min_confs=6)
    assert rec6 is not rec1
    rec6["spv"]["confirmations"] = 0
    assert ledger3.get_settlement_receipt(tx3.settlement_id)["spv"]["confirmations"] == 6
    with pytest.raises(WorkNoteError) as err_dup:
        ledger3.confirm_bitcoin_settlement(tx3.settlement_id, s1, min_confs=1)
    assert err_dup.value.error_code == "E_ALREADY_SETTLED"
