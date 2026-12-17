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
    PREDICATE_ARTIFACT,
    PREDICATE_BTC_SPV,
    PREDICATE_GIT_CI,
    STATE_BREACHED_SLASHED,
    STATE_DELIVERED,
    STATE_EXTINGUISHED,
    STATE_ISSUED,
    STATE_SETTLED_BTC,
    WorkNoteLedger,
    build_taproot_settlement_tx,
    compute_artifact_sha256,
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
        ci_policy16 = blake2b256(b"valun/ci/org-valun-pr-42")[:16]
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
            policy_a = blake2b256(b"valun/worknote/breach-a")[:16]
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
    # External verifier (zero secrets) accepts proof
    assert provider.verify_solvency_proof(
        proof,
        expected_view_pubkey_hex=issuer_pub["view_pubkey_hex"],
        expected_auditor_nonce=nonce,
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
    assert verify_solvency_selective(bad_reserve) is False

    bad_nonce = deepcopy(proof)
    bad_nonce["auditor_nonce"] = "wrong-nonce"
    assert verify_solvency_selective(bad_nonce) is False

    assert verify_solvency_selective(
        proof, expected_view_pubkey_hex=KeyPair.from_seed(b"wrong-vk").pubkey.hex()
    ) is False

    bad_rp = deepcopy(proof)
    bad_rp["surplus_range_proof"]["e0_hex"][0] = "0" * 64
    assert verify_solvency_selective(bad_rp) is False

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
    assert verify_solvency_selective(sol_one["proof"], expected_view_pubkey_hex=one_pub["view_pubkey_hex"]) is True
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
    assert verify_solvency_selective(sol_zero["proof"], expected_view_pubkey_hex=zero_pub["view_pubkey_hex"]) is True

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
    assert verify_solvency_selective(post_sol["proof"], expected_auditor_nonce="post-net") is True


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
