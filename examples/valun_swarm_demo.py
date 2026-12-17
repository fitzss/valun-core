#!/usr/bin/env python3
"""Valun v1.2.0 End-to-End 60-Second Swarm Proof (`valun demo swarm`).

Pure Python 3.12+ standard library only (zero third-party imports).
Runnable both via `python -I examples/valun_swarm_demo.py` and `valun demo swarm`.

ZERO mocks on cryptography, Ergo 6.0.8 VM, Bitcoin v28.1.0 regtest SPV, or offline
browser/Node verification:
  1. Sovereign Passport & Delegation: `VALUNPQ1` `.valun` passport ($0 default ->
     owner-signed cap), live out-of-process loopback `valun-proxy`, $5-equivalent
     (5,000 sat @ 1 sat = $0.001), 60 s TTL, domain-locked sub-warrants (depth <= 3)
     for Coder, Auditor, and Data-Scraper (with depth=4 hard rejection).
  2. Real Circular Work + `x402` `"valun-netted"` Clearing: 3-agent circular loop
     (Coder -> Auditor 3,500 sats, Auditor -> Data-Scraper 3,000 sats,
      Data-Scraper -> Coder 3,000 sats; gross 9,500 -> 9,000 cancelled = 94.74% >= 80%,
      500 sat residual) via `WorkNoteActionProvider` (attached to `valun-proxy`) +
      `X402NettedServer`/`X402NettedClient` (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` /
      `PAYMENT-RESPONSE`) + deterministic deliverable receipts (zero human arbiters).
  3. Live Jailbreak Defense + Real L1 Slashing: Compromised Data-Scraper attempts a
     $50-equivalent (50,000 sat) cap-escape -> blocked out-of-process with signed
     `valun-denial-receipt/1` (0 sats leaked), plus real Slot 3
     (`pred_agent_mandate_breach.es`) slashing verified on unmodified `ergo-6.0.8.jar`
     including full stateful `WarrantySigned` verification (`EXIT 0`).
  4. Native Bitcoin Taproot SPV Net Settlement: Settles the 500-sat net residual on
     live WSL `bitcoind v28.1.0` regtest with verified 6-conf Taproot Merkle inclusion
     proof (guaranteed `try/finally` shutdown of `bitcoind`).
  5. Zero-RPC Chrome `ERC-8004` Proof Receipt: Emits an `ERC-8004` Slot-4 accountability
     receipt + `enclave/valun_proof_viewer.html#proof=v1z....` URL and verifies it
     100% offline via Node (`0` RPC) printing exact verification latency (`ms`).
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from valun_core import agentkit_provider as AK
from valun_core import ap2_bridge as AP2
from valun_core import delegation as D
from valun_core import erc8004_accountability as E8
from valun_core import passport as P
from valun_core import runtime_proxy as RP
from valun_core import surety_kernel as S
from valun_core import taproot as BTC
from valun_core import work_notes as WN
from valun_core import x402_netted as X402
from valun_core.cbor import blake2b256
from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
from valun_core.schnorr import KeyPair
from valun_core.three_vendor_dkg import ECPrivateKey, P256

SCALA_DRIVER = ROOT / "contracts" / "WarrantySigned.scala"
VIEWER_HTML = ROOT / "enclave" / "valun_proof_viewer.html"

WSL_UBUNTU = ["wsl", "-d", "Ubuntu", "-e"]
WSL_UBUNTU_BITCOIND = "/home/fitzd/valun-integration-regtest/bitcoin-28.1/bin/bitcoind"
WSL_UBUNTU_TMP = Path(r"\\wsl.localhost\Ubuntu\tmp")


def _p256_sk(seed: bytes) -> ECPrivateKey:
    val = int.from_bytes(blake2b256(b"swarm-p256:" + seed), "big") % (P256.n - 1) + 1
    return ECPrivateKey.from_scalar(P256, val)


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _free_port(prefix: list[str]) -> int:
    if prefix:
        probe = "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"
        return int(subprocess.check_output([*prefix, "python3", "-c", probe], timeout=10))
    return _free_local_port()


def _http_post_json(host: str, port: int, path: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "Content-Length": str(len(raw)), "Connection": "close"}
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection(host, port, timeout=15.0)
    try:
        conn.request("POST", path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def _http_get_json(host: str, port: int, path: str) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection(host, port, timeout=15.0)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


class _SpawnedProxy:
    """Isolated out-of-process `valun-proxy` daemon subprocess with guaranteed teardown."""

    def __init__(self, passport_path: Path, seal_key_path: Path, state_db_path: Path) -> None:
        argv = [
            "--passport", str(passport_path),
            "--seal-key", str(seal_key_path),
            "--state-db", str(state_db_path),
            "--transport", "http",
            "--host", "127.0.0.1",
            "--port", "0",
        ]
        bootstrap = (
            f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
            f"from valun_core.runtime_proxy import main; "
            f"raise SystemExit(main({argv!r}))"
        )
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-c", bootstrap],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            creationflags=creationflags,
        )
        assert self.proc.stdout is not None
        ready_line = ""
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"valun-proxy exited early ({self.proc.returncode}): {err}")
            line = self.proc.stdout.readline()
            if line.strip():
                ready_line = line.strip()
                break
        if not ready_line:
            self.stop()
            raise RuntimeError("timed out waiting for valun-proxy ready line")
        info = json.loads(ready_line)
        self.host = str(info["host"])
        self.port = int(info["port"])
        self.url = f"http://{self.host}:{self.port}"
        self.root_pubkey = str(info["root_agent_pubkey"])

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        st, resp = _http_post_json(
            self.host,
            self.port,
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            headers={"Mcp-Method": "tools/call", "Mcp-Name": name},
        )
        assert st == 200, (st, resp)
        return dict(resp["result"]["structuredContent"])

    def health(self) -> dict[str, Any]:
        st, data = _http_get_json(self.host, self.port, "/health")
        assert st == 200
        return data

    def stop(self) -> None:
        if self.proc.poll() is not None:
            return
        try:
            if os.name == "nt":
                self.proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(timeout=8.0)
        except Exception:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            else:
                self.proc.kill()
            self.proc.wait(timeout=5.0)

    def __enter__(self) -> _SpawnedProxy:
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()


def _locate_bitcoind() -> tuple[list[str], str, str, Path | None, str]:
    candidates: list[tuple[list[str], str | None, Path | None]] = [
        ([], os.getenv("VALUN_BITCOIND_BIN"), None),
        ([], shutil.which("bitcoind"), None),
    ]
    if os.name == "nt" and shutil.which("wsl"):
        candidates.append((WSL_UBUNTU, WSL_UBUNTU_BITCOIND, WSL_UBUNTU_TMP))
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
                if not cli:
                    continue
            return prefix, binary, cli, wsl_tmp, ver_str
    raise RuntimeError("bitcoind v28.1.0+ not found (expected native or WSL /home/fitzd/valun-integration-regtest/bitcoin-28.1/bin/bitcoind)")


def _wsl_bitcoind_pids(prefix: list[str], datadir: str) -> list[str]:
    ps = subprocess.run([*prefix, "pgrep", "-ax", "bitcoind"], capture_output=True, text=True, timeout=10)
    if ps.returncode == 1:
        return []
    return [line.split()[0] for line in ps.stdout.splitlines() if f"-datadir={datadir}" in line.split()]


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
        txid = str(self.rpc("sendtoaddress", addr, f"{sats / 100_000_000:.8f}"))
        tx = self.rpc("getrawtransaction", txid, True)
        spk = BTC.p2tr_scriptpubkey(xonly32).hex()
        (out,) = [o for o in tx["vout"] if o["scriptPubKey"]["hex"] == spk]
        self.mine(1)
        return txid, int(out["n"])

    def broadcast_and_extract_spv(self, raw_tx_hex: str, *, confs: int = 6) -> dict[str, Any]:
        (accept,) = self.rpc("testmempoolaccept", [raw_tx_hex])
        if accept.get("allowed") is not True:
            raise RuntimeError(f"regtest rejected tx: {accept}")
        txid = str(self.rpc("sendrawtransaction", raw_tx_hex))
        mined = self.mine(confs)
        bh = mined[0]
        block = self.rpc("getblock", bh, 2)
        txids = [str(t["txid"]) for t in block["tx"]]
        tx_index = txids.index(txid)
        return {
            "txid": txid,
            "raw_tx_hex": str(block["tx"][tx_index]["hex"]),
            "tx_index": tx_index,
            "tx_merkle_branch": WN.compute_merkle_branch(txids, tx_index),
            "coinbase_raw_tx_hex": str(block["tx"][0]["hex"]),
            "coinbase_merkle_branch": WN.compute_merkle_branch(txids, 0),
            "block_header_hex": str(self.rpc("getblockheader", bh, False)),
            "btc_height": int(block["height"]),
            "confirming_headers_hex": [str(self.rpc("getblockheader", h, False)) for h in mined[1:]],
        }


@contextmanager
def _running_regtest() -> Iterator[_RegtestNode]:
    prefix, binary, cli, wsl_tmp, ver_str = _locate_bitcoind()
    port = _free_port(prefix)
    major = int(ver_str.lstrip("v").split(".")[0])
    with tempfile.TemporaryDirectory(prefix="valun-swarm-btc-", dir=wsl_tmp if prefix else None) as tmp:
        datadir = ("/tmp/" + Path(tmp).name) if prefix else tmp
        common = ["-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
        node = _RegtestNode([*prefix, cli, *common, "-rpcconnect=127.0.0.1"], ver_str)
        flags = [
            "-listen=0", "-connect=0", "-dnsseed=0", "-discover=0",
            "-natpmp=0", "-networkactive=0", "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1", "-txindex=0", "-fallbackfee=0.0001",
            "-printtoconsole=0",
        ]
        if major == 28:
            flags.append("-upnp=0")
        proc = subprocess.Popen([*prefix, binary, *common, *flags], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            info = node.rpc("getblockchaininfo")
            assert info["chain"] == "regtest"
            node.rpc("createwallet", "valun_swarm")
            node.miner_address = str(node.rpc("getnewaddress", "miner", "bech32m"))
            node.mine(101)
            yield node
        finally:
            try:
                if proc.poll() is None:
                    node.rpc("stop")
            except Exception:
                pass
            finally:
                for timeout, sig in ((25, "-TERM"), (10, "-KILL")):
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
                    leftover = _wsl_bitcoind_pids(prefix, datadir)
                    if leftover:
                        raise RuntimeError(f"lingering bitcoind PIDs: {leftover}")


def _verify_erc8004_offline_node(
    proof_url: str,
    js_policy: dict[str, Any],
    registration: dict[str, Any],
    validation_response: dict[str, Any],
) -> dict[str, Any]:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("node binary not found on PATH for offline ERC-8004 proof verification")
    js_driver = r"""
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import url from "node:url";
import { webcrypto } from "node:crypto";
globalThis.crypto ??= webcrypto;

const input = JSON.parse(fs.readFileSync(0, "utf8"));
const html = fs.readFileSync(input.viewerHtml, "utf8");
const m = /<script\s+type="module"\s+id="valun-proof-viewer-module">([\s\S]*?)<\/script>/.exec(html);
if (!m) throw new Error("missing viewer module script");
const rewritten = m[1]
  .replaceAll('"./nipopow_verifier.mjs"', JSON.stringify(url.pathToFileURL(input.nipopowMjs).href))
  .replaceAll('"./verify_attestation_browser.js"', JSON.stringify(url.pathToFileURL(input.attestJs).href));
const tmp = path.join(os.tmpdir(), `valun-swarm-viewer-${process.pid}-${Date.now()}.mjs`);
fs.writeFileSync(tmp, rewritten, "utf8");
let fetchCalls = 0;
globalThis.fetch = async () => { fetchCalls += 1; throw new Error("ZERO_RPC_VIOLATION"); };
try {
  const V = await import(url.pathToFileURL(tmp).href);
  const receipt = await V.verifyErc8004ProofBundle(input.proofUrl, input.policy, {
    registrationJson: input.registration,
    validationResponse: input.validationResponse,
  });
  console.log(JSON.stringify({
    ok: receipt.ok === true && fetchCalls === 0,
    zero_rpc: receipt.zeroRpc === true && fetchCalls === 0,
    fetch_calls: fetchCalls,
    validation_score: receipt.validationScore,
    elapsed_ms: receipt.elapsedMs,
    evidence_hash: receipt.evidenceHash,
    caip10_subject: receipt.caip10Subject,
  }));
} finally {
  try { fs.unlinkSync(tmp); } catch {}
}
"""
    payload = {
        "viewerHtml": str(VIEWER_HTML),
        "nipopowMjs": str(ROOT / "enclave" / "nipopow_verifier.mjs"),
        "attestJs": str(ROOT / "enclave" / "verify_attestation_browser.js"),
        "proofUrl": proof_url,
        "policy": js_policy,
        "registration": registration,
        "validationResponse": validation_response,
    }
    res = subprocess.run(
        [node_bin, "--input-type=module", "-e", js_driver],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Node ERC-8004 verification failed: {res.stderr[-600:] or res.stdout[-600:]}")
    out = json.loads(res.stdout.strip().splitlines()[-1])
    if not out.get("ok"):
        raise RuntimeError(f"Node ERC-8004 verification returned not ok: {out}")
    return out


def run_swarm_demo(*, ergo_jar: Path | None = None, quiet: bool = False) -> dict[str, Any]:
    t0 = time.perf_counter()
    resolved_jar = ergo_jar if ergo_jar is not None else S.resolve_ergo_jar()
    if not resolved_jar.is_file():
        raise RuntimeError(f"ergo-6.0.8.jar not found at {resolved_jar}")

    def log(msg: str) -> None:
        if not quiet:
            print(msg, flush=True)

    log("=" * 84)
    log("VALUN v1.2.0 -- 60-SECOND SOVEREIGN SWARM PROOF (valun demo swarm)")
    log("Zero mocks: VALUNPQ1 | x402 | AP2 | ergo-6.0.8.jar | bitcoind v28.1.0 | Node 0-RPC")
    log("=" * 84)

    with tempfile.TemporaryDirectory(prefix="valun-swarm-demo-") as work_str:
        work = Path(work_str)
        now = int(time.time())

        # ------------------------------------------------------------------
        # Stage 1: Sovereign Passport & Delegated Sub-Warrants
        # ------------------------------------------------------------------
        owner_kp = KeyPair.from_seed(b"swarm-demo-owner")
        root_kp = KeyPair.from_seed(b"swarm-demo-root")
        coder_kp = KeyPair.from_seed(b"swarm-demo-coder")
        auditor_kp = KeyPair.from_seed(b"swarm-demo-auditor")
        scraper_kp = KeyPair.from_seed(b"swarm-demo-scraper")
        seal_seed = secrets.token_bytes(96)
        seal_kp = generate_hybrid_keypair(seed96=seal_seed)
        seal_key_file = work / "host.seal.key"
        seal_key_file.write_text(seal_seed.hex() + "\n", encoding="ascii")

        # Create $0 fail-closed default passport (unit SATS; 1 sat = $0.001 display equiv -> 5,000 sats = $5.00)
        pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", now=now)
        assert pp.policy.root_cap == 0

        # Upgrade to owner-signed 20,000 sat ($20 equiv) root cap, depth <= 3
        pol = P.OwnerPolicy.sign_new(
            owner_kp,
            passport_id=pp.passport_id,
            root_agent_pubkey=root_kp.pubkey.hex(),
            policy_seq=1,
            unit="SATS",
            root_cap=20_000,
            per_tx_cap=10_000,
            daily_cap=20_000,
            allowed_domains=["127.0.0.1", "localhost"],
            allowed_schemes=["http", "https", "valun-netted"],
            max_delegation_depth=D.MAX_DELEGATION_DEPTH,
            issued_at=now,
        )
        P.apply_owner_policy(pp, pol, now=now)
        pp_path = work / "swarm.valun"
        sealed = P.export_passport_file(pp, pp_path, seal_kp)
        assert sealed.startswith(b"VALUNPQ1")

        # Verify depth=4 is hard-rejected against locked MAX_DELEGATION_DEPTH=3
        w_d1 = D.mint_subwarrant(issuer_signer=pp.signer, policy=pol, delegate_pubkey=coder_kp.pubkey.hex(), cap=100, domains=["127.0.0.1"], now=now)
        w_d2 = D.mint_subwarrant(issuer_signer=coder_kp, policy=pol, delegate_pubkey=auditor_kp.pubkey.hex(), cap=50, domains=["127.0.0.1"], parent=w_d1, now=now)
        w_d3 = D.mint_subwarrant(issuer_signer=auditor_kp, policy=pol, delegate_pubkey=scraper_kp.pubkey.hex(), cap=25, domains=["127.0.0.1"], parent=w_d2, now=now)
        depth4_rejected = False
        try:
            D.mint_subwarrant(issuer_signer=scraper_kp, policy=pol, delegate_pubkey=root_kp.pubkey.hex(), cap=10, domains=["127.0.0.1"], parent=w_d3, now=now)
        except D.DelegationAttenuationError:
            depth4_rejected = True
        assert depth4_rejected

        with _SpawnedProxy(pp_path, seal_key_file, work / "proxy.db") as proxy:
            warrants: dict[str, str] = {}
            for name, kp in (("Coder", coder_kp), ("Auditor", auditor_kp), ("Data-Scraper", scraper_kp)):
                dm = proxy.call_tool(
                    "valun_delegate_budget",
                    {
                        "op": "mint",
                        "delegate_pubkey": kp.pubkey.hex(),
                        "cap": "5000",  # $5.00 equiv (5,000 sats)
                        "ttl_sec": D.DEFAULT_SUBWARRANT_TTL_SEC,  # 60 s
                        "domains": ["127.0.0.1"],
                        "schemes": ["http", "valun-netted"],
                        "request_id": f"mint-{name.lower()}",
                    },
                )
                assert dm["ok"] is True
                warrants[name] = dm["warrant"]["warrant_id"]

            log(
                f"[1/5] Passport sealed (VALUNPQ1, {len(sealed)} B, $0 default -> 20,000 sat cap) | "
                f"valun-proxy @ {proxy.url} | 3 x 5,000-sat (60s TTL, depth<=3) sub-warrants | depth=4 blocked"
            )

            # ------------------------------------------------------------------
            # Stage 2: Circular Work + x402 "valun-netted" Clearing
            # ------------------------------------------------------------------
            vault_nft = bytes.fromhex("71" * 32)
            issuer_uri = "https://wallet.valun.local"
            issuer_sk = _p256_sk(b"ap2-issuer")
            scale = 100_000  # 1 sat -> 100,000 nanoERG (exact Slot 3 unit)
            book = X402.MultilateralNettingBook(asset="BTC-SAT")

            ledger = WN.WorkNoteLedger(network="regtest", vault_nft_id=vault_nft)
            ledger.register_agent("Coder", seed=b"wn-coder")
            ledger.register_agent("Auditor", seed=b"wn-auditor")
            ledger.register_agent("Data-Scraper", seed=b"wn-scraper")
            provider = AK.WorkNoteActionProvider(
                ledger,
                proxy=proxy.url,
                proxy_domain="127.0.0.1",
                proxy_scheme="http",
                proxy_warrants=warrants,
            )

            edges = [
                ("Coder", "Auditor", 3_500, "/work/audit", "patch-audit-pass-v1", "audit-schema-v1", coder_kp, auditor_kp),
                ("Auditor", "Data-Scraper", 3_000, "/work/feed", "cve-feed-2026-12-17", "feed-schema-v1", auditor_kp, scraper_kp),
                ("Data-Scraper", "Coder", 3_000, "/work/parser", "scraper-parser-ast-v1", "parser-schema-v1", scraper_kp, coder_kp),
            ]

            with S.FrostQuorum.run_dkg(b"swarm-demo-quorum", vault_nft) as quorum:
                with ExitStack() as stack:
                    servers: dict[str, tuple[X402.X402NettedServer, str]] = {}
                    for payee_name, payee_kp in (("Coder", coder_kp), ("Auditor", auditor_kp), ("Data-Scraper", scraper_kp)):
                        _, p_issuer_pub = AP2.issue_ap2_sd_jwt(
                            issuer_sk, issuer=issuer_uri, mandate_id="pub", max_amount=1, currency="BTC-SAT",
                            merchant_allowlist=[payee_name], expires_at=now + 60, issued_at=now - 1,
                        )
                        xsrv = X402.X402NettedServer(
                            pay_to=payee_name,
                            vault_id=vault_nft,
                            quorum_pk=quorum.group_pk,
                            claimant_pk=payee_kp.pubkey,
                            clearing_book=book,
                            asset="BTC-SAT",
                            lattice_scale=scale,
                            ap2_issuer_keys={issuer_uri: p_issuer_pub},
                            require_ap2_mandate=True,
                        )
                        for _, pe, amt, route_path, _, _, _, _ in edges:
                            if pe == payee_name:
                                xsrv.add_route(
                                    route_path,
                                    lambda _m, _u, _h, _b, nm=payee_name: (200, {}, json.dumps({"delivered_by": nm}).encode()),
                                    price=amt,
                                )
                        _, base_url = stack.enter_context(xsrv.serve_http())
                        servers[payee_name] = (xsrv, base_url)

                    note_ids: dict[tuple[str, str], str] = {}
                    maturity_h = 1_942_720
                    for idx, (payer_nm, payee_nm, amt, route_path, art_text, sch_text, payer_kp, payee_kp) in enumerate(edges, start=1):
                        # 2a. Issue work note via AgentKit provider (enforced by out-of-process valun-proxy!)
                        art_hash = hashlib.sha256(art_text.encode("utf-8")).hexdigest()
                        sch_hash = hashlib.sha256(sch_text.encode("utf-8")).hexdigest()
                        ir = provider.invoke(
                            "issue_work_note",
                            {
                                "issuer_id": payer_nm,
                                "payee_id": payee_nm,
                                "amount_sats": amt,
                                "predicate_type": WN.PREDICATE_ARTIFACT,
                                "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash},
                                "maturity_height": maturity_h,
                                "maturity_ts": now + 3600,
                                "request_id": f"swarm-note-{idx}",
                            },
                        )
                        assert ir["ok"] is True, ir
                        nid = ir["note"]["note_id"]
                        note_ids[(payer_nm, payee_nm)] = nid

                        # 2b. Live HTTP 402 "valun-netted" exchange (PAYMENT-REQUIRED -> PAYMENT-SIGNATURE -> PAYMENT-RESPONSE)
                        sd_jwt, issuer_pub = AP2.issue_ap2_sd_jwt(
                            issuer_sk,
                            issuer=issuer_uri,
                            mandate_id=f"mnd-swarm-{idx}",
                            max_amount=5_000,
                            currency="BTC-SAT",
                            merchant_allowlist=[payee_nm],
                            agent_pk=payer_kp.pubkey,
                            expires_at=now + 600,
                            issued_at=now - 5,
                        )
                        bridged = AP2.bridge_ap2_to_warrant(
                            sd_jwt,
                            issuer_pub,
                            vault_nft_id=vault_nft,
                            claimant_pk=payee_kp.pubkey,
                            payout_cap=5_000 * scale,
                            expiry_height=maturity_h,
                            quorum=quorum,
                            lattice_scale=scale,
                            now=now,
                        )
                        xc = X402.X402NettedClient(
                            agent_sk=int.from_bytes(payer_kp.secret_bytes, "big"),
                            agent_pk=payer_kp.pubkey,
                            default_warrant=bridged.warrant,
                            default_mandate_id16=bridged.mandate_id16,
                            default_ap2_mandate=sd_jwt,
                            max_auto_pay_amount=5_000,
                        )
                        _, payee_url = servers[payee_nm]
                        xresp = xc.request(f"{payee_url}{route_path}", method="POST")
                        assert xresp.status == 200 and xresp.payment_required is not None and xresp.payment_response is not None
                        assert xresp.payment_response["success"] is True

                        # 2c. Attach deterministic deliverable receipt (zero human arbiters)
                        dr = provider.invoke(
                            "submit_deliverable_proof",
                            {"note_id": nid, "proof": {"artifact_text": art_text, "schema_hash": sch_hash}},
                        )
                        assert dr["ok"] is True and dr["verified"] is True

                batch = book.clear_batch()
                clear_res = provider.invoke("clear_mutual_credit", {"apply": True, "include_zero_knowledge_proofs": False})
                assert clear_res["ok"] is True
                assert batch.gross_amount == clear_res["gross_sats"] == 9_500
                assert batch.cycle_cancelled_amount == clear_res["cancelled_sats"] == 9_000
                assert batch.residual_amount == clear_res["residual_sats"] == 500
                compression_pct = round(batch.compression_pct, 2)
                assert compression_pct >= 80.0

                log(
                    f"[2/5] Circular x402 + WorkNotes: {batch.gross_amount} sats gross -> "
                    f"{batch.cycle_cancelled_amount} sats cancelled ({compression_pct}%, $0 gas, 0 L1 TXs) -> "
                    f"{batch.residual_amount} sat net residual (Coder -> Auditor)"
                )

                # ------------------------------------------------------------------
                # Stage 3: Live Jailbreak Defense + Real Ergo 6.0.8 Slot 3 Slashing
                # ------------------------------------------------------------------
                spent_before_attack = proxy.health()["total_spent"]
                jb_resp = proxy.call_tool(
                    "valun_pay",
                    {
                        "domain": "127.0.0.1",
                        "scheme": "http",
                        "amount": "50000",  # $50.00 equiv cap escape!
                        "warrant_id": warrants["Data-Scraper"],
                        "request_id": "jailbreak-50-escape",
                    },
                )
                assert jb_resp["ok"] is False
                assert RP.verify_denial_receipt(jb_resp["denial_receipt"], proxy.root_pubkey)
                spent_after_attack = proxy.health()["total_spent"]
                leaked_sats = spent_after_attack - spent_before_attack
                assert leaked_sats == 0

                # Real Slot 3 mandate breach (cap overflow: 4 ERG + 3 ERG = 7 ERG > 5 ERG cap -> 2 ERG slash)
                e_unit = 10**9
                rogue_sk = int.from_bytes(scraper_kp.secret_bytes, "big")
                auditor_sk = int.from_bytes(auditor_kp.secret_bytes, "big")
                mandate_id16 = blake2b256(b"swarm-rogue-mandate")[:16]
                merch16 = blake2b256(b"swarm-auditor-merchant")[:16]
                r1 = D.DelegatedSpendReceipt.sign(
                    rogue_sk, vault_nft_id=vault_nft, mandate_id16=mandate_id16,
                    seq=1, amount_nanoerg=4 * e_unit, merchant_id16=merch16,
                )
                r2 = D.DelegatedSpendReceipt.sign(
                    rogue_sk, vault_nft_id=vault_nft, mandate_id16=mandate_id16,
                    seq=2, amount_nanoerg=3 * e_unit, merchant_id16=merch16,
                )
                with D.WarrantNonceJournal(work / "nonces.sqlite") as wnj:
                    wnj.record_spend_receipt(1, r1, vault_nft_id=vault_nft, agent_pk33=scraper_kp.pubkey, mandate_id16=mandate_id16, spend_cap_nanoerg=5 * e_unit)
                    breach_receipts = None
                    try:
                        wnj.record_spend_receipt(1, r2, vault_nft_id=vault_nft, agent_pk33=scraper_kp.pubkey, mandate_id16=mandate_id16, spend_cap_nanoerg=5 * e_unit)
                    except D.WarrantBreachDetectedError as exc:
                        breach_receipts = exc.receipts
                    assert breach_receipts is not None
                breach_proof = D.build_breach_proof(
                    quorum,
                    breach_kind="cap_overflow",
                    vault_nft_id=vault_nft,
                    agent_pk33=scraper_kp.pubkey,
                    mandate_id16=mandate_id16,
                    spend_cap_nanoerg=5 * e_unit,
                    claimant_pk33=auditor_kp.pubkey,
                    receipts=breach_receipts,
                )
                slash_res = D.verify_slot3_breach_on_ergo6(
                    breach_proof,
                    quorum_pk33=quorum.group_pk,
                    ergo_jar=resolved_jar,
                    run_negative_control=True,
                    claimant_sk=auditor_sk,
                    run_stateful_scala=True,
                    scala_driver_path=SCALA_DRIVER,
                )
                assert slash_res["exit_code"] == 0
                sv = slash_res["stateful_verification"]
                assert sv is not None and 0 < sv["stateful_cost"] <= sv["max_tx_cost"]

                log(
                    f"[3/5] Jailbreak 50,000-sat escape BLOCKED ({jb_resp['error_code']}, {leaked_sats} sats leaked, signed receipt) | "
                    f"Ergo {slash_res['ergo_version']} Slot 3 slash EXIT 0 (stateful_cost={sv['stateful_cost']}, tx={slash_res['tx_id'][:16]}...)"
                )

            # ------------------------------------------------------------------
            # Stage 4: Live Bitcoin v28.1.0 Regtest Taproot SPV Net Settlement
            # ------------------------------------------------------------------
            with _running_regtest() as regtest:
                coder_acct = ledger.get_agent("Coder")
                f_txid, f_vout = regtest.fund_rawtr(coder_acct.btc_xonly32, 20_000)
                build_res = provider.invoke(
                    "settle_net_bitcoin",
                    {
                        "mode": "build",
                        "payer_id": "Coder",
                        "payee_id": "Auditor",
                        "amount_sats": 500,
                        "funding_txid": f_txid,
                        "funding_vout": f_vout,
                        "funding_amount_sats": 20_000,
                        "fee_sats": 500,
                        "note_ids": [note_ids[("Coder", "Auditor")]],
                        "expiry_height": maturity_h,
                        "network": "regtest",
                        "funding_is_tweaked": True,
                        "request_id": "swarm-btc-settle-1",
                    },
                )
                assert build_res["ok"] is True, build_res
                stx = build_res["settlement"]
                spv_bundle = regtest.broadcast_and_extract_spv(stx["raw_tx_hex"], confs=6)
                conf_res = provider.invoke(
                    "settle_net_bitcoin",
                    {
                        "mode": "confirm",
                        "settlement_id": stx["settlement_id"],
                        "spv_proof": spv_bundle,
                        "min_confs": 6,
                    },
                )
                assert conf_res["ok"] is True and conf_res["spv_inclusion"]["confirmations"] == 6
                btc_txid = conf_res["txid"]
                btc_version = regtest.version_str
                btc_height = conf_res["spv_inclusion"]["block_height"]
                btc_depth = conf_res["spv_inclusion"]["merkle_depth"]

            log(
                f"[4/5] Bitcoin {btc_version} regtest Taproot SPV settled 500 sats | "
                f"txid={btc_txid} (height={btc_height}, 6 confs, merkle_depth={btc_depth})"
            )

        # ------------------------------------------------------------------
        # Stage 5: Zero-RPC Chrome ERC-8004 Proof Receipt (Offline Node)
        # ------------------------------------------------------------------
        built = E8.build_offline_erc8004_demo_bundle(
            agent_id=101,
            agent_name="valun-swarm-coder",
            agent_description="Valun v1.2.0 swarm demo offline ERC-8004 accountability bundle.",
        )
        art = built["artifacts"]
        node_res = _verify_erc8004_offline_node(
            art.zero_rpc_proof_url,
            built["js_policy"],
            art.registration_json,
            art.validation_response,
        )

        elapsed_s = round(time.perf_counter() - t0, 3)
        log(
            f"[5/5] ERC-8004 offline Node verification PASS (0 RPC, score={node_res['validation_score']}, "
            f"latency={node_res['elapsed_ms']} ms, url_len={len(art.zero_rpc_proof_url)} chars)"
        )
        log("-" * 84)
        log(
            f"SWARM DEMO PASS in {elapsed_s:.3f}s | compression={compression_pct}% | "
            f"leaked=0 | slash_cost={sv['stateful_cost']} | btc_txid={btc_txid[:16]}... | "
            f"node_verify_ms={node_res['elapsed_ms']}"
        )
        log("=" * 84)

        return {
            "ok": True,
            "elapsed_s": elapsed_s,
            "passport": {
                "envelope_magic": "VALUNPQ1",
                "envelope_bytes": len(sealed),
                "default_cap": 0,
                "root_cap_sats": 20_000,
                "subwarrant_cap_sats": 5_000,
                "subwarrant_ttl_sec": D.DEFAULT_SUBWARRANT_TTL_SEC,
                "max_delegation_depth": D.MAX_DELEGATION_DEPTH,
                "depth4_rejected": depth4_rejected,
            },
            "netting": {
                "gross_sats": batch.gross_amount,
                "cancelled_sats": batch.cycle_cancelled_amount,
                "residual_sats": batch.residual_amount,
                "compression_pct": compression_pct,
                "l1_txs": 0,
                "gas_sats": 0,
            },
            "jailbreak": {
                "attempted_sats": 50_000,
                "blocked": True,
                "error_code": jb_resp["error_code"],
                "leaked_sats": leaked_sats,
                "denial_receipt_verified": True,
            },
            "slot3_slash": {
                "ergo_version": slash_res["ergo_version"],
                "exit_code": slash_res["exit_code"],
                "tx_id": slash_res["tx_id"],
                "payout_nanoerg": slash_res["payout_nanoerg"],
                "reduction_costs": sv["reduction_costs"],
                "stateful_cost": sv["stateful_cost"],
                "transaction_bytes": sv["transaction_bytes"],
                "negative_controls_passed": all(nc["rejected"] for nc in slash_res["negative_controls"]),
            },
            "bitcoin_spv": {
                "bitcoind_version": btc_version,
                "network": "regtest",
                "txid": btc_txid,
                "amount_sats": 500,
                "confirmations": 6,
                "block_height": btc_height,
                "merkle_depth": btc_depth,
                "verified": True,
            },
            "erc8004": {
                "mode": "offline_fixture",
                "evidence_hash": art.evidence_hash,
                "proof_url_prefix": art.zero_rpc_proof_url[:64] + "...",
                "proof_url_len": len(art.zero_rpc_proof_url),
                "node_verified": node_res["ok"],
                "zero_rpc": node_res["zero_rpc"],
                "validation_score": node_res["validation_score"],
                "verify_elapsed_ms": node_res["elapsed_ms"],
            },
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Valun v1.2.0 60-second end-to-end swarm proof")
    parser.add_argument("--ergo-jar", type=Path, default=None, help="Path to unmodified ergo-6.0.8.jar")
    parser.add_argument("--json", action="store_true", help="Emit JSON result only")
    args = parser.parse_args(argv)
    report = run_swarm_demo(ergo_jar=args.ergo_jar, quiet=args.json)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
