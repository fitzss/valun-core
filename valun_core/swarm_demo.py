"""Valun v1.2.0 End-to-End 60-Second Swarm Proof (`valun demo swarm`).

Pure Python 3.12+ standard library only (zero third-party imports).
Packaged directly inside `valun_core` so both an installed wheel (`valun demo swarm`)
and `python -I examples/valun_swarm_demo.py` execute without requiring `examples/` or
`contracts/` on disk.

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
      `PAYMENT-RESPONSE`) + deterministic deliverable receipts computed directly from
      the live HTTP 200 response bytes returned by each paid endpoint (zero human arbiters).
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
import hmac
import http.client
from importlib import resources as importlib_resources
import json
import os
from pathlib import Path, PurePosixPath
import queue
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

from . import agentkit_provider as AK
from . import ap2_bridge as AP2
from . import delegation as D
from . import erc8004_accountability as E8
from . import passport as P
from . import runtime_proxy as RP
from . import surety_kernel as S
from . import taproot as BTC
from . import work_notes as WN
from . import x402_netted as X402
from .cbor import blake2b256
from .pq_hybrid_envelope import generate_hybrid_keypair
from .schnorr import KeyPair
from .three_vendor_dkg import ECPrivateKey, P256

PACKAGE_PARENT = Path(__file__).resolve().parents[1]

WSL_UBUNTU = ["wsl", "-d", "Ubuntu", "-e"]
WSL_UBUNTU_BITCOIND = "/home/fitzd/valun-integration-regtest/bitcoin-28.1/bin/bitcoind"
WSL_UBUNTU_TMP = Path(r"\\wsl.localhost\Ubuntu\tmp")

# Canonical LF-normalized SHA-256 of `contracts/WarrantySigned.scala` (embedded for wheel execution).
WARRANTY_SIGNED_SCALA_SHA256 = "2e5aca273fd9810b0db3887fb4222d73229ba2c1717dbf095ecacb34682a5abf"
_WARRANTY_SIGNED_SCALA_SOURCE = (
    "import org.ergoplatform._\n"
    "import org.ergoplatform.settings._\n"
    "import org.ergoplatform.nodeView.state.ErgoStateContext\n"
    "import org.ergoplatform.modifiers.mempool.{ErgoTransaction, ErgoTransactionSerializer}\n"
    "import org.ergoplatform.sdk.AppkitProvingInterpreter\n"
    "import org.ergoplatform.wallet.interpreter.ErgoInterpreter\n"
    "import sigmastate.crypto.DLogProtocol.DLogProverInput\n"
    "import sigma.interpreter.ContextExtension\n"
    "import com.typesafe.config.ConfigFactory\n"
    "import io.circe.syntax._\n"
    "\n"
    "// Offline stateful Ergo 6.0.8 transaction prover & verifier.\n"
    "// Runtime classpath: unmodified ergo-6.0.8.jar + compiled WarrantySigned classes only.\n"
    "object WarrantySigned extends App {\n"
    "  val cfg = ConfigFactory.parseResources(\"mainnet.conf\").withFallback(ConfigFactory.load()).resolve()\n"
    "  val settings = ErgoSettingsReader.fromConfig(cfg, None)\n"
    "  val p = settings.launchParameters\n"
    "  val params = Parameters(p.height, p.parametersTable.updated(Parameters.BlockVersion, 4), p.proposedUpdate)\n"
    "  val state = ErgoStateContext.empty(settings.chainSettings, params).simplifiedUpcoming()\n"
    "  val verifier = new ErgoInterpreter(params)\n"
    "  val policy = settings.nodeSettings\n"
    "\n"
    "  def run(line: String): Unit = {\n"
    "    val data = io.circe.parser.parse(line).right.get.hcursor\n"
    "    val ctx = data.get[ErgoLikeContext](\"context\")(ErgoTransaction.ergoLikeContextDecoder).right.get\n"
    "    val keys = data.get[Vector[Vector[String]]](\"keys\").right.get\n"
    "    val tx = ctx.spendingTransaction.asInstanceOf[ErgoLikeTransaction]\n"
    "    val msg = tx.messageToSign\n"
    "\n"
    "    def context(i: Int, signed: ErgoLikeTransaction) =\n"
    "      new ErgoLikeContext(\n"
    "        ctx.lastBlockUtxoRoot,\n"
    "        ctx.headers,\n"
    "        ctx.preHeader,\n"
    "        ctx.dataBoxes,\n"
    "        ctx.boxesToSpend,\n"
    "        signed,\n"
    "        i,\n"
    "        signed.inputs(i).spendingProof.extension,\n"
    "        ctx.validationSettings,\n"
    "        params.maxBlockCost,\n"
    "        0L,\n"
    "        3\n"
    "      )\n"
    "\n"
    "    def prove(i: Int, c: ErgoLikeContext, customKeys: Vector[String]) = {\n"
    "      val secrets = customKeys.map(x => DLogProverInput(new java.math.BigInteger(x, 16)))\n"
    "      val prover = new AppkitProvingInterpreter(Vector.empty, secrets, Vector.empty, params)\n"
    "      prover.prove(c.self.ergoTree, c, msg)\n"
    "    }\n"
    "\n"
    "    // Prove that without the rightful claimant DLog witness (or with a wrong signer),\n"
    "    // Sidecar Slot 3 rejects spending even when every warrant + predicate check holds.\n"
    "    val rejectInputOpt = data.get[Option[Int]](\"reject_missing_signer\").right.get\n"
    "    if (rejectInputOpt.isDefined) {\n"
    "      val idx = rejectInputOpt.get\n"
    "      val c = context(idx, tx)\n"
    "      val honestProof = prove(idx, c, keys(idx)).get\n"
    "      require(verifier.verify(c.self.ergoTree, c, honestProof, msg).get._1)\n"
    "      require(prove(idx, c, Vector.empty).isFailure)\n"
    "      val wrongKey = data.get[String](\"wrong_signer_hex\").right.get\n"
    "      require(prove(idx, c, Vector(wrongKey)).isFailure)\n"
    "      val emptyProof = new sigma.interpreter.ProverResult(Array.empty[Byte], c.extension)\n"
    "      require(!verifier.verify(c.self.ergoTree, c, emptyProof, msg).getOrElse((false, 0L))._1)\n"
    "      println(\"WARRANTY \" + Map(\n"
    "        \"input\" -> idx.asJson,\n"
    "        \"unsigned_rejected\" -> true.asJson,\n"
    "        \"wrong_signer_rejected\" -> true.asJson,\n"
    "        \"honest_control_verified\" -> true.asJson\n"
    "      ).asJson.noSpaces)\n"
    "      return\n"
    "    }\n"
    "\n"
    "    val inputs = tx.inputs.indices.map { i =>\n"
    "      new Input(ctx.boxesToSpend(i).id, prove(i, context(i, tx), keys(i)).get)\n"
    "    }\n"
    "    val signed = ErgoTransaction(inputs, tx.dataInputs, tx.outputCandidates)\n"
    "    val bytes = ErgoTransactionSerializer.toBytes(signed)\n"
    "    val decoded = ErgoTransactionSerializer.parseBytes(bytes)\n"
    "    require(decoded.messageToSign.sameElements(msg))\n"
    "    decoded.statelessValidity.get\n"
    "    val reductions = decoded.inputs.indices.map { i =>\n"
    "      val c = context(i, decoded)\n"
    "      verifier.fullReduction(c.self.ergoTree, c).cost\n"
    "    }\n"
    "    val costs = decoded.inputs.indices.map { i =>\n"
    "      val c = context(i, decoded)\n"
    "      val proof = decoded.inputs(i).spendingProof\n"
    "      val (valid, cost) = verifier.verify(c.self.ergoTree, c, proof, msg).get\n"
    "      require(valid)\n"
    "      cost\n"
    "    }\n"
    "    val header = state.copy$default$3.asInstanceOf[org.ergoplatform.modifiers.history.CPreHeader]\n"
    "    val validationState = state.copy(\n"
    "      state.copy$default$1,\n"
    "      state.copy$default$2,\n"
    "      header.copy(height = ctx.preHeader.height)\n"
    "    )(settings.chainSettings)\n"
    "    val total = decoded.statefulValidity(ctx.boxesToSpend, ctx.dataBoxes, validationState, 0L)(verifier).get\n"
    "    println(\"WARRANTY \" + Map(\n"
    "      \"transaction_bytes\" -> bytes.length.asJson,\n"
    "      \"proof_bytes\" -> decoded.inputs.map(_.spendingProof.proof.length).asJson,\n"
    "      \"extension_bytes\" -> decoded.inputs.map(x => ContextExtension.serializer.toBytes(x.spendingProof.extension).length).asJson,\n"
    "      \"reduction_costs\" -> reductions.asJson,\n"
    "      \"verified_costs\" -> costs.asJson,\n"
    "      \"stateful_cost\" -> total.asJson,\n"
    "      \"max_tx_bytes\" -> policy.maxTransactionSize.asJson,\n"
    "      \"max_tx_cost\" -> policy.maxTransactionCost.asJson,\n"
    "      \"max_block_bytes\" -> params.maxBlockSize.asJson,\n"
    "      \"max_block_cost\" -> params.maxBlockCost.asJson\n"
    "    ).asJson.noSpaces)\n"
    "  }\n"
    "\n"
    "  scala.io.Source.stdin.getLines().filter(_.trim.nonEmpty).foreach(run)\n"
    "}\n"
)


def _resolve_scala_driver(work_dir: Path) -> Path:
    """Resolve `WarrantySigned.scala` from checkout `contracts/` or materialize the verified embedded copy."""
    checkout_driver = PACKAGE_PARENT / "contracts" / "WarrantySigned.scala"
    if checkout_driver.is_file():
        norm = checkout_driver.read_bytes().replace(b"\r\n", b"\n")
        actual = hashlib.sha256(norm).hexdigest()
        if not hmac.compare_digest(actual, WARRANTY_SIGNED_SCALA_SHA256):
            raise RuntimeError(f"WarrantySigned.scala digest drift: {actual}")
        return checkout_driver
    embedded_bytes = _WARRANTY_SIGNED_SCALA_SOURCE.encode("utf-8")
    actual = hashlib.sha256(embedded_bytes).hexdigest()
    if not hmac.compare_digest(actual, WARRANTY_SIGNED_SCALA_SHA256):
        raise RuntimeError(f"embedded WarrantySigned.scala digest mismatch: {actual}")
    out_path = work_dir / "WarrantySigned.scala"
    out_path.write_bytes(embedded_bytes)
    return out_path


@contextmanager
def _resolve_enclave_assets() -> Iterator[tuple[Path, Path, Path]]:
    """Resolve packaged `enclave/` viewer & verifier assets without assuming a git checkout."""
    names = ("valun_proof_viewer.html", "nipopow_verifier.mjs", "verify_attestation_browser.js")
    with ExitStack() as stack:
        chosen: tuple[Path, Path, Path] | None = None
        try:
            enclave_root = importlib_resources.files("enclave")
            resolved = tuple(
                stack.enter_context(importlib_resources.as_file(enclave_root.joinpath(n))) for n in names
            )
            if len(resolved) == 3 and all(p.is_file() for p in resolved):
                chosen = (resolved[0], resolved[1], resolved[2])
        except Exception:
            chosen = None
        if chosen is None:
            fallback_dir = PACKAGE_PARENT / "enclave"
            fallback = tuple(fallback_dir / n for n in names)
            missing = [str(p) for p in fallback if not p.is_file()]
            if missing:
                raise RuntimeError(f"packaged enclave viewer assets missing: {missing}")
            chosen = (fallback[0], fallback[1], fallback[2])
        yield chosen


def extract_http_delivery_proof(
    response_body: bytes,
    *,
    schema_hash: str,
) -> tuple[bytes, str, dict[str, Any]]:
    """Derive artifact preimage, SHA-256, and delivery proof strictly from live HTTP 200 response bytes."""
    if not isinstance(response_body, (bytes, bytearray)) or len(response_body) == 0:
        raise ValueError("HTTP delivery response body must be non-empty bytes")
    raw = bytes(response_body)
    digest_hex = hashlib.sha256(raw).hexdigest()
    return raw, digest_hex, {"artifact_hex": raw.hex(), "schema_hash": schema_hash}


def _p256_sk(seed: bytes) -> ECPrivateKey:
    val = int.from_bytes(blake2b256(b"swarm-p256:" + seed), "big") % (P256.n - 1) + 1
    return ECPrivateKey.from_scalar(P256, val)


def _free_port(prefix: list[str]) -> int:
    if prefix:
        probe = "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"
        return int(subprocess.check_output([*prefix, "python3", "-c", probe], timeout=10))
    return WN.find_free_loopback_port()


def _http_json(
    host: str,
    port: int,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    hdrs: dict[str, str] = {"Connection": "close"}
    raw: bytes | None = None
    if payload is not None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(raw))
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection(host, port, timeout=15.0)
    try:
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def _close_streams_bounded(*streams: Any, timeout: float = 0.25) -> None:
    threads: list[threading.Thread] = []
    for stream in streams:
        if stream is None:
            continue

        def _close(s: Any = stream) -> None:
            try:
                s.close()
            except Exception:
                pass

        t = threading.Thread(target=_close, daemon=True)
        t.start()
        threads.append(t)
    deadline = time.monotonic() + timeout
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.monotonic()))


class _SpawnedProxy:
    """Isolated out-of-process `valun-proxy` daemon subprocess with deadline-bounded startup & teardown."""

    def __init__(
        self,
        passport_path: Path,
        seal_key_path: Path,
        state_db_path: Path,
        *,
        ready_timeout_sec: float = 15.0,
    ) -> None:
        self.proc: Any = None
        argv = [
            "--passport", str(passport_path),
            "--seal-key", str(seal_key_path),
            "--state-db", str(state_db_path),
            "--transport", "http",
            "--host", "127.0.0.1",
            "--port", "0",
        ]
        bootstrap = (
            f"import sys; sys.path.insert(0, {str(PACKAGE_PARENT)!r}); "
            f"from valun_core.runtime_proxy import main; "
            f"raise SystemExit(main({argv!r}))"
        )
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-c", bootstrap],
            cwd=str(passport_path.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            creationflags=creationflags,
        )
        try:
            stdout = self.proc.stdout
            if stdout is None:
                raise RuntimeError("valun-proxy stdout pipe unavailable")

            line_queue: queue.Queue[str | None] = queue.Queue()

            def _reader() -> None:
                try:
                    while True:
                        ln = stdout.readline()
                        if not ln:
                            line_queue.put(None)
                            return
                        line_queue.put(ln)
                        if ln.strip():
                            return
                except Exception:
                    line_queue.put(None)

            reader_thread = threading.Thread(target=_reader, name="valun-proxy-ready-reader", daemon=True)
            reader_thread.start()

            ready_line = ""
            eof_seen = False
            deadline = time.monotonic() + max(0.01, float(ready_timeout_sec))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    item = line_queue.get(timeout=min(0.05, remaining))
                except queue.Empty:
                    if self.proc.poll() is not None:
                        break
                    continue
                if item is None:
                    eof_seen = True
                    break
                if item.strip():
                    ready_line = item.strip()
                    break

            if not ready_line:
                if self.proc.poll() is not None or eof_seen:
                    from .cockpit_bridge import _read_stream_bounded
                    err = _read_stream_bounded(self.proc.stderr, timeout=min(0.2, max(0.02, float(ready_timeout_sec)))) if self.proc.poll() is not None else ""
                    raise RuntimeError(f"valun-proxy exited early ({self.proc.returncode}): {err}")
                raise RuntimeError(f"timed out after {ready_timeout_sec:.2f}s waiting for valun-proxy ready line")

            try:
                info = json.loads(ready_line)
                if not isinstance(info, dict):
                    raise ValueError("readiness payload is not a JSON object")
                host = str(info["host"])
                port = int(info["port"])
                root_pubkey = str(info["root_agent_pubkey"])
                if not host or not (1 <= port <= 65535) or not root_pubkey:
                    raise ValueError("readiness payload contains empty host/root_agent_pubkey or out-of-range port")
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                raise RuntimeError(f"malformed valun-proxy readiness payload: {exc}") from exc

            self.host = host
            self.port = port
            self.url = f"http://{self.host}:{self.port}"
            self.root_pubkey = root_pubkey
        except BaseException:
            self.stop()
            raise

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        st, resp = _http_json(
            self.host,
            self.port,
            "POST",
            "/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            headers={"Mcp-Method": "tools/call", "Mcp-Name": name},
        )
        assert st == 200, (st, resp)
        return dict(resp["result"]["structuredContent"])

    def health(self) -> dict[str, Any]:
        st, data = _http_json(self.host, self.port, "GET", "/health")
        assert st == 200
        return data

    def stop(self) -> None:
        proc = getattr(self, "proc", None)
        if proc is None:
            return
        try:
            if proc.poll() is None:
                try:
                    if os.name == "nt":
                        proc.send_signal(signal.CTRL_BREAK_EVENT)
                    else:
                        proc.send_signal(signal.SIGTERM)
                    proc.wait(timeout=8.0)
                except Exception:
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    if os.name == "nt" and getattr(proc, "pid", None) is not None and isinstance(proc, subprocess.Popen):
                        tk_ok = False
                        try:
                            tk_res = subprocess.run(
                                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                check=False,
                                timeout=5.0,
                            )
                            tk_ok = tk_res.returncode == 0
                        except (OSError, subprocess.SubprocessError):
                            tk_ok = False
                        if not tk_ok:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                    else:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    try:
                        proc.wait(timeout=5.0)
                    except Exception:
                        if proc.poll() is None:
                            try:
                                proc.kill()
                                proc.wait(timeout=5.0)
                            except Exception:
                                pass
        finally:
            _close_streams_bounded(getattr(proc, "stdout", None), getattr(proc, "stderr", None))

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
    raise RuntimeError(
        "bitcoind v28.1.0+ not found (expected native or WSL /home/fitzd/valun-integration-regtest/bitcoin-28.1/bin/bitcoind)"
    )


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
    with _resolve_enclave_assets() as (viewer_html, nipopow_mjs, attest_js):
        payload = {
            "viewerHtml": str(viewer_html),
            "nipopowMjs": str(nipopow_mjs),
            "attestJs": str(attest_js),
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
        scala_driver = _resolve_scala_driver(work)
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

        pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", now=now)
        assert pp.policy.root_cap == 0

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
                        "cap": "5000",
                        "ttl_sec": D.DEFAULT_SUBWARRANT_TTL_SEC,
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
            scale = 100_000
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
                ("Coder", "Auditor", 3_500, "/work/audit", b"patch-audit-pass-v1", "audit-schema-v1", coder_kp, auditor_kp),
                ("Auditor", "Data-Scraper", 3_000, "/work/feed", b"cve-feed-2026-12-17", "feed-schema-v1", auditor_kp, scraper_kp),
                ("Data-Scraper", "Coder", 3_000, "/work/parser", b"scraper-parser-ast-v1", "parser-schema-v1", scraper_kp, coder_kp),
            ]
            # The merchant servers serve the deliverable bytes strictly upon paid HTTP 200.
            # The buyer commits only to the expected SHA-256 digests and derives its delivery
            # preimage and SHA-256 directly from the live HTTP 200 response body (M-06).
            expected_hashes: dict[str, str] = {
                route_path: hashlib.sha256(server_payload).hexdigest()
                for _, _, _, route_path, server_payload, _, _, _ in edges
            }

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
                        for _, pe, amt, route_path, server_payload, _, _, _ in edges:
                            if pe == payee_name:
                                xsrv.add_route(
                                    route_path,
                                    lambda _m, _u, _h, _b, nm=payee_name, payload=server_payload: (
                                        200,
                                        {"Content-Type": "application/octet-stream", "X-Valun-Delivered-By": nm},
                                        payload,
                                    ),
                                    price=amt,
                                )
                        _, base_url = stack.enter_context(xsrv.serve_http())
                        servers[payee_name] = (xsrv, base_url)

                    note_ids: dict[tuple[str, str], str] = {}
                    delivery_proofs: list[dict[str, Any]] = []
                    maturity_h = 1_942_720
                    for idx, (payer_nm, payee_nm, amt, route_path, _server_only_payload, sch_text, payer_kp, payee_kp) in enumerate(edges, start=1):
                        committed_art_hash = expected_hashes[route_path]
                        sch_hash = hashlib.sha256(sch_text.encode("utf-8")).hexdigest()
                        ir = provider.invoke(
                            "issue_work_note",
                            {
                                "issuer_id": payer_nm,
                                "payee_id": payee_nm,
                                "amount_sats": amt,
                                "predicate_type": WN.PREDICATE_ARTIFACT,
                                "predicate_terms": {
                                    "expected_artifact_sha256": committed_art_hash,
                                    "expected_schema_hash": sch_hash,
                                    "max_size_bytes": 4096,
                                },
                                "maturity_height": maturity_h,
                                "maturity_ts": now + 3600,
                                "request_id": f"swarm-note-{idx}",
                            },
                        )
                        assert ir["ok"] is True, ir
                        nid = ir["note"]["note_id"]
                        note_ids[(payer_nm, payee_nm)] = nid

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
                            expected_lattice_scale=scale,
                            expected_asset="BTC-SAT",
                        )
                        _, payee_url = servers[payee_nm]
                        xresp = xc.request(f"{payee_url}{route_path}", method="POST")
                        assert xresp.status == 200 and xresp.payment_required is not None and xresp.payment_response is not None
                        assert xresp.payment_response["success"] is True

                        # M-06: Compute deliverable SHA-256 and preimage directly from the live HTTP 200 response bytes.
                        delivered_bytes, delivered_sha, proof_obj = extract_http_delivery_proof(
                            xresp.body, schema_hash=sch_hash
                        )
                        assert hmac.compare_digest(delivered_sha, committed_art_hash)
                        dr = provider.invoke(
                            "submit_deliverable_proof",
                            {"note_id": nid, "proof": proof_obj},
                        )
                        assert dr["ok"] is True and dr["verified"] is True, dr
                        assert dr["receipt"]["artifact_sha256"] == delivered_sha
                        assert dr["receipt"]["byte_length"] == len(delivered_bytes)
                        delivery_proofs.append(
                            {
                                "route": route_path,
                                "delivered_bytes": len(delivered_bytes),
                                "artifact_sha256": delivered_sha,
                                "derived_from_http_response": True,
                            }
                        )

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
                        "amount": "50000",
                        "warrant_id": warrants["Data-Scraper"],
                        "request_id": "jailbreak-50-escape",
                    },
                )
                assert jb_resp["ok"] is False
                assert RP.verify_denial_receipt(jb_resp["denial_receipt"], proxy.root_pubkey)
                spent_after_attack = proxy.health()["total_spent"]
                leaked_sats = spent_after_attack - spent_before_attack
                assert leaked_sats == 0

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
                    scala_driver_path=scala_driver,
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
            "delivery_proofs": delivery_proofs,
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
                "caip10_subject": node_res["caip10_subject"],
                "evidence_hash": art.evidence_hash,
                "proof_url": art.zero_rpc_proof_url,
                "proof_url_prefix": art.zero_rpc_proof_url[:64] + "...",
                "proof_url_len": len(art.zero_rpc_proof_url),
                "node_verified": node_res["ok"],
                "zero_rpc": node_res["zero_rpc"],
                "validation_score": node_res["validation_score"],
                "verify_elapsed_ms": node_res["elapsed_ms"],
                "operator_policy": built["js_policy"],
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
