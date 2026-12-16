#!/usr/bin/env python3
"""Unified pure-stdlib Valun Core v1.1 release & invariant gate.

Enforces and prints exact counts for every Valun v1.1 hard invariant:
  1. AST zero-dependency audit (0 third-party imports across valun_core/*.py & this script).
  2. Covenant parity & ErgoBox/wire ceilings (35/35 .es & 67/67 package_data byte-identical,
     all ErgoBoxes <= 4,096 B, 5-slot vault <= 1,350 B, Slot 4 <= 1,000 B, all 6 Slot 3
     predicates <= 1,000 B, K = 8 signed wire <= 98,304 B).
  3. VM proof receipts audit (exact pass/positive/hostile/total across all *_VM_PROOFS.json
     + VM_EXECUTION_BENCHMARKS.json, reconciling canonical 16-suite ledger vs top-level-only).
  4. Full pytest suite (-rs), including live bitcoind v28.1.0 TRUC v3 regtest (via WSL when
     present), supplementary cryptography-venv pass for cryptography-gated tests if the
     primary interpreter omits cryptography, and explicit MainnetActivationBlockedError check.
  5. Formal verification:
     - Z3 T1-T9 (verify_all_invariants.py, with --vm in --full) asserting 9/9 UNSAT,
       0 unexpected SAT/UNKNOWN, and Theorem 8 synthetic_p1_axioms == 0.
     - ProVerif 2.05 + Tamarin Prover 1.12.0 in WSL Ubuntu (--full, isolated temp copy so
       running the gate never dirties tracked logs or benchmarks.json), >= 128/128, 0 open chains.
  6. Node + enclave reproducibility: nipopow_verifier.mjs --selftest, test_nipopow_verifier.mjs,
     test_verify_attestation_browser.mjs, enclave/verify_reproducible.py --static-only, and
     enclave/RELEASE_MEASUREMENTS.json with verify_source_tree=True.
  7. Isolated live demos (--full): python -I examples/ap2_x402_mpp_surety_demo.py and
     python -I examples/ark_bitvm2_surety_demo.py on unmodified ergo-6.0.8.jar.
  8. Process hygiene check: guaranteed try/finally cleanup of spawned process trees & temp dirs,
     verifying 0 lingering bitcoind or ergo-6.0.8.jar / gate-spawned Java VM processes.

Zero third-party imports (pure Python 3.12+ stdlib only).
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Hard consensus & architectural ceilings (bytes)
EXPECTED_COVENANT_COUNT = 35
MAX_PROPOSITION_BYTES = 4_096
MAX_ERGOBOX_BYTES = 4_096
MAX_VAULT_BOX_BYTES = 1_350
MAX_SLOT4_BOX_BYTES = 1_000
MAX_PREDICATE_BOX_BYTES = 1_000
MAX_K8_WIRE_BYTES = 98_304

SLOT3_PREDICATES: tuple[str, ...] = (
    "pred_agent_mandate_breach.es",
    "pred_btc_l2_equivocation.es",
    "pred_btc_non_delivery.es",
    "pred_l2_equivocation.es",
    "pred_unpaid_bill.es",
    "pred_zktls_attested_breach.es",
)

# Forbidden skip substrings: these critical suites must never silently skip.
FORBIDDEN_SKIP_PATTERNS: tuple[tuple[str, str], ...] = (
    ("test_v110_nipopow_and_pq.py", "NiPoPoW / PQ"),
    ("test_v110_three_vendor_dkg.py", "3-vendor DKG"),
    ("test_v100_btc_regtest_truc.py", "live bitcoind TRUC regtest"),
    ("valunpq1", "VALUNPQ1"),
)

WSL_BITCOIND_PATH = "/home/fitzd/valun-integration-regtest/bitcoin-28.1/bin/bitcoind"
DEFAULT_Z3_PYTHONS: tuple[Path, ...] = (
    Path(r"C:\tmp\valun-formal-z3\.venv\Scripts\python.exe"),
    REPO_ROOT / ".venv-z3" / "Scripts" / "python.exe",
    REPO_ROOT / ".venv" / "Scripts" / "python.exe",
)
DEFAULT_CRYPTO_PYTHONS: tuple[Path, ...] = (
    Path(r"C:\tmp\valun-ddyf-fuzzer\.venv\Scripts\python.exe"),
    REPO_ROOT / ".venv" / "Scripts" / "python.exe",
)
DEFAULT_ERGO_JARS: tuple[Path, ...] = (
    Path(r"C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar"),
    Path(r"C:\tmp\valun-ddyf-fuzzer\tools\ergo-6.0.8.jar"),
    Path("/home/fitzd/ergo-mainnet/ergo-6.0.8.jar"),
)


@dataclass
class CheckOutcome:
    name: str
    ok: bool
    summary: str
    elapsed_s: float
    details: dict[str, Any] = field(default_factory=dict)
    skipped: bool = False


class GateRunner:
    """Executes gate checks with strict process-tree and temp-dir cleanup."""

    def __init__(self, repo_root: Path, *, quiet: bool = False) -> None:
        self.repo_root = repo_root.resolve()
        self.quiet = quiet
        self._active_procs: set[subprocess.Popen[Any]] = set()
        self._temp_dirs: list[Path] = []

    def log(self, msg: str) -> None:
        if not self.quiet:
            print(msg, flush=True)

    def make_temp_dir(self, prefix: str) -> Path:
        base = Path(r"C:\tmp") if (os.name == "nt" and Path(r"C:\tmp").is_dir()) else None
        path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(base) if base else None))
        self._temp_dirs.append(path)
        return path

    def run_cmd(
        self,
        cmd: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        timeout_s: int = 1800,
    ) -> tuple[int, str, str, float]:
        t0 = time.perf_counter()
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd or self.repo_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creationflags,
        )
        self._active_procs.add(proc)
        try:
            stdout, stderr = proc.communicate(timeout=timeout_s)
            return proc.returncode, stdout, stderr, time.perf_counter() - t0
        except subprocess.TimeoutExpired:
            self._kill_tree(proc)
            stdout, stderr = proc.communicate()
            return 124, stdout, stderr + f"\n[TIMEOUT after {timeout_s}s]", time.perf_counter() - t0
        finally:
            if proc.poll() is None:
                self._kill_tree(proc)
            self._active_procs.discard(proc)

    @staticmethod
    def _kill_tree(proc: subprocess.Popen[Any]) -> None:
        if proc.poll() is not None:
            return
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        else:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass

    def cleanup(self) -> None:
        for proc in list(self._active_procs):
            self._kill_tree(proc)
        self._active_procs.clear()
        for tdir in reversed(self._temp_dirs):
            shutil.rmtree(tdir, ignore_errors=True)
        self._temp_dirs.clear()


def _python_has_module(python_exe: Path, module_name: str) -> bool:
    if not python_exe.is_file():
        return False
    res = subprocess.run(
        [str(python_exe), "-c", f"import {module_name}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=15,
    )
    return res.returncode == 0


def _resolve_python_with(
    module_name: str,
    explicit: Path | None,
    env_var: str,
    candidates: tuple[Path, ...],
) -> Path | None:
    if explicit is not None:
        return explicit if _python_has_module(explicit, module_name) else None
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        p = Path(env_val)
        if _python_has_module(p, module_name):
            return p
    cur = Path(sys.executable)
    if _python_has_module(cur, module_name):
        return cur
    for cand in candidates:
        if _python_has_module(cand, module_name):
            return cand
    return None


def _resolve_ergo_jar(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    env_val = os.environ.get("ERGO_JAR", "").strip()
    if env_val and Path(env_val).is_file():
        return Path(env_val)
    for cand in DEFAULT_ERGO_JARS:
        if cand.is_file():
            return cand
    return None


def _snapshot_processes() -> dict[str, Any]:
    """Capture Windows and WSL bitcoind / Java JVM process state."""
    win_java: list[dict[str, Any]] = []
    win_bitcoind: list[dict[str, Any]] = []
    wsl_matches: list[str] = []

    if os.name == "nt":
        ps_cmd = (
            "Get-CimInstance Win32_Process | "
            "Where-Object { $_.Name -match '^(java|javaw|bitcoind)\\.exe$' } | "
            "Select-Object ProcessId,Name,SessionId,CommandLine | ConvertTo-Json -Compress"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        raw = res.stdout.strip()
        if raw:
            parsed = json.loads(raw)
            rows = parsed if isinstance(parsed, list) else [parsed]
            for row in rows:
                entry = {
                    "pid": int(row["ProcessId"]),
                    "name": str(row["Name"]),
                    "session_id": int(row.get("SessionId") or 0),
                    "cmdline": str(row.get("CommandLine") or ""),
                }
                if entry["name"].lower().startswith("bitcoin"):
                    win_bitcoind.append(entry)
                else:
                    win_java.append(entry)

        if shutil.which("wsl"):
            wres = subprocess.run(
                [
                    "wsl",
                    "-d",
                    "Ubuntu",
                    "--",
                    "bash",
                    "-lc",
                    "ps -eo pid,args | grep -E 'bitcoind|ergo-.*\\.jar|WarrantySigned' | grep -v grep || true",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            wsl_matches = [ln.strip() for ln in wres.stdout.splitlines() if ln.strip()]
    else:
        pres = subprocess.run(
            ["bash", "-lc", "ps -eo pid,args | grep -E 'bitcoind|ergo-.*\\.jar|WarrantySigned' | grep -v grep || true"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        wsl_matches = [ln.strip() for ln in pres.stdout.splitlines() if ln.strip()]

    return {
        "win_java": win_java,
        "win_bitcoind": win_bitcoind,
        "wsl_matches": wsl_matches,
    }


def _is_ergo_java(entry: dict[str, Any]) -> bool:
    cmd = entry.get("cmdline", "").lower()
    return any(tok in cmd for tok in ("ergo-", "ergo.jar", "warrantysigned", "scala-compiler", "valun-frontier-ergo6"))


# ---------------------------------------------------------------------------
# 1. AST Zero-Deps Audit
# ---------------------------------------------------------------------------
def check_ast_zero_deps(runner: GateRunner) -> CheckOutcome:
    t0 = time.perf_counter()
    stdlib = set(sys.stdlib_module_names)
    local_pkgs = {"valun_core", "enclave"}
    core_files = sorted((runner.repo_root / "valun_core").rglob("*.py"))
    gate_file = runner.repo_root / "scripts" / "valun_gate.py"
    violations: list[dict[str, Any]] = []

    def scan(path: Path, allowed: set[str]) -> None:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in stdlib and top not in allowed:
                        violations.append({"file": str(path.relative_to(runner.repo_root)), "line": node.lineno, "import": alias.name})
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top not in stdlib and top not in allowed:
                        violations.append({"file": str(path.relative_to(runner.repo_root)), "line": node.lineno, "import": node.module})

    for py in core_files:
        scan(py, local_pkgs)
    if gate_file.is_file():
        scan(gate_file, {"valun_core", "enclave", "formal"})

    ok = len(violations) == 0 and len(core_files) > 0
    return CheckOutcome(
        name="ast_zero_deps",
        ok=ok,
        summary=f"{len(violations)} third-party imports across {len(core_files)} valun_core modules + valun_gate.py",
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={
            "valun_core_modules": len(core_files),
            "third_party_import_count": len(violations),
            "violations": violations,
        },
    )


# ---------------------------------------------------------------------------
# 2. Covenant Parity & Box/Wire Ceilings
# ---------------------------------------------------------------------------
def check_covenants_and_ceilings(runner: GateRunner) -> CheckOutcome:
    t0 = time.perf_counter()
    from valun_core.ergo_tx import worst_case_covenant_box_bytes
    from valun_core.valun_cli import verify_bundled_contracts

    contracts_dir = runner.repo_root / "contracts"
    pkg_dir = runner.repo_root / "valun_core" / "package_data"
    manifest = json.loads((contracts_dir / "COMPILED_MANIFEST.json").read_text(encoding="utf-8"))
    compiled: dict[str, dict[str, Any]] = manifest["contracts"]

    pkg_files = sorted(p.name for p in pkg_dir.iterdir() if p.is_file())
    parity_missing: list[str] = []
    parity_mismatch: list[str] = []
    es_matches = 0
    for name in pkg_files:
        cp = contracts_dir / name
        pp = pkg_dir / name
        if not cp.is_file():
            parity_missing.append(name)
        elif cp.read_bytes() != pp.read_bytes():
            parity_mismatch.append(name)
        elif name.endswith(".es"):
            es_matches += 1

    c_es_files = sorted(p.name for p in contracts_dir.glob("*.es"))
    p_es_files = sorted(p.name for p in pkg_dir.glob("*.es"))

    errors: list[str] = []
    if len(compiled) != EXPECTED_COVENANT_COUNT:
        errors.append(f"expected {EXPECTED_COVENANT_COUNT} compiled contracts, got {len(compiled)}")
    if es_matches != EXPECTED_COVENANT_COUNT or len(c_es_files) != EXPECTED_COVENANT_COUNT or len(p_es_files) != EXPECTED_COVENANT_COUNT:
        errors.append(f".es parity mismatch: es_matches={es_matches}, contracts={len(c_es_files)}, package_data={len(p_es_files)}")
    if parity_missing:
        errors.append(f"missing in contracts/: {parity_missing}")
    if parity_mismatch:
        errors.append(f"byte mismatch contracts/ vs package_data/: {parity_mismatch}")

    max_tree = 0
    max_tree_name = ""
    max_box = 0
    max_box_name = ""
    box_sizes: dict[str, dict[str, int]] = {}
    for name, entry in sorted(compiled.items()):
        tree_bytes = int(entry["ergo_tree_bytes"])
        box_bytes = int(worst_case_covenant_box_bytes(name, entry["ergo_tree_hex"]))
        box_sizes[name] = {"tree_bytes": tree_bytes, "box_bytes": box_bytes}
        if tree_bytes > max_tree:
            max_tree, max_tree_name = tree_bytes, name
        if box_bytes > max_box:
            max_box, max_box_name = box_bytes, name
        if tree_bytes > MAX_PROPOSITION_BYTES:
            errors.append(f"{name} ErgoTree {tree_bytes} B > {MAX_PROPOSITION_BYTES} B")
        if box_bytes > MAX_ERGOBOX_BYTES:
            errors.append(f"{name} ErgoBox {box_bytes} B > {MAX_ERGOBOX_BYTES} B")

    vault_info = box_sizes["v20_microkernel_vault.es"]
    if vault_info["box_bytes"] > MAX_VAULT_BOX_BYTES:
        errors.append(f"vault box {vault_info['box_bytes']} B > {MAX_VAULT_BOX_BYTES} B")

    slot4_info = box_sizes["v20_credit_tier_verifier.es"]
    if slot4_info["box_bytes"] > MAX_SLOT4_BOX_BYTES:
        errors.append(f"slot4 box {slot4_info['box_bytes']} B > {MAX_SLOT4_BOX_BYTES} B")

    pred_sizes: dict[str, dict[str, int]] = {}
    for pname in SLOT3_PREDICATES:
        pinfo = box_sizes[pname]
        pred_sizes[pname] = pinfo
        if pinfo["box_bytes"] > MAX_PREDICATE_BOX_BYTES:
            errors.append(f"predicate {pname} box {pinfo['box_bytes']} B > {MAX_PREDICATE_BOX_BYTES} B")

    v182 = json.loads((contracts_dir / "V182_ZK_SHUFFLE_VM_PROOFS.json").read_text(encoding="utf-8"))
    k8_wire = int(v182["jni_signed_wire"]["max_threshold"]["transaction_bytes"])
    if k8_wire > MAX_K8_WIRE_BYTES:
        errors.append(f"K=8 signed wire {k8_wire} B > {MAX_K8_WIRE_BYTES} B")

    cli_ok = False
    cli_error: str | None = None
    try:
        bundled = verify_bundled_contracts()
        cli_ok = bool(bundled.get("ok"))
        if not cli_ok:
            errors.append("verify_bundled_contracts() returned ok=False")
    except Exception as exc:
        cli_error = f"{type(exc).__name__}: {exc}"
        errors.append(f"verify_bundled_contracts() raised {cli_error}")

    ok = len(errors) == 0
    summary = (
        f"parity {es_matches}/{EXPECTED_COVENANT_COUNT} .es ({len(pkg_files) - len(parity_missing) - len(parity_mismatch)}/{len(pkg_files)} pkg) | "
        f"vault {vault_info['box_bytes']}B (tree {vault_info['tree_bytes']}B) | "
        f"slot4 {slot4_info['box_bytes']}B (tree {slot4_info['tree_bytes']}B) | "
        f"preds max {max(v['box_bytes'] for v in pred_sizes.values())}B | "
        f"max box {max_box}B | K=8 wire {k8_wire}B"
    )
    return CheckOutcome(
        name="covenants_and_ceilings",
        ok=ok,
        summary=summary,
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={
            "es_parity": f"{es_matches}/{EXPECTED_COVENANT_COUNT}",
            "package_data_parity": f"{len(pkg_files) - len(parity_missing) - len(parity_mismatch)}/{len(pkg_files)}",
            "vault": vault_info,
            "slot4": slot4_info,
            "predicates": pred_sizes,
            "max_tree_bytes": max_tree,
            "max_tree_contract": max_tree_name,
            "max_box_bytes": max_box,
            "max_box_contract": max_box_name,
            "k8_wire_bytes": k8_wire,
            "verify_bundled_contracts_ok": cli_ok,
            "verify_bundled_contracts_error": cli_error,
            "errors": errors,
        },
    )


# ---------------------------------------------------------------------------
# 3. VM Proof Receipts Audit
# ---------------------------------------------------------------------------
def check_vm_proof_receipts(runner: GateRunner) -> CheckOutcome:
    t0 = time.perf_counter()
    from valun_core.valun_cli import _VM_SUITES, _verify_vm_ledger

    contracts_dir = runner.repo_root / "contracts"
    manifest = json.loads((contracts_dir / "COMPILED_MANIFEST.json").read_text(encoding="utf-8"))
    errors: list[str] = []

    vm_files = sorted(contracts_dir.glob("*_VM_PROOFS.json"))
    suite_files = {row[1] for row in _VM_SUITES if row[1].endswith("_VM_PROOFS.json")}
    disk_files = {p.name for p in vm_files}
    if suite_files != disk_files:
        errors.append(f"*_VM_PROOFS.json inventory drift: extra={sorted(disk_files - suite_files)} missing={sorted(suite_files - disk_files)}")

    top_level_total = 0
    top_level_passed = 0
    top_level_hostile = 0
    per_file: list[dict[str, Any]] = []
    for p in vm_files:
        data = json.loads(p.read_text(encoding="utf-8"))
        ct = int(data["cases_total"])
        cp = int(data["cases_passed"])
        adv = int(data.get("adversarial_rejections", 0))
        top_level_total += ct
        top_level_passed += cp
        top_level_hostile += adv
        if cp != ct:
            errors.append(f"{p.name}: cases_passed={cp} != cases_total={ct}")
        per_file.append({"file": p.name, "top_passed": cp, "top_total": ct, "top_hostile": adv})

    ledger_details: dict[str, Any] = {}
    try:
        ledger = _verify_vm_ledger(manifest["contracts"])
        ledger_details = {
            "total_ergo6_vm_proofs_passed": ledger["total_ergo6_vm_proofs_passed"],
            "total_adversarial_rejections": ledger["total_adversarial_rejections"],
            "base_rejections": ledger["base_rejections"],
            "rejection_breakdown": ledger["rejection_breakdown"],
            "v20_credit_bureau": ledger["v20_credit_bureau_vm_proofs_passed"],
        }
    except Exception as exc:
        errors.append(f"_verify_vm_ledger failed: {type(exc).__name__}: {exc}")

    ok = len(errors) == 0
    total_str = ledger_details.get("total_ergo6_vm_proofs_passed", "ERR")
    hostile_n = ledger_details.get("total_adversarial_rejections", -1)
    base_n = ledger_details.get("base_rejections", -1)
    rb = ledger_details.get("rejection_breakdown", {})
    summary = (
        f"{total_str} canonical ledger (16 suites: 14 base + 15 *_VM_PROOFS.json; "
        f"{hostile_n} hostile [{rb.get('script_false', 0)} script-false, {rb.get('gated_sig', 0)} gated-sig, {rb.get('parse_error', 0)} parse-error] + "
        f"{base_n} base) | top-level-only 15 files: {top_level_passed}/{top_level_total}"
    )
    return CheckOutcome(
        name="vm_proof_receipts",
        ok=ok,
        summary=summary,
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={
            "vm_proof_files_count": len(vm_files),
            "top_level_passed": top_level_passed,
            "top_level_total": top_level_total,
            "top_level_hostile": top_level_hostile,
            "ledger": ledger_details,
            "per_file": per_file,
            "errors": errors,
        },
    )


# ---------------------------------------------------------------------------
# 4. Mainnet Fail-Closed & Full Pytest Suite (-rs)
# ---------------------------------------------------------------------------
def _verify_mainnet_fail_closed() -> tuple[bool, list[str]]:
    from valun_core import taproot_adaptor as ta

    errs: list[str] = []
    for allowed in ("offline", "regtest", "signet"):
        try:
            ta.assert_btc_network_allowed(allowed)
        except Exception as exc:
            errs.append(f"allowed network {allowed!r} rejected: {exc}")

    for blocked in ("mainnet", "bitcoin", "MAINNET", "testnet", "", None, 1):
        try:
            ta.assert_btc_network_allowed(blocked)  # type: ignore[arg-type]
            errs.append(f"blocked network {blocked!r} was NOT rejected")
        except ta.MainnetActivationBlockedError:
            pass
        except Exception as exc:
            errs.append(f"blocked network {blocked!r} raised {type(exc).__name__} instead of MainnetActivationBlockedError")

    blank = ta.ReadinessAttestation(True, True, True, True, True, True, hashlib.sha256(b"gate-probe").digest(), b"")
    try:
        ta.assert_btc_network_allowed("mainnet", blank)
        errs.append("unsigned ReadinessAttestation accepted for mainnet")
    except ta.MainnetActivationBlockedError:
        pass
    return len(errs) == 0, errs


def _parse_pytest_output(output: str) -> dict[str, Any]:
    counts: dict[str, int] = {}
    summary_re = re.compile(
        r"^(?:=+\s*)?((?:\d+\s+(?:passed|failed|skipped|errors?|xfailed|xpassed|deselected|warnings?),?\s*)+)"
        r"in\s+[\d.]+s(?:\s*\([^)]+\))?(?:\s*=+)?$"
    )
    matched_line = ""
    for line in output.splitlines():
        m = summary_re.match(line.strip())
        if m:
            matched_line = m.group(1)
    if matched_line:
        for num, label in re.findall(r"(\d+)\s+(passed|failed|skipped|errors?|xfailed|xpassed|warnings?)", matched_line):
            key = "error" if label.startswith("error") else ("warning" if label.startswith("warning") else label)
            counts[key] = int(num)
    skip_lines = [ln.strip() for ln in output.splitlines() if ln.strip().startswith("SKIPPED ")]
    fail_lines = [ln.strip() for ln in output.splitlines() if ln.strip().startswith("FAILED ")]
    return {"counts": counts, "skip_reasons": skip_lines, "failures": fail_lines, "summary_line": matched_line.strip()}


def check_mainnet_gate_only() -> CheckOutcome:
    t0 = time.perf_counter()
    ok, errs = _verify_mainnet_fail_closed()
    return CheckOutcome(
        name="mainnet_fail_closed",
        ok=ok,
        summary="MainnetActivationBlockedError fail-closed verified (7 blocked inputs + unsigned attestation)" if ok else f"FAIL: {errs}",
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={"errors": errs},
    )


def check_pytest_full(
    runner: GateRunner,
    *,
    crypto_python: Path | None,
    extra_args: list[str],
) -> CheckOutcome:
    t0 = time.perf_counter()
    gate_ok, gate_errs = _verify_mainnet_fail_closed()
    errors: list[str] = list(gate_errs)

    cmd = [sys.executable, "-m", "pytest", "-rs", "-q", *extra_args]
    runner.log(f"  -> running: {' '.join(cmd)}")
    rc, out, err, dur = runner.run_cmd(cmd, timeout_s=2400)
    combined = out + ("\n" + err if err else "")
    parsed = _parse_pytest_output(combined)
    counts = parsed["counts"]
    passed = counts.get("passed", 0)
    failed = counts.get("failed", 0) + counts.get("error", 0)
    skipped = counts.get("skipped", 0)
    skip_reasons = parsed["skip_reasons"]

    if rc != 0 or failed > 0 or passed == 0:
        errors.append(f"pytest exited {rc} (passed={passed}, failed={failed})")

    for ln in skip_reasons:
        low = ln.lower()
        for pat, label in FORBIDDEN_SKIP_PATTERNS:
            if pat.lower() in low:
                errors.append(f"forbidden skip in {label}: {ln}")

    # If skips are purely due to missing `cryptography`, run those exact files in crypto_python.
    crypto_run: dict[str, Any] | None = None
    crypto_skip_files: list[str] = []
    for ln in skip_reasons:
        if "cryptography" in ln.lower():
            fm = re.search(r"SKIPPED\s+\[\d+\]\s+([^\s:]+\.py)", ln)
            if fm:
                frel = fm.group(1).replace("\\", "/")
                if frel not in crypto_skip_files:
                    crypto_skip_files.append(frel)

    if crypto_skip_files and crypto_python is not None and crypto_python.resolve() != Path(sys.executable).resolve():
        ccmd = [str(crypto_python), "-m", "pytest", "-rs", "-q", *crypto_skip_files]
        runner.log(f"  -> running cryptography-backed subset: {' '.join(ccmd)}")
        crc, cout, cerr, cdur = runner.run_cmd(ccmd, timeout_s=300)
        cparsed = _parse_pytest_output(cout + ("\n" + cerr if cerr else ""))
        c_passed = cparsed["counts"].get("passed", 0)
        c_failed = cparsed["counts"].get("failed", 0) + cparsed["counts"].get("error", 0)
        c_skipped = cparsed["counts"].get("skipped", 0)
        crypto_run = {
            "python": str(crypto_python),
            "files": crypto_skip_files,
            "exit_code": crc,
            "passed": c_passed,
            "failed": c_failed,
            "skipped": c_skipped,
            "elapsed_s": round(cdur, 3),
            "skip_reasons": cparsed["skip_reasons"],
            "failures": cparsed["failures"],
        }
        if crc != 0 or c_failed > 0 or c_skipped > 0 or c_passed == 0:
            errors.append(f"cryptography-venv pytest failed or skipped (rc={crc}, passed={c_passed}, failed={c_failed}, skipped={c_skipped})")

    ok = gate_ok and len(errors) == 0
    extra_txt = ""
    if crypto_run is not None:
        extra_txt = f" | crypto-venv subset: {crypto_run['passed']} passed, {crypto_run['failed']} failed, {crypto_run['skipped']} skipped"
    summary = f"primary: {passed} passed, {failed} failed, {skipped} skipped ({dur:.1f}s){extra_txt} | MainnetActivationBlockedError=OK"
    if not gate_ok:
        summary = summary.replace("MainnetActivationBlockedError=OK", "MainnetActivationBlockedError=FAIL")
    return CheckOutcome(
        name="pytest_full",
        ok=ok,
        summary=summary,
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={
            "primary_python": sys.executable,
            "exit_code": rc,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "skip_reasons": skip_reasons,
            "failures": parsed["failures"],
            "crypto_venv_run": crypto_run,
            "mainnet_fail_closed": gate_ok,
            "errors": errors,
        },
    )


# ---------------------------------------------------------------------------
# 5a. Z3 Formal Verification (T1-T9)
# ---------------------------------------------------------------------------
def check_z3(
    runner: GateRunner,
    *,
    z3_python: Path | None,
    ergo_jar: Path | None,
    with_vm: bool,
) -> CheckOutcome:
    t0 = time.perf_counter()
    if z3_python is None:
        return CheckOutcome(
            name="z3_formal",
            ok=False,
            summary="z3-solver Python interpreter not found (pass --z3-python or set VALUN_Z3_PYTHON)",
            elapsed_s=round(time.perf_counter() - t0, 3),
        )
    if with_vm and ergo_jar is None:
        return CheckOutcome(
            name="z3_formal",
            ok=False,
            summary="ergo-6.0.8.jar not found for Z3 --vm replay (pass --ergo-jar or set ERGO_JAR)",
            elapsed_s=round(time.perf_counter() - t0, 3),
        )

    tdir = runner.make_temp_dir("valun-gate-z3-")
    out_json = tdir / "z3_report.json"
    env = dict(os.environ)
    if ergo_jar is not None:
        env["ERGO_JAR"] = str(ergo_jar)

    cmd = [str(z3_python), "formal/z3/verify_all_invariants.py", "--json", str(out_json)]
    if with_vm:
        cmd.append("--vm")
    runner.log(f"  -> running: {' '.join(cmd)}")
    rc, out, err, _ = runner.run_cmd(cmd, env=env, timeout_s=600)
    errors: list[str] = []
    if rc != 0 or not out_json.is_file():
        errors.append(f"verify_all_invariants.py exited {rc}")
        return CheckOutcome(
            name="z3_formal",
            ok=False,
            summary=f"FAIL (exit {rc})",
            elapsed_s=round(time.perf_counter() - t0, 3),
            details={"errors": errors, "stderr_tail": err[-1500:], "stdout_tail": out[-1500:]},
        )

    report = json.loads(out_json.read_text(encoding="utf-8"))
    totals = report["totals"]
    summaries = {s["theorem_id"]: s for s in report["summaries"]}

    if totals["theorems_unsat"] != 9 or totals["theorems_sat"] != 0:
        errors.append(f"expected 9/9 UNSAT, got {totals['theorems_unsat']} UNSAT / {totals['theorems_sat']} SAT")
    if totals["checks_unknown"] != 0:
        errors.append(f"unexpected UNKNOWN checks: {totals['checks_unknown']}")
    for tid, s in summaries.items():
        if s["zero_day_sat_ids"]:
            errors.append(f"{tid} zero-day SAT: {s['zero_day_sat_ids']}")
        if s["secondary_finding_sat_ids"]:
            errors.append(f"{tid} secondary finding SAT: {s['secondary_finding_sat_ids']}")
        if tid in ("T5", "T6", "T7", "T8", "T9") and s["sat"] != 0:
            errors.append(f"{tid} unexpected SAT count: {s['sat']}")

    vm_info = report.get("vm_validation")
    vm_summary_txt = "vm=skipped(--quick)"
    if with_vm:
        if not isinstance(vm_info, dict):
            errors.append("missing vm_validation payload")
        else:
            if vm_info["modeling_artifacts"] != 0:
                errors.append(f"Z3 --vm modeling artifacts: {vm_info['modeling_artifacts']}")
            if vm_info["missing_vm_targets"]:
                errors.append(f"Z3 --vm missing targets: {vm_info['missing_vm_targets']}")
            if vm_info["confirmed_count"] != vm_info["total_vectors_executed"]:
                errors.append(f"Z3 --vm confirmed {vm_info['confirmed_count']} != {vm_info['total_vectors_executed']}")
            cbc = vm_info["counts_by_class"]
            if cbc["confirmed_0day_vectors"] != 0 or cbc["confirmed_secondary_l1_findings"] != 0:
                errors.append(f"Z3 --vm unexpected 0-day/secondary: {cbc}")
            vm_summary_txt = f"vm={vm_info['confirmed_count']}/{vm_info['total_vectors_executed']} (0 artifacts)"

    # Verify Theorem 8 synthetic_p1_axioms == 0 directly
    t8_rc, t8_out, t8_err, _ = runner.run_cmd(
        [str(z3_python), "formal/z3/theorem8_credit_revocation.py"],
        timeout_s=120,
    )
    synthetic_p1_axioms: Any = None
    t8_vacuity: Any = None
    if t8_rc != 0:
        errors.append(f"theorem8_credit_revocation.py exited {t8_rc}: {t8_err[-300:]}")
    else:
        t8_data = json.loads(t8_out)
        synthetic_p1_axioms = t8_data.get("synthetic_p1_axioms")
        t8_vacuity = t8_data.get("vacuity_guards_all_sat")
        if synthetic_p1_axioms != 0:
            errors.append(f"T8 synthetic_p1_axioms={synthetic_p1_axioms} != 0")
        if t8_vacuity is not True:
            errors.append(f"T8 vacuity_guards_all_sat={t8_vacuity} != True")

    ok = len(errors) == 0
    summary = (
        f"z3 {report['z3_version']}: {totals['theorems_unsat']}/9 UNSAT | "
        f"{totals['checks_total']} checks ({totals['checks_unsat']} UNSAT, {totals['checks_sat']} classified SAT, {totals['checks_unknown']} UNKNOWN) | "
        f"{vm_summary_txt} | synthetic_p1_axioms={synthetic_p1_axioms}"
    )
    return CheckOutcome(
        name="z3_formal",
        ok=ok,
        summary=summary,
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={
            "z3_version": report["z3_version"],
            "totals": totals,
            "vm_validation": {k: v for k, v in vm_info.items() if k != "outcomes"} if isinstance(vm_info, dict) else None,
            "synthetic_p1_axioms": synthetic_p1_axioms,
            "t8_vacuity_guards_all_sat": t8_vacuity,
            "errors": errors,
        },
    )


# ---------------------------------------------------------------------------
# 5b. Symbolic Verification (ProVerif 2.05 + Tamarin 1.12.0 in WSL Ubuntu)
# ---------------------------------------------------------------------------
def check_symbolic(runner: GateRunner) -> CheckOutcome:
    t0 = time.perf_counter()
    src_dir = runner.repo_root / "formal" / "symbolic"
    tdir = runner.make_temp_dir("valun-gate-sym-")
    for fname in ("run_symbolic_proofs.py", "v100_protocols.pv", "v100_protocols.spthy", "fafrost.pv", "fafrost.spthy"):
        shutil.copy2(src_dir / fname, tdir / fname)

    cmd = [sys.executable, str(tdir / "run_symbolic_proofs.py"), "--audit-sources"]
    runner.log(f"  -> running ProVerif 2.05 + Tamarin 1.12.0 (--audit-sources) in isolated copy {tdir}")
    rc, out, err, _ = runner.run_cmd(cmd, cwd=tdir, timeout_s=600)
    bench_path = tdir / "benchmarks.json"
    if rc != 0 or not bench_path.is_file():
        return CheckOutcome(
            name="symbolic_formal",
            ok=False,
            summary=f"FAIL (exit {rc})",
            elapsed_s=round(time.perf_counter() - t0, 3),
            details={"stdout_tail": out[-1500:], "stderr_tail": err[-1500:]},
        )

    bench = json.loads(bench_path.read_text(encoding="utf-8"))
    errors = list(bench.get("errors") or [])
    total = int(bench.get("total", 0))
    timeouts = int(bench.get("timeouts", 0))
    open_chains = int(bench["tamarin"].get("open_chain_warnings", 0)) + int(bench["tamarin_fafrost"].get("open_chain_warnings", 0))
    for section in ("tamarin", "tamarin_fafrost"):
        sa = bench[section].get("source_audit", {}).get("groups", {})
        for gname, gmeta in sa.items():
            if gmeta.get("open_chains") != 0:
                errors.append(f"{section}.{gname} open_chains={gmeta.get('open_chains')}")
    if bench.get("status") != "PASS":
        errors.append(f"symbolic status={bench.get('status')}")
    if total < 128:
        errors.append(f"symbolic total={total} < 128")
    if timeouts != 0:
        errors.append(f"symbolic timeouts={timeouts}")
    if open_chains != 0:
        errors.append(f"symbolic open_chain_warnings={open_chains}")

    pv_n = bench["proverif"]["total"]
    pv_ff = bench["proverif_fafrost"]["total"]
    tam_n = bench["tamarin"]["total"]
    tam_ff = bench["tamarin_fafrost"]["total"]
    ok = len(errors) == 0
    summary = (
        f"{total}/{total} PASS (ProVerif 2.05: {pv_n}+{pv_ff} | "
        f"Tamarin 1.12.0: {tam_n}+{tam_ff} | open_chains=0 | timeouts={timeouts})"
    )
    return CheckOutcome(
        name="symbolic_formal",
        ok=ok,
        summary=summary,
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={
            "total": total,
            "proverif_v100": pv_n,
            "proverif_fafrost": pv_ff,
            "tamarin_v100": tam_n,
            "tamarin_fafrost": tam_ff,
            "open_chains": open_chains,
            "timeouts": timeouts,
            "errors": errors,
        },
    )


# ---------------------------------------------------------------------------
# 6. Node + Enclave Reproducibility & Signed Manifest
# ---------------------------------------------------------------------------
def _parse_node_test_output(output: str) -> dict[str, int]:
    res: dict[str, int] = {}
    for key in ("tests", "pass", "fail", "skipped"):
        m = re.search(rf"\b{key}\s+(\d+)\b", output)
        if m:
            res[key] = int(m.group(1))
    return res


def check_node_and_enclave(runner: GateRunner) -> CheckOutcome:
    t0 = time.perf_counter()
    errors: list[str] = []
    node_bin = shutil.which("node")
    if not node_bin:
        return CheckOutcome(
            name="node_and_enclave",
            ok=False,
            summary="node binary not found on PATH",
            elapsed_s=round(time.perf_counter() - t0, 3),
        )

    # 6a. nipopow_verifier.mjs --selftest
    rc_st, out_st, err_st, _ = runner.run_cmd([node_bin, "enclave/nipopow_verifier.mjs", "--selftest"], timeout_s=120)
    selftest_info: dict[str, Any] = {}
    if rc_st != 0:
        errors.append(f"nipopow --selftest exited {rc_st}: {err_st[-300:]}")
    else:
        selftest_info = json.loads(out_st.strip().splitlines()[-1])
        if selftest_info.get("ok") is not True:
            errors.append(f"nipopow --selftest ok={selftest_info.get('ok')}")

    # 6b. Node test suites
    suites_summary: dict[str, dict[str, int]] = {}
    total_pass = 0
    total_fail = 0
    total_skip = 0
    for rel in ("tests/test_nipopow_verifier.mjs", "tests/test_verify_attestation_browser.mjs"):
        rc_n, out_n, err_n, _ = runner.run_cmd([node_bin, rel], timeout_s=120)
        parsed = _parse_node_test_output(out_n + "\n" + err_n)
        suites_summary[rel] = parsed
        p = parsed.get("pass", 0)
        f = parsed.get("fail", 0)
        s = parsed.get("skipped", 0)
        total_pass += p
        total_fail += f
        total_skip += s
        if rc_n != 0 or f != 0 or s != 0 or p == 0:
            errors.append(f"{rel}: rc={rc_n}, pass={p}, fail={f}, skipped={s}")

    # 6c. enclave/verify_reproducible.py --static-only
    rc_rep, out_rep, err_rep, _ = runner.run_cmd(
        [sys.executable, "enclave/verify_reproducible.py", "--static-only", "--json"],
        timeout_s=60,
    )
    rep_status = "FAIL"
    if rc_rep != 0:
        errors.append(f"verify_reproducible.py exited {rc_rep}: {err_rep[-300:]}")
    else:
        rep_json = json.loads(out_rep)
        rep_status = str(rep_json.get("status", "FAIL"))
        if rep_status != "PASS":
            errors.append(f"verify_reproducible status={rep_status}")

    # 6d. RELEASE_MEASUREMENTS.json with verify_source_tree=True
    from valun_core import three_vendor_dkg as dkg

    manifest_path = runner.repo_root / "enclave" / "RELEASE_MEASUREMENTS.json"
    manifest_info: dict[str, Any] = {}
    try:
        release = dkg.authenticate_manifest(
            manifest_path.read_bytes(),
            verify_source_tree=True,
            repo_root=runner.repo_root,
        )
        manifest_info = {
            "ok": True,
            "profile": release["profile"],
            "commit": release["commit"],
            "source_sha256": release["source_sha256"],
            "release_public": dkg.RELEASE_PUBLIC,
        }
    except Exception as exc:
        manifest_info = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        errors.append(f"RELEASE_MEASUREMENTS verify_source_tree=True failed: {manifest_info['error']}")

    ok = len(errors) == 0
    neg_cnt = selftest_info.get("negative_tests_rejected", "?")
    summary = (
        f"Node {total_pass}/{total_pass + total_fail} (0 fail, {total_skip} skip) + "
        f"selftest ok={selftest_info.get('ok')} ({neg_cnt} negatives) | "
        f"verify_reproducible={rep_status} | manifest_source_tree={'OK' if manifest_info.get('ok') else 'FAIL'}"
    )
    return CheckOutcome(
        name="node_and_enclave",
        ok=ok,
        summary=summary,
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={
            "selftest": selftest_info,
            "node_suites": suites_summary,
            "verify_reproducible": rep_status,
            "manifest": manifest_info,
            "errors": errors,
        },
    )


# ---------------------------------------------------------------------------
# 7. Isolated Live Demos (python -I on unmodified ergo-6.0.8.jar)
# ---------------------------------------------------------------------------
def check_isolated_demos(runner: GateRunner, *, ergo_jar: Path | None) -> CheckOutcome:
    t0 = time.perf_counter()
    if ergo_jar is None:
        return CheckOutcome(
            name="isolated_demos",
            ok=False,
            summary="ergo-6.0.8.jar not found (pass --ergo-jar or set ERGO_JAR)",
            elapsed_s=round(time.perf_counter() - t0, 3),
        )

    demos = (
        "examples/ap2_x402_mpp_surety_demo.py",
        "examples/ark_bitvm2_surety_demo.py",
    )
    results: dict[str, Any] = {}
    errors: list[str] = []
    for rel in demos:
        cmd = [sys.executable, "-I", rel, "--ergo-jar", str(ergo_jar)]
        runner.log(f"  -> running: {' '.join(cmd)}")
        rc, out, err, dur = runner.run_cmd(cmd, timeout_s=240)
        last_line = out.strip().splitlines()[-1] if out.strip() else ""
        results[rel] = {"exit_code": rc, "elapsed_s": round(dur, 2), "summary_line": last_line}
        if rc != 0:
            errors.append(f"{rel} exited {rc}: {err[-400:] or out[-400:]}")

    ok = len(errors) == 0
    summary = " | ".join(f"{Path(k).name}: EXIT {v['exit_code']} ({v['elapsed_s']}s)" for k, v in results.items())
    return CheckOutcome(
        name="isolated_demos",
        ok=ok,
        summary=summary,
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={"ergo_jar": str(ergo_jar), "demos": results, "errors": errors},
    )


# ---------------------------------------------------------------------------
# 8. Process Hygiene Check
# ---------------------------------------------------------------------------
def check_process_hygiene(before: dict[str, Any]) -> CheckOutcome:
    t0 = time.perf_counter()
    after = _snapshot_processes()
    pre_java_pids = {row["pid"] for row in before["win_java"]}
    ergo_java = [row for row in after["win_java"] if _is_ergo_java(row)]
    new_java = [row for row in after["win_java"] if row["pid"] not in pre_java_pids]
    win_btc = after["win_bitcoind"]
    wsl_matches = after["wsl_matches"]
    pre_service_java = [row for row in after["win_java"] if row["pid"] in pre_java_pids and not _is_ergo_java(row)]

    errors: list[str] = []
    if ergo_java:
        errors.append(f"lingering Ergo JVM processes: {ergo_java}")
    if new_java:
        errors.append(f"newly spawned lingering java.exe processes: {new_java}")
    if win_btc:
        errors.append(f"lingering Windows bitcoind.exe processes: {win_btc}")
    if wsl_matches:
        errors.append(f"lingering WSL bitcoind/ergo processes: {wsl_matches}")

    ok = len(errors) == 0
    note = f" ({len(pre_service_java)} pre-existing non-Ergo service java.exe untouched)" if pre_service_java else ""
    summary = f"0 lingering bitcoind, 0 Ergo JVMs, 0 gate-spawned java.exe{note}" if ok else f"FAIL: {errors}"
    return CheckOutcome(
        name="process_hygiene",
        ok=ok,
        summary=summary,
        elapsed_s=round(time.perf_counter() - t0, 3),
        details={
            "ergo_java": ergo_java,
            "new_java": new_java,
            "win_bitcoind": win_btc,
            "wsl_matches": wsl_matches,
            "pre_existing_non_ergo_java": pre_service_java,
            "errors": errors,
        },
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Unified pure-stdlib Valun Core v1.1 release gate")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--quick", action="store_true", help="Run fast offline invariant checks (default)")
    mode.add_argument("--full", action="store_true", help="Run full verification matrix (pytest, Z3 --vm, ProVerif+Tamarin, demos)")
    parser.add_argument("--json", dest="json_path", type=Path, default=None, help="Write machine-readable JSON summary to file")
    parser.add_argument("--json-stdout", action="store_true", help="Emit JSON summary only to stdout")
    parser.add_argument("--z3-python", type=Path, default=None, help="Python executable with z3-solver installed")
    parser.add_argument("--crypto-python", type=Path, default=None, help="Python executable with cryptography+pytest installed")
    parser.add_argument("--no-crypto-venv", action="store_true", help="Do not run supplementary cryptography-venv pytest pass")
    parser.add_argument("--ergo-jar", type=Path, default=None, help="Path to unmodified ergo-6.0.8.jar")
    parser.add_argument("--pytest-arg", action="append", default=[], help="Extra argument forwarded to pytest (repeatable)")
    args = parser.parse_args(argv)

    full = bool(args.full)
    runner = GateRunner(REPO_ROOT, quiet=args.json_stdout)
    before_procs = _snapshot_processes()
    z3_python = _resolve_python_with("z3", args.z3_python, "VALUN_Z3_PYTHON", DEFAULT_Z3_PYTHONS)
    crypto_python = (
        None
        if args.no_crypto_venv
        else _resolve_python_with("cryptography", args.crypto_python, "VALUN_CRYPTO_PYTHON", DEFAULT_CRYPTO_PYTHONS)
    )
    ergo_jar = _resolve_ergo_jar(args.ergo_jar)

    outcomes: list[CheckOutcome] = []
    t_start = time.perf_counter()
    try:
        runner.log("=" * 88)
        runner.log(f"VALUN CORE v1.1 UNIFIED GATE (mode={'FULL' if full else 'QUICK'}, root={REPO_ROOT})")
        runner.log("=" * 88)

        def record(outcome: CheckOutcome) -> None:
            outcomes.append(outcome)
            tag = "PASS" if outcome.ok else "FAIL"
            runner.log(f"[{tag}] {outcome.name:<24} ({outcome.elapsed_s:6.2f}s) {outcome.summary}")
            if outcome.name == "pytest_full":
                for ln in outcome.details.get("skip_reasons", []):
                    runner.log(f"       {ln}")

        record(check_ast_zero_deps(runner))
        record(check_covenants_and_ceilings(runner))
        record(check_vm_proof_receipts(runner))
        if full:
            record(check_pytest_full(runner, crypto_python=crypto_python, extra_args=args.pytest_arg))
        else:
            record(check_mainnet_gate_only())
        record(check_z3(runner, z3_python=z3_python, ergo_jar=ergo_jar, with_vm=full))
        if full:
            record(check_symbolic(runner))
        record(check_node_and_enclave(runner))
        if full:
            record(check_isolated_demos(runner, ergo_jar=ergo_jar))
    finally:
        runner.cleanup()

    hygiene = check_process_hygiene(before_procs)
    outcomes.append(hygiene)
    runner.log(f"[{'PASS' if hygiene.ok else 'FAIL'}] {hygiene.name:<24} ({hygiene.elapsed_s:6.2f}s) {hygiene.summary}")

    total_s = round(time.perf_counter() - t_start, 3)
    all_ok = all(o.ok for o in outcomes)
    passed_cnt = sum(1 for o in outcomes if o.ok)
    payload = {
        "schema": "valun-gate/1",
        "mode": "full" if full else "quick",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "repo_root": str(REPO_ROOT),
        "python": sys.executable,
        "z3_python": str(z3_python) if z3_python else None,
        "crypto_python": str(crypto_python) if crypto_python else None,
        "ergo_jar": str(ergo_jar) if ergo_jar else None,
        "ok": all_ok,
        "checks_passed": passed_cnt,
        "checks_total": len(outcomes),
        "elapsed_s": total_s,
        "checks": [asdict(o) for o in outcomes],
    }

    if args.json_path is not None:
        args.json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if args.json_stdout:
        print(json.dumps(payload, indent=2))
    else:
        runner.log("-" * 88)
        runner.log(f"OVERALL: {'PASS' if all_ok else 'FAIL'} ({passed_cnt}/{len(outcomes)} checks passed in {total_s:.2f}s)")
        runner.log("=" * 88)

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
