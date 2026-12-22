#!/usr/bin/env python3
"""Release gate for the full Valun Core pytest suite."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import xml.etree.ElementTree as ET

MIN_FULL_PYTEST_PASSED = 850
OWNER_COCKPIT_TEST = "tests/test_owner_cockpit.mjs"
_RESTRICTED_FLAGS = {"-k", "-m", "--lf", "--ff", "--sw", "--failed-first", "--stepwise"}
_JUNIT_FLAGS = ("--junitxml", "--junit-xml")
_PREFIX_FLAGS = ("--junitprefix", "--junit-prefix")


@dataclass
class GateResult:
    ok: bool
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


def _decode(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data


def _close_quietly(stream: Any) -> None:
    if stream is None:
        return

    def _close() -> None:
        try:
            stream.close()
        except Exception:
            pass

    thread = threading.Thread(target=_close, daemon=True)
    thread.start()
    thread.join(timeout=0.2)


class GateRunner:
    def __init__(self, repo_root: Path, quiet: bool = False) -> None:
        self.repo_root = Path(repo_root)
        self.quiet = quiet

    @staticmethod
    def _kill_tree(proc: subprocess.Popen[Any]) -> None:
        if proc.poll() is not None:
            return
        if os.name == "nt":
            try:
                killed = subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    timeout=5,
                    capture_output=True,
                )
                if killed.returncode != 0:
                    proc.kill()
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
        else:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def run_cmd(self, cmd: list[str], timeout_s: float = 600) -> tuple[int, str, str, float]:
        t0 = time.monotonic()
        proc = subprocess.Popen(
            cmd,
            cwd=str(self.repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            out, err = proc.communicate(timeout=timeout_s)
            return proc.returncode or 0, out or "", err or "", time.monotonic() - t0
        except subprocess.TimeoutExpired as exc:
            self._kill_tree(proc)
            try:
                out, err = proc.communicate(timeout=1)
            except subprocess.TimeoutExpired as exc2:
                out, err = exc2.output, exc2.stderr
            _close_quietly(proc.stdout)
            _close_quietly(proc.stderr)
            err_text = _decode(err)
            if "TIMEOUT" not in err_text:
                err_text = (err_text + "\nTIMEOUT").strip()
            return 124, _decode(out if out is not None else exc.output), err_text, time.monotonic() - t0


def _tokens(args: list[str] | None) -> list[str]:
    return list(args or [])


def _restricted(args: list[str]) -> bool:
    for tok in args:
        if tok in _RESTRICTED_FLAGS or tok.startswith("-k") or tok.startswith("--keyword"):
            return True
        if tok.endswith(".py") or "::" in tok or tok.startswith("tests/"):
            return True
    return False


def _flag_value(args: list[str], names: tuple[str, ...]) -> str | None:
    found = None
    for i, tok in enumerate(args):
        for name in names:
            if tok == name and i + 1 < len(args):
                found = args[i + 1]
            elif tok.startswith(name + "="):
                found = tok.split("=", 1)[1]
    return found


def _parse_summary(output: str) -> dict[str, int]:
    passed = failed = skipped = deselected = 0
    for line in reversed(output.splitlines()):
        if "passed" in line or "failed" in line or "skipped" in line or "deselected" in line:
            m_passed = re.search(r"(\d+)\s+passed", line)
            m_failed = re.search(r"(\d+)\s+failed", line)
            m_skipped = re.search(r"(\d+)\s+skipped", line)
            m_deselected = re.search(r"(\d+)\s+deselected", line)
            if m_passed or m_failed or m_skipped or m_deselected:
                passed = int(m_passed.group(1)) if m_passed else 0
                failed = int(m_failed.group(1)) if m_failed else 0
                skipped = int(m_skipped.group(1)) if m_skipped else 0
                deselected = int(m_deselected.group(1)) if m_deselected else 0
                break
    return {"passed": passed, "failed": failed, "skipped": skipped, "deselected": deselected}


def _verbose_passed(output: str) -> set[str]:
    found: set[str] = set()
    for line in output.splitlines():
        m = re.match(r"^(\S+::.+?)\s+PASSED\b", line)
        if m:
            found.add(m.group(1))
    return found


def _strip_prefix(classname: str, prefix: str) -> str:
    if prefix and classname.startswith(prefix + "."):
        return classname[len(prefix) + 1 :]
    if prefix and classname.startswith(prefix):
        return classname[len(prefix) :].lstrip(".")
    return classname


def _nodeid(classname: str, name: str, repo_root: Path) -> str:
    parts = classname.split(".") if classname else []
    search_roots = [repo_root, repo_root / "tests"]
    module_parts = parts[:]
    class_parts: list[str] = []
    found: Path | None = None
    while module_parts:
        candidate = Path(*module_parts).with_suffix(".py")
        for root in search_roots:
            if (root / candidate).is_file():
                found = candidate if root == repo_root else Path("tests") / candidate
                break
        if found is not None:
            break
        class_parts.insert(0, module_parts.pop())
    if found is None:
        # Fall back to pytest's dotted classname: tests.test_x.TestGrp -> tests/test_x.py::TestGrp
        if len(parts) >= 2 and parts[-1][:1].isupper():
            class_parts = [parts[-1]]
            module_parts = parts[:-1]
        else:
            module_parts = parts or ["test"]
        found = Path(*module_parts).with_suffix(".py")
        if not (repo_root / found).is_file() and (repo_root / "tests" / found.name).is_file():
            found = Path("tests") / found.name
    rel = found.as_posix()
    suffix = "::".join([*class_parts, name] if name else class_parts)
    return f"{rel}::{suffix}" if suffix else rel


def _junit_cases(path: Path, prefix: str, repo_root: Path) -> tuple[set[str], set[str], set[str]]:
    passed: set[str] = set()
    skipped: set[str] = set()
    modules: set[str] = set()
    if not path.is_file():
        return passed, skipped, modules
    root = ET.parse(path).getroot()
    for case in root.iter("testcase"):
        classname = _strip_prefix(case.attrib.get("classname", ""), prefix)
        name = case.attrib.get("name", "")
        skipped_el = case.find("skipped")
        nodeid = _nodeid(classname, name, repo_root)
        if not name:
            modules.add(nodeid)
            if skipped_el is not None:
                skipped.add(nodeid)
            continue
        if skipped_el is not None:
            skipped.add(nodeid)
        elif case.find("failure") is None and case.find("error") is None:
            passed.add(nodeid)
    return passed, skipped, modules


def _pytest_cmd(python: str, extra: list[str], junit_path: Path | None) -> list[str]:
    cmd = [python, "-m", "pytest", "-q", "-rs"]
    cmd.extend(extra)
    if junit_path is not None and _flag_value(extra, _JUNIT_FLAGS) is None:
        cmd.append(f"--junitxml={junit_path}")
    return cmd


def check_pytest_full(
    runner: GateRunner,
    crypto_python: Path | str | None,
    extra_args: list[str] | None = None,
    min_tests: int | None = None,
) -> GateResult:
    extra = _tokens(extra_args)
    required = MIN_FULL_PYTEST_PASSED if min_tests is None else int(min_tests)
    addopts = os.environ.get("PYTEST_ADDOPTS", "")
    addopts_tokens = addopts.split()
    if addopts and _restricted(addopts_tokens):
        return GateResult(False, "PYTEST_ADDOPTS restricts the full suite", {"errors": ["PYTEST_ADDOPTS"]})
    if _restricted(extra):
        return GateResult(False, "restricted pytest invocation", {"errors": ["restricted"]})

    prefix = _flag_value(extra, _PREFIX_FLAGS)
    if prefix is None:
        prefix = _flag_value(addopts_tokens, _PREFIX_FLAGS) or ""
    user_junit = _flag_value(extra, _JUNIT_FLAGS) or _flag_value(addopts_tokens, _JUNIT_FLAGS)

    tmp = Path(tempfile.mkdtemp(prefix="valun-gate-"))
    primary_xml = Path(user_junit) if user_junit else tmp / "primary.xml"
    if not primary_xml.is_absolute():
        primary_xml = runner.repo_root / primary_xml

    cmd = _pytest_cmd(sys.executable, extra, None if user_junit else primary_xml)
    rc, out, err, elapsed = runner.run_cmd(cmd)
    summary = _parse_summary(out + "\n" + err)
    details: dict[str, Any] = {
        "passed": summary["passed"],
        "deselected": summary["deselected"],
        "elapsed_s": elapsed,
        "errors": [],
    }
    if rc != 0:
        details["errors"].append(f"pytest exited {rc}")
    if summary["deselected"]:
        details["errors"].append("deselected tests")
    if summary["passed"] < required and crypto_python is None:
        details["errors"].append(f"passed {summary['passed']} below required minimum {required}")

    effective = summary["passed"]
    primary_passed = _verbose_passed(out)
    primary_junit_passed, primary_skipped, primary_modules = _junit_cases(primary_xml, prefix or "", runner.repo_root)

    if crypto_python is not None:
        supp_xml = tmp / "supp.xml"
        skipped_nodes = sorted(n for n in primary_skipped if "::" in n)
        skipped_modules = sorted(primary_modules | {n for n in primary_skipped if "::" not in n})
        targets = skipped_nodes or skipped_modules
        supp_extra = list(extra)
        # Drop caller junit path so the supplementary run writes its own report.
        cleaned: list[str] = []
        skip_next = False
        for tok in supp_extra:
            if skip_next:
                skip_next = False
                continue
            if tok in _JUNIT_FLAGS:
                skip_next = True
                continue
            if any(tok.startswith(name + "=") for name in _JUNIT_FLAGS):
                continue
            cleaned.append(tok)
        supp_cmd = [str(crypto_python), "-m", "pytest", "-q", "-rs", *cleaned, f"--junitxml={supp_xml}", *targets]
        src, sout, serr, _ = runner.run_cmd(supp_cmd)
        supp_summary = _parse_summary(sout + "\n" + serr)
        supp_passed_verbose = _verbose_passed(sout)
        supp_junit_passed, _, _ = _junit_cases(supp_xml, prefix or "", runner.repo_root)
        method = "summary"
        newly = 0
        overlap = 0
        if primary_junit_passed or supp_junit_passed or primary_xml.is_file() or supp_xml.is_file():
            method = "junitxml"
            newly = len(supp_junit_passed - primary_junit_passed)
            overlap = len(supp_junit_passed & primary_junit_passed)
            effective = len(primary_junit_passed | supp_junit_passed)
            if not primary_junit_passed and summary["passed"]:
                effective = summary["passed"] + newly
        elif primary_passed or supp_passed_verbose:
            method = "verbose_nodeid"
            newly = len(supp_passed_verbose - primary_passed)
            overlap = len(supp_passed_verbose & primary_passed)
            effective = len(primary_passed | supp_passed_verbose)
        else:
            newly = max(0, supp_summary["passed"] - summary["passed"])
            overlap = min(summary["passed"], supp_summary["passed"])
            effective = summary["passed"] + newly
        details["crypto_venv_run"] = {
            "passed": supp_summary["passed"],
            "newly_passed": newly,
            "deduplicated_overlap": overlap,
            "dedup_method": method,
            "targets": targets,
            "returncode": src,
        }
        details["effective_passed"] = effective
        if effective < required:
            details["errors"].append(f"passed {effective} below required minimum {required}")
    else:
        details["effective_passed"] = effective
        if effective < required and f"passed {effective} below required minimum {required}" not in details["errors"]:
            details["errors"].append(f"passed {effective} below required minimum {required}")

    ok = not details["errors"] and summary["deselected"] == 0
    return GateResult(ok, "full pytest passed" if ok else "full pytest failed", details)


def main(argv: list[str] | None = None) -> int:
    runner = GateRunner(Path(__file__).resolve().parents[1])
    result = check_pytest_full(runner, crypto_python=None, extra_args=list(argv or sys.argv[1:]))
    print(result.summary)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
