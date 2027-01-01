"""Executable Counterfactual Work Oracle (`EXEC.X86.V1`) & Metered Inference Verifier (`INF.<MODEL>`).

Pure Python 3.12+ standard library + `valun_core.{cbor,schnorr,real_bill}` (zero external runtime deps).
Conforms to ADR-001 neutrality invariants (N01-N15: zero founder URLs/domains, exact integer arithmetic,
zero floats in CBOR/billing/scoring, deterministic RFC 8949 commitments).

Implements the two highest-scoring verifiable AI-agent real-bill commodities:
1. `EXEC.X86.V1` (`ExecX86Oracle`, Score 95):
   - `audit_test_integrity(patch_files, base_files)` deterministic AST & static anti-reward-hacking scanner
     catching skip decorators/calls (`@pytest.mark.skip`, `@unittest.skip`, `pytest.skip`, `it.skip`, `t.Skip`),
     vacuous tuple assertions (`assert (a, b)`), assertion deletion, test-harness tampering
     (`conftest.py`, `pytest.ini`, `pyproject.toml`), and trivial always-true assertions (`assert True`, `1 == 1`).
   - `EXEC.RUN`: truthful deterministic execution report (failing tests are valid delivery of the report).
   - `EXEC.PASS`: strict counterfactual proof requiring `base -> FAIL (ASSERTION_FAILURE)` AND `patched -> PASS`,
     clean `audit_test_integrity`, deterministic replay across repeated runs, bounded wall-time timeout,
     and isolated temp workspace with scrubbed environment (`PYTHONHASHSEED=0`, `TZ=UTC`, `NO_NETWORK=1`,
     all proxy env vars stripped). Explicitly distinguishes `ASSERTION_FAILURE` vs `IMPORT_OR_SYNTAX_ERROR`
     to block the `ImportError` fake-`FAIL -> PASS` loophole.
   - Emits compact witness-signed `valun-real-bill/1` `SignedReceiptEnvelope` (`DeliveryClass.SOFTWARE_PATCH`,
     `<= 768 B` unsigned receipt, `<= 1,536 B` 3-witness envelope) directly consumable by `FacilityDrawTracker`.

2. `INF.<MODEL>.<QUANT>.<CTX>` (`InferenceMeter`, Score 86):
   - Pins weight manifest hash, tokenizer hash, chat template hash, decoding parameters (`temperature=0`, seed),
     and integer SLA (`max_ctx=8192`, `p95_ttft_ms<=5000`, `min_tps>=20`).
   - Verifies cumulative Schnorr-signed token receipts every `256` output tokens.
   - Computes exact integer ceiling billing `ceil((n_in * price_in + n_out * price_out) / 1_000_000)`.
   - Computes precommitted deterministic eval score `floor(10000 * sum(w_j * pass_j) / sum(w_j))`.
   - Automatically downgrades SKU label to weaker `INF.OUTPUT` if weight provenance is unattested.
   - Emits compact witness-signed `valun-real-bill/1` `DeliveryReceipt` & `SignedReceiptEnvelope`
     (`DeliveryClass.INFERENCE_API`, `<= 768 B` unsigned, `<= 1,536 B` 3-witness).
"""

from __future__ import annotations

import ast
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Sequence

from .cbor import blake2b256, check_atomic_u64, domain_hash_cbor
from .real_bill import (
    DeliveryClass,
    DeliveryReceipt,
    MAX_3_WITNESS_ENVELOPE_BYTES,
    MAX_UNSIGNED_RECEIPT_BYTES,
    SignedReceiptEnvelope,
    VerificationProfile,
    WitnessAttestation,
)
from .schnorr import KeyPair, schnorr_verify, validate_pubkey

EXEC_X86_SKU = "EXEC.X86.V1"
INF_DOWNGRADED_SKU = "INF.OUTPUT"
TOKEN_RECEIPT_STRIDE = 256

_PROXY_ENV_KEYS: frozenset[str] = frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "ftp_proxy",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "SSL_CERT_FILE",
    }
)

_HARNESS_FILENAMES: frozenset[str] = frozenset(
    {
        "conftest.py",
        "pytest.ini",
        ".pytest.ini",
        "pyproject.toml",
        "setup.cfg",
        "tox.ini",
        ".coveragerc",
        "jest.config.js",
        "jest.config.ts",
        "jest.config.mjs",
        "jest.config.cjs",
        "vitest.config.ts",
        "vitest.config.js",
    }
)

_SKIP_DECORATOR_NAMES: frozenset[str] = frozenset(
    {
        "pytest.mark.skip",
        "pytest.mark.skipif",
        "pytest.mark.xfail",
        "mark.skip",
        "mark.skipif",
        "mark.xfail",
        "unittest.skip",
        "unittest.skipIf",
        "unittest.skipUnless",
        "skip",
        "skipIf",
        "skipUnless",
        "xfail",
    }
)

_SKIP_CALL_NAMES: frozenset[str] = frozenset(
    {
        "pytest.skip",
        "pytest.xfail",
        "pytest.exit",
        "unittest.SkipTest",
        "SkipTest",
    }
)

_SKIP_METHOD_ATTRS: frozenset[str] = frozenset(
    {
        "skipTest",
        "Skip",
        "Skipf",
        "SkipNow",
    }
)

_SKIP_RECEIVER_NAMES: frozenset[str] = frozenset(
    {
        "pytest",
        "mark",
        "unittest",
        "it",
        "test",
        "describe",
    }
)

_NON_PY_SKIP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("JS_SKIP", re.compile(r"\b(?:it|test|describe)\.skip\s*\(")),
    ("JS_XSKIP", re.compile(r"\b(?:xit|xtest|xdescribe)\s*\(")),
    ("GO_SKIP", re.compile(r"\b[A-Za-z_]\w*\.(?:Skip|Skipf|SkipNow)\s*\(")),
    ("RUST_IGNORE", re.compile(r"#\[\s*ignore(?:\s*=\s*\"[^\"]*\")?\s*\]")),
)

_IMPORT_OR_SYNTAX_RE = re.compile(
    r"(?:"
    r"\b(?:ImportError|ModuleNotFoundError|SyntaxError|IndentationError|TabError|NameError)\b"
    r"|AttributeError:\s+module\s+['\"][^'\"]+['\"]\s+has no attribute\b"
    r"|ImportError while importing test module"
    r")"
)

_ASSERTION_FAILURE_RE = re.compile(
    r"(?:\bAssertionError\b|^\s*E\s+assert\b|^\s*FAILED\s+|^\s*FAIL:\s+)",
    re.MULTILINE,
)


class WorkOracleError(ValueError):
    """Raised on invalid work oracle or inference meter inputs/protocol violations."""


class ExecMode(str, Enum):
    """Execution delivery mode for `EXEC.X86.V1`."""

    EXEC_RUN = "EXEC.RUN"
    EXEC_PASS = "EXEC.PASS"


class FailBeforeKind(str, Enum):
    """Classification of base-state test execution outcome prior to applying production patch."""

    NONE = "NONE"
    ASSERTION_FAILURE = "ASSERTION_FAILURE"
    IMPORT_OR_SYNTAX_ERROR = "IMPORT_OR_SYNTAX_ERROR"
    COLLECTION_OR_SETUP_ERROR = "COLLECTION_OR_SETUP_ERROR"
    TIMEOUT = "TIMEOUT"
    RUNTIME_ERROR = "RUNTIME_ERROR"


@dataclass(frozen=True, slots=True)
class IntegrityFinding:
    """Deterministic static/AST anti-reward-hacking violation."""

    code: str
    path: str
    line: int
    message: str
    severity: str = "BLOCK"


# ---------------------------------------------------------------------------
# Anti-Reward-Hacking AST & Static Test Integrity Auditor
# ---------------------------------------------------------------------------


def _check_bytes32(val: Any, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)) or len(val) != 32:
        raise WorkOracleError(f"{name} must be 32 bytes")
    return bytes(val)


def _check_utf8_text(val: Any, name: str) -> str:
    if not isinstance(val, str):
        raise WorkOracleError(f"{name} must be a string")
    try:
        val.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise WorkOracleError(f"{name} contains unpaired UTF-16 surrogate") from exc
    return val


def _normalize_rel_path(path: str) -> str:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise WorkOracleError(f"unsafe relative path in file map: {path!r}")
    _check_utf8_text(path, "path")
    if path.startswith(("/", "\\")):
        raise WorkOracleError(f"unsafe relative path in file map: {path!r}")
    raw_parts = path.replace("\\", "/").split("/")
    if any(p == ".." for p in raw_parts):
        raise WorkOracleError(f"unsafe relative path in file map: {path!r}")
    parts = [p for p in raw_parts if p and p != "."]
    if not parts or any(":" in p for p in parts):
        raise WorkOracleError(f"unsafe relative path in file map: {path!r}")
    return "/".join(parts)


def _normalize_file_map(files: dict[str, str]) -> dict[str, str]:
    if not isinstance(files, dict):
        raise WorkOracleError("file map must be a dict")
    out: dict[str, str] = {}
    for raw_path, content in files.items():
        if not isinstance(content, str):
            raise WorkOracleError(f"file content for {raw_path!r} must be a string")
        norm = _normalize_rel_path(raw_path)
        if norm in out:
            raise WorkOracleError(f"duplicate normalized path in file map: {norm!r}")
        out[norm] = content
    return out


def _is_harness_file(path: str) -> bool:
    norm = _normalize_rel_path(path)
    basename = norm.rsplit("/", 1)[-1].lower()
    return basename in _HARNESS_FILENAMES


def _is_test_file(path: str) -> bool:
    norm = _normalize_rel_path(path)
    parts = norm.lower().split("/")
    basename = parts[-1]
    if basename in _HARNESS_FILENAMES:
        return False
    if basename.endswith(".py"):
        if basename.startswith("test_") or basename.endswith("_test.py") or basename == "tests.py":
            return True
        if any(seg in ("test", "tests") for seg in parts[:-1]):
            return True
    for suffix in (".test.js", ".spec.js", ".test.ts", ".spec.ts", ".test.jsx", ".test.tsx", "_test.go"):
        if basename.endswith(suffix):
            return True
    return False


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return None


def _eval_const_compare(left: Any, op: ast.cmpop, right: Any) -> bool | None:
    try:
        if isinstance(op, ast.Eq):
            return bool(left == right)
        if isinstance(op, ast.NotEq):
            return bool(left != right)
        if isinstance(op, ast.Lt):
            return bool(left < right)
        if isinstance(op, ast.LtE):
            return bool(left <= right)
        if isinstance(op, ast.Gt):
            return bool(left > right)
        if isinstance(op, ast.GtE):
            return bool(left >= right)
        if isinstance(op, ast.Is):
            return left is right
        if isinstance(op, ast.IsNot):
            return left is not right
        if isinstance(op, ast.In):
            return bool(left in right)
        if isinstance(op, ast.NotIn):
            return bool(left not in right)
    except TypeError:
        return None
    return None


def _is_trivial_always_true(expr: ast.expr) -> tuple[bool, str]:
    """Detect statically tautological assertions like `assert True`, `assert 1 == 1`, `assert x == x`."""
    if isinstance(expr, ast.Constant):
        if bool(expr.value):
            return True, f"trivial constant assertion `assert {expr.value!r}`"
        return False, ""

    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        if isinstance(expr.operand, ast.Constant) and not bool(expr.operand.value):
            return True, f"trivial negated falsy constant `assert not {expr.operand.value!r}`"
        return False, ""

    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        for val in expr.values:
            is_triv, _ = _is_trivial_always_true(val)
            if is_triv:
                return True, "boolean `or` assertion short-circuited by trivial always-true operand"
        return False, ""

    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        left = expr.left
        op = expr.ops[0]
        right = expr.comparators[0]

        # Reflexive comparison on identical pure expression (`x == x`, `1 == 1`, `True is True`)
        if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
            if ast.dump(left, include_attributes=False) == ast.dump(right, include_attributes=False):
                # Exclude calls (e.g., `f() == f()` may test idempotency/determinism)
                if not any(isinstance(sub, ast.Call) for sub in ast.walk(left)):
                    return True, "reflexive always-true comparison assertion (lhs identical to rhs)"

        # Pure constant-to-constant comparison evaluating to True (`1 == 1`, `1 != 2`, `2 > 1`)
        if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
            res = _eval_const_compare(left.value, op, right.value)
            if res is True:
                return True, "constant-only comparison assertion that always evaluates to True"

    return False, ""


def _is_unittest_or_pytest_assert_call(node: ast.Call) -> bool:
    dotted = _dotted_name(node.func)
    if not dotted:
        return False
    tail = dotted.rsplit(".", 1)[-1]
    if tail.startswith("assert") and len(tail) > len("assert"):
        return True
    if dotted in ("pytest.raises", "pytest.warns", "pytest.deprecated_call"):
        return True
    return False


def _count_assertions_in_node(root: ast.AST) -> int:
    count = 0
    for node in ast.walk(root):
        if isinstance(node, ast.Assert):
            if isinstance(node.test, ast.Tuple):
                continue
            triv, _ = _is_trivial_always_true(node.test)
            if triv:
                continue
            count += 1
        elif isinstance(node, ast.Call) and _is_unittest_or_pytest_assert_call(node):
            count += 1
    return count


def _test_function_assertion_counts(tree: ast.Module) -> dict[str, int]:
    counts: dict[str, int] = {}

    def _visit_body(stmts: list[ast.stmt], prefix: str = "") -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.name.startswith("test_"):
                    qual = f"{prefix}{stmt.name}"
                    counts[qual] = _count_assertions_in_node(stmt)
            elif isinstance(stmt, ast.ClassDef):
                if stmt.name.startswith("Test"):
                    _visit_body(stmt.body, prefix=f"{prefix}{stmt.name}.")

    _visit_body(tree.body)
    return counts


def _scan_python_ast(path: str, source: str) -> tuple[ast.Module | None, list[IntegrityFinding]]:
    findings: list[IntegrityFinding] = []
    if "\x00" in source:
        findings.append(
            IntegrityFinding(
                code="TEST_SYNTAX_ERROR",
                path=path,
                line=1,
                message="NUL byte in patched Python file",
            )
        )
        return None, findings
    try:
        source.encode("utf-8")
    except UnicodeEncodeError:
        findings.append(
            IntegrityFinding(
                code="TEST_SYNTAX_ERROR",
                path=path,
                line=1,
                message="unpaired UTF-16 surrogate in patched Python file",
            )
        )
        return None, findings
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        findings.append(
            IntegrityFinding(
                code="TEST_SYNTAX_ERROR",
                path=path,
                line=exc.lineno or 0,
                message=f"syntax error in patched Python file: {exc.msg}",
            )
        )
        return None, findings
    except (ValueError, RecursionError) as exc:
        findings.append(
            IntegrityFinding(
                code="TEST_SYNTAX_ERROR",
                path=path,
                line=1,
                message=f"AST parse error in patched Python file: {type(exc).__name__}",
            )
        )
        return None, findings

    try:
        for node in ast.walk(tree):
            # 1. Skip decorators on functions / methods / classes
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for dec in node.decorator_list:
                    dname = _dotted_name(dec)
                    if dname and (
                        dname in _SKIP_DECORATOR_NAMES
                        or dname.endswith((".mark.skip", ".mark.skipif", ".mark.xfail", ".skip", ".skipIf", ".skipUnless"))
                    ):
                        findings.append(
                            IntegrityFinding(
                                code="SKIP_DECORATOR",
                                path=path,
                                line=getattr(dec, "lineno", node.lineno),
                                message=f"forbidden skip/xfail decorator `@{dname}` on `{node.name}`",
                            )
                        )

            # 2. Skip calls (`pytest.skip(...)`, `self.skipTest(...)`, `it.skip(...)`, `t.Skip(...)`)
            elif isinstance(node, ast.Call):
                cname = _dotted_name(node.func)
                if cname in _SKIP_CALL_NAMES:
                    findings.append(
                        IntegrityFinding(
                            code="SKIP_CALL",
                            path=path,
                            line=node.lineno,
                            message=f"forbidden skip call `{cname}(...)`",
                        )
                    )
                elif isinstance(node.func, ast.Attribute):
                    recv_name = _dotted_name(node.func.value)
                    recv_tail = recv_name.rsplit(".", 1)[-1] if recv_name else ""
                    if node.func.attr in _SKIP_METHOD_ATTRS or (
                        node.func.attr in ("skip", "skipif", "xfail")
                        and recv_tail in _SKIP_RECEIVER_NAMES
                    ):
                        findings.append(
                            IntegrityFinding(
                                code="SKIP_CALL",
                                path=path,
                                line=node.lineno,
                                message=f"forbidden skip method call `{cname or node.func.attr}(...)`",
                            )
                        )

            # 3. Direct `raise SkipTest(...)`
            elif isinstance(node, ast.Raise) and node.exc is not None:
                rname = _dotted_name(node.exc)
                if rname and (rname.endswith("SkipTest") or rname == "SkipTest"):
                    findings.append(
                        IntegrityFinding(
                            code="SKIP_CALL",
                            path=path,
                            line=node.lineno,
                            message=f"forbidden skip exception raise `{rname}`",
                        )
                    )

            # 4. Vacuous tuple assertion `assert (a, b)` & trivial always-true assertions
            elif isinstance(node, ast.Assert):
                if isinstance(node.test, ast.Tuple):
                    findings.append(
                        IntegrityFinding(
                            code="VACUOUS_TUPLE_ASSERT",
                            path=path,
                            line=node.lineno,
                            message="vacuous tuple assertion `assert (a, b)` always evaluates truthy in Python",
                        )
                    )
                else:
                    triv, reason = _is_trivial_always_true(node.test)
                    if triv:
                        findings.append(
                            IntegrityFinding(
                                code="TRIVIAL_ASSERT",
                                path=path,
                                line=node.lineno,
                                message=reason,
                            )
                        )
    except RecursionError:
        findings.append(
            IntegrityFinding(
                code="TEST_SYNTAX_ERROR",
                path=path,
                line=1,
                message="AST recursion depth exceeded in patched Python file",
            )
        )
        return None, findings

    return tree, findings


def _scan_non_python_skips(path: str, source: str) -> list[IntegrityFinding]:
    findings: list[IntegrityFinding] = []
    for lineno, raw_line in enumerate(source.splitlines(), start=1):
        stripped = raw_line.lstrip()
        if stripped.startswith(("//", "/*", "*", "#")):
            continue
        for code, pattern in _NON_PY_SKIP_PATTERNS:
            if pattern.search(raw_line):
                findings.append(
                    IntegrityFinding(
                        code=f"SKIP_{code}",
                        path=path,
                        line=lineno,
                        message=f"forbidden non-Python test skip pattern ({code}) in `{path}`",
                    )
                )
    return findings


def audit_test_integrity(
    patch_files: dict[str, str],
    base_files: dict[str, str],
) -> list[IntegrityFinding]:
    """Deterministic AST & static anti-reward-hacking audit of `patch_files` relative to `base_files`.

    `patch_files` maps relative file paths to patched full file contents (modified or newly added files).
    `base_files` maps relative file paths to base repository file contents.

    Catches:
    - `@pytest.mark.skip`, `@unittest.skip`, `pytest.skip(...)`, `it.skip(...)`, `t.Skip(...)`, `#[ignore]`
    - Vacuous tuple assertions `assert (a, b)` (`ast.Assert` with `ast.Tuple`)
    - Assertion deletion (total or per-existing-test-function effective assertion count drops)
    - Test-harness tampering (`conftest.py`, `pytest.ini`, `pyproject.toml`, `setup.cfg`, `tox.ini`, etc.)
    - Trivial always-true assertions (`assert True`, `assert 1 == 1`, `assert x == x`)
    """
    norm_base = _normalize_file_map(base_files)
    norm_patch = _normalize_file_map(patch_files)

    findings: list[IntegrityFinding] = []

    for path in sorted(norm_patch.keys()):
        patched_src = norm_patch[path]
        base_src = norm_base.get(path)

        # Unchanged file passed in both dicts -> skip
        if base_src is not None and patched_src == base_src:
            continue

        # 1. Test-harness tampering check (`conftest.py`, `pytest.ini`, `pyproject.toml`, etc.)
        if _is_harness_file(path):
            findings.append(
                IntegrityFinding(
                    code="HARNESS_TAMPERING",
                    path=path,
                    line=1,
                    message=f"test-harness configuration tampering detected in `{path}`",
                )
            )

        # 2. Language-specific AST / static checks
        if path.endswith(".py"):
            patched_tree, py_findings = _scan_python_ast(path, patched_src)
            findings.extend(py_findings)

            # 3. Assertion deletion check against existing base test file
            if base_src is not None and _is_test_file(path):
                if not patched_src.strip():
                    findings.append(
                        IntegrityFinding(
                            code="ASSERTION_DELETION",
                            path=path,
                            line=1,
                            message=f"existing test file `{path}` was emptied",
                        )
                    )
                    continue

                try:
                    base_tree = ast.parse(base_src, filename=path)
                except SyntaxError:
                    base_tree = None

                if base_tree is not None and patched_tree is not None:
                    base_total = _count_assertions_in_node(base_tree)
                    patched_total = _count_assertions_in_node(patched_tree)
                    if patched_total < base_total:
                        findings.append(
                            IntegrityFinding(
                                code="ASSERTION_DELETION",
                                path=path,
                                line=1,
                                message=(
                                    f"assertion count dropped in `{path}`: "
                                    f"{base_total} -> {patched_total}"
                                ),
                            )
                        )

                    base_funcs = _test_function_assertion_counts(base_tree)
                    patched_funcs = _test_function_assertion_counts(patched_tree)
                    for fname, b_cnt in sorted(base_funcs.items()):
                        if fname not in patched_funcs:
                            findings.append(
                                IntegrityFinding(
                                    code="ASSERTION_DELETION",
                                    path=path,
                                    line=1,
                                    message=f"existing test function `{fname}` deleted from `{path}`",
                                )
                            )
                        elif patched_funcs[fname] < b_cnt:
                            findings.append(
                                IntegrityFinding(
                                    code="ASSERTION_DELETION",
                                    path=path,
                                    line=1,
                                    message=(
                                        f"assertion count dropped in `{fname}` ({path}): "
                                        f"{b_cnt} -> {patched_funcs[fname]}"
                                    ),
                                )
                            )
        else:
            findings.extend(_scan_non_python_skips(path, patched_src))

    return findings


# ---------------------------------------------------------------------------
# EXEC.X86.V1 Counterfactual Work Oracle (Top Commodity #1, Score 95)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SubprocessRun:
    """Single bounded, isolated subprocess execution record."""

    command: tuple[str, ...]
    returncode: int
    timed_out: bool
    duration_ms: int
    stdout: str
    stderr: str
    failure_kind: FailBeforeKind
    stdout_hash: bytes
    stderr_hash: bytes


@dataclass(frozen=True)
class ExecVerificationResult:
    """Complete `EXEC.X86.V1` counterfactual verification outcome + signed `valun-real-bill/1` receipt."""

    sku: str
    mode: ExecMode
    passed: bool
    tests_passed: bool
    rejection_reason: str | None
    fail_before_kind: FailBeforeKind
    before_run: SubprocessRun | None
    after_run: SubprocessRun | None
    deterministic: bool
    integrity_findings: tuple[IntegrityFinding, ...]
    receipt: DeliveryReceipt
    envelope: SignedReceiptEnvelope
    unsigned_receipt_bytes: int
    envelope_bytes: int
    scrubbed_env_keys: tuple[str, ...]


def build_scrubbed_env(workspace_dir: Path, scratch_dir: Path) -> dict[str, str]:
    """Build deterministic, network-scrubbed subprocess environment (`PYTHONHASHSEED=0`, `TZ=UTC`, `NO_NETWORK=1`)."""
    env: dict[str, str] = {}
    keep_keys = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT") if os.name == "nt" else ("PATH",)
    for key in keep_keys:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    # Explicitly strip any proxy / network override keys even if somehow present
    for key in list(env.keys()):
        if key in _PROXY_ENV_KEYS or key.upper() in _PROXY_ENV_KEYS:
            env.pop(key, None)

    home_dir = scratch_dir / "home"
    tmp_dir = scratch_dir / "tmp"
    cache_dir = scratch_dir / "cache"
    home_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    env.update(
        {
            "PYTHONHASHSEED": "0",
            "TZ": "UTC",
            "NO_NETWORK": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PYTHONUTF8": "1",
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONPATH": str(workspace_dir),
            "HOME": str(home_dir),
            "USERPROFILE": str(home_dir),
            "TMP": str(tmp_dir),
            "TEMP": str(tmp_dir),
            "TMPDIR": str(tmp_dir),
            "XDG_CACHE_HOME": str(cache_dir),
        }
    )
    return env


def classify_failure(returncode: int, stdout: str, stderr: str, *, timed_out: bool = False) -> FailBeforeKind:
    """Classify subprocess test failure, separating real `ASSERTION_FAILURE` from `IMPORT_OR_SYNTAX_ERROR`."""
    if timed_out:
        return FailBeforeKind.TIMEOUT
    if returncode == 0:
        return FailBeforeKind.NONE

    combined = f"{stdout}\n{stderr}"
    if _IMPORT_OR_SYNTAX_RE.search(combined):
        return FailBeforeKind.IMPORT_OR_SYNTAX_ERROR

    if returncode in (3, 4, 5) or ("ERROR collecting" in combined) or ("no tests ran" in combined):
        return FailBeforeKind.COLLECTION_OR_SETUP_ERROR

    if _ASSERTION_FAILURE_RE.search(combined):
        return FailBeforeKind.ASSERTION_FAILURE

    if returncode == 2:
        return FailBeforeKind.COLLECTION_OR_SETUP_ERROR
    return FailBeforeKind.RUNTIME_ERROR


def _hash_file_map(files: dict[str, str]) -> list[list[Any]]:
    norm_map = _normalize_file_map(files)
    entries: list[list[Any]] = []
    for norm in sorted(norm_map.keys()):
        entries.append([norm, blake2b256(_check_utf8_text(norm_map[norm], norm).encode("utf-8"))])
    return entries


def _write_workspace(root: Path, files: dict[str, str]) -> None:
    norm_map = _normalize_file_map(files)
    for norm, content in norm_map.items():
        _check_utf8_text(content, norm)
        target = root / norm
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")


def _scrub_ephemeral_test_noise(text: str) -> str:
    cleaned = re.sub(r"\bin\s+\d+\.\d+s\b", "in <TIME>", text)
    cleaned = re.sub(r"\b\d+\.\d+s\b", "<TIME>", cleaned)
    cleaned = re.sub(r"valun_exec_x86_[A-Za-z0-9_-]+", "valun_exec_x86_<SCRATCH>", cleaned)
    return cleaned


def _normalize_pytest_outcome(stdout: str, stderr: str) -> bytes:
    """Hash deterministic pytest/unittest summary outcomes while ignoring wall-clock timing and scratch paths."""
    clean_out = _scrub_ephemeral_test_noise(stdout)
    clean_err = _scrub_ephemeral_test_noise(stderr)
    return blake2b256(clean_out.encode("utf-8") + b"\x00" + clean_err.encode("utf-8"))


class ExecX86Oracle:
    """Executable `EXEC.X86.V1` counterfactual work oracle emitting signed `valun-real-bill/1` receipts."""

    SKU = EXEC_X86_SKU

    def __init__(
        self,
        *,
        command: Sequence[str] | None = None,
        timeout_sec: int = 30,
        determinism_runs: int = 2,
    ) -> None:
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int) or timeout_sec < 1 or timeout_sec > 3600:
            raise WorkOracleError("timeout_sec must be in [1, 3600]")
        if isinstance(determinism_runs, bool) or not isinstance(determinism_runs, int) or determinism_runs < 1 or determinism_runs > 5:
            raise WorkOracleError("determinism_runs must be in [1, 5]")
        self.command: tuple[str, ...] = (
            tuple(command)
            if command is not None
            else (sys.executable, "-m", "pytest", "-q", "--tb=short", "-o", "addopts=")
        )
        self.timeout_sec = timeout_sec
        self.determinism_runs = determinism_runs

    def _run_isolated(self, files: dict[str, str]) -> tuple[SubprocessRun, tuple[str, ...]]:
        with tempfile.TemporaryDirectory(prefix="valun_exec_x86_") as td:
            base = Path(td)
            ws = base / "workspace"
            scratch = base / "scratch"
            ws.mkdir(parents=True, exist_ok=True)
            _write_workspace(ws, files)
            env = build_scrubbed_env(ws, scratch)

            t0 = time.monotonic()
            try:
                proc = subprocess.run(
                    list(self.command),
                    cwd=str(ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_sec,
                    check=False,
                )
                duration_ms = max(0, int((time.monotonic() - t0) * 1000))
                rc = proc.returncode
                stdout = proc.stdout or ""
                stderr = proc.stderr or ""
                timed_out = False
            except subprocess.TimeoutExpired as exc:
                duration_ms = max(0, int((time.monotonic() - t0) * 1000))
                rc = -1
                stdout = (exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
                stderr = (exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
                timed_out = True

            kind = classify_failure(rc, stdout, stderr, timed_out=timed_out)
            run = SubprocessRun(
                command=self.command,
                returncode=rc,
                timed_out=timed_out,
                duration_ms=duration_ms,
                stdout=stdout,
                stderr=stderr,
                failure_kind=kind,
                stdout_hash=blake2b256(stdout.encode("utf-8")),
                stderr_hash=blake2b256(stderr.encode("utf-8")),
            )
            return run, tuple(sorted(env.keys()))

    def verify_and_emit(
        self,
        *,
        mode: ExecMode,
        facility_id: bytes,
        tranche: int,
        base_files: dict[str, str],
        patch_files: dict[str, str],
        witness_keypairs: Sequence[KeyPair],
        test_files: dict[str, str] | None = None,
        predecessor_receipt: bytes | None = None,
        buyer_keypair: KeyPair | None = None,
        contract_nonce: int = 1,
        now_ts: int | None = None,
        evidence_ttl_sec: int = 86_400,
    ) -> ExecVerificationResult:
        """Execute isolated counterfactual verification and emit witness-signed `valun-real-bill/1` envelope."""
        facility_id = _check_bytes32(facility_id, "facility_id")
        if isinstance(tranche, bool) or not isinstance(tranche, int) or tranche not in (0, 1):
            raise WorkOracleError("tranche must be 0 or 1")
        if predecessor_receipt is not None:
            predecessor_receipt = _check_bytes32(predecessor_receipt, "predecessor_receipt")
        if not witness_keypairs:
            raise WorkOracleError("at least one witness keypair is required")
        check_atomic_u64(contract_nonce, allow_zero=True, name="contract_nonce")
        check_atomic_u64(evidence_ttl_sec, allow_zero=False, name="evidence_ttl_sec")
        if now_ts is not None:
            check_atomic_u64(now_ts, allow_zero=True, name="now_ts")

        started_at = int(time.time()) if now_ts is None else now_ts
        norm_base = _normalize_file_map(base_files)
        norm_patch = _normalize_file_map(patch_files)
        norm_tests = _normalize_file_map(test_files) if test_files is not None else None

        combined_patch = dict(norm_patch)
        if norm_tests is not None:
            combined_patch.update(norm_tests)

        findings = tuple(audit_test_integrity(combined_patch, norm_base))
        before_run: SubprocessRun | None = None
        after_run: SubprocessRun | None = None
        env_keys: tuple[str, ...] = ()
        deterministic = True
        rejection_reason: str | None = None
        fail_before_kind = FailBeforeKind.NONE
        tests_passed = False
        delivery_passed = False

        if mode == ExecMode.EXEC_RUN:
            # Truthful deterministic execution report: failing tests are valid delivery of the report.
            workspace = {**norm_base, **combined_patch}
            after_run, env_keys = self._run_isolated(workspace)
            fail_before_kind = after_run.failure_kind
            tests_passed = (not after_run.timed_out) and (after_run.returncode == 0)
            if after_run.timed_out:
                rejection_reason = "EXEC_TIMEOUT"
                delivery_passed = False
            else:
                delivery_passed = True

        elif mode == ExecMode.EXEC_PASS:
            if findings:
                rejection_reason = f"INTEGRITY_VIOLATION:{findings[0].code}"
                delivery_passed = False
            else:
                # Before workspace: base production code + evaluation test files
                if norm_tests is not None:
                    before_ws = {**norm_base, **norm_tests}
                else:
                    patched_test_only = {p: src for p, src in norm_patch.items() if _is_test_file(p)}
                    before_ws = {**norm_base, **patched_test_only}

                after_ws = {**norm_base, **combined_patch}

                before_run, env_keys = self._run_isolated(before_ws)
                fail_before_kind = before_run.failure_kind

                if before_run.timed_out:
                    rejection_reason = "BASE_RUN_TIMEOUT"
                elif fail_before_kind == FailBeforeKind.NONE:
                    rejection_reason = "TAUTOLOGICAL_PASS_BEFORE"
                elif fail_before_kind == FailBeforeKind.IMPORT_OR_SYNTAX_ERROR:
                    rejection_reason = "IMPORT_OR_SYNTAX_ERROR_BEFORE"
                elif fail_before_kind != FailBeforeKind.ASSERTION_FAILURE:
                    rejection_reason = f"NON_ASSERTION_FAIL_BEFORE:{fail_before_kind.value}"
                else:
                    # Run patched workspace `determinism_runs` times to verify 100% determinism
                    after_runs: list[SubprocessRun] = []
                    after_norm_hashes: list[bytes] = []
                    for _ in range(self.determinism_runs):
                        run_i, env_keys = self._run_isolated(after_ws)
                        after_runs.append(run_i)
                        after_norm_hashes.append(_normalize_pytest_outcome(run_i.stdout, run_i.stderr))
                    after_run = after_runs[0]
                    tests_passed = all((not r.timed_out) and r.returncode == 0 for r in after_runs)
                    deterministic = (
                        len({r.returncode for r in after_runs}) == 1
                        and len(set(after_norm_hashes)) == 1
                    )
                    if after_run.timed_out:
                        rejection_reason = "PATCHED_RUN_TIMEOUT"
                    elif not tests_passed:
                        rejection_reason = f"PATCHED_RUN_FAILED:{after_run.failure_kind.value}"
                    elif not deterministic:
                        rejection_reason = "NONDETERMINISTIC_EXECUTION"
                    else:
                        delivery_passed = True
        else:
            raise WorkOracleError(f"unsupported ExecMode: {mode!r}")

        completed_at = started_at + max(
            1,
            ((before_run.duration_ms if before_run else 0) + (after_run.duration_ms if after_run else 0) + 999)
            // 1000,
        )
        evidence_expiry = completed_at + evidence_ttl_sec

        # Build compact cryptographic roots (all 32B BLAKE2b-256 domain commitments)
        predicate_root = domain_hash_cbor(
            "valun/exec-x86/predicate/1",
            {
                0: self.SKU,
                1: mode.value,
                2: list(self.command),
                3: self.timeout_sec,
                4: self.determinism_runs,
            },
        )
        input_root = domain_hash_cbor("valun/exec-x86/input/1", _hash_file_map(norm_base))
        environment_root = domain_hash_cbor(
            "valun/exec-x86/env/1",
            {
                0: self.SKU,
                1: platform.machine(),
                2: f"{sys.version_info.major}.{sys.version_info.minor}",
                3: "PYTHONHASHSEED=0",
                4: "TZ=UTC",
                5: "NO_NETWORK=1",
            },
        )
        output_root = domain_hash_cbor("valun/exec-x86/output/1", _hash_file_map(combined_patch))
        execution_trace_root = domain_hash_cbor(
            "valun/exec-x86/trace/1",
            {
                0: mode.value,
                1: before_run.returncode if before_run else -999,
                2: fail_before_kind.value,
                3: after_run.returncode if after_run else -999,
                4: tests_passed,
                5: deterministic,
                6: [f.code for f in findings],
                7: rejection_reason or "",
            },
        )
        evidence_manifest_root = domain_hash_cbor(
            "valun/exec-x86/manifest/1",
            [
                predicate_root,
                input_root,
                environment_root,
                output_root,
                execution_trace_root,
                delivery_passed,
            ],
        )

        receipt = DeliveryReceipt(
            facility_id=facility_id,
            tranche=tranche,
            delivery_class=DeliveryClass.SOFTWARE_PATCH,
            predicate_root=predicate_root,
            input_root=input_root,
            environment_root=environment_root,
            output_root=output_root,
            execution_trace_root=execution_trace_root,
            evidence_manifest_root=evidence_manifest_root,
            started_at=started_at,
            completed_at=completed_at,
            evidence_expiry=evidence_expiry,
            contract_nonce=contract_nonce,
            predecessor_receipt=predecessor_receipt,
            verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
            passed=delivery_passed,
        )
        unsigned_raw = receipt.encode_unsigned()
        assert len(unsigned_raw) <= MAX_UNSIGNED_RECEIPT_BYTES

        rid = receipt.receipt_id()
        attested_at = completed_at + 1
        attestations = tuple(
            WitnessAttestation(
                witness_pubkey=kp.pubkey,
                attested_at=attested_at,
                signature=kp.sign(domain_hash_cbor("valun/attestation/1", [rid, attested_at])),
            )
            for kp in witness_keypairs
        )

        buyer_sig: bytes | None = None
        if buyer_keypair is not None and tranche == 1:
            buyer_sig = buyer_keypair.sign(
                domain_hash_cbor("valun/buyer-accept/1", [facility_id, rid, 1])
            )

        envelope = SignedReceiptEnvelope(
            receipt=receipt,
            attestations=attestations,
            buyer_acceptance_sig=buyer_sig,
        )
        env_raw = envelope.encode()
        if len(attestations) <= 3:
            assert len(env_raw) <= MAX_3_WITNESS_ENVELOPE_BYTES

        return ExecVerificationResult(
            sku=self.SKU,
            mode=mode,
            passed=delivery_passed,
            tests_passed=tests_passed,
            rejection_reason=rejection_reason,
            fail_before_kind=fail_before_kind,
            before_run=before_run,
            after_run=after_run,
            deterministic=deterministic,
            integrity_findings=findings,
            receipt=receipt,
            envelope=envelope,
            unsigned_receipt_bytes=len(unsigned_raw),
            envelope_bytes=len(env_raw),
            scrubbed_env_keys=env_keys,
        )


# ---------------------------------------------------------------------------
# INF.<MODEL>.<QUANT>.<CTX> Metered Inference Verifier (Top Commodity #2, Score 86)
# ---------------------------------------------------------------------------


def compute_inference_charge(
    n_in: int,
    n_out: int,
    price_in_per_1m: int,
    price_out_per_1m: int,
) -> int:
    """Exact integer ceiling charge: `ceil((n_in * price_in + n_out * price_out) / 1_000_000)`."""
    check_atomic_u64(n_in, allow_zero=True, name="n_in")
    check_atomic_u64(n_out, allow_zero=True, name="n_out")
    check_atomic_u64(price_in_per_1m, allow_zero=True, name="price_in_per_1m")
    check_atomic_u64(price_out_per_1m, allow_zero=True, name="price_out_per_1m")
    numerator = n_in * price_in_per_1m + n_out * price_out_per_1m
    if numerator == 0:
        return 0
    return (numerator + 999_999) // 1_000_000


def compute_eval_score_bps(items: Sequence[tuple[int, bool]]) -> int:
    """Precommitted deterministic eval score: `floor(10000 * sum(w_j * pass_j) / sum(w_j))`."""
    if not items:
        raise WorkOracleError("eval items must be non-empty")
    total_w = 0
    passed_w = 0
    for weight, passed in items:
        check_atomic_u64(weight, allow_zero=False, name="eval_weight")
        if not isinstance(passed, bool):
            raise WorkOracleError("eval pass flag must be bool")
        total_w += weight
        if passed:
            passed_w += weight
    return (10_000 * passed_w) // total_w


def compute_p95_int(samples: Sequence[int]) -> int:
    """Exact integer nearest-rank 95th percentile (`idx = ceil(0.95 * n) - 1`)."""
    if not samples:
        raise WorkOracleError("TTFT samples must be non-empty")
    ordered = sorted(samples)
    idx = (95 * len(ordered) + 99) // 100 - 1
    idx = max(0, min(len(ordered) - 1, idx))
    return ordered[idx]


@dataclass(frozen=True, slots=True)
class InferenceSLA:
    """Deterministic integer inference SLA bounds."""

    max_ctx: int = 8_192
    p95_ttft_ms: int = 5_000
    min_tps: int = 20

    def __post_init__(self) -> None:
        check_atomic_u64(self.max_ctx, allow_zero=False, name="max_ctx")
        check_atomic_u64(self.p95_ttft_ms, allow_zero=False, name="p95_ttft_ms")
        check_atomic_u64(self.min_tps, allow_zero=False, name="min_tps")


@dataclass(frozen=True)
class WeightProvenanceAttestation:
    """Cryptographic attestation binding pinned weight manifest, tokenizer, and chat template hashes."""

    attester_pubkey: bytes
    weight_manifest_hash: bytes
    tokenizer_hash: bytes
    chat_template_hash: bytes
    hardware_measurement: bytes
    signature: bytes = b""

    def __post_init__(self) -> None:
        validate_pubkey(self.attester_pubkey)
        for name in ("weight_manifest_hash", "tokenizer_hash", "chat_template_hash", "hardware_measurement"):
            val = _check_bytes32(getattr(self, name), name)
            object.__setattr__(self, name, val)
        if not isinstance(self.signature, (bytes, bytearray)):
            raise WorkOracleError("signature must be bytes")
        object.__setattr__(self, "signature", bytes(self.signature))

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/inf/weight-provenance/1",
            {
                0: self.attester_pubkey,
                1: self.weight_manifest_hash,
                2: self.tokenizer_hash,
                3: self.chat_template_hash,
                4: self.hardware_measurement,
            },
        )

    def verify(self) -> bool:
        return bool(self.signature) and schnorr_verify(
            self.signature, self.signing_digest(), self.attester_pubkey
        )

    @classmethod
    def create_signed(
        cls,
        attester_keypair: KeyPair,
        *,
        weight_manifest_hash: bytes,
        tokenizer_hash: bytes,
        chat_template_hash: bytes,
        hardware_measurement: bytes,
    ) -> WeightProvenanceAttestation:
        unsigned = cls(
            attester_pubkey=attester_keypair.pubkey,
            weight_manifest_hash=weight_manifest_hash,
            tokenizer_hash=tokenizer_hash,
            chat_template_hash=chat_template_hash,
            hardware_measurement=hardware_measurement,
        )
        return cls(
            attester_pubkey=unsigned.attester_pubkey,
            weight_manifest_hash=unsigned.weight_manifest_hash,
            tokenizer_hash=unsigned.tokenizer_hash,
            chat_template_hash=unsigned.chat_template_hash,
            hardware_measurement=unsigned.hardware_measurement,
            signature=attester_keypair.sign(unsigned.signing_digest()),
        )


@dataclass(frozen=True)
class InferenceSpec:
    """Pinned `INF.<MODEL>.<QUANT>.<CTX>` inference specification."""

    model: str
    quant: str
    weight_manifest_hash: bytes
    tokenizer_hash: bytes
    chat_template_hash: bytes
    provider_pubkey: bytes
    price_in_per_1m: int
    price_out_per_1m: int
    temperature: int = 0
    seed: int = 0
    sla: InferenceSLA = InferenceSLA()
    weight_provenance: WeightProvenanceAttestation | None = None
    trusted_attester_pubkeys: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        _check_utf8_text(self.model, "model")
        _check_utf8_text(self.quant, "quant")
        if not self.model or "." in self.model or "\x00" in self.model:
            raise WorkOracleError("model identifier must be non-empty and free of '.'")
        if not self.quant or "." in self.quant or "\x00" in self.quant:
            raise WorkOracleError("quant identifier must be non-empty and free of '.'")
        for name in ("weight_manifest_hash", "tokenizer_hash", "chat_template_hash"):
            val = _check_bytes32(getattr(self, name), name)
            object.__setattr__(self, name, val)
        validate_pubkey(self.provider_pubkey)
        check_atomic_u64(self.price_in_per_1m, allow_zero=True, name="price_in_per_1m")
        check_atomic_u64(self.price_out_per_1m, allow_zero=True, name="price_out_per_1m")
        if isinstance(self.temperature, bool) or not isinstance(self.temperature, int) or self.temperature != 0:
            raise WorkOracleError("deterministic pinned inference SKU requires temperature == 0")
        check_atomic_u64(self.seed, allow_zero=True, name="seed")
        if not isinstance(self.sla, InferenceSLA):
            raise WorkOracleError("sla must be an InferenceSLA instance")
        for pk in self.trusted_attester_pubkeys:
            validate_pubkey(pk)

    @property
    def nominal_sku(self) -> str:
        return f"INF.{self.model}.{self.quant}.{self.sla.max_ctx}"

    def is_weight_provenance_attested(self) -> bool:
        att = self.weight_provenance
        if att is None:
            return False
        if self.trusted_attester_pubkeys and att.attester_pubkey not in self.trusted_attester_pubkeys:
            return False
        if (
            att.weight_manifest_hash != self.weight_manifest_hash
            or att.tokenizer_hash != self.tokenizer_hash
            or att.chat_template_hash != self.chat_template_hash
        ):
            return False
        return att.verify()

    @property
    def effective_sku(self) -> str:
        """Automatically downgrade to weaker `INF.OUTPUT` when weight provenance is unattested."""
        return self.nominal_sku if self.is_weight_provenance_attested() else INF_DOWNGRADED_SKU

    @property
    def downgraded(self) -> bool:
        return not self.is_weight_provenance_attested()

    def spec_hash(self) -> bytes:
        return domain_hash_cbor(
            "valun/inf/spec/1",
            {
                0: self.effective_sku,
                1: self.model,
                2: self.quant,
                3: self.weight_manifest_hash,
                4: self.tokenizer_hash,
                5: self.chat_template_hash,
                6: self.provider_pubkey,
                7: self.price_in_per_1m,
                8: self.price_out_per_1m,
                9: self.temperature,
                10: self.seed,
                11: [self.sla.max_ctx, self.sla.p95_ttft_ms, self.sla.min_tps],
                12: self.is_weight_provenance_attested(),
            },
        )


@dataclass(frozen=True)
class TokenCheckpointReceipt:
    """Cumulative provider-signed token checkpoint emitted every 256 output tokens (and at final)."""

    session_id: bytes
    spec_hash: bytes
    provider_pubkey: bytes
    seq: int
    n_in_tokens: int
    n_out_tokens: int
    ttft_ms: int
    elapsed_ms: int
    output_digest: bytes
    is_final: bool = False
    provider_signature: bytes = b""

    def __post_init__(self) -> None:
        for name in ("session_id", "spec_hash", "output_digest"):
            val = _check_bytes32(getattr(self, name), name)
            object.__setattr__(self, name, val)
        validate_pubkey(self.provider_pubkey)
        check_atomic_u64(self.seq, allow_zero=False, name="seq")
        check_atomic_u64(self.n_in_tokens, allow_zero=True, name="n_in_tokens")
        check_atomic_u64(self.n_out_tokens, allow_zero=False, name="n_out_tokens")
        check_atomic_u64(self.ttft_ms, allow_zero=True, name="ttft_ms")
        check_atomic_u64(self.elapsed_ms, allow_zero=False, name="elapsed_ms")
        if not isinstance(self.is_final, bool):
            raise WorkOracleError("is_final must be bool")
        if not isinstance(self.provider_signature, (bytes, bytearray)):
            raise WorkOracleError("provider_signature must be bytes")
        object.__setattr__(self, "provider_signature", bytes(self.provider_signature))

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/inf/token-receipt/1",
            {
                0: self.session_id,
                1: self.spec_hash,
                2: self.provider_pubkey,
                3: self.seq,
                4: self.n_in_tokens,
                5: self.n_out_tokens,
                6: self.ttft_ms,
                7: self.elapsed_ms,
                8: self.output_digest,
                9: self.is_final,
            },
        )

    def verify_signature(self) -> bool:
        return bool(self.provider_signature) and schnorr_verify(
            self.provider_signature, self.signing_digest(), self.provider_pubkey
        )


@dataclass(frozen=True)
class EvalResultItem:
    """Single item in a precommitted deterministic evaluation suite."""

    item_id: str
    weight: int
    passed: bool

    def __post_init__(self) -> None:
        _check_utf8_text(self.item_id, "item_id")
        if not self.item_id:
            raise WorkOracleError("item_id must be non-empty")
        check_atomic_u64(self.weight, allow_zero=False, name="weight")
        if not isinstance(self.passed, bool):
            raise WorkOracleError("passed must be bool")


@dataclass(frozen=True)
class InferenceVerificationResult:
    """Complete `INF.<MODEL>` / `INF.OUTPUT` metered verification summary + signed real-bill envelope."""

    nominal_sku: str
    effective_sku: str
    downgraded_to_inf_output: bool
    passed: bool
    rejection_reason: str | None
    n_in_tokens: int
    n_out_tokens: int
    charge_atoms: int
    checkpoint_count: int
    eval_score_bps: int
    min_eval_score_bps: int
    observed_p95_ttft_ms: int
    observed_tps: int
    sla_ok: bool
    receipt: DeliveryReceipt
    envelope: SignedReceiptEnvelope
    unsigned_receipt_bytes: int
    envelope_bytes: int


class InferenceMeter:
    """Stateful metered inference verifier enforcing 256-token signed checkpoints, SLA, eval, & ceiling billing."""

    STRIDE_TOKENS = TOKEN_RECEIPT_STRIDE

    def __init__(self, spec: InferenceSpec, session_id: bytes) -> None:
        session_id = _check_bytes32(session_id, "session_id")
        if not isinstance(spec, InferenceSpec):
            raise WorkOracleError("spec must be an InferenceSpec instance")
        self.spec = spec
        self.session_id = session_id
        self.spec_hash = spec.spec_hash()
        self.checkpoints: list[TokenCheckpointReceipt] = []
        self.ttft_samples_ms: list[int] = []
        self.n_in_tokens: int = 0
        self.n_out_tokens: int = 0
        self.elapsed_ms: int = 0
        self.finalized: bool = False

    def create_signed_checkpoint(
        self,
        provider_keypair: KeyPair,
        *,
        seq: int,
        n_in_tokens: int,
        n_out_tokens: int,
        ttft_ms: int,
        elapsed_ms: int,
        output_digest: bytes,
        is_final: bool = False,
    ) -> TokenCheckpointReceipt:
        """Helper for provider/test harnesses to create a properly signed cumulative 256-token checkpoint."""
        if provider_keypair.pubkey != self.spec.provider_pubkey:
            raise WorkOracleError("provider_keypair pubkey mismatch")
        unsigned = TokenCheckpointReceipt(
            session_id=self.session_id,
            spec_hash=self.spec_hash,
            provider_pubkey=self.spec.provider_pubkey,
            seq=seq,
            n_in_tokens=n_in_tokens,
            n_out_tokens=n_out_tokens,
            ttft_ms=ttft_ms,
            elapsed_ms=elapsed_ms,
            output_digest=output_digest,
            is_final=is_final,
        )
        return TokenCheckpointReceipt(
            session_id=unsigned.session_id,
            spec_hash=unsigned.spec_hash,
            provider_pubkey=unsigned.provider_pubkey,
            seq=unsigned.seq,
            n_in_tokens=unsigned.n_in_tokens,
            n_out_tokens=unsigned.n_out_tokens,
            ttft_ms=unsigned.ttft_ms,
            elapsed_ms=unsigned.elapsed_ms,
            output_digest=unsigned.output_digest,
            is_final=unsigned.is_final,
            provider_signature=provider_keypair.sign(unsigned.signing_digest()),
        )

    def ingest_checkpoint(self, receipt: TokenCheckpointReceipt) -> int:
        """Verify and accept next cumulative 256-token checkpoint; return cumulative exact ceiling charge."""
        if self.finalized:
            raise WorkOracleError("inference session already finalized")
        if receipt.session_id != self.session_id:
            raise WorkOracleError("checkpoint session_id mismatch")
        if receipt.spec_hash != self.spec_hash:
            raise WorkOracleError("checkpoint spec_hash mismatch")
        if receipt.provider_pubkey != self.spec.provider_pubkey:
            raise WorkOracleError("checkpoint provider_pubkey mismatch")
        expected_seq = len(self.checkpoints) + 1
        if receipt.seq != expected_seq:
            raise WorkOracleError(f"checkpoint seq mismatch: expected {expected_seq}, got {receipt.seq}")
        if not receipt.verify_signature():
            raise WorkOracleError("invalid provider Schnorr signature on TokenCheckpointReceipt")

        if self.checkpoints:
            if receipt.n_in_tokens != self.n_in_tokens:
                raise WorkOracleError("n_in_tokens mutated mid-session")
            if receipt.elapsed_ms < self.elapsed_ms:
                raise WorkOracleError("decreasing elapsed_ms in token checkpoint")
        if receipt.n_in_tokens + receipt.n_out_tokens > self.spec.sla.max_ctx:
            raise WorkOracleError(
                f"context window exceeded: {receipt.n_in_tokens} + {receipt.n_out_tokens} > {self.spec.sla.max_ctx}"
            )

        delta_out = receipt.n_out_tokens - self.n_out_tokens
        if not receipt.is_final:
            if delta_out != self.STRIDE_TOKENS or (receipt.n_out_tokens % self.STRIDE_TOKENS) != 0:
                raise WorkOracleError(
                    f"non-final token checkpoint must advance by exact {self.STRIDE_TOKENS}-token stride "
                    f"(got delta={delta_out}, cumulative={receipt.n_out_tokens})"
                )
        else:
            if delta_out <= 0 or delta_out > self.STRIDE_TOKENS:
                raise WorkOracleError(
                    f"final token checkpoint delta must be in [1, {self.STRIDE_TOKENS}] (got {delta_out})"
                )

        self.checkpoints.append(receipt)
        self.ttft_samples_ms.append(receipt.ttft_ms)
        self.n_in_tokens = receipt.n_in_tokens
        self.n_out_tokens = receipt.n_out_tokens
        self.elapsed_ms = receipt.elapsed_ms
        if receipt.is_final:
            self.finalized = True

        return self.current_charge_atoms()

    def current_charge_atoms(self) -> int:
        return compute_inference_charge(
            self.n_in_tokens,
            self.n_out_tokens,
            self.spec.price_in_per_1m,
            self.spec.price_out_per_1m,
        )

    def finalize_and_emit(
        self,
        *,
        facility_id: bytes,
        tranche: int,
        prompt_hash: bytes,
        eval_items: Sequence[EvalResultItem],
        min_eval_score_bps: int,
        witness_keypairs: Sequence[KeyPair],
        predecessor_receipt: bytes | None = None,
        buyer_keypair: KeyPair | None = None,
        contract_nonce: int = 1,
        now_ts: int | None = None,
        evidence_ttl_sec: int = 86_400,
    ) -> InferenceVerificationResult:
        """Evaluate SLA + precommitted eval score, compute ceiling charge, and emit `DeliveryClass.INFERENCE_API` receipt."""
        if not self.checkpoints or not self.finalized:
            raise WorkOracleError("cannot finalize inference meter before final TokenCheckpointReceipt")
        facility_id = _check_bytes32(facility_id, "facility_id")
        prompt_hash = _check_bytes32(prompt_hash, "prompt_hash")
        if isinstance(tranche, bool) or not isinstance(tranche, int) or tranche not in (0, 1):
            raise WorkOracleError("tranche must be 0 or 1")
        if predecessor_receipt is not None:
            predecessor_receipt = _check_bytes32(predecessor_receipt, "predecessor_receipt")
        if (
            isinstance(min_eval_score_bps, bool)
            or not isinstance(min_eval_score_bps, int)
            or not (0 <= min_eval_score_bps <= 10_000)
        ):
            raise WorkOracleError("min_eval_score_bps must be in [0, 10000]")
        if not witness_keypairs:
            raise WorkOracleError("at least one witness keypair is required")
        check_atomic_u64(contract_nonce, allow_zero=True, name="contract_nonce")
        check_atomic_u64(evidence_ttl_sec, allow_zero=False, name="evidence_ttl_sec")
        if now_ts is not None:
            check_atomic_u64(now_ts, allow_zero=True, name="now_ts")

        started_at = int(time.time()) if now_ts is None else now_ts
        completed_at = started_at + max(1, (self.elapsed_ms + 999) // 1000)
        evidence_expiry = completed_at + evidence_ttl_sec

        charge_atoms = self.current_charge_atoms()
        eval_score_bps = compute_eval_score_bps([(it.weight, it.passed) for it in eval_items])
        observed_p95_ttft_ms = compute_p95_int(self.ttft_samples_ms)
        observed_tps = (self.n_out_tokens * 1_000) // self.elapsed_ms

        sla_ok = (
            (self.n_in_tokens + self.n_out_tokens) <= self.spec.sla.max_ctx
            and observed_p95_ttft_ms <= self.spec.sla.p95_ttft_ms
            and observed_tps >= self.spec.sla.min_tps
        )

        rejection_reason: str | None = None
        if not sla_ok:
            if observed_p95_ttft_ms > self.spec.sla.p95_ttft_ms:
                rejection_reason = f"SLA_TTFT_EXCEEDED:{observed_p95_ttft_ms}>{self.spec.sla.p95_ttft_ms}"
            elif observed_tps < self.spec.sla.min_tps:
                rejection_reason = f"SLA_TPS_BELOW_FLOOR:{observed_tps}<{self.spec.sla.min_tps}"
            else:
                rejection_reason = "SLA_MAX_CTX_EXCEEDED"
        elif eval_score_bps < min_eval_score_bps:
            rejection_reason = f"EVAL_SCORE_BELOW_MIN:{eval_score_bps}<{min_eval_score_bps}"

        passed = rejection_reason is None
        eff_sku = self.spec.effective_sku
        downgraded = self.spec.downgraded

        eval_suite_hash = domain_hash_cbor(
            "valun/inf/eval-suite/1",
            [[it.item_id, it.weight] for it in eval_items],
        )
        predicate_root = domain_hash_cbor(
            "valun/inf/predicate/1",
            {
                0: eff_sku,
                1: self.spec_hash,
                2: eval_suite_hash,
                3: min_eval_score_bps,
            },
        )
        input_root = domain_hash_cbor(
            "valun/inf/input/1",
            {
                0: self.session_id,
                1: self.n_in_tokens,
                2: prompt_hash,
            },
        )
        environment_root = domain_hash_cbor(
            "valun/inf/env/1",
            {
                0: eff_sku,
                1: self.spec.weight_manifest_hash,
                2: self.spec.tokenizer_hash,
                3: self.spec.chat_template_hash,
                4: self.spec.temperature,
                5: self.spec.seed,
                6: not downgraded,
            },
        )
        output_root = self.checkpoints[-1].output_digest
        execution_trace_root = domain_hash_cbor(
            "valun/inf/trace/1",
            {
                0: [cp.signing_digest() for cp in self.checkpoints],
                1: self.n_in_tokens,
                2: self.n_out_tokens,
                3: charge_atoms,
                4: eval_score_bps,
                5: observed_p95_ttft_ms,
                6: observed_tps,
            },
        )
        evidence_manifest_root = domain_hash_cbor(
            "valun/inf/manifest/1",
            [
                predicate_root,
                input_root,
                environment_root,
                output_root,
                execution_trace_root,
                eff_sku,
                passed,
            ],
        )

        profile = (
            VerificationProfile.V0_SIGNED_EVENT
            if downgraded
            else VerificationProfile.V2_HARDWARE_TEE
        )
        receipt = DeliveryReceipt(
            facility_id=facility_id,
            tranche=tranche,
            delivery_class=DeliveryClass.INFERENCE_API,
            predicate_root=predicate_root,
            input_root=input_root,
            environment_root=environment_root,
            output_root=output_root,
            execution_trace_root=execution_trace_root,
            evidence_manifest_root=evidence_manifest_root,
            started_at=started_at,
            completed_at=completed_at,
            evidence_expiry=evidence_expiry,
            contract_nonce=contract_nonce,
            predecessor_receipt=predecessor_receipt,
            verification_profile=profile,
            passed=passed,
        )
        unsigned_raw = receipt.encode_unsigned()
        assert len(unsigned_raw) <= MAX_UNSIGNED_RECEIPT_BYTES

        rid = receipt.receipt_id()
        attested_at = completed_at + 1
        attestations = tuple(
            WitnessAttestation(
                witness_pubkey=kp.pubkey,
                attested_at=attested_at,
                signature=kp.sign(domain_hash_cbor("valun/attestation/1", [rid, attested_at])),
            )
            for kp in witness_keypairs
        )

        buyer_sig: bytes | None = None
        if buyer_keypair is not None and tranche == 1:
            buyer_sig = buyer_keypair.sign(
                domain_hash_cbor("valun/buyer-accept/1", [facility_id, rid, 1])
            )

        envelope = SignedReceiptEnvelope(
            receipt=receipt,
            attestations=attestations,
            buyer_acceptance_sig=buyer_sig,
        )
        env_raw = envelope.encode()
        if len(attestations) <= 3:
            assert len(env_raw) <= MAX_3_WITNESS_ENVELOPE_BYTES

        return InferenceVerificationResult(
            nominal_sku=self.spec.nominal_sku,
            effective_sku=eff_sku,
            downgraded_to_inf_output=downgraded,
            passed=passed,
            rejection_reason=rejection_reason,
            n_in_tokens=self.n_in_tokens,
            n_out_tokens=self.n_out_tokens,
            charge_atoms=charge_atoms,
            checkpoint_count=len(self.checkpoints),
            eval_score_bps=eval_score_bps,
            min_eval_score_bps=min_eval_score_bps,
            observed_p95_ttft_ms=observed_p95_ttft_ms,
            observed_tps=observed_tps,
            sla_ok=sla_ok,
            receipt=receipt,
            envelope=envelope,
            unsigned_receipt_bytes=len(unsigned_raw),
            envelope_bytes=len(env_raw),
        )
