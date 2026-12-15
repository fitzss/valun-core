"""Shared Z3 SMT bit-vector primitives matching unmodified Ergo 6.0.8 Sigma VM semantics.

Empirical Ergo 6.0.8 (`/script/executeWithContext`, both treeVersion=1 and treeVersion=3)
verified arithmetic semantics:
  - `Int`    (32-bit signed): `+`, `-`, `*` are CHECKED (throw `"integer overflow"` on overflow).
  - `Long`   (64-bit signed): `+`, `-`, `*` are CHECKED (throw `"long overflow"` on overflow);
    `.toInt` throws `"Int overflow"` outside `[-2^31, 2^31 - 1]`.
  - `BigInt` (256-bit signed): operations throw `"BigInteger out of 256 bit range"` outside
    `[-2^255, 2^255 - 1]`.
  - `Int.toLong`    = exact sign-extension `BitVec(32) -> BitVec(64)`.
  - `Long.toBigInt` = exact sign-extension `BitVec(64) -> BitVec(256)`.

We expose both exact checked-overflow predicates (`bv_sadd_ok`, `bv_ssub_ok`, `bv_smul_ok`)
and raw two's-complement `BitVec` operators so every theorem can prove:
  1. Under real Ergo 6.0.8 checked-overflow semantics, whether any valid execution breaks safety
     OR whether any reachable state triggers an unhandled overflow trap (DoS/bricking).
  2. Counterfactually under modular wrap-around semantics, whether arithmetic relies on Ergo's
     runtime overflow trap versus explicit algebraic guards in the ErgoScript source.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import time
from typing import Any, Callable

import z3

INT32_MIN = -(1 << 31)
INT32_MAX = (1 << 31) - 1
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
UINT64_MAX = (1 << 64) - 1
BIGINT256_MIN = -(1 << 255)
BIGINT256_MAX = (1 << 255) - 1

# Exact Ergo mainnet total supply upper bound (< 97,739,925 ERG in nanoERG)
ERGO_MAX_SUPPLY_NANOERG = 97_739_925 * 10**9
# secp256k1 subgroup order N (used by Ergo Pedersen commitments)
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def bv32(name: str) -> z3.BitVecRef:
    return z3.BitVec(name, 32)


def bv64(name: str) -> z3.BitVecRef:
    return z3.BitVec(name, 64)


def bv256(name: str) -> z3.BitVecRef:
    return z3.BitVec(name, 256)


def c32(val: int) -> z3.BitVecNumRef:
    return z3.BitVecVal(val, 32)


def c64(val: int) -> z3.BitVecNumRef:
    return z3.BitVecVal(val, 64)


def c256(val: int) -> z3.BitVecNumRef:
    return z3.BitVecVal(val, 256)


def sext64(x32: z3.BitVecRef) -> z3.BitVecRef:
    return z3.SignExt(32, x32)


def sext256(x64: z3.BitVecRef) -> z3.BitVecRef:
    return z3.SignExt(192, x64)


def bv_sadd_ok(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(z3.BVAddNoOverflow(a, b, True), z3.BVAddNoUnderflow(a, b))


def bv_ssub_ok(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(z3.BVSubNoOverflow(a, b), z3.BVSubNoUnderflow(a, b, True))


def bv_smul_ok(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(z3.BVMulNoOverflow(a, b, True), z3.BVMulNoUnderflow(a, b))


def bv_sdiv_ok(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef:
    min_val = z3.BitVecVal(-(1 << (a.size() - 1)), a.size())
    neg_one = z3.BitVecVal(-1, a.size())
    return z3.And(b != 0, z3.Not(z3.And(a == min_val, b == neg_one)))


def bv_long_to_int_ok(x64: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(x64 >= c64(INT32_MIN), x64 <= c64(INT32_MAX))


def bv_signed_val(model: z3.ModelRef, expr: z3.ExprRef) -> int | bool | str:
    val = model.evaluate(expr, model_completion=True)
    if z3.is_bv_value(val):
        return val.as_signed_long() if val.size() <= 64 else _bv_signed_bigint(val)
    if z3.is_int_value(val):
        return val.as_long()
    if z3.is_bool(val):
        return bool(z3.is_true(val))
    return str(val)


def _bv_signed_bigint(val: z3.BitVecNumRef) -> int:
    raw = val.as_long()
    bits = val.size()
    sign_bit = 1 << (bits - 1)
    return raw - (1 << bits) if (raw & sign_bit) else raw


@dataclass
class CheckResult:
    check_id: str
    title: str
    contract: str
    property_kind: str  # "safety" | "conservation" | "overflow_trap" | "liveness" | "wrap_counterfactual"
    semantics: str      # "ergo6_checked" | "twos_complement_wrap" | "exact_math"
    status: str         # "UNSAT" | "SAT" | "UNKNOWN"
    verdict: str        # "UNSAT (PROVEN)" | "SAT (COUNTEREXAMPLE)" | "UNKNOWN"
    elapsed_ms: float
    model: dict[str, Any] | None = None
    notes: str = ""
    vm_target: bool = False  # True if SAT counterexample must be validated on ergo-6.0.8.jar

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TheoremReport:
    theorem_id: str
    title: str
    contracts: list[str]
    checks: list[CheckResult] = field(default_factory=list)
    elapsed_ms: float = 0.0

    @property
    def sat_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "SAT")

    @property
    def unsat_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "UNSAT")

    @property
    def real_exploit_sat_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "SAT" and c.semantics == "ergo6_checked")

    @property
    def overall_verdict(self) -> str:
        if any(c.status == "UNKNOWN" for c in self.checks):
            return "UNKNOWN"
        if self.real_exploit_sat_count > 0:
            return "SAT (CONCRETE EXPLOIT)"
        return "UNSAT (PROVEN)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "title": self.title,
            "contracts": self.contracts,
            "overall_verdict": self.overall_verdict,
            "unsat_count": self.unsat_count,
            "sat_count": self.sat_count,
            "real_exploit_sat_count": self.real_exploit_sat_count,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "checks": [c.to_dict() for c in self.checks],
        }


def run_z3_check(
    *,
    check_id: str,
    title: str,
    contract: str,
    property_kind: str,
    semantics: str,
    build_fn: Callable[[z3.Solver], dict[str, z3.ExprRef]],
    notes: str = "",
    vm_target: bool = False,
    timeout_ms: int = 30_000,
) -> CheckResult:
    """Execute a single Z3 SMT check, capturing exact timing and signed bit-vector witness."""
    t0 = time.perf_counter()
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    tracked = build_fn(solver)
    res = solver.check()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if res == z3.unsat:
        return CheckResult(
            check_id=check_id,
            title=title,
            contract=contract,
            property_kind=property_kind,
            semantics=semantics,
            status="UNSAT",
            verdict="UNSAT (PROVEN)",
            elapsed_ms=round(elapsed_ms, 2),
            model=None,
            notes=notes,
            vm_target=vm_target,
        )
    if res == z3.sat:
        m = solver.model()
        witness = {k: bv_signed_val(m, v) for k, v in tracked.items()}
        return CheckResult(
            check_id=check_id,
            title=title,
            contract=contract,
            property_kind=property_kind,
            semantics=semantics,
            status="SAT",
            verdict="SAT (COUNTEREXAMPLE)",
            elapsed_ms=round(elapsed_ms, 2),
            model=witness,
            notes=notes,
            vm_target=vm_target,
        )
    return CheckResult(
        check_id=check_id,
        title=title,
        contract=contract,
        property_kind=property_kind,
        semantics=semantics,
        status="UNKNOWN",
        verdict="UNKNOWN",
        elapsed_ms=round(elapsed_ms, 2),
        model=None,
        notes=f"Z3 returned unknown ({solver.reason_unknown()}). {notes}",
        vm_target=vm_target,
    )
