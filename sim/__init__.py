"""Valun simulation and offline mainnet-proof verification suite (`v12` + `v19`)."""

from __future__ import annotations

from importlib import import_module
from typing import Any

__all__ = [
    "ALL_SHOCKS",
    "EXPECTED_NEGATIVE_TESTS",
    "MICRO",
    "PairedRNG",
    "Q_NANOERG",
    "SimConfig",
    "evaluate_equilibrium_gates",
    "run_all_12_negative_tests",
    "run_full_benchmark_suite",
    "run_simulation",
    "run_v19_dryrun_suite",
    "verify_information_blindness",
]

_EXPORTS: dict[str, tuple[str, str]] = {
    "ALL_SHOCKS": ("sim.valun_sim", "ALL_SHOCKS"),
    "MICRO": ("sim.valun_sim", "MICRO"),
    "PairedRNG": ("sim.valun_sim", "PairedRNG"),
    "SimConfig": ("sim.valun_sim", "SimConfig"),
    "evaluate_equilibrium_gates": ("sim.valun_sim", "evaluate_equilibrium_gates"),
    "run_full_benchmark_suite": ("sim.valun_sim", "run_full_benchmark_suite"),
    "run_simulation": ("sim.valun_sim", "run_simulation"),
    "verify_information_blindness": ("sim.valun_sim", "verify_information_blindness"),
    "EXPECTED_NEGATIVE_TESTS": ("sim.v19_mainnet_proofs_dryrun", "EXPECTED_NEGATIVE_TESTS"),
    "Q_NANOERG": ("sim.v19_mainnet_proofs_dryrun", "Q_NANOERG"),
    "run_all_12_negative_tests": ("sim.v19_mainnet_proofs_dryrun", "run_all_12_negative_tests"),
    "run_v19_dryrun_suite": ("sim.v19_mainnet_proofs_dryrun", "run_v19_dryrun_suite"),
}


def __getattr__(name: str) -> Any:
    if name in _EXPORTS:
        mod_name, attr_name = _EXPORTS[name]
        return getattr(import_module(mod_name), attr_name)
    raise AttributeError(f"module 'sim' has no attribute {name!r}")
