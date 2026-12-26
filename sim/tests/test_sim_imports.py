"""Lightweight simulator commands should work without the optional scientific stack."""

from pathlib import Path
import subprocess
import sys


def test_sim_help_and_public_checks_without_site_packages() -> None:
    root = Path(__file__).resolve().parents[2]
    for args in (
        ["-m", "sim.valun_sim", "--help"],
        ["-c", (
            "from sim.valun_sim import verify_information_blindness, solve_multilateral_clearing; "
            "assert verify_information_blindness().passed; "
            "assert solve_multilateral_clearing([]) == (0, 0, 0, {})"
        )],
    ):
        subprocess.run(
            [sys.executable, "-E", "-S", *args], cwd=root, check=True, capture_output=True, timeout=15
        )
