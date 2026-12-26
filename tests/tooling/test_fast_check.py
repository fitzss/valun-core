"""Exercise the CLI against real, temporary pytest suites."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "fast_check.py"


def run_cli(cwd, *args, addopts=""):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=cwd, env={**os.environ, "PYTEST_ADDOPTS": addopts},
        capture_output=True, text=True, timeout=60,
    )


def test_batch_runs_all_parameters_in_one_session(tmp_path):
    (tmp_path / "conftest.py").write_text(
        "def pytest_sessionstart(session):\n"
        "    with open('starts', 'a') as f: f.write('start\\n')\n"
    )
    (tmp_path / "test_first.py").write_text(
        "import pytest\n"
        "@pytest.mark.parametrize('n', [1, 2, 3])\n"
        "def test_positive(n): assert n > 0\n"
        "def test_other(): assert False\n"
    )
    (tmp_path / "test_second.py").write_text("def test_ok(): assert 1 + 1 == 2\n")
    run = run_cli(tmp_path, "--json", "test_first.py::test_positive", "test_second.py")
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout) == {"exit_code": 0, "tests": 4, "failures": 0, "errors": 0, "skipped": 0}
    assert (tmp_path / "starts").read_text().splitlines() == ["start"]


def test_failure_propagates_and_skip_remains_visible(tmp_path):
    (tmp_path / "test_outcomes.py").write_text(
        "import pytest\n"
        "def test_failure(): assert False, 'intentional failure'\n"
        "def test_skip(): pytest.skip('visible reason')\n"
    )
    run = run_cli(tmp_path, "--json", "test_outcomes.py")
    assert run.returncode == 1
    assert json.loads(run.stdout) == {"exit_code": 1, "tests": 2, "failures": 1, "errors": 0, "skipped": 1}
    assert "intentional failure" in run.stderr
    assert "visible reason" in run.stderr


def test_missing_node_returns_pytest_usage_error(tmp_path):
    (tmp_path / "test_example.py").write_text("def test_real(): pass\n")
    run = run_cli(tmp_path, "test_example.py::test_missing")
    assert run.returncode == 4
    assert "test_missing" in run.stderr


@pytest.mark.parametrize("args", [(), ("missing.py",), ("test_example.py::",), ("-k", "x"), ("@args",)])
def test_invalid_targets_do_not_trigger_discovery(tmp_path, args):
    (tmp_path / "test_example.py").write_text("def test_real(): pass\n")
    assert run_cli(tmp_path, *args).returncode == 2


def test_rejects_hidden_filters(tmp_path):
    (tmp_path / "test_example.py").write_text("def test_real(): pass\n")
    run = run_cli(tmp_path, "test_example.py", addopts="-k test_missing")
    assert run.returncode == 2
    assert "PYTEST_ADDOPTS" in run.stderr
