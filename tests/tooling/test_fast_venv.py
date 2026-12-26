"""Exercise real local venv creation with the host Python's bundled pip."""

import ensurepip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "fast_venv.py"


def run_cli(target, **settings):
    return subprocess.run(
        [sys.executable, str(SCRIPT), target], env={**os.environ, **settings},
        capture_output=True, text=True, timeout=120,
    )


def inspect_env(target):
    python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    probe = """
import importlib.metadata, json, pathlib, pip, sys
print(json.dumps([
    pathlib.Path(sys.prefix).samefile(sys.argv[1]),
    sys.prefix != sys.base_prefix,
    sys.version,
    pip.__version__,
    sorted((d.name, d.version) for d in importlib.metadata.distributions()),
]))
"""
    return json.loads(subprocess.check_output([python, "-I", "-c", probe, target], text=True))


def test_same_isolated_pip_with_or_without_uv(tmp_path):
    fallback = tmp_path / "stdlib only"
    result = run_cli(fallback, PATH="")
    assert result.returncode == 0, result.stderr
    assert "via venv" in result.stdout
    expected = [True, True, sys.version, ensurepip.version(), [["pip", ensurepip.version()]]]
    assert inspect_env(fallback) == expected

    fresh = tmp_path / "new venv"
    result = run_cli(fresh)
    assert result.returncode == 0, result.stderr
    wheel = Path(ensurepip.__file__).parent / "_bundled" / f"pip-{ensurepip.version()}-py3-none-any.whl"
    if shutil.which("uv") and wheel.is_file():
        assert "via uv" in result.stdout
    assert inspect_env(fresh) == expected


def test_existing_directory_is_untouched(tmp_path):
    marker = tmp_path / "marker"
    marker.write_text("keep")
    result = run_cli(tmp_path)
    assert result.returncode == 2
    assert "Refusing to reuse" in result.stderr
    assert list(tmp_path.iterdir()) == [marker]
    assert marker.read_text() == "keep"
