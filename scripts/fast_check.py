"""Batch explicit local pytest targets. Release verification still requires valun_gate.py --full."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--json", action="store_true", help="Print counts to stdout and pytest diagnostics to stderr")
    parser.add_argument("targets", nargs="+", metavar="FILE[::NODE]", help="Python test file or node ID")
    args = parser.parse_args()
    if os.environ.get("PYTEST_ADDOPTS", "").strip():
        parser.error("Unset PYTEST_ADDOPTS to avoid implicit test selection or early exit")

    targets = []
    for target in args.targets:
        filename, sep, node = target.partition("::")
        path = Path(filename)
        if path.suffix != ".py" or not path.is_file() or (sep and not all(node.split("::"))):
            parser.error(f"Expected an existing .py file or node ID, got {target!r}")
        # An absolute path cannot be parsed as a pytest option or @argument file.
        targets.append(str(path.absolute()) + sep + node)

    cmd = [sys.executable, "-m", "pytest", "-q", "-ra"]
    if not args.json:
        return subprocess.run(cmd + targets).returncode

    with tempfile.TemporaryDirectory(prefix="fast-check-") as tmp:
        report = Path(tmp) / "results.xml"
        rc = subprocess.run(cmd + [f"--junitxml={report}", *targets], stdout=sys.stderr).returncode
        result = {"exit_code": rc}
        # A usage error or interrupted run can exit before pytest writes XML.
        if report.is_file():
            suite = ET.parse(report).find("testsuite")
            for field in ("tests", "failures", "errors", "skipped"):
                result[field] = int(suite.attrib[field])
        print(json.dumps(result))
        return rc


if __name__ == "__main__":
    raise SystemExit(main())
