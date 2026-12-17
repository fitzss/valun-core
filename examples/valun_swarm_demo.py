#!/usr/bin/env python3
"""Isolated-mode (`python -I`) CLI entrypoint delegating to packaged `valun_core.swarm_demo`."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from valun_core.swarm_demo import main, run_swarm_demo  # noqa: E402, F401


if __name__ == "__main__":
    raise SystemExit(main())
