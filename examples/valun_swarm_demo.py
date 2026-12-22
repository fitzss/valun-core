"""Checkout wrapper for `valun_core.swarm_demo` (wheel execution does not need this file)."""

from valun_core.swarm_demo import main

if __name__ == "__main__":
    raise SystemExit(main())
