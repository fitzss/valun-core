"""Allow `python -m valun_core <cmd>` invocation in any environment (including locked-down Windows WDAC)."""

from .valun_cli import main

if __name__ == "__main__":
    raise SystemExit(main())
