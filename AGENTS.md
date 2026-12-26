# Valun Core agent guide

## Fast Commands

Run these from the repository root for local feedback. Keep the full test suite
and release checks intact.

- Find the exact test with `rg -n -F -g '*.py' 'def test_weighted_length' tests sim/tests`.
  Run `python -m pytest -q tests/test_gtm_engine.py::test_weighted_length`
  to exercise every parameter without collecting unrelated modules. Use `-k`
  when you need matches across the suite.
- For a read-only WSL search, pass several files to one process, for example
  `wsl -d Ubuntu --exec grep -nH -F -- 'def test_' tests/test_gtm_engine.py tests/test_valun_cli_packaging.py`.
  Keep separate checks if you need a distinct exit code per file.
- Pass independent files or node IDs together to one `python -m pytest -q -ra`
  process. If available, `python scripts/fast_check.py --json tests/test_gtm_engine.py`
  reports counts on stdout and diagnostics on stderr. Check the exit code.
- For a new local environment, use `python scripts/fast_venv.py ../valun-dev-env`
  when available. It can seed pip offline from the bundled wheel with uv.
  Otherwise use `python -m venv ../valun-dev-env`. Keep cached installs out of release verification.
- Run `python -m pytest -q` for the complete suite and
  `python scripts/valun_gate.py --full` for release verification. Keep all
  security and protocol tests enabled.
