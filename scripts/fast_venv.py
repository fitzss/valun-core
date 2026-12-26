"""Create a fresh local development venv seeded with this Python's bundled pip.

When uv is available its normal cache may hardlink files. Avoid editing installed
files in place. Use the standard cold environment for release verification.
"""

import argparse
import ensurepip
import os
from pathlib import Path
import shutil
import subprocess
import venv


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path, help="New directory under an existing parent")
    target = parser.parse_args().target.absolute()
    try:
        target.mkdir()  # Exclusive creation also rejects dangling symlinks.
    except FileExistsError:
        parser.error(f"Refusing to reuse an existing path: {target}")

    version = ensurepip.version()
    wheel = Path(ensurepip.__file__).parent / "_bundled" / f"pip-{version}-py3-none-any.whl"
    uv = shutil.which("uv")
    use_cache = uv is not None and wheel.is_file()
    venv.create(target, with_pip=not use_cache, symlinks=os.name != "nt")
    python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if use_cache:
        # Don't let ambient uv settings redirect installation outside the new venv.
        cache_options = {"UV_CACHE_DIR", "UV_LINK_MODE", "UV_NO_CACHE"}
        env = {k: v for k, v in os.environ.items() if not k.startswith("UV_") or k in cache_options}
        subprocess.run(
            [uv, "pip", "install", "--no-config", "--offline", "--no-index", "--python", python, wheel],
            env=env, check=True,
        )
    installed = subprocess.check_output(
        [python, "-I", "-c", "import pip; print(pip.__version__)"], text=True,
    ).strip()
    if installed != version:
        raise SystemExit(f"Expected pip {version}, found {installed}")
    print(f"{python} (pip {installed}, via {'uv' if use_cache else 'venv'})")


if __name__ == "__main__":
    main()
