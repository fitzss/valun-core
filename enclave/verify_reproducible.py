#!/usr/bin/env python3
"""Audit the enclave recipe or compare two clean linux/amd64 OCI builds.

Run with --static-only for offline checks. The build script shares this
module's staging and archive code so it resolves the same manifest as CI.
"""

import argparse
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile

ALLOWED_ENV_OVERRIDES = (
    "VALUN_NODE_NAME",
    "VALUN_PUBLIC_URL",
    "VALUN_TLS_DOMAIN",
    "VALUN_KMS_KEY_RESOURCE",
    "VALUN_WIF_AUDIENCE",
    "VALUN_SEALED_STATE_GCS_BUCKET",
    "VALUN_KEEPER_INTERVAL_SEC",
    "VALUN_KEEPER_CUSHION_NANOERG",
)
POLICY = {
    "allow_cmd_override": "false",
    "log_redirect": "never",
    "allow_cgroups": "false",
    "allow_env_override": ",".join(ALLOWED_ENV_OVERRIDES),
}
FORBIDDEN = {
    # Security-critical mode, L1 anchor, Ergo RPC, TLS mode, and state-object overrides (P0-8)
    "VALUN_L1_ANCHOR_MODE",
    "VALUN_L1_VAULT_NFT_ID",
    "VALUN_L1_MIN_CONFIRMATIONS",
    "VALUN_PUBLIC_PREVIEW_ONLY",
    "VALUN_TLS_MODE",
    "VALUN_SEALED_STATE_OBJECT",
    "VALUN_ERGO_NODE_URL",
    "VALUN_ERGO_MAINNET_PRIMARY",
    "VALUN_ERGO_MAINNET_SECONDARY",
    "VALUN_ERGO_MAINNET_EXPLORER",
    # Attestation, measurement, and cryptographic-downgrade overrides
    "VALUN_ATTESTATION_AUDIENCE",
    "VALUN_EXPECTED_ENCLAVE_DIGEST",
    "VALUN_TDX_PINNED_DIGEST",
    "VALUN_ALLOW_LEGACY_VALUNENC1",
    "VALUN_ALLOW_SYNTHETIC_NIPOPOW",
    # Key, credential, and treasury overrides
    "VALUN_OWNER_COLD_PUBKEY_HEX",
    "VALUN_NODE_SEED",
    "VALUN_OPERATOR_TOKEN",
    "VALUN_ADMIN_TOKEN",
    "VALUN_RELAY_SPONSOR_SECRET_HEX",
    "VALUN_RELEASE_SIGNING_SEED_HEX",
    "VALUN_ALLOW_DEV_SHARED_COLD_SEED",
    "VALUN_OWNER_TREASURY_ADDRESS",
    "OWNER_TREASURY_ADDRESS",
    # Autonomous mainnet broadcast & internal PID-1-owned vars
    "VALUN_KEEPER_AUTOSWEEP",
    "VALUN_KEEPER_RELAY_ADVANCE",
    "VALUN_TRUST_LOCAL_PROXY_HEADER",
    "VALUN_ENCLAVE_MODE",
    "VALUN_ORIGIN_CERT",
    "VALUN_ORIGIN_KEY",
    "VALUN_DB",
    # Runtime, dynamic-linker, shell, TLS CA, and HTTP proxy injection overrides
    "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONINSPECT", "PYTHONUSERBASE",
    "PYTHONDEBUG", "PYTHONOPTIMIZE",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_CONFIG", "LD_ORIGIN_PATH", "LD_DYNAMIC_WEAK",
    "PATH", "BASH_ENV", "ENV", "IFS",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
}
PINS = {"cffi==1.17.1", "cryptography==44.0.2", "pycparser==2.22"}
DIGEST = r"sha256:[0-9a-f]{64}"
LOCK = "enclave/requirements-enclave.lock"


def require(condition, message):
    """Keep validation active even when Python is invoked with -O."""
    if not condition:
        raise ValueError(message)


def logical_lines(path):
    pending = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
        else:
            yield pending + line
            pending = ""
    require(not pending, f"Unfinished continuation in {path}")


def _split_shell_commands(script):
    """Split a RUN shell string on unquoted ;, &, &&, |, || operators."""
    lexer = shlex.shlex(script, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    current = []
    for token in lexer:
        if set(token) <= set(";&|"):
            if current:
                yield current
                current = []
        else:
            current.append(token)
    if current:
        yield current


def audit_reproducibility_static(repo_root):
    """Check the supported Dockerfile instruction forms and wheel lock offline."""
    root = Path(repo_root)
    pins = set()
    for line in logical_lines(root / LOCK):
        pin, *hashes = line.split()
        require(pin in PINS and pin not in pins, f"Unexpected or duplicate pin: {pin}")
        require(hashes and all(re.fullmatch("--hash=" + DIGEST, h) for h in hashes),
                f"Missing or malformed SHA-256 for {pin}")
        pins.add(pin)
    require(pins == PINS, f"Missing pins: {sorted(PINS - pins)}")

    labels, env, args = {}, {}, {}
    bases = []
    installed = False
    recipe = root / "enclave/Dockerfile.enclave"
    for line in logical_lines(recipe):
        instruction, *fields = shlex.split(line)
        instruction = instruction.upper()
        require(fields, f"Empty {instruction} instruction")
        if instruction == "FROM":
            image = next((f for f in fields if not f.startswith("--")), "")
            require(re.fullmatch(r"[^@\s]+@" + DIGEST, image), f"Unpinned FROM: {image}")
            bases.append(image)
            # Only the final stage's settings apply to the launched image.
            labels, env, args = {}, {}, {}
            installed = False
        elif instruction in {"ENV", "ARG", "LABEL"}:
            target = {"ENV": env, "ARG": args, "LABEL": labels}[instruction]
            for field in fields:
                key, sep, value = field.partition("=")
                require(sep, f"Expected {instruction} key=value: {field}")
                target[key] = value
        elif instruction == "RUN":
            require(not re.search(r"\b(?:apt-get|apt|apk)\b", line, re.I),
                    "Unpinned system package manager in RUN")
            for words in _split_shell_commands(line.split(None, 1)[1]):
                if words[:2] == ["pip", "install"]:
                    flags = {"--require-hashes", "--only-binary=:all:", "--no-deps",
                             "--no-compile", "--no-cache-dir"}
                    require(set(words[2:-2]) == flags and words[-2:] == ["-r", "/app/" + LOCK],
                            "Expected hash-locked binary-only pip install")
                    installed = True
                else:
                    require(not re.search(r"\bpip[0-9.]*\b.*\binstall\b", " ".join(words)),
                            "Unsupported pip install command")

    require(bases, "Missing FROM")
    require(installed, "Missing locked pip install in final stage")
    require(args.get("SOURCE_DATE_EPOCH") == "0", "Expected ARG SOURCE_DATE_EPOCH=0")
    for key, value in {"SOURCE_DATE_EPOCH": "0", "PYTHONDONTWRITEBYTECODE": "1"}.items():
        require(env.get(key) == value, f"Expected ENV {key}={value}")
    prefix = "tee.launch_policy."
    raw_overrides = labels.get(prefix + "allow_env_override", "")
    overrides = raw_overrides.split(",") if raw_overrides else []
    require(
        all(item and item == item.strip() and "*" not in item and "?" not in item for item in overrides),
        f"Malformed {prefix}allow_env_override entry",
    )
    require(len(overrides) == len(set(overrides)), f"Duplicate entries in {prefix}allow_env_override")
    forbidden_upper = {name.upper() for name in FORBIDDEN}
    forbidden = sorted(item for item in overrides if item.upper() in forbidden_upper)
    require(not forbidden, f"Forbidden launch overrides: {forbidden}")
    forbidden_baked_env = sorted(
        k for k in env if k.upper() in forbidden_upper and k.upper() != "PYTHONPATH"
    )
    require(not forbidden_baked_env, f"Forbidden baked ENV in Dockerfile: {forbidden_baked_env}")
    for key, expected in POLICY.items():
        require(labels.get(prefix + key) == expected, f"Missing or incorrect {prefix}{key}")
    return {"bases": bases, "packages": sorted(pins), "allow_env_override": overrides}


STAGED_IGNORED_PATTERNS = (
    ".git", ".venv", "__pycache__", "*.py[cod]", ".DS_Store",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".env", ".env.*",
    "*.key", "*.pem", "*.tar", "*.digest", ".valun-build.*",
)


def list_staged_source_files(root, *, exclude=("enclave/RELEASE_MEASUREMENTS.json",)):
    """Return sorted POSIX relative paths of every file staged into the enclave OCI context."""
    root = Path(root).resolve()
    excluded = set(exclude)
    collected = []

    def walk(source):
        require(not source.is_symlink() and not source.is_junction(),
                f"Linked build input: {source}")
        if source.is_dir():
            for child in sorted(source.iterdir()):
                if not any(fnmatch.fnmatchcase(child.name, pat) for pat in STAGED_IGNORED_PATTERNS):
                    walk(child)
        else:
            require(source.is_file(), f"Missing or invalid build input: {source}")
            rel = source.relative_to(root).as_posix()
            if rel not in excluded:
                collected.append(rel)

    core = root / "valun_core"
    require(core.is_dir(), "Missing valun_core/. Use a merged valun-core checkout.")
    walk(core)
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        walk(root / name)
    enclave_dir = root / "enclave"
    require(enclave_dir.is_dir(), "Missing enclave/ directory.")
    walk(enclave_dir)
    require((root / "enclave/enclave_entrypoint.py").is_file(),
            "Missing enclave/enclave_entrypoint.py")
    require((root / "enclave/valun_proof_viewer.html").is_file(),
            "Missing enclave/valun_proof_viewer.html")
    require((root / "enclave/valun_owner_cockpit.html").is_file(),
            "Missing enclave/valun_owner_cockpit.html")
    caddy = Path("infra/gcp-enclave/Caddyfile")
    require((root / caddy).resolve().is_relative_to(root), "Caddyfile outside context")
    walk(root / caddy)
    return sorted(collected)


def stage_context(root, stage, allow_stub_core, *, exclude=("enclave/RELEASE_MEASUREMENTS.json",)):
    """Copy a fixed input set without inheriting checkout metadata."""
    root = Path(root).resolve()
    ignored = STAGED_IGNORED_PATTERNS
    excluded = set(exclude)

    def copy_input(source, destination):
        require(not source.is_symlink() and not source.is_junction(),
                f"Linked build input: {source}")
        if source.is_dir():
            destination.mkdir()
            for child in sorted(source.iterdir()):
                if not any(fnmatch.fnmatchcase(child.name, pat) for pat in ignored):
                    copy_input(child, destination / child.name)
        else:
            require(source.is_file(), f"Missing or invalid build input: {source}")
            if source.relative_to(root).as_posix() not in excluded:
                shutil.copyfile(source, destination)

    stage.mkdir()
    core = root / "valun_core"
    stub = not core.exists() and allow_stub_core
    if stub:
        print("CI only: staging a nonfunctional valun_core stub", file=sys.stderr)
        (stage / "valun_core").mkdir()
        (stage / "valun_core/__init__.py").write_bytes(
            b'raise RuntimeError("CI stub cannot run valun-core")\n')
    else:
        require(core.is_dir(), "Missing valun_core/. Use a merged valun-core checkout.")
        copy_input(core, stage / "valun_core")
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        if stub and not (root / name).exists():
            (stage / name).write_bytes(b"# CI stub only\n")
        else:
            copy_input(root / name, stage / name)
    copy_input(root / "enclave", stage / "enclave")
    require((stage / "enclave/enclave_entrypoint.py").is_file(),
            "Missing enclave/enclave_entrypoint.py")
    require((stage / "enclave/valun_proof_viewer.html").is_file(),
            "Missing enclave/valun_proof_viewer.html")
    require((stage / "enclave/valun_owner_cockpit.html").is_file(),
            "Missing enclave/valun_owner_cockpit.html")
    caddy = Path("infra/gcp-enclave/Caddyfile")
    require((root / caddy).resolve().is_relative_to(root), "Caddyfile outside context")
    (stage / caddy).parent.mkdir(parents=True)
    copy_input(root / caddy, stage / caddy)
    shutil.copyfile(stage / "enclave/.dockerignore", stage / ".dockerignore")
    audit_reproducibility_static(stage)

    for path in [*stage.rglob("*"), stage]:
        executable = path.is_dir() or path.suffix == ".sh"
        if path.is_file() and not executable:
            with path.open("rb") as stream:
                executable = stream.read(2) == b"#!"
        path.chmod(0o755 if executable else 0o644)
        os.utime(path, (0, 0), follow_symlinks=False)


def archive_files(archive):
    """Map OCI paths without extracting files or following links."""
    files = {}
    for member in archive:
        path = PurePosixPath(member.name)
        require(not path.is_absolute() and ".." not in path.parts,
                f"Invalid archive path: {path}")
        if member.isdir():
            continue
        require(member.isfile() and str(path) not in files, f"Invalid or duplicate file: {path}")
        files[str(path)] = member
    return files


def stream_digest(stream):
    return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def inspect_oci_tar(tar_path):
    """Resolve a single linux/amd64 image and verify every referenced blob."""
    with Path(tar_path).open("rb") as stream:
        tar_digest = stream_digest(stream)
    with tarfile.open(tar_path, "r:*") as archive:
        files = archive_files(archive)

        def read_member(name, descriptor=None, *, layer=False):
            require(name in files, f"Missing OCI member: {name}")
            member = files[name]
            if descriptor is not None:
                require(descriptor.get("size", member.size) == member.size,
                        f"Size mismatch for {name}")
            with archive.extractfile(member) as source:
                if layer:
                    digest = stream_digest(source)
                else:
                    require(member.size <= 16 * 1024 * 1024, f"Oversized OCI metadata: {name}")
                    data = source.read()
                    digest = "sha256:" + hashlib.sha256(data).hexdigest()
            if descriptor is not None:
                require(descriptor["digest"] == digest, f"Digest mismatch for {name}")
            if layer:
                return digest
            document = json.loads(data)
            require(isinstance(document, dict), f"Invalid OCI JSON: {name}")
            return document

        def read_blob(descriptor, *, layer=False):
            require(isinstance(descriptor, dict), "Invalid OCI descriptor")
            digest = descriptor.get("digest")
            require(isinstance(digest, str) and re.fullmatch(DIGEST, digest),
                    f"Invalid OCI SHA-256 digest: {digest}")
            return read_member("blobs/" + digest.replace(":", "/"), descriptor, layer=layer)

        def matches(platform):
            require(isinstance(platform, dict), "Invalid OCI platform")
            return (platform.get("os", "linux") == "linux"
                    and platform.get("architecture", "amd64") == "amd64")

        def resolve(index, depth=0):
            require(depth < 16, "OCI index nesting too deep")
            entries = index.get("manifests")
            require(isinstance(entries, list), "Invalid OCI image index")
            for entry in entries:
                require(isinstance(entry, dict), "Invalid OCI index entry")
                if not matches(entry.get("platform", {})):
                    continue
                annotations = entry.get("annotations", {})
                require(isinstance(annotations, dict), "Invalid OCI annotations")
                if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
                    continue
                document = read_blob(entry)
                if "manifests" in document:
                    yield from resolve(document, depth + 1)
                else:
                    config = document.get("config")
                    if matches(read_blob(config)):
                        yield entry["digest"], config["digest"], document.get("layers")

        images = list(resolve(read_member("index.json")))
        require(len(images) == 1, f"Expected one linux/amd64 image, found {len(images)}")
        manifest_digest, config_digest, layers = images[0]
        require(isinstance(layers, list), "Invalid OCI layers")
        return {
            "tar_digest": tar_digest,
            "manifest_digest": manifest_digest,
            "config_digest": config_digest,
            "layer_digests": [read_blob(layer, layer=True) for layer in layers],
        }


def finalize_oci(raw, output):
    """Make tar framing deterministic while preserving all exported file contents."""
    # BuildKit's timestamp rewrite applies to image layers. The outer archive
    # can still have exporter-specific ordering, uid/gid, mtimes and PAX headers.
    normalized = raw.with_name(raw.name + ".normalized")
    with tarfile.open(raw, "r:") as source, tarfile.open(
        normalized, "x", format=tarfile.USTAR_FORMAT
    ) as target:
        for name, member in sorted(archive_files(source).items()):
            header = tarfile.TarInfo(name)
            header.size = member.size
            header.mode = 0o644
            header.uid = header.gid = header.mtime = 0
            with source.extractfile(member) as stream:
                target.addfile(header, stream)
    digest = inspect_oci_tar(normalized)["manifest_digest"]
    sidecar = raw.with_name(raw.name + ".digest")
    with sidecar.open("xb") as stream:
        stream.write((digest + "\n").encode("ascii"))
    normalized.replace(output)
    sidecar.replace(str(output) + ".digest")
    return digest


class DockerUnavailable(RuntimeError):
    """Docker CLI, daemon or Buildx plugin unavailable."""


def verify_double_build(repo_root, allow_stub_core=False):
    """Run two independent --no-cache builds and compare the actual archives."""
    root = Path(repo_root).resolve()
    for command in (["docker", "buildx", "version"], ["docker", "info"]):
        try:
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, text=True, timeout=30)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            detail = exc.stderr.strip() if isinstance(exc, subprocess.CalledProcessError) else exc
            raise DockerUnavailable(f"{' '.join(command)} unavailable: {detail}") from exc

    script = root / "enclave/build_reproducible.sh"
    reports = []
    with tempfile.TemporaryDirectory(prefix=".valun-build.", dir=root) as work:
        for number in (1, 2):
            output = Path(work) / f"build-{number}.oci.tar"
            command = ["bash", str(script), "--context", str(root), "--out", str(output)]
            if allow_stub_core:
                command.append("--allow-stub-core")
            # Keep stdout reserved for the CLI's machine-readable report.
            subprocess.run(command, check=True, stdout=sys.stderr,
                           env={**os.environ, "PYTHON": sys.executable})
            report = inspect_oci_tar(output)
            recorded = Path(str(output) + ".digest").read_text(encoding="ascii").strip()
            require(recorded == report["manifest_digest"], f"Incorrect sidecar for build {number}")
            reports.append(report)

    first, second = reports
    differences = [f"{key}: {value} != {second[key]}"
                   for key, value in first.items() if value != second[key]]
    require(not differences, "Builds differ: " + ", ".join(differences))
    return reports


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--static-only", action="store_true", help="Skip Docker builds")
    parser.add_argument("--allow-stub-core", action="store_true",
                        help="Permit a nonfunctional CI stub when valun_core is missing")
    parser.add_argument("--json", action="store_true", help="Write a JSON result to stdout")
    helpers = parser.add_subparsers(dest="helper", title="Build script helpers")
    stage = helpers.add_parser("stage", help="Prepare a fresh build context")
    stage.add_argument("directory", type=Path)
    finalize = helpers.add_parser("finalize", help="Package and inspect a BuildKit export")
    finalize.add_argument("raw", type=Path)
    finalize.add_argument("output", type=Path)
    args = parser.parse_args(argv)

    result = {"status": "PASS"}
    code = 0
    try:
        require(sys.version_info >= (3, 12), "Python 3.12 or later required")
        root = args.repo_root.resolve()
        if args.helper == "stage":
            stage_context(root, args.directory, args.allow_stub_core)
            return 0
        if args.helper == "finalize":
            print(finalize_oci(args.raw, args.output))
            return 0

        result["static"] = audit_reproducibility_static(root)
        if not args.static_only:
            result["builds"] = verify_double_build(root, args.allow_stub_core)
    except DockerUnavailable as exc:
        result.update(status="UNAVAILABLE", error=str(exc))
        code = 2
    except (ValueError, OSError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        result.update(status="FAIL", error=str(exc))
        code = 1

    if args.json:
        print(json.dumps(result, sort_keys=True))
    elif code:
        print(f"{result['status']}: {result['error']}", file=sys.stderr)
    elif args.static_only:
        print("PASS: static reproducibility audit")
    else:
        print("PASS: static audit and byte-identical OCI builds")
        print(json.dumps(result["builds"][0], indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
