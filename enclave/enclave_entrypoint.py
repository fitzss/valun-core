"""PID 1 for the pinned Confidential Space workload."""
import ipaddress
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading
from typing import Final, Mapping
from urllib.parse import urlsplit

sys.path.insert(0, "/app")
from enclave import kms_seal as seal  # noqa: E402
from valun_core.ergo_mainnet import CANONICAL_MAINNET_DARK_BANK_NFT_ID  # noqa: E402
from valun_core.pq_hybrid_envelope import derive_hybrid_keypair_from_seed  # noqa: E402
from valun_core.treasury import OWNER_TREASURY_PUBKEY_HEX  # noqa: E402


class ForbiddenEnvOverrideError(ValueError):
    """Raised fail-closed when a forbidden or malformed host env override is present in production."""


# P0-8: Immutable security parameters pinned inside the measured enclave image.
PINNED_OWNER_COLD_PUBKEY_HEX: Final[str] = OWNER_TREASURY_PUBKEY_HEX
PINNED_L1_VAULT_NFT_ID: Final[str] = CANONICAL_MAINNET_DARK_BANK_NFT_ID
PINNED_L1_ANCHOR_MODE: Final[str] = "strict"
PINNED_L1_MIN_CONFIRMATIONS: Final[int] = 2
PINNED_SEALED_STATE_OBJECT: Final[str] = "valun.db.enc"
PINNED_TLS_MODE: Final[str] = "origin"
DEFAULT_TLS_DOMAIN: Final[str] = "enclave.valun.tech"

# Exact allowlist of strictly safe operational/deployment overrides permitted in production.
# Must remain in 1-to-1 sync with enclave/Dockerfile.enclave tee.launch_policy.allow_env_override.
ALLOWED_PRODUCTION_ENV_OVERRIDES: Final[frozenset[str]] = frozenset({
    "VALUN_NODE_NAME",
    "VALUN_PUBLIC_URL",
    "VALUN_TLS_DOMAIN",
    "VALUN_KMS_KEY_RESOURCE",
    "VALUN_WIF_AUDIENCE",
    "VALUN_SEALED_STATE_GCS_BUCKET",
    "VALUN_KEEPER_INTERVAL_SEC",
    "VALUN_KEEPER_CUSHION_NANOERG",
})

# Security-critical host overrides explicitly forbidden in production enclave startup.
# In addition, production enforces default-deny for ANY VALUN_* / TEE_ENV_* / tee-env-* variable
# not listed in ALLOWED_PRODUCTION_ENV_OVERRIDES.
FORBIDDEN_PRODUCTION_ENV_VARS: Final[frozenset[str]] = frozenset({
    # L1 boot-anchor & Ergo RPC / quorum oracle overrides
    "VALUN_L1_ANCHOR_MODE",
    "VALUN_L1_VAULT_NFT_ID",
    "VALUN_L1_MIN_CONFIRMATIONS",
    "VALUN_ERGO_NODE_URL",
    "VALUN_ERGO_MAINNET_PRIMARY",
    "VALUN_ERGO_MAINNET_SECONDARY",
    "VALUN_ERGO_MAINNET_EXPLORER",
    # Execution mode, TLS mode, and sealed-state object overrides
    "VALUN_PUBLIC_PREVIEW_ONLY",
    "VALUN_TLS_MODE",
    "VALUN_SEALED_STATE_OBJECT",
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
    # Python, dynamic-linker, and shell code-injection overrides
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONUSERBASE",
    "PYTHONDEBUG",
    "PYTHONOPTIMIZE",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_CONFIG",
    "LD_ORIGIN_PATH",
    "LD_DYNAMIC_WEAK",
    "BASH_ENV",
    "ENV",
    "IFS",
    # TLS CA trust-store & outbound HTTP proxy MITM overrides
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
})
_FORBIDDEN_PRODUCTION_ENV_UPPER: Final[frozenset[str]] = frozenset(
    name.upper() for name in FORBIDDEN_PRODUCTION_ENV_VARS
)

_NODE_NAME_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
_FQDN_RE: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+",
    re.ASCII,
)
_KMS_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"projects/[A-Za-z0-9][A-Za-z0-9.-]{0,127}/locations/[A-Za-z0-9_-]{1,64}/"
    r"keyRings/[A-Za-z0-9_-]{1,64}/cryptoKeys/[A-Za-z0-9_-]{1,64}",
    re.ASCII,
)
_WIF_AUDIENCE_RE: Final[re.Pattern[str]] = re.compile(
    r"//iam\.googleapis\.com/projects/[0-9]{1,20}/locations/global/"
    r"workloadIdentityPools/[A-Za-z0-9_-]{1,64}/providers/[A-Za-z0-9_-]{1,64}",
    re.ASCII,
)
_GCS_BUCKET_RE: Final[re.Pattern[str]] = re.compile(r"[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]", re.ASCII)
_KEEPER_INTERVAL_RE: Final[re.Pattern[str]] = re.compile(r"[0-9]+(?:\.[0-9]+)?", re.ASCII)
_DIGITS_RE: Final[re.Pattern[str]] = re.compile(r"[0-9]+", re.ASCII)

_KEEPER_INTERVAL_MIN_SEC: Final[float] = 30.0
_KEEPER_INTERVAL_MAX_SEC: Final[float] = 86400.0
_KEEPER_CUSHION_MIN_NANOERG: Final[int] = 1_000_000
_KEEPER_CUSHION_MAX_NANOERG: Final[int] = 100_000_000_000

_SAFE_CHILD_BASE_ENV_KEYS: Final[tuple[str, ...]] = (
    "PATH",
    "TZ",
    "LC_ALL",
    "LANG",
    "PYTHONHASHSEED",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONUNBUFFERED",
    "PYTHONPATH",
)
_SAFE_NODE_OPERATIONAL_KEYS: Final[tuple[str, ...]] = (
    "VALUN_NODE_NAME",
    "VALUN_PUBLIC_URL",
    "VALUN_TLS_DOMAIN",
    "VALUN_KEEPER_INTERVAL_SEC",
    "VALUN_KEEPER_CUSHION_NANOERG",
)


def _check_clean_env_value(name: str, value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 512 or value != value.strip():
        raise ForbiddenEnvOverrideError(f"Empty, oversized, or whitespace-padded value for {name}")
    if not value.isascii() or "," in value or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ForbiddenEnvOverrideError(f"Disallowed characters in {name}")
    return value


def _validate_fqdn(hostname: str, *, field: str) -> str:
    _check_clean_env_value(field, hostname)
    if len(hostname) > 253 or not _FQDN_RE.fullmatch(hostname):
        raise ForbiddenEnvOverrideError(f"Invalid DNS hostname in {field}")
    lower = hostname.lower()
    if lower == "localhost" or lower.endswith((".localhost", ".local", ".internal")):
        raise ForbiddenEnvOverrideError(f"Non-public hostname forbidden in {field}")
    # Reject numeric TLDs / IPv4 literals
    if lower.rsplit(".", 1)[-1].isdigit():
        raise ForbiddenEnvOverrideError(f"IP or numeric TLD forbidden in {field}")
    try:
        ipaddress.ip_address(lower)
    except ValueError:
        pass
    else:
        raise ForbiddenEnvOverrideError(f"IP literal forbidden in {field}")
    return hostname


def _validate_public_url(url: str) -> tuple[str, str]:
    _check_clean_env_value("VALUN_PUBLIC_URL", url)
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise ForbiddenEnvOverrideError("VALUN_PUBLIC_URL must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise ForbiddenEnvOverrideError("VALUN_PUBLIC_URL must not contain userinfo")
    if parsed.path or parsed.query or parsed.fragment:
        raise ForbiddenEnvOverrideError("VALUN_PUBLIC_URL must be an origin without path, query, or fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ForbiddenEnvOverrideError("Invalid port in VALUN_PUBLIC_URL") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ForbiddenEnvOverrideError("Port out of range in VALUN_PUBLIC_URL")
    host = parsed.hostname or ""
    _validate_fqdn(host, field="VALUN_PUBLIC_URL")
    expected_netloc = f"{host.lower()}:{port}" if port is not None else host.lower()
    if parsed.netloc.lower() != expected_netloc:
        raise ForbiddenEnvOverrideError("Non-canonical netloc in VALUN_PUBLIC_URL")
    return url, host.lower()


def is_production_mode(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    return bool(
        source.get("VALUN_KMS_KEY_RESOURCE")
        or source.get("VALUN_WIF_AUDIENCE")
        or source.get("VALUN_ENCLAVE_MODE")
        or Path(seal.TEE_SOCKET).exists()
    )


def validate_production_env(
    env: Mapping[str, str] | None = None,
    *,
    in_tee: bool | None = None,
) -> dict[str, str]:
    """Fail-closed startup validation for production enclave environment variables.

    Rejects all security-critical overrides (mode, L1 anchor, Ergo RPC, TLS mode, state object,
    attestation, measurement, key/credential, downgrade, and runtime/TLS/proxy injection vars),
    enforces default-deny on unapproved VALUN_* and tee-env-* keys, and validates every allowed
    operational variable strictly before PID 1 initializes sealed storage or launches children.
    """
    source = os.environ if env is None else env
    tee_active = Path(seal.TEE_SOCKET).exists() if in_tee is None else bool(in_tee)

    # 1. Fail closed on explicit denylist, raw tee-env-* leakage, and default-deny VALUN_*.
    for raw_key, raw_val in source.items():
        upper_key = raw_key.upper()
        lower_key = raw_key.lower()
        if upper_key in _FORBIDDEN_PRODUCTION_ENV_UPPER:
            raise ForbiddenEnvOverrideError(f"Forbidden production environment override: {raw_key}")
        if lower_key.startswith("tee-env-") or upper_key.startswith("TEE_ENV_"):
            raise ForbiddenEnvOverrideError(f"Raw TEE metadata variable is forbidden in production: {raw_key}")
        if upper_key.startswith("VALUN_") and raw_key not in ALLOWED_PRODUCTION_ENV_OVERRIDES:
            raise ForbiddenEnvOverrideError(f"Unapproved VALUN_* environment override in production: {raw_key}")
        if upper_key == "PYTHONPATH" and tee_active and raw_val != "/app":
            raise ForbiddenEnvOverrideError("Unexpected PYTHONPATH override inside TEE enclave")

    # 2. Require and strictly validate KMS and WIF infrastructure bindings.
    key = source.get("VALUN_KMS_KEY_RESOURCE")
    audience = source.get("VALUN_WIF_AUDIENCE")
    if not (key and audience):
        raise ValueError("Both KMS and WIF configuration are required")
    _check_clean_env_value("VALUN_KMS_KEY_RESOURCE", key)
    if ".." in key or not _KMS_KEY_RE.fullmatch(key):
        raise ForbiddenEnvOverrideError("Invalid VALUN_KMS_KEY_RESOURCE")
    _check_clean_env_value("VALUN_WIF_AUDIENCE", audience)
    if not _WIF_AUDIENCE_RE.fullmatch(audience):
        raise ForbiddenEnvOverrideError("Invalid VALUN_WIF_AUDIENCE")

    # 3. Validate pinned owner cold pubkey sanity (image-measured constant, never host-supplied).
    if not re.fullmatch(r"(?:02|03)[0-9a-f]{64}", PINNED_OWNER_COLD_PUBKEY_HEX, re.ASCII):
        raise RuntimeError("Pinned owner cold pubkey is malformed")

    # 4. Require and strictly validate VALUN_NODE_NAME and VALUN_PUBLIC_URL (+ VALUN_TLS_DOMAIN match).
    if "VALUN_NODE_NAME" not in source:
        raise ValueError("VALUN_NODE_NAME is required in production enclave mode")
    node_name = _check_clean_env_value("VALUN_NODE_NAME", source["VALUN_NODE_NAME"])
    if not _NODE_NAME_RE.fullmatch(node_name):
        raise ForbiddenEnvOverrideError("Invalid VALUN_NODE_NAME")

    if "VALUN_PUBLIC_URL" not in source:
        raise ValueError("VALUN_PUBLIC_URL is required in production enclave mode")
    url, url_host = _validate_public_url(source["VALUN_PUBLIC_URL"])

    if "VALUN_TLS_DOMAIN" in source:
        tls_domain = _validate_fqdn(source["VALUN_TLS_DOMAIN"], field="VALUN_TLS_DOMAIN")
        if tls_domain.lower() != url_host:
            raise ForbiddenEnvOverrideError("VALUN_TLS_DOMAIN must match VALUN_PUBLIC_URL host")
    else:
        tls_domain = url_host

    validated: dict[str, str] = {
        "VALUN_KMS_KEY_RESOURCE": key,
        "VALUN_WIF_AUDIENCE": audience,
        "VALUN_NODE_NAME": node_name,
        "VALUN_PUBLIC_URL": url,
        "VALUN_TLS_DOMAIN": tls_domain,
    }

    # 5. Strictly validate optional allowed operational variables when present.
    if "VALUN_SEALED_STATE_GCS_BUCKET" in source:
        bucket = _check_clean_env_value("VALUN_SEALED_STATE_GCS_BUCKET", source["VALUN_SEALED_STATE_GCS_BUCKET"])
        if ".." in bucket or not _GCS_BUCKET_RE.fullmatch(bucket):
            raise ForbiddenEnvOverrideError("Invalid VALUN_SEALED_STATE_GCS_BUCKET")
        validated["VALUN_SEALED_STATE_GCS_BUCKET"] = bucket

    if "VALUN_KEEPER_INTERVAL_SEC" in source:
        raw_interval = _check_clean_env_value("VALUN_KEEPER_INTERVAL_SEC", source["VALUN_KEEPER_INTERVAL_SEC"])
        if not _KEEPER_INTERVAL_RE.fullmatch(raw_interval):
            raise ForbiddenEnvOverrideError("Invalid VALUN_KEEPER_INTERVAL_SEC")
        interval = float(raw_interval)
        if not math.isfinite(interval) or not (_KEEPER_INTERVAL_MIN_SEC <= interval <= _KEEPER_INTERVAL_MAX_SEC):
            raise ForbiddenEnvOverrideError("VALUN_KEEPER_INTERVAL_SEC outside safe bounds [30, 86400]")
        validated["VALUN_KEEPER_INTERVAL_SEC"] = raw_interval

    if "VALUN_KEEPER_CUSHION_NANOERG" in source:
        raw_cushion = _check_clean_env_value("VALUN_KEEPER_CUSHION_NANOERG", source["VALUN_KEEPER_CUSHION_NANOERG"])
        if not _DIGITS_RE.fullmatch(raw_cushion):
            raise ForbiddenEnvOverrideError("Invalid VALUN_KEEPER_CUSHION_NANOERG")
        cushion = int(raw_cushion)
        if not (_KEEPER_CUSHION_MIN_NANOERG <= cushion <= _KEEPER_CUSHION_MAX_NANOERG):
            raise ForbiddenEnvOverrideError("VALUN_KEEPER_CUSHION_NANOERG outside safe bounds")
        validated["VALUN_KEEPER_CUSHION_NANOERG"] = raw_cushion

    return validated


def ram_directory(production):
    shm = Path("/dev/shm")
    if not shm.is_dir():
        if not production:
            return Path(tempfile.mkdtemp(prefix="valun-"))
        for candidate in ("/run", "/tmp"):
            if seal.tmpfs_mount(candidate):
                return Path(tempfile.mkdtemp(prefix="valun-", dir=candidate))
        raise RuntimeError("Production requires a private directory on tmpfs")
    if production and not seal.tmpfs_mount(shm):
        raise RuntimeError("Expected tmpfs at /dev/shm")
    directory = shm / "valun"
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != os.geteuid():
        raise RuntimeError("Unsafe RAM directory")
    directory.chmod(0o700)
    return directory


class State:
    def __init__(self, db, url, audience, key):
        if any(k.upper() == "VALUN_ALLOW_LEGACY_VALUNENC1" for k in os.environ):
            raise ForbiddenEnvOverrideError("VALUN_ALLOW_LEGACY_VALUNENC1 is forbidden in production enclave mode")
        self.db = db
        self.audience = audience
        self.bucket = os.environ["VALUN_SEALED_STATE_GCS_BUCKET"]
        self.name = os.getenv("VALUN_SEALED_STATE_OBJECT", PINNED_SEALED_STATE_OBJECT)
        if (
            not self.name
            or self.name == seal.SEED_OBJECT
            or self.name.startswith("origin/")
            or self.name.startswith("/")
            or ".." in self.name
            or not self.bucket
            or ".." in self.bucket
            or not _GCS_BUCKET_RE.fullmatch(self.bucket)
        ):
            raise ValueError("Invalid state location")
        self.aad = ("valun-enclave-sqlite/1:" + url).encode()
        token = seal.access_token(audience)
        blob, self.generation = seal.gcs_read(token, self.bucket, self.name)
        self.seed = seal.unseal_or_initialize_master_seed(
            token, key, url, bucket=self.bucket, allow_create=blob is None)
        self.dek = seal.derive_state_dek(self.seed)
        self.pq_keypair = derive_hybrid_keypair_from_seed(self.seed)
        # Check dependencies before accepting traffic, including on first boot.
        seal.seal_bytes_pq(b"", self.dek, self.pq_keypair, aad=self.aad)
        seal.seal_bytes_aesgcm(b"", self.dek, aad=self.aad)
        if blob is not None:
            seal.restore_sqlite_snapshot(
                blob,
                db,
                self.dek,
                self.aad,
                pq_keypair=self.pq_keypair,
                require_pq=True,
                allow_legacy_valunenc1=False,
            )

    def checkpoint(self):
        if self.db.is_file():
            blob = seal.sqlite_snapshot(
                self.db,
                self.dek,
                self.aad,
                pq_public_key=self.pq_keypair,
            )
            self.generation = seal.gcs_write(
                seal.access_token(self.audience), self.bucket, self.name, blob, self.generation)


def prepare_origin(state, ram, env):
    """Retrieve the separate origin envelope only in the approved workload."""
    if state is None:
        raise RuntimeError("Origin TLS requires sealed storage")
    token = seal.access_token(state.audience)
    aad = b"valun-origin/1:" + env["VALUN_TLS_DOMAIN"].encode("ascii")

    def read(name):
        blob, _ = seal.gcs_read(token, state.bucket, "origin/" + name)
        if not blob:
            raise RuntimeError("Missing origin material")
        return blob

    dek = seal.kms_decrypt_seed(token, env["VALUN_KMS_KEY_RESOURCE"], read("dek.kms"), aad)
    for name, field in (("cert", "VALUN_ORIGIN_CERT"), ("key", "VALUN_ORIGIN_KEY")):
        data = seal.unseal_bytes_aesgcm(read(name + ".enc"), dek, aad=aad + b"/" + name.encode())
        path = ram / ("origin." + name)
        seal._write_private(path, data)
        env[field] = str(path)


def _resolve_tls_domain(env: Mapping[str, str]) -> str:
    explicit = env.get("VALUN_TLS_DOMAIN")
    if explicit:
        return _validate_fqdn(explicit, field="VALUN_TLS_DOMAIN")
    public_url = env.get("VALUN_PUBLIC_URL")
    if public_url:
        _, host = _validate_public_url(public_url)
        return host
    return DEFAULT_TLS_DOMAIN


def _build_production_base_env(ram: Path) -> dict[str, str]:
    base = {k: os.environ[k] for k in _SAFE_CHILD_BASE_ENV_KEYS if k in os.environ}
    base["TMPDIR"] = str(ram)
    base["SQLITE_TMPDIR"] = str(ram)
    return base


def supervise(state, command, ram, tls_mode):
    if state is not None and tls_mode != "origin":
        raise RuntimeError("Origin TLS is required")
    stop = threading.Event()
    failed = threading.Event()
    children = []
    worker = None

    def periodic():
        while not stop.wait(60):
            try:
                state.checkpoint()
            except Exception:
                # Includes generation mismatch. Never retry against a newer generation.
                failed.set()
                stop.set()
                return

    def shutdown(signum, frame):
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, shutdown)
    try:
        if state is not None:
            base_env = _build_production_base_env(ram)
            tls_domain = _resolve_tls_domain(os.environ)
            caddy_env = dict(
                base_env,
                VALUN_TLS_DOMAIN=tls_domain,
                VALUN_KMS_KEY_RESOURCE=os.environ["VALUN_KMS_KEY_RESOURCE"],
                XDG_DATA_HOME=str(ram / "data"),
                XDG_CONFIG_HOME=str(ram / "config"),
                HOME=str(ram),
            )
            prepare_origin(state, ram, caddy_env)
            caddy_env.pop("VALUN_KMS_KEY_RESOURCE", None)
            children.append(subprocess.Popen(
                ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
                env=caddy_env))
            node_env = dict(base_env)
            for key in _SAFE_NODE_OPERATIONAL_KEYS:
                val = os.environ.get(key)
                if val is not None:
                    node_env[key] = val
            node_env["VALUN_TLS_DOMAIN"] = tls_domain
            if "VALUN_PUBLIC_URL" in node_env:
                node_env["VALUN_ATTESTATION_AUDIENCE"] = node_env["VALUN_PUBLIC_URL"]
            node_env["VALUN_TRUST_LOCAL_PROXY_HEADER"] = "1"
            node_env["VALUN_ENCLAVE_MODE"] = "1"
            node_env["VALUN_L1_ANCHOR_MODE"] = PINNED_L1_ANCHOR_MODE
            node_env["VALUN_L1_VAULT_NFT_ID"] = PINNED_L1_VAULT_NFT_ID
            node_env["VALUN_L1_MIN_CONFIRMATIONS"] = str(PINNED_L1_MIN_CONFIRMATIONS)
            node_env["VALUN_NODE_SEED"] = state.seed.hex()
            del state.seed
        else:
            child_env = dict(os.environ, TMPDIR=str(ram), SQLITE_TMPDIR=str(ram))
            child_env.pop("VALUN_NODE_SEED", None)
            if tls_mode != "off":
                if not re.fullmatch(r"[A-Za-z0-9.-]+", child_env.get("VALUN_TLS_DOMAIN", DEFAULT_TLS_DOMAIN)):
                    raise ValueError("Invalid TLS hostname")
                caddy_env = dict(child_env, XDG_DATA_HOME=str(ram / "data"),
                                 XDG_CONFIG_HOME=str(ram / "config"), HOME=str(ram))
                prepare_origin(state, ram, caddy_env)
                children.append(subprocess.Popen(
                    ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
                    env=caddy_env))
            node_env = child_env.copy()
            if tls_mode != "off":
                node_env["VALUN_TRUST_LOCAL_PROXY_HEADER"] = "1"
        children.append(subprocess.Popen(command, env=node_env, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL))
        node_env.clear()
        if state:
            worker = threading.Thread(target=periodic, name="encrypted-checkpoint")
            worker.start()
        while not stop.wait(0.5):
            if any(child.poll() is not None for child in children):
                failed.set()
                break
    finally:
        stop.set()
        for child in children:
            if child.poll() is None:
                child.terminate()
        for child in children:
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if worker:
            worker.join()
            state.checkpoint()
    return int(failed.is_set())


def main():
    os.umask(0o077)
    if sys.platform == "linux":
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    production = is_production_mode(os.environ)
    if production:
        try:
            validated = validate_production_env(os.environ)
        finally:
            os.environ.pop("VALUN_NODE_SEED", None)
        key = validated["VALUN_KMS_KEY_RESOURCE"]
        audience = validated["VALUN_WIF_AUDIENCE"]
        url = validated["VALUN_PUBLIC_URL"]
        node_name = validated["VALUN_NODE_NAME"]
        owner_cold_pk = PINNED_OWNER_COLD_PUBKEY_HEX
        tls_mode = PINNED_TLS_MODE
    else:
        os.environ.pop("VALUN_NODE_SEED", None)
        key = None
        audience = None
        url = os.environ["VALUN_PUBLIC_URL"]
        node_name = os.environ["VALUN_NODE_NAME"]
        owner_cold_pk = os.getenv("VALUN_OWNER_COLD_PUBKEY_HEX", "").strip()
        tls_mode = os.getenv("VALUN_TLS_MODE") or "off"
    ram = ram_directory(production)
    db = ram / "valun.db"
    if any(ram.glob("valun.db*")):
        raise RuntimeError("Expected a fresh RAM directory")
    state = State(db, url, audience, key) if production else None
    command = [sys.executable, "-I", "-m", "valun_core", "node", "start",
               "--name", node_name, "--host", "127.0.0.1",
               "--port", "8080", "--public-url", url, "--acceptance-house", "--db", str(db)]
    if owner_cold_pk:
        command.extend(["--owner-pubkey", owner_cold_pk])
    return supervise(state, command, ram, tls_mode)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Do not expose request bodies, credentials or exception messages.
        print(f"Enclave stopped ({type(exc).__name__})", file=sys.stderr)
        sys.exit(1)
