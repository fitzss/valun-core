"""PID 1 for the pinned Confidential Space workload."""
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, "/app")
from enclave import kms_seal as seal  # noqa: E402
from valun_core.pq_hybrid_envelope import derive_hybrid_keypair_from_seed  # noqa: E402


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
        self.db = db
        self.audience = audience
        self.bucket = os.environ["VALUN_SEALED_STATE_GCS_BUCKET"]
        self.name = os.getenv("VALUN_SEALED_STATE_OBJECT", "valun.db.enc")
        if not self.name or self.name == seal.SEED_OBJECT or self.name.startswith("origin/") or not self.bucket:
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
            allow_legacy = os.getenv("VALUN_ALLOW_LEGACY_VALUNENC1", "").strip().lower() in ("1", "true", "yes")
            seal.restore_sqlite_snapshot(
                blob,
                db,
                self.dek,
                self.aad,
                pq_keypair=self.pq_keypair,
                require_pq=not allow_legacy,
                allow_legacy_valunenc1=allow_legacy,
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
        child_env = dict(os.environ, TMPDIR=str(ram), SQLITE_TMPDIR=str(ram))
        child_env.pop("VALUN_NODE_SEED", None)
        if tls_mode != "off":
            if not re.fullmatch(r"[A-Za-z0-9.-]+", child_env.get("VALUN_TLS_DOMAIN", "enclave.valun.tech")):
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
        if state:
            node_env["VALUN_ENCLAVE_MODE"] = "1"
            node_env["VALUN_NODE_SEED"] = state.seed.hex()
            del state.seed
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
    os.environ.pop("VALUN_NODE_SEED", None)
    key = os.getenv("VALUN_KMS_KEY_RESOURCE")
    audience = os.getenv("VALUN_WIF_AUDIENCE")
    production = bool(key or audience or Path(seal.TEE_SOCKET).exists())
    if production and not (key and audience):
        raise ValueError("Both KMS and WIF configuration are required")
    owner_cold_pk = os.getenv("VALUN_OWNER_COLD_PUBKEY_HEX", "").strip()
    if production and not re.fullmatch(r"(?:02|03)[0-9a-fA-F]{64}", owner_cold_pk):
        raise ValueError("VALUN_OWNER_COLD_PUBKEY_HEX (66-hex compressed secp256k1 pubkey) is required in production enclave mode")
    url = os.environ["VALUN_PUBLIC_URL"]
    ram = ram_directory(production)
    db = ram / "valun.db"
    if any(ram.glob("valun.db*")):
        raise RuntimeError("Expected a fresh RAM directory")
    state = State(db, url, audience, key) if production else None
    command = [sys.executable, "-I", "-m", "valun_core", "node", "start",
               "--name", os.environ["VALUN_NODE_NAME"], "--host", "127.0.0.1",
               "--port", "8080", "--public-url", url, "--acceptance-house", "--db", str(db)]
    if owner_cold_pk:
        command.extend(["--owner-pubkey", owner_cold_pk])
    default_tls_mode = "origin" if production else "off"
    tls_mode = os.getenv("VALUN_TLS_MODE") or default_tls_mode
    return supervise(state, command, ram, tls_mode)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Do not expose request bodies, credentials or exception messages.
        print(f"Enclave stopped ({type(exc).__name__})", file=sys.stderr)
        sys.exit(1)
