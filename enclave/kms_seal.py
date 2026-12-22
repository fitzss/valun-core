"""Confidential Space identity, KMS-wrapped seed and authenticated SQLite snapshots."""
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import tempfile
from contextlib import closing
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAGIC = b"VALUNENC1"
PQ_MAGIC = b"VALUNPQ1"
SEED_OBJECT = "seed.kms.bin"
TEE_SOCKET = "/run/container_launcher/teeserver.sock"
STS_AUDIENCE = "https://sts.googleapis.com"
TIMEOUT = 20


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # Never forward a bearer token or KMS request to another host.


def _request(url, token=None, *, data=None, content_type="application/json"):
    headers = {"Content-Type": content_type}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request(url, data=data, headers=headers)
    with build_opener(_NoRedirect).open(request, timeout=TIMEOUT) as response:
        return response.read()


def _post(url, payload, token=None):
    return json.loads(_request(url, token, data=json.dumps(payload).encode()))


def attestation_token():
    """Request a fresh OIDC JWT from the launcher over its Unix socket."""
    with closing(http.client.HTTPConnection("localhost", timeout=TIMEOUT)) as conn:
        conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.sock.settimeout(TIMEOUT)
        conn.sock.connect(TEE_SOCKET)
        body = json.dumps({"audience": STS_AUDIENCE, "token_type": "OIDC"})
        conn.request("POST", "/v1/token", body, {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError("Confidential Space attestation failed")
        return response.read().decode("ascii").strip()


def exchange_sts_token(wif_audience, subject_token):
    if not re.fullmatch(r"//iam\.googleapis\.com/projects/\d+/locations/global/"
                        r"workloadIdentityPools/[\w-]+/providers/[\w-]+", wif_audience):
        raise ValueError("Expected a full workload identity provider audience")
    return _post("https://sts.googleapis.com/v1/token", {
        "audience": wif_audience,
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "subjectToken": subject_token,
    })["access_token"]


def access_token(wif_audience):
    return exchange_sts_token(wif_audience, attestation_token())


def _key32(value):
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("Expected a 32-byte key")
    return value


def _kms(token, resource, operation, value, aad):
    if not re.fullmatch(r"projects/[\w.-]+/locations/[\w-]+/keyRings/[\w-]+/"
                        r"cryptoKeys/[\w-]+", resource):
        raise ValueError("Invalid KMS CryptoKey resource")
    src, dst = ("plaintext", "ciphertext") if operation == "encrypt" else ("ciphertext", "plaintext")
    result = _post(f"https://cloudkms.googleapis.com/v1/{resource}:{operation}", {
        src: base64.b64encode(value).decode("ascii"),
        "additionalAuthenticatedData": base64.b64encode(aad).decode("ascii"),
    }, token)
    return base64.b64decode(result[dst], validate=True)


def kms_encrypt_seed(access_token, kms_key_resource, seed32, aad):
    return _kms(access_token, kms_key_resource, "encrypt", _key32(seed32), aad)


def kms_decrypt_seed(access_token, kms_key_resource, ciphertext, aad):
    return _key32(_kms(access_token, kms_key_resource, "decrypt", ciphertext, aad))


def gcs_read(token, bucket, name):
    """Return (bytes, generation). Only a metadata 404 means absence."""
    url = ("https://storage.googleapis.com/storage/v1/b/" + quote(bucket, safe="")
           + "/o/" + quote(name, safe=""))
    try:
        metadata = json.loads(_request(url + "?fields=generation", token))
    except HTTPError as exc:
        if exc.code != 404:
            raise
        return None, 0
    generation = int(metadata["generation"])
    return _request(f"{url}?alt=media&ifGenerationMatch={generation}", token), generation


def gcs_write(token, bucket, name, data, generation):
    query = urlencode({"uploadType": "media", "name": name, "ifGenerationMatch": generation})
    url = f"https://storage.googleapis.com/upload/storage/v1/b/{quote(bucket, safe='')}/o?{query}"
    result = _request(url, token, data=data, content_type="application/octet-stream")
    return int(json.loads(result)["generation"])


def _write_private(path, data, *, exclusive=False):
    """Publish complete bytes atomically, optionally without replacing an existing file."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            os.link(tmp, path)
        else:
            os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def unseal_or_initialize_master_seed(access_token, kms_key_resource, public_url, *,
                                     bucket=None, sealed_path=None, allow_create=True):
    if bool(bucket) == bool(sealed_path):
        raise ValueError("Specify exactly one seed store")
    aad = ("valun-enclave-seed/1:" + public_url).encode()

    def read():
        if bucket:
            return gcs_read(access_token, bucket, SEED_OBJECT)[0]
        try:
            return Path(sealed_path).read_bytes()
        except FileNotFoundError:
            return None

    blob = read()
    if blob is None:
        if not allow_create:
            raise RuntimeError("Missing seed for existing state")
        seed = secrets.token_bytes(32)
        blob = kms_encrypt_seed(access_token, kms_key_resource, seed, aad)
        try:
            if bucket:
                gcs_write(access_token, bucket, SEED_OBJECT, blob, 0)
            else:
                _write_private(sealed_path, blob, exclusive=True)
            return seed
        except HTTPError as exc:
            if exc.code != 412:
                raise
        except FileExistsError:
            if bucket:
                raise
        # Another instance won first boot. Never use the losing candidate.
        blob = read()
        if blob is None:
            raise RuntimeError("Seed disappeared after concurrent creation")
    return kms_decrypt_seed(access_token, kms_key_resource, blob, aad)


def derive_state_dek(master_seed: bytes, *, context: bytes = b"valun-enclave-sqlite-dek/1") -> bytes:
    """RFC 5869 extract with absent salt, then one SHA-256 expand block."""
    prk = hmac.new(bytes(32), _key32(master_seed), hashlib.sha256).digest()
    return hmac.new(prk, context + b"\x01", hashlib.sha256).digest()


def _cipher(dek32):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise RuntimeError("cryptography with AESGCM is required for sealed state") from None
    return AESGCM(_key32(dek32))


def seal_bytes_aesgcm(plaintext: bytes, dek32: bytes, *, aad: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return MAGIC + nonce + _cipher(dek32).encrypt(nonce, plaintext, aad)


def unseal_bytes_aesgcm(blob: bytes, dek32: bytes, *, aad: bytes) -> bytes:
    start = len(MAGIC)
    if not blob.startswith(MAGIC) or len(blob) < start + 12 + 16:
        raise ValueError("Invalid sealed state header or length")
    return _cipher(dek32).decrypt(blob[start:start + 12], blob[start + 12:], aad)


def _resolve_pq_public_key(pq_public_key) -> tuple[bytes, bytes]:
    from valun_core.pq_hybrid_envelope import HybridKeyPair, split_composite_pubkey

    if isinstance(pq_public_key, HybridKeyPair):
        return pq_public_key.x25519_pk, pq_public_key.mlkem768_ek
    if isinstance(pq_public_key, (bytes, bytearray, str)):
        return split_composite_pubkey(pq_public_key)
    if isinstance(pq_public_key, tuple) and len(pq_public_key) == 2:
        return bytes(pq_public_key[0]), bytes(pq_public_key[1])
    raise TypeError("pq_public_key must be HybridKeyPair, (x25519_pk32, mlkem768_ek1184), 1216B bytes, or 2432-hex str")


def seal_bytes_pq(
    plaintext: bytes,
    dek32: bytes,
    pq_public_key,
    *,
    aad: bytes,
    mode: int = 0x02,
    backend: str = "auto",
) -> bytes:
    """Seal bytes inside a dual-keyed `VALUNPQ1` (`state_dek32` + `X25519 + ML-KEM-768` + `AES-256-GCM`) envelope."""
    from valun_core.pq_hybrid_envelope import seal_hybrid_envelope

    x_pk, mlkem_ek = _resolve_pq_public_key(pq_public_key)
    return seal_hybrid_envelope(
        plaintext,
        x_pk,
        mlkem_ek,
        aad=aad,
        mode=mode,
        state_dek32=_key32(dek32),
        backend=backend,
    )


def unseal_bytes_pq(
    blob: bytes,
    dek32: bytes,
    pq_keypair,
    *,
    aad: bytes,
    expected_mode: int | None = 0x02,
    backend: str = "auto",
) -> bytes:
    """Open and authenticate a dual-keyed `VALUNPQ1` envelope (strictly fail-closed)."""
    from valun_core.pq_hybrid_envelope import EnvelopeAuthenticationError, open_hybrid_envelope

    if not isinstance(blob, (bytes, bytearray)) or not bytes(blob).startswith(PQ_MAGIC):
        raise EnvelopeAuthenticationError("Invalid VALUNPQ1 sealed state magic header")
    return open_hybrid_envelope(
        bytes(blob),
        pq_keypair,
        aad=aad,
        expected_mode=expected_mode,
        state_dek32=_key32(dek32),
        backend=backend,
    )


def tmpfs_mount(path):
    """Check the mount type before using a named directory as RAM storage."""
    try:
        mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    except FileNotFoundError:
        return False
    return any(line.split()[4] == str(path) and " - tmpfs " in line for line in mounts)


def sqlite_snapshot(src_db_path, dek32, aad, *, pq_public_key=None, backend="auto"):
    """Online backup includes committed WAL pages. Never use disk for scratch pages."""
    source = Path(src_db_path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(source, uri=True)) as src:
        if Path("/dev/shm").is_dir() and tmpfs_mount("/dev/shm"):
            with tempfile.TemporaryDirectory(dir="/dev/shm") as ram:
                path = Path(ram) / "backup.db"
                with closing(sqlite3.connect(path)) as dst:
                    src.backup(dst)
                data = path.read_bytes()
        else:
            with closing(sqlite3.connect(":memory:")) as dst:
                src.backup(dst)
                data = dst.serialize()
    if pq_public_key is not None:
        return seal_bytes_pq(data, dek32, pq_public_key, aad=aad, mode=0x02, backend=backend)
    return seal_bytes_aesgcm(data, dek32, aad=aad)


def seal_sqlite_db(src_db_path, dst_enc_path, dek32, aad, *, pq_public_key=None, backend="auto"):
    if pq_public_key is not None:
        blob = sqlite_snapshot(src_db_path, dek32, aad, pq_public_key=pq_public_key, backend=backend)
    else:
        blob = sqlite_snapshot(src_db_path, dek32, aad)
    _write_private(dst_enc_path, blob)


def restore_sqlite_snapshot(
    blob,
    dst_db_path,
    dek32,
    aad,
    *,
    pq_keypair=None,
    require_pq: bool = True,
    allow_legacy_valunenc1: bool = False,
    backend="auto",
):
    from valun_core.pq_hybrid_envelope import EnvelopeAuthenticationError

    if isinstance(blob, (bytes, bytearray)) and bytes(blob).startswith(PQ_MAGIC):
        if pq_keypair is None:
            raise EnvelopeAuthenticationError("VALUNPQ1 snapshot requires pq_keypair to unseal")
        data = unseal_bytes_pq(bytes(blob), dek32, pq_keypair, aad=aad, expected_mode=0x02, backend=backend)
    else:
        if require_pq and not allow_legacy_valunenc1:
            raise EnvelopeAuthenticationError(
                "Silent downgrade to legacy VALUNENC1 snapshot rejected (require_pq=True); "
                "pass allow_legacy_valunenc1=True explicitly for legacy migration only"
            )
        data = unseal_bytes_aesgcm(blob, dek32, aad=aad)
    if not data.startswith(b"SQLite format 3\x00"):
        raise ValueError("Invalid SQLite snapshot")
    _write_private(dst_db_path, data)


def unseal_sqlite_db(
    src_enc_path,
    dst_db_path,
    dek32,
    aad,
    *,
    pq_keypair=None,
    require_pq: bool = True,
    allow_legacy_valunenc1: bool = False,
    backend="auto",
):
    raw = Path(src_enc_path).read_bytes()
    restore_sqlite_snapshot(
        raw,
        dst_db_path,
        dek32,
        aad,
        pq_keypair=pq_keypair,
        require_pq=require_pq,
        allow_legacy_valunenc1=allow_legacy_valunenc1,
        backend=backend,
    )
