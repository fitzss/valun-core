"""Offline checks. The launcher, STS, KMS and GCS never receive live credentials."""
import base64
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "infra" / "gcp-enclave"
sys.path.insert(0, str(ROOT))
from enclave import kms_seal as seal
from enclave import enclave_entrypoint as entry

WIF = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/valun/providers/tee"
KEY = "projects/test/locations/us-central1/keyRings/ring/cryptoKeys/seed"
URL = "https://enclave.valun.tech"
SEED = bytes(range(32))
AAD = b"valun-enclave-seed/1:https://enclave.valun.tech"
DEK = seal.derive_state_dek(SEED)


def test_hkdf_single_block_and_domain_separation():
    assert DEK.hex() == "8ad613a097a2c705dfdd6cb7e7ecad66089fd8f28c869b279703669a6f2b45ef"
    assert DEK == seal.derive_state_dek(SEED, context=b"valun-enclave-sqlite-dek/1")
    assert len({DEK, seal.derive_state_dek(bytes(32)),
                seal.derive_state_dek(SEED, context=b"valun/bank/1"),
                seal.derive_state_dek(SEED, context=b"valun/owner/1")}) == 4
    with pytest.raises(ValueError):
        seal.derive_state_dek(SEED[:-1])


@pytest.fixture
def http(monkeypatch):
    responses, requests = [], []

    def send(request, timeout):
        requests.append(request)
        assert timeout > 0
        reply = responses.pop(0)
        if isinstance(reply, int):
            raise HTTPError(request.full_url, reply, "test", {}, None)
        response = Mock()
        response.read.return_value = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
        return closing(response)

    monkeypatch.setattr(seal, "build_opener", lambda *args: Mock(open=send))
    return responses, requests


def test_launcher_and_sts(http):
    responses, requests = http
    responses.append({"access_token": "federated"})
    with patch.object(seal.socket, "AF_UNIX", 1, create=True), \
            patch.object(seal.socket, "socket") as sock, \
            patch.object(seal.http.client, "HTTPConnection") as connection:
        conn = connection.return_value
        conn.getresponse.return_value.status = 200
        conn.getresponse.return_value.read.return_value = b"signed.jwt.token\n"
        assert seal.access_token(WIF) == "federated"
        sock.return_value.connect.assert_called_once_with("/run/container_launcher/teeserver.sock")
        method, path, body, headers = conn.request.call_args.args
        assert (method, path) == ("POST", "/v1/token")
        assert headers["Content-Type"] == "application/json"
        assert json.loads(body) == {"audience": "https://sts.googleapis.com", "token_type": "OIDC"}
    request, = requests
    assert request.full_url == "https://sts.googleapis.com/v1/token"
    assert request.get_method() == "POST"
    assert "Authorization" not in request.headers
    assert json.loads(request.data) == {
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
        "subjectToken": "signed.jwt.token",
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "audience": WIF,
    }


def b64(data):
    return base64.b64encode(data).decode()


def test_kms_rest_format_and_seed_length(http):
    responses, requests = http
    responses.extend([{"ciphertext": b64(b"wrapped")}, {"plaintext": b64(SEED)},
                      {"plaintext": b64(SEED[:-1])}])
    assert seal.kms_encrypt_seed("access", KEY, SEED, AAD) == b"wrapped"
    assert seal.kms_decrypt_seed("access", KEY, b"wrapped", AAD) == SEED
    for req, op, field, raw in zip(requests, ["encrypt", "decrypt"],
                                  ["plaintext", "ciphertext"], [SEED, b"wrapped"], strict=True):
        assert req.full_url == f"https://cloudkms.googleapis.com/v1/{KEY}:{op}"
        assert req.get_method() == "POST"
        assert req.headers["Authorization"] == "Bearer access"
        assert json.loads(req.data) == {field: b64(raw), "additionalAuthenticatedData": b64(AAD)}
    with pytest.raises(ValueError):
        seal.kms_decrypt_seed("access", KEY, b"wrapped", AAD)
    with pytest.raises(ValueError):
        seal.kms_encrypt_seed("access", KEY, b"short", AAD)


@pytest.mark.parametrize("race", [False, True])
def test_atomic_seed_create_and_race(http, race):
    responses, requests = http
    responses.extend([404, {"ciphertext": b64(b"candidate")}])
    responses.extend([412, {"generation": "4"}, b"winner", {"plaintext": b64(bytes(32))}]
                     if race else [{"generation": "1"}])
    with patch.object(seal.secrets, "token_bytes", return_value=SEED) as random:
        result = seal.unseal_or_initialize_master_seed("access", KEY, URL, bucket="store")
        random.assert_called_once_with(32)
    assert result == (bytes(32) if race else SEED)
    assert json.loads(requests[1].data)["additionalAuthenticatedData"] == b64(AAD)
    upload = requests[2]
    assert upload.full_url.startswith("https://storage.googleapis.com/upload/storage/v1/b/store/o?")
    assert parse_qs(urlsplit(upload.full_url).query) == {
        "ifGenerationMatch": ["0"], "name": ["seed.kms.bin"], "uploadType": ["media"]}
    assert upload.data == b"candidate"
    if race:
        assert json.loads(requests[-1].data)["ciphertext"] == b64(b"winner")
    assert not responses


def test_existing_seed_never_overwritten(http):
    responses, requests = http
    responses.extend([{"generation": "7"}, b"encrypted", {"plaintext": b64(SEED)}])
    assert seal.unseal_or_initialize_master_seed("a", KEY, URL, bucket="store") == SEED
    assert requests[1].full_url.endswith("/seed.kms.bin?alt=media&ifGenerationMatch=7")
    assert len(requests) == 3


def test_fail_closed_on_gcs_denial_or_orphaned_state(http):
    responses, requests = http
    responses.extend([403, 404])
    with pytest.raises(HTTPError):
        seal.unseal_or_initialize_master_seed("a", KEY, URL, bucket="store")
    with pytest.raises(RuntimeError, match="Missing seed"):
        seal.unseal_or_initialize_master_seed("a", KEY, URL, bucket="store", allow_create=False)
    assert all(req.get_method() == "GET" for req in requests)


def test_missing_crypto_never_downgrades(monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", None)
    with pytest.raises(RuntimeError, match="cryptography"):
        seal.seal_bytes_aesgcm(b"secret", DEK, aad=AAD)


@pytest.mark.parametrize("unexpected", [None, "vm", "vm_project", "folder"])
def test_setup_audit_and_removal_of_old_grants(monkeypatch, unexpected):
    script = (INFRA / "setup_gcp_enclave.sh").read_text(encoding="utf-8")
    audit = script.split("<<'PY'\n")[1].split("\nPY\n")[0]
    principal = "principalSet://pool/attribute.image_digest/sha256:new"
    old = principal.replace(":new", ":old")
    sa = "vm@example.test"
    monkeypatch.setattr(sys, "argv", ["-", "test", "region", "ring", "key", "store", principal, sa])
    role = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
    workload_role = "roles/confidentialcomputing.workloadUser"
    custom = "organizations/9/roles/customDecrypt"
    grants = {"keys": {"role": role, "members": [old]},
              "buckets": {"role": "roles/storage.objectUser", "members": [old]}}

    def gcloud(command):
        assert command[:2] == ["gcloud", "--quiet"]
        # gcloud 595+ rejects --project when describing predefined/org IAM roles.
        if command[2:5] == ["iam", "roles", "describe"]:
            assert not any(arg.startswith("--project=") for arg in command)
            role_arg = command[5]
            if role_arg == workload_role:
                return json.dumps({"includedPermissions": ["confidentialcomputing.challenges.create"]})
            if role_arg == "roles/viewer":
                return json.dumps({"includedPermissions": ["resourcemanager.projects.get"]})
            if role_arg == "customDecrypt":
                assert "--organization=9" in command
            return json.dumps({"includedPermissions": ["cloudkms.cryptoKeyVersions.useToDecrypt"]})
        assert command[:3] == ["gcloud", "--quiet", "--project=test"]
        resource, action = command[4:6]
        if resource in grants:
            binding = grants[resource]
            if action == "remove-iam-policy-binding":
                assert "--member=" + old in command
                binding["members"].remove(old)
                return b""
            if action == "add-iam-policy-binding":
                assert "--member=" + principal in command
                binding["members"].append(principal)
                return b""
            assert action == "get-iam-policy"
            bindings = [binding]
            if resource == "keys" and unexpected == "vm":
                bindings.append({"role": role, "members": ["serviceAccount:" + sa]})
            return json.dumps({"bindings": bindings})
        if resource == "get-ancestors":
            return json.dumps([{"type": "project", "id": "test"}, {"type": "folder", "id": "7"}])
        if command[3] == "projects" and command[4] == "get-iam-policy":
            bindings = [{"role": workload_role, "members": ["serviceAccount:" + sa]}]
            if unexpected == "vm_project":
                bindings.append({"role": "roles/viewer", "members": ["serviceAccount:" + sa]})
            return json.dumps({"bindings": bindings})
        if command[3] == "folders" and unexpected == "folder":
            return json.dumps({"bindings": [{"role": custom, "members": ["user:operator@example.test"]}]})
        assert "get-iam-policy" in command
        return b"{}"

    monkeypatch.setattr(entry.subprocess, "check_output", gcloud)
    if unexpected:
        with pytest.raises(SystemExit, match="unexpected|Unexpected"):
            exec(audit, {})
    else:
        exec(audit, {})
    assert all(b["members"] == [principal] for b in grants.values())


def test_state_restores_then_uses_matching_generation(monkeypatch):
    monkeypatch.setenv("VALUN_SEALED_STATE_GCS_BUCKET", "bucket")
    monkeypatch.setenv("VALUN_SEALED_STATE_OBJECT", "state/db")
    db = Mock()
    with patch.object(seal, "access_token", side_effect=["first", "fresh"]), \
            patch.object(seal, "gcs_read", return_value=(b"state", 17)), \
            patch.object(seal, "unseal_or_initialize_master_seed", return_value=SEED), \
            patch.object(seal, "seal_bytes_aesgcm"), \
            patch.object(seal, "restore_sqlite_snapshot") as restore, \
            patch.object(seal, "sqlite_snapshot", return_value=b"sealed"), \
            patch.object(seal, "gcs_write", return_value=18) as upload:
        state = entry.State(db, URL, WIF, KEY)
        restore.assert_called_once_with(b"state", db, DEK, b"valun-enclave-sqlite/1:" + URL.encode())
        state.checkpoint()
        upload.assert_called_once_with("fresh", "bucket", "state/db", b"sealed", 17)
        assert state.generation == 18


@pytest.mark.parametrize("sig", [entry.signal.SIGTERM, entry.signal.SIGINT])
def test_shutdown_flushes_and_isolates_seed(sig, monkeypatch, tmp_path):
    state = Mock(seed=SEED, audience=WIF, bucket="store")
    handlers, children = {}, []

    def spawn(command, env, **kwargs):
        children.append((command, env.copy()))
        if len(children) == 2:
            handlers[sig](sig, None)
        return Mock(poll=Mock(return_value=None))

    monkeypatch.setattr(entry.signal, "signal", handlers.__setitem__)
    monkeypatch.setattr(entry.subprocess, "Popen", spawn)
    monkeypatch.setenv("VALUN_NODE_SEED", "unexpected")
    monkeypatch.setenv("VALUN_TLS_DOMAIN", "enclave.valun.tech")
    monkeypatch.setenv("VALUN_KMS_KEY_RESOURCE", KEY)
    with patch.object(seal, "access_token", return_value="tok"), \
            patch.object(seal, "gcs_read", side_effect=[(b"dek-kms", 1), (b"cert-enc", 2), (b"key-enc", 3)]), \
            patch.object(seal, "kms_decrypt_seed", return_value=DEK), \
            patch.object(seal, "unseal_bytes_aesgcm", side_effect=[b"CERT-PEM", b"KEY-PEM"]):
        assert entry.supervise(state, ["python"], tmp_path, "origin") == 0
    assert children[0][0] == ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
    assert "VALUN_NODE_SEED" not in children[0][1]
    assert children[0][1]["VALUN_ORIGIN_CERT"] == str(tmp_path / "origin.cert")
    assert children[0][1]["VALUN_ORIGIN_KEY"] == str(tmp_path / "origin.key")
    assert (tmp_path / "origin.cert").read_bytes() == b"CERT-PEM"
    assert (tmp_path / "origin.key").read_bytes() == b"KEY-PEM"
    assert children[1][1]["VALUN_NODE_SEED"] == SEED.hex()
    state.checkpoint.assert_called_once()


def test_nonroot_origin_tls_and_state_path_guards(monkeypatch, tmp_path):
    state = Mock(seed=SEED, audience=WIF, bucket="store")
    with pytest.raises(RuntimeError, match="Origin TLS is required"):
        entry.supervise(state, ["python"], tmp_path, "acme")
    with pytest.raises(RuntimeError, match="Origin TLS is required"):
        entry.supervise(state, ["python"], tmp_path, "off")
    with pytest.raises(RuntimeError, match="Origin TLS requires sealed storage"):
        entry.prepare_origin(None, tmp_path, {"VALUN_TLS_DOMAIN": "enclave.valun.tech"})
    monkeypatch.setenv("VALUN_SEALED_STATE_GCS_BUCKET", "store")
    monkeypatch.setenv("VALUN_SEALED_STATE_OBJECT", "origin/key.enc")
    with pytest.raises(ValueError, match="Invalid state location"):
        entry.State(tmp_path / "valun.db", URL, WIF, KEY)


@pytest.fixture
def crypto():
    pytest.importorskip("cryptography", reason="cryptography is required for AES-GCM and SQLite tests")
    from cryptography.exceptions import InvalidTag
    return InvalidTag


def test_aesgcm_roundtrip_and_rejections(crypto):
    message = b"private pages"
    blob = seal.seal_bytes_aesgcm(message, DEK, aad=AAD)
    assert blob.startswith(b"VALUNENC1")
    assert len(blob) == 9 + 12 + len(message) + 16
    assert seal.unseal_bytes_aesgcm(blob, DEK, aad=AAD) == message
    assert blob != seal.seal_bytes_aesgcm(message, DEK, aad=AAD)
    flipped = blob[:21] + bytes([blob[21] ^ 1]) + blob[22:]
    for bad, key, aad in [(flipped, DEK, AAD), (blob, bytes(32), AAD),
                          (blob, DEK, AAD + b"!"), (blob[:-1], DEK, AAD)]:
        with pytest.raises(crypto):
            seal.unseal_bytes_aesgcm(bad, key, aad=aad)
    for malformed in (blob[:30], b"X" + blob[1:]):
        with pytest.raises(ValueError):
            seal.unseal_bytes_aesgcm(malformed, DEK, aad=AAD)


def test_sqlite_wal_backup_roundtrip(crypto, tmp_path):
    src, enc, dst = [tmp_path / name for name in ("live.db", "sealed", "restored.db")]
    with closing(sqlite3.connect(src)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE records (value TEXT)")
        conn.execute("INSERT INTO records VALUES ('test blinding factor')")
        conn.commit()
        seal.seal_sqlite_db(src, enc, DEK, AAD)
    assert b"test blinding factor" not in enc.read_bytes()
    with pytest.raises(crypto):
        seal.unseal_sqlite_db(enc, dst, DEK, b"wrong")
    assert not dst.exists()
    seal.unseal_sqlite_db(enc, dst, DEK, AAD)
    if os.name == "posix":
        assert dst.stat().st_mode & 0o777 == 0o600
    with closing(sqlite3.connect(dst)) as restored:
        assert restored.execute("SELECT value FROM records").fetchone() == ("test blinding factor",)


@pytest.mark.parametrize("filename", ["setup_gcp_enclave.sh", "main.tf"])
def test_production_guardrails(filename):
    source = (INFRA / filename).read_text(encoding="utf-8")
    for value in ("TDX", "GCP_INTEL_TDX", "CONFIDENTIAL_SPACE", "GVNIC",
                  "disabled-since-boot", "assertion.secboot == true", "c3-standard-4",
                  "TERMINATE", "confidential-space-images", "pd-balanced",
                  "attribute.image_digest/", "roles/cloudkms.cryptoKeyEncrypterDecrypter",
                  "roles/storage.objectUser", "roles/artifactregistry.reader",
                  "roles/confidentialcomputing.workloadUser", "/valun-core"):
        assert value in source
    assert re.search(r'(?:--image-family=|images/family/)confidential-space(?:\s|")', source)
    assert re.search(r'tee-container-log-redirect"?\s*=\s*"?false', source)
    assert re.search(r'tee-restart-policy"?\s*=\s*"?Always', source)
    assert not re.search(r'tcp:22\b|["\x27]22["\x27]|confidential-space-debug|serial-port-enable|VALUN_NODE_SEED', source)
    assert "assertion.submods.container.image_digest == " in source
    if filename.endswith(".sh"):
        assert 'IMAGE_REF="$IMAGE@$PINNED_IMAGE_DIGEST"' in source
        assert "ports=tcp:443" in source and "ENABLE_HTTP_01:-0" in source
        assert "cloudkms.cryptoKeyVersions.useToDecrypt" in source
        assert "--shielded-secure-boot" in source
        compile(source.split("<<'PY'\n")[1].split("\nPY\n")[0], filename, "exec")
    else:
        assert "valun-core@${var.pinned_image_digest}" in source
        assert re.search(r'ports\s*=\s*\["8443"\]', source)
        assert "int(assertion.swversion[0]) >= 261200" in source
        assert re.search(r'VALUN_TLS_MODE\s*=\s*"origin"', source)
        assert re.search(r"enable_secure_boot\s*=\s*true", source)
