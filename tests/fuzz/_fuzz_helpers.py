"""Self-contained local loopback HTTP, WebCrypto Node bridge, and X.509 helpers for DDYF regression tests."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
from typing import Any

from enclave import tee_attestation as tee
from enclave import verify_attestation as att
from valun_core import escape_hatch_l1, zk_privacy
from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.ergo_tx import (
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
)
from valun_core.node import ValunNode
from valun_core.schnorr import G, KeyPair, _point_mul, encode_point

REPO_ROOT = Path(__file__).resolve().parents[2]
BRIDGE = Path(__file__).with_name("node_attestation_bridge.mjs")
TIMEOUT_SEC = 1.5
NOW = 1_800_000_000
DIGEST = "sha256:" + ("a" * 64)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_json(obj: Any) -> str:
    return b64u(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def pub_from_scalar(d: int) -> bytes:
    return encode_point(_point_mul(d, G))


def recv_http_responses(
    sock: socket.socket, max_responses: int = 3, timeout: float = 0.6
) -> list[tuple[int, dict[str, str], bytes]]:
    sock.settimeout(timeout)
    buf = bytearray()
    responses: list[tuple[int, dict[str, str], bytes]] = []
    eof = False

    def ensure_bytes(n: int) -> bool:
        nonlocal eof
        while len(buf) < n and not eof:
            try:
                chunk = sock.recv(65536)
                if not chunk:
                    eof = True
                    break
                buf.extend(chunk)
            except (socket.timeout, TimeoutError, ConnectionResetError, ConnectionAbortedError, OSError):
                eof = True
                break
        return len(buf) >= n

    while len(responses) < max_responses:
        while b"\r\n\r\n" not in buf and not eof:
            try:
                chunk = sock.recv(65536)
                if not chunk:
                    eof = True
                    break
                buf.extend(chunk)
            except (socket.timeout, TimeoutError, ConnectionResetError, ConnectionAbortedError, OSError):
                eof = True
                break
        sep = buf.find(b"\r\n\r\n")
        if sep == -1:
            break
        head = bytes(buf[:sep])
        del buf[: sep + 4]
        lines = head.split(b"\r\n")
        if not lines:
            break
        status_parts = lines[0].decode("latin-1", errors="replace").split(" ", 2)
        try:
            status = int(status_parts[1])
        except Exception:
            status = -1
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode("latin-1", errors="replace").strip().lower()] = v.decode(
                    "latin-1", errors="replace"
                ).strip()
        cl = 0
        if "content-length" in headers:
            try:
                cl = max(0, int(headers["content-length"]))
            except ValueError:
                cl = 0
        if cl > 0:
            ensure_bytes(cl)
            body = bytes(buf[:cl])
            del buf[:cl]
        else:
            body = b""
        responses.append((status, headers, body))
        if headers.get("connection", "").lower() == "close":
            break
        sock.settimeout(0.12)
    return responses


def send_raw_stream(
    port: int, payload: bytes, *, max_responses: int = 3, timeout: float = 0.6, half_close: bool = False
) -> tuple[list[tuple[int, dict[str, str], bytes]], bool]:
    with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT_SEC) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(payload)
        if half_close:
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        resps = recv_http_responses(s, max_responses=max_responses, timeout=timeout)
        closed = False
        try:
            s.settimeout(0.08)
            probe = s.recv(1)
            if probe == b"":
                closed = True
        except (socket.timeout, TimeoutError):
            closed = False
        except OSError:
            closed = True
        return resps, closed


class MinimalLoopbackForwarder:
    """Minimal 127.0.0.1 keep-alive reverse proxy testing proxy<->origin framing agreement."""

    def __init__(self, backend_port: int) -> None:
        self.backend_port = backend_port
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.port = int(self._srv.getsockname()[1])
        self._srv.listen(32)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._backend_sock: socket.socket | None = None
        self._backend_lock = threading.Lock()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self._backend_lock:
            if self._backend_sock is not None:
                try:
                    self._backend_sock.close()
                except OSError:
                    pass
                self._backend_sock = None

    def _get_backend(self) -> socket.socket:
        if self._backend_sock is None:
            self._backend_sock = socket.create_connection(("127.0.0.1", self.backend_port), timeout=2.0)
            self._backend_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return self._backend_sock

    def _accept_loop(self) -> None:
        self._srv.settimeout(0.1)
        while not self._stop.is_set():
            try:
                cli, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(cli,), daemon=True).start()

    def _handle_client(self, cli: socket.socket) -> None:
        with cli:
            cli.settimeout(1.0)
            data = bytearray()
            try:
                while b"\r\n\r\n" not in data:
                    chunk = cli.recv(65536)
                    if not chunk:
                        return
                    data.extend(chunk)
                sep = data.find(b"\r\n\r\n")
                head = bytes(data[:sep])
                body = bytes(data[sep + 4 :])
                with self._backend_lock:
                    be = self._get_backend()
                    try:
                        be.sendall(head + b"\r\n\r\n" + body)
                        resps = recv_http_responses(be, max_responses=1, timeout=0.4)
                    except OSError:
                        self._backend_sock = None
                        return
                    if not resps:
                        self._backend_sock = None
                        return
                    st, hdrs, rbody = resps[0]
                    if hdrs.get("connection", "").lower() == "close":
                        try:
                            be.close()
                        except OSError:
                            pass
                        self._backend_sock = None
                out = (
                    f"HTTP/1.1 {st} OK\r\nContent-Length: {len(rbody)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + rbody
                )
                cli.sendall(out)
            except OSError:
                return


def start_local_node(
    *, preview_only: bool, trust_proxy: bool, fly_app: str = ""
) -> tuple[ValunNode, int, dict[str, str | None]]:
    env_keys = ("VALUN_PUBLIC_PREVIEW_ONLY", "VALUN_TRUST_LOCAL_PROXY_HEADER", "FLY_APP_NAME", "VALUN_OPERATOR_TOKEN")
    saved = {k: os.environ.get(k) for k in env_keys}
    if preview_only:
        os.environ["VALUN_PUBLIC_PREVIEW_ONLY"] = "1"
    else:
        os.environ.pop("VALUN_PUBLIC_PREVIEW_ONLY", None)
    if trust_proxy:
        os.environ["VALUN_TRUST_LOCAL_PROXY_HEADER"] = "1"
    else:
        os.environ.pop("VALUN_TRUST_LOCAL_PROXY_HEADER", None)
    if fly_app:
        os.environ["FLY_APP_NAME"] = fly_app
    else:
        os.environ.pop("FLY_APP_NAME", None)
    os.environ.pop("VALUN_OPERATOR_TOKEN", None)

    kp = KeyPair.from_seed(f"ddyf-node-{preview_only}-{trust_proxy}".encode())
    owner_kp = KeyPair.from_seed(f"ddyf-owner-{preview_only}-{trust_proxy}".encode())
    node = ValunNode(
        peer_id="ddyf-local-qa",
        db_path=":memory:",
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=kp,
        host="127.0.0.1",
        port=0,
        mainnet_client=ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url=""),
        auto_start=False,
    )
    node.transport._get_attestation = lambda qs: tee.handle_bank_attestation_query(
        qs,
        node.bank_pubkey33,
        audience="https://local.test",
        socket_path=str(REPO_ROOT / "nonexistent_tee.sock"),
        ephemeral_pubkey=KeyPair.from_seed(b"ddyf-eph").pubkey,
        state_root_hex=node.avl_digest_hex,
    )
    node.start()
    return node, node.transport.port, saved


def restore_env(saved: dict[str, str | None]) -> None:
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def make_synthetic_v15_escape_pair(
    bearer_kp: KeyPair,
    value: int,
    blinding: int,
    maturity_height: int,
    vault_balance: int = 50_000_000,
    bill_deposit: int = 2_000_000,
) -> tuple[dict[str, Any], dict[str, Any], str, str]:
    trees = escape_hatch_l1._trees()
    vault_tree = trees["v15_zk_solvency_vault.es"]["ergo_tree_hex"]
    bill_tree = trees["v15_zk_dark_pool_bill.es"]["ergo_tree_hex"]
    vault_nft = "aa" * 32
    auth_id = "bb" * 32
    cold_kp = KeyPair.from_seed(b"ddyf-cold")
    hot_kp = KeyPair.from_seed(b"ddyf-hot")
    comm, _ = zk_privacy.pedersen_commit(value, blinding)
    ring4 = [KeyPair.from_seed(f"ddyf-ring-{i}".encode()).pubkey for i in range(4)]
    terms32 = maturity_height.to_bytes(8, "big", signed=True) + bytes(24)

    vault = {
        "boxId": "10" * 32,
        "value": vault_balance,
        "ergoTree": vault_tree,
        "assets": [{"tokenId": vault_nft, "amount": 1}, {"tokenId": auth_id, "amount": 5}],
        "additionalRegisters": {
            "R4": sigma_coll_byte(cold_kp.pubkey + hot_kp.pubkey),
            "R5": sigma_coll_long([5_000_000, 100, 1, 0]),
            "R6": sigma_group_element(comm),
            "R7": sigma_coll_byte(blake2b256(bytes.fromhex(bill_tree))),
        },
    }
    bill = {
        "boxId": "20" * 32,
        "value": bill_deposit,
        "ergoTree": bill_tree,
        "assets": [{"tokenId": auth_id, "amount": 1}],
        "additionalRegisters": {
            "R4": sigma_coll_byte(cold_kp.pubkey),
            "R5": sigma_group_element(bearer_kp.pubkey),
            "R6": sigma_group_element(comm),
            "R7": sigma_coll_group_element(ring4),
            "R8": sigma_coll_byte(terms32),
            "R9": sigma_coll_byte(bytes(72)),
        },
    }
    return vault, bill, vault_nft, auth_id


class PersistentNodeVerifier:
    """JSON-lines Node WebCrypto worker wrapping enclave/verify_attestation_browser.js."""

    def __init__(self) -> None:
        self._proc = subprocess.Popen(
            ["node", str(BRIDGE)],
            cwd=REPO_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    def call(self, op: str, **params: Any) -> dict[str, Any]:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps({"op": op, **params}) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            err = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"Node bridge exited unexpectedly: {err}")
        return json.loads(line)

    def close(self) -> None:
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
            self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()


_TEST_RSA_P = 0xee62f85025eff64dca612bbab323736db50ab59d58981255ae7f35981b7305c3924c4ea0e16ab7a5077b608bb0198ab1b88e9f5f4f2f14ee19d579de236602e38acb8a04da1477f1656be44cebbf0374dde2d265b68ac5b10aa4199a6f111906dc03619dd53303f8c16002a16e8a96b1a8e28e60179f2eec787a6ef83989e9c5
_TEST_RSA_Q = 0xe6c7fcdde4ca8da27c9aecd393027e4aae5095adef5ea278d136b46d6aeb5f452ce6f34cb04b54df7774b682abffc0717647e9f4f2ee4c7842ff1c0a377ab92a5a100157783ef77988074562a22a2eaff8c0ebb2d5d7e12356758e630a26677cca37320b09c6eab9dfda617a07008ce83fb2a1226b0986dbca953ae86007a179


def make_rsa_jwk_and_key(bits: int = 2048, kid: str = "k-1"):
    """Zero-dependency deterministic TEST-ONLY RSA-2048 keypair + JWK."""
    assert bits == 2048
    n = _TEST_RSA_P * _TEST_RSA_Q
    jwk = {
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": kid,
        "n": b64u(n.to_bytes(256, "big")),
        "e": "AQAB",
    }
    return (_TEST_RSA_P, _TEST_RSA_Q), {"keys": [jwk]}, jwk


def sign_rs256_raw(priv: Any, h_b64: str, p_b64: str) -> str:
    import hashlib

    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    if isinstance(priv, tuple):
        p, q = priv
        digest = hashlib.sha256(signing_input).digest()
        block = b"\x00\x01" + b"\xff" * 202 + bytes.fromhex("003031300d060960864801650304020105000420") + digest
        m = int.from_bytes(block, "big")
        a = pow(m, pow(65537, -1, p - 1), p)
        b = pow(m, pow(65537, -1, q - 1), q)
        sig_int = b + q * ((a - b) * pow(q, -1, p) % p)
        return f"{h_b64}.{p_b64}.{b64u(sig_int.to_bytes(256, 'big'))}"
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{h_b64}.{p_b64}.{b64u(sig)}"


def make_base_claims(binding: str, **overrides: Any) -> dict[str, Any]:
    c: dict[str, Any] = {
        "iss": att.EXPECTED_ISSUER,
        "aud": att.DEFAULT_AUDIENCE,
        "iat": NOW - 30,
        "exp": NOW + 300,
        "hwmodel": att.EXPECTED_HWMODEL,
        "swname": att.EXPECTED_SWNAME,
        "secboot": True,
        "dbgstat": att.EXPECTED_DBGSTAT,
        "submods": {"container": {"image_digest": DIGEST}},
        "eat_nonce": [binding],
    }
    c.update(overrides)
    return c


def build_cert(
    subject_cn: str,
    issuer_cn: str,
    issuer_priv: Any,
    subject_pub: Any,
    *,
    is_ca: bool,
    path_length: int | None = None,
    include_bc: bool = True,
    include_ku: bool = True,
    key_cert_sign: bool = False,
    digital_signature: bool = True,
    key_encipherment: bool = False,
    not_before_offset: int = -3600,
    not_after_offset: int = 86400,
    extra_critical_ext: bool = False,
):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
    now_dt = datetime.fromtimestamp(NOW, tz=timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_dt + timedelta(seconds=not_before_offset))
        .not_valid_after(now_dt + timedelta(seconds=not_after_offset))
    )
    if include_bc:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=path_length),
            critical=True,
        )
    if include_ku:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=digital_signature,
                content_commitment=False,
                key_encipherment=key_encipherment,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=key_cert_sign,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if extra_critical_ext:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5.6.7.8.9"), b"\x04\x02hi"),
            critical=True,
        )
    return builder.sign(issuer_priv, hashes.SHA256())
