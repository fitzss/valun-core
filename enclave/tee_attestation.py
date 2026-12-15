"""Confidential Space launcher client and /bank/attestation adapters.

The launcher supplies evidence. Only an independent verifier can authenticate it.
"""

import base64
import hashlib
import http.client
import json
import os
import re
import socket
import stat
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import parse_qs

DEFAULT_TEE_SOCKET_PATH = "/run/container_launcher/teeserver.sock"
DEFAULT_ATTESTATION_AUDIENCE = "https://enclave.valun.tech"
BINDING_DOMAIN_PREFIX = b"valun-tee-bind/1:"
BINDING_FORMULA = 'sha256(b"valun-tee-bind/1:" + caller_nonce_bytes + peer_pubkey_compressed_bytes).hexdigest()'
NONCE_MIN_BYTES = 10
NONCE_MAX_BYTES = 74
MAX_NONCES = 6
_MAX_RESPONSE = 1 << 20


class TeeAttestationError(RuntimeError):
    """Launcher communication or token response failed."""


class TeeSocketUnavailableError(TeeAttestationError):
    """The local launcher could not be reached."""


def _nonce_bytes(value: bytes | str) -> bytes:
    if isinstance(value, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}){8,64}", value):
        return bytes.fromhex(value)
    if isinstance(value, bytes) and 8 <= len(value) <= 64:
        return value
    raise ValueError("nonce must contain 8 to 64 bytes (16 to 128 even-length hex digits)")


def _peer_bytes(value: bytes | str) -> bytes:
    if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{66}", value):
        value = bytes.fromhex(value)
    if isinstance(value, bytes) and len(value) == 33 and value[0] in (2, 3):
        return value
    raise ValueError("peer key must be 33 compressed secp256k1 bytes starting with 02 or 03")


def compute_binding_hash(caller_nonce: bytes | str, peer_pubkey_compressed: bytes | str) -> str:
    """Bind the raw challenge and compressed key to one 64-byte ASCII launcher nonce."""
    return hashlib.sha256(
        BINDING_DOMAIN_PREFIX + _nonce_bytes(caller_nonce) + _peer_bytes(peer_pubkey_compressed)
    ).hexdigest()


def _b64url(value: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value) or len(value) % 4 == 1:
        raise ValueError("invalid unpadded base64url")
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=") != value.encode("ascii"):
        raise ValueError("noncanonical base64url")
    return raw


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON member")
    return result


def _invalid_number(_: str) -> None:
    raise ValueError("invalid JSON number")


def _json_object(raw: bytes) -> dict[str, Any]:
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields,
                     parse_constant=_invalid_number)
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj


def decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    """Decode for display only. Preserve the original compact text for verification."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise ValueError("expected a compact three-part JWT")
    header, payload, signature = token.split(".")
    try:
        return _json_object(_b64url(header)), _json_object(_b64url(payload)), _b64url(signature)
    except RecursionError as exc:
        raise ValueError("JWT nesting too deep") from exc


def is_confidential_space_socket_available(socket_path: str = DEFAULT_TEE_SOCKET_PATH) -> bool:
    if not hasattr(socket, "AF_UNIX"):
        return False
    try:
        return stat.S_ISSOCK(os.stat(socket_path).st_mode)
    except (OSError, ValueError):
        return False


class _LauncherConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise TeeSocketUnavailableError("Unix sockets unavailable")
        try:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(self.timeout)
            self.sock.connect(self.path)
        except OSError as exc:
            raise TeeSocketUnavailableError("cannot connect to Confidential Space launcher") from exc


def request_tee_token(
    audience: str, nonces: Sequence[str], *, socket_path: str = DEFAULT_TEE_SOCKET_PATH,
    token_type: str = "OIDC", timeout: float = 5.0,
) -> str:
    """Request a custom token. Invalid request parameters raise ValueError."""
    if token_type not in ("OIDC", "PKI"):
        raise ValueError("token_type must be OIDC or PKI")
    if not isinstance(audience, str) or not audience:
        raise ValueError("audience must be a nonempty string")
    if not isinstance(nonces, Sequence) or isinstance(nonces, (str, bytes)) or not 1 <= len(nonces) <= MAX_NONCES:
        raise ValueError("expected 1 to 6 nonces")
    values = list(nonces)
    for nonce in values:
        if not isinstance(nonce, str) or not NONCE_MIN_BYTES <= len(nonce.encode()) <= NONCE_MAX_BYTES:
            raise ValueError("each launcher nonce must be 10 to 74 UTF-8 bytes")
    body = json.dumps({"audience": audience, "token_type": token_type, "nonces": values}).encode()
    conn = _LauncherConnection(socket_path, timeout)
    try:
        conn.request("POST", "/v1/token", body, {"Content-Type": "application/json"})
        with conn.getresponse() as response:
            if response.status != 200:
                raise TeeAttestationError(f"launcher returned HTTP {response.status}")
            raw = response.read(_MAX_RESPONSE + 1)
        if len(raw) > _MAX_RESPONSE:
            raise TeeAttestationError("launcher response too large")
        raw = raw.strip()
        token = _json_object(raw).get("token") if raw.startswith(b"{") else raw.decode("ascii")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}", token):
            raise TeeAttestationError("launcher did not return a compact JWT")
        return token
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise TeeAttestationError("failed to read launcher token") from exc
    finally:
        conn.close()


def build_attestation_payload(
    caller_nonce_hex: str, peer_pubkey: bytes | str, *, audience: str | None = None,
    socket_path: str = DEFAULT_TEE_SOCKET_PATH, timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    try:
        nonce = _nonce_bytes(caller_nonce_hex if isinstance(caller_nonce_hex, str) else "")
    except ValueError as exc:
        return 400, {"ok": False, "error": "E_INVALID_NONCE", "message": str(exc)}
    key = _peer_bytes(peer_pubkey)
    binding = compute_binding_hash(nonce, key)
    aud = audience or os.environ.get("VALUN_ATTESTATION_AUDIENCE") or DEFAULT_ATTESTATION_AUDIENCE
    available = is_confidential_space_socket_available(socket_path)
    payload = {
        "ok": True, "schema": "valun-tee-attestation/1", "enclave_mode": available,
        "attestation_available": available, "peer_pubkey_hex": key.hex(),
        "caller_nonce_hex": nonce.hex(), "binding_hash": binding, "binding_formula": BINDING_FORMULA,
        "audience": aud, "token": None, "claims": None,
    }
    if not available:
        return 200, {**payload, "reason": "confidential_space_socket_unavailable"}
    try:
        token = request_tee_token(aud, [binding], socket_path=socket_path, timeout=timeout)
        _, claims, _ = decode_jwt_unverified(token)
    except (TeeAttestationError, ValueError) as exc:
        return 503, {"ok": False, "error": "E_TEE_ATTESTATION_FAILED",
                     "enclave_mode": True, "message": str(exc)}
    return 200, {**payload, "token": token, "claims": claims}


def handle_bank_attestation_query(
    query_string: str, peer_pubkey: bytes | str, *, audience: str | None = None,
    socket_path: str = DEFAULT_TEE_SOCKET_PATH,
) -> tuple[int, dict[str, Any]]:
    values = parse_qs(query_string.lstrip("?"), keep_blank_values=True).get("nonce", [])
    return build_attestation_payload(values[0] if len(values) == 1 else "", peer_pubkey,
                                     audience=audience, socket_path=socket_path)


def create_fastapi_attestation_router(
    get_peer_pubkey: Callable[[], bytes | str], *, audience: str | None = None,
    socket_path: str = DEFAULT_TEE_SOCKET_PATH,
):
    """Optional adapter. Importing the module itself needs only the standard library."""
    from fastapi import APIRouter, Request
    from fastapi.responses import JSONResponse

    router = APIRouter()

    @router.get("/bank/attestation")
    def attestation(request: Request, nonce: str = ""):
        if len(request.query_params.getlist("nonce")) != 1:
            nonce = ""
        status, payload = build_attestation_payload(nonce, get_peer_pubkey(), audience=audience,
                                                    socket_path=socket_path)
        return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})

    return router
