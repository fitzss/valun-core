"""Independent Confidential Space OIDC + offline PKI verifier and CLI.

Verifies the full Intel TDX hardware attestation chain:
  1. Google Attestation JWT signature (OIDC via JWKS and/or offline PKI via x5c -> Google Root CA)
  2. hwmodel == GCP_INTEL_TDX, swname == CONFIDENTIAL_SPACE, secboot == true, dbgstat == disabled-since-boot
  3. Exact pinned container image_digest (when supplied) and valid sha256 digest format
  4. eat_nonce binding caller challenge + persistent bank pubkey + RAM-only ephemeral pubkey fingerprint
  5. Fresh secp256k1 Schnorr signature by the RAM-only ephemeral key over the live clearinghouse state root
"""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import secrets
import sys
import time
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# Share only wire-format primitives. Never use the server's displayed claims or binding.
if __package__:
    from .tee_attestation import (
        EPHEMERAL_KEY_ALG,
        STATE_RECEIPT_SCHEMA,
        STATE_RECEIPT_SCHEMA_V2,
        _b64url,
        _json_object,
        _nonce_bytes,
        _opt_hex32,
        _peer_bytes,
        _pq_hybrid_pubkey_bytes,
        build_state_receipt_message,
        compute_binding_hash,
        compute_ephemeral_binding_hash,
        compute_ephemeral_pubkey_hash,
        compute_pq_binding_hash,
        compute_pq_hybrid_pubkey_hash,
        decode_jwt_unverified,
    )
else:
    from tee_attestation import (
        EPHEMERAL_KEY_ALG,
        STATE_RECEIPT_SCHEMA,
        STATE_RECEIPT_SCHEMA_V2,
        _b64url,
        _json_object,
        _nonce_bytes,
        _opt_hex32,
        _peer_bytes,
        _pq_hybrid_pubkey_bytes,
        build_state_receipt_message,
        compute_binding_hash,
        compute_ephemeral_binding_hash,
        compute_ephemeral_pubkey_hash,
        compute_pq_binding_hash,
        compute_pq_hybrid_pubkey_hash,
        decode_jwt_unverified,
    )

EXPECTED_ISSUER = "https://confidentialcomputing.googleapis.com"
OIDC_DISCOVERY_URL = EXPECTED_ISSUER + "/.well-known/openid-configuration"
PKI_ROOT_DISCOVERY_URL = EXPECTED_ISSUER + "/.well-known/attestation-pki-root"
DEFAULT_AUDIENCE = "https://enclave.valun.tech"
EXPECTED_HWMODEL = "GCP_INTEL_TDX"
EXPECTED_SWNAME = "CONFIDENTIAL_SPACE"
EXPECTED_DBGSTAT = "disabled-since-boot"
_SHA256_DER = bytes.fromhex("3031300d060960864801650304020105000420")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ALLOWED_PKI_ROOT_HOSTS = frozenset({"confidentialcomputing.googleapis.com", "pki.goog"})

# secp256k1 domain parameters for zero-dependency Strong Fiat-Shamir Schnorr verification
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


class AttestationVerificationError(ValueError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class AttestationVerificationResult:
    issuer: str
    audience: str
    kid: str | None
    iat: int | float
    exp: int | float
    verified_at: int
    hwmodel: str
    swname: str
    secboot: bool
    dbgstat: str
    image_digest: str
    caller_nonce_hex: str
    peer_pubkey_hex: str
    binding_hash: str
    digest_pinned: bool = True
    ephemeral_pubkey_hex: str | None = None
    ephemeral_pubkey_sha256: str | None = None
    pq_hybrid_pubkey_sha256: str | None = None
    state_root_hex: str | None = None
    state_signature_verified: bool = False
    state_receipt_schema: str | None = None
    l1_vault_nft_id: str | None = None
    l1_vault_r8_hex: str | None = None
    l1_anchor_height: int | None = None
    l1_anchor_block_hash: str | None = None
    l1_anchor_verified: bool = False
    l1_client_crosscheck_verified: bool = False
    token_type: str = "OIDC"
    pki_verified: bool = False
    ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _secp_point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow((2 * y1) % _SECP_P, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP_P, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _secp_point_mul(k: int, p: tuple[int, int] | None = _SECP_G) -> tuple[int, int] | None:
    k = k % _SECP_N
    if k == 0 or p is None:
        return None
    res = None
    addend = p
    while k:
        if k & 1:
            res = _secp_point_add(res, addend)
        addend = _secp_point_add(addend, addend)
        k >>= 1
    return res


def _secp_decode_point(data: bytes) -> tuple[int, int]:
    if not isinstance(data, (bytes, bytearray)) or len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("invalid compressed secp256k1 point")
    x = int.from_bytes(data[1:], "big")
    if x >= _SECP_P:
        raise ValueError("x >= P")
    y_sq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y_sq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != y_sq:
        raise ValueError("point not on curve")
    if (y & 1) != (data[0] & 1):
        y = _SECP_P - y
    return (x, y)


def verify_schnorr_signature(signature: bytes, message: bytes, pubkey: bytes) -> bool:
    """Verify 65-byte ErgoScript-compatible secp256k1 Strong Fiat-Shamir Schnorr signature."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 65:
        return False
    a_bytes = bytes(signature[:33])
    z_bytes = bytes(signature[33:65])
    if z_bytes[0] >= 0x80:
        return False
    z = int.from_bytes(z_bytes, "big")
    if not (1 <= z < _SECP_N):
        return False
    try:
        x_point = _secp_decode_point(pubkey)
        a_point = _secp_decode_point(a_bytes)
    except ValueError:
        return False
    e_bytes = hashlib.blake2b(a_bytes + message + bytes(pubkey), digest_size=32).digest()
    if e_bytes[0] >= 0x80:
        return False
    e = int.from_bytes(e_bytes, "big")
    if e == 0 or e >= _SECP_N:
        return False
    lhs = _secp_point_mul(z, _SECP_G)
    rhs = _secp_point_add(a_point, _secp_point_mul(e, x_point))
    return lhs is not None and lhs == rhs


def _eligible(key: Any) -> bool:
    return (isinstance(key, dict) and key.get("kty") == "RSA"
            and key.get("alg") in (None, "RS256") and key.get("use") in (None, "sig"))


def _verify_rs256_raw(signing_input: bytes, signature: bytes, n: int, e: int) -> bool:
    if not isinstance(signature, bytes) or not isinstance(signing_input, bytes):
        return False
    if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
        return False
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if not 0 <= s < n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = _SHA256_DER + hashlib.sha256(signing_input).digest()
    if k < len(t) + 11:
        return False
    expected_em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(em, expected_em)


def verify_rs256_signature(signing_input: bytes, signature: bytes, jwk: dict[str, Any]) -> bool:
    """RFC 8017 section 8.2.2, with the exact SHA-256 DER DigestInfo."""
    if not _eligible(jwk) or not isinstance(signature, bytes) or not isinstance(signing_input, bytes):
        return False
    try:
        n = int.from_bytes(_b64url(jwk.get("n")), "big")
        e = int.from_bytes(_b64url(jwk.get("e")), "big")
    except ValueError:
        return False
    return _verify_rs256_raw(signing_input, signature, n, e)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _check_url(url: str, *, https_only: bool) -> None:
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise AttestationVerificationError("E_URL", "invalid URL or disallowed transport")
    if "#" in url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise AttestationVerificationError("E_URL", "invalid URL or disallowed transport")
    try:
        url.encode("utf-8")
        parts = urlsplit(url)
        port = parts.port
        if (
            parts.hostname
            and parts.username is None
            and parts.password is None
            and "@" not in (parts.netloc or "")
            and not (parts.netloc or "").endswith(":")
            and (port is None or 1 <= port <= 65535)
            and parts.scheme in (("https",) if https_only else ("http", "https"))
        ):
            return
    except (ValueError, UnicodeEncodeError):
        pass
    raise AttestationVerificationError("E_URL", "invalid URL or disallowed transport")


def _get_bytes(url: str, timeout: float) -> bytes:
    try:
        with urllib.request.build_opener(_NoRedirect).open(url, timeout=timeout) as response:
            raw = response.read(1_048_577)
            if response.status != 200 or len(raw) > 1_048_576:
                raise ValueError("invalid HTTP response")
            return raw
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise AttestationVerificationError("E_FETCH", f"could not read response from {urlsplit(url).hostname}") from exc


def _get_json(url: str, timeout: float) -> dict[str, Any]:
    raw = _get_bytes(url, timeout)
    try:
        return _json_object(raw)
    except (ValueError, RecursionError) as exc:
        raise AttestationVerificationError("E_FETCH", f"could not read JSON from {urlsplit(url).hostname}") from exc


def _keys(jwks: dict[str, Any]) -> list[dict[str, Any]]:
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys or not all(isinstance(k, dict) for k in keys):
        raise AttestationVerificationError("E_JWKS", "expected a nonempty signing key set")
    return keys


def fetch_gcp_jwks(discovery_url: str = OIDC_DISCOVERY_URL, timeout: float = 10.0) -> dict[str, Any]:
    """Use only operator-configured discovery endpoints, never a URL from a JWT."""
    _check_url(discovery_url, https_only=True)
    discovery = _get_json(discovery_url, timeout)
    if discovery.get("issuer") != EXPECTED_ISSUER:
        raise AttestationVerificationError("E_ISSUER", "unexpected discovery issuer")
    uri = discovery.get("jwks_uri")
    _check_url(uri, https_only=True)
    jwks = _get_json(uri, timeout)
    _keys(jwks)
    return jwks


def fetch_gcp_pki_root_pem(discovery_url: str = PKI_ROOT_DISCOVERY_URL, timeout: float = 10.0) -> bytes:
    """Fetch Google Confidential Space PKI Root CA certificate from operator-configured endpoint."""
    _check_url(discovery_url, https_only=True)
    discovery = _get_json(discovery_url, timeout)
    uri = discovery.get("root_ca_uri")
    _check_url(uri, https_only=True)
    host = (urlsplit(uri).hostname or "").lower()
    if host not in _ALLOWED_PKI_ROOT_HOSTS:
        raise AttestationVerificationError("E_PKI_ROOT", "unexpected PKI root CA host")
    raw = _get_bytes(uri, timeout).strip()
    if b"BEGIN CERTIFICATE" not in raw and not raw.startswith(b"\x30"):
        raise AttestationVerificationError("E_PKI_ROOT", "malformed PKI root certificate")
    return raw


def _verify_pki_x5c_and_signature(
    token: str,
    header: dict[str, Any],
    signature: bytes,
    *,
    pki_root_pem: bytes | None,
    now: int,
    clock_skew_sec: int,
) -> str:
    """Verify Google Confidential Space PKI JWT x5c certificate chain against pinned Root CA."""
    x5c = header.get("x5c")
    if not isinstance(x5c, list) or not 1 <= len(x5c) <= 5 or not all(isinstance(c, str) and c for c in x5c):
        raise AttestationVerificationError("E_PKI_CHAIN", "PKI token requires 1 to 5 x5c certificates")
    try:
        der_certs = [base64.b64decode(item, validate=True) for item in x5c]
    except Exception as exc:
        raise AttestationVerificationError("E_PKI_CHAIN", "malformed base64 in x5c certificate chain") from exc

    root_bytes = fetch_gcp_pki_root_pem() if pki_root_pem is None else pki_root_pem
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.hazmat.primitives.serialization import Encoding
    except ImportError as exc:
        raise AttestationVerificationError("E_PKI_CRYPTO", "cryptography package required for x5c PKI verification") from exc

    try:
        trusted_root = (
            x509.load_pem_x509_certificate(root_bytes)
            if b"BEGIN CERTIFICATE" in root_bytes
            else x509.load_der_x509_certificate(root_bytes)
        )
        chain = [x509.load_der_x509_certificate(d) for d in der_certs]
    except Exception as exc:
        raise AttestationVerificationError("E_PKI_CHAIN", "failed to parse X.509 certificates") from exc

    trusted_root_der = trusted_root.public_bytes(Encoding.DER)
    if chain[-1].public_bytes(Encoding.DER) != trusted_root_der:
        chain.append(trusted_root)
    if len(chain) < 2:
        raise AttestationVerificationError("E_PKI_CHAIN", "PKI chain must include leaf and trusted root CA")
    seen_der = [c.public_bytes(Encoding.DER) for c in chain]
    if len(set(seen_der)) != len(seen_der):
        raise AttestationVerificationError("E_PKI_CHAIN", "duplicate certificate in x5c chain")

    if not _numeric(now) or not _numeric(clock_skew_sec) or clock_skew_sec < 0:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    try:
        now_dt = datetime.fromtimestamp(now, tz=timezone.utc)
        skew = timedelta(seconds=clock_skew_sec)
        _ = now_dt + skew
        _ = now_dt - skew
    except (OverflowError, OSError, ValueError) as exc:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance") from exc
    recognized_critical_oids = frozenset({
        x509.oid.ExtensionOID.BASIC_CONSTRAINTS,
        x509.oid.ExtensionOID.KEY_USAGE,
        x509.oid.ExtensionOID.EXTENDED_KEY_USAGE,
        x509.oid.ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        x509.oid.ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
        x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
    })
    for idx, cert in enumerate(chain):
        nvb = cert.not_valid_before_utc
        nva = cert.not_valid_after_utc
        if now_dt + skew < nvb or now_dt - skew > nva:
            raise AttestationVerificationError("E_PKI_EXPIRED", f"certificate {idx} outside validity window")
        # RFC 5280 §4.2: fail closed on any unrecognized critical X.509 extension.
        for ext in cert.extensions:
            if ext.critical and ext.oid not in recognized_critical_oids:
                raise AttestationVerificationError(
                    "E_PKI_CHAIN",
                    f"certificate {idx} carries unrecognized critical extension {ext.oid.dotted_string}",
                )
        is_leaf = idx == 0
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            bc = None
        if is_leaf:
            if bc is not None and bc.ca:
                raise AttestationVerificationError("E_PKI_CHAIN", "leaf certificate must not be a CA")
            try:
                ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
                if not ku.digital_signature:
                    raise AttestationVerificationError("E_PKI_CHAIN", "leaf certificate KeyUsage lacks digitalSignature")
            except x509.ExtensionNotFound:
                pass
        else:
            if bc is None or not bc.ca:
                raise AttestationVerificationError("E_PKI_CHAIN", f"issuer certificate {idx} lacks CA BasicConstraints")
            if bc.path_length is not None and (idx - 1) > bc.path_length:
                raise AttestationVerificationError("E_PKI_CHAIN", f"issuer certificate {idx} pathLenConstraint violated")
            try:
                ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            except x509.ExtensionNotFound as exc:
                raise AttestationVerificationError(
                    "E_PKI_CHAIN",
                    f"issuer certificate {idx} missing mandatory KeyUsage(keyCertSign)",
                ) from exc
            if not ku.key_cert_sign:
                raise AttestationVerificationError("E_PKI_CHAIN", f"issuer certificate {idx} lacks keyCertSign")

    for idx in range(len(chain) - 1):
        child, parent = chain[idx], chain[idx + 1]
        if child.issuer != parent.subject:
            raise AttestationVerificationError("E_PKI_CHAIN", f"certificate {idx} issuer mismatch")
        sig_hash = child.signature_hash_algorithm
        if sig_hash is None or sig_hash.name.lower() not in ("sha256", "sha384", "sha512"):
            raise AttestationVerificationError("E_PKI_CHAIN", f"weak or unsupported certificate hash on cert {idx}")
        pub = parent.public_key()
        try:
            if isinstance(pub, rsa.RSAPublicKey):
                sig_params = child.signature_algorithm_parameters
                pad = sig_params if isinstance(sig_params, padding.PSS) else padding.PKCS1v15()
                pub.verify(child.signature, child.tbs_certificate_bytes, pad, sig_hash)
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(sig_hash))
            else:
                raise AttestationVerificationError("E_PKI_CHAIN", "unsupported issuer public key algorithm")
        except AttestationVerificationError:
            raise
        except Exception as exc:
            raise AttestationVerificationError("E_PKI_CHAIN", f"certificate {idx} signature verification failed") from exc

    if chain[-1].public_bytes(Encoding.DER) != trusted_root_der:
        raise AttestationVerificationError("E_PKI_ROOT", "chain does not terminate at trusted root CA")

    leaf_pub = chain[0].public_key()
    if not isinstance(leaf_pub, rsa.RSAPublicKey):
        raise AttestationVerificationError("E_PKI_CHAIN", "expected RSA leaf key for RS256 PKI JWT")
    nums = leaf_pub.public_numbers()
    signed = token.rsplit(".", 1)[0].encode("ascii")
    if not _verify_rs256_raw(signed, signature, nums.n, nums.e):
        raise AttestationVerificationError("E_SIGNATURE", "invalid RS256 PKI JWT signature")
    return "x5c-sha256:" + hashlib.sha256(chain[0].public_bytes(Encoding.DER)).hexdigest()[:16]


def _authenticate(
    token: str,
    jwks: dict[str, Any] | None,
    *,
    token_type: str = "auto",
    pki_root_pem: bytes | None = None,
    now: int,
    clock_skew_sec: int,
) -> tuple[dict[str, Any], str | None, str]:
    try:
        if isinstance(token, str) and token.endswith(".") and token.count(".") == 2:
            if _json_object(_b64url(token.split(".")[0])).get("alg") != "RS256":
                raise AttestationVerificationError("E_ALG", "RS256 required")
        header, claims, signature = decode_jwt_unverified(token)
    except AttestationVerificationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise AttestationVerificationError("E_JWT", "malformed compact JWT") from exc
    if header.get("alg") != "RS256" or "crit" in header or "b64" in header:
        raise AttestationVerificationError("E_ALG", "ordinary RS256 JWT required")

    if not isinstance(token_type, str):
        raise AttestationVerificationError("E_INPUT", "token_type must be auto, oidc, or pki")
    mode = token_type.lower()
    if mode not in ("auto", "oidc", "pki"):
        raise AttestationVerificationError("E_INPUT", "token_type must be auto, oidc, or pki")
    has_x5c = "x5c" in header
    if mode == "pki" or (mode == "auto" and has_x5c):
        kid = _verify_pki_x5c_and_signature(
            token, header, signature, pki_root_pem=pki_root_pem, now=now, clock_skew_sec=clock_skew_sec
        )
        return claims, kid, "PKI"

    kid = header.get("kid")
    if "kid" in header and (not isinstance(kid, str) or not kid):
        raise AttestationVerificationError("E_KID", "invalid signing key ID")
    keys = _keys(fetch_gcp_jwks() if jwks is None else jwks)
    matches = [k for k in keys if _eligible(k) and (kid is None or k.get("kid") == kid)]
    if len(matches) != 1:
        raise AttestationVerificationError("E_KID", "no unique matching RSA signing key")
    signed = token.rsplit(".", 1)[0].encode("ascii")
    if not verify_rs256_signature(signed, signature, matches[0]):
        raise AttestationVerificationError("E_SIGNATURE", "invalid RS256 signature")
    return claims, kid, "OIDC"


def _numeric(value: Any) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _check_identity(claims: dict[str, Any], audience: str, now: int, skew: int) -> None:
    if claims.get("iss") != EXPECTED_ISSUER:
        raise AttestationVerificationError("E_ISSUER", "unexpected token issuer")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    if (not isinstance(audience, str) or not audience or not all(isinstance(a, str) for a in audiences)
            or audience not in audiences):
        raise AttestationVerificationError("E_AUDIENCE", "expected audience missing or malformed")
    if not _numeric(now) or not _numeric(skew) or skew < 0:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    for field in ("iat", "exp", "nbf"):
        if field == "nbf" and field not in claims:
            continue
        if not _numeric(claims.get(field)):
            raise AttestationVerificationError("E_TIME", f"{field} must be a finite number")
    if claims["exp"] <= now - skew:
        raise AttestationVerificationError("E_EXPIRED", "token expired")
    if claims["iat"] > now + skew or claims.get("nbf", now) > now + skew:
        raise AttestationVerificationError("E_NOT_YET_VALID", "token is not yet valid")
    if claims["exp"] <= claims["iat"]:
        raise AttestationVerificationError("E_TIME", "exp must follow iat")


def _equal_text(actual: Any, expected: Any) -> bool:
    if not isinstance(actual, str) or not isinstance(expected, str):
        return False
    try:
        return hmac.compare_digest(actual.encode("utf-8"), expected.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def _verify_state_receipt_detailed(
    state_receipt: dict[str, Any],
    *,
    caller_nonce_hex: str,
    peer_pubkey_hex: str,
    ephemeral_pubkey_hex: str,
    expected_audience: str,
    expected_state_root: str | None,
    now: int,
    clock_skew_sec: int,
) -> tuple[str, dict[str, Any]]:
    if not isinstance(state_receipt, dict):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt must be a JSON object")
    schema = state_receipt.get("schema")
    if schema not in (STATE_RECEIPT_SCHEMA, STATE_RECEIPT_SCHEMA_V2):
        raise AttestationVerificationError("E_STATE_SIG", "unexpected state_receipt schema")
    if state_receipt.get("signature_alg") != EPHEMERAL_KEY_ALG:
        raise AttestationVerificationError("E_STATE_SIG", "unexpected state_receipt signature_alg")
    if not _equal_text(state_receipt.get("audience"), expected_audience):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt audience mismatch")
    if not _equal_text(str(state_receipt.get("caller_nonce_hex", "")).lower(), caller_nonce_hex.lower()):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt caller_nonce mismatch")
    if not _equal_text(str(state_receipt.get("peer_pubkey_hex", "")).lower(), peer_pubkey_hex.lower()):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt peer_pubkey mismatch")
    if not _equal_text(str(state_receipt.get("ephemeral_pubkey_hex", "")).lower(), ephemeral_pubkey_hex.lower()):
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt ephemeral_pubkey mismatch")
    issued_at = state_receipt.get("issued_at")
    if type(issued_at) is not int or issued_at > now + clock_skew_sec or issued_at < now - 300 - clock_skew_sec:
        raise AttestationVerificationError("E_STATE_SIG", "state_receipt issued_at outside freshness window")
    state_root = state_receipt.get("state_root_hex")
    if not isinstance(state_root, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){32,64}", state_root):
        raise AttestationVerificationError("E_STATE_ROOT", "malformed state_root_hex")
    state_root_norm = state_root.lower()
    if expected_state_root is not None:
        if not isinstance(expected_state_root, str):
            raise AttestationVerificationError("E_STATE_ROOT", "expected_state_root must be a hex string")
        if not _equal_text(state_root_norm, expected_state_root.lower()):
            raise AttestationVerificationError("E_STATE_ROOT", "state_receipt state_root_hex does not match live node root")
    sig_hex = state_receipt.get("signature_hex")
    if not isinstance(sig_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{130}", sig_hex):
        raise AttestationVerificationError("E_STATE_SIG", "malformed 65-byte Schnorr signature_hex")
    l1_meta: dict[str, Any] = {
        "schema": schema,
        "l1_vault_nft_id": None,
        "l1_vault_r8_hex": None,
        "l1_anchor_height": None,
        "l1_anchor_block_hash": None,
        "l1_anchor_verified": False,
    }
    try:
        if schema == STATE_RECEIPT_SCHEMA_V2:
            l1_nft = _opt_hex32(state_receipt.get("l1_vault_nft_id"), "l1_vault_nft_id")
            l1_r8 = _opt_hex32(state_receipt.get("l1_vault_r8_hex"), "l1_vault_r8_hex")
            l1_bh = _opt_hex32(state_receipt.get("l1_anchor_block_hash"), "l1_anchor_block_hash")
            l1_h = state_receipt.get("l1_anchor_height")
            l1_ok = state_receipt.get("l1_anchor_verified")
            if l1_h is not None and (type(l1_h) is not int or l1_h < 0):
                raise ValueError("l1_anchor_height must be a nonnegative integer or None")
            if not isinstance(l1_ok, bool):
                raise ValueError("l1_anchor_verified must be boolean")
            msg = build_state_receipt_message(
                caller_nonce_hex=caller_nonce_hex,
                peer_pubkey_hex=peer_pubkey_hex,
                ephemeral_pubkey_hex=ephemeral_pubkey_hex,
                state_root_hex=state_root_norm,
                audience=expected_audience,
                issued_at=issued_at,
                schema=STATE_RECEIPT_SCHEMA_V2,
                l1_vault_nft_id=l1_nft,
                l1_vault_r8_hex=l1_r8,
                l1_anchor_height=l1_h,
                l1_anchor_block_hash=l1_bh,
                l1_anchor_verified=l1_ok,
            )
            l1_meta.update({
                "l1_vault_nft_id": l1_nft,
                "l1_vault_r8_hex": l1_r8,
                "l1_anchor_height": l1_h,
                "l1_anchor_block_hash": l1_bh,
                "l1_anchor_verified": l1_ok,
            })
        else:
            msg = build_state_receipt_message(
                caller_nonce_hex=caller_nonce_hex,
                peer_pubkey_hex=peer_pubkey_hex,
                ephemeral_pubkey_hex=ephemeral_pubkey_hex,
                state_root_hex=state_root_norm,
                audience=expected_audience,
                issued_at=issued_at,
            )
        eph_bytes = _peer_bytes(ephemeral_pubkey_hex)
    except ValueError as exc:
        raise AttestationVerificationError("E_STATE_SIG", str(exc)) from exc
    if not verify_schnorr_signature(bytes.fromhex(sig_hex), msg, eph_bytes):
        raise AttestationVerificationError("E_STATE_SIG", "invalid in-enclave ephemeral Schnorr state signature")
    return state_root_norm, l1_meta


def _verify_state_receipt(
    state_receipt: dict[str, Any],
    *,
    caller_nonce_hex: str,
    peer_pubkey_hex: str,
    ephemeral_pubkey_hex: str,
    expected_audience: str,
    expected_state_root: str | None,
    now: int,
    clock_skew_sec: int,
) -> str:
    state_root_norm, _ = _verify_state_receipt_detailed(
        state_receipt,
        caller_nonce_hex=caller_nonce_hex,
        peer_pubkey_hex=peer_pubkey_hex,
        ephemeral_pubkey_hex=ephemeral_pubkey_hex,
        expected_audience=expected_audience,
        expected_state_root=expected_state_root,
        now=now,
        clock_skew_sec=clock_skew_sec,
    )
    return state_root_norm


EMPTY_AVL_DIGEST_HEX32 = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e1609"


def _crosscheck_l1_anchor(
    *,
    l1_meta: dict[str, Any],
    state_root_hex: str | None,
    peer_pubkey_hex: str,
    expected_vault_nft_id: str | None = None,
    require_l1_anchor: bool = False,
    live_l1_vault: dict[str, Any] | None = None,
    live_l1_height: int | None = None,
    live_l1_block_hash: str | None = None,
    max_anchor_age_blocks: int = 30,
) -> bool:
    """Enforce ProVerif/Tamarin TDX_L1_ANCHOR_SPEC §5.2 client-side anti-rollback cross-checks."""
    must_check = require_l1_anchor or (expected_vault_nft_id is not None) or (live_l1_vault is not None)
    if not must_check:
        return False
    if l1_meta.get("schema") != STATE_RECEIPT_SCHEMA_V2 or l1_meta.get("l1_anchor_verified") is not True:
        raise AttestationVerificationError(
            "E_L1_ANCHOR_UNVERIFIED",
            "enclave did not attest a verified Ergo L1 boot anchor (state_receipt/2 l1_anchor_verified=true required)",
        )
    attested_nft = l1_meta.get("l1_vault_nft_id")
    attested_r8 = l1_meta.get("l1_vault_r8_hex")
    attested_h = l1_meta.get("l1_anchor_height")
    attested_bh = l1_meta.get("l1_anchor_block_hash")
    if not attested_nft or not attested_r8 or type(attested_h) is not int or not attested_bh:
        raise AttestationVerificationError("E_L1_ANCHOR_UNVERIFIED", "incomplete L1 anchor fields in state_receipt/2")
    if expected_vault_nft_id is not None:
        exp_nft = _opt_hex32(expected_vault_nft_id, "expected_vault_nft_id")
        if not _equal_text(attested_nft.lower(), str(exp_nft).lower()):
            raise AttestationVerificationError("E_L1_VAULT_MISMATCH", "state_receipt l1_vault_nft_id mismatch")
    if live_l1_vault is None:
        if require_l1_anchor:
            raise AttestationVerificationError(
                "E_L1_ANCHOR_UNVERIFIED",
                "independent live Ergo L1 vault cross-check required when require_l1_anchor=True",
            )
        return False
    if not isinstance(live_l1_vault, dict):
        raise AttestationVerificationError("E_L1_ANCHOR_UNVERIFIED", "live_l1_vault must be a dict")
    live_nft = str(live_l1_vault.get("vault_nft_id") or "").lower()
    live_hot_pk = str(live_l1_vault.get("bank_hot_pubkey") or "").lower()
    live_r8 = str(live_l1_vault.get("avl_digest_r8") or "").lower()
    if not _equal_text(live_nft, attested_nft.lower()):
        raise AttestationVerificationError("E_L1_VAULT_MISMATCH", "live Ergo L1 vault NFT mismatch")
    if not _equal_text(live_hot_pk, peer_pubkey_hex.lower()):
        raise AttestationVerificationError(
            "E_HOTKEY_ROTATED_OR_MISMATCH",
            "live Ergo L1 V17 vault R4 bankHotPk does not match attested peer_pubkey_hex",
        )
    if not _equal_text(live_r8, attested_r8.lower()):
        raise AttestationVerificationError(
            "E_L1_STATE_ROLLBACK",
            "attested l1_vault_r8_hex does not match current confirmed Ergo L1 V17_Vault.R8 (rollback detected)",
        )
    if live_r8 == ("00" * 32):
        abc = live_l1_vault.get("active_bill_count", 0)
        if type(abc) is not int or abc != 0:
            raise AttestationVerificationError(
                "E_L1_STATE_ROLLBACK",
                "genesis zero R8 invalid when live Ergo L1 vault has active_bill_count > 0",
            )
        if state_root_hex is not None and not _equal_text(state_root_hex[:64].lower(), EMPTY_AVL_DIGEST_HEX32):
            raise AttestationVerificationError(
                "E_L1_STATE_ROLLBACK",
                "genesis zero R8 requires attested state_root_hex[:64] to match empty Scorex AVL+ digest",
            )
    elif state_root_hex is not None:
        if not _equal_text(state_root_hex[:64].lower(), live_r8):
            raise AttestationVerificationError(
                "E_L1_STATE_ROLLBACK",
                "attested AVL+ state_root_hex[:64] diverges from confirmed Ergo L1 V17_Vault.R8",
            )
    if live_l1_height is not None:
        if type(live_l1_height) is not int or type(max_anchor_age_blocks) is not int:
            raise AttestationVerificationError("E_L1_ANCHOR_UNVERIFIED", "live_l1_height and max_anchor_age_blocks must be integers")
        if attested_h > live_l1_height:
            raise AttestationVerificationError(
                "E_L1_ANCHOR_FUTURE",
                f"attested l1_anchor_height {attested_h} exceeds live Ergo L1 height {live_l1_height}",
            )
        if max_anchor_age_blocks >= 0 and live_l1_height - attested_h > max_anchor_age_blocks:
            raise AttestationVerificationError(
                "E_L1_ANCHOR_STALE",
                f"attested l1_anchor_height {attested_h} is stale vs live Ergo L1 height {live_l1_height}",
            )
    expected_bh = live_l1_block_hash or live_l1_vault.get("anchor_block_hash") or (
        live_l1_vault.get("best_block_id")
        if live_l1_height is not None and int(attested_h) == int(live_l1_height)
        else None
    )
    if expected_bh is not None:
        if not _equal_text(str(attested_bh).lower(), str(expected_bh).lower()):
            raise AttestationVerificationError(
                "E_L1_BLOCK_HASH_MISMATCH",
                "attested l1_anchor_block_hash does not match confirmed Ergo L1 block hash",
            )
    return True


def verify_attestation_token(
    token: str,
    *,
    expected_digest: str | None = None,
    caller_nonce: bytes | str,
    peer_pubkey: bytes | str,
    jwks: dict[str, Any] | None = None,
    expected_audience: str = DEFAULT_AUDIENCE,
    now_ts: int | None = None,
    clock_skew_sec: int = 60,
    ephemeral_pubkey: bytes | str | None = None,
    pq_hybrid_pubkey: bytes | str | None = None,
    state_receipt: dict[str, Any] | None = None,
    expected_state_root: str | None = None,
    expected_vault_nft_id: str | None = None,
    require_l1_anchor: bool = False,
    live_l1_vault: dict[str, Any] | None = None,
    live_l1_height: int | None = None,
    live_l1_block_hash: str | None = None,
    max_anchor_age_blocks: int = 30,
    token_type: str = "auto",
    pki_root_pem: bytes | None = None,
    allow_unpinned_digest: bool = False,
) -> AttestationVerificationResult:
    """Authenticate evidence against local policy and an independently held challenge."""
    digest_pinned = expected_digest is not None
    if digest_pinned:
        if not isinstance(expected_digest, str) or not _DIGEST_RE.fullmatch(expected_digest):
            raise AttestationVerificationError("E_EXPECTED_DIGEST", "expected sha256: and 64 lowercase hex digits")
    elif not allow_unpinned_digest:
        raise AttestationVerificationError("E_EXPECTED_DIGEST", "expected_digest is required")

    try:
        peer_hex = _peer_bytes(peer_pubkey).hex()
        nonce_bytes = _nonce_bytes(caller_nonce)
        nonce_hex = nonce_bytes.hex()
        eph_hex: str | None = None
        eph_sha: str | None = None
        pq_sha: str | None = None
        if pq_hybrid_pubkey is not None:
            if ephemeral_pubkey is None:
                raise AttestationVerificationError(
                    "E_BINDING_INPUT",
                    "pq_hybrid_pubkey binding (valun-tee-bind/3) requires ephemeral_pubkey",
                )
            eph_bytes = _peer_bytes(ephemeral_pubkey)
            eph_hex = eph_bytes.hex()
            if hmac.compare_digest(eph_hex, peer_hex):
                raise AttestationVerificationError(
                    "E_EPHEMERAL_REUSE",
                    "ephemeral RAM-only pubkey must be distinct from persistent bank peer_pubkey",
                )
            eph_sha = compute_ephemeral_pubkey_hash(eph_bytes).hex()
            pq_bytes = _pq_hybrid_pubkey_bytes(pq_hybrid_pubkey)
            pq_sha = compute_pq_hybrid_pubkey_hash(pq_bytes).hex()
            binding = compute_pq_binding_hash(caller_nonce, peer_pubkey, eph_bytes, pq_bytes)
        elif ephemeral_pubkey is not None:
            eph_bytes = _peer_bytes(ephemeral_pubkey)
            eph_hex = eph_bytes.hex()
            if hmac.compare_digest(eph_hex, peer_hex):
                raise AttestationVerificationError(
                    "E_EPHEMERAL_REUSE",
                    "ephemeral RAM-only pubkey must be distinct from persistent bank peer_pubkey",
                )
            eph_sha = compute_ephemeral_pubkey_hash(eph_bytes).hex()
            binding = compute_ephemeral_binding_hash(nonce_bytes, peer_pubkey, eph_bytes)
        else:
            binding = compute_binding_hash(nonce_bytes, peer_pubkey)
    except AttestationVerificationError:
        raise
    except ValueError as exc:
        raise AttestationVerificationError("E_BINDING_INPUT", str(exc)) from exc

    if now_ts is not None and not _numeric(now_ts):
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    if not _numeric(clock_skew_sec) or clock_skew_sec < 0:
        raise AttestationVerificationError("E_TIME", "invalid clock or skew allowance")
    now = int(time.time()) if now_ts is None else now_ts
    claims, kid, resolved_type = _authenticate(
        token, jwks, token_type=token_type, pki_root_pem=pki_root_pem, now=now, clock_skew_sec=clock_skew_sec
    )
    _check_identity(claims, expected_audience, now, clock_skew_sec)
    if claims.get("hwmodel") != EXPECTED_HWMODEL:
        raise AttestationVerificationError("E_HWMODEL", "Intel TDX (GCP_INTEL_TDX) required")
    if claims.get("swname") != EXPECTED_SWNAME:
        raise AttestationVerificationError("E_SWNAME", "Confidential Space required")
    if claims.get("secboot") is not True:
        raise AttestationVerificationError("E_SECBOOT", "secure boot must be true")
    if claims.get("dbgstat") != EXPECTED_DBGSTAT:
        raise AttestationVerificationError("E_DBGSTAT", "debug must be disabled since boot")
    submods = claims.get("submods")
    container = submods.get("container") if isinstance(submods, dict) else None
    actual_digest = container.get("image_digest") if isinstance(container, dict) else None
    if not isinstance(actual_digest, str) or not _DIGEST_RE.fullmatch(actual_digest):
        raise AttestationVerificationError("E_DIGEST", "container image digest missing or malformed")
    if digest_pinned and not _equal_text(actual_digest, expected_digest):
        raise AttestationVerificationError("E_DIGEST", "container image digest mismatch")
    nonces = claims.get("eat_nonce")
    if isinstance(nonces, str):
        nonces = [nonces]
    if not isinstance(nonces, list) or not any(_equal_text(x, binding) for x in nonces):
        raise AttestationVerificationError("E_BINDING", "challenge or key binding does not match eat_nonce")

    verified_state_root: str | None = None
    state_sig_ok = False
    l1_meta: dict[str, Any] = {
        "schema": None,
        "l1_vault_nft_id": None,
        "l1_vault_r8_hex": None,
        "l1_anchor_height": None,
        "l1_anchor_block_hash": None,
        "l1_anchor_verified": False,
    }
    if state_receipt is not None:
        if eph_hex is None:
            raise AttestationVerificationError("E_STATE_SIG", "state_receipt requires ephemeral_pubkey")
        verified_state_root, l1_meta = _verify_state_receipt_detailed(
            state_receipt,
            caller_nonce_hex=nonce_hex,
            peer_pubkey_hex=peer_hex,
            ephemeral_pubkey_hex=eph_hex,
            expected_audience=expected_audience,
            expected_state_root=expected_state_root,
            now=now,
            clock_skew_sec=clock_skew_sec,
        )
        state_sig_ok = True
    l1_crosscheck_ok = _crosscheck_l1_anchor(
        l1_meta=l1_meta,
        state_root_hex=verified_state_root,
        peer_pubkey_hex=peer_hex,
        expected_vault_nft_id=expected_vault_nft_id,
        require_l1_anchor=require_l1_anchor,
        live_l1_vault=live_l1_vault,
        live_l1_height=live_l1_height,
        live_l1_block_hash=live_l1_block_hash,
        max_anchor_age_blocks=max_anchor_age_blocks,
    )

    return AttestationVerificationResult(
        issuer=claims["iss"],
        audience=expected_audience,
        kid=kid,
        iat=claims["iat"],
        exp=claims["exp"],
        verified_at=now,
        hwmodel=claims["hwmodel"],
        swname=claims["swname"],
        secboot=claims["secboot"],
        dbgstat=claims["dbgstat"],
        image_digest=actual_digest,
        digest_pinned=digest_pinned,
        caller_nonce_hex=nonce_hex,
        peer_pubkey_hex=peer_hex,
        binding_hash=binding,
        ephemeral_pubkey_hex=eph_hex,
        ephemeral_pubkey_sha256=eph_sha,
        pq_hybrid_pubkey_sha256=pq_sha,
        state_root_hex=verified_state_root,
        state_signature_verified=state_sig_ok,
        state_receipt_schema=l1_meta["schema"],
        l1_vault_nft_id=l1_meta["l1_vault_nft_id"],
        l1_vault_r8_hex=l1_meta["l1_vault_r8_hex"],
        l1_anchor_height=l1_meta["l1_anchor_height"],
        l1_anchor_block_hash=l1_meta["l1_anchor_block_hash"],
        l1_anchor_verified=bool(l1_meta["l1_anchor_verified"]),
        l1_client_crosscheck_verified=l1_crosscheck_ok,
        token_type=resolved_type,
        pki_verified=(resolved_type == "PKI"),
    )


def _fetch_live_v17_vault_for_crosscheck(
    vault_nft_id: str,
    *,
    anchor_height: int | None = None,
) -> tuple[dict[str, Any], int | None, str | None]:
    """Independently fetch and decode the live Ergo L1 V17 vault box, tip height, and confirmed anchor block hash."""
    from valun_core.ergo_mainnet import ErgoMainnetClient, decode_v17_dark_bank_box

    client = ErgoMainnetClient()
    boxes = client.fetch_unspent_boxes_by_token_id(vault_nft_id, limit=5)
    if not boxes:
        raise AttestationVerificationError("E_L1_VAULT_MISMATCH", f"no unspent Ergo L1 box found for NFT {vault_nft_id}")
    decoded = decode_v17_dark_bank_box(
        boxes[0],
        expected_v17_bill_hash=client.v17_batch_bill_meta["ergo_tree_blake2b256"],
        expected_v14_bill_hash=client.v14_btc_bill_meta["ergo_tree_blake2b256"],
    )
    if not decoded.get("valid_v17_dark_bank") or not decoded.get("invariants_ok"):
        raise AttestationVerificationError("E_L1_VAULT_MISMATCH", "live Ergo L1 V17 vault failed invariant decode")
    info = client.fetch_explorer_state()
    if not (isinstance(info, dict) and info.get("reachable")):
        info = client.fetch_node_info(client.primary_url)
    height = int(info["full_height"]) if isinstance(info, dict) and info.get("reachable") and isinstance(info.get("full_height"), int) else None
    best_bh = info.get("best_block_id") if isinstance(info, dict) and isinstance(info.get("best_block_id"), str) and len(info["best_block_id"]) == 64 else None
    anchor_bh: str | None = None
    if isinstance(anchor_height, int):
        if height is not None and anchor_height == height and best_bh:
            anchor_bh = best_bh.lower()
        elif height is None or anchor_height <= height:
            anchor_bh = client.fetch_block_id_at_height(anchor_height)
    return decoded, height, anchor_bh


def _cbor_uint(major: int, value: int) -> bytes:
    if type(value) is not int or value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard integer out of uint64 range")
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return bytes([prefix | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + value.to_bytes(4, "big")
    return bytes([prefix | 27]) + value.to_bytes(8, "big")


def _cbor_bytes(raw: bytes) -> bytes:
    return _cbor_uint(2, len(raw)) + raw


def _cbor_text(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _cbor_uint(3, len(raw)) + raw


def _verify_peer_card_json(card: dict[str, Any], *, expected_bank_pubkey_hex: str) -> str | None:
    """Verify canonical `PeerCard` Schnorr signature over `/valun/p2p/card.json` (including `pq_hybrid_pubkey`)."""
    peer_id = card.get("peer_id")
    if not isinstance(peer_id, str) or not (1 <= len(peer_id) <= 128):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard peer_id missing or invalid")
    bank_pk_hex = card.get("bank_pubkey")
    if not isinstance(bank_pk_hex, str) or not _equal_text(bank_pk_hex.lower(), expected_bank_pubkey_hex.lower()):
        raise AttestationVerificationError("E_CARD", "PeerCard bank_pubkey mismatch")
    try:
        bank_pk = _peer_bytes(bank_pk_hex)
    except ValueError as exc:
        raise AttestationVerificationError("E_CARD", str(exc)) from exc
    endpoint_url = card.get("endpoint_url")
    if not isinstance(endpoint_url, str) or not endpoint_url:
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard endpoint_url missing or invalid")
    caps = card.get("capabilities")
    if not isinstance(caps, list) or not all(isinstance(c, str) and 1 <= len(c) <= 64 for c in caps):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard capabilities missing or invalid")
    if caps != sorted(set(caps)):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard capabilities must be sorted and unique")
    created_at = card.get("created_at")
    if type(created_at) is not int or created_at < 0 or created_at > (1 << 63) - 1:
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard created_at missing or invalid")
    sig_hex = card.get("signature_hex")
    if not isinstance(sig_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{130}", sig_hex):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard signature_hex missing or invalid")
    sig65 = bytes.fromhex(sig_hex)

    raw_pq = card.get("pq_hybrid_pubkey")
    pq_bytes: bytes | None = None
    if raw_pq is not None and raw_pq != "":
        try:
            pq_bytes = _pq_hybrid_pubkey_bytes(raw_pq)
        except ValueError as exc:
            raise AttestationVerificationError("E_CARD_SIGNATURE", f"PeerCard pq_hybrid_pubkey invalid: {exc}") from exc

    caps_cbor = _cbor_uint(4, len(caps)) + b"".join(_cbor_text(c) for c in caps)
    head_pairs = (
        b"\x00\x01"
        + b"\x01" + _cbor_text(peer_id)
        + b"\x02" + _cbor_bytes(bank_pk)
        + b"\x03" + _cbor_text(endpoint_url)
        + b"\x04" + caps_cbor
        + b"\x05" + _cbor_uint(0, created_at)
    )
    unsigned_cbor = (
        _cbor_uint(5, 7 if pq_bytes is not None else 6)
        + head_pairs
        + ((b"\x07" + _cbor_bytes(pq_bytes)) if pq_bytes is not None else b"")
    )
    signing_digest = hashlib.blake2b(b"valun/p2p/peer-card/1\x00" + unsigned_cbor, digest_size=32).digest()

    card_cbor_hex = card.get("card_cbor_hex")
    if card_cbor_hex is not None:
        signed_cbor = (
            _cbor_uint(5, 8 if pq_bytes is not None else 7)
            + head_pairs
            + b"\x06" + _cbor_bytes(sig65)
            + ((b"\x07" + _cbor_bytes(pq_bytes)) if pq_bytes is not None else b"")
        )
        if not isinstance(card_cbor_hex, str) or not _equal_text(card_cbor_hex.lower(), signed_cbor.hex()):
            raise AttestationVerificationError("E_CARD_SIGNATURE", "PeerCard card_cbor_hex mismatch")

    if not verify_schnorr_signature(sig65, signing_digest, bank_pk):
        raise AttestationVerificationError("E_CARD_SIGNATURE", "Invalid PeerCard Schnorr signature")
    return pq_bytes.hex() if pq_bytes is not None else None


def verify_remote_enclave(
    base_url: str,
    *,
    expected_digest: str | None = None,
    expected_pubkey: str | None = None,
    expected_audience: str | None = None,
    expected_vault_nft_id: str | None = None,
    require_l1_anchor: bool = False,
    live_l1_vault: dict[str, Any] | None = None,
    live_l1_height: int | None = None,
    live_l1_block_hash: str | None = None,
    max_anchor_age_blocks: int = 30,
    cross_check_card: bool = True,
    cross_check_health: bool = True,
    timeout: float = 15.0,
    jwks: dict[str, Any] | None = None,
    pki_root_pem: bytes | None = None,
    token_type: str = "auto",
    allow_unpinned_digest: bool = False,
    verify_pki_if_present: bool = True,
    require_ephemeral: bool = True,
    pq_hybrid_pubkey: bytes | str | None = None,
    require_pq_binding: bool = True,
) -> AttestationVerificationResult:
    _check_url(base_url, https_only=False)
    if "?" in base_url or "#" in base_url:
        raise AttestationVerificationError("E_URL", "base URL must omit query and fragment")
    base = base_url.rstrip("/")
    nonce = secrets.token_hex(32)
    q_extra = "&token_type=PKI" if token_type.lower() == "pki" else ""
    send_bind_pq = (
        require_pq_binding is True
        or pq_hybrid_pubkey is not None
        or (require_pq_binding is None and require_ephemeral)
    )
    if send_bind_pq:
        q_extra += "&bind_pq=1"
    evidence = _get_json(f"{base}/bank/attestation?nonce={nonce}{q_extra}", timeout)
    token = evidence.get("token")
    if evidence.get("enclave_mode") is not True or not isinstance(token, str) or not token:
        raise AttestationVerificationError("E_UNAVAILABLE", "live enclave token required")
    key = evidence.get("peer_pubkey_hex")
    if not isinstance(key, str) or (expected_pubkey is not None and expected_pubkey != key):
        raise AttestationVerificationError("E_PUBKEY", "missing or unexpected peer key")
    card_pq_key: str | None = None
    card_sig_verified = False
    if cross_check_card:
        card = _get_json(f"{base}/valun/p2p/card.json", timeout)
        if card.get("bank_pubkey") != key:
            raise AttestationVerificationError("E_CARD", "PeerCard bank_pubkey mismatch")
        has_card_pq = card.get("pq_hybrid_pubkey") not in (None, "")
        has_signed_card = has_card_pq or ("signature_hex" in card) or ("card_cbor_hex" in card)
        if has_signed_card:
            card_pq_key = _verify_peer_card_json(card, expected_bank_pubkey_hex=key)
            card_sig_verified = True

    eph_key = evidence.get("ephemeral_pubkey_hex")
    state_receipt = evidence.get("state_receipt")
    if require_ephemeral or evidence.get("schema") in ("valun-tee-attestation/2", "valun-tee-attestation/3"):
        if not isinstance(eph_key, str) or not eph_key:
            raise AttestationVerificationError("E_EPHEMERAL", "ephemeral_pubkey_hex required (anti-downgrade)")
        if not isinstance(state_receipt, dict):
            raise AttestationVerificationError("E_STATE_SIG", "signed state_receipt required (anti-downgrade)")

    pq_required = send_bind_pq or (card_pq_key is not None)
    if pq_required:
        ev_pq = evidence.get("pq_hybrid_pubkey_hex")
        if evidence.get("schema") != "valun-tee-attestation/3" or not isinstance(ev_pq, str) or not ev_pq:
            raise AttestationVerificationError(
                "E_PQ_DOWNGRADE",
                "enclave downgraded below valun-tee-attestation/3 while PQ binding is required",
            )
        if cross_check_card and not card_sig_verified:
            raise AttestationVerificationError(
                "E_CARD_SIGNATURE",
                "signed PeerCard required when cross_check_card and PQ binding are enabled",
            )

    evidence_pq_hex: str | None = None
    if evidence.get("schema") == "valun-tee-attestation/3":
        raw_ev_pq = evidence.get("pq_hybrid_pubkey_hex")
        if not isinstance(raw_ev_pq, str) or not raw_ev_pq:
            raise AttestationVerificationError("E_PQ_DOWNGRADE", "valun-tee-attestation/3 missing pq_hybrid_pubkey_hex")
        try:
            evidence_pq_hex = _pq_hybrid_pubkey_bytes(raw_ev_pq).hex()
        except ValueError as exc:
            raise AttestationVerificationError("E_BINDING_INPUT", str(exc)) from exc

    pinned_pq_hex: str | None = None
    if pq_hybrid_pubkey is not None:
        try:
            pinned_pq_hex = _pq_hybrid_pubkey_bytes(pq_hybrid_pubkey).hex()
        except ValueError as exc:
            raise AttestationVerificationError("E_BINDING_INPUT", str(exc)) from exc

    if pinned_pq_hex is not None and evidence_pq_hex is not None and not _equal_text(pinned_pq_hex, evidence_pq_hex):
        raise AttestationVerificationError("E_CARD", "pinned pq_hybrid_pubkey diverges from attested pq_hybrid_pubkey_hex")
    if evidence_pq_hex is not None and card_pq_key is not None and not _equal_text(evidence_pq_hex, card_pq_key):
        raise AttestationVerificationError("E_CARD", "PeerCard pq_hybrid_pubkey mismatch")
    if evidence_pq_hex is not None and card_sig_verified and card_pq_key is None:
        raise AttestationVerificationError("E_CARD", "signed PeerCard omitted pq_hybrid_pubkey attested by enclave")

    effective_pq_key: str | None = pinned_pq_hex if pinned_pq_hex is not None else evidence_pq_hex

    expected_state_root: str | None = None
    if cross_check_health and eph_key is not None:
        health = _get_json(f"{base}/health", timeout)
        live_root = health.get("avl_digest_hex")
        if isinstance(live_root, str) and live_root:
            expected_state_root = live_root
        live_eph = health.get("tee_ephemeral_pubkey")
        if isinstance(live_eph, str) and live_eph and not _equal_text(live_eph.lower(), eph_key.lower()):
            raise AttestationVerificationError("E_EPHEMERAL", "/health tee_ephemeral_pubkey mismatch")

    aud = expected_audience if expected_audience is not None else DEFAULT_AUDIENCE
    resolved_vault = live_l1_vault
    resolved_height = live_l1_height
    resolved_block_hash = live_l1_block_hash
    if require_l1_anchor and expected_vault_nft_id is None and resolved_vault is None:
        raise AttestationVerificationError(
            "E_L1_ANCHOR_UNVERIFIED",
            "--require-l1-anchor requires --expected-vault-nft-id (cannot skip independent Ergo L1 cross-check)",
        )
    if expected_vault_nft_id is not None and resolved_vault is None:
        sr_anchor_h = state_receipt.get("l1_anchor_height") if isinstance(state_receipt, dict) else None
        resolved_vault, resolved_height, fetched_bh = _fetch_live_v17_vault_for_crosscheck(
            expected_vault_nft_id,
            anchor_height=sr_anchor_h if type(sr_anchor_h) is int else None,
        )
        if resolved_block_hash is None:
            resolved_block_hash = fetched_bh
    primary = verify_attestation_token(
        token,
        expected_digest=expected_digest,
        caller_nonce=nonce,
        peer_pubkey=key,
        jwks=jwks,
        expected_audience=aud,
        ephemeral_pubkey=eph_key,
        pq_hybrid_pubkey=effective_pq_key,
        state_receipt=state_receipt,
        expected_state_root=expected_state_root,
        expected_vault_nft_id=expected_vault_nft_id,
        require_l1_anchor=require_l1_anchor,
        live_l1_vault=resolved_vault,
        live_l1_height=resolved_height,
        live_l1_block_hash=resolved_block_hash,
        max_anchor_age_blocks=max_anchor_age_blocks,
        token_type=token_type,
        pki_root_pem=pki_root_pem,
        allow_unpinned_digest=allow_unpinned_digest,
    )

    pki_token = evidence.get("pki_token")
    if (verify_pki_if_present and primary.token_type == "OIDC"
            and isinstance(pki_token, str) and pki_token):
        pki_res = verify_attestation_token(
            pki_token,
            expected_digest=primary.image_digest,
            caller_nonce=nonce,
            peer_pubkey=key,
            expected_audience=aud,
            ephemeral_pubkey=eph_key,
            pq_hybrid_pubkey=effective_pq_key,
            state_receipt=state_receipt,
            expected_state_root=expected_state_root,
            expected_vault_nft_id=expected_vault_nft_id,
            require_l1_anchor=require_l1_anchor,
            live_l1_vault=resolved_vault,
            live_l1_height=resolved_height,
            live_l1_block_hash=resolved_block_hash,
            max_anchor_age_blocks=max_anchor_age_blocks,
            token_type="pki",
            pki_root_pem=pki_root_pem,
        )
        return AttestationVerificationResult(
            **{**primary.to_dict(), "token_type": "OIDC+PKI", "pki_verified": pki_res.pki_verified}
        )
    return primary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", nargs="?")
    parser.add_argument("--url", dest="url_flag", help="enclave base URL (alias for positional base_url)")
    parser.add_argument("--expected-digest", default=None, help="pinned sha256:<64-hex> OCI image digest")
    parser.add_argument("--expected-pubkey")
    parser.add_argument("--expected-vault-nft-id", default=None, help="expected 64-hex Ergo L1 V17 vault singleton NFT ID for anti-rollback cross-check")
    parser.add_argument("--require-l1-anchor", action="store_true", help="fail closed unless enclave attests a verified Ergo L1 boot anchor (state_receipt/2)")
    parser.add_argument("--require-pq-binding", action="store_true", help="fail closed unless enclave attests valun-tee-attestation/3 bound to pq_hybrid_pubkey (default)")
    parser.add_argument("--allow-legacy-no-pq", action="store_true", help="explicitly opt out of valun-tee-attestation/3 PQ binding for legacy v1.0 peers")
    parser.add_argument("--audience", default=None)
    parser.add_argument("--token-type", choices=("auto", "oidc", "pki"), default="auto")
    parser.add_argument("--skip-card-check", action="store_true")
    parser.add_argument("--skip-health-check", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--token-file", type=Path, help="raw compact JWT")
    parser.add_argument("--nonce")
    parser.add_argument("--pubkey")
    parser.add_argument("--ephemeral-pubkey")
    parser.add_argument("--jwks-file", type=Path, help="trusted JWKS snapshot, skips Google lookup")
    parser.add_argument("--pki-root-file", type=Path, help="trusted Google Confidential Space Root CA PEM/DER")
    args = parser.parse_args(argv)

    if args.base_url and args.url_flag:
        parser.error("specify either positional base_url or --url, not both")
    target_url = args.url_flag or args.base_url
    expected_digest = args.expected_digest or os.environ.get("VALUN_EXPECTED_ENCLAVE_DIGEST", "").strip() or None

    if args.token_file:
        if target_url or not args.nonce or not args.pubkey or args.expected_pubkey or args.skip_card_check:
            parser.error("use --token-file with --nonce and --pubkey and omit remote options")
        if expected_digest is None:
            parser.error("--expected-digest is required with --token-file")
    elif not target_url or args.nonce or args.pubkey:
        parser.error("provide base_url / --url or --token-file with --nonce and --pubkey")
    if args.require_l1_anchor and not args.expected_vault_nft_id:
        parser.error("--require-l1-anchor requires --expected-vault-nft-id")

    audience = args.audience if args.audience is not None else (
        target_url.rstrip("/") if target_url and target_url.startswith("https://") else DEFAULT_AUDIENCE
    )
    try:
        keys = _json_object(args.jwks_file.read_bytes()) if args.jwks_file else None
        root_pem = args.pki_root_file.read_bytes() if args.pki_root_file else None
        if args.token_file:
            result = verify_attestation_token(
                args.token_file.read_text(encoding="utf-8").strip(),
                expected_digest=expected_digest,
                caller_nonce=args.nonce,
                peer_pubkey=args.pubkey,
                ephemeral_pubkey=args.ephemeral_pubkey,
                jwks=keys,
                pki_root_pem=root_pem,
                token_type=args.token_type,
                expected_audience=audience,
            )
        else:
            result = verify_remote_enclave(
                target_url,
                expected_digest=expected_digest,
                expected_pubkey=args.expected_pubkey,
                expected_vault_nft_id=args.expected_vault_nft_id,
                require_l1_anchor=bool(args.require_l1_anchor),
                require_pq_binding=bool(args.require_pq_binding) or (not args.allow_legacy_no_pq),
                expected_audience=audience,
                cross_check_card=not args.skip_card_check,
                cross_check_health=not args.skip_health_check,
                jwks=keys,
                pki_root_pem=root_pem,
                token_type=args.token_type,
                allow_unpinned_digest=(expected_digest is None),
            )
    except (OSError, ValueError, RecursionError) as exc:
        code = getattr(exc, "code", "E_INPUT")
        message = getattr(exc, "message", str(exc))
        if args.json:
            print(json.dumps({"ok": False, "error": code, "message": message}))
        else:
            print(f"{code}: {message}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result.to_dict()))
    else:
        pin_note = "pinned" if result.digest_pinned else "unpinned"
        eph_note = (
            f" eph={result.ephemeral_pubkey_hex[:16]}... state_sig={result.state_signature_verified}"
            if result.ephemeral_pubkey_hex else ""
        )
        print(
            f"Verified {result.hwmodel} ({result.token_type}) {result.image_digest} [{pin_note}] "
            f"peer={result.peer_pubkey_hex}{eph_note}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
