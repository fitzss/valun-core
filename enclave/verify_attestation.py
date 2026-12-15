"""Independent Confidential Space OIDC verifier and CLI. Requires only the stdlib."""

import argparse
import hashlib
import hmac
import http.client
import json
import math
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
    from .tee_attestation import _b64url, _json_object, compute_binding_hash, decode_jwt_unverified
else:
    from tee_attestation import _b64url, _json_object, compute_binding_hash, decode_jwt_unverified

EXPECTED_ISSUER = "https://confidentialcomputing.googleapis.com"
OIDC_DISCOVERY_URL = EXPECTED_ISSUER + "/.well-known/openid-configuration"
DEFAULT_AUDIENCE = "https://enclave.valun.tech"
EXPECTED_HWMODEL = "GCP_AMD_SEV_SNP"
EXPECTED_SWNAME = "CONFIDENTIAL_SPACE"
EXPECTED_DBGSTAT = "disabled-since-boot"
_SHA256_DER = bytes.fromhex("3031300d060960864801650304020105000420")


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
    ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _eligible(key: Any) -> bool:
    return (isinstance(key, dict) and key.get("kty") == "RSA"
            and key.get("alg") in (None, "RS256") and key.get("use") in (None, "sig"))


def verify_rs256_signature(signing_input: bytes, signature: bytes, jwk: dict[str, Any]) -> bool:
    """RFC 8017 section 8.2.2, with the exact SHA-256 DER DigestInfo."""
    if not _eligible(jwk) or not isinstance(signature, bytes) or not isinstance(signing_input, bytes):
        return False
    try:
        n = int.from_bytes(_b64url(jwk.get("n")), "big")
        e = int.from_bytes(_b64url(jwk.get("e")), "big")
    except ValueError:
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _check_url(url: str, *, https_only: bool) -> None:
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        if (parts and parts.hostname and parts.username is None
                and parts.scheme in (("https",) if https_only else ("http", "https"))):
            return
    except ValueError:
        pass
    raise AttestationVerificationError("E_URL", "invalid URL or disallowed transport")


def _get_json(url: str, timeout: float) -> dict[str, Any]:
    try:
        with urllib.request.build_opener(_NoRedirect).open(url, timeout=timeout) as response:
            raw = response.read(1_048_577)
            if response.status != 200 or len(raw) > 1_048_576:
                raise ValueError("invalid HTTP response")
            return _json_object(raw)
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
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


def _authenticate(token: str, jwks: dict[str, Any] | None) -> tuple[dict[str, Any], str | None]:
    try:
        # Recognize an unsecured JWT even when its signature segment is empty.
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
    return claims, kid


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


def _equal_text(actual: Any, expected: str) -> bool:
    return isinstance(actual, str) and actual.isascii() and hmac.compare_digest(actual, expected)


def verify_attestation_token(
    token: str, *, expected_digest: str, caller_nonce: bytes | str, peer_pubkey: bytes | str,
    jwks: dict[str, Any] | None = None, expected_audience: str = DEFAULT_AUDIENCE,
    now_ts: int | None = None, clock_skew_sec: int = 60,
) -> AttestationVerificationResult:
    """Authenticate evidence against local policy and an independently held challenge."""
    if not isinstance(expected_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_digest):
        raise AttestationVerificationError("E_EXPECTED_DIGEST", "expected sha256: and 64 lowercase hex digits")
    try:
        binding = compute_binding_hash(caller_nonce, peer_pubkey)
    except ValueError as exc:
        raise AttestationVerificationError("E_BINDING_INPUT", str(exc)) from exc
    claims, kid = _authenticate(token, jwks)
    now = int(time.time()) if now_ts is None else now_ts
    _check_identity(claims, expected_audience, now, clock_skew_sec)
    if claims.get("hwmodel") != EXPECTED_HWMODEL:
        raise AttestationVerificationError("E_HWMODEL", "AMD SEV-SNP required")
    if claims.get("swname") != EXPECTED_SWNAME:
        raise AttestationVerificationError("E_SWNAME", "Confidential Space required")
    if claims.get("secboot") is not True:
        raise AttestationVerificationError("E_SECBOOT", "secure boot must be true")
    if claims.get("dbgstat") != EXPECTED_DBGSTAT:
        raise AttestationVerificationError("E_DBGSTAT", "debug must be disabled since boot")
    submods = claims.get("submods")
    container = submods.get("container") if isinstance(submods, dict) else None
    if not isinstance(container, dict) or not _equal_text(container.get("image_digest"), expected_digest):
        raise AttestationVerificationError("E_DIGEST", "container image digest missing or mismatched")
    nonces = claims.get("eat_nonce")
    if isinstance(nonces, str):
        nonces = [nonces]
    if not isinstance(nonces, list) or not any(_equal_text(x, binding) for x in nonces):
        raise AttestationVerificationError("E_BINDING", "challenge or peer key does not match eat_nonce")
    return AttestationVerificationResult(
        issuer=claims["iss"], audience=expected_audience, kid=kid, iat=claims["iat"],
        exp=claims["exp"], verified_at=now, hwmodel=claims["hwmodel"], swname=claims["swname"],
        secboot=claims["secboot"], dbgstat=claims["dbgstat"], image_digest=expected_digest,
        caller_nonce_hex=caller_nonce.hex() if isinstance(caller_nonce, bytes) else caller_nonce.lower(),
        peer_pubkey_hex=peer_pubkey.hex() if isinstance(peer_pubkey, bytes) else peer_pubkey.lower(),
        binding_hash=binding,
    )


def verify_remote_enclave(
    base_url: str, *, expected_digest: str, expected_pubkey: str | None = None,
    expected_audience: str | None = None, cross_check_card: bool = True, timeout: float = 15.0,
    jwks: dict[str, Any] | None = None,
) -> AttestationVerificationResult:
    _check_url(base_url, https_only=False)
    if "?" in base_url or "#" in base_url:
        raise AttestationVerificationError("E_URL", "base URL must omit query and fragment")
    base = base_url.rstrip("/")
    nonce = secrets.token_hex(32)
    evidence = _get_json(f"{base}/bank/attestation?nonce={nonce}", timeout)
    token = evidence.get("token")
    if evidence.get("enclave_mode") is not True or not isinstance(token, str) or not token:
        raise AttestationVerificationError("E_UNAVAILABLE", "live enclave token required")
    key = evidence.get("peer_pubkey_hex")
    if not isinstance(key, str) or (expected_pubkey is not None and expected_pubkey != key):
        raise AttestationVerificationError("E_PUBKEY", "missing or unexpected peer key")
    if cross_check_card:
        card = _get_json(f"{base}/valun/p2p/card.json", timeout)
        if card.get("bank_pubkey") != key:
            raise AttestationVerificationError("E_CARD", "PeerCard bank_pubkey mismatch")
    return verify_attestation_token(
        token, expected_digest=expected_digest, caller_nonce=nonce, peer_pubkey=key,
        jwks=jwks, expected_audience=expected_audience if expected_audience is not None else DEFAULT_AUDIENCE,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", nargs="?")
    parser.add_argument("--expected-digest", required=True)
    parser.add_argument("--expected-pubkey")
    parser.add_argument("--audience", default=DEFAULT_AUDIENCE)
    parser.add_argument("--skip-card-check", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--token-file", type=Path, help="raw compact JWT")
    parser.add_argument("--nonce")
    parser.add_argument("--pubkey")
    parser.add_argument("--jwks-file", type=Path, help="trusted JWKS snapshot, skips Google lookup")
    args = parser.parse_args(argv)
    if args.token_file:
        if args.base_url or not args.nonce or not args.pubkey or args.expected_pubkey or args.skip_card_check:
            parser.error("use --token-file with --nonce and --pubkey and omit remote options")
    elif not args.base_url or args.nonce or args.pubkey:
        parser.error("provide base_url or --token-file with --nonce and --pubkey")
    try:
        keys = _json_object(args.jwks_file.read_bytes()) if args.jwks_file else None
        if args.token_file:
            result = verify_attestation_token(
                args.token_file.read_text(encoding="utf-8").strip(), expected_digest=args.expected_digest,
                caller_nonce=args.nonce, peer_pubkey=args.pubkey, jwks=keys, expected_audience=args.audience,
            )
        else:
            result = verify_remote_enclave(
                args.base_url, expected_digest=args.expected_digest, expected_pubkey=args.expected_pubkey,
                expected_audience=args.audience, cross_check_card=not args.skip_card_check, jwks=keys,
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
        print(f"Verified {result.hwmodel} {result.image_digest} peer {result.peer_pubkey_hex}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
