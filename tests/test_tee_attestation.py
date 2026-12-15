"""Offline protocol and tamper tests. Run with pytest or the stdlib unittest runner."""

import base64
import hashlib
import io
import json
import os
import socket
import stat
import sys
import time
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

# pytest.exe may add only tests/ to sys.path in an uninstalled checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from enclave import tee_attestation as tee
from enclave import verify_attestation as verify
sys.path.pop(0)

# TEST ONLY. Publicly disclosed deterministic 1024-bit primes for two RSA-2048 keys.
# Never use these keys outside this test module.
PRIMARY = (
    0xee62f85025eff64dca612bbab323736db50ab59d58981255ae7f35981b7305c3924c4ea0e16ab7a5077b608bb0198ab1b88e9f5f4f2f14ee19d579de236602e38acb8a04da1477f1656be44cebbf0374dde2d265b68ac5b10aa4199a6f111906dc03619dd53303f8c16002a16e8a96b1a8e28e60179f2eec787a6ef83989e9c5,
    0xe6c7fcdde4ca8da27c9aecd393027e4aae5095adef5ea278d136b46d6aeb5f452ce6f34cb04b54df7774b682abffc0717647e9f4f2ee4c7842ff1c0a377ab92a5a100157783ef77988074562a22a2eaff8c0ebb2d5d7e12356758e630a26677cca37320b09c6eab9dfda617a07008ce83fb2a1226b0986dbca953ae86007a179,
)
ROGUE = (
    0xf881eca2e02af6a5ec65f3405ef7640af0d4799157502a0017fbb29d4375d7b891e3672db3343f348996dc819f4bb857fb0e53a71377d301598f61eed4537de7a28e725ed1482fe201c303ccf0fa319461029028b63316f8d1819e94555297835b9e51e6f166be22f49e36ac8e3dc0f828876c1442313349f498584d2f0fbc11,
    0xe81a75ba29adb9351f010ecd3954b89e73419f9e56c0513fbe2c4275c6dc40aad0c03180a793375b6b6dee5a59e2d2d1325662d49fd5e4c65c3905f92dd980fd5587c2c825b98230bdf1f17ff2c0ed0acb83c350c1946ea53e35989c5c1e78ec8e279d7e958456eb329e68cf644cafa3fdd0771421bb42677348b0083c23f073,
)
KEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
OTHER_KEY = "03" + KEY[2:]
NONCE = bytes(range(32)).hex()
BINDING = "b34c0536898eaf54cd4beb1313d759d7f884266ae40cd35f967dc2e0c47256f6"
DIGEST = "sha256:" + "ab" * 32
NOW = 1_800_000_000
HEADER = {"alg": "RS256", "kid": "test"}
CLAIMS = {
    "iss": "https://confidentialcomputing.googleapis.com", "aud": "https://enclave.valun.tech",
    "iat": NOW - 120, "exp": NOW + 300, "hwmodel": "GCP_AMD_SEV_SNP",
    "swname": "CONFIDENTIAL_SPACE", "dbgstat": "disabled-since-boot", "secboot": True,
    "submods": {"container": {"image_digest": DIGEST}}, "eat_nonce": [BINDING],
}


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def segment(obj):
    return b64(json.dumps(obj, separators=(",", ":")).encode())


MODULUS = PRIMARY[0] * PRIMARY[1]
JWK = {**HEADER, "kty": "RSA", "use": "sig", "n": b64(MODULUS.to_bytes(256)), "e": "AQAB"}
JWKS = {"keys": [JWK]}


def sign(claims=CLAIMS, header=HEADER, key=PRIMARY):
    """TEST ONLY. RS256 CRT signature with deterministic PKCS#1 v1.5 encoding."""
    p, q = key
    assert (p * q).bit_length() == 2048
    message = segment(header) + "." + segment(claims)
    digest = hashlib.sha256(message.encode()).digest()
    block = b"\x00\x01" + b"\xff" * 202 + bytes.fromhex("003031300d060960864801650304020105000420") + digest
    m = int.from_bytes(block)
    a = pow(m, pow(65537, -1, p - 1), p)
    b = pow(m, pow(65537, -1, q - 1), q)
    sig = b + q * ((a - b) * pow(q, -1, p) % p)
    return message + "." + b64(sig.to_bytes(256))


TOKEN = sign()


def check(token=TOKEN, **changes):
    options = dict(expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=KEY, jwks=JWKS, now_ts=NOW)
    return verify.verify_attestation_token(token, **{**options, **changes})


class LauncherTests(unittest.TestCase):
    def test_binding_vector(self):
        self.assertEqual(tee.compute_binding_hash(NONCE.upper(), KEY.upper()), BINDING)
        self.assertEqual(tee.compute_binding_hash(bytes(range(32)), bytes.fromhex(KEY)), BINDING)
        for size in (8, 64):
            self.assertEqual(len(tee.compute_binding_hash(bytes(size), OTHER_KEY)), 64)
        for key in ("04" + KEY[2:], "02", b"\x04" + bytes(32), KEY[:-2] + "  ", KEY + "00"):
            with self.assertRaises(ValueError):
                tee.compute_binding_hash(NONCE, key)
        for nonce in (bytes(7), bytes(65), "zz" * 8, "ab " * 8):
            with self.assertRaises(ValueError):
                tee.compute_binding_hash(nonce, KEY)

    def test_invalid_nonce_query(self):
        for query in ("", "nonce=", "nonce=ab", "nonce=" + "00" * 65, "nonce=" + "f" * 17,
                      "nonce=" + "xy" * 8, "nonce=" + NONCE + "&nonce=" + NONCE):
            status, body = tee.handle_bank_attestation_query(query, KEY)
            self.assertEqual((status, body["ok"], body["error"]), (400, False, "E_INVALID_NONCE"))

    def test_no_socket_no_fabricated_token(self):
        missing = str(Path(__file__).with_name("missing-tee.sock"))
        self.assertFalse(tee.is_confidential_space_socket_available(__file__))
        self.assertFalse(tee.is_confidential_space_socket_available(missing))
        with patch.dict(os.environ, VALUN_ATTESTATION_AUDIENCE="test-aud"):
            status, body = tee.handle_bank_attestation_query(
                "nonce=" + NONCE.upper(), bytes.fromhex(KEY), socket_path=missing)
        self.assertEqual(status, 200)
        self.assertEqual(body, {
            "schema": "valun-tee-attestation/1", "ok": True, "enclave_mode": False,
            "attestation_available": False, "reason": "confidential_space_socket_unavailable",
            "token": None, "claims": None, "binding_hash": BINDING, "binding_formula": tee.BINDING_FORMULA,
            "peer_pubkey_hex": KEY, "caller_nonce_hex": NONCE, "audience": "test-aud",
        })

    def test_request_limits(self):
        for values in ([], ["a" * 10] * 7, ["a" * 9], ["a" * 75], ["é" * 38], "a" * 10, [None]):
            with self.assertRaises(ValueError):
                tee.request_tee_token("aud", values)
        with self.assertRaises(ValueError):
            tee.request_tee_token("aud", [BINDING], token_type="jwt")

    def test_launcher_http_wire_format(self):
        for raw, kind in ((TOKEN + "\n", "OIDC"), (json.dumps({"token": TOKEN}), "PKI")):
            sock = Mock()
            sock.makefile.return_value = io.BytesIO(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" + raw.encode())
            nonces = ["é" * 5, "a" * 74] + [BINDING] * 4
            with patch.object(socket, "AF_UNIX", 1, create=True), patch.object(socket, "socket", return_value=sock):
                result = tee.request_tee_token("aud", nonces, token_type=kind, socket_path="test.sock")
            self.assertEqual(result, TOKEN)
            sock.connect.assert_called_once_with("test.sock")
            sock.settimeout.assert_called_once_with(5.0)
            data = b"".join(call.args[0] for call in sock.sendall.call_args_list)
            headers, body = data.split(b"\r\n\r\n")
            self.assertTrue(headers.startswith(b"POST /v1/token HTTP/1.1"))
            self.assertIn(b"Content-Type: application/json", headers)
            self.assertEqual(json.loads(body), {"audience": "aud", "token_type": kind, "nonces": nonces})
            sock.close.assert_called_once()

    def test_launcher_errors(self):
        with patch.object(socket, "AF_UNIX", 1, create=True), patch.object(socket, "socket", side_effect=OSError):
            with self.assertRaises(tee.TeeSocketUnavailableError):
                tee.request_tee_token("aud", [BINDING])
        for response in (b"503 Unavailable\r\n\r\n", b"200 OK\r\n\r\ninvalid", b"200 OK\r\n\r\na.b.c"):
            sock = Mock()
            sock.makefile.return_value = io.BytesIO(b"HTTP/1.0 " + response)
            with (patch.object(socket, "AF_UNIX", 1, create=True),
                  patch.object(socket, "socket", return_value=sock),
                  patch.object(os, "stat", return_value=Mock(st_mode=stat.S_IFSOCK))):
                status, body = tee.build_attestation_payload(NONCE, KEY, socket_path="test.sock")
            self.assertEqual((status, body["error"], body["enclave_mode"]), (503, "E_TEE_ATTESTATION_FAILED", True))

    def test_strict_jwt(self):
        for token in ("", "a.b", "a.b.c.d", "e30.e30.", "e30=.e30.YQ", "e30.e30.YR",
                      "e30.e30.++", "e30.e30.a", "e30.W10.YQ", "W10.e30.YQ", "e30.YQ.YQ",
                      b64(b'{"alg":1,"alg":2}') + ".e30.YQ"):
            with self.assertRaises(ValueError):
                tee.decode_jwt_unverified(token)


class VerificationTests(unittest.TestCase):
    def reject(self, code, token=TOKEN, **options):
        with self.assertRaises(verify.AttestationVerificationError) as caught:
            check(token, **options)
        self.assertEqual(caught.exception.code, code)

    def test_valid_list_and_string(self):
        receipt = check()
        self.assertIs(receipt.ok, True)
        self.assertEqual(json.loads(json.dumps(receipt.to_dict()))["binding_hash"], BINDING)
        token = sign({**CLAIMS, "eat_nonce": BINDING, "aud": ["other", CLAIMS["aud"]],
                      "iat": NOW + 0.25, "nbf": NOW + 60}, {"alg": "RS256"})
        self.assertEqual(check(token, peer_pubkey=bytes.fromhex(KEY)).image_digest, DIGEST)
        self.reject("E_KID", token, jwks={"keys": [JWK, {**JWK, "kid": "two"}]})

    def test_debug_enabled(self):
        self.reject("E_DBGSTAT", sign({**CLAIMS, "dbgstat": "enabled"}))

    def test_wrong_or_missing_hardware(self):
        for model in ("GCP_AMD_SEV", "GCP_INTEL_TDX"):
            self.reject("E_HWMODEL", sign({**CLAIMS, "hwmodel": model}))
        self.reject("E_HWMODEL", sign({k: v for k, v in CLAIMS.items() if k != "hwmodel"}))

    def test_wrong_digest(self):
        self.reject("E_DIGEST", sign({**CLAIMS, "submods": {"container": {"image_digest": "sha256:" + "01" * 32}}}))
        self.reject("E_DIGEST", sign({**CLAIMS, "submods": None}))
        for digest in (DIGEST.upper(), DIGEST[7:], DIGEST[:-1], DIGEST + "\n"):
            self.reject("E_EXPECTED_DIGEST", expected_digest=digest)

    def test_replayed_challenge(self):
        self.reject("E_BINDING", caller_nonce="ff" * 32)

    def test_nonce_claim_shapes(self):
        self.reject("E_BINDING", sign({k: v for k, v in CLAIMS.items() if k != "eat_nonce"}))
        self.reject("E_BINDING", sign({**CLAIMS, "eat_nonce": {BINDING: True}}))
        self.reject("E_BINDING", sign({**CLAIMS, "eat_nonce": [None, "é" * 64]}))
        self.assertTrue(check(sign({**CLAIMS, "eat_nonce": ["other-nonce", BINDING]})).ok)

    def test_swapped_key(self):
        self.reject("E_BINDING", peer_pubkey=OTHER_KEY)
        self.reject("E_BINDING_INPUT", peer_pubkey="04" + KEY[2:])

    def test_expiry_and_skew(self):
        self.reject("E_EXPIRED", now_ts=CLAIMS["exp"] + 61)
        self.reject("E_EXPIRED", now_ts=CLAIMS["exp"] + 60)
        self.assertTrue(check(now_ts=CLAIMS["exp"] + 59).ok)
        self.reject("E_NOT_YET_VALID", now_ts=CLAIMS["iat"] - 61)
        self.reject("E_NOT_YET_VALID", sign({**CLAIMS, "nbf": NOW + 61}))
        for fields in ({"iat": True}, {"exp": False}, {"nbf": None}, {"iat": NOW, "exp": NOW}):
            self.reject("E_TIME", sign({**CLAIMS, **fields}))

    def test_forgery(self):
        header, payload, signature = TOKEN.split(".")
        tampered = b64(base64.urlsafe_b64decode(payload + "==").replace(b"SNP", b"SNQ"))
        self.reject("E_SIGNATURE", ".".join([header, tampered, signature]))
        raw = bytearray(tee.decode_jwt_unverified(TOKEN)[2])
        raw[42] ^= 1
        self.reject("E_SIGNATURE", ".".join([header, payload, b64(raw)]))
        self.reject("E_SIGNATURE", sign(key=ROGUE))
        self.reject("E_ALG", segment({"alg": "none"}) + "." + payload + ".")
        self.reject("E_ALG", segment({"alg": "HS256"}) + "." + payload + "." + signature)
        self.reject("E_JWT", "bad.jwt")

    def test_key_selection_and_rsa_parameters(self):
        self.reject("E_KID", jwks={"keys": [{**JWK, "kid": "unknown"}]})
        self.reject("E_KID", jwks={"keys": [JWK, JWK]})
        self.reject("E_JWKS", jwks={})
        signed = TOKEN.rsplit(".", 1)[0].encode()
        signature = tee.decode_jwt_unverified(TOKEN)[2]
        for updates in ({"alg": "PS256"}, {"kty": "EC"}, {"use": "enc"}, {"n": "AQAB"},
                        {"e": "AQ"}, {"e": "BA"}, {"e": "!"}, {"n": None}):
            self.assertFalse(verify.verify_rs256_signature(signed, signature, {**JWK, **updates}))
        for sig in (signature[1:], signature + b"\0", MODULUS.to_bytes(256), bytes(256)):
            self.assertFalse(verify.verify_rs256_signature(signed, sig, JWK))

    def test_secure_boot_exact_boolean(self):
        for value in (False, "true", 1):
            self.reject("E_SECBOOT", sign({**CLAIMS, "secboot": value}))

    def test_identity_and_software(self):
        for code, changes in (("E_ISSUER", {"iss": "other"}), ("E_AUDIENCE", {"aud": "other"}),
                              ("E_AUDIENCE", {"aud": [CLAIMS["aud"], 1]}), ("E_SWNAME", {"swname": "GCE"})):
            self.reject(code, sign({**CLAIMS, **changes}))

    def test_discovery(self):
        discovery = {"issuer": verify.EXPECTED_ISSUER, "jwks_uri": "https://keys.example/test"}
        with patch.object(verify, "_get_json", side_effect=[discovery, JWKS]) as fetch:
            self.assertEqual(verify.fetch_gcp_jwks(), JWKS)
            fetch.assert_called_with(discovery["jwks_uri"], 10.0)
        for url, changes, code in (("http://example.org", {}, "E_URL"),
                                   (verify.OIDC_DISCOVERY_URL, {"issuer": "wrong"}, "E_ISSUER"),
                                   (verify.OIDC_DISCOVERY_URL, {"jwks_uri": "http://keys.example"}, "E_URL")):
            with (patch.object(verify, "_get_json", return_value={**discovery, **changes}),
                  self.assertRaises(verify.AttestationVerificationError) as error):
                verify.fetch_gcp_jwks(url)
            self.assertEqual(error.exception.code, code)

    def test_offline_cli(self):
        # Virtual input files keep the suite read-only and exercise the actual CLI parser.
        output = io.StringIO()
        with (patch.object(Path, "read_bytes", return_value=json.dumps(JWKS).encode()),
              patch.object(Path, "read_text", return_value=TOKEN + "\n"),
              patch.object(verify.time, "time", return_value=NOW), redirect_stdout(output)):
            status = verify.main(["--token-file", "token.jwt", "--jwks-file", "keys.json",
                                  "--nonce", NONCE, "--pubkey", KEY, "--expected-digest", DIGEST, "--json"])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.getvalue()), check().to_dict())

    def test_offline_cli_fails_closed(self):
        output = io.StringIO()
        with (patch.object(Path, "read_bytes", return_value=json.dumps(JWKS).encode()),
              patch.object(Path, "read_text", return_value=TOKEN),
              patch.object(verify.time, "time", return_value=NOW), redirect_stdout(output)):
            status = verify.main(["--token-file", "token.jwt", "--jwks-file", "keys.json",
                                  "--nonce", NONCE, "--pubkey", OTHER_KEY, "--expected-digest", DIGEST, "--json"])
        self.assertEqual(status, 1)
        error = json.loads(output.getvalue())
        self.assertIs(error["ok"], False)
        self.assertEqual(error["error"], "E_BINDING")

    def test_remote_rejects_unavailable_or_mismatched_key(self):
        live = {"token": TOKEN, "enclave_mode": True, "peer_pubkey_hex": KEY}
        for body, pin, code in (({**live, "enclave_mode": False}, KEY, "E_UNAVAILABLE"),
                                ({**live, "enclave_mode": 1}, KEY, "E_UNAVAILABLE"),
                                ({**live, "token": None}, KEY, "E_UNAVAILABLE"),
                                (live, OTHER_KEY, "E_PUBKEY"), (live, KEY, "E_CARD")):
            with (patch.object(verify, "_get_json", side_effect=[body, {"bank_pubkey": OTHER_KEY}]),
                  self.assertRaises(verify.AttestationVerificationError) as error):
                verify.verify_remote_enclave("https://peer.example", expected_digest=DIGEST,
                                             expected_pubkey=pin, jwks=JWKS)
            self.assertEqual(error.exception.code, code)

    def test_http_end_to_end(self):
        seen = []

        def launcher(audience, nonces, **kwargs):
            now = int(time.time())
            return sign({**CLAIMS, "aud": audience, "eat_nonce": nonces, "iat": now, "exp": now + 300})

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                target = urlsplit(self.path)
                seen.append(self.path)
                if target.path == "/bank/attestation":
                    status, body = tee.handle_bank_attestation_query(target.query, KEY, audience=CLAIMS["aud"])
                    body["claims"] = {"dbgstat": "untrusted display value"}
                elif target.path == "/valun/p2p/card.json":
                    status, body = 200, {"bank_pubkey": KEY}
                else:
                    self.send_error(404)
                    return
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with (HTTPServer(("127.0.0.1", 0), Handler) as server,
              patch.object(tee, "is_confidential_space_socket_available", return_value=True),
              patch.object(tee, "request_tee_token", side_effect=launcher) as request):
            thread = Thread(target=server.serve_forever, args=(0.001,), daemon=True)
            thread.start()
            try:
                result = verify.verify_remote_enclave(f"http://127.0.0.1:{server.server_port}/",
                    expected_digest=DIGEST, expected_pubkey=KEY, jwks=JWKS, timeout=3)
            finally:
                server.shutdown()
                thread.join()
        self.assertRegex(result.caller_nonce_hex, r"^[0-9a-f]{64}$")
        self.assertEqual(seen, ["/bank/attestation?nonce=" + result.caller_nonce_hex, "/valun/p2p/card.json"])
        self.assertEqual(request.call_args.args, (CLAIMS["aud"], [result.binding_hash]))
        self.assertEqual(result.dbgstat, "disabled-since-boot")


if __name__ == "__main__":
    unittest.main()
