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
    "iat": NOW - 120, "exp": NOW + 300, "hwmodel": "GCP_INTEL_TDX",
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
        for model in ("GCP_AMD_SEV", "GCP_AMD_SEV_SNP"):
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
        tampered = b64(base64.urlsafe_b64decode(payload + "==").replace(b"TDX", b"TDY"))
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
                # Downgrade without ephemeral key MUST fail closed by default
                with self.assertRaises(verify.AttestationVerificationError) as down_err:
                    verify.verify_remote_enclave(f"http://127.0.0.1:{server.server_port}/",
                        expected_digest=DIGEST, expected_pubkey=KEY, jwks=JWKS, timeout=3)
                self.assertEqual(down_err.exception.code, "E_EPHEMERAL")
                seen.clear()
                result = verify.verify_remote_enclave(f"http://127.0.0.1:{server.server_port}/",
                    expected_digest=DIGEST, expected_pubkey=KEY, jwks=JWKS, timeout=3,
                    require_ephemeral=False, require_pq_binding=False)
            finally:
                server.shutdown()
                thread.join()
        self.assertRegex(result.caller_nonce_hex, r"^[0-9a-f]{64}$")
        self.assertEqual(seen, ["/bank/attestation?nonce=" + result.caller_nonce_hex, "/valun/p2p/card.json"])
        self.assertEqual(request.call_args.args, (CLAIMS["aud"], [result.binding_hash]))
        self.assertEqual(result.dbgstat, "disabled-since-boot")


class FrontierEphemeralAndPkiTests(unittest.TestCase):
    def test_ephemeral_binding_and_state_receipt_fail_closed(self):
        from valun_core.schnorr import KeyPair, schnorr_sign

        bank_kp = KeyPair.generate()
        eph_kp = KeyPair.generate()
        self.assertNotEqual(bank_kp.pubkey, eph_kp.pubkey)
        state_root = "aa" * 33
        bound = tee.compute_ephemeral_binding_hash(NONCE, bank_kp.pubkey, eph_kp.pubkey)
        msg = tee.build_state_receipt_message(
            caller_nonce_hex=NONCE,
            peer_pubkey_hex=bank_kp.pubkey.hex(),
            ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
            state_root_hex=state_root,
            audience=CLAIMS["aud"],
            issued_at=NOW,
        )
        sig = schnorr_sign(msg, eph_kp.secret_bytes, eph_kp.pubkey)
        receipt_obj = {
            "schema": tee.STATE_RECEIPT_SCHEMA,
            "audience": CLAIMS["aud"],
            "caller_nonce_hex": NONCE,
            "peer_pubkey_hex": bank_kp.pubkey.hex(),
            "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
            "state_root_hex": state_root,
            "issued_at": NOW,
            "signature_alg": tee.EPHEMERAL_KEY_ALG,
            "signature_hex": sig.hex(),
        }
        tok = sign({**CLAIMS, "eat_nonce": [bound]})
        res = verify.verify_attestation_token(
            tok,
            expected_digest=DIGEST,
            caller_nonce=NONCE,
            peer_pubkey=bank_kp.pubkey,
            ephemeral_pubkey=eph_kp.pubkey,
            state_receipt=receipt_obj,
            expected_state_root=state_root,
            jwks=JWKS,
            now_ts=NOW,
        )
        self.assertTrue(res.ok and res.state_signature_verified)
        self.assertEqual(res.hwmodel, "GCP_INTEL_TDX")
        self.assertEqual(res.ephemeral_pubkey_hex, eph_kp.pubkey.hex())
        self.assertEqual(res.state_root_hex, state_root)

        # Negative 1: reusing persistent bank key as ephemeral key fails closed
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=bank_kp.pubkey, jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_EPHEMERAL_REUSE")

        # Negative 2: mutated caller nonce fails closed
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce="ff" * 32, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=receipt_obj, jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_BINDING")

        # Negative 3: tampered state root fails closed
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=receipt_obj, expected_state_root="bb" * 33,
                jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_STATE_ROOT")

        # Negative 4: signature forged by bank key instead of RAM-only ephemeral key fails closed
        forged_sig = schnorr_sign(msg, bank_kp.secret_bytes, bank_kp.pubkey)
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey,
                state_receipt={**receipt_obj, "signature_hex": forged_sig.hex()},
                jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_STATE_SIG")

        # Negative 5: stale receipt timestamp fails closed
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey,
                state_receipt={**receipt_obj, "issued_at": NOW - 500},
                jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_STATE_SIG")

    def test_offline_pki_x5c_verification_and_rogue_ca_rejection(self):
        try:
            import pytest
            pytest.importorskip("cryptography")
        except ImportError:
            try:
                import cryptography  # noqa: F401
            except ImportError:
                self.skipTest("optional cryptography dependency not installed")
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.x509.oid import NameOID

        now_dt = datetime.fromtimestamp(NOW, tz=timezone.utc)

        def make_key():
            return rsa.generate_private_key(public_exponent=65537, key_size=2048)

        def make_cert(cn, pub, issuer_cn, issuer_key, is_ca, nb, na, *, include_ku=True, key_cert_sign=None, digital_signature=None, extra_exts=()):
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
            builder = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(pub)
                .serial_number(x509.random_serial_number())
                .not_valid_before(nb)
                .not_valid_after(na)
                .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            )
            if include_ku:
                builder = builder.add_extension(
                    x509.KeyUsage(
                        digital_signature=(not is_ca) if digital_signature is None else digital_signature,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=is_ca if key_cert_sign is None else key_cert_sign,
                        crl_sign=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
            for ext, crit in extra_exts:
                builder = builder.add_extension(ext, critical=crit)
            return builder.sign(issuer_key, hashes.SHA256())

        root_key, inter_key, leaf_key = make_key(), make_key(), make_key()
        root_cert = make_cert("Test CS Root", root_key.public_key(), "Test CS Root", root_key, True, now_dt - timedelta(days=1), now_dt + timedelta(days=365))
        inter_cert = make_cert("Test CS Inter", inter_key.public_key(), "Test CS Root", root_key, True, now_dt - timedelta(days=1), now_dt + timedelta(days=30))
        leaf_cert = make_cert("Test CS Leaf", leaf_key.public_key(), "Test CS Inter", inter_key, False, now_dt - timedelta(hours=1), now_dt + timedelta(hours=12))

        def sign_pki(claims_obj, certs, signer_key):
            x5c = [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode("ascii") for c in certs]
            hdr = {"alg": "RS256", "typ": "JWT", "x5c": x5c}
            msg = (segment(hdr) + "." + segment(claims_obj)).encode("ascii")
            sig = signer_key.sign(msg, padding.PKCS1v15(), hashes.SHA256())
            return msg.decode("ascii") + "." + b64(sig)

        root_pem = root_cert.public_bytes(serialization.Encoding.PEM)
        pki_jwt = sign_pki(CLAIMS, [leaf_cert, inter_cert, root_cert], leaf_key)
        res = verify.verify_attestation_token(
            pki_jwt, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=KEY,
            token_type="pki", pki_root_pem=root_pem, now_ts=NOW,
        )
        self.assertTrue(res.ok and res.pki_verified)
        self.assertEqual(res.token_type, "PKI")

        # Also works when x5c omits root cert (RFC 7515)
        pki_jwt_no_root = sign_pki(CLAIMS, [leaf_cert, inter_cert], leaf_key)
        res2 = verify.verify_attestation_token(
            pki_jwt_no_root, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=KEY,
            token_type="auto", pki_root_pem=root_pem, now_ts=NOW,
        )
        self.assertTrue(res2.ok and res2.pki_verified)

        # Rogue self-signed CA embedded in x5c MUST fail closed against trusted root_pem!
        rogue_key = make_key()
        rogue_root = make_cert("Rogue Root", rogue_key.public_key(), "Rogue Root", rogue_key, True, now_dt - timedelta(days=1), now_dt + timedelta(days=10))
        rogue_leaf = make_cert("Rogue Leaf", leaf_key.public_key(), "Rogue Root", rogue_key, False, now_dt - timedelta(hours=1), now_dt + timedelta(hours=10))
        rogue_jwt = sign_pki(CLAIMS, [rogue_leaf, rogue_root], leaf_key)
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                rogue_jwt, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=KEY,
                token_type="pki", pki_root_pem=root_pem, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_PKI_CHAIN")

        # Expired leaf cert MUST fail closed!
        expired_leaf = make_cert("Expired Leaf", leaf_key.public_key(), "Test CS Inter", inter_key, False, now_dt - timedelta(hours=10), now_dt - timedelta(hours=2))
        expired_jwt = sign_pki(CLAIMS, [expired_leaf, inter_cert], leaf_key)
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                expired_jwt, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=KEY,
                token_type="pki", pki_root_pem=root_pem, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_PKI_EXPIRED")

        # RC3 RFC 5280 x5c policy: intermediate missing KeyUsage(keyCertSign) MUST fail closed!
        inter_no_ku = make_cert("NoKU Inter", inter_key.public_key(), "Test CS Root", root_key, True, now_dt - timedelta(days=1), now_dt + timedelta(days=30), include_ku=False)
        leaf_under_noku = make_cert("Leaf NoKU", leaf_key.public_key(), "NoKU Inter", inter_key, False, now_dt - timedelta(hours=1), now_dt + timedelta(hours=12))
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                sign_pki(CLAIMS, [leaf_under_noku, inter_no_ku], leaf_key),
                expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=KEY,
                token_type="pki", pki_root_pem=root_pem, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_PKI_CHAIN")

        # RC3 RFC 5280: leaf with KeyUsage(digitalSignature=False) MUST fail closed!
        leaf_no_ds = make_cert("Leaf NoDS", leaf_key.public_key(), "Test CS Inter", inter_key, False, now_dt - timedelta(hours=1), now_dt + timedelta(hours=12), digital_signature=False)
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                sign_pki(CLAIMS, [leaf_no_ds, inter_cert], leaf_key),
                expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=KEY,
                token_type="pki", pki_root_pem=root_pem, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_PKI_CHAIN")

        # RC3 RFC 5280: unrecognized critical extension MUST fail closed!
        unknown_crit = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1.99"), b"\x04\x02ok")
        leaf_crit = make_cert("Leaf Crit", leaf_key.public_key(), "Test CS Inter", inter_key, False, now_dt - timedelta(hours=1), now_dt + timedelta(hours=12), extra_exts=[(unknown_crit, True)])
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                sign_pki(CLAIMS, [leaf_crit, inter_cert], leaf_key),
                expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=KEY,
                token_type="pki", pki_root_pem=root_pem, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_PKI_CHAIN")


class L1AnchorAntiRollbackTests(unittest.TestCase):
    """TDX_L1_ANCHOR_SPEC §7: 6 end-to-end tests proving GCS snapshot rollback is blocked."""

    def _make_mock_v17_box(self, *, client, vault_nft: str, cold_pk: bytes, hot_pk: bytes, avl_r8_hex: str, inclusion_height: int):
        from valun_core.ergo_tx import sigma_coll_byte, sigma_coll_long, sigma_group_element
        from valun_core.treasury import OWNER_TREASURY_PUBKEY_HEX
        from valun_core.zk_privacy import pedersen_commit

        c_zero, _ = pedersen_commit(0, 1)
        keys99 = cold_pk + hot_pk + bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)
        pins64 = bytes.fromhex(
            client.v17_batch_bill_meta["ergo_tree_blake2b256"] + client.v14_btc_bill_meta["ergo_tree_blake2b256"]
        )
        return {
            "boxId": "aa" * 32,
            "transactionId": "bb" * 32,
            "value": 500_000_000,
            "creationHeight": inclusion_height,
            "inclusionHeight": inclusion_height,
            "ergoTree": client.v17_dark_bank_meta["ergo_tree_hex"],
            "assets": [{"tokenId": vault_nft, "amount": 1}],
            "additionalRegisters": {
                "R4": sigma_coll_byte(keys99),
                "R5": sigma_coll_long([100_000_000, 200_000_000, 100, 0, 0, 0, 0]),
                "R6": sigma_group_element(c_zero),
                "R7": sigma_coll_byte(pins64),
                "R8": sigma_coll_byte(bytes.fromhex(avl_r8_hex)),
            },
        }

    def test_enclave_boot_strict_and_audit_l1_anchor_anti_rollback(self):
        import tempfile
        from valun_core.ergo_mainnet import ErgoMainnetClient
        from valun_core.node import ValunNode
        from valun_core.schnorr import KeyPair

        cold_kp = KeyPair.from_seed(b"l1-anchor-cold-owner-rc3")
        hot_kp = KeyPair.from_seed(b"l1-anchor-hot-bank-rc3")
        vault_nft = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16"
        block_hash = "cc" * 32
        client = ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None)

        with tempfile.TemporaryDirectory(prefix="valun-l1-anchor-") as tmp:
            db_path = Path(tmp) / "bank.db"
            # Populate a real AVL+ entry so local digest != empty genesis
            seed_node = ValunNode(
                peer_id="seed-bank", db_path=db_path, owner_pubkey=cold_kp.pubkey,
                bank_keypair=hot_kp, mainnet_client=client, auto_start=False,
            )
            try:
                with seed_node.ledger._lock:
                    seed_node.ledger._conn.execute(
                        "INSERT INTO node_avl_entries (avl_key, avl_value, updated_at) VALUES (?, ?, ?)",
                        (b"\x01" * 32, b"\x02" * 32, 1),
                    )
                    seed_node.ledger._conn.commit()
                seed_node._reload_avl_tree()
                live_avl32 = seed_node.avl_digest_hex[:64]
            finally:
                seed_node.stop()

            # Case 1 (T1): Rolled-back SQLite vs newer confirmed L1 V17_Vault.R8 -> strict boot REFUSES!
            newer_l1_r8 = "de" * 32
            self.assertNotEqual(live_avl32, newer_l1_r8)
            box_newer = self._make_mock_v17_box(
                client=client, vault_nft=vault_nft, cold_pk=cold_kp.pubkey,
                hot_pk=hot_kp.pubkey, avl_r8_hex=newer_l1_r8, inclusion_height=1_938_500,
            )
            with (
                patch.object(client, "fetch_unspent_boxes_by_token_id", return_value=[box_newer]),
                patch.object(client, "fetch_explorer_state", return_value={"reachable": True, "full_height": 1_938_505, "best_block_id": block_hash}),
            ):
                with self.assertRaises(RuntimeError) as exc:
                    ValunNode(
                        peer_id="rolled-back", db_path=db_path, owner_pubkey=cold_kp.pubkey,
                        bank_keypair=hot_kp, mainnet_client=client,
                        l1_vault_nft_id=vault_nft, l1_anchor_mode="strict", l1_min_confirmations=2,
                        auto_start=False,
                    )
                self.assertIn("E_L1_ANCHOR_MISMATCH", str(exc.exception))

            # Case 2 (T2): Matching confirmed L1 V17_Vault.R8 -> strict boot SUCCEEDS & signs state_receipt/2!
            box_match = self._make_mock_v17_box(
                client=client, vault_nft=vault_nft, cold_pk=cold_kp.pubkey,
                hot_pk=hot_kp.pubkey, avl_r8_hex=live_avl32, inclusion_height=1_938_500,
            )
            with (
                patch.object(client, "fetch_unspent_boxes_by_token_id", return_value=[box_match]),
                patch.object(client, "fetch_explorer_state", return_value={"reachable": True, "full_height": 1_938_505, "best_block_id": block_hash}),
            ):
                ok_node = ValunNode(
                    peer_id="anchored-bank", db_path=db_path, owner_pubkey=cold_kp.pubkey,
                    bank_keypair=hot_kp, mainnet_client=client,
                    l1_vault_nft_id=vault_nft, l1_anchor_mode="strict", l1_min_confirmations=2,
                    auto_start=False,
                )
                try:
                    self.assertTrue(ok_node.l1_boot_anchor["verified"])
                    self.assertEqual(ok_node.l1_boot_anchor["vault_r8_hex"], live_avl32)
                    st, att = ok_node.get_tee_attestation(f"nonce={NONCE}")
                    self.assertEqual(st, 200)
                    sr = att["state_receipt"]
                    self.assertEqual(sr["schema"], tee.STATE_RECEIPT_SCHEMA_V2)
                    self.assertIs(sr["l1_anchor_verified"], True)
                    self.assertEqual(sr["l1_vault_nft_id"], vault_nft)
                    self.assertEqual(sr["l1_vault_r8_hex"], live_avl32)
                    self.assertEqual(sr["l1_anchor_height"], 1_938_505)
                finally:
                    ok_node.stop()

            # Case 3 (T3): Audit/preview mode transparently attests l1_anchor_verified=False
            with (
                patch.object(client, "fetch_unspent_boxes_by_token_id", return_value=[box_newer]),
                patch.object(client, "fetch_explorer_state", return_value={"reachable": True, "full_height": 1_938_505, "best_block_id": block_hash}),
            ):
                audit_node = ValunNode(
                    peer_id="audit-bank", db_path=db_path, owner_pubkey=cold_kp.pubkey,
                    bank_keypair=hot_kp, mainnet_client=client,
                    l1_vault_nft_id=vault_nft, l1_anchor_mode="audit", l1_min_confirmations=2,
                    auto_start=False,
                )
                try:
                    self.assertIs(audit_node.l1_boot_anchor["verified"], False)
                    _, att_audit = audit_node.get_tee_attestation(f"nonce={NONCE}")
                    self.assertEqual(att_audit["state_receipt"]["schema"], tee.STATE_RECEIPT_SCHEMA_V2)
                    self.assertIs(att_audit["state_receipt"]["l1_anchor_verified"], False)
                finally:
                    audit_node.stop()

    def test_client_l1_anchor_crosscheck_blocks_rollback_rotation_and_staleness(self):
        from valun_core.schnorr import KeyPair, schnorr_sign

        bank_kp = KeyPair.generate()
        other_bank_kp = KeyPair.generate()
        eph_kp = KeyPair.generate()
        vault_nft = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16"
        r8_hex = "ab" * 32
        state_root = r8_hex + "00"
        block_hash = "cd" * 32
        bound = tee.compute_ephemeral_binding_hash(NONCE, bank_kp.pubkey, eph_kp.pubkey)
        tok = sign({**CLAIMS, "eat_nonce": [bound]})

        def make_sr2(*, l1_ok=True, r8=r8_hex, h=1_938_500):
            msg = tee.build_state_receipt_message(
                caller_nonce_hex=NONCE,
                peer_pubkey_hex=bank_kp.pubkey.hex(),
                ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
                state_root_hex=state_root,
                audience=CLAIMS["aud"],
                issued_at=NOW,
                schema=tee.STATE_RECEIPT_SCHEMA_V2,
                l1_vault_nft_id=vault_nft,
                l1_vault_r8_hex=r8,
                l1_anchor_height=h,
                l1_anchor_block_hash=block_hash,
                l1_anchor_verified=l1_ok,
            )
            sig = schnorr_sign(msg, eph_kp.secret_bytes, eph_kp.pubkey)
            return {
                "schema": tee.STATE_RECEIPT_SCHEMA_V2,
                "audience": CLAIMS["aud"],
                "caller_nonce_hex": NONCE,
                "peer_pubkey_hex": bank_kp.pubkey.hex(),
                "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
                "state_root_hex": state_root,
                "l1_vault_nft_id": vault_nft,
                "l1_vault_r8_hex": r8,
                "l1_anchor_height": h,
                "l1_anchor_block_hash": block_hash,
                "l1_anchor_verified": l1_ok,
                "issued_at": NOW,
                "signature_alg": tee.EPHEMERAL_KEY_ALG,
                "signature_hex": sig.hex(),
            }

        live_vault = {
            "vault_nft_id": vault_nft,
            "bank_hot_pubkey": bank_kp.pubkey.hex(),
            "avl_digest_r8": r8_hex,
        }
        # Positive: full client L1 cross-check passes
        res = verify.verify_attestation_token(
            tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
            ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(), expected_state_root=state_root,
            expected_vault_nft_id=vault_nft, live_l1_vault=live_vault, live_l1_height=1_938_510,
            jwks=JWKS, now_ts=NOW,
        )
        self.assertTrue(res.ok and res.l1_anchor_verified and res.l1_client_crosscheck_verified)

        # Case 4 (T4): Client rejects l1_anchor_verified=False when vault NFT expected -> E_L1_ANCHOR_UNVERIFIED
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(l1_ok=False),
                expected_vault_nft_id=vault_nft, live_l1_vault=live_vault, jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_L1_ANCHOR_UNVERIFIED")

        # Case 5 (T5): Live L1 R8 moved ahead of enclave -> E_L1_STATE_ROLLBACK
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(),
                expected_vault_nft_id=vault_nft,
                live_l1_vault={**live_vault, "avl_digest_r8": "ff" * 32},
                jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_L1_STATE_ROLLBACK")

        # Case 6 (T6): Cold owner rotated bankHotPk on L1 (Action 8) -> E_HOTKEY_ROTATED_OR_MISMATCH
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(),
                expected_vault_nft_id=vault_nft,
                live_l1_vault={**live_vault, "bank_hot_pubkey": other_bank_kp.pubkey.hex()},
                jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_HOTKEY_ROTATED_OR_MISMATCH")

        # Bonus: Stale anchor height -> E_L1_ANCHOR_STALE
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(h=1_938_400),
                expected_vault_nft_id=vault_nft, live_l1_vault=live_vault,
                live_l1_height=1_938_500, max_anchor_age_blocks=30,
                jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_L1_ANCHOR_STALE")

        # RC3.1 (Swarm 7 Drift b/c/d): future anchor height -> E_L1_ANCHOR_FUTURE
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(h=1_938_550),
                expected_vault_nft_id=vault_nft, live_l1_vault=live_vault,
                live_l1_height=1_938_500, live_l1_block_hash=block_hash,
                jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_L1_ANCHOR_FUTURE")

        # RC3.1: block hash mismatch -> E_L1_BLOCK_HASH_MISMATCH
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(h=1_938_500),
                expected_vault_nft_id=vault_nft, live_l1_vault=live_vault,
                live_l1_height=1_938_510, live_l1_block_hash="ee" * 32,
                jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_L1_BLOCK_HASH_MISMATCH")

        # RC3.1: require_l1_anchor=True without live_l1_vault fails closed -> E_L1_ANCHOR_UNVERIFIED
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(),
                require_l1_anchor=True, jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_L1_ANCHOR_UNVERIFIED")

        # RC3.1: CLI --require-l1-anchor without --expected-vault-nft-id fails closed (parser.error -> SystemExit(2))
        with self.assertRaises(SystemExit) as sysexc:
            verify.main(["--url", "https://enclave.valun.tech", "--require-l1-anchor"])
        self.assertEqual(sysexc.exception.code, 2)

        # RC3.1: Genesis 00..00 R8 guard accepts ONLY empty Scorex AVL+ digest + 0 active bills
        zero_r8 = "00" * 32
        empty_root = verify.EMPTY_AVL_DIGEST_HEX32 + "00"
        msg_gen = tee.build_state_receipt_message(
            caller_nonce_hex=NONCE, peer_pubkey_hex=bank_kp.pubkey.hex(),
            ephemeral_pubkey_hex=eph_kp.pubkey.hex(), state_root_hex=empty_root,
            audience=CLAIMS["aud"], issued_at=NOW, schema=tee.STATE_RECEIPT_SCHEMA_V2,
            l1_vault_nft_id=vault_nft, l1_vault_r8_hex=zero_r8,
            l1_anchor_height=1_938_500, l1_anchor_block_hash=block_hash, l1_anchor_verified=True,
        )
        sr_gen = {
            "schema": tee.STATE_RECEIPT_SCHEMA_V2, "audience": CLAIMS["aud"],
            "caller_nonce_hex": NONCE, "peer_pubkey_hex": bank_kp.pubkey.hex(),
            "ephemeral_pubkey_hex": eph_kp.pubkey.hex(), "state_root_hex": empty_root,
            "l1_vault_nft_id": vault_nft, "l1_vault_r8_hex": zero_r8,
            "l1_anchor_height": 1_938_500, "l1_anchor_block_hash": block_hash,
            "l1_anchor_verified": True, "issued_at": NOW,
            "signature_alg": tee.EPHEMERAL_KEY_ALG,
            "signature_hex": schnorr_sign(msg_gen, eph_kp.secret_bytes, eph_kp.pubkey).hex(),
        }
        gen_ok = verify.verify_attestation_token(
            tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
            ephemeral_pubkey=eph_kp.pubkey, state_receipt=sr_gen, expected_state_root=empty_root,
            expected_vault_nft_id=vault_nft,
            live_l1_vault={**live_vault, "avl_digest_r8": zero_r8, "active_bill_count": 0},
            live_l1_height=1_938_505, live_l1_block_hash=block_hash, jwks=JWKS, now_ts=NOW,
        )
        self.assertTrue(gen_ok.l1_client_crosscheck_verified)
        # Non-zero active_bill_count with 00..00 R8 -> E_L1_STATE_ROLLBACK
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=sr_gen, expected_state_root=empty_root,
                expected_vault_nft_id=vault_nft,
                live_l1_vault={**live_vault, "avl_digest_r8": zero_r8, "active_bill_count": 2},
                live_l1_height=1_938_505, live_l1_block_hash=block_hash, jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_L1_STATE_ROLLBACK")
        # Non-empty state_root with 00..00 R8 -> E_L1_STATE_ROLLBACK
        with self.assertRaises(verify.AttestationVerificationError) as err:
            verify.verify_attestation_token(
                tok, expected_digest=DIGEST, caller_nonce=NONCE, peer_pubkey=bank_kp.pubkey,
                ephemeral_pubkey=eph_kp.pubkey, state_receipt=make_sr2(r8=zero_r8),
                expected_vault_nft_id=vault_nft,
                live_l1_vault={**live_vault, "avl_digest_r8": zero_r8, "active_bill_count": 0},
                live_l1_height=1_938_505, live_l1_block_hash=block_hash, jwks=JWKS, now_ts=NOW,
            )
        self.assertEqual(err.exception.code, "E_L1_STATE_ROLLBACK")

    def test_l1_anchor_periodic_refresh_genesis_guard_and_privacy_badge(self):
        import tempfile
        from valun_core._observatory import privacy_lab
        from valun_core.ergo_mainnet import ErgoMainnetClient
        from valun_core.ergo_tx import sigma_coll_byte, sigma_coll_long, sigma_group_element
        from valun_core.node import ValunNode
        from valun_core.schnorr import KeyPair
        from valun_core.treasury import OWNER_TREASURY_PUBKEY_HEX
        from valun_core.zk_privacy import pedersen_commit

        cold_kp = KeyPair.generate()
        hot_kp = KeyPair.generate()
        rotated_kp = KeyPair.generate()
        vault_nft = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16"
        auth_tok = "11" * 32
        client = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
        v17_bill_h = bytes.fromhex(client.v17_batch_bill_meta["ergo_tree_blake2b256"])
        v14_bill_h = bytes.fromhex(client.v14_btc_bill_meta["ergo_tree_blake2b256"])
        relay_nft = bytes.fromhex("22" * 32)
        c_zero, _ = pedersen_commit(0, 7)

        def make_v17_box(r8_hex: str, *, active_bills: int = 0, hot_pk: bytes = hot_kp.pubkey, inc_h: int = 1_938_500):
            return {
                "boxId": "aa" * 32, "value": 10_000_000,
                "ergoTree": client.v17_dark_bank_meta["ergo_tree_hex"],
                "creationHeight": inc_h, "inclusionHeight": inc_h,
                "assets": [{"tokenId": vault_nft, "amount": 1}, {"tokenId": auth_tok, "amount": 100}],
                "additionalRegisters": {
                    "R4": sigma_coll_byte(cold_kp.pubkey + hot_pk + bytes.fromhex(OWNER_TREASURY_PUBKEY_HEX)),
                    "R5": sigma_coll_long([1_000_000, 1_000_000, 100, active_bills, 0, 0, 0]),
                    "R6": sigma_group_element(c_zero),
                    "R7": sigma_coll_byte(v17_bill_h + v14_bill_h + relay_nft),
                    "R8": sigma_coll_byte(bytes.fromhex(r8_hex)),
                },
            }

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "refresh.db"
            box_gen = make_v17_box("00" * 32, active_bills=0)
            box_bad_bills = make_v17_box("00" * 32, active_bills=1)
            box_rotated = make_v17_box("00" * 32, active_bills=0, hot_pk=rotated_kp.pubkey)

            # Genesis 00..00 R8 with active_bills=1 MUST fail strict boot
            with (
                patch.object(client, "fetch_unspent_boxes_by_token_id", return_value=[box_bad_bills]),
                patch.object(client, "fetch_explorer_state", return_value={"reachable": True, "full_height": 1_938_505, "best_block_id": "a1" * 32}),
            ):
                with self.assertRaises(RuntimeError) as err:
                    ValunNode(
                        peer_id="gen-bad", db_path=db_path, owner_pubkey=cold_kp.pubkey,
                        bank_keypair=hot_kp, mainnet_client=client,
                        l1_vault_nft_id=vault_nft, l1_anchor_mode="strict", l1_min_confirmations=2,
                        auto_start=False,
                    )
                self.assertIn("E_L1_ANCHOR_MISMATCH", str(err.exception))

            # Healthy genesis boot + periodic lazy refresh across > 30 blocks updates anchor height & block hash!
            chain_state = {"full_height": 1_938_505, "best_block_id": "b1" * 32, "box": box_gen}
            with (
                patch.object(client, "fetch_unspent_boxes_by_token_id", side_effect=lambda *_a, **_kw: [chain_state["box"]]),
                patch.object(client, "fetch_explorer_state", side_effect=lambda: {"reachable": True, "full_height": chain_state["full_height"], "best_block_id": chain_state["best_block_id"]}),
            ):
                node = ValunNode(
                    peer_id="gen-ok", db_path=db_path, owner_pubkey=cold_kp.pubkey,
                    bank_keypair=hot_kp, mainnet_client=client,
                    l1_vault_nft_id=vault_nft, l1_anchor_mode="strict", l1_min_confirmations=2,
                    l1_anchor_refresh_sec=0.0, auto_start=True,
                )
                try:
                    self.assertEqual(node.l1_boot_anchor["anchor_height"], 1_938_505)
                    self.assertEqual(node.l1_boot_anchor["anchor_block_hash"], "b1" * 32)
                    # Advance chain by 45 blocks (> 30 block window) -> get_tee_attestation refreshes anchor automatically!
                    chain_state["full_height"] = 1_938_550
                    chain_state["best_block_id"] = "c2" * 32
                    _, att = node.get_tee_attestation(f"nonce={NONCE}")
                    self.assertEqual(att["state_receipt"]["l1_anchor_height"], 1_938_550)
                    self.assertEqual(att["state_receipt"]["l1_anchor_block_hash"], "c2" * 32)
                    self.assertIs(att["state_receipt"]["l1_anchor_verified"], True)
                    # Cold key rotates bankHotPk on L1 -> next refresh immediately drops l1_anchor_verified to False!
                    chain_state["box"] = box_rotated
                    _, att_rot = node.get_tee_attestation(f"nonce={NONCE}")
                    self.assertIs(att_rot["state_receipt"]["l1_anchor_verified"], False)

                    # Honest /privacy badge distinguishes unanchored preview mode from L1-anchored verified mode
                    html = privacy_lab(node.bank_engine.status(), node.get_peer_card()).decode("utf-8")
                    self.assertIn("TDX Verified · Preview Mode (L1 Unanchored)", html)
                    self.assertIn("TDX + L1 Anchor Verified", html)
                    self.assertIn(".verdict.warn{", html)
                finally:
                    node.stop()


if __name__ == "__main__":
    unittest.main()
