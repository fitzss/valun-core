"""End-to-end HTTP integration tests for GET /bank/attestation and CLI verify-tee delegation."""

from __future__ import annotations

import hashlib
import json
import pathlib
import urllib.error
import urllib.request

from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.node import ValunNode
from valun_core.p2p import DirectPeerTransport
from valun_core.schnorr import KeyPair
from valun_core.valun_cli import main as cli_main


def _http_json(url: str) -> tuple[int, dict]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_live_http_bank_attestation_graceful_local_and_strict_nonce_checks(tmp_path: pathlib.Path) -> None:
    """Real ValunNode serves GET /bank/attestation?nonce=<hex> cleanly without launcher socket."""
    owner = KeyPair.generate()
    bank = KeyPair.generate()
    node = ValunNode(
        peer_id="tee-http-test",
        db_path=tmp_path / "tee.sqlite3",
        owner_pubkey=owner.pubkey,
        bank_keypair=bank,
        host="127.0.0.1",
        port=0,
        mainnet_client=ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None),
        auto_start=True,
    )
    try:
        base = node.endpoint_url
        nonce_hex = "0123456789abcdef0123456789abcdef"

        # 1. Valid nonce -> 200 with enclave_mode=False locally, v2 RAM-only ephemeral key & signed state_receipt
        st, body = _http_json(f"{base}/bank/attestation?nonce={nonce_hex}")
        assert st == 200
        assert body["ok"] is True
        assert body["schema"] == "valun-tee-attestation/2"
        assert body["hwmodel_expected"] == "GCP_INTEL_TDX"
        assert body["enclave_mode"] is False
        assert body["attestation_available"] is False
        assert body["peer_pubkey_hex"] == bank.pubkey.hex()
        assert body["ephemeral_pubkey_hex"] != bank.pubkey.hex()
        assert body["caller_nonce_hex"] == nonce_hex
        assert body["token"] is None
        assert body["pki_token"] is None
        assert body["claims"] is None
        eph_pub = bytes.fromhex(body["ephemeral_pubkey_hex"])
        expected_bind = hashlib.sha256(
            b"valun-tee-bind/2:" + bytes.fromhex(nonce_hex) + bank.pubkey + hashlib.sha256(eph_pub).digest()
        ).hexdigest()
        assert body["binding_hash"] == expected_bind
        from enclave.verify_attestation import _verify_state_receipt
        verified_root = _verify_state_receipt(
            body["state_receipt"],
            caller_nonce_hex=nonce_hex,
            peer_pubkey_hex=bank.pubkey.hex(),
            ephemeral_pubkey_hex=body["ephemeral_pubkey_hex"],
            expected_audience=body["audience"],
            expected_state_root=node.avl_digest_hex,
            now=body["state_receipt"]["issued_at"],
            clock_skew_sec=60,
        )
        assert verified_root == node.avl_digest_hex

        # 2. Missing, malformed, or repeated nonces -> 400 E_INVALID_NONCE
        for bad_q in ("", "?nonce=short", "?nonce=zzzzzzzzzzzzzzzz", f"?nonce={nonce_hex}&nonce={nonce_hex}"):
            st_bad, body_bad = _http_json(f"{base}/bank/attestation{bad_q}")
            assert st_bad == 400 and body_bad["ok"] is False and body_bad["error"] == "E_INVALID_NONCE", (bad_q, st_bad, body_bad)

        # 3. Documented in /openapi.json and /health endpoints
        st_o, oapi = _http_json(f"{base}/openapi.json")
        assert st_o == 200 and "/bank/attestation" in oapi["paths"]
        st_h, health = _http_json(f"{base}/health")
        assert st_h == 200 and health["endpoints"]["bank_attestation"] == "/bank/attestation"
    finally:
        node.stop()


def test_transport_attestation_503_and_none_fallback() -> None:
    """DirectPeerTransport returns 503 when callback signals launcher failure and 404 when callback is omitted."""
    bank = KeyPair.generate()
    from valun_core.p2p import PeerCard

    card = PeerCard(
        peer_id="tee-cb",
        bank_pubkey33=bank.pubkey,
        endpoint_url="http://127.0.0.1:0",
        capabilities=("BANK",),
        created_at=1_700_000_000,
    ).sign(bank)

    t_fail = DirectPeerTransport(
        host="127.0.0.1",
        port=0,
        get_peer_card=lambda: card,
        on_envelope_bytes=lambda raw: (200, b""),
        get_attestation=lambda q: (503, {"ok": False, "error": "E_TEE_ATTESTATION_FAILED", "enclave_mode": True}),
    )
    t_none = DirectPeerTransport(
        host="127.0.0.1",
        port=0,
        get_peer_card=lambda: card,
        on_envelope_bytes=lambda raw: (200, b""),
    )
    t_fail.start()
    t_none.start()
    try:
        st_503, body_503 = _http_json(f"{t_fail.endpoint_url}/bank/attestation?nonce=0123456789abcdef")
        assert st_503 == 503 and body_503["error"] == "E_TEE_ATTESTATION_FAILED"

        try:
            urllib.request.urlopen(f"{t_none.endpoint_url}/bank/attestation?nonce=0123456789abcdef", timeout=5)
            raise AssertionError("expected 404 when get_attestation is None")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
    finally:
        t_fail.stop()
        t_none.stop()


def test_cli_verify_tee_delegates_cleanly() -> None:
    """CLI `valun verify-tee --help` delegates to enclave.verify_attestation cleanly."""
    try:
        rc = cli_main(["verify-tee", "--help"])
        assert rc == 0
    except SystemExit as exc:
        assert exc.code == 0
