"""Regression tests for content-negotiated Live Node Observatory (`GET /` HTML vs JSON)."""

from __future__ import annotations

from dataclasses import replace
import html
import json
import pathlib
import urllib.request

import pytest

from valun_core.node import ValunNode
from valun_core.p2p import DirectPeerTransport, PeerCard
from valun_core.schnorr import KeyPair
from valun_core._observatory import observatory


def _make_node(tmp_path: pathlib.Path) -> ValunNode:
    owner = KeyPair.generate()
    bank = KeyPair.generate()
    return ValunNode(
        peer_id="observatory-test-house",
        db_path=tmp_path / "obs.sqlite3",
        owner_pubkey=owner.pubkey,
        bank_keypair=bank,
        host="127.0.0.1",
        port=0,
        auto_start=True,
    )


def _get(url: str, accept: str | None = None) -> tuple[int, dict[str, str], bytes]:
    headers = {} if accept is None else {"Accept": accept}
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()


def test_root_browser_accept_returns_html_observatory(tmp_path: pathlib.Path) -> None:
    node = _make_node(tmp_path)
    try:
        status, headers, body = _get(
            f"{node.endpoint_url}/?utm_source=x",
            accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        assert status == 200
        assert "text/html" in headers["content-type"]
        assert headers.get("vary") == "Accept"
        assert headers.get("x-content-type-options") == "nosniff"
        assert headers.get("access-control-allow-origin") == "*"
        text = body.decode("utf-8")
        assert text.startswith("<!doctype html>")
        assert len(body) < 8000
        assert "observatory-test-house" in text
        assert node.bank_pubkey33.hex() in text
        assert f"uvx valun-core connect {node.endpoint_url}" in text
        assert "og-card.png" in text
        # Browser GET must not increment inbound P2P envelopes
        assert node.get_public_status()["inbound_envelopes"] == 0
    finally:
        node.stop()


@pytest.mark.parametrize(
    "accept",
    [
        None,
        "*/*",
        "application/json",
        "text/*",
        "application/xhtml+xml",
        "text/html;q=0",
        "application/json, text/html;q=0.5",
        "application/json, text/html",
        "text/htmlXYZ",
    ],
)
def test_root_machine_clients_keep_pure_json(tmp_path: pathlib.Path, accept: str | None) -> None:
    node = _make_node(tmp_path)
    try:
        status, headers, body = _get(f"{node.endpoint_url}/", accept=accept)
        assert status == 200
        assert "application/json" in headers["content-type"]
        payload = json.loads(body.decode("utf-8"))
        assert payload["ok"] is True
        assert payload["peer_id"] == "observatory-test-house"
        assert payload["bank_pubkey"] == node.bank_pubkey33.hex()
    finally:
        node.stop()


def test_health_and_card_always_stay_json_and_cbor_even_with_html_accept(tmp_path: pathlib.Path) -> None:
    node = _make_node(tmp_path)
    try:
        st_h, hdr_h, body_h = _get(f"{node.endpoint_url}/health", accept="text/html")
        assert st_h == 200
        assert "application/json" in hdr_h["content-type"]
        assert json.loads(body_h.decode("utf-8"))["ok"] is True

        st_cj, hdr_cj, body_cj = _get(f"{node.endpoint_url}/valun/p2p/card.json", accept="text/html")
        assert st_cj == 200
        assert "application/json" in hdr_cj["content-type"]
        assert json.loads(body_cj.decode("utf-8"))["signature_valid"] is True

        st_c, hdr_c, body_c = _get(f"{node.endpoint_url}/valun/p2p/card", accept="text/html")
        assert st_c == 200
        assert hdr_c["content-type"] == "application/cbor"
        assert PeerCard.from_cbor(body_c).verify() is True
    finally:
        node.stop()


def test_observatory_xss_escaping_and_shell_metachar_suppression() -> None:
    kp = KeyPair.generate()
    attack = '</script><img src=x onerror=alert(1)>"&'
    card = PeerCard(
        peer_id=attack,
        bank_pubkey33=kp.pubkey,
        endpoint_url="https://example.test/peer;id$(whoami)",
        capabilities=(attack,),
        created_at=1_700_000_000_000,
    ).sign(kp)
    status = {
        "ok": True,
        "peer_id": attack,
        "bank_pubkey": kp.pubkey.hex(),
        "endpoint_url": card.endpoint_url,
        "avl_digest_hex": attack,
        "unique_external_senders": attack,
        "inbound_envelopes": -5,
        "secret_sentinel": "DO_NOT_LEAK_SECRET",
    }
    page = observatory(status, card).decode("utf-8")
    assert attack not in page
    assert "<img src=x" not in page
    assert html.escape(attack) in page
    assert "uvx valun-core connect" not in page
    assert "Connection unavailable" in page
    assert "DO_NOT_LEAK_SECRET" not in page
    assert page.count("<script>") == 1
    assert "innerHTML" not in page


def test_transport_without_status_callback_still_serves_html_or_json() -> None:
    kp = KeyPair.generate()
    card_holder: list[PeerCard] = []

    def get_card() -> PeerCard:
        return card_holder[0]

    transport = DirectPeerTransport(
        host="127.0.0.1",
        port=0,
        get_peer_card=get_card,
        on_envelope_bytes=lambda raw: (200, raw),
        get_status=None,
    )
    url = transport.start()
    try:
        card_holder.append(
            PeerCard(
                peer_id="minimal-peer",
                bank_pubkey33=kp.pubkey,
                endpoint_url=url,
                capabilities=("BILL",),
                created_at=1_700_000_000_000,
            ).sign(kp)
        )
        st_j, hdr_j, body_j = _get(f"{url}/")
        assert st_j == 200 and "application/json" in hdr_j["content-type"]
        assert json.loads(body_j.decode("utf-8"))["peer_id"] == "minimal-peer"

        st_h, hdr_h, body_h = _get(f"{url}/", accept="text/html")
        assert st_h == 200 and "text/html" in hdr_h["content-type"]
        assert "minimal-peer" in body_h.decode("utf-8")
    finally:
        transport.stop()


def test_public_acceptance_house_survives_15_consecutive_connect_clients(tmp_path: pathlib.Path) -> None:
    """Regression guard: previously Visitor #3 hit group_limits[0]=25_000 and Visitor #9 hit max_active_bills=8."""
    import os
    from valun_core.acceptance_house import AcceptanceCircuit, CircuitPolicy, PROOF_ACCEPTANCE
    from valun_core.cbor import blake2b256
    from valun_core.valun_cli import ERG_ASSET_ID, _make_signed_mandate, run_live_connect

    seed = os.urandom(32)
    owner_kp = KeyPair.from_seed(seed, domain="valun/owner/1")
    bank_kp = KeyPair.from_seed(seed, domain="valun/bank/1")
    house_agg = 90_000_000_000
    house_per_bill = 1_000_000
    circuit = AcceptanceCircuit(
        house_id=blake2b256(bank_kp.pubkey),
        circuit_id=blake2b256(b"valun-house-circuit-burst-test"),
        asset_id=bytes.fromhex(ERG_ASSET_ID),
        initial_capital=100_000_000_000,
        policy=CircuitPolicy(
            capital_floor=100_000,
            idle_floor=1_000_000,
            aggregate_limit=house_agg,
            individual_limit=house_per_bill,
            issuer_limit=house_per_bill,
            group_limits=(house_agg,) * 16,
            max_active_bills=1_000_000,
        ),
    )
    node = ValunNode(
        peer_id="burst-public-house",
        db_path=tmp_path / "burst.sqlite3",
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=bank_kp,
        host="127.0.0.1",
        port=0,
        acceptance_circuit=circuit,
        house_profile=PROOF_ACCEPTANCE,
        auto_start=True,
    )
    try:
        node.install_mandate(
            _make_signed_mandate(
                owner_kp,
                bank_kp,
                max_single=house_per_bill,
                max_outstanding=house_agg,
                max_24h=house_agg,
                unsecured_incoming_max=0,
                house_endorse_authorized=True,
            )
        )
        node.fund_reserve(ERG_ASSET_ID, 100_000_000_000)
        for i in range(15):
            res = run_live_connect(node.endpoint_url)
            assert res["ok"] is True, f"client {i+1} failed"
            assert res["acceptance_house_endorsement"]["spread_bps"] == 95
            assert res["acceptance_house_endorsement"]["zero_reserve_endorsed_bid_bps"] == 10_000
        status = node.get_public_status()
        assert status["unique_external_senders"] == 15
        assert status["inbound_envelopes"] >= 15 * 5
    finally:
        node.stop()

