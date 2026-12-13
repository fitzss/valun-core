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
