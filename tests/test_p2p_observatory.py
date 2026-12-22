"""Regression tests for content-negotiated Live Node Observatory (`GET /` HTML vs JSON)."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import html
import http.client
import json
import pathlib
import re
import shutil
import socket
import subprocess
import urllib.request

import pytest

from valun_core import __version__, ergo_mainnet
from valun_core.mainnet_scale import load_persistent_mainnet_registry
from valun_core.node import ValunNode
from valun_core.p2p import DirectPeerTransport, PeerCard
from valun_core.schnorr import KeyPair, schnorr_verify
from valun_core.zk_privacy import _hash_to_scalar
from valun_core._observatory import bank_console, observatory, privacy_lab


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
        assert '<a href="/privacy">V15 ZK Dark-Pool Lab · 4 Live secp256k1 Proofs</a>' in text
        assert '<a href="/bank">Mainnet Clearing Bank · V14 BTC-SPV &amp; Nautilus Console</a>' in text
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


@pytest.mark.parametrize(
    "path,accept,content_type",
    [
        ("/", "text/html", "text/html"),
        ("/bank", "text/html", "text/html"),
        ("/privacy", "text/html", "text/html"),
        ("/", "*/*", "application/json"),
        ("/bank", "application/json", "application/json"),
        ("/privacy", "application/json", "application/json"),
        ("/health", "text/html", "application/json"),
        ("/bank/status", "text/html", "application/json"),
        ("/bank/mainnet", "text/html", "application/json"),
        ("/bank/reserves.json", "text/html", "application/json"),
        ("/valun/p2p/card", "text/html", "application/cbor"),
        ("/valun/p2p/card.json", "text/html", "application/json"),
        ("/unknown", "text/html", "application/cbor"),
    ],
)
def test_head_matches_get(tmp_path: pathlib.Path, path: str, accept: str, content_type: str) -> None:
    # HTTP clients discard HEAD bodies automatically. Read to EOF to catch stray bytes on the wire.
    def request(method: str) -> tuple[int, dict[str, str], bytes]:
        with socket.create_connection(("127.0.0.1", node.transport.port), timeout=5) as sock:
            sock.sendall(
                f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            with sock.makefile("rb") as stream:
                status = int(stream.readline().split()[1])
                headers = {k.lower(): v for k, v in http.client.parse_headers(stream).items() if k.lower() != "date"}
                return status, headers, stream.read()

    with _make_node(tmp_path) as node:
        get_status, get_headers, get_body = request("GET")
        status, headers, body = request("HEAD")
        assert status == get_status == (404 if path == "/unknown" else 200)
        assert body == b""
        assert int(headers["content-length"]) == len(get_body) > 0
        assert headers["content-type"].split(";")[0] == content_type
        assert headers["access-control-allow-methods"] == "GET, HEAD, POST, OPTIONS"
        assert headers == get_headers


@pytest.mark.parametrize("page", ["bank", "privacy"])
def test_social_cards_and_quickstarts(tmp_path: pathlib.Path, page: str) -> None:
    with _make_node(tmp_path) as node:
        status, _, body = _get(f"{node.endpoint_url}/{page}", accept="text/html")
    assert status == 200
    text = body.decode("utf-8")
    url = f"https://valun-peer.fly.dev/{page}"
    image = f"https://fitzss.github.io/valun-core/assets/og-{page}.png"
    assert f'<link rel="canonical" href="{url}">' in text
    assert '<link rel="icon" href="data:image/svg+xml,' in text
    assert '<meta property="og:type" content="website">' in text
    assert '<meta property="og:site_name" content="Valun Core">' in text
    assert f'<meta property="og:url" content="{url}">' in text
    assert f'<meta property="og:image" content="{image}">' in text
    assert '<meta property="og:image:width" content="1200">' in text
    assert '<meta property="og:image:height" content="630">' in text
    assert '<meta name="twitter:card" content="summary_large_image">' in text
    assert f'<meta name="twitter:image" content="{image}">' in text
    for field in ("title", "description"):
        value = re.search(fr'<meta property="og:{field}" content="([^"]+)">', text)
        assert value is not None
        assert f'<meta name="twitter:{field}" content="{value[1]}">' in text
    assert '<meta name="description" content="' in text
    assert "innerHTML" not in text
    assert f'data-copy="{page}-cmd"' in text
    assert "navigator.clipboard.writeText" in text
    if page == "bank":
        assert re.findall(r'<div class="sec">(\d+)\.', text) == ["1", "2", "3", "4", "5"]
        assert "4. Live Interactive Revenue Desks" in text
        assert "5. Compiled Ergo 6.0.8 Mainnet Institutional Stack" in text
        assert "uvx valun-core mainnet status --bank-url https://valun-peer.fly.dev" in text
    else:
        assert 'id="btn-run-all"' in text
        assert "uvx valun-core privacy demo" in text
        for lab in ("shield", "audit", "split", "solvency"):
            assert text.index(f'id="verdict-{lab}"') < text.index(f'id="out-{lab}"')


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
        assert f"v{__version__}" in body_h.decode("utf-8")
    finally:
        transport.stop()


def _signed_public_card() -> PeerCard:
    kp = KeyPair.generate()
    return PeerCard(
        peer_id="valun-public-house-1",
        bank_pubkey33=kp.pubkey,
        endpoint_url="https://valun-peer.fly.dev",
        capabilities=("ACCEPTANCE_HOUSE", "BILL", "CLEAR", "DISCOUNT"),
        created_at=1_700_000_000_000,
    ).sign(kp)


def test_public_house_page_budget_and_session_metrics() -> None:
    card = _signed_public_card()
    page = observatory({
        "ok": True,
        "version": "0.8.1",
        "peer_id": card.peer_id,
        "endpoint_url": card.endpoint_url,
        "bank_pubkey": card.bank_pubkey33.hex(),
        "acceptance_house_active": True,
        "avl_digest_hex": "4ec61f485b98" + "ff" * 27,
        "unique_external_senders": 0,
        "inbound_envelopes": 0,
    }, card)
    assert len(page) < 8000
    text = page.decode()
    assert 'id="digest">4ec61f485b98</strong>' in text
    assert "Session senders" in text and "Session envelopes" in text
    assert "1287/1287 VM proofs" in text and "35 covenants (all ≤ 4,096 B)" in text and "0 B Bitcoin-SPV" in text
    assert "870 exploits rejected" in text
    assert 'href="/bank/treasury"' in text and 'href="/bank/reserves.json"' in text
    assert "/bank/mainnet" in text and "#1,937,802" not in text
    assert text.count("<script>") == 1


@pytest.mark.parametrize("counts,expected", [
    ({"v12": 5, "v14b": 9, "v18": 13}, 27),
    ({"v18": 0}, 0),
    ({"v18": 12, "v19": True, "v20": "7"}, 12),
])
def test_rejection_totals_follow_reported_covenants(counts: dict[str, object], expected: int) -> None:
    card = _signed_public_card()
    sc = {f"{version}_adversarial_rejections": n for version, n in counts.items()}
    sc["v18_vm_proofs_passed"] = 42
    for render in (bank_console, observatory):
        page = render({"smart_contracts": sc}, card)
        assert f"{expected} exploits rejected" in page.decode()
        if render is observatory:
            assert len(page) < 8000


@pytest.mark.skipif(not shutil.which("node"), reason="Node required to run the embedded browser script")
def test_public_house_refreshes_rejections_from_matching_bank() -> None:
    # The public status callback omits smart_contracts. Exercise the actual browser refresh.
    page = observatory({"ok": True}, _signed_public_card()).decode()
    script, = re.findall(r"<script>(.*?)</script>", page, re.S)
    setup = """
const assert=require('node:assert/strict');
const nodes={key:{textContent:'peer'},adv:{},tip:{}};
const document={querySelectorAll:()=>[],getElementById:id=>nodes[id]};
const setInterval=()=>{};
const bank={ok:true,keys:{bank_hot_pubkey:'peer'},mainnet:{ok:true,mainnet_rpc_live:true,mainnet_height:123},
  smart_contracts:{v14b_adversarial_rejections:9,v18_adversarial_rejections:4}};
const fetch=async path=>({ok:path==='/bank/status',json:async()=>bank});
"""
    checks = """
setImmediate(async()=>{
  assert.equal(nodes.adv.textContent,'13 exploits rejected');
  assert.match(nodes.tip.textContent,/Live #123/);
  bank.keys.bank_hot_pubkey='other';
  bank.smart_contracts.v18_adversarial_rejections=40;
  await chain();
  assert.equal(nodes.adv.textContent,'13 exploits rejected');
  assert.match(nodes.tip.textContent,/unavailable/);
});
"""
    result = subprocess.run(["node", "-"], input=setup + script + checks,
                            encoding="utf-8", capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_confirmed_tx_count_follows_snapshot_and_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    card = _signed_public_card()

    def check(status: dict, expected: int) -> None:
        console = bank_console(status, card).decode()
        lab = privacy_lab(status, card).decode()
        assert f"{expected} confirmed Mainnet TXs · 16 compiled covenants" in console
        assert f"0 Live Boxes · {expected} confirmed TXs" in console
        assert f"Sigma 6.0.8 · {expected} confirmed Mainnet TXs" in lab

    mn = {"mainnet_rpc_live": True}
    status = {"mainnet": mn}
    registry = load_persistent_mainnet_registry()
    check(status, len(registry["confirmed_mainnet_transactions"]))
    monkeypatch.setattr(ergo_mainnet, "build_persistent_mainnet_registry",
                        lambda: {"total_confirmed_mainnet_txs": 101}, raising=False)
    check(status, 101)
    status["scale_health"] = {"persistent_mainnet_registry": {"total_confirmed_mainnet_txs": 102}}
    check(status, 102)
    mn["confirmed_tx_count"] = 0
    check(status, 0)

    def unavailable() -> None:
        raise OSError("registry missing")

    monkeypatch.setattr(ergo_mainnet, "build_persistent_mainnet_registry", unavailable)
    for render in (bank_console, privacy_lab):
        page = render({"mainnet": {"confirmed_tx_count": True}}, card).decode()
        assert "confirmed Mainnet TXs" not in page and "confirmed TXs" not in page


def test_live_boxes_match_receipts_and_exclude_invalid_decodes() -> None:
    card = _signed_public_card()
    receipt = pathlib.Path(__file__).resolve().parents[1] / "contracts" / "ERGO_MAINNET_LIVE_PROOFS.json"
    proofs = json.loads(receipt.read_text(encoding="utf-8"))
    txs = proofs["confirmed_transactions"]
    vault = txs["v15_zk_solvency_vault_genesis"]
    bank = txs["v12_autonomous_bank_vault_genesis"]
    bill = txs["v15_zk_dark_pool_bill_mint"]
    btc = txs["v14_btc_settled_real_bill_mint"]
    mn = {
        "mainnet_rpc_live": True,
        "mainnet_height": proofs["inclusion_height"] + 10,
        "live_vaults": [dict(bank, valid_v12_layout=True, circuit_breaker_state="OPEN")],
        "live_v15_solvency_vaults": [dict(vault, valid_v15_vault=True, invariants_ok=True)],
        "live_v15_dark_bills": [
            dict(bill, valid_v15_bill=True, value_nanoerg=bill["box_collateral_nanoerg"],
                 creation_height=proofs["inclusion_height"] - 1),
            dict(valid_v15_bill=False, value_nanoerg=123456, tx_id="aa" * 32),
        ],
        "live_v14_btc_bills": [
            dict(btc, valid_v14_btc_bill=True, value_nanoerg=btc["collateral_nanoerg"],
                 expected_btc_spk_hex="5120" + "aa" * 32),
        ],
    }
    console = bank_console({"mainnet": mn}, card).decode()
    lab = privacy_lab({"mainnet": mn}, card).decode()
    assert "4 Live Boxes" in console and "0.0700 ERG" in console
    assert "25,000 sats · Taproot" in console and "Breaker OPEN" in console
    assert "Invariants OK" in console and "R6 Pedersen" in console
    assert console.index('id="boxes"') < console.index('<div class="sec">1.')
    assert 'href="#desks"' in console and 'id="desks"' in console
    assert "Run All 3 Live Signed Quotes" in console
    assert console.index('id="quote-verdict"') < console.index('id="out"')
    assert "1 Vault" in lab and "1 Vaults" not in lab
    assert "1 Bill" in lab and "1 Bills" not in lab
    assert "0.0100 ERG" in lab and "0.0250 ERG" in lab
    assert f'Block #{proofs["inclusion_height"]:,}' in lab
    assert "Run All 4 Live ZK Proofs</button>" in lab
    for tx in (bank, vault, bill, btc):
        assert f'href="{tx["explorer_url"]}"' in console
        assert (tx["explorer_url"] in lab) == (tx in (vault, bill))
    assert "aa" * 32 not in lab + console


def test_live_box_links_and_counts_follow_snapshot_and_fail_closed() -> None:
    card = _signed_public_card()
    attack = '"><img src=x onerror=alert(1)>'
    bill = dict(valid_v15_bill=True, value_nanoerg=10_000_001, tx_id="ac" * 32,
                box_id=attack, explorer_tx_url="javascript:alert(1)")
    mn = {
        "mainnet_rpc_live": True,
        "live_v15_dark_bills": [bill, dict(bill, tx_id=attack)],
        "live_vaults": [dict(valid_v12_layout=True, value_nanoerg=50, circuit_breaker_state=attack)],
    }
    console = bank_console({"mainnet": mn}, card).decode()
    lab = privacy_lab({"mainnet": mn}, card).decode()
    assert "2 Bills" in lab and 'title="0.020000002 ERG">≈0.0200 ERG' in lab
    assert "3 Live Boxes" in console and 'title="0.020000052 ERG">≈0.0200 ERG' in console
    assert html.escape(attack) in console
    for page in (console, lab):
        assert f'href="https://explorer.ergoplatform.com/en/transactions/{bill["tx_id"]}"' in page
        assert "javascript:" not in page and "<img" not in page
        assert "#1,937,802" not in page

    offline = {"mainnet": dict(mn, mainnet_rpc_live=False)}
    for render in (bank_console, privacy_lab):
        page = render(offline, card).decode()
        assert "Ergo Mainnet is offline" in page
        assert 'href="https://explorer.ergoplatform.com/en/transactions/' not in page
    unfunded = {"mainnet": {"mainnet_rpc_live": True}}
    assert "No funded" in bank_console(unfunded, card).decode()
    assert "0 Bills" in privacy_lab(unfunded, card).decode()


def test_v090_boxes_upgrade_lineage_and_split_outputs() -> None:
    card = _signed_public_card()
    contracts = pathlib.Path(__file__).resolve().parents[1] / "contracts"
    spv = json.loads((contracts / "V14_V17_BTC_SPV_MAINNET_PROOFS.json").read_text(encoding="utf-8"))
    v15 = json.loads((contracts / "V15_MAINNET_ZK_TRANSITIONS.json").read_text(encoding="utf-8"))
    v17 = json.loads((contracts / "V17_MAINNET_BATCH_AND_KEEPER_PROOFS.json").read_text(encoding="utf-8"))
    split = v15["confirmed_zk_transitions"]["tx4_l1_zk_pedersen_confidential_split"]
    txs = spv["confirmed_btc_spv_bridge_txs"]
    relay = txs["tx25_permissionless_0b_btc_pow_header_relay_978288_978290"]
    clearing = txs["tx26_v14_v17_action5_atomic_btc_spv_clearing_0b"]
    bank = dict(valid_v17_dark_bank=True, vault_nft_id=v17["vault_nft_id"], invariants_ok=True,
                value_nanoerg=spv["final_live_v17_vault_reserve_nanoerg"], tx_id=clearing["tx_id"],
                total_bills_settled=spv["final_total_bills_settled"], btc_spv_settled_count=1)
    bill = dict(valid_v15_bill=True, value_nanoerg=1_500_000)
    mn = {
        "mainnet_rpc_live": True,
        "live_v17_dark_banks": [bank],
        "live_vaults": [dict(valid_v12_layout=True, value_nanoerg=25_000_000)],
        "live_btc_header_relays": [
            dict(valid_btc_header_relay=True, value_nanoerg=2_000_000, tx_id=relay["tx_id"],
                 relay_nft_id=spv["bitcoin_header_relay"]["singleton_nft_id"], btc_tip_height=978_290),
        ],
        "live_v15_dark_bills": [
            dict(bill, tx_id=split["tx_id"], box_id=split["child_b_box_id"]),
            dict(bill, tx_id=split["tx_id"], box_id=split["child_a_box_id"]),
            dict(bill, tx_id="3d7cae1b6794413d175ff76a738b5282ed99cc2f602a7f9a1d61518002db221e",
                 value_nanoerg=10_000_000),
            dict(bill, tx_id="c03324c688e3a08b3f66d9fcb150f3ba4c477c62548ea06b03d21089446a7274"),
            dict(bill, tx_id="0382f3b54676cdc80eb80ff89c355ca236d6e56f4a9c1ad70e2d76b1065153a9"),
        ],
    }
    console = bank_console({"mainnet": mn}, card).decode()
    lab = privacy_lab({"mainnet": mn}, card).decode()
    assert "8 Live Boxes" in console and "0.0500 ERG" in console
    assert "settled=3 · btcSpv=1 · Invariants OK" in console
    assert "NFT 18ebfc4778bd…" in console and "BTC Tip #978,290 · 0 B PoW Relay" in console
    assert "1287/1287" in console and "870 exploits rejected" in console
    assert "16 compiled covenants" in console and console.count("Address unavailable") == 16
    assert "1 V17 Dark Bank" in lab and "0 Vaults" not in lab and "0.0070 ERG" in lab
    assert "5 Bills" in lab and "0.0160 ERG" in lab and "0.016 ERG" not in lab
    assert "synthetic 5-bill" in lab and "negative-wrap attacks" in lab and lab.count("/#v16-labs") == 2
    for page in (lab, console):
        assert "NFT df41443ff8ab…" in page and "Upgrade lineage (V15 → V16 → V17)" in page
        for link in ("V15 eee4d96a… #1,937,802", "V16 d6959c14… #1,938,149", "V16.1 9b5ca10b… #1,938,168",
                     "V17 88b8374d… #1,938,199", "Live BTC-SPV 881ecf2a… #1,938,248"):
            assert link in page
        assert spv["bitcoin_tx_proven"]["mempool_url"] in page and clearing["explorer_url"] in page
        assert "5,671 sats" in page and "0 B proof on both inputs" in page
        assert page.count(split["explorer_url"]) == 2
    for i, child in enumerate(("aaee615d", "e86f6d86")):
        assert f"f797295e… out[{i}] (#1,937,827)" in lab
        article, = [a for a in re.findall(r"<article>(.*?)</article>", console) if child in a]
        assert f"out[{i}]" in article
    for label in ("3d7cae1b… (#1,937,826)", "c03324c6… (#1,938,089)", "0382f3b5… (#1,938,149)"):
        assert label in lab
    for render in (privacy_lab, bank_console):
        offline = render({"mainnet": dict(mn, mainnet_rpc_live=False)}, card).decode()
        assert "Upgrade lineage" not in offline and "mempool.space" not in offline and "881ecf2a" not in offline
        other = dict(bank, vault_nft_id="aa" * 32, tx_id="ee" * 32, btc_spv_settled_count=0)
        unrelated = render({"mainnet": {"mainnet_rpc_live": True, "live_v17_dark_banks": [other]}}, card).decode()
        assert "Upgrade lineage" not in unrelated and "mempool.space" not in unrelated


def test_v14b_bounty_card_and_live_relay_strip() -> None:
    card = _signed_public_card()
    relay = dict(valid_btc_header_relay=True, value_nanoerg=2_500_000,
                 btc_tip_height=978_308, tx_id="ce" * 32)
    bounty = dict(valid_v14b_bounty=True, value_nanoerg=4_400_000, claimable_surplus_nanoerg=3_400_000,
                  high_water_tip_height=978_302, total_headers_paid=6, tx_id="dc" * 32)
    mn = {"mainnet_rpc_live": True, "live_btc_header_relays": [relay], "live_v14b_bounty_vaults": [bounty]}
    console = bank_console({"mainnet": mn}, card).decode()
    assert "Live Mainnet Boxes (V12 · V14 · V14B · V15 · V17)" in console
    article, = [a for a in re.findall(r"<article>(.*?)</article>", console) if "V14B Relay Tip-Bounty" in a]
    assert "0.0044 ERG locked" in article
    assert "High-water BTC #978,302 · 6 hdrs paid" in article
    claim = "0.0034 ERG claimable · 0-sig $0.000 ERG claim: uvx valun-core spv bounty-claim"
    assert claim in re.sub(r"<[^>]+>", "", article)
    for render in (bank_console, privacy_lab):
        page = render({"mainnet": mn}, card).decode()
        strip, = re.findall(r'<section class="clearing">(.*?)</section>', page)
        assert "V14B Relay Tip-Bounty · " + claim in re.sub(r"<[^>]+>", "", strip)
        assert "BitcoinHeaderRelay at BTC #978,308" in strip and "#978,290" not in strip
        assert f'/transactions/{relay["tx_id"]}' in strip
        for invalid in (dict(mn, mainnet_rpc_live=False),
                        dict(mn, live_v14b_bounty_vaults=[dict(bounty, valid_v14b_bounty=False)])):
            assert "spv bounty-claim" not in render({"mainnet": invalid}, card).decode()
        only_bounty = render({"mainnet": dict(mn, live_btc_header_relays=[])}, card).decode()
        assert "0.0034 ERG claimable" in only_bounty and "mempool.space" not in only_bounty


def test_snapshot_lineage_and_multi_output_index_are_scoped_and_escaped() -> None:
    card = _signed_public_card()
    tx = "f797295e" + "00" * 28  # Same prefix as the recorded split, different transaction.
    nft = "aa" * 32
    attack = '"><img src=x onerror=alert(1)>'
    bill = dict(valid_v17_bill=True, value_nanoerg=100, tx_id=tx)
    mn = {
        "mainnet_rpc_live": True,
        "live_v16_dark_banks": [dict(valid_v16_dark_bank=True, vault_nft_id=nft, value_nanoerg=11_500_000)],
        "live_v17_dark_bills": [
            dict(bill, box_id="cc" * 32), dict(bill, box_id="dd" * 32, output_index=7),
            dict(bill, box_id="ee" * 32), dict(bill, valid_v17_bill=False, valid_v15_bill=True),
            dict(valid_v15_bill=True, box_id="ab" * 32, value_nanoerg=100, tx_id=tx),
        ],
        "multi_output_tx_index": [{"tx_id": tx, "outputs": [{"box_id": "cc" * 32, "output_index": 4}]}],
        "vault_migration_lineage": [
            dict(tx_id="bc" * 32, nft_id=nft, block_height=99, label=attack, explorer_url="javascript:evil"),
            dict(tx_id="cd" * 32, nft_id="de" * 32, block_height=80),
            dict(tx_id=attack, label="INVALID"),
        ],
    }
    for render in (bank_console, privacy_lab):
        page = render({"mainnet": mn}, card).decode()
        assert "V16 Dark Bank" in page and "0.0115 ERG" in page
        assert "out[4]" in page and "out[7]" in page and "box eeeeeeee…" in page and "box abababab…" in page
        assert "1,937,827" not in page and "1,937,802" not in page
        assert html.escape(attack) in page and "bcbcbcbc… #99" in page and "cd" * 32 not in page
        assert "javascript:" not in page and "<img" not in page and "INVALID" not in page
        assert "4 Bills" in page or page.count("V17 Batch Bill") == 4


@pytest.mark.skipif(not shutil.which("node"), reason="Node required to run the embedded browser script")
def test_local_proofs_and_byte_tampering(tmp_path: pathlib.Path) -> None:
    """Run the served JS on real Python proofs. Only the DOM and transport are stubs."""
    with _make_node(tmp_path) as node:
        engine = node.bank_engine
        shield = engine.privacy_shield_bill({"amount_nanoerg": 1_250_000_000, "work_spec": "compute π"})
        vk = shield["demo_recipient_read_only_viewing_key"]
        audit = engine.privacy_view_decrypt({
            "view_secret_hex": vk["view_secret_hex"],
            "spend_pubkey_hex": vk["spend_pubkey_hex"],
            "public_registers": shield["public_onchain_box_registers"],
        })
        split = engine.privacy_zk_conservation({})
        solvency = engine.privacy_zk_solvency({})
    dht = audit["selective_disclosure_audit_cert"]["dht_proof"]
    transcript = b"".join(bytes.fromhex(dht[k]) for k in (
        "r_point_hex", "p_view_hex", "shared_s_hex", "a1_hex", "a2_hex",
    ))
    e = _hash_to_scalar(bytes.fromhex(dht["domain_hex"]), transcript)
    dht["fiat_shamir"] = {"challenge_e_hex": f"{e:064x}"}
    page = privacy_lab({}, _signed_public_card()).decode()
    script, = re.findall(r"<script>(.*?)</script>", page, re.S)
    kp = KeyPair.generate()
    signature = kp.sign(b"browser")
    assert schnorr_verify(signature, b"browser", kp.pubkey)
    data = {
        "hashes": {n: hashlib.blake2b(bytes(i % 256 for i in range(n)), digest_size=32).hexdigest()
                   for n in (0, 1, 127, 128, 129, 255, 256, 257, 513)},
        "sig": signature.hex(), "pub": kp.pubkey.hex(),
        "receipts": {"shield": shield, "audit": audit, "split": split, "solvency": solvency},
    }
    setup = r"""
const assert=require('node:assert/strict');
globalThis.crypto ??= require('node:crypto').webcrypto;
const inputs={'zk-amt':'1.25','zk-spec':'compute π','sv-res':'10','sv-flr':'2','sp-in':'1.0','sp-0':'0.6'};
const nodes=new Map();
const document={
  querySelectorAll:()=>[],
  getElementById(id){
    if(!nodes.has(id))nodes.set(id,{value:inputs[id],parentElement:{},closest:()=>({})});
    return nodes.get(id);
  }
};
"""
    checks = r"""
async function test(){
  for(const [n,expected] of Object.entries(data.hashes)){
    assert.equal(hex(blake2b256(Uint8Array.from({length:Number(n)},(_,i)=>i))),expected);
  }
  const sig=hexToBytes(data.sig,65),pub=pointBytes(data.pub);
  assert(schnorrVerify(sig,utf8('browser'),pub));
  sig[33]|=128;
  assert(!schnorrVerify(sig,utf8('browser'),pub));
  assert.throws(()=>point('02'+P.toString(16)));
  assert.throws(()=>point('02'+'00'.repeat(32)));
  assert.throws(()=>point('04'+data.pub.slice(2)));
  assert.throws(()=>point(data.pub+'00'));
  const {shield,audit,split,solvency}=data.receipts;
  const cert=audit.selective_disclosure_audit_cert;
  assert(await verifyAudit(cert)); // No access to the viewing key or lastShield.
  const replies=structuredClone(data.receipts);
  globalThis.fetch=async path=>{
    const name=Object.keys(labs).find(k=>labs[k].path===path);
    return {ok:true,json:async()=>structuredClone(replies[name])};
  };
  // A false peer verdict must not override valid proof bytes.
  replies.shield.nums_pedersen_h_verified=false;
  replies.shield.anonymous_1of4_house_ring_sig.verified=false;
  replies.audit.audit_cert_stateless_verified=false;
  replies.split.conservation_verified=replies.split.adversarial_inflation_attack_rejected=false;
  replies.solvency.solvency_verified=replies.solvency.ftx_off_book_omission_rejected=false;
  await run();
  assert.match(summary.textContent,/4\/4 .*3 local attacks rejected/);
  for(const name of Object.keys(labs)){
    assert(by('verdict-'+name).textContent.startsWith('Verified locally in your browser (secp256k1)'));
  }
  const flip=s=>s.slice(0,-2)+(parseInt(s.slice(-2),16)^1).toString(16).padStart(2,'0');
  async function reject(name,mutate){
    replies[name]=structuredClone(data.receipts[name]); // restore all positive flags
    mutate(replies[name]);
    await run(name);
    assert.match(by('verdict-'+name).textContent,/^NOT VERIFIED/);
    assert.equal(summary.textContent,'');
  }
  await reject('audit',j=>{
    const d=j.selective_disclosure_audit_cert.dht_proof;
    d.z_hex=flip(d.z_hex);
  });
  await reject('audit',j=>j.selective_disclosure_audit_cert.dht_proof.fiat_shamir={challenge_e_hex:'01'.repeat(32)});
  await reject('audit',j=>j.selective_disclosure_audit_cert.disclosed_amount_nanoerg++);
  await reject('shield',j=>{
    const z=j.anonymous_1of4_house_ring_sig.proof.responses_hex;
    z[0]=flip(z[0]);
  });
  await reject('shield',j=>j.nums_pedersen_h_hex=flip(j.nums_pedersen_h_hex));
  await reject('shield',j=>j.public_onchain_box_registers.R7_acceptance_ring_pubkeys_hex.reverse());
  for(const key of ['R8_salted_spec_hash_hex','R9_encrypted_viewing_note_hex']){
    await reject('shield',j=>j.public_onchain_box_registers[key]=flip(j.public_onchain_box_registers[key]));
  }
  await assert.rejects(verifyShield(shield,{amount_nanoerg:1,work_spec:'compute π'}));
  await reject('split',j=>j.proof.c_outs_hex[0]=flip(j.proof.c_outs_hex[0]));
  await reject('split',j=>j.proof.proof_sig_hex=flip(j.proof.proof_sig_hex));
  await reject('solvency',j=>j.proof.solvency_proof_sig_hex=flip(j.proof.solvency_proof_sig_hex));
  await reject('solvency',j=>j.proof.disclosed_aggregate_liabilities_nanoerg-=1_000_000_000);
  await reject('solvency',j=>j.proof.individual_bill_commitments_hex.shift());
  await reject('solvency',j=>j.proof.individual_bill_commitments_hex[0]=j.proof.individual_bill_commitments_hex[1]);
  // A peer cannot present an honest proof as a "rejected" adversarial example.
  await reject('split',j=>j.adversarial_inflation_transcript={tampered_proof:split.proof});
  await reject('solvency',j=>j.ftx_off_book_omission_transcript={tampered_proof:solvency.proof});
  await run();
  assert.match(summary.textContent,/^NOT VERIFIED/);
  assert.equal(summary.className,'verdict fail');
}
test().catch(e=>{console.error(e);process.exitCode=1;});
"""
    result = subprocess.run(
        ["node", "-"], input=setup + script + "\nconst data=" + json.dumps(data) + ";\n" + checks,
        encoding="utf-8", capture_output=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr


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


def test_privacy_attack_playground_and_tdx_verifier_endpoints(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Panel A/B/C HTML (zero innerHTML), all 4 real exploit rejections, and Intel TDX verifier.js endpoint."""
    monkeypatch.setenv("VALUN_PUBLIC_PREVIEW_ONLY", "1")
    owner_kp = KeyPair.generate()
    bank_kp = KeyPair.generate()
    node = ValunNode(
        peer_id="delta-privacy-lab",
        db_path=tmp_path / "delta.sqlite3",
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=bank_kp,
        host="127.0.0.1",
        port=0,
        auto_start=True,
    )
    try:
        base = node.endpoint_url
        st_h, hdr_h, body_h = _get(f"{base}/privacy", accept="text/html")
        assert st_h == 200 and "text/html" in hdr_h["content-type"]
        html_text = body_h.decode("utf-8")
        assert "innerHTML" not in html_text
        assert "Panel A · Live V18 Blind Cycle Netting ($10M → $200K)" in html_text
        assert "Panel B · Attempt Exploit" in html_text
        assert "Panel C · Live Intel TDX Browser Attestation Verifier" in html_text
        assert "1. Inflate 1 Sat in Range64" in html_text
        assert "2. Replay 1 BTC TX Across 2 Bills" in html_text
        assert "3. Siphon V14B Relay Bounty" in html_text
        assert "4. Break V18 Cycle Conservation" in html_text
        assert "GCP_INTEL_TDX" in html_text
        assert "https://enclave.valun.tech" in html_text

        # Panel A intentionally discloses the public showcase totals.
        request = urllib.request.Request(
            f"{base}/bank/privacy/zk-cycle-net", data=b"{}",
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(request, timeout=30) as resp:
            showcase = json.load(resp)
        assert showcase["disclosure_mode"] == "public_showcase_demo"
        assert showcase["plaintext_disclosure_warning"]
        assert showcase["metrics"]["net_residual_usd"] == 200_000.0

        st_js, hdr_js, body_js = _get(f"{base}/bank/attestation/verifier.js", accept="*/*")
        assert st_js == 200 and "javascript" in hdr_js["content-type"]
        js_text = body_js.decode("utf-8")
        assert 'DEFAULT_HWMODEL = "GCP_INTEL_TDX"' in js_text
        assert "verifyRemoteEnclave" in js_text

        expected = {
            "range64_inflate_1sat": ("E_RANGE64_INFLATION_REJECTED", "v16_dark_pool_clearing_bank.es", "adv2_t1_03_action0_negative_wrap_erasure_rejected"),
            "v14_btc_tx_replay": ("E_V14_MULTI_OP_RETURN_REPLAY", "v14_btc_settled_real_bill.es", "v14_t2_01_reject_multi_op_return_15x_replay"),
            "v14b_bounty_siphon": ("E_V14B_FEE_RATIO_SIPHON", "v14b_relay_tip_bounty.es", "adv_action3_repeated_continuation_siphon_rejected"),
            "v18_break_conservation": ("E_V18_CYCLE_CONSERVATION_BROKEN", "v18_zk_cycle_netting.es", "adv3_mismatched_delta_inflation"),
        }
        for attack_id, (code, cov_file, vm_case) in expected.items():
            req = urllib.request.Request(
                f"{base}/bank/privacy/attempt-exploit",
                data=json.dumps({"attack": attack_id}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                assert resp.status == 200
                data = json.loads(resp.read().decode("utf-8"))
            assert data["ok"] is True
            assert data["rejected"] is True
            assert data["verifier_accepted_tampered"] is False
            assert data["rejection_code"] == code
            assert data["covenant"]["file"] == cov_file
            assert len(data["covenant"]["ergo_tree_blake2b256"]) == 64
            assert data["vm_reference"]["vm_case"] == vm_case
            assert data["vm_reference"]["vm_verdict"] == "TrivialProp(False)"

        # Unknown attack fails closed with HTTP 400
        bad_req = urllib.request.Request(
            f"{base}/bank/privacy/attempt-exploit",
            data=json.dumps({"attack": "unknown_attack"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad_req, timeout=10)
        assert exc_info.value.code == 400
    finally:
        node.stop()


def test_v095_high02_http11_keepalive_post_early_error_no_smuggling(tmp_path: pathlib.Path) -> None:
    """V095-HIGH-02: Early POST errors before reading body MUST send Connection: close (zero 501 desync)."""
    import http.client

    with _make_node(tmp_path) as node:
        port = node.transport.port

        # 1. Exact live repro: POST /bank/mainnet/hot-sign/underwrite with '{}' body (404)
        #    followed by OPTIONS /bank/attestation on the same HTTPConnection object.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(
                "POST",
                "/bank/mainnet/hot-sign/underwrite",
                body=b"{}",
                headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            )
            r1 = conn.getresponse()
            r1.read()
            assert r1.status == 404
            assert (r1.getheader("Connection") or "").lower() == "close"
            # HTTPConnection sees Connection: close and cleanly reopens rather than reusing a desynced stream.
            conn.request("OPTIONS", "/bank/attestation", headers={"Connection": "keep-alive"})
            r2 = conn.getresponse()
            r2.read()
            assert r2.status == 204
        finally:
            conn.close()

        # 2. Verify raw TCP server closes the socket immediately on early POST errors (404, 400, 413),
        #    so unread body bytes can NEVER be parsed as a second HTTP/1.1 request line!
        for raw_req, expected_code in (
            (
                b"POST /bank/mainnet/hot-sign/underwrite HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n"
                b"{}OPTIONS /bank/attestation HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                b"404",
            ),
            (
                b"POST /bank/privacy/zk-cycle-net HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                b"0\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                b"400",
            ),
            (
                b"POST /bank/privacy/zk-cycle-net HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\nContent-Length: 999999\r\nConnection: keep-alive\r\n\r\n"
                b"{}GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                b"413",
            ),
        ):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(raw_req)
                chunks: list[bytes] = []
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            wire = b"".join(chunks)
            assert wire.startswith(b"HTTP/1.1 " + expected_code), wire[:120]
            assert b"Connection: close\r\n" in wire
            # Must contain exactly ONE HTTP response (zero smuggled second response / zero 501).
            assert wire.count(b"HTTP/1.1 ") == 1
            assert b"501" not in wire


def test_v095_med01_blind_v18_strips_compression_pct(tmp_path: pathlib.Path) -> None:
    """V095-MED-01: Blind custom-edge V18 API MUST strip compression_pct as well as gross/delta/residual."""
    with _make_node(tmp_path) as node:
        payload = {
            "edges": [
                {"debtor": "A", "creditor": "B", "amount": 500_000},
                {"debtor": "B", "creditor": "C", "amount": 600_000},
                {"debtor": "C", "creditor": "A", "amount": 450_000},
            ],
        }
        req = urllib.request.Request(
            f"{node.endpoint_url}/bank/privacy/zk-cycle-net",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            blind = json.load(resp)
        assert blind["ok"] is True
        assert blind["disclosure_mode"] == "blind_commitments_only"
        metrics = blind["metrics"]
        for forbidden in (
            "compression_pct",
            "gross_obligations",
            "uniform_delta",
            "cancelled_obligations",
            "net_residual",
        ):
            assert forbidden not in metrics, f"Blind V18 API leaked {forbidden}"


def test_v095_observatory_tdx_digest_env_no_placeholder(tmp_path: pathlib.Path, monkeypatch) -> None:
    """Ensure [INSERT_TDX_DIGEST] is permanently gone and VALUN_TDX_PINNED_DIGEST controls Panel C safely."""
    monkeypatch.delenv("VALUN_TDX_PINNED_DIGEST", raising=False)
    with _make_node(tmp_path) as node:
        st, _, body = _get(f"{node.endpoint_url}/privacy", accept="text/html")
        assert st == 200
        html_default = body.decode("utf-8")
        assert "[INSERT_TDX_DIGEST]" not in html_default
        assert 'id="tdx-digest" type="text" value=""' in html_default

        valid_digest = "sha256:" + "a1b2c3d4" * 8
        monkeypatch.setenv("VALUN_TDX_PINNED_DIGEST", valid_digest)
        st2, _, body2 = _get(f"{node.endpoint_url}/privacy", accept="text/html")
        assert st2 == 200
        html_pinned = body2.decode("utf-8")
        assert "[INSERT_TDX_DIGEST]" not in html_pinned
        assert f'id="tdx-digest" type="text" value="{valid_digest}"' in html_pinned

        # Invalid/malicious env value is ignored (defaults to empty)
        monkeypatch.setenv("VALUN_TDX_PINNED_DIGEST", '"><script>alert(1)</script>')
        st3, _, body3 = _get(f"{node.endpoint_url}/privacy", accept="text/html")
        assert st3 == 200
        assert 'id="tdx-digest" type="text" value=""' in body3.decode("utf-8")


