"""Minimized deterministic regression tests for HTTP/1.1 & Stateful findings on valun-core feat/v095-rc1 (163cd01).

Every test asserts the REQUIRED SECURE BEHAVIOR so Session 1 can drop this suite directly into
valun-core/tests/fuzz/: on unpatched commit 163cd01 every active defect FAILS deterministically,
and each test will PASS once its corresponding fix lands.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fuzz_helpers import (
    MinimalLoopbackForwarder,
    make_synthetic_v15_escape_pair,
    recv_http_responses,
    restore_env,
    send_raw_stream,
    start_local_node,
)
from valun_core import escape_hatch_l1, zk_privacy
from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.ergo_tx import p2pk_ergo_tree_hex
from valun_core.node import ValunNode
from valun_core.schnorr import KeyPair


@pytest.fixture()
def preview_node():
    node, port, saved = start_local_node(preview_only=True, trust_proxy=True)
    try:
        yield node, port
    finally:
        node.stop()
        restore_env(saved)


# ---------------------------------------------------------------------------
# HTTP-PROXY-RESPONSE-QUEUE-POISONING (CRITICAL)
# ---------------------------------------------------------------------------
def test_reg_http_proxy_no_cross_request_response_poisoning(preview_node) -> None:
    """Client 2 behind a shared HTTP/1.1 keep-alive proxy must NEVER receive Client 1's unread-body response."""
    _, port = preview_node
    proxy = MinimalLoopbackForwarder(port)
    proxy.start()
    try:
        smuggled = b"GET /bank/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        r1, _ = send_raw_stream(
            proxy.port,
            b"POST /does/not/exist HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: "
            + str(len(smuggled)).encode()
            + b"\r\n\r\n"
            + smuggled,
            max_responses=1,
        )
        assert r1 and r1[0][0] == 404
        r2, _ = send_raw_stream(
            proxy.port,
            b"GET /valun/p2p/card.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            max_responses=1,
        )
        assert r2 and r2[0][0] == 200
        body = json.loads(r2[0][2].decode("utf-8"))
        assert "card_cbor_hex" in body and "signature_hex" in body, (
            f"Proxy response queue poisoned! Expected /valun/p2p/card.json, got keys={sorted(body.keys())}"
        )
    finally:
        proxy.stop()


# ---------------------------------------------------------------------------
# HTTP-KEEPALIVE-EARLY-RETURN-DESYNC (HIGH, V095-HIGH-02 amplified)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "label,raw_stream,expected_first",
    [
        (
            "400_te",
            b"POST /bank/quote/underwrite HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 41\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            400,
        ),
        (
            "400_dup_cl",
            b"POST /bank/quote/underwrite HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 41\r\nContent-Length: 41\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            400,
        ),
        (
            "404_post_body",
            b"POST /unknown/path HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 41\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            404,
        ),
        (
            "411_missing_cl",
            b"POST /bank/quote/underwrite HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            411,
        ),
        (
            "413_oversized_bank",
            b"POST /bank/quote/underwrite HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 300000\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            413,
        ),
        (
            "413_oversized_envelope",
            b"POST /valun/p2p/envelope HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 300000\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            413,
        ),
        (
            "400_bad_cl_alpha",
            b"POST /bank/quote/underwrite HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: abc\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            400,
        ),
        (
            "400_negative_cl",
            b"POST /bank/quote/underwrite HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -5\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            400,
        ),
    ],
)
def test_reg_http_early_post_error_must_close_connection(preview_node, label: str, raw_stream: bytes, expected_first: int) -> None:
    """Every early POST error return must send Connection: close and NEVER parse unread body bytes as a 2nd request."""
    _, port = preview_node
    resps, _ = send_raw_stream(port, raw_stream, max_responses=3)
    assert len(resps) == 1, f"{label}: unread body was parsed as extra HTTP response(s): {[r[0] for r in resps]}"
    assert resps[0][0] == expected_first
    assert resps[0][1].get("connection", "").lower() == "close"


# ---------------------------------------------------------------------------
# HTTP-GET-HEAD-OPTIONS-FRAMING-DESYNC (HIGH)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw_stream",
    [
        b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 41\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        b"OPTIONS /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 41\r\n\r\nGET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    ],
)
def test_reg_http_get_options_reject_framing_headers_and_close(preview_node, raw_stream: bytes) -> None:
    """GET/HEAD/OPTIONS must reject Transfer-Encoding or non-zero Content-Length and close connection."""
    _, port = preview_node
    resps, _ = send_raw_stream(port, raw_stream, max_responses=3)
    assert len(resps) == 1 and resps[0][0] == 400, (
        f"Expected single 400 rejection on framed GET/OPTIONS, got {[r[0] for r in resps]}"
    )


# ---------------------------------------------------------------------------
# HTTP-429-RATE-LIMIT-KEEPALIVE-DESYNC (HIGH)
# ---------------------------------------------------------------------------
def test_reg_http_429_rate_limit_must_close_connection(preview_node) -> None:
    """HTTP 429 E_RATE_LIMITED early return must close keep-alive and NEVER execute unread body bytes."""
    _, port = preview_node
    for _ in range(30):
        send_raw_stream(
            port,
            b"POST /bank/privacy/attempt-exploit HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"X-Real-Client-IP: 198.51.100.42\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            max_responses=1,
        )
    follow = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    resps, _ = send_raw_stream(
        port,
        b"POST /bank/privacy/attempt-exploit HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        b"X-Real-Client-IP: 198.51.100.42\r\nContent-Length: "
        + str(len(follow)).encode()
        + b"\r\n\r\n"
        + follow,
        max_responses=3,
    )
    assert len(resps) == 1 and resps[0][0] == 429, f"429 unread body desync: {[r[0] for r in resps]}"
    assert resps[0][1].get("connection", "").lower() == "close"


# ---------------------------------------------------------------------------
# HTTP-NON-RFC-CONTENT-LENGTH-INT-PARSE (HIGH)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("cl_val", ["+25", "2_5", "+2_5"])
def test_reg_http_content_length_strict_rfc9110_digits(preview_node, cl_val: str) -> None:
    """RFC 9110 §8.6 Content-Length must accept ONLY ASCII digits 0-9 (reject +25, 2_5, +2_5)."""
    _, port = preview_node
    body = b'{"face_nanoerg":10000000}'
    req = (
        f"POST /bank/quote/underwrite HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        f"Content-Length: {cl_val}\r\nConnection: close\r\n\r\n"
    ).encode("ascii") + body
    resps, _ = send_raw_stream(port, req, max_responses=1)
    assert resps and resps[0][0] == 400, f"Non-RFC Content-Length {cl_val!r} accepted with HTTP {resps[0][0]}"


# ---------------------------------------------------------------------------
# HTTP-RATE-LIMIT-GLOBAL-CLEAR-RESET (MEDIUM)
# ---------------------------------------------------------------------------
def test_reg_http_rate_limiter_must_not_globally_clear_throttled_ips(preview_node) -> None:
    """1,025 distinct client IPs must NOT globally wipe active 429 buckets for throttled IPs."""
    _, port = preview_node
    for _ in range(30):
        send_raw_stream(
            port,
            b"POST /bank/privacy/attempt-exploit HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"X-Real-Client-IP: 198.51.100.77\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            max_responses=1,
        )
    before, _ = send_raw_stream(
        port,
        b"POST /bank/privacy/attempt-exploit HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        b"X-Real-Client-IP: 198.51.100.77\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        max_responses=1,
    )
    assert before and before[0][0] == 429
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as ks:
        for i in range(1026):
            ip = f"10.{i // 256}.{i % 256}.9"
            ks.sendall(
                f"POST /bank/privacy/attempt-exploit HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"X-Real-Client-IP: {ip}\r\nContent-Length: 2\r\n\r\n{{}}".encode("ascii")
            )
            recv_http_responses(ks, max_responses=1, timeout=1.0)
    after, _ = send_raw_stream(
        port,
        b"POST /bank/privacy/attempt-exploit HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        b"X-Real-Client-IP: 198.51.100.77\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        max_responses=1,
    )
    assert after and after[0][0] == 429, f"Throttled IP reset to HTTP {after[0][0]} after 1025 unique IPs!"


# ---------------------------------------------------------------------------
# HTTP-TCP-BACKLOG-EXHAUSTION-ON-BURST (MEDIUM)
# ---------------------------------------------------------------------------
def test_reg_http_server_backlog_must_exceed_concurrency_cap() -> None:
    """_ValunThreadingHTTPServer.request_queue_size must be >= 64 (not Python default 5)."""
    from valun_core.p2p import _ValunThreadingHTTPServer

    assert _ValunThreadingHTTPServer.request_queue_size >= 64, (
        f"_ValunThreadingHTTPServer.request_queue_size is {_ValunThreadingHTTPServer.request_queue_size} (default 5)"
    )


# ---------------------------------------------------------------------------
# HTTP-501-UNSUPPORTED-METHODS (LOW)
# ---------------------------------------------------------------------------
def test_reg_http_unsupported_method_returns_json_405(preview_node) -> None:
    """Unsupported HTTP methods (PUT/DELETE/PATCH) should return JSON 405 Method Not Allowed, not HTML 501."""
    _, port = preview_node
    resps, _ = send_raw_stream(port, b"PUT /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", max_responses=1)
    assert resps and resps[0][0] == 405, f"Expected 405 Method Not Allowed, got HTTP {resps[0][0]}"


# ---------------------------------------------------------------------------
# STATE-BLIND-API-COMPRESSION-PCT-LEAK / HTTP-ZK-CYCLE-NET-BLIND-METRIC-LEAK (MEDIUM)
# ---------------------------------------------------------------------------
def test_reg_state_blind_cycle_net_must_not_leak_compression_pct() -> None:
    """BankEngine.privacy_zk_cycle_net in blind_commitments_only mode must omit exact cancelled/gross compression_pct."""
    kp = KeyPair.from_seed(b"reg-blind-metric")
    node = ValunNode(
        peer_id="reg-blind",
        db_path=":memory:",
        owner_pubkey=kp.pubkey,
        bank_keypair=kp,
        mainnet_client=ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url=""),
        auto_start=False,
    )
    try:
        resp = node.bank_engine.privacy_zk_cycle_net({
            "edges": [
                {"debtor": "a", "creditor": "b", "amount": 1337},
                {"debtor": "b", "creditor": "c", "amount": 2674},
                {"debtor": "c", "creditor": "a", "amount": 4011},
            ],
            "disclose_demo_plaintext": False,
        })
        assert resp["disclosure_mode"] == "blind_commitments_only"
        assert "compression_pct" not in resp["metrics"], (
            f"Leaked exact cancelled/gross ratio compression_pct={resp['metrics']['compression_pct']}"
        )
    finally:
        node.stop()


# ---------------------------------------------------------------------------
# STATE-ESCAPE-NEGATIVE-FUNDING-VALUE (MEDIUM)
# ---------------------------------------------------------------------------
def test_reg_state_escape_hatch_rejects_negative_funding_value() -> None:
    """escape_hatch_l1.build_unilateral_settlement must reject negative or non-positive funding['value']."""
    bearer = KeyPair.from_seed(b"reg-esc-neg")
    v_box, b_box, v_nft, a_id = make_synthetic_v15_escape_pair(bearer, 10_000_000, 1234567, 1000)
    neg_funding = {
        "boxId": "99" * 32,
        "value": -500_000,
        "ergoTree": p2pk_ergo_tree_hex(bearer.pubkey),
        "assets": [],
    }
    with pytest.raises(ValueError):
        escape_hatch_l1.build_unilateral_settlement(
            vault=v_box,
            bill=b_box,
            vault_nft_id=v_nft,
            auth_id=a_id,
            bearer_pk=bearer.pubkey,
            value=10_000_000,
            blinding=1234567,
            height=1000 + zk_privacy.ESCAPE_GRACE_BLOCKS,
            fee=1_000_000,
            funding=neg_funding,
        )


# ---------------------------------------------------------------------------
# STATE-ESCAPE-DUST-CHANGE-OUTPUT (LOW)
# ---------------------------------------------------------------------------
def test_reg_state_escape_hatch_avoids_dust_change_output() -> None:
    """escape_hatch_l1.build_unilateral_settlement must not emit a 1-nanoERG dust change box below Ergo min box value."""
    bearer = KeyPair.from_seed(b"reg-esc-dust")
    v_box, b_box, v_nft, a_id = make_synthetic_v15_escape_pair(
        bearer, 10_000_000, 1234567, 1000, bill_deposit=1_000_001
    )
    tx = escape_hatch_l1.build_unilateral_settlement(
        vault=v_box,
        bill=b_box,
        vault_nft_id=v_nft,
        auth_id=a_id,
        bearer_pk=bearer.pubkey,
        value=10_000_000,
        blinding=1234567,
        height=1000 + zk_privacy.ESCAPE_GRACE_BLOCKS,
        fee=1_000_000,
    )
    assert all(out["value"] >= 100_000 for out in tx["outputs"]), (
        f"Dust output emitted in emergency escape TX: {[o['value'] for o in tx['outputs']]}"
    )
