"""Deterministic Fault-Injection Recovery Suite for BUG-P2P-1, BUG-P2P-2, and BUG-P2P-3.

Verifies `valun_core/node.py` + `valun_core/p2p.py` resilience under real loopback kernel TCP RSTs,
mid-body TCP truncations, transient HTTP 503 responses, synthetic reverse-channel sequence gaps,
partial `CLEAR_COMMIT` drops, and coordinator/peer crash-restart cycles:

- BUG-P2P-1: Never allocate `seq+1` while `seq` is unacked in `p2p_outbound_log`; retry the exact
  bit-for-bit persisted `SignedEnvelope` (`raw_cbor`) on transient transport failures (`E_TRANSPORT`,
  TCP RST, truncation, HTTP 503) and drain pending `seq` before allocating `seq+1` after outage.
- BUG-P2P-2: Recover the reverse directed channel cleanly when a downstream TCP RST drops a peer's
  inline `ACCEPT` before `_ingest_inline_response_cbor` completes (via exact-envelope retry, WAL
  `ACKED_RESPONSE_PENDING` recovery across restart, authenticated `OUTBOUND_RESYNC` pull recovery,
  and peer-initiated `E_SEQUENCE_VIOLATION` gap push replay).
- BUG-P2P-3: Automatic background drain and explicit idempotent `drain_pending_clear_commits()`
  replay of unacked `CLEAR_COMMIT` envelopes (including across coordinator + peer crash-restart on
  new ephemeral ports) converging all participants to byte-identical 33-byte Scorex AVL+ digests.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
import urllib.parse
from collections import deque
from pathlib import Path
from typing import Any

import pytest

from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.ledger import (
    ALL_KNOWN_OPS,
    AssetPolicyLimit,
    ERG_ASSET_ID,
    NoteState,
    OwnerMandate,
)
from valun_core.node import ValunNode
from valun_core.p2p import (
    DirectPeerTransport,
    EnvelopeVerb,
    P2PError,
    P2PRejectedError,
    PeerCard,
    SignedEnvelope,
    ZERO_HASH32,
)
from valun_core.schnorr import KeyPair


# ---------------------------------------------------------------------------
# Deterministic Kernel-Level TCP Fault-Injection Proxy (127.0.0.1 only)
# ---------------------------------------------------------------------------


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _read_http_message(sock: socket.socket) -> tuple[bytes, bytes, bytes]:
    """Read a complete HTTP/1.x message (`head_bytes, headers_block, body_bytes`) from `sock`."""
    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        chunk = sock.recv(4096)
        if not chunk:
            return bytes(raw), b"", b""
        raw.extend(chunk)
        if len(raw) > 512 * 1024:
            break
    sep = raw.find(b"\r\n\r\n")
    if sep == -1:
        return bytes(raw), b"", b""
    head = bytes(raw[: sep + 4])
    rest = bytearray(raw[sep + 4 :])
    content_length = 0
    for line in head.decode("latin-1", errors="replace").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "content-length":
                try:
                    content_length = int(v.strip())
                except ValueError:
                    content_length = 0
                break
    if content_length > len(rest):
        rest.extend(_recv_exact(sock, content_length - len(rest)))
    body = bytes(rest[:content_length]) if content_length > 0 else bytes(rest)
    return head, head, body


def _send_tcp_rst(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class DeterministicTcpFaultProxy:
    """Loopback TCP reverse proxy injecting deterministic, scripted transport faults.

    Supported scripted actions (via `queue_actions(...)` or `queue_verb_actions(verb, ...)`):
      - `"PASS"`: forward cleanly in both directions.
      - `"UPSTREAM_RST"`: read client request, DO NOT forward to target, send kernel TCP RST.
      - `"UPSTREAM_RST_AND_PARTITION"`: same as `UPSTREAM_RST`, plus engage `drop_all=True`.
      - `"DOWNSTREAM_RST"`: forward full request to target, wait for target's FULL HTTP response
        (ensuring target committed state), then discard response and send kernel TCP RST to client.
      - `"DOWNSTREAM_TRUNCATE"`: forward full request to target, send response headers + 16 body
        bytes to client, then send kernel TCP RST (truncated Content-Length body).
      - `"HTTP_503"`: do not forward to target; return HTTP 503 Service Unavailable.
    """

    def __init__(self, target_url: str) -> None:
        parsed = urllib.parse.urlsplit(target_url)
        assert parsed.hostname and parsed.port
        self.target_host = parsed.hostname
        self.target_port = int(parsed.port)
        self._lock = threading.Lock()
        self._actions: deque[str] = deque()
        self._verb_actions: dict[str, deque[str]] = {}
        self._drop_all = False
        self._recorded_envelopes: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(64)
        self._srv.settimeout(0.1)
        self.port = int(self._srv.getsockname()[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name=f"fault-proxy-{self.port}", daemon=True
        )
        self._accept_thread.start()

    def queue_actions(self, *actions: str) -> None:
        with self._lock:
            self._actions.extend(actions)

    def queue_verb_actions(self, verb: str, *actions: str) -> None:
        with self._lock:
            q = self._verb_actions.setdefault(verb, deque())
            q.extend(actions)

    def set_drop_all(self, drop: bool) -> None:
        with self._lock:
            self._drop_all = bool(drop)

    def recorded_envelopes(self, verb: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if verb is None:
                return list(self._recorded_envelopes)
            return [r for r in self._recorded_envelopes if r["verb"] == verb]

    def clear_recorded(self) -> None:
        with self._lock:
            self._recorded_envelopes.clear()

    def _pick_action(self, verb: str | None) -> str:
        with self._lock:
            if self._drop_all:
                return "UPSTREAM_RST"
            if verb is not None:
                vq = self._verb_actions.get(verb)
                if vq:
                    act = vq.popleft()
                    if act == "UPSTREAM_RST_AND_PARTITION":
                        self._drop_all = True
                        return "UPSTREAM_RST"
                    return act
            if self._actions:
                act = self._actions.popleft()
                if act == "UPSTREAM_RST_AND_PARTITION":
                    self._drop_all = True
                    return "UPSTREAM_RST"
                return act
            return "PASS"

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client_sock, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client_sock,), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle_client(self, client_sock: socket.socket) -> None:
        client_sock.settimeout(5.0)
        try:
            head, _, body = _read_http_message(client_sock)
            if not head:
                client_sock.close()
                return
            req_line = head.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            parts = req_line.split(" ")
            method = parts[0] if len(parts) >= 1 else ""
            path = urllib.parse.urlsplit(parts[1]).path if len(parts) >= 2 else ""

            verb: str | None = None
            if method == "POST" and path == "/valun/p2p/envelope":
                seq_val: int | None = None
                env_id_hex: str | None = None
                try:
                    env = SignedEnvelope.from_cbor(body)
                    verb = env.verb.value
                    seq_val = env.seq
                    env_id_hex = env.envelope_id.hex()
                except Exception:
                    verb = "UNKNOWN"
                action = self._pick_action(verb)
                with self._lock:
                    self._recorded_envelopes.append(
                        {
                            "verb": verb,
                            "seq": seq_val,
                            "envelope_id": env_id_hex,
                            "raw_cbor": body,
                            "action": action,
                        }
                    )
            else:
                with self._lock:
                    action = "UPSTREAM_RST" if self._drop_all else "PASS"

            if action == "UPSTREAM_RST":
                _send_tcp_rst(client_sock)
                return

            if action == "HTTP_503":
                payload = b'{"ok":false,"error":"E_SERVER_BUSY"}'
                resp_raw = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(payload)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + payload
                )
                client_sock.sendall(resp_raw)
                client_sock.close()
                return

            # Forward complete request to real target ValunNode and wait for complete response
            with socket.create_connection((self.target_host, self.target_port), timeout=5.0) as up:
                up.settimeout(5.0)
                up.sendall(head + body)
                resp_head, _, resp_body = _read_http_message(up)

            if action == "DOWNSTREAM_RST":
                _send_tcp_rst(client_sock)
                return

            if action == "DOWNSTREAM_TRUNCATE":
                partial = resp_body[: min(16, max(1, len(resp_body) - 1))]
                client_sock.sendall(resp_head + partial)
                _send_tcp_rst(client_sock)
                return

            client_sock.sendall(resp_head + resp_body)
            client_sock.close()
        except OSError:
            _send_tcp_rst(client_sock)

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        if self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Node & Fixture Helpers
# ---------------------------------------------------------------------------


def _offline_mainnet() -> ErgoMainnetClient:
    return ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")


def _make_mandate(owner_kp: KeyPair, bank_kp: KeyPair, *, seq: int = 1) -> OwnerMandate:
    return OwnerMandate(
        mandate_seq=seq,
        owner_pubkey=owner_kp.pubkey,
        bank_pubkey=bank_kp.pubkey,
        asset_limits=(
            AssetPolicyLimit(
                asset_id=ERG_ASSET_ID,
                max_single_atoms=1_000_000,
                max_outstanding_atoms=5_000_000,
                max_rolling_24h_atoms=10_000_000,
                reserve_floor_atoms=0,
                max_fee_atoms=10_000,
            ),
        ),
        unsecured_incoming_max=0,
        allowed_ops=tuple(sorted(ALL_KNOWN_OPS)),
        frozen=False,
        house_endorse_authorized=False,
        effective_at=1_765_500_000,
    ).sign(owner_kp)


def _spawn_node(
    cleanup: list[Any],
    tmp_path: Path,
    name: str,
    *,
    reserve: int = 50_000,
    outbound_max_retries: int = 4,
    outbound_retry_base_delay_sec: float = 0.01,
    outbox_drain_interval_sec: float = 0.05,
    auto_drain_outbox: bool = True,
) -> tuple[ValunNode, KeyPair, KeyPair]:
    owner_kp = KeyPair.from_seed(f"p2p-rec-owner-{name}".encode())
    bank_kp = KeyPair.from_seed(f"p2p-rec-bank-{name}".encode())
    node = ValunNode(
        peer_id=name,
        db_path=tmp_path / f"{name}.sqlite3",
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=bank_kp,
        host="127.0.0.1",
        port=0,
        mainnet_client=_offline_mainnet(),
        outbound_max_retries=outbound_max_retries,
        outbound_retry_base_delay_sec=outbound_retry_base_delay_sec,
        outbox_drain_interval_sec=outbox_drain_interval_sec,
        auto_drain_outbox=auto_drain_outbox,
    )
    cleanup.append(node)
    node.install_mandate(_make_mandate(owner_kp, bank_kp))
    if reserve > 0:
        node.fund_reserve(ERG_ASSET_ID, reserve, ref_id=f"seed-{name}")
    return node, owner_kp, bank_kp


def _register_via_proxy(
    caller: ValunNode,
    target: ValunNode,
    target_bank_kp: KeyPair,
    proxy: DeterministicTcpFaultProxy,
) -> PeerCard:
    orig = target.get_peer_card()
    proxied_card = PeerCard(
        peer_id=orig.peer_id,
        bank_pubkey33=orig.bank_pubkey33,
        endpoint_url=proxy.url,
        capabilities=orig.capabilities,
        created_at=orig.created_at,
        pq_hybrid_pubkey=orig.pq_hybrid_pubkey,
    ).sign(target_bank_kp)
    return caller.register_peer(proxied_card)


@pytest.fixture
def harness_cleanup():
    resources: list[Any] = []
    yield resources
    for res in reversed(resources):
        try:
            res.stop()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# BUG-P2P-1: Outbox Durability, Exact-Envelope Retry & Zero Seq-Gap Guarantee
# ---------------------------------------------------------------------------


def test_bug_p2p_1_upstream_tcp_rst_retries_exact_persisted_envelope_never_allocates_seq2(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """Two consecutive kernel upstream TCP RSTs during `issue_and_send_bill` MUST retry the
    exact bit-for-bit persisted `SignedEnvelope` (`seq=1`) from `p2p_outbound_log` and NEVER
    allocate `seq=2`, succeeding cleanly with zero equivocations and intact WAL accounting.
    """
    node_a, _, _ = _spawn_node(harness_cleanup, tmp_path, "p1a-node-a")
    node_b, _, bank_b = _spawn_node(harness_cleanup, tmp_path, "p1a-node-b")

    proxy_ab = DeterministicTcpFaultProxy(node_b.endpoint_url)
    harness_cleanup.append(proxy_ab)
    _register_via_proxy(node_a, node_b, bank_b, proxy_ab)
    node_b.register_peer(node_a.get_peer_card())

    proxy_ab.queue_actions("UPSTREAM_RST", "UPSTREAM_RST", "PASS")

    res1 = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 120, 2_000_000_000_000, blake2b256(b"p1a-del-1")
    )
    assert res1["accepted"] is True
    assert res1["bid_bps"] == 10_000
    assert res1["offer_envelope"].seq == 1

    wire_offers = proxy_ab.recorded_envelopes("OFFER")
    assert len(wire_offers) == 3
    assert [w["action"] for w in wire_offers] == ["UPSTREAM_RST", "UPSTREAM_RST", "PASS"]
    # Every retry transmitted the EXACT bit-for-bit persisted CBOR from p2p_outbound_log!
    out_rec = node_a.p2p_store.get_outbound_record(node_b.bank_pubkey33, 1)
    assert out_rec is not None
    assert out_rec["delivery_state"] == "ACKED"
    for w in wire_offers:
        assert w["seq"] == 1
        assert w["raw_cbor"] == out_rec["raw_cbor"]
        assert w["envelope_id"] == out_rec["envelope_id"]

    # seq=2 was NEVER allocated during transient retries
    assert node_a.p2p_store.outbound_count(node_b.bank_pubkey33) == 1
    assert node_b.p2p_store.inbound_count(node_a.bank_pubkey33) == 1
    assert node_a.pending_outbound_envelopes() == []

    # Subsequent bill cleanly allocates seq=2 on the unwedged channel
    res2 = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 200, 2_000_000_000_000, blake2b256(b"p1a-del-2")
    )
    assert res2["accepted"] is True
    assert res2["offer_envelope"].seq == 2
    assert node_a.p2p_store.outbound_count(node_b.bank_pubkey33) == 2
    assert node_b.p2p_store.inbound_count(node_a.bank_pubkey33) == 2
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -320
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 320
    for n in (node_a, node_b):
        assert n.ledger.verify_integrity()["ok"] is True
        assert n.p2p_store.list_quarantined_peers() == []


def test_bug_p2p_1_exhausted_retries_never_allocates_seq2_until_seq1_drained(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """Reproduces Probe 1A's exact two-call wedge: Call 1 fails after exhausting retries under
    upstream TCP RSTs. `seq=2` MUST NEVER be allocated while `seq=1` is PENDING; once the link
    heals, Call 2 drains exact persisted `seq=1` first and then cleanly allocates `seq=2`.
    """
    node_a, _, _ = _spawn_node(
        harness_cleanup, tmp_path, "p1b-node-a", outbound_max_retries=1, auto_drain_outbox=False
    )
    node_b, _, bank_b = _spawn_node(harness_cleanup, tmp_path, "p1b-node-b", auto_drain_outbox=False)

    proxy_ab = DeterministicTcpFaultProxy(node_b.endpoint_url)
    harness_cleanup.append(proxy_ab)
    _register_via_proxy(node_a, node_b, bank_b, proxy_ab)
    node_b.register_peer(node_a.get_peer_card())

    # Partition A -> B completely
    proxy_ab.set_drop_all(True)

    with pytest.raises(P2PError) as exc1:
        node_a.issue_and_send_bill(
            node_b.bank_pubkey33, ERG_ASSET_ID, 120, 2_000_000_000_000, blake2b256(b"p1b-del-1")
        )
    assert exc1.value.error_code == "E_TRANSPORT"

    # seq=1 is durably persisted as PENDING; seq=2 was NOT allocated; B saw 0 envelopes
    assert node_a.p2p_store.outbound_count(node_b.bank_pubkey33) == 1
    rec1 = node_a.p2p_store.get_outbound_record(node_b.bank_pubkey33, 1)
    assert rec1 is not None and rec1["delivery_state"] == "PENDING"
    assert node_b.p2p_store.inbound_count(node_a.bank_pubkey33) == 0
    assert len(node_a.list_notes()) == 1 and node_a.list_notes()[0].state == NoteState.OFFERED

    # DB-level transaction guard refuses seq=2 while seq=1 is PENDING
    with pytest.raises(P2PError) as db_guard_exc:
        node_a.p2p_store.create_next_outbound(
            recipient_pubkey33=node_b.bank_pubkey33,
            verb=EnvelopeVerb.HELLO,
            payload={"action": "PEER_HELLO"},
            sign_fn=node_a._transport_sign,
            delivery_state="PENDING",
            require_no_pending=True,
        )
    assert db_guard_exc.value.error_code == "E_OUTBOX_PENDING"
    assert node_a.p2p_store.outbound_count(node_b.bank_pubkey33) == 1

    # Even if Call 2 runs while link is STILL broken, it retries seq=1 and does NOT allocate seq=2 or orphan note #2
    with pytest.raises(P2PError) as exc2:
        node_a.issue_and_send_bill(
            node_b.bank_pubkey33, ERG_ASSET_ID, 200, 2_000_000_000_000, blake2b256(b"p1b-del-2")
        )
    assert exc2.value.error_code == "E_TRANSPORT"
    assert node_a.p2p_store.outbound_count(node_b.bank_pubkey33) == 1
    assert len(node_a.list_notes()) == 1

    # Heal link -> Call 2 drains exact persisted seq=1 (120) FIRST, then sends seq=2 (200)
    proxy_ab.set_drop_all(False)
    res2 = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 200, 2_000_000_000_000, blake2b256(b"p1b-del-2")
    )
    assert res2["accepted"] is True
    assert res2["offer_envelope"].seq == 2
    assert res2["offer_envelope"].prev_hash32 == bytes.fromhex(rec1["envelope_id"])

    # Verify EVERY seq=1 wire transmission used bit-for-bit identical raw_cbor
    seq1_wires = [w for w in proxy_ab.recorded_envelopes("OFFER") if w["seq"] == 1]
    assert len(seq1_wires) >= 5  # 2 from Call 1 + 2 from failed Call 2 + 1 healed drain
    assert all(w["raw_cbor"] == rec1["raw_cbor"] for w in seq1_wires)

    # Both notes LIVE on both nodes, balanced double-entry journals, zero pending
    assert node_a.pending_outbound_envelopes() == []
    assert len(node_a.list_notes(state=NoteState.LIVE)) == 2
    assert len(node_b.list_notes(state=NoteState.LIVE)) == 2
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -320
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 320
    for n in (node_a, node_b):
        assert n.ledger.verify_integrity()["ok"] is True
        assert n.p2p_store.list_quarantined_peers() == []


def test_bug_p2p_1_transient_http_503_and_truncated_body_retry_exact_envelope(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """HTTP 503 Service Unavailable and mid-body TCP truncation MUST both trigger exact-envelope
    retries from `p2p_outbound_log` with zero duplicate notes on the peer.
    """
    node_a, _, _ = _spawn_node(harness_cleanup, tmp_path, "p1c-node-a")
    node_b, _, bank_b = _spawn_node(harness_cleanup, tmp_path, "p1c-node-b")

    proxy_ab = DeterministicTcpFaultProxy(node_b.endpoint_url)
    harness_cleanup.append(proxy_ab)
    _register_via_proxy(node_a, node_b, bank_b, proxy_ab)
    node_b.register_peer(node_a.get_peer_card())

    proxy_ab.queue_actions("HTTP_503", "DOWNSTREAM_TRUNCATE", "PASS")

    res = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 350, 2_000_000_000_000, blake2b256(b"p1c-del-1")
    )
    assert res["accepted"] is True
    assert res["offer_envelope"].seq == 1

    wires = proxy_ab.recorded_envelopes("OFFER")
    assert [w["action"] for w in wires] == ["HTTP_503", "DOWNSTREAM_TRUNCATE", "PASS"]
    assert len({w["raw_cbor"] for w in wires}) == 1
    assert len(node_a.list_notes(state=NoteState.LIVE)) == 1
    assert len(node_b.list_notes(state=NoteState.LIVE)) == 1
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -350
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 350


def test_bug_p2p_1_terminal_4xx_rejection_not_retried(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """Terminal 4xx rejections (e.g. HTTP 403 E_PEER_QUARANTINED) MUST NOT be retried."""
    node_a, _, bank_a = _spawn_node(harness_cleanup, tmp_path, "p1d-node-a", outbound_max_retries=4)
    node_b, _, bank_b = _spawn_node(harness_cleanup, tmp_path, "p1d-node-b")

    proxy_ab = DeterministicTcpFaultProxy(node_b.endpoint_url)
    harness_cleanup.append(proxy_ab)
    _register_via_proxy(node_a, node_b, bank_b, proxy_ab)
    node_b.register_peer(node_a.get_peer_card())

    # Quarantine node_a on node_b via a real equivocation proof at seq=1
    env1 = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=bank_a.pubkey,
        recipient_pubkey33=bank_b.pubkey,
        seq=1,
        prev_hash32=ZERO_HASH32,
        payload={"action": "PEER_HELLO", "n": 1},
        sign_fn=bank_a.sign,
    )
    env1_conflict = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=bank_a.pubkey,
        recipient_pubkey33=bank_b.pubkey,
        seq=1,
        prev_hash32=ZERO_HASH32,
        payload={"action": "PEER_HELLO", "n": 2},
        sign_fn=bank_a.sign,
    )
    DirectPeerTransport.send_envelope(node_b.endpoint_url, env1)
    with pytest.raises(P2PRejectedError) as eq_exc:
        DirectPeerTransport.send_envelope(node_b.endpoint_url, env1_conflict)
    assert eq_exc.value.status_code == 409
    assert node_b.p2p_store.is_quarantined(bank_a.pubkey) is True

    proxy_ab.clear_recorded()
    with pytest.raises(P2PRejectedError) as q_exc:
        node_a.exchange_hello(node_b.bank_pubkey33)
    assert q_exc.value.status_code == 403
    assert q_exc.value.error_code == "E_PEER_QUARANTINED"
    # Strictly 1 wire attempt — zero retries on terminal 403!
    assert len(proxy_ab.recorded_envelopes("HELLO")) == 1


# ---------------------------------------------------------------------------
# BUG-P2P-2: Reverse Channel Recovery After Downstream TCP RST Drops Inline ACCEPT
# ---------------------------------------------------------------------------


def test_bug_p2p_2_downstream_rst_drops_inline_accept_auto_recovers_in_call(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """Downstream kernel TCP RST drops peer's HTTP 200 ACK carrying inline `ACCEPT` (`B->A, seq=1`)
    after peer already committed the bill. Retry of exact `A->B, seq=1` fetches peer's cached ACK
    (zero duplicate side effects on B), ingests `B->A, seq=1`, and keeps Call 2 completely in sync.
    """
    node_a, _, _ = _spawn_node(harness_cleanup, tmp_path, "p2a-node-a")
    node_b, _, bank_b = _spawn_node(harness_cleanup, tmp_path, "p2a-node-b")

    proxy_ab = DeterministicTcpFaultProxy(node_b.endpoint_url)
    harness_cleanup.append(proxy_ab)
    _register_via_proxy(node_a, node_b, bank_b, proxy_ab)
    node_b.register_peer(node_a.get_peer_card())

    # Attempt 1: B fully accepts OFFER and emits inline ACCEPT (B->A, seq=1), then proxy RSTs downstream!
    proxy_ab.queue_actions("DOWNSTREAM_RST", "PASS")

    res1 = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 400, 2_000_000_000_000, blake2b256(b"p2a-del-1")
    )
    assert res1["accepted"] is True
    assert res1["offer_envelope"].seq == 1
    assert res1["response_envelope"].verb == EnvelopeVerb.ACCEPT
    assert res1["response_envelope"].seq == 1

    # Exactly 2 wire POSTs of identical seq=1 OFFER -> zero duplicate notes on B!
    wires = proxy_ab.recorded_envelopes("OFFER")
    assert [w["action"] for w in wires] == ["DOWNSTREAM_RST", "PASS"]
    assert wires[0]["raw_cbor"] == wires[1]["raw_cbor"]
    assert len(node_b.list_notes(state=NoteState.LIVE)) == 1
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 400
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -400
    assert node_a.p2p_store.inbound_count(node_b.bank_pubkey33) == 1

    # Call 2 MUST NOT suffer Probe 1B's reverse-channel status-400 desync!
    res2 = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 150, 2_000_000_000_000, blake2b256(b"p2a-del-2")
    )
    assert res2["accepted"] is True
    assert res2["offer_envelope"].seq == 2
    assert res2["response_envelope"].seq == 2
    assert node_a.p2p_store.inbound_count(node_b.bank_pubkey33) == 2
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -550
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 550
    for n in (node_a, node_b):
        assert n.ledger.verify_integrity()["ok"] is True


def test_bug_p2p_2_downstream_rst_exhausts_call1_then_call2_recovers_reverse_channel(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """Reproduces Probe 1B's exact two-call failure (`outbound_max_retries=0`): Call 1 drops
    downstream inline ACCEPT and raises `E_TRANSPORT`. Call 2 MUST drain `A->B, seq=1`, recover
    and ingest `B->A, seq=1` (`ACCEPT`), and then execute Call 2 (`A->B, seq=2`, `B->A, seq=2`).
    """
    node_a, _, _ = _spawn_node(
        harness_cleanup, tmp_path, "p2b-node-a", outbound_max_retries=0, auto_drain_outbox=False
    )
    node_b, _, bank_b = _spawn_node(harness_cleanup, tmp_path, "p2b-node-b", auto_drain_outbox=False)

    proxy_ab = DeterministicTcpFaultProxy(node_b.endpoint_url)
    harness_cleanup.append(proxy_ab)
    _register_via_proxy(node_a, node_b, bank_b, proxy_ab)
    node_b.register_peer(node_a.get_peer_card())

    proxy_ab.queue_actions("DOWNSTREAM_RST", "PASS", "PASS")

    with pytest.raises(P2PError) as exc1:
        node_a.issue_and_send_bill(
            node_b.bank_pubkey33, ERG_ASSET_ID, 250, 2_000_000_000_000, blake2b256(b"p2b-del-1")
        )
    assert exc1.value.error_code == "E_TRANSPORT"

    # Confirm exact Probe 1B intermediate state: B committed note #1 & allocated B->A seq=1,
    # while A never received inline ACCEPT (inbound_count(B) == 0, note #1 still OFFERED)!
    assert len(node_b.list_notes(state=NoteState.LIVE)) == 1
    assert node_b.p2p_store.outbound_count(node_a.bank_pubkey33) == 1
    assert node_a.p2p_store.inbound_count(node_b.bank_pubkey33) == 0
    assert node_a.list_notes()[0].state == NoteState.OFFERED

    # Call 2 on healthy link MUST recover B->A seq=1 first, then cleanly settle bill #2!
    res2 = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 300, 2_000_000_000_000, blake2b256(b"p2b-del-2")
    )
    assert res2["accepted"] is True
    assert res2["offer_envelope"].seq == 2
    assert res2["response_envelope"].seq == 2

    assert len(node_a.list_notes(state=NoteState.LIVE)) == 2
    assert len(node_b.list_notes(state=NoteState.LIVE)) == 2
    assert node_a.p2p_store.inbound_count(node_b.bank_pubkey33) == 2
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -550
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 550
    for n in (node_a, node_b):
        assert n.ledger.verify_integrity()["ok"] is True


def test_bug_p2p_2_crash_between_ack_and_inline_ingest_recovers_from_wal(
    tmp_path: Path, harness_cleanup: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """If a fault/crash strikes AFTER `send_envelope` receives `ack` (with `ACKED_RESPONSE_PENDING`
    persisted in WAL) and BEFORE `_ingest_inline_response_cbor` completes, restarting from disk
    recovers the inline ACCEPT durably from WAL without desyncing the reverse channel.
    """
    node_a, owner_a, bank_a = _spawn_node(
        harness_cleanup, tmp_path, "p2c-node-a", outbound_max_retries=0, auto_drain_outbox=False
    )
    node_b, _, _ = _spawn_node(harness_cleanup, tmp_path, "p2c-node-b", auto_drain_outbox=False)
    node_a.register_peer(node_b.get_peer_card())
    node_b.register_peer(node_a.get_peer_card())

    def _crash_before_ingest(resp_cbor: bytes, *, timeout_sec: float = 15.0) -> tuple[int, bytes]:
        raise ConnectionResetError("simulated crash before _ingest_inline_response_cbor")

    monkeypatch.setattr(node_a, "_ingest_inline_response_cbor", _crash_before_ingest)

    with pytest.raises(P2PError) as exc:
        node_a.issue_and_send_bill(
            node_b.bank_pubkey33, ERG_ASSET_ID, 500, 2_000_000_000_000, blake2b256(b"p2c-del-1")
        )
    assert exc.value.error_code == "E_TRANSPORT"

    rec1 = node_a.p2p_store.get_outbound_record(node_b.bank_pubkey33, 1)
    assert rec1 is not None
    assert rec1["delivery_state"] == "ACKED_RESPONSE_PENDING"
    assert rec1["ack_cbor"] is not None
    assert node_a.p2p_store.inbound_count(node_b.bank_pubkey33) == 0
    assert node_a.list_notes()[0].state == NoteState.OFFERED

    # Crash & restart node_a strictly from SQLite WAL on disk
    db_a = node_a.db_path
    node_a.stop()
    harness_cleanup.remove(node_a)

    node_a2 = ValunNode.restart_from_disk(
        db_a,
        owner_pubkey=owner_a.pubkey,
        bank_keypair=bank_a,
        mainnet_client=_offline_mainnet(),
        auto_drain_outbox=False,
    )
    harness_cleanup.append(node_a2)
    node_b.register_peer(node_a2.get_peer_card())

    # Call 2 drains ACKED_RESPONSE_PENDING from WAL (ingesting B->A seq=1) before sending seq=2!
    res2 = node_a2.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 250, 2_000_000_000_000, blake2b256(b"p2c-del-2")
    )
    assert res2["accepted"] is True
    assert res2["offer_envelope"].seq == 2
    assert res2["response_envelope"].seq == 2

    assert len(node_a2.list_notes(state=NoteState.LIVE)) == 2
    assert node_a2.p2p_store.inbound_count(node_b.bank_pubkey33) == 2
    assert node_a2.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -750
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 750
    assert node_a2.ledger.verify_integrity()["ok"] is True
    assert node_b.ledger.verify_integrity()["ok"] is True


def test_bug_p2p_2_reverse_gap_recovers_via_outbound_resync_and_peer_gap_push(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """Verify BOTH reverse-channel gap recovery paths even outside A's own outbox retry:
    1) Pull recovery (`OUTBOUND_RESYNC`): A misses B->A seq=1 while A->B seq=1 is not pending;
       Call 2 receives B->A seq=2 inline -> `_ingest_inline_response_cbor` pulls B->A seq=1 and
       ingests both in monotonic order.
    2) Push recovery (`E_SEQUENCE_VIOLATION` gap replay): A drops B->A seq=1 (`ACCEPT`), then
       B initiates `exchange_hello(A)` at B->A seq=2 -> B replays persisted inline B->A seq=1
       before retrying seq=2, and A's later drain of A->B seq=1 is 100% idempotent.
    """
    # --- Sub-case 1: Pull recovery via OUTBOUND_RESYNC ---
    node_a, _, _ = _spawn_node(harness_cleanup, tmp_path, "p2d-pull-a", auto_drain_outbox=False)
    node_b, _, _ = _spawn_node(harness_cleanup, tmp_path, "p2d-pull-b", auto_drain_outbox=False)
    node_a.register_peer(node_b.get_peer_card())
    node_b.register_peer(node_a.get_peer_card())

    # Manually send QUOTE_REQ (A->B, seq=1) with delivery_state="DIRECT" and discard B's inline QUOTE_RESP (B->A, seq=1)
    q_env = node_a.p2p_store.create_next_outbound(
        recipient_pubkey33=node_b.bank_pubkey33,
        verb=EnvelopeVerb.QUOTE_REQ,
        payload={
            "quote_type": "DISCOUNT",
            "note_id": blake2b256(b"p2d-q1").hex(),
            "issuer_pubkey33": node_a.bank_pubkey33,
            "asset_id": bytes.fromhex(ERG_ASSET_ID),
            "face_atoms": 1_000,
            "reserve_amount": 1_000,
            "guarantee_amount": 0,
            "blocks_to_clear": 720,
        },
        sign_fn=node_a._transport_sign,
        delivery_state="DIRECT",
    )
    dropped_ack = DirectPeerTransport.send_envelope(node_b.endpoint_url, q_env)
    assert "response_envelope_cbor" in dropped_ack.payload
    # A has NO pending outbound row, yet B->A seq=1 was never ingested on A!
    assert node_a.pending_outbound_envelopes() == []
    assert node_a.p2p_store.inbound_count(node_b.bank_pubkey33) == 0
    assert node_b.p2p_store.outbound_count(node_a.bank_pubkey33) == 1

    # Now A issues a bill (A->B, seq=2) -> B replies with inline ACCEPT at B->A seq=2 -> A pulls B->A seq=1 via OUTBOUND_RESYNC!
    bill_res = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 220, 2_000_000_000_000, blake2b256(b"p2d-del-1")
    )
    assert bill_res["accepted"] is True
    assert bill_res["response_envelope"].seq == 2
    assert node_a.p2p_store.inbound_count(node_b.bank_pubkey33) == 2
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -220
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 220

    # --- Sub-case 2: Push recovery when Peer B initiates outbound RPC at B->A seq=2 ---
    node_c, _, _ = _spawn_node(
        harness_cleanup, tmp_path, "p2d-push-c", outbound_max_retries=0, auto_drain_outbox=False
    )
    node_d, _, bank_d = _spawn_node(harness_cleanup, tmp_path, "p2d-push-d", auto_drain_outbox=False)
    proxy_cd = DeterministicTcpFaultProxy(node_d.endpoint_url)
    harness_cleanup.append(proxy_cd)
    _register_via_proxy(node_c, node_d, bank_d, proxy_cd)
    node_d.register_peer(node_c.get_peer_card())

    proxy_cd.queue_actions("DOWNSTREAM_RST", "PASS")
    with pytest.raises(P2PError):
        node_c.issue_and_send_bill(
            node_d.bank_pubkey33, ERG_ASSET_ID, 180, 2_000_000_000_000, blake2b256(b"p2d-del-2")
        )
    # D created inline ACCEPT (D->C, seq=1), C never got it
    assert node_d.p2p_store.outbound_count(node_c.bank_pubkey33) == 1
    assert node_c.p2p_store.inbound_count(node_d.bank_pubkey33) == 0
    assert node_c.list_notes()[0].state == NoteState.OFFERED

    # Before C retries, D initiates exchange_hello(C) -> allocates D->C seq=2 -> C replies expected_seq=1
    # -> D replays persisted inline ACCEPT (D->C seq=1) -> then retries D->C seq=2 -> succeeds!
    card_c = node_d.exchange_hello(node_c.bank_pubkey33)
    assert card_c.bank_pubkey33 == node_c.bank_pubkey33
    assert node_c.p2p_store.inbound_count(node_d.bank_pubkey33) == 2
    assert node_c.list_notes()[0].state == NoteState.LIVE
    assert node_c.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -180

    # When C later drains its pending OFFER (C->D seq=1), re-ingesting duplicate D->C seq=1 is 100% idempotent!
    entries_before = node_c.ledger.verify_integrity()["journal_entries"]
    drain_res = node_c.drain_pending_outbound(node_d.bank_pubkey33)
    assert drain_res["pending_count"] == 0
    assert node_c.ledger.verify_integrity()["journal_entries"] == entries_before
    assert node_c.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -180
    assert node_d.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 180
    for n in (node_a, node_b, node_c, node_d):
        assert n.ledger.verify_integrity()["ok"] is True


# ---------------------------------------------------------------------------
# BUG-P2P-3: Automatic & Idempotent Drain / Replay of Unacked CLEAR_COMMIT Envelopes
# ---------------------------------------------------------------------------


def test_bug_p2p_3_partial_clear_commit_drop_automatic_background_drain_converges_avl(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """Reproduces Probe 1C: partial TCP drop on `CLEAR_COMMIT` to `node-2` leaves `node-2` in
    `COMMIT_PENDING` while `node-0` and `node-1` commit immediately. Once the network partition
    heals, `node-0`'s automatic background outbox drainer replays the EXACT persisted
    `CLEAR_COMMIT` envelope and all 3 nodes converge to the identical 33-byte Scorex AVL+ digest.
    """
    node_0, _, _ = _spawn_node(
        harness_cleanup,
        tmp_path,
        "p3a-node-0",
        outbound_max_retries=1,
        outbound_retry_base_delay_sec=0.01,
        outbox_drain_interval_sec=0.04,
        auto_drain_outbox=True,
    )
    node_1, _, _ = _spawn_node(harness_cleanup, tmp_path, "p3a-node-1")
    node_2, _, bank_2 = _spawn_node(harness_cleanup, tmp_path, "p3a-node-2")

    proxy_02 = DeterministicTcpFaultProxy(node_2.endpoint_url)
    harness_cleanup.append(proxy_02)

    # Wire full 3-node mesh; node_0 -> node_2 goes through fault proxy
    node_0.register_peer(node_1.get_peer_card())
    _register_via_proxy(node_0, node_2, bank_2, proxy_02)
    node_1.register_peer(node_0.get_peer_card())
    node_1.register_peer(node_2.get_peer_card())
    node_2.register_peer(node_0.get_peer_card())
    node_2.register_peer(node_1.get_peer_card())

    # Establish clearing cycle: 0->1 (120), 1->2 (80), 2->0 (100)
    maturity_ms = 2_000_000_000_000
    assert node_0.issue_and_send_bill(node_1.bank_pubkey33, ERG_ASSET_ID, 120, maturity_ms, blake2b256(b"p3a-01"))["accepted"]
    assert node_1.issue_and_send_bill(node_2.bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"p3a-12"))["accepted"]
    assert node_2.issue_and_send_bill(node_0.bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"p3a-20"))["accepted"]

    # Partition node_0 -> node_2 right as CLEAR_COMMIT is sent (allowing DISCOVER & CLEAR_PROPOSE through!)
    proxy_02.clear_recorded()
    proxy_02.queue_verb_actions("CLEAR_COMMIT", "UPSTREAM_RST_AND_PARTITION")

    clear_res = node_0.run_multilateral_clearing(
        [node_1.bank_pubkey33, node_2.bank_pubkey33], ERG_ASSET_ID
    )
    assert clear_res["committed"] is True
    assert clear_res["total_cancelled"] == 240
    # node_0 and node_1 committed immediately; node_2 is pending delivery
    assert node_0.avl_digest33 == node_1.avl_digest33
    assert node_2.avl_digest33 != node_0.avl_digest33
    assert clear_res["pending_commit_peers"] == [node_2.bank_pubkey33.hex()]
    assert len(node_2.list_notes(state=NoteState.COMMIT_PENDING)) == 2

    pending_cc = node_0.pending_clear_commits(node_2.bank_pubkey33)
    assert len(pending_cc) == 1
    assert pending_cc[0]["proposal_id"] == clear_res["proposal_id"]
    cc_seq = pending_cc[0]["outbound_seq"]
    assert cc_seq is not None
    persisted_cc = node_0.p2p_store.get_outbound_record(node_2.bank_pubkey33, cc_seq)
    assert persisted_cc is not None and persisted_cc["delivery_state"] == "PENDING"

    # Heal network partition WITHOUT any manual call — automatic background drainer MUST converge node_2!
    proxy_02.set_drop_all(False)

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if node_2.avl_digest33 == node_0.avl_digest33 and not node_0.pending_clear_commits():
            break
        time.sleep(0.02)

    assert node_0.avl_digest33 == node_1.avl_digest33 == node_2.avl_digest33
    assert node_0.pending_clear_commits() == []
    assert node_0.pending_outbound_envelopes() == []

    # Every CLEAR_COMMIT attempt on the wire carried bit-for-bit identical persisted CBOR
    cc_wires = proxy_02.recorded_envelopes("CLEAR_COMMIT")
    assert len(cc_wires) >= 3
    assert cc_wires[-1]["action"] == "PASS"
    assert all(w["raw_cbor"] == persisted_cc["raw_cbor"] for w in cc_wires)
    assert all(w["seq"] == cc_seq for w in cc_wires)

    # Explicit idempotent re-drain does zero work and zero duplicate postings
    entries_2_before = node_2.ledger.verify_integrity()["journal_entries"]
    idem = node_0.drain_pending_clear_commits()
    assert idem["delivered"] == []
    assert idem["pending_count"] == 0
    assert node_2.ledger.verify_integrity()["journal_entries"] == entries_2_before

    # Verify exact post-clearing balances (40 / 0 / 20 residuals) and WAL integrity on all 3 nodes
    assert node_0.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -40
    assert node_0.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 20
    assert node_1.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 40
    assert node_1.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == 0
    assert node_2.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 0
    assert node_2.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -20
    for n in (node_0, node_1, node_2):
        assert n.ledger.verify_integrity()["ok"] is True
        assert n.p2p_store.list_quarantined_peers() == []


def test_bug_p2p_3_explicit_idempotent_drain_and_crash_restart_recovery(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """After partial `CLEAR_COMMIT` drop to `node-2`, crash & restart BOTH coordinator (`node-0`)
    AND stalled peer (`node-2`, acquiring a fresh ephemeral port) from SQLite WAL on disk.
    `drain_pending_clear_commits()` replays the exact persisted `CLEAR_COMMIT` to `node-2`'s
    updated PeerCard URL, converges all 3 AVL+ roots, is idempotent on repeat calls, and leaves
    all channels healthy for subsequent clearing rounds.
    """
    node_0, owner_0, bank_0 = _spawn_node(
        harness_cleanup, tmp_path, "p3b-node-0", outbound_max_retries=1, auto_drain_outbox=False
    )
    node_1, _, _ = _spawn_node(harness_cleanup, tmp_path, "p3b-node-1", auto_drain_outbox=False)
    node_2, owner_2, bank_2 = _spawn_node(harness_cleanup, tmp_path, "p3b-node-2", auto_drain_outbox=False)

    proxy_02 = DeterministicTcpFaultProxy(node_2.endpoint_url)
    harness_cleanup.append(proxy_02)

    node_0.register_peer(node_1.get_peer_card())
    _register_via_proxy(node_0, node_2, bank_2, proxy_02)
    node_1.register_peer(node_0.get_peer_card())
    node_1.register_peer(node_2.get_peer_card())
    node_2.register_peer(node_0.get_peer_card())
    node_2.register_peer(node_1.get_peer_card())

    maturity_ms = 2_000_000_000_000
    assert node_0.issue_and_send_bill(node_1.bank_pubkey33, ERG_ASSET_ID, 120, maturity_ms, blake2b256(b"p3b-01"))["accepted"]
    assert node_1.issue_and_send_bill(node_2.bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"p3b-12"))["accepted"]
    assert node_2.issue_and_send_bill(node_0.bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"p3b-20"))["accepted"]

    proxy_02.queue_verb_actions("CLEAR_COMMIT", "UPSTREAM_RST_AND_PARTITION")
    clear1 = node_0.run_multilateral_clearing([node_1.bank_pubkey33, node_2.bank_pubkey33], ERG_ASSET_ID)
    assert clear1["committed"] is True
    assert clear1["pending_commit_peers"] == [node_2.bank_pubkey33.hex()]
    assert node_2.avl_digest33 != node_0.avl_digest33

    pending_before = node_0.pending_clear_commits(node_2.bank_pubkey33)
    assert len(pending_before) == 1
    orig_cc_seq = pending_before[0]["outbound_seq"]
    orig_cc_rec = node_0.p2p_store.get_outbound_record(node_2.bank_pubkey33, orig_cc_seq)
    assert orig_cc_rec is not None

    # Crash BOTH coordinator node_0 and stalled peer node_2
    db_0, db_2 = node_0.db_path, node_2.db_path
    node_0.stop()
    node_2.stop()
    harness_cleanup.remove(node_0)
    harness_cleanup.remove(node_2)

    # Restart BOTH from SQLite WAL on disk (fresh ephemeral ports)
    node_0r = ValunNode.restart_from_disk(
        db_0, owner_pubkey=owner_0.pubkey, bank_keypair=bank_0, mainnet_client=_offline_mainnet(), auto_drain_outbox=False
    )
    node_2r = ValunNode.restart_from_disk(
        db_2, owner_pubkey=owner_2.pubkey, bank_keypair=bank_2, mainnet_client=_offline_mainnet(), auto_drain_outbox=False
    )
    harness_cleanup.extend([node_0r, node_2r])

    # Update PeerCards with new ephemeral ports (bypassing old fault proxy)
    node_0r.register_peer(node_2r.get_peer_card())
    node_1.register_peer(node_0r.get_peer_card())
    node_1.register_peer(node_2r.get_peer_card())
    node_2r.register_peer(node_0r.get_peer_card())
    node_2r.register_peer(node_1.get_peer_card())

    # Pending CLEAR_COMMIT survived coordinator crash durably in SQLite WAL
    assert len(node_0r.pending_clear_commits(node_2r.bank_pubkey33)) == 1
    assert node_0r.pending_clear_commits(node_2r.bank_pubkey33)[0]["outbound_seq"] == orig_cc_seq

    # Explicit drain replays exact persisted CLEAR_COMMIT to node_2r's new endpoint URL!
    drain1 = node_0r.drain_pending_clear_commits()
    assert drain1["pending_count"] == 0
    assert len(drain1["delivered"]) == 1
    assert drain1["delivered"][0]["seq"] == orig_cc_seq
    assert drain1["delivered"][0]["envelope_id"] == orig_cc_rec["envelope_id"]
    assert drain1["delivered"][0]["avl_digest_hex"] == node_0r.avl_digest_hex
    assert node_0r.avl_digest33 == node_1.avl_digest33 == node_2r.avl_digest33

    # Repeat calls to drain_pending_clear_commits() and direct wire replays are 100% idempotent
    entries_2r_before = node_2r.ledger.verify_integrity()["journal_entries"]
    drain2 = node_0r.drain_pending_clear_commits()
    assert drain2["delivered"] == []
    assert drain2["pending_count"] == 0
    cc_env = SignedEnvelope.from_cbor(orig_cc_rec["raw_cbor"])
    for _ in range(5):
        ack = DirectPeerTransport.send_envelope(node_2r.endpoint_url, cc_env)
        assert ack.payload["avl_digest_hex"] == node_0r.avl_digest_hex
    assert node_2r.ledger.verify_integrity()["journal_entries"] == entries_2r_before

    # Run a fresh 2nd clearing cycle across restarted nodes to confirm unwedged sequence channels!
    assert node_1.issue_and_send_bill(node_2r.bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"p3b-r2-12"))["accepted"]
    assert node_2r.issue_and_send_bill(node_0r.bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"p3b-r2-20"))["accepted"]
    assert node_0r.issue_and_send_bill(node_1.bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"p3b-r2-01"))["accepted"]
    clear2 = node_0r.run_multilateral_clearing([node_1.bank_pubkey33, node_2r.bank_pubkey33], ERG_ASSET_ID)
    assert clear2["committed"] is True
    assert clear2["pending_commit_peers"] == []
    assert node_0r.avl_digest33 == node_1.avl_digest33 == node_2r.avl_digest33
    for n in (node_0r, node_1, node_2r):
        assert n.ledger.verify_integrity()["ok"] is True


def test_bug_p2p_3_transient_clear_commit_rst_recovers_inline_within_clearing_call(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """Transient upstream + downstream TCP RSTs during `CLEAR_COMMIT` MUST recover inline inside
    `run_multilateral_clearing` by retrying the exact persisted `CLEAR_COMMIT` envelope, yielding
    `pending_commit_peers == []` and identical 33-byte Scorex AVL+ digests immediately.
    """
    node_0, _, _ = _spawn_node(harness_cleanup, tmp_path, "p3c-node-0", outbound_max_retries=4)
    node_1, _, _ = _spawn_node(harness_cleanup, tmp_path, "p3c-node-1")
    node_2, _, bank_2 = _spawn_node(harness_cleanup, tmp_path, "p3c-node-2")

    proxy_02 = DeterministicTcpFaultProxy(node_2.endpoint_url)
    harness_cleanup.append(proxy_02)

    node_0.register_peer(node_1.get_peer_card())
    _register_via_proxy(node_0, node_2, bank_2, proxy_02)
    node_1.register_peer(node_0.get_peer_card())
    node_1.register_peer(node_2.get_peer_card())
    node_2.register_peer(node_0.get_peer_card())
    node_2.register_peer(node_1.get_peer_card())

    maturity_ms = 2_000_000_000_000
    assert node_0.issue_and_send_bill(node_1.bank_pubkey33, ERG_ASSET_ID, 120, maturity_ms, blake2b256(b"p3c-01"))["accepted"]
    assert node_1.issue_and_send_bill(node_2.bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"p3c-12"))["accepted"]
    assert node_2.issue_and_send_bill(node_0.bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"p3c-20"))["accepted"]

    proxy_02.clear_recorded()
    proxy_02.queue_verb_actions("CLEAR_COMMIT", "UPSTREAM_RST", "DOWNSTREAM_RST", "PASS")

    clear_res = node_0.run_multilateral_clearing([node_1.bank_pubkey33, node_2.bank_pubkey33], ERG_ASSET_ID)
    assert clear_res["committed"] is True
    assert clear_res["pending_commit_peers"] == []
    assert len(clear_res["peer_digests"]) == 3
    assert len(set(clear_res["peer_digests"].values())) == 1
    assert node_0.avl_digest33 == node_1.avl_digest33 == node_2.avl_digest33

    cc_wires = proxy_02.recorded_envelopes("CLEAR_COMMIT")
    assert [w["action"] for w in cc_wires] == ["UPSTREAM_RST", "DOWNSTREAM_RST", "PASS"]
    assert len({w["raw_cbor"] for w in cc_wires}) == 1
    assert node_0.pending_clear_commits() == []
    for n in (node_0, node_1, node_2):
        assert n.ledger.verify_integrity()["ok"] is True


def test_bug_p2p_3_first_peer_clear_commit_drop_does_not_starve_later_peers(
    tmp_path: Path, harness_cleanup: list[Any]
) -> None:
    """In a 4-node ring, dropping `CLEAR_COMMIT` strictly to the FIRST peer in sorted `peer_pks`
    MUST NOT abort or starve `CLEAR_COMMIT` delivery to the remaining healthy peers; subsequent
    drain replays the exact persisted `CLEAR_COMMIT` and converges all 4 AVL+ roots.
    """
    nodes_and_kps = [
        _spawn_node(harness_cleanup, tmp_path, f"p3d-node-{i}", outbound_max_retries=1, auto_drain_outbox=False)
        for i in range(4)
    ]
    node_0 = nodes_and_kps[0][0]
    other_entries = sorted(nodes_and_kps[1:], key=lambda x: x[0].bank_pubkey33)
    first_peer, _, first_bank_kp = other_entries[0]
    second_peer, _, _ = other_entries[1]
    third_peer, _, _ = other_entries[2]

    proxy_first = DeterministicTcpFaultProxy(first_peer.endpoint_url)
    harness_cleanup.append(proxy_first)

    all_nodes = [node_0, first_peer, second_peer, third_peer]
    for src in all_nodes:
        for dst in all_nodes:
            if src is dst:
                continue
            if src is node_0 and dst is first_peer:
                _register_via_proxy(node_0, first_peer, first_bank_kp, proxy_first)
            else:
                src.register_peer(dst.get_peer_card())

    maturity_ms = 2_000_000_000_000
    ring = [node_0, first_peer, second_peer, third_peer]
    for idx in range(4):
        src = ring[idx]
        dst = ring[(idx + 1) % 4]
        res = src.issue_and_send_bill(
            dst.bank_pubkey33, ERG_ASSET_ID, 100 + idx * 10, maturity_ms, blake2b256(f"p3d-e-{idx}".encode())
        )
        assert res["accepted"] is True

    # Partition strictly the FIRST peer in sorted peer_pks on CLEAR_COMMIT
    proxy_first.queue_verb_actions("CLEAR_COMMIT", "UPSTREAM_RST_AND_PARTITION")

    clear_res = node_0.run_multilateral_clearing(
        [first_peer.bank_pubkey33, second_peer.bank_pubkey33, third_peer.bank_pubkey33], ERG_ASSET_ID
    )
    assert clear_res["committed"] is True
    assert clear_res["total_cancelled"] == 400
    # Later peers (second_peer, third_peer) committed immediately — NOT starved by first_peer!
    assert node_0.avl_digest33 == second_peer.avl_digest33 == third_peer.avl_digest33
    assert first_peer.avl_digest33 != node_0.avl_digest33
    assert clear_res["pending_commit_peers"] == [first_peer.bank_pubkey33.hex()]

    # Heal partition & drain -> all 4 converge to byte-identical 33-byte Scorex AVL+ digest
    proxy_first.set_drop_all(False)
    drain = node_0.drain_pending_clear_commits()
    assert drain["pending_count"] == 0
    assert len(drain["delivered"]) == 1
    assert node_0.avl_digest33 == first_peer.avl_digest33 == second_peer.avl_digest33 == third_peer.avl_digest33
    for n in all_nodes:
        assert n.ledger.verify_integrity()["ok"] is True


def test_legacy_p2p_outbound_log_schema_migrates_cleanly(tmp_path: Path) -> None:
    """Opening a pre-existing 7-column `p2p_outbound_log` SQLite WAL database migrates
    in-place without data loss and preserves monotonic sequence numbering.
    """
    import sqlite3

    from valun_core.p2p import PeerSequenceStore

    db_path = tmp_path / "legacy_p2p.sqlite3"
    local_kp = KeyPair.from_seed(b"legacy-local")
    peer_kp = KeyPair.from_seed(b"legacy-peer")

    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE p2p_outbound_log (
            recipient_pubkey TEXT NOT NULL,
            seq INTEGER NOT NULL CHECK(seq >= 1),
            envelope_id TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            verb TEXT NOT NULL,
            timestamp_ms INTEGER NOT NULL,
            raw_cbor BLOB NOT NULL,
            PRIMARY KEY (recipient_pubkey, seq)
        ) STRICT;
        """
    )
    env1 = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=local_kp.pubkey,
        recipient_pubkey33=peer_kp.pubkey,
        seq=1,
        prev_hash32=ZERO_HASH32,
        payload={"action": "PEER_HELLO"},
        sign_fn=local_kp.sign,
    )
    conn.execute(
        "INSERT INTO p2p_outbound_log VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            peer_kp.pubkey.hex(),
            1,
            env1.envelope_id.hex(),
            ZERO_HASH32.hex(),
            "HELLO",
            env1.timestamp_ms,
            env1.to_cbor(),
        ),
    )
    conn.commit()
    conn.close()

    store = PeerSequenceStore(local_pubkey33=local_kp.pubkey, db_path=db_path)
    try:
        rec1 = store.get_outbound_record(peer_kp.pubkey, 1)
        assert rec1 is not None
        assert rec1["delivery_state"] == "DIRECT"
        assert rec1["raw_cbor"] == env1.to_cbor()
        assert store.has_pending_outbound() is False

        env2 = store.create_next_outbound(
            recipient_pubkey33=peer_kp.pubkey,
            verb=EnvelopeVerb.HELLO,
            payload={"action": "PEER_HELLO"},
            sign_fn=local_kp.sign,
            delivery_state="PENDING",
            require_no_pending=True,
        )
        assert env2.seq == 2
        assert env2.prev_hash32 == env1.envelope_id
        assert store.has_pending_outbound(peer_kp.pubkey) is True
    finally:
        store.close()

