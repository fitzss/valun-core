"""Concurrent Coordinator Race, Safe Local Prepare & Auto-Refresh Test Suite (BUG-P2P-5 & BUG-P2P-6).

Verifies `valun_core/node.py` fixes for:
- BUG-P2P-5: Concurrent coordinators racing `run_multilateral_clearing` on the same ring or
  overlapping subsets MUST NOT livelock or leave notes stuck in `COMMIT_PENDING`. Deterministic
  coordinator election/tie-break + automatic distributed `refresh_stalled_clearing` (`REFRESH`
  with `action="ABORT_PROPOSAL"`) + contention retry guarantees safety (at most 1 commit per cycle,
  0 equivocations, 0 conservation violations) and liveness (winner commits, 0 stuck locks,
  byte-identical 33-byte Scorex AVL+ convergence).
- BUG-P2P-6: Mid-lock races (`note ... not LIVE (got LOCKED/COMMIT_PENDING/EXTINGUISHED)`) or
  `P2PError` / `LedgerError` / `ValueError` inside `_prepare_clearing_proposal_local` MUST be
  caught cleanly as structured abort responses rather than escaping as unhandled exceptions or
  HTTP 500 errors, and partial mid-loop prepare failures MUST roll back cleanly without leaving
  orphaned `COMMIT_PENDING` locks.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from valun_core.cbor import blake2b256, cbor_decode
from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.ledger import (
    ALL_KNOWN_OPS,
    AssetPolicyLimit,
    ERG_ASSET_ID,
    LockStateError,
    NoteState,
    OwnerMandate,
    PolicyViolationError,
    SignedLockSafetyError,
)
from valun_core.node import DEFAULT_CLEARING_DOMAIN_ID, ValunNode
from valun_core.p2p import (
    DirectPeerTransport,
    EnvelopeVerb,
    P2PError,
    P2PRejectedError,
    PeerCard,
    SignedEnvelope,
)
from valun_core.schnorr import KeyPair, basis_debt_key


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _offline_mainnet() -> ErgoMainnetClient:
    return ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")


def _make_mandate(
    owner_kp: KeyPair,
    bank_kp: KeyPair,
    *,
    max_single: int = 10_000_000,
    max_cumulative: int = 100_000_000,
) -> OwnerMandate:
    return OwnerMandate(
        mandate_seq=1,
        owner_pubkey=owner_kp.pubkey,
        bank_pubkey=bank_kp.pubkey,
        asset_limits=(
            AssetPolicyLimit(
                asset_id=ERG_ASSET_ID,
                max_single_atoms=max_single,
                max_outstanding_atoms=max_cumulative,
                max_rolling_24h_atoms=max_cumulative,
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
    reserve: int = 200_000,
    outbound_max_retries: int = 2,
    auto_drain_outbox: bool = False,
) -> tuple[ValunNode, KeyPair, KeyPair]:
    owner_kp = KeyPair.from_seed(f"bug-p2p-56-owner-{name}".encode())
    bank_kp = KeyPair.from_seed(f"bug-p2p-56-bank-{name}".encode())
    node = ValunNode(
        db_path=tmp_path / f"{name}.sqlite3",
        peer_id=name,
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=bank_kp,
        host="127.0.0.1",
        port=0,
        mainnet_client=_offline_mainnet(),
        outbound_max_retries=outbound_max_retries,
        outbound_retry_base_delay_sec=0.01,
        outbox_drain_interval_sec=0.05,
        auto_drain_outbox=auto_drain_outbox,
    )
    node.install_mandate(_make_mandate(owner_kp, bank_kp))
    if reserve > 0:
        node.fund_reserve(ERG_ASSET_ID, reserve)
    cleanup.append(node)
    return node, owner_kp, bank_kp


def _connect_mesh(nodes: list[ValunNode]) -> None:
    for i, n in enumerate(nodes):
        for j, peer in enumerate(nodes):
            if i != j:
                card = n.discover_and_register_peer(peer.endpoint_url)
                assert card.verify()
                assert card.bank_pubkey33 == peer.bank_pubkey33


def _issue_ring(
    nodes: list[ValunNode],
    amounts: list[int],
    *,
    tag: str,
    maturity_ms: int = 2_000_000_000_000,
) -> list[str]:
    assert len(nodes) == len(amounts)
    note_ids: list[str] = []
    n = len(nodes)
    for i in range(n):
        j = (i + 1) % n
        res = nodes[i].issue_and_send_bill(
            nodes[j].bank_pubkey33,
            ERG_ASSET_ID,
            amounts[i],
            maturity_ms,
            blake2b256(f"{tag}-{i}-{j}".encode()),
        )
        assert res["accepted"] is True, f"bill {i}->{j} declined: {res}"
        note_ids.append(res["note_id"])
    return note_ids


def _assert_zero_stuck_locks_and_full_integrity(
    nodes: list[ValunNode],
    *,
    require_single_avl: bool = True,
) -> None:
    total_recv = 0
    total_pay = 0
    for n in nodes:
        locked = n.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.LOCKED)
        pending = n.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.COMMIT_PENDING)
        assert locked == [], f"{n.peer_id} left notes in LOCKED: {locked}"
        assert pending == [], f"{n.peer_id} left notes in COMMIT_PENDING: {pending}"
        with n.ledger._lock:
            active_locks = n.ledger._conn.execute(
                "SELECT lock_id, note_id, holder_ref FROM locks WHERE status = 'ACTIVE'"
            ).fetchall()
        assert active_locks == [], f"{n.peer_id} left ACTIVE locks: {[dict(r) for r in active_locks]}"
        integ = n.ledger.verify_integrity()
        assert integ["ok"] is True, f"{n.peer_id} integrity failed: {integ['errors']}"
        assert integ["journal_mode"] == "wal"
        assert n.p2p_store.list_quarantined_peers() == []
        total_recv += n.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}")
        total_pay += n.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}")
    assert total_recv + total_pay == 0, f"conservation violated: recv={total_recv}, pay={total_pay}"
    if require_single_avl:
        digests = {n.avl_digest33 for n in nodes}
        assert len(digests) == 1, f"AVL digests diverged across nodes: {[d.hex()[:16] for d in digests]}"


class _ClearProposePartitionProxy:
    """Loopback TCP proxy capable of dropping `CLEAR_PROPOSE` (to simulate peer partition mid-round)."""

    def __init__(self, target_url: str) -> None:
        parsed = urllib.parse.urlsplit(target_url)
        assert parsed.hostname and parsed.port
        self.target_host = parsed.hostname
        self.target_port = int(parsed.port)
        self._lock = threading.Lock()
        self.drop_clear_propose = False
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.listen_port = int(self._srv.getsockname()[1])
        self._srv.listen(32)
        self._srv.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def endpoint_url(self) -> str:
        return f"http://127.0.0.1:{self.listen_port}"

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _read_http(self, sock: socket.socket) -> tuple[bytes, bytes]:
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            chunk = sock.recv(4096)
            if not chunk:
                return bytes(raw), b""
            raw.extend(chunk)
        sep = raw.find(b"\r\n\r\n")
        head = bytes(raw[: sep + 4])
        rest = bytearray(raw[sep + 4 :])
        cl = 0
        for line in head.decode("latin-1", errors="replace").split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "content-length":
                    cl = int(v.strip())
                    break
        while len(rest) < cl:
            chunk = sock.recv(cl - len(rest))
            if not chunk:
                break
            rest.extend(chunk)
        return head, bytes(rest[:cl])

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        try:
            client.settimeout(5.0)
            req_head, req_body = self._read_http(client)
            if not req_head:
                client.close()
                return
            verb = None
            if req_body:
                try:
                    verb = SignedEnvelope.from_cbor(req_body).verb
                except Exception:
                    verb = None
            with self._lock:
                should_drop = self.drop_clear_propose and verb == EnvelopeVerb.CLEAR_PROPOSE
            if should_drop:
                try:
                    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                except OSError:
                    pass
                client.close()
                return
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
            try:
                upstream.settimeout(5.0)
                upstream.sendall(req_head + req_body)
                resp_head, resp_body = self._read_http(upstream)
                client.sendall(resp_head + resp_body)
            finally:
                upstream.close()
            client.close()
        except OSError:
            try:
                client.close()
            except OSError:
                pass


@pytest.fixture
def cleanup():
    resources: list[Any] = []
    yield resources
    for res in reversed(resources):
        try:
            res.stop()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 1. Deterministic Coordinator Election & Single Non-Leader Backward Compat
# ---------------------------------------------------------------------------


def test_bug_p2p_5_deterministic_coordinator_election_consensus_and_rotation(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """`elect_clearing_coordinator_order` is permutation-invariant across all participants,
    rotates primary coordinators across distinct cycles, and does not block any lone non-leader
    node from initiating and committing a clearing round on attempt 1.
    """
    kps = [KeyPair.from_seed(f"elect-peer-{i}".encode()) for i in range(5)]
    pks = [kp.pubkey for kp in kps]
    sample_notes = [blake2b256(f"note-{i}".encode()).hex() for i in range(5)]

    order_a = ValunNode.elect_clearing_coordinator_order(
        asset_id=ERG_ASSET_ID,
        participants=pks,
        cycle_note_ids=sample_notes,
    )
    order_b = ValunNode.elect_clearing_coordinator_order(
        asset_id=ERG_ASSET_ID,
        participants=list(reversed(pks)),
        cycle_note_ids=list(reversed(sample_notes)),
    )
    assert order_a == order_b
    assert set(order_a) == set(pks) and len(order_a) == 5

    # Across 50 distinct cycles, every participant is elected primary coordinator at least once
    elected_leaders: set[bytes] = set()
    for rnd in range(50):
        nids = [blake2b256(f"rot-{rnd}-{i}".encode()).hex() for i in range(5)]
        ord_r = ValunNode.elect_clearing_coordinator_order(
            asset_id=ERG_ASSET_ID,
            participants=pks,
            cycle_note_ids=nids,
        )
        elected_leaders.add(ord_r[0])
    assert elected_leaders == set(pks)

    # A lone non-leader node calling run_multilateral_clearing still commits cleanly on attempt 1
    nodes = [_spawn_node(cleanup, tmp_path, f"lone-{i}")[0] for i in range(3)]
    _connect_mesh(nodes)
    nids = _issue_ring(nodes, [120, 80, 100], tag="lone-ring")
    order = ValunNode.elect_clearing_coordinator_order(
        asset_id=ERG_ASSET_ID,
        participants=[n.bank_pubkey33 for n in nodes],
        cycle_note_ids=nids,
    )
    non_leader = next(n for n in nodes if n.bank_pubkey33 == order[-1])
    peers = [n.bank_pubkey33 for n in nodes if n is not non_leader]
    res = non_leader.run_multilateral_clearing(peers, ERG_ASSET_ID)
    assert res["committed"] is True
    assert res["total_cancelled"] == 240
    assert res["attempts"] == 1
    _assert_zero_stuck_locks_and_full_integrity(nodes)


# ---------------------------------------------------------------------------
# 2. Exact Chaos Probe 1F: 2 Simultaneous Coordinators Race on 5-Node Ring
# ---------------------------------------------------------------------------


def test_bug_p2p_5_probe_1f_dual_coordinator_race_five_node_ring(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """Exact Chaos Probe 1F reproduction across 6 consecutive dual-coordinator race rounds:
    2 simultaneous coordinators synchronized behind a Barrier(2) race `run_multilateral_clearing`
    on the same 5-node ring -> EXACTLY ONE commits every round, 0 exceptions, 0 notes left in
    `COMMIT_PENDING`, byte-identical 33B Scorex AVL+ digest, and 5/5 SQLite WAL integrity.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"p1f-{i}")[0] for i in range(5)]
    _connect_mesh(nodes)

    race_pairs = [(0, 2), (1, 4), (3, 0), (2, 4), (0, 1), (4, 3)]
    for rnd, (idx_a, idx_b) in enumerate(race_pairs, start=1):
        amt = 100 * rnd
        _issue_ring(nodes, [amt + 10, amt, amt, amt, amt], tag=f"p1f-r{rnd}")

        coord_a = nodes[idx_a]
        coord_b = nodes[idx_b]
        peers_a = [n.bank_pubkey33 for n in nodes if n is not coord_a]
        peers_b = [n.bank_pubkey33 for n in nodes if n is not coord_b]

        barrier = threading.Barrier(2)

        def _run_race(coord: ValunNode, peers: list[bytes]) -> dict[str, Any]:
            barrier.wait(timeout=10.0)
            return coord.run_multilateral_clearing(peers, ERG_ASSET_ID)

        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_run_race, coord_a, peers_a)
            fb = pool.submit(_run_race, coord_b, peers_b)
            res_a = fa.result(timeout=30.0)
            res_b = fb.result(timeout=30.0)

        committed_list = [r for r in (res_a, res_b) if r.get("committed") is True]
        assert len(committed_list) == 1, f"round {rnd}: expected exactly 1 commit, got res_a={res_a}, res_b={res_b}"
        assert committed_list[0]["total_cancelled"] == 5 * amt
        _assert_zero_stuck_locks_and_full_integrity(nodes)

    # Verify accumulated 0->1 residual (10 per round = 60) via stateless Scorex AVL+ proof on all 5 nodes
    k01 = basis_debt_key(nodes[0].bank_pubkey33, nodes[1].bank_pubkey33, bytes.fromhex(ERG_ASSET_ID))
    for n in nodes:
        pf = n.avl_tree.lookup_with_proof(k01)
        assert pf.found and pf.verify(n.avl_digest33)
        assert int.from_bytes(pf.leaf_value, "big") == 60


# ---------------------------------------------------------------------------
# 3. 5-Way Simultaneous All-Coordinators Storm
# ---------------------------------------------------------------------------


def test_bug_p2p_5_five_way_simultaneous_coordinator_storm(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """All 5 participants simultaneously invoke `run_multilateral_clearing` behind a Barrier(5):
    zero exceptions, strictly 1 commits, 0 stuck locks, and identical 33-byte AVL+ digest.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"storm-{i}")[0] for i in range(5)]
    _connect_mesh(nodes)
    _issue_ring(nodes, [500, 400, 450, 420, 480], tag="storm-ring")

    barrier = threading.Barrier(5)

    def _run(coord: ValunNode) -> dict[str, Any]:
        peers = [n.bank_pubkey33 for n in nodes if n is not coord]
        barrier.wait(timeout=10.0)
        return coord.run_multilateral_clearing(peers, ERG_ASSET_ID)

    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = [pool.submit(_run, n) for n in nodes]
        results = [f.result(timeout=30.0) for f in futs]

    committed = [r for r in results if r.get("committed") is True]
    assert len(committed) == 1, f"expected strictly 1 commit in 5-way storm, got {results}"
    assert committed[0]["total_cancelled"] == 5 * 400
    _assert_zero_stuck_locks_and_full_integrity(nodes)


# ---------------------------------------------------------------------------
# 4. Forced Phase-1 Dual Lock Collision -> Auto-Refresh -> Elected Winner Commits
# ---------------------------------------------------------------------------


def test_bug_p2p_5_forced_phase1_collision_auto_refreshes_and_winner_commits(
    tmp_path: Path, cleanup: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministically force BOTH coordinators to enter Phase 1 and acquire disjoint local
    signed locks simultaneously (bypassing pre-lock yield on attempt 1) -> both collide on
    `CLEAR_PROPOSE`, automatically refresh ALL stalled locks across the 5-node ring strictly via
    monotonic `refresh_generation`, loser yields cleanly, and the deterministically elected winner
    retries and commits cleanly on attempt >= 2!
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"col-{i}")[0] for i in range(5)]
    _connect_mesh(nodes)
    nids = _issue_ring(nodes, [300, 300, 300, 300, 300], tag="col-ring")

    order = ValunNode.elect_clearing_coordinator_order(
        asset_id=ERG_ASSET_ID,
        participants=[n.bank_pubkey33 for n in nodes],
        cycle_note_ids=nids,
    )
    # Pick two non-adjacent nodes so their local notes are disjoint (guaranteed Phase-1 mutual lock!)
    # Find index of elected leader and pick (idx + 2) % 5 as rival
    leader_idx = next(i for i, n in enumerate(nodes) if n.bank_pubkey33 == order[0])
    rival_idx = (leader_idx + 2) % 5
    leader = nodes[leader_idx]
    rival = nodes[rival_idx]

    # Force BOTH leader and rival to bypass pre-lock yield once and hit _prepare_clearing_proposal_local
    # simultaneously behind a Barrier(2) so both lock their disjoint local notes before sending CLEAR_PROPOSE!
    prep_barrier = threading.Barrier(2)
    orig_leader_prep = leader._prepare_clearing_proposal_local
    orig_rival_prep = rival._prepare_clearing_proposal_local
    orig_rival_higher = rival._higher_priority_rival
    leader_hit = {"count": 0}
    rival_hit = {"count": 0}
    rival_skip_prelock = {"skipped": False}

    def _leader_prep_hook(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        if kwargs.get("coordinator_pubkey33") == leader.bank_pubkey33 and leader_hit["count"] == 0:
            leader_hit["count"] += 1
            res = orig_leader_prep(payload, **kwargs)
            prep_barrier.wait(timeout=10.0)
            return res
        return orig_leader_prep(payload, **kwargs)

    def _rival_prep_hook(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        if kwargs.get("coordinator_pubkey33") == rival.bank_pubkey33 and rival_hit["count"] == 0:
            rival_hit["count"] += 1
            res = orig_rival_prep(payload, **kwargs)
            prep_barrier.wait(timeout=10.0)
            return res
        return orig_rival_prep(payload, **kwargs)

    def _rival_higher_hook(**kwargs: Any) -> bytes | None:
        # Skip ONLY the pre-lock check on attempt 1 so rival is guaranteed to enter Phase 1 and collide;
        # after Phase-1 abort, restore real tie-break so rival yields to the elected leader!
        if not rival_skip_prelock["skipped"]:
            rival_skip_prelock["skipped"] = True
            return None
        return orig_rival_higher(**kwargs)

    monkeypatch.setattr(leader, "_prepare_clearing_proposal_local", _leader_prep_hook)
    monkeypatch.setattr(rival, "_prepare_clearing_proposal_local", _rival_prep_hook)
    monkeypatch.setattr(rival, "_higher_priority_rival", _rival_higher_hook)

    peers_l = [n.bank_pubkey33 for n in nodes if n is not leader]
    peers_r = [n.bank_pubkey33 for n in nodes if n is not rival]

    with ThreadPoolExecutor(max_workers=2) as pool:
        fl = pool.submit(leader.run_multilateral_clearing, peers_l, ERG_ASSET_ID)
        fr = pool.submit(rival.run_multilateral_clearing, peers_r, ERG_ASSET_ID)
        res_l = fl.result(timeout=30.0)
        res_r = fr.result(timeout=30.0)

    # Forced collision actually occurred on attempt 1!
    assert leader_hit["count"] == 1 and rival_hit["count"] == 1

    # Deterministically elected leader retried after auto-refresh and COMMITTED; rival yielded & auto-refreshed!
    assert res_l["committed"] is True, f"elected leader failed to commit after forced collision: {res_l}"
    assert res_l["attempts"] >= 2
    assert res_l["total_cancelled"] == 5 * 300
    assert res_r["committed"] is False
    assert res_r["aborted"] is True
    assert res_r["auto_refreshed"] is True
    assert res_r["yielded"] is True
    assert res_r["winning_coordinator"] == leader.bank_pubkey33.hex()
    assert len(res_r["refreshed_local_notes"]) >= 2

    # Verify locks were unlocked strictly via monotonic refresh_generation (SUPERSEDED, never timeout!)
    superseded_total = 0
    for n in nodes:
        with n.ledger._lock:
            rows = n.ledger._conn.execute(
                "SELECT status, release_reason FROM locks WHERE status = 'SUPERSEDED'"
            ).fetchall()
        for r in rows:
            assert str(r["release_reason"]).startswith("refresh_generation:")
        superseded_total += len(rows)
    assert superseded_total >= 4, "expected superseded refresh_generation locks from forced Phase-1 collision"

    _assert_zero_stuck_locks_and_full_integrity(nodes)


# ---------------------------------------------------------------------------
# 5. Non-Unanimous Abort (Partitioned Peer) Auto-Refreshes & Recovers Cleanly
# ---------------------------------------------------------------------------


def test_bug_p2p_5_non_unanimous_abort_auto_refreshes_peers_and_recovers_after_partition(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """When one peer is partitioned right before `CLEAR_PROPOSE` (after `N0, N1, N2` already locked
    signed `COMMIT_PENDING` locks), `run_multilateral_clearing` MUST automatically refresh `N0, N1, N2`
    back to `LIVE` AND durably queue `ABORT_PROPOSAL` for partitioned `N3`, so once `N3` reconnects,
    the next `run_multilateral_clearing` commits cleanly with 0 manual intervention!
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"part-{i}", outbound_max_retries=1)[0] for i in range(4)]
    _connect_mesh(nodes)

    proxy_03 = _ClearProposePartitionProxy(nodes[3].endpoint_url)
    cleanup.append(proxy_03)

    # Route node 0 -> node 3 through the fault proxy
    card_3 = nodes[3].get_peer_card()
    proxied_card_3 = PeerCard(
        peer_id=card_3.peer_id,
        bank_pubkey33=card_3.bank_pubkey33,
        endpoint_url=proxy_03.endpoint_url,
        capabilities=card_3.capabilities,
        created_at=card_3.created_at + 1,
    ).sign_with(nodes[3]._transport_sign)
    nodes[0].register_peer(proxied_card_3)

    _issue_ring(nodes, [200, 200, 200, 200], tag="part-ring")

    # Drop CLEAR_PROPOSE strictly on node 0 -> node 3
    proxy_03.drop_clear_propose = True
    peers_0 = [nodes[1].bank_pubkey33, nodes[2].bank_pubkey33, nodes[3].bank_pubkey33]
    aborted = nodes[0].run_multilateral_clearing(peers_0, ERG_ASSET_ID)

    assert aborted["committed"] is False
    assert aborted["aborted"] is True
    assert aborted["auto_refreshed"] is True
    assert nodes[3].bank_pubkey33.hex() in aborted["aborted_peers"]
    assert nodes[3].bank_pubkey33.hex() in aborted["pending_abort_peers"]
    assert len(aborted["refreshed_local_notes"]) == 2
    assert len(nodes[0].pending_clear_aborts(nodes[3].bank_pubkey33)) == 1

    # Immediately after abort: ZERO notes stuck in COMMIT_PENDING on any node (0, 1, 2, 3)!
    for n in nodes:
        assert n.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.COMMIT_PENDING) == []
        assert n.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.LOCKED) == []
        assert len(n.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.LIVE)) == 2

    # Proposal marked ABORTED on coordinator and prepared online peers
    for idx in (0, 1, 2):
        with nodes[idx].ledger._lock:
            row = nodes[idx].ledger._conn.execute(
                "SELECT status FROM node_clearing_proposals WHERE proposal_id = ?",
                (aborted["proposal_id"],),
            ).fetchone()
        assert row is not None and row["status"] == "ABORTED"

    # Heal partition -> next clearing round automatically drains stale CLEAR_PROPOSE + queued
    # ABORT_PROPOSAL on node 3 and commits cleanly across all 4 nodes!
    proxy_03.drop_clear_propose = False
    cleared = nodes[0].run_multilateral_clearing(peers_0, ERG_ASSET_ID)
    assert cleared["committed"] is True
    assert cleared["total_cancelled"] == 4 * 200
    assert nodes[0].pending_clear_aborts() == []
    assert nodes[0].pending_outbound_envelopes() == []
    _assert_zero_stuck_locks_and_full_integrity(nodes)


# ---------------------------------------------------------------------------
# 6. BUG-P2P-6: Safe Local Prepare Abort & Zero HTTP 500 on Mid-Lock Races
# ---------------------------------------------------------------------------


def test_bug_p2p_6_mid_lock_race_local_prep_clean_abort_no_http_500(
    tmp_path: Path, cleanup: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reproduces exact Chaos Report BUG-P2P-6 (`note ... not LIVE (got LOCKED)` in
    `_prepare_clearing_proposal_local`) plus `ValueError`, `LockStateError`, mid-loop
    `PolicyViolationError` rollback, live HTTP `CLEAR_PROPOSE` against locked notes (HTTP 400,
    never HTTP 500), and concurrent mid-lock race against a winning coordinator.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"b6-{i}")[0] for i in range(3)]
    _connect_mesh(nodes)
    nids = _issue_ring(nodes, [150, 150, 150], tag="b6-ring")
    peers_0 = [nodes[1].bank_pubkey33, nodes[2].bank_pubkey33]

    # (A) Exact r50 condition: note moves to NoteState.LOCKED right between Phase 0 discovery and local_prep!
    orig_prep = nodes[0]._prepare_clearing_proposal_local
    injected_lock_holder: dict[str, Any] = {}

    def _inject_locked_state_before_local_prep(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        if "lock" not in injected_lock_holder:
            lk = nodes[0].ledger.acquire_note_lock(
                nids[0], purpose="RIVAL_LOCK_TEST", holder_ref="rival-prop-1", ttl_sec=300
            )
            injected_lock_holder["lock"] = lk
        return orig_prep(payload, **kwargs)

    monkeypatch.setattr(nodes[0], "_prepare_clearing_proposal_local", _inject_locked_state_before_local_prep)
    res_locked = nodes[0].run_multilateral_clearing(peers_0, ERG_ASSET_ID, max_contention_retries=0)
    assert res_locked["committed"] is False
    assert res_locked["aborted"] is True
    assert res_locked["prepared"] is False
    assert res_locked["reason"] == "LOCAL_PREPARE_ABORT"
    assert res_locked["error_code"] == "E_NOTE_NOT_LIVE"
    assert "got LOCKED" in res_locked["error"]

    # (B) Live HTTP POST /valun/p2p/envelope CLEAR_PROPOSE against a node holding a LOCKED note
    # MUST return HTTP 400 with signed CBOR ERROR ACK (NEVER HTTP 500)!
    monkeypatch.setattr(nodes[0], "_prepare_clearing_proposal_local", orig_prep)
    probe_env = nodes[1].p2p_store.create_next_outbound(
        recipient_pubkey33=nodes[0].bank_pubkey33,
        verb=EnvelopeVerb.CLEAR_PROPOSE,
        payload={
            "proposal_id": blake2b256(b"b6-http-prop"),
            "domain_id": DEFAULT_CLEARING_DOMAIN_ID,
            "epoch_id": blake2b256(b"b6-http-epoch"),
            "asset_id": bytes.fromhex(ERG_ASSET_ID),
            "coordinator_pubkey33": nodes[1].bank_pubkey33,
            "participants": sorted(n.bank_pubkey33 for n in nodes),
            "edges": [
                {
                    "note_id": nids[0],
                    "issuer_pubkey33": nodes[0].bank_pubkey33,
                    "holder_pubkey33": nodes[1].bank_pubkey33,
                    "face_atoms": 150,
                    "maturity_ms": 2_000_000_000_000,
                    "registry_seq": 0,
                },
                {
                    "note_id": nids[1],
                    "issuer_pubkey33": nodes[1].bank_pubkey33,
                    "holder_pubkey33": nodes[2].bank_pubkey33,
                    "face_atoms": 150,
                    "maturity_ms": 2_000_000_000_000,
                    "registry_seq": 0,
                },
                {
                    "note_id": nids[2],
                    "issuer_pubkey33": nodes[2].bank_pubkey33,
                    "holder_pubkey33": nodes[0].bank_pubkey33,
                    "face_atoms": 150,
                    "maturity_ms": 2_000_000_000_000,
                    "registry_seq": 0,
                },
            ],
            "cancellations": [[nids[0], 150], [nids[1], 150], [nids[2], 150]],
        },
        sign_fn=nodes[1]._transport_sign,
        delivery_state="PENDING",
    )
    with pytest.raises(P2PRejectedError) as http_exc:
        DirectPeerTransport.send_envelope(nodes[0].endpoint_url, probe_env)
    assert http_exc.value.status_code == 400
    assert http_exc.value.error_code == "E_NOTE_NOT_LIVE"
    assert http_exc.value.ack_envelope is not None
    assert http_exc.value.ack_envelope.payload["status"] == "ERROR"
    assert http_exc.value.ack_envelope.payload["note_state"] == "LOCKED"
    nodes[1].p2p_store.mark_outbound_acked(
        nodes[0].bank_pubkey33,
        probe_env.seq,
        ack_cbor=http_exc.value.ack_envelope.to_cbor(),
        delivery_state="REJECTED",
    )

    # Release synthetic unsigned test lock back to LIVE
    lk = injected_lock_holder["lock"]
    nodes[0].ledger.unlock_note_by_timeout(lk.lock_id, now_ts=lk.expires_at)
    assert nodes[0].ledger.get_note(nids[0]).state == NoteState.LIVE

    # (C) Synthetic raw ValueError & LockStateError inside _prepare_clearing_proposal_local -> clean abort!
    def _raise_value_error(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ValueError("synthetic concurrent value error in local_prep")

    monkeypatch.setattr(nodes[0], "_prepare_clearing_proposal_local", _raise_value_error)
    res_val = nodes[0].run_multilateral_clearing(peers_0, ERG_ASSET_ID, max_contention_retries=0)
    assert res_val["committed"] is False and res_val["aborted"] is True
    assert res_val["reason"] == "LOCAL_PREPARE_ABORT"
    assert "synthetic concurrent value error" in res_val["error"]

    def _raise_lock_err(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise LockStateError("note already has active lock")

    monkeypatch.setattr(nodes[0], "_prepare_clearing_proposal_local", _raise_lock_err)
    res_lse = nodes[0].run_multilateral_clearing(peers_0, ERG_ASSET_ID, max_contention_retries=0)
    assert res_lse["committed"] is False and res_lse["aborted"] is True
    assert res_lse["reason"] == "LOCAL_PREPARE_ABORT"
    assert res_lse["error_code"] == "E_LOCK_STATE"
    monkeypatch.setattr(nodes[0], "_prepare_clearing_proposal_local", orig_prep)

    # (D) Mid-loop PolicyViolationError after note 1 already flipped authorization_released=1:
    # MUST cleanly supersede note 1 via refresh_generation rollback (0 stuck COMMIT_PENDING locks!)
    orig_auth = nodes[0].guard.authorize_and_sign
    auth_calls = {"n": 0}

    def _fail_on_second_note(*args: Any, **kwargs: Any) -> tuple[str, bytes]:
        auth_calls["n"] += 1
        if auth_calls["n"] == 2:
            raise PolicyViolationError("simulated mid-prepare freeze", error_code="E_POLICY_FROZEN")
        return orig_auth(*args, **kwargs)

    monkeypatch.setattr(nodes[0].guard, "authorize_and_sign", _fail_on_second_note)
    res_mid = nodes[0].run_multilateral_clearing(peers_0, ERG_ASSET_ID, max_contention_retries=0)
    monkeypatch.setattr(nodes[0].guard, "authorize_and_sign", orig_auth)
    assert res_mid["committed"] is False and res_mid["aborted"] is True
    assert res_mid["reason"] == "LOCAL_PREPARE_ABORT"
    assert res_mid["error_code"] == "E_POLICY_FROZEN"
    assert nodes[0].list_notes(asset_id=ERG_ASSET_ID, state=NoteState.COMMIT_PENDING) == []
    assert nodes[0].list_notes(asset_id=ERG_ASSET_ID, state=NoteState.LOCKED) == []
    assert len(nodes[0].list_notes(asset_id=ERG_ASSET_ID, state=NoteState.LIVE)) == 2

    # (E) Live concurrent mid-lock race: Rival pauses right before local_prep until Winner's
    # CLEAR_PROPOSE has already locked Rival's notes in COMMIT_PENDING!
    rival_at_local_prep = threading.Event()
    winner_locked_rival = threading.Event()
    orig_rival_prep = nodes[1]._prepare_clearing_proposal_local
    orig_rival_higher = nodes[1]._higher_priority_rival

    def _rival_pause_before_local_prep(payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        if kwargs.get("coordinator_pubkey33") == nodes[1].bank_pubkey33:
            rival_at_local_prep.set()
            winner_locked_rival.wait(timeout=10.0)
            return orig_rival_prep(payload, **kwargs)
        # Inbound CLEAR_PROPOSE from Winner (nodes[0]): prepare immediately, then release Rival!
        res = orig_rival_prep(payload, **kwargs)
        winner_locked_rival.set()
        return res

    monkeypatch.setattr(nodes[1], "_prepare_clearing_proposal_local", _rival_pause_before_local_prep)
    monkeypatch.setattr(nodes[1], "_higher_priority_rival", lambda **kwargs: None)

    peers_1 = [nodes[0].bank_pubkey33, nodes[2].bank_pubkey33]
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_rival = pool.submit(nodes[1].run_multilateral_clearing, peers_1, ERG_ASSET_ID, max_contention_retries=0)
        assert rival_at_local_prep.wait(timeout=10.0)
        f_winner = pool.submit(nodes[0].run_multilateral_clearing, peers_0, ERG_ASSET_ID)
        res_winner = f_winner.result(timeout=20.0)
        res_rival = f_rival.result(timeout=20.0)

    monkeypatch.setattr(nodes[1], "_prepare_clearing_proposal_local", orig_rival_prep)
    monkeypatch.setattr(nodes[1], "_higher_priority_rival", orig_rival_higher)

    assert res_winner["committed"] is True and res_winner["total_cancelled"] == 450
    assert res_rival["committed"] is False
    assert res_rival["aborted"] is True
    assert res_rival["reason"] == "LOCAL_PREPARE_ABORT"
    assert res_rival["error_code"] == "E_NOTE_NOT_LIVE"
    _assert_zero_stuck_locks_and_full_integrity(nodes)


# ---------------------------------------------------------------------------
# 7. Overlapping Different-Subset Race & Same-Node Concurrent Calls
# ---------------------------------------------------------------------------


def test_bug_p2p_5_overlapping_different_subset_race(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """Two coordinators concurrently race DIFFERENT overlapping subsets (`{0,1,2}` vs `{0,1,2,3,4}`
    sharing edges `0->1` and `1->2`): zero unhandled exceptions, >= 1 commits cleanly, zero stuck
    `COMMIT_PENDING` locks, and full global conservation & SQLite WAL integrity.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"ovl-{i}")[0] for i in range(5)]
    _connect_mesh(nodes)
    maturity_ms = 2_000_000_000_000

    # Shared edges 0->1 (200), 1->2 (200), plus 2->0 (100) for {0,1,2} and 2->3->4->0 (100) for {0..4}
    assert nodes[0].issue_and_send_bill(nodes[1].bank_pubkey33, ERG_ASSET_ID, 200, maturity_ms, blake2b256(b"ovl-01"))["accepted"]
    assert nodes[1].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 200, maturity_ms, blake2b256(b"ovl-12"))["accepted"]
    assert nodes[2].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"ovl-20"))["accepted"]
    assert nodes[2].issue_and_send_bill(nodes[3].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"ovl-23"))["accepted"]
    assert nodes[3].issue_and_send_bill(nodes[4].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"ovl-34"))["accepted"]
    assert nodes[4].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"ovl-40"))["accepted"]

    barrier = threading.Barrier(2)

    def _run_sub() -> dict[str, Any]:
        barrier.wait(timeout=10.0)
        return nodes[0].run_multilateral_clearing(
            [nodes[1].bank_pubkey33, nodes[2].bank_pubkey33], ERG_ASSET_ID
        )

    def _run_full() -> dict[str, Any]:
        barrier.wait(timeout=10.0)
        return nodes[3].run_multilateral_clearing(
            [nodes[0].bank_pubkey33, nodes[1].bank_pubkey33, nodes[2].bank_pubkey33, nodes[4].bank_pubkey33],
            ERG_ASSET_ID,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_sub = pool.submit(_run_sub)
        f_full = pool.submit(_run_full)
        r_sub = f_sub.result(timeout=30.0)
        r_full = f_full.result(timeout=30.0)

    assert r_sub["committed"] or r_full["committed"], f"neither subset committed: r_sub={r_sub}, r_full={r_full}"
    _assert_zero_stuck_locks_and_full_integrity(nodes, require_single_avl=False)

    # Clear any remaining cycle cleanly afterward (proving zero residual wedged state)
    followup = nodes[0].run_multilateral_clearing(
        [n.bank_pubkey33 for n in nodes[1:]], ERG_ASSET_ID
    )
    assert followup["committed"] is True or followup["reason"] in ("NO_ELIGIBLE_NOTES", "NO_CYCLE_TO_CLEAR")
    _assert_zero_stuck_locks_and_full_integrity(nodes, require_single_avl=False)


def test_bug_p2p_5_same_node_concurrent_run_multilateral_clearing(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """3 concurrent threads invoking `run_multilateral_clearing` on the SAME node serialize cleanly:
    strictly 1 commits, the other 2 return `committed=False`, 0 exceptions, 0 stuck locks.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"same-{i}")[0] for i in range(3)]
    _connect_mesh(nodes)
    _issue_ring(nodes, [250, 250, 250], tag="same-node-ring")

    peers_0 = [nodes[1].bank_pubkey33, nodes[2].bank_pubkey33]
    barrier = threading.Barrier(3)

    def _call() -> dict[str, Any]:
        barrier.wait(timeout=10.0)
        return nodes[0].run_multilateral_clearing(peers_0, ERG_ASSET_ID)

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = [f.result(timeout=20.0) for f in [pool.submit(_call) for _ in range(3)]]

    committed = [r for r in results if r.get("committed") is True]
    assert len(committed) == 1
    assert committed[0]["total_cancelled"] == 750
    _assert_zero_stuck_locks_and_full_integrity(nodes)


# ---------------------------------------------------------------------------
# 8. Security & Non-Timeout Signed Lock Safety Adversarial Checks
# ---------------------------------------------------------------------------


def test_bug_p2p_5_security_abort_proposal_auth_and_non_timeout_safety(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """Adversarial security invariants for `ABORT_PROPOSAL` and Non-Timeout Signed Lock Safety:
    1. Non-coordinator participant CANNOT abort another coordinator's prepared proposal (`E_UNAUTHORIZED`).
    2. `simulate_abort_after_prepare=True` retains signed locks (`authorization_released=1`) and
       strictly refuses far-future wall-clock `unlock_note_by_timeout` (`SignedLockSafetyError`).
    3. Replay of `CLEAR_COMMIT` for an already-ABORTED proposal is strictly rejected (`E_PROPOSAL_ABORTED`).
    4. `ABORT_PROPOSAL` against an already-COMMITTED proposal is strictly rejected (`E_ALREADY_COMMITTED`).
    5. `CLEAR_PROPOSE` spoofing `coordinator_pubkey33 != env.sender_pubkey33` is rejected (`E_UNAUTHORIZED`).
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"sec56-{i}")[0] for i in range(3)]
    _connect_mesh(nodes)
    nids = _issue_ring(nodes, [100, 100, 100], tag="sec56-r1")

    # Prepare unanimously & stall (simulating coordinator crash before commit)
    stalled = nodes[0].run_multilateral_clearing(
        [nodes[1].bank_pubkey33, nodes[2].bank_pubkey33],
        ERG_ASSET_ID,
        simulate_abort_after_prepare=True,
    )
    assert stalled["committed"] is False and stalled["prepared"] is True
    pid_hex = stalled["proposal_id"]
    pid_bytes = bytes.fromhex(pid_hex)

    # (1) Non-coordinator (nodes[2]) tries to send ABORT_PROPOSAL to nodes[1] -> HTTP 400 E_UNAUTHORIZED!
    with pytest.raises(P2PRejectedError) as unauth_exc:
        nodes[2]._send_outbound_rpc(
            nodes[1].bank_pubkey33,
            verb=EnvelopeVerb.REFRESH,
            payload={
                "action": "ABORT_PROPOSAL",
                "proposal_id": pid_bytes,
                "proof_ref": "forged-abort-from-non-coordinator",
            },
            expect_inline_response=False,
        )
    assert unauth_exc.value.status_code == 400
    assert unauth_exc.value.error_code == "E_UNAUTHORIZED"
    # Locks on nodes[1] MUST remain untouched!
    assert len(nodes[1].list_notes(asset_id=ERG_ASSET_ID, state=NoteState.COMMIT_PENDING)) == 2

    # (2) Non-Timeout Signed Lock Safety: wall-clock expiry MUST NOT unlock signed locks!
    lk1 = nodes[1].ledger.get_active_lock(nids[0])
    assert lk1 is not None and lk1.authorization_released is True
    assert nodes[1].ledger.expire_unsigned_locks(now_ts=10**12) == []
    with pytest.raises(SignedLockSafetyError):
        nodes[1].ledger.unlock_note_by_timeout(lk1.lock_id, now_ts=10**12)

    # (3) Authenticated coordinator (nodes[0]) aborts & refreshes -> all 3 nodes return to LIVE,
    # and replaying CLEAR_COMMIT for the aborted proposal MUST fail with E_PROPOSAL_ABORTED!
    nodes[0]._abort_and_refresh_proposal_distributed(
        pid_hex,
        peer_pks=[nodes[1].bank_pubkey33, nodes[2].bank_pubkey33],
        transport_failed_peers=set(),
        asset_hex=ERG_ASSET_ID,
        reason="explicit_abort_test",
        will_retry=False,
    )
    _assert_zero_stuck_locks_and_full_integrity(nodes)

    with pytest.raises(P2PError) as aborted_commit_exc:
        nodes[1]._apply_clear_commit_local(
            {
                "proposal_id": pid_bytes,
                "prepare_proofs": [],
            }
        )
    assert aborted_commit_exc.value.error_code == "E_PROPOSAL_ABORTED"

    # (4) Commit a fresh round, then attempt ABORT_PROPOSAL on the COMMITTED proposal -> E_ALREADY_COMMITTED!
    committed = nodes[0].run_multilateral_clearing(
        [nodes[1].bank_pubkey33, nodes[2].bank_pubkey33], ERG_ASSET_ID
    )
    assert committed["committed"] is True
    committed_pid_bytes = bytes.fromhex(committed["proposal_id"])

    with pytest.raises(P2PRejectedError) as already_comm_exc:
        nodes[0]._send_outbound_rpc(
            nodes[1].bank_pubkey33,
            verb=EnvelopeVerb.REFRESH,
            payload={
                "action": "ABORT_PROPOSAL",
                "proposal_id": committed_pid_bytes,
                "proof_ref": "late-abort-on-committed",
            },
            expect_inline_response=False,
        )
    assert already_comm_exc.value.status_code == 400
    assert already_comm_exc.value.error_code == "E_ALREADY_COMMITTED"

    # (5) CLEAR_PROPOSE spoofing coordinator_pubkey33 != env.sender_pubkey33 -> HTTP 400 E_UNAUTHORIZED!
    with pytest.raises(P2PRejectedError) as spoof_exc:
        nodes[2]._send_outbound_rpc(
            nodes[1].bank_pubkey33,
            verb=EnvelopeVerb.CLEAR_PROPOSE,
            payload={
                "proposal_id": blake2b256(b"spoof-prop"),
                "domain_id": DEFAULT_CLEARING_DOMAIN_ID,
                "epoch_id": blake2b256(b"spoof-epoch"),
                "asset_id": bytes.fromhex(ERG_ASSET_ID),
                "coordinator_pubkey33": nodes[0].bank_pubkey33,  # spoofed! sender is nodes[2]
                "participants": sorted(n.bank_pubkey33 for n in nodes),
                "edges": [],
                "cancellations": [],
            },
            expect_inline_response=True,
        )
    assert spoof_exc.value.status_code == 400
    assert spoof_exc.value.error_code == "E_UNAUTHORIZED"

    _assert_zero_stuck_locks_and_full_integrity(nodes)
