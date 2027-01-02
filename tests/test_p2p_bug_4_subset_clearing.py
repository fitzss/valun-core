"""Multi-Node Subset-Clearing Regression & Adversarial Security Suite for BUG-P2P-4.

Verifies `valun_core/node.py` cross-subset multilateral clearing consensus:
- Nodes that previously cleared in disjoint or partially overlapping subsets (e.g. `{0,1,2}`
  then `{0..4}`, or `{0,1,2}` and `{3,4,5}` then `{0,1,3,4}` then `{0..5}`) MUST NOT livelock
  or abort due to differing full-history local `self.avl_tree` roots.
- Unanimous `CLEAR_PREPARE` -> `CLEAR_COMMIT` verifies a canonical proposal-scoped
  delta/residual commitment (`proposal_delta_commitment`) and proposal-scoped 33-byte Scorex
  AVL+ digest (`proposal_avl_digest33`) across all participating notes, while binding each
  participant's own local simulated `expected_avl_digest33` and preserving full local Scorex
  AVL+ integrity (including prior subset entries and stateless inclusion proofs).
- Security fail-closed tests verify that tampered delta commitments, tampered proposal AVL
  digests, split-brain coordinator payloads under the same `proposal_id`, tampered local AVL
  digests, legacy v1 downgrade proofs, and missing/duplicate prepare proofs are all rejected.
"""

from __future__ import annotations

import copy
import socket
import struct
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from valun_core.cbor import blake2b256, domain_hash_cbor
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
    EnvelopeVerb,
    InvalidSignatureError,
    P2PError,
    PeerCard,
    SignedEnvelope,
)
from valun_core.schnorr import KeyPair, basis_debt_key, schnorr_sign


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
    reserve: int = 100_000,
    outbound_max_retries: int = 2,
    auto_drain_outbox: bool = False,
) -> tuple[ValunNode, KeyPair, KeyPair]:
    owner_kp = KeyPair.from_seed(f"bug-p2p-4-owner-{name}".encode())
    bank_kp = KeyPair.from_seed(f"bug-p2p-4-bank-{name}".encode())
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


def _assert_global_conservation_and_integrity(nodes: list[ValunNode]) -> None:
    total_recv = 0
    total_pay = 0
    for n in nodes:
        integ = n.ledger.verify_integrity()
        assert integ["ok"] is True, f"{n.peer_id} integrity failed: {integ['errors']}"
        assert integ["journal_mode"] == "wal"
        assert n.p2p_store.list_quarantined_peers() == []
        total_recv += n.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}")
        total_pay += n.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}")
    assert total_recv + total_pay == 0, f"conservation violated: recv={total_recv}, pay={total_pay}"


def _assert_avl_pair_value(
    node: ValunNode,
    issuer_pk: bytes,
    holder_pk: bytes,
    expected_atoms: int,
    asset_id: str = ERG_ASSET_ID,
) -> None:
    key = basis_debt_key(issuer_pk, holder_pk, bytes.fromhex(asset_id))
    proof = node.avl_tree.lookup_with_proof(key)
    assert proof.found, f"{node.peer_id} missing AVL entry for pair"
    assert proof.verify(node.avl_digest33), f"{node.peer_id} AVL inclusion proof failed"
    assert int.from_bytes(proof.leaf_value, "big") == expected_atoms


class _ClearCommitPartitionProxy:
    """Minimal loopback TCP proxy that can partition strictly on `CLEAR_COMMIT`."""

    def __init__(self, target_url: str) -> None:
        parsed = urllib.parse.urlsplit(target_url)
        assert parsed.hostname and parsed.port
        self.target_host = parsed.hostname
        self.target_port = int(parsed.port)
        self._lock = threading.Lock()
        self.drop_clear_commit = False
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
                should_drop = self.drop_clear_commit and verb == EnvelopeVerb.CLEAR_COMMIT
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
# 1. Exact Probe 1E Reproduction: Subset {0,1,2} -> Full Cohort {0..4}
# ---------------------------------------------------------------------------


def test_bug_p2p_4_probe_1e_subset_012_then_full_01234_commits_without_livelock(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """Exact Chaos Probe 1E regression: subset `{0,1,2}` clears first (leaving residuals +
    non-empty Scorex AVL+ state on `{0,1,2}` while `{3,4}` still have empty AVL roots), then
    the full 5-node cohort `{0..4}` clears without aborting or livelocking.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"p1e-{i}")[0] for i in range(5)]
    _connect_mesh(nodes)
    maturity_ms = 2_000_000_000_000

    # Round 1: Subset {0, 1, 2} clears A->B 120, B->C 80, C->A 100 (cancels 240; residuals 0->1: 40, 2->0: 20)
    assert nodes[0].issue_and_send_bill(nodes[1].bank_pubkey33, ERG_ASSET_ID, 120, maturity_ms, blake2b256(b"p1e-r1-01"))["accepted"]
    assert nodes[1].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"p1e-r1-12"))["accepted"]
    assert nodes[2].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"p1e-r1-20"))["accepted"]

    r1 = nodes[0].run_multilateral_clearing(
        [nodes[1].bank_pubkey33, nodes[2].bank_pubkey33], ERG_ASSET_ID
    )
    assert r1["committed"] is True
    assert r1["total_cancelled"] == 240
    assert len(r1["proposal_delta_commitment_hex"]) == 64
    assert len(r1["proposal_avl_digest_hex"]) == 66

    # Verify full-history AVL roots diverged between {0,1,2} and {3,4}
    assert nodes[0].avl_digest33 == nodes[1].avl_digest33 == nodes[2].avl_digest33
    assert nodes[3].avl_digest33 == nodes[4].avl_digest33
    assert nodes[0].avl_digest33 != nodes[3].avl_digest33

    # Round 2: Full 5-node cohort {0..4} issues 0->1 (60), 1->2 (100), 2->3 (100), 3->4 (100), 4->0 (100).
    # Together with Round 1 LIVE residuals 0->1 (40) and 2->0 (20), edges are:
    #   0->1: 40 + 60 = 100, 1->2: 100, 2->0: 20, 2->3: 100, 3->4: 100, 4->0: 100.
    # Canonical circulation cancels 100 along 0->1->2->3->4->0 (500 total) or 20 on 0->1->2->0 + 80 on 0->1->2->3->4->0.
    # In fact, total flow out of 0 is capped at 100 (0->1), so max circulation is 100 * 5 = 500 (or 20*3 + 80*5 = 460)!
    # Let's use clean disjoint amounts so the exact canonical solution is unambiguous:
    # 0->1 (60) + residual 0->1 (40) = 100; 1->2 (100); 2->3 (80); 3->4 (80); 4->0 (80); plus residual 2->0 (20)!
    # Total capacity out of 2 = 20 (to 0) + 80 (to 3) = 100 = flow into 2 (from 1->2: 100) = flow 0->1 (100)!
    # So EVERY SINGLE EDGE cancels 100% cleanly!
    assert nodes[0].issue_and_send_bill(nodes[1].bank_pubkey33, ERG_ASSET_ID, 60, maturity_ms, blake2b256(b"p1e-r2-01"))["accepted"]
    assert nodes[1].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"p1e-r2-12"))["accepted"]
    assert nodes[2].issue_and_send_bill(nodes[3].bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"p1e-r2-23"))["accepted"]
    assert nodes[3].issue_and_send_bill(nodes[4].bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"p1e-r2-34"))["accepted"]
    assert nodes[4].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"p1e-r2-40"))["accepted"]

    r2 = nodes[0].run_multilateral_clearing(
        [n.bank_pubkey33 for n in nodes[1:]], ERG_ASSET_ID
    )
    assert r2["committed"] is True, f"BUG-P2P-4 livelock: {r2}"
    assert r2["pending_commit_peers"] == []
    # Total extinguished across all 7 LIVE edges: 40 + 60 + 100 + 20 + 80 + 80 + 80 = 460
    assert r2["total_cancelled"] == 460
    assert r2["residuals"] == []
    assert len(r2["proposal_delta_commitment_hex"]) == 64
    assert len(r2["proposal_avl_digest_hex"]) == 66

    # All 5 nodes have 0 LIVE notes and 0 payable/receivable balances
    for n in nodes:
        assert n.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.LIVE) == []
        assert n.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == 0
        assert n.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 0
        # Verify peer_digests accurately records each peer's actual post-commit local AVL root
        assert r2["peer_digests"][n.bank_pubkey33.hex()] == n.avl_digest_hex

    # Stateless Scorex AVL+ inclusion proofs for every Round 2 participating pair on all 5 nodes
    for n in nodes:
        for i, j in [(0, 1), (1, 2), (2, 0), (2, 3), (3, 4), (4, 0)]:
            _assert_avl_pair_value(n, nodes[i].bank_pubkey33, nodes[j].bank_pubkey33, 0)

    _assert_global_conservation_and_integrity(nodes)


def test_bug_p2p_4_zero_residual_prior_subset_preserves_prior_local_avl_and_allows_fresh_coordinator(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """When Round 1 `{0,1,2}` extinguishes all notes completely (`0` residuals), `(2,0)` is NOT
    part of Round 2 `{0..4}`. Round 2 MUST still commit (including when coordinated by previously
    untouched `node-3`!), preserving Round 1's `(2,0)` entry on `{0,1,2}` while `{3,4}` hold only
    Round 2's 5 entries (distinct full-history roots, unanimous proposal-scoped commitment).
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"zr-{i}")[0] for i in range(5)]
    _connect_mesh(nodes)
    maturity_ms = 2_000_000_000_000

    # Round 1: {0, 1, 2} exact 100/100/100 cycle -> 0 residuals
    assert nodes[0].issue_and_send_bill(nodes[1].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"zr-r1-01"))["accepted"]
    assert nodes[1].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"zr-r1-12"))["accepted"]
    assert nodes[2].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"zr-r1-20"))["accepted"]
    r1 = nodes[0].run_multilateral_clearing([nodes[1].bank_pubkey33, nodes[2].bank_pubkey33], ERG_ASSET_ID)
    assert r1["committed"] is True and r1["total_cancelled"] == 300

    # Round 2: {0..4} 5-node ring (50, 70, 50, 60, 50) coordinated by previously untouched node-3!
    # Notice pair (2, 0) is NOT in Round 2 at all.
    assert nodes[0].issue_and_send_bill(nodes[1].bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"zr-r2-01"))["accepted"]
    assert nodes[1].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 70, maturity_ms, blake2b256(b"zr-r2-12"))["accepted"]
    assert nodes[2].issue_and_send_bill(nodes[3].bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"zr-r2-23"))["accepted"]
    assert nodes[3].issue_and_send_bill(nodes[4].bank_pubkey33, ERG_ASSET_ID, 60, maturity_ms, blake2b256(b"zr-r2-34"))["accepted"]
    assert nodes[4].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"zr-r2-40"))["accepted"]

    r2 = nodes[3].run_multilateral_clearing(
        [nodes[0].bank_pubkey33, nodes[1].bank_pubkey33, nodes[2].bank_pubkey33, nodes[4].bank_pubkey33],
        ERG_ASSET_ID,
    )
    assert r2["committed"] is True
    assert r2["total_cancelled"] == 250  # 50 * 5

    # Local full-history AVL roots: {0,1,2} agree (6 entries) != {3,4} agree (5 entries)
    assert nodes[0].avl_digest33 == nodes[1].avl_digest33 == nodes[2].avl_digest33
    assert nodes[3].avl_digest33 == nodes[4].avl_digest33
    assert nodes[0].avl_digest33 != nodes[3].avl_digest33

    # Verify Round 2's proposal_avl_digest33 matches {3,4}'s fresh tree (since {3,4} had empty prior history!)
    assert r2["proposal_avl_digest33"] == nodes[3].avl_digest33

    # Verify Round 1's untouched key (2, 0) is STILL preserved & verifiable on {0,1,2}
    k_20 = basis_debt_key(nodes[2].bank_pubkey33, nodes[0].bank_pubkey33, bytes.fromhex(ERG_ASSET_ID))
    for n in nodes[:3]:
        _assert_avl_pair_value(n, nodes[2].bank_pubkey33, nodes[0].bank_pubkey33, 0)
    for n in nodes[3:]:
        assert n.avl_tree.lookup_with_proof(k_20).found is False

    # Verify ALL 5 nodes hold exact verified AVL residuals for all 5 Round 2 edges
    expected_r2_pairs = [(0, 1, 0), (1, 2, 20), (2, 3, 0), (3, 4, 10), (4, 0, 0)]
    for n in nodes:
        for i, j, rem in expected_r2_pairs:
            _assert_avl_pair_value(n, nodes[i].bank_pubkey33, nodes[j].bank_pubkey33, rem)
        assert r2["peer_digests"][n.bank_pubkey33.hex()] == n.avl_digest_hex

    _assert_global_conservation_and_integrity(nodes)


# ---------------------------------------------------------------------------
# 2. Multi-Subset Composition: {0,1,2} + {3,4,5} -> {0,1,3,4} -> {0..5}
# ---------------------------------------------------------------------------


def test_bug_p2p_4_disjoint_subsets_then_bridge_subset_then_full_six_node_union(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """Two completely disjoint subsets `{0,1,2}` and `{3,4,5}` clear independently, followed by
    an overlapping bridge subset `{0,1,3,4}`, yielding 4 distinct full-history local AVL roots
    across the 6 nodes (`{0,1}`, `{2}`, `{3,4}`, `{5}`), and then a full 6-node clearing `{0..5}`
    commits cleanly with exact accounting conservation and verified local AVL proofs everywhere.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"six-{i}")[0] for i in range(6)]
    _connect_mesh(nodes)
    maturity_ms = 2_000_000_000_000

    # Round 1a: Disjoint subset {0, 1, 2} -> cancels 80*3=240; leaves 0->1 (40) and 2->0 (20)
    assert nodes[0].issue_and_send_bill(nodes[1].bank_pubkey33, ERG_ASSET_ID, 120, maturity_ms, blake2b256(b"six-1a-01"))["accepted"]
    assert nodes[1].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"six-1a-12"))["accepted"]
    assert nodes[2].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"six-1a-20"))["accepted"]
    r1a = nodes[0].run_multilateral_clearing([nodes[1].bank_pubkey33, nodes[2].bank_pubkey33], ERG_ASSET_ID)
    assert r1a["committed"] is True and r1a["total_cancelled"] == 240

    # Round 1b: Disjoint subset {3, 4, 5} -> cancels 90*3=270; leaves 3->4 (60) and 5->3 (20)
    assert nodes[3].issue_and_send_bill(nodes[4].bank_pubkey33, ERG_ASSET_ID, 150, maturity_ms, blake2b256(b"six-1b-34"))["accepted"]
    assert nodes[4].issue_and_send_bill(nodes[5].bank_pubkey33, ERG_ASSET_ID, 90, maturity_ms, blake2b256(b"six-1b-45"))["accepted"]
    assert nodes[5].issue_and_send_bill(nodes[3].bank_pubkey33, ERG_ASSET_ID, 110, maturity_ms, blake2b256(b"six-1b-53"))["accepted"]
    r1b = nodes[3].run_multilateral_clearing([nodes[4].bank_pubkey33, nodes[5].bank_pubkey33], ERG_ASSET_ID)
    assert r1b["committed"] is True and r1b["total_cancelled"] == 270

    assert nodes[0].avl_digest33 != nodes[3].avl_digest33

    # Round 2: Overlapping bridge subset {0, 1, 3, 4} reuses residuals 0->1 (40) and 3->4 (60)
    assert nodes[1].issue_and_send_bill(nodes[3].bank_pubkey33, ERG_ASSET_ID, 40, maturity_ms, blake2b256(b"six-2-13"))["accepted"]
    assert nodes[4].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 40, maturity_ms, blake2b256(b"six-2-40"))["accepted"]
    r2 = nodes[1].run_multilateral_clearing(
        [nodes[0].bank_pubkey33, nodes[3].bank_pubkey33, nodes[4].bank_pubkey33], ERG_ASSET_ID
    )
    assert r2["committed"] is True and r2["total_cancelled"] == 160  # 40*4; leaves 3->4 (20)

    # Confirm 4 distinct full-history local AVL roots across the 6 nodes before Round 3!
    distinct_roots_before_r3 = {n.avl_digest33 for n in nodes}
    assert len(distinct_roots_before_r3) == 4
    assert nodes[0].avl_digest33 == nodes[1].avl_digest33
    assert nodes[3].avl_digest33 == nodes[4].avl_digest33
    assert len({nodes[0].avl_digest33, nodes[2].avl_digest33, nodes[3].avl_digest33, nodes[5].avl_digest33}) == 4

    # Round 3: Full 6-node union {0..5} extinguishes ALL remaining residuals (2->0: 20, 5->3: 20, 3->4: 20)
    # via 0->5 (20) and 4->2 (20), plus a fresh 6-node ring of 30 around 0->1->2->3->4->5->0!
    assert nodes[0].issue_and_send_bill(nodes[5].bank_pubkey33, ERG_ASSET_ID, 20, maturity_ms, blake2b256(b"six-3-05"))["accepted"]
    assert nodes[4].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 20, maturity_ms, blake2b256(b"six-3-42"))["accepted"]
    for i in range(6):
        j = (i + 1) % 6
        assert nodes[i].issue_and_send_bill(
            nodes[j].bank_pubkey33, ERG_ASSET_ID, 30, maturity_ms, blake2b256(f"six-3-ring-{i}{j}".encode())
        )["accepted"]

    r3 = nodes[5].run_multilateral_clearing(
        [n.bank_pubkey33 for n in nodes[:5]], ERG_ASSET_ID
    )
    assert r3["committed"] is True
    # 5-cycle (2->0->5->3->4->2 @ 20 = 100) + 6-cycle (0->1->2->3->4->5->0 @ 30 = 180) = 280
    assert r3["total_cancelled"] == 280
    assert r3["residuals"] == []

    for n in nodes:
        assert n.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.LIVE) == []
        assert n.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == 0
        assert n.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 0
        # Every Round 3 pair verified in local Scorex AVL+ on all 6 nodes
        for i, j in [(2, 0), (0, 5), (5, 3), (3, 4), (4, 2), (0, 1), (1, 2), (2, 3), (4, 5), (5, 0)]:
            _assert_avl_pair_value(n, nodes[i].bank_pubkey33, nodes[j].bank_pubkey33, 0)

    # Prior subset entries not in Round 3 (e.g. 1->3 and 4->0 from Round 2) remain intact on {0,1,3,4}
    for idx in (0, 1, 3, 4):
        _assert_avl_pair_value(nodes[idx], nodes[1].bank_pubkey33, nodes[3].bank_pubkey33, 0)
        _assert_avl_pair_value(nodes[idx], nodes[4].bank_pubkey33, nodes[0].bank_pubkey33, 0)

    _assert_global_conservation_and_integrity(nodes)


# ---------------------------------------------------------------------------
# 3. Crash-Restart, Delayed CLEAR_COMMIT Replay & Concurrent Disjoint Commit
# ---------------------------------------------------------------------------


def test_bug_p2p_4_crash_restart_and_clear_commit_replay_with_concurrent_disjoint_subset(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """Tests three subtle interactions together:
    1. Subset `{0,1,2}` clears, then `node-0` crashes and restarts from SQLite WAL on disk
       (verifying local AVL snapshot preservation across restart).
    2. Next, `{0,1,2}` runs Proposal P1 while `CLEAR_COMMIT` to `node-0` is partitioned by a TCP
       proxy (`node-1` and `node-2` commit P1; `node-0` remains `COMMIT_PENDING` for P1).
    3. While P1's `CLEAR_COMMIT` to `node-0` is still in flight, `node-0` participates in and
       commits a disjoint Proposal P2 with `{0,3,4}` (mutating `node-0`'s local `self.avl_tree`
       between P1 PREPARE and P1 COMMIT!).
    4. Partition heals and `node-1.drain_pending_clear_commits()` replays P1's exact persisted
       `CLEAR_COMMIT` to `node-0` -> MUST commit cleanly without false `E_AVL_DIGEST_MISMATCH`,
       preserving BOTH P1 and P2 AVL entries on `node-0`!
    """
    node_0, owner_0, bank_0 = _spawn_node(cleanup, tmp_path, "conc-0")
    node_1, _, _ = _spawn_node(cleanup, tmp_path, "conc-1", outbound_max_retries=1)
    node_2, _, _ = _spawn_node(cleanup, tmp_path, "conc-2")
    node_3, _, _ = _spawn_node(cleanup, tmp_path, "conc-3")
    node_4, _, _ = _spawn_node(cleanup, tmp_path, "conc-4")
    _connect_mesh([node_0, node_1, node_2, node_3, node_4])
    maturity_ms = 2_000_000_000_000

    # Round 1: {0, 1, 2} clears cleanly
    assert node_0.issue_and_send_bill(node_1.bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"conc-r1-01"))["accepted"]
    assert node_1.issue_and_send_bill(node_2.bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"conc-r1-12"))["accepted"]
    assert node_2.issue_and_send_bill(node_0.bank_pubkey33, ERG_ASSET_ID, 50, maturity_ms, blake2b256(b"conc-r1-20"))["accepted"]
    r1 = node_0.run_multilateral_clearing([node_1.bank_pubkey33, node_2.bank_pubkey33], ERG_ASSET_ID)
    assert r1["committed"] is True and r1["total_cancelled"] == 150

    # Crash & restart node_0 strictly from SQLite WAL on disk
    snap_before = node_0.export_portable_snapshot()
    db_0 = node_0.db_path
    node_0.stop()
    cleanup.remove(node_0)

    node_0 = ValunNode.restart_from_disk(
        db_0,
        owner_pubkey=owner_0.pubkey,
        bank_keypair=bank_0,
        host="127.0.0.1",
        port=0,
        mainnet_client=_offline_mainnet(),
        auto_drain_outbox=False,
    )
    cleanup.append(node_0)
    snap_after = node_0.export_portable_snapshot()
    assert snap_after["snapshot_hash"] == snap_before["snapshot_hash"]
    assert snap_after["avl_digest_hex"] == snap_before["avl_digest_hex"]

    # Route node_1 -> node_0 through partition proxy; direct PeerCard for everyone else
    proxy_10 = _ClearCommitPartitionProxy(node_0.endpoint_url)
    cleanup.append(proxy_10)
    orig_card_0 = node_0.get_peer_card()
    proxied_card_0 = PeerCard(
        peer_id=orig_card_0.peer_id,
        bank_pubkey33=orig_card_0.bank_pubkey33,
        endpoint_url=proxy_10.endpoint_url,
        capabilities=orig_card_0.capabilities,
        created_at=orig_card_0.created_at,
        pq_hybrid_pubkey=orig_card_0.pq_hybrid_pubkey,
    ).sign(bank_0)
    node_1.register_peer(proxied_card_0)
    for peer in (node_2, node_3, node_4):
        peer.register_peer(node_0.get_peer_card())

    # Issue P1 cycle on {0, 1, 2} (60 each) AND disjoint P2 cycle on {0, 3, 4} (75 each)
    assert node_0.issue_and_send_bill(node_1.bank_pubkey33, ERG_ASSET_ID, 60, maturity_ms, blake2b256(b"conc-p1-01"))["accepted"]
    assert node_1.issue_and_send_bill(node_2.bank_pubkey33, ERG_ASSET_ID, 60, maturity_ms, blake2b256(b"conc-p1-12"))["accepted"]
    assert node_2.issue_and_send_bill(node_0.bank_pubkey33, ERG_ASSET_ID, 60, maturity_ms, blake2b256(b"conc-p1-20"))["accepted"]

    assert node_0.issue_and_send_bill(node_3.bank_pubkey33, ERG_ASSET_ID, 75, maturity_ms, blake2b256(b"conc-p2-03"))["accepted"]
    assert node_3.issue_and_send_bill(node_4.bank_pubkey33, ERG_ASSET_ID, 75, maturity_ms, blake2b256(b"conc-p2-34"))["accepted"]
    assert node_4.issue_and_send_bill(node_0.bank_pubkey33, ERG_ASSET_ID, 75, maturity_ms, blake2b256(b"conc-p2-40"))["accepted"]

    # Partition node_1 -> node_0 on CLEAR_COMMIT so P1 commits on {1,2} while node_0 stays COMMIT_PENDING
    proxy_10.drop_clear_commit = True
    p1 = node_1.run_multilateral_clearing([node_0.bank_pubkey33, node_2.bank_pubkey33], ERG_ASSET_ID)
    assert p1["committed"] is True and p1["total_cancelled"] == 180
    assert p1["pending_commit_peers"] == [node_0.bank_pubkey33.hex()]
    assert len(node_0.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.COMMIT_PENDING)) == 2

    # While P1's CLEAR_COMMIT to node_0 is delayed, commit disjoint P2 on {0, 3, 4}!
    # This updates node_0's local self.avl_tree AFTER node_0 prepared P1.
    p2 = node_0.run_multilateral_clearing([node_3.bank_pubkey33, node_4.bank_pubkey33], ERG_ASSET_ID)
    assert p2["committed"] is True and p2["total_cancelled"] == 225
    assert p2["pending_commit_peers"] == []

    # Heal partition & replay P1's exact persisted CLEAR_COMMIT to node_0!
    proxy_10.drop_clear_commit = False
    drain = node_1.drain_pending_clear_commits()
    assert drain["pending_count"] == 0
    assert len(drain["delivered"]) == 1
    assert drain["delivered"][0]["proposal_id"] == p1["proposal_id"]

    # Verify node_0 committed BOTH P1 and P2, preserving all 6 bilateral AVL entries!
    assert node_0.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.LIVE) == []
    assert node_0.list_notes(asset_id=ERG_ASSET_ID, state=NoteState.COMMIT_PENDING) == []
    for a, b in [(node_0, node_1), (node_1, node_2), (node_2, node_0), (node_0, node_3), (node_3, node_4), (node_4, node_0)]:
        _assert_avl_pair_value(node_0, a.bank_pubkey33, b.bank_pubkey33, 0)

    _assert_global_conservation_and_integrity([node_0, node_1, node_2, node_3, node_4])


# ---------------------------------------------------------------------------
# 4. Adversarial Security Tests (Fail-Closed Commitment Verification)
# ---------------------------------------------------------------------------


def _build_three_node_prepared_state(
    tmp_path: Path, cleanup: list[Any], prefix: str
) -> tuple[list[ValunNode], list[KeyPair], dict[str, Any], dict[bytes, dict[str, Any]], dict[str, Any]]:
    """Create 3 connected nodes, issue a 100/80/90 cycle, prepare all 3 locally, and return
    `(nodes, bank_kps, proposal_payload, preps_by_pk, valid_commit_payload)`.
    """
    spawned = [_spawn_node(cleanup, tmp_path, f"{prefix}-{i}") for i in range(3)]
    nodes = [s[0] for s in spawned]
    bank_kps = [s[2] for s in spawned]
    _connect_mesh(nodes)
    maturity_ms = 2_000_000_000_000

    r01 = nodes[0].issue_and_send_bill(nodes[1].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(f"{prefix}-01".encode()))
    r12 = nodes[1].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(f"{prefix}-12".encode()))
    r20 = nodes[2].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 90, maturity_ms, blake2b256(f"{prefix}-20".encode()))
    assert r01["accepted"] and r12["accepted"] and r20["accepted"]

    # Abort cleanly after unanimous PREPARE so all 3 nodes hold PREPARED proposals + signed locks
    stalled = nodes[0].run_multilateral_clearing(
        [nodes[1].bank_pubkey33, nodes[2].bank_pubkey33],
        ERG_ASSET_ID,
        simulate_abort_after_prepare=True,
    )
    assert stalled["committed"] is False and stalled["prepared"] is True
    pid_hex = stalled["proposal_id"]

    from valun_core.cbor import cbor_decode

    with nodes[0].ledger._lock:
        row = nodes[0].ledger._conn.execute(
            "SELECT proposal_cbor FROM node_clearing_proposals WHERE proposal_id = ?",
            (pid_hex,),
        ).fetchone()
    proposal_payload = cbor_decode(bytes(row["proposal_cbor"]))

    avl_updates = nodes[0]._compute_proposal_avl_updates(proposal_payload)
    prop_avl33 = nodes[0]._compute_proposal_avl_digest33(avl_updates)
    delta_commit = nodes[0]._compute_proposal_delta_commitment(
        proposal_payload, avl_updates=avl_updates, proposal_avl_digest33=prop_avl33
    )

    # Reconstruct valid v2 prepare proofs signed by each node's real bank key
    preps_by_pk: dict[bytes, dict[str, Any]] = {}
    pid_bytes = bytes.fromhex(pid_hex)
    for node, bkp in zip(nodes, bank_kps):
        local_avl = node._simulate_avl_digest_with(avl_updates)
        prep_digest = domain_hash_cbor(
            "valun/p2p/clear-prepare/2",
            [pid_bytes, node.bank_pubkey33, delta_commit, prop_avl33, local_avl],
        )
        sig = schnorr_sign(prep_digest, bkp.secret_bytes, bkp.pubkey)
        preps_by_pk[node.bank_pubkey33] = {
            "peer_pubkey33": node.bank_pubkey33,
            "proposal_delta_commitment": delta_commit,
            "proposal_avl_digest33": prop_avl33,
            "expected_avl_digest33": local_avl,
            "prepare_digest": prep_digest,
            "prepare_signature65": sig,
        }

    all_pks = sorted(n.bank_pubkey33 for n in nodes)
    valid_commit = {
        "proposal_id": pid_bytes,
        "epoch_id": proposal_payload["epoch_id"],
        "asset_id": proposal_payload["asset_id"],
        "proposal_delta_commitment": delta_commit,
        "proposal_avl_digest33": prop_avl33,
        "prepare_proofs": [preps_by_pk[pk] for pk in all_pks],
    }
    return nodes, bank_kps, proposal_payload, preps_by_pk, valid_commit


def test_bug_p2p_4_security_rejects_tampered_commitments_downgrades_and_split_brain(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """Fail-closed adversarial checks on proposal-scoped delta/residual commitments."""
    nodes, bank_kps, proposal_payload, preps_by_pk, valid_commit = _build_three_node_prepared_state(
        tmp_path, cleanup, "sec"
    )
    target = nodes[0]
    pid_bytes = valid_commit["proposal_id"]
    kp_by_pk = {n.bank_pubkey33: kp for n, kp in zip(nodes, bank_kps)}
    peer_pk = nodes[1].bank_pubkey33
    peer_kp = kp_by_pk[peer_pk]

    entries_before = target.ledger.verify_integrity()["journal_entries"]
    avl_before = target.avl_digest33

    # (a) Rogue peer validly signs a tampered `proposal_delta_commitment` -> rejected E_PROPOSAL_DELTA_MISMATCH
    bad_delta_commit = copy.deepcopy(valid_commit)
    bad_delta = blake2b256(b"tampered-proposal-delta")
    for pr in bad_delta_commit["prepare_proofs"]:
        if pr["peer_pubkey33"] == peer_pk:
            pr["proposal_delta_commitment"] = bad_delta
            d = domain_hash_cbor(
                "valun/p2p/clear-prepare/2",
                [pid_bytes, peer_pk, bad_delta, pr["proposal_avl_digest33"], pr["expected_avl_digest33"]],
            )
            pr["prepare_digest"] = d
            pr["prepare_signature65"] = schnorr_sign(d, peer_kp.secret_bytes, peer_kp.pubkey)
    with pytest.raises(P2PError) as exc_a:
        target._apply_clear_commit_local(bad_delta_commit)
    assert exc_a.value.error_code == "E_PROPOSAL_DELTA_MISMATCH"

    # (b) Rogue peer validly signs a tampered `proposal_avl_digest33` -> rejected E_AVL_DIGEST_MISMATCH
    bad_prop_avl_commit = copy.deepcopy(valid_commit)
    bad_prop_avl = b"\xaa" * 33
    for pr in bad_prop_avl_commit["prepare_proofs"]:
        if pr["peer_pubkey33"] == peer_pk:
            pr["proposal_avl_digest33"] = bad_prop_avl
            d = domain_hash_cbor(
                "valun/p2p/clear-prepare/2",
                [pid_bytes, peer_pk, pr["proposal_delta_commitment"], bad_prop_avl, pr["expected_avl_digest33"]],
            )
            pr["prepare_digest"] = d
            pr["prepare_signature65"] = schnorr_sign(d, peer_kp.secret_bytes, peer_kp.pubkey)
    with pytest.raises(P2PError) as exc_b:
        target._apply_clear_commit_local(bad_prop_avl_commit)
    assert exc_b.value.error_code == "E_AVL_DIGEST_MISMATCH"

    # (c) Tampered `expected_avl_digest33` without re-signing -> InvalidSignatureError
    bad_sig_commit = copy.deepcopy(valid_commit)
    for pr in bad_sig_commit["prepare_proofs"]:
        if pr["peer_pubkey33"] == peer_pk:
            pr["expected_avl_digest33"] = b"\xbb" * 33
    with pytest.raises(InvalidSignatureError):
        target._apply_clear_commit_local(bad_sig_commit)

    # (d) Self prepare proof re-signed with wrong local `expected_avl_digest33` -> E_AVL_DIGEST_MISMATCH
    bad_self_avl_commit = copy.deepcopy(valid_commit)
    wrong_local_avl = b"\xcc" * 33
    for pr in bad_self_avl_commit["prepare_proofs"]:
        if pr["peer_pubkey33"] == target.bank_pubkey33:
            pr["expected_avl_digest33"] = wrong_local_avl
            d = domain_hash_cbor(
                "valun/p2p/clear-prepare/2",
                [pid_bytes, target.bank_pubkey33, pr["proposal_delta_commitment"], pr["proposal_avl_digest33"], wrong_local_avl],
            )
            pr["prepare_digest"] = d
            pr["prepare_signature65"] = schnorr_sign(
                d, kp_by_pk[target.bank_pubkey33].secret_bytes, target.bank_pubkey33
            )
    with pytest.raises(P2PError) as exc_d:
        target._apply_clear_commit_local(bad_self_avl_commit)
    assert exc_d.value.error_code == "E_AVL_DIGEST_MISMATCH"

    # (e) Legacy v1 downgrade proof (clear-prepare/1 without proposal-scoped fields) -> rejected!
    v1_commit = copy.deepcopy(valid_commit)
    for pr in v1_commit["prepare_proofs"]:
        if pr["peer_pubkey33"] == peer_pk:
            v1_digest = domain_hash_cbor(
                "valun/p2p/clear-prepare/1",
                [pid_bytes, peer_pk, pr["expected_avl_digest33"]],
            )
            pr.pop("proposal_delta_commitment")
            pr.pop("proposal_avl_digest33")
            pr["prepare_digest"] = v1_digest
            pr["prepare_signature65"] = schnorr_sign(v1_digest, peer_kp.secret_bytes, peer_kp.pubkey)
            assert target._verify_prepare_proof(pid_bytes, peer_pk, pr) is False
    with pytest.raises(InvalidSignatureError):
        target._apply_clear_commit_local(v1_commit)

    # (f) Missing participant proof -> InvalidSignatureError
    missing_proof_commit = copy.deepcopy(valid_commit)
    missing_proof_commit["prepare_proofs"] = [
        pr for pr in missing_proof_commit["prepare_proofs"] if pr["peer_pubkey33"] != peer_pk
    ]
    with pytest.raises(InvalidSignatureError):
        target._apply_clear_commit_local(missing_proof_commit)

    # (g) Duplicate participant proof -> E_DUPLICATE_PROOF
    dup_proof_commit = copy.deepcopy(valid_commit)
    dup_proof_commit["prepare_proofs"].append(copy.deepcopy(dup_proof_commit["prepare_proofs"][0]))
    with pytest.raises(P2PError) as exc_g:
        target._apply_clear_commit_local(dup_proof_commit)
    assert exc_g.value.error_code == "E_DUPLICATE_PROOF"

    # (h) Top-level tampered `proposal_delta_commitment` -> E_PROPOSAL_DELTA_MISMATCH
    bad_top_delta = copy.deepcopy(valid_commit)
    bad_top_delta["proposal_delta_commitment"] = blake2b256(b"wrong-top-delta")
    with pytest.raises(P2PError) as exc_h:
        target._apply_clear_commit_local(bad_top_delta)
    assert exc_h.value.error_code == "E_PROPOSAL_DELTA_MISMATCH"

    # (i) Split-brain proposal payload with same `proposal_id` (mutated cancellation on one edge)
    # produces a strictly DIFFERENT `proposal_delta_commitment`!
    split_payload = copy.deepcopy(proposal_payload)
    split_payload["cancellations"][0][1] = max(0, int(split_payload["cancellations"][0][1]) - 1)
    split_delta = target._compute_proposal_delta_commitment(split_payload)
    assert split_delta != valid_commit["proposal_delta_commitment"]

    # Zero side effects across all 8 rejected attacks!
    assert target.ledger.verify_integrity()["journal_entries"] == entries_before
    assert target.avl_digest33 == avl_before

    # Genuine commit STILL succeeds cleanly after all rejected attempts!
    for n in nodes:
        res = n._apply_clear_commit_local(valid_commit)
        assert res["status"] == "OK"
        assert res["proposal_delta_commitment_hex"] == valid_commit["proposal_delta_commitment"].hex()
        assert res["proposal_avl_digest_hex"] == valid_commit["proposal_avl_digest33"].hex()
    _assert_global_conservation_and_integrity(nodes)


def test_bug_p2p_4_coordinator_aborts_cleanly_when_peer_returns_divergent_delta_commitment(
    tmp_path: Path, cleanup: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """If a rogue/buggy peer returns a validly signed `CLEAR_PREPARE` over a divergent
    `proposal_delta_commitment`, the coordinator MUST abort cleanly (`committed=False, aborted=True`)
    and MUST NOT commit locally or emit `CLEAR_COMMIT`.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"rogue-{i}")[0] for i in range(3)]
    _connect_mesh(nodes)
    maturity_ms = 2_000_000_000_000

    assert nodes[0].issue_and_send_bill(nodes[1].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"rog-01"))["accepted"]
    assert nodes[1].issue_and_send_bill(nodes[2].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"rog-12"))["accepted"]
    assert nodes[2].issue_and_send_bill(nodes[0].bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"rog-20"))["accepted"]

    # Monkeypatch nodes[2]._compute_proposal_delta_commitment to return a forged commitment
    # while still signing a cryptographically valid CLEAR_PREPARE proof with its real key!
    orig_compute = nodes[2]._compute_proposal_delta_commitment

    def _forged_delta(*args: Any, **kwargs: Any) -> bytes:
        return blake2b256(b"rogue-peer-forged-delta:" + orig_compute(*args, **kwargs))

    monkeypatch.setattr(nodes[2], "_compute_proposal_delta_commitment", _forged_delta)

    avl_before = [n.avl_digest33 for n in nodes]
    res = nodes[0].run_multilateral_clearing([nodes[1].bank_pubkey33, nodes[2].bank_pubkey33], ERG_ASSET_ID)
    assert res["committed"] is False
    assert res["aborted"] is True
    assert res["total_cancelled"] == 0
    # All 3 peers prepared (none threw transport error), yet unanimous proposal delta gate blocked commit!
    assert res["aborted_peers"] == []
    assert len(res["prepared_participants"]) == 3
    # No node committed or altered its local AVL tree
    assert [n.avl_digest33 for n in nodes] == avl_before
    _assert_global_conservation_and_integrity(nodes)


# ---------------------------------------------------------------------------
# 5. Identical-History Full Cohort Still Converges to One Unique 33B AVL Root
# ---------------------------------------------------------------------------


def test_bug_p2p_4_identical_history_five_node_cohort_converges_to_single_avl_digest(
    tmp_path: Path, cleanup: list[Any]
) -> None:
    """When all 5 nodes participate together across multiple consecutive rounds, they MUST still
    converge to ONE byte-identical 33-byte full-history Scorex AVL+ digest every round.
    """
    nodes = [_spawn_node(cleanup, tmp_path, f"eq-{i}")[0] for i in range(5)]
    _connect_mesh(nodes)
    maturity_ms = 2_000_000_000_000

    for rnd in range(1, 4):
        for i in range(5):
            j = (i + 1) % 5
            amt = 50 * rnd + (10 if i == 0 else 0)
            assert nodes[i].issue_and_send_bill(
                nodes[j].bank_pubkey33,
                ERG_ASSET_ID,
                amt,
                maturity_ms,
                blake2b256(f"eq-r{rnd}-{i}{j}".encode()),
            )["accepted"]

        coord = nodes[(rnd - 1) % 5]
        peers = [n.bank_pubkey33 for n in nodes if n is not coord]
        res = coord.run_multilateral_clearing(peers, ERG_ASSET_ID)
        assert res["committed"] is True
        assert res["pending_commit_peers"] == []
        # All 5 nodes converge to one unique 33-byte full-history AVL+ root!
        digests = {n.avl_digest33 for n in nodes}
        assert len(digests) == 1
        assert len(set(res["peer_digests"].values())) == 1
        assert res["avl_digest33"] == nodes[0].avl_digest33

    # Residual 0->1 accumulated 10 per round = 30 total; all other ring edges = 0
    for n in nodes:
        _assert_avl_pair_value(n, nodes[0].bank_pubkey33, nodes[1].bank_pubkey33, 30)
        for i in range(1, 5):
            _assert_avl_pair_value(n, nodes[i].bank_pubkey33, nodes[(i + 1) % 5].bank_pubkey33, 0)
    _assert_global_conservation_and_integrity(nodes)
