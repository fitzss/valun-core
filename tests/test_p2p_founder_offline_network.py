"""Live Multi-Node Founder-Offline P2P Acceptance Suite (`valun_core.p2p` + `valun_core.node`).

Spins up real `ValunNode` HTTP servers on `127.0.0.1:<ephemeral>` with isolated temp SQLite WAL
databases and isolated secp256k1 keypairs proving:
1. 3-Node Live Commercial Trade & Multilateral Adverse Clearing (`A->B 120`, `B->C 80`, `C->A 100`):
   unanimous `PROPOSE -> PREPARE -> COMMIT` extinguishes `240` (`80` per edge), leaving exact
   residuals `40 / 0 / 20`, balanced SQLite WAL double-entry journals on all 3 nodes, and
   byte-identical 33-byte Scorex AVL+ clearing digests with verifiable inclusion proofs.
2. Live Secondary Par-vs-Wildcat Refusal Over P2P: unknown wildcat (`0` reserves, `0` history)
   receives `0 bps` / `NO_BID` quote and automatic signed `DECLINE`; backed & disciplined issuers
   quote and clear at `10,000 bps` (PAR).
3. Crash & Restart Recovery: stop Node B mid-session while holding active signed clearing locks
   (`authorization_released=1`), restart from its SQLite WAL DB on disk, prove 100% portable
   snapshot preservation, wall-clock non-timeout lock safety, and `refresh_stalled_clearing`
   recovery followed by full clearing completion.
4. 10,000 Duplicate Envelope Replay Test: replay the exact same signed `OFFER` and `ACCEPT`
   envelopes 10,000 times each (in-process batch + live HTTP) -> 0 duplicate notes or journal rows.
5. Live Equivocation Detection -> Local Quarantine: conflicting validly signed envelopes at the
   same `seq` trigger automatic `PeerEquivocationProof` creation, durable SQLite `quarantined_peers`
   persistence, refusal of subsequent traffic, and `FAULT_PROOF` gossip quarantine on peers.
6. Live `$0`-Capital 4th Node (`Node D`) Financed via Competing Acceptance House (`House H`):
   Node D starts with `0` reserves, completes real `valun-real-bill/1` delivery, House H locks
   `FIFO-INTERVAL-1` guarantee, Node D settles profitable proceeds with `0` upfront capital.
"""

from __future__ import annotations

import http.client
import urllib.parse
from pathlib import Path

import pytest

from valun_core.acceptance_house import (
    AcceptanceCircuit,
    CircuitPolicy,
    PROOF_ACCEPTANCE,
)
from valun_core.cbor import blake2b256, domain_hash_cbor
from valun_core.discounting import ClearingObservation
from valun_core.ledger import (
    ALL_KNOWN_OPS,
    AssetPolicyLimit,
    ERG_ASSET_ID,
    NoteState,
    OwnerMandate,
    SignedLockSafetyError,
)
from valun_core.node import ValunNode
from valun_core.p2p import (
    CBOR_CONTENT_TYPE,
    DirectPeerTransport,
    EnvelopeSizeError,
    EnvelopeVerb,
    InvalidSignatureError,
    MAX_ENVELOPE_BYTES,
    P2PRejectedError,
    PeerCard,
    SignedEnvelope,
    ZERO_HASH32,
)
from valun_core.real_bill import (
    DeliveryClass,
    DeliveryReceipt,
    Facility,
    SignedReceiptEnvelope,
    VerificationProfile,
    WitnessAttestation,
    WitnessPolicy,
)
from valun_core.schnorr import KeyPair, basis_debt_key


# ---------------------------------------------------------------------------
# Test Helpers
# ---------------------------------------------------------------------------


def _make_mandate(
    owner_kp: KeyPair,
    bank_kp: KeyPair,
    *,
    seq: int = 1,
    max_single: int = 1_000_000,
    max_outstanding: int = 5_000_000,
    max_24h: int = 10_000_000,
    unsecured_incoming_max: int = 0,
    house_endorse_authorized: bool = False,
) -> OwnerMandate:
    m = OwnerMandate(
        mandate_seq=seq,
        owner_pubkey=owner_kp.pubkey,
        bank_pubkey=bank_kp.pubkey,
        asset_limits=(
            AssetPolicyLimit(
                asset_id=ERG_ASSET_ID,
                max_single_atoms=max_single,
                max_outstanding_atoms=max_outstanding,
                max_rolling_24h_atoms=max_24h,
                reserve_floor_atoms=0,
                max_fee_atoms=10_000,
            ),
        ),
        unsecured_incoming_max=unsecured_incoming_max,
        allowed_ops=tuple(sorted(ALL_KNOWN_OPS)),
        frozen=False,
        house_endorse_authorized=house_endorse_authorized,
        effective_at=1_765_500_000,
    )
    return m.sign(owner_kp)


def _spawn_node(
    nodes_to_stop: list[ValunNode],
    tmp_path: Path,
    name: str,
    *,
    reserve: int = 0,
    unsecured_incoming_max: int = 0,
    house_endorse_authorized: bool = False,
    acceptance_circuit: AcceptanceCircuit | None = None,
    house_profile=None,
) -> tuple[ValunNode, KeyPair, KeyPair]:
    owner_kp = KeyPair.from_seed(f"owner-{name}".encode())
    bank_kp = KeyPair.from_seed(f"bank-{name}".encode())
    db_path = tmp_path / f"{name}.sqlite3"
    node = ValunNode(
        peer_id=name,
        db_path=db_path,
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=bank_kp,
        host="127.0.0.1",
        port=0,
        acceptance_circuit=acceptance_circuit,
        house_profile=house_profile,
    )
    nodes_to_stop.append(node)
    node.install_mandate(
        _make_mandate(
            owner_kp,
            bank_kp,
            seq=1,
            unsecured_incoming_max=unsecured_incoming_max,
            house_endorse_authorized=house_endorse_authorized,
        )
    )
    if reserve > 0:
        node.fund_reserve(ERG_ASSET_ID, reserve, ref_id=f"init-reserve-{name}")
    return node, owner_kp, bank_kp


def _connect_mesh(nodes: list[ValunNode]) -> None:
    """Manually exchange & verify PeerCards over HTTP GET /valun/p2p/card (zero seeds/relays)."""
    for i, n in enumerate(nodes):
        for j, peer in enumerate(nodes):
            if i != j:
                card = n.discover_and_register_peer(peer.endpoint_url)
                assert card.verify()
                assert card.bank_pubkey33 == peer.bank_pubkey33


@pytest.fixture
def active_nodes():
    nodes: list[ValunNode] = []
    yield nodes
    for n in reversed(nodes):
        try:
            n.stop()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 1. 3-Node Live Commercial Trade & Multilateral Adverse Clearing (A->B 120, B->C 80, C->A 100)
# ---------------------------------------------------------------------------


def test_three_node_live_trade_and_multilateral_adverse_clearing(tmp_path: Path, active_nodes: list[ValunNode]) -> None:
    """Live 3-node HTTP clearing: A->B 120, B->C 80, C->A 100 -> extinguishes 240, residuals 40/0/20,
    balanced SQLite WAL double-entry books, and byte-identical 33-byte Scorex AVL+ state digests.
    """
    node_a, _, _ = _spawn_node(active_nodes, tmp_path, "node-a", reserve=5_000)
    node_b, _, _ = _spawn_node(active_nodes, tmp_path, "node-b", reserve=5_000)
    node_c, _, _ = _spawn_node(active_nodes, tmp_path, "node-c", reserve=5_000)
    _connect_mesh([node_a, node_b, node_c])

    # Verify live HELLO PeerCard exchange over HTTP
    hello_card = node_a.exchange_hello(node_b.bank_pubkey33)
    assert hello_card.peer_id == "node-b" and hello_card.verify()

    # Live over-the-wire commercial bills: A->B 120, B->C 80, C->A 100
    maturity_ms = 2_000_000_000_000
    r_ab = node_a.issue_and_send_bill(node_b.bank_pubkey33, ERG_ASSET_ID, 120, maturity_ms, blake2b256(b"del-ab"))
    r_bc = node_b.issue_and_send_bill(node_c.bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"del-bc"))
    r_ca = node_c.issue_and_send_bill(node_a.bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"del-ca"))

    assert r_ab["accepted"] is True and r_ab["bid_bps"] == 10_000
    assert r_bc["accepted"] is True and r_bc["bid_bps"] == 10_000
    assert r_ca["accepted"] is True and r_ca["bid_bps"] == 10_000

    # Pre-clearing double-entry balances
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -120
    assert node_a.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 100
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 120
    assert node_b.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -80
    assert node_c.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 80
    assert node_c.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -100

    # Run unanimous live multilateral clearing (PROPOSE -> PREPARE -> COMMIT) over HTTP
    clear_res = node_a.run_multilateral_clearing([node_b.bank_pubkey33, node_c.bank_pubkey33], ERG_ASSET_ID)

    assert clear_res["committed"] is True
    assert clear_res["gross_presented"] == 300
    assert clear_res["total_cancelled"] == 240  # 80 extinguished on each of the 3 edges
    assert clear_res["cancellations"][r_ab["note_id"]] == 80
    assert clear_res["cancellations"][r_bc["note_id"]] == 80
    assert clear_res["cancellations"][r_ca["note_id"]] == 80

    # Verify exact residuals: A->B = 40, B->C = 0 (extinguished!), C->A = 20
    res_map = {(r["issuer_pubkey"], r["holder_pubkey"]): r["residual_atoms"] for r in clear_res["residuals"]}
    assert res_map[(node_a.bank_pubkey33.hex(), node_b.bank_pubkey33.hex())] == 40
    assert res_map.get((node_b.bank_pubkey33.hex(), node_c.bank_pubkey33.hex()), 0) == 0
    assert res_map[(node_c.bank_pubkey33.hex(), node_a.bank_pubkey33.hex())] == 20

    # Verify post-clearing double-entry account balances across all 3 nodes
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -40
    assert node_a.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 20
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 40
    assert node_b.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == 0
    assert node_c.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 0
    assert node_c.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -20

    # Verify ALL 3 nodes pass full SQLite WAL double-entry & hash-chain integrity checks
    for n in (node_a, node_b, node_c):
        integ = n.ledger.verify_integrity()
        assert integ["ok"] is True, f"{n.peer_id} integrity errors: {integ['errors']}"
        assert integ["journal_mode"] == "wal"

    # Verify ALL 3 nodes converged on the EXACT SAME 33-byte Scorex AVL+ state digest!
    assert len(node_a.avl_digest33) == 33
    assert node_a.avl_digest33 == node_b.avl_digest33 == node_c.avl_digest33
    assert len(set(clear_res["peer_digests"].values())) == 1

    # Verify stateless Scorex AVL+ inclusion proofs for exact 40 / 0 / 20 residuals on every node
    asset_bytes = bytes.fromhex(ERG_ASSET_ID)
    k_ab = basis_debt_key(node_a.bank_pubkey33, node_b.bank_pubkey33, asset_bytes)
    k_bc = basis_debt_key(node_b.bank_pubkey33, node_c.bank_pubkey33, asset_bytes)
    k_ca = basis_debt_key(node_c.bank_pubkey33, node_a.bank_pubkey33, asset_bytes)
    for n in (node_a, node_b, node_c):
        p_ab = n.avl_tree.lookup_with_proof(k_ab)
        p_bc = n.avl_tree.lookup_with_proof(k_bc)
        p_ca = n.avl_tree.lookup_with_proof(k_ca)
        assert p_ab.found and p_ab.verify(n.avl_digest33) and int.from_bytes(p_ab.leaf_value, "big") == 40
        assert p_bc.found and p_bc.verify(n.avl_digest33) and int.from_bytes(p_bc.leaf_value, "big") == 0
        assert p_ca.found and p_ca.verify(n.avl_digest33) and int.from_bytes(p_ca.leaf_value, "big") == 20


# ---------------------------------------------------------------------------
# 2. Live Secondary Par-vs-Wildcat Refusal Over P2P
# ---------------------------------------------------------------------------


def test_live_par_vs_wildcat_refusal_over_p2p(tmp_path: Path, active_nodes: list[ValunNode]) -> None:
    """Wildcat issuer (0 reserves, 0 history) gets 0 bps NO_BID & DECLINE over P2P;
    backed issuer and disciplined 20-epoch issuer clear at par (10,000 bps).
    """
    dealer_a, _, _ = _spawn_node(active_nodes, tmp_path, "dealer-a", reserve=50_000, unsecured_incoming_max=10_000)
    wildcat_w, _, _ = _spawn_node(active_nodes, tmp_path, "wildcat-w", reserve=0)
    backed_b, _, _ = _spawn_node(active_nodes, tmp_path, "backed-b", reserve=50_000)
    disciplined_c, _, _ = _spawn_node(active_nodes, tmp_path, "disciplined-c", reserve=0)
    _connect_mesh([dealer_a, wildcat_w, backed_b, disciplined_c])

    # Seed 20 completed clean clearing epochs across 3 independent external counterparties (V08-RISK-2)
    asset_bytes = bytes.fromhex(ERG_ASSET_ID)
    ext_counterparties = (
        dealer_a.bank_pubkey33,
        backed_b.bank_pubkey33,
        KeyPair.from_seed(b"p2p-ext-counterparty-3").pubkey,
    )
    for ep in range(1, 21):
        dealer_a.record_clearing_observation(
            ClearingObservation(
                issuer_pubkey=disciplined_c.bank_pubkey33,
                asset_id=asset_bytes,
                epoch_height=ep * 720,
                note_id=blake2b256(f"clean-epoch-{ep}".encode()),
                face_value=2_000,
                issuer_paid_amount=2_000,
                counterparty_pubkey=ext_counterparties[(ep - 1) % 3],
            )
        )

    # 1) Wildcat quote over P2P -> 0 bps (NO_BID)!
    wild_quote = wildcat_w.request_discount_quote(
        dealer_a.bank_pubkey33,
        blake2b256(b"wildcat-note-1"),
        reserve_amount=0,
        guarantee_amount=0,
        blocks_to_clear=720,
        issuer_pubkey=wildcat_w.bank_pubkey33,
        asset_id=ERG_ASSET_ID,
        face=1_000,
    )
    assert wild_quote["bid_bps"] == 0
    assert wild_quote["purchase_amount"] == 0
    assert wild_quote["status"] == "NO_BID"

    # 2) Wildcat bill offer over P2P -> automatically DECLINED!
    dealer_entries_before = dealer_a.ledger.verify_integrity()["journal_entries"]
    wild_bill = wildcat_w.issue_and_send_bill(
        dealer_a.bank_pubkey33, ERG_ASSET_ID, 1_000, 2_000_000_000_000, blake2b256(b"wild-del")
    )
    assert wild_bill["accepted"] is False
    assert wild_bill["decision"] == "DECLINE"
    assert wild_bill["bid_bps"] == 0
    assert "V08_RISK_1_WILDCAT_REJECTED" in str(wild_bill["reason"])
    # Zero side effects on dealer_a; wildcat's offered note extinguished
    assert dealer_a.ledger.verify_integrity()["journal_entries"] == dealer_entries_before
    assert len(dealer_a.list_notes()) == 0
    assert wildcat_w.ledger.get_note(wild_bill["note_id"]).state == NoteState.EXTINGUISHED

    # 3) Backed issuer quote & bill over P2P -> 10,000 bps (PAR) & ACCEPTED!
    backed_quote = backed_b.request_discount_quote(
        dealer_a.bank_pubkey33,
        blake2b256(b"backed-note-q"),
        reserve_amount=1_000,
        guarantee_amount=0,
        blocks_to_clear=720,
        issuer_pubkey=backed_b.bank_pubkey33,
        asset_id=ERG_ASSET_ID,
        face=1_000,
    )
    assert backed_quote["bid_bps"] == 10_000 and backed_quote["status"] == "PAR"
    assert backed_quote["purchase_amount"] == 1_000

    backed_bill = backed_b.issue_and_send_bill(
        dealer_a.bank_pubkey33, ERG_ASSET_ID, 1_000, 2_000_000_000_000, blake2b256(b"backed-del")
    )
    assert backed_bill["accepted"] is True and backed_bill["bid_bps"] == 10_000

    # 4) Disciplined issuer (0 reserves on bill, 20 clean epochs >= 10x denom) -> 10,000 bps (PAR) & ACCEPTED!
    disc_quote = disciplined_c.request_discount_quote(
        dealer_a.bank_pubkey33,
        blake2b256(b"disc-note-q"),
        reserve_amount=0,
        guarantee_amount=0,
        blocks_to_clear=720,
        issuer_pubkey=disciplined_c.bank_pubkey33,
        asset_id=ERG_ASSET_ID,
        face=1_000,
    )
    assert disc_quote["bid_bps"] == 10_000 and disc_quote["status"] == "PAR"

    disc_bill = disciplined_c.issue_and_send_bill(
        dealer_a.bank_pubkey33, ERG_ASSET_ID, 1_000, 2_000_000_000_000, blake2b256(b"disc-del")
    )
    assert disc_bill["accepted"] is True and disc_bill["bid_bps"] == 10_000

    for n in (dealer_a, wildcat_w, backed_b, disciplined_c):
        assert n.ledger.verify_integrity()["ok"] is True


# ---------------------------------------------------------------------------
# 3. Crash & Restart Recovery + Non-Timeout Lock Safety + refresh_stalled_clearing
# ---------------------------------------------------------------------------


def test_crash_restart_durability_non_timeout_lock_and_refresh_recovery(
    tmp_path: Path, active_nodes: list[ValunNode]
) -> None:
    """Stop Node B mid-session while holding signed clearing locks (`authorization_released=1`),
    restart from SQLite WAL DB on disk, verify 100% state preservation + non-timeout lock safety
    + `refresh_stalled_clearing` recovery -> complete multilateral clearing afterward.
    """
    node_a, _, _ = _spawn_node(active_nodes, tmp_path, "crash-a", reserve=5_000)
    node_b, owner_b, bank_b = _spawn_node(active_nodes, tmp_path, "crash-b", reserve=5_000)
    node_c, _, _ = _spawn_node(active_nodes, tmp_path, "crash-c", reserve=5_000)
    _connect_mesh([node_a, node_b, node_c])

    maturity_ms = 2_000_000_000_000
    r_ab = node_a.issue_and_send_bill(node_b.bank_pubkey33, ERG_ASSET_ID, 120, maturity_ms, blake2b256(b"c-ab"))
    r_bc = node_b.issue_and_send_bill(node_c.bank_pubkey33, ERG_ASSET_ID, 80, maturity_ms, blake2b256(b"c-bc"))
    r_ca = node_c.issue_and_send_bill(node_a.bank_pubkey33, ERG_ASSET_ID, 100, maturity_ms, blake2b256(b"c-ca"))
    assert r_ab["accepted"] and r_bc["accepted"] and r_ca["accepted"]

    # Stall clearing right after unanimous CLEAR_PREPARE (all participating locks have authorization_released=1)
    stalled = node_a.run_multilateral_clearing(
        [node_b.bank_pubkey33, node_c.bank_pubkey33],
        ERG_ASSET_ID,
        simulate_abort_after_prepare=True,
    )
    assert stalled["committed"] is False and stalled["prepared"] is True

    # Export Node B portable snapshot right before crash
    db_b = node_b.db_path
    snap_before = node_b.export_portable_snapshot()
    assert snap_before["integrity_ok"] is True
    assert len(snap_before["active_locks"]) == 2
    assert all(lk["authorization_released"] is True for lk in snap_before["active_locks"])

    # SIMULATE CRASH: stop Node B completely
    node_b.stop()
    active_nodes.remove(node_b)

    # RESTART Node B strictly from its SQLite WAL file on disk
    node_b2 = ValunNode.restart_from_disk(
        db_b,
        owner_pubkey=owner_b.pubkey,
        bank_keypair=bank_b,
        host="127.0.0.1",
        port=0,
    )
    active_nodes.append(node_b2)

    # 100% EXACT state preservation check
    snap_after = node_b2.export_portable_snapshot()
    assert snap_after["snapshot_hash"] == snap_before["snapshot_hash"]
    assert snap_after["journal_head_hash"] == snap_before["journal_head_hash"]
    assert snap_after["journal_entries"] == snap_before["journal_entries"]
    assert snap_after["avl_digest_hex"] == snap_before["avl_digest_hex"]
    assert snap_after["notes"] == snap_before["notes"]
    assert snap_after["active_locks"] == snap_before["active_locks"]
    assert node_b2.ledger.verify_integrity()["ok"] is True

    # Non-timeout lock safety after crash-restart: far-future wall-clock MUST NOT unlock!
    lock_ab = node_b2.ledger.get_active_lock(r_ab["note_id"])
    lock_bc = node_b2.ledger.get_active_lock(r_bc["note_id"])
    assert lock_ab is not None and lock_ab.authorization_released is True
    assert lock_bc is not None and lock_bc.authorization_released is True
    assert node_b2.ledger.expire_unsigned_locks(now_ts=10**12) == []
    with pytest.raises(SignedLockSafetyError):
        node_b2.ledger.unlock_note_by_timeout(lock_ab.lock_id, now_ts=10**12)
    with pytest.raises(SignedLockSafetyError):
        node_b2.ledger.unlock_note_by_timeout(lock_bc.lock_id, now_ts=10**12)

    # Re-register restarted Node B's updated signed PeerCard on peers (fresh ephemeral port)
    node_a.register_peer(node_b2.get_peer_card())
    node_c.register_peer(node_b2.get_peer_card())

    # Recover stalled notes strictly via generation refresh (`refresh_stalled_clearing`) + HTTP REFRESH propagation!
    ref_ab = node_b2.refresh_stalled_clearing(r_ab["note_id"])
    ref_bc = node_b2.refresh_stalled_clearing(r_bc["note_id"])
    ref_ca = node_c.refresh_stalled_clearing(r_ca["note_id"])

    assert ref_ab["state"] == "LIVE" and ref_ab["lock_generation"] == 1 and ref_ab["old_lock_status"] == "SUPERSEDED"
    assert ref_bc["state"] == "LIVE" and ref_bc["lock_generation"] == 1 and ref_bc["old_lock_status"] == "SUPERSEDED"
    assert ref_ca["state"] == "LIVE" and ref_ca["lock_generation"] == 1 and ref_ca["old_lock_status"] == "SUPERSEDED"
    assert node_a.ledger.get_note(r_ab["note_id"]).state == NoteState.LIVE
    assert node_a.ledger.get_note(r_ab["note_id"]).lock_generation == 1
    assert node_c.ledger.get_note(r_bc["note_id"]).state == NoteState.LIVE

    # Now execute fresh multilateral clearing end-to-end across A, restarted B2, and C!
    cleared = node_a.run_multilateral_clearing([node_b2.bank_pubkey33, node_c.bank_pubkey33], ERG_ASSET_ID)
    assert cleared["committed"] is True
    assert cleared["total_cancelled"] == 240
    assert node_a.avl_digest33 == node_b2.avl_digest33 == node_c.avl_digest33
    for n in (node_a, node_b2, node_c):
        assert n.ledger.verify_integrity()["ok"] is True


# ---------------------------------------------------------------------------
# 4. 10,000 Duplicate Envelope Replay Test (In-Process Batch + Live HTTP)
# ---------------------------------------------------------------------------


def test_ten_thousand_duplicate_envelope_replays_zero_side_effects(
    tmp_path: Path, active_nodes: list[ValunNode]
) -> None:
    """Replay the exact signed OFFER and ACCEPT envelopes 10,000 times each (in-process & live HTTP)
    -> exact cached ACK every time, 0 duplicate notes, 0 duplicate journal entries or postings.
    """
    node_a, _, _ = _spawn_node(active_nodes, tmp_path, "replay-a", reserve=20_000)
    node_b, _, _ = _spawn_node(active_nodes, tmp_path, "replay-b", reserve=20_000)
    _connect_mesh([node_a, node_b])

    res = node_a.issue_and_send_bill(
        node_b.bank_pubkey33, ERG_ASSET_ID, 500, 2_000_000_000_000, blake2b256(b"replay-del")
    )
    assert res["accepted"] is True

    offer_env: SignedEnvelope = res["offer_envelope"]
    accept_env: SignedEnvelope = res["response_envelope"]
    offer_raw = offer_env.to_cbor()
    accept_raw = accept_env.to_cbor()
    expected_offer_ack_raw = res["offer_ack"].to_cbor()

    integ_a_before = node_a.ledger.verify_integrity()
    integ_b_before = node_b.ledger.verify_integrity()
    notes_a_before = len(node_a.list_notes())
    notes_b_before = len(node_b.list_notes())

    # --- Replay OFFER 10,000 times against Node B (9,500 in-process + 500 live over HTTP) ---
    for _ in range(9_500):
        status, ack_bytes = node_b.receive_envelope_bytes(offer_raw)
        assert status == 200
        assert ack_bytes == expected_offer_ack_raw

    # 500 live HTTP replays over a persistent HTTP/1.1 keep-alive connection + DirectPeerTransport.send_envelope
    parsed_b = urllib.parse.urlsplit(node_b.endpoint_url)
    conn_b = http.client.HTTPConnection(parsed_b.hostname, parsed_b.port, timeout=10.0)
    try:
        for _ in range(490):
            conn_b.request(
                "POST",
                "/valun/p2p/envelope",
                body=offer_raw,
                headers={"Content-Type": CBOR_CONTENT_TYPE, "Connection": "keep-alive"},
            )
            resp = conn_b.getresponse()
            body = resp.read()
            assert resp.status == 200
            assert body == expected_offer_ack_raw
    finally:
        conn_b.close()

    for _ in range(10):
        ack = DirectPeerTransport.send_envelope(node_b.endpoint_url, offer_env)
        assert ack.to_cbor() == expected_offer_ack_raw

    # --- Replay ACCEPT 10,000 times against Node A (9,500 in-process + 500 live over HTTP) ---
    status0, expected_accept_ack_raw = node_a.receive_envelope_bytes(accept_raw)
    assert status0 == 200
    for _ in range(9_499):
        status, ack_bytes = node_a.receive_envelope_bytes(accept_raw)
        assert status == 200
        assert ack_bytes == expected_accept_ack_raw

    parsed_a = urllib.parse.urlsplit(node_a.endpoint_url)
    conn_a = http.client.HTTPConnection(parsed_a.hostname, parsed_a.port, timeout=10.0)
    try:
        for _ in range(490):
            conn_a.request(
                "POST",
                "/valun/p2p/envelope",
                body=accept_raw,
                headers={"Content-Type": CBOR_CONTENT_TYPE, "Connection": "keep-alive"},
            )
            resp = conn_a.getresponse()
            body = resp.read()
            assert resp.status == 200
            assert body == expected_accept_ack_raw
    finally:
        conn_a.close()

    for _ in range(10):
        ack = DirectPeerTransport.send_envelope(node_a.endpoint_url, accept_env)
        assert ack.to_cbor() == expected_accept_ack_raw

    # Assert ZERO duplicate notes, journal entries, or postings on BOTH nodes!
    integ_a_after = node_a.ledger.verify_integrity()
    integ_b_after = node_b.ledger.verify_integrity()
    assert integ_a_after["ok"] is True and integ_b_after["ok"] is True
    assert integ_a_after["journal_entries"] == integ_a_before["journal_entries"]
    assert integ_b_after["journal_entries"] == integ_b_before["journal_entries"]
    assert integ_a_after["postings_count"] == integ_a_before["postings_count"]
    assert integ_b_after["postings_count"] == integ_b_before["postings_count"]
    assert integ_a_after["head_hash"] == integ_a_before["head_hash"]
    assert integ_b_after["head_hash"] == integ_b_before["head_hash"]
    assert len(node_a.list_notes()) == notes_a_before == 1
    assert len(node_b.list_notes()) == notes_b_before == 1
    assert node_a.ledger.account_balance(f"notes_payable:{ERG_ASSET_ID}") == -500
    assert node_b.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 500


# ---------------------------------------------------------------------------
# 5. Live Equivocation Detection -> Local Quarantine (+ Persistence & Gossip)
# ---------------------------------------------------------------------------


def test_live_equivocation_detection_and_quarantine(tmp_path: Path, active_nodes: list[ValunNode]) -> None:
    """Malicious peer double-signs conflicting envelopes at the same seq -> automatic verified
    PeerEquivocationProof, SQLite `quarantined_peers` persistence (surviving restart), refusal
    of subsequent traffic, and verified `FAULT_PROOF` gossip quarantine on honest peers.
    """
    node_a, owner_a, bank_a = _spawn_node(active_nodes, tmp_path, "honest-a", reserve=10_000)
    node_b, _, _ = _spawn_node(active_nodes, tmp_path, "honest-b", reserve=10_000)
    mal_m, _, bank_m = _spawn_node(active_nodes, tmp_path, "malicious-m", reserve=10_000)
    _connect_mesh([node_a, node_b, mal_m])

    # Step 1: Malicious peer M sends legitimate validly signed seq=1 envelope A to Node A
    env_a = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=bank_m.pubkey,
        recipient_pubkey33=node_a.bank_pubkey33,
        seq=1,
        prev_hash32=ZERO_HASH32,
        payload={"action": "PEER_HELLO", "nonce": 1},
        sign_fn=bank_m.sign,
    )
    ack_a = DirectPeerTransport.send_envelope(node_a.endpoint_url, env_a)
    assert ack_a.payload["status"] == "OK"
    assert not node_a.p2p_store.is_quarantined(bank_m.pubkey)

    # Step 2: Unauthenticated forged junk at seq=1 MUST NOT frame or quarantine M!
    forged_id = blake2b256(b"forged-seq-1")
    forged_env = SignedEnvelope(
        envelope_id=forged_id,
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=bank_m.pubkey,
        recipient_pubkey33=node_a.bank_pubkey33,
        seq=1,
        prev_hash32=ZERO_HASH32,
        timestamp_ms=env_a.timestamp_ms + 1,
        payload={"action": "PEER_HELLO", "nonce": 999},
        signature65=b"\x02" + b"\x11" * 64,
    )
    with pytest.raises(P2PRejectedError) as forged_exc:
        DirectPeerTransport.send_envelope(node_a.endpoint_url, forged_env)
    assert forged_exc.value.status_code == 400
    assert not node_a.p2p_store.is_quarantined(bank_m.pubkey)

    # Step 3: M genuinely double-signs a CONFLICTING envelope B at the SAME seq=1 with a different payload/id!
    env_b = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=bank_m.pubkey,
        recipient_pubkey33=node_a.bank_pubkey33,
        seq=1,
        prev_hash32=ZERO_HASH32,
        payload={"action": "PEER_HELLO", "nonce": 2, "double_spend": True},
        sign_fn=bank_m.sign,
    )
    assert env_b.envelope_id != env_a.envelope_id

    with pytest.raises(P2PRejectedError) as eq_exc:
        DirectPeerTransport.send_envelope(node_a.endpoint_url, env_b)
    assert eq_exc.value.status_code == 409
    assert eq_exc.value.error_code == "E_EQUIVOCATION_QUARANTINED"

    # Verify equivocation evidence stored & self-verifying in SQLite `quarantined_peers`
    assert node_a.p2p_store.is_quarantined(bank_m.pubkey) is True
    qrec = node_a.p2p_store.get_quarantine_record(bank_m.pubkey)
    assert qrec is not None
    assert qrec["seq"] == 1
    assert qrec["proof"].verify() is True

    # Step 4: Subsequent envelopes from M (even well-formed seq=2!) are strictly REFUSED (HTTP 403)
    env_seq2 = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=bank_m.pubkey,
        recipient_pubkey33=node_a.bank_pubkey33,
        seq=2,
        prev_hash32=env_a.envelope_id,
        payload={"action": "PEER_HELLO", "nonce": 3},
        sign_fn=bank_m.sign,
    )
    with pytest.raises(P2PRejectedError) as q_exc:
        DirectPeerTransport.send_envelope(node_a.endpoint_url, env_seq2)
    assert q_exc.value.status_code == 403
    assert q_exc.value.error_code == "E_PEER_QUARANTINED"

    # Even replaying previously accepted exact bytes from quarantined M MUST be refused (HTTP 403)!
    with pytest.raises(P2PRejectedError) as q_replay_exc:
        DirectPeerTransport.send_envelope(node_a.endpoint_url, env_a)
    assert q_replay_exc.value.status_code == 403
    assert q_replay_exc.value.error_code == "E_PEER_QUARANTINED"

    # Step 5: Node A gossips the verified PeerEquivocationProof via FAULT_PROOF -> Node B quarantines M too!
    fp_env = node_a.p2p_store.create_next_outbound(
        recipient_pubkey33=node_b.bank_pubkey33,
        verb=EnvelopeVerb.FAULT_PROOF,
        payload={"proof_cbor": qrec["proof_cbor"]},
        sign_fn=bank_a.sign,
    )
    fp_ack = DirectPeerTransport.send_envelope(node_b.endpoint_url, fp_env)
    assert fp_ack.payload["status"] == "OK"
    assert fp_ack.payload["quarantined_pubkey"] == bank_m.pubkey.hex()
    assert node_b.p2p_store.is_quarantined(bank_m.pubkey) is True

    # Step 6: Quarantine survives crash & restart_from_disk on Node A!
    db_a = node_a.db_path
    node_a.stop()
    active_nodes.remove(node_a)
    node_a2 = ValunNode.restart_from_disk(db_a, owner_pubkey=owner_a.pubkey, bank_keypair=bank_a)
    active_nodes.append(node_a2)
    assert node_a2.p2p_store.is_quarantined(bank_m.pubkey) is True
    with pytest.raises(P2PRejectedError) as q2_exc:
        DirectPeerTransport.send_envelope(node_a2.endpoint_url, env_seq2)
    assert q2_exc.value.status_code == 403


# ---------------------------------------------------------------------------
# 6. Live $0-Capital 4th Node (Node D) Financed via Competing Acceptance House (House H)
# ---------------------------------------------------------------------------


def test_zero_capital_fourth_node_financed_via_acceptance_house(
    tmp_path: Path, active_nodes: list[ValunNode]
) -> None:
    """Node D starts with $0 reserves, completes real valun-real-bill/1 delivery, Competing
    Acceptance House H locks FIFO-INTERVAL-1 guarantee, and Node D settles profitable proceeds
    with 0 upfront capital across live HTTP P2P!
    """
    asset_bytes = bytes.fromhex(ERG_ASSET_ID)

    # Dealer / Discounter A (liquid market participant with reserves)
    dealer_a, _, _ = _spawn_node(active_nodes, tmp_path, "dealer-fin-a", reserve=200_000)

    # Competing Acceptance House H with independently capitalized AcceptanceCircuit (PROOF_ACCEPTANCE)
    house_circuit = AcceptanceCircuit(
        house_id=blake2b256(b"house-h-id"),
        circuit_id=blake2b256(b"house-h-circuit-1"),
        asset_id=asset_bytes,
        initial_capital=150_000,
        policy=CircuitPolicy(
            capital_floor=100_000,
            idle_floor=20_000,
            aggregate_limit=80_000,
            individual_limit=20_000,
            issuer_limit=20_000,
        ),
    )
    house_h, _, _ = _spawn_node(
        active_nodes,
        tmp_path,
        "house-h",
        reserve=150_000,
        house_endorse_authorized=True,
        acceptance_circuit=house_circuit,
        house_profile=PROOF_ACCEPTANCE,
    )

    # 4th Node D starts with STRICTLY 0 reserves (zero upfront capital!)
    node_d, _, bank_d = _spawn_node(active_nodes, tmp_path, "node-d-zero-cap", reserve=0)
    assert node_d.ledger.reserve_balance(ERG_ASSET_ID) == 0

    _connect_mesh([dealer_a, house_h, node_d])

    # Step 1: Node D completes real commercial software delivery (valun-real-bill/1 Facility + 2-of-2 Witnesses)
    buyer_kp = KeyPair.from_seed(b"commercial-buyer-x")
    w1_kp = KeyPair.from_seed(b"witness-ci-1")
    w2_kp = KeyPair.from_seed(b"witness-replay-2")
    w_policy = WitnessPolicy(
        quorum_m=2,
        witness_pubkeys=(w1_kp.pubkey, w2_kp.pubkey),
        witness_domains=("ci.domain-a", "replay.domain-b"),
        require_buyer_final=True,
    )
    face = 10_000
    fac_unsigned = Facility(
        nonce=1,
        buyer_pubkey=buyer_kp.pubkey,
        supplier_pubkey=bank_d.pubkey,
        asset_id=asset_bytes,
        face_ceiling=face,
        effective_at=1_765_500_000,
        draw_deadline=1_765_600_000,
        maturity=1_765_700_000,
        contract_root=blake2b256(b"software-patch-contract"),
        witness_policy_hash=w_policy.policy_hash(),
    )
    fid = fac_unsigned.facility_id()
    receipt = DeliveryReceipt(
        facility_id=fid,
        tranche=0,
        delivery_class=DeliveryClass.SOFTWARE_PATCH,
        predicate_root=blake2b256(b"pytest-regression-suite"),
        input_root=blake2b256(b"repo-commit-base"),
        environment_root=blake2b256(b"nix-sandbox-x86"),
        output_root=blake2b256(b"verified-patch-diff"),
        execution_trace_root=blake2b256(b"exec-trace-pass"),
        evidence_manifest_root=blake2b256(b"manifest-pass"),
        started_at=1_765_501_000,
        completed_at=1_765_501_500,
        evidence_expiry=1_765_580_000,
        contract_nonce=1,
        predecessor_receipt=None,
        verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
        passed=True,
    )
    rid = receipt.receipt_id()
    att1 = WitnessAttestation(
        witness_pubkey=w1_kp.pubkey,
        attested_at=1_765_501_510,
        signature=w1_kp.sign(domain_hash_cbor("valun/attestation/1", [rid, 1_765_501_510])),
    )
    att2 = WitnessAttestation(
        witness_pubkey=w2_kp.pubkey,
        attested_at=1_765_501_515,
        signature=w2_kp.sign(domain_hash_cbor("valun/attestation/1", [rid, 1_765_501_515])),
    )
    receipt_env = SignedReceiptEnvelope(receipt=receipt, attestations=(att1, att2))

    # Transmit verified real-bill delivery receipt to House H over HTTP (DELIVERY verb)
    del_res = node_d.send_delivery_receipt(house_h.bank_pubkey33, receipt_env)
    assert del_res["accepted"] is True
    assert del_res["receipt_id"] == rid.hex()

    # Step 2: Before House H's guarantee, $0-reserve Node D gets 0 bps (NO_BID) from Dealer A!
    bill_id = blake2b256(b"node-d-real-bill-1")
    unendorsed_quote = node_d.request_discount_quote(
        dealer_a.bank_pubkey33,
        bill_id,
        reserve_amount=0,
        guarantee_amount=0,
        blocks_to_clear=720,
        issuer_pubkey=buyer_kp.pubkey,
        asset_id=ERG_ASSET_ID,
        face=face,
    )
    assert unendorsed_quote["bid_bps"] == 0 and unendorsed_quote["status"] == "NO_BID"

    # Step 3: Node D requests Competing Acceptance House H FIFO-INTERVAL-1 endorsement over HTTP!
    endorse_res = node_d.request_house_endorsement(
        house_h.bank_pubkey33,
        bill_id=bill_id,
        asset_id=ERG_ASSET_ID,
        face=face,
        issuer_pubkey=buyer_kp.pubkey,
        initial_payee_pubkey=node_d.bank_pubkey33,
        delivery_receipt_id=rid,
        delivery_domain="SOFTWARE_DELIVERY",
        current_height=1_000,
        maturity_height=2_440,
        group_mask=1,
    )
    assert endorse_res["accepted"] is True
    assert endorse_res["cap"] == face  # 100% coverage by specialist PROOF_ACCEPTANCE
    assert endorse_res["spread_bps"] == 95  # PROOF_ACCEPTANCE preferred spread (within 50-200 bps band)
    assert endorse_res["premium_atoms"] == 95  # ceil(10_000 * 95 / 10_000) == 95
    assert endorse_res["conservation_tuple"] == (face, 0, 0)  # U_t + K_t + R_t == C
    assert house_circuit.free_reserve == 150_000 - face
    assert house_circuit.committed_caps == face

    # Step 4: With House H's FIFO-INTERVAL-1 guarantee, Dealer A quotes 10,000 bps (PAR)!
    endorsed_quote = node_d.request_discount_quote(
        dealer_a.bank_pubkey33,
        bill_id,
        reserve_amount=0,
        guarantee_amount=endorse_res["cap"],
        blocks_to_clear=720,
        issuer_pubkey=buyer_kp.pubkey,
        asset_id=ERG_ASSET_ID,
        face=face,
    )
    assert endorsed_quote["bid_bps"] == 10_000
    assert endorsed_quote["purchase_amount"] == face
    assert endorsed_quote["status"] == "PAR"

    # Step 5: Node D discounts endorsed bill to Dealer A over HTTP -> profitable net proceeds with $0 upfront!
    settle_res = node_d.discount_endorsed_bill_to_peer(
        dealer_a.bank_pubkey33,
        house_h.bank_pubkey33,
        endorsement_quote=endorse_res["quote"],
        issuer_pubkey=buyer_kp.pubkey,
        delivery_receipt_id=rid,
        current_height=1_005,
    )
    assert settle_res["settled"] is True
    assert settle_res["bid_bps"] == 10_000
    assert settle_res["purchase_amount"] == 10_000
    assert settle_res["premium_atoms"] == 95
    assert settle_res["net_proceeds_atoms"] == 9_905
    assert settle_res["house_moved_intervals"] == [(0, 10_000)]
    assert settle_res["house_conservation_tuple"] == (10_000, 0, 0)

    # Verify Node D went from 0 upfront reserves -> +9,905 liquid reserve proceeds!
    assert node_d.ledger.reserve_balance(ERG_ASSET_ID) == 9_905
    assert node_d.ledger.account_balance(f"fee_expense:{ERG_ASSET_ID}") == 95
    assert dealer_a.ledger.account_balance(f"notes_receivable:{ERG_ASSET_ID}") == 10_000
    assert dealer_a.ledger.reserve_balance(ERG_ASSET_ID) == 200_000 - 10_000

    # Step 6: Maturity resolution on House H (issuer funds bill in full -> 0 house calls, bearer A paid 10,000)
    mat_res = house_h.resolve_endorsed_bill_at_maturity(
        bill_id,
        issuer_deposit=face,
        current_height=2_440,
        bearer_pubkey=dealer_a.bank_pubkey33,
    )
    assert mat_res["house_called_k"] == 0
    assert mat_res["issuer_discharged_cover_r"] == face
    assert mat_res["unused_house_collateral"] == face
    assert mat_res["bearer_payout"] == face
    assert house_circuit.committed_caps == 0
    assert house_circuit.free_reserve == 150_000
    assert house_h.ledger.reserve_balance(ERG_ASSET_ID) == 150_000 + 95  # initial capital + earned premium!
    assert house_h.ledger.account_balance(f"premium_revenue:{ERG_ASSET_ID}") == -95

    for n in (node_d, house_h, dealer_a):
        integ = n.ledger.verify_integrity()
        assert integ["ok"] is True, f"{n.peer_id} integrity errors: {integ['errors']}"


# ---------------------------------------------------------------------------
# 7. Wire Ceilings, PeerCard Tamper Rejection & Zero-Founder-Dependency (N05)
# ---------------------------------------------------------------------------


def test_wire_limits_peercard_verification_and_founder_offline_purity(
    tmp_path: Path, active_nodes: list[ValunNode]
) -> None:
    """Enforce <= 256 KiB CBOR envelope cap, tampered PeerCard rejection, and zero external seeds."""
    node_a, _, bank_a = _spawn_node(active_nodes, tmp_path, "guard-a", reserve=1_000)
    node_b, _, bank_b = _spawn_node(active_nodes, tmp_path, "guard-b", reserve=1_000)

    # Tampered PeerCard signature MUST be rejected by register_peer
    valid_card = node_b.get_peer_card()
    tampered_card = PeerCard(
        peer_id=valid_card.peer_id,
        bank_pubkey33=valid_card.bank_pubkey33,
        endpoint_url="http://127.0.0.1:1",
        capabilities=valid_card.capabilities,
        created_at=valid_card.created_at,
        signature65=valid_card.signature65,
    )
    assert tampered_card.verify() is False
    with pytest.raises(InvalidSignatureError):
        node_a.register_peer(tampered_card)

    # Oversized envelope (> 256 KiB) strictly rejected on creation AND on HTTP server (413)
    with pytest.raises(EnvelopeSizeError):
        SignedEnvelope.create_and_sign(
            verb=EnvelopeVerb.HELLO,
            sender_pubkey33=bank_a.pubkey,
            recipient_pubkey33=bank_b.pubkey,
            seq=1,
            prev_hash32=ZERO_HASH32,
            payload={"blob": b"\xaa" * (MAX_ENVELOPE_BYTES + 1)},
            sign_fn=bank_a.sign,
        )

    parsed_b = urllib.parse.urlsplit(node_b.endpoint_url)
    conn = http.client.HTTPConnection(parsed_b.hostname, parsed_b.port, timeout=10.0)
    try:
        conn.request(
            "POST",
            "/valun/p2p/envelope",
            body=b"\x00" * (MAX_ENVELOPE_BYTES + 16),
            headers={"Content-Type": CBOR_CONTENT_TYPE, "Connection": "close"},
        )
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 413
    finally:
        conn.close()

    # Axiom N05 static purity check: zero founder URLs/domains/DNS seeds/relays in p2p.py & node.py
    core_dir = Path(__file__).resolve().parent.parent / "valun_core"
    for fname in ("p2p.py", "node.py"):
        src = (core_dir / fname).read_text(encoding="utf-8").lower()
        for forbidden in ("valun.tech", "fly.dev", "dns_seed", "seed.valun", "relay.valun", "ngrok"):
            assert forbidden not in src, f"forbidden founder/relay reference {forbidden!r} found in {fname}"
