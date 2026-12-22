"""Comprehensive verification suite for Selgin clearing (v07), secondary discounting & V11
collateral (v08/v11), competing Acceptance Houses (v09), and Celaut #265/#711 adapters (v13).
"""

from __future__ import annotations

import random
from fractions import Fraction

import networkx as nx
import pytest

from valun_core.acceptance_house import (
    ATLAS_ACCEPTANCE,
    FORGE_ACCEPTANCE,
    PROOF_ACCEPTANCE,
    AcceptanceCircuit,
    AcceptanceHouseError,
    CircuitPolicy,
    CircuitStatus,
    EndorsedBillVault,
    quote_endorsement_premium,
    select_best_endorsement_quote,
)
from valun_core.cbor import RefKind, TypedRef33, blake2b256, domain_hash_cbor
from valun_core.celaut_adapters import (
    BasisCreditAdapter,
    BasisCreditNote,
    CelautAdapterError,
    ChannelRedemptionClaim,
    ErgoPrepaidChannelAdapter,
    MuMeterSchedule,
    PrepaidChannelVoucher,
)
from valun_core.clearing import (
    ClearingEdge,
    ClearingError,
    CounterpartyHistory,
    DishonorClassification,
    DishonorReasonCode,
    DishonorReceipt,
    IssuerCreditState,
    IssuerCreditStateMachine,
    NovationConsent,
    available_unsecured_credit,
    build_clearing_proposal,
    canonical_sort_edges,
    commit_clearing_proposal,
    compute_net_positions,
    compute_residuals,
    rehabilitation_cap_bps,
    solve_canonical_circulation,
    solve_primary_circulation,
    tarjan_scc,
)
from valun_core.discounting import (
    NANOERG_PER_ERG,
    V11_CR_MIN,
    V11_HAIRCUT,
    V11_STRESS_K,
    ClearingObservation,
    DiscountError,
    DiscountQuote,
    MarginState,
    NoteOffer,
    QuoteKind,
    compute_effective_clearing_history,
    dutch_auction_price,
    dutch_auction_settlement,
    dutch_auction_starting_price,
    dutch_auction_step,
    evaluate_note_market,
    evaluate_v11_collateral,
    mu_forward_capacity_ceiling,
    productivity_norm_real_output_rate,
    required_face_for_working_capital,
    v08_limit_1_contraction,
    v08_purchase_amount,
    v08_risk_1_bid_bps,
    v11_effective_use_per_erg,
)
from valun_core.schnorr import KeyPair

USE_ASSET = blake2b256(b"use-verified-asset")
ERG_ASSET = b"\x00" * 32
SATS_ASSET = blake2b256(b"btc-ln-sats")
DOMAIN_ID = blake2b256(b"valun-domain-1")
EPOCH_ID = blake2b256(b"valun-epoch-1")


def _mk_edge(
    issuer: bytes,
    holder: bytes,
    face: int,
    *,
    tag: str,
    asset_id: bytes = USE_ASSET,
    maturity_ms: int = 1_000_000,
    registry_seq: int = 1,
    coverage_atoms: int = 0,
    cycle_allowed: bool = True,
) -> ClearingEdge:
    return ClearingEdge(
        obligation_id=blake2b256(f"ob:{tag}".encode()),
        slice_id=blake2b256(f"sl:{tag}".encode()),
        issuer=issuer,
        holder=holder,
        asset_id=asset_id,
        face_atoms=face,
        maturity_ms=maturity_ms,
        registry_seq=registry_seq,
        coverage_atoms=coverage_atoms,
        cycle_clearing_allowed=cycle_allowed,
    )


def _nx_primary_optimum(edges: list[ClearingEdge]) -> int:
    """Independent reference optimum via NetworkX network_simplex (v07 §6.3)."""
    g = nx.DiGraph()
    for e in edges:
        if not e.cycle_clearing_allowed:
            continue
        u = ("a", e.issuer)
        v = ("a", e.holder)
        m = ("e", e.slice_id)
        g.add_node(u, demand=0)
        g.add_node(v, demand=0)
        g.add_node(m, demand=0)
        g.add_edge(u, m, capacity=e.face_atoms, weight=-1)
        g.add_edge(m, v, capacity=e.face_atoms, weight=0)
    if g.number_of_edges() == 0:
        return 0
    cost, _ = nx.network_simplex(g)
    return -cost


def _nx_lexicographic_oracle(edges: list[ClearingEdge]) -> dict[bytes, int]:
    """V07 §6.5 reference lexicographic circulation oracle using NetworkX + big-M weight B = 1 + sum(F)."""
    ordered = canonical_sort_edges(edges)
    eligible = [e for e in ordered if e.cycle_clearing_allowed]
    fixed: dict[bytes, int] = {e.slice_id: 0 for e in ordered if not e.cycle_clearing_allowed}
    if not eligible:
        return fixed
    big_b = 1 + sum(e.face_atoms for e in eligible)

    for idx, target in enumerate(eligible):
        g = nx.DiGraph()
        demands: dict[tuple[str, bytes], int] = {}
        for j, e in enumerate(eligible):
            u = ("a", e.issuer)
            v = ("a", e.holder)
            m = ("e", e.slice_id)
            demands.setdefault(u, 0)
            demands.setdefault(v, 0)
            demands.setdefault(m, 0)
            if e.slice_id in fixed:
                lb = fixed[e.slice_id]
                # Fixed edge: u -> v carries exactly lb units (NetworkX convention: demand[u] += lb, demand[v] -= lb)
                demands[u] += lb
                demands[v] -= lb
            else:
                w = -(big_b + 1) if j == idx else -big_b
                g.add_edge(u, m, capacity=e.face_atoms, weight=w)
                g.add_edge(m, v, capacity=e.face_atoms, weight=0)
        for node, dem in demands.items():
            g.add_node(node, demand=dem)
        _, flow = nx.network_simplex(g)
        u = ("a", target.issuer)
        m = ("e", target.slice_id)
        fixed[target.slice_id] = flow[u][m]

    return fixed


# ===========================================================================
# 1. SELGIN ADVERSE-CLEARING ENGINE (v07)
# ===========================================================================


def test_clearing_rejects_mixed_asset_and_self_loops() -> None:
    a, b, c = b"A", b"B", b"C"
    mixed = [
        _mk_edge(a, b, 100, tag="m1", asset_id=USE_ASSET),
        _mk_edge(b, c, 20, tag="m2", asset_id=ERG_ASSET),
        _mk_edge(c, a, 8000, tag="m3", asset_id=SATS_ASSET),
    ]
    with pytest.raises(ClearingError, match="mixed-asset"):
        solve_canonical_circulation(mixed)
    with pytest.raises(ClearingError, match="self-owed"):
        _mk_edge(a, a, 50, tag="self")


def test_clearing_4_cycle_greedy_trap() -> None:
    """V07 §6.4 / §20.3: A->B 10, B->A 10, B->C 10, C->D 10, D->A 10 MUST cancel 40, NOT 20."""
    a, b, c, d = b"A", b"B", b"C", b"D"
    e_ab = _mk_edge(a, b, 10, tag="ab", registry_seq=1)
    e_ba = _mk_edge(b, a, 10, tag="ba", registry_seq=2)
    e_bc = _mk_edge(b, c, 10, tag="bc", registry_seq=3)
    e_cd = _mk_edge(c, d, 10, tag="cd", registry_seq=4)
    e_da = _mk_edge(d, a, 10, tag="da", registry_seq=5)
    edges = [e_ab, e_ba, e_bc, e_cd, e_da]

    sol = solve_canonical_circulation(edges)
    assert sum(sol.values()) == 40
    assert sol[e_ab.slice_id] == 10
    assert sol[e_bc.slice_id] == 10
    assert sol[e_cd.slice_id] == 10
    assert sol[e_da.slice_id] == 10
    assert sol[e_ba.slice_id] == 0

    residuals = compute_residuals(edges, sol)
    assert len(residuals) == 1
    assert (residuals[0].debtor, residuals[0].creditor, residuals[0].face_atoms) == (b, a, 10)


def test_clearing_8_agent_ring_exact_worked_example() -> None:
    """V07 §8 exact 8-agent ring: 780 -> 640 cancelled + 80 novated = 60 residual (92.3077%)."""
    # Generate 8 real secp256k1 KeyPairs and assign A..H in ascending pubkey order so
    # direct_net_invoices matches the exact V07 §8.4 table (A->B 20, D->C 10, F->E 20, H->G 10)
    raw_kps = sorted((KeyPair.from_seed(f"agent-{i}".encode()) for i in range(8)), key=lambda kp: kp.pubkey)
    kps = dict(zip("ABCDEFGH", raw_kps))
    pk_to_name = {kp.pubkey: name for name, kp in kps.items()}

    ring_spec = [
        ("A", "B", 120),
        ("B", "C", 100),
        ("C", "D", 90),
        ("D", "E", 100),
        ("E", "F", 80),
        ("F", "G", 100),
        ("G", "H", 90),
        ("H", "A", 100),
    ]
    edges = [
        _mk_edge(kps[u].pubkey, kps[v].pubkey, amt, tag=f"{u}->{v}", registry_seq=i + 1)
        for i, (u, v, amt) in enumerate(ring_spec)
    ]

    proposal = build_clearing_proposal(
        domain_id=DOMAIN_ID,
        epoch_id=EPOCH_ID,
        edges=edges,
        consent_deadline_ms=2_000_000,
        allow_all_novation=True,
    )

    assert proposal.gross_presented == 780
    assert proposal.cycle_cancelled == 640
    assert proposal.post_cycle_residual_total == 140
    assert proposal.novation_eliminated == 80
    assert proposal.final_settlement_total == 60
    assert len(proposal.replacement_obligations) == 4
    named_invs = [
        (pk_to_name[r.debtor], pk_to_name[r.creditor], r.face_atoms)
        for r in proposal.replacement_obligations
    ]
    assert named_invs == [("A", "B", 20), ("D", "C", 10), ("F", "E", 20), ("H", "G", 10)]

    reduced, gross = proposal.gross_reduction_bps_exact
    assert (reduced, gross) == (720, 780)
    # 720 / 780 = 0.923076923... -> 92.3077%
    assert round(100 * reduced / gross, 4) == 92.3077

    # Net positions preserved exactly
    orig_net = compute_net_positions(edges)
    final_net = compute_net_positions(proposal.replacement_obligations)
    assert final_net == orig_net
    assert orig_net[kps["A"].pubkey] == 20
    assert orig_net[kps["B"].pubkey] == -20
    assert orig_net[kps["C"].pubkey] == -10
    assert orig_net[kps["D"].pubkey] == 10
    assert orig_net[kps["E"].pubkey] == -20
    assert orig_net[kps["F"].pubkey] == 20
    assert orig_net[kps["G"].pubkey] == -10
    assert orig_net[kps["H"].pubkey] == 10

    # All 8 parties sign NovationConsent -> commits cleanly
    assert proposal.requires_novation_consent
    assert len(proposal.required_signers) == 8
    pid = proposal.proposal_id()
    rep_root = proposal.replacement_root()
    col_root = proposal.collateral_root()

    slices_by_party: dict[bytes, list[bytes]] = {}
    for e in edges:
        slices_by_party.setdefault(e.issuer, []).append(e.slice_id)
        slices_by_party.setdefault(e.holder, []).append(e.slice_id)

    consents = []
    for name, kp in kps.items():
        u_con = NovationConsent(
            proposal_id=pid,
            signer=kp.pubkey,
            authorized_input_slices=tuple(slices_by_party[kp.pubkey]),
            accepted_replacement_root=rep_root,
            accepted_collateral_root=col_root,
            expiry_ms=2_000_000,
        )
        consents.append(
            NovationConsent(
                proposal_id=u_con.proposal_id,
                signer=u_con.signer,
                authorized_input_slices=u_con.authorized_input_slices,
                accepted_replacement_root=u_con.accepted_replacement_root,
                accepted_collateral_root=u_con.accepted_collateral_root,
                expiry_ms=u_con.expiry_ms,
                signature=kp.sign(u_con.signing_digest()),
            )
        )

    commit = commit_clearing_proposal(proposal, consents, now_ms=1_500_000)
    assert commit.committed_novation
    assert commit.cycle_cancelled == 640
    assert commit.novation_eliminated == 80
    assert sum(r.face_atoms for r in commit.active_obligations) == 60
    assert commit.missing_or_invalid_signers == ()


def test_clearing_arbitrary_cycle_lengths_up_to_1000() -> None:
    """V07 §20.1 & §20.2: arbitrary cycle lengths 2..1000+ and unequal capacities."""
    for n in (2, 3, 4, 5, 8, 32, 128, 1000):
        edges = [
            _mk_edge(
                f"N{i:04d}".encode(),
                f"N{(i + 1) % n:04d}".encode(),
                100,
                tag=f"c{n}-{i}",
                registry_seq=i,
            )
            for i in range(n)
        ]
        sol = solve_canonical_circulation(edges)
        assert sum(sol.values()) == n * 100
        assert all(v == 100 for v in sol.values())

    # Unequal capacities (v07 §20.2): 120, 70, 110, 90 -> 280 cancelled, 110 residual
    uneq = [
        _mk_edge(b"A", b"B", 120, tag="u1"),
        _mk_edge(b"B", b"C", 70, tag="u2"),
        _mk_edge(b"C", b"D", 110, tag="u3"),
        _mk_edge(b"D", b"A", 90, tag="u4"),
    ]
    sol_u = solve_canonical_circulation(uneq)
    assert sum(sol_u.values()) == 280
    assert all(v == 70 for v in sol_u.values())
    assert sum(r.face_atoms for r in compute_residuals(uneq, sol_u)) == 110


def test_clearing_tarjan_scc_zeros_cross_scc_edges() -> None:
    """Cross-SCC bridges MUST get x_e = 0 while each SCC clears independently."""
    # SCC 1: A <-> B (100); SCC 2: C -> D -> E -> C (50); Bridge: B -> C (999)
    e_ab = _mk_edge(b"A", b"B", 100, tag="s1")
    e_ba = _mk_edge(b"B", b"A", 100, tag="s2")
    e_bridge = _mk_edge(b"B", b"C", 999, tag="bridge")
    e_cd = _mk_edge(b"C", b"D", 50, tag="s3")
    e_de = _mk_edge(b"D", b"E", 50, tag="s4")
    e_ec = _mk_edge(b"E", b"C", 50, tag="s5")
    edges = [e_ab, e_ba, e_bridge, e_cd, e_de, e_ec]

    sccs = tarjan_scc([b"A", b"B", b"C", b"D", b"E"], [(e.issuer, e.holder) for e in edges])
    assert len(sccs) == 2
    assert [b"A", b"B"] in sccs and [b"C", b"D", b"E"] in sccs

    sol = solve_canonical_circulation(edges)
    assert sol[e_bridge.slice_id] == 0
    assert sum(sol.values()) == 350


def test_clearing_200_random_graphs_match_networkx_network_simplex() -> None:
    """Cross-verify 200 randomized multi-agent graphs (with parallel edges & large caps) against NetworkX."""
    rng = random.Random(20261213)
    for trial in range(200):
        num_agents = rng.randint(3, 14)
        agents = [f"AG{i:02d}".encode() for i in range(num_agents)]
        num_edges = rng.randint(num_agents, num_agents * 3)
        edges: list[ClearingEdge] = []
        for idx in range(num_edges):
            u = rng.choice(agents)
            v = rng.choice(agents)
            while v == u:
                v = rng.choice(agents)
            # Mix small & large capacities (up to 10^9) to verify capacity-independence
            cap = rng.randint(1, 500) if trial % 2 == 0 else rng.randint(10_000, 10**9)
            edges.append(
                _mk_edge(
                    u,
                    v,
                    cap,
                    tag=f"t{trial}-e{idx}",
                    maturity_ms=rng.choice([1000, 2000, 3000]),
                    registry_seq=idx,
                )
            )

        expected_opt = _nx_primary_optimum(edges)
        prim = solve_primary_circulation(edges)
        canon = solve_canonical_circulation(edges)

        assert sum(prim.values()) == expected_opt, f"trial {trial}: primary mismatch"
        assert sum(canon.values()) == expected_opt, f"trial {trial}: canonical mismatch"

        # Check exact conservation at every node
        for sol in (prim, canon):
            bal: dict[bytes, int] = {}
            for e in edges:
                x = sol[e.slice_id]
                assert 0 <= x <= e.face_atoms
                bal[e.issuer] = bal.get(e.issuer, 0) + x
                bal[e.holder] = bal.get(e.holder, 0) - x
            assert all(b == 0 for b in bal.values())


def test_clearing_lexicographic_tie_breaking_permutation_invariant_and_oracle_verified() -> None:
    """V07 §6.5 / §20.4: exact lexicographic tie-breaking matches NetworkX oracle & is permutation-invariant."""
    # §20.4 deterministic tie: A->B 10, B->C 10, C->A 10, B->D 10, D->A 10
    e_ab = _mk_edge(b"A", b"B", 10, tag="ab", maturity_ms=100, registry_seq=1)
    e_bc = _mk_edge(b"B", b"C", 10, tag="bc", maturity_ms=100, registry_seq=2)
    e_ca = _mk_edge(b"C", b"A", 10, tag="ca", maturity_ms=100, registry_seq=3)
    e_bd = _mk_edge(b"B", b"D", 10, tag="bd", maturity_ms=200, registry_seq=4)
    e_da = _mk_edge(b"D", b"A", 10, tag="da", maturity_ms=200, registry_seq=5)
    tie_edges = [e_ab, e_bc, e_ca, e_bd, e_da]

    ref = solve_canonical_circulation(tie_edges)
    assert ref == _nx_lexicographic_oracle(tie_edges)
    assert ref[e_bc.slice_id] == 10 and ref[e_ca.slice_id] == 10
    assert ref[e_bd.slice_id] == 0 and ref[e_da.slice_id] == 0

    # Flip priority so B->D matures earlier -> MUST select B->D->A triangle instead
    e_bd_early = _mk_edge(b"B", b"D", 10, tag="bd", maturity_ms=50, registry_seq=4)
    tie_edges_flipped = [e_ab, e_bc, e_ca, e_bd_early, e_da]
    ref_flipped = solve_canonical_circulation(tie_edges_flipped)
    assert ref_flipped == _nx_lexicographic_oracle(tie_edges_flipped)
    assert ref_flipped[e_bd_early.slice_id] == 10 and ref_flipped[e_da.slice_id] == 10
    assert ref_flipped[e_bc.slice_id] == 0

    # 25 randomized tie-rich graphs checked against BOTH 10 random shuffles AND NetworkX lexmax oracle
    rng = random.Random(777)
    for trial in range(25):
        agents = [f"T{i}".encode() for i in range(rng.randint(4, 7))]
        edges = []
        for idx in range(rng.randint(8, 16)):
            u, v = rng.sample(agents, 2)
            # Uniform small capacities induce many tied optimal circulations!
            edges.append(
                _mk_edge(
                    u,
                    v,
                    rng.choice([10, 20, 30]),
                    tag=f"lex{trial}-{idx}",
                    maturity_ms=rng.choice([100, 200]),
                    registry_seq=idx,
                )
            )
        oracle = _nx_lexicographic_oracle(edges)
        baseline = solve_canonical_circulation(edges)
        assert baseline == oracle, f"lex oracle mismatch on trial {trial}"
        for _ in range(10):
            shuffled = list(edges)
            rng.shuffle(shuffled)
            assert solve_canonical_circulation(shuffled) == baseline


def test_clearing_novation_consent_refusal_and_partial_fallback() -> None:
    """A->B->C chain has 0 cycle cancellation; novation requires ALL 3 consents incl. zero-net B."""
    kp_a = KeyPair.from_seed(b"nov-A")
    kp_b = KeyPair.from_seed(b"nov-B")
    kp_c = KeyPair.from_seed(b"nov-C")
    e_ab = _mk_edge(kp_a.pubkey, kp_b.pubkey, 100, tag="ab", registry_seq=1)
    e_bc = _mk_edge(kp_b.pubkey, kp_c.pubkey, 100, tag="bc", registry_seq=2)

    # Without novation opt-in: cycle cancellation is 0, original edges preserved
    no_nov = build_clearing_proposal(
        domain_id=DOMAIN_ID,
        epoch_id=EPOCH_ID,
        edges=[e_ab, e_bc],
        consent_deadline_ms=10_000,
        allow_all_novation=False,
    )
    assert no_nov.cycle_cancelled == 0
    assert not no_nov.requires_novation_consent
    assert len(no_nov.replacement_obligations) == 2

    # With novation opt-in: compresses A->B->C (200) into A->C (100), requires A, B (zero-net!), and C
    prop = build_clearing_proposal(
        domain_id=DOMAIN_ID,
        epoch_id=EPOCH_ID,
        edges=[e_ab, e_bc],
        consent_deadline_ms=10_000,
        allow_all_novation=True,
    )
    assert prop.cycle_cancelled == 0
    assert prop.novation_eliminated == 100
    assert prop.final_settlement_total == 100
    assert prop.requires_novation_consent
    assert set(prop.required_signers) == {kp_a.pubkey, kp_b.pubkey, kp_c.pubkey}

    pid = prop.proposal_id()
    rep_root = prop.replacement_root()
    col_root = prop.collateral_root()

    def _sign_consent(kp: KeyPair, slices: tuple[bytes, ...], expiry: int = 10_000) -> NovationConsent:
        u = NovationConsent(pid, kp.pubkey, slices, rep_root, col_root, expiry)
        return NovationConsent(pid, kp.pubkey, slices, rep_root, col_root, expiry, kp.sign(u.signing_digest()))

    con_a = _sign_consent(kp_a, (e_ab.slice_id,))
    con_b = _sign_consent(kp_b, (e_ab.slice_id, e_bc.slice_id))
    con_c = _sign_consent(kp_c, (e_bc.slice_id,))

    # Refusal by zero-net intermediate B -> novation REJECTED, fallback preserves original A->B & B->C!
    refused = commit_clearing_proposal(prop, [con_a, con_c], now_ms=5_000)
    assert not refused.committed_novation
    assert refused.novation_eliminated == 0
    assert refused.missing_or_invalid_signers == (kp_b.pubkey,)
    assert len(refused.active_obligations) == 2

    # Full consent from A, B, and C -> commits A->C 100!
    ok = commit_clearing_proposal(prop, [con_a, con_b, con_c], now_ms=5_000)
    assert ok.committed_novation
    assert ok.novation_eliminated == 100
    assert len(ok.active_obligations) == 1
    assert ok.active_obligations[0].debtor == kp_a.pubkey
    assert ok.active_obligations[0].creditor == kp_c.pubkey
    assert ok.active_obligations[0].face_atoms == 100

    # Partial novation permissions (v07 §7.4): chain A->B->C->D (100 each = 300).
    # If D refuses A's credit but C accepts A's credit (pair (A, C) approved), compress A->B->C into A->C
    # while keeping C->D intact -> total residual drops from 300 to 200!
    kp_d = KeyPair.from_seed(b"nov-D")
    e_cd = _mk_edge(kp_c.pubkey, kp_d.pubkey, 100, tag="cd", registry_seq=3)
    partial_prop = build_clearing_proposal(
        domain_id=DOMAIN_ID,
        epoch_id=EPOCH_ID,
        edges=[e_ab, e_bc, e_cd],
        consent_deadline_ms=10_000,
        allow_all_novation=False,
        approved_novation_pairs=[(kp_a.pubkey, kp_c.pubkey)],
    )
    assert partial_prop.post_cycle_residual_total == 300
    assert partial_prop.final_settlement_total == 200
    assert partial_prop.novation_eliminated == 100
    # D's edge C->D is unchanged, so only A, B, C are required signers (NOT D!)
    assert set(partial_prop.required_signers) == {kp_a.pubkey, kp_b.pubkey, kp_c.pubkey}


def test_clearing_anti_sybil_history_and_dishonor_rehabilitation_state_machine() -> None:
    """V07 §13-15: circular clearing gives 0 credit history; DishonorReceipt & exact rehabilitation ladder."""
    issuer = KeyPair.from_seed(b"issuer-X")
    creditor = KeyPair.from_seed(b"creditor-Y")

    # Anti-Sybil history: 1,000,000 circular cancellation contributes ZERO unsecured history
    hist = CounterpartyHistory(issuer=issuer.pubkey)
    hist.record_circular_cancellation(1_000_000)
    hist.record_collateral_recovery(500_000)
    assert hist.gross_circular_cancellation == 1_000_000
    assert hist.eligible_unsecured_history_principal == 0
    assert hist.independent_counterparty_count == 0
    hist.record_verified_delivery(creditor.pubkey, 25_000)
    hist.record_external_reserve_settlement(creditor.pubkey, 15_000)
    assert hist.eligible_unsecured_history_principal == 40_000
    assert hist.independent_counterparty_count == 1

    # Automated Dishonor & Credit State Machine
    sm = IssuerCreditStateMachine(issuer=issuer.pubkey)
    assert sm.state == IssuerCreditState.HEALTHY and sm.state_bps == 10_000

    sm.flag_reserve_pressure()
    assert sm.state == IssuerCreditState.WATCH and sm.state_bps == 5_000

    inv_id = blake2b256(b"inv-1")
    ob_root = blake2b256(b"ob-root-1")
    ev_root = blake2b256(b"ev-root-1")

    def _mk_receipt(
        prev: bytes | None,
        settled: int,
        recovered: int,
        outstanding: int,
        cls: DishonorClassification,
        reason: DishonorReasonCode,
    ) -> DishonorReceipt:
        u = DishonorReceipt(
            previous_receipt_id=prev,
            domain_id=DOMAIN_ID,
            epoch_id=EPOCH_ID,
            issuer=issuer.pubkey,
            reporting_creditor=creditor.pubkey,
            invoice_id=inv_id,
            obligation_root=ob_root,
            asset_id=USE_ASSET,
            principal_atoms=1000,
            settled_atoms=settled,
            recovered_atoms=recovered,
            outstanding_atoms=outstanding,
            deadline_ms=10_000,
            observation_time_ms=10_500,
            classification=cls,
            reason_code=reason,
            evidence_root=ev_root,
        )
        return DishonorReceipt(
            previous_receipt_id=u.previous_receipt_id,
            domain_id=u.domain_id,
            epoch_id=u.epoch_id,
            issuer=u.issuer,
            reporting_creditor=u.reporting_creditor,
            invoice_id=u.invoice_id,
            obligation_root=u.obligation_root,
            asset_id=u.asset_id,
            principal_atoms=u.principal_atoms,
            settled_atoms=u.settled_atoms,
            recovered_atoms=u.recovered_atoms,
            outstanding_atoms=u.outstanding_atoms,
            deadline_ms=u.deadline_ms,
            observation_time_ms=u.observation_time_ms,
            classification=u.classification,
            reason_code=u.reason_code,
            evidence_root=u.evidence_root,
            reporter_signature=creditor.sign(u.signing_digest()),
        )

    # Conservation violation rejected
    with pytest.raises(ClearingError, match="conservation"):
        _mk_receipt(None, 100, 100, 900, DishonorClassification.MISSED_CUTOFF, DishonorReasonCode.NO_SETTLEMENT_EVIDENCE)

    # WATCH -> FROZEN (0 bps)
    r1 = _mk_receipt(None, 0, 0, 1000, DishonorClassification.MISSED_CUTOFF, DishonorReasonCode.NO_SETTLEMENT_EVIDENCE)
    id1 = sm.record_missed_cutoff(r1)
    assert sm.state == IssuerCreditState.FROZEN and sm.state_bps == 0
    assert available_unsecured_credit(
        policy_cap=10_000, concentration_cap=10_000, delivery_cap=10_000, liquidity_cap=10_000,
        state_bps=sm.state_bps, performance_bps=10_000, outstanding_unsecured=0,
    ) == 0

    # FROZEN -> DISHONORED (0 bps)
    r2 = _mk_receipt(id1, 0, 0, 1000, DishonorClassification.CONFIRMED_DISHONOR, DishonorReasonCode.ERG_RESERVE_UNSPENT_AT_DEADLINE)
    id2 = sm.confirm_dishonor(r2)
    assert sm.state == IssuerCreditState.DISHONORED and sm.state_bps == 0

    # DISHONORED -> RECOVERY (0 bps), partial then full recovery
    r3 = _mk_receipt(id2, 0, 350, 650, DishonorClassification.PARTIALLY_RECOVERED, DishonorReasonCode.ERG_RESERVE_UNSPENT_AT_DEADLINE)
    id3 = sm.record_recovery(r3, newly_recovered_atoms=350)
    assert sm.state == IssuerCreditState.RECOVERY and sm.unpaid_arrears == 650 and sm.state_bps == 0
    with pytest.raises(ClearingError, match="unpaid_arrears"):
        sm.record_clean_secured_epoch()

    r4 = _mk_receipt(id3, 0, 1000, 0, DishonorClassification.RECOVERED, DishonorReasonCode.PAYMENT_CONFIRMED_LATE)
    sm.record_recovery(r4, newly_recovered_atoms=650)
    assert sm.unpaid_arrears == 0 and sm.state_bps == 0
    assert len(sm.dishonor_log.history_for_invoice(inv_id)) == 4

    # Exact rehabilitation ladder: 5 -> 10%, 15 -> 25%, 30 -> 50%, 60 -> 75% (PROBATION) / 100% (HEALTHY)
    sm.record_clean_secured_epoch(count=4)
    assert sm.state == IssuerCreditState.RECOVERY and sm.state_bps == 0
    sm.record_clean_secured_epoch(count=1)  # 5
    assert sm.state == IssuerCreditState.PROBATION and sm.state_bps == 1_000
    sm.record_clean_secured_epoch(count=10)  # 15
    assert sm.state == IssuerCreditState.PROBATION and sm.state_bps == 2_500
    sm.record_clean_secured_epoch(count=15)  # 30
    assert sm.state == IssuerCreditState.PROBATION and sm.state_bps == 5_000
    sm.record_clean_secured_epoch(count=30)  # 60 without fresh underwriting -> 7500 bps cap
    assert sm.state == IssuerCreditState.PROBATION and sm.state_bps == 7_500
    sm.grant_fresh_underwriting()  # 60 + fresh underwriting -> HEALTHY (10000 bps = 100%)
    assert sm.state == IssuerCreditState.HEALTHY and sm.state_bps == 10_000

    assert rehabilitation_cap_bps(5) == 1_000
    assert rehabilitation_cap_bps(15) == 2_500
    assert rehabilitation_cap_bps(30) == 5_000
    assert rehabilitation_cap_bps(60, fresh_underwriting=True) == 10_000


# ===========================================================================
# 2. SECONDARY PAR-VS-WILDCAT DISCOUNTING (v08) & V11 COLLATERAL MATH
# ===========================================================================


def test_v08_risk_1_all_7_mandatory_vectors() -> None:
    """Verify ALL 7 mandatory V08 §6.5 test vectors (F = 100_000_000): 10000, 9950, 9900, 9200, 7800, 6700, 0."""
    face = 100_000_000
    vectors = [
        # (name, reserve, guarantee, paid, due, blocks, expected_bid, expected_purchase)
        ("Fully secured", 100_000_000, 0, 0, 1, 720, 10_000, 100_000_000),
        ("Disciplined", 40_000_000, 10_000_000, 99, 100, 360, 9_950, 99_500_000),
        ("Accepted", 20_000_000, 60_000_000, 95, 100, 360, 9_900, 99_000_000),
        ("Intermediate", 20_000_000, 0, 90, 100, 360, 9_200, 92_000_000),
        ("Wildcat", 25_000_000, 20_000_000, 60, 100, 360, 7_800, 78_000_000),
        ("Wildcat longer tenor", 25_000_000, 20_000_000, 60, 100, 720, 6_700, 67_000_000),
        ("Unknown unsecured", 0, 0, 0, 1, 720, 0, 0),
    ]
    for name, res, guar, paid, due, blocks, exp_bid, exp_purch in vectors:
        got_bid = v08_risk_1_bid_bps(face, res, guar, paid, due, blocks)
        assert got_bid == exp_bid, f"vector {name!r}: got {got_bid}, expected {exp_bid}"
        assert v08_purchase_amount(face, got_bid) == exp_purch

    # Also verify due_history == 0 behavior: NO_BID (0) when unsecured > 0, par (10000) when fully secured
    assert v08_risk_1_bid_bps(face, 0, 0, 0, 0, 720) == 0
    assert v08_risk_1_bid_bps(face, face, 0, 0, 0, 720) == 10_000


def test_v08_clearing_history_cold_start_and_zero_credit_for_rescue_seizure_late() -> None:
    """V08-RISK-2 cold-start & diversity caps (<5 -> 0; <3 counterparties -> 0; 5..19 -> <=8000; <10x den -> <=8000)."""
    iss = KeyPair.from_seed(b"hist-issuer").pubkey
    cps = tuple(KeyPair.from_seed(f"hist-cp-{k}".encode()).pubkey for k in range(4))

    def _obs(
        epoch: int,
        face: int,
        paid: int,
        *,
        net: int = 0,
        seized: int = 0,
        guar: int = 0,
        late: int = 0,
        cp: bytes | None = None,
    ) -> ClearingObservation:
        return ClearingObservation(
            issuer_pubkey=iss,
            asset_id=USE_ASSET,
            epoch_height=epoch * 720,
            note_id=blake2b256(f"note-{epoch}".encode()),
            face_value=face,
            issuer_paid_amount=paid,
            netting_amount=net,
            reserve_recovered_amount=seized,
            guarantor_paid_amount=guar,
            late_paid_amount=late,
            counterparty_pubkey=cps[(epoch - 1) % 3] if cp is None else cp,
        )

    # < 5 epochs -> p = 0 even with 100% punctual repayment across 3 counterparties
    h4 = compute_effective_clearing_history([_obs(i, 1000, 1000) for i in range(1, 5)], issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=100)
    assert (h4.paid_history, h4.due_history) == (0, 1) and h4.effective_rate_bps == 0

    # 5..19 epochs with 100% repayment across 3 counterparties -> capped at 8000 bps (4/5)
    h10 = compute_effective_clearing_history([_obs(i, 1000, 1000) for i in range(1, 11)], issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=100)
    assert h10.effective_rate_bps == 8_000 and h10.cold_start_capped and h10.distinct_counterparties == 3

    # >= 20 epochs but denominator < 10x proposed_unsecured -> capped at 8000 bps
    h20_small = compute_effective_clearing_history([_obs(i, 100, 100) for i in range(1, 21)], issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=500)
    assert h20_small.raw_due == 2000 < 5000 and h20_small.effective_rate_bps == 8_000 and h20_small.denominator_capped

    # >= 20 epochs, >= 3 independent external counterparties, sufficient denominator -> full 10000 bps
    h20_ok = compute_effective_clearing_history([_obs(i, 1000, 1000) for i in range(1, 21)], issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=500)
    assert h20_ok.effective_rate_bps == 10_000 and not h20_ok.counterparty_diversity_capped

    # Seizure, guarantor rescue, late payment, and circular netting contribute ZERO punctuality credit!
    h_rescued = compute_effective_clearing_history(
        [_obs(i, 1000, 0, seized=400, guar=400, late=200) for i in range(1, 25)],
        issuer_pubkey=iss,
        asset_id=USE_ASSET,
        proposed_unsecured=100,
    )
    assert h_rescued.raw_paid == 0 and h_rescued.effective_rate_bps == 0

    # B2 regression (V08-RISK-2): circular wash-netting stripped from on_time_punctual_amount & par score
    assert _obs(1, 1000, 0, net=1000).on_time_punctual_amount == 0
    assert _obs(1, 1000, 400, net=600).on_time_punctual_amount == 400
    assert _obs(1, 1000, 1000, cp=iss).on_time_punctual_amount == 0
    h_wash = compute_effective_clearing_history(
        [_obs(i, 1000, 0, net=1000, cp=cps[i % 4]) for i in range(1, 26)],
        issuer_pubkey=iss,
        asset_id=USE_ASSET,
        proposed_unsecured=100,
    )
    assert h_wash.raw_paid == 0 and h_wash.effective_rate_bps == 0 and h_wash.distinct_counterparties == 0

    # B2 regression: < 3 independent external counterparties (0/None, 1, 2, 2+self, 2+netting-only) -> p = 0
    unattributed = [
        ClearingObservation(
            issuer_pubkey=iss,
            asset_id=USE_ASSET,
            epoch_height=i * 720,
            note_id=blake2b256(f"unattr-{i}".encode()),
            face_value=1000,
            issuer_paid_amount=1000,
        )
        for i in range(1, 26)
    ]
    assert unattributed[0].on_time_punctual_amount == 0
    h_none = compute_effective_clearing_history(unattributed, issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=100)
    assert h_none.effective_rate_bps == 0 and h_none.counterparty_diversity_capped

    h_two = compute_effective_clearing_history(
        [_obs(i, 1000, 1000, cp=cps[i % 2]) for i in range(1, 26)],
        issuer_pubkey=iss,
        asset_id=USE_ASSET,
        proposed_unsecured=100,
    )
    assert h_two.effective_rate_bps == 0 and h_two.distinct_counterparties == 2 and h_two.counterparty_diversity_capped

    h_two_plus_self = compute_effective_clearing_history(
        [_obs(i, 1000, 1000, cp=cps[i % 2]) for i in range(1, 21)] + [_obs(21, 1000, 1000, cp=iss)],
        issuer_pubkey=iss,
        asset_id=USE_ASSET,
        proposed_unsecured=100,
    )
    assert h_two_plus_self.effective_rate_bps == 0 and h_two_plus_self.distinct_counterparties == 2

    h_two_plus_net = compute_effective_clearing_history(
        [_obs(i, 1000, 1000, cp=cps[i % 2]) for i in range(1, 21)] + [_obs(21, 1000, 0, net=1000, cp=cps[2])],
        issuer_pubkey=iss,
        asset_id=USE_ASSET,
        proposed_unsecured=100,
    )
    assert h_two_plus_net.effective_rate_bps == 0 and h_two_plus_net.distinct_counterparties == 2

    # Unattributed observations cannot inflate raw_paid even with 3 dust peers
    dust_plus_unattr = [_obs(i, 1, 1, cp=cps[i - 1]) for i in range(1, 4)] + unattributed
    h_dust = compute_effective_clearing_history(dust_plus_unattr, issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=100)
    assert h_dust.raw_paid == 3 and h_dust.effective_rate_bps < 10

    # Blocker #3 regression: 1-atom Sybil dust peers cannot bypass V08-RISK-2 diversity floor
    sybil_dust = (
        [_obs(i, 1_000_000, 1_000_000, cp=cps[0]) for i in range(1, 21)]
        + [_obs(21, 1, 1, cp=cps[1]), _obs(22, 1, 1, cp=cps[2])]
    )
    h_sybil = compute_effective_clearing_history(
        sybil_dust, issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=100
    )
    assert h_sybil.distinct_counterparties == 1
    assert h_sybil.counterparty_diversity_capped is True
    assert h_sybil.effective_rate_bps == 0

    # Counterparties below proposed_unsecured // min_independent_counterparties floor do not count
    tiny_vs_proposed = [_obs(i, 10, 10, cp=cps[(i - 1) % 3]) for i in range(1, 22)]
    h_tiny = compute_effective_clearing_history(
        tiny_vs_proposed, issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=1_000
    )
    assert h_tiny.distinct_counterparties == 0
    assert h_tiny.counterparty_diversity_capped is True
    assert h_tiny.effective_rate_bps == 0

    with pytest.raises(DiscountError, match="min_independent_counterparties"):
        compute_effective_clearing_history([], issuer_pubkey=iss, asset_id=USE_ASSET, proposed_unsecured=0, min_independent_counterparties=2)


def test_v08_note_offer_discount_quote_no_market_utxo_dedup_and_wash_trade() -> None:
    """Signed NoteOffer & DiscountQuote: NO_MARKET if empty, UTXO-deduplicated depth, wash-trade exclusion."""
    issuer = KeyPair.from_seed(b"v08-issuer")
    owner = KeyPair.from_seed(b"v08-owner")
    bidder1 = KeyPair.from_seed(b"v08-bidder1")
    bidder2 = KeyPair.from_seed(b"v08-bidder2")
    bidder3 = KeyPair.from_seed(b"v08-bidder3")

    offer_u = NoteOffer(
        network_id="ergo-mainnet",
        nonce=blake2b256(b"off-nonce"),
        note_id=blake2b256(b"note-1"),
        note_terms_hash=blake2b256(b"terms-1"),
        state_box_id=blake2b256(b"box-1"),
        assignment_seq=1,
        owner_pubkey=owner.pubkey,
        issuer_pubkey=issuer.pubkey,
        asset_id=USE_ASSET,
        face_value=100_000_000,
        maturity_height=1_800_000,
        reserve_amount=40_000_000,
        funded_guarantees=10_000_000,
        ask_price_bps=9_900,
        valid_from_height=1_799_640,
        expires_height=1_799_652,
    )
    offer = NoteOffer(
        network_id=offer_u.network_id,
        nonce=offer_u.nonce,
        note_id=offer_u.note_id,
        note_terms_hash=offer_u.note_terms_hash,
        state_box_id=offer_u.state_box_id,
        assignment_seq=offer_u.assignment_seq,
        owner_pubkey=offer_u.owner_pubkey,
        issuer_pubkey=offer_u.issuer_pubkey,
        asset_id=offer_u.asset_id,
        face_value=offer_u.face_value,
        maturity_height=offer_u.maturity_height,
        reserve_amount=offer_u.reserve_amount,
        funded_guarantees=offer_u.funded_guarantees,
        ask_price_bps=offer_u.ask_price_bps,
        valid_from_height=offer_u.valid_from_height,
        expires_height=offer_u.expires_height,
        owner_signature=owner.sign(offer_u.signing_digest()),
    )

    # Empty book -> NO_MARKET, NEVER implied par!
    empty_obs = evaluate_note_market(offer, [], current_height=1_799_640)
    assert empty_obs.status == "NO_MARKET" and empty_obs.best_bid_bps is None

    def _mk_quote(kp: KeyPair, bps: int, boxes: tuple[bytes, ...], tag: str, kind: QuoteKind = QuoteKind.FIRM) -> DiscountQuote:
        qu = DiscountQuote(
            network_id="ergo-mainnet",
            nonce=blake2b256(tag.encode()),
            offer_id=offer.offer_id(),
            note_id=offer.note_id,
            state_box_id=offer.state_box_id,
            bidder_pubkey=kp.pubkey,
            asset_id=USE_ASSET,
            face_value=100_000_000,
            bid_price_bps=bps,
            purchase_amount=v08_purchase_amount(100_000_000, bps),
            snapshot_height=1_799_640,
            funding_box_ids=boxes,
            quote_kind=kind,
            expires_height=1_799_646,
        )
        return DiscountQuote(
            network_id=qu.network_id,
            nonce=qu.nonce,
            offer_id=qu.offer_id,
            note_id=qu.note_id,
            state_box_id=qu.state_box_id,
            bidder_pubkey=qu.bidder_pubkey,
            asset_id=qu.asset_id,
            face_value=qu.face_value,
            bid_price_bps=qu.bid_price_bps,
            purchase_amount=qu.purchase_amount,
            snapshot_height=qu.snapshot_height,
            funding_box_ids=qu.funding_box_ids,
            quote_kind=qu.quote_kind,
            expires_height=qu.expires_height,
            bidder_signature=kp.sign(qu.signing_digest()),
        )

    shared_utxo = blake2b256(b"shared-funding-utxo")
    distinct_utxo = blake2b256(b"distinct-funding-utxo")
    q_best = _mk_quote(bidder1, 9_950, (shared_utxo,), "q1")
    q_phantom = _mk_quote(bidder2, 9_900, (shared_utxo,), "q2")  # Shares UTXO -> phantom liquidity!
    q_distinct = _mk_quote(bidder3, 9_850, (distinct_utxo,), "q3")
    q_wash = _mk_quote(issuer, 10_000, (blake2b256(b"wash-utxo"),), "q-wash")  # Self-bid by issuer rejected!
    q_indicative = _mk_quote(bidder3, 9_999, (), "q-ind", kind=QuoteKind.INDICATIVE)

    obs = evaluate_note_market(
        offer,
        [q_best, q_phantom, q_distinct, q_wash, q_indicative],
        current_height=1_799_641,
    )
    assert obs.status == "ACTIVE_MARKET"
    assert obs.best_bid_bps == 9_950
    assert obs.discount_bps == 50
    assert obs.best_quote_id == q_best.quote_id()
    assert obs.executable_quote_count == 3
    assert obs.phantom_duplicate_quotes == 1
    assert obs.rejected_quotes == 2  # wash trade + indicative
    # Deduplicated depth = 99_500_000 (bidder1) + 98_500_000 (bidder3); bidder2's shared UTXO counted 0!
    assert obs.deduplicated_bid_depth_atoms == 99_500_000 + 98_500_000


def test_v08_limit_1_quartic_contraction_table_local_gates_and_financing_tax() -> None:
    """V08 §9.2-9.3: exact quartic contraction table, <8000/<7000 gates, and working-capital F_req."""
    c_base = 10_000_000_000  # 10,000 USE (6 decimals)
    # Exact floor(10_000_000_000 * (B / 10000)^4)
    expected_quartic = {
        10_000: 10_000_000_000,
        9_950: 9_801_495_006,  # 9,801.50 USE
        9_500: 8_145_062_500,  # 8,145.06 USE
        9_000: 6_561_000_000,  # 6,561.00 USE
        7_800: 3_701_505_600,  # 3,701.51 USE
        6_000: 1_296_000_000,  # 1,296.00 USE
    }
    for bid, exp_q in expected_quartic.items():
        res = v08_limit_1_contraction(c_base, bid)
        assert res.quartic_ceiling == exp_q
        if bid >= 8_000:
            assert not res.unsecured_suspended and not res.require_full_security
            assert res.effective_unsecured_ceiling == exp_q
        elif bid >= 7_000:
            assert res.unsecured_suspended and not res.require_full_security
            assert res.effective_unsecured_ceiling == 0
        else:
            assert res.unsecured_suspended and res.require_full_security
            assert res.effective_unsecured_ceiling == 0

    # Unresolved default suspends new unsecured even at 10,000 bps
    def_res = v08_limit_1_contraction(c_base, 10_000, has_unresolved_default=True)
    assert def_res.unsecured_suspended and def_res.effective_unsecured_ceiling == 0

    # B_eff = min(B_local, B_observed)
    min_res = v08_limit_1_contraction(c_base, 9_950, 9_000)
    assert min_res.b_effective == 9_000 and min_res.quartic_ceiling == 6_561_000_000

    # Working-capital financing tax F_req = ceil(10000 * W / B) in cents (W = 10,000.00 = 1_000_000)
    assert required_face_for_working_capital(1_000_000, 10_000) == 1_000_000
    assert required_face_for_working_capital(1_000_000, 9_950) == 1_005_026
    assert required_face_for_working_capital(1_000_000, 9_000) == 1_111_112
    assert required_face_for_working_capital(1_000_000, 7_800) == 1_282_052


def test_v11_erg_backing_use_worked_shock_margin_states_dutch_auction_and_productivity_norm() -> None:
    """V11 §2, §5.3, §7, §8: exact k, 1,000 USE shock (10,702.22 -> 16,481.42 ERG), margin states & Dutch auction."""
    # Exact stress factor k = 64239/137500 -> 53.2807% haircut, CR_min ≈ 214.0444%
    assert V11_STRESS_K == Fraction(64_239, 137_500)
    assert round(float(V11_HAIRCUT) * 100, 4) == 53.2807
    assert 214.04 <= float(V11_CR_MIN) * 100 <= 214.05

    # Worked 1,000 USE reserve box (6 decimals = 1_000_000_000 atoms), ERG bid $0.20, USE ask $1.00
    debt = 1_000 * 10**6
    p0 = v11_effective_use_per_erg(usd_per_erg_bid=Fraction(20, 100), usd_per_use_ask=Fraction(1, 1))
    assert p0 == Fraction(1, 5)

    posted_12k = 12_000 * NANOERG_PER_ERG
    a0 = evaluate_v11_collateral(debt_use_atoms=debt, posted_nanoerg=posted_12k, p_eff_use_per_erg=p0)
    assert a0.q_min_nanoerg is not None
    # Minimum stressed collateral ≈ 10,702.22 ERG
    assert round(a0.q_min_nanoerg / NANOERG_PER_ERG, 2) == 10_702.22
    assert a0.raw_value_use == Fraction(2_400, 1)
    assert a0.stress_value_use is not None and round(float(a0.stress_value_use), 2) == 1_121.26
    assert a0.coverage_ratio is not None and round(float(a0.coverage_ratio) * 100, 2) == 112.13
    assert a0.margin_state == MarginState.ELIGIBLE

    # Shock: ERG bid drops to $0.15, USE ask rises to $1.05 -> P_eff = 1/7
    p1 = v11_effective_use_per_erg(usd_per_erg_bid=Fraction(15, 100), usd_per_use_ask=Fraction(105, 100))
    assert p1 == Fraction(1, 7)
    a1 = evaluate_v11_collateral(debt_use_atoms=debt, posted_nanoerg=posted_12k, p_eff_use_per_erg=p1)
    assert a1.stress_value_use is not None and round(float(a1.stress_value_use), 2) == 800.90
    assert a1.stress_deficiency_use is not None and round(float(a1.stress_deficiency_use), 2) == 199.10
    assert a1.margin_state == MarginState.LIQUIDATION_ELIGIBLE
    assert a1.q_target_110_nanoerg is not None and a1.topup_to_110_nanoerg is not None
    # Restore 110% stress coverage -> 16,481.42 ERG total (+4,481.42 ERG top-up)
    assert round(a1.q_target_110_nanoerg / NANOERG_PER_ERG, 2) == 16_481.42
    assert round(a1.topup_to_110_nanoerg / NANOERG_PER_ERG, 2) == 4_481.42

    # Verify FREEZE_RELEASES (1.05..1.10), MARGIN_CALL (1.00..1.05), and VALUATION_UNAVAILABLE
    a_freeze = evaluate_v11_collateral(debt_use_atoms=debt, posted_nanoerg=11_400 * NANOERG_PER_ERG, p_eff_use_per_erg=p0)
    assert a_freeze.margin_state == MarginState.FREEZE_RELEASES
    a_call = evaluate_v11_collateral(debt_use_atoms=debt, posted_nanoerg=10_900 * NANOERG_PER_ERG, p_eff_use_per_erg=p0)
    assert a_call.margin_state == MarginState.MARGIN_CALL
    a_none = evaluate_v11_collateral(debt_use_atoms=debt, posted_nanoerg=posted_12k, p_eff_use_per_erg=None)
    assert a_none.margin_state == MarginState.VALUATION_UNAVAILABLE

    # Permissionless 5-block declining-price Dutch auction A_j = max(A_min, ceil(A_0 * 0.98^j))
    assert dutch_auction_step(0) == 0
    assert dutch_auction_step(4) == 0
    assert dutch_auction_step(5) == 1
    assert dutch_auction_step(25) == 5
    assert dutch_auction_step(9999) == 240

    a0_price = dutch_auction_starting_price(posted_12k, p1, use_decimals=6)
    assert a0_price == 1_800_000_000  # 1.05 * 12000 * (1/7) = 1800.00 USE
    assert dutch_auction_price(a0_price, 100_000_000, 0) == 1_800_000_000
    assert dutch_auction_price(a0_price, 100_000_000, 1) == 1_764_000_000  # exact 98%
    assert dutch_auction_price(a0_price, 100_000_000, 2) == 1_728_720_000  # exact 98%^2
    assert dutch_auction_price(a0_price, 100_000_000, 240) == 100_000_000  # floored at A_min
    assert dutch_auction_settlement(1_200_000_000, debt) == (1_000_000_000, 200_000_000, 0)
    assert dutch_auction_settlement(850_000_000, debt) == (850_000_000, 0, 150_000_000)

    # Productivity norm real output interest rate (0% nominal, -50% price -> 100% real) & MU capacity
    assert productivity_norm_real_output_rate(Fraction(0, 1), Fraction(-1, 2)) == Fraction(1, 1)
    assert mu_forward_capacity_ceiling(8, 86_400) == 552_960


# ===========================================================================
# 3. COMPETING ACCEPTANCE HOUSES (v09, valun-guarantee/2)
# ===========================================================================


def test_v09_fifo_interval_worked_example_and_covered_first_waterfall() -> None:
    """V09 §4.4 & §5.2 exact worked example: F=1000, C=600, P=180."""
    a, b, c, d, e = b"A", b"B", b"C", b"D", b"E"
    vault = EndorsedBillVault(
        bill_id=blake2b256(b"bill-v09-ex"),
        asset_id=USE_ASSET,
        face=1_000,
        cap=600,
        issue_height=100,
        maturity_height=1_000,
        issuer=b"ISSUER",
        initial_payee=a,
        circuit_id=blake2b256(b"circ-1"),
        vault_id=blake2b256(b"vault-1"),
        origin_utxo_id=blake2b256(b"origin-1"),
        invoice_key=blake2b256(b"inv-1"),
    )

    vault.transfer(a, b, 350, current_height=110)
    vault.transfer(a, c, 400, current_height=120)
    vault.transfer(b, d, 200, current_height=130)
    vault.transfer(c, d, 300, current_height=140)
    vault.transfer(d, a, 260, current_height=150)

    # Exact FIFO inventories (A's reacquired senior intervals stay BEHIND [750, 1000)!)
    assert vault.inventory_of(a) == [(750, 1000), (0, 200), (350, 410)]
    assert vault.inventory_of(b) == [(200, 350)]
    assert vault.inventory_of(c) == [(650, 750)]
    assert vault.inventory_of(d) == [(410, 650)]
    assert (vault.face_owned(a), vault.cover_owned(a)) == (510, 260)
    assert (vault.face_owned(b), vault.cover_owned(b)) == (150, 150)
    assert (vault.face_owned(c), vault.cover_owned(c)) == (100, 0)
    assert (vault.face_owned(d), vault.cover_owned(d)) == (240, 190)
    assert vault.conservation_tuple() == (600, 0, 0)

    # Verify FIFO non-re-sorting on a copy: if A transfers 200 to E, E receives ZERO cover!
    vault_check = EndorsedBillVault(
        bill_id=blake2b256(b"bill-v09-copy"),
        asset_id=USE_ASSET,
        face=1_000,
        cap=600,
        issue_height=100,
        maturity_height=1_000,
        issuer=b"ISSUER",
        initial_payee=a,
        circuit_id=blake2b256(b"circ-1"),
        vault_id=blake2b256(b"vault-2"),
        origin_utxo_id=blake2b256(b"origin-2"),
        invoice_key=blake2b256(b"inv-2"),
    )
    for src, dst, amt in [(a, b, 350), (a, c, 400), (b, d, 200), (c, d, 300), (d, a, 260)]:
        vault_check.transfer(src, dst, amt, current_height=150)
    vault_check.transfer(a, e, 200, current_height=160)
    assert vault_check.inventory_of(e) == [(750, 950)]
    assert vault_check.cover_owned(e) == 0

    # Maturity waterfall with P = 180 (permissionless at height >= 1000)
    vault.deposit_issuer_funds(180, current_height=500)
    res = vault.resolve_at_maturity(current_height=1_000)
    assert res.house_called_k == 420
    assert res.issuer_discharged_cover_r == 180
    assert res.unused_house_collateral == 180
    assert res.total_unpaid_unsecured == 400
    assert res.house_subrogated_interval == (180, 600)
    assert vault.conservation_tuple() == (0, 420, 180)

    bs = res.bearer_settlements
    assert (bs[a].issuer_pay, bs[a].house_pay, bs[a].unpaid_residual) == (180, 80, 250)
    assert (bs[b].issuer_pay, bs[b].house_pay, bs[b].unpaid_residual) == (0, 150, 0)
    assert (bs[c].issuer_pay, bs[c].house_pay, bs[c].unpaid_residual) == (0, 0, 100)
    assert (bs[d].issuer_pay, bs[d].house_pay, bs[d].unpaid_residual) == (0, 190, 50)


def test_v09_fifo_interval_10000_randomized_fuzz_steps() -> None:
    """10,000 randomized split & round-trip fuzz steps asserting U_t + K_t + R_t == C on EVERY step."""
    rng = random.Random(90909)
    bearers = [f"B{i}".encode() for i in range(6)]
    face = 1_000_000
    cap = 654_321
    vault = EndorsedBillVault(
        bill_id=blake2b256(b"bill-fuzz"),
        asset_id=USE_ASSET,
        face=face,
        cap=cap,
        issue_height=0,
        maturity_height=20_000,
        issuer=b"ISSUER",
        initial_payee=bearers[0],
        circuit_id=blake2b256(b"circ-fuzz"),
        vault_id=blake2b256(b"vault-fuzz"),
        origin_utxo_id=blake2b256(b"orig-fuzz"),
        invoice_key=blake2b256(b"inv-fuzz"),
        max_lots=24,
    )

    for step in range(10_000):
        holders = [o for o in bearers if vault.face_owned(o) > 0]
        sender = rng.choice(holders)
        recip = rng.choice([o for o in bearers if o != sender])
        avail = vault.face_owned(sender)
        front_lot_size = vault.queues[sender][0].face
        # Respect realistic V09 max_lots=24: transfer full front lot / full balance when near cap,
        # otherwise split randomly across partial and multi-lot amounts!
        if vault.total_lot_count() >= 22:
            amt = avail if rng.random() < 0.5 else front_lot_size
        else:
            amt = avail if rng.random() < 0.25 else rng.randint(1, avail)
        vault.transfer(sender, recip, amt, current_height=step + 1, merge_adjacent_same_fifo=True)

        u, k, r = vault.conservation_tuple()
        assert u + k + r == cap
        assert u == cap and k == 0 and r == 0
        assert sum(vault.face_owned(o) for o in bearers) == face
        assert sum(vault.cover_owned(o) for o in bearers) == cap

    # Resolve at maturity with partial issuer deposit and verify final conservation U + K + R == C
    vault.deposit_issuer_funds(250_000, current_height=15_000)
    res = vault.resolve_at_maturity(current_height=20_000)
    u, k, r = vault.conservation_tuple()
    assert (u, k, r) == (0, cap - 250_000, 250_000)
    assert u + k + r == cap
    assert sum(bs.issuer_pay for bs in res.bearer_settlements.values()) == 250_000
    assert sum(bs.house_pay for bs in res.bearer_settlements.values()) == cap - 250_000
    assert sum(bs.unpaid_residual for bs in res.bearer_settlements.values()) == face - cap


def test_v09_isolated_circuit_solvency_groups_origin_utxo_and_zero_cross_recourse() -> None:
    """Isolated circuits, 100% locked cap, 0% recovery credit, 16-group masks, unique origin UTXO."""
    circuit_a = AcceptanceCircuit(
        house_id=blake2b256(b"house-1"),
        circuit_id=blake2b256(b"circuit-A"),
        asset_id=USE_ASSET,
        initial_capital=100_000,
    )
    circuit_b = AcceptanceCircuit(
        house_id=blake2b256(b"house-1"),
        circuit_id=blake2b256(b"circuit-B"),
        asset_id=USE_ASSET,
        initial_capital=100_000,
    )

    # Group 15 (unknown affiliation) has 5,000 limit; bitmask overlaps group 0 (25,000) + group 15 (5,000)
    mask_g0_g15 = (1 << 0) | (1 << 15)
    origin_1 = blake2b256(b"origin-utxo-1")

    # Reject limit + 1 (5,001 > 5,000 on group 15)
    with pytest.raises(AcceptanceHouseError, match="correlated group 15"):
        circuit_a.admit_bill(
            bill_id=blake2b256(b"b-over"),
            vault_id=blake2b256(b"v-over"),
            asset_id=USE_ASSET,
            face=10_000,
            cap=5_001,
            issuer=b"ISS1",
            initial_payee=b"PAY1",
            origin_utxo_id=origin_1,
            invoice_key=blake2b256(b"ik-over"),
            group_mask=mask_g0_g15,
            current_height=100,
            maturity_height=1_000,
            quote_expiry_height=160,
        )

    # Admit exact 5,000 -> locks 100% reserve into vault (Q=95,000, E=5,000, B=100,000)
    vault1 = circuit_a.admit_bill(
        bill_id=blake2b256(b"b-1"),
        vault_id=blake2b256(b"v-1"),
        asset_id=USE_ASSET,
        face=5_000,
        cap=5_000,
        issuer=b"ISS1",
        initial_payee=b"PAY1",
        origin_utxo_id=origin_1,
        invoice_key=blake2b256(b"ik-1"),
        group_mask=mask_g0_g15,
        current_height=100,
        maturity_height=1_000,
        quote_expiry_height=160,
    )
    assert (circuit_a.free_reserve, circuit_a.committed_caps, circuit_a.capital_b) == (95_000, 5_000, 100_000)
    assert circuit_a.group_exposures[0] == 5_000 and circuit_a.group_exposures[15] == 5_000

    # Duplicate commercial-origin UTXO rejected!
    with pytest.raises(AcceptanceHouseError, match="duplicate commercial-origin UTXO"):
        circuit_a.admit_bill(
            bill_id=blake2b256(b"b-dup"),
            vault_id=blake2b256(b"v-dup"),
            asset_id=USE_ASSET,
            face=1_000,
            cap=1_000,
            issuer=b"ISS2",
            initial_payee=b"PAY2",
            origin_utxo_id=origin_1,
            invoice_key=blake2b256(b"ik-2"),
            group_mask=1 << 1,
            current_height=100,
            maturity_height=1_000,
            quote_expiry_height=160,
        )

    # Full default on Circuit A (call = 5,000 >= 2% of 100,000 = 2,000 -> HALTED!)
    # Circuit B must be 100% untouched (zero cross-circuit recourse!)
    circuit_a.resolve_bill(vault1.bill_id, current_height=1_000)
    assert circuit_a.status == CircuitStatus.HALTED
    assert circuit_a.capital_b == 95_000 and circuit_a.pending_payouts == 5_000
    assert circuit_a.physical_house_collateral == 100_000
    assert circuit_b.status == CircuitStatus.OPEN and circuit_b.capital_b == 100_000 and circuit_b.free_reserve == 100_000

    # Beneficiary withdraws payout even while HALTED -> D drops to 0, then RUNOFF -> RETIRED
    paid = circuit_a.withdraw_from_bill(vault1.bill_id, b"PAY1")
    assert paid == 5_000 and circuit_a.pending_payouts == 0
    # Late recovery adds 0 underwriting credit (does NOT increase free_reserve or reopen HALTED)
    circuit_a.record_late_recovery(5_000)
    assert circuit_a.free_reserve == 95_000
    with pytest.raises(AcceptanceHouseError, match="permanently enters runoff"):
        circuit_a.reopen_restricted(current_height=1_100)
    circuit_a.enter_runoff()
    assert circuit_a.status == CircuitStatus.RUNOFF
    returned = circuit_a.retire()
    assert returned == 95_000 and circuit_a.status == CircuitStatus.RETIRED


def test_v09_32_bill_circuit_breakers_all_5_halt_triggers_and_restricted_reopen() -> None:
    """Verify exact equality triggers for ALL 5 permanent HALTED rules + RESTRICTED reopening."""

    def _new_circuit(capital: int = 100_000) -> AcceptanceCircuit:
        return AcceptanceCircuit(
            house_id=blake2b256(b"h-brk"),
            circuit_id=blake2b256(f"c-{capital}".encode()),
            asset_id=USE_ASSET,
            initial_capital=capital,
        )

    def _run_bill(circ: AcceptanceCircuit, idx: int, face: int, cap: int, issuer_pay: int) -> None:
        h = 100 + idx * 1_000
        v = circ.admit_bill(
            bill_id=blake2b256(f"brk-b-{idx}".encode()),
            vault_id=blake2b256(f"brk-v-{idx}".encode()),
            asset_id=USE_ASSET,
            face=face,
            cap=cap,
            issuer=f"ISS-{idx}".encode(),
            initial_payee=b"PAY",
            origin_utxo_id=blake2b256(f"brk-o-{idx}".encode()),
            invoice_key=blake2b256(f"brk-i-{idx}".encode()),
            group_mask=1 << 0,
            current_height=h,
            maturity_height=h + 800,
            quote_expiry_height=h + 50,
        )
        if issuer_pay > 0:
            v.deposit_issuer_funds(issuer_pay, current_height=h + 400)
        circ.resolve_bill(v.bill_id, current_height=h + 800)

    # Trigger 1: Single call == 2% of B_0 (2,000 of 100,000) -> HALTED
    c1 = _new_circuit(105_000)
    _run_bill(c1, 1, 2_000, 2_000, 0)
    assert c1.status == CircuitStatus.HALTED and c1.halt_reason == "SINGLE_CALL_GE_2PCT_B0"

    # Trigger 2: Rolling gross calls == 3% of B_0 (1,500 + 1,500 = 3,000) -> HALTED
    c2 = _new_circuit(110_000)
    _run_bill(c2, 1, 1_500, 1_500, 0)
    assert c2.status == CircuitStatus.OPEN  # 1.5% < 2% and n=1 < 8
    _run_bill(c2, 2, 1_500, 1_500, 0)
    assert c2.status == CircuitStatus.HALTED and c2.halt_reason == "ROLLING_CALLS_GE_3PCT_B0"

    # Trigger 3 (n >= 8): Amount claim rate == 2% (sum_K = 1,600 / sum_C = 80,000 = 2.0%) -> HALTED
    # Wait: 1 call of 1,600 out of 8 bills also has claim frequency 1/8 = 12.5%!
    # To isolate Trigger 3 cleanly, use 9 bills (claim freq = 1/9 = 11.11% < 12.5%) with sum_C = 80,000 -> call = 1,600!
    c3 = _new_circuit(110_000)
    for i in range(8):
        _run_bill(c3, i, 9_000, 9_000, 9_000)
    # 8 bills clean (sum_C = 72,000); 9th bill cap = 8,000, issuer pays 6,400 -> call = 1,600 (1600/80000 = 2.0% exact!)
    _run_bill(c3, 8, 8_000, 8_000, 6_400)
    assert c3.status == CircuitStatus.HALTED and c3.halt_reason == "AMOUNT_CLAIM_RATE_GE_2PCT"

    # Trigger 4 (n >= 8): Claim frequency == 12.5% (1/8) with tiny call (100 < 2% of caps) -> HALTED
    c4 = _new_circuit(110_000)
    for i in range(7):
        _run_bill(c4, i, 10_000, 10_000, 10_000)
    _run_bill(c4, 7, 10_000, 10_000, 9_900)  # call = 100 (0.125% amount rate, 1/8 = 12.5% frequency!)
    assert c4.status == CircuitStatus.HALTED and c4.halt_reason == "CLAIM_FREQUENCY_GE_12_5PCT"

    # Trigger 5 (n >= 8): Issuer default frequency == 25% (2/8) with ZERO house calls (issuer paid >= cap, < face) -> HALTED
    c5 = _new_circuit(110_000)
    for i in range(6):
        _run_bill(c5, i, 10_000, 5_000, 10_000)
    _run_bill(c5, 6, 10_000, 5_000, 6_000)  # issuer shortfall 4,000, house call = 0!
    _run_bill(c5, 7, 10_000, 5_000, 6_000)  # 2/8 = 25% issuer default frequency!
    assert c5.status == CircuitStatus.HALTED and c5.halt_reason == "ISSUER_DEFAULT_FREQUENCY_GE_25PCT"

    # RESTRICTED (capital drops below B_0 on non-halting call) CAN reopen after top_up!
    c_rest = _new_circuit(100_000)
    _run_bill(c_rest, 1, 1_000, 1_000, 500)  # call = 500 (< 2% B_0), capital drops to 99,500 < 100,000
    assert c_rest.status == CircuitStatus.RESTRICTED and c_rest.capital_b == 99_500
    c_rest.top_up_capital(500)
    c_rest.reopen_restricted(current_height=2_000)
    assert c_rest.status == CircuitStatus.OPEN and c_rest.capital_b == 100_000


def test_v09_specialist_quoter_50_200_bps_and_proof_beats_forge_atlas() -> None:
    """V09 §10.1-10.3: 50-200 bps specialist quoter (declines >200 bps) & Proof beats Forge/Atlas."""
    # §10.4 Proof Acceptance worked profitability numbers: C=10,000, p=0.5% (50 bps), s=60% (6000 bps),
    # k=8% (800 bps), d=14, v=8, margin=26 bps -> q* = 30 + 30.68 + 8 + 26 = 94.68 bps -> ceil = 95 bps!
    q_ok = quote_endorsement_premium(
        cap=10_000,
        call_prob_bps=50,
        cond_severity_bps=6_000,
        annual_capital_cost_bps=800,
        term_days=14,
        verification_expense=8,
        margin_bps=26,
    )
    assert q_ok.accepted and q_ok.quoted_spread_bps == 95 and q_ok.premium_atoms == 95

    # Risky bill requiring > 200 bps MUST be declined (never suppress modeled risk!)
    q_high = quote_endorsement_premium(
        cap=10_000,
        call_prob_bps=400,
        cond_severity_bps=7_000,
        annual_capital_cost_bps=800,
        term_days=14,
        verification_expense=8,
        margin_bps=25,
    )
    assert not q_high.accepted and q_high.raw_q_bps > 200 and q_high.quoted_spread_bps is None

    # §10.3 competitive quote comparison on 10,000 USE, 14-day SOFTWARE_DELIVERY bill
    kp_forge = KeyPair.from_seed(b"house-forge")
    kp_proof = KeyPair.from_seed(b"house-proof")
    kp_atlas = KeyPair.from_seed(b"house-atlas")
    bill_id = blake2b256(b"bill-sw-10k")

    q_forge = FORGE_ACCEPTANCE.quote_bill(
        house_keypair=kp_forge,
        bill_id=bill_id,
        circuit_id=blake2b256(b"c-forge"),
        asset_id=USE_ASSET,
        bill_face=10_000,
        delivery_domain="SOFTWARE_DELIVERY",
        quote_expiry_height=1_200_060,
    )
    q_proof = PROOF_ACCEPTANCE.quote_bill(
        house_keypair=kp_proof,
        bill_id=bill_id,
        circuit_id=blake2b256(b"c-proof"),
        asset_id=USE_ASSET,
        bill_face=10_000,
        delivery_domain="SOFTWARE_DELIVERY",
        quote_expiry_height=1_200_060,
    )
    q_atlas = ATLAS_ACCEPTANCE.quote_bill(
        house_keypair=kp_atlas,
        bill_id=bill_id,
        circuit_id=blake2b256(b"c-atlas"),
        asset_id=USE_ASSET,
        bill_face=10_000,
        delivery_domain="SOFTWARE_DELIVERY",
        quote_expiry_height=1_200_060,
    )

    assert (q_forge.cap, q_forge.spread_bps, q_forge.premium_atoms, q_forge.unsecured_face) == (8_000, 125, 100, 2_000)
    assert (q_proof.cap, q_proof.spread_bps, q_proof.premium_atoms, q_proof.unsecured_face) == (10_000, 95, 95, 0)
    assert (q_atlas.cap, q_atlas.spread_bps, q_atlas.premium_atoms, q_atlas.unsecured_face) == (7_500, 160, 120, 2_500)

    winner = select_best_endorsement_quote([q_forge, q_atlas, q_proof], current_height=1_200_010)
    assert winner.house_name == "Proof Acceptance"


# ===========================================================================
# 4. CELAUT #265 & #711 REFERENCE ADAPTERS — 20 EXPLICIT FIXTURES (v13)
# ===========================================================================


@pytest.mark.parametrize(
    "fixture_id",
    [f"F{i:02d}" for i in range(1, 21)],
)
def test_celaut_20_explicit_cross_boundary_and_metering_fixtures(fixture_id: str) -> None:
    """20 explicit Celaut #265 (`basis_credit_v1`) & #711 (`ergo_prepaid_v1`) fixtures."""
    payer = KeyPair.from_seed(b"celaut-payer")
    payee = KeyPair.from_seed(b"celaut-payee")
    attacker = KeyPair.from_seed(b"celaut-attacker")

    # Deliberately reuse the EXACT SAME 32-byte raw ID to prove EIP-4 boxId==tokenId safety!
    shared_raw_32 = blake2b256(b"eip4-colliding-box-and-tracker-nft-id")
    tracker_ref = TypedRef33(RefKind.TRACKER, shared_raw_32)
    channel_ref = TypedRef33(RefKind.CHANNEL, shared_raw_32)

    # Rational schedule: 7 / 3 nanoERG per MU
    sched = MuMeterSchedule(price_num=7, price_den=3)
    basis = BasisCreditAdapter(
        network_id="ergo-mainnet",
        tracker_ref=tracker_ref,
        issuer_pubkey=payer.pubkey,
        creditor_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        credit_limit=10_000,
        schedule=sched,
        session_epoch=1,
    )
    chan = ErgoPrepaidChannelAdapter(
        network_id="ergo-mainnet",
        channel_ref=channel_ref,
        payer_pubkey=payer.pubkey,
        payee_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        capacity=5_000,
        opening_height=1_000,
        expiry_height=2_000,
        schedule=sched,
        session_epoch=1,
    )

    if fixture_id == "F01":
        # Basis #265: exact rational MU metering (300 * 7 // 3 == 700; 301 * 7 // 3 == 702) + upstream sig
        n1 = basis.create_signed_note(payer, cumulative_mu=300, timestamp_ms=10_000)
        assert basis.accept_instrument(n1) == 700
        n2 = basis.create_signed_note(payer, cumulative_mu=301, timestamp_ms=10_500)
        assert basis.accept_instrument(n2) == 2
        assert basis.cumulative_debt == 702

    elif fixture_id == "F02":
        # Basis #265: duplicate meter reading produces ZERO incremental debt (idempotent)
        n1 = basis.create_signed_note(payer, cumulative_mu=600, timestamp_ms=10_000)
        assert basis.accept_instrument(n1) == 1_400
        assert basis.accept_instrument(n1) == 0
        assert basis.cumulative_debt == 1_400

    elif fixture_id == "F03":
        # Basis #265: decreasing cumulative MU strictly rejected
        n1 = basis.create_signed_note(payer, cumulative_mu=600, timestamp_ms=10_000)
        basis.accept_instrument(n1)
        n_dec = basis.create_signed_note(payer, cumulative_mu=599, timestamp_ms=10_100)
        with pytest.raises(CelautAdapterError, match="decreasing cumulative_mu"):
            basis.accept_instrument(n_dec)

    elif fixture_id == "F04":
        # Basis #265: metering mismatch (claimed cumulative_debt != (M * p) // q) rejected
        bad_u = BasisCreditNote(
            network_id="ergo-mainnet",
            tracker_ref=tracker_ref,
            issuer_pubkey=payer.pubkey,
            creditor_pubkey=payee.pubkey,
            asset_id=ERG_ASSET,
            session_epoch=1,
            cumulative_mu=300,
            cumulative_debt=699,  # under-stated by 1
            timestamp_ms=10_000,
        )
        bad = BasisCreditNote(
            **{**bad_u.__dict__, "issuer_signature": payer.sign(bad_u.signing_digest())}
        )
        with pytest.raises(CelautAdapterError, match="metering mismatch"):
            basis.accept_instrument(bad)

    elif fixture_id == "F05":
        # Basis #265: stale session_epoch rejected
        n_ep2 = basis.create_signed_note(payer, cumulative_mu=300, timestamp_ms=10_000, session_epoch=2)
        assert basis.accept_instrument(n_ep2) == 700
        n_stale = basis.create_signed_note(payer, cumulative_mu=600, timestamp_ms=11_000, session_epoch=1)
        with pytest.raises(CelautAdapterError, match="stale session_epoch"):
            basis.accept_instrument(n_stale)

    elif fixture_id == "F06":
        # Basis #265: peer credit limit ceiling enforced (4,500 * 7 // 3 = 10,500 > 10,000)
        n_over = basis.create_signed_note(payer, cumulative_mu=4_500, timestamp_ms=10_000)
        with pytest.raises(CelautAdapterError, match="credit limit exceeded"):
            basis.accept_instrument(n_over)

    elif fixture_id == "F07":
        # Basis #265: wrong tracker_ref rejected
        other_tracker = TypedRef33(RefKind.TRACKER, blake2b256(b"other-tracker"))
        u = BasisCreditNote(
            network_id="ergo-mainnet",
            tracker_ref=other_tracker,
            issuer_pubkey=payer.pubkey,
            creditor_pubkey=payee.pubkey,
            asset_id=ERG_ASSET,
            session_epoch=1,
            cumulative_mu=300,
            cumulative_debt=700,
            timestamp_ms=10_000,
        )
        n_wrong = BasisCreditNote(**{**u.__dict__, "issuer_signature": payer.sign(u.signing_digest())})
        with pytest.raises(CelautAdapterError, match="tracker_ref mismatch"):
            basis.accept_instrument(n_wrong)

    elif fixture_id == "F08":
        # Basis #265: forged/attacker issuer signature rejected
        u = BasisCreditNote(
            network_id="ergo-mainnet",
            tracker_ref=tracker_ref,
            issuer_pubkey=payer.pubkey,
            creditor_pubkey=payee.pubkey,
            asset_id=ERG_ASSET,
            session_epoch=1,
            cumulative_mu=300,
            cumulative_debt=700,
            timestamp_ms=10_000,
        )
        forged = BasisCreditNote(**{**u.__dict__, "issuer_signature": attacker.sign(u.signing_digest())})
        with pytest.raises(CelautAdapterError, match="invalid issuer Schnorr signature"):
            basis.accept_instrument(forged)

    elif fixture_id == "F09":
        # Basis #265: cross-network & cross-asset replay rejected
        u_net = BasisCreditNote(
            network_id="ergo-testnet",
            tracker_ref=tracker_ref,
            issuer_pubkey=payer.pubkey,
            creditor_pubkey=payee.pubkey,
            asset_id=ERG_ASSET,
            session_epoch=1,
            cumulative_mu=300,
            cumulative_debt=700,
            timestamp_ms=10_000,
        )
        n_net = BasisCreditNote(**{**u_net.__dict__, "issuer_signature": payer.sign(u_net.signing_digest())})
        with pytest.raises(CelautAdapterError, match="network_id mismatch"):
            basis.accept_instrument(n_net)

    elif fixture_id == "F10":
        # Basis #265: restart recovery preserves state and blocks replay of earlier MU
        n1 = basis.create_signed_note(payer, cumulative_mu=900, timestamp_ms=10_000)
        assert basis.accept_instrument(n1) == 2_100
        snap = basis.export_snapshot()

        restarted = BasisCreditAdapter(
            network_id="ergo-mainnet",
            tracker_ref=tracker_ref,
            issuer_pubkey=payer.pubkey,
            creditor_pubkey=payee.pubkey,
            asset_id=ERG_ASSET,
            credit_limit=10_000,
            schedule=sched,
        )
        restarted.restore_snapshot(snap)
        n_old = restarted.create_signed_note(payer, cumulative_mu=600, timestamp_ms=11_000)
        with pytest.raises(CelautAdapterError, match="decreasing cumulative_mu"):
            restarted.accept_instrument(n_old)
        n_next = restarted.create_signed_note(payer, cumulative_mu=1_200, timestamp_ms=12_000)
        assert restarted.accept_instrument(n_next) == 700

    elif fixture_id == "F11":
        # Prepaid Channel #711: valid metered vouchers & terminal payee-signed redemption
        v1 = chan.create_signed_voucher(payer, cumulative_mu=300)
        assert chan.accept_instrument(v1, current_height=1_100) == 700
        v2 = chan.create_signed_voucher(payer, cumulative_mu=600)
        assert chan.accept_instrument(v2, current_height=1_200) == 700
        claim = chan.create_redemption_claim(payee, v2, claim_height=1_500)
        payout, change = chan.redeem_channel(claim, current_height=1_500)
        assert (payout, change) == (1_400, 3_600) and chan.closed and chan.close_mode == "PAYEE_REDEEMED"

    elif fixture_id == "F12":
        # Prepaid Channel #711: duplicate meter reading produces ZERO increment
        v1 = chan.create_signed_voucher(payer, cumulative_mu=300)
        assert chan.accept_instrument(v1, current_height=1_100) == 700
        assert chan.accept_instrument(v1, current_height=1_105) == 0

    elif fixture_id == "F13":
        # Prepaid Channel #711: prepaid collateral capacity ceiling strictly enforced (3,000*7//3 = 7,000 > 5,000)
        v_over = chan.create_signed_voucher(payer, cumulative_mu=3_000)
        with pytest.raises(CelautAdapterError, match="capacity exceeded"):
            chan.accept_instrument(v_over, current_height=1_100)

    elif fixture_id == "F14":
        # Prepaid Channel #711: decreasing MU counter & stale session epoch rejected
        v1 = chan.create_signed_voucher(payer, cumulative_mu=600, session_epoch=2)
        assert chan.accept_instrument(v1, current_height=1_100) == 1_400
        v_dec = chan.create_signed_voucher(payer, cumulative_mu=300, session_epoch=2)
        with pytest.raises(CelautAdapterError, match="decreasing cumulative_mu"):
            chan.accept_instrument(v_dec, current_height=1_110)
        v_stale = chan.create_signed_voucher(payer, cumulative_mu=900, session_epoch=1)
        with pytest.raises(CelautAdapterError, match="stale session_epoch"):
            chan.accept_instrument(v_stale, current_height=1_110)

    elif fixture_id == "F15":
        # Prepaid Channel #711: expiry height enforcement (redeem blocked at/after expiry; refund blocked before expiry)
        v1 = chan.create_signed_voucher(payer, cumulative_mu=300)
        chan.accept_instrument(v1, current_height=1_100)
        late_claim = chan.create_redemption_claim(payee, v1, claim_height=2_000)
        with pytest.raises(CelautAdapterError, match="expiry_height"):
            chan.redeem_channel(late_claim, current_height=2_000)

        early_ref_digest = domain_hash_cbor(
            "valun/celaut/ergo-prepaid-refund/v1", ["ergo-mainnet", channel_ref.to_bytes(), 2_000, 1_999]
        )
        with pytest.raises(CelautAdapterError, match="before expiry_height"):
            chan.refund_expired_channel(current_height=1_999, payer_refund_signature=payer.sign(early_ref_digest))

        ok_ref_digest = domain_hash_cbor(
            "valun/celaut/ergo-prepaid-refund/v1", ["ergo-mainnet", channel_ref.to_bytes(), 2_000, 2_000]
        )
        refunded = chan.refund_expired_channel(current_height=2_000, payer_refund_signature=payer.sign(ok_ref_digest))
        assert refunded == 5_000 and chan.closed and chan.close_mode == "PAYER_REFUNDED"

    elif fixture_id == "F16":
        # Prepaid Channel #711 (V03C): third-party / payer stale-voucher griefing blocked by mandatory payee sig!
        v_old = chan.create_signed_voucher(payer, cumulative_mu=300)  # 700
        v_new = chan.create_signed_voucher(payer, cumulative_mu=900)  # 2,100
        chan.accept_instrument(v_old, current_height=1_100)
        chan.accept_instrument(v_new, current_height=1_200)

        # Payer/attacker submits v_old (or even v_new) WITHOUT payee_signature or signed by payer -> REJECTED!
        unsigned_grief = ChannelRedemptionClaim(voucher=v_new, claim_height=1_300, payee_signature=b"")
        with pytest.raises(CelautAdapterError, match="payee signature"):
            chan.redeem_channel(unsigned_grief, current_height=1_300)

        payer_forged_grief = ChannelRedemptionClaim(
            voucher=v_new,
            claim_height=1_300,
            payee_signature=payer.sign(unsigned_grief.redemption_digest()),
        )
        with pytest.raises(CelautAdapterError, match="payee signature"):
            chan.redeem_channel(payer_forged_grief, current_height=1_300)

        # Even if payee tries to submit stale lower voucher v_old after v_new accepted -> REJECTED!
        stale_claim = chan.create_redemption_claim(payee, v_old, claim_height=1_300)
        with pytest.raises(CelautAdapterError, match="decreasing cumulative_mu"):
            chan.redeem_channel(stale_claim, current_height=1_300)

    elif fixture_id == "F17":
        # Prepaid Channel #711: terminal single-spend blocks double-redemption and post-close refund
        v1 = chan.create_signed_voucher(payer, cumulative_mu=300)
        chan.accept_instrument(v1, current_height=1_100)
        claim = chan.create_redemption_claim(payee, v1, claim_height=1_200)
        assert chan.redeem_channel(claim, current_height=1_200) == (700, 4_300)
        with pytest.raises(CelautAdapterError, match="already closed"):
            chan.redeem_channel(claim, current_height=1_201)
        ref_digest = domain_hash_cbor(
            "valun/celaut/ergo-prepaid-refund/v1", ["ergo-mainnet", channel_ref.to_bytes(), 2_000, 2_005]
        )
        with pytest.raises(CelautAdapterError, match="already closed"):
            chan.refund_expired_channel(current_height=2_005, payer_refund_signature=payer.sign(ref_digest))

    elif fixture_id == "F18":
        # CROSS-ADAPTER REJECTION #1: Channel voucher rejected by BasisCreditAdapter EVEN WITH identical raw 32B ID!
        assert tracker_ref.raw_id == channel_ref.raw_id
        assert tracker_ref.to_bytes() != channel_ref.to_bytes()
        voucher = chan.create_signed_voucher(payer, cumulative_mu=300)
        with pytest.raises(CelautAdapterError, match="cross-adapter rejection"):
            basis.verify_instrument(voucher)
        with pytest.raises(CelautAdapterError, match="cross-adapter rejection"):
            basis.accept_instrument(voucher)

    elif fixture_id == "F19":
        # CROSS-ADAPTER REJECTION #2: Basis credit note rejected by ErgoPrepaidChannelAdapter EVEN WITH identical raw 32B ID!
        note = basis.create_signed_note(payer, cumulative_mu=300, timestamp_ms=10_000)
        with pytest.raises(CelautAdapterError, match="cross-adapter rejection"):
            chan.verify_instrument(note, current_height=1_100)
        with pytest.raises(CelautAdapterError, match="cross-adapter rejection"):
            chan.accept_instrument(note, current_height=1_100)

    elif fixture_id == "F20":
        # CROSS-ADAPTER RAW-SIGNATURE REPLAY REJECTION: signature bytes from Basis note replayed into
        # PrepaidChannelVoucher (and vice versa) over identical (payer, payee, MU, amount, raw_id) ALWAYS fail!
        note = basis.create_signed_note(payer, cumulative_mu=300, timestamp_ms=2_000)
        voucher = chan.create_signed_voucher(payer, cumulative_mu=300)
        assert note.signing_digest() != voucher.signing_digest()

        # Replay Basis sig into PrepaidChannelVoucher
        replayed_voucher = PrepaidChannelVoucher(
            network_id=voucher.network_id,
            channel_ref=voucher.channel_ref,
            payer_pubkey=voucher.payer_pubkey,
            payee_pubkey=voucher.payee_pubkey,
            asset_id=voucher.asset_id,
            session_epoch=voucher.session_epoch,
            cumulative_mu=voucher.cumulative_mu,
            cumulative_amount=voucher.cumulative_amount,
            expiry_height=voucher.expiry_height,
            payer_signature=note.issuer_signature,
        )
        assert not replayed_voucher.verify_payer_signature()
        with pytest.raises(CelautAdapterError, match="invalid payer Schnorr signature"):
            chan.accept_instrument(replayed_voucher, current_height=1_100)

        # Replay PrepaidChannelVoucher sig into BasisCreditNote
        replayed_note = BasisCreditNote(
            network_id=note.network_id,
            tracker_ref=note.tracker_ref,
            issuer_pubkey=note.issuer_pubkey,
            creditor_pubkey=note.creditor_pubkey,
            asset_id=note.asset_id,
            session_epoch=note.session_epoch,
            cumulative_mu=note.cumulative_mu,
            cumulative_debt=note.cumulative_debt,
            timestamp_ms=note.timestamp_ms,
            issuer_signature=voucher.payer_signature,
        )
        assert not replayed_note.verify_signature()
        with pytest.raises(CelautAdapterError, match="invalid issuer Schnorr signature"):
            basis.accept_instrument(replayed_note)
