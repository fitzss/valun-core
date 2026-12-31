"""Selgin Adverse-Clearing Engine (`v07`): arbitrary-length circulation clearing, opt-in par novation,
anti-Sybil credit history, and automated dishonor / rehabilitation state machine.

Implements per Valun V07 & ADR-001:
- Strictly single-asset clearing books (mixed-asset inputs rejected; zero implicit FX).
- Iterative Tarjan Strongly Connected Components (SCC) decomposition (cross-SCC edges get x_e = 0).
- Pure-Python exact integer minimum-cost circulation solver (zero external runtime dependencies!)
  solving arbitrary cycle lengths (2, 3, ..., 1000+) via negative-arc saturation + primal-dual
  Dijkstra-Johnson potentials & Dinic blocking flow on zero-reduced-cost residual subgraphs.
- Consensus-deterministic lexicographic tie-breaking (v07 §6.5):
    canonical edge key = (maturity_ms, registry_seq, obligation_id, slice_id)
    lexmax (sum_e x_e, x_1, x_2, ..., x_m)
  solved exact-optimally via sequential Dinic max-flow on the zero-reduced-cost residual graph,
  producing byte-identical cancellation vectors regardless of input permutation.
- Explicit separation of cycle cancellation (preserves counterparties) from opt-in par novation
  (chain compression A->B->C to A->C, requiring signed NovationConsent from every affected party
  including zero-net intermediates), with refusal handling & fallback.
- Anti-Sybil history tracking separating verified delivery, external reserve settlement,
  independent counterparties, and circular cancellation (circular cancellation contributes 0
  unsecured credit history).
- Automated Dishonor & Issuer Credit State Machine:
    HEALTHY (10000 bps) -> WATCH (5000) -> FROZEN (0) -> DISHONORED (0) -> RECOVERY (0)
    -> PROBATION (1000..7500) -> HEALTHY (10000)
  with signed append-only hash-chained DishonorReceipt and exact rehabilitation ladder
  (5 -> 10%, 15 -> 25%, 30 -> 50%, 60 + fresh underwriting -> 100%).
"""

from __future__ import annotations

import heapq
import threading
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

from .cbor import check_atomic_u64, domain_hash_cbor
from .schnorr import schnorr_verify, validate_pubkey


class ClearingError(ValueError):
    """Raised when a clearing book, proposal, consent, or dishonor record violates V07 rules."""


def _check_cl_bytes32(val: Any, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)) or len(val) != 32:
        raise ClearingError(f"{name} must be 32 bytes")
    return bytes(val)


def _check_cl_u64(val: Any, *, allow_zero: bool = True, name: str = "amount") -> int:
    try:
        return check_atomic_u64(val, allow_zero=allow_zero, name=name)
    except ValueError as exc:
        raise ClearingError(str(exc)) from exc


_check_clearing_u63 = _check_cl_u64
class EnforcementClass(str, Enum):
    ERG_COVENANT = "ERG_COVENANT"
    USE_COVENANT = "USE_COVENANT"
    LN_HELD = "LN_HELD"
    BASIS_RESERVE = "BASIS_RESERVE"
    HOUSE_ACCEPTED = "HOUSE_ACCEPTED"
    UNSECURED = "UNSECURED"


@dataclass(frozen=True, slots=True)
class ClearingEdge:
    """Single presented claim slice in a single-asset clearing book."""

    obligation_id: bytes
    slice_id: bytes
    issuer: bytes  # debtor
    holder: bytes  # creditor
    asset_id: bytes
    face_atoms: int
    maturity_ms: int
    registry_seq: int
    coverage_atoms: int = 0
    enforcement_class: EnforcementClass = EnforcementClass.UNSECURED
    cycle_clearing_allowed: bool = True
    counterparty_novation_allowed: bool = False

    def __post_init__(self) -> None:
        _check_cl_bytes32(self.obligation_id, "obligation_id")
        _check_cl_bytes32(self.slice_id, "slice_id")
        _check_cl_bytes32(self.asset_id, "asset_id")
        if not isinstance(self.issuer, (bytes, bytearray)) or not isinstance(self.holder, (bytes, bytearray)):
            raise ClearingError("issuer and holder identifiers must be bytes")
        if not self.issuer or not self.holder:
            raise ClearingError("issuer and holder identifiers must be non-empty")
        if self.issuer == self.holder:
            raise ClearingError("self-owed obligations (issuer == holder) are forbidden in clearing")
        _check_cl_u64(self.face_atoms, allow_zero=False, name="face_atoms")
        _check_cl_u64(self.coverage_atoms, allow_zero=True, name="coverage_atoms")
        if self.coverage_atoms > self.face_atoms:
            raise ClearingError("coverage_atoms cannot exceed face_atoms")
        _check_cl_u64(self.maturity_ms, allow_zero=True, name="maturity_ms")
        _check_cl_u64(self.registry_seq, allow_zero=True, name="registry_seq")
        if not isinstance(self.enforcement_class, EnforcementClass):
            raise ClearingError("enforcement_class must be an EnforcementClass")
        if not isinstance(self.cycle_clearing_allowed, bool):
            raise ClearingError("cycle_clearing_allowed must be a boolean")
        if not isinstance(self.counterparty_novation_allowed, bool):
            raise ClearingError("counterparty_novation_allowed must be a boolean")

    @property
    def canonical_key(self) -> tuple[int, int, bytes, bytes]:
        """V07 canonical edge priority key: (maturity_ms, registry_seq, obligation_id, slice_id)."""
        return (self.maturity_ms, self.registry_seq, self.obligation_id, self.slice_id)


def canonical_sort_edges(edges: Sequence[ClearingEdge]) -> list[ClearingEdge]:
    """Return edges in canonical V07 priority order after enforcing single-asset and uniqueness."""
    if not edges:
        return []
    asset_id = edges[0].asset_id
    seen_slices: set[bytes] = set()
    for e in edges:
        if e.asset_id != asset_id:
            raise ClearingError(
                f"mixed-asset clearing forbidden: {e.asset_id.hex()[:12]} != {asset_id.hex()[:12]}"
            )
        if e.slice_id in seen_slices:
            raise ClearingError(f"duplicate slice_id in clearing book: {e.slice_id.hex()[:16]}")
        seen_slices.add(e.slice_id)
    return sorted(edges, key=lambda e: e.canonical_key)


def tarjan_scc(nodes: Iterable[bytes], directed_pairs: Iterable[tuple[bytes, bytes]]) -> list[list[bytes]]:
    """Iterative Tarjan Strongly Connected Components (safe for 1,000+ node graphs without recursion limits)."""
    node_list = sorted(set(nodes))
    adj: dict[bytes, list[bytes]] = {u: [] for u in node_list}
    for u, v in directed_pairs:
        if u in adj and v in adj:
            adj[u].append(v)
    for u in adj:
        adj[u].sort()

    index_counter = 0
    indices: dict[bytes, int] = {}
    lowlink: dict[bytes, int] = {}
    on_stack: set[bytes] = set()
    tarjan_stack: list[bytes] = []
    sccs: list[list[bytes]] = []

    for root in node_list:
        if root in indices:
            continue
        # Call stack frames: (node, neighbor_iter_index)
        call_stack: list[tuple[bytes, int]] = [(root, 0)]
        indices[root] = lowlink[root] = index_counter
        index_counter += 1
        tarjan_stack.append(root)
        on_stack.add(root)

        while call_stack:
            u, idx = call_stack[-1]
            neighbors = adj[u]
            if idx < len(neighbors):
                call_stack[-1] = (u, idx + 1)
                w = neighbors[idx]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[u]:
                        lowlink[u] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[u] < lowlink[parent]:
                        lowlink[parent] = lowlink[u]
                if lowlink[u] == indices[u]:
                    comp: list[bytes] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == u:
                            break
                    comp.sort()
                    sccs.append(comp)

    sccs.sort(key=lambda c: c[0])
    return sccs


# ---------------------------------------------------------------------------
# Pure-Python Exact Integer Min-Cost Flow & Lexicographic Circulation Engine
# ---------------------------------------------------------------------------


class _ResidualArc:
    __slots__ = ("to", "rev", "cap", "cost", "active")

    def __init__(self, to: int, rev: int, cap: int, cost: int) -> None:
        self.to = to
        self.rev = rev
        self.cap = cap
        self.cost = cost
        self.active = True


class _MinCostFlowNetwork:
    """Exact integer primal-dual min-cost flow solver (Dijkstra + Johnson potentials + Dinic blocking flow)."""

    def __init__(self, num_nodes: int) -> None:
        self.n = num_nodes
        self.graph: list[list[_ResidualArc]] = [[] for _ in range(num_nodes)]

    def add_arc(self, u: int, v: int, cap: int, cost: int) -> tuple[int, int]:
        """Add directed arc u -> v with capacity `cap` and cost `cost`. Return (u, fwd_index)."""
        fwd_idx = len(self.graph[u])
        rev_idx = len(self.graph[v])
        self.graph[u].append(_ResidualArc(v, rev_idx, cap, cost))
        self.graph[v].append(_ResidualArc(u, fwd_idx, 0, -cost))
        return u, fwd_idx

    def solve_nonnegative(self, source: int, sink: int, required_flow: int) -> tuple[int, int, list[int]]:
        """Route `required_flow` from `source` to `sink` assuming all initial positive-cap arcs have cost >= 0.

        Returns (pushed_flow, total_cost, final_potentials) where every positive-cap residual arc (u -> v)
        satisfies `arc.cost + pot[u] - pot[v] >= 0` across the ENTIRE graph.
        """
        n = self.n
        pot = [0] * n
        total_flow = 0
        total_cost = 0
        INF = 1 << 120

        while total_flow < required_flow:
            # Dijkstra with non-negative reduced costs; stop once sink is popped
            dist = [INF] * n
            dist[source] = 0
            heap: list[tuple[int, int]] = [(0, source)]
            sink_dist = INF

            while heap:
                d, u = heapq.heappop(heap)
                if d != dist[u]:
                    continue
                if u == sink:
                    sink_dist = d
                    break
                pu = pot[u]
                for arc in self.graph[u]:
                    if arc.cap <= 0 or not arc.active:
                        continue
                    rc = arc.cost + pu - pot[arc.to]
                    nd = d + rc
                    if nd < dist[arc.to]:
                        dist[arc.to] = nd
                        heapq.heappush(heap, (nd, arc.to))

            if sink_dist == INF:
                break

            # Global Johnson potential update preserving non-negative reduced costs on EVERY arc
            # (both reachable and unreachable vertices):
            # pot'[v] = pot[v] + dist[v] - sink_dist  for dist[v] < sink_dist; unchanged otherwise.
            for v in range(n):
                if dist[v] < sink_dist:
                    pot[v] += dist[v] - sink_dist

            # Dinic blocking flow on zero-reduced-cost residual DAG
            while total_flow < required_flow:
                level = [-1] * n
                level[source] = 0
                q = deque([source])
                while q:
                    u = q.popleft()
                    if u == sink:
                        continue
                    pu = pot[u]
                    lu_next = level[u] + 1
                    for arc in self.graph[u]:
                        if arc.cap > 0 and arc.active and level[arc.to] == -1:
                            if arc.cost + pu - pot[arc.to] == 0:
                                level[arc.to] = lu_next
                                q.append(arc.to)

                if level[sink] == -1:
                    break

                it = [0] * n
                # Iterative Dinic DFS on zero-reduced-cost level graph
                while total_flow < required_flow:
                    pushed = self._dinic_dfs_iter(
                        source, sink, required_flow - total_flow, level, it, pot, zero_rc_only=True
                    )
                    if pushed == 0:
                        break
                    total_flow += pushed
                    # Path cost = pot[sink] - pot[source] since every arc on path has reduced cost 0
                    total_cost += pushed * (pot[sink] - pot[source])

        return total_flow, total_cost, pot

    def max_flow_zero_rc(self, source: int, sink: int, limit: int, pot: list[int]) -> int:
        """Push up to `limit` flow from `source` to `sink` strictly over active zero-reduced-cost arcs."""
        if limit <= 0 or source == sink:
            return 0
        n = self.n
        pushed_total = 0

        while pushed_total < limit:
            level = [-1] * n
            level[source] = 0
            q = deque([source])
            while q:
                u = q.popleft()
                if u == sink:
                    continue
                pu = pot[u]
                lu_next = level[u] + 1
                for arc in self.graph[u]:
                    if arc.cap > 0 and arc.active and level[arc.to] == -1:
                        if arc.cost + pu - pot[arc.to] == 0:
                            level[arc.to] = lu_next
                            q.append(arc.to)
            if level[sink] == -1:
                break

            it = [0] * n
            while pushed_total < limit:
                pushed = self._dinic_dfs_iter(
                    source, sink, limit - pushed_total, level, it, pot, zero_rc_only=True
                )
                if pushed == 0:
                    break
                pushed_total += pushed

        return pushed_total

    def _dinic_dfs_iter(
        self,
        source: int,
        sink: int,
        limit: int,
        level: list[int],
        it: list[int],
        pot: list[int],
        *,
        zero_rc_only: bool,
    ) -> int:
        """Iterative Dinic DFS avoiding recursion limits on 1,000+ node graphs."""
        # Path stack holds (node, incoming_arc_parent_node, incoming_arc_index)
        path_nodes: list[int] = [source]
        path_arcs: list[tuple[int, int]] = []

        while path_nodes:
            u = path_nodes[-1]
            if u == sink:
                bottleneck = limit
                for pu, idx in path_arcs:
                    c = self.graph[pu][idx].cap
                    if c < bottleneck:
                        bottleneck = c
                for pu, idx in path_arcs:
                    arc = self.graph[pu][idx]
                    arc.cap -= bottleneck
                    self.graph[arc.to][arc.rev].cap += bottleneck
                return bottleneck

            adj_u = self.graph[u]
            pu_pot = pot[u]
            lu_next = level[u] + 1
            advanced = False
            while it[u] < len(adj_u):
                idx = it[u]
                arc = adj_u[idx]
                if (
                    arc.cap > 0
                    and arc.active
                    and level[arc.to] == lu_next
                    and (not zero_rc_only or (arc.cost + pu_pot - pot[arc.to] == 0))
                ):
                    path_arcs.append((u, idx))
                    path_nodes.append(arc.to)
                    advanced = True
                    break
                it[u] += 1

            if not advanced:
                level[u] = -1
                path_nodes.pop()
                if path_arcs:
                    path_arcs.pop()

        return 0


def _solve_scc_circulation(
    scc_edges: list[ClearingEdge], *, lexicographic: bool
) -> dict[bytes, int]:
    """Solve exact maximum circulation (and optional exact lexicographic tie-breaking) on one SCC."""
    if not scc_edges:
        return {}

    nodes = sorted({e.issuer for e in scc_edges} | {e.holder for e in scc_edges})
    node_idx = {node: i for i, node in enumerate(nodes)}
    num_v = len(nodes)
    source = num_v
    sink = num_v + 1

    net = _MinCostFlowNetwork(num_v + 2)
    excess = [0] * num_v

    # Every edge e = (u -> v) has cost -1 and capacity F_e.
    # Saturate e at x_e = F_e: reverse residual arc (v -> u) has cap = F_e, cost = +1 >= 0!
    # Forward residual arc (u -> v) has cap = 0, cost = -1 (inactive until flow returns along v -> u).
    # Flow on e is simply `rev_arc.cap` (capacity on v -> u)!
    edge_handles: list[tuple[ClearingEdge, int, int]] = []
    for e in scc_edges:
        u = node_idx[e.issuer]
        v = node_idx[e.holder]
        excess[u] -= e.face_atoms
        excess[v] += e.face_atoms
        # Add reverse-saturated arc: (v -> u) with initial cap = F_e, cost = +1.
        # Its twin at (u -> v) has initial cap = 0, cost = -1.
        rev_u, rev_idx = net.add_arc(v, u, e.face_atoms, 1)
        edge_handles.append((e, rev_u, rev_idx))

    required_flow = 0
    s_handles: list[tuple[int, int]] = []
    t_handles: list[tuple[int, int]] = []
    for i, ex in enumerate(excess):
        if ex > 0:
            s_handles.append(net.add_arc(source, i, ex, 0))
            required_flow += ex
        elif ex < 0:
            t_handles.append(net.add_arc(i, sink, -ex, 0))

    pushed, _, pot = net.solve_nonnegative(source, sink, required_flow)
    if pushed != required_flow:
        raise ClearingError("internal circulation solver failed to satisfy conservation")

    if lexicographic:
        # Deactivate super-source / super-sink arcs so tie-breaking operates strictly within the SCC
        for u_h, idx_h in s_handles:
            arc = net.graph[u_h][idx_h]
            arc.active = False
            net.graph[arc.to][arc.rev].active = False
        for u_h, idx_h in t_handles:
            arc = net.graph[u_h][idx_h]
            arc.active = False
            net.graph[arc.to][arc.rev].active = False

        # Exact lexicographic maximization over canonical edge order:
        # Since pot is globally optimal (every residual arc has rc >= 0), a circulation preserves
        # the global optimum sum(x_e) IFF every delta arc has rc == 0.
        # For each edge e_i = (u -> v) in canonical order:
        #   - Its forward residual arc is twin = graph[u][rev_arc.rev] with cost -1, cap = F_e - x_e.
        #   - If twin.cap > 0 and reduced cost(u -> v) == 0, maximize flow from v -> u on active
        #     zero-rc arcs (excluding e_i itself), capped at twin.cap, and push along u -> v.
        #   - Then freeze e_i permanently by marking both arcs inactive.
        for e, v_node, rev_idx in edge_handles:
            rev_arc = net.graph[v_node][rev_idx]  # v -> u, cap == x_e, cost == +1
            u_node = rev_arc.to
            fwd_arc = net.graph[u_node][rev_arc.rev]  # u -> v, cap == F_e - x_e, cost == -1

            # Temporarily disable e_i itself while searching for an alternating path v -> u
            rev_arc.active = False
            fwd_arc.active = False

            if fwd_arc.cap > 0 and (fwd_arc.cost + pot[u_node] - pot[v_node] == 0):
                delta = net.max_flow_zero_rc(v_node, u_node, fwd_arc.cap, pot)
                if delta > 0:
                    fwd_arc.cap -= delta
                    rev_arc.cap += delta
            # Leave rev_arc and fwd_arc permanently inactive -> x_{e_i} is now fixed!

    result: dict[bytes, int] = {}
    for e, v_node, rev_idx in edge_handles:
        result[e.slice_id] = net.graph[v_node][rev_idx].cap
    return result


def _verify_circulation_solution(edges: Sequence[ClearingEdge], flows: Mapping[bytes, int]) -> None:
    """Assert hard conservation and capacity invariants on every returned circulation vector."""
    balance: dict[bytes, int] = {}
    for e in edges:
        x = flows.get(e.slice_id, 0)
        if x < 0 or x > e.face_atoms:
            raise ClearingError(f"flow {x} out of bounds [0, {e.face_atoms}] for slice {e.slice_id.hex()[:12]}")
        if not e.cycle_clearing_allowed and x != 0:
            raise ClearingError("non-zero cancellation on edge with cycle_clearing_allowed=False")
        balance[e.issuer] = balance.get(e.issuer, 0) + x
        balance[e.holder] = balance.get(e.holder, 0) - x
    for node, net_val in balance.items():
        if net_val != 0:
            raise ClearingError(f"flow conservation violated at node {node.hex()[:12]}: net={net_val}")


def solve_primary_circulation(edges: Sequence[ClearingEdge]) -> dict[bytes, int]:
    """Compute an exact globally maximum integer circulation over arbitrary cycle lengths."""
    ordered = canonical_sort_edges(edges)
    if not ordered:
        return {}
    result: dict[bytes, int] = {e.slice_id: 0 for e in ordered}
    eligible = [e for e in ordered if e.cycle_clearing_allowed]
    if not eligible:
        return result

    nodes = {e.issuer for e in eligible} | {e.holder for e in eligible}
    sccs = tarjan_scc(nodes, ((e.issuer, e.holder) for e in eligible))
    comp_of: dict[bytes, int] = {}
    for cid, comp in enumerate(sccs):
        for n in comp:
            comp_of[n] = cid

    by_comp: dict[int, list[ClearingEdge]] = {}
    for e in eligible:
        ci = comp_of[e.issuer]
        if ci == comp_of[e.holder]:
            by_comp.setdefault(ci, []).append(e)
        # Cross-SCC edges remain 0

    for cid in sorted(by_comp):
        sol = _solve_scc_circulation(by_comp[cid], lexicographic=False)
        result.update(sol)

    _verify_circulation_solution(ordered, result)
    return result


def solve_canonical_circulation(edges: Sequence[ClearingEdge]) -> dict[bytes, int]:
    """Compute the unique consensus-deterministic lexicographically optimal circulation (v07 §6.5).

    Independent implementations and arbitrary input permutations produce byte-identical
    cancellation vectors maximizing (sum_e x_e, x_1, x_2, ..., x_m) in canonical edge order
    (maturity_ms, registry_seq, obligation_id, slice_id).
    """
    ordered = canonical_sort_edges(edges)
    if not ordered:
        return {}
    result: dict[bytes, int] = {e.slice_id: 0 for e in ordered}
    eligible = [e for e in ordered if e.cycle_clearing_allowed]
    if not eligible:
        return result

    nodes = {e.issuer for e in eligible} | {e.holder for e in eligible}
    sccs = tarjan_scc(nodes, ((e.issuer, e.holder) for e in eligible))
    comp_of: dict[bytes, int] = {}
    for cid, comp in enumerate(sccs):
        for n in comp:
            comp_of[n] = cid

    by_comp: dict[int, list[ClearingEdge]] = {}
    for e in eligible:
        ci = comp_of[e.issuer]
        if ci == comp_of[e.holder]:
            by_comp.setdefault(ci, []).append(e)

    for cid in sorted(by_comp):
        # Preserve canonical edge order inside each SCC
        sol = _solve_scc_circulation(by_comp[cid], lexicographic=True)
        result.update(sol)

    _verify_circulation_solution(ordered, result)
    return result


# ---------------------------------------------------------------------------
# Residual Calculation, Opt-In Par Novation & Consent Verification (v07 §7-9)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ResidualObligation:
    """Post-clearing residual or novated replacement obligation."""

    debtor: bytes
    creditor: bytes
    asset_id: bytes
    face_atoms: int
    coverage_atoms: int = 0
    source_slice_ids: tuple[bytes, ...] = ()
    is_novated: bool = False

    def __post_init__(self) -> None:
        _check_cl_bytes32(self.asset_id, "asset_id")
        if not isinstance(self.debtor, (bytes, bytearray)) or not isinstance(self.creditor, (bytes, bytearray)):
            raise ClearingError("debtor and creditor identifiers must be bytes")
        if not self.debtor or not self.creditor:
            raise ClearingError("debtor and creditor identifiers must be non-empty")
        if self.debtor == self.creditor:
            raise ClearingError("residual obligation cannot be self-owed")
        _check_cl_u64(self.face_atoms, allow_zero=False, name="face_atoms")
        _check_cl_u64(self.coverage_atoms, allow_zero=True, name="coverage_atoms")
        if self.coverage_atoms > self.face_atoms:
            raise ClearingError("coverage_atoms cannot exceed face_atoms")
        if not isinstance(self.is_novated, bool):
            raise ClearingError("is_novated must be a boolean")

    def to_cbor_obj(self) -> list[Any]:
        return [
            self.debtor,
            self.creditor,
            self.asset_id,
            self.face_atoms,
            self.coverage_atoms,
            list(self.source_slice_ids),
            self.is_novated,
        ]


def compute_residuals(
    edges: Sequence[ClearingEdge],
    cancellations: Mapping[bytes, int],
) -> list[ResidualObligation]:
    """Subtract cycle cancellations from original edges preserving collateral floor C_new = min(C_old, F_new)."""
    ordered = canonical_sort_edges(edges)
    residuals: list[ResidualObligation] = []
    for e in ordered:
        x = cancellations.get(e.slice_id, 0)
        if x < 0 or x > e.face_atoms:
            raise ClearingError("invalid cancellation quantity")
        rem = e.face_atoms - x
        if rem > 0:
            c_new = min(e.coverage_atoms, rem)
            residuals.append(
                ResidualObligation(
                    debtor=e.issuer,
                    creditor=e.holder,
                    asset_id=e.asset_id,
                    face_atoms=rem,
                    coverage_atoms=c_new,
                    source_slice_ids=(e.slice_id,),
                    is_novated=False,
                )
            )
    return residuals


def compute_net_positions(obligations: Sequence[ResidualObligation | ClearingEdge]) -> dict[bytes, int]:
    """Compute net payable b_v = sum(out) - sum(in). Positive = net debtor, negative = net creditor."""
    net: dict[bytes, int] = {}
    for ob in obligations:
        if isinstance(ob, ClearingEdge):
            u, v, amt = ob.issuer, ob.holder, ob.face_atoms
        else:
            u, v, amt = ob.debtor, ob.creditor, ob.face_atoms
        net[u] = net.get(u, 0) + amt
        net[v] = net.get(v, 0) - amt
    assert sum(net.values()) == 0
    return net


def direct_net_invoices(net_positions: Mapping[bytes, int], asset_id: bytes) -> list[ResidualObligation]:
    """V07 §7.5 canonical direct net matching when every debtor-creditor pair approves par novation."""
    debtors = [[k, v] for k, v in sorted(net_positions.items()) if v > 0]
    creditors = [[k, -v] for k, v in sorted(net_positions.items()) if v < 0]
    invoices: list[ResidualObligation] = []
    i = 0
    j = 0
    while i < len(debtors) and j < len(creditors):
        amount = min(debtors[i][1], creditors[j][1])
        invoices.append(
            ResidualObligation(
                debtor=debtors[i][0],
                creditor=creditors[j][0],
                asset_id=asset_id,
                face_atoms=amount,
                coverage_atoms=0,
                source_slice_ids=(),
                is_novated=True,
            )
        )
        debtors[i][1] -= amount
        creditors[j][1] -= amount
        if debtors[i][1] == 0:
            i += 1
        if creditors[j][1] == 0:
            j += 1
    assert i == len(debtors) and j == len(creditors)
    return invoices


def optimize_novated_residuals(
    residuals: Sequence[ResidualObligation],
    *,
    approved_pairs: Iterable[tuple[bytes, bytes]] | Mapping[tuple[bytes, bytes], int] | None = None,
    allow_all_pairs: bool = False,
) -> list[ResidualObligation]:
    """Constrained residual-flow optimization (v07 §7.4).

    - When `allow_all_pairs=True`, uses exact direct net matching (`d + c - 1` invoices achieving R_min).
    - When `approved_pairs` is empty/None and `allow_all_pairs=False`, returns original residuals unchanged
      (zero counterparty substitution without consent!).
    - When `approved_pairs` is a partial set/mapping of `(debtor, creditor)` pairs (optionally mapped to
      exposure cap `L_ij`), solves exact integer min-cost flow minimizing total settlement principal first
      and preferring original residual edges over new novation edges on ties.
    """
    if not isinstance(allow_all_pairs, bool):
        raise ClearingError("allow_all_pairs must be a boolean")
    if not residuals:
        return []
    asset_id = residuals[0].asset_id
    for r in residuals:
        if r.asset_id != asset_id:
            raise ClearingError("mixed-asset residual optimization forbidden")

    net = compute_net_positions(residuals)
    if allow_all_pairs:
        return direct_net_invoices(net, asset_id)

    if not approved_pairs:
        return list(residuals)

    # Normalize approved_pairs into dict[(u, v) -> cap] with strict integer validation
    pair_caps: dict[tuple[bytes, bytes], int] = {}
    if isinstance(approved_pairs, Mapping):
        for pair, cap in approved_pairs.items():
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or not isinstance(pair[0], (bytes, bytearray))
                or not isinstance(pair[1], (bytes, bytearray))
                or not pair[0]
                or not pair[1]
            ):
                raise ClearingError("approved_pairs keys must be (debtor_bytes, creditor_bytes) tuples")
            _check_cl_u64(cap, allow_zero=True, name="approved_pair_cap")
            if cap > 0:
                pair_caps[(bytes(pair[0]), bytes(pair[1]))] = cap
    else:
        total_res = sum(r.face_atoms for r in residuals)
        for pair in approved_pairs:
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or not isinstance(pair[0], (bytes, bytearray))
                or not isinstance(pair[1], (bytes, bytearray))
                or not pair[0]
                or not pair[1]
            ):
                raise ClearingError("approved_pairs items must be (debtor_bytes, creditor_bytes) tuples")
            pair_caps[(bytes(pair[0]), bytes(pair[1]))] = total_res

    if not pair_caps:
        return list(residuals)

    nodes = sorted(set(net.keys()) | {u for u, _ in pair_caps} | {v for _, v in pair_caps})
    node_idx = {node: i for i, node in enumerate(nodes)}
    num_v = len(nodes)
    source = num_v
    sink = num_v + 1

    flow_net = _MinCostFlowNetwork(num_v + 2)
    # Primary objective: minimize sum(y_ij) -> weight 1000 per unit of principal.
    # Secondary objective: preserve original edges (cost 1000) vs novated pairs (cost 1001).
    orig_agg: dict[tuple[bytes, bytes], int] = {}
    orig_cov: dict[tuple[bytes, bytes], int] = {}
    for r in residuals:
        orig_agg[(r.debtor, r.creditor)] = orig_agg.get((r.debtor, r.creditor), 0) + r.face_atoms
        orig_cov[(r.debtor, r.creditor)] = orig_cov.get((r.debtor, r.creditor), 0) + r.coverage_atoms

    arc_meta: list[tuple[bytes, bytes, bool, int, int, int]] = []
    for (u_b, v_b), cap in sorted(orig_agg.items()):
        u_h, idx_h = flow_net.add_arc(node_idx[u_b], node_idx[v_b], cap, 1000)
        arc_meta.append((u_b, v_b, False, cap, u_h, idx_h))
    for (u_b, v_b), cap in sorted(pair_caps.items()):
        if u_b == v_b:
            continue
        u_h, idx_h = flow_net.add_arc(node_idx[u_b], node_idx[v_b], cap, 1001)
        arc_meta.append((u_b, v_b, True, cap, u_h, idx_h))

    req = 0
    for node_b, b_val in sorted(net.items()):
        if b_val > 0:
            flow_net.add_arc(source, node_idx[node_b], b_val, 0)
            req += b_val
        elif b_val < 0:
            flow_net.add_arc(node_idx[node_b], sink, -b_val, 0)

    pushed, _, _ = flow_net.solve_nonnegative(source, sink, req)
    if pushed != req:
        raise ClearingError("residual flow optimization failed feasibility")

    out_agg: dict[tuple[bytes, bytes], tuple[int, int, bool]] = {}
    for u_b, v_b, is_nov, init_cap, u_h, idx_h in arc_meta:
        used = init_cap - flow_net.graph[u_h][idx_h].cap
        if used > 0:
            prev_amt, prev_orig_used, prev_nov = out_agg.get((u_b, v_b), (0, 0, False))
            add_orig = 0 if is_nov else used
            out_agg[(u_b, v_b)] = (prev_amt + used, prev_orig_used + add_orig, prev_nov or is_nov)

    result = [
        ResidualObligation(
            debtor=u_b,
            creditor=v_b,
            asset_id=asset_id,
            face_atoms=amt,
            coverage_atoms=min(orig_cov.get((u_b, v_b), 0), orig_used),
            source_slice_ids=(),
            is_novated=is_nov,
        )
        for (u_b, v_b), (amt, orig_used, is_nov) in sorted(out_agg.items())
    ]
    assert compute_net_positions(result) == {k: v for k, v in net.items() if v != 0} or all(
        compute_net_positions(result).get(k, 0) == v for k, v in net.items()
    )
    return result


@dataclass(frozen=True)
class NovationConsent:
    """Explicit signed authorization required from EVERY affected party for par novation (v07 §9.3)."""

    proposal_id: bytes
    signer: bytes
    authorized_input_slices: tuple[bytes, ...]
    accepted_replacement_root: bytes
    accepted_collateral_root: bytes
    expiry_ms: int
    signature: bytes = b""

    def __post_init__(self) -> None:
        _check_cl_bytes32(self.proposal_id, "proposal_id")
        validate_pubkey(self.signer)
        _check_cl_bytes32(self.accepted_replacement_root, "accepted_replacement_root")
        _check_cl_bytes32(self.accepted_collateral_root, "accepted_collateral_root")
        for sid in self.authorized_input_slices:
            _check_cl_bytes32(sid, "authorized_input_slice")
        _check_cl_u64(self.expiry_ms, allow_zero=True, name="expiry_ms")

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/v07/novation-consent/1",
            {
                0: self.proposal_id,
                1: self.signer,
                2: sorted(self.authorized_input_slices),
                3: self.accepted_replacement_root,
                4: self.accepted_collateral_root,
                5: self.expiry_ms,
            },
        )

    def verify(self, *, now_ms: int) -> bool:
        _check_cl_u64(now_ms, allow_zero=True, name="now_ms")
        if now_ms > self.expiry_ms:
            return False
        return schnorr_verify(self.signature, self.signing_digest(), self.signer)


@dataclass(frozen=True)
class ClearingProposal:
    """Deterministic clearing & optional novation proposal committing exact inputs, cancellations, and outputs."""

    domain_id: bytes
    epoch_id: bytes
    asset_id: bytes
    input_edges: tuple[ClearingEdge, ...]
    cancellations: tuple[tuple[bytes, int], ...]  # canonical sorted (slice_id, amount)
    post_cycle_residuals: tuple[ResidualObligation, ...]
    replacement_obligations: tuple[ResidualObligation, ...]
    requires_novation_consent: bool
    required_signers: tuple[bytes, ...]
    consent_deadline_ms: int

    @property
    def gross_presented(self) -> int:
        return sum(e.face_atoms for e in self.input_edges)

    @property
    def cycle_cancelled(self) -> int:
        return sum(amt for _, amt in self.cancellations)

    @property
    def post_cycle_residual_total(self) -> int:
        return sum(r.face_atoms for r in self.post_cycle_residuals)

    @property
    def final_settlement_total(self) -> int:
        return sum(r.face_atoms for r in self.replacement_obligations)

    @property
    def novation_eliminated(self) -> int:
        return self.post_cycle_residual_total - self.final_settlement_total

    @property
    def gross_reduction_bps_exact(self) -> tuple[int, int]:
        """Exact rational (reduced_atoms, gross_atoms) avoiding float precision loss."""
        return (self.gross_presented - self.final_settlement_total, self.gross_presented)

    def replacement_root(self) -> bytes:
        return domain_hash_cbor(
            "valun/v07/replacement-root/1",
            [r.to_cbor_obj() for r in self.replacement_obligations],
        )

    def collateral_root(self) -> bytes:
        return domain_hash_cbor(
            "valun/v07/collateral-root/1",
            [[r.debtor, r.creditor, r.coverage_atoms] for r in self.replacement_obligations],
        )

    def proposal_id(self) -> bytes:
        return domain_hash_cbor(
            "valun/v07/clearing-proposal/1",
            {
                0: self.domain_id,
                1: self.epoch_id,
                2: self.asset_id,
                3: [e.slice_id for e in self.input_edges],
                4: [[sid, amt] for sid, amt in self.cancellations],
                5: self.replacement_root(),
                6: self.collateral_root(),
                7: self.requires_novation_consent,
                8: list(self.required_signers),
                9: self.consent_deadline_ms,
            },
        )


def _affected_novation_signers(
    post_cycle_residuals: Sequence[ResidualObligation],
    replacements: Sequence[ResidualObligation],
) -> tuple[bytes, ...]:
    """Return every party affected by novation (principal OR collateral change), INCLUDING zero-net intermediates."""
    before_map: dict[tuple[bytes, bytes], tuple[int, int]] = {}
    for r in post_cycle_residuals:
        pf, pc = before_map.get((r.debtor, r.creditor), (0, 0))
        before_map[(r.debtor, r.creditor)] = (pf + r.face_atoms, pc + r.coverage_atoms)
    after_map: dict[tuple[bytes, bytes], tuple[int, int]] = {}
    for r in replacements:
        af, ac = after_map.get((r.debtor, r.creditor), (0, 0))
        after_map[(r.debtor, r.creditor)] = (af + r.face_atoms, ac + r.coverage_atoms)

    affected: set[bytes] = set()
    for pair in set(before_map.keys()) | set(after_map.keys()):
        if before_map.get(pair, (0, 0)) != after_map.get(pair, (0, 0)):
            affected.add(pair[0])
            affected.add(pair[1])
    return tuple(sorted(affected))


def build_clearing_proposal(
    *,
    domain_id: bytes,
    epoch_id: bytes,
    edges: Sequence[ClearingEdge],
    consent_deadline_ms: int,
    allow_all_novation: bool = False,
    approved_novation_pairs: Iterable[tuple[bytes, bytes]] | Mapping[tuple[bytes, bytes], int] | None = None,
) -> ClearingProposal:
    """Build a canonical deterministic clearing proposal separating cycle cancellation from opt-in novation."""
    _check_cl_bytes32(domain_id, "domain_id")
    _check_cl_bytes32(epoch_id, "epoch_id")
    _check_cl_u64(consent_deadline_ms, allow_zero=True, name="consent_deadline_ms")
    if not isinstance(allow_all_novation, bool):
        raise ClearingError("allow_all_novation must be a boolean")
    ordered = canonical_sort_edges(edges)
    if not ordered:
        raise ClearingError("cannot build clearing proposal from empty edge set")
    asset_id = ordered[0].asset_id

    cancellations_map = solve_canonical_circulation(ordered)
    cancellations = tuple((e.slice_id, cancellations_map[e.slice_id]) for e in ordered)
    post_cycle = compute_residuals(ordered, cancellations_map)

    replacements = optimize_novated_residuals(
        post_cycle,
        approved_pairs=approved_novation_pairs,
        allow_all_pairs=allow_all_novation,
    )
    affected_signers = _affected_novation_signers(post_cycle, replacements)
    requires_novation = len(affected_signers) > 0
    if not requires_novation:
        replacements = list(post_cycle)

    return ClearingProposal(
        domain_id=bytes(domain_id),
        epoch_id=bytes(epoch_id),
        asset_id=asset_id,
        input_edges=tuple(ordered),
        cancellations=cancellations,
        post_cycle_residuals=tuple(post_cycle),
        replacement_obligations=tuple(replacements),
        requires_novation_consent=requires_novation,
        required_signers=affected_signers,
        consent_deadline_ms=consent_deadline_ms,
    )


@dataclass(frozen=True)
class ClearingCommitResult:
    """Outcome of attempting to commit a ClearingProposal with collected NovationConsents."""

    committed_novation: bool
    active_obligations: tuple[ResidualObligation, ...]
    cycle_cancelled: int
    novation_eliminated: int
    missing_or_invalid_signers: tuple[bytes, ...]


def commit_clearing_proposal(
    proposal: ClearingProposal,
    consents: Sequence[NovationConsent],
    *,
    now_ms: int,
) -> ClearingCommitResult:
    """Verify all required NovationConsents; if any signer refuses/fails, fall back to post-cycle residuals.

    A partially signed novation proposal NEVER has monetary effect (v07 §9.4 & §9.6).
    Cycle cancellation preserves counterparties and stays valid without counterparty-substitution consent.
    """
    _check_cl_u64(now_ms, allow_zero=True, name="now_ms")
    if not proposal.requires_novation_consent:
        return ClearingCommitResult(
            committed_novation=False,
            active_obligations=proposal.post_cycle_residuals,
            cycle_cancelled=proposal.cycle_cancelled,
            novation_eliminated=0,
            missing_or_invalid_signers=(),
        )

    pid = proposal.proposal_id()
    rep_root = proposal.replacement_root()
    col_root = proposal.collateral_root()

    # Map each party to the input slices touching them (so consent commits to their slices)
    slices_by_party: dict[bytes, set[bytes]] = {}
    for e in proposal.input_edges:
        slices_by_party.setdefault(e.issuer, set()).add(e.slice_id)
        slices_by_party.setdefault(e.holder, set()).add(e.slice_id)

    valid_signers: set[bytes] = set()
    for c in consents:
        if c.proposal_id != pid:
            continue
        if c.accepted_replacement_root != rep_root or c.accepted_collateral_root != col_root:
            continue
        if c.signer not in proposal.required_signers:
            continue
        expected_slices = slices_by_party.get(c.signer, set())
        if not expected_slices.issubset(set(c.authorized_input_slices)):
            continue
        if c.verify(now_ms=now_ms):
            valid_signers.add(c.signer)

    missing = tuple(sorted(s for s in proposal.required_signers if s not in valid_signers))
    if missing or now_ms > proposal.consent_deadline_ms:
        # Lawful refusal / timeout -> reject novation, preserve post-cycle residual liabilities!
        return ClearingCommitResult(
            committed_novation=False,
            active_obligations=proposal.post_cycle_residuals,
            cycle_cancelled=proposal.cycle_cancelled,
            novation_eliminated=0,
            missing_or_invalid_signers=missing,
        )

    return ClearingCommitResult(
        committed_novation=True,
        active_obligations=proposal.replacement_obligations,
        cycle_cancelled=proposal.cycle_cancelled,
        novation_eliminated=proposal.novation_eliminated,
        missing_or_invalid_signers=(),
    )


# ---------------------------------------------------------------------------
# Anti-Sybil Credit History Tracking (v07 §15.3)
# ---------------------------------------------------------------------------


@dataclass
class CounterpartyHistory:
    """Anti-Sybil issuer track record: circular cancellation contributes ZERO unsecured credit history."""

    issuer: bytes
    verified_delivery_principal: int = 0
    gross_circular_cancellation: int = 0
    external_reserve_settlement: int = 0
    collateral_recovery: int = 0
    commercial_default_count: int = 0
    commercial_default_principal: int = 0
    independent_counterparties: set[bytes] = field(default_factory=set)

    @property
    def independent_counterparty_count(self) -> int:
        return len(self.independent_counterparties)

    @property
    def eligible_unsecured_history_principal(self) -> int:
        """Only independently verified delivery + external reserve settlement build unsecured history.

        Circular cancellation (`gross_circular_cancellation`) and forced collateral recovery
        explicitly contribute ZERO.
        """
        return self.verified_delivery_principal + self.external_reserve_settlement

    def record_circular_cancellation(self, amount_atoms: int) -> None:
        check_atomic_u64(amount_atoms, allow_zero=True, name="amount_atoms")
        self.gross_circular_cancellation += amount_atoms

    def record_verified_delivery(self, counterparty: bytes, amount_atoms: int) -> None:
        check_atomic_u64(amount_atoms, allow_zero=False, name="amount_atoms")
        if counterparty == self.issuer:
            raise ClearingError("self-delivery cannot contribute credit history")
        self.verified_delivery_principal += amount_atoms
        self.independent_counterparties.add(counterparty)

    def record_external_reserve_settlement(self, counterparty: bytes, amount_atoms: int) -> None:
        check_atomic_u64(amount_atoms, allow_zero=False, name="amount_atoms")
        if counterparty == self.issuer:
            raise ClearingError("self-settlement cannot contribute credit history")
        self.external_reserve_settlement += amount_atoms
        self.independent_counterparties.add(counterparty)

    def record_collateral_recovery(self, amount_atoms: int) -> None:
        check_atomic_u64(amount_atoms, allow_zero=True, name="amount_atoms")
        self.collateral_recovery += amount_atoms

    def record_commercial_default(self, unpaid_atoms: int) -> None:
        check_atomic_u64(unpaid_atoms, allow_zero=False, name="unpaid_atoms")
        self.commercial_default_count += 1
        self.commercial_default_principal += unpaid_atoms


# ---------------------------------------------------------------------------
# Automated Dishonor Receipt & Issuer Credit State Machine (v07 §13-15)
# ---------------------------------------------------------------------------


class IssuerCreditState(str, Enum):
    HEALTHY = "HEALTHY"
    WATCH = "WATCH"
    FROZEN = "FROZEN"
    DISHONORED = "DISHONORED"
    RECOVERY = "RECOVERY"
    PROBATION = "PROBATION"


class DishonorClassification(str, Enum):
    MISSED_CUTOFF = "MISSED_CUTOFF"
    DISPUTED = "DISPUTED"
    CONFIRMED_DISHONOR = "CONFIRMED_DISHONOR"
    RESERVE_CALLED = "RESERVE_CALLED"
    PARTIALLY_RECOVERED = "PARTIALLY_RECOVERED"
    RECOVERED = "RECOVERED"
    CORRECTED = "CORRECTED"
    UNRESOLVED = "UNRESOLVED"


class DishonorReasonCode(str, Enum):
    NO_SETTLEMENT_EVIDENCE = "NO_SETTLEMENT_EVIDENCE"
    LN_HOLD_NOT_FUNDED = "LN_HOLD_NOT_FUNDED"
    LN_PARTIAL_HTLC_ACCEPTANCE = "LN_PARTIAL_HTLC_ACCEPTANCE"
    LN_HTLC_EXPIRED = "LN_HTLC_EXPIRED"
    LN_PAYMENT_FAILED = "LN_PAYMENT_FAILED"
    ERG_RESERVE_UNSPENT_AT_DEADLINE = "ERG_RESERVE_UNSPENT_AT_DEADLINE"
    ERG_TRANSACTION_INVALID = "ERG_TRANSACTION_INVALID"
    ERG_CONFLICTING_SPEND = "ERG_CONFLICTING_SPEND"
    ERG_INSUFFICIENT_COLLATERAL = "ERG_INSUFFICIENT_COLLATERAL"
    RESERVE_PROOF_UNAVAILABLE = "RESERVE_PROOF_UNAVAILABLE"
    ISSUER_EQUIVOCATION = "ISSUER_EQUIVOCATION"
    DUPLICATE_CLAIM_ASSIGNMENT = "DUPLICATE_CLAIM_ASSIGNMENT"
    REGISTRY_UNAVAILABLE = "REGISTRY_UNAVAILABLE"
    RAIL_UNAVAILABLE = "RAIL_UNAVAILABLE"
    CREDITOR_UNAVAILABLE = "CREDITOR_UNAVAILABLE"
    PAYMENT_CONFIRMED_LATE = "PAYMENT_CONFIRMED_LATE"


@dataclass(frozen=True)
class DishonorReceipt:
    """Signed append-only DishonorReceipt enforcing principal == settled + recovered + outstanding (v07 §14)."""

    previous_receipt_id: bytes | None
    domain_id: bytes
    epoch_id: bytes
    issuer: bytes
    reporting_creditor: bytes
    invoice_id: bytes
    obligation_root: bytes
    asset_id: bytes
    principal_atoms: int
    settled_atoms: int
    recovered_atoms: int
    outstanding_atoms: int
    deadline_ms: int
    observation_time_ms: int
    classification: DishonorClassification
    reason_code: DishonorReasonCode
    evidence_root: bytes
    reporter_signature: bytes = b""
    enforcement_reference_hash: bytes | None = None
    chain_height: int | None = None

    def __post_init__(self) -> None:
        if self.previous_receipt_id is not None:
            _check_cl_bytes32(self.previous_receipt_id, "previous_receipt_id")
        for field_name in ("domain_id", "epoch_id", "invoice_id", "obligation_root", "asset_id", "evidence_root"):
            _check_cl_bytes32(getattr(self, field_name), field_name)
        if self.enforcement_reference_hash is not None:
            _check_cl_bytes32(self.enforcement_reference_hash, "enforcement_reference_hash")
        validate_pubkey(self.issuer)
        validate_pubkey(self.reporting_creditor)
        _check_cl_u64(self.principal_atoms, allow_zero=False, name="principal_atoms")
        _check_cl_u64(self.settled_atoms, allow_zero=True, name="settled_atoms")
        _check_cl_u64(self.recovered_atoms, allow_zero=True, name="recovered_atoms")
        _check_cl_u64(self.outstanding_atoms, allow_zero=True, name="outstanding_atoms")
        if self.principal_atoms != self.settled_atoms + self.recovered_atoms + self.outstanding_atoms:
            raise ClearingError(
                "DishonorReceipt conservation violated: principal != settled + recovered + outstanding"
            )
        _check_cl_u64(self.deadline_ms, allow_zero=True, name="deadline_ms")
        _check_cl_u64(self.observation_time_ms, allow_zero=True, name="observation_time_ms")
        if not isinstance(self.classification, DishonorClassification):
            raise ClearingError("classification must be a DishonorClassification")
        if not isinstance(self.reason_code, DishonorReasonCode):
            raise ClearingError("reason_code must be a DishonorReasonCode")
        if self.chain_height is not None:
            _check_cl_u64(self.chain_height, allow_zero=True, name="chain_height")

    def signing_digest(self) -> bytes:
        return domain_hash_cbor(
            "valun/v07/dishonor-receipt/1",
            {
                0: 7,
                1: self.previous_receipt_id,
                2: self.domain_id,
                3: self.epoch_id,
                4: self.issuer,
                5: self.reporting_creditor,
                6: self.invoice_id,
                7: self.obligation_root,
                8: self.asset_id,
                9: self.principal_atoms,
                10: self.settled_atoms,
                11: self.recovered_atoms,
                12: self.outstanding_atoms,
                13: self.deadline_ms,
                14: self.observation_time_ms,
                15: self.classification.value,
                16: self.reason_code.value,
                17: self.evidence_root,
                18: self.enforcement_reference_hash,
                19: self.chain_height,
            },
        )

    def receipt_id(self) -> bytes:
        return self.signing_digest()

    def verify_signature(self) -> bool:
        return schnorr_verify(self.reporter_signature, self.signing_digest(), self.reporting_creditor)


class DishonorLog:
    """Append-only hash-chained DishonorReceipt store (never deletes historical evidence)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._by_invoice: dict[bytes, list[DishonorReceipt]] = {}
        self._all: list[DishonorReceipt] = []

    def append(self, receipt: DishonorReceipt) -> bytes:
        if not receipt.verify_signature():
            raise ClearingError("DishonorReceipt lacks valid reporting_creditor Schnorr signature")
        with self._lock:
            chain = self._by_invoice.setdefault(receipt.invoice_id, [])
            if not chain:
                if receipt.previous_receipt_id is not None:
                    raise ClearingError("initial DishonorReceipt for invoice must have previous_receipt_id=None")
            else:
                expected_prev = chain[-1].receipt_id()
                if receipt.previous_receipt_id != expected_prev:
                    raise ClearingError("append-only chain broken: previous_receipt_id mismatch")
            chain.append(receipt)
            self._all.append(receipt)
            return receipt.receipt_id()

    def history_for_invoice(self, invoice_id: bytes) -> tuple[DishonorReceipt, ...]:
        with self._lock:
            return tuple(self._by_invoice.get(invoice_id, ()))

    def all_receipts(self) -> tuple[DishonorReceipt, ...]:
        with self._lock:
            return tuple(self._all)


def rehabilitation_cap_bps(
    clean_secured_epochs: int,
    *,
    unpaid_arrears: int = 0,
    fresh_underwriting: bool = False,
) -> int:
    """Exact V07 §15.4 rehabilitation ladder in basis points:

    - unpaid_arrears > 0: 0 bps
    - < 5 clean secured epochs: 0 bps
    - 5..14 clean secured epochs: 1000 bps (10%)
    - 15..29 clean secured epochs: 2500 bps (25%)
    - 30..59 clean secured epochs: 5000 bps (50%)
    - >= 60 clean secured epochs without fresh underwriting: 7500 bps (75%, PROBATION cap)
    - >= 60 clean secured epochs WITH fresh underwriting: 10000 bps (100%, HEALTHY)
    """
    if isinstance(clean_secured_epochs, bool) or not isinstance(clean_secured_epochs, int) or clean_secured_epochs < 0:
        raise ClearingError("clean_secured_epochs must be a non-negative integer")
    _check_cl_u64(unpaid_arrears, allow_zero=True, name="unpaid_arrears")
    if not isinstance(fresh_underwriting, bool):
        raise ClearingError("fresh_underwriting must be a boolean")
    if unpaid_arrears > 0 or clean_secured_epochs < 5:
        return 0
    if clean_secured_epochs < 15:
        return 1_000
    if clean_secured_epochs < 30:
        return 2_500
    if clean_secured_epochs < 60:
        return 5_000
    return 10_000 if fresh_underwriting else 7_500


def available_unsecured_credit(
    *,
    policy_cap: int,
    concentration_cap: int,
    delivery_cap: int,
    liquidity_cap: int,
    state_bps: int,
    performance_bps: int,
    outstanding_unsecured: int,
) -> int:
    """Exact V07 §13.5 integer unsecured credit limit calculation."""
    for name, val in (
        ("policy_cap", policy_cap),
        ("concentration_cap", concentration_cap),
        ("delivery_cap", delivery_cap),
        ("liquidity_cap", liquidity_cap),
        ("outstanding_unsecured", outstanding_unsecured),
    ):
        _check_cl_u64(val, allow_zero=True, name=name)
    for name, bps in (("state_bps", state_bps), ("performance_bps", performance_bps)):
        if isinstance(bps, bool) or not isinstance(bps, int) or not (0 <= bps <= 10_000):
            raise ClearingError(f"{name} must be an integer in [0, 10000]")
    base = min(policy_cap, concentration_cap, delivery_cap, liquidity_cap)
    effective = (base * state_bps * performance_bps) // 100_000_000
    return max(0, effective - outstanding_unsecured)


@dataclass
class IssuerCreditStateMachine:
    """Automated V07 §13 & §15.4 issuer discipline & rehabilitation state machine."""

    issuer: bytes
    state: IssuerCreditState = IssuerCreditState.HEALTHY
    unpaid_arrears: int = 0
    clean_secured_epochs: int = 0
    fresh_underwriting_approved: bool = False
    dishonor_log: DishonorLog = field(default_factory=DishonorLog)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False, compare=False)

    @property
    def state_bps(self) -> int:
        with self._lock:
            if self.state == IssuerCreditState.HEALTHY:
                return 10_000
            if self.state == IssuerCreditState.WATCH:
                return 5_000
            if self.state in (
                IssuerCreditState.FROZEN,
                IssuerCreditState.DISHONORED,
                IssuerCreditState.RECOVERY,
            ):
                return 0
            # PROBATION: 1000..7500 bps
            return rehabilitation_cap_bps(
                self.clean_secured_epochs,
                unpaid_arrears=self.unpaid_arrears,
                fresh_underwriting=False,
            )

    def flag_reserve_pressure(self) -> None:
        """HEALTHY -> WATCH (5000 bps) under adverse-clearing liquidity pressure."""
        with self._lock:
            if self.state == IssuerCreditState.HEALTHY:
                self.state = IssuerCreditState.WATCH

    def clear_reserve_pressure(self) -> None:
        """WATCH -> HEALTHY when liquidity pressure subsides without any missed cutoff."""
        with self._lock:
            if self.state == IssuerCreditState.WATCH and self.unpaid_arrears == 0:
                self.state = IssuerCreditState.HEALTHY

    def record_missed_cutoff(self, receipt: DishonorReceipt) -> bytes:
        """Immediate contraction on missed cutoff: -> FROZEN (0 bps), reset probation progress."""
        with self._lock:
            if receipt.issuer != self.issuer:
                raise ClearingError("DishonorReceipt issuer mismatch")
            if receipt.classification != DishonorClassification.MISSED_CUTOFF:
                raise ClearingError("expected MISSED_CUTOFF DishonorReceipt")
            rid = self.dishonor_log.append(receipt)
            self.state = IssuerCreditState.FROZEN
            self.unpaid_arrears += receipt.outstanding_atoms
            self.clean_secured_epochs = 0
            self.fresh_underwriting_approved = False
            return rid

    def confirm_dishonor(self, receipt: DishonorReceipt) -> bytes:
        """FROZEN -> DISHONORED (0 bps) once failure is validated."""
        with self._lock:
            if receipt.issuer != self.issuer:
                raise ClearingError("DishonorReceipt issuer mismatch")
            if receipt.classification != DishonorClassification.CONFIRMED_DISHONOR:
                raise ClearingError("expected CONFIRMED_DISHONOR DishonorReceipt")
            if self.state not in (IssuerCreditState.FROZEN, IssuerCreditState.DISHONORED):
                raise ClearingError(f"cannot confirm dishonor from state {self.state.value}")
            rid = self.dishonor_log.append(receipt)
            self.state = IssuerCreditState.DISHONORED
            self.clean_secured_epochs = 0
            self.fresh_underwriting_approved = False
            return rid

    def record_recovery(self, receipt: DishonorReceipt, *, newly_recovered_atoms: int) -> bytes:
        """DISHONORED/RECOVERY -> RECOVERY (0 bps), reducing arrears by confirmed recovery."""
        with self._lock:
            if receipt.issuer != self.issuer:
                raise ClearingError("DishonorReceipt issuer mismatch")
            if receipt.classification not in (
                DishonorClassification.RESERVE_CALLED,
                DishonorClassification.PARTIALLY_RECOVERED,
                DishonorClassification.RECOVERED,
            ):
                raise ClearingError("expected recovery DishonorReceipt classification")
            _check_cl_u64(newly_recovered_atoms, allow_zero=True, name="newly_recovered_atoms")
            if newly_recovered_atoms > self.unpaid_arrears:
                raise ClearingError("newly_recovered_atoms exceeds unpaid_arrears")
            rid = self.dishonor_log.append(receipt)
            self.unpaid_arrears -= newly_recovered_atoms
            self.state = IssuerCreditState.RECOVERY
            return rid

    def record_clean_secured_epoch(self, *, count: int = 1, fresh_underwriting: bool = False) -> None:
        """Advance rehabilitation after full arrears cure (unpaid_arrears == 0).

        - 5 clean secured epochs -> PROBATION at 1000 bps (10%)
        - 15 clean secured epochs -> PROBATION at 2500 bps (25%)
        - 30 clean secured epochs -> PROBATION at 5000 bps (50%)
        - 60 clean secured epochs -> PROBATION at 7500 bps (75%), or HEALTHY at 10000 bps (100%)
          once `fresh_underwriting=True`.
        """
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ClearingError("count must be an integer >= 1")
        if not isinstance(fresh_underwriting, bool):
            raise ClearingError("fresh_underwriting must be a boolean")
        with self._lock:
            if self.unpaid_arrears > 0:
                raise ClearingError("cannot rehabilitate while unpaid_arrears > 0")
            if self.state not in (IssuerCreditState.RECOVERY, IssuerCreditState.PROBATION):
                raise ClearingError(f"rehabilitation applies only in RECOVERY/PROBATION, not {self.state.value}")

            self.clean_secured_epochs += count
            if fresh_underwriting:
                self.fresh_underwriting_approved = True

            if self.clean_secured_epochs >= 60 and self.fresh_underwriting_approved:
                self.state = IssuerCreditState.HEALTHY
            elif self.clean_secured_epochs >= 5:
                self.state = IssuerCreditState.PROBATION

    def grant_fresh_underwriting(self) -> None:
        """Promote a 60+ clean-epoch PROBATION issuer back to HEALTHY (10000 bps)."""
        with self._lock:
            if self.unpaid_arrears > 0:
                raise ClearingError("cannot approve fresh underwriting with unpaid arrears")
            if self.clean_secured_epochs < 60:
                raise ClearingError("fresh underwriting promotion requires >= 60 clean secured epochs")
            self.fresh_underwriting_approved = True
            self.state = IssuerCreditState.HEALTHY
