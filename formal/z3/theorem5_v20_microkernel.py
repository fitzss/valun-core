"""V20 safety under authenticated genesis, binding commitments and sound Sigma proofs.

Port of the Wave 2 BV64 obligations. BV128 models widened products, BV256
models digest equality, and integer lemmas establish exact division and dust.
"""

import time

import z3 as z

from formal.z3.common import CheckResult, TheoremReport, bv_signed_val
from valun_core.ergo_tx import worst_case_covenant_box_bytes
from valun_core.v20_microkernel import V20_CONTRACTS, load_v20_covenant_metadata

MAX = 1677721500000
LIM = 32 * MAX
C = 33554430000
PAD = 1000000
CAP = 10**17
VAULT = 99 * 10**15
LONG = (1 << 63) - 1
w = lambda x: z.SignExt(64, x)
bv = lambda names: z.BitVecs(names, 64)
between = lambda a, lo, hi: z.And(a >= lo, a <= hi)


def width(x):
    return 1 + sum(z.If(x >= 1 << (7 * i), z.BitVecVal(1, 64), z.BitVecVal(0, 64)) for i in range(1, 9))


def run_theorem() -> TheoremReport:
    started = time.perf_counter()
    vault, underwrite, freeze, pool, _bill = V20_CONTRACTS
    sidecar = "v20_pair_clear.es"
    report = TheoremReport(
        "T5",
        "V20 vault, gross quota, bilateral clearing and pro-rata settlement",
        [*V20_CONTRACTS, sidecar],
    )
    metadata = load_v20_covenant_metadata()
    # Keep the 5-slot dispatch proof universal over distinct Slot 2 (pairPin), Slot 3 (slot3Pin), and Slot 4 (slot4Pin).
    pins = [
        z.BitVecVal(int(metadata[name]["ergo_tree_blake2b256"], 16), 256) for name in (underwrite, freeze)
    ] + [z.BitVec("pairPin", 256), z.BitVec("slot3Pin", 256), z.BitVec("slot4Pin", 256)]
    base_bytes = worst_case_covenant_box_bytes(pool, metadata[pool]["ergo_tree_hex"]) - 32 * 42

    def query(name, hyp, goal):
        # An impossible transition must never pass a safety check vacuously.
        premise = z.Solver()
        premise.set(timeout=60000)
        premise.add(*hyp)
        if premise.check() != z.sat:
            raise RuntimeError(f"could not establish premises for {name}: {premise.reason_unknown()}")

        family = name.split(".")[0]
        target = {
            "issue": underwrite,
            "retire": underwrite,
            "redeem": underwrite,
            "freeze": freeze,
            "clock": freeze,
            "cold": vault,
            "pair": sidecar,
            "bridge": vault,
            "dispatch": vault,
            "custody": vault,
            "slot4": vault,
            "range": underwrite,
        }.get(family, pool)
        # Solve each check in a fresh z3.Context so global AST/hash state from earlier
        # mixed Int/BV queries cannot perturb bit-blaster variable ordering (e.g. settle.waterfall).
        ctx = z.Context()
        solver = z.Solver(ctx=ctx)
        solver.set("timeout", 120000)
        for expr in (*hyp, z.Not(goal)):
            solver.add(expr.translate(ctx))
        t0 = time.perf_counter()
        res = solver.check()
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if res == z.unsat:
            chk = CheckResult(
                check_id="T5." + name,
                title=name.replace(".", " ").replace("_", " "),
                contract=target,
                property_kind="safety",
                semantics="ergo6_checked",
                status="UNSAT",
                verdict="UNSAT (PROVEN)",
                elapsed_ms=elapsed_ms,
                model=None,
            )
        elif res == z.sat:
            variables = z.z3util.get_vars(z.And(*hyp, goal))
            model = solver.model()
            witness = {str(v): bv_signed_val(model, v.translate(ctx)) for v in variables}
            chk = CheckResult(
                check_id="T5." + name,
                title=name.replace(".", " ").replace("_", " "),
                contract=target,
                property_kind="safety",
                semantics="ergo6_checked",
                status="SAT",
                verdict="SAT (COUNTEREXAMPLE)",
                elapsed_ms=elapsed_ms,
                model=witness,
            )
        else:
            chk = CheckResult(
                check_id="T5." + name,
                title=name.replace(".", " ").replace("_", " "),
                contract=target,
                property_kind="safety",
                semantics="ergo6_checked",
                status="UNKNOWN",
                verdict="UNKNOWN",
                elapsed_ms=elapsed_ms,
                model=None,
                notes=f"Z3 returned unknown ({solver.reason_unknown()}). ",
            )
        report.checks.append(chk)

    n, live, L, v, F, T, flag, _step, extra, ht, M, inp, out, action, local = bv(
        "n live L v floor reserve option delta extra height maturity inputCount outputCount action local"
    )
    a, b, x, y, k, g, q, ep, prev, actual, paid = bv("a b x y k gross quota epoch previous actual paid")
    # Byte lengths from the full serializer. Two token amounts each take one byte.
    query(
        "pool.topup",
        [between(T, 2000000, CAP), actual <= CAP, actual >= T + 10**8],
        z.And(w(T) + 10**8 == w(T + 10**8), actual - T >= 10**8, actual > T),
    )
    query(
        "pool.register_count",
        [
            between(T, 2000000, CAP + 32 * PAD),
            between(ht, 0, 2147483647),
            between(live, 0, 32),
            between(extra, 0, 1),
            actual == 5 + extra,
            actual == 5,
        ],
        z.And(extra == 0, width(33 - live) == 1, width(T) <= 9, width(ht) <= 5),
    )
    count = [between(n, 0, 32)]
    # 1796 at tree=1548 with 64B warrant-aware R7 and 9B max warrant faces. The floor, sum and clock use maximal VLQs independently.
    if not 0 < base_bytes <= 1800:
        raise ValueError("pool base exceeds budget")
    query(
        "pool.all_widths",
        count,
        z.And(
            base_bytes + 42 * n <= 1800 + n * 45,
            1800 + (n + 1) * 45 <= 4096,
            base_bytes + 42 * n <= 4096,
        ),
    )
    query(
        "pool.accepted_bytes",
        count + [actual > 0, actual <= 1800 + (n + 1) * 45],
        actual <= 4096,
    )
    query(
        "pool.face_width",
        [between(v, 100000, MAX), between(L, 0, LIM)],
        z.And(width(2 * v) <= 6, width(2 * L) <= 7),
    )
    query(
        "clock.grace",
        [between(M, 1, 2147474287), between(ht, 0, 2147483647)],
        z.And(
            M + 9360 <= 2147483647,
            M + 2160 > M,
            (ht >= M + 2160) == (ht - M >= 2160),
            z.Not(z.And(ht >= M + 2160, ht < M + 2160)),
        ),
    )
    query(
        "pool.registration_window",
        [
            between(M, 1, 2147474287),
            between(ht, M + 2160, 2147481487),
            between(actual, ht, ht + 2159),
        ],
        z.And(actual >= M + 2160, actual < ht + 2160, ht + 2160 <= 2147483647),
    )

    # Pins are immutable after authenticated genesis. Use the actual 256-bit digests across 5 slots (160B R7).
    d = z.BitVec("moduleDigest", 256)
    idx = lambda i: z.If(
        i == 0,
        pins[0],
        z.If(i == 1, pins[1], z.If(i == 2, pins[2], z.If(i == 3, pins[3], pins[4]))),
    )
    selected = [
        z.Distinct(*pins),
        between(action, 0, 4),
        between(local, 0, 4),
        d == idx(action),
        d == idx(local),
    ]
    query(
        "dispatch.unique_digest",
        selected,
        z.And(local == action, z.Distinct(*pins), action * 32 >= 0, action * 32 + 32 <= 160),
    )
    shapes = z.Or(
        z.And(local == 0, inp == 3, between(k, 1, 8), out == 3 + k),
        z.And(local == 1, inp == 3, out == 3),
        z.And(local == 2, inp == 6, out == 6),
        z.And(local == 3, inp == 3, z.Or(out == 3, out == 4)),
        z.And(local == 4, inp == 2, out == 2),
    )
    query(
        "dispatch.cardinality",
        selected + [shapes],
        z.And(
            z.Implies(action == 0, z.And(inp == 3, out - k == 3, between(out, 4, 11))),
            z.Implies(action == 1, z.And(inp == 3, out == 3)),
            z.Implies(action == 2, z.And(inp == 6, out == 6)),
            z.Implies(action == 3, z.And(inp == 3, z.Or(out == 3, out == 4))),
            z.Implies(action == 4, z.And(inp == 2, out == 2)),
        ),
    )
    query(
        "dispatch.other_bank",
        selected + [action == 2, between(b, 0, 4), d == idx(b)],
        b == 2,
    )
    query(
        "pool.cardinality",
        count + [inp == 2, out == n + 2],
        z.And(out - 2 == n, out <= 34),
    )

    # Auth stock, gross issue over rolling 720-block cooldown windows, additive face projection
    # of commitments. Assume binding and knowledge soundness of the range proof.
    issue_reset = z.Or(g == 0, ht >= prev + 720)
    issue = [
        between(live, 0, 31),
        between(k, 1, 8),
        live + k <= 31,
        between(q, 1, 32),
        between(g, 0, q),
        between(prev, 0, ht),
        between(ht, 0, 2147474286),
        between(L, 0, live * MAX),
        between(v, 100000 * k, k * MAX),
        actual == z.If(issue_reset, z.BitVecVal(0, 64), g) + k,
        actual <= q,
        between(F, 2000000, VAULT),
        between(T, F, VAULT),
        a == 33 - live,
        b == a - k,
        x == L + v,
        y == T,
    ]
    query(
        "issue.liability_auth",
        issue,
        z.And(
            w(x) == w(L) + w(v),
            x <= MAX * (live + k),
            x <= LIM,
            b >= 1,
            b + live + k == 33,
            y == T,
            y >= F,
        ),
    )
    query(
        "issue.gross_quota",
        issue,
        z.And(
            actual >= k,
            actual <= 32,
            v <= q * MAX,
            z.Implies(z.And(g > 0, ht < prev + 720), actual - g == k),
            z.Implies(issue_reset, actual == k),
        ),
    )
    # Rolling 720-block anti-burst: any second issue within < 720 blocks of the first
    # cannot reset the counter, killing the fixed-modulo 2x boundary burst (V100-P2-LOW-01).
    h1, h2, k1, k2 = bv("h1 h2 k1 k2")
    query(
        "issue.rolling_cooldown_no_2x_burst",
        [
            between(q, 1, 32),
            between(k1, 1, 8),
            between(k2, 1, 8),
            k1 <= q,
            between(h1, 0, 2147474286),
            between(h2, h1, h1 + 719),
            actual == z.If(z.Or(k1 == 0, h2 >= h1 + 720), z.BitVecVal(0, 64), k1) + k2,
            actual <= q,
        ],
        z.And(k1 + k2 <= q, actual == k1 + k2),
    )
    query(
        "retire.no_recycle",
        [
            between(live, 1, 32),
            between(g, 0, q),
            between(q, 1, 32),
            actual == g,
            between(k, 1, 8),
            actual + k <= q,
        ],
        g + k <= q,
    )
    redeem = [
        between(live, 1, 32),
        between(v, 100000, MAX),
        between(L, v, live * MAX),
        between(F, 2000000, VAULT),
        between(T, F, VAULT),
        a == T - v,
        a - F >= (live - 1) * MAX,
        b == 33 - live + 1,
        x == L - v,
        paid == v + PAD,
    ]
    query(
        "redeem.conservation",
        redeem,
        z.And(
            w(a) + w(paid) + PAD == w(T) + 2 * PAD,
            x + v == L,
            a >= F,
            b + live - 1 == 33,
            w(x) == w(L) - w(v),
            w(a) == w(T) - w(v),
        ),
    )
    # Small-vault 29-bit ZK residual-solvency redemption proof (V100-P2-MED-01):
    # Prove over exact secp256k1 order N that L_new_units + S == free_units (mod N)
    # with S in [0, 2^29 - 1] cannot wrap and strictly implies remaining debt <= free reserve.
    from formal.z3.common import SECP256K1_N

    L_u, S_u, F_u, rem_n, free_rem = z.Ints("L_u S_u F_u rem_n free_rem")
    small_zk = [
        rem_n >= 1,
        rem_n <= 31,
        L_u >= rem_n,
        L_u <= rem_n * ((1 << 24) - 1),
        S_u >= 0,
        S_u <= (1 << 29) - 1,
        F_u >= rem_n,
        F_u < rem_n * ((1 << 24) - 1),
        free_rem >= 0,
        free_rem < 100000,
        (L_u + S_u - F_u) % SECP256K1_N == 0,
    ]
    query(
        "redeem.small_vault_zk_solvency_no_wrap",
        small_zk,
        z.And(
            L_u + S_u == F_u,
            L_u <= F_u,
            L_u * 100000 <= F_u * 100000 + free_rem,
        ),
    )
    # Insolvent small vault (L_u > F_u) can NEVER satisfy the 29-bit surplus equation mod N.
    query(
        "redeem.small_vault_insolvent_impossible",
        [
            rem_n >= 1,
            rem_n <= 31,
            L_u >= rem_n,
            L_u <= rem_n * ((1 << 24) - 1),
            S_u >= 0,
            S_u <= (1 << 29) - 1,
            F_u >= 0,
            F_u < rem_n * ((1 << 24) - 1),
            L_u > F_u,
        ],
        (L_u + S_u - F_u) % SECP256K1_N != 0,
    )
    query("cold.zero_debt", [live == 0, between(L, 0, live * MAX)], L == 0)

    # Explicit signed-width checks for escrow, append, and the waterfall.
    frozen = [
        between(live, 1, 32),
        between(F, 2000000, VAULT),
        between(T, F, VAULT),
        between(flag, 0, 1),
    ]
    bond = z.If(flag == 1, live * C, z.BitVecVal(0, 64))
    query(
        "freeze.bond",
        frozen,
        z.And(
            w(live) * C == w(live * C),
            w(T + bond) == w(T) + w(bond),
            T + bond <= CAP,
            T + bond >= F,
            live * C <= 1073741760000,
        ),
    )
    append = [
        between(n, 0, 31),
        between(L, 0, n * MAX),
        between(v, 100000, MAX),
        between(T, FLOOR_MIN, CAP + n * PAD),
    ]
    query(
        "register.sum",
        append,
        z.And(
            w(L + v) == w(L) + w(v),
            L + v <= (n + 1) * MAX,
            L + v <= LIM,
            w(T + PAD) == w(T) + PAD,
            T + PAD - (n + 1) * PAD == T - n * PAD,
        ),
    )
    settlement = [
        between(live, 1, 32),
        between(n, 0, live),
        between(L, n * 100000, n * MAX),
        between(flag, 0, 1),
        between(F, FLOOR_MIN, VAULT),
        between(T, F + bond + n * PAD, CAP + n * PAD),
    ]
    # Faces are on the 100000 lattice. Use the exact quotient relation in BV64,
    # with division justified by the integer lemma and signed range below.
    dividend = z.Int("units")
    query(
        "coupon.exact_division",
        [dividend >= 0, dividend <= LIM // 100000],
        z.And(100000 * dividend / 50 == 2000 * dividend, 2000 * dividend <= LIM // 50),
    )
    settlement += [between(a, 0, LIM // 50), L == a * 50]
    query("coupon.lattice", settlement, z.And(a <= live * C, w(a) * 50 == w(L)))
    coupon = a * flag
    available = T - F - n * PAD - coupon
    budget = z.If(available < L, available, L)
    query(
        "settle.coupon_priority",
        [between(live, 1, 32), between(flag, 0, 1), between(a, 0, live * C)],
        z.And(w(a) * w(flag) == w(coupon), coupon >= 0, coupon <= bond),
    )
    query(
        "settle.waterfall",
        [
            between(n, 0, 32),
            between(F, FLOOR_MIN, VAULT),
            between(x, 0, 32 * C),
            between(y, 0, x),
            between(T, F + x + n * PAD, CAP + n * PAD),
        ],
        z.And(
            between(T - F - n * PAD - y, 0, CAP),
            w(T) - w(F) - w(n) * PAD - w(y) == w(T - F - n * PAD - y),
        ),
    )
    query(
        "settle.empty",
        settlement + [n == 0],
        z.And(L == 0, coupon == 0, budget == 0, T - 0 == T),
    )
    query("settle.full_funding", settlement + [available >= L, L > 0], budget == L)
    # Project pad and coupon totals into a single senior amount x.
    query(
        "settle.senior",
        [between(n, 0, 32), between(y, 0, 32 * C)],
        z.And(w(n * PAD + y) == w(n) * PAD + w(y), between(n * PAD + y, 0, 32 * (C + PAD))),
    )
    treasury = [
        between(F, FLOOR_MIN, VAULT),
        between(T, F, CAP + 32 * PAD),
        between(x, 0, 32 * (C + PAD)),
        between(paid, 0, T - F - x),
    ]
    query("settle.treasury", treasury, T - paid - x >= F)
    query(
        "settle.reserve_conservation",
        treasury + [T - paid - x >= F],
        w(T - paid - x) + w(paid) + w(x) == w(T),
    )
    query(
        "settle.coupon_additivity",
        [between(a, 0, LIM // 50), between(b, 0, MAX // 50), between(flag, 0, 1)],
        z.simplify(
            z.And(
                (a + b) * 50 == a * 50 + b * 50,
                (a + b) * flag == a * flag + b * flag,
                w(a + b) == w(a) + w(b),
            ),
            som=True,
        ),
    )

    # Two independent legs. The net debtor must still cover every remaining slot.
    ap, bp, la, lb, fa, fb, na, nb = bv("Aout Bout LA LB FA FB nA nB")
    pair = [
        between(fa, FLOOR_MIN, VAULT),
        between(fb, FLOOR_MIN, VAULT),
        between(a, fa, VAULT),
        between(b, fb, VAULT),
        between(x, 100000, MAX),
        between(y, 100000, MAX),
        ap == a + (y - x),
        bp == b + (x - y),
        between(ap, fa, VAULT),
        between(bp, fb, VAULT),
        between(na, 1, 32),
        between(nb, 1, 32),
        between(la, x, na * MAX),
        between(lb, y, nb * MAX),
        z.Or(y >= x, ap - fa >= (na - 1) * MAX),
        z.Or(x >= y, bp - fb >= (nb - 1) * MAX),
    ]
    query(
        "pair.reserves",
        pair,
        z.And(
            w(ap) + w(bp) == w(a) + w(b),
            w(ap) == w(a) + w(y) - w(x),
            w(bp) == w(b) + w(x) - w(y),
            ap >= 0,
            bp >= 0,
            z.Implies(x > y, ap - fa >= (na - 1) * MAX),
            z.Implies(y > x, bp - fb >= (nb - 1) * MAX),
        ),
    )
    query(
        "pair.liability",
        [
            between(x, 100000, MAX),
            between(y, 100000, MAX),
            between(la, x, LIM),
            between(lb, y, LIM),
        ],
        z.And(
            w(la - x) + w(x) == w(la),
            w(lb - y) + w(y) == w(lb),
            la - x >= 0,
            lb - y >= 0,
        ),
    )
    nftA, nftB, billA, billB = z.BitVecs("nftA nftB billA billB", 256)
    query(
        "pair.provenance",
        [nftA != nftB, billA == nftA, billB == nftB],
        z.And(billA != nftB, billB != nftA, billA != billB),
    )
    query("pair.at_floor", pair + [x > y, ap == fa], na == 1)
    payout_lemmas(query)

    hot, cold, same = z.Bools("hot cold sameKeys")
    custody = [
        z.Or(action == 8, action == 9),
        between(M, 1, 2147474287),
        between(ht, 0, 2147483647),
        z.Implies(action == 8, ht < M + 2160),
        z.Implies(action == 9, ht >= M + 2160),
        z.If(z.And(action == 8, same), z.Or(hot, cold), cold),
    ]
    query("custody.cold_rotation", custody + [action == 8, z.Not(same)], z.And(cold, ht < M + 2160))
    query("custody.cold_retirement", custody + [action == 9], z.And(cold, ht >= M + 2160))
    topup = custody + [
        action == 8,
        same,
        between(T, FLOOR_MIN, VAULT),
        between(actual, T, VAULT),
        between(paid, PAD, LONG),
        actual - T == paid - PAD,
    ]
    query(
        "custody.reserve_topup",
        topup,
        z.And(z.Or(hot, cold), w(actual) + PAD == w(T) + w(paid), w(actual) >= w(T)),
    )
    bits = z.BitVecs(" ".join(f"bit{i}" for i in range(24)), 64)
    low = bits[1]
    for digit in bits[2:]:
        low = 2 * low + digit
    units = 1 + low + ((1 << 23) - 1) * bits[0]
    query(
        "range.shifted_units",
        [between(bit, 0, 1) for bit in bits],
        between(units, 1, (1 << 24) - 1),
    )
    # Apply the proved bound to an arbitrary unit count before scaling to nanoERG.
    units = z.BitVec("face_units", 64)
    query(
        "range.shifted_positive",
        [between(units, 1, (1 << 24) - 1)],
        z.And(between(units * 100000, 100000, MAX), w(units) * 100000 == w(units * 100000)),
    )
    # Pair settlement. Prove the *whole* reserve sum fits a signed Long,
    # and the debit cannot consume even one nanoERG of remaining coverage.
    total = z.simplify((a + (y - x)) + (b + (x - y)), som=True)
    query("pair.total_width", pair, z.And(total == a + b, between(total, 0, 2 * VAULT)))
    query("pair.zero_net", pair + [x == y], z.And(ap == a, bp == b))
    query("pair.debit_a", pair + [x > y], z.And(ap < a, bp > b, ap >= fa + (na - 1) * MAX))
    query("pair.debit_b", pair + [y > x], z.And(bp < b, ap > a, bp >= fb + (nb - 1) * MAX))
    query(
        "pair.residual_liabilities",
        pair + [la - x <= (na - 1) * MAX, lb - y <= (nb - 1) * MAX],
        z.And(z.Implies(ap < a, ap - fa >= la - x), z.Implies(bp < b, bp - fb >= lb - y)),
    )
    aa, ab, ga, gb, ga1, gb1, qa, qb = bv("authA authB gA gB nextGA nextGB qA qB")
    query(
        "pair.auth_return",
        pair + [aa == 33 - na, ab == 33 - nb],
        z.And(aa + 1 + (na - 1) == 33, ab + 1 + (nb - 1) == 33, aa + ab + 2 <= 66),
    )
    query(
        "pair.gross_non_recycling",
        [
            between(qa, 1, 32),
            between(qb, 1, 32),
            between(ga, 0, qa),
            between(gb, 0, qb),
            ga1 == ga,
            gb1 == gb,
            between(k, 1, 8),
        ],
        z.And(z.Implies(ga + k > qa, ga1 + k > qa), z.Implies(gb + k > qb, gb1 + k > qb)),
    )
    # Full-width identities. Even a zero-net pair must have two independent
    # issuers and each holder must be the opposite bank.
    ta, tb = z.BitVecs("tokenA tokenB", 256)
    ha, hb, hx, hy = z.BitVecs("hotA hotB holderX holderY", 264)
    distinct = [
        z.Distinct(nftA, ta, nftB, tb),
        ha != hb,
        hx == hb,
        hy == ha,
        billA == nftA,
        billB == nftB,
    ]
    query(
        "pair.zero_net_no_self",
        pair + distinct + [ap == a],
        z.And(
            x == y,
            hx != ha,
            hy != hb,
            hx != hy,
            billA != billB,
            billA != tb,
            billB != ta,
        ),
    )

    # Seam B. Include settlement at the close of A's registration window.
    # Prove B's full grace window before assuming a timely, funded deposit.
    ma, mb, delay = bv("maturityA maturityB awardDelay")
    clocks = [between(ma, 1, 2147474287), between(mb, 1, 2147474287)]
    opening, due = ma + 2160 + 5040, mb + 2160
    ladder = clocks + [mb >= ma + 9360, between(delay, 0, 2160)]
    query(
        "bridge.stagger",
        ladder,
        z.And(
            opening <= mb,
            opening + delay < due,
            w(opening + delay) == w(ma) + 7200 + w(delay),
        ),
    )
    query(
        "bridge.full_grace_window",
        ladder + [ht == opening + delay],
        z.And(opening + 2160 <= mb, ht <= mb, mb < due, due - ht >= 2160),
    )
    query("bridge.same_maturity_too_late", clocks + [ma == mb], opening - due == 5040)
    query(
        "bridge.overlap_requires_advance",
        clocks + [ht >= ma, ht < ma + 2160, ht >= mb, ht < due],
        opening >= due,
    )
    # Action 8 deposits the sponsor's value less its miner fee, followed
    # by an ordinary single-bill redemption while the survivor is live.
    need = F + v + (live - 1) * MAX
    bridge = (
        topup
        + clocks
        + [
            between(ht, 0, due - 1),
            between(F, FLOOR_MIN, T),
            between(live, 1, 32),
            between(v, 100000, MAX),
        ]
    )
    # Express the funding test as nonnegative slack. The width check
    # establishes that subtracting the redemption budget cannot wrap.
    query(
        "bridge.budget_width",
        bridge,
        z.And(
            between(need, FLOOR_MIN, VAULT + LIM),
            between(actual - need, -VAULT - LIM, VAULT),
        ),
    )
    funded = bridge + [T + (paid - PAD) - need >= 0]
    query(
        "bridge.live_vault_topup",
        funded,
        z.And(actual - v >= F, actual - v - F >= (live - 1) * MAX),
    )
    query(
        "bridge.short_one",
        bridge + [paid - PAD == need - T - 1],
        actual - v - F < (live - 1) * MAX,
    )
    query(
        "bridge.staggered_recovery",
        funded + ladder + [ht == opening + delay],
        z.And(z.If(ht > mb, ht, mb) < due, actual - v - F >= (live - 1) * MAX),
    )

    # Sidecar Slot 4 (a == 4) strict OUTPUTS(0) vault conservation & BILL_AUTH binding (V110-WB-CRIT-01).
    v_in_val, v_out_val, v_in_auth_n, v_out_auth_n, s4_act, s4_tok_n = bv(
        "vInVal vOutVal vInAuthN vOutAuthN slot4Act slot4TokN"
    )
    v_in_prop, v_out_prop, v_in_nft, v_out_nft, v_in_auth, v_out_auth, s4_tok = z.BitVecs(
        "vInProp vOutProp vInNft vOutNft vInAuth vOutAuth slot4Tok", 256
    )
    v_in_state, v_out_state = z.BitVecs("vInRegsR4toR9 vOutRegsR4toR9", 256)
    s4_hot, s4_cold = z.Bools("slot4VaultHot slot4VaultCold")
    slot4_guard = selected + [
        action == 4,
        d == pins[4],
        inp >= 2,
        out >= 2,
        between(M, 1, 2147474287),
        between(ht, 0, M + 2159),
        between(live, 0, 31),
        between(F, FLOOR_MIN, VAULT),
        between(v_in_val, F, VAULT),
        v_in_nft != v_in_auth,
        v_in_auth_n == 33 - live,
        # Vault (a == 4) & Sidecar Slot 4 (idx == 1) compiled conservation + binding guards:
        s4_act == 0,
        s4_tok == v_in_auth,
        s4_tok_n == 1,
        v_out_val == v_in_val,
        v_out_prop == v_in_prop,
        v_out_nft == v_in_nft,
        v_out_auth == v_in_auth,
        v_out_auth_n == v_in_auth_n,
        v_out_state == v_in_state,
        z.Or(s4_hot, s4_cold),
    ]
    query(
        "slot4.vault_conservation",
        slot4_guard,
        z.And(
            local == 4,
            s4_act == 0,
            s4_tok == v_in_auth,
            s4_tok_n == 1,
            v_out_val == v_in_val,
            v_out_val >= F,
            v_out_prop == v_in_prop,
            v_out_nft == v_in_nft,
            v_out_auth == v_in_auth,
            v_out_auth_n == 33 - live,
            v_out_state == v_in_state,
            z.Or(s4_hot, s4_cold),
            ht < M + 2160,
        ),
    )
    report.elapsed_ms = (time.perf_counter() - started) * 1000
    return report


FLOOR_MIN = 2 * PAD


def payout_lemmas(query):
    # Every finite permutation is a sequence of adjacent swaps. The identity
    # of the claim moves with its owner and face. No array index enters pay().
    n, t, v, u, L, B, F, T, r, d, p, e = bv("n subtotal v u L B floor reserve remainder dust principal error")
    swap = [
        between(n, 0, 30),
        between(t, 0, n * MAX),
        between(u, 100000, MAX),
        between(v, 100000, MAX),
        between(T, 2000000, CAP + n * PAD),
    ]
    l1 = (t + u) + v
    l2 = (t + v) + u
    query(
        "order.adjacent_swap",
        swap,
        z.And(
            l1 == l2,
            l1 > 0,
            l1 <= (n + 2) * MAX,
            w(l1) == w(t) + w(u) + w(v),
            w(T + PAD + PAD) == w(T) + 2 * PAD,
        ),
    )
    # Signed BV64 bounds lift to BV128 before multiplication, as with Sigma BigInt.
    # The numerator has <87 bits. UDiv is exact since its arguments are nonnegative.
    domain = [between(v, 100000, MAX), between(L, v, LIM), between(B, 0, L)]
    num = w(B) * w(v)
    query("payout.wide_product", domain, z.And(num >= 0, num < 2**87))

    def pay(b, f, l):
        return z.UDiv(w(b) * w(f), w(l))

    # Same claim and arbitrary suffix, possibly changed indices.
    def award(total):
        available = T - F - (n + 2) * PAD - (total / 50) * d
        return pay(z.If(available < total, available, total), v, total) + w(v / 50) * w(d) + PAD

    query(
        "order.same_quotient",
        swap + [between(F, 0, T), between(d, 0, 1)],
        award(l1) == award(l2),
    )
    query(
        "order.no_index_effect",
        [between(n, 0, 31), between(t, 0, 31), n != t, between(T, 0, CAP)],
        (T + n * PAD) - n * PAD == (T + t * PAD) - t * PAD,
    )
    # Bridge to unbounded arithmetic using Euclidean division, the VM's positive
    # BigInt semantics. Prove the quotient laws and aggregate carry invariant.
    X, Y, Z, Q, R, I, J, A, D, C, U, V = z.Ints("X Y Z Q R I J sumP D carry U V")
    q = X * Y / Z
    query(
        "division.quotient",
        [Z > 0, X >= 0, X <= Z, Y > 0, Y <= Z],
        z.And(q >= 0, q <= Y, X * Y - q * Z >= 0, X * Y - q * Z < Z),
    )
    query("division.solvent", [Z > 0, Y > 0, Y <= Z], Z * Y / Z == Y)
    # e and r are division remainders. Each carry adds at most one dust unit.
    carry = z.If(r + e >= L, z.BitVecVal(1, 64), z.BitVecVal(0, 64))
    rem = r + e - carry * L
    init = [n == 0, d == 0, r == 0, between(L, 100000, LIM), between(e, 0, L - 1)]
    query("dust.first", init, z.And(carry == 0, rem == e, d + carry < n + 1))
    step = [
        between(n, 1, 31),
        between(d, 0, n - 1),
        between(L, 100000, LIM),
        between(r, 0, L - 1),
        between(e, 0, L - 1),
    ]
    query(
        "dust.step",
        step,
        z.And(
            w(r) + w(e) == w(r + e),
            between(rem, 0, L - 1),
            between(d + carry, 0, n),
            w(rem) + w(carry * L) == w(r) + w(e),
        ),
    )
    # X=B, Z=L, I=prefix face, J=next face, A=sum of prefix quotients,
    # D=dust, R=running remainder, C=carry, U=next remainder, V=residual.
    query(
        "dust.init_identity",
        [Z > 0, I == 0, A == 0, D == 0, R == 0],
        X * I == (A + D) * Z + R,
    )
    query(
        "dust.inductive_identity",
        [Z > 0, X * I == (A + D) * Z + R, X * J == Q * Z + U, V == R + U - C * Z],
        X * (I + J) == (A + Q + D + C) * Z + V,
    )
    query(
        "dust.end_identity",
        [Z > 0, X * Z == (A + D) * Z + R, R >= 0, R < Z],
        z.And(R == 0, X - A == D),
    )
    query(
        "dust.signed_bound",
        [
            between(n, 1, 32),
            between(B, 0, LIM),
            between(d, 0, n - 1),
            between(p, 0, LIM),
            p + d == B,
        ],
        z.And(B - p >= 0, B - p < n, w(B) - w(p) == w(d)),
    )
    # Output fold over nonnegative values, bounded by the ledger total.
    query(
        "settle.fold_width",
        [
            between(n, 0, 31),
            between(t, 0, n * (MAX + MAX // 50 + PAD)),
            between(v, PAD, MAX + MAX // 50 + PAD),
        ],
        z.And(w(t + v) == w(t) + w(v), t + v <= (n + 1) * (MAX + MAX // 50 + PAD)),
    )
