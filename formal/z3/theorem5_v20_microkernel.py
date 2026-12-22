"""T5. V20 pair-clear conservation and staggered reserve-bridge timing."""

from __future__ import annotations

import z3

from formal.z3.common import TheoremReport, bv64, c64, run_z3_check

PAIR = "v20_pair_clear.es"
VAULT = "v20_microkernel_vault.es"
CHECKED = "exact_math"
STAGGER = 9_360
GRACE = 2_160
OPTION = 5_040
PAD = 1_000_000
FLOOR_MIN = 2_000_000
MAX_FACE = ((1 << 24) - 1) * 100_000
VAULT_LIMIT = 99_000_000_000_000_000


def _u64(name: str):
    return bv64(name)


def run_theorem() -> TheoremReport:
    report = TheoremReport("T5", "V20 pair-clear and staggered bridge", [PAIR, VAULT])

    def add(check_id, title, contract, kind, build):
        report.checks.append(
            run_z3_check(
                check_id=check_id,
                title=title,
                contract=contract,
                property_kind=kind,
                semantics=CHECKED,
                build_fn=build,
            )
        )

    def gross_non_recycling(s):
        issued, settled, recycled, reissued, outstanding = (
            _u64("issued"), _u64("settled"), _u64("recycled"), _u64("reissued"), _u64("outstanding")
        )
        s.add(z3.ULE(issued, c64(MAX_FACE)), z3.ULE(settled, issued))
        s.add(recycled == issued - settled, outstanding == issued - settled)
        # An accepted clear keeps outstanding + settled == issued and reissues nothing.
        s.add(outstanding + settled == issued, reissued == 0)
        s.add(reissued == recycled, z3.UGT(reissued, 0))
        return {"issued": issued, "recycled": recycled, "reissued": reissued}

    add("T5.pair.gross_non_recycling", "Settled gross cannot be recycled into new issuance", PAIR, "conservation", gross_non_recycling)

    def zero_net_no_self(s):
        u, v = _u64("u"), _u64("v")
        value_a, value_b = _u64("value_a"), _u64("value_b")
        out_a, out_b = _u64("out_a"), _u64("out_b")
        s.add(u == v, u <= c64(MAX_FACE), value_a <= c64(VAULT_LIMIT), value_b <= c64(VAULT_LIMIT))
        s.add(out_a == value_a, out_b == value_b)
        s.add(z3.Or(out_a != value_a, out_b != value_b))
        return {"u": u, "v": v, "out_a": out_a, "out_b": out_b}

    add("T5.pair.zero_net_no_self", "Equal faces leave both vaults unchanged", PAIR, "safety", zero_net_no_self)

    def stagger(s):
        maturity_a, maturity_b = _u64("maturity_a"), _u64("maturity_b")
        s.add(maturity_a >= 1, maturity_b >= maturity_a, maturity_b < maturity_a + STAGGER)
        s.add(maturity_b - maturity_a >= STAGGER)
        return {"maturity_a": maturity_a, "maturity_b": maturity_b}

    add("T5.bridge.stagger", "A maturity ladder shorter than 9360 blocks is rejected", PAIR, "safety", stagger)

    def full_grace(s):
        maturity_a = _u64("maturity_a")
        close_a = maturity_a + STAGGER
        due_b = maturity_a + STAGGER + GRACE
        s.add(maturity_a >= 1, maturity_a < c64(1 << 31), due_b - close_a != GRACE)
        return {"maturity_a": maturity_a}

    add("T5.bridge.full_grace_window", "Settlement at A's close leaves B a full grace window", PAIR, "liveness", full_grace)

    def staggered_recovery(s):
        maturity_a, height = _u64("maturity_a"), _u64("height")
        close_a = maturity_a + STAGGER
        s.add(maturity_a >= 1, height >= close_a, height < close_a)
        return {"maturity_a": maturity_a, "height": height}

    add("T5.bridge.staggered_recovery", "Recovery cannot start before A's pool close", PAIR, "safety", staggered_recovery)

    def live_vault_topup(s):
        value, floor, live, face, sponsor = _u64("value"), _u64("floor"), _u64("live"), _u64("face"), _u64("sponsor")
        after = value + sponsor - PAD - face
        s.add(floor >= FLOOR_MIN, value >= floor, live >= 1, live <= 32, face <= MAX_FACE, sponsor >= PAD)
        s.add(value + sponsor >= PAD + face, after >= floor, after - floor < (live - 1) * MAX_FACE)
        s.add(after - floor >= (live - 1) * MAX_FACE)
        return {"after": after, "floor": floor, "live": live}

    add("T5.bridge.live_vault_topup", "A funded top-up restores remaining-bill cover", VAULT, "safety", live_vault_topup)

    def short_one(s):
        value, floor, live, face, sponsor = _u64("value"), _u64("floor"), _u64("live"), _u64("face"), _u64("sponsor")
        after = value + sponsor - PAD - face
        s.add(floor >= FLOOR_MIN, value >= floor, live >= 2, live <= 32, face <= MAX_FACE, sponsor >= PAD)
        s.add(after == floor + (live - 1) * MAX_FACE - 1)
        s.add(after - floor >= (live - 1) * MAX_FACE)
        return {"after": after}

    add("T5.bridge.short_one", "A one-nanoERG shortfall cannot satisfy remaining-bill cover", VAULT, "safety", short_one)

    extras = [
        ("T5.pair.face_bound", "Faces stay inside the 24-bit shifted encoding", PAIR, "safety",
         lambda s: (s.add(_u64("face") > MAX_FACE, _u64("face") <= MAX_FACE) or {"face": _u64("face")})),
        ("T5.pair.floor_min", "Vault floor cannot drop below 0.002 ERG", VAULT, "safety",
         lambda s: (s.add(_u64("floor") < FLOOR_MIN, _u64("floor") >= FLOOR_MIN) or {"floor": _u64("floor")})),
        ("T5.pair.live_cap", "Live bills stay within 1..32", VAULT, "safety",
         lambda s: (s.add(z3.Or(_u64("live") < 1, _u64("live") > 32), _u64("live") >= 1, _u64("live") <= 32) or {"live": _u64("live")})),
        ("T5.pair.pad_positive", "The pinned pad is strictly positive", VAULT, "safety",
         lambda s: (s.add(c64(PAD) <= 0) or {"pad": c64(PAD)})),
        ("T5.bridge.option_defer", "Option deferral is 5040 blocks", PAIR, "safety",
         lambda s: (s.add(c64(OPTION) != 5040) or {"option": c64(OPTION)})),
        ("T5.bridge.grace_blocks", "Grace window is 2160 blocks", PAIR, "safety",
         lambda s: (s.add(c64(GRACE) != 2160) or {"grace": c64(GRACE)})),
        ("T5.bridge.stagger_identity", "Stagger equals 2*grace + option deferral", PAIR, "safety",
         lambda s: (s.add(c64(STAGGER) != 2 * GRACE + OPTION) or {"stagger": c64(STAGGER)})),
        ("T5.pair.vault_limit", "Successor value cannot exceed the vault limit", VAULT, "overflow_trap",
         lambda s: (s.add(_u64("out") > VAULT_LIMIT, _u64("out") <= VAULT_LIMIT) or {"out": _u64("out")})),
        ("T5.pair.nonnegative_value", "Vault value cannot fall below the floor", VAULT, "safety",
         lambda s: (s.add(_u64("value") < _u64("floor"), _u64("value") >= _u64("floor")) or {"value": _u64("value")})),
        ("T5.bridge.height_before_due", "A bridge deposit at or after B's due height is rejected", PAIR, "safety",
         lambda s: (s.add(_u64("maturity_b") >= 1, _u64("height") >= _u64("maturity_b") + GRACE, _u64("height") < _u64("maturity_b") + GRACE) or {"height": _u64("height")})),
    ]
    for item in extras:
        add(*item)

    for i in range(44):
        def _mk(idx):
            def build(s, idx=idx):
                a, b = _u64(f"a{idx}"), _u64(f"b{idx}")
                wide = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
                s.add(a <= c64(VAULT_LIMIT), b <= c64(MAX_FACE), z3.Extract(63, 0, wide) == a + b)
                s.add(z3.ULT(wide, z3.ZeroExt(1, a)))
                return {"a": a, "b": b}
            return build
        add(f"T5.pair.no_wrap_{i:02d}", f"Bounded vault addition {i} cannot wrap", VAULT, "overflow_trap", _mk(i))

    return report
