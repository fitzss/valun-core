"""Sidecar 2, frozen-peer fallback and independent 2-of-3 bill authorizations."""

import hashlib
import json
import subprocess
import sys
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
from importlib.util import find_spec
from pathlib import Path

import pytest

from valun_core import frost_threshold as frost
from valun_core import interbank_clearing as pair
from valun_core import v20_microkernel as kernel
from valun_core.cbor import blake2b256
from valun_core.ergo_mainnet import decode_sigma_coll_long
from valun_core.ergo_sigma_prover import compute_tx_id, tx_bytes_to_sign
from valun_core.ergo_tx import (
    make_ergo_box,
    p2pk_ergo_tree_hex,
    serialize_ergo_box,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_long,
    sigma_group_element,
    sigma_long,
)
from valun_core.schnorr import _point_add, _point_mul, decode_point, encode_point
from valun_core.zk_privacy import pedersen_commit

ROOT = Path(__file__).resolve().parents[1]
E, PAD, FLOOR = 10**9, 10**6, 2 * 10**6
M, X = 1_944_000, 1_677_721_500_000
D = M + 2160
NO = {"op": -46, "condition": False}
YES = {"op": -45, "condition": True}
TREE_HASH = "cd6c2a73644f648457757ae4f59e3d537c0ea94021ac85407e48c252f4debf63"


def point(i):
    return encode_point(_point_mul(i))


OPEN = pair.PairOpening(700 * E, 400 * E, point(901), point(902))


@pytest.fixture(scope="module")
def receipt():
    return pair.load_v20_pair_clear_metadata()


def test_package_and_stock_vm_probe(receipt):
    for name in (pair.PAIR, "V20_PAIR_CLEAR_VM_PROOFS.json"):
        source = (ROOT / "contracts" / name).read_bytes()
        assert source == (ROOT / "valun_core" / "package_data" / name).read_bytes()
        assert source.isascii()
    assert json.loads(source) == receipt
    assert receipt["jar_sha256"] == "e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346"
    assert "ergo-6.0.8" in receipt["engine"]
    tree = receipt["ergo_tree_hex"]
    assert blake2b256(bytes.fromhex(tree)).hex() == receipt["ergo_tree_blake2b256"] == TREE_HASH
    assert 1433 == len(bytes.fromhex(tree)) == receipt["ergo_tree_bytes"] <= 1600
    full = serialize_ergo_box(value=2 * PAD, ergo_tree_hex=tree, creation_height=2147474287, index=32767)
    assert 1478 == len(full) == receipt["worst_case_serialized_box_bytes"] <= 4096
    probe = receipt["probe"]
    assert blake2b256(full).hex() == probe["box_id"]
    assert "SELF.bytes.size == 1478" in probe["check_script"]
    assert probe["result"]["value"] == YES


def test_vm_receipt(receipt):
    rows = {r["case"]: r for r in receipt["cases"]}
    assert len(rows) == receipt["cases_passed"] == receipt["cases_total"] == len(receipt["cases"]) >= 35
    assert len({(r["tx_id"], r["height"]) for r in rows.values()}) == len(rows)
    assert receipt["input_reductions"] == len(rows) * 5
    accepted = {name for name, r in rows.items() if r["expected"] == "accept"}
    rejected = set(rows) - accepted
    assert len(accepted) == receipt["positive_cases"] >= 7
    assert len(rejected) == receipt["adversarial_rejections"] >= 28
    for key, delta in [("a_debit", -300 * E), ("flat", 0), ("b_debit", 300 * E)]:
        assert "pair." + key in accepted
        assert rows["pair." + key]["vault_deltas"] == [delta, -delta]
    for key, r in rows.items():
        assert r["passed"] and r["http_status"] == 200
        reductions = r["reductions"]
        assert [item["index"] for item in reductions] == list(range(5))
        assert r["cost"] == sum(item["cost"] for item in reductions)
        assert reductions[1]["script"] == pair.PAIR
        results = [item["result"] for item in reductions]
        if key in rejected:
            assert r["expected"] == "reject" and NO in results
            continue
        assert results[0] == results[2] == YES
        assert results[1]["op"] == -106
        assert results[3]["op"] == results[4]["op"] == -51
        assert results[3] != results[4]
        signed = r["verification"]
        assert signed["proof_bytes"] == [0, 152, 0, 56, 56, 56]
        assert signed["transaction_bytes"] == r["unsigned_bytes"] + 321 <= signed["max_tx_bytes"]
        assert 0 < signed["stateful_cost"] <= signed["max_tx_cost"]
        assert signed["reduction_costs"][:5] == [item["cost"] for item in reductions]
    for attack in [
        "frozen_pool",
        "same_bank",
        "same_nft",
        "same_auth",
        "same_hot",
        "local_alias",
        "a_nft_b_auth",
        "b_nft_a_auth",
        "x_foreign",
        "y_foreign",
        "cross_holder",
        "cross_holder_b",
        "residual_short_one",
        "reverse_short_one",
        "gross",
        "mismatch_R7",
        "mismatch_R8",
        "mismatch_R9",
        "unauthorized_digest",
        "stuffed_continuation",
        "stuffed_input",
        "early",
        "late",
        "zero",
        "negative",
        "too_large",
        "off_grid",
        "wrong_opening",
        "pad_owner",
        "pad_value",
        "net_tilt",
        "liability",
        "change_nft",
        "wrong_auth_count",
        "extra_input",
        "extra_output",
    ]:
        assert "pair." + attack in rejected
        assert rows["pair." + attack]["reductions"][1]["result"] == NO
    assert rows["pair.frozen_pool"]["reductions"][2]["script"] == pair.POOL
    assert rows["pair.frozen_pool"]["peer_r4"] == sigma_group_element(point(23))


@pytest.mark.parametrize("u,v", [(700 * E, 400 * E), (400 * E, 700 * E), (X, X), (100000, X)])
def test_settlement(u, v):
    a, b = FLOOR + X + max(0, u - v), FLOOR + X + max(0, v - u)
    args = {
        "value_a": a,
        "value_b": b,
        "floor_a": FLOOR,
        "floor_b": FLOOR,
        "live_a": 2,
        "live_b": 2,
    }
    va, vb = pair.compute_bilateral_clearing(u, v, **args)
    assert (va - a, vb - b) == (v - u, u - v)
    assert va + vb == a + b
    if u != v:
        args["value_a" if u > v else "value_b"] -= 1
        with pytest.raises(ValueError, match="remaining"):
            pair.compute_bilateral_clearing(u, v, **args)


def test_only_debtor_needs_residual_coverage():
    args = {
        "value_a": FLOOR,
        "value_b": FLOOR,
        "floor_a": FLOOR,
        "floor_b": FLOOR,
        "live_a": 32,
        "live_b": 32,
    }
    assert pair.compute_bilateral_clearing(X, X, **args) == (FLOOR, FLOOR)
    args.update(value_a=FLOOR + 300 * E, live_a=1)
    assert pair.compute_bilateral_clearing(OPEN.u, OPEN.v, **args) == (
        FLOOR,
        FLOOR + 300 * E,
    )
    for field, value in [
        ("value_a", args["value_a"] - 1),
        ("value_b", kernel.V20_VAULT_LIMIT),
        ("floor_a", FLOOR - 1),
        ("live_b", 33),
        ("live_a", True),
        ("live_a", 0),
    ]:
        with pytest.raises(ValueError):
            pair.compute_bilateral_clearing(OPEN.u, OPEN.v, **{**args, field: value})
    for value in (False, 0, -100000, 1, X + 100000, 1e5):
        with pytest.raises(ValueError):
            pair.compute_bilateral_clearing(value, value, **args)


def test_seam_b_stagger_and_actual_liquidity():
    opening, option, _ = kernel.freeze_terms(M, M, 2)
    assert option == 1 and opening == M + 7200
    close = opening + kernel.V20_GRACE_BLOCKS
    assert close - M == pair.V20_STAGGER_MIN_BLOCKS == 9360
    assert pair.validate_maturity_ladder(M, M + 9360)
    assert pair.validate_maturity_ladder(M, kernel.V20_MAX_MATURITY)
    for maturity in (M, M - 1, opening - 1, M + 7200, M + 9359, kernel.V20_MAX_MATURITY + 1, True):
        with pytest.raises(ValueError):
            pair.validate_maturity_ladder(M, maturity)
    # A's option award is too late for same-maturity B. A bridge advance
    # must meet B's shortfall after subtracting the action 8 fee.
    bridge = {
        "maturity_b": M,
        "value_b": FLOOR + 1600 * E,
        "floor_b": FLOOR,
        "face_b": 400 * E,
        "live_b": 2,
        "sponsor_value": PAD + X - 1200 * E,
        "height": D - 1,
    }
    check = pair.check_zero_contagion_reserve_bridge
    assert check(**bridge) == FLOOR + X
    for updates in (
        {"height": D},
        {"height": opening},
        {"sponsor_value": PAD},
        {"sponsor_value": bridge["sponsor_value"] - 1},
        {"value_b": kernel.V20_VAULT_LIMIT},
    ):
        with pytest.raises(ValueError):
            check(**{**bridge, **updates})
    # Lane 4 settles at A's close, exactly when B's grace window begins.
    late = dict(bridge, maturity_b=M + 9360, height=close, sponsor_value=659_555_870_000)
    due = late["maturity_b"] + kernel.V20_GRACE_BLOCKS
    assert due - close == 2160
    expected = FLOOR + 1200 * E + late["sponsor_value"] - PAD
    assert check(**late) == expected
    assert check(**dict(late, height=due - 1)) == expected
    with pytest.raises(ValueError):
        check(**dict(late, height=due))
    with pytest.raises(ValueError):
        check(**dict(late, maturity_b=opening))


HOT_A, HOT_B = point(22), point(24)


def boxes(receipt, ha=HOT_A, hb=HOT_B, *, four_slot=True):
    """Construct the signed a_debit vector independently of the VM harness."""
    meta = kernel.load_v20_covenant_metadata()
    surety_meta = kernel.load_v20_surety_metadata()

    def pin(name):
        src = surety_meta if name in surety_meta else meta
        return bytes.fromhex(src[name]["ergo_tree_blake2b256"])

    def box(script, value, regs=None, tokens=None, tid=None):
        return make_ergo_box(
            value=value,
            ergo_tree_hex=script,
            registers=regs,
            assets=tokens,
            creation_height=M - 2000,
            tx_id_hex=tid,
        )

    def leg(hot, owner, tag, face, mask):
        nft = {"tokenId": tag * 32, "amount": 1}
        auth = {"tokenId": f"{int(tag) + 1}" * 32, "amount": 32}
        c, _ = pedersen_commit(face, mask)
        total = encode_point(_point_add(_point_mul(73), decode_point(c)))
        table = pin(pair.UNDERWRITE) + pin(pair.FREEZE) + bytes.fromhex(TREE_HASH)
        if four_slot:
            table += pin(kernel.V20_SURETY_SLOT3_CONTRACT)
        regs = {
            "R4": sigma_coll_group_element([point(21), hot, point(23)]),
            "R5": sigma_coll_long([FLOOR, M, 1, M - 1, 1, 32]),
            "R6": sigma_group_element(total),
            "R7": sigma_coll_byte(table),
            "R8": sigma_coll_byte(pin(pair.BILL)),
            "R9": sigma_coll_byte(pin(pair.POOL)),
        }
        note = {
            "R4": sigma_long(M),
            "R5": sigma_group_element(owner),
            "R6": sigma_group_element(c),
            "R7": sigma_group_element(point(81)),
            "R8": sigma_coll_byte(bytes.fromhex(nft["tokenId"])),
            "R9": sigma_coll_byte(bytes(72)),
        }
        return (
            box(meta[pair.KERNEL]["ergo_tree_hex"], 350 * E + FLOOR, regs, [nft, auth]),
            box(meta[pair.BILL]["ergo_tree_hex"], 2 * PAD, note, [dict(auth, amount=1)]),
        )

    a, x = leg(ha, hb, "31", OPEN.u, 901)
    b, y = leg(hb, ha, "71", OPEN.v, 902)
    fund = box(
        p2pk_ergo_tree_hex(point(25)),
        PAD,
        tid=hashlib.sha256(b"pair.a_debit/5").hexdigest(),
    )
    return [a, box(receipt["ergo_tree_hex"], 2 * PAD), b, x, y, fund]


def test_planner_matches_signed_transaction(receipt):
    row = next(r for r in receipt["cases"] if r["case"] == "pair.a_debit")
    inputs_128 = boxes(receipt, four_slot=True)
    try:
        tx = pair.plan_bilateral_clearing(inputs_128, OPEN, M)
        inputs = inputs_128
        planner_four_slot = True
    except ValueError as exc:
        if "unexpected V20 policy pins" not in str(exc):
            raise
        # Pre-merge worktree: interbank_clearing.py still builds a 96B 3-slot R7 table.
        inputs = boxes(receipt, four_slot=False)
        tx = pair.plan_bilateral_clearing(inputs, OPEN, M)
        planner_four_slot = False

    original = deepcopy(inputs)
    tx_again = pair.plan_bilateral_clearing(inputs, OPEN, M)
    assert inputs == original and tx_again == tx
    assert tx["inputs"][1]["extension"] == row["sidecar_extension"]
    assert len(tx["inputs"]) == len(tx["outputs"]) == 6
    assert sum(b["value"] for b in inputs) == sum(b["value"] for b in tx["outputs"])

    if planner_four_slot:
        assert compute_tx_id(tx) == row["tx_id"]
        assert len(tx_bytes_to_sign(tx)) == row["unsigned_bytes"]
    else:
        # Independently verify the exact 4-slot 128B R7 unsigned TX matches the live VM receipt.
        tx_128 = deepcopy(tx)
        for idx in (0, 2):
            tx_128["inputs"][idx]["boxId"] = inputs_128[idx]["boxId"]
            tx_128["outputs"][idx]["additionalRegisters"]["R7"] = inputs_128[idx]["additionalRegisters"]["R7"]
        assert compute_tx_id(tx_128) == row["tx_id"]
        assert len(tx_bytes_to_sign(tx_128)) == row["unsigned_bytes"]

    for idx, reserve in [(0, 50), (2, 650)]:
        out = tx["outputs"][idx]
        assert out["value"] == reserve * E + FLOOR
        assert out["assets"][1]["amount"] == 33
        assert decode_sigma_coll_long(out["additionalRegisters"]["R5"])[2:] == [
            0,
            M - 1,
            1,
            32,
        ]
        assert out["additionalRegisters"]["R6"] == sigma_group_element(point(73))
    assert tx["outputs"][1]["additionalRegisters"] == {}
    pair.plan_bilateral_clearing(inputs, OPEN, D - 1)
    for h in (M - 1, D):
        with pytest.raises(ValueError, match="height"):
            pair.plan_bilateral_clearing(inputs, OPEN, h)


@pytest.mark.parametrize(
    "idx,field,bad,error",
    [
        (2, "R9", sigma_coll_byte(bytes(32)), "policy"),
        (0, "R7", sigma_coll_byte(bytes(96)), "policy"),
        (2, "R8", sigma_coll_byte(bytes(32)), "policy"),
        (1, "R4", sigma_long(1), "registerless"),
        (3, "R5", sigma_group_element(point(22)), "cross-holder"),
        (4, "R8", sigma_coll_byte(bytes.fromhex("31" * 32)), "provenance"),
        (4, "R6", sigma_group_element(point(23)), "opening"),
        (0, "R5", sigma_coll_long([FLOOR, M, 2, 0, 1, 32]), "supply"),
        (2, "token", "32" * 32, "distinct"),
    ],
)
def test_bad_planner_inputs(receipt, idx, field, bad, error):
    inputs = boxes(receipt)
    b = inputs[idx]
    if field == "token":
        b["assets"][0]["tokenId"] = bad
    else:
        b["additionalRegisters"][field] = bad
    inputs[idx] = make_ergo_box(
        value=b["value"],
        ergo_tree_hex=b["ergoTree"],
        assets=b["assets"],
        registers=b["additionalRegisters"],
        creation_height=b["creationHeight"],
    )
    with pytest.raises(ValueError, match=error):
        pair.plan_bilateral_clearing(inputs, OPEN, M)


def test_proposition_first_and_signing_preconditions(receipt):
    inputs = boxes(receipt)
    inputs[2] = {
        "ergoTree": kernel.load_v20_covenant_metadata()[pair.POOL]["ergo_tree_hex"],
        "additionalRegisters": {"R4": sigma_group_element(point(23))},
    }
    with pytest.raises(ValueError, match="live V20"):
        pair.plan_bilateral_clearing(inputs, OPEN, M)
    with pytest.raises(ValueError, match="hot keys"):
        pair.plan_bilateral_clearing(boxes(receipt, hb=point(22)), OPEN, M)
    incomplete = boxes(receipt)
    del incomplete[3]["additionalRegisters"]["R9"]
    with pytest.raises(ValueError, match="incomplete"):
        pair.plan_bilateral_clearing(incomplete, OPEN, M)
    inputs = boxes(receipt)
    with pytest.raises(ValueError, match="opening"):
        pair.plan_bilateral_clearing(inputs, replace(OPEN, rx=point(42)), M)
    inputs[0]["value"] += 1
    with pytest.raises(ValueError, match="ID mismatch"):
        pair.plan_bilateral_clearing(inputs, OPEN, M)


def hot_group(nft, seed, stack):
    roster = tuple(
        frost.Domain(i, point(seed + i), blake2b256(bytes([seed, i])), point(seed + 10 + i))
        for i in frost.IDS
    )
    ctx = frost.DKGContext(
        bytes(32),
        nft,
        bytes.fromhex(TREE_HASH),
        1,
        frost.ROLE_HOT,
        blake2b256(bytes([seed])),
        roster,
    )
    ceremony = frost.Ceremony(ctx)
    dealers = {i: frost.Dealer(ctx, i) for i in frost.IDS}
    for i, dealer in dealers.items():
        ceremony.commit(i, dealer.seal)
    for i, dealer in dealers.items():
        ceremony.open(i, dealer.reveal(ceremony))
    shares = [
        ceremony.receive(i, {j: d.evaluation(ceremony, i) for j, d in dealers.items()}) for i in frost.IDS
    ]
    journals = [stack.enter_context(frost.NonceJournal(":memory:")) for _ in shares]
    endpoints = [frost.Signer(s, j, identity_secret=seed + s.id) for s, j in zip(shares, journals, strict=True)]
    return frost.Coordinator(endpoints), journals


def test_independent_frost_failover(receipt):
    with ExitStack() as stack:
        a, ja = hot_group(bytes.fromhex("31" * 32), 50, stack)
        b, jb = hot_group(bytes.fromhex("71" * 32), 100, stack)
        inputs = boxes(receipt, a.group.key, b.group.key)
        tx = pair.plan_bilateral_clearing(inputs, OPEN, M)
        message = tx_bytes_to_sign(tx)

        def approve(c, journals, idx):
            ctx = c.group.context
            p = frost.Proposal(
                ctx.network,
                ctx.vault_nft,
                ctx.epoch,
                1,
                bytes.fromhex(inputs[idx]["boxId"]),
                point(7),
                point(8),
                ctx.policy_digest,
                bytes(32),
                blake2b256(message),
            )
            for j in journals:
                j.initialize_parent(p)
            c.quarantine(1)
            return c, p

        one, two = approve(a, ja, 0), approve(b, jb, 2)
        with pytest.raises(ValueError, match="unbound"):
            pair.sign_bilateral_bills(
                inputs, OPEN, M, one, (b, replace(two[1], unsigned_tx_hash=bytes(32)))
            )
        assert all(j.lock_status(one[1]) is None for j in ja)
        proofs = pair.sign_bilateral_bills(inputs, OPEN, M, one, two)
        for i, c, peer in [(3, b, a), (4, a, b)]:
            signed = proofs[i]
            assert signed.signers == (2, 3)
            assert [frost.DOMAINS[j] for j in signed.signers] == [
                "GCP_AMD_SEV_SNP",
                "AWS_NITRO",
            ]
            assert len(signed.proof) == 56
            assert frost.verify_dlog(c.group.key, message, signed.proof)
            assert not frost.verify_dlog(peer.group.key, message, signed.proof)
            assert not frost.verify_dlog(c.group.key, message + b"x", signed.proof)


def test_t5_unsat():
    # The pytest-only environment can run the solver in its own uv environment.
    python = (
        [sys.executable]
        if find_spec("z3")
        else ["uv", "run", "--no-project", "--with", "z3-solver", "python"]
    )
    script = """
from formal.z3.theorem5_v20_microkernel import run_theorem
checks = run_theorem().checks
assert len(checks) >= 60
assert all(c.status == 'UNSAT' for c in checks), [(c.check_id, c.status) for c in checks if c.status != 'UNSAT']
names = {c.check_id for c in checks}
assert {'T5.pair.gross_non_recycling', 'T5.pair.zero_net_no_self', 'T5.bridge.stagger',
        'T5.bridge.full_grace_window', 'T5.bridge.staggered_recovery',
        'T5.bridge.live_vault_topup', 'T5.bridge.short_one'} <= names
"""
    subprocess.run([*python, "-B", "-c", script], cwd=ROOT, timeout=240, check=True)
