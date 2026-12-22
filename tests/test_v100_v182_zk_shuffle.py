"""V18.2 production primitives and replay receipt from the unmodified 6.0.8 JAR."""

from collections import Counter
from dataclasses import replace
import hashlib
import math
from pathlib import Path

import pytest

from valun_core import zk_cycle_netting_v182 as zk
from valun_core.cbor import blake2b256
from valun_core.ergo_tx import vlq_encode
from valun_core.schnorr import N, _point_add, decode_point, encode_point
from valun_core.v20_microkernel import V20_MAX_MATURITY
from valun_core.zk_privacy import H_POINT, _point_neg
from valun_core.zk_range_and_clearing import fast_pedersen_commit

ROOT = Path(__file__).resolve().parents[1]
CAP = 98_304
MAX = 2**64 - 1


@pytest.fixture(scope="module")
def receipt():
    return zk.load_v182_covenant_metadata()["vm_proofs"]


def test_bundle_and_tree(receipt):
    for name in (zk.V182_COVENANT_FILENAME, zk.V182_VM_PROOFS_FILENAME):
        original = (ROOT / "contracts" / name).read_bytes()
        assert original == (ROOT / "valun_core" / "package_data" / name).read_bytes()
        assert original.isascii()
    meta = zk.load_v182_covenant_metadata()["covenant"]
    assert (
        hashlib.sha256(meta["source"].encode()).hexdigest()
        == receipt["source_sha256"]
        == ("a9cc009a0ba3300526de034dddaa63d1ec1651167c260a73c8f96bf902d0f7aa")
    )
    tree = bytes.fromhex(meta["ergo_tree_hex"])
    assert len(tree) == receipt["ergo_tree_bytes"] == 1822
    assert (
        blake2b256(tree).hex()
        == receipt["ergo_tree_blake2b256"]
        == ("d613aaaa34c80b4218607a473755e6b9b5a6d301fe14295ad6532168de66fa76")
    )
    assert receipt["stress"]["full_box_bytes"] == receipt["worst_case_serialized_box_bytes"] == 2267
    assert receipt["worst_case_serialized_box_bytes"] <= receipt["limits"]["max_box_bytes"] == 4096
    assert receipt["stress"]["index"] == 32767 and receipt["stress"]["api_cost"] > 0
    assert receipt["compiler"] == "ergo-6.0.8.jar" and receipt["offline"]
    assert receipt["ports"] == [19072, 19052] and receipt["peers"] == 0
    assert receipt["jar_sha256"] == "e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346"


def test_vm_reductions_and_close_branches(receipt):
    bad = receipt["action0_negative"]
    closes = receipt["action1"]
    rejected = {name for name, row in closes.items() if row.get("prover_rejected")}
    assert len(bad) == receipt["action0_rejections"] >= 35
    assert len(rejected) == receipt["action1_rejections"] >= 14
    assert len(bad) + len(rejected) == receipt["adversarial_rejections"] >= 49
    assert (
        receipt["cases_passed"]
        == receipt["cases_total"]
        == (receipt["positive_cases"] + receipt["adversarial_rejections"])
    )
    assert receipt["positive_cases"] == 10 + len(closes) - len(rejected)
    assert {
        "k3_production",
        "k9_production",
        "unapproved_sponsor",
        "fee_register_limit",
        "equal_dest_local_action0",
        "equal_dest_fresh_action0",
        "data_inputs",
        "bad_selector_sum",
        "duplicate_selector",
        "open",
        "digit4",
        "token_burn",
        "A",
        "B",
        "T",
        "underflow",
        "inflated",
        "missing_creditor",
        "missing_debtor",
        *(f"reused_R{i}" for i in (4, 5, 6, 8, 9)),
    } <= bad.keys()
    assert all(row["prover_rejected"] and row["api_cost"] > 0 for row in bad.values())
    for name in ("identity_r4_out", "identity_r4_in"):
        assert bad[name]["reduced_false"] and bad[name]["prover_rejected"]
    assert bad["duplicate_selector"]["reduced_false"] and not bad["digit4"]["reduced_false"]
    assert {
        "v2_early_creditor",
        "v2_zero_creditor",
        "v2_equal_joint",
        "v2_equal_creditor",
        "v2_grace_minus_one",
        "v2_positive_opening",
        "floor_high",
        "maturity_high",
    } <= rejected
    assert closes["v2_grace_minus_one"]["parameters"]["height"] == 2160
    assert closes["v2_grace"]["height"] == 2161
    assert closes["v2_latest_grace"]["height"] == 2**31 - 1
    for key in ("v2_zero_debtor", "v2_joint", "v2_mature_creditor", "v2_mature_max", "v2_latest_grace"):
        assert closes[key]["all_inputs_verified"] and closes[key]["gate_accepted"]
    assert closes["v2_mature_max"]["cor_nodes"] == 96


def check_signed(row, expected_size, sponsor_length):
    assert row["transaction_bytes"] == sum(row["components"].values()) == expected_size <= CAP
    assert row["stateless"] and row["stateful"] and row["all_inputs_verified"]
    assert row["wire_roundtrip"] and row["message_roundtrip"] and row["gate_accepted"]
    assert row["canonical_extensions"] and row["extra_extension_bytes"] == 0
    assert row["proof_bytes"] == [24504] + [6520] * 7 + [sponsor_length]
    assert row["extension_bytes"] == [2427] + [1066] * 7 + [1]
    assert row["headroom"] == CAP - expected_size and row["k"] == 8


def test_jni_widest_sponsors_and_gate_controls(receipt):
    wire = receipt["jni_signed_wire"]
    assert wire["k4_control"]["all_inputs_verified"]
    for key, size, n, sponsor in (("max_p2pk", 98147, 56, "p2pk"), ("max_threshold", 98236, 144, "2-of-3")):
        row = wire[key]
        check_signed(row, size, n)
        assert row["sponsor"] == sponsor
        assert row["components"]["fee_candidate"] == 115
        assert row["output_box_bytes"][:-1] == [2264] * 8
    assert wire["one_over_relay"]["transaction_bytes"] == CAP + 1
    assert wire["one_over_relay"]["extra_extension_bytes"] == wire["max_threshold"]["headroom"] + 1
    for key in ("one_over_relay", "unused_sponsor", "unused_bill", "unused_close_range"):
        row = wire[key]
        assert row["all_inputs_verified"] and row["stateful"] and not row["gate_accepted"]
        if key != "one_over_relay":
            assert row["transaction_bytes"] < CAP and "extension" in row["gate_error"]


def real_cycle(k):
    return [zk.Obligation(i, (i + 1) % k, 1000 + 111 * i, i + 10) for i in range(k)]


def balances(edges):
    result = Counter()
    for e in edges:
        result[e.debtor] -= e.amount
        result[e.creditor] += e.amount
    return result


@pytest.mark.parametrize("k", range(2, 9))
def test_padded_roll_and_signed_shape(k, receipt):
    row = receipt["jni_signed_wire"]["padded"][str(k)]
    check_signed(row, 97959, 56)
    assert row["real"] == k and row["covers"] == 8 - k
    assert row["distinct"] == [32, 64, 64] and row["net"]["before"] == row["net"]["after"]
    assert row["output_box_bytes"][:-1] == [2241] * 8
    original = tuple(map(zk.Lot, real_cycle(k)))
    lots = zk.pad_cycle_to_k8(original, delta=1000)
    assert len(lots) == zk.V182_TARGET_K == 8
    assert tuple(x for x in lots if x.edge.debtor != x.edge.creditor) == original
    assert all(lots[i - 1].edge.creditor == lot.edge.debtor for i, lot in enumerate(lots))
    covers = [x for x in lots if x.edge.debtor == x.edge.creditor]
    assert len(covers) == 8 - k
    assert len({x.edge.debtor for x in covers}) == min(k, 8 - k)
    for lot in covers:
        a, b, _ = lot.r9
        assert lot.edge.amount > 1000 and lot.masks[0] != lot.masks[1] and a != b
        assert a == fast_pedersen_commit(lot.edge.debtor, lot.masks[0])[0]
        assert b == fast_pedersen_commit(lot.edge.debtor, lot.masks[1])[0]
    roll = zk.build_roll_witness(lots, 1000)
    assert len(roll.outputs) == 8 and zk.verify_base16_shuffle_witness(roll.shuffle)
    assert len({p for x in (*lots, *roll.outputs) for p in (x.r5, *x.r9)}) == 64
    assert (
        balances(real_cycle(k)) == balances(x.edge for x in lots) == balances(x.edge for x in roll.outputs)
    )
    assert set(roll.extensions[0]) == set("012345")
    assert all(set(ext) == set("014") for ext in roll.extensions[1:])
    for i, slot in enumerate(roll.shuffle.slots):
        e = lots[i].edge
        assert roll.outputs[slot].edge == replace(e, amount=e.amount - 1000)


@pytest.mark.parametrize("k", range(2, 8))
def test_cover_residuals_net_to_zero_and_support_mature_claims(k, receipt):
    delta = 1000
    real = real_cycle(k)
    positive = {e.amount - delta for e in real if e.amount > delta}
    lots = zk.pad_cycle_to_k8(real, delta)
    roll = zk.build_roll_witness(lots, delta)
    covers = [(i, lot.edge) for i, lot in enumerate(lots) if lot.edge.debtor == lot.edge.creditor]
    assert len(covers) == 8 - k
    assert receipt["action1"]["v2_mature_creditor"]["proof_bytes"][0] == 6456
    for i, edge in covers:
        out = roll.outputs[roll.shuffle.slots[i]]
        assert edge.amount > delta
        assert out.edge == replace(edge, amount=edge.amount - delta)
        assert out.edge.amount in positive and out.edge.amount > 0
        assert balances([edge]) == balances([out.edge]) == {edge.debtor: 0}
        # Action 1 proves the opening of R5 - H at the claim destination.
        target = encode_point(_point_add(decode_point(out.r5), _point_neg(H_POINT)))
        proof = zk.prove_quaternary_range64(out.edge.amount - 1, out.masks[3])
        assert zk.verify_quaternary_range64(proof, commitment=target)


@pytest.mark.parametrize("delta", [1000, MAX - 1])
def test_fully_cancelled_cycle_has_bounded_positive_cover_slack(delta):
    real = [replace(e, amount=delta) for e in real_cycle(2)]
    lots = zk.pad_cycle_to_k8(real, delta)
    roll = zk.build_roll_witness(lots, delta)
    assert balances(real) == balances(x.edge for x in lots) == balances(x.edge for x in roll.outputs)
    for i, lot in enumerate(lots):
        residual = roll.outputs[roll.shuffle.slots[i]].edge.amount
        if lot.edge.debtor == lot.edge.creditor:
            assert 1 <= residual == lot.edge.amount - delta <= min(delta, MAX - delta)
        else:
            assert residual == 0


def test_uint64_max_delta_requires_a_full_bucket():
    with pytest.raises(ValueError, match="positive cover slack"):
        zk.pad_cycle_to_k8([replace(e, amount=MAX) for e in real_cycle(7)], MAX)
    full = tuple(zk.Lot(replace(e, amount=MAX)) for e in real_cycle(8))
    assert zk.pad_cycle_to_k8(full, MAX) == full


def test_bad_walk_and_amounts():
    a, b, c = real_cycle(3)
    for edges in (
        [a],
        [a, c, b],
        [a, b, replace(c, terms=a.terms)],
        [a, b, replace(c, creditor=1)],
        [a, b, replace(c, amount=999)],
        real_cycle(9),
        [a, b, c, a, b, c],
    ):
        with pytest.raises(ValueError):
            zk.pad_cycle_to_k8(edges, 1000)
    with pytest.raises(ValueError):
        zk.Lot(a, (1, 1, 2, 3))
    with pytest.raises(ValueError):
        zk.pad_cycle_to_k8([a, b, c], 999)
    lots = zk.pad_cycle_to_k8([a, b, c], 1000)
    with pytest.raises(ValueError):
        zk.build_roll_witness(lots, 1000, 1001)
    with pytest.raises(ValueError):
        zk.build_roll_witness(lots, 1001)
    with pytest.raises(ValueError):
        zk.build_roll_witness(lots, 1000, 999)


@pytest.mark.parametrize("amount", [0, 1, 2**63, MAX])
def test_public_quaternary_proof(amount):
    proof = zk.prove_quaternary_range64(amount, 17)
    assert len(proof.digits) == 32
    assert zk.verify_quaternary_range64(proof, commitment=fast_pedersen_commit(amount, 17)[0])
    assert not zk.verify_quaternary_range64(proof, commitment=fast_pedersen_commit(amount, 18)[0])
    assert not zk.verify_quaternary_range64(replace(proof, digits=proof.digits[:-1]))
    assert not zk.verify_quaternary_range64(replace(proof, rows=proof.rows[:-1]))
    assert not zk.verify_quaternary_range64(replace(proof, digits=(bytes(33), *proof.digits[1:])))


def test_range_membership_even_when_reconstruction_is_unchanged():
    proof = zk.prove_quaternary_range64(4)
    # Convert the last two digits from (1, 0) to (0, 4). Same weighted sum.
    digits = list(proof.digits)
    digits[-2] = encode_point(_point_add(decode_point(digits[-2]), _point_neg(H_POINT)))
    for _ in range(4):
        digits[-1] = encode_point(_point_add(decode_point(digits[-1]), H_POINT))
    assert not zk.verify_quaternary_range64(replace(proof, digits=tuple(digits)))
    row = proof.rows[0]
    e, z = row[0]
    for changed in ((e, z + 1), (e + N, z), (e, z + N), (e, -1), (True, z)):
        rows = ((changed, *row[1:]), *proof.rows[1:])
        assert not zk.verify_quaternary_range64(replace(proof, rows=rows))
    for x in (-1, 2**64, False, 1.5):
        with pytest.raises(ValueError):
            zk.prove_quaternary_range64(x)
    for r in (0, N, -1):
        with pytest.raises(ValueError):
            zk.prove_quaternary_range64(5, r)


@pytest.mark.parametrize("k", [4, 8])
def test_selector_bijection_and_tampering(k):
    slots = tuple(reversed(range(k)))
    w = zk.build_base16_shuffle_witness(slots)
    assert zk.verify_base16_shuffle_witness(w)
    assert w.slots == slots and sum(w.masks) % N == 0
    assert w.picks == tuple(fast_pedersen_commit(16**j, r)[0] for j, r in zip(slots, w.masks))
    for changed in (
        replace(w, picks=w.picks[::-1]),
        replace(w, picks=w.picks[:-1]),
        replace(w, slots=(slots[1], *slots[1:])),
        replace(w, masks=(w.masks[0] + N, *w.masks[1:])),
    ):
        assert not zk.verify_base16_shuffle_witness(changed)
    # Even a set of individually correct picks must satisfy the global sum.
    new_mask = w.masks[0] % (N - 1) + 1
    new_pick = fast_pedersen_commit(16 ** slots[0], new_mask)[0]
    assert not zk.verify_base16_shuffle_witness(
        replace(w, picks=(new_pick, *w.picks[1:]), masks=(new_mask, *w.masks[1:]))
    )


def test_only_supported_buckets_and_entropy_ceiling():
    assert zk.V182_BASE_RADIX == 16
    for slots in (range(3), range(9), range(16), [0, 1, 2, 2], [0, 1, 2, 4], [False, 1, 2, 3]):
        with pytest.raises(ValueError):
            zk.build_base16_shuffle_witness(slots)
    assert zk.V182_SHUFFLE_ENTROPY_BITS == math.log2(40320)
    assert round(zk.V182_SHUFFLE_ENTROPY_BITS, 2) == 15.30


def test_wire_gate_parses_input_framing_before_handoff():
    # Synthetic framing for a grace return. Only the JAR suite checks signatures.
    inp = bytes(32) + vlq_encode(56) + bytes(56)
    prefix = b"\x02" + inp
    ret = b"\x01\x00\x02\x01"
    sponsor = inp + b"\x00"
    tail = b"\x00\x00\x02" + bytes(220)
    raw = prefix + ret + sponsor + tail
    assert zk.V182_MAX_P2P_WIRE_BYTES == CAP
    assert zk.signed_size_gate(raw, max_bytes=len(raw)) == len(raw)
    with pytest.raises(zk.V182WireLimitError):
        zk.signed_size_gate(raw, max_bytes=len(raw) - 1)
    with pytest.raises(ValueError):
        zk.signed_size_gate(raw, max_bytes=CAP + 1)
    for bad in (
        bytes(CAP + 1),
        b"",
        None,
        "signed",
        bytearray(raw),
        raw[:72],
        raw[:-221],
        prefix + ret + inp + ret + tail,
        b"\x82\x00" + raw[1:],
        prefix + b"\x01\x00\x02\x00" + sponsor + tail,
        prefix + b"\x02" + ret[1:] * 2 + sponsor + tail,
    ):
        with pytest.raises(zk.V182WireLimitError):
            zk.signed_size_gate(bad)


def test_b1_subordination_and_exclusive_lock_binding():
    assert zk.V182_MAX_MATURITY + 2160 == 2**31 - 1
    lock = zk.AtomicEscrowLock(b"b" * 32, b"c" * 32, b"l" * 32, True)
    terms = dict(
        return_hash=b"r" * 32,
        claim_hash=b"h" * 32,
        v18_maturity=5000,
        bank_maturity=5000,
        bill_id=lock.bill_id,
        cycle_id=lock.cycle_id,
        escrow_lock=lock,
    )
    zk.validate_v20_backed_escrow_terms(**terms)
    zk.validate_v20_backed_escrow_terms(**dict(terms, v18_maturity=1))
    for change in (
        dict(v18_maturity=5001),
        dict(v18_maturity=0),
        dict(v18_maturity=True),
        dict(bank_maturity=V20_MAX_MATURITY + 1),
        dict(claim_hash=terms["return_hash"]),
        dict(return_hash=b"x"),
        dict(bill_id=b"z" * 32),
        dict(cycle_id=b"w" * 32),
        dict(escrow_lock=None),
        dict(escrow_lock=True),
        dict(escrow_lock=replace(lock, atomic=False)),
        dict(escrow_lock=replace(lock, atomic=1)),
        dict(escrow_lock=replace(lock, lock_box_id=b"")),
    ):
        with pytest.raises(ValueError):
            zk.validate_v20_backed_escrow_terms(**dict(terms, **change))
