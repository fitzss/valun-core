"""V20 serialization, receipt integrity, quota, compact openings and settlement."""

import hashlib
import json
from itertools import permutations
from pathlib import Path

import pytest

from valun_core import v20_microkernel as v20
from valun_core import valun_cli
from valun_core.ergo_tx import (
    serialize_ergo_box,
    sigma_long,
    worst_case_covenant_box_bytes,
)
from valun_core.schnorr import _point_mul, encode_point
from valun_core.zk_privacy import pedersen_commit

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
DATA = ROOT / "valun_core" / "package_data"
RECEIPT = "V20_MICROKERNEL_VM_PROOFS.json"
SIZES = {
    "v20_microkernel_vault.es": (750, 1191),
    "v20_mod_underwrite_quota.es": (1710, 1755),
    "v20_mod_freeze_option.es": (823, 868),
    "v20_prorata_liquidation_pool.es": (1128, 2590),
    "v20_dark_bill.es": (806, 1100),
}
V100_PHASE35_SIZES = {
    "v20_pair_clear.es": (1433, 1478),
    "v18_constant_shape_zeroleak_v2.es": (1808, 2253),
    "v100_adaptor_lock.es": (475, 2044),
}
UNIT = 100_000
MAX = 1_677_721_500_000
PAD = 1_000_000
FLOOR = 2 * PAD


def test_all_sources_receipts_and_legacy_tree_pin():
    for suffix in ("*.es", "*.json"):
        assert {f.name for f in CONTRACTS.glob(suffix)} == {f.name for f in DATA.glob(suffix)}
        for source in CONTRACTS.glob(suffix):
            assert (DATA / source.name).read_bytes() == source.read_bytes(), source.name
    entries = json.loads((DATA / "COMPILED_MANIFEST.json").read_bytes())["contracts"]
    assert len(entries) == 27
    legacy = hashlib.sha256()
    for name, entry in sorted(entries.items()):
        if name not in SIZES and name not in V100_PHASE35_SIZES:
            legacy.update(hashlib.sha256(bytes.fromhex(entry["ergo_tree_hex"])).digest())
    assert legacy.hexdigest() == "28e55a731465666af00ec2b3952ca1fdbcdfae9ccbeb3323d45923b0afa9b500"
    for name, (tree_bytes, full) in V100_PHASE35_SIZES.items():
        assert entries[name]["ergo_tree_bytes"] == tree_bytes
        assert worst_case_covenant_box_bytes(name, entries[name]["ergo_tree_hex"]) == full
    reports = [json.loads((DATA / suite[1]).read_bytes()) for suite in valun_cli._VM_SUITES[:9]]
    assert (
        hashlib.sha256(json.dumps(reports, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        == "78b47c182ddebbb5d33930bba2e225d05b4ad233492581bc64bf8b013492abbb"
    )


def test_v20_compilation_pins_and_vm_probes():
    entries = v20.load_v20_covenant_metadata()
    assert entries.keys() == SIZES.keys()
    probes = json.loads((DATA / RECEIPT).read_bytes())["contracts"]
    for name, (tree_bytes, full) in SIZES.items():
        source = (DATA / name).read_bytes()
        assert source.isascii()
        assert hashlib.sha256(source).hexdigest() == entries[name]["source_sha256"]
        tree = entries[name]["ergo_tree_hex"]
        assert len(bytes.fromhex(tree)) == tree_bytes == probes[name]["tree_bytes"]
        assert worst_case_covenant_box_bytes(name, tree) == probes[name]["full_box_bytes"] == full <= 4096
        assert probes[name]["result"]["value"] == {"op": -45, "condition": True}
        assert f"SELF.bytes.size == {full}" in probes[name]["check_script"]
    bill = (DATA / "v20_dark_bill.es").read_text("ascii")
    for field, name in [("kernel", "v20_microkernel_vault.es"), ("pool", "v20_prorata_liquidation_pool.es")]:
        pin = entries[name]["ergo_tree_blake2b256"]
        assert f'val {field} = fromBase16("{pin}")' in bill


def test_vm_signed_controls_and_rejections():
    report = json.loads((DATA / RECEIPT).read_bytes())
    rows = {row["case"]: row for row in report["cases"]}
    assert report["cases_passed"] == report["cases_total"] == len(rows) == 228
    assert len({(r["height"], r["tx_id"]) for r in rows.values()}) == len(rows)
    assert sum(len(r["reductions"]) for r in rows.values()) == report["input_reductions"] == 414
    accepted = {k for k, v in rows.items() if v["expected"] == "accept"}
    rejected = set(rows) - accepted
    assert len(accepted) == report["positive_cases"] == 80
    assert len(rejected) == report["adversarial_rejections"] == 148
    assert {
        "vault.hot_topup.100000000",
        "rotate.cold_approved",
        "cold.empty",
        "quota.early_redeem",
        "quota.next_block_reset",
        "option.minimum",
        "freeze.at_due",
        "option.elect",
        "redeem.single",
        "ordinary.AZ.register1",
        "full.stress_settle",
    } <= accepted
    assert {
        "cold.live",
        "rotate.hot_only",
        "retire.hot_only",
        "issue.bad_table",
        "issue.module_tag",
        "issue.module_register",
        "issue.zero",
        "quota.same_block_reset",
        "redeem.gross_replenish",
        "option.bond_short",
        "option.post_deadline",
        "top.one_nano",
        "top.just_short",
        "pay.tilt",
        "redeem.wrong_kernel_digest",
        "reg.wrong_pool_digest",
        "reg.invalid_face.0",
        "reg.early_grace",
    } <= rejected
    for name, row in rows.items():
        assert row["passed"] is True
        if name in accepted:
            assert row["verification"]["transaction_bytes"] <= 98304
            assert row["verification"]["stateful_cost"] > 0
        elif name.endswith("hot_only"):
            assert row["verification"]["hot_only_rejected"]
            assert row["sigma_result"] == rows["cold.empty"]["sigma_result"]
        else:
            assert row["sigma_result"] == {"op": -46, "condition": False}
    for name, k in [("issue.minimum", 1), ("issue.two", 2), ("issue.eight", 8)]:
        assert rows[name]["verification"]["proof_bytes"][1] == 88 + 2112 * k
        assert rows[name]["reductions"][1]["result"]["cor2_count"] == 24 * k
    assert rows["full.stress_settle"]["pool_input_bytes"] == 2590
    assert rows["top.R9_long"]["output_bytes"] < 1395
    assert rows["top.R9_2923"]["r9_bytes"] == 2923
    assert {"top.R9_long", "top.R9_2923"} <= rejected
    for mode in ("ordinary", "option"):
        assert rows[mode + ".AZ.pay"]["payouts"] == rows[mode + ".ZA.pay"]["payouts"]
    assert sorted(rows["ordinary.AZ.pay"]["payouts"].values()) == [222223222222, 277778777777]


def test_vm_receipt_tamper_rejected(monkeypatch):
    load = valun_cli._load_package_json

    def altered(name):
        obj = load(name)
        if name == RECEIPT:
            obj["cases"][0]["verification"]["proof_bytes"][1] += 1
        return obj

    monkeypatch.setattr(valun_cli, "_load_package_json", altered)
    with pytest.raises(ValueError, match="ledger SHA-256"):
        valun_cli._verify_ergo()


def test_register_count_vlq_boundaries():
    tree = v20.load_v20_covenant_metadata()["v20_prorata_liquidation_pool.es"]["ergo_tree_hex"]
    values = [2**63 - 1] + [(1 << i) + j for i in range(7, 57, 7) for j in (-1, 0)]
    heights = [0, 2**31 - 1] + [(1 << i) + j for i in range(7, 29, 7) for j in (-1, 0)]
    for value in values:
        for height in heights:
            offset = v20.pool_register_count_offset(value, height)
            for n in (5, 6):
                raw = serialize_ergo_box(
                    value=value,
                    ergo_tree_hex=tree,
                    creation_height=height,
                    assets=[{"tokenId": "ab" * 32, "amount": 1}, {"tokenId": "cd" * 32, "amount": 33}],
                    registers={f"R{i + 4}": sigma_long(1) for i in range(n)},
                    tx_id_hex="ef" * 32,
                    index=32767,
                )
                assert raw[offset] == n


@pytest.mark.parametrize("units", [1, 2, (1 << 23) - 1, 1 << 23, (1 << 23) + 1, (1 << 24) - 1])
def test_compact_face_and_commitment(units):
    face = units * UNIT
    digits = v20.decompose_shifted_24(face)
    weights = [8388607] + [1 << i for i in range(22, -1, -1)]
    assert len(digits) == 24 and set(digits) <= {0, 1}
    assert units == 1 + sum(b * w for b, w in zip(digits, weights, strict=True))
    points = [pedersen_commit(bit * UNIT, i + 1)[0] for i, bit in enumerate(digits)]
    blind = 77 + sum((i + 1) * w for i, w in enumerate(weights))
    commitment = pedersen_commit(face, blind)[0]
    rho = encode_point(_point_mul(77))
    assert v20.verify_face_opening(commitment, face, blind)
    assert not v20.verify_face_opening(commitment, face, blind + 1)
    assert v20.verify_shifted_commitment(commitment, points, rho)
    assert not v20.verify_shifted_commitment(commitment, points[:-1], rho)
    assert not v20.verify_shifted_commitment(commitment, points, encode_point(_point_mul(78)))


@pytest.mark.parametrize("face", [0, -UNIT, 1, UNIT + 1, MAX + UNIT, 1e5, True])
def test_invalid_faces(face):
    with pytest.raises(ValueError):
        v20.decompose_shifted_24(face)
    assert not v20.verify_face_opening(bytes(33), face, 7)


def test_quota_non_recycling():
    assert v20.quota_transition(719, 0, 0, 2, 0, 2) == (0, 2, 2)
    assert v20.quota_transition(719, 0, 2, 2, 2, -1) == (0, 2, 1)
    with pytest.raises(ValueError):
        v20.quota_transition(719, 0, 2, 2, 1, 1)
    assert v20.quota_transition(720, 0, 2, 2, 1, 1) == (1, 1, 2)
    assert v20.quota_transition(720, 0, 2, 2, 1, -1) == (0, 2, 0)
    for delta in (-1, 0, 9):
        with pytest.raises(ValueError):
            v20.quota_transition(720, 0, 0, 32, 0, delta)


def test_option_window_and_senior_coupon():
    due = 10000 + 2160
    assert v20.V20_MIN_TOPUP_NANOERG == 100000000
    for h in (10000, due - 1):
        assert v20.freeze_terms(h, 10000, 32) == (due + 5040, 1, 32 * 33554430000)
    assert v20.freeze_terms(due, 10000, 32) == (due, 0, 0)
    with pytest.raises(ValueError):
        v20.freeze_terms(9999, 10000, 1)
    coupon = MAX // 50
    minimum = FLOOR + 32 * (PAD + coupon)
    assert v20.compute_selgin_prorata_payouts([MAX] * 32, minimum, FLOOR, True) == (PAD + coupon,) * 32
    with pytest.raises(ValueError):
        v20.compute_selgin_prorata_payouts([MAX] * 32, minimum - 1, FLOOR, True)


def test_settlement_order_and_dust():
    pay = v20.compute_selgin_prorata_payouts
    assert pay([], FLOOR, FLOOR) == ()
    assert pay([400 * 10**9, 500 * 10**9], 500 * 10**9 + FLOOR + 2 * PAD, FLOOR) == (
        222223222222,
        277778777777,
    )
    faces = (MAX, UNIT, 300 * 10**9, 500 * 10**9)
    for option in (False, True):
        value = 500 * 10**9 + FLOOR + len(faces) * PAD
        expected = dict(zip(faces, pay(faces, value, FLOOR, option), strict=True))
        assert 0 <= value - FLOOR - sum(expected.values()) < len(faces)
        for order in permutations(faces):
            assert dict(zip(order, pay(order, value, FLOOR, option), strict=True)) == expected
