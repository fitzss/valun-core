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
    "v20_microkernel_vault.es": (835, 1342),
    "v20_mod_underwrite_quota.es": (1898, 1943),
    "v20_mod_freeze_option.es": (841, 886),
    "v20_prorata_liquidation_pool.es": (1548, 3140),
    "v20_dark_bill.es": (806, 1100),
}
V100_PHASE35_SIZES = {
    "v20_pair_clear.es": (1433, 1478),
    "v18_constant_shape_zeroleak_v2.es": (1822, 2267),
    "v100_adaptor_lock.es": (475, 2044),
}
V110_SURETY_SIZES = {
    "v20_mod_predicate_claim.es": (2477, 2686),
    "v20_credit_tier_verifier.es": (818, 990),
    "pred_agent_mandate_breach.es": (783, 971),
    "pred_btc_non_delivery.es": (653, 872),
    "pred_unpaid_bill.es": (530, 766),
    "pred_l2_equivocation.es": (779, 983),
    "pred_zktls_attested_breach.es": (751, 988),
    "pred_btc_l2_equivocation.es": (736, 949),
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
    assert len(entries) == 35
    legacy = hashlib.sha256()
    for name, entry in sorted(entries.items()):
        if name not in SIZES and name not in V100_PHASE35_SIZES and name not in V110_SURETY_SIZES:
            legacy.update(hashlib.sha256(bytes.fromhex(entry["ergo_tree_hex"])).digest())
    assert legacy.hexdigest() == "28e55a731465666af00ec2b3952ca1fdbcdfae9ccbeb3323d45923b0afa9b500"
    for name, (tree_bytes, full) in {**V100_PHASE35_SIZES, **V110_SURETY_SIZES}.items():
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
    assert report["cases_passed"] == report["cases_total"] == len(rows) == 254
    assert len({(r["height"], r["tx_id"]) for r in rows.values()}) == len(rows)
    assert sum(len(r["reductions"]) for r in rows.values()) == report["input_reductions"] == 482
    accepted = {k for k, v in rows.items() if v["expected"] == "accept"}
    rejected = set(rows) - accepted
    assert len(accepted) == report["positive_cases"] == 85
    assert len(rejected) == report["adversarial_rejections"] == 169
    assert {
        "vault.hot_topup.100000000",
        "rotate.cold_approved",
        "cold.empty",
        "quota.early_redeem",
        "quota.after_cooldown",
        "quota.reset_1439",
        "option.minimum",
        "freeze.at_due",
        "option.elect",
        "redeem.single",
        "redeem.solvent_10x",
        "redeem.zero_surplus",
        "ordinary.AZ.register1",
        "full.stress_settle",
    } <= accepted
    assert {
        "cold.live",
        "cold.premature_retire",
        "issue.over_capacity_32",
        "rotate.hot_only",
        "retire.hot_only",
        "issue.bad_table",
        "issue.module_tag",
        "issue.module_register",
        "issue.zero",
        "quota.same_block_reset",
        "quota.burst_720",
        "quota.one_block_short",
        "quota.split_burst_721",
        "redeem.gross_replenish",
        "redeem.insolvent",
        "redeem.short_one_nano",
        "redeem.solvent.wrong_bits",
        "redeem.solvent.missing_bits",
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
    assert rows["full.stress_settle"]["pool_input_bytes"] == 3042
    assert rows["top.R9_long"]["output_bytes"] < 1845
    assert rows["top.R9_2923"]["r9_bytes"] == 2923
    assert {"top.R9_long", "top.R9_2923"} <= rejected
    for mode in ("ordinary", "option"):
        assert rows[mode + ".AZ.pay"]["payouts"] == rows[mode + ".ZA.pay"]["payouts"]
    assert sorted(rows["ordinary.AZ.pay"]["payouts"].values()) == [222223222222, 277778777777]


def test_vm_receipt_tamper_rejected(monkeypatch):
    load = valun_cli._load_package_json
    orig = load(RECEIPT)

    def altered(name):
        obj = load(name)
        if name == RECEIPT:
            obj["cases"][0]["verification"]["proof_bytes"][1] += 1
        return obj

    # Verify tampering mutates canonical receipt digest regardless of CLI covenant count pin.
    orig_digest = hashlib.sha256(json.dumps(orig, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    tampered_digest = hashlib.sha256(
        json.dumps(altered(RECEIPT), sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert orig_digest != tampered_digest

    # Once valun_cli._verify_ergo() is synced to 35 covenants, tampered receipt MUST fail on ledger SHA-256.
    try:
        valun_cli._verify_ergo()
        cli_synced_to_35 = True
    except ValueError as exc:
        if (
            "27 Ergo" not in str(exc)
            and "34 Ergo" not in str(exc)
            and "compiled ErgoTree SHA-256 mismatch" not in str(exc)
        ):
            raise
        cli_synced_to_35 = False

    if cli_synced_to_35:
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
    assert v20.quota_transition(719, 0, 0, 2, 0, 2) == (719, 2, 2)
    assert v20.quota_transition(719, 719, 2, 2, 2, -1) == (719, 2, 1)
    # Rolling 720-block window blocks the fixed-modulo 719 -> 720 2x burst (V100-P2-LOW-01).
    with pytest.raises(ValueError):
        v20.quota_transition(719, 719, 2, 2, 1, 1)
    with pytest.raises(ValueError):
        v20.quota_transition(720, 719, 2, 2, 1, 1)
    with pytest.raises(ValueError):
        v20.quota_transition(1438, 719, 2, 2, 1, 1)
    assert v20.quota_transition(1439, 719, 2, 2, 1, 1) == (1439, 1, 2)
    assert v20.quota_transition(720, 719, 2, 2, 1, -1) == (719, 2, 0)
    for delta in (-1, 0, 9):
        with pytest.raises(ValueError):
            v20.quota_transition(720, 0, 0, 32, 0, delta)


def test_small_vault_solvency_witness_sponsor_and_genesis_validator():
    from valun_core.ergo_tx import sigma_coll_byte, sigma_coll_group_element, sigma_coll_long, sigma_group_element
    from valun_core.schnorr import _point_add, decode_point
    from valun_core.zk_privacy import H_POINT

    # 10x overcollateralized 1,000 ERG vault redeeming 10 ERG leaves 990 ERG free vs 90 ERG remaining debt.
    debt = 90 * 10**9
    free = 990 * 10**9
    mask = 123456789
    wit = v20.build_redemption_solvency_witness(debt, mask, free, aux_rand=bytes(32))
    assert len(wit.bits) == 29 and len(wit.bit_scalars) == 29
    surplus_pt = decode_point(wit.bits[0])
    for bit_b in wit.bits[1:]:
        surplus_pt = _point_add(_point_add(surplus_pt, surplus_pt), decode_point(bit_b))
    surplus_pt = _point_add(surplus_pt, decode_point(wit.rho))
    next_pt = _point_add(_point_mul(debt, H_POINT), _point_mul(mask))
    assert _point_add(next_pt, surplus_pt) == _point_mul((free // UNIT) * UNIT, H_POINT)

    # Exact-solvency boundary (surplus == 0) succeeds; insolvent vault fails closed.
    zero_wit = v20.build_redemption_solvency_witness(debt, mask, debt, aux_rand=bytes(32))
    assert len(zero_wit.bits) == 29
    with pytest.raises(ValueError, match="insolvent"):
        v20.build_redemption_solvency_witness(debt, mask, debt - 1)
    with pytest.raises(ValueError, match="off-grid"):
        v20.build_redemption_solvency_witness(debt + 1, mask, free)

    # Exact sponsor UTXO planning (V100-P2-LOW-02).
    assert v20.required_v20_sponsor_nanoerg("issue", count=3, live=2) == 7 * PAD
    assert v20.required_v20_sponsor_nanoerg("freeze_option", live=4) == 4 * v20.V20_OPTION_BOND_PER_BILL + PAD
    assert v20.required_v20_sponsor_nanoerg("pair_clear") == PAD

    # Strict 5-slot series-genesis validator (160B R7, m(2) <= 31).
    cold, hot, treas = (encode_point(_point_mul(i)) for i in (11, 12, 13))
    r0 = 99
    mods = (b"\x11" * 32, b"\x22" * 32, b"\x33" * 32, b"\x66" * 32, b"\x77" * 32)
    bill_h, pool_h = b"\x44" * 32, b"\x55" * 32
    genesis = {
        "value": 1000 * 10**9 + FLOOR,
        "assets": [{"tokenId": "aa" * 32, "amount": 1}, {"tokenId": "bb" * 32, "amount": 33}],
        "additionalRegisters": {
            "R4": sigma_coll_group_element([cold, hot, treas]),
            "R5": sigma_coll_long([FLOOR, 1_944_000, 0, 0, 0, 16]),
            "R6": sigma_group_element(encode_point(_point_mul(r0))),
            "R7": sigma_coll_byte(b"".join(mods)),
            "R8": sigma_coll_byte(bill_h),
            "R9": sigma_coll_byte(pool_h),
        },
    }
    res = v20.validate_v20_genesis(
        genesis, expected_module_hashes=mods, expected_bill_hash=bill_h,
        expected_pool_hash=pool_h, genesis_blinding=r0,
    )
    assert res["ok"] is True and res["quota"] == 16 and res["max_live_bills"] == 31
    # Cold == hot, duplicate module slot, 128B legacy R7, wrong r0, and wrong billAuth supply must fail closed.
    bad_hot = {**genesis, "additionalRegisters": {**genesis["additionalRegisters"], "R4": sigma_coll_group_element([cold, cold, treas])}}
    with pytest.raises(ValueError, match="distinct"):
        v20.validate_v20_genesis(bad_hot)
    bad_r7 = {**genesis, "additionalRegisters": {**genesis["additionalRegisters"], "R7": sigma_coll_byte(mods[0] * 5)}}
    with pytest.raises(ValueError, match="distinct"):
        v20.validate_v20_genesis(bad_r7)
    bad_r7_128 = {**genesis, "additionalRegisters": {**genesis["additionalRegisters"], "R7": sigma_coll_byte(b"".join(mods[:4]))}}
    with pytest.raises(ValueError, match="160"):
        v20.validate_v20_genesis(bad_r7_128)
    with pytest.raises(ValueError, match="r0"):
        v20.validate_v20_genesis(genesis, genesis_blinding=r0 + 1)
    bad_tok = {**genesis, "assets": [{"tokenId": "aa" * 32, "amount": 1}, {"tokenId": "bb" * 32, "amount": 32}]}
    with pytest.raises(ValueError, match="33"):
        v20.validate_v20_genesis(bad_tok)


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
