"""Focused unit tests for BUG-SPV-2: 108-byte (0x6C) & legacy 96-byte (0x60) BitcoinHeaderRelay AVL support."""

from __future__ import annotations

import hashlib
import json
import pathlib
import struct

import pytest

from valun_core.btc_spv import (
    BtcSpvError,
    ScorexBatchAVLProver,
    build_relay_tip_advance_tx,
    dbl_sha256,
    make_relay_registers,
    nbits_to_target,
    parse_btc_header,
    relay_avl_entry,
    relay_avl_entry_108,
)
from valun_core.ergo_mainnet import ErgoMainnetClient

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE_PATH = REPO_ROOT / "contracts" / "btc_mainnet_978288_fitz_taproot_spv.json"
PROOFS_PATH = REPO_ROOT / "contracts" / "V14_V17_BTC_SPV_MAINNET_PROOFS.json"

# Lowest-difficulty Bitcoin mainnet-valid compact target (powLimit = 0x1d00ffff;
# still satisfies `parse_btc_header(raw)["pow_ok"] == True` in a few hundred thousand hashes or synthetic retarget).
# For fast deterministic tests, we use real mainnet headers from the bundled fixture for non-retarget tests
# and check retarget boundary suffix encoding directly against `v14_bitcoin_header_relay.es` layout.


def _v14_relay_tree_hex() -> str:
    return ErgoMainnetClient(
        primary_url=None, secondary_url=None, explorer_api_url=None
    ).v14_btc_relay_meta["ergo_tree_hex"]


def _mine_header_with_nbits(prev_hash_internal: bytes, merkle_root: bytes, n_time: int, n_bits: int) -> bytes:
    target = nbits_to_target(n_bits)
    prefix = struct.pack("<I", 0x20000000) + prev_hash_internal + merkle_root + struct.pack("<II", n_time, n_bits)
    for nonce in range(10_000_000):
        raw = prefix + struct.pack("<I", nonce)
        if int.from_bytes(dbl_sha256(raw)[::-1], "big") <= target:
            return raw
    raise RuntimeError("failed to mine header")


def test_relay_avl_entry_108_and_make_relay_registers_encoding() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    hdr = parse_btc_header(bytes.fromhex(fixture["anchor_header_hex"]))
    cum_work = 1 << 80
    epoch_start = int(fixture["epoch_start_time"])

    k96, v96 = relay_avl_entry(978287, hdr, cum_work)
    k108, v108 = relay_avl_entry(978287, hdr, cum_work, epoch_start_time=epoch_start)
    k108_h, v108_h = relay_avl_entry_108(978287, hdr, cum_work, epoch_start)

    assert k96 == k108 == k108_h == struct.pack(">Q", 978288)
    assert len(v96) == 96
    assert len(v108) == 108
    assert v108 == v108_h
    assert v108[:96] == v96
    # Trailing 12 bytes match v14_bitcoin_header_relay.es: be32(nTime) || be32(nBits) || be32(epochStart)
    assert v108[96:100] == struct.pack(">I", int(hdr["n_time"]))
    assert v108[100:104] == struct.pack(">I", int(hdr["n_bits"]))
    assert v108[104:108] == struct.pack(">I", epoch_start)

    p96 = ScorexBatchAVLProver(key_length=8, value_length_opt=96)
    p96.insert(k96, v96)
    p96.generate_proof()
    regs96 = make_relay_registers(
        tip_hash_internal=hdr["hash_internal"],
        tip_height=978287,
        current_nbits=int(hdr["n_bits"]),
        epoch_start_time=epoch_start,
        recent_times=[int(hdr["n_time"])],
        cum_work=cum_work,
        avl_digest33=p96.digest(),
    )
    r8_96 = bytes.fromhex(regs96["R8"])
    assert len(r8_96) == 38 and r8_96[37] == 0x60

    p108 = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
    p108.insert(k108, v108)
    p108.generate_proof()
    regs108 = make_relay_registers(
        tip_hash_internal=hdr["hash_internal"],
        tip_height=978287,
        current_nbits=int(hdr["n_bits"]),
        epoch_start_time=epoch_start,
        recent_times=[int(hdr["n_time"])],
        cum_work=cum_work,
        avl_digest33=p108.digest(),
        value_length_opt=108,
    )
    r8_108 = bytes.fromhex(regs108["R8"])
    assert len(r8_108) == 38 and r8_108[37] == 0x6C

    with pytest.raises(BtcSpvError) as bad_vlen:
        make_relay_registers(
            tip_hash_internal=hdr["hash_internal"],
            tip_height=978287,
            current_nbits=int(hdr["n_bits"]),
            epoch_start_time=epoch_start,
            recent_times=[int(hdr["n_time"])],
            cum_work=cum_work,
            avl_digest33=p108.digest(),
            value_length_opt=64,
        )
    assert bad_vlen.value.error_code == "E_BAD_RELAY_R8"


def test_build_relay_tip_advance_tx_108b_and_96b_modes() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    proofs = json.loads(PROOFS_PATH.read_text(encoding="utf-8"))
    tx27 = proofs["confirmed_btc_spv_bridge_txs"]["tx27_permissionless_0b_6header_relay_tip_advance_978291_978296"]

    anchor_h = int(fixture["anchor_height"])  # 978287
    epoch_start = int(fixture["epoch_start_time"])
    recent_times = [int(t) for t in fixture["anchor_recent_times"]]
    init_work = 1 << 80

    seed_headers = [bytes.fromhex(fixture["anchor_header_hex"])] + [
        bytes.fromhex(h) for h in fixture["append_headers_hex"]
    ]
    next_batch = [bytes.fromhex(h) for h in tx27["appended_headers_raw80_hex"][:3]]

    # --- 1) 108-byte (0x6C) relay box ---
    prover_108 = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
    cur_work = init_work
    cur_win = list(recent_times)
    cur_h = anchor_h
    cur_info = parse_btc_header(seed_headers[0])
    k0, v0 = relay_avl_entry_108(cur_h, cur_info, cur_work, epoch_start)
    prover_108.insert(k0, v0)
    for raw in seed_headers[1:]:
        cur_h += 1
        cur_info = parse_btc_header(raw)
        cur_work += int(cur_info["work"])
        cur_win = (cur_win[1:] + [int(cur_info["n_time"])]) if len(cur_win) == 11 else (cur_win + [int(cur_info["n_time"])])
        k, v = relay_avl_entry_108(cur_h, cur_info, cur_work, epoch_start)
        prover_108.insert(k, v)
    prover_108.generate_proof()

    regs_108 = make_relay_registers(
        tip_hash_internal=cur_info["hash_internal"],
        tip_height=cur_h,
        current_nbits=int(cur_info["n_bits"]),
        epoch_start_time=epoch_start,
        recent_times=cur_win,
        cum_work=cur_work,
        avl_digest33=prover_108.digest(),
        value_length_opt=108,
    )
    relay_108 = {
        "boxId": "11" * 32,
        "value": 2_000_000,
        "assets": [{"tokenId": "ab" * 32, "amount": 1}],
        "ergoTree": _v14_relay_tree_hex(),
        "additionalRegisters": regs_108,
    }

    adv_108 = build_relay_tip_advance_tx(
        relay_box=relay_108,
        next_headers_raw80=next_batch,
        prover=prover_108,
        creation_height=1_938_268,
    )
    out_r8_108 = bytes.fromhex(adv_108["new_relay_box"]["additionalRegisters"]["R8"])
    assert len(out_r8_108) == 38 and out_r8_108[37] == 0x6C
    assert adv_108["to_btc_height"] == cur_h + 3

    # Build an independent reference 108B ScorexBatchAVLProver using the exact v14_bitcoin_header_relay.es
    # `rec108 = hash32 || merkleRoot32 || work32 || be32(nTime) || be32(nBits) || be32(epochStart)` layout
    # and assert both the post-append AVL digest and batch proof match byte-for-byte.
    exp_work = cur_work
    for offset, raw in enumerate(next_batch, start=1):
        info = parse_btc_header(raw)
        exp_work += int(info["work"])
        expected_rec108 = (
            info["hash_internal"]
            + info["merkle_root_internal"]
            + exp_work.to_bytes(32, "big")
            + struct.pack(">III", int(info["n_time"]), int(info["n_bits"]), epoch_start)
        )
        assert len(expected_rec108) == 108
        prover_108.insert(struct.pack(">Q", cur_h + offset + 1), expected_rec108)
    expected_proof_108 = prover_108.generate_proof()
    assert out_r8_108[1:34] == prover_108.digest()
    assert bytes.fromhex(adv_108["unsigned_tx"]["inputs"][0]["extension"]["1"])[2:].endswith(expected_proof_108)

    # --- 2) Legacy 96-byte (0x60) relay box remains 100% compatible ---
    prover_96 = ScorexBatchAVLProver(key_length=8, value_length_opt=96)
    cur_work = init_work
    cur_win = list(recent_times)
    cur_h = anchor_h
    cur_info = parse_btc_header(seed_headers[0])
    k0_96, v0_96 = relay_avl_entry(cur_h, cur_info, cur_work)
    prover_96.insert(k0_96, v0_96)
    for raw in seed_headers[1:]:
        cur_h += 1
        cur_info = parse_btc_header(raw)
        cur_work += int(cur_info["work"])
        cur_win = (cur_win[1:] + [int(cur_info["n_time"])]) if len(cur_win) == 11 else (cur_win + [int(cur_info["n_time"])])
        k, v = relay_avl_entry(cur_h, cur_info, cur_work)
        prover_96.insert(k, v)
    prover_96.generate_proof()

    regs_96 = make_relay_registers(
        tip_hash_internal=cur_info["hash_internal"],
        tip_height=cur_h,
        current_nbits=int(cur_info["n_bits"]),
        epoch_start_time=epoch_start,
        recent_times=cur_win,
        cum_work=cur_work,
        avl_digest33=prover_96.digest(),
    )
    relay_96 = {
        "boxId": "22" * 32,
        "value": 2_000_000,
        "assets": [{"tokenId": "ab" * 32, "amount": 1}],
        "ergoTree": _v14_relay_tree_hex(),
        "additionalRegisters": regs_96,
    }

    adv_96 = build_relay_tip_advance_tx(
        relay_box=relay_96,
        next_headers_raw80=next_batch,
        prover=prover_96,
        creation_height=1_938_268,
    )
    out_r8_96 = bytes.fromhex(adv_96["new_relay_box"]["additionalRegisters"]["R8"])
    assert len(out_r8_96) == 38 and out_r8_96[37] == 0x60
    assert adv_96["to_btc_height"] == cur_h + 3
    exp_work_96 = cur_work
    for offset, raw in enumerate(next_batch, start=1):
        info = parse_btc_header(raw)
        exp_work_96 += int(info["work"])
        expected_rec96 = info["hash_internal"] + info["merkle_root_internal"] + exp_work_96.to_bytes(32, "big")
        assert len(expected_rec96) == 96
        prover_96.insert(struct.pack(">Q", cur_h + offset + 1), expected_rec96)
    prover_96.generate_proof()
    assert out_r8_96[1:34] == prover_96.digest()

    # Mismatched prover value_length_opt vs R8[37] fails closed with E_AVL_VLEN.
    with pytest.raises(BtcSpvError) as vlen_err:
        build_relay_tip_advance_tx(
            relay_box=relay_108,
            next_headers_raw80=next_batch[:1],
            prover=ScorexBatchAVLProver(key_length=8, value_length_opt=96),
            creation_height=1_938_268,
        )
    assert vlen_err.value.error_code == "E_AVL_VLEN"


def test_build_relay_tip_advance_tx_108b_updates_epoch_start_across_2016_retarget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Across a 2016-block retarget boundary, rec108[104:108] must commit `nextEp = nTime` (matching v14_bitcoin_header_relay.es)."""
    import valun_core.btc_spv as spv_mod

    # Synthesize a fast 3-header chain crossing height 2015 -> 2016 (retarget!) -> 2017 using regtest-easy nBits,
    # patching `parse_btc_header` only to mark `pow_ok=True` on the synthetic retarget headers while keeping exact
    # header parsing, chain linkage, MTP, and 2016-block retarget math real.
    orig_parse = spv_mod.parse_btc_header
    old_nbits = 0x1D00FFFF
    epoch0_start = 1_700_000_000
    # 2015 blocks elapsed in exactly 1,209,600s -> retarget keeps exact same nBits (0x1d00ffff)
    t_2015 = epoch0_start + 1_209_600
    t_2016 = t_2015 + 600
    t_2017 = t_2016 + 600

    hdr_2015 = (
        struct.pack("<I", 0x20000000)
        + b"\x00" * 32
        + hashlib.sha256(b"m2015").digest()
        + struct.pack("<III", t_2015, old_nbits, 1)
    )
    h_2015_int = dbl_sha256(hdr_2015)
    hdr_2016 = (
        struct.pack("<I", 0x20000000)
        + h_2015_int
        + hashlib.sha256(b"m2016").digest()
        + struct.pack("<III", t_2016, old_nbits, 2)
    )
    h_2016_int = dbl_sha256(hdr_2016)
    hdr_2017 = (
        struct.pack("<I", 0x20000000)
        + h_2016_int
        + hashlib.sha256(b"m2017").digest()
        + struct.pack("<III", t_2017, old_nbits, 3)
    )

    def _parse_allow_synth_pow(raw80: bytes) -> dict:
        info = orig_parse(raw80)
        info["pow_ok"] = True
        return info

    monkeypatch.setattr(spv_mod, "parse_btc_header", _parse_allow_synth_pow)

    info_2015 = _parse_allow_synth_pow(hdr_2015)
    prover = ScorexBatchAVLProver(key_length=8, value_length_opt=108)
    init_work = 1 << 80
    k2015, v2015 = relay_avl_entry_108(2015, info_2015, init_work, epoch0_start)
    prover.insert(k2015, v2015)
    prover.generate_proof()

    regs = make_relay_registers(
        tip_hash_internal=h_2015_int,
        tip_height=2015,
        current_nbits=old_nbits,
        epoch_start_time=epoch0_start,
        recent_times=[t_2015 - 600 * (10 - i) for i in range(11)],
        cum_work=init_work,
        avl_digest33=prover.digest(),
        value_length_opt=108,
    )
    relay_box = {
        "boxId": "33" * 32,
        "value": 2_000_000,
        "assets": [{"tokenId": "cd" * 32, "amount": 1}],
        "ergoTree": _v14_relay_tree_hex(),
        "additionalRegisters": regs,
    }

    adv = build_relay_tip_advance_tx(
        relay_box=relay_box,
        next_headers_raw80=[hdr_2016, hdr_2017],
        prover=prover,
        creation_height=1_938_300,
    )
    out_r8 = bytes.fromhex(adv["new_relay_box"]["additionalRegisters"]["R8"])
    assert len(out_r8) == 38 and out_r8[37] == 0x6C

    # Block 2016 (retarget boundary) and block 2017 must both store epochStart == t_2016 in bytes [104:108].
    info_2016 = _parse_allow_synth_pow(hdr_2016)
    info_2017 = _parse_allow_synth_pow(hdr_2017)
    w_2016 = init_work + int(info_2016["work"])
    w_2017 = w_2016 + int(info_2017["work"])
    rec_2016 = (
        info_2016["hash_internal"]
        + info_2016["merkle_root_internal"]
        + w_2016.to_bytes(32, "big")
        + struct.pack(">III", t_2016, old_nbits, t_2016)
    )
    rec_2017 = (
        info_2017["hash_internal"]
        + info_2017["merkle_root_internal"]
        + w_2017.to_bytes(32, "big")
        + struct.pack(">III", t_2017, old_nbits, t_2016)
    )
    prover.insert(struct.pack(">Q", 2017), rec_2016)
    prover.insert(struct.pack(">Q", 2018), rec_2017)
    prover.generate_proof()
    assert out_r8[1:34] == prover.digest()
