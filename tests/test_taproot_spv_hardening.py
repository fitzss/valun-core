"""Offline Bitcoin vectors and V14 settlement regression tests.

BIP340 CSV from https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv
BIP341 fixture retains the key-path fields from the upstream wallet vectors.
The VM receipts are generated separately by the real Ergo 6.0.8 verifier scripts.
"""

import csv
import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path

import pytest

from valun_core import taproot as tr
from valun_core.bank_engine import AutonomousBankEngine, BankEngineError
from valun_core.btc_spv import (
    MAX_SIGNED_BIGINT_255,
    V14_WORK_PER_SUCCESSOR,
    header_work,
    parse_btc_header,
    v14_finality_ok,
    verify_and_build_ergo_spv_proofs,
)
from valun_core.ergo_mainnet import (
    ErgoMainnetClient, ErgoMainnetError, btc_address_to_scriptpubkey, encode_mainnet_p2pk_address,
)
from valun_core.ergo_tx import p2pk_ergo_tree_hex, sigma_big_int, sigma_coll_byte
from valun_core.schnorr import GX, N, P, CryptoError, KeyPair

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "tests" / "vectors"
with (VECTORS / "bip340.csv").open(encoding="utf-8", newline="") as f:
    BIP340 = list(csv.DictReader(f))
BIP341 = json.loads((VECTORS / "bip341.json").read_bytes())
BILL = tr.Settlement(bytes(range(32)), b"V" * 32, b"W" * 32, 5671, 1_940_000)
G_X = GX.to_bytes(32, "big")
ZERO = bytes(32)


def scalar(i):
    return i.to_bytes(32, "big")


def test_complete_vector_sets():
    assert [int(v["index"]) for v in BIP340] == list(range(19))
    assert sum(bool(v["secret key"]) for v in BIP340) == 8
    assert len(BIP341["scriptPubKey"]) == len(BIP341["keyPathSpending"]) == 7


@pytest.mark.parametrize("v", BIP340, ids=lambda v: v["index"])
def test_bip340_official(v):
    pub = bytes.fromhex(v["public key"])
    msg = bytes.fromhex(v["message"])
    sig = bytes.fromhex(v["signature"])
    assert tr.bip340_verify(pub, msg, sig) is (v["verification result"] == "TRUE")
    if v["secret key"]:
        sk = bytes.fromhex(v["secret key"])
        assert tr.bip340_pubkey(sk) == pub
        assert tr.bip340_sign(sk, msg, bytes.fromhex(v["aux_rand"])) == sig


@pytest.mark.parametrize("v", BIP341["scriptPubKey"])
def test_bip341_output_and_bech32m(v):
    internal = bytes.fromhex(v["internalPubkey"])
    root = bytes.fromhex(v["merkleRoot"] or "")
    assert tr.tagged_hash("TapTweak", internal + root).hex() == v["tweak"]
    parity, output = tr.taproot_tweak_pubkey(internal, root)
    if "parity" in v:
        assert parity == v["parity"]
    assert output.hex() == v["tweakedPubkey"]
    assert tr.p2tr_scriptpubkey(output).hex() == v["scriptPubKey"]
    address = tr.p2tr_address(output)
    assert address == v["bip350Address"]
    assert btc_address_to_scriptpubkey(address).hex() == v["scriptPubKey"]


@pytest.mark.parametrize("v", BIP341["keyPathSpending"])
def test_bip341_key_path_witness(v):
    sk = bytes.fromhex(v["internalPrivkey"])
    root = bytes.fromhex(v["merkleRoot"] or "")
    assert tr.bip340_pubkey(sk).hex() == v["internalPubkey"]
    tweaked = tr.taproot_tweak_seckey(sk, root)
    assert tweaked.hex() == v["tweakedPrivkey"]
    sig = tr.bip340_sign(tweaked, bytes.fromhex(v["sigHash"]), ZERO)
    suffix = bytes([v["hashType"]]) if v["hashType"] else b""
    assert (sig + suffix).hex() == v["witness"]


# BIP350 generator program and the same program encoded by sipa/bech32's
# reference segwit_addr.encode for testnet and regtest.
@pytest.mark.parametrize(("hrp", "expected"), [
    ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
    ("tb", "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47zagq"),
    ("bcrt", "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6"),
])
def test_bech32m_networks(hrp, expected):
    assert tr.p2tr_address(G_X, hrp) == expected
    if hrp == "bc":
        assert btc_address_to_scriptpubkey(expected.upper()) == b"\x51\x20" + G_X
    else:
        with pytest.raises(ErgoMainnetError):
            btc_address_to_scriptpubkey(expected)


def test_invalid_address():
    address = tr.p2tr_address(G_X)
    for bad in (address[:-1] + "q", address.replace("bc", "bC"),
                "bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpqqenm"):
        with pytest.raises(ErgoMainnetError):
            btc_address_to_scriptpubkey(bad)
    with pytest.raises(CryptoError):
        tr.p2tr_address(G_X, "ltc")


@pytest.mark.parametrize("frozen", [ZERO, b"\x57" * 32])
def test_frozen_rng_hedging(monkeypatch, frozen):
    monkeypatch.setattr(tr.os, "urandom", lambda n: frozen)
    nonces = set()
    for sk in (scalar(3), scalar(6), BILL.tweaked_secret(scalar(6))):
        for i in range(8):
            msg = scalar(i)
            signature = tr.bip340_sign(sk, msg)
            assert signature[:32] not in nonces
            nonces.add(signature[:32])
        assert tr.bip340_sign(sk, msg, frozen) == signature
    assert len(nonces) == 24


def test_parity_equivalent_secrets_and_auxiliary_input():
    sk, opposite = scalar(6), scalar(N - 6)
    assert tr.bip340_pubkey(sk) == tr.bip340_pubkey(opposite)
    assert BILL.tweaked_secret(sk) == BILL.tweaked_secret(opposite)
    sig = tr.bip340_sign(sk, b"same", ZERO)
    assert tr.bip340_sign(opposite, b"same", ZERO) == sig
    assert tr.bip340_sign(sk, b"same", scalar(1))[:32] != sig[:32]
    assert not tr.bip340_verify(tr.bip340_pubkey(sk), b"other", sig)


def test_settlement_binding_and_cross_bill_replay():
    assert BILL.commitment().hex() == "fef49f6a5bfb807b2c5142ead7d95facc62494bf17870474723dfa9976bc8d77"
    sk = scalar(6)
    internal = tr.bip340_pubkey(sk)
    output = BILL.output_key(internal)
    assert output == tr.bip340_pubkey(BILL.tweaked_secret(sk))
    msg = hashlib.sha256(b"settlement").digest()
    sig = tr.bip340_sign(BILL.tweaked_secret(sk), msg, ZERO)
    assert tr.bip340_verify(output, msg, sig)
    assert not tr.bip340_verify(internal, msg, sig)
    assert btc_address_to_scriptpubkey(BILL.address(internal)) == BILL.scriptpubkey(internal)
    variants = (
        replace(BILL, bill_id32=scalar(1)),
        replace(BILL, vault_nft_id32=scalar(2)),
        replace(BILL, work_pred_hash32=scalar(3)),
        replace(BILL, amount_sats=BILL.amount_sats + 1),
        replace(BILL, expiry_height=BILL.expiry_height + 1),
    )
    keys = {output}
    for other in variants:
        other_key = other.output_key(internal)
        assert other_key not in keys
        assert not tr.bip340_verify(other_key, msg, sig)
        keys.add(other_key)
    assert len({tr.p2tr_scriptpubkey(k) for k in keys}) == 6
    assert len({tr.p2tr_address(k) for k in keys}) == 6


@pytest.mark.parametrize("invalid", [
    {"bill_id32": bytes(31)}, {"vault_nft_id32": bytes(33)}, {"work_pred_hash32": bytearray(32)},
    {"amount_sats": 0}, {"amount_sats": True}, {"amount_sats": 2_100_000_000_000_001},
    {"expiry_height": -1}, {"expiry_height": 1 << 32}, {"expiry_height": 1.0},
])
def test_noncanonical_obligation(invalid):
    with pytest.raises(CryptoError):
        replace(BILL, **invalid)


@pytest.mark.parametrize("bad", [b"", ZERO, scalar(P), b"\x03" + G_X, b"\x02" + G_X, bytes(31)])
def test_invalid_xonly_keys(bad):
    assert not tr.bip340_verify(bad, ZERO, bytes(64))
    for operation in (tr.taproot_tweak_pubkey, tr.p2tr_scriptpubkey, tr.p2tr_address):
        with pytest.raises(CryptoError):
            operation(bad)


def test_strict_scalars_lengths_and_zero_tweak_result(monkeypatch):
    for sk in (ZERO, scalar(N), bytes(31), bytes(33)):
        with pytest.raises(CryptoError):
            tr.bip340_sign(sk, ZERO)
        with pytest.raises(CryptoError):
            tr.taproot_tweak_seckey(sk)
    for length in (31, 33):
        with pytest.raises(CryptoError):
            tr.bip340_sign(scalar(1), ZERO, bytes(length))
        with pytest.raises(CryptoError):
            tr.taproot_tweak_pubkey(G_X, bytes(length))
    for length in (63, 65):
        assert not tr.bip340_verify(G_X, ZERO, bytes(length))
    # Exercise the two negligible-probability BIP341 abort conditions.
    for t in (N, N - 1):
        monkeypatch.setattr(tr, "tagged_hash", lambda tag, data: scalar(t))
        with pytest.raises(CryptoError):
            tr.taproot_tweak_pubkey(G_X)
        with pytest.raises(CryptoError):
            tr.taproot_tweak_seckey(scalar(1))


def test_opt_in_issuance_and_bank_work_preflight(monkeypatch):
    monkeypatch.delenv("VALUN_PUBLIC_PREVIEW_ONLY", raising=False)
    monkeypatch.delenv("FLY_APP_NAME", raising=False)
    debtor = KeyPair.from_seed(b"synthetic issuance")
    funding = {
        "boxId": BILL.bill_id32.hex(), "value": 100_000_000,
        "ergoTree": p2pk_ergo_tree_hex(debtor.pubkey), "creationHeight": 1_938_000, "assets": [],
    }
    terms = replace(BILL, work_pred_hash32=hashlib.blake2b(b"task", digest_size=32).digest())
    args = dict(
        debtor_address=encode_mainnet_p2pk_address(debtor.pubkey),
        beneficiary_btc_address=terms.address(G_X), taproot_internal_key_hex=G_X.hex(),
        vault_nft_id_hex=terms.vault_nft_id32.hex(), work_spec="task", min_sats=terms.amount_sats,
        min_btc_height=978288, min_confs=3, creation_height=1_939_000, maturity_blocks=1000,
        utxos=[funding],
    )
    client = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    with closing(sqlite3.connect(":memory:")) as conn:
        engine = AutonomousBankEngine(conn, bank_hot_pubkey33=debtor.pubkey, sign_fn=debtor.sign, mainnet_client=client)
        mint = engine.prepare_mainnet_btc_bill(args)
        assert mint["exceeds_ergo_proposition_limit"] is False
        bill = mint["ergo_node_unsigned_tx"]["outputs"][0]
        assert bill["additionalRegisters"]["R4"] == sigma_coll_byte(terms.scriptpubkey(G_X))
        assert mint["summary"]["taproot_commitment"] == terms.commitment().hex()
        for changed in (dict(utxos=[dict(funding, boxId="ab" * 32)]), dict(min_sats=5672),
                        dict(maturity_blocks=1001), dict(work_spec="other"), dict(vault_nft_id_hex="cc" * 32),
                        dict(taproot_internal_key_hex=None), dict(vault_nft_id_hex=None)):
            with pytest.raises(BankEngineError) as exc:
                engine.prepare_mainnet_btc_bill({**args, **changed})
            assert exc.value.error_code == "E_TAPROOT_BINDING"

        # Preserve the verified R8 digest but substitute frozen or inflated R7.
        fixture = json.loads((ROOT / "contracts/btc_mainnet_978288_fitz_taproot_spv.json").read_bytes())
        verified = verify_and_build_ergo_spv_proofs(fixture)
        for work in (int(verified["block_cum_work_hex"], 16), int(verified["tip_cum_work_hex"], 16) + 1):
            relay = {
                "boxId": "cd" * 32, "assets": [{"tokenId": mint["summary"]["relay_nft_id"], "amount": 1}],
                "additionalRegisters": dict(verified["ergo_relay_tip_registers"], R7=sigma_big_int(work)),
            }
            with pytest.raises(BankEngineError) as exc:
                engine.prepare_mainnet_spv_clear({
                    "v14_bill_box": dict(bill, boxId="ef" * 32), "v17_vault_box": {},
                    "relay_box": relay, "spv_bundle": fixture, "creation_height": 1_939_100,
                })
            assert exc.value.error_code == "E_V14_FINALITY"


def test_authenticated_work_and_depth():
    fixture = json.loads((ROOT / "contracts/btc_mainnet_978288_fitz_taproot_spv.json").read_bytes())
    fixture["block_cum_work_hex"] = "ff" * 32
    verified = verify_and_build_ergo_spv_proofs(fixture)
    block = int(verified["block_cum_work_hex"], 16)
    tip = int(verified["tip_cum_work_hex"], 16)
    assert tip - block == sum(parse_btc_header(bytes.fromhex(h))["work"] for h in fixture["append_headers_hex"][-2:])
    args = dict(block_height=978288, tip_height=978290, block_work=block, tip_work=tip, min_confs=3)
    assert v14_finality_ok(**args)
    assert not v14_finality_ok(**dict(args, min_confs=4))
    assert not v14_finality_ok(**dict(args, tip_work=block + 2 * header_work(0x1D00FFFF)))
    assert V14_WORK_PER_SUCCESSOR == 1 << 78
    minimum = 2 * V14_WORK_PER_SUCCESSOR
    assert v14_finality_ok(**dict(args, tip_work=block + minimum))
    for bad in (0, block - 1, block, block + minimum - 1, MAX_SIGNED_BIGINT_255 + 1):
        assert not v14_finality_ok(**dict(args, tip_work=bad))
    at_tip = dict(args, min_confs=1, tip_height=978288, tip_work=block)
    assert v14_finality_ok(**at_tip)
    assert not v14_finality_ok(**dict(at_tip, tip_work=block + 1))
    assert not v14_finality_ok(**dict(at_tip, tip_height=978289))


def test_packaged_vm_receipts():
    contracts = ROOT / "contracts"
    for filename in ("COMPILED_MANIFEST.json", "v14_btc_settled_real_bill.es", "v14_bitcoin_header_relay.es",
                     "V14_BTC_SPV_VM_PROOFS.json", "V17_BATCH_BTC_VM_PROOFS.json"):
        assert (contracts / filename).read_bytes() == (ROOT / "valun_core/package_data" / filename).read_bytes()
    manifest = json.loads((contracts / "COMPILED_MANIFEST.json").read_bytes())["contracts"]
    receipt = json.loads((contracts / "V14_BTC_SPV_VM_PROOFS.json").read_bytes())
    assert receipt["combined"] == {"cases_passed": 34, "cases_total": 34, "adversarial_rejections": 23}
    assert int(receipt["min_work_per_required_successor"]) == V14_WORK_PER_SUCCESSOR
    for key in ("v14_contract", "v14_relay_contract"):
        meta = receipt[key]
        contract = manifest[meta["file"]]
        assert hashlib.sha256((contracts / meta["file"]).read_bytes()).hexdigest() == contract["source_sha256"]
        assert meta["ergo_tree_blake2b256"] == contract["ergo_tree_blake2b256"]
    cases = receipt["finality"]["cases"]
    assert len({c["case"] for c in cases}) == 14
    assert sum(c["adversarial"] for c in cases) == 10
    for c in cases:
        assert c["passed"] and c["cost"] > 0
        assert c["result"] == ("TrivialProp(False)" if c["adversarial"] else "TrivialProp(True)")
    assert {"v14_finality_reject_low_difficulty", "v14_finality_reject_one_unit_short",
            "v14_finality_legacy96_exact_floor", "v14_finality_p2tr_exact_floor"} <= {c["case"] for c in cases}
    staged = receipt["staged"]
    assert staged["cases_total"] == staged["cases_passed"] == len(staged["cases"]) == 34
    assert staged["adversarial_rejections"] == 25
    required = {
        "v14_relay_start_append_resume_across_new_tip": "TrivialProp(True)",
        "v14_relay_reject_stage_expiry_at_71_blocks": "TrivialProp(False)",
        "v14_relay_allow_stage_expiry_at_72_blocks": "TrivialProp(True)",
        "v14_relay_reject_target_eq_1_0x03000001": "TrivialProp(False)",
    }
    by_name = {c["case"]: c for c in staged["cases"]}
    for name, result in required.items():
        assert by_name[name]["passed"]
        assert by_name[name]["result"] == result
    assert manifest["v14_bitcoin_header_relay.es"]["ergo_tree_bytes"] == 2935
    sizes = receipt["sample_serialized_box_bytes"]
    assert sizes["relay_staged"] <= sizes["relay_staged_worst_case"] <= 4096
    for label, check in receipt["serialized_box_vm_checks"].items():
        assert check["bytes"] == sizes[label] and check["result"] == "TrivialProp(True)"
