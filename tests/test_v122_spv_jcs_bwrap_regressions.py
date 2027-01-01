"""Focused regression tests for BUG-SPV-1, F-HIGH-02, and BUG-BWRAP-1."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
import struct
import zlib

import pytest

from valun_core import erc8004_accountability as E8
from valun_core import work_notes as wn
from valun_core.btc_spv import nbits_to_target

REGTEST_NBITS = 0x207FFFFF


def _mine_regtest_header(prev_hash_internal: bytes, merkle_root_internal: bytes, n_time: int) -> tuple[bytes, bytes]:
    target = nbits_to_target(REGTEST_NBITS)
    for nonce in range(1_000_000):
        raw = (
            struct.pack("<I", 0x20000000)
            + prev_hash_internal
            + merkle_root_internal
            + struct.pack("<III", n_time, REGTEST_NBITS, nonce)
        )
        h_int = wn.dbl_sha256(raw)
        if int.from_bytes(h_int[::-1], "big") <= target:
            return raw, h_int
    raise RuntimeError("failed to mine regtest header")


def _make_coinbase(tag: bytes) -> bytes:
    script = b"\x03\x69\x00\x00" + tag
    return (
        struct.pack("<I", 2)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + bytes([len(script)])
        + script
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", 5_000_000_000)
        + b"\x22\x51\x20"
        + b"\x02" * 32
        + struct.pack("<I", 0)
    )


def _build_spv_bundle_on_parent(
    raw_tx_hex: str,
    *,
    parent_hash_internal: bytes,
    btc_height: int,
    base_time: int,
    confs: int,
    cb_tag: bytes,
    timestamps: list[int] | None = None,
) -> tuple[dict, list[str]]:
    stripped = wn.strip_segwit_tx(bytes.fromhex(raw_tx_hex))
    cb_tx = _make_coinbase(cb_tag)
    cb_id = wn.dbl_sha256(cb_tx)
    tx_id = wn.dbl_sha256(stripped)
    tx_br = [cb_id[::-1].hex()]
    cb_br = [tx_id[::-1].hex()]
    mroot = wn.compute_merkle_root(tx_id, 1, tx_br)

    times = timestamps if timestamps is not None else [base_time + i * 600 for i in range(confs)]
    assert len(times) == confs
    hdr0, prev_h = _mine_regtest_header(parent_hash_internal, mroot, times[0])
    headers_hex = [hdr0.hex()]
    for i in range(1, confs):
        chdr, prev_h = _mine_regtest_header(prev_h, hashlib.sha256(cb_tag + bytes([i])).digest(), times[i])
        headers_hex.append(chdr.hex())
    bundle = {
        "raw_tx_hex": raw_tx_hex,
        "tx_index": 1,
        "tx_merkle_branch": tx_br,
        "coinbase_raw_tx_hex": cb_tx.hex(),
        "coinbase_merkle_branch": cb_br,
        "block_header_hex": headers_hex[0],
        "btc_height": btc_height,
        "confirming_headers_hex": headers_hex[1:],
    }
    return bundle, headers_hex


def _setup_ledger_with_pending_settlement(seed: bytes) -> tuple[wn.WorkNoteLedger, wn.BitcoinSettlementTx, str]:
    ledger = wn.WorkNoteLedger(network="regtest")
    ledger.register_agent("Payer", seed=b"payer-" + seed)
    ledger.register_agent("Payee", seed=b"payee-" + seed)
    artifact = b"deliverable-" + seed
    schema = "raw:v1"
    note = ledger.issue_note(
        issuer_id="Payer",
        payee_id="Payee",
        face_sats=4_000,
        predicate_type=wn.PREDICATE_ARTIFACT,
        predicate_terms={
            "expected_artifact_sha256": wn.compute_artifact_sha256(artifact),
            "expected_schema_hash": wn.compute_schema_hash(schema),
            "max_size_bytes": 1024,
        },
        maturity_height=1_935_000,
        maturity_ts=1_797_500_000,
        work_spec="BUG-SPV-1 test note",
    )
    ledger.submit_delivery_proof(
        note.note_id,
        {"artifact_text": artifact.decode("utf-8"), "schema": schema},
        now_ts=1_797_400_000,
    )
    stx = ledger.build_residual_bitcoin_settlement(
        payer_id="Payer",
        payee_id="Payee",
        amount_sats=4_000,
        funding_txid="ab" * 32,
        funding_vout=0,
        funding_amount_sats=10_000,
        fee_sats=500,
        note_ids=[note.note_id],
    )
    return ledger, stx, note.note_id


# ---------------------------------------------------------------------------
# BUG-SPV-1: Canonical relay anchoring & orphan fork rejection (1, 3, 6 blocks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("orphan_depth", [1, 3, 6])
def test_bug_spv_1_rejects_1_3_6_block_orphaned_forks_against_canonical_relay(orphan_depth: int) -> None:
    ledger, stx, nid = _setup_ledger_with_pending_settlement(f"orphan-{orphan_depth}".encode())

    # Mine a canonical regtest chain (heights 100..112) that does NOT contain the attacker's fork.
    prev_h = b"\x00" * 32
    canonical_headers: list[str] = []
    fork_parent_internal = b"\x00" * 32
    base_ts = 1_700_000_000
    for h in range(100, 113):
        hdr, prev_h = _mine_regtest_header(prev_h, hashlib.sha256(f"canon-{h}".encode()).digest(), base_ts + (h - 100) * 600)
        canonical_headers.append(hdr.hex())
        if h == 104:
            fork_parent_internal = prev_h

    anchor_info = ledger.anchor_bitcoin_headers(start_height=100, headers_hex=canonical_headers)
    assert anchor_info["tip_height"] == 112

    # Attacker mines a valid-PoW 1-, 3-, or 6-block orphaned fork starting at height 105 off canonical height 104.
    orphan_spv, _ = _build_spv_bundle_on_parent(
        stx.raw_tx_hex,
        parent_hash_internal=fork_parent_internal,
        btc_height=105,
        base_time=base_ts + 5 * 600 + 7,
        confs=orphan_depth,
        cb_tag=f"orphan-fork-{orphan_depth}".encode(),
    )

    # 1) Direct verify_taproot_spv_inclusion anchored to canonical relay prover must reject.
    with pytest.raises(wn.WorkNoteError) as direct_err:
        wn.verify_taproot_spv_inclusion(
            raw_or_stripped_tx_hex=stx.raw_tx_hex,
            expected_txid=stx.txid,
            tx_index=orphan_spv["tx_index"],
            tx_merkle_branch=orphan_spv["tx_merkle_branch"],
            coinbase_raw_or_stripped_hex=orphan_spv["coinbase_raw_tx_hex"],
            coinbase_merkle_branch=orphan_spv["coinbase_merkle_branch"],
            block_header_hex=orphan_spv["block_header_hex"],
            btc_height=105,
            target_vout=stx.target_vout,
            expected_scriptpubkey_hex=stx.recipient_scriptpubkey_hex,
            expected_amount_sats=stx.amount_sats,
            expected_op_return_tag_hex=stx.op_return_tag_hex,
            confirming_headers_hex=orphan_spv["confirming_headers_hex"],
            min_confs=orphan_depth,
            network="regtest",
            canonical_relay_prover=ledger._btc_relay_prover,
            canonical_relay_digest_hex=anchor_info["relay_digest_hex"],
        )
    assert direct_err.value.error_code == "E_ORPHAN_HEADER"

    # 2) WorkNoteLedger.confirm_bitcoin_settlement must reject the orphaned fork and leave note pending.
    with pytest.raises(wn.WorkNoteError) as ledger_err:
        ledger.confirm_bitcoin_settlement(stx.settlement_id, orphan_spv, min_confs=orphan_depth)
    assert ledger_err.value.error_code == "E_ORPHAN_HEADER"
    assert ledger.get_note(nid).state == wn.STATE_PENDING_BTC_SETTLEMENT


def test_bug_spv_1_accepts_canonical_chain_and_rejects_unanchored_when_required() -> None:
    ledger, stx, nid = _setup_ledger_with_pending_settlement(b"canonical-ok")

    prev_h = b"\x00" * 32
    prefix_headers: list[str] = []
    base_ts = 1_700_000_000
    for h in range(100, 105):
        hdr, prev_h = _mine_regtest_header(prev_h, hashlib.sha256(f"pre-{h}".encode()).digest(), base_ts + (h - 100) * 600)
        prefix_headers.append(hdr.hex())

    spv, tx_headers = _build_spv_bundle_on_parent(
        stx.raw_tx_hex,
        parent_hash_internal=prev_h,
        btc_height=105,
        base_time=base_ts + 5 * 600,
        confs=6,
        cb_tag=b"canon-tx-block",
    )

    # Unanchored verification fails closed when require_canonical_anchor=True.
    with pytest.raises(wn.WorkNoteError) as unanchored_err:
        ledger.confirm_bitcoin_settlement(stx.settlement_id, spv, min_confs=6, require_canonical_anchor=True)
    assert unanchored_err.value.error_code == "E_UNANCHORED_SPV"

    # Once anchored to the canonical chain containing blocks 100..110, confirmation succeeds cleanly.
    ledger.anchor_bitcoin_headers(start_height=100, headers_hex=prefix_headers + tx_headers)
    receipt = ledger.confirm_bitcoin_settlement(stx.settlement_id, spv, min_confs=6)
    assert receipt["spv"]["verified"] is True
    assert receipt["spv"]["confirmations"] == 6
    assert ledger.get_note(nid).state == wn.STATE_SETTLED_BTC


def test_bug_spv_1_enforces_mtp_across_networks_without_breaking_valid_regtest() -> None:
    ledger, stx, _nid = _setup_ledger_with_pending_settlement(b"mtp-check")

    # 1) Valid regtest burst: 5 blocks in the same wall-clock second, 6th block bumps +1s (as bitcoind does).
    valid_burst_spv, _ = _build_spv_bundle_on_parent(
        stx.raw_tx_hex,
        parent_hash_internal=b"\x00" * 32,
        btc_height=105,
        base_time=1_700_000_000,
        confs=6,
        cb_tag=b"mtp-valid-burst",
        timestamps=[1_700_000_000, 1_700_000_000, 1_700_000_000, 1_700_000_000, 1_700_000_000, 1_700_000_001],
    )
    res = wn.verify_taproot_spv_inclusion(
        raw_or_stripped_tx_hex=stx.raw_tx_hex,
        expected_txid=stx.txid,
        tx_index=valid_burst_spv["tx_index"],
        tx_merkle_branch=valid_burst_spv["tx_merkle_branch"],
        coinbase_raw_or_stripped_hex=valid_burst_spv["coinbase_raw_tx_hex"],
        coinbase_merkle_branch=valid_burst_spv["coinbase_merkle_branch"],
        block_header_hex=valid_burst_spv["block_header_hex"],
        btc_height=105,
        target_vout=stx.target_vout,
        expected_scriptpubkey_hex=stx.recipient_scriptpubkey_hex,
        expected_amount_sats=stx.amount_sats,
        expected_op_return_tag_hex=stx.op_return_tag_hex,
        confirming_headers_hex=valid_burst_spv["confirming_headers_hex"],
        min_confs=6,
        network="regtest",
    )
    assert res["verified"] is True

    # 2) Regtest backwards timestamp regression below partial median must fail with E_MTP.
    backwards_spv, _ = _build_spv_bundle_on_parent(
        stx.raw_tx_hex,
        parent_hash_internal=b"\x00" * 32,
        btc_height=105,
        base_time=1_700_000_000,
        confs=2,
        cb_tag=b"mtp-backwards",
        timestamps=[1_700_000_000, 1_699_999_999],
    )
    with pytest.raises(wn.WorkNoteError) as err_back:
        wn.verify_taproot_spv_inclusion(
            raw_or_stripped_tx_hex=stx.raw_tx_hex,
            expected_txid=stx.txid,
            tx_index=backwards_spv["tx_index"],
            tx_merkle_branch=backwards_spv["tx_merkle_branch"],
            coinbase_raw_or_stripped_hex=backwards_spv["coinbase_raw_tx_hex"],
            coinbase_merkle_branch=backwards_spv["coinbase_merkle_branch"],
            block_header_hex=backwards_spv["block_header_hex"],
            btc_height=105,
            target_vout=stx.target_vout,
            expected_scriptpubkey_hex=stx.recipient_scriptpubkey_hex,
            expected_amount_sats=stx.amount_sats,
            expected_op_return_tag_hex=stx.op_return_tag_hex,
            confirming_headers_hex=backwards_spv["confirming_headers_hex"],
            min_confs=2,
            network="regtest",
        )
    assert err_back.value.error_code == "E_MTP"

    # 3) Regtest 7 blocks stuck at identical timestamp violates BIP-113 11-block MTP and fails with E_MTP.
    plateau_spv, _ = _build_spv_bundle_on_parent(
        stx.raw_tx_hex,
        parent_hash_internal=b"\x00" * 32,
        btc_height=105,
        base_time=1_700_000_000,
        confs=7,
        cb_tag=b"mtp-plateau",
        timestamps=[1_700_000_000] * 7,
    )
    with pytest.raises(wn.WorkNoteError) as err_plateau:
        wn.verify_taproot_spv_inclusion(
            raw_or_stripped_tx_hex=stx.raw_tx_hex,
            expected_txid=stx.txid,
            tx_index=plateau_spv["tx_index"],
            tx_merkle_branch=plateau_spv["tx_merkle_branch"],
            coinbase_raw_or_stripped_hex=plateau_spv["coinbase_raw_tx_hex"],
            coinbase_merkle_branch=plateau_spv["coinbase_merkle_branch"],
            block_header_hex=plateau_spv["block_header_hex"],
            btc_height=105,
            target_vout=stx.target_vout,
            expected_scriptpubkey_hex=stx.recipient_scriptpubkey_hex,
            expected_amount_sats=stx.amount_sats,
            expected_op_return_tag_hex=stx.op_return_tag_hex,
            confirming_headers_hex=plateau_spv["confirming_headers_hex"],
            min_confs=7,
            network="regtest",
        )
    assert err_plateau.value.error_code == "E_MTP"


# ---------------------------------------------------------------------------
# F-HIGH-02: Canonical JCS byte equality inside v1z. / v1j. proof fragments
# ---------------------------------------------------------------------------


def _raw_deflate_b64u(raw: bytes) -> str:
    comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15, memLevel=9)
    z = comp.compress(raw) + comp.flush()
    return base64.urlsafe_b64encode(z).decode("ascii").rstrip("=")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_f_high_02_decode_proof_fragment_enforces_canonical_jcs_bytes() -> None:
    canonical_raw = b'{"a":1,"b":"ok"}'
    assert E8.decode_proof_fragment("#proof=v1z." + _raw_deflate_b64u(canonical_raw)) == {"a": 1, "b": "ok"}
    assert E8.decode_proof_fragment("#proof=v1j." + _b64u(canonical_raw)) == {"a": 1, "b": "ok"}

    non_canonical_variants = [
        b'{"b":"ok","a":1}',          # unsorted keys
        b'{"a": 1, "b": "ok"}',       # extra spaces
        b'{"a":1,"b":"ok"}\n',        # trailing newline
        b'{"\\u0061":1,"b":"ok"}',    # non-canonical unicode escape
    ]
    for variant in non_canonical_variants:
        for frag in (
            "#proof=v1z." + _raw_deflate_b64u(variant),
            "#proof=v1j." + _b64u(variant),
        ):
            with pytest.raises(E8.Erc8004AccountabilityError) as exc_info:
                E8.decode_proof_fragment(frag)
            assert exc_info.value.code == "E_JSON_FORMAT"


# ---------------------------------------------------------------------------
# BUG-BWRAP-1: SECURITY.md valun_cage.sh flags include --unshare-user before --disable-userns
# ---------------------------------------------------------------------------


def test_bug_bwrap_1_security_md_includes_unshare_user_before_disable_userns() -> None:
    sec_md = (Path(__file__).resolve().parents[1] / "SECURITY.md").read_text(encoding="utf-8")
    assert "--unshare-all --unshare-user --disable-userns --cap-drop ALL --clearenv" in sec_md
