"""Generate and independently verify all 20 canonical JSON/CBOR/hex Celaut `#265` + `#711` golden vectors.

Usage:
    python integrations/celaut/export_golden_vectors.py
    python integrations/celaut/export_golden_vectors.py --verify-only

Covers:
- F01..F10: Celaut `#265` (`basis_credit_v1`) tracker-based credit notes, exact rational MU metering,
  upstream 80-byte `basis-tracker` Schnorr signatures, credit limit enforcement, replay & restart recovery.
- F11..F17: Celaut `#711` (`ergo_prepaid_v1`) bilateral prepaid collateral channels (`V03C`),
  single-spend payee-signed redemption blocking stale-voucher griefing, expiry/refund windows.
- F18..F20: Cross-adapter isolation & raw-signature replay rejection even when
  `tracker_nft_id == opening_box_id` (Ergo EIP-4 boxId == tokenId collision).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from valun_core.cbor import (  # noqa: E402
    RefKind,
    TypedRef33,
    blake2b256,
    cbor_encode,
    domain_hash_cbor,
)
from valun_core.celaut_adapters import (  # noqa: E402
    BASIS_ADAPTER_KIND,
    PREPAID_ADAPTER_KIND,
    BasisCreditAdapter,
    BasisCreditNote,
    CelautAdapterError,
    ChannelRedemptionClaim,
    ErgoPrepaidChannelAdapter,
    MeterSnapshot,
    MuMeterSchedule,
    PrepaidChannelVoucher,
)
from valun_core.schnorr import (  # noqa: E402
    KeyPair,
    compute_challenge,
    is_ergoscript_positive_be32,
    schnorr_verify,
)

DEFAULT_OUT = Path(__file__).resolve().parent / "celaut_265_711_golden_vectors.json"
MANIFEST_PATH = REPO_ROOT / "contracts" / "COMPILED_MANIFEST.json"

NETWORK_ID = "ergo-mainnet"
ERG_ASSET = b"\x00" * 32


def _basis_note_cbor(note: BasisCreditNote) -> bytes:
    return cbor_encode(
        {
            0: note.adapter_kind,
            1: note.network_id,
            2: note.tracker_ref.to_bytes(),
            3: note.issuer_pubkey,
            4: note.creditor_pubkey,
            5: note.asset_id,
            6: note.session_epoch,
            7: note.cumulative_mu,
            8: note.cumulative_debt,
            9: note.timestamp_ms,
            10: note.token_id,
        }
    )


def _voucher_cbor(v: PrepaidChannelVoucher) -> bytes:
    return cbor_encode(
        {
            0: v.adapter_kind,
            1: v.network_id,
            2: v.channel_ref.to_bytes(),
            3: v.payer_pubkey,
            4: v.payee_pubkey,
            5: v.asset_id,
            6: v.session_epoch,
            7: v.cumulative_mu,
            8: v.cumulative_amount,
            9: v.expiry_height,
        }
    )


def _sig_ergoscript_check(sig: bytes, msg: bytes, pubkey: bytes) -> dict[str, bool]:
    if len(sig) != 65:
        return {"valid": False, "z_positive": False, "e_positive": False}
    a_bytes = sig[:33]
    z_bytes = sig[33:65]
    e_bytes = compute_challenge(a_bytes, msg, pubkey)
    return {
        "valid": schnorr_verify(sig, msg, pubkey),
        "z_positive": is_ergoscript_positive_be32(z_bytes),
        "e_positive": is_ergoscript_positive_be32(e_bytes),
    }


def _serialize_basis_note(note: BasisCreditNote) -> dict[str, Any]:
    digest = note.signing_digest()
    upstream_msg = note.upstream_basis_message()
    sig_check = _sig_ergoscript_check(note.issuer_signature, digest, note.issuer_pubkey)
    upstream_check = (
        _sig_ergoscript_check(note.upstream_basis_signature, upstream_msg, note.issuer_pubkey)
        if note.upstream_basis_signature is not None
        else None
    )
    return {
        "instrument_type": "BasisCreditNote",
        "adapter_kind": note.adapter_kind,
        "domain_tag": "valun/celaut/basis-credit/v1",
        "network_id": note.network_id,
        "tracker_ref_hex": note.tracker_ref.to_hex(),
        "issuer_pubkey_hex": note.issuer_pubkey.hex(),
        "creditor_pubkey_hex": note.creditor_pubkey.hex(),
        "asset_id_hex": note.asset_id.hex(),
        "token_id_hex": note.token_id.hex() if note.token_id is not None else None,
        "session_epoch": note.session_epoch,
        "cumulative_mu": note.cumulative_mu,
        "cumulative_debt": note.cumulative_debt,
        "timestamp_ms": note.timestamp_ms,
        "cbor_hex": _basis_note_cbor(note).hex(),
        "signing_digest_hex": digest.hex(),
        "issuer_signature_hex": note.issuer_signature.hex(),
        "issuer_signature_check": sig_check,
        "upstream_basis_message_hex": upstream_msg.hex(),
        "upstream_basis_signature_hex": (
            note.upstream_basis_signature.hex() if note.upstream_basis_signature is not None else None
        ),
        "upstream_basis_signature_check": upstream_check,
    }


def _deserialize_basis_note(d: dict[str, Any]) -> BasisCreditNote:
    return BasisCreditNote(
        network_id=d["network_id"],
        tracker_ref=TypedRef33.from_bytes(bytes.fromhex(d["tracker_ref_hex"]), expected_kind=RefKind.TRACKER),
        issuer_pubkey=bytes.fromhex(d["issuer_pubkey_hex"]),
        creditor_pubkey=bytes.fromhex(d["creditor_pubkey_hex"]),
        asset_id=bytes.fromhex(d["asset_id_hex"]),
        session_epoch=d["session_epoch"],
        cumulative_mu=d["cumulative_mu"],
        cumulative_debt=d["cumulative_debt"],
        timestamp_ms=d["timestamp_ms"],
        issuer_signature=bytes.fromhex(d["issuer_signature_hex"]),
        token_id=bytes.fromhex(d["token_id_hex"]) if d["token_id_hex"] is not None else None,
        upstream_basis_signature=(
            bytes.fromhex(d["upstream_basis_signature_hex"])
            if d["upstream_basis_signature_hex"] is not None
            else None
        ),
        adapter_kind=d["adapter_kind"],
    )


def _serialize_voucher(v: PrepaidChannelVoucher) -> dict[str, Any]:
    digest = v.signing_digest()
    sig_check = _sig_ergoscript_check(v.payer_signature, digest, v.payer_pubkey)
    return {
        "instrument_type": "PrepaidChannelVoucher",
        "adapter_kind": v.adapter_kind,
        "domain_tag": "valun/celaut/ergo-prepaid/v1",
        "network_id": v.network_id,
        "channel_ref_hex": v.channel_ref.to_hex(),
        "payer_pubkey_hex": v.payer_pubkey.hex(),
        "payee_pubkey_hex": v.payee_pubkey.hex(),
        "asset_id_hex": v.asset_id.hex(),
        "session_epoch": v.session_epoch,
        "cumulative_mu": v.cumulative_mu,
        "cumulative_amount": v.cumulative_amount,
        "expiry_height": v.expiry_height,
        "cbor_hex": _voucher_cbor(v).hex(),
        "signing_digest_hex": digest.hex(),
        "payer_signature_hex": v.payer_signature.hex(),
        "payer_signature_check": sig_check,
    }


def _deserialize_voucher(d: dict[str, Any]) -> PrepaidChannelVoucher:
    return PrepaidChannelVoucher(
        network_id=d["network_id"],
        channel_ref=TypedRef33.from_bytes(bytes.fromhex(d["channel_ref_hex"]), expected_kind=RefKind.CHANNEL),
        payer_pubkey=bytes.fromhex(d["payer_pubkey_hex"]),
        payee_pubkey=bytes.fromhex(d["payee_pubkey_hex"]),
        asset_id=bytes.fromhex(d["asset_id_hex"]),
        session_epoch=d["session_epoch"],
        cumulative_mu=d["cumulative_mu"],
        cumulative_amount=d["cumulative_amount"],
        expiry_height=d["expiry_height"],
        payer_signature=bytes.fromhex(d["payer_signature_hex"]),
        adapter_kind=d["adapter_kind"],
    )


def _serialize_claim(claim: ChannelRedemptionClaim) -> dict[str, Any]:
    rdigest = claim.redemption_digest()
    payee_check = _sig_ergoscript_check(claim.payee_signature, rdigest, claim.voucher.payee_pubkey)
    return {
        "instrument_type": "ChannelRedemptionClaim",
        "domain_tag": "valun/celaut/ergo-prepaid-redeem/v1",
        "claim_height": claim.claim_height,
        "redemption_cbor_hex": cbor_encode([claim.voucher.signing_digest(), claim.claim_height]).hex(),
        "redemption_digest_hex": rdigest.hex(),
        "payee_signature_hex": claim.payee_signature.hex(),
        "payee_signature_check": payee_check,
        "voucher": _serialize_voucher(claim.voucher),
    }


def _deserialize_claim(d: dict[str, Any]) -> ChannelRedemptionClaim:
    return ChannelRedemptionClaim(
        voucher=_deserialize_voucher(d["voucher"]),
        claim_height=d["claim_height"],
        payee_signature=bytes.fromhex(d["payee_signature_hex"]),
    )


def _fresh_adapters(
    payer: KeyPair,
    payee: KeyPair,
    tracker_ref: TypedRef33,
    channel_ref: TypedRef33,
    sched: MuMeterSchedule,
) -> tuple[BasisCreditAdapter, ErgoPrepaidChannelAdapter]:
    basis = BasisCreditAdapter(
        network_id=NETWORK_ID,
        tracker_ref=tracker_ref,
        issuer_pubkey=payer.pubkey,
        creditor_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        credit_limit=10_000,
        schedule=sched,
        session_epoch=1,
    )
    chan = ErgoPrepaidChannelAdapter(
        network_id=NETWORK_ID,
        channel_ref=channel_ref,
        payer_pubkey=payer.pubkey,
        payee_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        capacity=5_000,
        opening_height=1_000,
        expiry_height=2_000,
        schedule=sched,
        session_epoch=1,
    )
    return basis, chan


def generate_golden_vectors() -> dict[str, Any]:
    """Build all 20 deterministic golden vectors (F01..F20) directly from `valun_core.celaut_adapters`."""
    payer = KeyPair.from_seed(b"celaut-payer")
    payee = KeyPair.from_seed(b"celaut-payee")
    attacker = KeyPair.from_seed(b"celaut-attacker")

    # Deliberately reuse identical raw 32B ID to prove EIP-4 boxId==tokenId domain separation
    shared_raw_32 = blake2b256(b"eip4-colliding-box-and-tracker-nft-id")
    tracker_ref = TypedRef33(RefKind.TRACKER, shared_raw_32)
    channel_ref = TypedRef33(RefKind.CHANNEL, shared_raw_32)
    sched = MuMeterSchedule(price_num=7, price_den=3)

    v03c_manifest = None
    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        v03c_entry = manifest.get("contracts", {}).get("v03c_prepaid_channel.es")
        if v03c_entry:
            v03c_manifest = {
                "compiler": manifest.get("compiler"),
                "file": v03c_entry["file"],
                "source_sha256": v03c_entry["source_sha256"],
                "ergo_tree_bytes": v03c_entry["ergo_tree_bytes"],
                "ergo_tree_blake2b256": v03c_entry["ergo_tree_blake2b256"],
                "p2s_address": v03c_entry["p2s_address"],
            }

    vectors: list[dict[str, Any]] = []

    def _new() -> tuple[BasisCreditAdapter, ErgoPrepaidChannelAdapter]:
        return _fresh_adapters(payer, payee, tracker_ref, channel_ref, sched)

    # F01: Basis #265 exact rational MU metering + upstream Basis signature
    basis, _ = _new()
    n1 = basis.create_signed_note(payer, cumulative_mu=300, timestamp_ms=10_000)
    d1 = basis.accept_instrument(n1)
    n2 = basis.create_signed_note(payer, cumulative_mu=301, timestamp_ms=10_500)
    d2 = basis.accept_instrument(n2)
    vectors.append(
        {
            "id": "F01",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis rational MU metering and upstream 80-byte signature",
            "expected_outcome": "ACCEPT",
            "steps": [
                {"action": "basis_accept", "instrument": _serialize_basis_note(n1), "expect_outcome": "ACCEPT", "expect_delta": d1},
                {"action": "basis_accept", "instrument": _serialize_basis_note(n2), "expect_outcome": "ACCEPT", "expect_delta": d2},
            ],
            "final_state": {"cumulative_mu": basis.cumulative_mu, "cumulative_debt": basis.cumulative_debt},
        }
    )

    # F02: Basis #265 idempotent duplicate reading (delta == 0)
    basis, _ = _new()
    n1 = basis.create_signed_note(payer, cumulative_mu=600, timestamp_ms=10_000)
    d1 = basis.accept_instrument(n1)
    d2 = basis.accept_instrument(n1)
    vectors.append(
        {
            "id": "F02",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis idempotent duplicate meter reading yields zero delta",
            "expected_outcome": "ACCEPT",
            "steps": [
                {"action": "basis_accept", "instrument": _serialize_basis_note(n1), "expect_outcome": "ACCEPT", "expect_delta": d1},
                {"action": "basis_accept", "instrument": _serialize_basis_note(n1), "expect_outcome": "ACCEPT", "expect_delta": d2},
            ],
            "final_state": {"cumulative_mu": basis.cumulative_mu, "cumulative_debt": basis.cumulative_debt},
        }
    )

    # F03: Basis #265 decreasing cumulative MU rejected
    basis, _ = _new()
    n1 = basis.create_signed_note(payer, cumulative_mu=600, timestamp_ms=10_000)
    d1 = basis.accept_instrument(n1)
    n_dec = basis.create_signed_note(payer, cumulative_mu=599, timestamp_ms=10_100)
    vectors.append(
        {
            "id": "F03",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis rejects decreasing cumulative MU",
            "expected_outcome": "REJECT",
            "steps": [
                {"action": "basis_accept", "instrument": _serialize_basis_note(n1), "expect_outcome": "ACCEPT", "expect_delta": d1},
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(n_dec),
                    "expect_outcome": "REJECT",
                    "expect_error": "decreasing cumulative_mu",
                },
            ],
            "final_state": {"cumulative_mu": basis.cumulative_mu, "cumulative_debt": basis.cumulative_debt},
        }
    )

    # F04: Basis #265 metering mismatch rejected
    basis, _ = _new()
    bad_u = BasisCreditNote(
        network_id=NETWORK_ID,
        tracker_ref=tracker_ref,
        issuer_pubkey=payer.pubkey,
        creditor_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        session_epoch=1,
        cumulative_mu=300,
        cumulative_debt=699,
        timestamp_ms=10_000,
    )
    bad_note = BasisCreditNote(**{**bad_u.__dict__, "issuer_signature": payer.sign(bad_u.signing_digest())})
    vectors.append(
        {
            "id": "F04",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis rejects cumulative_debt != floor(M * p / q)",
            "expected_outcome": "REJECT",
            "steps": [
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(bad_note),
                    "expect_outcome": "REJECT",
                    "expect_error": "metering mismatch",
                }
            ],
            "final_state": {"cumulative_mu": 0, "cumulative_debt": 0},
        }
    )

    # F05: Basis #265 stale session_epoch rejected
    basis, _ = _new()
    n_ep2 = basis.create_signed_note(payer, cumulative_mu=300, timestamp_ms=10_000, session_epoch=2)
    d1 = basis.accept_instrument(n_ep2)
    n_stale = basis.create_signed_note(payer, cumulative_mu=600, timestamp_ms=11_000, session_epoch=1)
    vectors.append(
        {
            "id": "F05",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis rejects stale session_epoch rollback",
            "expected_outcome": "REJECT",
            "steps": [
                {"action": "basis_accept", "instrument": _serialize_basis_note(n_ep2), "expect_outcome": "ACCEPT", "expect_delta": d1},
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(n_stale),
                    "expect_outcome": "REJECT",
                    "expect_error": "stale session_epoch",
                },
            ],
            "final_state": {"cumulative_mu": basis.cumulative_mu, "cumulative_debt": basis.cumulative_debt, "session_epoch": basis.session_epoch},
        }
    )

    # F06: Basis #265 peer credit limit exceeded
    basis, _ = _new()
    n_over = basis.create_signed_note(payer, cumulative_mu=4_500, timestamp_ms=10_000)
    vectors.append(
        {
            "id": "F06",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis enforces peer credit_limit ceiling",
            "expected_outcome": "REJECT",
            "steps": [
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(n_over),
                    "expect_outcome": "REJECT",
                    "expect_error": "credit limit exceeded",
                }
            ],
            "final_state": {"cumulative_mu": 0, "cumulative_debt": 0},
        }
    )

    # F07: Basis #265 wrong tracker_ref rejected
    other_tracker = TypedRef33(RefKind.TRACKER, blake2b256(b"other-tracker"))
    u_wrong = BasisCreditNote(
        network_id=NETWORK_ID,
        tracker_ref=other_tracker,
        issuer_pubkey=payer.pubkey,
        creditor_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        session_epoch=1,
        cumulative_mu=300,
        cumulative_debt=700,
        timestamp_ms=10_000,
    )
    n_wrong = BasisCreditNote(**{**u_wrong.__dict__, "issuer_signature": payer.sign(u_wrong.signing_digest())})
    vectors.append(
        {
            "id": "F07",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis rejects mismatched tracker_ref",
            "expected_outcome": "REJECT",
            "steps": [
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(n_wrong),
                    "expect_outcome": "REJECT",
                    "expect_error": "tracker_ref mismatch",
                }
            ],
            "final_state": {"cumulative_mu": 0, "cumulative_debt": 0},
        }
    )

    # F08: Basis #265 forged attacker signature rejected
    u_forged = BasisCreditNote(
        network_id=NETWORK_ID,
        tracker_ref=tracker_ref,
        issuer_pubkey=payer.pubkey,
        creditor_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        session_epoch=1,
        cumulative_mu=300,
        cumulative_debt=700,
        timestamp_ms=10_000,
    )
    n_forged = BasisCreditNote(
        **{**u_forged.__dict__, "issuer_signature": attacker.sign(u_forged.signing_digest())}
    )
    vectors.append(
        {
            "id": "F08",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis rejects forged issuer Schnorr signature",
            "expected_outcome": "REJECT",
            "steps": [
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(n_forged),
                    "expect_outcome": "REJECT",
                    "expect_error": "invalid issuer Schnorr signature",
                }
            ],
            "final_state": {"cumulative_mu": 0, "cumulative_debt": 0},
        }
    )

    # F09: Basis #265 cross-network replay rejected
    u_net = BasisCreditNote(
        network_id="ergo-testnet",
        tracker_ref=tracker_ref,
        issuer_pubkey=payer.pubkey,
        creditor_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        session_epoch=1,
        cumulative_mu=300,
        cumulative_debt=700,
        timestamp_ms=10_000,
    )
    n_net = BasisCreditNote(**{**u_net.__dict__, "issuer_signature": payer.sign(u_net.signing_digest())})
    vectors.append(
        {
            "id": "F09",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis rejects cross-network replay (ergo-testnet -> ergo-mainnet)",
            "expected_outcome": "REJECT",
            "steps": [
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(n_net),
                    "expect_outcome": "REJECT",
                    "expect_error": "network_id mismatch",
                }
            ],
            "final_state": {"cumulative_mu": 0, "cumulative_debt": 0},
        }
    )

    # F10: Basis #265 durable snapshot restart recovery blocks earlier MU replay & accepts next MU
    basis, _ = _new()
    n1 = basis.create_signed_note(payer, cumulative_mu=900, timestamp_ms=10_000)
    d1 = basis.accept_instrument(n1)
    snap = basis.export_snapshot()
    restarted, _ = _new()
    restarted.restore_snapshot(snap)
    n_old = restarted.create_signed_note(payer, cumulative_mu=600, timestamp_ms=11_000)
    n_next = restarted.create_signed_note(payer, cumulative_mu=1_200, timestamp_ms=12_000)
    d_next = restarted.accept_instrument(n_next)
    vectors.append(
        {
            "id": "F10",
            "issue": "#265",
            "adapter_kind": BASIS_ADAPTER_KIND,
            "title": "Basis durable MeterSnapshot restart recovery blocks stale MU and advances",
            "expected_outcome": "ACCEPT",
            "steps": [
                {"action": "basis_accept", "instrument": _serialize_basis_note(n1), "expect_outcome": "ACCEPT", "expect_delta": d1},
                {
                    "action": "basis_restart_from_snapshot",
                    "snapshot": {
                        "session_epoch": snap.session_epoch,
                        "cumulative_mu": snap.cumulative_mu,
                        "cumulative_charge": snap.cumulative_charge,
                    },
                    "expect_outcome": "ACCEPT",
                },
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(n_old),
                    "expect_outcome": "REJECT",
                    "expect_error": "decreasing cumulative_mu",
                },
                {"action": "basis_accept", "instrument": _serialize_basis_note(n_next), "expect_outcome": "ACCEPT", "expect_delta": d_next},
            ],
            "final_state": {"cumulative_mu": restarted.cumulative_mu, "cumulative_debt": restarted.cumulative_debt},
        }
    )

    # F11: Prepaid Channel #711 valid metered vouchers & terminal payee-signed redemption
    _, chan = _new()
    v1 = chan.create_signed_voucher(payer, cumulative_mu=300)
    dv1 = chan.accept_instrument(v1, current_height=1_100)
    v2 = chan.create_signed_voucher(payer, cumulative_mu=600)
    dv2 = chan.accept_instrument(v2, current_height=1_200)
    claim = chan.create_redemption_claim(payee, v2, claim_height=1_500)
    payout, change = chan.redeem_channel(claim, current_height=1_500)
    vectors.append(
        {
            "id": "F11",
            "issue": "#711",
            "adapter_kind": PREPAID_ADAPTER_KIND,
            "title": "Prepaid channel rational MU vouchers and terminal payee-signed redemption",
            "expected_outcome": "ACCEPT",
            "steps": [
                {"action": "channel_accept", "current_height": 1_100, "instrument": _serialize_voucher(v1), "expect_outcome": "ACCEPT", "expect_delta": dv1},
                {"action": "channel_accept", "current_height": 1_200, "instrument": _serialize_voucher(v2), "expect_outcome": "ACCEPT", "expect_delta": dv2},
                {
                    "action": "channel_redeem",
                    "current_height": 1_500,
                    "claim": _serialize_claim(claim),
                    "expect_outcome": "ACCEPT",
                    "expect_payout": payout,
                    "expect_change": change,
                },
            ],
            "final_state": {"closed": chan.closed, "close_mode": chan.close_mode, "settled_payee_amount": payout, "refunded_payer_amount": change},
        }
    )

    # F12: Prepaid Channel #711 duplicate voucher yields zero increment
    _, chan = _new()
    v1 = chan.create_signed_voucher(payer, cumulative_mu=300)
    dv1 = chan.accept_instrument(v1, current_height=1_100)
    dv2 = chan.accept_instrument(v1, current_height=1_105)
    vectors.append(
        {
            "id": "F12",
            "issue": "#711",
            "adapter_kind": PREPAID_ADAPTER_KIND,
            "title": "Prepaid channel idempotent duplicate voucher yields zero delta",
            "expected_outcome": "ACCEPT",
            "steps": [
                {"action": "channel_accept", "current_height": 1_100, "instrument": _serialize_voucher(v1), "expect_outcome": "ACCEPT", "expect_delta": dv1},
                {"action": "channel_accept", "current_height": 1_105, "instrument": _serialize_voucher(v1), "expect_outcome": "ACCEPT", "expect_delta": dv2},
            ],
            "final_state": {"cumulative_mu": chan.cumulative_mu, "cumulative_amount": chan.cumulative_amount},
        }
    )

    # F13: Prepaid Channel #711 capacity ceiling enforced
    _, chan = _new()
    v_over = chan.create_signed_voucher(payer, cumulative_mu=3_000)
    vectors.append(
        {
            "id": "F13",
            "issue": "#711",
            "adapter_kind": PREPAID_ADAPTER_KIND,
            "title": "Prepaid channel enforces collateral capacity ceiling",
            "expected_outcome": "REJECT",
            "steps": [
                {
                    "action": "channel_accept",
                    "current_height": 1_100,
                    "instrument": _serialize_voucher(v_over),
                    "expect_outcome": "REJECT",
                    "expect_error": "capacity exceeded",
                }
            ],
            "final_state": {"cumulative_mu": 0, "cumulative_amount": 0},
        }
    )

    # F14: Prepaid Channel #711 decreasing MU & stale session_epoch rejected
    _, chan = _new()
    v1 = chan.create_signed_voucher(payer, cumulative_mu=600, session_epoch=2)
    dv1 = chan.accept_instrument(v1, current_height=1_100)
    v_dec = chan.create_signed_voucher(payer, cumulative_mu=300, session_epoch=2)
    v_stale = chan.create_signed_voucher(payer, cumulative_mu=900, session_epoch=1)
    vectors.append(
        {
            "id": "F14",
            "issue": "#711",
            "adapter_kind": PREPAID_ADAPTER_KIND,
            "title": "Prepaid channel rejects decreasing MU and stale session_epoch",
            "expected_outcome": "REJECT",
            "steps": [
                {"action": "channel_accept", "current_height": 1_100, "instrument": _serialize_voucher(v1), "expect_outcome": "ACCEPT", "expect_delta": dv1},
                {"action": "channel_accept", "current_height": 1_110, "instrument": _serialize_voucher(v_dec), "expect_outcome": "REJECT", "expect_error": "decreasing cumulative_mu"},
                {"action": "channel_accept", "current_height": 1_110, "instrument": _serialize_voucher(v_stale), "expect_outcome": "REJECT", "expect_error": "stale session_epoch"},
            ],
            "final_state": {"cumulative_mu": chan.cumulative_mu, "cumulative_amount": chan.cumulative_amount, "session_epoch": chan.session_epoch},
        }
    )

    # F15: Prepaid Channel #711 expiry_height boundary (redeem blocked >= expiry; refund blocked < expiry, succeeds == expiry)
    _, chan = _new()
    v1 = chan.create_signed_voucher(payer, cumulative_mu=300)
    dv1 = chan.accept_instrument(v1, current_height=1_100)
    late_claim = chan.create_redemption_claim(payee, v1, claim_height=2_000)
    early_ref_digest = domain_hash_cbor(
        "valun/celaut/ergo-prepaid-refund/v1", [NETWORK_ID, channel_ref.to_bytes(), 2_000, 1_999]
    )
    early_ref_sig = payer.sign(early_ref_digest)
    ok_ref_digest = domain_hash_cbor(
        "valun/celaut/ergo-prepaid-refund/v1", [NETWORK_ID, channel_ref.to_bytes(), 2_000, 2_000]
    )
    ok_ref_sig = payer.sign(ok_ref_digest)
    refunded = chan.refund_expired_channel(current_height=2_000, payer_refund_signature=ok_ref_sig)
    vectors.append(
        {
            "id": "F15",
            "issue": "#711",
            "adapter_kind": PREPAID_ADAPTER_KIND,
            "title": "Prepaid channel strict expiry height boundary for redeem vs post-expiry payer refund",
            "expected_outcome": "ACCEPT",
            "steps": [
                {"action": "channel_accept", "current_height": 1_100, "instrument": _serialize_voucher(v1), "expect_outcome": "ACCEPT", "expect_delta": dv1},
                {"action": "channel_redeem", "current_height": 2_000, "claim": _serialize_claim(late_claim), "expect_outcome": "REJECT", "expect_error": "expiry_height"},
                {
                    "action": "channel_refund",
                    "current_height": 1_999,
                    "refund_digest_hex": early_ref_digest.hex(),
                    "payer_refund_signature_hex": early_ref_sig.hex(),
                    "payer_refund_signature_check": _sig_ergoscript_check(early_ref_sig, early_ref_digest, payer.pubkey),
                    "expect_outcome": "REJECT",
                    "expect_error": "before expiry_height",
                },
                {
                    "action": "channel_refund",
                    "current_height": 2_000,
                    "refund_digest_hex": ok_ref_digest.hex(),
                    "payer_refund_signature_hex": ok_ref_sig.hex(),
                    "payer_refund_signature_check": _sig_ergoscript_check(ok_ref_sig, ok_ref_digest, payer.pubkey),
                    "expect_outcome": "ACCEPT",
                    "expect_refund": refunded,
                },
            ],
            "final_state": {"closed": chan.closed, "close_mode": chan.close_mode, "refunded_payer_amount": refunded},
        }
    )

    # F16: Prepaid Channel #711 (V03C) stale-voucher griefing blocked by mandatory proveDlog(payee)
    _, chan = _new()
    v_old = chan.create_signed_voucher(payer, cumulative_mu=300)
    v_new = chan.create_signed_voucher(payer, cumulative_mu=900)
    d_old = chan.accept_instrument(v_old, current_height=1_100)
    d_new = chan.accept_instrument(v_new, current_height=1_200)
    unsigned_grief = ChannelRedemptionClaim(voucher=v_new, claim_height=1_300, payee_signature=b"")
    payer_forged_grief = ChannelRedemptionClaim(
        voucher=v_new,
        claim_height=1_300,
        payee_signature=payer.sign(unsigned_grief.redemption_digest()),
    )
    stale_claim = chan.create_redemption_claim(payee, v_old, claim_height=1_300)
    vectors.append(
        {
            "id": "F16",
            "issue": "#711",
            "adapter_kind": PREPAID_ADAPTER_KIND,
            "title": "V03C blocks third-party/payer stale-voucher griefing via mandatory payee Schnorr signature",
            "expected_outcome": "REJECT",
            "steps": [
                {"action": "channel_accept", "current_height": 1_100, "instrument": _serialize_voucher(v_old), "expect_outcome": "ACCEPT", "expect_delta": d_old},
                {"action": "channel_accept", "current_height": 1_200, "instrument": _serialize_voucher(v_new), "expect_outcome": "ACCEPT", "expect_delta": d_new},
                {"action": "channel_redeem", "current_height": 1_300, "claim": _serialize_claim(unsigned_grief), "expect_outcome": "REJECT", "expect_error": "payee signature"},
                {"action": "channel_redeem", "current_height": 1_300, "claim": _serialize_claim(payer_forged_grief), "expect_outcome": "REJECT", "expect_error": "payee signature"},
                {"action": "channel_redeem", "current_height": 1_300, "claim": _serialize_claim(stale_claim), "expect_outcome": "REJECT", "expect_error": "decreasing cumulative_mu"},
            ],
            "final_state": {"closed": False, "cumulative_mu": chan.cumulative_mu, "cumulative_amount": chan.cumulative_amount},
        }
    )

    # F17: Prepaid Channel #711 terminal single-spend blocks double-redemption and post-close refund
    _, chan = _new()
    v1 = chan.create_signed_voucher(payer, cumulative_mu=300)
    dv1 = chan.accept_instrument(v1, current_height=1_100)
    claim = chan.create_redemption_claim(payee, v1, claim_height=1_200)
    payout, change = chan.redeem_channel(claim, current_height=1_200)
    post_ref_digest = domain_hash_cbor(
        "valun/celaut/ergo-prepaid-refund/v1", [NETWORK_ID, channel_ref.to_bytes(), 2_000, 2_005]
    )
    post_ref_sig = payer.sign(post_ref_digest)
    vectors.append(
        {
            "id": "F17",
            "issue": "#711",
            "adapter_kind": PREPAID_ADAPTER_KIND,
            "title": "Prepaid channel terminal single-spend blocks double-redeem and post-close refund",
            "expected_outcome": "REJECT",
            "steps": [
                {"action": "channel_accept", "current_height": 1_100, "instrument": _serialize_voucher(v1), "expect_outcome": "ACCEPT", "expect_delta": dv1},
                {"action": "channel_redeem", "current_height": 1_200, "claim": _serialize_claim(claim), "expect_outcome": "ACCEPT", "expect_payout": payout, "expect_change": change},
                {"action": "channel_redeem", "current_height": 1_201, "claim": _serialize_claim(claim), "expect_outcome": "REJECT", "expect_error": "already closed"},
                {
                    "action": "channel_refund",
                    "current_height": 2_005,
                    "refund_digest_hex": post_ref_digest.hex(),
                    "payer_refund_signature_hex": post_ref_sig.hex(),
                    "payer_refund_signature_check": _sig_ergoscript_check(post_ref_sig, post_ref_digest, payer.pubkey),
                    "expect_outcome": "REJECT",
                    "expect_error": "already closed",
                },
            ],
            "final_state": {"closed": True, "close_mode": "PAYEE_REDEEMED", "settled_payee_amount": payout},
        }
    )

    # F18: Cross-adapter rejection #1 — prepaid channel voucher rejected by BasisCreditAdapter with colliding raw 32B ID
    basis, chan = _new()
    voucher = chan.create_signed_voucher(payer, cumulative_mu=300)
    vectors.append(
        {
            "id": "F18",
            "issue": "#265/#711",
            "adapter_kind": "cross_adapter",
            "title": "PrepaidChannelVoucher rejected by BasisCreditAdapter even when tracker_nft_id == channel_box_id",
            "expected_outcome": "REJECT",
            "eip4_colliding_raw_id_hex": shared_raw_32.hex(),
            "steps": [
                {
                    "action": "basis_accept_foreign_voucher",
                    "instrument": _serialize_voucher(voucher),
                    "expect_outcome": "REJECT",
                    "expect_error": "cross-adapter rejection",
                }
            ],
            "final_state": {"tracker_ref_prefix": "02", "channel_ref_prefix": "04", "raw_ids_identical": True},
        }
    )

    # F19: Cross-adapter rejection #2 — Basis credit note rejected by ErgoPrepaidChannelAdapter with colliding raw 32B ID
    basis, chan = _new()
    note = basis.create_signed_note(payer, cumulative_mu=300, timestamp_ms=10_000)
    vectors.append(
        {
            "id": "F19",
            "issue": "#265/#711",
            "adapter_kind": "cross_adapter",
            "title": "BasisCreditNote rejected by ErgoPrepaidChannelAdapter even when tracker_nft_id == channel_box_id",
            "expected_outcome": "REJECT",
            "eip4_colliding_raw_id_hex": shared_raw_32.hex(),
            "steps": [
                {
                    "action": "channel_accept_foreign_note",
                    "current_height": 1_100,
                    "instrument": _serialize_basis_note(note),
                    "expect_outcome": "REJECT",
                    "expect_error": "cross-adapter rejection",
                }
            ],
            "final_state": {"tracker_ref_prefix": "02", "channel_ref_prefix": "04", "raw_ids_identical": True},
        }
    )

    # F20: Cross-adapter raw-signature replay rejection in both directions with colliding raw 32B ID
    basis, chan = _new()
    note = basis.create_signed_note(payer, cumulative_mu=300, timestamp_ms=2_000)
    voucher = chan.create_signed_voucher(payer, cumulative_mu=300)
    assert note.signing_digest() != voucher.signing_digest()
    replayed_voucher = PrepaidChannelVoucher(
        network_id=voucher.network_id,
        channel_ref=voucher.channel_ref,
        payer_pubkey=voucher.payer_pubkey,
        payee_pubkey=voucher.payee_pubkey,
        asset_id=voucher.asset_id,
        session_epoch=voucher.session_epoch,
        cumulative_mu=voucher.cumulative_mu,
        cumulative_amount=voucher.cumulative_amount,
        expiry_height=voucher.expiry_height,
        payer_signature=note.issuer_signature,
    )
    replayed_note = BasisCreditNote(
        network_id=note.network_id,
        tracker_ref=note.tracker_ref,
        issuer_pubkey=note.issuer_pubkey,
        creditor_pubkey=note.creditor_pubkey,
        asset_id=note.asset_id,
        session_epoch=note.session_epoch,
        cumulative_mu=note.cumulative_mu,
        cumulative_debt=note.cumulative_debt,
        timestamp_ms=note.timestamp_ms,
        issuer_signature=voucher.payer_signature,
    )
    vectors.append(
        {
            "id": "F20",
            "issue": "#265/#711",
            "adapter_kind": "cross_adapter",
            "title": "Cross-adapter raw Schnorr signature replay fails in both directions despite identical raw 32B ID",
            "expected_outcome": "REJECT",
            "eip4_colliding_raw_id_hex": shared_raw_32.hex(),
            "basis_signing_digest_hex": note.signing_digest().hex(),
            "channel_signing_digest_hex": voucher.signing_digest().hex(),
            "steps": [
                {
                    "action": "channel_accept",
                    "current_height": 1_100,
                    "instrument": _serialize_voucher(replayed_voucher),
                    "expect_outcome": "REJECT",
                    "expect_error": "invalid payer Schnorr signature",
                },
                {
                    "action": "basis_accept",
                    "instrument": _serialize_basis_note(replayed_note),
                    "expect_outcome": "REJECT",
                    "expect_error": "invalid issuer Schnorr signature",
                },
            ],
            "final_state": {"digests_disjoint": True, "raw_ids_identical": True},
        }
    )

    assert len(vectors) == 20
    return {
        "schema": "valun-celaut-265-711-golden-vectors/1",
        "vector_count": len(vectors),
        "network_id": NETWORK_ID,
        "asset_id_hex": ERG_ASSET.hex(),
        "eip4_colliding_raw_id_hex": shared_raw_32.hex(),
        "tracker_ref33_hex": tracker_ref.to_hex(),
        "channel_ref33_hex": channel_ref.to_hex(),
        "schedule": {"price_num": sched.price_num, "price_den": sched.price_den},
        "actors": {
            "payer_pubkey_hex": payer.pubkey.hex(),
            "payee_pubkey_hex": payee.pubkey.hex(),
            "attacker_pubkey_hex": attacker.pubkey.hex(),
        },
        "basis_defaults": {"credit_limit": 10_000, "session_epoch": 1},
        "channel_defaults": {"capacity": 5_000, "opening_height": 1_000, "expiry_height": 2_000, "session_epoch": 1},
        "v03c_compiled_contract": v03c_manifest,
        "vectors": vectors,
    }


def _check_serialized_basis_bytes(raw_obj: dict[str, Any], note: BasisCreditNote) -> None:
    if _basis_note_cbor(note).hex() != raw_obj["cbor_hex"]:
        raise AssertionError("BasisCreditNote CBOR hex mismatch")
    if note.signing_digest().hex() != raw_obj["signing_digest_hex"]:
        raise AssertionError("BasisCreditNote signing_digest_hex mismatch")
    if note.upstream_basis_message().hex() != raw_obj["upstream_basis_message_hex"]:
        raise AssertionError("BasisCreditNote upstream_basis_message_hex mismatch")
    actual_sig_check = _sig_ergoscript_check(note.issuer_signature, note.signing_digest(), note.issuer_pubkey)
    if actual_sig_check != raw_obj["issuer_signature_check"]:
        raise AssertionError("BasisCreditNote issuer_signature_check mismatch")
    if actual_sig_check["valid"]:
        if not (actual_sig_check["z_positive"] and actual_sig_check["e_positive"]):
            raise AssertionError("valid signature violated ErgoScript positive e/z invariant")


def _check_serialized_voucher_bytes(raw_obj: dict[str, Any], voucher: PrepaidChannelVoucher) -> None:
    if _voucher_cbor(voucher).hex() != raw_obj["cbor_hex"]:
        raise AssertionError("PrepaidChannelVoucher CBOR hex mismatch")
    if voucher.signing_digest().hex() != raw_obj["signing_digest_hex"]:
        raise AssertionError("PrepaidChannelVoucher signing_digest_hex mismatch")
    actual_sig_check = _sig_ergoscript_check(voucher.payer_signature, voucher.signing_digest(), voucher.payer_pubkey)
    if actual_sig_check != raw_obj["payer_signature_check"]:
        raise AssertionError("PrepaidChannelVoucher payer_signature_check mismatch")
    if actual_sig_check["valid"]:
        if not (actual_sig_check["z_positive"] and actual_sig_check["e_positive"]):
            raise AssertionError("valid voucher signature violated ErgoScript positive e/z invariant")


def verify_golden_vectors(bundle: dict[str, Any]) -> tuple[int, int]:
    """Independently deserialize and replay all 20 JSON/hex golden vectors; raise on any mismatch."""
    if bundle.get("schema") != "valun-celaut-265-711-golden-vectors/1":
        raise AssertionError(f"unexpected schema: {bundle.get('schema')!r}")

    vectors = bundle["vectors"]
    if len(vectors) != 20 or [v["id"] for v in vectors] != [f"F{i:02d}" for i in range(1, 21)]:
        raise AssertionError("bundle must contain exact ordered fixtures F01..F20")

    tracker_ref = TypedRef33.from_bytes(bytes.fromhex(bundle["tracker_ref33_hex"]), RefKind.TRACKER)
    channel_ref = TypedRef33.from_bytes(bytes.fromhex(bundle["channel_ref33_hex"]), RefKind.CHANNEL)
    if tracker_ref.raw_id != channel_ref.raw_id or tracker_ref.to_bytes() == channel_ref.to_bytes():
        raise AssertionError("EIP-4 colliding raw ID invariant broken")

    payer_pk = bytes.fromhex(bundle["actors"]["payer_pubkey_hex"])
    payee_pk = bytes.fromhex(bundle["actors"]["payee_pubkey_hex"])
    asset_id = bytes.fromhex(bundle["asset_id_hex"])
    sched = MuMeterSchedule(
        price_num=bundle["schedule"]["price_num"],
        price_den=bundle["schedule"]["price_den"],
    )
    network_id = bundle["network_id"]
    b_def = bundle["basis_defaults"]
    c_def = bundle["channel_defaults"]

    verified = 0
    for vec in vectors:
        basis = BasisCreditAdapter(
            network_id=network_id,
            tracker_ref=tracker_ref,
            issuer_pubkey=payer_pk,
            creditor_pubkey=payee_pk,
            asset_id=asset_id,
            credit_limit=b_def["credit_limit"],
            schedule=sched,
            session_epoch=b_def["session_epoch"],
        )
        chan = ErgoPrepaidChannelAdapter(
            network_id=network_id,
            channel_ref=channel_ref,
            payer_pubkey=payer_pk,
            payee_pubkey=payee_pk,
            asset_id=asset_id,
            capacity=c_def["capacity"],
            opening_height=c_def["opening_height"],
            expiry_height=c_def["expiry_height"],
            schedule=sched,
            session_epoch=c_def["session_epoch"],
        )

        for step in vec["steps"]:
            action = step["action"]
            expect_outcome = step["expect_outcome"]

            if action == "basis_accept":
                note = _deserialize_basis_note(step["instrument"])
                _check_serialized_basis_bytes(step["instrument"], note)
                if expect_outcome == "ACCEPT":
                    delta = basis.accept_instrument(note)
                    if delta != step["expect_delta"]:
                        raise AssertionError(f"{vec['id']}: delta {delta} != {step['expect_delta']}")
                else:
                    try:
                        basis.accept_instrument(note)
                    except CelautAdapterError as exc:
                        if step["expect_error"] not in str(exc):
                            raise AssertionError(f"{vec['id']}: error {exc!r} missing {step['expect_error']!r}")
                    else:
                        raise AssertionError(f"{vec['id']}: expected REJECT but basis_accept succeeded")

            elif action == "basis_restart_from_snapshot":
                s = step["snapshot"]
                snap = MeterSnapshot(
                    session_epoch=s["session_epoch"],
                    cumulative_mu=s["cumulative_mu"],
                    cumulative_charge=s["cumulative_charge"],
                )
                basis = BasisCreditAdapter(
                    network_id=network_id,
                    tracker_ref=tracker_ref,
                    issuer_pubkey=payer_pk,
                    creditor_pubkey=payee_pk,
                    asset_id=asset_id,
                    credit_limit=b_def["credit_limit"],
                    schedule=sched,
                )
                basis.restore_snapshot(snap)

            elif action == "channel_accept":
                voucher = _deserialize_voucher(step["instrument"])
                _check_serialized_voucher_bytes(step["instrument"], voucher)
                if expect_outcome == "ACCEPT":
                    delta = chan.accept_instrument(voucher, current_height=step["current_height"])
                    if delta != step["expect_delta"]:
                        raise AssertionError(f"{vec['id']}: delta {delta} != {step['expect_delta']}")
                else:
                    try:
                        chan.accept_instrument(voucher, current_height=step["current_height"])
                    except CelautAdapterError as exc:
                        if step["expect_error"] not in str(exc):
                            raise AssertionError(f"{vec['id']}: error {exc!r} missing {step['expect_error']!r}")
                    else:
                        raise AssertionError(f"{vec['id']}: expected REJECT but channel_accept succeeded")

            elif action == "channel_redeem":
                claim = _deserialize_claim(step["claim"])
                _check_serialized_voucher_bytes(step["claim"]["voucher"], claim.voucher)
                if claim.redemption_digest().hex() != step["claim"]["redemption_digest_hex"]:
                    raise AssertionError(f"{vec['id']}: redemption_digest_hex mismatch")
                if expect_outcome == "ACCEPT":
                    payout, change = chan.redeem_channel(claim, current_height=step["current_height"])
                    if (payout, change) != (step["expect_payout"], step["expect_change"]):
                        raise AssertionError(f"{vec['id']}: redeem {(payout, change)} mismatch")
                else:
                    try:
                        chan.redeem_channel(claim, current_height=step["current_height"])
                    except CelautAdapterError as exc:
                        if step["expect_error"] not in str(exc):
                            raise AssertionError(f"{vec['id']}: error {exc!r} missing {step['expect_error']!r}")
                    else:
                        raise AssertionError(f"{vec['id']}: expected REJECT but channel_redeem succeeded")

            elif action == "channel_refund":
                sig = bytes.fromhex(step["payer_refund_signature_hex"])
                expected_digest = domain_hash_cbor(
                    "valun/celaut/ergo-prepaid-refund/v1",
                    [network_id, channel_ref.to_bytes(), c_def["expiry_height"], step["current_height"]],
                )
                if expected_digest.hex() != step["refund_digest_hex"]:
                    raise AssertionError(f"{vec['id']}: refund_digest_hex mismatch")
                if expect_outcome == "ACCEPT":
                    refunded = chan.refund_expired_channel(
                        current_height=step["current_height"],
                        payer_refund_signature=sig,
                    )
                    if refunded != step["expect_refund"]:
                        raise AssertionError(f"{vec['id']}: refund {refunded} != {step['expect_refund']}")
                else:
                    try:
                        chan.refund_expired_channel(
                            current_height=step["current_height"],
                            payer_refund_signature=sig,
                        )
                    except CelautAdapterError as exc:
                        if step["expect_error"] not in str(exc):
                            raise AssertionError(f"{vec['id']}: error {exc!r} missing {step['expect_error']!r}")
                    else:
                        raise AssertionError(f"{vec['id']}: expected REJECT but channel_refund succeeded")

            elif action == "basis_accept_foreign_voucher":
                voucher = _deserialize_voucher(step["instrument"])
                _check_serialized_voucher_bytes(step["instrument"], voucher)
                try:
                    basis.accept_instrument(voucher)
                except CelautAdapterError as exc:
                    if step["expect_error"] not in str(exc):
                        raise AssertionError(f"{vec['id']}: error {exc!r} missing {step['expect_error']!r}")
                else:
                    raise AssertionError(f"{vec['id']}: foreign voucher was not rejected by BasisCreditAdapter")

            elif action == "channel_accept_foreign_note":
                note = _deserialize_basis_note(step["instrument"])
                _check_serialized_basis_bytes(step["instrument"], note)
                try:
                    chan.accept_instrument(note, current_height=step["current_height"])
                except CelautAdapterError as exc:
                    if step["expect_error"] not in str(exc):
                        raise AssertionError(f"{vec['id']}: error {exc!r} missing {step['expect_error']!r}")
                else:
                    raise AssertionError(f"{vec['id']}: foreign note was not rejected by ErgoPrepaidChannelAdapter")

            else:
                raise AssertionError(f"{vec['id']}: unknown step action {action!r}")

        verified += 1

    return verified, len(vectors)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate and verify the 20 canonical Celaut #265 + #711 JSON/CBOR/hex golden test vectors."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help="Path to celaut_265_711_golden_vectors.json",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify existing JSON bundle without overwriting it",
    )
    args = parser.parse_args(argv)

    if args.verify_only:
        bundle = json.loads(args.out.read_text(encoding="utf-8"))
        passed, total = verify_golden_vectors(bundle)
        print(f"[celaut golden vectors] verified {passed}/{total} from {args.out}")
        return 0 if passed == total == 20 else 1

    bundle = generate_golden_vectors()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    reloaded = json.loads(args.out.read_text(encoding="utf-8"))
    passed, total = verify_golden_vectors(reloaded)
    print(f"[celaut golden vectors] generated and verified {passed}/{total} -> {args.out}")
    return 0 if passed == total == 20 else 1


if __name__ == "__main__":
    raise SystemExit(main())
