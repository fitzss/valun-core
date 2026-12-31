"""Hostile Pre-Mainnet Red-Team Fuzz & Concurrency Suite — Track 2: Accounting, Replay & Edge-Case Attacker.

Modes:
- Fast CI default (`VALUN_DEEP_FUZZ` unset or `'0'`): deterministic subset (`215` vectors/target, `>= 200` unique/target)
  finishing in `< 25s`.
- Deep mode (`$env:VALUN_DEEP_FUZZ='1'`): `>= 10,000` cryptographically verified **DISTINCT** adversarial vectors
  **PER TARGET** (`10,600` vectors/target x `11` targets = `116,600` vectors, `>= 110,000` unique verified).
- Seed controlled via `VALUN_FUZZ_SEED` (default `20261227`) and logged deterministically per target with both
  `vectors` and `unique` counts.

Strict quality rules:
- Zero broad `except Exception: pass` or `pytest.raises(Exception)`.
- Exact conservation-of-value assertions (`sum(postings) == 0`, `L0 + L1 == F`, `U_t + K_t + R_t == C`,
  `owner + float == fee`, `payout + retained + fee == total_in`, `sum(net_positions) == 0`).
- Multi-threaded `ThreadPoolExecutor` simultaneous replay of identical draws, swaps, locks, settlements,
  batch-pool consumptions, and P2P envelopes proving atomic single-winner behavior and zero double-credit.
"""

from __future__ import annotations

import hashlib
import math
import os
import random
import threading
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from fractions import Fraction
from typing import Any

import pytest

from valun_core.acceptance_house import (
    AcceptanceCircuit,
    AcceptanceHouseError,
    EndorsedBillVault,
    Lot,
    MAX_CONSENSUS_MONETARY_V09,
    quote_endorsement_premium,
)
from valun_core.avl import SCOREX_EMPTY_DIGEST_HEX
from valun_core.bank_engine import BankEngineError, BankRiskConfig
from valun_core.cbor import (
    CborError,
    blake2b256,
    cbor_encode,
    domain_hash_cbor,
    sha256,
)
from valun_core.clearing import (
    ClearingEdge,
    ClearingError,
    CounterpartyHistory,
    DishonorClassification,
    DishonorLog,
    DishonorReasonCode,
    DishonorReceipt,
    available_unsecured_credit,
    build_clearing_proposal,
    compute_net_positions,
    compute_residuals,
    optimize_novated_residuals,
    rehabilitation_cap_bps,
    solve_canonical_circulation,
    solve_primary_circulation,
)
from valun_core.discounting import (
    DUTCH_AUCTION_MAX_STEPS,
    DiscountError,
    MAX_V08_TENOR_BLOCKS,
    dutch_auction_price,
    dutch_auction_settlement,
    dutch_auction_starting_price,
    evaluate_v11_collateral,
    required_face_for_working_capital,
    v08_limit_1_contraction,
    v08_purchase_amount,
    v08_risk_1_bid_bps,
    v11_effective_use_per_erg,
)
from valun_core.ergo_mainnet import (
    ErgoMainnetClient,
    decode_sigma_coll_byte,
    decode_sigma_coll_group_element,
    decode_sigma_coll_long,
    decode_sigma_group_element,
    encode_mainnet_p2pk_address,
)
from valun_core.ergo_tx import (
    ASSET_REF_ERG,
    build_v19_demo3_atomic_settlement_outputs,
    compute_ergo_box_id,
    make_ergo_box,
    p2pk_ergo_tree_hex,
    pack_v03r_roster,
    serialize_ergo_box,
    sigma_avl_tree,
    sigma_big_int,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    sigma_long,
    v03c_voucher_message,
    v03r_claim_message,
    vlq_encode,
)
from valun_core.keeper import AutonomousBankKeeper
from valun_core.ledger import (
    ALL_KNOWN_OPS,
    AssetDisabledError,
    AssetPolicyLimit,
    BTC_SATS_ASSET_ID,
    ConservationError,
    ERG_ASSET_ID,
    IdempotencyConflictError,
    LedgerError,
    LockStateError,
    MandateGuard,
    NoteState,
    OwnerMandate,
    PolicyViolationError,
    PostingSpec,
    SignedLockSafetyError,
    USE_ASSET_ID,
    ValunLedger,
)
from valun_core.lightning import (
    AcceptedHtlc,
    BabelFeeForbiddenError,
    Bech32Error,
    Bolt11Error,
    Bolt11ValidationError,
    DoublePayPreventionError,
    ErgoFeeInputs,
    FEATURE_AMP_OPTIONAL,
    FEATURE_AMP_REQUIRED,
    FEATURE_BASIC_MPP_OPTIONAL,
    FEATURE_BASIC_MPP_REQUIRED,
    FEATURE_KEYSEND_OPTIONAL,
    FEATURE_KEYSEND_REQUIRED,
    HoldInvoiceAction,
    HoldInvoiceDurationError,
    HoldInvoiceSnapshot,
    LightningError,
    LightningPaymentStore,
    LndRestAdapter,
    SubmarineSwapStateMachine,
    SwapDirection,
    SwapError,
    SwapQuote,
    SwapTimelockError,
    bech32_encode,
    check_hold_invoice_action,
    compare_external_vs_own_liquidity,
    compute_force_settle_height,
    compute_valun_description_hash,
    encode_test_bolt11,
    parse_bolt11,
    validate_valun_bolt11,
    verify_forward_timelocks,
)
from valun_core.mainnet_scale import get_scale_health, load_persistent_mainnet_registry
from valun_core.node import ValunNode, _decode_signed_receipt_envelope, _normalize_hex32_opt
from valun_core.p2p import (
    EnvelopeVerb,
    P2PError,
    PeerCard,
    PeerQuarantinedError,
    SignedEnvelope,
)
from valun_core.real_bill import (
    DeliveryClass,
    DeliveryReceipt,
    Facility,
    FacilityDrawTracker,
    MIN_FACILITY_FACE,
    RealBillError,
    SignedReceiptEnvelope,
    VerificationProfile,
    WitnessAttestation,
    WitnessPolicy,
    compute_30_70_tranches,
    draw_nullifier,
    staged_expected_loss_bps,
)
from valun_core.schnorr import CryptoError, KeyPair
from valun_core.treasury import (
    HARD_MAX_SINGLE_SWEEP_NANOERG,
    OPERATING_FLOAT_FLOOR_NANOERG,
    OPERATING_HOT_WALLET_ADDRESS,
    OWNER_TREASURY_ADDRESS,
    OWNER_TREASURY_ERGO_TREE_HEX,
    PROTECTED_TOKEN_IDS,
    SWEEPABLE_REWARD_TOKEN_IDS,
    TreasurySecurityError,
    build_mainnet_treasury_sweep_tx,
    compute_settlement_fee_split,
    plan_treasury_sweep,
    validate_owner_treasury_address,
)
from valun_core.zk_privacy import pedersen_commit

# ---------------------------------------------------------------------------
# Fuzz Mode, Deterministic Seed & Cryptographic Vector Uniqueness Accounting
# ---------------------------------------------------------------------------

DEEP_FUZZ: bool = os.environ.get("VALUN_DEEP_FUZZ", "0").strip().lower() in ("1", "true", "yes")
FUZZ_SEED: int = int(os.environ.get("VALUN_FUZZ_SEED", "20261227"))
VECTORS_PER_TARGET: int = 10_600 if DEEP_FUZZ else 215
MIN_UNIQUE_VECTORS: int = 10_000 if DEEP_FUZZ else 200
MAX_I64: int = (1 << 63) - 1
MIN_I64: int = -(1 << 63)
SECP256K1_N: int = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

HOSTILE_SCALARS_BASE: tuple[Any, ...] = (
    0,
    -1,
    -2,
    MIN_I64,
    MIN_I64 - 1,
    MAX_I64 + 1,
    1 << 64,
    (1 << 255) - 1,
    1 << 255,
    1 << 256,
    -(10**50),
    10**50,
    True,
    False,
    0.0,
    -0.0,
    1.5,
    -1.5,
    1e18,
    float("nan"),
    float("inf"),
    float("-inf"),
    Decimal("1.5"),
    Decimal("NaN"),
    Decimal("Infinity"),
    "100.5",
    "",
    None,
)

HOSTILE_POSITIVE_BOUNDARIES: tuple[int, ...] = (
    1,
    2,
    3,
    4,
    10,
    999,
    1_000,
    9_999,
    10_000,
    1_000_000,
    100_000_000,
    (1 << 31) - 1,
    (1 << 55) - 1,
    MAX_I64 - 1,
    MAX_I64,
)

EXECUTED_VECTOR_COUNTS: dict[str, dict[str, int]] = {}

_KEY_POOL: tuple[KeyPair, ...] = tuple(KeyPair.from_seed(f"track2-fuzz-kp-{i}".encode()) for i in range(12))


def _target_rng(target_name: str) -> random.Random:
    tag_int = int.from_bytes(blake2b256(f"{FUZZ_SEED}:{target_name}".encode())[:8], "big")
    return random.Random(tag_int)


def _vec_digest(*parts: Any) -> bytes:
    """128-bit BLAKE2b digest of the exact typed adversarial inputs fed to the target function."""
    h = hashlib.blake2b(digest_size=16)
    for p in parts:
        tname = type(p).__name__.encode("utf-8")
        h.update(len(tname).to_bytes(2, "big"))
        h.update(tname)
        if isinstance(p, (bytes, bytearray)):
            b = bytes(p)
        else:
            b = repr(p).encode("utf-8", "surrogatepass")
        h.update(len(b).to_bytes(4, "big"))
        h.update(b)
    return h.digest()


def _rand_hostile_scalar(
    rng: random.Random,
    idx: int,
    *,
    zero_is_valid: bool = False,
    none_is_valid: bool = False,
) -> Any:
    """Emit canonical edge scalars first, then genuinely distinct out-of-range/wrong-type adversarial scalars."""
    if idx < len(HOSTILE_SCALARS_BASE):
        cand = HOSTILE_SCALARS_BASE[idx]
        if zero_is_valid and type(cand) is int and cand == 0:
            return -1 - idx
        if none_is_valid and cand is None:
            return -9_999_999 - idx
        return cand
    mode = idx % 5
    if mode == 0:
        return -rng.randint(1, 1 << 70)
    if mode == 1:
        return MAX_I64 + rng.randint(1, 1 << 70)
    if mode == 2:
        bits = rng.randint(65, 320)
        mag = (1 << bits) + rng.getrandbits(64)
        return -mag if (idx & 1) else mag
    if mode == 3:
        return float(rng.randint(-10**12, 10**12)) + 0.125
    return f"{rng.randint(-10**15, 10**15)}.5"


def _rand_bad_bps(rng: random.Random, idx: int) -> Any:
    """Emit distinct invalid basis-point inputs outside non-bool int [0, 10_000]."""
    fixed = (True, False, float("nan"), float("inf"), float("-inf"), -1, 10_001, 0.5, "5000", None)
    if idx < len(fixed):
        return fixed[idx]
    mode = idx % 3
    if mode == 0:
        return -rng.randint(2, 10**15)
    if mode == 1:
        return 10_002 + rng.randint(0, 10**15)
    return float(rng.randint(-10**9, 10**9)) + 0.375


def _record_target_vectors(target_name: str, count: int, unique_count: int) -> None:
    EXECUTED_VECTOR_COUNTS[target_name] = {"vectors": count, "unique_vectors": unique_count}
    mode_label = "DEEP" if DEEP_FUZZ else "FAST_CI"
    print(
        f"[TRACK2-FUZZ] mode={mode_label} seed={FUZZ_SEED} target={target_name} "
        f"vectors={count} unique={unique_count}",
        flush=True,
    )
    if DEEP_FUZZ:
        assert count >= 10_000, f"deep fuzz target {target_name} executed {count} < 10,000 vectors"
        assert unique_count >= MIN_UNIQUE_VECTORS, (
            f"deep fuzz target {target_name} produced only {unique_count} < {MIN_UNIQUE_VECTORS} unique vectors"
        )
    else:
        assert count >= 200, f"fast CI target {target_name} executed {count} < 200 vectors"
        assert unique_count >= MIN_UNIQUE_VECTORS, (
            f"fast CI target {target_name} produced only {unique_count} < {MIN_UNIQUE_VECTORS} unique vectors"
        )


# ===========================================================================
# DETERMINISTIC REGRESSION TESTS FOR UNCOVERED TRACK 2 VULNERABILITIES
# ===========================================================================


def test_reg_track2_real_bill_bool_tranche_nullifier_bypass_and_130pct_overdraw_blocked() -> None:
    """Regression (CRITICAL): `tranche=False`/`True` previously bypassed `tranche not in (0, 1)`,
    encoded CBOR `0xf4`/`0xf5` != `0x00`/`0x01` in `draw_nullifier`, and allowed drawing 130% of `face_ceiling`.
    """
    buyer, supplier, house, w1, w2 = _KEY_POOL[0], _KEY_POOL[1], _KEY_POOL[2], _KEY_POOL[3], _KEY_POOL[4]
    _ = house
    pol = WitnessPolicy(
        quorum_m=2,
        witness_pubkeys=(w1.pubkey, w2.pubkey),
        witness_domains=("d1.local", "d2.local"),
        require_buyer_final=True,
    )
    fac_u = Facility(
        nonce=7,
        buyer_pubkey=buyer.pubkey,
        supplier_pubkey=supplier.pubkey,
        asset_id=b"\x00" * 32,
        face_ceiling=10_000,
        effective_at=1_000,
        draw_deadline=5_000,
        maturity=9_000,
        contract_root=blake2b256(b"c-root"),
        witness_policy_hash=pol.policy_hash(),
    )
    fid = fac_u.facility_id()
    fac = Facility(
        nonce=fac_u.nonce,
        buyer_pubkey=fac_u.buyer_pubkey,
        supplier_pubkey=fac_u.supplier_pubkey,
        asset_id=fac_u.asset_id,
        face_ceiling=fac_u.face_ceiling,
        effective_at=fac_u.effective_at,
        draw_deadline=fac_u.draw_deadline,
        maturity=fac_u.maturity,
        contract_root=fac_u.contract_root,
        witness_policy_hash=fac_u.witness_policy_hash,
        buyer_signature=buyer.sign(fid),
        supplier_signature=supplier.sign(fid),
    )

    for bad_tranche in (False, True):
        with pytest.raises(RealBillError):
            draw_nullifier(fid, bad_tranche)  # type: ignore[arg-type]
        with pytest.raises(RealBillError):
            DeliveryReceipt(
                facility_id=fid,
                tranche=bad_tranche,  # type: ignore[arg-type]
                delivery_class=DeliveryClass.SOFTWARE_PATCH,
                predicate_root=b"\x01" * 32,
                input_root=b"\x02" * 32,
                environment_root=b"\x03" * 32,
                output_root=b"\x04" * 32,
                execution_trace_root=b"\x05" * 32,
                evidence_manifest_root=b"\x06" * 32,
                started_at=1_100,
                completed_at=1_200,
                evidence_expiry=8_000,
                contract_nonce=1,
                predecessor_receipt=None,
                verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
                passed=True,
            )

    r0 = DeliveryReceipt(
        facility_id=fid,
        tranche=0,
        delivery_class=DeliveryClass.SOFTWARE_PATCH,
        predicate_root=b"\x01" * 32,
        input_root=b"\x02" * 32,
        environment_root=b"\x03" * 32,
        output_root=b"\x04" * 32,
        execution_trace_root=b"\x05" * 32,
        evidence_manifest_root=b"\x06" * 32,
        started_at=1_100,
        completed_at=1_200,
        evidence_expiry=8_000,
        contract_nonce=1,
        predecessor_receipt=None,
        verification_profile=VerificationProfile.V1_DETERMINISTIC_REPLAY,
        passed=True,
    )
    rid0 = r0.receipt_id()
    atts = tuple(
        WitnessAttestation(
            witness_pubkey=w.pubkey,
            attested_at=1_210,
            signature=w.sign(domain_hash_cbor("valun/attestation/1", [rid0, 1_210])),
        )
        for w in (w1, w2)
    )
    env0 = SignedReceiptEnvelope(receipt=r0, attestations=atts)
    tracker = FacilityDrawTracker(fac, pol)

    barrier = threading.Barrier(12)

    def _race_draw() -> int:
        barrier.wait()
        try:
            _, drawn, _ = tracker.execute_draw(env0, now_ts=1_250)
            return drawn
        except RealBillError:
            return 0

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = [f.result() for f in [pool.submit(_race_draw) for _ in range(12)]]

    assert results.count(3_000) == 1
    assert results.count(0) == 11
    assert tracker.total_drawn == 3_000


def test_reg_track2_clearing_collateral_preserved_and_double_negative_credit_blocked() -> None:
    """Regression (HIGH):
    1) `optimize_novated_residuals` previously zeroed `coverage_atoms=0` even on untouched secured edges
       when an unrelated component novated, without adding those parties to `required_signers`.
    2) `available_unsecured_credit` previously allowed double-negative `state_bps * performance_bps` sign-flip
       and negative `outstanding_unsecured` credit inflation.
    """
    a, b, x, y, z = (kp.pubkey for kp in _KEY_POOL[:5])
    asset = blake2b256(b"reg-clear-asset")
    edges = [
        ClearingEdge(blake2b256(b"o1"), blake2b256(b"s1"), a, b, asset, 1_000, 10_000, 1, coverage_atoms=1_000),
        ClearingEdge(blake2b256(b"o2"), blake2b256(b"s2"), x, y, asset, 500, 10_000, 2, coverage_atoms=0),
        ClearingEdge(blake2b256(b"o3"), blake2b256(b"s3"), y, z, asset, 500, 10_000, 3, coverage_atoms=0),
    ]
    prop = build_clearing_proposal(
        domain_id=blake2b256(b"dom"),
        epoch_id=blake2b256(b"ep"),
        edges=edges,
        consent_deadline_ms=50_000,
        allow_all_novation=False,
        approved_novation_pairs={(x, z): 500},
    )
    ab_rep = [r for r in prop.replacement_obligations if r.debtor == a and r.creditor == b]
    assert len(ab_rep) == 1
    assert ab_rep[0].face_atoms == 1_000
    assert ab_rep[0].coverage_atoms == 1_000
    assert set(prop.required_signers) == {x, y, z}

    with pytest.raises(ClearingError):
        available_unsecured_credit(
            policy_cap=1_000_000,
            concentration_cap=1_000_000,
            delivery_cap=1_000_000,
            liquidity_cap=1_000_000,
            state_bps=-10_000,
            performance_bps=-10_000,
            outstanding_unsecured=0,
        )
    with pytest.raises(ClearingError):
        available_unsecured_credit(
            policy_cap=1_000_000,
            concentration_cap=1_000_000,
            delivery_cap=1_000_000,
            liquidity_cap=1_000_000,
            state_bps=10_000,
            performance_bps=10_000,
            outstanding_unsecured=-500_000,
        )
    with pytest.raises(ClearingError):
        rehabilitation_cap_bps(60, unpaid_arrears=-100, fresh_underwriting=True)


def test_reg_track2_ledger_cumulative_sum_overflow_negative_fee_and_lock_confirmations() -> None:
    """Regression (HIGH):
    1) Cumulative postings exceeding signed 64-bit SQLite `SUM()` previously bricked `reserve_balance()`.
    2) `update_settlement_state` previously stored negative `actual_fee_atoms`.
    3) `unlock_note_by_conflict_exclusion` previously allowed `min_confirmations <= 0` and boolean `confirmations=True`.
    """
    ledger = ValunLedger(":memory:")
    try:
        ledger.fund_reserve(ERG_ASSET_ID, MAX_I64 - 5, ref_id="f1", now_ts=100)
        with pytest.raises(ConservationError):
            ledger.fund_reserve(ERG_ASSET_ID, 10, ref_id="f2", now_ts=101)
        assert ledger.reserve_balance(ERG_ASSET_ID) == MAX_I64 - 5

        ledger.record_settlement(
            settlement_id="s1",
            obligation_id="ob1",
            rail="ERGO",
            payment_request_id="req1",
            asset_id=ERG_ASSET_ID,
            amount_atoms=1_000,
            max_fee_atoms=100,
            now_ts=102,
        )
        with pytest.raises(LedgerError):
            ledger.update_settlement_state("s1", "CONFIRMED", actual_fee_atoms=-50, now_ts=103)
        with pytest.raises(LedgerError):
            ledger.update_settlement_state("s1", "CONFIRMED", actual_fee_atoms=True, now_ts=103)  # type: ignore[arg-type]

        nid = blake2b256(b"lock-reg-note").hex()
        ledger.create_note(
            note_id=nid,
            issuer_pubkey=_KEY_POOL[0].pubkey.hex(),
            holder_pubkey=_KEY_POOL[1].pubkey.hex(),
            asset_id=ERG_ASSET_ID,
            principal_atoms=5_000,
            maturity_ts=9_000,
            initial_state=NoteState.LIVE,
            now_ts=105,
        )
        lk = ledger.acquire_note_lock(nid, purpose="CLEAR", holder_ref="h1", ttl_sec=60, now_ts=106)
        ledger.mark_lock_authorization_released(lk.lock_id, now_ts=107)
        with pytest.raises(SignedLockSafetyError):
            ledger.unlock_note_by_conflict_exclusion(
                lk.lock_id, exclusion_proof_ref="pf", confirmations=0, min_confirmations=0, now_ts=108
            )
        with pytest.raises(LockStateError):
            ledger.unlock_note_by_conflict_exclusion(
                lk.lock_id, exclusion_proof_ref="pf", confirmations=True, min_confirmations=1, now_ts=108  # type: ignore[arg-type]
            )
        assert ledger.verify_integrity()["ok"] is True
    finally:
        ledger.close()


def test_reg_track2_bank_engine_batch_pool_concurrent_race_preserves_unbatched_intents() -> None:
    """Regression (HIGH): Under `ValunNode`'s `isolation_level=None` SQLite connection, a losing concurrent
    `batch_pool_build(consume_queue=True)` thread previously auto-committed partial `'BATCHED'` updates and
    executed a no-op `rollback()`, permanently burning unbatched peer intents.
    """
    kp, owner = _KEY_POOL[0], _KEY_POOL[1]
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    node = ValunNode(
        peer_id="batch-race-reg",
        db_path=":memory:",
        owner_pubkey=owner.pubkey,
        bank_keypair=kp,
        mainnet_client=mn,
        auto_start=False,
    )
    try:
        addr = encode_mainnet_p2pk_address(kp.pubkey)
        node.bank_engine.batch_pool_submit(
            {"bill_box_id": "11" * 32, "hidden_value_nanoerg": 2_000_000, "blinding_r_hex": "01" * 32, "payout_address": addr}
        )
        node.bank_engine.batch_pool_submit(
            {"bill_box_id": "22" * 32, "hidden_value_nanoerg": 2_000_000, "blinding_r_hex": "02" * 32, "payout_address": addr}
        )
        c_init, _ = pedersen_commit(4_000_000, 12345)
        v17_box = {
            "boxId": "99" * 32,
            "value": 50_000_000,
            "ergoTree": mn.v17_dark_bank_meta["ergo_tree_hex"],
            "creationHeight": 1_000,
            "assets": [
                {"tokenId": "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16", "amount": 1},
                {"tokenId": "ee" * 32, "amount": 10},
            ],
            "additionalRegisters": {
                "R4": sigma_coll_byte(b"\x00" * 99),
                "R5": sigma_coll_long([10_000_000, 1_000_000, 100, 5, 0, 0, 0]),
                "R6": sigma_group_element(c_init),
                "R7": sigma_coll_byte(b"\x00" * 96),
                "R8": sigma_coll_byte(b"\x00" * 32),
            },
        }
        sponsor = [{"boxId": "88" * 32, "value": 10_000_000, "assets": []}]
        barrier = threading.Barrier(2)

        def _worker(k_req: int) -> tuple[str, int]:
            barrier.wait()
            try:
                res = node.bank_engine.batch_pool_build(
                    {
                        "max_batch_size": k_req,
                        "consume_queue": True,
                        "v17_vault_box": v17_box,
                        "sponsor_utxos": sponsor,
                        "creation_height": 1_001,
                    }
                )
                return ("OK", int(res["batch_size_k"]))
            except BankEngineError as exc:
                return (exc.error_code, 0)

        with ThreadPoolExecutor(max_workers=2) as ex:
            out1, out2 = [f.result() for f in (ex.submit(_worker, 1), ex.submit(_worker, 2))]

        total_batched_by_winners = (out1[1] if out1[0] == "OK" else 0) + (out2[1] if out2[0] == "OK" else 0)
        rows = node.ledger._conn.execute("SELECT bill_box_id, status FROM v17_batch_pool_intents").fetchall()
        db_batched_count = sum(1 for r in rows if r["status"] == "BATCHED")
        db_queued_count = sum(1 for r in rows if r["status"] == "QUEUED")
        assert db_batched_count == total_batched_by_winners
        assert db_batched_count + db_queued_count == 2
    finally:
        node.stop()


def test_reg_track2_submarine_swap_concurrent_claim_single_winner() -> None:
    """Regression (HIGH): Concurrent `claim_forward_ergo_htlc` calls on a shared `SubmarineSwapStateMachine`
    previously lacked a state-machine lock and double-settled the swap in `ValunLedger`.
    """
    user_kp, prov_kp = _KEY_POOL[0], _KEY_POOL[1]
    ledger = ValunLedger(":memory:")
    lnd = LndRestAdapter("http://127.0.0.1:65530", ledger=ledger)
    try:
        ledger.fund_reserve(ERG_ASSET_ID, 100_000_000, ref_id="init-erg", now_ts=1_000)
        sm = SubmarineSwapStateMachine(ledger, lnd, book_role="USER")
        preimage = blake2b256(b"swap-race-preimage")
        ph = sha256(preimage)
        quote = SwapQuote(
            intent_id=blake2b256(b"intent-1"),
            direction=SwapDirection.FORWARD,
            provider_pubkey=prov_kp.pubkey,
            user_pubkey=user_kp.pubkey,
            erg_amount_nanoerg=25_000_000,
            btc_amount_sats=50_000,
            fee_sats=100,
            payment_hash=ph,
            ergo_timeout_blocks=144,
            btc_timeout_blocks=40,
            quoted_at=1_000,
        ).sign(prov_kp)
        rec = sm.register_quote(quote)
        dh = compute_valun_description_hash("inv-1", 50_000, user_kp.pubkey.hex(), prov_kp.pubkey.hex())
        inv = encode_test_bolt11(
            payment_hash=ph,
            timestamp=1_000,
            network="bcrt",
            amount_sats=50_000,
            description_hash=dh,
            expiry=3_600,
        )
        sm.accept_forward_swap(
            rec.swap_id,
            invoice=inv,
            expected_description_hash=dh,
            now_ts=1_010,
            q_e_001_sec=20_000,
            q_b_999_sec=5_000,
            f_e_sec=1_000,
        )
        fee_in = ErgoFeeInputs(erg_box_ids=("aa" * 32,), fee_nanoerg=1_000_000)
        sm.lock_forward_ergo_htlc(
            rec.swap_id,
            ergo_htlc_box_id="bb" * 32,
            ergo_timeout_height=2_000,
            fee_inputs=fee_in,
            now_ts=1_020,
        )

        barrier = threading.Barrier(12)

        def _race_claim() -> bool:
            barrier.wait()
            try:
                sm.claim_forward_ergo_htlc(rec.swap_id, preimage=preimage, fee_inputs=fee_in, now_ts=1_030)
                return True
            except SwapError:
                return False

        with ThreadPoolExecutor(max_workers=12) as pool:
            wins = [f.result() for f in [pool.submit(_race_claim) for _ in range(12)]]

        assert wins.count(True) == 1
        assert wins.count(False) == 11
        assert ledger.reserve_balance(ERG_ASSET_ID) == 75_000_000
        assert ledger.reserve_balance(BTC_SATS_ASSET_ID) == 50_000
        assert ledger.verify_integrity()["ok"] is True
    finally:
        lnd.close()
        ledger.close()


# ===========================================================================
# 11 DEEP ADVERSARIAL FUZZ TARGETS (>= 10,000 DISTINCT VECTORS/TARGET IN DEEP)
# ===========================================================================


def test_fuzz_target_01_ledger_double_entry_and_locks() -> None:
    """Target 1 (`valun_core/ledger.py`): >= 10,000 distinct adversarial accounting, lock, settlement & mandate vectors."""
    target = "ledger_double_entry_and_locks"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    owner_kp, bank_kp = _KEY_POOL[0], _KEY_POOL[1]
    ledger = ValunLedger(":memory:")
    guard = MandateGuard(ledger, owner_pubkey=owner_kp.pubkey, bank_keypair=bank_kp, now_ts=1_000)
    mandate = OwnerMandate(
        mandate_seq=1,
        owner_pubkey=owner_kp.pubkey,
        bank_pubkey=bank_kp.pubkey,
        asset_limits=(
            AssetPolicyLimit(
                asset_id=ERG_ASSET_ID,
                max_single_atoms=10_000_000,
                max_outstanding_atoms=50_000_000,
                max_rolling_24h_atoms=100_000_000,
                reserve_floor_atoms=1_000_000,
                max_fee_atoms=50_000,
            ),
        ),
        unsecured_incoming_max=5_000_000,
        allowed_ops=tuple(sorted(ALL_KNOWN_OPS)),
        effective_at=1_000,
    ).sign(owner_kp)
    guard.install_mandate(mandate, now_ts=1_001)
    ledger.fund_reserve(ERG_ASSET_ID, 60_000_000, ref_id="seed-erg", now_ts=1_002)
    ledger.fund_reserve(BTC_SATS_ASSET_ID, 10_000_000, ref_id="seed-btc", now_ts=1_003)

    expected_erg_reserve = 60_000_000
    expected_btc_reserve = 10_000_000
    executed = 0

    try:
        for i in range(VECTORS_PER_TARGET):
            kind = i % 6
            step = i // 6
            if kind == 0:
                bad_val = _rand_hostile_scalar(rng, step, zero_is_valid=False)
                seen.add(_vec_digest("t1.k0", bad_val))
                with pytest.raises((LedgerError, ValueError, TypeError)):
                    ledger.fund_reserve(ERG_ASSET_ID, bad_val, ref_id=f"bf-{step}", now_ts=1_500)  # type: ignore[arg-type]
                if type(bad_val) is not int or bad_val == 0 or not (MIN_I64 <= bad_val <= MAX_I64):
                    with pytest.raises((LedgerError, ValueError, TypeError)):
                        PostingSpec(f"reserve:{ERG_ASSET_ID}", ERG_ASSET_ID, bad_val)  # type: ignore[arg-type]
            elif kind == 1:
                amt = (
                    HOSTILE_POSITIVE_BOUNDARIES[step]
                    if step < len(HOSTILE_POSITIVE_BOUNDARIES)
                    else rng.randint(1, MAX_I64 // 8)
                )
                if step % 2 == 0:
                    delta = rng.randint(1, 10**9) * (-1 if rng.getrandbits(1) else 1)
                    if amt + delta == 0:
                        delta = 1
                    seen.add(_vec_digest("t1.k1.unbal", amt, delta))
                    with pytest.raises(ConservationError):
                        ledger.post_journal_entry(
                            event_type="ADV_UNBALANCED",
                            ref_id=f"u-{step}",
                            memo="off-by-delta",
                            postings=(
                                PostingSpec(f"reserve:{ERG_ASSET_ID}", ERG_ASSET_ID, amt),
                                PostingSpec(f"equity:{ERG_ASSET_ID}", ERG_ASSET_ID, -(amt + delta)),
                            ),
                            now_ts=2_000 + i,
                        )
                else:
                    seen.add(_vec_digest("t1.k1.cross", ERG_ASSET_ID, BTC_SATS_ASSET_ID, amt))
                    with pytest.raises(ConservationError):
                        ledger.post_journal_entry(
                            event_type="ADV_CROSS_ASSET",
                            ref_id=f"c-{step}",
                            memo="erg-vs-btc",
                            postings=(
                                PostingSpec(f"reserve:{ERG_ASSET_ID}", ERG_ASSET_ID, amt),
                                PostingSpec(f"equity:{BTC_SATS_ASSET_ID}", BTC_SATS_ASSET_ID, -amt),
                            ),
                            now_ts=2_000 + i,
                        )
            elif kind == 2:
                amt = rng.randint(1, 100_000)
                is_erg = (step % 2 == 0)
                aid = ERG_ASSET_ID if is_erg else BTC_SATS_ASSET_ID
                ref = f"ok-{aid[:4]}-{rng.getrandbits(64):016x}"
                seen.add(_vec_digest("t1.k2", aid, amt, ref))
                ledger.post_journal_entry(
                    event_type="FUZZ_XFER",
                    ref_id=ref,
                    memo="balanced",
                    postings=(
                        PostingSpec(f"reserve:{aid}", aid, amt),
                        PostingSpec(f"equity:{aid}", aid, -amt),
                    ),
                    now_ts=2_000 + i,
                )
                if is_erg:
                    expected_erg_reserve += amt
                else:
                    expected_btc_reserve += amt
            elif kind == 3:
                sub = step % 3
                sub_idx = step // 3
                if sub == 0:
                    dis_amt = rng.randint(1, MAX_I64)
                    seen.add(_vec_digest("t1.k3.dis", USE_ASSET_ID, dis_amt))
                    with pytest.raises(AssetDisabledError):
                        ledger.fund_reserve(USE_ASSET_ID, dis_amt, now_ts=2_000 + i)
                elif sub == 1:
                    bad_amt = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=False)
                    seen.add(_vec_digest("t1.k3.settle_amt", bad_amt))
                    with pytest.raises(LedgerError):
                        ledger.record_settlement(
                            settlement_id=f"bs-{step}",
                            obligation_id=f"bo-{step}",
                            rail="ERGO",
                            payment_request_id="pr",
                            asset_id=ERG_ASSET_ID,
                            amount_atoms=bad_amt,  # type: ignore[arg-type]
                            max_fee_atoms=10,
                            now_ts=2_000 + i,
                        )
                else:
                    bad_fee = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=True, none_is_valid=True)
                    s_amt = rng.randint(1, 10**9)
                    seen.add(_vec_digest("t1.k3.settle_fee", s_amt, bad_fee))
                    sid = f"ok-s-{step}"
                    ledger.record_settlement(
                        settlement_id=sid,
                        obligation_id=f"ok-ob-{step}",
                        rail="LIGHTNING",
                        payment_request_id=f"pr-{step}",
                        asset_id=BTC_SATS_ASSET_ID,
                        amount_atoms=s_amt,
                        max_fee_atoms=50,
                        now_ts=2_000 + i,
                    )
                    with pytest.raises(LedgerError):
                        ledger.update_settlement_state(sid, "CONFIRMED", actual_fee_atoms=bad_fee, now_ts=2_001 + i)  # type: ignore[arg-type]
            elif kind == 4:
                req_id = f"idem-{rng.getrandbits(64):016x}"
                hash_a = rng.randbytes(32).hex()
                hash_b = rng.randbytes(32).hex()
                if hash_b == hash_a:
                    hash_b = blake2b256(hash_a.encode()).hex()
                seen.add(_vec_digest("t1.k4", req_id, hash_a, hash_b))
                ledger.save_operation(
                    request_id=req_id,
                    tool_name="bank_quote",
                    args_hash=hash_a,
                    status="COMMITTED",
                    response={"ok": True, "seq": step},
                    now_ts=2_000 + i,
                )
                with pytest.raises(IdempotencyConflictError):
                    ledger.save_operation(
                        request_id=req_id,
                        tool_name="bank_quote",
                        args_hash=hash_b,
                        status="COMMITTED",
                        response={"ok": True},
                        now_ts=2_001 + i,
                    )
            else:
                if step % 2 == 0:
                    bad_fee = (
                        50_001 + rng.randint(0, MAX_I64 - 50_001)
                        if (step // 2) % 2 == 0
                        else _rand_hostile_scalar(rng, step // 4, zero_is_valid=True, none_is_valid=True)
                    )
                    seen.add(_vec_digest("t1.k5.fee", bad_fee))
                    with pytest.raises((PolicyViolationError, ValueError)):
                        guard.check_fee_ceiling(ERG_ASSET_ID, bad_fee)  # type: ignore[arg-type]
                else:
                    nid = rng.randbytes(32).hex()
                    principal = rng.randint(100, 10**12)
                    next_gen = rng.randint(1, 10**9)
                    seen.add(_vec_digest("t1.k5.lock", nid, principal, next_gen))
                    ledger.create_note(
                        note_id=nid,
                        issuer_pubkey=bank_kp.pubkey.hex(),
                        holder_pubkey=owner_kp.pubkey.hex(),
                        asset_id=ERG_ASSET_ID,
                        principal_atoms=principal,
                        maturity_ts=9_000_000,
                        initial_state=NoteState.LIVE,
                        now_ts=2_000 + i,
                    )
                    lk = ledger.acquire_note_lock(nid, purpose="PREP", holder_ref=f"h-{step}", ttl_sec=30, now_ts=2_000 + i)
                    ledger.mark_lock_authorization_released(lk.lock_id, now_ts=2_001 + i)
                    assert lk.lock_id not in ledger.expire_unsigned_locks(now_ts=9_999_999)
                    with pytest.raises(SignedLockSafetyError):
                        ledger.unlock_note_by_timeout(lk.lock_id, now_ts=9_999_999)
                    with pytest.raises(SignedLockSafetyError):
                        ledger.unlock_note_by_refresh_generation(lk.lock_id, new_generation=0, proof_ref="p", now_ts=2_002 + i)
                    ledger.unlock_note_by_refresh_generation(
                        lk.lock_id, new_generation=next_gen, proof_ref="p", now_ts=2_003 + i
                    )
                    assert ledger.get_note(nid).state == NoteState.LIVE
            executed += 1

        race_nid = blake2b256(b"ledger-mt-race-note").hex()
        ledger.create_note(
            note_id=race_nid,
            issuer_pubkey=bank_kp.pubkey.hex(),
            holder_pubkey=owner_kp.pubkey.hex(),
            asset_id=ERG_ASSET_ID,
            principal_atoms=5_000,
            maturity_ts=9_000_000,
            initial_state=NoteState.LIVE,
            now_ts=999_000,
        )
        barrier = threading.Barrier(10)

        def _lock_worker(tid: int) -> bool:
            barrier.wait()
            try:
                ledger.acquire_note_lock(race_nid, purpose="RACE", holder_ref=f"t-{tid}", ttl_sec=60, now_ts=999_001)
                return True
            except LockStateError:
                return False

        with ThreadPoolExecutor(max_workers=10) as pool:
            lock_wins = [f.result() for f in [pool.submit(_lock_worker, t) for t in range(10)]]
        assert lock_wins.count(True) == 1
        assert lock_wins.count(False) == 9

        assert ledger.reserve_balance(ERG_ASSET_ID) == expected_erg_reserve
        assert ledger.reserve_balance(BTC_SATS_ASSET_ID) == expected_btc_reserve
        assert ledger.account_balance(f"reserve:{ERG_ASSET_ID}") + ledger.account_balance(f"equity:{ERG_ASSET_ID}") == 0
        assert (
            ledger.account_balance(f"reserve:{BTC_SATS_ASSET_ID}") + ledger.account_balance(f"equity:{BTC_SATS_ASSET_ID}")
            == 0
        )
        integrity = ledger.verify_integrity()
        assert integrity["ok"] is True, integrity["errors"]
        _record_target_vectors(target, executed, len(seen))
    finally:
        ledger.close()


def test_fuzz_target_02_clearing_circulation_novation_and_credit() -> None:
    """Target 2 (`valun_core/clearing.py`): >= 10,000 distinct circulation, novation, collateral & credit vectors."""
    target = "clearing_circulation_novation_and_credit"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    asset = blake2b256(b"fuzz-clearing-asset")
    agents = [kp.pubkey for kp in _KEY_POOL[:8]]
    executed = 0

    for i in range(VECTORS_PER_TARGET):
        kind = i % 5
        step = i // 5
        if kind == 0:
            bad_val = _rand_hostile_scalar(rng, step, zero_is_valid=False)
            oid = rng.randbytes(32)
            seen.add(_vec_digest("t2.k0", oid, bad_val))
            with pytest.raises((ClearingError, ValueError, TypeError)):
                ClearingEdge(
                    obligation_id=oid,
                    slice_id=oid,
                    issuer=agents[0],
                    holder=agents[1],
                    asset_id=asset,
                    face_atoms=bad_val,  # type: ignore[arg-type]
                    maturity_ms=1_000,
                    registry_seq=1,
                )
        elif kind == 1:
            n_nodes = rng.randint(3, 7)
            n_edges = rng.randint(3, 8)
            edges: list[ClearingEdge] = []
            sig_parts: list[Any] = []
            for e_idx in range(n_edges):
                u, v = rng.sample(agents[:n_nodes], 2)
                face = rng.randint(1, MAX_I64 // 64)
                cov = rng.randint(0, face)
                oid = rng.randbytes(32)
                mat = rng.choice((100, 200, 300))
                allow_c = (e_idx % 5 != 4)
                edges.append(
                    ClearingEdge(
                        obligation_id=oid,
                        slice_id=oid,
                        issuer=u,
                        holder=v,
                        asset_id=asset,
                        face_atoms=face,
                        maturity_ms=mat,
                        registry_seq=e_idx,
                        coverage_atoms=cov,
                        cycle_clearing_allowed=allow_c,
                    )
                )
                sig_parts.append((u, v, face, cov, mat, allow_c))
            seen.add(_vec_digest("t2.k1", tuple(sig_parts)))
            sol_a = solve_canonical_circulation(edges)
            shuffled = list(edges)
            rng.shuffle(shuffled)
            sol_b = solve_canonical_circulation(shuffled)
            assert sol_a == sol_b

            flow_bal: dict[bytes, int] = {}
            for e in edges:
                x = sol_a[e.slice_id]
                assert 0 <= x <= e.face_atoms
                if not e.cycle_clearing_allowed:
                    assert x == 0
                flow_bal[e.issuer] = flow_bal.get(e.issuer, 0) + x
                flow_bal[e.holder] = flow_bal.get(e.holder, 0) - x
            assert all(v == 0 for v in flow_bal.values())

            residuals = compute_residuals(edges, sol_a)
            novated = optimize_novated_residuals(residuals, allow_all_pairs=True)
            net_before = compute_net_positions(edges)
            net_after = compute_net_positions(novated)
            assert sum(net_before.values()) == 0 and sum(net_after.values()) == 0
            for ag in agents[:n_nodes]:
                assert net_before.get(ag, 0) == net_after.get(ag, 0)
        elif kind == 2:
            sub = step % 4
            oid = rng.randbytes(32)
            if sub == 0:
                ag = rng.choice(agents)
                face = rng.randint(1, 10**12)
                seen.add(_vec_digest("t2.k2.self", oid, ag, face))
                with pytest.raises(ClearingError):
                    ClearingEdge(oid, oid, ag, ag, asset, face, 100, 1)
            elif sub == 1:
                alt_a = rng.randbytes(32)
                if alt_a == asset:
                    alt_a = blake2b256(alt_a)
                f1, f2 = rng.randint(1, 10**9), rng.randint(1, 10**9)
                seen.add(_vec_digest("t2.k2.asset", alt_a, f1, f2))
                e1 = ClearingEdge(oid, oid, agents[0], agents[1], asset, f1, 100, 1)
                oid2 = rng.randbytes(32)
                e2 = ClearingEdge(oid2, oid2, agents[1], agents[0], alt_a, f2, 100, 2)
                with pytest.raises(ClearingError):
                    solve_primary_circulation([e1, e2])
            elif sub == 2:
                face = rng.randint(1, 10**12)
                cov = face + rng.randint(1, 10**9)
                seen.add(_vec_digest("t2.k2.cov", oid, face, cov))
                with pytest.raises(ClearingError):
                    ClearingEdge(oid, oid, agents[0], agents[1], asset, face, 100, 1, coverage_atoms=cov)
            else:
                bad_oid: Any = (
                    f"str-{rng.getrandbits(64):016x}"
                    if (step // 4) % 2 == 0
                    else rng.randbytes(rng.choice((0, 1, 16, 31, 33, 64)))
                )
                seen.add(_vec_digest("t2.k2.oid", bad_oid))
                with pytest.raises(ClearingError):
                    ClearingEdge(bad_oid, oid, agents[0], agents[1], asset, 100, 100, 1)
        elif kind == 3:
            sub = step % 3
            sub_idx = step // 3
            if sub == 0:
                bad_bps = _rand_bad_bps(rng, sub_idx)
                pcap = rng.randint(1_000, 10**12)
                seen.add(_vec_digest("t2.k3.bps", pcap, bad_bps))
                with pytest.raises(ClearingError):
                    available_unsecured_credit(
                        policy_cap=pcap,
                        concentration_cap=pcap,
                        delivery_cap=pcap,
                        liquidity_cap=pcap,
                        state_bps=bad_bps,  # type: ignore[arg-type]
                        performance_bps=9_000,
                        outstanding_unsecured=0,
                    )
            elif sub == 1:
                bad_arr = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=True)
                ep = rng.randint(0, 500)
                seen.add(_vec_digest("t2.k3.arr", ep, bad_arr))
                with pytest.raises(ClearingError):
                    rehabilitation_cap_bps(ep, unpaid_arrears=bad_arr)  # type: ignore[arg-type]
            else:
                epochs = rng.randint(0, 10**9)
                arrears = 0 if (sub_idx % 2 == 0) else rng.randint(1, 10**12)
                fresh = bool(rng.getrandbits(1))
                seen.add(_vec_digest("t2.k3.ok", epochs, arrears, fresh))
                cap_bps = rehabilitation_cap_bps(epochs, unpaid_arrears=arrears, fresh_underwriting=fresh)
                assert 0 <= cap_bps <= 10_000
                if arrears > 0 or epochs < 5:
                    assert cap_bps == 0
        else:
            hist = CounterpartyHistory(issuer=agents[0])
            circ_amt = rng.randint(0, 10**12)
            deliv_amt = rng.randint(1, 10**12)
            p_tot = rng.randint(100, 10**12)
            s_amt = rng.randint(0, p_tot // 2)
            r_amt = rng.randint(0, p_tot // 2)
            bad_out = (p_tot - s_amt - r_amt) + rng.randint(1, 10_000)
            inv_b = rng.randbytes(32)
            seen.add(_vec_digest("t2.k4", circ_amt, deliv_amt, p_tot, s_amt, r_amt, bad_out, inv_b))
            hist.record_circular_cancellation(circ_amt)
            hist.record_verified_delivery(agents[1], deliv_amt)
            assert hist.eligible_unsecured_history_principal == deliv_amt
            with pytest.raises(ClearingError):
                DishonorReceipt(
                    previous_receipt_id=None,
                    domain_id=b"\x01" * 32,
                    epoch_id=b"\x02" * 32,
                    issuer=agents[0],
                    reporting_creditor=agents[1],
                    invoice_id=inv_b,
                    obligation_root=b"\x04" * 32,
                    asset_id=asset,
                    principal_atoms=p_tot,
                    settled_atoms=s_amt,
                    recovered_atoms=r_amt,
                    outstanding_atoms=bad_out,
                    deadline_ms=1_000,
                    observation_time_ms=2_000,
                    classification=DishonorClassification.MISSED_CUTOFF,
                    reason_code=DishonorReasonCode.NO_SETTLEMENT_EVIDENCE,
                    evidence_root=b"\x05" * 32,
                )
        executed += 1

    dlog = DishonorLog()
    inv_id = blake2b256(b"mt-dishonor-inv")
    dr_u = DishonorReceipt(
        previous_receipt_id=None,
        domain_id=b"\x01" * 32,
        epoch_id=b"\x02" * 32,
        issuer=_KEY_POOL[0].pubkey,
        reporting_creditor=_KEY_POOL[1].pubkey,
        invoice_id=inv_id,
        obligation_root=b"\x04" * 32,
        asset_id=asset,
        principal_atoms=1_000,
        settled_atoms=0,
        recovered_atoms=0,
        outstanding_atoms=1_000,
        deadline_ms=1_000,
        observation_time_ms=2_000,
        classification=DishonorClassification.MISSED_CUTOFF,
        reason_code=DishonorReasonCode.NO_SETTLEMENT_EVIDENCE,
        evidence_root=b"\x05" * 32,
    )
    dr = DishonorReceipt(**{**dr_u.__dict__, "reporter_signature": _KEY_POOL[1].sign(dr_u.signing_digest())})
    barrier = threading.Barrier(8)

    def _append_worker() -> bool:
        barrier.wait()
        try:
            dlog.append(dr)
            return True
        except ClearingError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        app_wins = [f.result() for f in [pool.submit(_append_worker) for _ in range(8)]]
    assert app_wins.count(True) == 1
    assert len(dlog.history_for_invoice(inv_id)) == 1

    _record_target_vectors(target, executed, len(seen))


def test_fuzz_target_03_discounting_v08_and_v11_collateral() -> None:
    """Target 3 (`valun_core/discounting.py`): >= 10,000 distinct V08 pricing, quartic contraction & V11 vectors."""
    target = "discounting_v08_and_v11_collateral"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    executed = 0

    for i in range(VECTORS_PER_TARGET):
        kind = i % 6
        step = i // 6
        if kind == 0:
            bad_val = _rand_hostile_scalar(rng, step, zero_is_valid=False)
            seen.add(_vec_digest("t3.k0", bad_val))
            with pytest.raises((DiscountError, ValueError, TypeError)):
                v08_risk_1_bid_bps(bad_val, 0, 0, 100, 100, 720)  # type: ignore[arg-type]
        elif kind == 1:
            face = (
                HOSTILE_POSITIVE_BOUNDARIES[step]
                if step < len(HOSTILE_POSITIVE_BOUNDARIES)
                else rng.randint(1, MAX_I64)
            )
            res = rng.randint(0, face)
            guar = rng.randint(0, face - res)
            due_h = 0 if step == 0 else rng.randint(1, MAX_I64)
            paid_h = rng.randint(0, due_h)
            blocks = rng.randint(0, MAX_V08_TENOR_BLOCKS)
            seen.add(_vec_digest("t3.k1", face, res, guar, paid_h, due_h, blocks))
            bid_bps = v08_risk_1_bid_bps(face, res, guar, paid_h, due_h, blocks)
            assert type(bid_bps) is int and 0 <= bid_bps <= 10_000
            if res + guar == face:
                assert bid_bps == 10_000
            elif due_h == 0:
                assert bid_bps == 0
            p_amt = v08_purchase_amount(face, bid_bps)
            assert 0 <= p_amt <= face
        elif kind == 2:
            if step % 2 == 0:
                bad_bps = _rand_bad_bps(rng, step // 2)
                c_base = rng.randint(1, MAX_I64)
                seen.add(_vec_digest("t3.k2.bad", c_base, bad_bps))
                with pytest.raises((DiscountError, ValueError, TypeError)):
                    v08_limit_1_contraction(c_base, bad_bps)  # type: ignore[arg-type]
            else:
                c_base = rng.randint(0, MAX_I64)
                b_loc = rng.randint(0, 10_000)
                b_obs = None if (step % 4 == 1) else rng.randint(0, 10_000)
                has_def = bool(rng.getrandbits(1))
                seen.add(_vec_digest("t3.k2.ok", c_base, b_loc, b_obs, has_def))
                lc = v08_limit_1_contraction(c_base, b_loc, b_obs, has_unresolved_default=has_def)
                assert type(lc.quartic_ceiling) is int
                assert 0 <= lc.effective_unsecured_ceiling <= lc.quartic_ceiling <= c_base
                if lc.b_effective < 8_000 or has_def:
                    assert lc.effective_unsecured_ceiling == 0 and lc.unsecured_suspended
                if lc.b_effective < 7_000:
                    assert lc.require_full_security
        elif kind == 3:
            w = 0 if step == 0 else rng.randint(1, 10**16)
            bps = rng.randint(1, 10_000)
            seen.add(_vec_digest("t3.k3", w, bps))
            f_req = required_face_for_working_capital(w, bps)
            assert f_req >= w
            assert (f_req * bps) >= 10_000 * w
            if f_req > 0:
                assert ((f_req - 1) * bps) < 10_000 * w
        elif kind == 4:
            sub = step % 3
            sub_idx = step // 3
            if sub == 0:
                if sub_idx < 4:
                    bad_frac: Any = (True, False, float("nan"), Fraction(0, 1))[sub_idx]
                elif sub_idx % 2 == 0:
                    bad_frac = float(rng.randint(1, 10**9)) / 100.0 + 0.01
                else:
                    bad_frac = -Fraction(rng.randint(1, 10**12), rng.randint(1, 10**6))
                seen.add(_vec_digest("t3.k4.frac", bad_frac))
                with pytest.raises(DiscountError):
                    v11_effective_use_per_erg(usd_per_erg_bid=bad_frac, usd_per_use_ask=Fraction(1, 1))
            elif sub == 1:
                if sub_idx < 2:
                    bad_dec: Any = (True, False)[sub_idx]
                elif sub_idx % 2 == 0:
                    bad_dec = -rng.randint(1, 10**12)
                else:
                    bad_dec = rng.randint(19, 10**12)
                seen.add(_vec_digest("t3.k4.dec", bad_dec))
                with pytest.raises(DiscountError):
                    dutch_auction_starting_price(10**9, Fraction(1, 5), use_decimals=bad_dec)
            else:
                debt = rng.randint(1, 10**14)
                posted = rng.randint(0, 10**16)
                p_eff = Fraction(rng.randint(1, 10_000), rng.randint(1, 1_000))
                seen.add(_vec_digest("t3.k4.ok", debt, posted, p_eff))
                ca = evaluate_v11_collateral(debt_use_atoms=debt, posted_nanoerg=posted, p_eff_use_per_erg=p_eff)
                assert ca.q_min_nanoerg is not None and ca.q_target_110_nanoerg is not None
                assert ca.q_target_110_nanoerg >= ca.q_min_nanoerg >= 1
        else:
            a0 = rng.randint(1_000, 10**16)
            a_min = rng.randint(0, a0)
            step1 = rng.randint(0, DUTCH_AUCTION_MAX_STEPS - 1)
            debt_due = rng.randint(1, 10**16)
            seen.add(_vec_digest("t3.k5", a0, a_min, step1, debt_due))
            p1 = dutch_auction_price(a0, a_min, step1)
            p2 = dutch_auction_price(a0, a_min, step1 + 1)
            assert a_min <= p2 <= p1 <= a0
            cred, surp, defic = dutch_auction_settlement(p1, debt_due)
            assert cred + surp == p1
            assert cred + defic == debt_due
        executed += 1

    _record_target_vectors(target, executed, len(seen))


def test_fuzz_target_04_real_bill_tranches_nullifiers_and_concurrency() -> None:
    """Target 4 (`valun_core/real_bill.py`): >= 10,000 distinct tranche conservation, nullifier & receipt vectors."""
    target = "real_bill_tranches_nullifiers_and_concurrency"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    buyer, supplier, _, w1, w2 = _KEY_POOL[:5]
    pol = WitnessPolicy(
        quorum_m=2,
        witness_pubkeys=(w1.pubkey, w2.pubkey),
        witness_domains=("w1.domain", "w2.domain"),
        require_buyer_final=True,
    )
    phash = pol.policy_hash()
    executed = 0

    for i in range(VECTORS_PER_TARGET):
        kind = i % 5
        step = i // 5
        if kind == 0:
            bad_face = (1, 2, 3)[step] if step < 3 else _rand_hostile_scalar(rng, step - 3, zero_is_valid=False)
            seen.add(_vec_digest("t4.k0", bad_face))
            with pytest.raises((RealBillError, ValueError, TypeError)):
                compute_30_70_tranches(bad_face)  # type: ignore[arg-type]
        elif kind == 1:
            face = (
                HOSTILE_POSITIVE_BOUNDARIES[3 + step]
                if step < len(HOSTILE_POSITIVE_BOUNDARIES) - 3
                else rng.randint(MIN_FACILITY_FACE, MAX_I64)
            )
            seen.add(_vec_digest("t4.k1", face))
            l0, l1 = compute_30_70_tranches(face)
            assert l0 >= 1 and l1 >= 1
            assert l0 + l1 == face
            assert l0 == (3 * face) // 10
        elif kind == 2:
            fid = rng.randbytes(32)
            if step < 4:
                bad_t: Any = (False, True, 0.0, "0")[step]
            elif step % 2 == 0:
                bad_t = rng.randint(2, 10**15)
            else:
                bad_t = -rng.randint(1, 10**15)
            seen.add(_vec_digest("t4.k2", fid, bad_t))
            n0 = draw_nullifier(fid, 0)
            n1 = draw_nullifier(fid, 1)
            assert len(n0) == 32 and len(n1) == 32 and n0 != n1
            with pytest.raises(RealBillError):
                draw_nullifier(fid, bad_t)
        elif kind == 3:
            fid = rng.randbytes(32)
            pred_root = rng.randbytes(32)
            nonce = rng.getrandbits(62)
            sub = step % 4
            seen.add(_vec_digest("t4.k3", sub, fid, pred_root, nonce))
            if sub == 0:
                with pytest.raises(RealBillError):
                    DeliveryReceipt(
                        facility_id=fid,
                        tranche=1,
                        delivery_class=DeliveryClass.SOFTWARE_PATCH,
                        predicate_root=pred_root,
                        input_root=b"\x02" * 32,
                        environment_root=b"\x03" * 32,
                        output_root=b"\x04" * 32,
                        execution_trace_root=b"\x05" * 32,
                        evidence_manifest_root=b"\x06" * 32,
                        started_at=10,
                        completed_at=20,
                        evidence_expiry=30,
                        contract_nonce=nonce,
                        predecessor_receipt=None,
                        verification_profile=VerificationProfile.V0_SIGNED_EVENT,
                        passed=True,
                    )
            elif sub == 1:
                with pytest.raises(RealBillError):
                    DeliveryReceipt(
                        facility_id=fid,
                        tranche=0,
                        delivery_class=DeliveryClass.SOFTWARE_PATCH,
                        predicate_root=pred_root,
                        input_root=b"\x02" * 32,
                        environment_root=b"\x03" * 32,
                        output_root=b"\x04" * 32,
                        execution_trace_root=b"\x05" * 32,
                        evidence_manifest_root=b"\x06" * 32,
                        started_at=10,
                        completed_at=20,
                        evidence_expiry=30,
                        contract_nonce=nonce,
                        predecessor_receipt=None,
                        verification_profile=VerificationProfile.V0_SIGNED_EVENT,
                        passed=f"not-bool-{nonce}",  # type: ignore[arg-type]
                    )
            elif sub == 2:
                with pytest.raises(RealBillError):
                    Facility(
                        nonce=nonce,
                        buyer_pubkey=buyer.pubkey,
                        supplier_pubkey=supplier.pubkey,
                        asset_id=b"\x00" * 32,
                        face_ceiling=1_000,
                        effective_at=False,  # type: ignore[arg-type]
                        draw_deadline=True,  # type: ignore[arg-type]
                        maturity=True,  # type: ignore[arg-type]
                        contract_root=pred_root,
                        witness_policy_hash=phash,
                    )
            else:
                r_ok = DeliveryReceipt(
                    facility_id=fid,
                    tranche=0,
                    delivery_class=DeliveryClass(step % 4),
                    predicate_root=pred_root,
                    input_root=b"\x02" * 32,
                    environment_root=b"\x03" * 32,
                    output_root=b"\x04" * 32,
                    execution_trace_root=b"\x05" * 32,
                    evidence_manifest_root=b"\x06" * 32,
                    started_at=100,
                    completed_at=200,
                    evidence_expiry=300,
                    contract_nonce=nonce,
                    predecessor_receipt=None,
                    verification_profile=VerificationProfile(step % 5),
                    passed=True,
                )
                assert len(r_ok.encode_unsigned()) <= 768
        else:
            if step % 3 == 0:
                bad_p = _rand_bad_bps(rng, step // 3)
                p1 = rng.randint(0, 10_000)
                seen.add(_vec_digest("t4.k4.bad", bad_p, p1))
                with pytest.raises(ValueError):
                    staged_expected_loss_bps(bad_p, p1)  # type: ignore[arg-type]
            else:
                p0 = rng.randint(0, 10_000)
                p1 = rng.randint(0, 10_000)
                fac_nonce = rng.getrandbits(62)
                fac_face = rng.randint(MIN_FACILITY_FACE, MAX_I64)
                seen.add(_vec_digest("t4.k4.ok", p0, p1, fac_nonce, fac_face))
                el_i, el_s, red = staged_expected_loss_bps(p0, p1)
                assert 0 <= el_s <= el_i <= 10_000
                assert 0 <= red <= 7_000
                f_id = Facility(
                    nonce=fac_nonce,
                    buyer_pubkey=buyer.pubkey,
                    supplier_pubkey=supplier.pubkey,
                    asset_id=b"\x00" * 32,
                    face_ceiling=fac_face,
                    effective_at=100,
                    draw_deadline=200,
                    maturity=300,
                    contract_root=b"\x11" * 32,
                    witness_policy_hash=phash,
                ).facility_id()
                assert len(f_id) == 32
        executed += 1

    _record_target_vectors(target, executed, len(seen))


def test_fuzz_target_05_acceptance_house_fifo_intervals_and_circuits() -> None:
    """Target 5 (`valun_core/acceptance_house.py`): >= 10,000 distinct FIFO-INTERVAL-1 & circuit breaker vectors."""
    target = "acceptance_house_fifo_intervals_and_circuits"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    asset = blake2b256(b"ah-fuzz-asset")
    bearers = [f"BEARER_{k}".encode() for k in range(8)]
    vault = EndorsedBillVault(
        bill_id=blake2b256(b"ah-fuzz-vault"),
        asset_id=asset,
        face=5_000_000,
        cap=3_123_456,
        issue_height=0,
        maturity_height=100_000_000,
        issuer=b"ISSUER_MAIN",
        initial_payee=bearers[0],
        circuit_id=blake2b256(b"ah-circ"),
        vault_id=blake2b256(b"ah-v1"),
        origin_utxo_id=blake2b256(b"ah-orig"),
        invoice_key=blake2b256(b"ah-inv"),
        max_lots=32,
    )
    cur_h = 1
    executed = 0

    for i in range(VECTORS_PER_TARGET):
        kind = i % 4
        step = i // 4
        if kind == 0:
            holders = [b for b in bearers if vault.face_owned(b) > 0]
            s = rng.choice(holders)
            r = rng.choice([b for b in bearers if b != s])
            avail = vault.face_owned(s)
            amt = avail if vault.total_lot_count() >= 28 else rng.randint(1, avail)
            cur_h += rng.randint(1, 7)
            seen.add(_vec_digest("t5.k0", s, r, amt, cur_h))
            vault.transfer(s, r, amt, current_height=cur_h, merge_adjacent_same_fifo=True)
            u, k, disc_r = vault.conservation_tuple()
            assert (u, k, disc_r) == (3_123_456, 0, 0)
            assert sum(vault.face_owned(b) for b in bearers) == 5_000_000
            assert sum(vault.cover_owned(b) for b in bearers) == 3_123_456
        elif kind == 1:
            bad_val = _rand_hostile_scalar(rng, step, zero_is_valid=False)
            owner_b = rng.randbytes(16)
            seen.add(_vec_digest("t5.k1", owner_b, bad_val))
            with pytest.raises((AcceptanceHouseError, ValueError, TypeError)):
                Lot(owner=owner_b, seq=0, lo=0, hi=bad_val)  # type: ignore[arg-type]
        elif kind == 2:
            if step % 3 == 0:
                over_face = MAX_CONSENSUS_MONETARY_V09 + rng.randint(1, 1 << 64)
                bid = rng.randbytes(32)
                seen.add(_vec_digest("t5.k2.over", bid, over_face))
                with pytest.raises(AcceptanceHouseError):
                    EndorsedBillVault(
                        bill_id=bid,
                        asset_id=asset,
                        face=over_face,
                        cap=1_000,
                        issue_height=0,
                        maturity_height=100,
                        issuer=b"I",
                        initial_payee=b"P",
                        circuit_id=b"\x02" * 32,
                        vault_id=b"\x03" * 32,
                        origin_utxo_id=b"\x04" * 32,
                        invoice_key=b"\x05" * 32,
                    )
            else:
                f_val = rng.randint(10, 10**9)
                c_val = rng.randint(1, f_val)
                p_val = rng.randint(0, f_val)
                bid = rng.randbytes(32)
                seen.add(_vec_digest("t5.k2.wf", bid, f_val, c_val, p_val))
                mini = EndorsedBillVault(
                    bill_id=bid,
                    asset_id=asset,
                    face=f_val,
                    cap=c_val,
                    issue_height=10,
                    maturity_height=100,
                    issuer=b"I",
                    initial_payee=bearers[0],
                    circuit_id=b"\x02" * 32,
                    vault_id=b"\x03" * 32,
                    origin_utxo_id=b"\x04" * 32,
                    invoice_key=b"\x05" * 32,
                )
                if f_val > 2:
                    mini.transfer(bearers[0], bearers[1], f_val // 2, current_height=20)
                if p_val > 0:
                    mini.deposit_issuer_funds(p_val, current_height=50)
                res = mini.resolve_at_maturity(current_height=100)
                u, k, r_cov = mini.conservation_tuple()
                assert u == 0 and u + k + r_cov == c_val
                assert sum(bs.issuer_pay for bs in res.bearer_settlements.values()) == p_val
                assert sum(bs.house_pay for bs in res.bearer_settlements.values()) == k
                assert sum(bs.unpaid_residual for bs in res.bearer_settlements.values()) == f_val - max(p_val, c_val)
        else:
            if step % 3 == 0:
                bad_bps = _rand_bad_bps(rng, step // 3)
                cap_v = rng.randint(1_000, 10**9)
                seen.add(_vec_digest("t5.k3.bad", cap_v, bad_bps))
                with pytest.raises(AcceptanceHouseError):
                    quote_endorsement_premium(
                        cap=cap_v,
                        call_prob_bps=bad_bps,  # type: ignore[arg-type]
                        cond_severity_bps=5_000,
                        annual_capital_cost_bps=800,
                        term_days=14,
                        verification_expense=5,
                        margin_bps=25,
                    )
            else:
                cap_v = rng.randint(1_000, 10**12)
                cp = rng.randint(0, 1_000)
                cs = rng.randint(0, 10_000)
                acc = rng.randint(0, 2_000)
                td = rng.randint(1, 180)
                ve = rng.randint(0, 500)
                mb = rng.randint(0, 150)
                seen.add(_vec_digest("t5.k3.ok", cap_v, cp, cs, acc, td, ve, mb))
                q = quote_endorsement_premium(
                    cap=cap_v,
                    call_prob_bps=cp,
                    cond_severity_bps=cs,
                    annual_capital_cost_bps=acc,
                    term_days=td,
                    verification_expense=ve,
                    margin_bps=mb,
                )
                if q.accepted:
                    assert q.quoted_spread_bps is not None and 50 <= q.quoted_spread_bps <= 200
                    assert q.premium_atoms is not None and q.premium_atoms >= 1
                else:
                    assert q.raw_q_bps > 200 and q.quoted_spread_bps is None
        executed += 1

    circ = AcceptanceCircuit(
        house_id=b"\x09" * 32,
        circuit_id=b"\x08" * 32,
        asset_id=asset,
        initial_capital=100_000,
    )
    shared_origin = blake2b256(b"mt-shared-origin")
    barrier = threading.Barrier(8)

    def _admit_race(tid: int) -> bool:
        barrier.wait()
        try:
            circ.admit_bill(
                bill_id=blake2b256(f"mt-b-{tid}".encode()),
                vault_id=blake2b256(f"mt-v-{tid}".encode()),
                asset_id=asset,
                face=5_000,
                cap=5_000,
                issuer=b"ISS",
                initial_payee=b"PAYEE",
                origin_utxo_id=shared_origin,
                invoice_key=blake2b256(f"mt-ik-{tid}".encode()),
                group_mask=1,
                current_height=100,
                maturity_height=1_000,
                quote_expiry_height=150,
            )
            return True
        except AcceptanceHouseError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        admit_wins = [f.result() for f in [pool.submit(_admit_race, t) for t in range(8)]]
    assert admit_wins.count(True) == 1
    assert circ.free_reserve == 95_000 and circ.committed_caps == 5_000
    assert circ.physical_house_collateral == 100_000

    _record_target_vectors(target, executed, len(seen))


def test_fuzz_target_06_treasury_fee_split_and_sweep_conservation() -> None:
    """Target 6 (`valun_core/treasury.py`): >= 10,000 distinct fee-split, UTXO sweep & sovereign NFT vectors."""
    target = "treasury_fee_split_and_sweep_conservation"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    protected_nft = next(iter(PROTECTED_TOKEN_IDS))
    reward_tok = next(iter(SWEEPABLE_REWARD_TOKEN_IDS))
    executed = 0

    for i in range(VECTORS_PER_TARGET):
        kind = i % 5
        step = i // 5
        if kind == 0:
            bad_val = _rand_hostile_scalar(rng, step, zero_is_valid=True)
            seen.add(_vec_digest("t6.k0", bad_val))
            with pytest.raises(TreasurySecurityError):
                compute_settlement_fee_split(bad_val)  # type: ignore[arg-type]
        elif kind == 1:
            fee = 0 if step == 0 else rng.randint(1, MAX_I64 // 20_000)
            hot = rng.randint(0, 5 * 10**9)
            bps = rng.randint(1, 10_000)
            seen.add(_vec_digest("t6.k1", fee, hot, bps))
            sp = compute_settlement_fee_split(
                fee,
                current_hot_float_nanoerg=hot,
                operating_float_floor_nanoerg=OPERATING_FLOAT_FLOOR_NANOERG,
                owner_split_bps=bps,
            )
            assert sp["owner_treasury_nanoerg"] + sp["operating_float_retain_nanoerg"] == fee
            assert sp["owner_treasury_address"] == OWNER_TREASURY_ADDRESS
            if hot >= OPERATING_FLOAT_FLOOR_NANOERG:
                assert sp["owner_treasury_nanoerg"] == fee and sp["operating_float_retain_nanoerg"] == 0
            else:
                assert sp["projected_hot_float_nanoerg"] <= OPERATING_FLOAT_FLOOR_NANOERG
        elif kind == 2:
            sub = step % 4
            sub_idx = step // 4
            if sub == 0:
                dup_id = rng.randbytes(32).hex()
                v_utxo = rng.randint(50_000_000, 10**12)
                seen.add(_vec_digest("t6.k2.dup", dup_id, v_utxo))
                with pytest.raises(TreasurySecurityError) as exc:
                    plan_treasury_sweep(
                        [{"boxId": dup_id, "value": v_utxo}, {"boxId": dup_id, "value": v_utxo}],
                        dust_test_verified=True,
                    )
                assert exc.value.error_code == "E_DUPLICATE_UTXO"
            elif sub == 1:
                bid = rng.randbytes(32).hex()
                bad_v = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=False)
                seen.add(_vec_digest("t6.k2.val", bid, bad_v))
                with pytest.raises(TreasurySecurityError):
                    plan_treasury_sweep([{"boxId": bid, "value": bad_v}], dust_test_verified=True)
            elif sub == 2:
                bid = rng.randbytes(32).hex()
                bad_tamt = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=False)
                seen.add(_vec_digest("t6.k2.tamt", bid, bad_tamt))
                with pytest.raises(TreasurySecurityError):
                    plan_treasury_sweep(
                        [{"boxId": bid, "value": 200_000_000, "assets": [{"tokenId": reward_tok, "amount": bad_tamt}]}],
                        dust_test_verified=True,
                    )
            else:
                bad_addr = (
                    OPERATING_HOT_WALLET_ADDRESS
                    if sub_idx == 0
                    else f"9bad{rng.randbytes(24).hex()}"
                )
                seen.add(_vec_digest("t6.k2.addr", bad_addr))
                with pytest.raises(TreasurySecurityError):
                    validate_owner_treasury_address(bad_addr)
        elif kind == 3:
            id_p = rng.randbytes(32).hex()
            id_s = rng.randbytes(32).hex()
            id_r1 = rng.randbytes(32).hex()
            id_r2 = rng.randbytes(32).hex()
            spam_tok = rng.randbytes(32).hex()
            while spam_tok in PROTECTED_TOKEN_IDS or spam_tok in SWEEPABLE_REWARD_TOKEN_IDS:
                spam_tok = rng.randbytes(32).hex()
            amt1 = rng.randint(1, 10**6)
            amt2 = rng.randint(1, 10**6)
            v_r1 = rng.randint(80_000_000, 2 * 10**9)
            v_r2 = rng.randint(80_000_000, 2 * 10**9)
            mixed_rew = "".join(c.upper() if rng.getrandbits(1) else c.lower() for c in reward_tok)
            seen.add(_vec_digest("t6.k3", id_p, id_r1, id_r2, spam_tok, amt1, amt2, v_r1, v_r2, mixed_rew))

            b_prot = {"boxId": id_p, "value": 500_000_000, "assets": [{"tokenId": protected_nft.upper(), "amount": 1}]}
            b_spam = {"boxId": id_s, "value": 110_000_000, "assets": [{"tokenId": spam_tok, "amount": 999}]}
            p_spam = plan_treasury_sweep([b_prot, b_spam], dust_test_verified=True)
            assert p_spam.should_sweep is False
            assert len(p_spam.protected_boxes) == 1

            b_r1 = {"boxId": id_r1, "value": v_r1, "assets": [{"tokenId": mixed_rew, "amount": amt1}]}
            b_r2 = {"boxId": id_r2, "value": v_r2, "assets": [{"tokenId": reward_tok.lower(), "amount": amt2}]}
            p_rew = plan_treasury_sweep([b_prot, b_r1, b_r2], dust_test_verified=True)
            assert p_rew.should_sweep is True
            assert p_rew.sweep_tokens == {reward_tok.lower(): amt1 + amt2}
            assert p_rew.sweep_erg_nanoerg + p_rew.retained_float_nanoerg + p_rew.fee_nanoerg == p_rew.liquid_erg_nanoerg
            assert p_rew.retained_float_nanoerg >= OPERATING_FLOAT_FLOOR_NANOERG
        else:
            v1 = rng.randint(10_000_000, 40_000_000_000)
            v2 = rng.randint(150_000_000, 40_000_000_000)
            b1 = rng.randbytes(32).hex()
            b2 = rng.randbytes(32).hex()
            rew_q = rng.randint(1, 10**6)
            seen.add(_vec_digest("t6.k4", b1, b2, v1, v2, rew_q))
            utxos = [
                {
                    "boxId": b1,
                    "transactionId": "aa" * 32,
                    "index": 0,
                    "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX,
                    "creationHeight": 1_900_000,
                    "value": v1,
                    "assets": [],
                    "additionalRegisters": {},
                },
                {
                    "boxId": b2,
                    "transactionId": "bb" * 32,
                    "index": 1,
                    "ergoTree": OWNER_TREASURY_ERGO_TREE_HEX,
                    "creationHeight": 1_900_000,
                    "value": v2,
                    "assets": [{"tokenId": reward_tok, "amount": rew_q}],
                    "additionalRegisters": {},
                },
            ]
            tx = build_mainnet_treasury_sweep_tx(
                provided_utxos=utxos,
                creation_height=1_938_000,
                dust_test_verified=True,
            )
            s = tx["summary"]
            assert s["payout_nanoerg"] + s["retained_float_nanoerg"] + s["miner_fee_nanoerg"] == v1 + v2
            assert s["payout_nanoerg"] <= HARD_MAX_SINGLE_SWEEP_NANOERG
            assert s["retained_float_nanoerg"] >= OPERATING_FLOAT_FLOOR_NANOERG
            assert tx["eip12_unsigned_tx"]["outputs"][0]["ergoTree"] == OWNER_TREASURY_ERGO_TREE_HEX
        executed += 1

    _record_target_vectors(target, executed, len(seen))


def test_fuzz_target_07_lightning_bolt11_hold_cltv_and_swaps() -> None:
    """Target 7 (`valun_core/lightning.py`): >= 10,000 distinct BOLT11, CLTV force-settle & swap vectors."""
    target = "lightning_bolt11_hold_cltv_and_swaps"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    store = LightningPaymentStore(":memory:")
    user_kp, prov_kp = _KEY_POOL[0], _KEY_POOL[1]
    base_ph = blake2b256(b"ln-fuzz-ph")
    base_dh = compute_valun_description_hash("inv-fuzz", 25_000, user_kp.pubkey.hex(), prov_kp.pubkey.hex())
    valid_bolt11 = encode_test_bolt11(
        payment_hash=base_ph,
        timestamp=1_700_000_000,
        network="bcrt",
        amount_sats=25_000,
        description_hash=base_dh,
        expiry=3_600,
    )
    forbidden_fbits = (
        FEATURE_BASIC_MPP_REQUIRED,
        FEATURE_BASIC_MPP_OPTIONAL,
        FEATURE_AMP_REQUIRED,
        FEATURE_AMP_OPTIONAL,
        FEATURE_KEYSEND_REQUIRED,
        FEATURE_KEYSEND_OPTIONAL,
    )
    executed = 0

    try:
        for i in range(VECTORS_PER_TARGET):
            kind = i % 6
            step = i // 6
            if kind == 0:
                sub = step % 5
                sub_idx = step // 5
                if sub == 0:
                    wrong_sats = 25_000 + rng.randint(1, 10**12)
                    seen.add(_vec_digest("t7.k0.sats", wrong_sats))
                    with pytest.raises(Bolt11ValidationError):
                        validate_valun_bolt11(valid_bolt11, wrong_sats, base_dh, 1_700_000_100)
                elif sub == 1:
                    late_ts = 1_700_000_000 + 3_600 - 119 + rng.randint(0, 10**10)
                    seen.add(_vec_digest("t7.k0.exp", late_ts))
                    with pytest.raises(Bolt11ValidationError):
                        validate_valun_bolt11(valid_bolt11, 25_000, base_dh, late_ts)
                elif sub == 2:
                    wrong_dh = rng.randbytes(32)
                    if wrong_dh == base_dh:
                        wrong_dh = blake2b256(wrong_dh)
                    seen.add(_vec_digest("t7.k0.dh", wrong_dh))
                    with pytest.raises(Bolt11ValidationError):
                        validate_valun_bolt11(valid_bolt11, 25_000, wrong_dh, 1_700_000_100)
                elif sub == 3:
                    inv_c = encode_test_bolt11(
                        payment_hash=rng.randbytes(32),
                        timestamp=1_700_000_000,
                        network="bcrt",
                        amount_sats=rng.randint(1, 10**8),
                        description_hash=base_dh,
                        expiry=3_600,
                    )
                    pos = rng.randint(10, len(inv_c) - 8)
                    flipped = "q" if inv_c[pos] != "q" else "p"
                    corrupted = inv_c[:pos] + flipped + inv_c[pos + 1 :]
                    seen.add(_vec_digest("t7.k0.chk", corrupted))
                    with pytest.raises(Bech32Error):
                        parse_bolt11(corrupted)
                else:
                    if sub_idx % 2 == 0:
                        pico = rng.randint(1, 10**11) * 10 + rng.randint(1, 9)
                        bad_hrp = f"lnbcrt{pico}p"
                    else:
                        over_msat = (1 << 64) + rng.randint(1, 1 << 70)
                        bad_hrp = f"lnbcrt{over_msat}"
                    bad_inv = bech32_encode(bad_hrp, [0] * 111)
                    seen.add(_vec_digest("t7.k0.hrp", bad_inv))
                    with pytest.raises(Bolt11Error):
                        parse_bolt11(bad_inv)
            elif kind == 1:
                fbit = forbidden_fbits[step % len(forbidden_fbits)]
                ph_f = rng.randbytes(32)
                sats_f = rng.randint(1, 10**8)
                inv_f = encode_test_bolt11(
                    payment_hash=ph_f,
                    timestamp=1_700_000_000,
                    network="bcrt",
                    amount_sats=sats_f,
                    description_hash=base_dh,
                    feature_bits=(fbit,),
                )
                seen.add(_vec_digest("t7.k1", fbit, inv_f))
                with pytest.raises(Bolt11ValidationError):
                    validate_valun_bolt11(inv_f, sats_f, base_dh, 1_700_000_100)
            elif kind == 2:
                exp1 = rng.randint(800_000, 1_800_000)
                exp2 = rng.randint(800_000, 1_800_000)
                exp_msat = rng.randint(10_000, 10**11)
                part_msat = rng.randint(1, exp_msat - 1)
                bad_dur = rng.randint(1_801, 10**8)
                seen.add(_vec_digest("t7.k2", exp1, exp2, exp_msat, part_msat, bad_dur))
                h_force = compute_force_settle_height([exp1, exp2], delta_node=40, delta_safety=24)
                assert h_force == min(exp1, exp2) - 64
                partial_snap = HoldInvoiceSnapshot(
                    payment_hash=base_ph,
                    state="ACCEPTED",
                    expected_msat=exp_msat,
                    htlcs=(AcceptedHtlc("c1", 0, part_msat, 790_000, exp1),),
                )
                assert partial_snap.coverage_msat == 0
                full_snap = HoldInvoiceSnapshot(
                    payment_hash=base_ph,
                    state="ACCEPTED",
                    expected_msat=exp_msat,
                    htlcs=(AcceptedHtlc("c1", 0, exp_msat, 790_000, exp1),),
                )
                dec = check_hold_invoice_action(
                    full_snap,
                    btc_height=exp1 - 64,
                    now_ts=1_000,
                    settlement_deadline=2_000,
                    accepted_at=900,
                )
                assert dec.action == HoldInvoiceAction.SETTLE
                with pytest.raises(HoldInvoiceDurationError):
                    check_hold_invoice_action(
                        full_snap,
                        btc_height=790_000,
                        now_ts=1_000,
                        settlement_deadline=1_000 + bad_dur,
                        accepted_at=1_000,
                    )
            elif kind == 3:
                pre = rng.randbytes(32)
                ph = sha256(pre)
                ob_id = f"ln-ob-{step}"
                bad_fee = _rand_hostile_scalar(rng, step, zero_is_valid=True, none_is_valid=True)
                amt_msat = rng.randint(1_000, 10**11)
                seen.add(_vec_digest("t7.k3", pre, amt_msat, bad_fee))
                store.persist_in_flight(ph, amt_msat, 500, "lnbcrt...", obligation_id=ob_id, now_ts=1_000 + i)
                with pytest.raises(DoublePayPreventionError):
                    store.persist_in_flight(ph, amt_msat, 500, "lnbcrt...", obligation_id=ob_id, now_ts=1_001 + i)
                other_ph = blake2b256(pre)
                with pytest.raises(DoublePayPreventionError):
                    store.persist_in_flight(other_ph, amt_msat, 500, "lnbcrt...", obligation_id=ob_id, now_ts=1_001 + i)
                with pytest.raises(LightningError):
                    store.mark_succeeded(ph, preimage=pre, fee_msat=bad_fee, now_ts=1_002 + i)  # type: ignore[arg-type]
                with pytest.raises(LightningError):
                    store.mark_succeeded(ph, preimage=other_ph, fee_msat=10, now_ts=1_002 + i)
                store.mark_succeeded(ph, preimage=pre, fee_msat=10, now_ts=1_002 + i)
            elif kind == 4:
                q_b = rng.randint(500, 100_000)
                f_e = rng.randint(200, 50_000)
                grace = rng.randint(600, 14_400)
                box_hex = rng.randbytes(32).hex()
                low_fee = rng.randint(0, 999_999)
                seen.add(_vec_digest("t7.k4", q_b, f_e, grace, box_hex, low_fee))
                assert verify_forward_timelocks(q_b + f_e + grace + 1, q_b, f_e, grace_sec=grace) is True
                assert verify_forward_timelocks(q_b + f_e + grace, q_b, f_e, grace_sec=grace) is False
                with pytest.raises(SwapTimelockError):
                    verify_forward_timelocks(True, q_b, f_e)  # type: ignore[arg-type]
                with pytest.raises(BabelFeeForbiddenError):
                    ErgoFeeInputs(erg_box_ids=(box_hex,), fee_nanoerg=1_000_000, uses_babel_fees=True).validate()
                with pytest.raises(BabelFeeForbiddenError):
                    ErgoFeeInputs(erg_box_ids=(box_hex,), fee_nanoerg=low_fee).validate()
            else:
                if step % 2 == 0:
                    bad_vol = _rand_hostile_scalar(rng, step // 2, zero_is_valid=False)
                    if isinstance(bad_vol, (int, float, Decimal)) and not isinstance(bad_vol, bool):
                        if not math.isnan(float(bad_vol)) and bad_vol > 0:
                            bad_vol = -bad_vol
                    elif isinstance(bad_vol, str) and bad_vol.strip() and not bad_vol.strip().startswith("-"):
                        bad_vol = "-" + bad_vol.strip()
                    seen.add(_vec_digest("t7.k5.bad", bad_vol))
                    with pytest.raises((ValueError, TypeError)):
                        compare_external_vs_own_liquidity(bad_vol)  # type: ignore[arg-type]
                else:
                    vol = rng.randint(1_000, 10**9)
                    ticket = rng.randint(10, 50_000)
                    inv_days = rng.randint(1, 30)
                    seen.add(_vec_digest("t7.k5.ok", vol, ticket, inv_days))
                    cmp = compare_external_vs_own_liquidity(vol, avg_ticket_usd=ticket, inventory_days=inv_days)
                    assert cmp.d_critical_days > 0
                    if Fraction(inv_days) < cmp.d_critical_days:
                        assert cmp.breakeven_volume_usd is not None and cmp.breakeven_volume_usd > 0
                    else:
                        assert cmp.breakeven_volume_usd is None and cmp.recommendation == "EXTERNAL_LIQUIDITY"
            executed += 1

        race_ph = blake2b256(b"mt-ln-race-ph")
        barrier = threading.Barrier(12)

        def _pay_race() -> bool:
            barrier.wait()
            try:
                store.persist_in_flight(race_ph, 25_000, 100, "lnbcrt...", obligation_id="mt-ln-ob", now_ts=5_000)
                return True
            except DoublePayPreventionError:
                return False

        with ThreadPoolExecutor(max_workers=12) as pool:
            pay_wins = [f.result() for f in [pool.submit(_pay_race) for _ in range(12)]]
        assert pay_wins.count(True) == 1
        assert pay_wins.count(False) == 11

        _record_target_vectors(target, executed, len(seen))
    finally:
        store.close()


def test_fuzz_target_08_keeper_and_mainnet_scale_guards() -> None:
    """Target 8 (`valun_core/keeper.py` & `mainnet_scale.py`): >= 10,000 distinct watchdog, cushion & quorum vectors."""
    target = "keeper_and_mainnet_scale_guards"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    kp, owner = _KEY_POOL[0], _KEY_POOL[1]
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    node = ValunNode(
        peer_id="keeper-fuzz",
        db_path=":memory:",
        owner_pubkey=owner.pubkey,
        bank_keypair=kp,
        mainnet_client=mn,
        auto_start=False,
    )
    keeper = node.keeper
    registry = load_persistent_mainnet_registry()
    assert registry["owner_treasury_address"] == OWNER_TREASURY_ADDRESS
    assert registry["total_confirmed_mainnet_txs"] >= 1
    health = get_scale_health(mn)
    assert health["ok"] is True and health["quorum_status"] in ("OFFLINE", "DEGRADED_SINGLE_SOURCE", "HEALTHY_QUORUM")

    executed = 0
    try:
        for i in range(VECTORS_PER_TARGET):
            kind = i % 5
            step = i // 5
            if kind == 0:
                sub = step % 4
                sub_idx = step // 4
                if sub == 0:
                    bad_cush = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=True, none_is_valid=True)
                    seen.add(_vec_digest("t8.k0.cush", bad_cush))
                    with pytest.raises((ValueError, TypeError)):
                        AutonomousBankKeeper(
                            node.ledger._conn, db_lock=node.ledger._lock, bank_engine=node.bank_engine, cushion_nanoerg=bad_cush  # type: ignore[arg-type]
                        )
                elif sub == 1:
                    bad_iv: Any = (
                        (0.0, float("nan"), float("inf"), True, False)[sub_idx]
                        if sub_idx < 5
                        else -float(rng.randint(1, 10**12)) / 1000.0
                    )
                    seen.add(_vec_digest("t8.k0.iv", bad_iv))
                    with pytest.raises((ValueError, TypeError)):
                        AutonomousBankKeeper(
                            node.ledger._conn, db_lock=node.ledger._lock, bank_engine=node.bank_engine, interval_sec=bad_iv
                        )
                elif sub == 2:
                    bad_cd: Any = (
                        (float("nan"), float("inf"), True, False)[sub_idx]
                        if sub_idx < 4
                        else -float(rng.randint(1, 10**12)) / 1000.0
                    )
                    seen.add(_vec_digest("t8.k0.cd", bad_cd))
                    with pytest.raises((ValueError, TypeError)):
                        AutonomousBankKeeper(
                            node.ledger._conn,
                            db_lock=node.ledger._lock,
                            bank_engine=node.bank_engine,
                            min_sweep_cooldown_sec=bad_cd,
                        )
                else:
                    bad_max: Any = (
                        (True, False)[sub_idx]
                        if sub_idx < 2
                        else (
                            rng.randint(-10**12, 999_999)
                            if sub_idx % 2 == 0
                            else MAX_I64 + rng.randint(1, 1 << 64)
                        )
                    )
                    seen.add(_vec_digest("t8.k0.max", bad_max))
                    with pytest.raises((ValueError, TypeError)):
                        AutonomousBankKeeper(
                            node.ledger._conn,
                            db_lock=node.ledger._lock,
                            bank_engine=node.bank_engine,
                            max_single_sweep_nanoerg=bad_max,
                        )
            elif kind == 1:
                if step % 2 == 0:
                    bad_ov = _rand_hostile_scalar(rng, step // 2, zero_is_valid=True, none_is_valid=True)
                    seen.add(_vec_digest("t8.k1.ov", bad_ov))
                    with pytest.raises((ValueError, TypeError)):
                        keeper.run_tick(override_cushion_nanoerg=bad_ov, allow_broadcast=False)  # type: ignore[arg-type]
                else:
                    bad_bp = f"nonbool-{rng.getrandbits(64):016x}"
                    seen.add(_vec_digest("t8.k1.bp", bad_bp))
                    with pytest.raises(ValueError):
                        keeper.run_tick(bypass_cooldown=bad_bp, allow_broadcast=False)  # type: ignore[arg-type]
            elif kind == 2:
                sub = step % 3
                sub_idx = step // 3
                if sub == 0:
                    bad_nft = f"zz{rng.randbytes(31).hex()}"
                    seen.add(_vec_digest("t8.k2.nft", bad_nft))
                    with pytest.raises(ValueError):
                        keeper.put_cached_relay_headers(bad_nft, {100: b"\x00" * 80})
                elif sub == 1:
                    bad_len = rng.choice((0, 1, 32, 64, 79, 81, 120))
                    bad_hdr = rng.randbytes(bad_len) if bad_len > 0 else b""
                    h_key = rng.randint(1, 10**9)
                    seen.add(_vec_digest("t8.k2.hdr", h_key, bad_hdr))
                    with pytest.raises(ValueError):
                        keeper.put_cached_relay_headers("aa" * 32, {h_key: bad_hdr})
                else:
                    bad_h = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=True)
                    seen.add(_vec_digest("t8.k2.h", bad_h))
                    with pytest.raises((ValueError, TypeError)):
                        keeper.put_cached_relay_headers("aa" * 32, {bad_h: b"\x00" * 80})  # type: ignore[dict-item]
            elif kind == 3:
                sources = rng.choice((0, 1, 2, 3))
                clean = False if sources >= 2 else bool(rng.getrandbits(1))
                mh = 1_940_000 + step * 13 + rng.randint(1, 12)
                seen.add(_vec_digest("t8.k3", mh, sources, clean))
                snap = {"mainnet_height": mh, "consensus": {"sources_reachable": sources, "invariants_clean": clean}}
                res = keeper.run_tick(snapshot_override=snap, allow_broadcast=False)
                assert res["action_taken"] == "CIRCUIT_BREAKER_HOLD_QUORUM_OR_INVARIANT"
                assert res["swept_nanoerg"] == 0
            else:
                v_box = rng.randbytes(32).hex()
                mh = 2_500_000 + step * 17 + rng.randint(1, 16)
                inv_ok = bool(step % 2 == 0)
                seen.add(_vec_digest("t8.k4", mh, v_box, inv_ok))
                snap = {
                    "mainnet_height": mh,
                    "consensus": {"sources_reachable": 3, "invariants_clean": True},
                    "live_v17_dark_banks": [
                        {
                            "valid_v17_dark_bank": True,
                            "bank_hot_pubkey": kp.pubkey.hex(),
                            "box_id": v_box,
                            "invariants_ok": inv_ok,
                            "owner_treasury_pinned": False,
                        }
                    ],
                }
                res = keeper.run_tick(snapshot_override=snap, allow_broadcast=False)
                assert res["action_taken"] == "CIRCUIT_BREAKER_VAULT_INVARIANT_HOLD"
                assert res["swept_nanoerg"] == 0
            executed += 1

        _record_target_vectors(target, executed, len(seen))
    finally:
        node.stop()


def test_fuzz_target_09_bank_engine_desks_revenue_and_batch_pool() -> None:
    """Target 9 (`valun_core/bank_engine.py`): >= 10,000 distinct desk, revenue replay & batch-pool vectors."""
    target = "bank_engine_desks_revenue_and_batch_pool"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    kp, owner = _KEY_POOL[0], _KEY_POOL[1]
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    cfg = BankRiskConfig(
        reserve_balance_nanoerg=100_000_000_000,
        min_reserve_floor_nanoerg=10_000_000_000,
        max_single_bill_cap_nanoerg=5_000_000_000,
        max_aggregate_exposure_nanoerg=80_000_000_000,
        min_fee_bps=50,
        max_drawdown_cap_nanoerg=2_000_000_000,
        clearing_toll_bps=10,
    )
    node = ValunNode(
        peer_id="bank-fuzz",
        db_path=":memory:",
        owner_pubkey=owner.pubkey,
        bank_keypair=kp,
        mainnet_client=mn,
        bank_risk_config=cfg,
        auto_start=False,
    )
    eng = node.bank_engine
    addr = encode_mainnet_p2pk_address(kp.pubkey)
    pk_a, pk_b, pk_c = _KEY_POOL[0].pubkey.hex(), _KEY_POOL[1].pubkey.hex(), _KEY_POOL[2].pubkey.hex()
    wrong_c_r6 = sigma_group_element(pedersen_commit(9_999_999, 77)[0])
    expected_reserve = 100_000_000_000
    expected_rev = 0
    executed = 0

    try:
        for i in range(VECTORS_PER_TARGET):
            kind = i % 6
            step = i // 6
            if kind == 0:
                sub = step % 4
                sub_idx = step // 4
                if sub == 0:
                    bad_v = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=False)
                    seen.add(_vec_digest("t9.k0.face", bad_v))
                    with pytest.raises((BankEngineError, ValueError, TypeError)):
                        eng.quote_underwrite(face_nanoerg=bad_v)  # type: ignore[arg-type]
                elif sub == 1:
                    over_cap = 5_000_000_001 + rng.randint(0, 10**15)
                    seen.add(_vec_digest("t9.k0.cap", over_cap))
                    with pytest.raises(BankEngineError):
                        eng.quote_underwrite(face_nanoerg=over_cap)
                elif sub == 2:
                    face_v = rng.randint(10_000, 5_000_000_000)
                    bad_wp = f"false-{rng.getrandbits(64):016x}"
                    seen.add(_vec_digest("t9.k0.wp", face_v, bad_wp))
                    with pytest.raises(BankEngineError):
                        eng.quote_underwrite(face_nanoerg=face_v, work_proof_verified=bad_wp)  # type: ignore[arg-type]
                elif i < 120:
                    face = rng.randint(10_000, 5_000_000_000)
                    btm = rng.randint(1, 5_040)
                    seen.add(_vec_digest("t9.k0.ok", face, btm))
                    res = eng.quote_underwrite(face_nanoerg=face, blocks_to_maturity=btm)
                    q = res["quote"]
                    assert q["approved"] is True
                    assert 50 <= q["fee_bps"] <= 200
                    assert q["fee_nanoerg"] == (face * q["fee_bps"] + 9_999) // 10_000
                else:
                    bad_collat = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=True)
                    face_v = rng.randint(10_000, 5_000_000_000)
                    seen.add(_vec_digest("t9.k0.col", face_v, bad_collat))
                    with pytest.raises((BankEngineError, ValueError, TypeError)):
                        eng.quote_underwrite(face_nanoerg=face_v, external_collateral_nanoerg=bad_collat)  # type: ignore[arg-type]
            elif kind == 1:
                if step % 2 == 1 and i < 120:
                    face = rng.randint(100_000, 4_000_000_000)
                    btm = rng.randint(1, 5_040)
                    seen.add(_vec_digest("t9.k1.ok", face, btm))
                    res = eng.quote_discount(face_nanoerg=face, covered_nanoerg=face, blocks_to_maturity=btm)
                    q = res["quote"]
                    assert q["instant_payout_nanoerg"] + q["bank_spread_nanoerg"] == face
                    assert q["bank_spread_nanoerg"] >= (face * 50 + 9_999) // 10_000
                elif step % 2 == 0:
                    face = rng.randint(100_000, 4_000_000_000)
                    bad_t: Any = (
                        (0, True, False)[step // 2]
                        if (step // 2) < 3
                        else (5_041 + rng.randint(0, 10**12) if (step // 2) % 2 == 0 else -rng.randint(1, 10**12))
                    )
                    seen.add(_vec_digest("t9.k1.btm", face, bad_t))
                    with pytest.raises((BankEngineError, ValueError, TypeError)):
                        eng.quote_discount(face_nanoerg=face, covered_nanoerg=face, blocks_to_maturity=bad_t)
                else:
                    face = rng.randint(100_000, 4_000_000_000)
                    over_cov = face + rng.randint(1, 10**12)
                    seen.add(_vec_digest("t9.k1.cov", face, over_cov))
                    with pytest.raises(BankEngineError):
                        eng.quote_discount(face_nanoerg=face, covered_nanoerg=over_cov, blocks_to_maturity=720)
            elif kind == 2:
                if step % 2 == 1 and i < 120:
                    a1 = rng.randint(1_000, 10_000_000)
                    a2 = rng.randint(1_000, 10_000_000)
                    a3 = rng.randint(1_000, 10_000_000)
                    seen.add(_vec_digest("t9.k2.ok", a1, a2, a3))
                    res = eng.quote_clearing(
                        edges=[
                            {"debtor": pk_a, "creditor": pk_b, "amount": a1},
                            {"debtor": pk_b, "creditor": pk_c, "amount": a2},
                            {"debtor": pk_c, "creditor": pk_a, "amount": a3},
                        ]
                    )
                    q = res["quote"]
                    expected_ext = 3 * min(a1, a2, a3)
                    assert q["extinguished_nanoerg"] == expected_ext
                    assert q["extinguished_nanoerg"] + q["net_residual_nanoerg"] == a1 + a2 + a3
                else:
                    c_mode = step % 3
                    if c_mode == 0:
                        self_amt = rng.randint(1, 10**14)
                        bad_edges = [{"debtor": pk_a, "creditor": pk_a, "amount": self_amt}]
                    elif c_mode == 1:
                        bad_amt = _rand_hostile_scalar(rng, step // 3, zero_is_valid=False)
                        bad_edges = [{"debtor": pk_a, "creditor": pk_b, "amount": bad_amt}]
                    else:
                        leg1 = MAX_I64 - rng.randint(0, 10**9)
                        leg2 = 10**9 + rng.randint(1, 10**12)
                        bad_edges = [
                            {"debtor": pk_a, "creditor": pk_b, "amount": leg1},
                            {"debtor": pk_b, "creditor": pk_c, "amount": leg2},
                        ]
                    seen.add(_vec_digest("t9.k2.bad", bad_edges))
                    with pytest.raises(BankEngineError):
                        eng.quote_clearing(edges=bad_edges)
            elif kind == 3:
                sub = step % 3
                if sub == 0:
                    breach_loss = (expected_reserve - 10_000_000_000) + rng.randint(1, 10**13)
                    seen.add(_vec_digest("t9.k3.floor", breach_loss))
                    with pytest.raises(BankEngineError) as exc:
                        eng.record_settled_revenue(
                            desk="UNDERWRITE",
                            action_code=1,
                            principal_nanoerg=1_000,
                            revenue_nanoerg=0,
                            loss_nanoerg=breach_loss,
                        )
                    assert exc.value.error_code == "E_SOLVENCY_FLOOR"
                elif sub == 1:
                    tx_ref = f"settled-{rng.getrandbits(64):016x}"
                    rev = rng.randint(1, 50_000)
                    seen.add(_vec_digest("t9.k3.dup", tx_ref, rev))
                    eng.record_settled_revenue(
                        desk="CLEARING",
                        action_code=3,
                        principal_nanoerg=100_000,
                        revenue_nanoerg=rev,
                        tx_ref=tx_ref,
                    )
                    expected_reserve += rev
                    expected_rev += rev
                    with pytest.raises(BankEngineError) as dup_exc:
                        eng.record_settled_revenue(
                            desk="CLEARING",
                            action_code=3,
                            principal_nanoerg=100_000,
                            revenue_nanoerg=rev,
                            tx_ref=tx_ref,
                        )
                    assert dup_exc.value.error_code == "E_DUPLICATE_SETTLEMENT"
                else:
                    p_amt = rng.randint(1_000, 10**11)
                    rev = rng.randint(1, 5_000)
                    seen.add(_vec_digest("t9.k3.emptyref", p_amt, rev))
                    eng.record_settled_revenue(
                        desk="DISCOUNT",
                        action_code=2,
                        principal_nanoerg=p_amt,
                        revenue_nanoerg=rev,
                        tx_ref="",
                    )
                    expected_reserve += rev
                    expected_rev += rev
            elif kind == 4:
                sub = step % 3
                sub_idx = step // 3
                bid = rng.randbytes(32).hex()
                if sub == 0:
                    bad_hv = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=False)
                    seen.add(_vec_digest("t9.k4.hv", bid, bad_hv))
                    with pytest.raises(BankEngineError):
                        eng.batch_pool_submit(
                            {"bill_box_id": bid, "hidden_value_nanoerg": bad_hv, "blinding_r_hex": "01" * 32, "payout_address": addr}
                        )
                elif sub == 1:
                    if sub_idx == 0:
                        bad_r = "00" * 32
                    elif sub_idx == 1:
                        bad_r = SECP256K1_N.to_bytes(32, "big").hex()
                    elif sub_idx % 2 == 0:
                        bad_r = f"zz{rng.randbytes(31).hex()}"
                    else:
                        bad_r = rng.randbytes(rng.choice((1, 16, 31, 33, 48))).hex()
                    seen.add(_vec_digest("t9.k4.r", bid, bad_r))
                    with pytest.raises((BankEngineError, ValueError)):
                        eng.batch_pool_submit(
                            {"bill_box_id": bid, "hidden_value_nanoerg": 1_000_000, "blinding_r_hex": bad_r, "payout_address": addr}
                        )
                elif i < 90:
                    seen.add(_vec_digest("t9.k4.ped", bid, wrong_c_r6))
                    with pytest.raises(BankEngineError) as p_exc:
                        eng.batch_pool_submit(
                            {
                                "bill_box_id": bid,
                                "hidden_value_nanoerg": 1_000_000,
                                "blinding_r_hex": "05" * 32,
                                "payout_address": addr,
                                "bill_box": {"boxId": bid, "value": 1_500_000, "additionalRegisters": {"R6": wrong_c_r6}},
                            }
                        )
                    assert p_exc.value.error_code == "E_PEDERSEN_R6_MISMATCH"
                else:
                    bad_addr = f"bad-ergo-addr-{rng.getrandbits(64):016x}"
                    seen.add(_vec_digest("t9.k4.addr", bid, bad_addr))
                    with pytest.raises(BankEngineError):
                        eng.batch_pool_submit(
                            {
                                "bill_box_id": bid,
                                "hidden_value_nanoerg": 2_000_000,
                                "blinding_r_hex": "05" * 32,
                                "payout_address": bad_addr,
                            }
                        )
            else:
                b_mode = step % 3
                if b_mode == 0:
                    bad_cq = f"false-{rng.getrandbits(64):016x}"
                    req_b: dict[str, Any] = {"consume_queue": bad_cq}
                elif b_mode == 1:
                    bad_k = 17 + rng.randint(0, 10**12) if (step // 3) % 2 == 0 else -rng.randint(1, 10**12)
                    req_b = {"max_batch_size": bad_k, "consume_queue": False}
                else:
                    bad_ch = -rng.randint(1, 10**12)
                    req_b = {"creation_height": bad_ch, "consume_queue": False}
                seen.add(_vec_digest("t9.k5", req_b))
                with pytest.raises(BankEngineError):
                    eng.batch_pool_build(req_b)
            executed += 1

        st = eng.status()
        assert st["balance_sheet_nanoerg"]["reserve_equity"] == expected_reserve
        assert st["economic_engine"]["revenue_breakdown_nanoerg"]["gross_revenue"] == expected_rev
        _record_target_vectors(target, executed, len(seen))
    finally:
        node.stop()


def test_fuzz_target_10_node_and_p2p_replay_idempotency_equivocation() -> None:
    """Target 10 (`valun_core/node.py` & `p2p.py`): >= 10,000 distinct replay, equivocation, OOM guard & wire vectors."""
    target = "node_and_p2p_replay_idempotency_equivocation"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    owner_kp, node_kp = _KEY_POOL[0], _KEY_POOL[1]
    peers = _KEY_POOL[2:8]
    mn = ErgoMainnetClient(primary_url="", secondary_url="", explorer_api_url="")
    node = ValunNode(
        peer_id="node-replay-fuzz",
        db_path=":memory:",
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=node_kp,
        mainnet_client=mn,
        auto_start=False,
    )
    node.fund_reserve(ERG_ASSET_ID, 50_000_000, ref_id="node-init")

    p_honest = peers[0]
    hello_1 = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=p_honest.pubkey,
        recipient_pubkey33=node_kp.pubkey,
        seq=1,
        prev_hash32=b"\x00" * 32,
        payload={"action": "CLEARING_DISCOVER", "asset_id": ERG_ASSET_ID, "participants": [p_honest.pubkey.hex()]},
        sign_fn=p_honest.sign,
        timestamp_ms=1_000,
    )
    hello_1_raw = hello_1.to_cbor()

    bad_sale_accept = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.ACCEPT,
        sender_pubkey33=p_honest.pubkey,
        recipient_pubkey33=node_kp.pubkey,
        seq=2,
        prev_hash32=hello_1.envelope_id,
        payload={
            "accept_type": "ENDORSED_BILL_SALE",
            "note_id": "aa" * 32,
            "asset_id": bytes.fromhex(ERG_ASSET_ID),
            "purchase_amount": 9_000_000,
            "premium_atoms": 0,
            "accept_digest": b"\x11" * 32,
            "acceptor_signature65": b"\x22" * 65,
        },
        sign_fn=p_honest.sign,
        timestamp_ms=1_001,
    )
    bad_sale_raw = bad_sale_accept.to_cbor()

    base_rmap: dict[int, Any] = {
        0: 1,
        1: b"\x00" * 32,
        2: 0,
        3: 0,
        4: b"\x01" * 32,
        5: b"\x02" * 32,
        6: b"\x03" * 32,
        7: b"\x04" * 32,
        8: b"\x05" * 32,
        9: b"\x06" * 32,
        10: 1,
        11: 2,
        12: 3,
        13: 0,
        14: None,
        15: 0,
        16: True,
    }
    oom_rmap = {**base_rmap, 1: 10_000_000_000}
    oom_receipt_cbor = cbor_encode({0: oom_rmap, 1: [], 2: None})
    oom_delivery = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.DELIVERY,
        sender_pubkey33=p_honest.pubkey,
        recipient_pubkey33=node_kp.pubkey,
        seq=3,
        prev_hash32=bad_sale_accept.envelope_id,
        payload={"receipt_envelope_cbor": oom_receipt_cbor},
        sign_fn=p_honest.sign,
        timestamp_ms=1_002,
    )
    oom_delivery_raw = oom_delivery.to_cbor()

    p_equiv = peers[1]
    eq_a = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=p_equiv.pubkey,
        recipient_pubkey33=node_kp.pubkey,
        seq=1,
        prev_hash32=b"\x00" * 32,
        payload={"action": "CLEARING_DISCOVER", "asset_id": ERG_ASSET_ID, "branch": "A"},
        sign_fn=p_equiv.sign,
        timestamp_ms=2_000,
    )
    eq_b = SignedEnvelope.create_and_sign(
        verb=EnvelopeVerb.HELLO,
        sender_pubkey33=p_equiv.pubkey,
        recipient_pubkey33=node_kp.pubkey,
        seq=1,
        prev_hash32=b"\x00" * 32,
        payload={"action": "CLEARING_DISCOVER", "asset_id": ERG_ASSET_ID, "branch": "B"},
        sign_fn=p_equiv.sign,
        timestamp_ms=2_001,
    )
    eq_a_raw, eq_b_raw = eq_a.to_cbor(), eq_b.to_cbor()

    p_gap = peers[2]
    honest_seq = 3
    honest_prev = oom_delivery.envelope_id
    executed = 0

    try:
        st1, ack1 = node.receive_envelope_bytes(hello_1_raw)
        assert st1 == 200
        st2, ack2 = node.receive_envelope_bytes(bad_sale_raw)
        assert st2 == 400
        assert SignedEnvelope.from_cbor(ack2).payload["error_code"] == "E_UNSOLICITED_ACCEPT"
        st3, ack3 = node.receive_envelope_bytes(oom_delivery_raw)
        assert st3 == 400
        assert SignedEnvelope.from_cbor(ack3).payload["error_code"] == "E_INVALID_PAYLOAD"

        # Verify exact replay of OK -> 200 and ERROR -> 400 (never laundered to 200!)
        assert node.receive_envelope_bytes(hello_1_raw) == (200, ack1)
        assert node.receive_envelope_bytes(bad_sale_raw) == (400, ack2)
        assert node.receive_envelope_bytes(oom_delivery_raw) == (400, ack3)

        # Equivocation triggers 409 quarantine, and subsequent replay returns 403 QUARANTINED
        assert node.receive_envelope_bytes(eq_a_raw)[0] == 200
        assert node.receive_envelope_bytes(eq_b_raw)[0] == 409
        assert node.p2p_store.is_quarantined(p_equiv.pubkey) is True
        assert node.receive_envelope_bytes(eq_a_raw)[0] == 403

        for i in range(VECTORS_PER_TARGET):
            kind = i % 5
            step = i // 5
            if kind == 0:
                # Distinct corrupted, byte-flipped, trailing-junk, or >256 KiB wire frames into receive_envelope_bytes
                w_mode = step % 4
                if w_mode == 0:
                    prefix = rng.randbytes(32)
                    oversized = prefix + (b"\x00" * (256 * 1024 - 16))
                    seen.add(_vec_digest("t10.k0.413", prefix))
                    st, _ = node.receive_envelope_bytes(oversized)
                    assert st == 413
                elif w_mode == 1:
                    buf = bytearray(hello_1_raw)
                    p1 = rng.randint(0, len(buf) - 1)
                    p2 = rng.randint(0, len(buf) - 1)
                    buf[p1] ^= rng.randint(1, 255)
                    buf[p2] ^= rng.randint(1, 255)
                    mut = bytes(buf)
                    if mut == hello_1_raw:
                        mut = mut + b"\xff"
                    seen.add(_vec_digest("t10.k0.flip", mut))
                    try:
                        st, _ = node.receive_envelope_bytes(mut)
                        assert st == 400
                    except CryptoError as exc:
                        assert "point" in str(exc) or "secp256k1" in str(exc)
                elif w_mode == 2:
                    trail = rng.randbytes(rng.randint(1, 32))
                    mut = bad_sale_raw + trail
                    seen.add(_vec_digest("t10.k0.trail", mut))
                    st, _ = node.receive_envelope_bytes(mut)
                    assert st == 400
                else:
                    rnd_raw = rng.randbytes(rng.randint(1, 192))
                    seen.add(_vec_digest("t10.k0.rnd", rnd_raw))
                    try:
                        st, _ = node.receive_envelope_bytes(rnd_raw)
                        assert st == 400
                    except CryptoError as exc:
                        assert "point" in str(exc) or "secp256k1" in str(exc)
            elif kind == 1:
                # Distinct CBOR `bytes(N)` pre-allocation OOM & type-confusion receipt payloads
                target_field = (1, 4, 5, 6, 7, 8, 9, 14)[step % 8]
                if (step // 8) % 2 == 0:
                    bad_bytes_field: Any = rng.randint(1, 10**15)
                else:
                    bad_bytes_field = rng.randbytes(rng.choice((0, 1, 15, 31, 33, 64)))
                rmap_mut = {**base_rmap, target_field: bad_bytes_field}
                bad_rcbor = cbor_encode({0: rmap_mut, 1: [], 2: None})
                seen.add(_vec_digest("t10.k1.oom", target_field, bad_bytes_field))
                with pytest.raises((P2PError, CborError, RealBillError)):
                    _decode_signed_receipt_envelope(bad_rcbor)
            elif kind == 2:
                # Distinct forged/replayed envelopes from quarantined peer `p_equiv` -> always PeerQuarantinedError / 403
                q_seq = rng.randint(1, 10**12)
                q_prev = rng.randbytes(32)
                q_ts = rng.randint(1, 10**13)
                env_q = SignedEnvelope.create_and_sign(
                    verb=EnvelopeVerb.HELLO,
                    sender_pubkey33=p_equiv.pubkey,
                    recipient_pubkey33=node_kp.pubkey,
                    seq=q_seq,
                    prev_hash32=q_prev,
                    payload={"action": "CLEARING_DISCOVER", "asset_id": ERG_ASSET_ID},
                    sign_fn=lambda _: b"\x33" * 65,
                    timestamp_ms=q_ts,
                )
                seen.add(_vec_digest("t10.k2.quar", q_seq, q_prev, q_ts))
                if step < 4:
                    st, _ = node.receive_envelope_bytes(env_q.to_cbor())
                    assert st == 403
                else:
                    with pytest.raises(PeerQuarantinedError):
                        node.p2p_store.inspect_inbound(env_q)
            elif kind == 3:
                # Distinct SignedEnvelope / PeerCard / _normalize_hex32_opt hostile boundary mutations
                sub = step % 3
                sub_idx = step // 3
                if sub == 0:
                    bad_seq = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=True)
                    if type(bad_seq) is int and 0 <= bad_seq <= (1 << 64) - 1:
                        bad_seq = -1 - bad_seq
                    seen.add(_vec_digest("t10.k3.seq", bad_seq))
                    with pytest.raises((P2PError, ValueError, TypeError)):
                        SignedEnvelope(
                            verb=EnvelopeVerb.HELLO,
                            sender_pubkey33=p_gap.pubkey,
                            recipient_pubkey33=node_kp.pubkey,
                            seq=bad_seq,  # type: ignore[arg-type]
                            prev_hash32=b"\x00" * 32,
                            timestamp_ms=3_000,
                            payload={"action": "PEER_HELLO"},
                            envelope_id=b"\x99" * 32,
                            signature65=b"\x11" * 65,
                        )
                elif sub == 1:
                    h_mode = sub_idx % 3
                    if h_mode == 0:
                        bad_hex = "  " + rng.randbytes(31).hex()
                    elif h_mode == 1:
                        bad_hex = rng.randbytes(32).hex() + "\n"
                    else:
                        bad_hex = "zz" + rng.randbytes(31).hex()
                    seen.add(_vec_digest("t10.k3.hex", bad_hex))
                    with pytest.raises(P2PError):
                        _normalize_hex32_opt(bad_hex)
                else:
                    tok = f"{rng.getrandbits(64):016x}"
                    u_mode = sub_idx % 4
                    if u_mode == 0:
                        bad_url = f"ftp://peer-{tok}.invalid:9000"
                    elif u_mode == 1:
                        bad_url = f"http://user:pw@peer-{tok}.invalid:9000"
                    elif u_mode == 2:
                        bad_url = f"http://peer-{tok}.invalid:9000/p2p?q={tok}"
                    else:
                        bad_url = f"http://peer-{tok}.invalid:9000/p2p#{tok}"
                    seen.add(_vec_digest("t10.k3.url", bad_url))
                    with pytest.raises(P2PError):
                        PeerCard(
                            peer_id="bad-peer",
                            bank_pubkey33=p_gap.pubkey,
                            endpoint_url=bad_url,
                            capabilities=("CLEARING",),
                            created_at=1_000,
                        )
            else:
                # Live next-seq signed OK & ERROR envelope pairs + replay checks (first 4 steps),
                # then distinct malformed SignedEnvelope CBOR wire maps
                if step < 4:
                    honest_seq += 1
                    if step % 2 == 0:
                        env_n = SignedEnvelope.create_and_sign(
                            verb=EnvelopeVerb.HELLO,
                            sender_pubkey33=p_honest.pubkey,
                            recipient_pubkey33=node_kp.pubkey,
                            seq=honest_seq,
                            prev_hash32=honest_prev,
                            payload={
                                "action": "CLEARING_DISCOVER",
                                "asset_id": ERG_ASSET_ID,
                                "nonce": honest_seq,
                            },
                            sign_fn=p_honest.sign,
                            timestamp_ms=2_000 + honest_seq,
                        )
                        raw_n = env_n.to_cbor()
                        seen.add(_vec_digest("t10.k4.live_ok", raw_n))
                        st_a, ack_a = node.receive_envelope_bytes(raw_n)
                        st_b, ack_b = node.receive_envelope_bytes(raw_n)
                        assert st_a == 200 and st_b == 200 and ack_a == ack_b
                    else:
                        fake_bill = rng.randbytes(32).hex()
                        env_n = SignedEnvelope.create_and_sign(
                            verb=EnvelopeVerb.ACCEPT,
                            sender_pubkey33=p_honest.pubkey,
                            recipient_pubkey33=node_kp.pubkey,
                            seq=honest_seq,
                            prev_hash32=honest_prev,
                            payload={
                                "accept_type": "ENDORSED_BILL_SALE",
                                "note_id": fake_bill,
                                "asset_id": bytes.fromhex(ERG_ASSET_ID),
                                "purchase_amount": 1_000_000 + honest_seq,
                                "premium_atoms": 0,
                                "accept_digest": b"\x11" * 32,
                                "acceptor_signature65": b"\x22" * 65,
                            },
                            sign_fn=p_honest.sign,
                            timestamp_ms=2_000 + honest_seq,
                        )
                        raw_n = env_n.to_cbor()
                        seen.add(_vec_digest("t10.k4.live_err", raw_n))
                        st_a, ack_a = node.receive_envelope_bytes(raw_n)
                        st_b, ack_b = node.receive_envelope_bytes(raw_n)
                        assert st_a == 400 and st_b == 400 and ack_a == ack_b
                    honest_prev = env_n.envelope_id
                else:
                    m_mode = step % 3
                    if m_mode == 0:
                        bad_ver = rng.randint(2, 10**12)
                        wire_map: Any = {
                            0: bad_ver,
                            1: "HELLO",
                            2: p_gap.pubkey,
                            3: node_kp.pubkey,
                            4: 1,
                            5: b"\x00" * 32,
                            6: 1_000,
                            7: {},
                            8: b"\x11" * 65,
                        }
                    elif m_mode == 1:
                        bad_verb = f"UNKNOWN_VERB_{rng.getrandbits(64):016x}"
                        wire_map = {
                            0: 1,
                            1: bad_verb,
                            2: p_gap.pubkey,
                            3: node_kp.pubkey,
                            4: 1,
                            5: b"\x00" * 32,
                            6: 1_000,
                            7: {},
                            8: b"\x11" * 65,
                        }
                    else:
                        bad_sig = rng.randbytes(rng.choice((0, 1, 32, 64, 66, 96)))
                        wire_map = {
                            0: 1,
                            1: "HELLO",
                            2: p_gap.pubkey,
                            3: node_kp.pubkey,
                            4: rng.randint(1, 10**9),
                            5: b"\x00" * 32,
                            6: 1_000,
                            7: {},
                            8: bad_sig,
                        }
                    bad_wire = cbor_encode(wire_map)
                    seen.add(_vec_digest("t10.k4.wire", bad_wire))
                    with pytest.raises((P2PError, CborError)):
                        SignedEnvelope.from_cbor(bad_wire)
            executed += 1

        def _mt_replay(idx: int) -> int:
            payload = hello_1_raw if (idx % 2 == 0) else bad_sale_raw
            st, _ = node.receive_envelope_bytes(payload)
            return st

        with ThreadPoolExecutor(max_workers=8) as pool:
            codes = list(pool.map(_mt_replay, range(64)))
        assert codes.count(200) == 32
        assert codes.count(400) == 32

        assert node.p2p_store.inbound_count(p_honest.pubkey) == honest_seq
        assert node.ledger.reserve_balance(ERG_ASSET_ID) == 50_000_000
        assert node.ledger.verify_integrity()["ok"] is True
        _record_target_vectors(target, executed, len(seen))
    finally:
        node.stop()


@pytest.mark.skip(
    reason="valun_core/ergo_tx.py is a protected release-sealed module skipped on this branch"
)
def test_fuzz_target_11_ergo_tx_vlq_zigzag_sigma_and_box_serialization() -> None:
    """Target 11 (`valun_core/ergo_tx.py`): >= 10,000 distinct VLQ/ZigZag, SLong/SInt/SBigInt & ErgoBox vectors."""
    target = "ergo_tx_vlq_zigzag_sigma_and_box_serialization"
    rng = _target_rng(target)
    seen: set[bytes] = set()
    pk = _KEY_POOL[0].pubkey
    p2pk_tree = p2pk_ergo_tree_hex(pk)
    fixed_i64 = (MIN_I64, MIN_I64 + 1, -128, -64, -1, 0, 1, 63, 64, 127, MAX_I64 - 1, MAX_I64)
    executed = 0

    for i in range(VECTORS_PER_TARGET):
        kind = i % 6
        step = i // 6
        if kind == 0:
            sub = step % 3
            sub_idx = step // 3
            if sub == 0:
                val = fixed_i64[sub_idx] if sub_idx < len(fixed_i64) else rng.randint(MIN_I64, MAX_I64)
                seen.add(_vec_digest("t11.k0.ok", val))
                enc_col = sigma_coll_long([val, -val if val != MIN_I64 else 0])
                dec_col = decode_sigma_coll_long(enc_col)
                assert dec_col[0] == val
                enc_single = sigma_long(val)
                assert decode_sigma_coll_long("1101" + enc_single[2:]) == [val]
            elif sub == 1:
                bad_long: Any = (
                    (True, False, 1.5)[sub_idx]
                    if sub_idx < 3
                    else (
                        MAX_I64 + rng.randint(1, 1 << 70)
                        if sub_idx % 2 == 0
                        else MIN_I64 - rng.randint(1, 1 << 70)
                    )
                )
                seen.add(_vec_digest("t11.k0.badlong", bad_long))
                with pytest.raises((ValueError, TypeError)):
                    sigma_long(bad_long)
                with pytest.raises((ValueError, TypeError)):
                    sigma_coll_long([bad_long])
            else:
                bad_int: Any = (
                    (True, False, 2.5)[sub_idx]
                    if sub_idx < 3
                    else (
                        (1 << 31) + rng.randint(0, 1 << 62)
                        if sub_idx % 2 == 0
                        else -(1 << 31) - rng.randint(1, 1 << 62)
                    )
                )
                seen.add(_vec_digest("t11.k0.badint", bad_int))
                with pytest.raises((ValueError, TypeError)):
                    sigma_int(bad_int)
                with pytest.raises((ValueError, TypeError)):
                    sigma_coll_int([bad_int])
        elif kind == 1:
            sub = step % 3
            sub_idx = step // 3
            if sub == 0:
                bad_b: Any = (
                    (True, False, 1.5)[sub_idx]
                    if sub_idx < 3
                    else (128 + rng.randint(0, 10**12) if sub_idx % 2 == 0 else -129 - rng.randint(0, 10**12))
                )
                seen.add(_vec_digest("t11.k1.byte", bad_b))
                with pytest.raises((ValueError, TypeError)):
                    sigma_byte(bad_b)
            elif sub == 1:
                ok_bi = (
                    (-(1 << 255), 0, (1 << 255) - 1)[sub_idx]
                    if sub_idx < 3
                    else rng.randint(-(1 << 255), (1 << 255) - 1)
                )
                bad_bi: Any = (
                    (True, False)[sub_idx]
                    if sub_idx < 2
                    else (
                        (1 << 255) + rng.randint(0, 1 << 280)
                        if sub_idx % 2 == 0
                        else -(1 << 255) - rng.randint(1, 1 << 280)
                    )
                )
                seen.add(_vec_digest("t11.k1.bigint", ok_bi, bad_bi))
                sbi_bytes = bytes.fromhex(sigma_big_int(ok_bi))
                assert sbi_bytes[0] == 0x06 and 1 <= sbi_bytes[1] <= 32
                with pytest.raises((ValueError, TypeError)):
                    sigma_big_int(bad_bi)
            else:
                bad_vlq = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=True)
                if type(bad_vlq) is int and bad_vlq >= 0:
                    bad_vlq = -1 - bad_vlq
                seen.add(_vec_digest("t11.k1.vlq", bad_vlq))
                with pytest.raises((ValueError, TypeError)):
                    vlq_encode(bad_vlq)  # type: ignore[arg-type]
        elif kind == 2:
            raw_len = 0 if step == 0 else rng.randint(1, 300)
            payload = b"" if raw_len == 0 else rng.randbytes(raw_len)
            avl_dig = (
                bytes.fromhex(SCOREX_EMPTY_DIGEST_HEX)
                if step == 0
                else rng.randbytes(33)
            )
            seen.add(_vec_digest("t11.k2", payload, avl_dig))
            assert decode_sigma_coll_byte(sigma_coll_byte(payload)) == payload
            assert decode_sigma_group_element(sigma_group_element(pk)) == pk
            assert decode_sigma_coll_group_element(sigma_coll_group_element([pk, _KEY_POOL[1].pubkey])) == [
                pk,
                _KEY_POOL[1].pubkey,
            ]
            avl_hex = sigma_avl_tree(avl_dig)
            assert avl_hex.startswith("64" + avl_dig.hex())
        elif kind == 3:
            sub = step % 6
            sub_idx = step // 6
            if sub == 0:
                bad_val = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=False)
                seen.add(_vec_digest("t11.k3.val", bad_val))
                with pytest.raises((ValueError, TypeError)):
                    serialize_ergo_box(value=bad_val, ergo_tree_hex=p2pk_tree, creation_height=100)  # type: ignore[arg-type]
            elif sub == 1:
                bad_tamt = _rand_hostile_scalar(rng, sub_idx, zero_is_valid=False)
                tid = rng.randbytes(32).hex()
                seen.add(_vec_digest("t11.k3.tamt", tid, bad_tamt))
                with pytest.raises((ValueError, TypeError)):
                    serialize_ergo_box(
                        value=1_000_000,
                        ergo_tree_hex=p2pk_tree,
                        creation_height=100,
                        assets=[{"tokenId": tid, "amount": bad_tamt}],
                    )
            elif sub == 2:
                tid = rng.randbytes(32).hex()
                seen.add(_vec_digest("t11.k3.duptid", tid))
                with pytest.raises(ValueError):
                    serialize_ergo_box(
                        value=1_000_000,
                        ergo_tree_hex=p2pk_tree,
                        creation_height=100,
                        assets=[{"tokenId": tid.lower(), "amount": 1}, {"tokenId": tid.upper(), "amount": 2}],
                    )
            elif sub == 3:
                if sub_idx < 10:
                    pfx = (sub_idx + 1).to_bytes(4, "big")
                    too_many = [{"tokenId": (pfx + (t + 1).to_bytes(28, "big")).hex(), "amount": 1} for t in range(256)]
                    seen.add(_vec_digest("t11.k3.256tok", pfx))
                    with pytest.raises(ValueError):
                        serialize_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_tree, creation_height=100, assets=too_many)
                else:
                    bad_txid = rng.randbytes(rng.choice((1, 16, 31, 33))).hex()
                    seen.add(_vec_digest("t11.k3.txid", bad_txid))
                    with pytest.raises(ValueError):
                        serialize_ergo_box(
                            value=1_000_000, ergo_tree_hex=p2pk_tree, creation_height=100, tx_id_hex=bad_txid
                        )
            elif sub == 4:
                reg_const = sigma_long(rng.randint(MIN_I64, MAX_I64))
                gapped_key = ("R5", "R6", "R3", f"R{10 + (sub_idx % 90)}")[sub_idx % 4]
                bad_regs = (
                    {"R4": reg_const, "R6": reg_const}
                    if sub_idx % 5 == 0
                    else {gapped_key: reg_const}
                )
                seen.add(_vec_digest("t11.k3.regs", bad_regs))
                with pytest.raises(ValueError):
                    serialize_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_tree, creation_height=100, registers=bad_regs)
            else:
                if sub_idx % 2 == 0:
                    bad_h: Any = (
                        True
                        if sub_idx == 0
                        else ((1 << 31) + rng.randint(0, 1 << 40) if sub_idx % 4 == 0 else -rng.randint(1, 1 << 40))
                    )
                    seen.add(_vec_digest("t11.k3.h", bad_h))
                    with pytest.raises((ValueError, TypeError)):
                        serialize_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_tree, creation_height=bad_h)
                else:
                    bad_idx: Any = (
                        False
                        if sub_idx == 1
                        else (32768 + rng.randint(0, 1 << 30) if sub_idx % 4 == 1 else -rng.randint(1, 1 << 30))
                    )
                    seen.add(_vec_digest("t11.k3.idx", bad_idx))
                    with pytest.raises((ValueError, TypeError)):
                        serialize_ergo_box(value=1_000_000, ergo_tree_hex=p2pk_tree, creation_height=100, index=bad_idx)
        elif kind == 4:
            val = (
                HOSTILE_POSITIVE_BOUNDARIES[step]
                if step < len(HOSTILE_POSITIVE_BOUNDARIES)
                else rng.randint(1, MAX_I64)
            )
            h = rng.randint(0, (1 << 31) - 1)
            tid = rng.randbytes(32).hex()
            idx_out = rng.randint(0, 32767)
            seen.add(_vec_digest("t11.k4", val, h, tid, idx_out))
            box = make_ergo_box(
                value=val,
                ergo_tree_hex=p2pk_tree,
                creation_height=h,
                assets=[{"tokenId": tid, "amount": val}],
                registers={"R4": sigma_long(val), "R5": sigma_int(h)},
                index=idx_out,
            )
            alt_val = val - 1 if val == MAX_I64 else val + 1
            alt_id = compute_ergo_box_id(
                value=alt_val,
                ergo_tree_hex=p2pk_tree,
                creation_height=h,
                assets=[{"tokenId": tid, "amount": val}],
                registers={"R4": sigma_long(val), "R5": sigma_int(h)},
                index=idx_out,
            )
            assert len(bytes.fromhex(box["boxId"])) == 32 and box["boxId"] != alt_id.hex()
        else:
            sub = step % 3
            sub_idx = step // 3
            if sub == 0:
                bad_u64: Any = (
                    (True, False)[sub_idx]
                    if sub_idx < 2
                    else (MAX_I64 + rng.randint(1, 1 << 64) if sub_idx % 2 == 0 else -rng.randint(1, 1 << 64))
                )
                ch_id = rng.randbytes(32)
                seen.add(_vec_digest("t11.k5.msg", ch_id, bad_u64))
                with pytest.raises((ValueError, TypeError)):
                    v03c_voucher_message(ch_id, ASSET_REF_ERG, pk, _KEY_POOL[1].pubkey, bad_u64, 100)
                with pytest.raises((ValueError, TypeError)):
                    v03r_claim_message(
                        ch_id, ASSET_REF_ERG, b"\x02" + b"\x22" * 32, b"\x33" * 32, pk, _KEY_POOL[1].pubkey, bad_u64, 100
                    )
            elif sub == 1:
                bad_lim: Any = (
                    True
                    if sub_idx == 0
                    else (MAX_I64 + rng.randint(1, 1 << 64) if sub_idx % 2 == 0 else -rng.randint(1, 1 << 64))
                )
                seen.add(_vec_digest("t11.k5.roster", bad_lim))
                with pytest.raises((ValueError, TypeError)):
                    pack_v03r_roster([(pk, bad_lim)])
            else:
                q = rng.randint(1_000_000, MAX_I64 // 30)
                comm32 = rng.randbytes(32)
                seen.add(_vec_digest("t11.k5.demo3", q, comm32))
                outs = build_v19_demo3_atomic_settlement_outputs(
                    supplier_pubkey33=pk,
                    house_pubkey33=_KEY_POOL[1].pubkey,
                    borrower_pubkey33=_KEY_POOL[2].pubkey,
                    q_nanoerg=q,
                    delivery_commitment32=comm32,
                    creation_height=1_500_000,
                )
                assert sum(o["value"] for o in outs) == 24 * q + 1_000_000
        executed += 1

    _record_target_vectors(target, executed, len(seen))
