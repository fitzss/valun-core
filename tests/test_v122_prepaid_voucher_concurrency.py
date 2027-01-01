"""v1.2.2 FAIL #4: PrepaidChannelVoucher cumulative counters stay consistent under 32 threads."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest

from valun_core.cbor import RefKind, TypedRef33, blake2b256, domain_hash_cbor
from valun_core.celaut_adapters import CelautAdapterError, ErgoPrepaidChannelAdapter, MuMeterSchedule
from valun_core.schnorr import KeyPair

ERG_ASSET = blake2b256(b"valun-v122-prepaid-asset")
N_THREADS = 32


def _channel(tmp_path: Path | None = None) -> tuple[ErgoPrepaidChannelAdapter, KeyPair, KeyPair]:
    payer = KeyPair.from_seed(b"v122-prepaid-payer")
    payee = KeyPair.from_seed(b"v122-prepaid-payee")
    schedule = MuMeterSchedule(price_num=1, price_den=1)
    adapter = ErgoPrepaidChannelAdapter(
        network_id="ergo-mainnet",
        channel_ref=TypedRef33(RefKind.CHANNEL, blake2b256(b"v122-prepaid-channel")),
        payer_pubkey=payer.pubkey,
        payee_pubkey=payee.pubkey,
        asset_id=ERG_ASSET,
        capacity=N_THREADS,
        opening_height=1_000,
        expiry_height=2_000,
        schedule=schedule,
        session_epoch=1,
        state_db=(tmp_path / "prepaid.sqlite") if tmp_path is not None else None,
    )
    return adapter, payer, payee


def test_prepaid_channel_voucher_32_threads_lose_zero_increments(tmp_path: Path) -> None:
    adapter, payer, _payee = _channel(tmp_path)
    errors: list[BaseException] = []
    accepted = 0

    def _worker() -> int:
        adapter.increment_cumulative_mu(payer, delta_mu=1, current_height=1_100)
        return 1

    with ThreadPoolExecutor(max_workers=N_THREADS) as pool:
        futures = [pool.submit(_worker) for _ in range(N_THREADS)]
        for fut in as_completed(futures):
            try:
                accepted += fut.result()
            except BaseException as exc:  # noqa: BLE001 — collect every worker failure
                errors.append(exc)

    assert errors == []
    assert accepted == N_THREADS
    assert adapter.cumulative_mu == N_THREADS
    assert adapter.cumulative_amount == N_THREADS
    assert adapter.cumulative_amount <= adapter.capacity
    adapter.close()

    restored, _, _ = _channel(tmp_path)
    assert restored.cumulative_mu == N_THREADS
    assert restored.cumulative_amount == N_THREADS
    restored.close()


def test_prepaid_channel_voucher_32_threads_never_overrun_cap(tmp_path: Path) -> None:
    adapter, payer, _payee = _channel(tmp_path)
    overruns = 0

    def _worker() -> None:
        nonlocal overruns
        try:
            adapter.increment_cumulative_mu(payer, delta_mu=1, current_height=1_100)
        except Exception as exc:  # noqa: BLE001
            if "capacity exceeded" in str(exc):
                overruns += 1
            else:
                raise

    with ThreadPoolExecutor(max_workers=N_THREADS) as pool:
        list(pool.map(lambda _: _worker(), range(N_THREADS)))

    assert overruns == 0
    assert adapter.cumulative_mu == N_THREADS
    assert adapter.cumulative_amount == adapter.capacity
    adapter.close()


def test_prepaid_channel_voucher_64_threads_oversubscribed_cap_32(tmp_path: Path) -> None:
    adapter, payer, _payee = _channel(tmp_path)
    n_workers = 64

    def _worker() -> str:
        try:
            adapter.increment_cumulative_mu(payer, delta_mu=1, current_height=1_100)
            return "ok"
        except CelautAdapterError as exc:
            if "capacity exceeded" in str(exc):
                return "capacity_exceeded"
            raise

    with ThreadPoolExecutor(max_workers=n_workers) as pool:
        outcomes = list(pool.map(lambda _: _worker(), range(n_workers)))

    assert outcomes.count("ok") == 32
    assert outcomes.count("capacity_exceeded") == 32
    assert adapter.cumulative_mu == 32
    assert adapter.cumulative_amount == 32
    adapter.close()

    restored, _, _ = _channel(tmp_path)
    assert restored.cumulative_mu == 32
    assert restored.cumulative_amount == 32
    restored.close()


def test_prepaid_channel_redeem_rolls_back_in_memory_on_persist_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter, payer, payee = _channel(tmp_path)
    voucher = adapter.increment_cumulative_mu(payer, delta_mu=5, current_height=1_100)
    claim = adapter.create_redemption_claim(payee, voucher, claim_height=1_200)

    orig_persist = adapter._persist_counters_locked
    monkeypatch.setattr(adapter, "_persist_counters_locked", lambda: (_ for _ in ()).throw(RuntimeError("disk full")))

    with pytest.raises(RuntimeError, match="disk full"):
        adapter.redeem_channel(claim, current_height=1_200)

    assert adapter.closed is False
    assert adapter.close_mode is None
    assert adapter.settled_payee_amount == 0
    assert adapter.refunded_payer_amount == 0

    monkeypatch.setattr(adapter, "_persist_counters_locked", orig_persist)
    payout, change = adapter.redeem_channel(claim, current_height=1_200)
    assert payout == 5
    assert change == N_THREADS - 5
    assert adapter.closed is True
    assert adapter.close_mode == "PAYEE_REDEEMED"
    adapter.close()


def test_prepaid_channel_refund_rolls_back_in_memory_on_persist_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    adapter, payer, _payee = _channel(tmp_path)
    refund_height = 2_000
    digest = domain_hash_cbor(
        "valun/celaut/ergo-prepaid-refund/v1",
        [adapter.network_id, adapter.channel_ref.to_bytes(), adapter.expiry_height, refund_height],
    )
    refund_sig = payer.sign(digest)

    orig_persist = adapter._persist_counters_locked
    monkeypatch.setattr(adapter, "_persist_counters_locked", lambda: (_ for _ in ()).throw(RuntimeError("io error")))

    with pytest.raises(RuntimeError, match="io error"):
        adapter.refund_expired_channel(current_height=refund_height, payer_refund_signature=refund_sig)

    assert adapter.closed is False
    assert adapter.close_mode is None
    assert adapter.settled_payee_amount == 0
    assert adapter.refunded_payer_amount == 0

    monkeypatch.setattr(adapter, "_persist_counters_locked", orig_persist)
    refunded = adapter.refund_expired_channel(current_height=refund_height, payer_refund_signature=refund_sig)
    assert refunded == N_THREADS
    assert adapter.closed is True
    assert adapter.close_mode == "PAYER_REFUNDED"
    adapter.close()


def test_prepaid_channel_post_close_persistence_rejected_and_rolled_back(tmp_path: Path) -> None:
    adapter, payer, payee = _channel(tmp_path)
    voucher = adapter.increment_cumulative_mu(payer, delta_mu=2, current_height=1_100)
    claim = adapter.create_redemption_claim(payee, voucher, claim_height=1_200)
    refund_height = 2_000
    refund_sig = payer.sign(
        domain_hash_cbor(
            "valun/celaut/ergo-prepaid-refund/v1",
            [adapter.network_id, adapter.channel_ref.to_bytes(), adapter.expiry_height, refund_height],
        )
    )
    adapter.close()

    with pytest.raises(CelautAdapterError, match="closed"):
        adapter.increment_cumulative_mu(payer, delta_mu=1, current_height=1_100)
    assert adapter.cumulative_mu == 2
    assert adapter.cumulative_amount == 2

    with pytest.raises(CelautAdapterError, match="closed"):
        adapter.redeem_channel(claim, current_height=1_200)
    assert adapter.closed is False
    assert adapter.close_mode is None
    assert adapter.settled_payee_amount == 0

    with pytest.raises(CelautAdapterError, match="closed"):
        adapter.refund_expired_channel(current_height=refund_height, payer_refund_signature=refund_sig)
    assert adapter.closed is False
    assert adapter.close_mode is None
    assert adapter.refunded_payer_amount == 0
