"""v1.2.2 FAIL #4: PrepaidChannelVoucher cumulative counters stay consistent under 32 threads."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from valun_core.cbor import RefKind, TypedRef33, blake2b256
from valun_core.celaut_adapters import ErgoPrepaidChannelAdapter, MuMeterSchedule
from valun_core.schnorr import KeyPair

ERG_ASSET = blake2b256(b"valun-v122-prepaid-asset")
N_THREADS = 32


def _channel(tmp_path: Path | None = None) -> tuple[ErgoPrepaidChannelAdapter, KeyPair]:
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
    return adapter, payer


def test_prepaid_channel_voucher_32_threads_lose_zero_increments(tmp_path: Path) -> None:
    adapter, payer = _channel(tmp_path)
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

    restored, _ = _channel(tmp_path)
    assert restored.cumulative_mu == N_THREADS
    assert restored.cumulative_amount == N_THREADS
    restored.close()


def test_prepaid_channel_voucher_32_threads_never_overrun_cap(tmp_path: Path) -> None:
    adapter, payer = _channel(tmp_path)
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
