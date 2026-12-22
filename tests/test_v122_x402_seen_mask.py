"""v1.2.2: O(1) 64-bit seen_mask sliding window parity with @valun/x402."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest

from valun_core import passport as P
from valun_core import runtime_proxy as RP
from valun_core import surety_kernel as sk
from valun_core import x402_netted as x402
from valun_core.cbor import blake2b256
from valun_core.schnorr import KeyPair

N_CALLS = 32


def test_seen_mask_accepts_reverse_order_and_rejects_replay_and_stale(tmp_path: Path) -> None:
    with P.PassportStateStore(tmp_path / "seq.sqlite") as store:
        with store.transaction() as db:
            accepted = [
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "aa" * 16, explicit_seq=seq)
                for seq in range(N_CALLS, 0, -1)
            ]
            assert accepted == list(range(N_CALLS, 0, -1))
            assert store.peek_x402_seq_in_tx(db, "pid", "apk", "aa" * 16) == N_CALLS + 1
            with pytest.raises(P.PassportValidationError) as replay:
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "aa" * 16, explicit_seq=17)
            assert replay.value.error_code == "E_X402_SEQ_REPLAY"

        with store.transaction() as db:
            store.allocate_x402_seq_in_tx(db, "pid", "apk", "bb" * 16, explicit_seq=80)
            with pytest.raises(P.PassportValidationError) as stale:
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "bb" * 16, explicit_seq=16)
            assert stale.value.error_code == "E_X402_SEQ_REPLAY"
            # 80 - 63 = 17 is still inside the window.
            assert store.allocate_x402_seq_in_tx(db, "pid", "apk", "bb" * 16, explicit_seq=17) == 17


def test_seen_mask_never_recycles_failed_seq(tmp_path: Path) -> None:
    with P.PassportStateStore(tmp_path / "burn.sqlite") as store:
        with store.transaction() as db:
            assert store.allocate_x402_seq_in_tx(db, "pid", "apk", "cc" * 16, explicit_seq=4) == 4
        with pytest.raises(RuntimeError):
            with store.transaction() as db:
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "cc" * 16, explicit_seq=5)
                raise RuntimeError("simulated signing failure")
        with store.transaction() as db:
            # Rolled-back allocate is not visible; a later explicit 5 is still free
            # until reserved. After a committed burn, 5 must fail closed.
            assert store.allocate_x402_seq_in_tx(db, "pid", "apk", "cc" * 16, explicit_seq=5) == 5
            with pytest.raises(P.PassportValidationError) as replay:
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "cc" * 16, explicit_seq=5)
            assert replay.value.error_code == "E_X402_SEQ_REPLAY"


def test_seen_mask_32_parallel_reverse_runtime_pays_settle(tmp_path: Path) -> None:
    owner_kp = KeyPair.from_seed(b"v122-seq-o")
    root_kp = KeyPair.from_seed(b"v122-seq-r")
    sub_kp = KeyPair.from_seed(b"v122-seq-s")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = sk.keypair_from_seed(b"v122-seq-m")
    vault_nft = bytes.fromhex("c3" * 32)
    scale = 100_000
    price = 10
    settled_cap = N_CALLS * price
    cap = settled_cap + 50
    mandate_id16 = blake2b256(b"v122-seq-mandate")[:16]
    predicate_hash = blake2b256(b"v122-seq-open-predicate")

    with sk.FrostQuorum.run_dkg(b"v122-seq-q", vault_nft) as quorum:
        warrant = sk.ValunBearerWarrant.issue(
            quorum,
            vault_nft_id=vault_nft,
            warrant_id=blake2b256(b"v122-seq-warrant"),
            claimant_pk=merch_pk,
            payout_cap=cap * scale,
            expiry_height=1_942_720,
            predicate_hash=predicate_hash,
        )
        srv = x402.X402NettedServer(
            pay_to="merchant:alpha",
            vault_id=vault_nft,
            quorum_pk=quorum.group_pk,
            claimant_pk=merch_pk,
            asset="BTC-SAT",
            lattice_scale=scale,
            require_ap2_mandate=False,
            predicate_hash=predicate_hash,
        )
        srv.add_route(
            "/v1/a",
            lambda _m, _u, _h, _b: (200, {"Content-Type": "application/json"}, b'{"ok":1}'),
            price=price,
        )
        xclient = x402.X402NettedClient(
            agent_sk=sub_sk,
            agent_pk=sub_kp.pubkey,
            default_warrant=warrant,
            default_mandate_id16=mandate_id16,
            expected_lattice_scale=scale,
            expected_asset="BTC-SAT",
        )
        passport = P.create_passport(
            owner_kp,
            root_agent_key=root_kp,
            unit="SATS",
            root_cap=cap,
            per_tx_cap=cap,
            allowed_domains=["127.0.0.1"],
            allowed_schemes=["http", "https", "valun-netted"],
        )
        with srv.serve_http() as (_, base_url), P.PassportStateStore(tmp_path / "rt.sqlite") as store, RP.PassportRuntime(
            passport, store, x402_client=xclient
        ) as rt:
            wid = rt.call_tool(
                "valun_delegate_budget",
                {
                    "op": "mint",
                    "delegate_pubkey": sub_kp.pubkey.hex(),
                    "cap": str(cap),
                    "ttl_sec": 300,
                    "domains": ["127.0.0.1"],
                    "request_id": "m1",
                },
            )["warrant"]["warrant_id"]

            def _pay(seq: int) -> dict:
                return rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": f"p-{seq}",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(price),
                        "seq": seq,
                        "url": f"{base_url}/v1/a",
                        "execute_http": True,
                    },
                )

            results: list[dict] = []
            errors: list[BaseException] = []
            with ThreadPoolExecutor(max_workers=N_CALLS) as pool:
                futs = {pool.submit(_pay, seq): seq for seq in range(N_CALLS, 0, -1)}
                for fut in as_completed(futs):
                    try:
                        results.append(fut.result())
                    except BaseException as exc:  # noqa: BLE001
                        errors.append(exc)

            replay_errors = [
                exc for exc in errors if getattr(exc, "error_code", None) == "E_X402_SEQ_REPLAY"
            ]
            assert replay_errors == []
            assert errors == []
            assert len(results) == N_CALLS
            assert all(item.get("ok") is True for item in results)
            summary = rt.public_summary()
            assert summary["total_spent"] == N_CALLS * price
            assert summary["total_spent"] < cap

            with pytest.raises(P.PassportValidationError) as replay:
                rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": "p-replay-7",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(price),
                        "seq": 7,
                        "url": f"{base_url}/v1/a",
                        "execute_http": True,
                    },
                )
            assert replay.value.error_code == "E_X402_SEQ_REPLAY"

            # Advance the window past 64 so seq 1 is stale (>63 behind highest).
            store_seq_base = N_CALLS
            with store.transaction() as db:
                store.allocate_x402_seq_in_tx(
                    db,
                    passport.passport_id,
                    sub_kp.pubkey.hex(),
                    mandate_id16.hex(),
                    explicit_seq=store_seq_base + 64,
                )
            with pytest.raises(P.PassportValidationError) as stale:
                rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": "p-stale",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(price),
                        "seq": 1,
                        "url": f"{base_url}/v1/a",
                        "execute_http": True,
                    },
                )
            assert stale.value.error_code == "E_X402_SEQ_REPLAY"
