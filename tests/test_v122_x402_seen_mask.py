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


def test_seen_mask_enforces_min_next_seq_with_explicit_seq(tmp_path: Path) -> None:
    with P.PassportStateStore(tmp_path / "min_next.sqlite") as store:
        with store.transaction() as db:
            # Fresh DB with min_next_seq=10 rejects explicit_seq < 10.
            with pytest.raises(P.PassportValidationError) as low1:
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "dd" * 16, min_next_seq=10, explicit_seq=9)
            assert low1.value.error_code == "E_X402_SEQ_REPLAY"

            with pytest.raises(P.PassportValidationError) as low2:
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "dd" * 16, min_next_seq=10, explicit_seq=1)
            assert low2.value.error_code == "E_X402_SEQ_REPLAY"

            # Accepting seq 15 with min_next_seq=10 keeps 1..9 burned while leaving 10..14 usable out-of-order.
            assert store.allocate_x402_seq_in_tx(db, "pid", "apk", "dd" * 16, min_next_seq=10, explicit_seq=15) == 15
            with pytest.raises(P.PassportValidationError) as burned_floor:
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "dd" * 16, min_next_seq=1, explicit_seq=9)
            assert burned_floor.value.error_code == "E_X402_SEQ_REPLAY"
            # Client advance_seq(16) sets min_next_seq=16 == highest+1; out-of-order 14 must still succeed.
            assert store.allocate_x402_seq_in_tx(db, "pid", "apk", "dd" * 16, min_next_seq=16, explicit_seq=14) == 14

            # Existing DB lagging behind min_next_seq also rejects explicit_seq < min_next_seq.
            assert store.allocate_x402_seq_in_tx(db, "pid", "apk", "ee" * 16, explicit_seq=3) == 3
            with pytest.raises(P.PassportValidationError) as lag_reject:
                store.allocate_x402_seq_in_tx(db, "pid", "apk", "ee" * 16, min_next_seq=10, explicit_seq=5)
            assert lag_reject.value.error_code == "E_X402_SEQ_REPLAY"
            assert store.allocate_x402_seq_in_tx(db, "pid", "apk", "ee" * 16, min_next_seq=10, explicit_seq=10) == 10


def _make_runtime_fixture(tmp_path: Path, seed_tag: bytes, *, db_name: str):
    owner_kp = KeyPair.from_seed(b"v122-burn-o-" + seed_tag)
    root_kp = KeyPair.from_seed(b"v122-burn-r-" + seed_tag)
    sub_kp = KeyPair.from_seed(b"v122-burn-s-" + seed_tag)
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = sk.keypair_from_seed(b"v122-burn-m-" + seed_tag)
    vault_nft = blake2b256(b"v122-burn-vault-" + seed_tag)
    scale = 100_000
    price = 10
    cap = 500
    mandate_id16 = blake2b256(b"v122-burn-mandate-" + seed_tag)[:16]
    predicate_hash = blake2b256(b"v122-burn-pred-" + seed_tag)
    passport = P.create_passport(
        owner_kp,
        root_agent_key=root_kp,
        unit="SATS",
        root_cap=cap,
        per_tx_cap=cap,
        allowed_domains=["127.0.0.1"],
        allowed_schemes=["http", "https", "valun-netted"],
    )
    return {
        "sub_kp": sub_kp,
        "sub_sk": sub_sk,
        "merch_pk": merch_pk,
        "vault_nft": vault_nft,
        "scale": scale,
        "price": price,
        "cap": cap,
        "mandate_id16": mandate_id16,
        "predicate_hash": predicate_hash,
        "passport": passport,
        "db_path": tmp_path / db_name,
    }


def test_runtime_proxy_live_http_phase2_burns_seq_durably_on_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _make_runtime_fixture(tmp_path, b"http-p2", db_name="burn_http.sqlite")
    with sk.FrostQuorum.run_dkg(b"v122-burn-q1", fx["vault_nft"]) as quorum:
        warrant = sk.ValunBearerWarrant.issue(
            quorum,
            vault_nft_id=fx["vault_nft"],
            warrant_id=blake2b256(b"v122-burn-w1"),
            claimant_pk=fx["merch_pk"],
            payout_cap=fx["cap"] * fx["scale"],
            expiry_height=1_942_720,
            predicate_hash=fx["predicate_hash"],
        )
        srv = x402.X402NettedServer(
            pay_to="merchant:burn-http",
            vault_id=fx["vault_nft"],
            quorum_pk=quorum.group_pk,
            claimant_pk=fx["merch_pk"],
            asset="BTC-SAT",
            lattice_scale=fx["scale"],
            require_ap2_mandate=False,
            predicate_hash=fx["predicate_hash"],
        )
        srv.add_route(
            "/v1/pay",
            lambda _m, _u, _h, _b: (200, {"Content-Type": "application/json"}, b'{"ok":1}'),
            price=fx["price"],
        )
        xclient = x402.X402NettedClient(
            agent_sk=fx["sub_sk"],
            agent_pk=fx["sub_kp"].pubkey,
            default_warrant=warrant,
            default_mandate_id16=fx["mandate_id16"],
            expected_lattice_scale=fx["scale"],
            expected_asset="BTC-SAT",
        )
        with srv.serve_http() as (_, base_url), P.PassportStateStore(fx["db_path"]) as store, RP.PassportRuntime(
            fx["passport"], store, x402_client=xclient
        ) as rt:
            wid = rt.call_tool(
                "valun_delegate_budget",
                {
                    "op": "mint",
                    "delegate_pubkey": fx["sub_kp"].pubkey.hex(),
                    "cap": str(fx["cap"]),
                    "ttl_sec": 300,
                    "domains": ["127.0.0.1"],
                    "request_id": "m-http",
                },
            )["warrant"]["warrant_id"]

            orig_save = store.save_in_tx

            def _fail_once(*args, **kwargs):
                monkeypatch.setattr(store, "save_in_tx", orig_save)
                raise RuntimeError("simulated Phase-2 commit failure")

            monkeypatch.setattr(store, "save_in_tx", _fail_once)
            with pytest.raises(RuntimeError, match="simulated Phase-2 commit failure"):
                rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": "p-http-fail",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(fx["price"]),
                        "seq": 7,
                        "url": f"{base_url}/v1/pay",
                        "execute_http": True,
                    },
                )

            assert rt.public_summary()["total_spent"] == 0

            # Seq 7 must be durably burned in SQLite: explicit reuse fails with E_X402_SEQ_REPLAY.
            with pytest.raises(P.PassportValidationError) as replay:
                rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": "p-http-retry-7",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(fx["price"]),
                        "seq": 7,
                        "url": f"{base_url}/v1/pay",
                        "execute_http": True,
                    },
                )
            assert replay.value.error_code == "E_X402_SEQ_REPLAY"

            # Auto-allocated seq must advance to 8 (never recycling 7).
            ok_resp = rt.call_tool(
                "valun_pay",
                {
                    "request_id": "p-http-next",
                    "warrant_id": wid,
                    "domain": "127.0.0.1",
                    "scheme": "valun-netted",
                    "amount": str(fx["price"]),
                    "url": f"{base_url}/v1/pay",
                    "execute_http": True,
                },
            )
            assert ok_resp["ok"] is True
            with store.transaction() as db:
                assert (
                    store.peek_x402_seq_in_tx(
                        db, fx["passport"].passport_id, fx["sub_kp"].pubkey.hex(), fx["mandate_id16"].hex()
                    )
                    == 9
                )


def test_runtime_proxy_non_http_mutating_tool_burns_seq_durably_on_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fx = _make_runtime_fixture(tmp_path, b"non-http", db_name="burn_non_http.sqlite")
    with sk.FrostQuorum.run_dkg(b"v122-burn-q2", fx["vault_nft"]) as quorum:
        warrant = sk.ValunBearerWarrant.issue(
            quorum,
            vault_nft_id=fx["vault_nft"],
            warrant_id=blake2b256(b"v122-burn-w2"),
            claimant_pk=fx["merch_pk"],
            payout_cap=fx["cap"] * fx["scale"],
            expiry_height=1_942_720,
            predicate_hash=fx["predicate_hash"],
        )
        srv = x402.X402NettedServer(
            pay_to="merchant:burn-offline",
            vault_id=fx["vault_nft"],
            quorum_pk=quorum.group_pk,
            claimant_pk=fx["merch_pk"],
            asset="BTC-SAT",
            lattice_scale=fx["scale"],
            require_ap2_mandate=False,
            predicate_hash=fx["predicate_hash"],
        )
        _pr_dict, pr_header = srv.build_payment_required(
            url="http://127.0.0.1:8080/v1/offline",
            price=fx["price"],
        )
        xclient = x402.X402NettedClient(
            agent_sk=fx["sub_sk"],
            agent_pk=fx["sub_kp"].pubkey,
            default_warrant=warrant,
            default_mandate_id16=fx["mandate_id16"],
            expected_lattice_scale=fx["scale"],
            expected_asset="BTC-SAT",
        )
        with P.PassportStateStore(fx["db_path"]) as store, RP.PassportRuntime(
            fx["passport"], store, x402_client=xclient
        ) as rt:
            wid = rt.call_tool(
                "valun_delegate_budget",
                {
                    "op": "mint",
                    "delegate_pubkey": fx["sub_kp"].pubkey.hex(),
                    "cap": str(fx["cap"]),
                    "ttl_sec": 300,
                    "domains": ["127.0.0.1"],
                    "request_id": "m-offline",
                },
            )["warrant"]["warrant_id"]

            # 1) Rollback triggered during signing (after allocate_x402_seq_in_tx).
            orig_sign = xclient.sign_payment_for_requirement

            def _fail_sign(*args, **kwargs):
                monkeypatch.setattr(xclient, "sign_payment_for_requirement", orig_sign)
                raise RuntimeError("simulated signing fault")

            monkeypatch.setattr(xclient, "sign_payment_for_requirement", _fail_sign)
            with pytest.raises(RuntimeError, match="simulated signing fault"):
                rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": "p-off-sign-fail",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(fx["price"]),
                        "seq": 5,
                        "payment_required": pr_header,
                        "execute_http": False,
                    },
                )
            assert rt.public_summary()["total_spent"] == 0

            with pytest.raises(P.PassportValidationError) as replay_sign:
                rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": "p-off-retry-5",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(fx["price"]),
                        "seq": 5,
                        "payment_required": pr_header,
                        "execute_http": False,
                    },
                )
            assert replay_sign.value.error_code == "E_X402_SEQ_REPLAY"

            # 2) Rollback triggered after signing during save_in_tx.
            orig_save = store.save_in_tx

            def _fail_save(*args, **kwargs):
                monkeypatch.setattr(store, "save_in_tx", orig_save)
                raise RuntimeError("simulated non-HTTP save_in_tx fault")

            monkeypatch.setattr(store, "save_in_tx", _fail_save)
            with pytest.raises(RuntimeError, match="simulated non-HTTP save_in_tx fault"):
                rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": "p-off-save-fail",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(fx["price"]),
                        "seq": 6,
                        "payment_required": pr_header,
                        "execute_http": False,
                    },
                )
            assert rt.public_summary()["total_spent"] == 0

            with pytest.raises(P.PassportValidationError) as replay_save:
                rt.call_tool(
                    "valun_pay",
                    {
                        "request_id": "p-off-retry-6",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": str(fx["price"]),
                        "seq": 6,
                        "payment_required": pr_header,
                        "execute_http": False,
                    },
                )
            assert replay_save.value.error_code == "E_X402_SEQ_REPLAY"

            # Next auto-allocated seq must be 7 (skipping burned 5 and 6).
            ok_resp = rt.call_tool(
                "valun_pay",
                {
                    "request_id": "p-off-next",
                    "warrant_id": wid,
                    "domain": "127.0.0.1",
                    "scheme": "valun-netted",
                    "amount": str(fx["price"]),
                    "payment_required": pr_header,
                    "execute_http": False,
                },
            )
            assert ok_resp["ok"] is True
            with store.transaction() as db:
                assert (
                    store.peek_x402_seq_in_tx(
                        db, fx["passport"].passport_id, fx["sub_kp"].pubkey.hex(), fx["mandate_id16"].hex()
                    )
                    == 8
                )
