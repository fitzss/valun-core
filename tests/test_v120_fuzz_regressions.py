"""Permanent deterministic regressions for all v1.2 100k-fuzzer crasher classes (C1-C5)."""

from __future__ import annotations

import base64
import http.client
import json
import shutil
import socket
import sqlite3
import struct
from pathlib import Path
from typing import Any

import pytest

from valun_core import ap2_bridge as AP2
from valun_core import clearing as CL
from valun_core import cockpit_bridge as CB
from valun_core import nipopow_builder as NB
from valun_core import passport as P
from valun_core import runtime_proxy as RP
from valun_core import surety_kernel as SK
from valun_core import work_notes as WN
from valun_core import x402_netted as X402
from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
from valun_core.schnorr import KeyPair
from valun_core.three_vendor_dkg import ECPrivateKey, P256, b64url_encode


def _b64u(raw: bytes) -> str:
    return b64url_encode(raw).decode("ascii")


def _raw_http_exchange(port: int, payload: bytes, *, timeout: float = 2.0) -> bytes:
    chunks: list[bytes] = []
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        while True:
            try:
                data = sock.recv(8192)
            except (TimeoutError, OSError):
                break
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


def _count_http_responses(raw: bytes) -> int:
    return raw.count(b"HTTP/1.1 ")


# ---------------------------------------------------------------------------
# C1-01 & C1-02: Crash Atomicity (WAL checkpoint recovery + single-DB nonces)
# ---------------------------------------------------------------------------


def test_c1_01_interrupted_write_through_recovers_without_allowing_stale_replay(tmp_path: Path) -> None:
    owner_kp = KeyPair.from_seed(b"c101-owner")
    root_kp = KeyPair.from_seed(b"c101-root")
    seal_kp = generate_hybrid_keypair(seed96=b"c101-seal" * 10 + b"123456")

    pp = P.create_passport(
        owner_kp,
        root_agent_key=root_kp,
        root_cap=1_000,
        per_tx_cap=500,
        daily_cap=1_000,
        allowed_domains=["api.local"],
    )
    pp_path = tmp_path / "passport.valun"
    db_path = tmp_path / "state.sqlite"
    P.export_passport_file(pp, pp_path, seal_kp)
    stale_copy = tmp_path / "archived_stale.valun"
    shutil.copyfile(pp_path, stale_copy)

    # Simulate SIGKILL between SQLite COMMIT (state_seq=1) and atomic .valun re-seal:
    # open with write_through=False so checkpoint stays at H0 while WAL advances to H1.
    with RP.PassportRuntime.open_sealed(
        pp_path, seal_kp, db_path, write_through=False, save_on_exit=False, persist_path=pp_path
    ) as rt:
        res = rt.call_tool("valun_pay", {"domain": "api.local", "amount": "120", "request_id": "c101-1"})
        assert res["ok"] is True

    # Confirm .valun on disk is still at state_seq=0 while WAL is at state_seq=1.
    assert P.unseal_passport(pp_path.read_bytes(), seal_kp).state.state_seq == 0
    with P.PassportStateStore(db_path) as st:
        hwm = st.get_hwm(pp.passport_id)
        assert hwm is not None and hwm.max_state_seq == 1

    # Reopening the exact interrupted pp_path hydrates WAL state_seq=1 and catches up the file.
    with RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path) as recovered:
        h = recovered.health()
        assert h["state_seq"] == 1 and h["total_spent"] == 120 and h["remaining"] == 880
    assert P.unseal_passport(pp_path.read_bytes(), seal_kp).state.state_seq == 1

    # Once caught up & confirmed at H1, replaying archived_stale.valun (or overwriting pp_path with it) fails closed.
    with pytest.raises(P.PassportRollbackError):
        RP.PassportRuntime.open_sealed(stale_copy, seal_kp, db_path)
    shutil.copyfile(stale_copy, pp_path)
    with pytest.raises(P.PassportRollbackError):
        RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path)


def test_c1_02_mint_nonce_and_state_share_single_sqlite_transaction(tmp_path: Path) -> None:
    owner_kp = KeyPair.from_seed(b"c102-owner")
    root_kp = KeyPair.from_seed(b"c102-root")
    sub_kp = KeyPair.from_seed(b"c102-sub")
    seal_kp = generate_hybrid_keypair(seed96=b"c102-seal" * 10 + b"123456")

    pp = P.create_passport(
        owner_kp,
        root_agent_key=root_kp,
        root_cap=500,
        per_tx_cap=500,
        daily_cap=500,
        allowed_domains=["api.local"],
    )
    pp_path = tmp_path / "passport.valun"
    db_path = tmp_path / "state.sqlite"
    P.export_passport_file(pp, pp_path, seal_kp)

    with RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path) as rt:
        # No separate sidecar .nonces.sqlite database is created.
        assert not Path(f"{db_path}.nonces.sqlite").exists()

        # Successful mint writes both warrant and nonce atomically.
        res = rt.call_tool(
            "valun_delegate_budget",
            {
                "op": "mint",
                "delegate_pubkey": sub_kp.pubkey.hex(),
                "cap": "100",
                "ttl_sec": 300,
                "domains": ["api.local"],
                "request_id": "c102-ok",
            },
        )
        assert res["ok"] is True
        wid_ok = res["warrant"]["warrant_id"]

        # Inject a failure AFTER register_subwarrant_mint runs (inside save_in_tx) to prove rollback atomicity.
        orig_save = rt._store.save_in_tx

        def _boom(*args: Any, **kwargs: Any) -> None:
            raise RuntimeError("simulated power loss before COMMIT")

        rt._store.save_in_tx = _boom  # type: ignore[method-assign]
        try:
            with pytest.raises(RuntimeError, match="simulated power loss"):
                rt.call_tool(
                    "valun_delegate_budget",
                    {
                        "op": "mint",
                        "delegate_pubkey": sub_kp.pubkey.hex(),
                        "cap": "50",
                        "ttl_sec": 300,
                        "domains": ["api.local"],
                        "request_id": "c102-abort",
                    },
                )
        finally:
            rt._store.save_in_tx = orig_save  # type: ignore[method-assign]

    assert not Path(f"{db_path}.nonces.sqlite").exists()
    conn = sqlite3.connect(str(db_path))
    try:
        journal_wids = {str(r[0]) for r in conn.execute("SELECT warrant_id FROM warrant_mint_nonces").fetchall()}
    finally:
        conn.close()
    assert journal_wids == {wid_ok}


# ---------------------------------------------------------------------------
# C2-01 & C3-01..C3-12: Surrogates, URL Normalization & int63 Bounds
# ---------------------------------------------------------------------------


def test_c2_01_ap2_rejects_lone_utf16_surrogate_cleanly() -> None:
    priv = ECPrivateKey.generate(P256)
    hdr_b64 = _b64u(b'{"alg":"ES256","typ":"dc+sd-jwt"}')
    pay_raw = (
        b'{"vct":"mandate.payment.1","iss":"https://bank.local","sub":"u1",'
        b'"mandate_id":"m-\\ud800-1","currency":"USD","max_amount":100,'
        b'"expires_at":2000000000,"merchant_allowlist":["shop.local"]}'
    )
    pay_b64 = _b64u(pay_raw)
    sig_b64 = _b64u(priv.sign_ecdsa_raw(f"{hdr_b64}.{pay_b64}".encode("ascii")))
    with pytest.raises(AP2.AP2MandateError):
        AP2.verify_ap2_sd_jwt(f"{hdr_b64}.{pay_b64}.{sig_b64}~", priv.public_key(), now=1_800_000_000)

    with pytest.raises(AP2.AP2MandateError):
        AP2.derive_mandate_id16(
            vct="mandate.payment.1",
            mandate_id="m-\udfff",
            currency="USD",
            max_amount=100,
            expires_at=2_000_000_000,
            merchant_allowlist=["shop.local"],
        )


def test_c3_url_norm_surrogate_and_int63_bounds() -> None:
    # C3-01, C3-04, C3-06: IPv6 bracketing, idempotence & host/port separation.
    n1 = X402.normalize_request_url("http://[::1]:8080/api?x=1")
    n2 = X402.normalize_request_url("http://[::1:8080]/api?x=1")
    assert n1 != n2
    assert X402.normalize_request_url(n1) == n1
    assert X402.normalize_request_url(n2) == n2
    n3 = X402.normalize_request_url("http://[::1]:80/api")
    assert n3 == "http://[::1]/api" and X402.normalize_request_url(n3) == n3

    # C3-02, C3-05: malformed URLs raise X402Error (never bare ValueError / UnicodeEncodeError).
    for bad_url in ("http://[::1/api", "http://127.0.0.1:99999/api", "http://[::1]:abc/api", "http://ok.local/\ud800"):
        with pytest.raises(X402.X402Error):
            X402.normalize_request_url(bad_url)

    # C3-03: lone surrogate in base64 x402 header fails closed with X402Error.
    bad_hdr = base64.b64encode(b'{"nonce":"bad-\\ud800-nonce"}').decode("ascii")
    with pytest.raises(X402.X402Error):
        X402.decode_x402_header(bad_hdr)

    # C3-07, C3-09, C3-10: record_obligation rejects out-of-range upfront without poisoning book.
    book = X402.MultilateralNettingBook(asset="BTC-SAT")
    with pytest.raises(CL.ClearingError):
        book.record_obligation(debtor="a", creditor="b", amount=1 << 63, voucher_id="ovf")
    with pytest.raises(CL.ClearingError):
        book.record_obligation(debtor="a", creditor="b", amount=10, voucher_id="neg-m", maturity_ms=-1)
    with pytest.raises(CL.ClearingError):
        book.record_obligation(debtor="a", creditor="b", amount=10, voucher_id="neg-c", coverage_atoms=-5)
    assert len(book.open_obligations) == 0

    # C3-08: novated sum > 2^63-1 raises ClearingError (not bare ValueError).
    big = (1 << 62) + (1 << 61)
    book.record_obligation(debtor="a", creditor="b", amount=big, voucher_id="b1")
    book.record_obligation(debtor="a", creditor="b", amount=big, voucher_id="b2")
    with pytest.raises(CL.ClearingError):
        book.clear_batch(allow_all_novation=True)

    # C3-11 & C3-12: WorkNote maturity_ts*1000 and 3*MAX_NOTE_SATS overflow raise WorkNoteError.
    quorum = SK.FrostQuorum.run_dkg(b"c3-wn-reg", bytes.fromhex("31" * 32))
    try:
        ledger = WN.WorkNoteLedger(network="regtest", warrant_quorum=quorum)
        ledger.register_agent("ag0", reserve_sats=10**12, seed=b"ag0" * 10 + b"12")
        ledger.register_agent("ag1", reserve_sats=10**12, seed=b"ag1" * 10 + b"12")
        art = b'{"ok":true}'
        terms = {
            "expected_artifact_sha256": WN.compute_artifact_sha256(art),
            "expected_schema_hash": WN.compute_schema_hash({"type": "object"}),
            "max_size_bytes": 1024,
        }
        proof = {"artifact_bytes": art, "schema_hash": terms["expected_schema_hash"]}
        with pytest.raises(WN.WorkNoteError):
            ledger.issue_note(
                issuer_id="ag0",
                payee_id="ag1",
                face_sats=1_000,
                predicate_type=WN.PREDICATE_ARTIFACT,
                predicate_terms=terms,
                maturity_height=10_000,
                maturity_ts=((1 << 63) - 1) // 100,
            )
        for _ in range(3):
            n = ledger.issue_note(
                issuer_id="ag0",
                payee_id="ag1",
                face_sats=WN.MAX_NOTE_SATS,
                predicate_type=WN.PREDICATE_ARTIFACT,
                predicate_terms=terms,
                maturity_height=10_000,
                maturity_ts=1_800_000_000,
            )
            ledger.submit_delivery_proof(n.note_id, proof)
        with pytest.raises(WN.WorkNoteError):
            ledger.compute_netting_plan(include_v182_proofs=False)
    finally:
        quorum.close()


# ---------------------------------------------------------------------------
# C4-01..C4-07: HTTP/1.1 Framing, RST Resilience & Clean 413 Lingering Close
# ---------------------------------------------------------------------------


def test_c4_http_framing_and_413_resilience(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    owner_kp = KeyPair.from_seed(b"c4-owner")
    root_kp = KeyPair.from_seed(b"c4-root")
    seal_kp = generate_hybrid_keypair(seed96=b"c4-seal-9" * 10 + b"123456")
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, root_cap=100, allowed_domains=["api.local"])
    pp_path = tmp_path / "p.valun"
    db_path = tmp_path / "s.sqlite"
    P.export_passport_file(pp, pp_path, seal_kp)

    smuggled = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'

    with RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path) as rt:
        srv = RP.ValunProxyHttpServer(rt, host="127.0.0.1", port=0)
        srv.start_background()
        try:
            # C4-01: POST /unknown with smuggled tail -> single 404 + Connection: close.
            r1 = _raw_http_exchange(
                srv.port,
                f"POST /unknown HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(smuggled)}\r\n\r\n".encode()
                + smuggled,
            )
            assert _count_http_responses(r1) == 1 and r1.startswith(b"HTTP/1.1 404")
            assert b"connection: close" in r1.lower()

            # C4-02: TE + CL -> single 400 + Connection: close.
            r2 = _raw_http_exchange(
                srv.port,
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: {len(smuggled)}\r\n\r\n".encode()
                + smuggled,
            )
            assert _count_http_responses(r2) == 1 and r2.startswith(b"HTTP/1.1 400")
            assert b"connection: close" in r2.lower()

            # C4-05: Framed GET /health -> single 400 + Connection: close.
            r5 = _raw_http_exchange(
                srv.port,
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(smuggled)}\r\n\r\n".encode()
                + smuggled,
            )
            assert _count_http_responses(r5) == 1 and r5.startswith(b"HTTP/1.1 400")
            assert b"connection: close" in r5.lower()

            # C4-03, C4-04, C4-06: duplicate CL, non-RFC CL, duplicate Host.
            for bad_hdrs in (
                f"Host: 127.0.0.1\r\nContent-Length: {len(ping)}\r\nContent-Length: {len(ping) + 5}",
                f"Host: 127.0.0.1\r\nContent-Length: +{len(ping)}",
                f"Host: 127.0.0.1\r\nContent-Length: {str(len(ping))[0]}_{str(len(ping))[1:]}",
                f"Host: 127.0.0.1\r\nHost: evil.example\r\nContent-Length: {len(ping)}",
            ):
                rr = _raw_http_exchange(
                    srv.port,
                    f"POST /mcp HTTP/1.1\r\n{bad_hdrs}\r\nConnection: close\r\n\r\n".encode() + ping,
                )
                assert _count_http_responses(rr) == 1 and rr.startswith(b"HTTP/1.1 400")

            # C4-07: Abrupt RST (SO_LINGER={1,0}) mid-request emits zero stderr tracebacks.
            with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as s_rst:
                s_rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s_rst.sendall(b"POST /admin/policy HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}")

            # Windows WinError 10053 guard: repeated 70 KB (>64 KiB) POSTs reliably return HTTP 413 JSON.
            big_body = b'{"jsonrpc":"2.0","method":"ping","pad":"' + (b"A" * 70_000) + b'"}'
            for _ in range(10):
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10.0)
                try:
                    conn.request("POST", "/mcp", body=big_body, headers={"Content-Length": str(len(big_body)), "Connection": "close"})
                    resp = conn.getresponse()
                    assert resp.status == 413
                    data = json.loads(resp.read().decode("utf-8"))
                    assert data["error"]["data"]["error_code"] == "E_REQUEST_TOO_LARGE"
                finally:
                    conn.close()
        finally:
            srv.stop()

    # Audit CockpitBridgeServer for the same framed-GET & POST-404 desync class.
    bridge = CB.CockpitBridgeServer(host="127.0.0.1", port=0)
    bridge.start_background()
    try:
        br1 = _raw_http_exchange(
            bridge.port,
            f"GET /cockpit/snapshot HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(smuggled)}\r\n\r\n".encode()
            + smuggled,
        )
        assert _count_http_responses(br1) == 1 and br1.startswith(b"HTTP/1.1 400")
        assert b"connection: close" in br1.lower()

        br2 = _raw_http_exchange(
            bridge.port,
            f"POST /nope HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(smuggled)}\r\n\r\n".encode()
            + smuggled,
        )
        assert _count_http_responses(br2) == 1 and br2.startswith(b"HTTP/1.1 404")
        assert b"connection: close" in br2.lower()
    finally:
        bridge.stop()

    captured = capsys.readouterr()
    assert "Traceback (most recent call last)" not in captured.err


# ---------------------------------------------------------------------------
# C5-01: NiPoPoW genesis interlink level parity
# ---------------------------------------------------------------------------


def test_c5_01_nipopow_genesis_interlink_always_uses_level_zero() -> None:
    bank_kp = KeyPair.from_seed(b"c501-bank")
    eph_kp = KeyPair.from_seed(b"c501-eph")
    for seed in (20261217, 20261216, 42, 99):
        fx = NB.build_synthetic_nipopow_fixture(
            chain_length=32,
            m=5,
            k=5,
            anchor_offset_from_tip=2,
            vault_nft_id_hex="df" * 32,
            bank_hot_pubkey_hex=bank_kp.pubkey.hex(),
            vault_r8_hex="6f" * 32,
            ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
            seed=seed,
        )
        for ip in fx["proof"]["interlink_proofs"]:
            if ip["to_height"] == 0:
                assert ip["level"] == 0, f"seed={seed}: genesis jump emitted level={ip['level']}"
