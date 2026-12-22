"""Permanent deterministic regressions for all v1.2 100k-fuzzer crasher classes (C1-C5)."""

from __future__ import annotations

import base64
import errno
import http.client
import io
import json
import os
import shutil
import socket
import sqlite3
import struct
import zlib
from pathlib import Path
from typing import Any

import pytest

from valun_core import ap2_bridge as AP2
from valun_core import clearing as CL
from valun_core import cockpit_bridge as CB
from valun_core import erc8004_accountability as ERC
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


# ---------------------------------------------------------------------------
# V120-FINAL-03 & M1: Symlink-Safe Atomic Write & Multi-Interrupt WAL Recovery
# ---------------------------------------------------------------------------


def test_v120_final_03_symlink_safe_atomic_write_and_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """V120-FINAL-03: Opening/writing a symlinked .valun resolves the target, preserves the symlink, and survives SIGKILL."""
    owner_kp = KeyPair.from_seed(b"v120-final-03-owner")
    root_kp = KeyPair.from_seed(b"v120-final-03-root")
    seal_kp = generate_hybrid_keypair(seed96=b"v120-f03-seal" * 7 + b"12345")
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=1_000, allowed_domains=["api.local"])

    real_path = tmp_path / "real_v1.valun"
    link_path = tmp_path / "current.valun"
    db_path = tmp_path / "state.sqlite"
    P.export_passport_file(pp, real_path, seal_kp)
    stale_copy = tmp_path / "stale_v0.valun"
    shutil.copyfile(real_path, stale_copy)

    real_resolved = real_path.resolve()
    replace_targets: list[Path] = []
    orig_replace = os.replace

    def _spy_replace(src: Any, dst: Any) -> None:
        replace_targets.append(Path(dst))
        orig_replace(src, dst)

    monkeypatch.setattr(os, "replace", _spy_replace)

    used_real_symlink = False
    try:
        os.symlink(real_path, link_path)
        used_real_symlink = True
    except (OSError, NotImplementedError):
        # Unprivileged Windows host without SeCreateSymbolicLinkPrivilege: simulate symlink resolution cleanly.
        orig_resolve = Path.resolve
        orig_is_symlink = Path.is_symlink

        def _fake_resolve(self: Path, strict: bool = False) -> Path:
            if os.path.normcase(os.path.abspath(str(self))) == os.path.normcase(os.path.abspath(str(link_path))):
                return real_resolved
            return orig_resolve(self, strict=strict)

        def _fake_is_symlink(self: Path) -> bool:
            if os.path.normcase(os.path.abspath(str(self))) == os.path.normcase(os.path.abspath(str(link_path))):
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "resolve", _fake_resolve)
        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)

    rt = RP.PassportRuntime.open_sealed(link_path, seal_kp, state_db_path=db_path)
    assert rt._persist_path == real_resolved
    rt.call_tool("valun_pay", {"request_id": "s1", "domain": "api.local", "amount": "100"})
    if used_real_symlink:
        assert link_path.is_symlink() is True
    else:
        assert not link_path.exists()
    assert P.unseal_passport(real_path.read_bytes(), seal_kp).state.state_seq == 1
    assert replace_targets and all(
        os.path.normcase(str(t)) == os.path.normcase(str(real_resolved)) for t in replace_targets
    )

    # Simulate SIGKILL after Spend 2 commits to SQLite WAL before .valun write completes.
    rt._write_through = False
    rt.call_tool("valun_pay", {"request_id": "s2", "domain": "api.local", "amount": "100"})
    rt._store.close()

    with RP.PassportRuntime.open_sealed(link_path, seal_kp, state_db_path=db_path) as rec_link:
        h = rec_link.health()
        assert h["state_seq"] == 2 and h["total_spent"] == 200
    assert P.unseal_passport(real_path.read_bytes(), seal_kp).state.state_seq == 2
    if used_real_symlink:
        assert link_path.is_symlink() is True

    with RP.PassportRuntime.open_sealed(real_path, seal_kp, state_db_path=db_path) as rec_real:
        assert rec_real.health()["state_seq"] == 2

    with pytest.raises(P.PassportRollbackError):
        RP.PassportRuntime.open_sealed(stale_copy, seal_kp, state_db_path=db_path)

    # Symlink loop fails closed with ELOOP without replacing the link.
    loop_path = tmp_path / "loop.valun"
    loop_norm = os.path.normcase(str(loop_path.resolve(strict=False)))
    monkeypatch.setattr(Path, "is_symlink", lambda self: os.path.normcase(str(self)) == loop_norm)
    with pytest.raises(OSError) as loop_exc:
        P.write_bytes_atomic(loop_path, b"loop")
    assert loop_exc.value.errno == errno.ELOOP


def test_m1_multi_interrupt_wal_checkpoint_recovery_preserves_rollback_guard(tmp_path: Path) -> None:
    """M1: Repeated interrupted checkpoint writes retain prior pending hashes while rejecting stale copies post-confirm."""
    owner_kp = KeyPair.from_seed(b"m1-owner")
    root_kp = KeyPair.from_seed(b"m1-root")
    seal_kp = generate_hybrid_keypair(seed96=b"m1-seal-key!!" * 7 + b"12345")
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=1_000, allowed_domains=["api.local"])

    pp_path = tmp_path / "passport.valun"
    db_path = tmp_path / "state.sqlite"
    P.export_passport_file(pp, pp_path, seal_kp)
    stale_h0 = tmp_path / "stale_h0.valun"
    shutil.copyfile(pp_path, stale_h0)

    rt = RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path, write_through=False, save_on_exit=False, persist_path=pp_path)
    norm_pp = os.path.normcase(str(pp_path.resolve()))

    # Interrupt 1: spend 1 writes H1 to disk after begin_sealed_checkpoint, crashes BEFORE confirm.
    rt.call_tool("valun_pay", {"request_id": "m1-s1", "domain": "api.local", "amount": "100"})
    p1 = rt._refresh_from_store_locked()
    rt._store.begin_sealed_checkpoint(
        p1.passport_id, norm_pp, p1.state_hash, now=rt._now(),
        policy_seq=p1.policy.policy_seq, state_seq=p1.state.state_seq, total_spent=p1.state.total_spent,
    )
    P.export_passport_file(p1, pp_path, seal_kp)
    stale_h1 = tmp_path / "stale_h1.valun"
    shutil.copyfile(pp_path, stale_h1)

    # Interrupt 2 & 3: spends 2 and 3 begin new checkpoints, crash BEFORE replacing the sealed file on disk (still H1).
    for req_id in ("m1-s2", "m1-s3"):
        rt.call_tool("valun_pay", {"request_id": req_id, "domain": "api.local", "amount": "100"})
        pn = rt._refresh_from_store_locked()
        rt._store.begin_sealed_checkpoint(
            pn.passport_id, norm_pp, pn.state_hash, now=rt._now(),
            policy_seq=pn.policy.policy_seq, state_seq=pn.state.state_seq, total_spent=pn.state.total_spent,
        )

    ckpt_before = rt._store.get_sealed_checkpoint(pp.passport_id)
    assert ckpt_before is not None
    assert ckpt_before.persisted_state_seq == 0
    assert p1.state_hash in ckpt_before.pending_state_hashes
    assert len(ckpt_before.pending_state_hashes) == 3
    rt._store.close()

    # While interrupted, opening archived copies at another path is still rejected.
    with pytest.raises(P.PassportRollbackError):
        RP.PassportRuntime.open_sealed(stale_h0, seal_kp, db_path)
    with pytest.raises(P.PassportRollbackError):
        RP.PassportRuntime.open_sealed(stale_h1, seal_kp, db_path)

    # Reopening the real interrupted pp_path (holding H1) recovers forward to state_seq=3 and confirms H3.
    with RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path) as recovered:
        h = recovered.health()
        assert h["state_seq"] == 3 and h["total_spent"] == 300 and h["remaining"] == 700
        ckpt_after = recovered._store.get_sealed_checkpoint(pp.passport_id)
        assert ckpt_after is not None
        assert ckpt_after.persisted_state_seq == 3
        assert ckpt_after.pending_state_hash is None
        assert ckpt_after.pending_state_hashes == ()
    assert P.unseal_passport(pp_path.read_bytes(), seal_kp).state.state_seq == 3

    # Once H3 is confirmed, swapping either stale_h0 or stale_h1 onto pp_path fails closed.
    for stale in (stale_h0, stale_h1):
        shutil.copyfile(stale, pp_path)
        with pytest.raises(P.PassportRollbackError):
            RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path)


# ---------------------------------------------------------------------------
# KC-04 P0: RFC 9112 Double-Bare-CR (\r\r) Header-Truncation Seal (All 3 Servers)
# ---------------------------------------------------------------------------


def _assert_kc04_400(raw: bytes, *, expect_denial_pubkey: str | None = None, expect_payment_resp: bool = False) -> None:
    assert _count_http_responses(raw) == 1, raw[:256]
    assert raw.startswith(b"HTTP/1.1 400"), raw[:256]
    head, sep, body = raw.partition(b"\r\n\r\n")
    assert sep == b"\r\n\r\n", raw[:256]
    assert b"connection: close" in head.lower(), head
    if expect_payment_resp:
        assert b"payment-response:" in head.lower(), head
    parsed = json.loads(body.decode("utf-8"))
    assert parsed.get("ok") is False, parsed
    assert parsed.get("error_code") == "E_INVALID_REQUEST", parsed
    if expect_denial_pubkey is not None:
        drec = parsed.get("denial_receipt")
        assert isinstance(drec, dict), parsed
        assert RP.verify_signed_receipt(RP.DENIAL_RECEIPT_TAG, drec, expect_denial_pubkey)


def test_kc04_strict_raw_http_headers_sealed_across_all_three_servers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Pure-stdlib raw header reader invariants (bounded 64 KiB, strict CRLF, no bare CR/LF/NUL/CTL/obs-fold/sp-before-colon).
    exact_repro = (
        b"Host: 127.0.0.1:9000\r\nContent-Length: 2\r\n"
        b"X-Pad: 1\r\rIgnored: x\r\n"
        b"Origin: https://evil.attacker.local\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    for bad_block in (
        exact_repro,
        b"Host: 127.0.0.1\rTransfer-Encoding: chunked\r\n\r\n",
        b"Host: 127.0.0.1\nContent-Length: 0\r\n\r\n",
        b"Host: 127.0.0.1\r\n\n",
        b"Host: 127.0.0.1\r\nX-Nul: a\x00b\r\n\r\n",
        b"Host: 127.0.0.1\r\nX-Ctl: a\x0bb\r\n\r\n",
        b"Host: 127.0.0.1\r\n obs-fold-space\r\n\r\n",
        b"Host: 127.0.0.1\r\n\tobs-fold-tab\r\n\r\n",
        b"Host: 127.0.0.1\r\nX-Bad : space-before-colon\r\n\r\n",
        b"Host: 127.0.0.1\r\nX-Bad\t: tab-before-colon\r\n\r\n",
        b"Host: 127.0.0.1\r\nNoColonHere\r\n\r\n",
        b"Host: 127.0.0.1\r\n: empty-name\r\n\r\n",
        b"Host: 127.0.0.1\r\n",  # unexpected EOF without terminating CRLF
    ):
        with pytest.raises(RP._StrictHttpHeaderError):
            RP.read_strict_http_headers(io.BytesIO(bad_block))

    # Exact 64 KiB (65,536 B) raw header block succeeds; 65,537 B fails closed before reading past limit.
    prefix = b"Host: 127.0.0.1\r\nX-Pad: "
    suffix = b"\r\n\r\n"
    pad_exact = RP.MAX_HTTP_HEADER_BYTES - len(prefix) - len(suffix)
    exact_64k = prefix + (b"a" * pad_exact) + suffix
    assert len(exact_64k) == RP.MAX_HTTP_HEADER_BYTES
    assert RP.read_strict_http_headers(io.BytesIO(exact_64k + b"BODY")) == exact_64k
    with pytest.raises(RP._StrictHttpHeaderError):
        RP.read_strict_http_headers(io.BytesIO(prefix + (b"a" * (pad_exact + 1)) + suffix))

    # Trailing parser payload / defects defense-in-depth (including before Expect: 100-continue).
    class _FakeHandler:
        raw_requestline = b"POST /mcp HTTP/1.1\r\n"
        rfile = io.BytesIO(b"Host: 127.0.0.1\r\n\r\n")
        close_connection = False
        headers: Any = None
        expect_called = False

        def handle_expect_100(self) -> bool:
            self.expect_called = True
            return True

    for payload_val, defects_val in (("Transfer-Encoding: chunked\r\n", []), ("", ["synthetic-defect"])):
        fh = _FakeHandler()
        msg = http.client.HTTPMessage()
        msg.set_payload(payload_val)
        msg.defects = list(defects_val)

        def _fake_super(h: Any = fh, m: Any = msg) -> bool:
            h.headers = m
            return h.handle_expect_100()

        ok, reason = RP._parse_strict_http_request(fh, _fake_super)  # type: ignore[arg-type]
        assert not ok and reason is not None
        assert fh.close_connection is True
        assert fh.expect_called is False

    # 2. Live TCP reproducer across all 3 HTTP servers.
    def _send_repro(port: int, path: str, body: bytes, method: str = "POST") -> bytes:
        pkt = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "X-Pad: 1\r\rIgnored: x\r\n"
            "Origin: https://evil.attacker.local\r\n"
            "Transfer-Encoding: chunked\r\n\r\n"
        ).encode("latin-1") + body
        return _raw_http_exchange(port, pkt)

    # Server A: ValunProxyHttpServer (valun_core/runtime_proxy.py)
    owner_kp = KeyPair.from_seed(b"kc04-owner")
    root_kp = KeyPair.from_seed(b"kc04-root")
    seal_kp = generate_hybrid_keypair(seed96=b"kc04-seal" * 10 + b"123456")
    pp = P.create_passport(
        owner_kp,
        root_agent_key=root_kp,
        root_cap=1_000,
        per_tx_cap=500,
        allowed_domains=["api.trusted.merchant"],
        unit="USD_CENTS",
    )
    pp_path = tmp_path / "kc04.valun"
    db_path = tmp_path / "kc04.sqlite3"
    P.export_passport_file(pp, pp_path, seal_kp)
    pay_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "valun_pay",
                "arguments": {"domain": "api.trusted.merchant", "amount": "200", "request_id": "kc04-r1"},
            },
        }
    ).encode("utf-8")

    with RP.PassportRuntime.open_sealed(pp_path, seal_kp, db_path) as rt:
        srv = RP.ValunProxyHttpServer(rt, host="127.0.0.1", port=0)
        srv.start_background()
        try:
            _assert_kc04_400(_send_repro(srv.port, "/mcp", pay_body), expect_denial_pubkey=root_kp.pubkey.hex())
            assert rt.health()["total_spent"] == 0
            # Bare-LF header line and space-before-colon also rejected with 400 E_INVALID_REQUEST + Connection: close.
            for bad_hdr in (
                f"Host: 127.0.0.1:{srv.port}\nContent-Length: 0\r\n",
                f"Host: 127.0.0.1:{srv.port}\r\nX-Injected : 1\r\n",
                f"Host: 127.0.0.1:{srv.port}\r\n obs-fold\r\n",
                f"Host: 127.0.0.1:{srv.port}\r\nX-Nul: a\x00b\r\n",
            ):
                _assert_kc04_400(
                    _raw_http_exchange(srv.port, f"GET /health HTTP/1.1\r\n{bad_hdr}\r\n".encode("latin-1")),
                    expect_denial_pubkey=root_kp.pubkey.hex(),
                )
            # Oversized (>64 KiB) raw header block rejected with 400 E_INVALID_REQUEST + Connection: close.
            big_hdr = (
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\nX-Big: ".encode("ascii")
                + (b"x" * 66_000)
                + b"\r\n\r\n"
            )
            _assert_kc04_400(_raw_http_exchange(srv.port, big_hdr), expect_denial_pubkey=root_kp.pubkey.hex())
            # Clean request still succeeds on a fresh connection.
            ok_raw = _raw_http_exchange(
                srv.port, f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\nConnection: close\r\n\r\n".encode()
            )
            assert ok_raw.startswith(b"HTTP/1.1 200")
        finally:
            srv.stop()

    # Server B: CockpitBridgeServer (valun_core/cockpit_bridge.py)
    bridge = CB.CockpitBridgeServer(host="127.0.0.1", port=0)
    bridge.start_background()
    try:
        _assert_kc04_400(_send_repro(bridge.port, "/cockpit/snapshot", b"{}", method="GET"))
        ok_br = _raw_http_exchange(
            bridge.port,
            f"GET /cockpit/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{bridge.port}\r\nConnection: close\r\n\r\n".encode(),
        )
        assert ok_br.startswith(b"HTTP/1.1 200")
    finally:
        bridge.stop()

    # Server C: X402NettedServer.make_http_handler (valun_core/x402_netted.py)
    quorum_kp = KeyPair.from_seed(b"kc04-x402-quorum")
    x402_srv = X402.X402NettedServer(
        pay_to="valun:merchant-kc04",
        vault_id=b"\x11" * 32,
        quorum_pk=quorum_kp.pubkey,
    )
    with x402_srv.serve_http("127.0.0.1", 0) as (httpd, _base_url):
        xport = httpd.server_address[1]
        _assert_kc04_400(_send_repro(xport, "/verify", b"{}"), expect_payment_resp=True)
        # Valid follow-up request succeeds (returns structured JSON error/404, not 500 or hung socket).
        ok_x = _raw_http_exchange(
            xport, f"GET /unknown HTTP/1.1\r\nHost: 127.0.0.1:{xport}\r\nConnection: close\r\n\r\n".encode()
        )
        assert _count_http_responses(ok_x) == 1 and ok_x.startswith(b"HTTP/1.1 404")

    assert "Traceback (most recent call last)" not in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Drop-34 Cross-Language Differential Audit Python Parser-Hygiene Regressions
# ---------------------------------------------------------------------------


def _raw_deflate(data: bytes) -> bytes:
    comp = zlib.compressobj(level=9, wbits=-15)
    return comp.compress(data) + comp.flush()


def test_drop34_proof02_rejects_nonstandard_json_constants() -> None:
    # PROOF-02: NaN / Infinity / -Infinity inside #proof=v1z. and v1j. must fail closed.
    for payload in (b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}', b'{"nested":[1,NaN]}'):
        v1z = f"#proof=v1z.{_b64u(_raw_deflate(payload))}"
        v1j = f"v1j.{_b64u(payload)}"
        for frag in (v1z, v1j):
            with pytest.raises(ERC.Erc8004AccountabilityError) as exc_info:
                ERC.decode_proof_fragment(frag)
            assert exc_info.value.code == "E_JSON_FORMAT"
    with pytest.raises(ERC.Erc8004AccountabilityError) as exc_info:
        ERC.decode_proof_fragment("v1z.q1ZKVLLyS_SrBQA")
    assert exc_info.value.code == "E_JSON_FORMAT"
    assert ERC.decode_proof_fragment(f"#proof=v1z.{_b64u(_raw_deflate(b'{\"a\":1}'))}") == {"a": 1}


def test_drop34_amt02_rejects_trailing_newline() -> None:
    # AMT-02: trailing \n must not match regex terminator in atomic amounts or schemes.
    for bad_amt in ("0\n", "1\n", "42\n", "1\r\n"):
        with pytest.raises(P.PassportValidationError) as exc_info:
            P.parse_atomic_int_str(bad_amt)
        assert exc_info.value.error_code == "E_INVALID_ATOMIC_STR"
    assert P.parse_atomic_int_str("0") == 0
    assert P.parse_atomic_int_str("1") == 1

    for bad_scheme in ("https\n", "http\n", "https\r\n", "x402+v2\n"):
        with pytest.raises(P.PassportValidationError) as exc_info:
            P.normalize_scheme(bad_scheme)
        assert exc_info.value.error_code == "E_INVALID_SCHEME"
    assert P.normalize_scheme("HTTPS") == "https"


def test_drop34_url01_url02_rejects_userinfo_and_backslash() -> None:
    # URL-01 (userinfo / @ in authority) and URL-02 (backslash) fail closed.
    for bad_url in (
        "http://user@example.com/api",
        "https://user:pass@example.com:8443/api",
        "https://@example.com/api",
        "https://:@example.com/",
        "http://good.com\\@evil.com/",
        "https://example.com/a\\b",
        "https://example.com/?q=\\",
        "https://example.com/#\\",
    ):
        with pytest.raises(X402.X402Error) as exc_info:
            X402.normalize_request_url(bad_url)
        assert exc_info.value.error_reason == "quote_url_mismatch"
    assert (
        X402.normalize_request_url("HTTPS://Example.COM:443/@alice?email=a@b.com#frag")
        == "https://example.com/@alice?email=a@b.com"
    )


def test_drop34_sig03_rejects_padded_or_non_exact_hex() -> None:
    # SIG-03: reject whitespace-padded / non-exact-length hex before bytes.fromhex.
    kp = KeyPair.from_seed(b"drop34-sig03-regression")
    pk_hex = kp.pubkey.hex()
    tag = RP.DENIAL_RECEIPT_TAG
    body = {"schema": tag, "reason": "E_ZERO_CAP", "seq": 1}
    sk_int = int.from_bytes(kp.secret_bytes, "big")
    sig_hex = SK.schnorr_sign_ergo(sk_int, P.domain_digest(tag, body), aux_seed=b"sig03").hex()
    receipt = {**body, "signature": sig_hex}

    assert RP.verify_signed_receipt(tag, receipt, pk_hex) is True
    for bad_pk in (
        f" {pk_hex}",
        f"{pk_hex} ",
        f" {pk_hex} ",
        f"{pk_hex}\n",
        f"{pk_hex[:10]} {pk_hex[10:]}",
        f" {pk_hex[:64]} ",
        pk_hex[:64],
        f"{pk_hex}00",
        "g" * 66,
        None,
        123,
    ):
        assert RP.verify_signed_receipt(tag, receipt, bad_pk) is False  # type: ignore[arg-type]

    for bad_sig in (
        f" {sig_hex}",
        f"{sig_hex} ",
        f"{sig_hex}\n",
        f"{sig_hex[:128]}  ",
        f"  {sig_hex[:128]}",
        f"{sig_hex[:64]}  {sig_hex[66:]}",
        sig_hex[:128],
        f"{sig_hex}00",
        "z" * 130,
    ):
        assert RP.verify_signed_receipt(tag, {**body, "signature": bad_sig}, pk_hex) is False

