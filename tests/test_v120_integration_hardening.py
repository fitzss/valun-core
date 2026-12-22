"""Integration & hardening tests for Valun v1.2.0 (`feat/v120-runtime`).

Verifies:
  1. Lane 5 chaos-lab empirical defaults & ceilings (TTL=60s, heartbeat=30s, max_ttl=300s
     with owner-signed batch override, depth=3 hard reject >=4, netting=30s, L1=120s,
     early_flush=50%, and fair FIFO SQLite WAL writer mutex across >8 handles).
  2. MCP 2026-07-28 & loopback firewall hardening (Origin 403, Host 403, /admin/* owner-signed
     and admin-token auth + replay protection, stateless tools/call, server/discover,
     405 on unsupported HTTP methods, Mcp-Method / Mcp-Name mismatch rejection).
  3. Unified runtime wiring (x402 + ap2_bridge inside valun_pay strictly under $0 / sub-warrant
     cap, erc8004_accountability inside valun_prove_credit + `valun prove erc8004` CLI,
     AgentKit WorkNoteActionProvider proxy/cap-enforcement hook with zero bypass).
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

from valun_core import agentkit_provider as AK
from valun_core import ap2_bridge as AP2
from valun_core import delegation as D
from valun_core import erc8004_accountability as E8
from valun_core import passport as P
from valun_core import runtime_proxy as RP
from valun_core import surety_kernel as S
from valun_core import work_notes as WN
from valun_core import x402_netted as X402
from valun_core.cbor import blake2b256
from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
from valun_core.schnorr import KeyPair
from valun_core.three_vendor_dkg import ECPrivateKey, P256

REPO_ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_MCP_SUBSTRINGS = ("ergo", "nanoerg", "ergotree", "ergobox", "sigma", "avl", "utxo")


def _p256_sk(seed: bytes) -> ECPrivateKey:
    val = int.from_bytes(blake2b256(b"test-p256:" + seed), "big") % (P256.n - 1) + 1
    return ECPrivateKey.from_scalar(P256, val)


def _http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    hdrs: dict[str, str] = {"Connection": "close"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection(host, port, timeout=15.0)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, rh, json.loads(raw.decode("utf-8")) if raw else {}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. Lane 5 Empirically Proven Chaos-Lab Defaults & Ceilings
# ---------------------------------------------------------------------------


def test_lane5_constants_and_ttl_depth_heartbeat_and_netting(tmp_path: Path) -> None:
    # Exact locked constants
    assert D.DEFAULT_SUBWARRANT_TTL_SEC == 60
    assert D.WORKER_HEARTBEAT_LEASE_SEC == 30
    assert D.MAX_SUBWARRANT_TTL_SEC == 300
    assert D.MAX_DELEGATION_DEPTH == 3
    assert P.MAX_DELEGATION_DEPTH == 3
    assert P.MAX_DELEGATION_DEPTH_LIMIT == 3

    assert X402.DEFAULT_NETTING_EPOCH_SEC == 30
    assert X402.L1_CHECKPOINT_CADENCE_SEC == 120
    assert X402.EARLY_FLUSH_SURETY_UTILIZATION == 0.50

    assert WN.DEFAULT_NETTING_EPOCH_SEC == 30
    assert WN.L1_CHECKPOINT_CADENCE_SEC == 120
    assert WN.EARLY_FLUSH_SURETY_UTILIZATION == 0.50

    # Netting cadence & 50% early flush checks (x402 + work_notes)
    book = X402.MultilateralNettingBook()
    assert book.netting_epoch_sec == 30
    assert book.l1_checkpoint_cadence_sec == 120
    assert book.early_flush_surety_utilization == 0.50
    assert book.should_flush_epoch(elapsed_sec=29, surety_utilized=49, surety_cap=100) is False
    assert book.should_flush_epoch(elapsed_sec=30, surety_utilized=0, surety_cap=100) is True
    assert book.should_flush_epoch(elapsed_sec=1, surety_utilized=50, surety_cap=100) is True
    assert book.should_anchor_l1_checkpoint(elapsed_sec=119) is False
    assert book.should_anchor_l1_checkpoint(elapsed_sec=120) is True

    ledger = WN.WorkNoteLedger(slot3_epoch_cap_nanoerg=1_000_000_000)
    assert ledger.netting_epoch_sec == 30
    assert ledger.l1_checkpoint_cadence_sec == 120
    assert ledger.early_flush_surety_utilization == 0.50
    assert ledger.should_flush_netting_epoch(elapsed_sec=29, surety_utilized_nanoerg=499_999_999) is False
    assert ledger.should_flush_netting_epoch(elapsed_sec=30, surety_utilized_nanoerg=0) is True
    assert ledger.should_flush_netting_epoch(elapsed_sec=5, surety_utilized_nanoerg=500_000_000) is True
    assert ledger.should_anchor_l1_checkpoint(elapsed_sec=119) is False
    assert ledger.should_anchor_l1_checkpoint(elapsed_sec=120) is True

    # Max delegation depth 4 rejected at OwnerPolicy creation and SubWarrant parsing
    owner_kp = KeyPair.from_seed(b"l5-owner")
    root_kp = KeyPair.from_seed(b"l5-root")
    sub1 = KeyPair.from_seed(b"l5-sub1")
    sub2 = KeyPair.from_seed(b"l5-sub2")
    sub3 = KeyPair.from_seed(b"l5-sub3")
    sub4 = KeyPair.from_seed(b"l5-sub4")
    now = 1_780_000_000

    with pytest.raises(P.PassportValidationError):
        P.create_passport(owner_kp, root_agent_key=root_kp, root_cap=1000, max_delegation_depth=4, now=now)

    pp = P.create_passport(
        owner_kp,
        root_agent_key=root_kp,
        root_cap=10_000,
        allowed_domains=["api.local"],
        now=now,
    )
    assert pp.policy.max_delegation_depth == 3
    assert pp.policy.allow_batch_ttl_override is False

    # Default TTL = 60s when omitted
    w_def = D.mint_subwarrant(
        issuer_signer=pp.signer,
        policy=pp.policy,
        delegate_pubkey=sub1.pubkey.hex(),
        cap=500,
        domains=["api.local"],
        now=now,
    )
    assert w_def.expires_at - w_def.issued_at == 60

    # Max TTL = 300s allowed; 301s rejected without owner-signed override
    w_300 = D.mint_subwarrant(
        issuer_signer=pp.signer,
        policy=pp.policy,
        delegate_pubkey=sub1.pubkey.hex(),
        cap=500,
        ttl_sec=300,
        domains=["api.local"],
        now=now,
    )
    assert w_300.expires_at - w_300.issued_at == 300

    with pytest.raises(D.DelegationAttenuationError) as exc_ttl:
        D.mint_subwarrant(
            issuer_signer=pp.signer,
            policy=pp.policy,
            delegate_pubkey=sub1.pubkey.hex(),
            cap=500,
            ttl_sec=301,
            domains=["api.local"],
            now=now,
        )
    assert exc_ttl.value.error_code == "E_TTL_EXCEEDED"

    # Forging allow_batch_ttl_override=True on signed policy fails signature check
    forged_pol = pp.policy.to_dict()
    forged_pol["allow_batch_ttl_override"] = True
    with pytest.raises(P.PassportAuthError):
        P.OwnerPolicy.from_dict(forged_pol, verify=True, expected_owner_pubkey=owner_kp.pubkey.hex())

    # Owner-signed batch override permits TTL > 300s
    batch_pol = P.OwnerPolicy.sign_new(
        owner_kp,
        passport_id=pp.passport_id,
        root_agent_pubkey=root_kp.pubkey.hex(),
        policy_seq=1,
        root_cap=10_000,
        per_tx_cap=10_000,
        daily_cap=10_000,
        allowed_domains=["api.local"],
        allow_batch_ttl_override=True,
        issued_at=now,
    )
    w_600 = D.mint_subwarrant(
        issuer_signer=pp.signer,
        policy=batch_pol,
        delegate_pubkey=sub1.pubkey.hex(),
        cap=500,
        ttl_sec=600,
        domains=["api.local"],
        now=now,
    )
    assert w_600.expires_at - w_600.issued_at == 600
    # Hand-crafted/overridden warrant verified against same-seq non-override policy still fails with E_TTL_EXCEEDED
    no_override_pol_seq1 = P.OwnerPolicy.sign_new(
        owner_kp,
        passport_id=pp.passport_id,
        root_agent_pubkey=root_kp.pubkey.hex(),
        policy_seq=1,
        root_cap=10_000,
        per_tx_cap=10_000,
        daily_cap=10_000,
        allowed_domains=["api.local"],
        allow_batch_ttl_override=False,
        issued_at=now,
    )
    with pytest.raises(D.DelegationAttenuationError) as exc_vc:
        D.verify_subwarrant_chain([w_600], no_override_pol_seq1, now=now)
    assert exc_vc.value.error_code == "E_TTL_EXCEEDED"

    # Depth 3 allowed, depth 4 rejected with ERR_MAX_DEPTH
    w1 = w_300
    w2 = D.mint_subwarrant(
        issuer_signer=sub1, policy=pp.policy, delegate_pubkey=sub2.pubkey.hex(),
        cap=200, ttl_sec=60, domains=["api.local"], parent=w1, now=now,
    )
    w3 = D.mint_subwarrant(
        issuer_signer=sub2, policy=pp.policy, delegate_pubkey=sub3.pubkey.hex(),
        cap=100, ttl_sec=60, domains=["api.local"], parent=w2, now=now,
    )
    assert w3.depth == 3
    with pytest.raises(D.DelegationAttenuationError) as exc_d4:
        D.mint_subwarrant(
            issuer_signer=sub3, policy=pp.policy, delegate_pubkey=sub4.pubkey.hex(),
            cap=50, ttl_sec=60, domains=["api.local"], parent=w3, now=now,
        )
    assert exc_d4.value.error_code == "ERR_MAX_DEPTH"

    bad_d4_dict = w3.to_dict()
    bad_d4_dict["depth"] = 4
    with pytest.raises(P.PassportValidationError):
        D.SubWarrant.from_dict(bad_d4_dict, verify=False)

    # Worker heartbeat lease (30s) reclaims crashed worker hold before 60s TTL
    clock = [now]
    with P.PassportStateStore(tmp_path / "hb.db") as store:
        with RP.PassportRuntime(pp, store, clock=lambda: clock[0]) as rt:
            r_mint = rt.call_tool(
                "valun_delegate_budget",
                {
                    "op": "mint",
                    "delegate_pubkey": sub1.pubkey.hex(),
                    "cap": "500",
                    "domains": ["api.local"],
                    "heartbeat_lease_sec": 30,
                    "request_id": "hb-1",
                },
            )
            wid = r_mint["warrant"]["warrant_id"]
            assert r_mint["warrant"]["expires_at"] - r_mint["warrant"]["issued_at"] == 60
            assert rt.health()["reserved"] == 500
            clock[0] += 20
            rt.heartbeat_warrant(wid)
            assert rt.reclaim_expired() == 0
            assert rt.health()["reserved"] == 500
            # Advance 31s past heartbeat (t=51 < 60s TTL) -> reclaimed early!
            clock[0] += 31
            assert rt.reclaim_expired() == 500
            assert rt.health()["reserved"] == 0
            rec = rt.get_warrant_summary(wid)
            assert rec is not None and rec["status"] == "EXPIRED"

            # Explicit reclaim_stale_warrants reclaims non-leased warrant silent > 30s
            r_mint2 = rt.call_tool(
                "valun_delegate_budget",
                {
                    "op": "mint",
                    "delegate_pubkey": sub2.pubkey.hex(),
                    "cap": "400",
                    "ttl_sec": 300,
                    "domains": ["api.local"],
                    "request_id": "hb-2",
                },
            )
            assert r_mint2["ok"] is True
            assert rt.health()["reserved"] == 400
            clock[0] += 31
            assert rt.reclaim_stale_warrants() == 400
            assert rt.health()["reserved"] == 0


def test_fair_fifo_wal_writer_lock_across_16_handles(tmp_path: Path) -> None:
    db_path = tmp_path / "fifo_wal.db"
    stores = [P.PassportStateStore(db_path) for _ in range(16)]
    try:
        first_lock = stores[0].writer_lock
        assert isinstance(first_lock, P.FairFifoWriterLock)
        assert all(s.writer_lock is first_lock for s in stores)

        # Verify strict FIFO acquisition order
        order: list[int] = []
        entered = [threading.Event() for _ in range(5)]

        def _waiter(idx: int) -> None:
            entered[idx].set()
            with first_lock:
                order.append(idx)

        with first_lock:
            threads: list[threading.Thread] = []
            for i in range(5):
                t = threading.Thread(target=_waiter, args=(i,))
                t.start()
                entered[i].wait(timeout=2.0)
                time.sleep(0.01)
                threads.append(t)
        for t in threads:
            t.join(timeout=5.0)
        assert order == [0, 1, 2, 3, 4]

        # 16 concurrent handles (> 8 SQLite contention cliff) executing BEGIN IMMEDIATE writes with 0 busy errors
        with stores[0].transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS counter (k TEXT PRIMARY KEY, v INTEGER NOT NULL)")
            db.execute("INSERT INTO counter VALUES ('c', 0)")

        barrier = threading.Barrier(16)

        def _worker(idx: int) -> None:
            barrier.wait(timeout=5.0)
            st = stores[idx]
            for _ in range(10):
                with st.transaction() as db:
                    cur = int(db.execute("SELECT v FROM counter WHERE k='c'").fetchone()[0])
                    db.execute("UPDATE counter SET v = ? WHERE k='c'", (cur + 1,))

        with ThreadPoolExecutor(max_workers=16) as pool:
            futs = [pool.submit(_worker, i) for i in range(16)]
            for f in futs:
                f.result(timeout=20.0)

        with stores[0].transaction() as db:
            assert int(db.execute("SELECT v FROM counter WHERE k='c'").fetchone()[0]) == 160
    finally:
        for s in stores:
            s.close()


# ---------------------------------------------------------------------------
# 2. MCP 2026-07-28 & Loopback Firewall Hardening
# ---------------------------------------------------------------------------


def test_mcp_2026_07_28_and_http_firewall_hardening(tmp_path: Path) -> None:
    owner_kp = KeyPair.from_seed(b"fw-owner")
    root_kp = KeyPair.from_seed(b"fw-root")
    attacker_kp = KeyPair.from_seed(b"fw-attacker")
    seal_kp = generate_hybrid_keypair(seed96=secrets.token_bytes(96))
    admin_tok = "valun-super-secret-admin-token-123456"

    pp = P.create_passport(
        owner_kp,
        root_agent_key=root_kp,
        root_cap=5_000,
        allowed_domains=["api.local"],
    )
    with P.PassportStateStore(tmp_path / "fw.db") as store:
        with RP.PassportRuntime(pp, store, seal_keypair=seal_kp) as rt:
            srv = RP.ValunProxyHttpServer(rt, host="127.0.0.1", port=0, admin_token=admin_tok)
            srv.start_background()
            try:
                # 1. Origin validation (block non-loopback & null, allow loopback)
                for bad_origin in ("https://evil.example", "http://evil.example:8080", "null", "https://127.0.0.1.evil.example"):
                    st, _, body = _http_req(srv.host, srv.port, "GET", "/health", headers={"Origin": bad_origin})
                    assert st == 403, (bad_origin, st, body)
                    assert body["error_code"] == "E_ORIGIN_FORBIDDEN"
                    assert RP.verify_denial_receipt(body["denial_receipt"], root_kp.pubkey.hex())

                for good_origin in ("http://127.0.0.1:8080", "http://localhost:3000"):
                    st, _, body = _http_req(srv.host, srv.port, "GET", "/health", headers={"Origin": good_origin})
                    assert st == 200 and body["ok"] is True

                # 2. Host DNS-rebinding header rejection
                st, _, body = _http_req(srv.host, srv.port, "GET", "/health", headers={"Host": "rebind.evil.example:9999"})
                assert st == 403 and body["error_code"] == "E_HOST_FORBIDDEN"

                # 3. 405 on unsupported methods (GET/DELETE/PUT on /mcp, DELETE on /health)
                for meth, path, expect_allow in (
                    ("GET", "/mcp", "POST"),
                    ("GET", "/admin/policy", "POST"),
                    ("DELETE", "/mcp", "POST"),
                    ("PUT", "/rpc", "POST"),
                    ("DELETE", "/health", "GET"),
                    ("POST", "/health", "GET"),
                ):
                    st, rh, body = _http_req(srv.host, srv.port, meth, path, body=b"{}" if meth in ("POST", "PUT") else None)
                    assert st == 405, (meth, path, st, body)
                    assert rh.get("allow") == expect_allow
                    assert body["error_code"] == "E_METHOD_NOT_ALLOWED"

                # 4. initialize + protocolVersion 2026-07-28 + server/discover + stateless tools/call
                init_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode()
                st, _, init_res = _http_req(srv.host, srv.port, "POST", "/mcp", body=init_body)
                assert st == 200
                assert init_res["result"]["protocolVersion"] == "2026-07-28"
                assert init_res["result"]["capabilities"]["stateless"] is True

                disc_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "server/discover"}).encode()
                st, _, disc_res = _http_req(srv.host, srv.port, "POST", "/mcp", body=disc_body)
                assert st == 200
                assert disc_res["result"]["protocolVersion"] == "2026-07-28"
                assert [t["name"] for t in disc_res["result"]["tools"]] == list(RP.CANONICAL_TOOL_NAMES)
                disc_low = json.dumps(disc_res).lower()
                for bad in FORBIDDEN_MCP_SUBSTRINGS:
                    assert bad not in disc_low
                assert not re.search(r"\berg\b", disc_low)

                # Stateless tools/call on fresh connection without initialize
                pay_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "valun_pay", "arguments": {"domain": "api.local", "amount": "10", "request_id": "st-1"}},
                    }
                ).encode()
                st, _, pay_res = _http_req(
                    srv.host,
                    srv.port,
                    "POST",
                    "/mcp",
                    body=pay_body,
                    headers={"Mcp-Method": "tools/call", "Mcp-Name": "valun_pay"},
                )
                assert st == 200 and pay_res["result"]["structuredContent"]["ok"] is True

                # 5. Mismatched Mcp-Method / Mcp-Name headers rejected (HTTP 400 + denial receipt)
                st, _, bad_m = _http_req(srv.host, srv.port, "POST", "/mcp", body=pay_body, headers={"Mcp-Method": "tools/list"})
                assert st == 400 and bad_m["error"]["data"]["error_code"] == "E_MCP_HEADER_MISMATCH"
                st, _, bad_n = _http_req(srv.host, srv.port, "POST", "/mcp", body=pay_body, headers={"Mcp-Name": "valun_settle_btc"})
                assert st == 400 and bad_n["error"]["data"]["error_code"] == "E_MCP_HEADER_MISMATCH"

                # 6. /admin/policy & /admin/import require owner-signed headers or admin token
                new_pol = P.OwnerPolicy.sign_new(
                    owner_kp,
                    passport_id=pp.passport_id,
                    root_agent_pubkey=root_kp.pubkey.hex(),
                    policy_seq=1,
                    root_cap=6_000,
                    per_tx_cap=6_000,
                    daily_cap=6_000,
                    allowed_domains=["api.local"],
                )
                pol_bytes = json.dumps(new_pol.to_dict()).encode()
                st, _, u_pol = _http_req(srv.host, srv.port, "POST", "/admin/policy", body=pol_bytes)
                assert st == 403 and u_pol["error_code"] == "E_ADMIN_AUTH_REQUIRED"

                # Wrong signer rejected
                bad_hdrs = RP.sign_admin_request(attacker_kp, path="/admin/policy", passport_id=pp.passport_id, body=pol_bytes)
                st, _, a_pol = _http_req(srv.host, srv.port, "POST", "/admin/policy", body=pol_bytes, headers=bad_hdrs)
                assert st == 403 and a_pol["error_code"] == "E_ADMIN_AUTH_REQUIRED"

                # Valid owner-signed header succeeds, replay of same nonce rejected
                ok_hdrs = RP.sign_admin_request(owner_kp, path="/admin/policy", passport_id=pp.passport_id, body=pol_bytes)
                st, _, ok_pol = _http_req(srv.host, srv.port, "POST", "/admin/policy", body=pol_bytes, headers=ok_hdrs)
                assert st == 200 and ok_pol["root_cap"] == 6_000
                st, _, rep_pol = _http_req(srv.host, srv.port, "POST", "/admin/policy", body=pol_bytes, headers=ok_hdrs)
                assert st == 403 and rep_pol["error_code"] == "E_ADMIN_AUTH_REQUIRED"

                # Valid admin token works, but still cannot install forged OwnerPolicy
                forged = new_pol.to_dict()
                forged["policy_seq"] = 2
                forged["root_cap"] = 999_999
                st, _, f_pol = _http_req(
                    srv.host, srv.port, "POST", "/admin/policy",
                    body=json.dumps(forged).encode(),
                    headers={"Authorization": f"Bearer {admin_tok}"},
                )
                assert st == 403 and f_pol["error_code"] == "E_POLICY_SIG"

                pol2 = P.OwnerPolicy.sign_new(
                    owner_kp,
                    passport_id=pp.passport_id,
                    root_agent_pubkey=root_kp.pubkey.hex(),
                    policy_seq=2,
                    root_cap=7_000,
                    per_tx_cap=7_000,
                    daily_cap=7_000,
                    allowed_domains=["api.local"],
                )
                st, _, ok2 = _http_req(
                    srv.host, srv.port, "POST", "/admin/policy",
                    body=json.dumps(pol2.to_dict()).encode(),
                    headers={"X-Valun-Admin-Token": admin_tok},
                )
                assert st == 200 and ok2["root_cap"] == 7_000
            finally:
                srv.stop()


# ---------------------------------------------------------------------------
# 3. Unified Runtime Wiring (x402 + AP2, ERC-8004 + CLI, AgentKit Proxy Hook)
# ---------------------------------------------------------------------------


def test_unified_x402_ap2_erc8004_and_agentkit_proxy_wiring(tmp_path: Path) -> None:
    owner_kp = KeyPair.from_seed(b"wire-owner")
    root_kp = KeyPair.from_seed(b"wire-root")
    sub_kp = KeyPair.from_seed(b"wire-sub")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = S.keypair_from_seed(b"wire-merch")
    vault_nft = bytes.fromhex("e1" * 32)
    issuer_uri = "https://wallet.valun.local"
    issuer_sk = _p256_sk(b"wire-ap2-issuer")
    now = int(time.time())

    # 3a. x402 + AP2 wired into valun_pay strictly under $0 default & sub-warrant cap
    with S.FrostQuorum.run_dkg(b"wire-quorum", vault_nft) as quorum:
        sd_jwt, issuer_pub = AP2.issue_ap2_sd_jwt(
            issuer_sk,
            issuer=issuer_uri,
            mandate_id="mnd-wire-1",
            max_amount=1_000,
            currency="BTC-SAT",
            merchant_allowlist=["merchant:alpha"],
            agent_pk=sub_kp.pubkey,
            expires_at=now + 600,
            issued_at=now - 5,
        )
        bridged = AP2.bridge_ap2_to_warrant(
            sd_jwt,
            issuer_pub,
            vault_nft_id=vault_nft,
            claimant_pk=merch_pk,
            payout_cap=100_000_000,
            expiry_height=1_942_720,
            quorum=quorum,
            lattice_scale=100_000,
            now=now,
        )
        srv = X402.X402NettedServer(
            pay_to="merchant:alpha",
            vault_id=vault_nft,
            quorum_pk=quorum.group_pk,
            claimant_pk=merch_pk,
            asset="BTC-SAT",
            lattice_scale=100_000,
            ap2_issuer_keys={issuer_uri: issuer_pub},
            require_ap2_mandate=True,
        )
        srv.add_route("/v1/data", lambda _m, _u, _h, _b: (200, {}, b'{"ok":true}'), price=200)
        srv.add_route("/v1/expensive", lambda _m, _u, _h, _b: (200, {}, b'{"ok":true}'), price=600)

        xclient = X402.X402NettedClient(
            agent_sk=sub_sk,
            agent_pk=sub_kp.pubkey,
            default_warrant=bridged.warrant,
            default_mandate_id16=bridged.mandate_id16,
            default_ap2_mandate=sd_jwt,
            expected_lattice_scale=100_000,
            expected_asset="BTC-SAT",
        )

        # $0 default passport MUST deny before x402 payment
        zero_pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS")
        with P.PassportStateStore(":memory:") as zst, RP.PassportRuntime(
            zero_pp, zst, x402_client=xclient, ap2_issuer_keys={issuer_uri: issuer_pub}
        ) as zrt:
            with pytest.raises(D.DelegationPolicyError):
                zrt.call_tool(
                    "valun_pay",
                    {"domain": "127.0.0.1", "scheme": "valun-netted", "amount": "200", "request_id": "z-1"},
                )

        # Funded passport with 500-sat sub-warrant
        funded_pp = P.create_passport(
            owner_kp,
            root_agent_key=root_kp,
            unit="SATS",
            root_cap=5_000,
            allowed_domains=["127.0.0.1"],
            allowed_schemes=["http", "https", "valun-netted"],
        )
        with srv.serve_http() as (_, base_url):
            with P.PassportStateStore(tmp_path / "x402.db") as xst, RP.PassportRuntime(
                funded_pp, xst, x402_client=xclient, ap2_issuer_keys={issuer_uri: issuer_pub}
            ) as xrt:
                dm = xrt.call_tool(
                    "valun_delegate_budget",
                    {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "domains": ["127.0.0.1"], "request_id": "m-1"},
                )
                wid = dm["warrant"]["warrant_id"]

                # Fetch real 402 PAYMENT-REQUIRED header
                st_402, hdrs_402, _ = _http_req("127.0.0.1", int(base_url.rsplit(":", 1)[1]), "POST", "/v1/data", body=b"")
                assert st_402 == 402 and "payment-required" in hdrs_402
                pr_b64 = hdrs_402["payment-required"]

                # Quote-amount mismatch rejected
                with pytest.raises(P.PassportValidationError) as exc_qm:
                    xrt.call_tool(
                        "valun_pay",
                        {
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "199",
                            "url": f"{base_url}/v1/data",
                            "warrant_id": wid,
                            "payment_required": pr_b64,
                            "request_id": "x-qm",
                        },
                    )
                assert exc_qm.value.error_code == "E_X402_ERROR"

                # Sign challenge via valun_pay inside 500-sat sub-warrant -> succeeds & accepted by X402NettedServer!
                res_sign = xrt.call_tool(
                    "valun_pay",
                    {
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": "200",
                        "url": f"{base_url}/v1/data",
                        "warrant_id": wid,
                        "payment_required": pr_b64,
                        "ap2_mandate": sd_jwt,
                        "request_id": "x-ok-1",
                    },
                )
                assert res_sign["ok"] is True
                assert res_sign["receipt"]["remaining"] == "300"
                assert res_sign["ap2_mandate_id"] == "mnd-wire-1"
                ps_hdr = res_sign["x402"]["payment_signature_header"]
                w_hdr = res_sign["x402"]["warranty_header"]
                st_200, hdrs_200, body_200 = _http_req(
                    "127.0.0.1",
                    int(base_url.rsplit(":", 1)[1]),
                    "POST",
                    "/v1/data",
                    body=b"",
                    headers={"PAYMENT-SIGNATURE": ps_hdr, "X-Valun-Warranty": w_hdr},
                )
                assert st_200 == 200 and body_200 == {"ok": True} and "payment-response" in hdrs_200

                # Live auto-negotiation via valun_pay (200 <= 300 remaining)
                res_live = xrt.call_tool(
                    "valun_pay",
                    {
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": "200",
                        "url": f"{base_url}/v1/data",
                        "warrant_id": wid,
                        "request_id": "x-live-2",
                    },
                )
                assert res_live["ok"] is True and res_live["x402"]["status"] == 200
                assert res_live["receipt"]["remaining"] == "100"

                # Over-cap attempt (600 > 100 remaining) blocked BEFORE any HTTP 402 call
                with pytest.raises(D.DelegationBudgetError) as exc_oc:
                    xrt.call_tool(
                        "valun_pay",
                        {
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "600",
                            "url": f"{base_url}/v1/expensive",
                            "warrant_id": wid,
                            "request_id": "x-over",
                        },
                    )
                assert exc_oc.value.error_code == "E_CAP_EXCEEDED"
                assert xrt.health()["total_spent"] == 400

    # 3b. ERC-8004 wired into valun_prove_credit + `valun prove erc8004` CLI
    built = E8.build_offline_erc8004_demo_bundle(agent_id=77)
    handle = P.CreditTierHandle.from_blind_credential(
        built["credential"], built["bureau_pubkey33"], sk_rep=built["sk_rep"]
    )
    e8_pp = P.create_passport(owner_kp, root_agent_key=root_kp, credit_tier_handle=handle)
    cc = RP.CreditPresentationContext(
        cohort=built["cohort"],
        registry=built["revocation_registry"],
        y_slash_pubkey33=built["y_slash_pubkey33"],
        current_height=built["current_height"],
    )
    ec = RP.Erc8004AccountabilityContext(
        agent_registry="eip155:8453:0x8004000000000000000000000000000000008004",
        agent_id=77,
        agent_name="valun-proxy-agent",
        agent_description="Proxy-emitted ERC-8004 bundle.",
        validator_address="0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        warrant=built["warrant"],
        frost_quorum_pubkey33=built["frost_quorum_pubkey33"],
        bank_keypair=built["bank_keypair"],
        peer_card=built["peer_card"],
        tee_attestation=built["tee_attestation"],
        nipopow_bundle=built["nipopow_bundle"],
    )
    with P.PassportStateStore(":memory:") as est, RP.PassportRuntime(
        e8_pp, est, credit_context=cc, erc8004_context=ec
    ) as ert:
        req_h = "0x" + ("ab" * 32)
        pr_res = ert.call_tool(
            "valun_prove_credit",
            {
                "verifier_context": "erc8004-test",
                "required_max_tier": 1,
                "min_clean_cycles": 12,
                "format": "erc8004",
                "request_hash": req_h,
                "request_id": "e8-1",
            },
        )
        assert pr_res["ok"] is True
        e8_out = pr_res["erc8004"]
        assert e8_out["proof_url"].startswith("enclave/valun_proof_viewer.html#proof=v1z.")
        verified = E8.verify_erc8004_accountability_bundle(
            e8_out["proof_url"],
            policy=built["policy"],
            registration_json=e8_out["registration"],
            validation_response=e8_out["validation_response"],
        )
        assert verified["ok"] is True and verified["validation_score"] == 100

    cli_proc = subprocess.run(
        [sys.executable, "-m", "valun_core.valun_cli", "prove", "erc8004", "--agent-id", "99", "--json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    cli_j = json.loads(cli_proc.stdout)
    assert cli_j["ok"] is True and cli_j["verified_offline"] is True
    assert cli_j["agent_id"] == 99
    assert cli_j["proof_url"].startswith("enclave/valun_proof_viewer.html#proof=v1z.")
    assert cli_j["registration"]["type"] == E8.ERC8004_REGISTRATION_TYPE

    # 3c. AgentKit WorkNoteActionProvider proxy / cap-enforcement hook (zero bypass around $0 cap)
    wn_ledger = WN.WorkNoteLedger(network="regtest")
    wn_ledger.register_agent("Coder", seed=b"ak-coder")
    wn_ledger.register_agent("Auditor", seed=b"ak-auditor")
    with pytest.raises(AK.ActionValidationError):
        AK.WorkNoteActionProvider(wn_ledger, proxy="http://evil.example:8080")

    z_pp2 = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", allowed_domains=["worknotes.local"])
    with P.PassportStateStore(":memory:") as zst2, RP.PassportRuntime(z_pp2, zst2) as zrt2:
        prov_z = AK.WorkNoteActionProvider(wn_ledger, proxy=zrt2, proxy_domain="worknotes.local")
        art_hash = hashlib.sha256(b"hello").hexdigest()
        sch_hash = hashlib.sha256(b"v1").hexdigest()
        denied_z = prov_z.invoke(
            "issue_work_note",
            {
                "issuer_id": "Coder",
                "payee_id": "Auditor",
                "amount_sats": 100,
                "predicate_type": WN.PREDICATE_ARTIFACT,
                "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash},
                "maturity_height": 2_000_000,
                "maturity_ts": now + 3600,
                "request_id": "ak-z-1",
            },
        )
        assert denied_z["ok"] is False and denied_z["error_code"] == "E_ZERO_CAP"
        assert RP.verify_denial_receipt(denied_z["denial_receipt"], root_kp.pubkey.hex())
        assert len(wn_ledger._notes) == 0

    # Funded passport over live loopback HTTP ValunProxyHttpServer with sub-warrant
    f_pp2 = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=10_000, allowed_domains=["worknotes.local"])
    with P.PassportStateStore(tmp_path / "ak_http.db") as fst, RP.PassportRuntime(f_pp2, fst) as frt:
        dm_c = frt.call_tool(
            "valun_delegate_budget",
            {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "domains": ["worknotes.local"], "request_id": "m-c"},
        )
        wid_c = dm_c["warrant"]["warrant_id"]
        psrv = RP.ValunProxyHttpServer(frt, host="127.0.0.1", port=0)
        psrv.start_background()
        try:
            prov_http = AK.WorkNoteActionProvider(
                wn_ledger,
                proxy=psrv.url,
                proxy_domain="worknotes.local",
                proxy_warrants={"Coder": wid_c},
            )
            ok_n = prov_http.invoke(
                "issue_work_note",
                {
                    "issuer_id": "Coder",
                    "payee_id": "Auditor",
                    "amount_sats": 300,
                    "predicate_type": WN.PREDICATE_ARTIFACT,
                    "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash},
                    "maturity_height": 2_000_000,
                    "maturity_ts": now + 3600,
                    "request_id": "ak-ok-1",
                },
            )
            assert ok_n["ok"] is True and len(wn_ledger._notes) == 1
            bad_n = prov_http.invoke(
                "issue_work_note",
                {
                    "issuer_id": "Coder",
                    "payee_id": "Auditor",
                    "amount_sats": 201,
                    "predicate_type": WN.PREDICATE_ARTIFACT,
                    "predicate_terms": {"expected_artifact_sha256": art_hash, "expected_schema_hash": sch_hash},
                    "maturity_height": 2_000_000,
                    "maturity_ts": now + 3600,
                    "request_id": "ak-over-1",
                },
            )
            assert bad_n["ok"] is False and bad_n["error_code"] == "E_CAP_EXCEEDED"
            assert RP.verify_denial_receipt(bad_n["denial_receipt"], root_kp.pubkey.hex())
            assert len(wn_ledger._notes) == 1
            assert frt.health()["total_spent"] == 300
        finally:
            psrv.stop()


def test_v120_01_and_v120_03_proxy_tool_pay_hardening(tmp_path: Path) -> None:
    owner_kp = KeyPair.from_seed(b"seal-pay-owner")
    root_kp = KeyPair.from_seed(b"seal-pay-root")
    other_kp = KeyPair.from_seed(b"seal-pay-other")
    root_sk = int.from_bytes(root_kp.secret_bytes, "big")
    _, merch_pk = S.keypair_from_seed(b"seal-pay-merch")
    vault_nft = bytes.fromhex("f2" * 32)
    issuer_uri = "https://wallet.valun.local"
    issuer_sk = _p256_sk(b"seal-pay-issuer")
    clock = [1_790_000_000]

    with S.FrostQuorum.run_dkg(b"seal-pay-quorum", vault_nft) as quorum:
        sd_jwt, issuer_pub = AP2.issue_ap2_sd_jwt(
            issuer_sk,
            issuer=issuer_uri,
            mandate_id="mnd-proxy-1",
            max_amount=300,
            per_tx_max_amount=200,
            currency="BTC-SAT",
            merchant_allowlist=["merchant:good"],
            agent_pk=root_kp.pubkey,
            not_before=clock[0] + 10,
            expires_at=clock[0] + 600,
            issued_at=clock[0],
        )
        bridged = AP2.bridge_ap2_to_warrant(
            sd_jwt,
            issuer_pub,
            vault_nft_id=vault_nft,
            claimant_pk=merch_pk,
            payout_cap=10_000_000,
            expiry_height=1_942_720,
            quorum=quorum,
            lattice_scale=1,
            now=clock[0] + 10,
        )
        xclient = X402.X402NettedClient(
            agent_sk=root_sk,
            agent_pk=root_kp.pubkey,
            default_warrant=bridged.warrant,
            default_mandate_id16=bridged.mandate_id16,
            expected_lattice_scale=1,
            expected_asset="BTC-SAT",
            clock_fn=lambda: clock[0],
        )
        pp = P.create_passport(
            owner_kp,
            root_agent_key=root_kp,
            unit="SATS",
            root_cap=5_000,
            allowed_domains=["api.local"],
            allowed_schemes=["https", "valun-netted"],
            now=clock[0],
        )
        srv = X402.X402NettedServer(
            pay_to="merchant:good",
            vault_id=vault_nft,
            quorum_pk=quorum.group_pk,
            claimant_pk=merch_pk,
            asset="BTC-SAT",
            lattice_scale=1,
            clock_fn=lambda: clock[0],
        )
        pr_good, _ = srv.build_payment_required("https://api.local/v1/work", method="POST", price=150)

        with P.PassportStateStore(tmp_path / "seal_pay.db") as store, RP.PassportRuntime(
            pp,
            store,
            x402_client=xclient,
            ap2_issuer_keys={issuer_uri: issuer_pub},
            clock=lambda: clock[0],
        ) as rt:
            # V120-01: Inflated extra.latticeScale rejected.
            pr_inflated = json.loads(json.dumps(pr_good))
            pr_inflated["accepts"][0]["extra"]["latticeScale"] = 999_999
            with pytest.raises(P.PassportValidationError) as exc_sc:
                rt.call_tool(
                    "valun_pay",
                    {"domain": "api.local", "scheme": "valun-netted", "url": "https://api.local/v1/work", "amount": "150", "payment_required": pr_inflated, "request_id": "v01-scale"},
                )
            assert exc_sc.value.error_code == "E_X402_ERROR"

            # V120-01: Mismatched asset vs passport unit rejected.
            pr_usd = json.loads(json.dumps(pr_good))
            pr_usd["accepts"][0]["asset"] = "USD"
            with pytest.raises(P.PassportValidationError) as exc_as:
                rt.call_tool(
                    "valun_pay",
                    {"domain": "api.local", "scheme": "valun-netted", "url": "https://api.local/v1/work", "amount": "150", "payment_required": pr_usd, "request_id": "v01-asset"},
                )
            assert exc_as.value.error_code == "E_UNIT_MISMATCH"

            # V120-03: nbf enforced (clock < nbf -> rejected).
            with pytest.raises(P.PassportAuthError) as exc_nbf:
                rt.call_tool(
                    "valun_pay",
                    {"domain": "api.local", "scheme": "valun-netted", "url": "https://api.local/v1/work", "amount": "150", "payment_required": pr_good, "ap2_mandate": sd_jwt, "request_id": "v03-nbf"},
                )
            assert exc_nbf.value.error_code == "E_AP2_ERROR"

            clock[0] += 15  # now active

            # V120-03: per_tx_max_amount enforced (250 > 200).
            pr_250, _ = srv.build_payment_required("https://api.local/v1/work", method="POST", price=250)
            with pytest.raises(D.DelegationError) as exc_ptx:
                rt.call_tool(
                    "valun_pay",
                    {"domain": "api.local", "scheme": "valun-netted", "url": "https://api.local/v1/work", "amount": "250", "payment_required": pr_250, "ap2_mandate": sd_jwt, "request_id": "v03-ptx"},
                )
            assert exc_ptx.value.error_code == "E_PER_TX_CAP"

            # V120-03: merchant_allowlist enforced.
            pr_evil_m = json.loads(json.dumps(pr_good))
            pr_evil_m["accepts"][0]["payTo"] = "merchant:evil"
            with pytest.raises(D.DelegationError) as exc_m:
                rt.call_tool(
                    "valun_pay",
                    {"domain": "api.local", "scheme": "valun-netted", "url": "https://api.local/v1/work", "amount": "150", "payment_required": pr_evil_m, "ap2_mandate": sd_jwt, "request_id": "v03-merch"},
                )
            assert exc_m.value.error_code == "E_AP2_ERROR"

            # V120-03: currency mismatch enforced.
            bad_cur_jwt, _ = AP2.issue_ap2_sd_jwt(
                issuer_sk, issuer=issuer_uri, mandate_id="mnd-cur", max_amount=500, currency="USD",
                merchant_allowlist=["merchant:good"], agent_pk=root_kp.pubkey, expires_at=clock[0] + 600, issued_at=clock[0],
            )
            with pytest.raises(P.PassportValidationError) as exc_cur:
                rt.call_tool(
                    "valun_pay",
                    {"domain": "api.local", "scheme": "https", "pay_to": "merchant:good", "amount": "10", "ap2_mandate": bad_cur_jwt, "request_id": "v03-cur"},
                )
            assert exc_cur.value.error_code == "E_UNIT_MISMATCH"

            # V120-03: agent_pk mismatch enforced.
            wrong_pk_jwt, _ = AP2.issue_ap2_sd_jwt(
                issuer_sk, issuer=issuer_uri, mandate_id="mnd-pk", max_amount=500, currency="BTC-SAT",
                merchant_allowlist=["merchant:good"], agent_pk=other_kp.pubkey, expires_at=clock[0] + 600, issued_at=clock[0],
            )
            with pytest.raises(P.PassportAuthError) as exc_pk:
                rt.call_tool(
                    "valun_pay",
                    {"domain": "api.local", "scheme": "https", "pay_to": "merchant:good", "amount": "10", "ap2_mandate": wrong_pk_jwt, "request_id": "v03-pk"},
                )
            assert exc_pk.value.error_code == "E_AP2_ERROR"

            # V120-03: Cumulative cap enforced across multiple valun_pay calls (150 + 150 = 300 ok, +1 fails).
            assert rt.call_tool(
                "valun_pay",
                {"domain": "api.local", "scheme": "https", "pay_to": "merchant:good", "amount": "150", "ap2_mandate": sd_jwt, "request_id": "v03-c1"},
            )["ok"] is True
            assert rt.call_tool(
                "valun_pay",
                {"domain": "api.local", "scheme": "https", "pay_to": "merchant:good", "amount": "150", "ap2_mandate": sd_jwt, "request_id": "v03-c2"},
            )["ok"] is True
            with pytest.raises(D.DelegationError) as exc_cum:
                rt.call_tool(
                    "valun_pay",
                    {"domain": "api.local", "scheme": "https", "pay_to": "merchant:good", "amount": "1", "ap2_mandate": sd_jwt, "request_id": "v03-c3"},
                )
            assert exc_cum.value.error_code == "E_CAP_EXCEEDED"
            assert rt.health()["total_spent"] == 300


def test_v120_07_http11_duplicate_headers_and_missing_host(tmp_path: Path) -> None:
    import socket

    owner_kp = KeyPair.from_seed(b"v07-owner")
    root_kp = KeyPair.from_seed(b"v07-root")
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, root_cap=1_000, allowed_domains=["api.local"])

    def _raw_send(port: int, payload: bytes) -> tuple[int, dict[str, Any]]:
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            sock.sendall(payload)
            buf = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
        head, _, body = buf.partition(b"\r\n\r\n")
        status = int(head.splitlines()[0].split()[1])
        return status, json.loads(body.decode("utf-8"))

    with P.PassportStateStore(tmp_path / "v07.db") as store, RP.PassportRuntime(pp, store) as rt:
        srv = RP.ValunProxyHttpServer(rt, host="127.0.0.1", port=0, admin_token="secret-admin-token-12345678")
        srv.start_background()
        try:
            p = srv.port
            body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
            cases = [
                f"GET /health HTTP/1.1\r\nConnection: close\r\n\r\n".encode(),  # missing Host
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nHost: 127.0.0.1:{p}\r\nConnection: close\r\n\r\n".encode(),
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: http://127.0.0.1:1\r\nOrigin: http://127.0.0.1:2\r\nConnection: close\r\n\r\n".encode(),
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: {len(body)}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body,
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: {len(body)}\r\nMcp-Method: ping\r\nMcp-Method: tools/call\r\n\r\n".encode() + body,
                f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: {len(body)}\r\nMcp-Name: a\r\nMcp-Name: b\r\n\r\n".encode() + body,
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Valun-Admin-Token: a\r\nX-Valun-Admin-Token: b\r\n\r\n".encode(),
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nX-Valun-Owner-Signature: a\r\nX-Valun-Owner-Signature: b\r\n\r\n".encode(),
                f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n".encode(),
            ]
            for raw in cases:
                st, resp = _raw_send(p, raw)
                assert st == 400, (raw, st, resp)
                assert resp.get("ok") is False
                assert RP.verify_denial_receipt(resp["denial_receipt"], root_kp.pubkey.hex())
        finally:
            srv.stop()


def test_v120_08_default_heartbeat_lease_and_mcp_ops(tmp_path: Path) -> None:
    owner_kp = KeyPair.from_seed(b"v08-owner")
    root_kp = KeyPair.from_seed(b"v08-root")
    sub_kp = KeyPair.from_seed(b"v08-sub")
    grand_kp = KeyPair.from_seed(b"v08-grand")
    clock = [1_795_000_000]
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, root_cap=2_000, allowed_domains=["api.local"], now=clock[0])

    with P.PassportStateStore(tmp_path / "v08.db") as store, RP.PassportRuntime(pp, store, clock=lambda: clock[0]) as rt:
        # Mint without heartbeat_lease_sec defaults to WORKER_HEARTBEAT_LEASE_SEC (30s).
        m1 = rt.call_tool(
            "valun_delegate_budget",
            {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "ttl_sec": 300, "domains": ["api.local"], "request_id": "m1"},
        )
        assert m1["heartbeat_lease_sec"] == D.WORKER_HEARTBEAT_LEASE_SEC == 30
        w1_id = m1["warrant"]["warrant_id"]
        w1 = D.SubWarrant.from_dict(m1["warrant"], verify=True)

        # Signed warrant registration also defaults to 30s (or min(30, ttl)).
        w2 = D.mint_subwarrant(
            issuer_signer=sub_kp, policy=pp.policy, delegate_pubkey=grand_kp.pubkey.hex(),
            cap=200, ttl_sec=20, domains=["api.local"], parent=w1, now=clock[0],
        )
        m2 = rt.call_tool("valun_delegate_budget", {"op": "mint", "signed_warrant": w2.to_dict(), "request_id": "m2"})
        assert m2["heartbeat_lease_sec"] == 20

        # Refresh w1 via MCP op="heartbeat" at t+20, so w1 stays alive at t+40 while w2 expires at t+21.
        clock[0] += 20
        hb = rt.call_tool("valun_delegate_budget", {"op": "heartbeat", "warrant_id": w1_id, "request_id": "hb1"})
        assert hb["ok"] is True and hb["op"] == "heartbeat"
        assert hb["lease_expires_at"] == clock[0] + 30

        clock[0] += 20  # t+40: w1 last heartbeat was at t+20 (age 20 <= 30) -> active!
        assert rt.get_warrant_summary(w1_id)["status"] == "ACTIVE"

        # Silent past 30s (t+51) -> reclaimed via MCP op="reclaim_stale".
        clock[0] += 11
        rs = rt.call_tool("valun_delegate_budget", {"op": "reclaim_stale", "request_id": "rs1"})
        assert rs["ok"] is True and rs["reclaimed"] == "500"
        assert rt.health()["reserved"] == 0
