"""Adversarial & Live End-to-End Tests for x402 V2 `valun-netted` & Google AP2 SD-JWT Bridge.

Covers:
  1. Live local `http.server` 3-agent circular HTTP 402 loop (A -> B -> C -> A) with
     `PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `X-Valun-Warranty` / `PAYMENT-RESPONSE`,
     verifying `0` L1 TXs on happy path and `>= 80%` multilateral netting compression.
  2. Spec edge cases ensuring `PAYMENT-RESPONSE` is ALWAYS emitted with `success: false`
     and structured `errorReason` on expired quote, wrong URL replay, wrong method,
     bad amount, invalid AP2 SD-JWT disclosure hash, bad ES256 signature, merchant not
     allowed, expired AP2 mandate, missing/mismatched warranty, malformed headers,
     duplicate JSON keys, exact nonce replay, and invalid/low-tier 149 B Slot 4 proof.
  3. Real ES256 P-256 AP2 -> secp256k1 FaFROST -> unmodified `ergo-6.0.8.jar` Slashing
     for BOTH `mandate.payment.1` spend-cap breach (`cap_breach`) AND duplicate-nonce
     equivocation (`equivocation`), plus honest-control negative rejection (`False`).
  4. `mandate.payment.open.1` standing mandates, `blind_warrant.py` 2-of-3 blind threshold
     warrants, Slot 4 149 B blind credit proofs, `/verify` & `/settle`, WSGI middleware,
     hedged nonces under frozen RNG, fail-closed `MainnetActivationBlockedError`, and
     AST zero-third-party-import verification.
"""

from __future__ import annotations

import ast
import base64
from contextlib import ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import sys
import urllib.error
import urllib.request

import pytest

from valun_core import ap2_bridge as ap2
from valun_core import blind_warrant as bw
from valun_core import surety_kernel as sk
from valun_core import v20_microkernel as v20
from valun_core import x402_netted as x402
from valun_core import zk_credit_bureau as zkc
from valun_core.taproot_adaptor import MainnetActivationBlockedError, ReadinessAttestation
from valun_core.three_vendor_dkg import P256, ECPrivateKey, b64url_encode

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS_DIR = ROOT / "contracts"
SCALA_DRIVER = CONTRACTS_DIR / "WarrantySigned.scala"
E = 10**9
BASE_HEIGHT = 1_942_000
MATURITY = 1_944_000
BASE_TS = 1_797_500_000


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _p256_sk(seed: bytes) -> ECPrivateKey:
    d = (int.from_bytes(hashlib.sha256(seed).digest(), "big") % (P256.n - 1)) + 1
    return ECPrivateKey.from_scalar(P256, d)


def _raw_http(
    url: str,
    *,
    method: str = "POST",
    body: bytes = b"{}",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers is not None else {}
        return int(exc.code), hdrs, exc.read()


class _FakeClock:
    def __init__(self, start: int = BASE_TS) -> None:
        self.now = start

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += seconds


# ---------------------------------------------------------------------------
# 1. Zero Third-Party Imports & Mainnet Fail-Closed Gate
# ---------------------------------------------------------------------------


def test_zero_third_party_imports_and_no_tmp_literals() -> None:
    stdlib = set(sys.stdlib_module_names)
    local = {p.stem for p in (ROOT / "valun_core").glob("*.py")} | {"valun_core", "enclave"}
    for mod_name in ("ap2_bridge.py", "x402_netted.py"):
        src = (ROOT / "valun_core" / mod_name).read_text(encoding="utf-8")
        assert "C:\\tmp" not in src, f"hardcoded temp path in {mod_name}"
        tree = ast.parse(src, filename=mod_name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib or top in local, (mod_name, alias.name)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                assert top in stdlib or top in local, (mod_name, node.module)


@pytest.mark.parametrize("bad_btc_net", ["mainnet", "MAINNET", "bitcoin", "testnet", "", None, 1])
def test_mainnet_activation_blocked_fail_closed(bad_btc_net) -> None:
    vault_nft = b"\x21" * 32
    _, agent_pk = sk.keypair_from_seed(b"gate-agent")
    agent_sk, _ = sk.keypair_from_seed(b"gate-agent")
    _, merch_pk = sk.keypair_from_seed(b"gate-merch")
    with sk.FrostQuorum.run_dkg(b"gate-quorum", vault_nft) as quorum:
        issuer_sk = _p256_sk(b"gate-issuer")
        sd_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
            issuer_sk,
            mandate_id="mnd-gate",
            max_amount=1_000_000,
            currency="BTC-SAT",
            expires_at=BASE_TS + 3600,
            merchant_allowlist=["merch-1"],
            agent_pk=agent_pk,
            issued_at=BASE_TS,
        )
        with pytest.raises(MainnetActivationBlockedError):
            ap2.bridge_ap2_to_warrant(
                sd_jwt,
                issuer_pub,
                vault_nft_id=vault_nft,
                claimant_pk=merch_pk,
                payout_cap=1_000_000,
                expiry_height=BASE_HEIGHT + 500,
                quorum=quorum,
                now=BASE_TS,
                btc_network=bad_btc_net,
            )
        with pytest.raises(MainnetActivationBlockedError):
            x402.X402NettedServer(
                pay_to="merch-1",
                vault_id=vault_nft,
                quorum_pk=quorum.group_pk,
                btc_network=bad_btc_net,
            )
        with pytest.raises(MainnetActivationBlockedError):
            x402.X402NettedClient(agent_sk=agent_sk, btc_network=bad_btc_net)

    for bad_x402_net in (
        "valun:btc-spv-ergo-v20-mainnet",
        "valun:mainnet",
        "bip122:000000000019d6689c085ae165831e93",
        "eip155:1",
    ):
        with pytest.raises(MainnetActivationBlockedError):
            x402.assert_x402_network_allowed(bad_x402_net, btc_network="offline")

    fake_att = ReadinessAttestation(True, True, True, True, True, True, b"\x55" * 32, b"\x11" * 64)
    with pytest.raises(MainnetActivationBlockedError):
        x402.assert_x402_network_allowed(x402.X402_NETWORK, btc_network="mainnet", readiness_attestation=fake_att)


# ---------------------------------------------------------------------------
# 2. Live Local HTTP 402 Loop (3 Agents: A -> B -> C -> A, >= 80% Compression)
# ---------------------------------------------------------------------------


def test_live_http_402_three_agent_circular_netting() -> None:
    clock = _FakeClock(BASE_TS)
    vault_nft = b"\x31" * 32
    issuer_sk = _p256_sk(b"cycle-issuer-p256")
    issuer_pub = issuer_sk.public_key()
    issuer_uri = "https://wallet.valun.local/cycle"

    book = x402.MultilateralNettingBook(asset="BTC-SAT")
    names = ("agent-a", "agent-b", "agent-c")
    keys = {name: sk.keypair_from_seed(f"cycle-{name}".encode()) for name in names}
    for name, (_, pk) in keys.items():
        book.register_party(name, pk.hex())

    # Asymmetric cycle: A->B 1,000,000 | B->C 1,000,000 | C->A 900,000
    # Gross = 2,900,000; cancelled = 3 * 900,000 = 2,700,000; residual = 200,000 (93.10% >= 80%).
    prices = {"agent-b": 1_000_000, "agent-c": 1_000_000, "agent-a": 900_000}

    with sk.FrostQuorum.run_dkg(b"cycle-quorum", vault_nft) as quorum:
        servers: dict[str, x402.X402NettedServer] = {}
        clients: dict[str, x402.X402NettedClient] = {}
        for name in names:
            a_sk, a_pk = keys[name]
            srv = x402.X402NettedServer(
                pay_to=name,
                vault_id=vault_nft,
                quorum_pk=quorum.group_pk,
                claimant_pk=a_pk,
                clearing_book=book,
                ap2_issuer_keys={issuer_uri: issuer_pub},
                clock_fn=clock,
                current_height=BASE_HEIGHT,
                vault_maturity=MATURITY,
            )

            def _make_handler(agent_name: str):
                def _handler(method: str, url: str, headers, body: bytes):
                    return 200, {"Content-Type": "application/json"}, json.dumps({"servedBy": agent_name, "ok": True}).encode()

                return _handler

            srv.add_route(
                "/v1/task",
                _make_handler(name),
                price=prices[name],
                asset="BTC-SAT",
                description=f"{name} paid task",
            )
            servers[name] = srv
            clients[name] = x402.X402NettedClient(agent_sk=a_sk, agent_pk=a_pk, clock_fn=clock)

        # Bridge an AP2 closed mandate for each directed hop: A->B, B->C, C->A.
        hops = (("agent-a", "agent-b"), ("agent-b", "agent-c"), ("agent-c", "agent-a"))
        for payer_name, payee_name in hops:
            _, payer_pk = keys[payer_name]
            _, payee_pk = keys[payee_name]
            sd_jwt, _ = ap2.issue_ap2_sd_jwt(
                issuer_sk,
                vct=ap2.AP2_VCT_CLOSED,
                issuer=issuer_uri,
                mandate_id=f"mnd-{payer_name}-to-{payee_name}",
                max_amount=5_000_000,
                currency="BTC-SAT",
                expires_at=BASE_TS + 3600,
                merchant_allowlist=[payee_name],
                agent_pk=payer_pk,
                issued_at=BASE_TS,
            )
            bridged = ap2.bridge_ap2_to_warrant(
                sd_jwt,
                issuer_pub,
                vault_nft_id=vault_nft,
                claimant_pk=payee_pk,
                payout_cap=5_000_000,
                expiry_height=BASE_HEIGHT + 500,
                quorum=quorum,
                now=BASE_TS,
                expected_merchant=payee_name,
            )
            clients[payer_name].set_warrant(
                payee_name,
                bridged.warrant,
                mandate_id16=bridged.mandate_id16,
                ap2_mandate=sd_jwt,
            )

        with ExitStack() as stack:
            urls = {name: stack.enter_context(servers[name].serve_http())[1] for name in names}
            for payer_name, payee_name in hops:
                resp = clients[payer_name].request(f"{urls[payee_name]}/v1/task", method="POST", body=b'{"job":1}')
                assert resp.status == 200
                assert resp.json() == {"servedBy": payee_name, "ok": True}
                # Check exact x402 V2 PAYMENT-REQUIRED schema.
                assert resp.payment_required is not None
                assert resp.payment_required["x402Version"] == 2
                assert resp.payment_required["resource"]["url"] == f"{urls[payee_name]}/v1/task"
                assert resp.payment_required["resource"]["mimeType"] == "application/json"
                acc = resp.payment_required["accepts"][0]
                assert acc["scheme"] == "valun-netted"
                assert acc["network"] == "valun:btc-spv-ergo-v20"
                assert acc["asset"] == "BTC-SAT"
                assert acc["amount"] == str(prices[payee_name])
                assert acc["payTo"] == payee_name
                assert acc["extra"]["vaultId"] == vault_nft.hex()
                assert acc["extra"]["slot3PredicateHash"] == ap2.default_mandate_predicate_hash().hex()
                assert acc["extra"]["creditTierRequired"] == 0
                assert acc["extra"]["warrantyRequired"] is True
                # Check exact x402 V2 PAYMENT-RESPONSE schema.
                assert resp.payment_response is not None
                assert resp.payment_response["success"] is True
                assert resp.payment_response["network"] == "valun:btc-spv-ergo-v20"
                assert resp.payment_response["payer"] == keys[payer_name][1].hex()
                assert len(resp.payment_response["transaction"]) == 64
                assert resp.payment_response["nettingBatchId"]
                assert len(resp.payment_response["warrantyId"]) == 64
                assert resp.payment_response["l1Transactions"] == 0

            # Verify 0 L1 TXs on happy path across all 3 servers.
            assert sum(s.l1_tx_count for s in servers.values()) == 0
            assert book.l1_tx_count == 0
            assert sum(s.settled_count for s in servers.values()) == 3

            batch = book.clear_batch()
            assert batch.obligation_count == 3
            assert batch.gross_amount == 2_900_000
            assert batch.cycle_cancelled_amount == 2_700_000
            assert batch.residual_amount == 200_000
            assert batch.compression_pct >= 80.0
            assert batch.compression_bps_exact == (2_700_000, 2_900_000)
            assert batch.l1_txs_for_cycle_cancellation == 0
            assert batch.net_positions == {"agent-a": 100_000, "agent-c": -100_000}
            print(
                f"\n[NETTING_ASYM] gross={batch.gross_amount} cancelled={batch.cycle_cancelled_amount} "
                f"residual={batch.residual_amount} compression={batch.compression_pct:.2f}% l1_txs=0"
            )

            # Second round: exact balanced cycle (1M each) -> 100.0% compression, 0 residual!
            for payer_name, payee_name in (("agent-a", "agent-b"), ("agent-b", "agent-c")):
                r = clients[payer_name].request(f"{urls[payee_name]}/v1/task", method="POST", body=b'{"job":2}')
                assert r.status == 200
            # Add C->A 1,000,000 directly via a second 1M route on A to verify 100% cancel.
            servers["agent-a"].add_route(
                "/v1/task1m",
                lambda m, u, h, b: (200, {}, b'{"ok":true}'),
                price=1_000_000,
                asset="BTC-SAT",
            )
            r_ca = clients["agent-c"].request(f"{urls['agent-a']}/v1/task1m", method="POST", body=b'{"job":2}')
            assert r_ca.status == 200
            batch2 = book.clear_batch()
            assert batch2.gross_amount == 3_000_000
            assert batch2.residual_amount == 0
            assert batch2.compression_pct == 100.0
            assert batch2.residuals == ()


# ---------------------------------------------------------------------------
# 3. Spec Edge Cases: `PAYMENT-RESPONSE` ALWAYS Emitted on Error
# ---------------------------------------------------------------------------


def test_spec_edge_cases_payment_response_always_emitted() -> None:
    clock = _FakeClock(BASE_TS)
    vault_nft = b"\x41" * 32
    issuer_sk = _p256_sk(b"edge-issuer")
    issuer_pub = issuer_sk.public_key()
    issuer_uri = "https://wallet.valun.local/edge"
    agent_sk, agent_pk = sk.keypair_from_seed(b"edge-agent")
    _, merch_pk = sk.keypair_from_seed(b"edge-merch")

    # Setup Slot 4 149 B blind credit bureau (tier 1 Prime + tier 2 Standard).
    bureau = zkc.FrostCreditBureau.setup_2of3(b"edge-credit-bureau")
    firm_sk = zkc.hedged_nonce_scalar(b"edge-firm", b"1", aux_rand=b"\x77" * 32)
    req_t1 = bureau.create_blind_request(
        firm_sk, tier_bucket=1, clean_settlement_count=20, default_epoch_bitmap=0, expiry_height=BASE_HEIGHT + 5000
    )
    creds_t1, _ = bureau.issue_blind_batch_cohort([req_t1], signer_ids=(1, 2))
    proof149_t1 = creds_t1[0].to_bytes()
    assert len(proof149_t1) == 149

    req_t2 = bureau.create_blind_request(
        firm_sk, tier_bucket=2, clean_settlement_count=20, default_epoch_bitmap=0, expiry_height=BASE_HEIGHT + 5000
    )
    creds_t2, _ = bureau.issue_blind_batch_cohort([req_t2], signer_ids=(1, 2))
    proof149_t2 = creds_t2[0].to_bytes()

    with sk.FrostQuorum.run_dkg(b"edge-quorum", vault_nft) as quorum:
        sd_jwt, _ = ap2.issue_ap2_sd_jwt(
            issuer_sk,
            issuer=issuer_uri,
            mandate_id="mnd-edge-001",
            max_amount=10_000_000,
            currency="BTC-SAT",
            expires_at=BASE_TS + 300,
            merchant_allowlist=["merch-edge"],
            agent_pk=agent_pk,
            issued_at=BASE_TS,
        )
        bridged = ap2.bridge_ap2_to_warrant(
            sd_jwt,
            issuer_pub,
            vault_nft_id=vault_nft,
            claimant_pk=merch_pk,
            payout_cap=10_000_000,
            expiry_height=BASE_HEIGHT + 500,
            quorum=quorum,
            now=BASE_TS,
        )

        srv = x402.X402NettedServer(
            pay_to="merch-edge",
            vault_id=vault_nft,
            quorum_pk=quorum.group_pk,
            claimant_pk=merch_pk,
            ap2_issuer_keys={issuer_uri: issuer_pub},
            credit_bureau_pk=bureau.group_pubkey_bytes,
            clock_fn=clock,
            current_height=BASE_HEIGHT,
            vault_maturity=MATURITY,
        )
        srv.add_route("/v1/a", lambda m, u, h, b: (200, {}, b'{"ok":"a"}'), price=500_000, max_timeout_seconds=30)
        srv.add_route("/v1/b", lambda m, u, h, b: (200, {}, b'{"ok":"b"}'), price=500_000, max_timeout_seconds=30)
        srv.add_route("/v1/prime", lambda m, u, h, b: (200, {}, b'{"ok":"prime"}'), price=500_000, credit_tier_required=1)

        client = x402.X402NettedClient(
            agent_sk=agent_sk,
            agent_pk=agent_pk,
            default_warrant=bridged.warrant,
            default_ap2_mandate=sd_jwt,
            default_mandate_id16=bridged.mandate_id16,
            clock_fn=clock,
        )

        def _get_quote(url: str, method: str = "POST") -> dict:
            st, hdrs, _ = _raw_http(url, method=method)
            assert st == 402
            assert "payment-required" in hdrs
            return x402.decode_x402_header(hdrs["payment-required"])

        def _assert_err(st: int, hdrs: dict[str, str], expected_reason: str, expected_status: int = 402) -> dict:
            assert st == expected_status, f"expected HTTP {expected_status}, got {st}"
            assert "payment-response" in hdrs, "PAYMENT-RESPONSE header MUST be present on error"
            pr = x402.decode_x402_header(hdrs["payment-response"])
            assert pr["success"] is False
            assert pr["x402Version"] == 2
            assert pr["errorReason"] == expected_reason, f"expected {expected_reason!r}, got {pr!r}"
            return pr

        with srv.serve_http() as (_, base):
            url_a = f"{base}/v1/a"
            url_b = f"{base}/v1/b"
            url_prime = f"{base}/v1/prime"

            # (a) Malformed base64 & duplicate JSON keys -> invalid_payment_signature
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": "!!!not-base64!!!"})
            _assert_err(st, hdrs, "invalid_payment_signature")

            dup_b64 = base64.b64encode(b'{"x402Version":2,"x402Version":2}').decode("ascii")
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": dup_b64})
            _assert_err(st, hdrs, "invalid_payment_signature")

            # (b) Wrong URL replay (quote from /v1/a replayed to /v1/b) -> quote_url_mismatch
            q_a = _get_quote(url_a)
            _, sig_a, w_hdr, _ = client.sign_payment_for_requirement(q_a["accepts"][0], q_a["resource"], url=url_a, method="POST", seq=10)
            st, hdrs, _ = _raw_http(url_b, headers={"PAYMENT-SIGNATURE": sig_a, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_url_mismatch")

            # (c) Wrong HTTP method replay (POST quote sent via GET) -> quote_method_mismatch
            st, hdrs, _ = _raw_http(url_a, method="GET", body=None, headers={"PAYMENT-SIGNATURE": sig_a, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_method_mismatch")

            # (d) Bad amount -> quote_amount_mismatch
            q_amt = _get_quote(url_a)
            _, sig_bad_amt, w_hdr, _ = client.sign_payment_for_requirement(
                q_amt["accepts"][0], q_amt["resource"], url=url_a, method="POST", seq=11, amount_override=400_000
            )
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_bad_amt, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_amount_mismatch")

            # (e) Missing warranty & mismatched header vs payload warranty
            q_w = _get_quote(url_a)
            client_no_w = x402.X402NettedClient(agent_sk=agent_sk, default_mandate_id16=bridged.mandate_id16, clock_fn=clock)
            _, sig_no_w, _, _ = client_no_w.sign_payment_for_requirement(q_w["accepts"][0], q_w["resource"], url=url_a, method="POST", seq=12)
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_no_w})
            _assert_err(st, hdrs, "missing_warranty")

            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_a, "X-Valun-Warranty": "A" * 280})
            _assert_err(st, hdrs, "warranty_header_mismatch")

            # (f) Invalid AP2 SD-JWT disclosure hash -> invalid_ap2_disclosure_hash
            q_sd = _get_quote(url_a)
            segs = sd_jwt.split("~")
            tampered_disc = b64url_encode(b'["salt","max_amount",999999999]').decode("ascii")
            tampered_sd_jwt = "~".join([segs[0], tampered_disc, *segs[2:]])
            _, sig_bad_sd, w_hdr, _ = client.sign_payment_for_requirement(
                q_sd["accepts"][0], q_sd["resource"], url=url_a, method="POST", seq=13, ap2_mandate=tampered_sd_jwt
            )
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_bad_sd, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "invalid_ap2_disclosure_hash")

            # (g) Invalid AP2 ES256 signature -> invalid_ap2_mandate
            wrong_issuer_sk = _p256_sk(b"attacker-p256")
            forged_jwt, _ = ap2.issue_ap2_sd_jwt(
                wrong_issuer_sk,
                issuer=issuer_uri,
                mandate_id="mnd-edge-001",
                max_amount=10_000_000,
                currency="BTC-SAT",
                expires_at=BASE_TS + 300,
                merchant_allowlist=["merch-edge"],
                agent_pk=agent_pk,
                issued_at=BASE_TS,
            )
            _, sig_forged_jwt, w_hdr, _ = client.sign_payment_for_requirement(
                q_sd["accepts"][0], q_sd["resource"], url=url_a, method="POST", seq=14, ap2_mandate=forged_jwt
            )
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_forged_jwt, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "invalid_ap2_mandate")

            # (h) AP2 merchant not allowed -> ap2_merchant_not_allowed
            other_jwt, _ = ap2.issue_ap2_sd_jwt(
                issuer_sk,
                issuer=issuer_uri,
                mandate_id="mnd-other-merch",
                max_amount=10_000_000,
                currency="BTC-SAT",
                expires_at=BASE_TS + 300,
                merchant_allowlist=["some-other-merchant"],
                agent_pk=agent_pk,
                issued_at=BASE_TS,
            )
            _, sig_other_m, w_hdr, _ = client.sign_payment_for_requirement(
                q_sd["accepts"][0], q_sd["resource"], url=url_a, method="POST", seq=15, ap2_mandate=other_jwt
            )
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_other_m, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "ap2_merchant_not_allowed")

            # (i) Slot 4 149 B credit proof checks (missing, low tier, valid tier 1)
            q_p = _get_quote(url_prime)
            _, sig_no_cp, w_hdr, _ = client.sign_payment_for_requirement(q_p["accepts"][0], q_p["resource"], url=url_prime, method="POST", seq=16)
            st, hdrs, _ = _raw_http(url_prime, headers={"PAYMENT-SIGNATURE": sig_no_cp, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "invalid_credit_proof")

            _, sig_t2, w_hdr, _ = client.sign_payment_for_requirement(
                q_p["accepts"][0], q_p["resource"], url=url_prime, method="POST", seq=17, credit_proof149=proof149_t2
            )
            st, hdrs, _ = _raw_http(url_prime, headers={"PAYMENT-SIGNATURE": sig_t2, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "insufficient_credit_tier")

            _, sig_t1, w_hdr, _ = client.sign_payment_for_requirement(
                q_p["accepts"][0], q_p["resource"], url=url_prime, method="POST", seq=18, credit_proof149=proof149_t1
            )
            st, hdrs, _ = _raw_http(url_prime, headers={"PAYMENT-SIGNATURE": sig_t1, "X-Valun-Warranty": w_hdr})
            assert st == 200
            assert x402.decode_x402_header(hdrs["payment-response"])["success"] is True

            # (j) Exact replay of used quote -> quote_already_used; exact replay of seq on fresh quote -> nonce_replay
            st, hdrs, _ = _raw_http(url_prime, headers={"PAYMENT-SIGNATURE": sig_t1, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_already_used")

            q_rep = _get_quote(url_a)
            _, sig_rep_seq, w_hdr, _ = client.sign_payment_for_requirement(
                q_rep["accepts"][0], q_rep["resource"], url=url_a, method="POST", seq=18
            )
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_rep_seq, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "nonce_replay")

            # (k) Expired quote -> quote_expired
            q_exp = _get_quote(url_a)
            _, sig_exp, w_hdr, _ = client.sign_payment_for_requirement(q_exp["accepts"][0], q_exp["resource"], url=url_a, method="POST", seq=19)
            clock.advance(31)
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_exp, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_expired")

            # (l) Expired AP2 mandate -> ap2_mandate_expired
            clock.advance(400)
            q_mexp = _get_quote(url_a)
            _, sig_mexp, w_hdr, _ = client.sign_payment_for_requirement(q_mexp["accepts"][0], q_mexp["resource"], url=url_a, method="POST", seq=20)
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_mexp, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "ap2_mandate_expired")


# ---------------------------------------------------------------------------
# 4. AP2 Open Mandate, Key Binding, Blind Warrant, /verify & /settle, WSGI, Hedged Nonces
# ---------------------------------------------------------------------------


def test_ap2_open_mandate_and_blind_warrant_and_kb_jwt() -> None:
    issuer_sk = _p256_sk(b"open-issuer")
    holder_sk = _p256_sk(b"open-holder")
    agent_sk, agent_pk = sk.keypair_from_seed(b"open-agent")
    _, merch_pk = sk.keypair_from_seed(b"open-merch")
    vault_nft = b"\x51" * 32

    # Closed mandate without merchant_allowlist or with wildcard '*' must fail closed.
    with pytest.raises(ap2.AP2MandateError):
        ap2.issue_ap2_sd_jwt(issuer_sk, mandate_id="bad-closed", max_amount=1_000_000, currency="BTC-SAT", expires_at=BASE_TS + 600, merchant_allowlist=[])
    with pytest.raises(ap2.AP2MandateError):
        ap2.issue_ap2_sd_jwt(issuer_sk, mandate_id="bad-wild", max_amount=1_000_000, currency="BTC-SAT", expires_at=BASE_TS + 600, merchant_allowlist=["*"])

    # Open/standing mandate with selective disclosure + withheld optional claim + KB-JWT.
    open_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        vct=ap2.AP2_VCT_OPEN,
        mandate_id="mnd-standing-42",
        max_amount=20_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 86_400,
        merchant_allowlist=[],
        agent_pk=agent_pk,
        per_tx_max_amount=2_000_000,
        issued_at=BASE_TS,
        extra_claims={"internal_cost_center": "eng-r&d"},
        selectively_disclose=("max_amount", "currency", "agent_pk", "internal_cost_center"),
        withhold_claims=("internal_cost_center",),
        cnf_p256_pub=holder_sk.public_key(),
        holder_kb_sk=holder_sk,
        kb_aud="https://merch.valun.local",
        kb_nonce="nonce-kb-123",
    )
    # Verify via JWK form of P-256 issuer key.
    jwk = ap2.p256_public_key_to_jwk(issuer_pub, kid="k1")
    verified = ap2.verify_ap2_sd_jwt(
        open_jwt,
        jwk,
        now=BASE_TS,
        expected_kb_aud="https://merch.valun.local",
        expected_kb_nonce="nonce-kb-123",
        require_key_binding=True,
    )
    assert verified.is_open is True
    assert verified.vct == "mandate.payment.open.1"
    assert verified.key_binding_verified is True
    assert "internal_cost_center" not in verified.claims
    assert verified.check_merchant_allowed("any-merchant-xyz") is True
    assert verified.per_tx_max_amount == 2_000_000

    # Bridge into 2-of-3 BLIND threshold warrant (`blind_warrant.py`).
    group, signers = bw.run_threshold_dkg(seed=b"open-blind-dkg")
    try:
        for s in signers.values():
            s.configure_quota("merch-open", "AP2", max_warrants=8, max_nanoerg=100_000_000)
        bridged = ap2.bridge_ap2_to_warrant(
            verified,
            vault_nft_id=vault_nft,
            claimant_pk=merch_pk,
            payout_cap=5_000_000,
            expiry_height=BASE_HEIGHT + 500,
            blind_signers=[signers[1], signers[3]],
            blind_merchant_id="merch-open",
            blind_rail="AP2",
            now=BASE_TS,
        )
        assert bridged.blind_result is not None
        assert len(bridged.warranty_header) == 280
        assert bridged.warrant.verify_offchain(group.pubkey_compressed33, BASE_HEIGHT, expected_subject=bridged.subject57)
    finally:
        for s in signers.values():
            s.close()


def test_facilitator_verify_settle_and_wsgi_middleware() -> None:
    clock = _FakeClock(BASE_TS)
    vault_nft = b"\x61" * 32
    issuer_sk = _p256_sk(b"wsgi-issuer")
    agent_sk, agent_pk = sk.keypair_from_seed(b"wsgi-agent")
    _, merch_pk = sk.keypair_from_seed(b"wsgi-merch")

    with sk.FrostQuorum.run_dkg(b"wsgi-quorum", vault_nft) as quorum:
        sd_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
            issuer_sk,
            mandate_id="mnd-wsgi-1",
            max_amount=5_000_000,
            currency="BTC-SAT",
            expires_at=BASE_TS + 600,
            merchant_allowlist=["merch-wsgi"],
            agent_pk=agent_pk,
            issued_at=BASE_TS,
        )
        bridged = ap2.bridge_ap2_to_warrant(
            sd_jwt, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk,
            payout_cap=5_000_000, expiry_height=BASE_HEIGHT + 500, quorum=quorum, now=BASE_TS,
        )
        srv = x402.X402NettedServer(
            pay_to="merch-wsgi",
            vault_id=vault_nft,
            quorum_pk=quorum.group_pk,
            claimant_pk=merch_pk,
            ap2_issuer_keys={"*": issuer_pub},
            clock_fn=clock,
            current_height=BASE_HEIGHT,
        )
        srv.add_route("/paid", lambda m, u, h, b: (200, {}, b'{"paid":true}'), price=500_000)

        def downstream(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"free"]

        wsgi_app = srv.wsgi_middleware(downstream)

        def call_wsgi(method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None):
            env = {
                "REQUEST_METHOD": method,
                "wsgi.url_scheme": "http",
                "HTTP_HOST": "127.0.0.1:9999",
                "PATH_INFO": path,
                "QUERY_STRING": "",
                "CONTENT_LENGTH": str(len(body)),
                "wsgi.input": io.BytesIO(body),
            }
            for k, v in (headers or {}).items():
                env["HTTP_" + k.upper().replace("-", "_")] = v
            captured: dict = {}

            def start_response(status_line, resp_hdrs):
                captured["status"] = int(status_line.split()[0])
                captured["headers"] = {k.lower(): v for k, v in resp_hdrs}

            chunks = wsgi_app(env, start_response)
            return captured["status"], captured["headers"], b"".join(chunks)

        # Unprotected route falls through to downstream app.
        assert call_wsgi("GET", "/free")[2] == b"free"

        # Protected route -> 402 -> local /verify -> local /settle.
        st, hdrs, _ = call_wsgi("POST", "/paid")
        assert st == 402
        q = x402.decode_x402_header(hdrs["payment-required"])
        client = x402.X402NettedClient(
            agent_sk=agent_sk,
            default_warrant=bridged.warrant,
            default_ap2_mandate=sd_jwt,
            default_mandate_id16=bridged.mandate_id16,
            clock_fn=clock,
        )
        _, sig_b64, w_hdr, _ = client.sign_payment_for_requirement(
            q["accepts"][0], q["resource"], url="http://127.0.0.1:9999/paid", method="POST", seq=1
        )
        ver_body = json.dumps({
            "x402Version": 2,
            "paymentHeader": sig_b64,
            "warrantyHeader": w_hdr,
            "url": "http://127.0.0.1:9999/paid",
            "method": "POST",
        }).encode()
        st_v, h_v, b_v = call_wsgi("POST", "/verify", body=ver_body)
        assert st_v == 200 and json.loads(b_v)["isValid"] is True
        assert srv.settled_count == 0  # /verify is stateless!

        st_s, h_s, b_s = call_wsgi("POST", "/settle", body=ver_body)
        assert st_s == 200 and json.loads(b_s)["success"] is True
        assert x402.decode_x402_header(h_s["payment-response"])["success"] is True
        assert srv.settled_count == 1


@pytest.mark.parametrize("fill_byte", [0x00, 0x42])
def test_hedged_nonces_under_frozen_rng(monkeypatch, fill_byte: int) -> None:
    issuer_sk = _p256_sk(b"hedge-issuer")
    agent_sk, agent_pk = sk.keypair_from_seed(b"hedge-agent")
    vault_nft = b"\x71" * 32
    mid16 = b"\x88" * 16
    merch16 = b"\x99" * 16

    monkeypatch.setattr(os, "urandom", lambda n: bytes([fill_byte]) * n)

    # Distinct AP2 SD-JWTs produce distinct ECDSA r values (zero key extraction).
    j1, _ = ap2.issue_ap2_sd_jwt(issuer_sk, mandate_id="m1", max_amount=100_000, currency="BTC-SAT", expires_at=BASE_TS + 60, merchant_allowlist=["m"], issued_at=BASE_TS, disclosure_salts={"max_amount": "s1", "currency": "s2", "merchant_allowlist": "s3"})
    j2, _ = ap2.issue_ap2_sd_jwt(issuer_sk, mandate_id="m2", max_amount=100_000, currency="BTC-SAT", expires_at=BASE_TS + 60, merchant_allowlist=["m"], issued_at=BASE_TS, disclosure_salts={"max_amount": "s1", "currency": "s2", "merchant_allowlist": "s3"})
    r1 = j1.split("~")[0].split(".")[2][:43]
    r2 = j2.split("~")[0].split(".")[2][:43]
    assert r1 != r2

    # Distinct receipts produce distinct Schnorr commitment points even with frozen RNG.
    rec1 = ap2.sign_mandate_receipt(agent_sk, agent_pk, vault_nft_id=vault_nft, mandate_id16=mid16, seq=1, amount=100_000, merchant_id16=merch16)
    rec2 = ap2.sign_mandate_receipt(agent_sk, agent_pk, vault_nft_id=vault_nft, mandate_id16=mid16, seq=2, amount=100_000, merchant_id16=merch16)
    assert rec1[32:65] != rec2[32:65]


# ---------------------------------------------------------------------------
# 5. Real ES256 P-256 AP2 -> secp256k1 FaFROST -> Unmodified `ergo-6.0.8.jar` Slashing
# ---------------------------------------------------------------------------


def test_real_ap2_es256_to_fafrost_to_ergo6_slot3_slashing() -> None:
    ergo_jar = sk.resolve_ergo_jar()
    assert ergo_jar.is_file(), f"unmodified ergo-6.0.8.jar required at {ergo_jar}"

    clock = _FakeClock(BASE_TS)
    vault_nft = bytes.fromhex("a1" * 32)
    bill_auth = bytes.fromhex("a2" * 32)
    _, cold_pk = sk.keypair_from_seed(b"v120-cold")
    _, hot_pk = sk.keypair_from_seed(b"v120-hot")
    _, treas_pk = sk.keypair_from_seed(b"v120-treas")
    merchant_sk, merchant_pk = sk.keypair_from_seed(b"v120-merchant")
    agent_sk, agent_pk = sk.keypair_from_seed(b"v120-agent")
    issuer_sk = _p256_sk(b"v120-ap2-fido2-passkey")
    issuer_pub = issuer_sk.public_key()

    api_port = _free_port()
    p2p_port = _free_port()
    while p2p_port == api_port:
        p2p_port = _free_port()

    compiled = v20.load_v20_all_covenant_metadata()
    with sk.FrostQuorum.run_dkg(b"v120-slash-quorum", vault_nft) as quorum:
        # ---- Scenario A: `mandate.payment.1` Spend-Cap Breach (6 ERG + 9 ERG = 15 ERG > 10 ERG -> slash 5 ERG) ----
        sd_jwt_cap, _ = ap2.issue_ap2_sd_jwt(
            issuer_sk,
            vct=ap2.AP2_VCT_CLOSED,
            issuer="fido2:passkey:fitz",
            mandate_id="ap2:cap-breach:2026-12-17",
            max_amount=10 * E,
            currency="BTC-SAT",
            expires_at=BASE_TS + 3600,
            merchant_allowlist=["merch-gpu"],
            agent_pk=agent_pk,
            issued_at=BASE_TS,
        )
        bridged_cap = ap2.bridge_ap2_to_warrant(
            sd_jwt_cap,
            issuer_pub,
            vault_nft_id=vault_nft,
            claimant_pk=merchant_pk,
            payout_cap=10 * E,
            expiry_height=BASE_HEIGHT + 720,
            quorum=quorum,
            now=BASE_TS,
            expected_merchant="merch-gpu",
        )

        # ---- Scenario B: `mandate.payment.1` Nonce Equivocation (seq=1 for 5 ERG vs seq=1 for 7 ERG -> slash 7 ERG) ----
        sd_jwt_eq, _ = ap2.issue_ap2_sd_jwt(
            issuer_sk,
            vct=ap2.AP2_VCT_CLOSED,
            issuer="fido2:passkey:fitz",
            mandate_id="ap2:equiv-breach:2026-12-17",
            max_amount=20 * E,
            currency="BTC-SAT",
            expires_at=BASE_TS + 3600,
            merchant_allowlist=["merch-gpu"],
            agent_pk=agent_pk,
            issued_at=BASE_TS,
        )
        bridged_eq = ap2.bridge_ap2_to_warrant(
            sd_jwt_eq,
            issuer_pub,
            vault_nft_id=vault_nft,
            claimant_pk=merchant_pk,
            payout_cap=20 * E,
            expiry_height=BASE_HEIGHT + 720,
            quorum=quorum,
            now=BASE_TS,
            expected_merchant="merch-gpu",
        )

        avl = sk.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        state: dict[str, dict] = {}
        vault_box, slot3_box = ap2.build_default_vault_and_slot3_boxes(
            vault_nft_id=vault_nft,
            bill_auth_id=bill_auth,
            cold_pk=cold_pk,
            hot_pk=hot_pk,
            treasury_pk=treas_pk,
            quorum_pk=quorum.group_pk,
            avl_digest33=avl.digest(),
            reserve_nanoerg=100 * E,
            epoch_cap_nanoerg=50 * E,
            maturity_height=MATURITY,
            creation_height=BASE_HEIGHT - 100,
            compiled_contracts=compiled,
        )
        state["vault"] = vault_box
        state["slot3"] = slot3_box
        pred_counter = {"n": 0}

        def _build_slash(warrant: sk.ValunBearerWarrant, witness: ap2.MandateBreachWitness) -> ap2.Slot3SlashingTransaction:
            pred_counter["n"] += 1
            tx = ap2.build_slot3_slashing_tx(
                warrant=warrant,
                witness=witness,
                vault_in=state["vault"],
                slot3_in=state["slot3"],
                avl_prover=avl,
                current_height=BASE_HEIGHT,
                compiled_contracts=compiled,
                pred_tx_id_hex=f"{0xC0 + pred_counter['n']:02x}" * 32,
                pred_index=2,
            )
            state["vault"] = tx.outputs[0]
            state["slot3"] = tx.outputs[1]
            return tx

        srv = x402.X402NettedServer(
            pay_to="merch-gpu",
            vault_id=vault_nft,
            quorum_pk=quorum.group_pk,
            claimant_pk=merchant_pk,
            ap2_issuer_keys={"fido2:passkey:fitz": issuer_pub},
            clock_fn=clock,
            current_height=BASE_HEIGHT,
            vault_maturity=MATURITY,
            l1_slash_builder=_build_slash,
        )
        srv.add_route("/infer/6", lambda m, u, h, b: (200, {}, b'{"ok":true}'), price=6 * E)
        srv.add_route("/infer/9", lambda m, u, h, b: (200, {}, b'{"ok":true}'), price=9 * E)
        srv.add_route("/infer/5", lambda m, u, h, b: (200, {}, b'{"ok":true}'), price=5 * E)
        srv.add_route("/infer/7", lambda m, u, h, b: (200, {}, b'{"ok":true}'), price=7 * E)

        client_cap = x402.X402NettedClient(
            agent_sk=agent_sk,
            default_warrant=bridged_cap.warrant,
            default_ap2_mandate=sd_jwt_cap,
            default_mandate_id16=bridged_cap.mandate_id16,
            clock_fn=clock,
        )
        client_eq = x402.X402NettedClient(
            agent_sk=agent_sk,
            default_warrant=bridged_eq.warrant,
            default_ap2_mandate=sd_jwt_eq,
            default_mandate_id16=bridged_eq.mandate_id16,
            clock_fn=clock,
        )

        with srv.serve_http() as (_, base):
            # Cap breach: 6 ERG happy (200), then 9 ERG runaway (409 + PAYMENT-RESPONSE + slashing TX).
            r1 = client_cap.request(f"{base}/infer/6", seq=1)
            assert r1.status == 200 and r1.payment_response["success"] is True
            r2 = client_cap.request(f"{base}/infer/9", seq=2)
            assert r2.status == 409
            assert r2.payment_response["success"] is False
            assert r2.payment_response["errorReason"] == "mandate_cap_breach"
            assert r2.payment_response["slashTriggered"] is True
            assert r2.payment_response["slashPayout"] == 5 * E

            # Nonce equivocation: seq=1 for 5 ERG happy (200), then seq=1 for 7 ERG (409 + slashing TX).
            r3 = client_eq.request(f"{base}/infer/5", seq=1)
            assert r3.status == 200 and r3.payment_response["success"] is True
            r4 = client_eq.request(f"{base}/infer/7", seq=1)
            assert r4.status == 409
            assert r4.payment_response["success"] is False
            assert r4.payment_response["errorReason"] == "mandate_nonce_equivocation"
            assert r4.payment_response["slashTriggered"] is True
            assert r4.payment_response["slashPayout"] == 7 * E

        assert len(srv.breaches) == 2
        tx_cap = srv.breaches[0].slashing_tx
        tx_eq = srv.breaches[1].slashing_tx
        assert tx_cap is not None and tx_eq is not None

        # Verify BOTH real slashing TXs + honest negative control on unmodified `ergo-6.0.8.jar`!
        script_names = (
            "v20_microkernel_vault.es",
            "v20_mod_predicate_claim.es",
            "pred_agent_mandate_breach.es",
        )
        sources = {n: (CONTRACTS_DIR / n).read_text(encoding="utf-8") for n in script_names}

        with sk.OfflineErgo6VM(
            api_port=api_port,
            p2p_port=p2p_port,
            api_key="valun-v120-x402-test",
            ergo_jar=ergo_jar,
        ) as vm:
            assert vm.tmp_dir is not None
            assert vm.version == "6.0.8"

            for label, stx in (("cap_breach", tx_cap), ("equivocation", tx_eq)):
                reds = []
                for idx, sname in enumerate(script_names):
                    res = vm.execute_with_context(sources[sname], stx.context_for_input(idx), tree_version=1)
                    reds.append(res)
                assert reds[0]["value"] == {"op": -45, "condition": True}, (label, reds[0])
                assert reds[2]["value"] == {"op": -45, "condition": True}, (label, reds[2])

            # Negative control: honest 6 ERG + 4 ERG = 10 ERG <= 10 ERG -> pred_agent_mandate_breach returns False.
            honest_rec2 = ap2.sign_mandate_receipt(
                agent_sk, agent_pk, vault_nft_id=vault_nft, mandate_id16=bridged_cap.mandate_id16,
                seq=2, amount=4 * E, merchant_id16=srv.merchant_id16,
            )
            honest_ctx = tx_cap.context_for_input(2)
            honest_rec1 = srv.breaches[0].witness.receipts[0].raw97
            honest_ext = {
                "0": sk.sigma_coll_byte(honest_rec1[16:] + honest_rec2[16:]),
                "1": sk.sigma_coll_long([1, 2]),
                "2": sk.sigma_coll_long([6 * E, 4 * E]),
            }
            honest_ctx["extension"] = honest_ext
            honest_ctx["spendingTransaction"]["inputs"][2]["spendingProof"]["extension"] = honest_ext
            neg_res = vm.execute_with_context(sources["pred_agent_mandate_breach.es"], honest_ctx, tree_version=1)
            assert neg_res["value"] == {"op": -46, "condition": False}, neg_res

            # Full signed ErgoTransaction stateful verification via `WarrantySigned.scala` on unmodified ergo-6.0.8.jar.
            verdicts = sk.sign_and_verify_ergo6(
                vm.tmp_dir,
                SCALA_DRIVER,
                {
                    "cap_breach": {"context": tx_cap.context_for_input(0), "keys": [[], [format(merchant_sk, "x")], []]},
                    "equivocation": {"context": tx_eq.context_for_input(0), "keys": [[], [format(merchant_sk, "x")], []]},
                },
                ergo_jar=ergo_jar,
            )
            for label, v in verdicts.items():
                assert 0 < v["transaction_bytes"] <= v["max_tx_bytes"], (label, v)
                assert 0 < v["stateful_cost"] <= v["max_tx_cost"], (label, v)
                print(
                    f"\n[ERGO6_SLASH:{label}] stateful_cost={v['stateful_cost']} "
                    f"reduction_costs={v['reduction_costs']} verified_costs={v['verified_costs']} "
                    f"tx_bytes={v['transaction_bytes']}"
                )
