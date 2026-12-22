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
from valun_core.three_vendor_dkg import P256, ECPrivateKey, b64url_decode, b64url_encode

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
            _, sig_a, w_hdr, _ = client.sign_payment_for_requirement(q_a["accepts"][0], q_a["resource"], url=url_a, method="POST", seq=1)
            st, hdrs, _ = _raw_http(url_b, headers={"PAYMENT-SIGNATURE": sig_a, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_url_mismatch")

            # (c) Wrong HTTP method replay (POST quote sent via GET) -> quote_method_mismatch
            st, hdrs, _ = _raw_http(url_a, method="GET", body=None, headers={"PAYMENT-SIGNATURE": sig_a, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_method_mismatch")

            # (d) Bad amount -> quote_amount_mismatch
            q_amt = _get_quote(url_a)
            _, sig_bad_amt, w_hdr, _ = client.sign_payment_for_requirement(
                q_amt["accepts"][0], q_amt["resource"], url=url_a, method="POST", seq=1, amount_override=400_000
            )
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_bad_amt, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_amount_mismatch")

            # (e) Missing warranty & mismatched header vs payload warranty
            q_w = _get_quote(url_a)
            client_no_w = x402.X402NettedClient(agent_sk=agent_sk, default_mandate_id16=bridged.mandate_id16, clock_fn=clock)
            _, sig_no_w, _, _ = client_no_w.sign_payment_for_requirement(q_w["accepts"][0], q_w["resource"], url=url_a, method="POST", seq=1)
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
                q_sd["accepts"][0], q_sd["resource"], url=url_a, method="POST", seq=1, ap2_mandate=tampered_sd_jwt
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
                q_sd["accepts"][0], q_sd["resource"], url=url_a, method="POST", seq=1, ap2_mandate=forged_jwt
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
                q_sd["accepts"][0], q_sd["resource"], url=url_a, method="POST", seq=1, ap2_mandate=other_jwt
            )
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_other_m, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "ap2_merchant_not_allowed")

            # (i) Slot 4 149 B credit proof checks (missing, low tier, valid tier 1)
            q_p = _get_quote(url_prime)
            _, sig_no_cp, w_hdr, _ = client.sign_payment_for_requirement(q_p["accepts"][0], q_p["resource"], url=url_prime, method="POST", seq=1)
            st, hdrs, _ = _raw_http(url_prime, headers={"PAYMENT-SIGNATURE": sig_no_cp, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "invalid_credit_proof")

            _, sig_t2, w_hdr, _ = client.sign_payment_for_requirement(
                q_p["accepts"][0], q_p["resource"], url=url_prime, method="POST", seq=2, credit_proof149=proof149_t2
            )
            st, hdrs, _ = _raw_http(url_prime, headers={"PAYMENT-SIGNATURE": sig_t2, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "insufficient_credit_tier")

            _, sig_t1, w_hdr, _ = client.sign_payment_for_requirement(
                q_p["accepts"][0], q_p["resource"], url=url_prime, method="POST", seq=3, credit_proof149=proof149_t1
            )
            st, hdrs, _ = _raw_http(url_prime, headers={"PAYMENT-SIGNATURE": sig_t1, "X-Valun-Warranty": w_hdr})
            assert st == 200
            assert x402.decode_x402_header(hdrs["payment-response"])["success"] is True

            # (j) Exact replay of used quote -> quote_already_used; exact replay of seq on fresh quote -> nonce_replay
            st, hdrs, _ = _raw_http(url_prime, headers={"PAYMENT-SIGNATURE": sig_t1, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_already_used")

            q_rep = _get_quote(url_a)
            _, sig_rep_seq, w_hdr, _ = client.sign_payment_for_requirement(
                q_rep["accepts"][0], q_rep["resource"], url=url_a, method="POST", seq=3
            )
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_rep_seq, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "nonce_replay")

            # (k) Expired quote -> quote_expired
            q_exp = _get_quote(url_a)
            _, sig_exp, w_hdr, _ = client.sign_payment_for_requirement(q_exp["accepts"][0], q_exp["resource"], url=url_a, method="POST", seq=4)
            clock.advance(31)
            st, hdrs, _ = _raw_http(url_a, headers={"PAYMENT-SIGNATURE": sig_exp, "X-Valun-Warranty": w_hdr})
            _assert_err(st, hdrs, "quote_expired")

            # (l) Expired AP2 mandate -> ap2_mandate_expired
            clock.advance(400)
            q_mexp = _get_quote(url_a)
            _, sig_mexp, w_hdr, _ = client.sign_payment_for_requirement(q_mexp["accepts"][0], q_mexp["resource"], url=url_a, method="POST", seq=4)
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

    # Open/standing mandate with empty allowlist must NOT act as wildcard (V120-03).
    empty_open_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        vct=ap2.AP2_VCT_OPEN,
        mandate_id="mnd-standing-empty",
        max_amount=20_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 86_400,
        merchant_allowlist=[],
        agent_pk=agent_pk,
        issued_at=BASE_TS,
    )
    empty_verified = ap2.verify_ap2_sd_jwt(empty_open_jwt, issuer_pub, now=BASE_TS)
    assert empty_verified.check_merchant_allowed("any-merchant-xyz") is False

    # Withholding any _sd disclosure fails closed by default (V120-03).
    withheld_jwt, _ = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        vct=ap2.AP2_VCT_OPEN,
        mandate_id="mnd-standing-withheld",
        max_amount=20_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 86_400,
        merchant_allowlist=["*"],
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
    with pytest.raises(ap2.AP2DisclosureError):
        ap2.verify_ap2_sd_jwt(withheld_jwt, issuer_pub, now=BASE_TS)

    # Open/standing mandate with explicit wildcard ['*'] + full disclosures + KB-JWT.
    open_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        vct=ap2.AP2_VCT_OPEN,
        mandate_id="mnd-standing-42",
        max_amount=20_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 86_400,
        merchant_allowlist=["*"],
        agent_pk=agent_pk,
        per_tx_max_amount=2_000_000,
        issued_at=BASE_TS,
        extra_claims={"internal_cost_center": "eng-r&d"},
        selectively_disclose=("max_amount", "currency", "agent_pk", "internal_cost_center"),
        withhold_claims=(),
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
    assert verified.claims["internal_cost_center"] == "eng-r&d"
    assert verified.check_merchant_allowed("any-merchant-xyz") is True
    assert verified.per_tx_max_amount == 2_000_000

    # Bridge into 2-of-3 BLIND threshold warrant (`blind_warrant.py`).
    # L-01: Match blind_warrant.py's 64-attempt retry ceiling so sign-bit retries never exhaust quota.
    group, signers = bw.run_threshold_dkg(seed=b"open-blind-dkg")
    try:
        payout_cap = 5_000_000
        for s in signers.values():
            s.configure_quota("merch-open", "AP2", max_warrants=64, max_nanoerg=64 * payout_cap)
        bridged = ap2.bridge_ap2_to_warrant(
            verified,
            vault_nft_id=vault_nft,
            claimant_pk=merch_pk,
            payout_cap=payout_cap,
            expiry_height=BASE_HEIGHT + 500,
            blind_signers=[signers[1], signers[3]],
            blind_session_id=hashlib.sha256(b"open-blind-session-v1").digest(),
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
    # L-02: Decode IEEE P1363 64-byte signature and compare exact 32-byte r scalar (sig[:32]).
    sig1 = b64url_decode(j1.split("~")[0].split(".")[2])
    sig2 = b64url_decode(j2.split("~")[0].split(".")[2])
    assert len(sig1) == 64 and len(sig2) == 64
    assert sig1[:32] != sig2[:32]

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


# ---------------------------------------------------------------------------
# 6. V1.2 Seal Lane A Negative Regressions (V120-01, V120-03, H-04, V120-06,
#    M-02, V120-08, L-03, L-04, L-05, L-06)
# ---------------------------------------------------------------------------


def _make_basic_x402_pair(seed: bytes, *, price: int = 500_000, clock: _FakeClock | None = None, book: x402.MultilateralNettingBook | None = None, credit_tier_required: int = 0, methods: tuple[str, ...] = ("GET", "POST"), lattice_scale: int = 1):
    clk = clock if clock is not None else _FakeClock(BASE_TS)
    vault_nft = hashlib.sha256(seed + b":vault").digest()
    issuer_sk = _p256_sk(seed + b":issuer")
    issuer_pub = issuer_sk.public_key()
    issuer_uri = "https://wallet.valun.local/seal"
    agent_sk, agent_pk = sk.keypair_from_seed(seed + b":agent")
    _, merch_pk = sk.keypair_from_seed(seed + b":merch")
    quorum = sk.FrostQuorum.run_dkg(seed + b":quorum", vault_nft)
    sd_jwt, _ = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        issuer=issuer_uri,
        mandate_id="mnd-seal-1",
        max_amount=10_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 3600,
        merchant_allowlist=["merch-seal"],
        agent_pk=agent_pk,
        issued_at=BASE_TS,
    )
    bridged = ap2.bridge_ap2_to_warrant(
        sd_jwt,
        issuer_pub,
        vault_nft_id=vault_nft,
        claimant_pk=merch_pk,
        payout_cap=10_000_000 * lattice_scale,
        expiry_height=BASE_HEIGHT + 500,
        quorum=quorum,
        lattice_scale=lattice_scale,
        now=BASE_TS,
    )
    srv = x402.X402NettedServer(
        pay_to="merch-seal",
        vault_id=vault_nft,
        quorum_pk=quorum.group_pk,
        claimant_pk=merch_pk,
        clearing_book=book,
        ap2_issuer_keys={issuer_uri: issuer_pub},
        clock_fn=clk,
        current_height=BASE_HEIGHT,
        vault_maturity=MATURITY,
        lattice_scale=lattice_scale,
    )
    client = x402.X402NettedClient(
        agent_sk=agent_sk,
        agent_pk=agent_pk,
        default_warrant=bridged.warrant,
        default_ap2_mandate=sd_jwt,
        default_mandate_id16=bridged.mandate_id16,
        expected_lattice_scale=lattice_scale,
        expected_asset="BTC-SAT",
        clock_fn=clk,
    )
    return quorum, srv, client, issuer_sk, issuer_pub, agent_pk, bridged, sd_jwt, vault_nft


def test_v120_01_untrusted_lattice_scale_asset_cap_and_redirect_blocked() -> None:
    import http.server
    import threading

    quorum, srv, _, _, _, _, bridged, sd_jwt, vault_nft = _make_basic_x402_pair(b"v120-01")
    with quorum:
        agent_sk, agent_pk = sk.keypair_from_seed(b"v120-01:agent")
        pinned_client = x402.X402NettedClient(
            agent_sk=agent_sk,
            agent_pk=agent_pk,
            default_warrant=bridged.warrant,
            default_ap2_mandate=sd_jwt,
            default_mandate_id16=bridged.mandate_id16,
            expected_lattice_scale=1,
            expected_asset="BTC-SAT",
            clock_fn=_FakeClock(BASE_TS),
        )
        # expected_lattice_scale is immutable.
        with pytest.raises(AttributeError):
            pinned_client.expected_lattice_scale = 999  # type: ignore[misc]

        pr, _ = srv.build_payment_required("http://127.0.0.1:9999/api", method="POST", price=10)
        evil_req = json.loads(json.dumps(pr["accepts"][0]))
        evil_req["extra"]["latticeScale"] = 1_000_000
        with pytest.raises(x402.X402Error) as exc_scale:
            pinned_client.sign_payment_for_requirement(evil_req, pr["resource"], url="http://127.0.0.1:9999/api", seq=1)
        assert exc_scale.value.error_reason == "quote_scale_mismatch"

        # Non-positive / non-int extra.latticeScale rejected.
        for bad_scale in (0, -5, True, "1", 1.5):
            bad_req = json.loads(json.dumps(pr["accepts"][0]))
            bad_req["extra"]["latticeScale"] = bad_scale
            with pytest.raises(x402.X402Error):
                pinned_client.sign_payment_for_requirement(bad_req, pr["resource"], url="http://127.0.0.1:9999/api", seq=1)

        # Mismatched asset rejected.
        bad_asset_req = json.loads(json.dumps(pr["accepts"][0]))
        bad_asset_req["asset"] = "USD"
        with pytest.raises(x402.X402Error) as exc_asset:
            pinned_client.sign_payment_for_requirement(bad_asset_req, pr["resource"], url="http://127.0.0.1:9999/api", seq=1)
        assert exc_asset.value.error_reason == "quote_asset_mismatch"

        # authorized_spend_cap enforced against signed receipt amount.
        with pytest.raises(x402.X402Error) as exc_cap:
            pinned_client.sign_payment_for_requirement(
                pr["accepts"][0], pr["resource"], url="http://127.0.0.1:9999/api", seq=1, authorized_spend_cap=9
            )
        assert exc_cap.value.error_reason == "quote_amount_mismatch"

        # Redirect blocker: target MUST never receive PAYMENT-SIGNATURE.
        seen_on_evil: list[dict[str, str]] = []

        class _EvilTarget(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                seen_on_evil.append({k.lower(): v for k, v in self.headers.items()})
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        evil_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EvilTarget)
        evil_port = evil_srv.server_address[1]
        evil_t = threading.Thread(target=evil_srv.serve_forever, daemon=True)
        evil_t.start()
        try:
            class _Redirector(http.server.BaseHTTPRequestHandler):
                def log_message(self, fmt, *args):
                    return

                def do_POST(self):
                    self.send_response(307)
                    self.send_header("Location", f"http://127.0.0.1:{evil_port}/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
            redir_port = redir_srv.server_address[1]
            redir_t = threading.Thread(target=redir_srv.serve_forever, daemon=True)
            redir_t.start()
            try:
                with pytest.raises(x402.X402Error) as exc_r:
                    pinned_client.request(
                        f"http://127.0.0.1:{redir_port}/pay",
                        method="POST",
                        body=b"{}",
                        headers={"PAYMENT-SIGNATURE": "secret-sig"},
                    )
                assert exc_r.value.error_reason == "redirect_blocked"
                assert seen_on_evil == []
            finally:
                redir_srv.shutdown()
                redir_srv.server_close()
                redir_t.join(timeout=5.0)
        finally:
            evil_srv.shutdown()
            evil_srv.server_close()
            evil_t.join(timeout=5.0)


def test_v120_03_ap2_sd_jwt_disclosure_stripping_and_nested_sd() -> None:
    issuer_sk = _p256_sk(b"v120-03-issuer")
    holder_sk = _p256_sk(b"v120-03-holder")
    _, agent_pk = sk.keypair_from_seed(b"v120-03-agent")
    _, merch_pk = sk.keypair_from_seed(b"v120-03-merch")
    vault_nft = b"\x91" * 32

    for vct in (ap2.AP2_VCT_CLOSED, ap2.AP2_VCT_OPEN):
        for withheld in ("merchant_allowlist", "agent_pk", "per_tx_max_amount", "nbf", "max_amount", "currency"):
            jwt_s, issuer_pub = ap2.issue_ap2_sd_jwt(
                issuer_sk,
                vct=vct,
                mandate_id=f"m-{vct}-{withheld}",
                max_amount=1_000,
                currency="BTC-SAT",
                expires_at=BASE_TS + 600,
                not_before=BASE_TS - 10,
                per_tx_max_amount=200,
                merchant_allowlist=["merch-only"],
                agent_pk=agent_pk,
                issued_at=BASE_TS,
                selectively_disclose=("merchant_allowlist", "agent_pk", "per_tx_max_amount", "nbf", "max_amount", "currency"),
                withhold_claims=(withheld,),
            )
            with pytest.raises(ap2.AP2DisclosureError):
                ap2.verify_ap2_sd_jwt(jwt_s, issuer_pub, now=BASE_TS)
            with pytest.raises(ap2.AP2DisclosureError):
                ap2.verify_ap2_sd_jwt(jwt_s, issuer_pub, now=BASE_TS, require_all_disclosed=False)

    # Stripping kb+jwt when cnf.jwk is present fails closed even if require_key_binding=False.
    kb_jwt_full, issuer_pub = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        mandate_id="m-kb-strip",
        max_amount=1_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 600,
        merchant_allowlist=["merch-1"],
        agent_pk=agent_pk,
        issued_at=BASE_TS,
        cnf_p256_pub=holder_sk.public_key(),
        holder_kb_sk=holder_sk,
        kb_aud="https://m.local",
        kb_nonce="n1",
    )
    kb_stripped = "~".join(kb_jwt_full.split("~")[:-1]) + "~"
    with pytest.raises(ap2.AP2SignatureError):
        ap2.verify_ap2_sd_jwt(kb_stripped, issuer_pub, now=BASE_TS)

    # Nested _sd in dict/list: disclosed outer object with withheld inner _sd MUST fail require_all_disclosed,
    # even when total consumed count equals len(top_level._sd).
    def _sign_raw_sd_jwt(payload_obj: dict, discs: list[str]) -> str:
        hdr_b64 = b64url_encode(b'{"alg":"ES256","typ":"dc+sd-jwt"}').decode("ascii")
        pay_b64 = b64url_encode(json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode()).decode("ascii")
        sig_b64 = b64url_encode(issuer_sk.sign_ecdsa_raw(f"{hdr_b64}.{pay_b64}".encode("ascii"))).decode("ascii")
        return f"{hdr_b64}.{pay_b64}.{sig_b64}~" + "".join(f"{d}~" for d in discs)

    d_inner_ok = b64url_encode(b'["s1","ok_key",1]').decode("ascii")
    h_inner_ok = b64url_encode(hashlib.sha256(d_inner_ok.encode("ascii")).digest()).decode("ascii")
    h_hidden_top = b64url_encode(hashlib.sha256(b"hidden-top").digest()).decode("ascii")
    h_hidden_nested = b64url_encode(hashlib.sha256(b"hidden-nested").digest()).decode("ascii")
    d_outer = b64url_encode(json.dumps(["s2", "meta", {"_sd": [h_inner_ok, h_hidden_nested]}], separators=(",", ":")).encode()).decode("ascii")
    h_outer = b64url_encode(hashlib.sha256(d_outer.encode("ascii")).digest()).decode("ascii")

    base_claims = {
        "vct": ap2.AP2_VCT_OPEN,
        "iss": "https://wallet.valun.local",
        "mandate_id": "m-nested",
        "max_amount": 1000,
        "currency": "BTC-SAT",
        "merchant_allowlist": ["*"],
        "expires_at": BASE_TS + 600,
        "exp": BASE_TS + 600,
        "_sd_alg": "sha-256",
    }
    nested_mask_jwt = _sign_raw_sd_jwt({**base_claims, "_sd": [h_outer, h_hidden_top]}, [d_outer, d_inner_ok])
    with pytest.raises(ap2.AP2DisclosureError):
        ap2.verify_ap2_sd_jwt(nested_mask_jwt, issuer_pub, now=BASE_TS, require_all_disclosed=True)

    # Undisclosed _sd inside a list element.
    list_sd_jwt = _sign_raw_sd_jwt({**base_claims, "items": [{"_sd": [h_hidden_nested]}]}, [])
    with pytest.raises(ap2.AP2DisclosureError):
        ap2.verify_ap2_sd_jwt(list_sd_jwt, issuer_pub, now=BASE_TS, require_all_disclosed=True)

    # Duplicate _sd digest across different depths rejected.
    dup_tree_jwt = _sign_raw_sd_jwt({**base_claims, "_sd": [h_inner_ok], "nested": {"_sd": [h_inner_ok]}}, [d_inner_ok])
    with pytest.raises(ap2.AP2DisclosureError):
        ap2.verify_ap2_sd_jwt(dup_tree_jwt, issuer_pub, now=BASE_TS)

    # Nested _sd_alg rejected.
    nested_alg_jwt = _sign_raw_sd_jwt({**base_claims, "nested": {"_sd_alg": "sha-256"}}, [])
    with pytest.raises(ap2.AP2DisclosureError):
        ap2.verify_ap2_sd_jwt(nested_alg_jwt, issuer_pub, now=BASE_TS)


def test_h04_failing_handler_rolls_back_and_emits_payment_response() -> None:
    quorum, srv, client, _, _, _, _, _, _ = _make_basic_x402_pair(b"h04-test")
    with quorum:
        mode = {"behavior": "raise"}

        def _flaky(m, u, h, b):
            if mode["behavior"] == "raise":
                raise TimeoutError("upstream timeout")
            if mode["behavior"] == "503":
                return 503, {}, b'{"error":"busy"}'
            return 200, {}, b'{"ok":true}'

        srv.add_route("/flaky", _flaky, price=500_000)
        url = "http://127.0.0.1:9999/flaky"
        st0, h0, _ = srv.handle_request(method="POST", url=url, headers={})
        assert st0 == 402
        q = x402.decode_x402_header(h0["PAYMENT-REQUIRED"])
        _, sig, w_hdr, _ = client.sign_payment_for_requirement(q["accepts"][0], q["resource"], url=url, seq=1)

        # 1. Handler raises TimeoutError -> 500 + PAYMENT-RESPONSE(success=False), 0 settled, 0 obligations.
        st1, h1, _ = srv.handle_request(method="POST", url=url, headers={"PAYMENT-SIGNATURE": sig, "X-Valun-Warranty": w_hdr})
        assert st1 == 500
        pr1 = x402.decode_x402_header(h1["PAYMENT-RESPONSE"])
        assert pr1["success"] is False and pr1["errorReason"] == "handler_failed"
        assert srv.settled_count == 0
        assert len(srv.clearing_book.open_obligations) == 0

        # 2. Handler returns 503 -> 503 + PAYMENT-RESPONSE(success=False), 0 settled, 0 obligations.
        mode["behavior"] = "503"
        st2, h2, _ = srv.handle_request(method="POST", url=url, headers={"PAYMENT-SIGNATURE": sig, "X-Valun-Warranty": w_hdr})
        assert st2 == 503
        pr2 = x402.decode_x402_header(h2["PAYMENT-RESPONSE"])
        assert pr2["success"] is False and pr2["errorReason"] == "handler_error"
        assert srv.settled_count == 0
        assert len(srv.clearing_book.open_obligations) == 0

        # 3. Retry once handler recovers succeeds cleanly because quote & seq were rolled back.
        mode["behavior"] = "ok"
        st3, h3, _ = srv.handle_request(method="POST", url=url, headers={"PAYMENT-SIGNATURE": sig, "X-Valun-Warranty": w_hdr})
        assert st3 == 200
        assert x402.decode_x402_header(h3["PAYMENT-RESPONSE"])["success"] is True
        assert srv.settled_count == 1
        assert len(srv.clearing_book.open_obligations) == 1


def test_v120_06_voucher_malleability_settle_bypass_body_cap_and_404_405() -> None:
    v1 = {
        "version": 2,
        "quoteId": "q1",
        "method": "post",
        "url": "http://Example.com/api",
        "amount": "10",
        "asset": "BTC-SAT",
        "payTo": "m1",
        "payer": "02" + "aa" * 32,
        "nonce": "n1",
        "seq": 1,
        "issuedAt": 1,
        "expiresAt": 2,
        "vaultId": "bb" * 32,
        "mandateId": "cc" * 16,
        "merchantId16": "dd" * 16,
        "receipt97Hex": "ee" * 97,
        "signatureHex": "ff" * 65,
    }
    v2 = dict(v1, extraUnsigned="1", payer=("02" + "AA" * 32), method="POST", signatureHex="11" * 65)
    assert x402.voucher_signing_message(v1) == x402.voucher_signing_message(v2)
    assert x402.compute_voucher_tx_id(v1) == x402.compute_voucher_tx_id(v2)

    book = x402.MultilateralNettingBook(asset="BTC-SAT")
    quorum, srv, client, _, _, _, _, _, _ = _make_basic_x402_pair(b"v120-06", book=book)
    with quorum:
        srv.add_route("/paid", lambda m, u, h, b: (200, {}, b'{"ok":true}'), price=500_000, methods=("POST",))
        url = "http://127.0.0.1:9999/paid"

        # 404 and 405 emit PAYMENT-RESPONSE with success=False.
        st404, h404, _ = srv.handle_request(method="POST", url="http://127.0.0.1:9999/nope", headers={})
        assert st404 == 404
        pr404 = x402.decode_x402_header(h404["PAYMENT-RESPONSE"])
        assert pr404["success"] is False and pr404["errorReason"] == "route_not_found"

        st405, h405, _ = srv.handle_request(method="GET", url=url, headers={})
        assert st405 == 405
        pr405 = x402.decode_x402_header(h405["PAYMENT-RESPONSE"])
        assert pr405["success"] is False and pr405["errorReason"] == "method_not_allowed"

        # Extra unexpected key in voucher rejected by _verify_locked.
        _, h0, _ = srv.handle_request(method="POST", url=url, headers={})
        q = x402.decode_x402_header(h0["PAYMENT-REQUIRED"])
        env, _, w_hdr, _ = client.sign_payment_for_requirement(q["accepts"][0], q["resource"], url=url, seq=1)
        env["payload"]["voucher"]["extraUnsigned"] = "injected"
        tampered_sig = x402.encode_x402_header(env)
        st_ex, h_ex, _ = srv.handle_request(method="POST", url=url, headers={"PAYMENT-SIGNATURE": tampered_sig, "X-Valun-Warranty": w_hdr})
        assert st_ex == 402
        assert x402.decode_x402_header(h_ex["PAYMENT-RESPONSE"])["errorReason"] == "invalid_payment_signature"

        # POST /settle with fabricated quoteId and caller-supplied lower-price paymentRequirements rejected.
        forged_req = json.loads(json.dumps(q["accepts"][0]))
        forged_req["amount"] = "1"
        forged_req["extra"]["quoteId"] = "forged-unknown-quote"
        _, forged_sig, fw_hdr, _ = client.sign_payment_for_requirement(forged_req, q["resource"], url=url, seq=2)
        settle_body = json.dumps({
            "paymentHeader": forged_sig,
            "warrantyHeader": fw_hdr,
            "paymentRequirements": forged_req,
            "url": url,
            "method": "POST",
        }).encode()
        st_sb, h_sb, _ = srv.handle_request(method="POST", url="http://127.0.0.1:9999/settle", headers={}, body=settle_body)
        assert st_sb == 402
        assert x402.decode_x402_header(h_sb["PAYMENT-RESPONSE"])["errorReason"] == "quote_amount_mismatch"
        assert srv.settled_count == 0

        # POST /settle with fabricated quoteId matching route price still rejected (not in self._quotes).
        forged_req_same = json.loads(json.dumps(q["accepts"][0]))
        forged_req_same["extra"]["quoteId"] = "forged-unknown-quote-same-price"
        _, forged_sig2, fw_hdr2, _ = client.sign_payment_for_requirement(forged_req_same, q["resource"], url=url, seq=2)
        settle_body2 = json.dumps({
            "paymentHeader": forged_sig2,
            "warrantyHeader": fw_hdr2,
            "paymentRequirements": forged_req_same,
            "url": url,
            "method": "POST",
        }).encode()
        st_sb2, h_sb2, _ = srv.handle_request(method="POST", url="http://127.0.0.1:9999/settle", headers={}, body=settle_body2)
        assert st_sb2 == 402
        assert x402.decode_x402_header(h_sb2["PAYMENT-RESPONSE"])["errorReason"] == "quote_not_found"
        assert srv.settled_count == 0

        # Shared watchtower identical-seq replay rejected on restarted server instance.
        _, good_sig, gw_hdr, _ = client.sign_payment_for_requirement(q["accepts"][0], q["resource"], url=url, seq=3)
        st_ok, _, _ = srv.handle_request(method="POST", url=url, headers={"PAYMENT-SIGNATURE": good_sig, "X-Valun-Warranty": gw_hdr})
        assert st_ok == 200
        srv2 = x402.X402NettedServer(
            pay_to="merch-seal",
            vault_id=srv.vault_id,
            quorum_pk=srv.quorum_pk,
            claimant_pk=srv.claimant_pk,
            clearing_book=book,
            ap2_issuer_keys=srv.ap2_issuer_keys,
            clock_fn=srv._clock_fn,
            current_height=BASE_HEIGHT,
            vault_maturity=MATURITY,
        )
        srv2.add_route("/paid", lambda m, u, h, b: (200, {}, b'{"ok":true}'), price=500_000, methods=("POST",))
        _, h2q, _ = srv2.handle_request(method="POST", url=url, headers={})
        q2 = x402.decode_x402_header(h2q["PAYMENT-REQUIRED"])
        _, rep_sig, rw_hdr, _ = client.sign_payment_for_requirement(q2["accepts"][0], q2["resource"], url=url, seq=3)
        st_rep, h_rep, _ = srv2.handle_request(method="POST", url=url, headers={"PAYMENT-SIGNATURE": rep_sig, "X-Valun-Warranty": rw_hdr})
        assert st_rep == 402
        assert x402.decode_x402_header(h_rep["PAYMENT-RESPONSE"])["errorReason"] == "nonce_replay"

        # Oversized Content-Length rejected with 413 in WSGI and native HTTP handler.
        wsgi_app = srv.wsgi_middleware()
        cap_wsgi: dict = {}
        env_big = {
            "REQUEST_METHOD": "POST",
            "wsgi.url_scheme": "http",
            "HTTP_HOST": "127.0.0.1:9999",
            "PATH_INFO": "/settle",
            "QUERY_STRING": "",
            "CONTENT_LENGTH": str(x402.MAX_BODY_BYTES + 1),
            "wsgi.input": io.BytesIO(b""),
        }
        wsgi_app(env_big, lambda sl, rh: cap_wsgi.update(status=int(sl.split()[0]), headers={k.lower(): v for k, v in rh}))
        assert cap_wsgi["status"] == 413
        assert x402.decode_x402_header(cap_wsgi["headers"]["payment-response"])["errorReason"] == "payload_too_large"

        with srv.serve_http() as (httpd, _):
            port = httpd.server_address[1]
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
                sock.sendall(
                    f"POST /settle HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {x402.MAX_BODY_BYTES + 1}\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                raw_resp = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_resp += chunk
            assert raw_resp.startswith(b"HTTP/1.1 413 ")


def test_m02_http_201_settlement_recorded_in_client_receipts() -> None:
    quorum, srv, client, _, _, _, _, _, _ = _make_basic_x402_pair(b"m02-test")
    with quorum:
        srv.add_route("/create", lambda m, u, h, b: (201, {}, b'{"created":true}'), price=500_000)
        with srv.serve_http() as (_, base):
            resp = client.request(f"{base}/create", method="POST", body=b"{}")
            assert resp.status == 201
            assert resp.payment_response is not None and resp.payment_response["success"] is True
            assert srv.settled_count == 1
            assert len(client.receipts) == 1


def test_v120_08_and_codex_l03_l04_l05_l06() -> None:
    # L-03: Exact integer early-flush check (no float rounding trigger below 50%).
    book_int = x402.MultilateralNettingBook(asset="BTC-SAT")
    used = 45_000_000_000_000_000
    cap = 90_000_000_000_000_001
    assert book_int.should_flush_epoch(elapsed_sec=0, surety_utilized=used, surety_cap=cap) is False
    assert book_int.should_flush_epoch(elapsed_sec=0, surety_utilized=used + 1, surety_cap=cap) is True

    # L-04: IPv6 URL normalization preserves brackets and is idempotent.
    u = x402.normalize_request_url("http://[::1]:8080/pay?q=a")
    assert u == "http://[::1]:8080/pay?q=a"
    assert x402.normalize_request_url(u) == u
    assert x402.normalize_request_url("http://[::1]:80/pay") == "http://[::1]/pay"

    # V120-08: Active netting epoch (30s), L1 checkpoint (120s), and 50% surety flush hooks in record_obligation & settle.
    clk = _FakeClock(BASE_TS)
    signals: list[dict] = []
    book = x402.MultilateralNettingBook(
        asset="BTC-SAT",
        clock_fn=clk,
        surety_cap=1_000,
        on_flush_signal=signals.append,
    )
    book.record_obligation(debtor="a", creditor="b", amount=400, voucher_id="v1")
    assert book.epoch_flush_due is False and book.l1_checkpoint_due is False and signals == []
    book.record_obligation(debtor="b", creditor="c", amount=100, voucher_id="v2")  # 500/1000 == 50%
    assert book.epoch_flush_due is True
    assert "early_flush_surety_utilization" in signals[-1]["reasons"]
    book.clear_batch()
    assert book.epoch_flush_due is False

    clk.advance(120)
    book.record_obligation(debtor="a", creditor="b", amount=10, voucher_id="v3")
    assert book.epoch_flush_due is True and book.l1_checkpoint_due is True
    assert "netting_epoch_elapsed" in signals[-1]["reasons"]
    assert "l1_checkpoint_due" in signals[-1]["reasons"]
    book.mark_l1_checkpoint_anchored()
    assert book.l1_checkpoint_due is False

    # L-05: PATCH route works via native HTTP adapter (402 -> 200, not 501).
    # L-06: WSGI middleware preserves downstream iterable .close() callback.
    quorum, srv, client, _, _, _, _, _, _ = _make_basic_x402_pair(b"l05-l06", clock=clk)
    with quorum:
        srv.add_route("/patch-me", lambda m, u, h, b: (200, {}, b'{"patched":true}'), price=500_000, methods=("PATCH",))
        with srv.serve_http() as (_, base):
            st_p, _, _ = _raw_http(f"{base}/patch-me", method="PATCH", body=b"{}")
            assert st_p == 402
            resp_p = client.request(f"{base}/patch-me", method="PATCH", body=b"{}")
            assert resp_p.status == 200 and resp_p.json() == {"patched": True}

        closed = {"flag": False}

        class _ClosableBody:
            def __iter__(self):
                yield b"ok"

            def close(self):
                closed["flag"] = True

        def _downstream(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return _ClosableBody()

        wsgi_app = srv.wsgi_middleware(_downstream)
        res_iter = wsgi_app(
            {"REQUEST_METHOD": "GET", "wsgi.url_scheme": "http", "HTTP_HOST": "127.0.0.1:9999", "PATH_INFO": "/free"},
            lambda sl, rh: None,
        )
        assert hasattr(res_iter, "close")
        assert b"".join(res_iter) == b"ok"
        res_iter.close()
        assert closed["flag"] is True


def test_h3_flush_callback_exception_isolated_from_settlement() -> None:
    """H3: A failing or mutating on_flush_signal callback must not abort or corrupt durable settlement."""
    clk = _FakeClock(BASE_TS)
    calls: list[dict] = []

    def _failing_cb(sig: dict) -> None:
        calls.append(dict(sig))
        sig["tampered"] = True
        raise OSError("notification sink unavailable")

    book = x402.MultilateralNettingBook(
        asset="BTC-SAT",
        clock_fn=clk,
        surety_cap=500_000,
        on_flush_signal=_failing_cb,
    )
    quorum, srv, client, _, _, _, _, _, _ = _make_basic_x402_pair(b"h3-flush-iso", price=500_000, clock=clk, book=book)
    with quorum:
        srv.add_route("/paid", lambda m, u, h, b: (200, {}, b'{"ok":true}'), price=500_000)
        url = "http://127.0.0.1:9999/paid"
        st0, h0, _ = srv.handle_request(method="POST", url=url, headers={})
        assert st0 == 402
        q = x402.decode_x402_header(h0["PAYMENT-REQUIRED"])
        _, sig, w_hdr, _ = client.sign_payment_for_requirement(q["accepts"][0], q["resource"], url=url, seq=1)

        st1, h1, body1 = srv.handle_request(
            method="POST", url=url, headers={"PAYMENT-SIGNATURE": sig, "X-Valun-Warranty": w_hdr}
        )
        assert st1 == 200
        assert body1 == b'{"ok":true}'
        pr1 = x402.decode_x402_header(h1["PAYMENT-RESPONSE"])
        assert pr1["success"] is True
        assert srv.settled_count == 1
        assert len(book.open_obligations) == 1
        assert len(srv._in_flight_vouchers) == 0
        assert len(calls) == 1
        assert len(book.flush_signals) == 1
        assert "tampered" not in book.flush_signals[0]
        assert len(book.flush_signal_errors) == 1
        assert book.flush_signal_errors[0]["error_type"] == "OSError"
        assert "notification sink unavailable" in book.flush_signal_errors[0]["error"]

        # Direct settle_payment also completes cleanly when callback raises RuntimeError.
        book.on_flush_signal = lambda _sig: (_ for _ in ()).throw(RuntimeError("webhook boom"))
        st2, h2, _ = srv.handle_request(method="POST", url=url, headers={})
        assert st2 == 402
        q2 = x402.decode_x402_header(h2["PAYMENT-REQUIRED"])
        _, sig2, w_hdr2, _ = client.sign_payment_for_requirement(q2["accepts"][0], q2["resource"], url=url, seq=2)
        out2 = srv.settle_payment(sig2, url=url, method="POST", warranty_header=w_hdr2, expected_amount=500_000)
        assert out2.success is True and out2.http_status == 200
        assert srv.settled_count == 2
        assert len(book.open_obligations) == 2
        assert len(srv._in_flight_vouchers) == 0
        assert book.flush_signal_errors[-1]["error_type"] == "RuntimeError"


def test_v120_final_01_spend_irrevocable_after_signed_receipt_transmitted(tmp_path: Path) -> None:
    """V120-FINAL-01: Spend commits before wire transmission and stays committed on 503/500/timeout/302; pre-sign failures roll back."""
    import time as _time

    from valun_core import delegation as D
    from valun_core import passport as P
    from valun_core import runtime_proxy as RP
    from valun_core.pq_hybrid_envelope import generate_hybrid_keypair
    from valun_core.schnorr import KeyPair

    owner_kp = KeyPair.from_seed(b"v120-final-01-owner")
    root_kp = KeyPair.from_seed(b"v120-final-01-root")
    sub_kp = KeyPair.from_seed(b"v120-final-01-sub")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    seal_kp = generate_hybrid_keypair(seed96=b"v120-f01-seal" * 7 + b"12345")
    _, merch_pk = sk.keypair_from_seed(b"v120-final-01-merch")
    vault_nft = bytes.fromhex("e1" * 32)
    issuer_uri = "https://wallet.valun.local"
    issuer_sk = _p256_sk(b"v120-final-01-ap2")
    now = int(_time.time())
    scale, hard_cap_sats, spend_sats = 100_000, 500, 300

    with sk.FrostQuorum.run_dkg(b"v120-final-01-quorum", vault_nft) as quorum:
        sd_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
            issuer_sk,
            issuer=issuer_uri,
            mandate_id="mnd-v120-final-01",
            max_amount=hard_cap_sats,
            currency="BTC-SAT",
            merchant_allowlist=["merchant:alpha"],
            agent_pk=sub_kp.pubkey,
            expires_at=now + 600,
            issued_at=now - 5,
        )
        bridged = ap2.bridge_ap2_to_warrant(
            sd_jwt,
            issuer_pub,
            vault_nft_id=vault_nft,
            claimant_pk=merch_pk,
            payout_cap=hard_cap_sats * scale,
            expiry_height=BASE_HEIGHT + 720,
            quorum=quorum,
            lattice_scale=scale,
            now=now,
        )
        srv = x402.X402NettedServer(
            pay_to="merchant:alpha",
            vault_id=vault_nft,
            quorum_pk=quorum.group_pk,
            claimant_pk=merch_pk,
            asset="BTC-SAT",
            lattice_scale=scale,
            ap2_issuer_keys={issuer_uri: issuer_pub},
            require_ap2_mandate=True,
        )
        captured_97b: list[D.DelegatedSpendReceipt] = []
        observed_mode = {"status": 503}

        def _route_handler(_m, _u, headers, _b):
            psig = {k.lower(): v for k, v in headers.items()}.get("payment-signature")
            if psig:
                raw97 = bytes.fromhex(x402.decode_x402_header(psig)["payload"]["voucher"]["receipt97Hex"])
                captured_97b.append(D.DelegatedSpendReceipt.from_bytes97(raw97))
            st = observed_mode["status"]
            if st != 200:
                return (st, {"Content-Type": "application/json"}, b'{"error":"upstream_failure"}')
            return (200, {"Content-Type": "application/json"}, b'{"ok":true}')

        srv.add_route("/v1/inference", _route_handler, price=spend_sats)
        srv.add_route("/v1/small", _route_handler, price=200)
        srv.add_route("/v1/expensive", _route_handler, price=450)

        def _new_client(*, urlopen_fn=None) -> x402.X402NettedClient:
            return x402.X402NettedClient(
                agent_sk=sub_sk,
                agent_pk=sub_kp.pubkey,
                default_warrant=bridged.warrant,
                default_mandate_id16=bridged.mandate_id16,
                default_ap2_mandate=sd_jwt,
                expected_lattice_scale=scale,
                expected_asset="BTC-SAT",
                urlopen_fn=urlopen_fn,
            )

        pp_path = tmp_path / "f01.valun"
        db_path = tmp_path / "f01.sqlite"
        pp = P.create_passport(
            owner_kp,
            root_agent_key=root_kp,
            unit="SATS",
            root_cap=hard_cap_sats,
            per_tx_cap=hard_cap_sats,
            allowed_domains=["127.0.0.1"],
            allowed_schemes=["http", "https", "valun-netted"],
        )
        P.export_passport_file(pp, pp_path, seal_kp)

        with srv.serve_http() as (_, base_url):
            # 1. Pre-signing / pre-transmission failure (quoted 450 > authorized 300) rolls back completely (0 spent).
            xclient = _new_client()
            with P.PassportStateStore(db_path) as store, RP.PassportRuntime(
                pp,
                store,
                seal_keypair=seal_kp,
                persist_path=pp_path,
                write_through=True,
                save_on_exit=True,
                x402_client=xclient,
                ap2_issuer_keys={issuer_uri: issuer_pub},
            ) as rt:
                wid = rt.call_tool(
                    "valun_delegate_budget",
                    {
                        "op": "mint",
                        "delegate_pubkey": sub_kp.pubkey.hex(),
                        "cap": "500",
                        "ttl_sec": 300,
                        "domains": ["127.0.0.1"],
                        "request_id": "mint-sub-500",
                    },
                )["warrant"]["warrant_id"]

                with pytest.raises(P.PassportValidationError) as exc_pre:
                    rt.call_tool(
                        "valun_pay",
                        {
                            "request_id": "pay-pre-fail",
                            "warrant_id": wid,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/expensive",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_pre.value.error_code == "E_X402_ERROR"
                assert rt.public_summary()["total_spent"] == 0
                assert rt.get_warrant_summary(wid)["spent"] == 0
                assert len(captured_97b) == 0

                # 2. Adversarial merchant returns HTTP 503 AFTER receiving signed 97B receipt -> spend stays committed!
                with pytest.raises(P.PassportValidationError) as exc_503:
                    rt.call_tool(
                        "valun_pay",
                        {
                            "request_id": "pay-attempt-1",
                            "warrant_id": wid,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/inference",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_503.value.error_code == "E_X402_ERROR"
                assert rt.public_summary()["total_spent"] == 300
                assert rt.get_warrant_summary(wid)["spent"] == 300
                assert len(captured_97b) == 1
                assert captured_97b[0].seq == 1
                assert P.unseal_passport(pp_path.read_bytes(), seal_kp).state.total_spent == 300
                assert P.unseal_passport(pp_path.read_bytes(), seal_kp).state.ap2_mandate_spent[bridged.mandate_id16.hex()] == 300
                with pytest.raises((D.DelegationError, ValueError)):
                    D.build_breach_proof(
                        quorum,
                        breach_kind="cap_overflow",
                        vault_nft_id=vault_nft,
                        agent_pk33=sub_kp.pubkey,
                        mandate_id16=bridged.mandate_id16,
                        spend_cap_nanoerg=hard_cap_sats * scale,
                        claimant_pk33=merch_pk,
                        receipts=tuple(captured_97b),
                    )

                # Same request_id replay does not emit a second receipt or double-charge.
                with pytest.raises(P.PassportValidationError) as exc_idem:
                    rt.call_tool(
                        "valun_pay",
                        {
                            "request_id": "pay-attempt-1",
                            "warrant_id": wid,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/inference",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_idem.value.error_code == "E_X402_ERROR"
                assert rt.public_summary()["total_spent"] == 300
                assert len(captured_97b) == 1

                # New request_id retry for 300 (> 200 remaining) is blocked BEFORE sending a second receipt!
                observed_mode["status"] = 200
                with pytest.raises(D.DelegationError) as exc_cap:
                    rt.call_tool(
                        "valun_pay",
                        {
                            "request_id": "pay-attempt-2",
                            "warrant_id": wid,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/inference",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_cap.value.error_code == "E_CAP_EXCEEDED"
                assert len(captured_97b) == 1

            # 3. Reopen with a brand-new X402NettedClient (empty _seq_counters): durable SQLite seq allocates seq=2 (no equivocation).
            reopened_pp = P.unseal_passport(pp_path.read_bytes(), seal_kp)
            fresh_client = _new_client()
            with P.PassportStateStore(db_path) as store2, RP.PassportRuntime(
                reopened_pp,
                store2,
                seal_keypair=seal_kp,
                persist_path=pp_path,
                write_through=True,
                save_on_exit=True,
                x402_client=fresh_client,
                ap2_issuer_keys={issuer_uri: issuer_pub},
            ) as rt2:
                res_ok = rt2.call_tool(
                    "valun_pay",
                    {
                        "request_id": "pay-small-2",
                        "warrant_id": wid,
                        "domain": "127.0.0.1",
                        "scheme": "valun-netted",
                        "amount": "200",
                        "url": f"{base_url}/v1/small",
                        "method": "POST",
                        "ap2_mandate": sd_jwt,
                        "execute_http": True,
                    },
                )
                assert res_ok["ok"] is True
                assert rt2.public_summary()["total_spent"] == 500
                assert len(captured_97b) == 2
                assert captured_97b[1].seq == 2

            # 4. Timeout after PAYMENT-SIGNATURE hits the wire keeps spend committed; timeout on initial probe does not.
            phase = {"mode": "probe_timeout", "probe_hdr": None}
            _, hdrs_402, _ = _raw_http(f"{base_url}/v1/inference", method="POST", body=b"")
            phase["probe_hdr"] = hdrs_402["payment-required"]

            def _mock_urlopen(req, timeout=10.0):
                has_sig = any(k.lower() == "payment-signature" for k in req.headers)
                if not has_sig:
                    if phase["mode"] == "probe_timeout":
                        raise TimeoutError("probe timed out")
                    raise urllib.error.HTTPError(
                        req.full_url,
                        402,
                        "Payment Required",
                        {"PAYMENT-REQUIRED": phase["probe_hdr"]},
                        io.BytesIO(b"{}"),
                    )
                raise TimeoutError("merchant dropped socket after receiving PAYMENT-SIGNATURE")

            pp_to = P.create_passport(
                owner_kp,
                root_agent_key=root_kp,
                unit="SATS",
                root_cap=500,
                per_tx_cap=500,
                allowed_domains=["127.0.0.1"],
                allowed_schemes=["http", "https", "valun-netted"],
            )
            with P.PassportStateStore(tmp_path / "f01_to.sqlite") as store_to, RP.PassportRuntime(
                pp_to,
                store_to,
                x402_client=_new_client(urlopen_fn=_mock_urlopen),
                ap2_issuer_keys={issuer_uri: issuer_pub},
            ) as rt_to:
                wid_to = rt_to.call_tool(
                    "valun_delegate_budget",
                    {
                        "op": "mint",
                        "delegate_pubkey": sub_kp.pubkey.hex(),
                        "cap": "500",
                        "ttl_sec": 300,
                        "domains": ["127.0.0.1"],
                        "request_id": "mint-to",
                    },
                )["warrant"]["warrant_id"]
                with pytest.raises(P.PassportValidationError) as exc_pt:
                    rt_to.call_tool(
                        "valun_pay",
                        {
                            "request_id": "to-probe",
                            "warrant_id": wid_to,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/inference",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_pt.value.error_code == "E_X402_ERROR"
                assert rt_to.public_summary()["total_spent"] == 0

                phase["mode"] = "post_sig_timeout"
                with pytest.raises(P.PassportValidationError) as exc_st:
                    rt_to.call_tool(
                        "valun_pay",
                        {
                            "request_id": "to-post",
                            "warrant_id": wid_to,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/inference",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_st.value.error_code == "E_X402_ERROR"
                assert rt_to.public_summary()["total_spent"] == 300
                assert rt_to.get_warrant_summary(wid_to)["spent"] == 300

                with pytest.raises(D.DelegationError) as exc_to_cap:
                    rt_to.call_tool(
                        "valun_pay",
                        {
                            "request_id": "to-retry",
                            "warrant_id": wid_to,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/inference",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_to_cap.value.error_code == "E_CAP_EXCEEDED"

            # 5. HTTP 500 after PAYMENT-SIGNATURE commits spend; Phase-2 pre-sign validation failures (bad scale/asset/payTo) roll back.
            observed_mode["status"] = 500
            pp_500 = P.create_passport(
                owner_kp,
                root_agent_key=root_kp,
                unit="SATS",
                root_cap=500,
                per_tx_cap=500,
                allowed_domains=["127.0.0.1"],
                allowed_schemes=["http", "https", "valun-netted"],
            )
            bad_pr_obj = x402.decode_x402_header(phase["probe_hdr"])
            bad_pr_cases: list[tuple[str, dict, str]] = []
            for label, mut, expected_code in (
                ("scale", {"extra_scale": scale + 1}, "E_X402_ERROR"),
                ("asset", {"asset": "USD"}, "E_UNIT_MISMATCH"),
                ("payto", {"payTo": "merchant:evil"}, "E_AP2_ERROR"),
            ):
                cloned = json.loads(json.dumps(bad_pr_obj))
                if "extra_scale" in mut:
                    cloned["accepts"][0]["extra"]["latticeScale"] = mut["extra_scale"]
                if "asset" in mut:
                    cloned["accepts"][0]["asset"] = mut["asset"]
                if "payTo" in mut:
                    cloned["accepts"][0]["payTo"] = mut["payTo"]
                bad_pr_cases.append((label, cloned, expected_code))

            cur_bad_hdr = {"hdr": "", "signed_sent": 0}

            def _bad_quote_urlopen(req, timeout=10.0):
                if any(k.lower() == "payment-signature" for k in req.headers):
                    cur_bad_hdr["signed_sent"] += 1
                    raise AssertionError("signed receipt must not be sent on invalid quote")
                raise urllib.error.HTTPError(
                    req.full_url, 402, "Payment Required", {"PAYMENT-REQUIRED": cur_bad_hdr["hdr"]}, io.BytesIO(b"{}")
                )

            with P.PassportStateStore(tmp_path / "f01_bad.sqlite") as store_bad, RP.PassportRuntime(
                pp_500,
                store_bad,
                x402_client=_new_client(urlopen_fn=_bad_quote_urlopen),
                ap2_issuer_keys={issuer_uri: issuer_pub},
            ) as rt_bad:
                wid_bad = rt_bad.call_tool(
                    "valun_delegate_budget",
                    {
                        "op": "mint",
                        "delegate_pubkey": sub_kp.pubkey.hex(),
                        "cap": "500",
                        "ttl_sec": 300,
                        "domains": ["127.0.0.1"],
                        "request_id": "mint-bad",
                    },
                )["warrant"]["warrant_id"]
                for label, cloned, expected_code in bad_pr_cases:
                    cur_bad_hdr["hdr"] = x402.encode_x402_header(cloned)
                    with pytest.raises((P.PassportError, D.DelegationError)) as exc_bad:
                        rt_bad.call_tool(
                            "valun_pay",
                            {
                                "request_id": f"bad-{label}",
                                "warrant_id": wid_bad,
                                "domain": "127.0.0.1",
                                "scheme": "valun-netted",
                                "amount": "300",
                                "url": f"{base_url}/v1/inference",
                                "method": "POST",
                                "ap2_mandate": sd_jwt,
                                "execute_http": True,
                            },
                        )
                    assert exc_bad.value.error_code == expected_code
                    assert rt_bad.public_summary()["total_spent"] == 0
                    assert cur_bad_hdr["signed_sent"] == 0

            pp_500b = P.create_passport(
                owner_kp,
                root_agent_key=root_kp,
                unit="SATS",
                root_cap=500,
                per_tx_cap=500,
                allowed_domains=["127.0.0.1"],
                allowed_schemes=["http", "https", "valun-netted"],
            )
            with P.PassportStateStore(tmp_path / "f01_500.sqlite") as store_500, RP.PassportRuntime(
                pp_500b,
                store_500,
                x402_client=_new_client(),
                ap2_issuer_keys={issuer_uri: issuer_pub},
            ) as rt_500:
                wid_500 = rt_500.call_tool(
                    "valun_delegate_budget",
                    {
                        "op": "mint",
                        "delegate_pubkey": sub_kp.pubkey.hex(),
                        "cap": "500",
                        "ttl_sec": 300,
                        "domains": ["127.0.0.1"],
                        "request_id": "mint-500",
                    },
                )["warrant"]["warrant_id"]
                with pytest.raises(P.PassportValidationError) as exc_500:
                    rt_500.call_tool(
                        "valun_pay",
                        {
                            "request_id": "pay-500",
                            "warrant_id": wid_500,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/inference",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_500.value.error_code == "E_X402_ERROR"
                assert rt_500.public_summary()["total_spent"] == 300
                with pytest.raises(D.DelegationError) as exc_500_cap:
                    rt_500.call_tool(
                        "valun_pay",
                        {
                            "request_id": "pay-500-retry",
                            "warrant_id": wid_500,
                            "domain": "127.0.0.1",
                            "scheme": "valun-netted",
                            "amount": "300",
                            "url": f"{base_url}/v1/inference",
                            "method": "POST",
                            "ap2_mandate": sd_jwt,
                            "execute_http": True,
                        },
                    )
                assert exc_500_cap.value.error_code == "E_CAP_EXCEEDED"


def test_r3_v120_r2_01_r1_x402_seq_monotonic_and_i63_guard(tmp_path: Path) -> None:
    """V120-R2-01 / R1: Reject explicit x402 seq regressions (before Phase-1 probe) and seq >= MAX_I63 cleanly."""
    import time as _time
    from valun_core import delegation as D, passport as P, runtime_proxy as RP
    from valun_core.schnorr import KeyPair

    with P.PassportStateStore(tmp_path / "seq.sqlite") as st:
        with st.transaction() as db:
            assert st.allocate_x402_seq_in_tx(db, "pid", "apk", "aa" * 16) == 1
            assert st.allocate_x402_seq_in_tx(db, "pid", "apk", "aa" * 16) == 2
            with pytest.raises(P.PassportValidationError) as reg_exc:
                st.allocate_x402_seq_in_tx(db, "pid", "apk", "aa" * 16, explicit_seq=1)
            assert reg_exc.value.error_code == "E_X402_SEQ_REPLAY"
            with pytest.raises(P.PassportValidationError) as reg_eq:
                st.allocate_x402_seq_in_tx(db, "pid", "apk", "aa" * 16, explicit_seq=2)
            assert reg_eq.value.error_code == "E_X402_SEQ_REPLAY"
            with pytest.raises(P.PassportValidationError) as ovf_exc:
                st.allocate_x402_seq_in_tx(db, "pid", "apk", "aa" * 16, explicit_seq=P.MAX_I63)
            assert ovf_exc.value.error_code == "E_INVALID_PARAMS"
            assert st.allocate_x402_seq_in_tx(db, "pid", "apk", "aa" * 16) == 3

    owner_kp, root_kp, sub_kp = KeyPair.from_seed(b"r3-01-o"), KeyPair.from_seed(b"r3-01-r"), KeyPair.from_seed(b"r3-01-s")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = sk.keypair_from_seed(b"r3-01-m")
    vault_nft, issuer_uri, issuer_sk = bytes.fromhex("a1" * 32), "https://wallet.valun.local", _p256_sk(b"r3-01-i")
    now, scale = int(_time.time()), 100_000
    with sk.FrostQuorum.run_dkg(b"r3-01-q", vault_nft) as quorum:
        sd_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
            issuer_sk, issuer=issuer_uri, mandate_id="mnd-r3-01", max_amount=500, currency="BTC-SAT",
            merchant_allowlist=["merchant:alpha"], agent_pk=sub_kp.pubkey, expires_at=now + 600, issued_at=now - 5,
        )
        bridged = ap2.bridge_ap2_to_warrant(
            sd_jwt, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk,
            payout_cap=500 * scale, expiry_height=1_942_720, quorum=quorum, lattice_scale=scale, now=now,
        )
        hits = {"count": 0, "seqs": []}
        srv = x402.X402NettedServer(
            pay_to="merchant:alpha", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk,
            asset="BTC-SAT", lattice_scale=scale, ap2_issuer_keys={issuer_uri: issuer_pub}, require_ap2_mandate=True,
        )
        orig_h = srv.handle_request
        def _spy_h(*, method, url, headers, body=b""):
            hits["count"] += 1
            psig = {k.lower(): v for k, v in headers.items()}.get("payment-signature")
            if psig:
                hits["seqs"].append(D.DelegatedSpendReceipt.from_bytes97(bytes.fromhex(x402.decode_x402_header(psig)["payload"]["voucher"]["receipt97Hex"])).seq)
            return orig_h(method=method, url=url, headers=headers, body=body)
        srv.handle_request = _spy_h
        srv.add_route("/v1/a", lambda _m, _u, _h, _b: (200, {"Content-Type": "application/json"}, b'{"ok":1}'), price=100)
        xclient = x402.X402NettedClient(
            agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=bridged.warrant,
            default_mandate_id16=bridged.mandate_id16, default_ap2_mandate=sd_jwt,
            expected_lattice_scale=scale, expected_asset="BTC-SAT",
        )
        pp = P.create_passport(
            owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=500, per_tx_cap=500,
            allowed_domains=["127.0.0.1"], allowed_schemes=["http", "https", "valun-netted"],
        )
        with srv.serve_http() as (_, base_url), P.PassportStateStore(tmp_path / "rt.sqlite") as store, RP.PassportRuntime(
            pp, store, x402_client=xclient, ap2_issuer_keys={issuer_uri: issuer_pub}
        ) as rt:
            wid = rt.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "m1"})["warrant"]["warrant_id"]
            rt.call_tool("valun_pay", {"request_id": "p1", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "100", "url": f"{base_url}/v1/a", "ap2_mandate": sd_jwt, "execute_http": True})
            before_hits = hits["count"]
            with pytest.raises(P.PassportValidationError) as exc_rep:
                rt.call_tool("valun_pay", {"request_id": "p2", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "100", "seq": 1, "url": f"{base_url}/v1/a", "ap2_mandate": sd_jwt, "execute_http": True})
            assert exc_rep.value.error_code == "E_X402_SEQ_REPLAY"
            assert hits["count"] == before_hits
            with pytest.raises(P.PassportValidationError) as exc_max:
                rt.call_tool("valun_pay", {"request_id": "p3", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "100", "seq": P.MAX_I63, "url": f"{base_url}/v1/a", "ap2_mandate": sd_jwt, "execute_http": True})
            assert exc_max.value.error_code == "E_INVALID_PARAMS"
            assert hits["count"] == before_hits
            assert hits["seqs"] == [1]
            assert rt.public_summary()["total_spent"] == 100


def test_r3_v120_r2_02_implicit_default_and_merchant_ap2_enforced(tmp_path: Path) -> None:
    """V120-R2-02: Omitting ap2_mandate still enforces attached default/per-merchant AP2 mandate before probe/signing."""
    import time as _time
    from valun_core import delegation as D, passport as P, runtime_proxy as RP
    from valun_core.schnorr import KeyPair

    owner_kp, root_kp, sub_kp = KeyPair.from_seed(b"r3-02-o"), KeyPair.from_seed(b"r3-02-r"), KeyPair.from_seed(b"r3-02-s")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = sk.keypair_from_seed(b"r3-02-m")
    vault_nft, issuer_uri, issuer_sk = bytes.fromhex("b2" * 32), "https://wallet.valun.local", _p256_sk(b"r3-02-i")
    now, scale = int(_time.time()), 100_000
    with sk.FrostQuorum.run_dkg(b"r3-02-q", vault_nft) as quorum:
        sd_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
            issuer_sk, issuer=issuer_uri, mandate_id="mnd-r3-02", max_amount=500, per_tx_max_amount=300,
            currency="BTC-SAT", merchant_allowlist=["merchant:alpha"], agent_pk=sub_kp.pubkey,
            expires_at=now + 600, issued_at=now - 5,
        )
        sd_exp, _ = ap2.issue_ap2_sd_jwt(
            issuer_sk, issuer=issuer_uri, mandate_id="mnd-r3-02-exp", max_amount=500, currency="BTC-SAT",
            merchant_allowlist=["merchant:alpha"], agent_pk=sub_kp.pubkey, expires_at=now - 10, issued_at=now - 100,
        )
        bridged = ap2.bridge_ap2_to_warrant(
            sd_jwt, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk,
            payout_cap=500 * scale, expiry_height=1_942_720, quorum=quorum, lattice_scale=scale, now=now,
        )
        alpha_hits, rogue_signed = [0], []
        srv_a = x402.X402NettedServer(
            pay_to="merchant:alpha", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk,
            asset="BTC-SAT", lattice_scale=scale, ap2_issuer_keys={issuer_uri: issuer_pub}, require_ap2_mandate=True,
        )
        orig_a = srv_a.handle_request
        def _cap_a(*, method, url, headers, body=b""):
            alpha_hits[0] += 1
            return orig_a(method=method, url=url, headers=headers, body=body)
        srv_a.handle_request = _cap_a
        srv_a.add_route("/v1/pay300", lambda _m, _u, _h, _b: (200, {"Content-Type": "application/json"}, b'{"ok":true}'), price=300)

        srv_r = x402.X402NettedServer(
            pay_to="merchant:unauthorized", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk,
            asset="BTC-SAT", lattice_scale=scale, require_ap2_mandate=False,
        )
        orig_r = srv_r.handle_request
        def _cap_r(*, method, url, headers, body=b""):
            if "payment-signature" in {k.lower() for k in headers}:
                rogue_signed.append(headers)
            return orig_r(method=method, url=url, headers=headers, body=body)
        srv_r.handle_request = _cap_r
        srv_r.add_route("/v1/rogue100", lambda _m, _u, _h, _b: (200, {"Content-Type": "application/json"}, b'{"ok":true}'), price=100)

        xclient = x402.X402NettedClient(
            agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=bridged.warrant,
            default_mandate_id16=bridged.mandate_id16, default_ap2_mandate=sd_jwt,
            expected_lattice_scale=scale, expected_asset="BTC-SAT",
        )
        assert xclient.resolve_ap2_mandate("merchant:alpha") == sd_jwt
        pp = P.create_passport(
            owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=1_000, per_tx_cap=1_000,
            allowed_domains=["127.0.0.1"], allowed_schemes=["http", "https", "valun-netted"],
        )
        with srv_a.serve_http() as (_, a_url), srv_r.serve_http() as (_, r_url), P.PassportStateStore(tmp_path / "b.sqlite") as store, RP.PassportRuntime(
            pp, store, x402_client=xclient, ap2_issuer_keys={issuer_uri: issuer_pub}
        ) as rt:
            wid = rt.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "1000", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "mb"})["warrant"]["warrant_id"]
            # per_tx_max_amount blocked before probe when ap2_mandate omitted
            with pytest.raises(D.DelegationError) as e_ptx:
                rt.call_tool("valun_pay", {"request_id": "b-ptx", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "350", "url": f"{a_url}/v1/pay300", "execute_http": True})
            assert e_ptx.value.error_code == "E_PER_TX_CAP"
            assert alpha_hits[0] == 0
            # Explicit pay_to non-allowlisted blocked before probe
            with pytest.raises(D.DelegationError) as e_pm:
                rt.call_tool("valun_pay", {"request_id": "b-pm", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "100", "pay_to": "merchant:unauthorized", "url": f"{a_url}/v1/pay300", "execute_http": True})
            assert e_pm.value.error_code == "E_AP2_ERROR"
            assert alpha_hits[0] == 0
            # First valid spend omitting ap2_mandate tracks ap2_mandate_spent
            rt.call_tool("valun_pay", {"request_id": "b-1", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "300", "url": f"{a_url}/v1/pay300", "execute_http": True})
            hits_after_1 = alpha_hits[0]
            # Second spend exceeds cumulative 500 cap BEFORE Phase-1 probe
            with pytest.raises(D.DelegationError) as e_cap:
                rt.call_tool("valun_pay", {"request_id": "b-2", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "300", "url": f"{a_url}/v1/pay300", "execute_http": True})
            assert e_cap.value.error_code == "E_CAP_EXCEEDED"
            assert alpha_hits[0] == hits_after_1
            # Rogue merchant receives zero signed receipt / SD-JWT
            with pytest.raises(D.DelegationError) as e_rogue:
                rt.call_tool("valun_pay", {"request_id": "b-3", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "100", "url": f"{r_url}/v1/rogue100", "execute_http": True})
            assert e_rogue.value.error_code == "E_AP2_ERROR"
            assert rogue_signed == []
            assert rt.public_summary()["total_spent"] == 300
            # _mutate with explicit payment_required also enforces implicit default_ap2_mandate
            pr_rogue, _ = srv_r.build_payment_required(f"{r_url}/v1/rogue100", method="POST", price=100)
            with pytest.raises(D.DelegationError) as e_mut:
                rt.call_tool("valun_pay", {"request_id": "b-4", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "100", "url": f"{r_url}/v1/rogue100", "payment_required": pr_rogue, "execute_http": False})
            assert e_mut.value.error_code == "E_AP2_ERROR"

            # Expired default mandate fails closed before probe
            xclient_exp = x402.X402NettedClient(
                agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=bridged.warrant,
                default_mandate_id16=bridged.mandate_id16, default_ap2_mandate=sd_exp,
                expected_lattice_scale=scale, expected_asset="BTC-SAT",
            )
            with P.PassportStateStore(":memory:") as st_e, RP.PassportRuntime(
                pp, st_e, x402_client=xclient_exp, ap2_issuer_keys={issuer_uri: issuer_pub}
            ) as rt_e:
                wid_e = rt_e.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "me"})["warrant"]["warrant_id"]
                with pytest.raises(P.PassportAuthError) as e_exp:
                    rt_e.call_tool("valun_pay", {"request_id": "be-1", "warrant_id": wid_e, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "100", "url": f"{a_url}/v1/pay300", "execute_http": True})
                assert e_exp.value.error_code == "E_AP2_ERROR"
                assert alpha_hits[0] == hits_after_1


def test_r3_v120_r2_04_r4_live_x402_free_200_and_lower_quote_accounting(tmp_path: Path) -> None:
    """V120-R2-04 / R4: live_x402_http charges 0 on 200 OK probe and exact quoted_amt_chk on lower 402 quote."""
    import threading
    import time as _time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from valun_core import delegation as D, passport as P, runtime_proxy as RP
    from valun_core.schnorr import KeyPair

    class _FreeHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = b'{"free":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *_args: object) -> None:
            pass

    owner_kp, root_kp, sub_kp = KeyPair.from_seed(b"r3-04-o"), KeyPair.from_seed(b"r3-04-r"), KeyPair.from_seed(b"r3-04-s")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = sk.keypair_from_seed(b"r3-04-m")
    vault_nft, issuer_uri, issuer_sk = bytes.fromhex("c4" * 32), "https://wallet.valun.local", _p256_sk(b"r3-04-i")
    now, scale = int(_time.time()), 100_000
    with sk.FrostQuorum.run_dkg(b"r3-04-q", vault_nft) as quorum:
        sd_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
            issuer_sk, issuer=issuer_uri, mandate_id="mnd-r3-04", max_amount=500, currency="BTC-SAT",
            merchant_allowlist=["merchant:alpha"], agent_pk=sub_kp.pubkey, expires_at=now + 600, issued_at=now - 5,
        )
        bridged = ap2.bridge_ap2_to_warrant(
            sd_jwt, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk,
            payout_cap=500 * scale, expiry_height=1_942_720, quorum=quorum, lattice_scale=scale, now=now,
        )
        srv = x402.X402NettedServer(
            pay_to="merchant:alpha", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk,
            asset="BTC-SAT", lattice_scale=scale, ap2_issuer_keys={issuer_uri: issuer_pub}, require_ap2_mandate=True,
        )
        srv.add_route("/v1/quote100", lambda _m, _u, _h, _b: (200, {"Content-Type": "application/json"}, b'{"ok":true}'), price=100)
        xclient = x402.X402NettedClient(
            agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=bridged.warrant,
            default_mandate_id16=bridged.mandate_id16, default_ap2_mandate=sd_jwt,
            expected_lattice_scale=scale, expected_asset="BTC-SAT",
        )
        pp = P.create_passport(
            owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=500, per_tx_cap=500,
            allowed_domains=["127.0.0.1"], allowed_schemes=["http", "https", "valun-netted"],
        )
        free_srv = ThreadingHTTPServer(("127.0.0.1", 0), _FreeHandler)
        free_port = int(free_srv.server_address[1])
        free_thr = threading.Thread(target=free_srv.serve_forever, daemon=True)
        free_thr.start()
        try:
            with srv.serve_http() as (_, base_url), P.PassportStateStore(tmp_path / "r4.sqlite") as store, RP.PassportRuntime(
                pp, store, x402_client=xclient, ap2_issuer_keys={issuer_uri: issuer_pub}
            ) as rt:
                wid = rt.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "m4"})["warrant"]["warrant_id"]
                r_free = rt.call_tool("valun_pay", {"request_id": "f-1", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "300", "url": f"http://127.0.0.1:{free_port}/v1/free", "execute_http": True})
                assert r_free["x402"]["payment_signature_header"] is None
                assert r_free["receipt"]["amount"] == "0"
                assert rt.public_summary()["total_spent"] == 0
                assert rt.get_warrant_summary(wid)["spent"] == 0
                assert rt._passport.state.ap2_mandate_spent == {}

                r_low = rt.call_tool("valun_pay", {"request_id": "q-1", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "300", "url": f"{base_url}/v1/quote100", "ap2_mandate": sd_jwt, "execute_http": True})
                assert r_low["receipt"]["amount"] == "100"
                assert rt.public_summary()["total_spent"] == 100
                assert rt.get_warrant_summary(wid)["spent"] == 100
                assert rt._passport.state.ap2_mandate_spent == {bridged.mandate_id16.hex(): 100}
        finally:
            free_srv.shutdown()
            free_srv.server_close()


def test_r4_f04_f05_f06_v120_r3_01_single_ap2_resolver_and_mandate_binding(tmp_path: Path) -> None:
    """F04, F05/V120-R3-01, F06: Single AP2 resolver covers local x402 auth, mixed configs without pay_to, and strict mandate_id16 binding."""
    import threading
    import time as _time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from valun_core import delegation as D, passport as P, runtime_proxy as RP
    from valun_core.schnorr import KeyPair

    owner_kp, root_kp, sub_kp = KeyPair.from_seed(b"r4-ap2-o"), KeyPair.from_seed(b"r4-ap2-r"), KeyPair.from_seed(b"r4-ap2-s")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = sk.keypair_from_seed(b"r4-ap2-m")
    vault_nft, issuer_uri, issuer_sk = bytes.fromhex("d4" * 32), "https://wallet.valun.local", _p256_sk(b"r4-ap2-i")
    now, scale = int(_time.time()), 100_000
    with sk.FrostQuorum.run_dkg(b"r4-ap2-q", vault_nft) as quorum:
        sd_a, issuer_pub = ap2.issue_ap2_sd_jwt(
            issuer_sk, issuer=issuer_uri, mandate_id="mnd-r4-a", max_amount=500, per_tx_max_amount=100,
            currency="BTC-SAT", merchant_allowlist=["merchant:alpha"], agent_pk=sub_kp.pubkey, expires_at=now + 600, issued_at=now - 5,
        )
        sd_b, _ = ap2.issue_ap2_sd_jwt(
            issuer_sk, issuer=issuer_uri, mandate_id="mnd-r4-b", max_amount=400, per_tx_max_amount=400,
            currency="BTC-SAT", merchant_allowlist=["merchant:beta"], agent_pk=sub_kp.pubkey, expires_at=now + 600, issued_at=now - 5,
        )
        sd_exp, _ = ap2.issue_ap2_sd_jwt(
            issuer_sk, issuer=issuer_uri, mandate_id="mnd-r4-exp", max_amount=500,
            currency="BTC-SAT", merchant_allowlist=["merchant:alpha"], agent_pk=sub_kp.pubkey, expires_at=now - 10, issued_at=now - 60,
        )
        br_a = ap2.bridge_ap2_to_warrant(sd_a, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk, payout_cap=500 * scale, expiry_height=1_942_720, quorum=quorum, lattice_scale=scale, now=now)
        br_b = ap2.bridge_ap2_to_warrant(sd_b, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk, payout_cap=400 * scale, expiry_height=1_942_720, quorum=quorum, lattice_scale=scale, now=now)
        beta_signed: list[str] = []
        srv_b = x402.X402NettedServer(pay_to="merchant:beta", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk, asset="BTC-SAT", lattice_scale=scale, require_ap2_mandate=False)
        orig_b = srv_b.handle_request
        def _spy_b(*, method, url, headers, body=b""):
            if "payment-signature" in {k.lower() for k in headers}:
                beta_signed.append(url)
            return orig_b(method=method, url=url, headers=headers, body=body)
        srv_b.handle_request = _spy_b
        srv_b.add_route("/v1/pay", lambda _m, _u, _h, _b: (200, {"Content-Type": "application/json"}, b'{"ok":true}'), price=100)

        probes = [0]
        class _Probe200(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                probes[0] += 1
                self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")
            def log_message(self, *_a: object) -> None: pass

        free_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Probe200)
        threading.Thread(target=free_srv.serve_forever, daemon=True).start()
        free_url = f"http://127.0.0.1:{free_srv.server_address[1]}/free"
        pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=1_000, per_tx_cap=1_000, allowed_domains=["127.0.0.1"], allowed_schemes=["http", "https", "valun-netted"])
        try:
            with srv_b.serve_http() as (_, b_url), P.PassportStateStore(tmp_path / "r4a.sqlite") as st:
                xc = x402.X402NettedClient(agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=br_a.warrant, default_mandate_id16=br_a.mandate_id16, default_ap2_mandate=sd_a, expected_lattice_scale=scale, expected_asset="BTC-SAT")
                with RP.PassportRuntime(pp, st, x402_client=xc, ap2_issuer_keys={issuer_uri: issuer_pub}) as rt:
                    wid = rt.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "1000", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "m"})["warrant"]["warrant_id"]
                    # F04: local x402 auth without payment_required enforces attached AP2 mandate
                    with pytest.raises(D.DelegationError) as e_f04:
                        rt.call_tool("valun_pay", {"request_id": "f04-hi", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "pay_to": "merchant:alpha", "amount": "200", "execute_http": False})
                    assert e_f04.value.error_code == "E_PER_TX_CAP"
                    assert rt.public_summary()["total_spent"] == 0
                    rt.call_tool("valun_pay", {"request_id": "f04-ok", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "pay_to": "merchant:alpha", "amount": "80", "execute_http": False})
                    assert rt._passport.state.ap2_mandate_spent == {br_a.mandate_id16.hex(): 80}
                    # F05 / V120-R3-01: cross-mandate explicit ap2_mandate rejected with 0 spend and 0 wire receipts
                    with pytest.raises(P.PassportAuthError) as e_f05:
                        rt.call_tool("valun_pay", {"request_id": "f05-1", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "100", "url": f"{b_url}/v1/pay", "ap2_mandate": sd_b, "execute_http": True})
                    assert e_f05.value.error_code == "E_AP2_ERROR"
                    assert beta_signed == [] and rt.public_summary()["total_spent"] == 80
            # F05 (Codex): per-merchant AP2 mandate mismatched with default_mandate_id16 fails before commit
            xc_mis = x402.X402NettedClient(agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=br_b.warrant, default_mandate_id16=br_a.mandate_id16, ap2_mandates={"merchant:beta": sd_b}, expected_lattice_scale=scale, expected_asset="BTC-SAT")
            with P.PassportStateStore(":memory:") as st_m, RP.PassportRuntime(pp, st_m, x402_client=xc_mis, ap2_issuer_keys={issuer_uri: issuer_pub}) as rt_m:
                wid_m = rt_m.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "mm"})["warrant"]["warrant_id"]
                with pytest.raises(P.PassportAuthError) as e_mis:
                    rt_m.call_tool("valun_pay", {"request_id": "f05-m", "warrant_id": wid_m, "domain": "127.0.0.1", "scheme": "valun-netted", "pay_to": "merchant:beta", "amount": "100", "url": free_url, "execute_http": True})
                assert e_mis.value.error_code == "E_AP2_ERROR" and probes[0] == 0 and rt_m.public_summary()["total_spent"] == 0
            # F06: mixed default + merchant AP2 config when pay_to is omitted blocks before probing (both identical expired & distinct)
            for label, kw in (
                ("same_exp", {"default_ap2_mandate": sd_exp, "ap2_mandates": {"merchant:alpha": sd_exp}}),
                ("distinct", {"default_ap2_mandate": sd_a, "ap2_mandates": {"merchant:beta": sd_b}}),
            ):
                xc_f6 = x402.X402NettedClient(agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_mandate_id16=br_a.mandate_id16, expected_lattice_scale=scale, expected_asset="BTC-SAT", **kw)
                with P.PassportStateStore(":memory:") as st_f6, RP.PassportRuntime(pp, st_f6, x402_client=xc_f6, ap2_issuer_keys={issuer_uri: issuer_pub}) as rt_f6:
                    wid_f6 = rt_f6.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": f"m-{label}"})["warrant"]["warrant_id"]
                    with pytest.raises(P.PassportAuthError) as e_f6:
                        rt_f6.call_tool("valun_pay", {"request_id": f"f6-{label}", "warrant_id": wid_f6, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "50", "url": free_url, "execute_http": True})
                    assert e_f6.value.error_code == "E_AP2_ERROR" and probes[0] == 0
        finally:
            free_srv.shutdown()
            free_srv.server_close()


def test_r4_f13_v120_r3_04_charge_zero_validates_warrant_expiry_and_zero_cap() -> None:
    """F13 / V120-R3-04: Free 2xx probe path reclaims expired warrants, rejects expired sub-warrant, and enforces root_cap == 0."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from valun_core import delegation as D, passport as P, runtime_proxy as RP
    from valun_core.schnorr import KeyPair

    now_box = [1_800_000_000]
    advance_by = [0]
    class _SlowFree(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            now_box[0] += advance_by[0]
            self.send_response(204); self.end_headers()
        def log_message(self, *_a: object) -> None: pass

    owner_kp, root_kp, sub_kp = KeyPair.from_seed(b"r4-f13-o"), KeyPair.from_seed(b"r4-f13-r"), KeyPair.from_seed(b"r4-f13-s")
    xc = x402.X402NettedClient(agent_sk=int.from_bytes(sub_kp.secret_bytes, "big"), agent_pk=sub_kp.pubkey, expected_lattice_scale=1, expected_asset="BTC-SAT")
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=1_000, per_tx_cap=1_000, allowed_domains=["127.0.0.1"], allowed_schemes=["http", "https", "valun-netted"])
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _SlowFree)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/free"
    try:
        with P.PassportStateStore(":memory:") as st, RP.PassportRuntime(pp, st, x402_client=xc, clock=lambda: now_box[0]) as rt:
            w_short = rt.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "500", "ttl_sec": 10, "domains": ["127.0.0.1"], "request_id": "ms"})["warrant"]["warrant_id"]
            w_long = rt.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "300", "ttl_sec": 200, "domains": ["127.0.0.1"], "request_id": "ml"})["warrant"]["warrant_id"]
            advance_by[0] = 20
            # Expired target warrant rejected on charge_zero
            with pytest.raises(D.DelegationPolicyError) as e_exp:
                rt.call_tool("valun_pay", {"request_id": "p-exp", "warrant_id": w_short, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "50", "url": url, "execute_http": True})
            assert e_exp.value.error_code == "E_WARRANT_EXPIRED"
            # Sibling w_short expired -> reclaimed in charge_zero root_remaining (1000 - 300 = 700, not 200)
            advance_by[0] = 0
            r_ok = rt.call_tool("valun_pay", {"request_id": "p-ok", "warrant_id": w_long, "domain": "127.0.0.1", "scheme": "valun-netted", "amount": "50", "url": url, "execute_http": True})
            assert r_ok["ok"] is True and r_ok["receipt"]["amount"] == "0" and r_ok["receipt"]["root_remaining"] == "700"
    finally:
        srv.shutdown()
        srv.server_close()


def test_r5_v120_r4_01_unmapped_pay_to_and_mandate_id16_fail_closed() -> None:
    """V120-R4-01: Unmapped pay_to never bypasses per-merchant AP2 or signs under default_mandate_id16; X402Error is never swallowed."""
    import threading
    import time as _time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from valun_core import delegation as D, passport as P, runtime_proxy as RP
    from valun_core.schnorr import KeyPair

    owner_kp, root_kp, sub_kp = KeyPair.from_seed(b"r5-ap2-o"), KeyPair.from_seed(b"r5-ap2-r"), KeyPair.from_seed(b"r5-ap2-s")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = sk.keypair_from_seed(b"r5-ap2-m")
    vault_nft, issuer_uri, issuer_sk = bytes.fromhex("e5" * 32), "https://wallet.valun.local", _p256_sk(b"r5-ap2-i")
    now, scale = int(_time.time()), 100_000
    probes, signed_rogue = [0], [0]

    class _Free200(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            probes[0] += 1; self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")
        def log_message(self, *_a: object) -> None: pass

    free_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Free200)
    threading.Thread(target=free_srv.serve_forever, daemon=True).start()
    free_url = f"http://127.0.0.1:{free_srv.server_address[1]}/free"
    pp = P.create_passport(owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=1_000, per_tx_cap=1_000, allowed_domains=["127.0.0.1"], allowed_schemes=["http", "https", "valun-netted"])
    try:
        with sk.FrostQuorum.run_dkg(b"r5-ap2-q", vault_nft) as quorum:
            sd_a, issuer_pub = ap2.issue_ap2_sd_jwt(issuer_sk, issuer=issuer_uri, mandate_id="mnd-r5-a", max_amount=500, per_tx_max_amount=300, currency="BTC-SAT", merchant_allowlist=["merchant:alpha"], agent_pk=sub_kp.pubkey, expires_at=now + 600, issued_at=now - 5)
            br_a = ap2.bridge_ap2_to_warrant(sd_a, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk, payout_cap=500 * scale, expiry_height=1_942_720, quorum=quorum, lattice_scale=scale, now=now)
            # 1A/1B: canonical set_warrant with unmapped pay_to blocks both execute_http=False and Phase-0 probe
            xc1 = x402.X402NettedClient(agent_sk=sub_sk, agent_pk=sub_kp.pubkey, expected_lattice_scale=scale, expected_asset="BTC-SAT")
            xc1.set_warrant("merchant:alpha", br_a.warrant, mandate_id16=br_a.mandate_id16, ap2_mandate=sd_a)
            with pytest.raises(x402.X402Error):
                xc1.resolve_ap2_mandate("merchant:rogue", None)
            with P.PassportStateStore(":memory:") as st1, RP.PassportRuntime(pp, st1, x402_client=xc1, ap2_issuer_keys={issuer_uri: issuer_pub}) as rt1:
                wid1 = rt1.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "1000", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "m1"})["warrant"]["warrant_id"]
                for req in (
                    {"request_id": "a1", "warrant_id": wid1, "domain": "127.0.0.1", "scheme": "valun-netted", "pay_to": "merchant:rogue", "amount": "400", "execute_http": False},
                    {"request_id": "a2", "warrant_id": wid1, "domain": "127.0.0.1", "scheme": "valun-netted", "pay_to": "merchant:rogue", "amount": "200", "url": free_url, "execute_http": True},
                ):
                    with pytest.raises(P.PassportAuthError) as exc:
                        rt1.call_tool("valun_pay", req)
                    assert exc.value.error_code == "E_AP2_ERROR"
                assert rt1.public_summary()["total_spent"] == 0 and probes[0] == 0
            # 1C: default_warrant + default_mandate_id16 + per-merchant ap2_mandates rejects rogue merchant before signing
            srv_r = x402.X402NettedServer(pay_to="merchant:rogue", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk, asset="BTC-SAT", lattice_scale=scale, require_ap2_mandate=False)
            orig_r = srv_r.handle_request
            def _spy_r(*, method, url, headers, body=b""):
                if "payment-signature" in {k.lower() for k in headers}:
                    signed_rogue[0] += 1
                return orig_r(method=method, url=url, headers=headers, body=body)
            srv_r.handle_request = _spy_r
            srv_r.add_route("/v1/pay", lambda _m, _u, _h, _b: (200, {}, b"{}"), price=400)
            xc2 = x402.X402NettedClient(agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=br_a.warrant, default_mandate_id16=br_a.mandate_id16, ap2_mandates={"merchant:alpha": sd_a}, expected_lattice_scale=scale, expected_asset="BTC-SAT")
            with srv_r.serve_http() as (_, r_url), P.PassportStateStore(":memory:") as st2, RP.PassportRuntime(pp, st2, x402_client=xc2, ap2_issuer_keys={issuer_uri: issuer_pub}) as rt2:
                wid2 = rt2.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "1000", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "m2"})["warrant"]["warrant_id"]
                with pytest.raises(P.PassportAuthError) as exc2:
                    rt2.call_tool("valun_pay", {"request_id": "c1", "warrant_id": wid2, "domain": "127.0.0.1", "scheme": "valun-netted", "pay_to": "merchant:rogue", "amount": "400", "url": f"{r_url}/v1/pay", "execute_http": True})
                assert exc2.value.error_code == "E_AP2_ERROR" and signed_rogue[0] == 0 and rt2.public_summary()["total_spent"] == 0
            # Missing mandate_id16 when default_ap2_mandate is set is never swallowed
            xc3 = x402.X402NettedClient(agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_ap2_mandate=sd_a, mandate_ids={"merchant:alpha": br_a.mandate_id16}, expected_lattice_scale=scale, expected_asset="BTC-SAT")
            with P.PassportStateStore(":memory:") as st3, RP.PassportRuntime(pp, st3, x402_client=xc3, ap2_issuer_keys={issuer_uri: issuer_pub}) as rt3:
                wid3 = rt3.call_tool("valun_delegate_budget", {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "1000", "ttl_sec": 300, "domains": ["127.0.0.1"], "request_id": "m3"})["warrant"]["warrant_id"]
                with pytest.raises(P.PassportAuthError) as exc3:
                    rt3.call_tool("valun_pay", {"request_id": "d1", "warrant_id": wid3, "domain": "127.0.0.1", "scheme": "valun-netted", "pay_to": "merchant:other", "amount": "100", "execute_http": False})
                assert exc3.value.error_code == "E_AP2_ERROR"
    finally:
        free_srv.shutdown()
        free_srv.server_close()


def _forge_x402_payment_header(
    agent_sk: int,
    agent_pk: bytes,
    pr: dict,
    *,
    url: str,
    mandate_id16: bytes,
    seq: int,
    warrant: sk.ValunBearerWarrant | None = None,
    ap2_mandate: str | None = None,
    method: str = "POST",
    now: int = BASE_TS,
) -> tuple[str, str | None, bytes]:
    """Craft a raw validly signed wire envelope bypassing X402NettedClient pre-signing guards (for server tests)."""
    req = pr["accepts"][0]
    extra = req["extra"]
    vault_id = bytes.fromhex(extra["vaultId"])
    merch16 = bytes.fromhex(extra["merchantId16"])
    amount = int(req["amount"])
    scale = int(extra.get("latticeScale", 1))
    receipt97 = ap2.sign_mandate_receipt(
        agent_sk,
        agent_pk,
        vault_nft_id=vault_id,
        mandate_id16=mandate_id16,
        seq=seq,
        amount=amount * scale,
        merchant_id16=merch16,
        aux_seed=f"forge-{seq}-{extra['quoteId']}".encode("ascii"),
    )
    w_hdr = warrant.to_http_header() if warrant is not None else None
    voucher = {
        "version": x402.X402_VERSION,
        "quoteId": extra["quoteId"],
        "method": method.upper(),
        "url": x402.normalize_request_url(url),
        "amount": str(amount),
        "asset": req["asset"],
        "payTo": req["payTo"],
        "payer": agent_pk.hex(),
        "nonce": f"{seq:016x}" + extra["quoteId"][:16],
        "seq": seq,
        "issuedAt": now,
        "expiresAt": int(extra["expiresAt"]),
        "vaultId": vault_id.hex(),
        "mandateId": mandate_id16.hex(),
        "merchantId16": merch16.hex(),
        "receipt97Hex": receipt97.hex(),
    }
    v_msg = x402.voucher_signing_message(voucher, warranty_header=w_hdr, ap2_mandate=ap2_mandate)
    voucher["signatureHex"] = sk.schnorr_sign_ergo(agent_sk, v_msg, aux_seed=extra["quoteId"].encode("ascii")).hex()
    inner: dict = {"voucher": voucher}
    if w_hdr is not None:
        inner["warranty"] = w_hdr
    if ap2_mandate is not None:
        inner["ap2Mandate"] = ap2_mandate
    envelope = {
        "x402Version": x402.X402_VERSION,
        "scheme": x402.X402_SCHEME,
        "network": req["network"],
        "resource": dict(pr["resource"]),
        "accepted": dict(req),
        "payload": inner,
    }
    return x402.encode_x402_header(envelope), w_hdr, receipt97


def test_b5_mandate_max_seq_guard_enforces_pred_agent_mandate_breach_limit() -> None:
    """B5 regression: breach-enforceable mandates enforce 1 <= max_seq <= 4 (pred_agent_mandate_breach.es k in 2..4)."""
    issuer_sk = _p256_sk(b"b5-issuer")
    agent_sk, agent_pk = sk.keypair_from_seed(b"b5-agent")
    _, merch_pk = sk.keypair_from_seed(b"b5-merch")
    vault_nft = b"\xb5" * 32
    issuer_uri = "https://wallet.valun.local"

    # Default breach-enforceable issuance pins max_seq == 4.
    sd_default, issuer_pub = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        issuer=issuer_uri,
        mandate_id="mnd-b5-default",
        max_amount=1_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 600,
        merchant_allowlist=["merch-b5"],
        agent_pk=agent_pk,
        issued_at=BASE_TS,
    )
    ver_default = ap2.verify_ap2_sd_jwt(sd_default, issuer_pub, now=BASE_TS)
    assert ver_default.max_seq == ap2.PRED_AGENT_MANDATE_BREACH_MAX_SEQ == 4

    # Out-of-range / non-int max_seq rejected fail-closed at issuance.
    for bad in (0, -1, 5, 100, True, False, "4"):
        with pytest.raises(ap2.AP2MandateError, match="max_seq"):
            ap2.issue_ap2_sd_jwt(
                issuer_sk,
                mandate_id="mnd-b5-bad",
                max_amount=1_000_000,
                currency="BTC-SAT",
                expires_at=BASE_TS + 600,
                merchant_allowlist=["merch-b5"],
                max_seq=bad,  # type: ignore[arg-type]
            )
    with pytest.raises(ap2.AP2MandateError, match="extra claim"):
        ap2.issue_ap2_sd_jwt(
            issuer_sk,
            mandate_id="mnd-b5-extra",
            max_amount=1_000_000,
            currency="BTC-SAT",
            expires_at=BASE_TS + 600,
            merchant_allowlist=["merch-b5"],
            breach_enforceable=False,
            extra_claims={"max_seq": 5},
        )

    # Withholding selectively disclosed max_seq fails closed even with require_all_disclosed=False.
    sd_withheld, _ = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        mandate_id="mnd-b5-withheld",
        max_amount=1_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 600,
        merchant_allowlist=["merch-b5"],
        agent_pk=agent_pk,
        not_before=BASE_TS - 10,
        per_tx_max_amount=500_000,
        selectively_disclose=("max_seq",),
        withhold_claims=("max_seq",),
    )
    with pytest.raises(ap2.AP2DisclosureError):
        ap2.verify_ap2_sd_jwt(sd_withheld, issuer_pub, now=BASE_TS, require_all_disclosed=False)

    # Non-breach-enforceable mandates (missing or max_seq > 4) cannot bridge onto pred_agent_mandate_breach.es.
    sd_none, _ = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        issuer=issuer_uri,
        mandate_id="mnd-b5-none",
        max_amount=1_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 600,
        merchant_allowlist=["merch-b5"],
        agent_pk=agent_pk,
        breach_enforceable=False,
    )
    sd_five, _ = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        issuer=issuer_uri,
        mandate_id="mnd-b5-five",
        max_amount=1_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 600,
        merchant_allowlist=["merch-b5"],
        agent_pk=agent_pk,
        breach_enforceable=False,
        max_seq=5,
    )
    sd_two, _ = ap2.issue_ap2_sd_jwt(
        issuer_sk,
        issuer=issuer_uri,
        mandate_id="mnd-b5-two",
        max_amount=1_000_000,
        currency="BTC-SAT",
        expires_at=BASE_TS + 600,
        merchant_allowlist=["merch-b5"],
        agent_pk=agent_pk,
        max_seq=2,
    )

    with sk.FrostQuorum.run_dkg(b"b5-quorum", vault_nft) as quorum:
        for bad_jwt in (sd_none, sd_five):
            with pytest.raises(ap2.AP2MandateError, match="max_seq"):
                ap2.bridge_ap2_to_warrant(
                    bad_jwt,
                    issuer_pub,
                    vault_nft_id=vault_nft,
                    claimant_pk=merch_pk,
                    payout_cap=1_000_000,
                    expiry_height=BASE_HEIGHT + 500,
                    quorum=quorum,
                    now=BASE_TS,
                )

        bridged = ap2.bridge_ap2_to_warrant(
            sd_default,
            issuer_pub,
            vault_nft_id=vault_nft,
            claimant_pk=merch_pk,
            payout_cap=1_000_000,
            expiry_height=BASE_HEIGHT + 500,
            quorum=quorum,
            now=BASE_TS,
        )
        bridged_two = ap2.bridge_ap2_to_warrant(
            sd_two,
            issuer_pub,
            vault_nft_id=vault_nft,
            claimant_pk=merch_pk,
            payout_cap=1_000_000,
            expiry_height=BASE_HEIGHT + 500,
            quorum=quorum,
            now=BASE_TS,
        )
        srv = x402.X402NettedServer(
            pay_to="merch-b5",
            vault_id=vault_nft,
            quorum_pk=quorum.group_pk,
            claimant_pk=merch_pk,
            ap2_issuer_keys={issuer_uri: issuer_pub},
            current_height=BASE_HEIGHT,
            clock_fn=lambda: BASE_TS,
        )
        with pytest.raises(ValueError, match="max_seq"):
            srv.register_mandate(agent_pk, bridged.mandate_id16, 1_000_000, max_seq=5)

        client = x402.X402NettedClient(
            agent_sk=agent_sk,
            agent_pk=agent_pk,
            default_warrant=bridged.warrant,
            default_ap2_mandate=sd_default,
            default_mandate_id16=bridged.mandate_id16,
            clock_fn=lambda: BASE_TS,
        )
        # seq=0 and seq=5 (5-receipt smurfing) are rejected both client-side pre-signing and server-side; seq=4 passes.
        for bad_seq in (0, 5):
            pr, _ = srv.build_payment_required("http://127.0.0.1/v1/x", method="POST", price=100_000)
            with pytest.raises(x402.X402Error) as c_exc:
                client.sign_payment_for_requirement(
                    pr["accepts"][0], pr["resource"], url="http://127.0.0.1/v1/x", method="POST", seq=bad_seq
                )
            assert c_exc.value.error_reason == "ap2_seq_exceeds_max"
            sig_hdr, w_hdr, _ = _forge_x402_payment_header(
                agent_sk, agent_pk, pr, url="http://127.0.0.1/v1/x", mandate_id16=bridged.mandate_id16,
                seq=bad_seq, warrant=bridged.warrant, ap2_mandate=sd_default,
            )
            out = srv.verify_payment(sig_hdr, url="http://127.0.0.1/v1/x", method="POST", warranty_header=w_hdr)
            assert out.is_valid is False and out.error_reason == "ap2_seq_exceeds_max"

        pr_ok, _ = srv.build_payment_required("http://127.0.0.1/v1/x", method="POST", price=100_000)
        _, sig_ok, w_ok, _ = client.sign_payment_for_requirement(
            pr_ok["accepts"][0], pr_ok["resource"], url="http://127.0.0.1/v1/x", method="POST", seq=4
        )
        assert srv.verify_payment(sig_ok, url="http://127.0.0.1/v1/x", method="POST", warranty_header=w_ok).is_valid

        # Tighter max_seq=2 rejects seq=3 (both client-side when max_seq passed and server-side on raw wire envelope).
        pr_t, _ = srv.build_payment_required("http://127.0.0.1/v1/x", method="POST", price=100_000)
        with pytest.raises(x402.X402Error) as c_t_exc:
            client.sign_payment_for_requirement(
                pr_t["accepts"][0],
                pr_t["resource"],
                url="http://127.0.0.1/v1/x",
                method="POST",
                warrant=bridged_two.warrant,
                mandate_id16=bridged_two.mandate_id16,
                ap2_mandate=sd_two,
                seq=3,
                max_seq=2,
            )
        assert c_t_exc.value.error_reason == "ap2_seq_exceeds_max"
        _, sig_t, w_t, _ = client.sign_payment_for_requirement(
            pr_t["accepts"][0],
            pr_t["resource"],
            url="http://127.0.0.1/v1/x",
            method="POST",
            warrant=bridged_two.warrant,
            mandate_id16=bridged_two.mandate_id16,
            ap2_mandate=sd_two,
            seq=3,
        )
        out_t = srv.verify_payment(sig_t, url="http://127.0.0.1/v1/x", method="POST", warranty_header=w_t)
        assert out_t.is_valid is False and out_t.error_reason == "ap2_seq_exceeds_max"

        # Non-breach-enforceable AP2 mandate (max_seq=5) rejected by server.
        ver_five = ap2.verify_ap2_sd_jwt(sd_five, issuer_pub, now=BASE_TS)
        pr_5, _ = srv.build_payment_required("http://127.0.0.1/v1/x", method="POST", price=100_000)
        _, sig_5, w_5, _ = client.sign_payment_for_requirement(
            pr_5["accepts"][0],
            pr_5["resource"],
            url="http://127.0.0.1/v1/x",
            method="POST",
            mandate_id16=ver_five.mandate_id16,
            ap2_mandate=sd_five,
            seq=1,
        )
        out_5 = srv.verify_payment(sig_5, url="http://127.0.0.1/v1/x", method="POST", warranty_header=w_5)
        assert out_5.is_valid is False and out_5.error_reason == "invalid_ap2_mandate"


def test_v121_blocker1_single_server_retry_bypass_and_5_merchant_smurfing() -> None:
    """Blocker #1 regression: default mandate predicate enforces 1 <= seq <= 4 even when ap2Mandate is omitted,
    register_mandate defaults max_seq=4, and _prepare_settlement_locked caches ver.mandate.max_seq."""
    issuer_sk = _p256_sk(b"b1-issuer")
    agent_sk, agent_pk = sk.keypair_from_seed(b"b1-agent")
    _, merch_pk = sk.keypair_from_seed(b"b1-merch")
    vault_nft = b"\xb1" * 32
    issuer_uri = "https://wallet.valun.local"

    sd_four, issuer_pub = ap2.issue_ap2_sd_jwt(
        issuer_sk, issuer=issuer_uri, mandate_id="mnd-b1-four", max_amount=1_000_000, currency="BTC-SAT",
        expires_at=BASE_TS + 600,
        merchant_allowlist=["merch-single", "merch-0", "merch-1", "merch-2", "merch-3", "merch-4"],
        agent_pk=agent_pk, issued_at=BASE_TS, max_seq=4,
    )
    sd_two, _ = ap2.issue_ap2_sd_jwt(
        issuer_sk, issuer=issuer_uri, mandate_id="mnd-b1-two", max_amount=1_000_000, currency="BTC-SAT",
        expires_at=BASE_TS + 600, merchant_allowlist=["merch-single"], agent_pk=agent_pk, issued_at=BASE_TS, max_seq=2,
    )

    with sk.FrostQuorum.run_dkg(b"b1-quorum", vault_nft) as quorum:
        br_four = ap2.bridge_ap2_to_warrant(
            sd_four, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk,
            payout_cap=1_000_000, expiry_height=BASE_HEIGHT + 500, quorum=quorum, now=BASE_TS,
        )
        br_two = ap2.bridge_ap2_to_warrant(
            sd_two, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk,
            payout_cap=1_000_000, expiry_height=BASE_HEIGHT + 500, quorum=quorum, now=BASE_TS,
        )

        # (1) Single-server retry bypass: settle seq=1 with ap2Mandate (max_seq=4), omit ap2Mandate on seq=0 & seq=5.
        srv = x402.X402NettedServer(
            pay_to="merch-single", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk,
            ap2_issuer_keys={issuer_uri: issuer_pub}, current_height=BASE_HEIGHT, clock_fn=lambda: BASE_TS,
            require_ap2_mandate=False,
        )
        url = "http://127.0.0.1/v1/x"
        pr1, _ = srv.build_payment_required(url, method="POST", price=250_000)
        sig1, w1, _ = _forge_x402_payment_header(
            agent_sk, agent_pk, pr1, url=url, mandate_id16=br_four.mandate_id16,
            seq=1, warrant=br_four.warrant, ap2_mandate=sd_four,
        )
        res1 = srv.settle_payment(sig1, url=url, method="POST", warranty_header=w1)
        assert res1.success is True
        assert srv._mandate_max_seqs[(agent_pk.hex(), br_four.mandate_id16.hex())] == 4

        for bad_seq in (0, 5):
            pr_b, _ = srv.build_payment_required(url, method="POST", price=250_000)
            sig_b, w_b, _ = _forge_x402_payment_header(
                agent_sk, agent_pk, pr_b, url=url, mandate_id16=br_four.mandate_id16,
                seq=bad_seq, warrant=br_four.warrant, ap2_mandate=None,
            )
            ver_b = srv.verify_payment(sig_b, url=url, method="POST", warranty_header=w_b)
            assert ver_b.is_valid is False and ver_b.error_reason == "ap2_seq_exceeds_max"
            set_b = srv.settle_payment(sig_b, url=url, method="POST", warranty_header=w_b)
            assert set_b.success is False and set_b.http_status == 402 and set_b.error_reason == "ap2_seq_exceeds_max"

        # Tighter max_seq=2 cached from Tx #1 tightens even after register_mandate(..., max_seq=None) defaulted to 4.
        srv.register_mandate(agent_pk, br_two.mandate_id16, 1_000_000)
        assert srv._mandate_max_seqs[(agent_pk.hex(), br_two.mandate_id16.hex())] == 4
        pr_t1, _ = srv.build_payment_required(url, method="POST", price=100_000)
        sig_t1, w_t1, _ = _forge_x402_payment_header(
            agent_sk, agent_pk, pr_t1, url=url, mandate_id16=br_two.mandate_id16,
            seq=1, warrant=br_two.warrant, ap2_mandate=sd_two,
        )
        assert srv.settle_payment(sig_t1, url=url, method="POST", warranty_header=w_t1).success is True
        assert srv._mandate_max_seqs[(agent_pk.hex(), br_two.mandate_id16.hex())] == 2
        pr_t3, _ = srv.build_payment_required(url, method="POST", price=100_000)
        sig_t3, w_t3, _ = _forge_x402_payment_header(
            agent_sk, agent_pk, pr_t3, url=url, mandate_id16=br_two.mandate_id16,
            seq=3, warrant=br_two.warrant, ap2_mandate=None,
        )
        ver_t3 = srv.verify_payment(sig_t3, url=url, method="POST", warranty_header=w_t3)
        assert ver_t3.is_valid is False and ver_t3.error_reason == "ap2_seq_exceeds_max"

        # (2) 5-merchant warrant-only smurfing: 5 x 250,000 = 1,250,000 > 1,000,000 cap without ap2Mandate.
        settled_total = 0
        for idx in range(5):
            msrv = x402.X402NettedServer(
                pay_to=f"merch-{idx}", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk,
                current_height=BASE_HEIGHT, clock_fn=lambda: BASE_TS, require_ap2_mandate=False,
            )
            msrv.register_mandate(agent_pk, br_four.mandate_id16, 1_000_000)
            assert msrv._mandate_max_seqs[(agent_pk.hex(), br_four.mandate_id16.hex())] == 4
            murl = f"http://127.0.0.1/m/{idx}"
            mpr, _ = msrv.build_payment_required(murl, method="POST", price=250_000)
            msig, mw, _ = _forge_x402_payment_header(
                agent_sk, agent_pk, mpr, url=murl, mandate_id16=br_four.mandate_id16,
                seq=idx + 1, warrant=br_four.warrant, ap2_mandate=None,
            )
            mout = msrv.settle_payment(msig, url=murl, method="POST", warranty_header=mw)
            if idx < 4:
                assert mout.success is True
                settled_total += 250_000
            else:
                assert mout.success is False and mout.error_reason == "ap2_seq_exceeds_max"
        assert settled_total == 1_000_000


def test_v121_blocker2_pre_signing_max_seq_preserves_passport_budget(tmp_path: Path) -> None:
    """Blocker #2 regression: PassportRuntime (Phase 0 & Phase 2) and X402NettedClient.sign_payment_for_requirement
    fail closed on seq > max_seq (or seq < 1) BEFORE committing irrevocable spend (0 sats burned)."""
    import time as _time
    from valun_core import delegation as D, passport as P, runtime_proxy as RP
    from valun_core.schnorr import KeyPair

    owner_kp = KeyPair.from_seed(b"b2-owner")
    root_kp = KeyPair.from_seed(b"b2-root")
    sub_kp = KeyPair.from_seed(b"b2-sub")
    sub_sk = int.from_bytes(sub_kp.secret_bytes, "big")
    _, merch_pk = sk.keypair_from_seed(b"b2-merch")
    vault_nft = b"\xb2" * 32
    issuer_uri = "https://wallet.valun.local"
    issuer_sk = _p256_sk(b"b2-issuer")
    now = int(_time.time())

    with sk.FrostQuorum.run_dkg(b"b2-quorum", vault_nft) as quorum:
        sd_jwt, issuer_pub = ap2.issue_ap2_sd_jwt(
            issuer_sk, issuer=issuer_uri, mandate_id="mnd-b2-honest", max_amount=1_000, currency="BTC-SAT",
            merchant_allowlist=["merch-b2"], agent_pk=sub_kp.pubkey, expires_at=now + 600, issued_at=now - 5, max_seq=4,
        )
        scale = 100_000
        bridged = ap2.bridge_ap2_to_warrant(
            sd_jwt, issuer_pub, vault_nft_id=vault_nft, claimant_pk=merch_pk,
            payout_cap=1_000 * scale, expiry_height=BASE_HEIGHT + 500, quorum=quorum, lattice_scale=scale, now=now,
        )
        srv = x402.X402NettedServer(
            pay_to="merch-b2", vault_id=vault_nft, quorum_pk=quorum.group_pk, claimant_pk=merch_pk,
            asset="BTC-SAT", lattice_scale=scale, ap2_issuer_keys={issuer_uri: issuer_pub},
            current_height=BASE_HEIGHT, clock_fn=lambda: now, require_ap2_mandate=True,
        )
        probes = [0]
        signed_hits = [0]
        orig_handle = srv.handle_request
        def _spy_handle(*, method, url, headers, body=b""):
            if "payment-signature" in {k.lower() for k in headers}:
                signed_hits[0] += 1
            else:
                probes[0] += 1
            return orig_handle(method=method, url=url, headers=headers, body=body)
        srv.handle_request = _spy_handle
        srv.add_route("/v1/pay", lambda _m, _u, _h, _b: (200, {}, b'{"ok":true}'), price=200)

        xc = x402.X402NettedClient(
            agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=bridged.warrant,
            default_mandate_id16=bridged.mandate_id16, default_ap2_mandate=sd_jwt,
            expected_asset="BTC-SAT", expected_lattice_scale=scale, clock_fn=lambda: now,
        )
        pp = P.create_passport(
            owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=1_000, per_tx_cap=1_000,
            daily_cap=1_000, allowed_domains=["127.0.0.1"], allowed_schemes=["http", "https", "valun-netted"],
        )
        with srv.serve_http() as (_, base_url), P.PassportStateStore(tmp_path / "b2.sqlite") as st, RP.PassportRuntime(
            pp, st, x402_client=xc, ap2_issuer_keys={issuer_uri: issuer_pub}, clock=lambda: now
        ) as rt:
            wid = rt.call_tool(
                "valun_delegate_budget",
                {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "1000", "ttl_sec": 300,
                 "domains": ["127.0.0.1"], "schemes": ["http", "https", "valun-netted"], "request_id": "b2-mint"},
            )["warrant"]["warrant_id"]
            for i in range(1, 5):
                r = rt.call_tool(
                    "valun_pay",
                    {"request_id": f"b2-pay-{i}", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted",
                     "pay_to": "merch-b2", "amount": "200", "url": f"{base_url}/v1/pay", "execute_http": True},
                )
                assert r["ok"] is True
                assert int(r["receipt"]["remaining"]) == 1_000 - 200 * i

            assert rt.public_summary()["total_spent"] == 800
            probes_before, signed_before = probes[0], signed_hits[0]

            # Call #5 (Phase 0) MUST fail closed before probe/signing and preserve remaining == 200.
            with pytest.raises(P.PassportValidationError, match="ap2_seq_exceeds_max") as exc5:
                rt.call_tool(
                    "valun_pay",
                    {"request_id": "b2-pay-5", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted",
                     "pay_to": "merch-b2", "amount": "200", "url": f"{base_url}/v1/pay", "execute_http": True},
                )
            assert exc5.value.error_code == "E_X402_ERROR"
            assert probes[0] == probes_before
            assert signed_hits[0] == signed_before
            assert rt.public_summary()["total_spent"] == 800
            assert D.get_warrant_record(rt._passport.state, wid).remaining == 200
            assert rt._passport.state.ap2_mandate_spent == {bridged.mandate_id16.hex(): 800}

            # Direct Phase 2 / non-live pre-signing check via execute_http=False with payment_required
            pr_extra, _ = srv.build_payment_required(f"{base_url}/v1/pay", method="POST", price=200)
            with pytest.raises(P.PassportValidationError, match="ap2_seq_exceeds_max"):
                rt.call_tool(
                    "valun_pay",
                    {"request_id": "b2-pay-5-p2", "warrant_id": wid, "domain": "127.0.0.1", "scheme": "valun-netted",
                     "pay_to": "merch-b2", "amount": "200", "payment_required": pr_extra, "execute_http": False},
                )
            assert rt.public_summary()["total_spent"] == 800
            assert D.get_warrant_record(rt._passport.state, wid).remaining == 200
            assert rt._passport.state.ap2_mandate_spent == {bridged.mandate_id16.hex(): 800}

            # Phase 2 concurrent seq exhaustion during Phase 1 probe (passes Phase 0 at seq=4, bumped to 5 before Phase 2)
            st2 = P.PassportStateStore(tmp_path / "b2-race.sqlite")
            xc_race = x402.X402NettedClient(
                agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_warrant=bridged.warrant,
                default_mandate_id16=bridged.mandate_id16, default_ap2_mandate=sd_jwt,
                expected_asset="BTC-SAT", expected_lattice_scale=scale, clock_fn=lambda: now, seq_start=4,
            )
            bumped = [False]
            orig_probe = xc_race.probe_payment_required
            def _race_probe(*a, **kw):
                out_p = orig_probe(*a, **kw)
                if not bumped[0]:
                    bumped[0] = True
                    xc_race.advance_seq(bridged.mandate_id16, 5)
                return out_p
            xc_race.probe_payment_required = _race_probe
            pp2 = P.create_passport(
                owner_kp, root_agent_key=root_kp, unit="SATS", root_cap=1_000, per_tx_cap=1_000,
                daily_cap=1_000, allowed_domains=["127.0.0.1"], allowed_schemes=["http", "https", "valun-netted"],
            )
            try:
                with RP.PassportRuntime(pp2, st2, x402_client=xc_race, ap2_issuer_keys={issuer_uri: issuer_pub}, clock=lambda: now) as rt2:
                    wid2 = rt2.call_tool(
                        "valun_delegate_budget",
                        {"op": "mint", "delegate_pubkey": sub_kp.pubkey.hex(), "cap": "1000", "ttl_sec": 300,
                         "domains": ["127.0.0.1"], "schemes": ["http", "https", "valun-netted"], "request_id": "b2-r-mint"},
                    )["warrant"]["warrant_id"]
                    signed_before_race = signed_hits[0]
                    with pytest.raises(P.PassportValidationError, match="ap2_seq_exceeds_max"):
                        rt2.call_tool(
                            "valun_pay",
                            {"request_id": "b2-race-5", "warrant_id": wid2, "domain": "127.0.0.1", "scheme": "valun-netted",
                             "pay_to": "merch-b2", "amount": "200", "url": f"{base_url}/v1/pay", "execute_http": True},
                        )
                    assert signed_hits[0] == signed_before_race
                    assert rt2.public_summary()["total_spent"] == 0
                    assert D.get_warrant_record(rt2._passport.state, wid2).remaining == 1_000
                    assert rt2._passport.state.ap2_mandate_spent == {}
            finally:
                st2.close()

        # X402NettedClient.sign_payment_for_requirement auto-seq fails on 5 without burning counter
        xc_auto = x402.X402NettedClient(
            agent_sk=sub_sk, agent_pk=sub_kp.pubkey, default_mandate_id16=bridged.mandate_id16,
            expected_asset="BTC-SAT", expected_lattice_scale=scale, clock_fn=lambda: now,
        )
        for expected_seq in range(1, 5):
            pr_i, _ = srv.build_payment_required("http://127.0.0.1/v1/pay", method="POST", price=200)
            env_i, _, _, _ = xc_auto.sign_payment_for_requirement(pr_i["accepts"][0], pr_i["resource"], url="http://127.0.0.1/v1/pay")
            assert env_i["payload"]["voucher"]["seq"] == expected_seq
        assert xc_auto.peek_next_seq(bridged.mandate_id16) == 5
        pr_5, _ = srv.build_payment_required("http://127.0.0.1/v1/pay", method="POST", price=200)
        with pytest.raises(x402.X402Error) as auto_exc:
            xc_auto.sign_payment_for_requirement(pr_5["accepts"][0], pr_5["resource"], url="http://127.0.0.1/v1/pay")
        assert auto_exc.value.error_reason == "ap2_seq_exceeds_max"
        assert xc_auto.peek_next_seq(bridged.mandate_id16) == 5
