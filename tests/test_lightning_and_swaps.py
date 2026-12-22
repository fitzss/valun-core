"""Comprehensive test suite for BOLT11 codec, crash-safe LndRestAdapter, Hold-Invoice CLTV guard,
V06 Atomic Ergo-HTLC <-> Lightning Submarine Swaps, and V06 Liquidity Make-vs-Buy Economics.

All HTTP adapter tests run exclusively against an ephemeral local loopback mock LND server
(`127.0.0.1:0`); zero real mainnet broadcasts and zero external network calls.
"""

from __future__ import annotations

import base64
import json
import threading
import urllib.parse
from decimal import Decimal
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from valun_core.cbor import sha256
from valun_core.ledger import (
    BTC_SATS_ASSET_ID,
    ConservationError,
    ERG_ASSET_ID,
    PostingSpec,
    ValunLedger,
)
from valun_core.lightning import (
    DEFAULT_BOLT11_EXPIRY_SEC,
    FEATURE_AMP_OPTIONAL,
    FEATURE_AMP_REQUIRED,
    FEATURE_BASIC_MPP_OPTIONAL,
    FEATURE_BASIC_MPP_REQUIRED,
    FEATURE_KEYSEND_OPTIONAL,
    FEATURE_KEYSEND_REQUIRED,
    FEATURE_PAYMENT_SECRET_OPTIONAL,
    FEATURE_VAR_ONION_OPTIONAL,
    MIN_ERGO_TX_FEE_NANOERG,
    AcceptedHtlc,
    BabelFeeForbiddenError,
    Bech32Error,
    Bolt11Error,
    Bolt11Invoice,
    Bolt11ValidationError,
    CreditorDischargeAgreement,
    DirectToCreditorBlockedError,
    DoublePayPreventionError,
    ErgoFeeInputs,
    HoldInvoiceAction,
    HoldInvoiceDurationError,
    HoldInvoiceSnapshot,
    IntentV1,
    LightningCapabilityError,
    LndRestAdapter,
    PaymentOutcomeUnknownError,
    PaymentState,
    QuoteV1,
    SubmarineSwapStateMachine,
    SwapDirection,
    SwapQuote,
    SwapQuoteError,
    SwapSecurityError,
    SwapState,
    SwapTimelockError,
    bech32_decode,
    bech32_encode,
    check_hold_invoice_action,
    compare_external_vs_own_liquidity,
    compute_force_settle_height,
    compute_valun_description_hash,
    encode_test_bolt11,
    parse_bolt11,
    validate_valun_bolt11,
    verify_forward_timelocks,
    verify_preimage,
    verify_reverse_timelocks,
)
from valun_core.schnorr import KeyPair


# ---------------------------------------------------------------------------
# Ephemeral Local Loopback Mock LND REST Server (`127.0.0.1:0`)
# ---------------------------------------------------------------------------


class MockLndState:
    """In-memory state backing the loopback mock LND REST server."""

    def __init__(
        self,
        *,
        has_list_accepted_htlcs: bool | None = True,
        network: str = "regtest",
        block_height: int = 850_000,
    ) -> None:
        self.lock = threading.RLock()
        self.has_list_accepted_htlcs = has_list_accepted_htlcs
        self.network = network
        self.block_height = block_height
        self.identity_pubkey = "02" + "11" * 32
        self.expected_macaroon: str | None = None
        self.seen_macaroons: list[str | None] = []
        self.channels: list[dict[str, Any]] = [
            {
                "chan_id": "1000001",
                "active": True,
                "local_balance": "5000000",
                "remote_balance": "3000000",
            },
            {
                "chan_id": "1000002",
                "active": False,
                "local_balance": "1000000",
                "remote_balance": "1000000",
            },
        ]
        # payment_hash_hex -> hold invoice dict
        self.hold_invoices: dict[str, dict[str, Any]] = {}
        # payment_hash_hex -> scripted /send mode & /track outcome
        self.send_behaviors: dict[str, dict[str, Any]] = {}
        self.track_outcomes: dict[str, dict[str, Any]] = {}
        self.send_calls: list[dict[str, Any]] = []
        self.track_calls: list[str] = []
        self.settle_calls: list[bytes] = []
        self.cancel_calls: list[bytes] = []

    def accept_hold_htlcs(
        self,
        payment_hash: bytes,
        htlcs: list[dict[str, Any]],
        *,
        omit_htlcs_field: bool = False,
    ) -> None:
        with self.lock:
            inv = self.hold_invoices[payment_hash.hex()]
            inv["state"] = "ACCEPTED"
            if omit_htlcs_field:
                inv.pop("htlcs", None)
            else:
                inv["htlcs"] = htlcs

    def script_payment(
        self,
        payment_hash: bytes,
        *,
        send_mode: str = "SUCCEED",
        preimage: bytes | None = None,
        fee_msat: int = 1000,
        failure_reason: str = "FAILURE_REASON_NO_ROUTE",
        track_status: str | None = None,
        use_ndjson: bool = False,
    ) -> None:
        ph_hex = payment_hash.hex()
        with self.lock:
            self.send_behaviors[ph_hex] = {
                "mode": send_mode,
                "preimage": preimage,
                "fee_msat": fee_msat,
                "failure_reason": failure_reason,
                "use_ndjson": use_ndjson,
            }
            eff_track = track_status or (
                "SUCCEEDED" if send_mode == "SUCCEED" else ("FAILED" if send_mode == "FAIL" else "IN_FLIGHT")
            )
            self.track_outcomes[ph_hex] = {
                "status": eff_track,
                "preimage": preimage,
                "fee_msat": fee_msat,
                "failure_reason": failure_reason,
                "use_ndjson": use_ndjson,
            }

    def set_track_outcome(
        self,
        payment_hash: bytes,
        *,
        status: str,
        preimage: bytes | None = None,
        fee_msat: int = 1000,
        failure_reason: str = "FAILURE_REASON_NO_ROUTE",
        use_ndjson: bool = True,
    ) -> None:
        with self.lock:
            self.track_outcomes[payment_hash.hex()] = {
                "status": status,
                "preimage": preimage,
                "fee_msat": fee_msat,
                "failure_reason": failure_reason,
                "use_ndjson": use_ndjson,
            }

    def send_count_for(self, payment_hash: bytes) -> int:
        ph_hex = payment_hash.hex()
        with self.lock:
            return sum(1 for c in self.send_calls if c.get("payment_hash_hex") == ph_hex)


class MockLndServer:
    """Context-managed ephemeral loopback HTTP mock LND server on `127.0.0.1:0`."""

    def __init__(
        self,
        *,
        has_list_accepted_htlcs: bool | None = True,
        network: str = "regtest",
        block_height: int = 850_000,
    ) -> None:
        self.state = MockLndState(
            has_list_accepted_htlcs=has_list_accepted_htlcs,
            network=network,
            block_height=block_height,
        )
        state = self.state

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_ndjson(self, code: int, frames: list[dict[str, Any]]) -> None:
                raw = ("\n".join(json.dumps(f) for f in frames) + "\n").encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b"{}"
                return json.loads(body.decode("utf-8"))

            def _check_auth(self) -> bool:
                mac = self.headers.get("Grpc-Metadata-macaroon")
                with state.lock:
                    state.seen_macaroons.append(mac)
                    if state.expected_macaroon is not None and mac != state.expected_macaroon:
                        self._send_json(401, {"error": "invalid macaroon"})
                        return False
                return True

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path

                if path == "/v1/getinfo":
                    with state.lock:
                        info: dict[str, Any] = {
                            "identity_pubkey": state.identity_pubkey,
                            "version": "0.18.4-beta mock",
                            "block_height": state.block_height,
                            "synced_to_chain": True,
                            "synced_to_graph": True,
                            "chains": [{"chain": "bitcoin", "network": state.network}],
                        }
                        if state.has_list_accepted_htlcs is not None:
                            info["has_list_accepted_htlcs"] = state.has_list_accepted_htlcs
                            info["capabilities"] = {
                                "list_accepted_htlcs": state.has_list_accepted_htlcs,
                                "hold_invoices": state.has_list_accepted_htlcs,
                            }
                    self._send_json(200, info)
                    return

                if path == "/v1/channels":
                    with state.lock:
                        self._send_json(200, {"channels": list(state.channels)})
                    return

                if path == "/v2/invoices/lookup":
                    qs = urllib.parse.parse_qs(parsed.query)
                    ph_hex = (qs.get("payment_hash") or [""])[0].lower()
                    with state.lock:
                        inv = state.hold_invoices.get(ph_hex)
                        if inv is None:
                            self._send_json(404, {"error": "invoice not found"})
                            return
                        self._send_json(200, dict(inv))
                    return

                if path.startswith("/v2/router/track/"):
                    ph_hex = path.split("/v2/router/track/", 1)[1].lower()
                    with state.lock:
                        state.track_calls.append(ph_hex)
                        out = state.track_outcomes.get(ph_hex)
                    if out is None:
                        self._send_json(404, {"error": "payment not found"})
                        return
                    status = out["status"]
                    payload: dict[str, Any] = {"payment_hash": ph_hex, "status": status}
                    if status == "SUCCEEDED" and out["preimage"] is not None:
                        payload["payment_preimage"] = out["preimage"].hex()
                        payload["fee_msat"] = str(out["fee_msat"])
                    elif status == "FAILED":
                        payload["failure_reason"] = out["failure_reason"]
                    if out.get("use_ndjson"):
                        self._send_ndjson(
                            200,
                            [
                                {"result": {"payment_hash": ph_hex, "status": "IN_FLIGHT"}},
                                {"result": payload},
                            ],
                        )
                    else:
                        self._send_json(200, {"result": payload})
                    return

                self._send_json(404, {"error": f"unknown route GET {path}"})

            def do_POST(self) -> None:
                if not self._check_auth():
                    return
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                body = self._read_json()

                if path == "/v2/invoices/hodl":
                    ph = base64.b64decode(body["hash"])
                    val_msat = int(body["value_msat"])
                    expiry = int(body.get("expiry", 1800))
                    desc_hash = (
                        base64.b64decode(body["description_hash"])
                        if body.get("description_hash")
                        else None
                    )
                    net_code = {"mainnet": "bc", "testnet": "tb", "regtest": "bcrt"}.get(
                        state.network, "bcrt"
                    )
                    now_ts = 1_765_500_000
                    pay_req = encode_test_bolt11(
                        payment_hash=ph,
                        timestamp=now_ts,
                        network=net_code,
                        amount_msat=val_msat,
                        description_hash=desc_hash,
                        description=None if desc_hash else body.get("memo", "hold"),
                        expiry=expiry,
                    )
                    inv = {
                        "r_hash": base64.b64encode(ph).decode("ascii"),
                        "payment_request": pay_req,
                        "value_msat": str(val_msat),
                        "value": str(val_msat // 1000),
                        "state": "OPEN",
                        "creation_date": str(now_ts),
                        "expiry": str(expiry),
                        "expiry_ts": now_ts + expiry,
                        "htlcs": [],
                    }
                    with state.lock:
                        state.hold_invoices[ph.hex()] = inv
                    self._send_json(200, {"payment_request": pay_req, "expiry_ts": now_ts + expiry})
                    return

                if path == "/v2/invoices/settle":
                    preimage = base64.b64decode(body["preimage"])
                    ph = sha256(preimage)
                    with state.lock:
                        state.settle_calls.append(preimage)
                        inv = state.hold_invoices.get(ph.hex())
                        if inv is None:
                            self._send_json(404, {"error": "invoice not found"})
                            return
                        if inv["state"] != "ACCEPTED":
                            self._send_json(400, {"error": f"cannot settle invoice in state {inv['state']}"})
                            return
                        inv["state"] = "SETTLED"
                        inv["settle_date"] = "1765500500"
                        for h in inv.get("htlcs", []):
                            h["state"] = "SETTLED"
                    self._send_json(200, {})
                    return

                if path == "/v2/invoices/cancel":
                    ph = base64.b64decode(body["payment_hash"])
                    with state.lock:
                        state.cancel_calls.append(ph)
                        inv = state.hold_invoices.get(ph.hex())
                        if inv is None:
                            self._send_json(404, {"error": "invoice not found"})
                            return
                        if inv["state"] == "SETTLED":
                            self._send_json(400, {"error": "cannot cancel SETTLED invoice"})
                            return
                        inv["state"] = "CANCELED"
                        for h in inv.get("htlcs", []):
                            h["state"] = "CANCELED"
                    self._send_json(200, {})
                    return

                if path == "/v2/router/send":
                    inv_parsed = parse_bolt11(body["payment_request"])
                    ph_hex = inv_parsed.payment_hash.hex()
                    with state.lock:
                        state.send_calls.append({"payment_hash_hex": ph_hex, "body": body})
                        beh = state.send_behaviors.get(ph_hex)
                    if beh is None:
                        self._send_json(500, {"error": "unscripted payment"})
                        return
                    mode = beh["mode"]
                    if mode == "DROP_CONNECTION":
                        # Abruptly drop socket mid-send to simulate crash/disconnect
                        self.close_connection = True
                        self.connection.close()
                        return
                    if mode == "HTTP_504":
                        self._send_json(504, {"error": "gateway timeout while payment in flight"})
                        return
                    if mode == "IN_FLIGHT_STUCK":
                        self._send_json(200, {"result": {"payment_hash": ph_hex, "status": "IN_FLIGHT"}})
                        return
                    if mode == "FORGED_PREIMAGE":
                        pre = bytearray(beh["preimage"])
                        pre[0] ^= 0xFF
                        self._send_json(
                            200,
                            {
                                "result": {
                                    "payment_hash": ph_hex,
                                    "status": "SUCCEEDED",
                                    "payment_preimage": bytes(pre).hex(),
                                    "fee_msat": str(beh["fee_msat"]),
                                }
                            },
                        )
                        return
                    if mode == "FAIL":
                        self._send_json(
                            200,
                            {
                                "result": {
                                    "payment_hash": ph_hex,
                                    "status": "FAILED",
                                    "failure_reason": beh["failure_reason"],
                                }
                            },
                        )
                        return
                    if mode == "SUCCEED":
                        payload = {
                            "payment_hash": ph_hex,
                            "status": "SUCCEEDED",
                            "payment_preimage": beh["preimage"].hex(),
                            "fee_msat": str(beh["fee_msat"]),
                        }
                        if beh.get("use_ndjson"):
                            self._send_ndjson(
                                200,
                                [
                                    {"result": {"payment_hash": ph_hex, "status": "IN_FLIGHT"}},
                                    {"result": payload},
                                ],
                            )
                        else:
                            self._send_json(200, {"result": payload})
                        return

                self._send_json(404, {"error": f"unknown route POST {path}"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> MockLndServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _mk_keys() -> tuple[KeyPair, KeyPair, KeyPair]:
    debtor = KeyPair.from_seed(b"valun-ln-debtor")
    creditor = KeyPair.from_seed(b"valun-ln-creditor")
    provider = KeyPair.from_seed(b"valun-ln-provider")
    return debtor, creditor, provider


def _good_erg_fee_inputs() -> ErgoFeeInputs:
    return ErgoFeeInputs(
        erg_box_ids=(sha256(b"erg-fee-utxo-1").hex(),),
        fee_nanoerg=2_000_000,
        uses_babel_fees=False,
    )


# ---------------------------------------------------------------------------
# 1. BIP-173 Bech32 & BOLT11 Codec + Strict Valun V06/V07 Validation
# ---------------------------------------------------------------------------


def test_bip173_bech32_valid_and_invalid_vectors() -> None:
    from valun_core.lightning import BECH32_CHARSET

    # Official BIP-173 valid test vectors
    valid_vectors = [
        ("A12UEL5L", "a", []),
        ("a12uel5l", "a", []),
        ("an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
         "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio", []),
        ("abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", "abcdef", list(range(32))),
        ("11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
         "1", [0] * 82),
        ("split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", "split",
         [BECH32_CHARSET.index(c) for c in "checkupstagehandshakeupstreamerranterredcaperred"]),
        ("?1ezyfcl", "?", []),
    ]
    for encoded, expected_hrp, expected_data in valid_vectors:
        hrp, data = bech32_decode(encoded)
        assert hrp == expected_hrp
        assert data == expected_data
        # Re-encode round-trip matches lowercase input
        assert bech32_encode(hrp, data) == encoded.lower()

    # Checksum tamper detection (every 1-character flip must fail)
    sample = "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw"
    flipped = sample[:-1] + ("q" if sample[-1] != "q" else "p")
    with pytest.raises(Bech32Error, match="checksum"):
        bech32_decode(flipped)

    # Mixed case, invalid characters, missing separator
    for bad in [
        "A12uel5l",
        "a12uel5L",
        "1pzry9x0s0muk",
        "x1b4n0q5v",
        "li1dgmt3",
        "a1\x7fqqqqq",
    ]:
        with pytest.raises(Bech32Error):
            bech32_decode(bad)


def test_bolt11_encode_decode_networks_amounts_and_tagged_fields() -> None:
    preimage = sha256(b"bolt11-roundtrip-preimage")
    payment_hash = sha256(preimage)
    payment_secret = sha256(b"bolt11-payment-secret")
    debtor, creditor, _ = _mk_keys()
    desc_hash = compute_valun_description_hash("inv-rt-01", 250_000, debtor.pubkey.hex(), creditor.pubkey.hex())
    ts = 1_765_500_000

    # Test all networks and exact msat encodings (BTC, m, u, n, p)
    cases = [
        ("bc", 100_000_000_000),   # 1 BTC -> "lnbc1"
        ("tb", 250_000_000),       # 250,000 sats -> 2500u
        ("bcrt", 1_000),           # 1 sat -> 10n
        ("bcrt", 1_234),           # 1234 msat -> 12340p
        ("tbs", 500_000_000),      # 5m
    ]
    for net, msat in cases:
        raw = encode_test_bolt11(
            payment_hash=payment_hash,
            timestamp=ts,
            network=net,
            amount_msat=msat,
            description_hash=desc_hash,
            expiry=1800,
            payment_secret=payment_secret,
            feature_bits=(FEATURE_VAR_ONION_OPTIONAL, FEATURE_PAYMENT_SECRET_OPTIONAL),
            min_final_cltv_expiry=40,
            payee_pubkey=creditor.pubkey,
        )
        inv = parse_bolt11(raw)
        assert inv.network == net
        assert inv.amount_msat == msat
        assert inv.timestamp == ts
        assert inv.payment_hash == payment_hash
        assert inv.description_hash == desc_hash
        assert inv.description is None
        assert inv.expiry == 1800
        assert inv.payment_secret == payment_secret
        assert inv.feature_bits == frozenset({FEATURE_VAR_ONION_OPTIONAL, FEATURE_PAYMENT_SECRET_OPTIONAL})
        assert inv.min_final_cltv_expiry == 40
        assert inv.payee_pubkey == creditor.pubkey
        assert len(inv.signature) == 65

    # Default expiry is 3600s when tag 'x' is omitted; uppercase & lightning: URI prefix accepted
    raw_default_exp = encode_test_bolt11(
        payment_hash=payment_hash,
        timestamp=ts,
        network="bcrt",
        amount_sats=10_000,
        description="plain description",
    )
    inv_default = parse_bolt11("lightning:" + raw_default_exp.upper())
    assert inv_default.expiry == DEFAULT_BOLT11_EXPIRY_SEC == 3600
    assert inv_default.description == "plain description"
    assert inv_default.description_hash is None
    assert inv_default.amount_sats == 10_000

    # Checksum corruption on a BOLT11 invoice must fail
    corrupted = raw_default_exp[:-2] + ("q" if raw_default_exp[-2] != "q" else "p") + raw_default_exp[-1]
    with pytest.raises(Bech32Error, match="checksum"):
        parse_bolt11(corrupted)

    # Sub-msat pico-BTC amount ('5p' = 0.5 msat) must be rejected
    bad_hrp_bech = bech32_encode("lnbcrt5p", [0] * 111)
    with pytest.raises(Bolt11Error, match="integer multiple of 1 msat"):
        parse_bolt11(bad_hrp_bech)


def test_validate_valun_bolt11_strict_checks_and_preimage_verification() -> None:
    debtor, creditor, _ = _mk_keys()
    preimage = sha256(b"valun-v07-strict-preimage")
    payment_hash = sha256(preimage)
    ts = 1_765_500_000
    amount_sats = 50_000
    desc_hash = compute_valun_description_hash(
        "inv-v07-42", amount_sats, debtor.pubkey.hex(), creditor.pubkey.hex()
    )

    # Valid invoice passes (including allowed var_onion_optin + payment_secret features)
    valid_raw = encode_test_bolt11(
        payment_hash=payment_hash,
        timestamp=ts,
        network="bcrt",
        amount_sats=amount_sats,
        description_hash=desc_hash,
        expiry=600,
        payment_secret=sha256(b"secret-42"),
        feature_bits=(FEATURE_VAR_ONION_OPTIONAL, FEATURE_PAYMENT_SECRET_OPTIONAL),
    )
    validated = validate_valun_bolt11(
        valid_raw,
        expected_amount_sats=amount_sats,
        expected_description_hash=desc_hash,
        now_ts=ts + 480,  # exactly 120s remaining -> boundary accepted
        min_remaining_sec=120,
        expected_network="bcrt",
    )
    assert validated.amount_msat == amount_sats * 1000
    assert validated.description_hash == desc_hash

    # 1. Zero-amount invoice rejected by BOTH parse_bolt11 and validate_valun_bolt11
    zero_amt_raw = encode_test_bolt11(
        payment_hash=payment_hash,
        timestamp=ts,
        network="bcrt",
        amount_msat=None,
        description_hash=desc_hash,
        expiry=600,
    )
    with pytest.raises(Bolt11ValidationError, match="zero-amount"):
        parse_bolt11(zero_amt_raw)
    with pytest.raises(Bolt11ValidationError, match="zero-amount"):
        validate_valun_bolt11(zero_amt_raw, amount_sats, desc_hash, now_ts=ts + 10)
    zero_obj = parse_bolt11(zero_amt_raw, allow_zero_amount=True)
    with pytest.raises(Bolt11ValidationError, match="zero-amount"):
        validate_valun_bolt11(zero_obj, amount_sats, desc_hash, now_ts=ts + 10)

    # 2. All forbidden feature bits (MPP 16/17, AMP 30/31, keysend 54/55) rejected
    for bad_bit in (
        FEATURE_BASIC_MPP_REQUIRED,
        FEATURE_BASIC_MPP_OPTIONAL,
        FEATURE_AMP_REQUIRED,
        FEATURE_AMP_OPTIONAL,
        FEATURE_KEYSEND_REQUIRED,
        FEATURE_KEYSEND_OPTIONAL,
    ):
        bad_feat_raw = encode_test_bolt11(
            payment_hash=payment_hash,
            timestamp=ts,
            network="bcrt",
            amount_sats=amount_sats,
            description_hash=desc_hash,
            expiry=600,
            feature_bits=(FEATURE_VAR_ONION_OPTIONAL, bad_bit),
        )
        with pytest.raises(Bolt11ValidationError, match="forbidden feature"):
            validate_valun_bolt11(bad_feat_raw, amount_sats, desc_hash, now_ts=ts + 10)

    # 3. Expired and <120s remaining expiry rejected
    with pytest.raises(Bolt11ValidationError, match="119s remaining"):
        validate_valun_bolt11(valid_raw, amount_sats, desc_hash, now_ts=ts + 481, min_remaining_sec=120)
    with pytest.raises(Bolt11ValidationError, match="expired"):
        validate_valun_bolt11(valid_raw, amount_sats, desc_hash, now_ts=ts + 600, min_remaining_sec=120)

    # 4. Exact integer msat mismatch (off by 1 sat OR off by 1 msat) rejected
    with pytest.raises(Bolt11ValidationError, match="amount mismatch"):
        validate_valun_bolt11(valid_raw, amount_sats + 1, desc_hash, now_ts=ts + 10)
    off_1msat = encode_test_bolt11(
        payment_hash=payment_hash,
        timestamp=ts,
        network="bcrt",
        amount_msat=amount_sats * 1000 + 1,
        description_hash=desc_hash,
        expiry=600,
    )
    with pytest.raises(Bolt11ValidationError, match="amount mismatch"):
        validate_valun_bolt11(off_1msat, amount_sats, desc_hash, now_ts=ts + 10)

    # 5. Missing or mismatched description_hash rejected
    plain_desc_raw = encode_test_bolt11(
        payment_hash=payment_hash,
        timestamp=ts,
        network="bcrt",
        amount_sats=amount_sats,
        description="not a description_hash",
        expiry=600,
    )
    with pytest.raises(Bolt11ValidationError, match="missing mandatory 32-byte description_hash"):
        validate_valun_bolt11(plain_desc_raw, amount_sats, desc_hash, now_ts=ts + 10)

    wrong_desc_hash = compute_valun_description_hash(
        "inv-v07-42", amount_sats, creditor.pubkey.hex(), debtor.pubkey.hex()  # swapped parties!
    )
    with pytest.raises(Bolt11ValidationError, match="description_hash mismatch"):
        validate_valun_bolt11(valid_raw, amount_sats, wrong_desc_hash, now_ts=ts + 10)

    # 6. Preimage verification (constant-time SHA256 check)
    assert verify_preimage(preimage, payment_hash) is True
    forged = bytearray(preimage)
    forged[0] ^= 0x01
    assert verify_preimage(bytes(forged), payment_hash) is False
    assert verify_preimage(preimage[:-1], payment_hash) is False
    assert verify_preimage(preimage, payment_hash[:-1]) is False


# ---------------------------------------------------------------------------
# 2. Fail-Closed `list_accepted_htlcs` Capability Gate & Node Info/Channels
# ---------------------------------------------------------------------------


def test_fail_closed_list_accepted_htlcs_capability_gate() -> None:
    ph = sha256(b"cap-gate-hash")
    # Case A: LND explicitly reports has_list_accepted_htlcs=False
    with MockLndServer(has_list_accepted_htlcs=False) as srv:
        adapter = LndRestAdapter(srv.base_url, macaroon_hex="deadbeef")
        try:
            caps = adapter.probe_capabilities()
            assert caps.has_list_accepted_htlcs is False
            with pytest.raises(LightningCapabilityError, match="list_accepted_htlcs"):
                adapter.add_hold_invoice(ph, amount_msat=100_000_000)
            with pytest.raises(LightningCapabilityError, match="list_accepted_htlcs"):
                adapter.lookup_hold_invoice(ph)
        finally:
            adapter.close()

    # Case B: LND omits capability fields completely -> fail-closed default False!
    with MockLndServer(has_list_accepted_htlcs=None) as srv:
        adapter = LndRestAdapter(srv.base_url)
        try:
            caps = adapter.probe_capabilities()
            assert caps.has_list_accepted_htlcs is False
            with pytest.raises(LightningCapabilityError):
                adapter.require_list_accepted_htlcs()
        finally:
            adapter.close()

    # Case C: LND advertises True, but ACCEPTED invoice omits `htlcs` or `expiry_height` -> fail closed!
    with MockLndServer(has_list_accepted_htlcs=True) as srv:
        srv.state.expected_macaroon = "cafebabe"
        adapter = LndRestAdapter(srv.base_url, macaroon_hex="cafebabe")
        try:
            ch = adapter.list_channels()
            assert ch.channel_count == 2
            assert ch.active_channel_count == 1
            assert ch.local_balance_sats == 5_000_000
            assert ch.remote_balance_sats == 3_000_000
            assert "cafebabe" in srv.state.seen_macaroons

            adapter.add_hold_invoice(ph, amount_msat=50_000_000, expiry_sec=1800)
            # Missing expiry_height on accepted HTLC -> fail closed
            srv.state.accept_hold_htlcs(
                ph,
                [{"chan_id": "1000001", "htlc_index": 1, "amt_msat": "50000000", "state": "ACCEPTED"}],
            )
            with pytest.raises(LightningCapabilityError, match="expiry_height"):
                adapter.lookup_hold_invoice(ph)

            # Missing htlcs array entirely on ACCEPTED invoice -> fail closed
            srv.state.accept_hold_htlcs(ph, [], omit_htlcs_field=True)
            with pytest.raises(LightningCapabilityError, match="htlcs"):
                adapter.lookup_hold_invoice(ph)
        finally:
            adapter.close()


# ---------------------------------------------------------------------------
# 3. Hold-Invoice CLTV Force-Settle Safety Boundary & Lifecycles (v07 §2.4)
# ---------------------------------------------------------------------------


def test_hold_invoice_open_accepted_h_force_auto_settle_and_cancel_lifecycles() -> None:
    # Exact H_force formula check
    assert compute_force_settle_height([850_150, 850_100, 850_200], delta_node=40, delta_safety=24) == 850_036
    with pytest.raises(LightningCapabilityError):
        compute_force_settle_height([])

    with MockLndServer(has_list_accepted_htlcs=True, block_height=850_000) as srv:
        adapter = LndRestAdapter(srv.base_url)
        try:
            # Never allow 6-24h hold locks in LN channels!
            with pytest.raises(HoldInvoiceDurationError, match="6–24h"):
                adapter.add_hold_invoice(sha256(b"long-lock"), amount_msat=10_000_000, expiry_sec=6 * 3600)
            with pytest.raises(HoldInvoiceDurationError, match="6–24h"):
                adapter.add_hold_invoice(sha256(b"24h-lock"), amount_msat=10_000_000, expiry_sec=24 * 3600)

            # --- Lifecycle 1: OPEN -> ACCEPTED (partial=0 coverage, exact=full) -> H_force auto-settle -> SETTLED ---
            preimage_1 = sha256(b"hold-lifecycle-1-preimage")
            ph_1 = sha256(preimage_1)
            expected_msat = 100_000_000  # 100,000 sats
            accepted_at = 1_765_500_000
            deadline = accepted_at + 1200  # 20 min (< 1h ceiling)

            snap_open = adapter.add_hold_invoice(ph_1, amount_msat=expected_msat, expiry_sec=1800)
            assert snap_open.state == "OPEN"
            assert snap_open.coverage_msat == 0

            dec_open, _ = adapter.process_hold_invoice(
                ph_1,
                preimage=preimage_1,
                btc_height=850_000,
                now_ts=accepted_at,
                settlement_deadline=deadline,
            )
            assert dec_open.action == HoldInvoiceAction.WAIT
            assert dec_open.coverage_msat == 0

            # Partial HTLC (60% of expected) -> strictly 0 coverage!
            srv.state.accept_hold_htlcs(
                ph_1,
                [
                    {
                        "chan_id": "1000001",
                        "htlc_index": 0,
                        "amt_msat": "60000000",
                        "accept_height": 850_000,
                        "expiry_height": 850_100,
                        "state": "ACCEPTED",
                    }
                ],
            )
            dec_partial, snap_partial = adapter.process_hold_invoice(
                ph_1,
                preimage=preimage_1,
                btc_height=850_040,  # even past H_force=850_036, partial HTLC has 0 coverage!
                now_ts=accepted_at + 10,
                settlement_deadline=deadline,
            )
            assert dec_partial.coverage_msat == 0
            assert dec_partial.action == HoldInvoiceAction.WAIT
            assert snap_partial.state == "ACCEPTED"

            # Exact full HTLC funding (expiry_height=850_100 -> H_force = 850_100 - 40 - 24 = 850_036)
            srv.state.accept_hold_htlcs(
                ph_1,
                [
                    {
                        "chan_id": "1000001",
                        "htlc_index": 1,
                        "amt_msat": str(expected_msat),
                        "accept_height": 850_000,
                        "expiry_height": 850_100,
                        "state": "ACCEPTED",
                    }
                ],
            )
            # Check long 6h settlement_deadline guard
            snap_acc = adapter.lookup_hold_invoice(ph_1)
            with pytest.raises(HoldInvoiceDurationError):
                check_hold_invoice_action(
                    snap_acc,
                    btc_height=850_010,
                    now_ts=accepted_at + 10,
                    settlement_deadline=accepted_at + 6 * 3600,
                    accepted_at=accepted_at,
                )

            # One block BEFORE H_force -> WAIT with full coverage
            dec_wait, snap_wait = adapter.process_hold_invoice(
                ph_1,
                preimage=preimage_1,
                btc_height=850_035,
                now_ts=accepted_at + 60,
                settlement_deadline=deadline,
                accepted_at=accepted_at,
            )
            assert dec_wait.action == HoldInvoiceAction.WAIT
            assert dec_wait.coverage_msat == expected_msat
            assert dec_wait.force_settle_height == 850_036
            assert dec_wait.blocks_until_force_settle == 1
            assert snap_wait.state == "ACCEPTED"

            # At btc_height == H_force (850_036) -> auto-SettleInvoice(preimage) -> SETTLED!
            dec_settle, snap_settled = adapter.process_hold_invoice(
                ph_1,
                preimage=preimage_1,
                btc_height=850_036,
                now_ts=accepted_at + 120,
                settlement_deadline=deadline,
                accepted_at=accepted_at,
            )
            assert dec_settle.action == HoldInvoiceAction.SETTLE
            assert dec_settle.reason == "btc_height_reached_force_settle_boundary"
            assert snap_settled.state == "SETTLED"
            assert preimage_1 in srv.state.settle_calls

            # --- Lifecycle 2: OPEN -> ACCEPTED -> CANCELLED (on Ergo refund) ---
            ph_2 = sha256(b"hold-lifecycle-2-cancel")
            adapter.add_hold_invoice(ph_2, amount_msat=50_000_000, expiry_sec=1800)
            srv.state.accept_hold_htlcs(
                ph_2,
                [
                    {
                        "chan_id": "1000001",
                        "htlc_index": 2,
                        "amt_msat": "50000000",
                        "accept_height": 850_000,
                        "expiry_height": 850_120,
                        "state": "ACCEPTED",
                    }
                ],
            )
            dec_cancel, snap_cancelled = adapter.process_hold_invoice(
                ph_2,
                preimage=None,
                btc_height=850_010,
                now_ts=accepted_at + 300,
                settlement_deadline=deadline,
                cancel_requested=True,
                accepted_at=accepted_at,
            )
            assert dec_cancel.action == HoldInvoiceAction.CANCEL
            assert snap_cancelled.state == "CANCELLED"
            assert ph_2 in srv.state.cancel_calls

            # --- Lifecycle 3: settlement_deadline trigger & early_release trigger ---
            preimage_3 = sha256(b"hold-lifecycle-3-deadline")
            ph_3 = sha256(preimage_3)
            adapter.add_hold_invoice(ph_3, amount_msat=25_000_000, expiry_sec=1800)
            srv.state.accept_hold_htlcs(
                ph_3,
                [
                    {
                        "chan_id": "1000001",
                        "htlc_index": 3,
                        "amt_msat": "25000000",
                        "accept_height": 850_000,
                        "expiry_height": 850_150,
                        "state": "ACCEPTED",
                    }
                ],
            )
            dec_dl, snap_dl = adapter.process_hold_invoice(
                ph_3,
                preimage=preimage_3,
                btc_height=850_005,  # well before H_force=850_086
                now_ts=deadline,     # reached settlement_deadline!
                settlement_deadline=deadline,
                accepted_at=accepted_at,
            )
            assert dec_dl.action == HoldInvoiceAction.SETTLE
            assert dec_dl.reason == "settlement_deadline_reached"
            assert snap_dl.state == "SETTLED"
        finally:
            adapter.close()


# ---------------------------------------------------------------------------
# 4. Persist-Before-Send Double-Pay Immunity & Crash Recovery
# ---------------------------------------------------------------------------


def test_crash_mid_payment_blocks_blind_retry_until_track_payment_resolves(tmp_path: Path) -> None:
    debtor, creditor, _ = _mk_keys()
    ts = 1_765_500_000
    state_db = tmp_path / "ln_payments.sqlite3"
    ledger_db = tmp_path / "ledger.sqlite3"
    ledger = ValunLedger(ledger_db)

    with MockLndServer(has_list_accepted_htlcs=True) as srv:
        adapter = LndRestAdapter(srv.base_url, state_db_path=state_db, ledger=ledger)
        try:
            # --- Case A: Socket crash mid-/v2/router/send -> UNKNOWN -> TrackPaymentV2 resolves SUCCEEDED ---
            pre_a = sha256(b"crash-case-a-preimage")
            ph_a = sha256(pre_a)
            desc_a = compute_valun_description_hash("ob-crash-a", 40_000, debtor.pubkey.hex(), creditor.pubkey.hex())
            inv_a = encode_test_bolt11(
                payment_hash=ph_a, timestamp=ts, network="bcrt", amount_sats=40_000, description_hash=desc_a, expiry=1800
            )
            # Replacement invoice for same obligation (different payment_hash!)
            pre_a_rep = sha256(b"crash-case-a-replacement")
            ph_a_rep = sha256(pre_a_rep)
            inv_a_rep = encode_test_bolt11(
                payment_hash=ph_a_rep, timestamp=ts, network="bcrt", amount_sats=40_000, description_hash=desc_a, expiry=1800
            )

            # Server drops socket mid-send while payment actually succeeds in background
            srv.state.script_payment(ph_a, send_mode="DROP_CONNECTION", preimage=pre_a, track_status="SUCCEEDED", use_ndjson=True)

            with pytest.raises(PaymentOutcomeUnknownError) as exc_info:
                adapter.send_payment(
                    inv_a,
                    max_fee_msat=100_000,
                    obligation_id="ob-crash-a",
                    now_ts=ts + 10,
                    expected_amount_sats=40_000,
                    expected_description_hash=desc_a,
                )
            assert exc_info.value.payment_hash == ph_a
            assert srv.state.send_count_for(ph_a) == 1
            # Verify MPP was disabled (max_parts == 1)
            assert srv.state.send_calls[-1]["body"]["max_parts"] == 1

            rec_unknown = adapter.store.get(ph_a)
            assert rec_unknown is not None and rec_unknown.state == PaymentState.UNKNOWN

            # Blind retry of same invoice MUST raise DoublePayPreventionError (without hitting /send!)
            with pytest.raises(DoublePayPreventionError, match="UNKNOWN"):
                adapter.send_payment(inv_a, max_fee_msat=100_000, obligation_id="ob-crash-a", now_ts=ts + 20)
            assert srv.state.send_count_for(ph_a) == 1

            # Replacement invoice for same obligation MUST ALSO raise DoublePayPreventionError!
            with pytest.raises(DoublePayPreventionError, match="replacement"):
                adapter.send_payment(inv_a_rep, max_fee_msat=100_000, obligation_id="ob-crash-a", now_ts=ts + 25)
            assert srv.state.send_count_for(ph_a_rep) == 0

            # Reconcile via TrackPaymentV2 -> definitively SUCCEEDED with verified preimage!
            rec_done = adapter.track_payment(ph_a, now_ts=ts + 30)
            assert rec_done.state == PaymentState.SUCCEEDED
            assert rec_done.preimage == pre_a
            assert verify_preimage(rec_done.preimage, ph_a)

            # Still blocks any duplicate payment after SUCCEEDED
            with pytest.raises(DoublePayPreventionError, match="already SUCCEEDED"):
                adapter.send_payment(inv_a, max_fee_msat=100_000, obligation_id="ob-crash-a", now_ts=ts + 40)

            # --- Case B: HTTP 504 -> UNKNOWN -> TrackPaymentV2 still IN_FLIGHT -> then FAILED -> retry SUCCEEDS ---
            pre_b = sha256(b"crash-case-b-preimage")
            ph_b = sha256(pre_b)
            desc_b = compute_valun_description_hash("ob-crash-b", 20_000, debtor.pubkey.hex(), creditor.pubkey.hex())
            inv_b = encode_test_bolt11(
                payment_hash=ph_b, timestamp=ts, network="bcrt", amount_sats=20_000, description_hash=desc_b, expiry=1800
            )
            srv.state.script_payment(ph_b, send_mode="HTTP_504", preimage=pre_b, track_status="IN_FLIGHT")

            with pytest.raises(PaymentOutcomeUnknownError):
                adapter.send_payment(inv_b, max_fee_msat=50_000, obligation_id="ob-crash-b", now_ts=ts + 10)

            # TrackPaymentV2 returns non-definitive IN_FLIGHT -> stays UNKNOWN and blocks retry!
            with pytest.raises(PaymentOutcomeUnknownError):
                adapter.track_payment(ph_b, now_ts=ts + 20)
            with pytest.raises(DoublePayPreventionError):
                adapter.send_payment(inv_b, max_fee_msat=50_000, obligation_id="ob-crash-b", now_ts=ts + 25)

            # TrackPaymentV2 now returns definitive FAILED -> unlocks safe retry!
            srv.state.set_track_outcome(ph_b, status="FAILED", failure_reason="FAILURE_REASON_NO_ROUTE")
            rec_failed = adapter.track_payment(ph_b, now_ts=ts + 30)
            assert rec_failed.state == PaymentState.FAILED

            # Retry now succeeds cleanly!
            srv.state.script_payment(ph_b, send_mode="SUCCEED", preimage=pre_b, fee_msat=2000, use_ndjson=True)
            rec_retry = adapter.send_payment(inv_b, max_fee_msat=50_000, obligation_id="ob-crash-b", now_ts=ts + 40)
            assert rec_retry.state == PaymentState.SUCCEEDED
            assert rec_retry.attempts == 2
            assert rec_retry.preimage == pre_b
            assert srv.state.send_count_for(ph_b) == 2

            # --- Case C: Forged preimage from buggy/compromised LND refused! ---
            pre_forged = sha256(b"forged-preimage-case")
            ph_forged = sha256(pre_forged)
            inv_forged = encode_test_bolt11(
                payment_hash=ph_forged, timestamp=ts, network="bcrt", amount_sats=5_000, description="forged test", expiry=1800
            )
            srv.state.script_payment(ph_forged, send_mode="FORGED_PREIMAGE", preimage=pre_forged)
            with pytest.raises(PaymentOutcomeUnknownError, match="SHA256"):
                adapter.send_payment(inv_forged, max_fee_msat=10_000, now_ts=ts + 50)
            assert adapter.store.get(ph_forged).state == PaymentState.UNKNOWN  # type: ignore[union-attr]

            # --- Case D: Simulated hard process crash leaving durable WAL row in IN_FLIGHT ---
            pre_hard = sha256(b"hard-crash-inflight")
            ph_hard = sha256(pre_hard)
            inv_hard = encode_test_bolt11(
                payment_hash=ph_hard, timestamp=ts, network="bcrt", amount_sats=15_000, description="hard crash", expiry=1800
            )
            adapter.store.persist_in_flight(ph_hard, 15_000_000, 30_000, inv_hard, obligation_id="ob-hard", now_ts=ts + 60)
            assert adapter.store.get(ph_hard).state == PaymentState.IN_FLIGHT  # type: ignore[union-attr]
        finally:
            adapter.close()

        # Reopen fresh adapter against same SQLite WAL -> auto-recovers IN_FLIGHT to UNKNOWN!
        restarted = LndRestAdapter(srv.base_url, state_db_path=state_db, ledger=ledger)
        try:
            rec_hard = restarted.store.get(ph_hard)
            assert rec_hard is not None and rec_hard.state == PaymentState.UNKNOWN
            with pytest.raises(DoublePayPreventionError):
                restarted.send_payment(inv_hard, max_fee_msat=30_000, obligation_id="ob-hard", now_ts=ts + 70)
            srv.state.set_track_outcome(ph_hard, status="SUCCEEDED", preimage=pre_hard)
            resolved = restarted.track_payment(ph_hard, now_ts=ts + 80)
            assert resolved.state == PaymentState.SUCCEEDED
            assert resolved.preimage == pre_hard
        finally:
            restarted.close()
    ledger.close()


# ---------------------------------------------------------------------------
# 5. V06 Atomic Ergo-HTLC <-> Lightning Submarine Swaps (Forward & Reverse)
# ---------------------------------------------------------------------------


def test_v06_timelock_quantile_predicates_and_quote_windows() -> None:
    # Forward: Q_E(0.001, E) > Q_B(0.999, B) + F_E + G
    assert verify_forward_timelocks(q_e_001_sec=20_000, q_b_999_sec=15_000, f_e_sec=1_399, grace_sec=3600) is True
    assert verify_forward_timelocks(q_e_001_sec=20_000, q_b_999_sec=15_000, f_e_sec=1_400, grace_sec=3600) is False
    assert verify_forward_timelocks(q_e_001_sec=10_000, q_b_999_sec=15_000, f_e_sec=600, grace_sec=3600) is False

    # Reverse: Q_B(0.001, B - D_H) > Q_E(0.999, E) + F_B + G  AND  Q_E(0.001, E) > F_E + G
    assert verify_reverse_timelocks(
        q_b_001_sec=40_000, q_e_999_sec=30_000, q_e_001_sec=10_000, f_b_sec=2_000, f_e_sec=1_200, grace_sec=3600
    ) is True
    # Fail first inequality (boundary ==)
    assert verify_reverse_timelocks(
        q_b_001_sec=35_600, q_e_999_sec=30_000, q_e_001_sec=10_000, f_b_sec=2_000, f_e_sec=1_200, grace_sec=3600
    ) is False
    # Fail second inequality (Q_E(0.001) == F_E + G)
    assert verify_reverse_timelocks(
        q_b_001_sec=40_000, q_e_999_sec=30_000, q_e_001_sec=4_800, f_b_sec=2_000, f_e_sec=1_200, grace_sec=3600
    ) is False

    # IntentV1 & SwapQuote (QuoteV1) Schnorr signatures & TTL bounds
    user, _, provider = _mk_keys()
    ph = sha256(b"quote-test-ph")
    ts = 1_765_500_000
    intent = IntentV1(
        direction=SwapDirection.FORWARD,
        requester_pubkey=user.pubkey,
        erg_amount_nanoerg=100_000_000_000,
        btc_amount_sats=250_000,
        payment_hash=ph,
        created_at=ts,
    ).sign(user)
    assert intent.verify_signature() is True

    assert QuoteV1 is SwapQuote
    quote = SwapQuote(
        intent_id=intent.intent_id(),
        direction=SwapDirection.FORWARD,
        provider_pubkey=provider.pubkey,
        user_pubkey=user.pubkey,
        erg_amount_nanoerg=100_000_000_000,
        btc_amount_sats=250_000,
        fee_sats=1_250,
        payment_hash=ph,
        ergo_timeout_blocks=240,
        btc_timeout_blocks=24,
        quoted_at=ts,
        accept_ttl_sec=30,
        fund_ttl_sec=120,
    ).sign(provider)
    assert quote.verify_signature() is True
    assert quote.accept_deadline == ts + 30

    # Reject accept_ttl_sec > 30 or fund_ttl_sec > 120
    with pytest.raises(SwapQuoteError):
        SwapQuote(
            intent_id=intent.intent_id(),
            direction=SwapDirection.FORWARD,
            provider_pubkey=provider.pubkey,
            user_pubkey=user.pubkey,
            erg_amount_nanoerg=100_000_000_000,
            btc_amount_sats=250_000,
            fee_sats=1_250,
            payment_hash=ph,
            ergo_timeout_blocks=240,
            btc_timeout_blocks=24,
            quoted_at=ts,
            accept_ttl_sec=31,
            fund_ttl_sec=120,
        )
    with pytest.raises(SwapQuoteError):
        SwapQuote(
            intent_id=intent.intent_id(),
            direction=SwapDirection.FORWARD,
            provider_pubkey=provider.pubkey,
            user_pubkey=user.pubkey,
            erg_amount_nanoerg=100_000_000_000,
            btc_amount_sats=250_000,
            fee_sats=1_250,
            payment_hash=ph,
            ergo_timeout_blocks=240,
            btc_timeout_blocks=24,
            quoted_at=ts,
            accept_ttl_sec=30,
            fund_ttl_sec=121,
        )


def test_forward_submarine_swap_collusion_guard_babel_rejection_and_segregated_books() -> None:
    debtor, creditor, provider = _mk_keys()
    ts = 1_765_500_000
    preimage = sha256(b"forward-swap-preimage-1")
    ph = sha256(preimage)
    erg_atoms = 100_000_000_000  # 100 ERG
    btc_sats = 250_000
    desc_hash = compute_valun_description_hash("ob-fwd-1", btc_sats, debtor.pubkey.hex(), creditor.pubkey.hex())
    bolt11 = encode_test_bolt11(
        payment_hash=ph, timestamp=ts, network="bcrt", amount_sats=btc_sats, description_hash=desc_hash, expiry=1800
    )

    ledger = ValunLedger(":memory:")
    ledger.fund_reserve(ERG_ASSET_ID, 500_000_000_000, now_ts=ts)
    ledger.fund_reserve(BTC_SATS_ASSET_ID, 1_000_000, now_ts=ts)

    with MockLndServer(has_list_accepted_htlcs=True) as srv:
        srv.state.script_payment(ph, send_mode="SUCCEED", preimage=preimage, fee_msat=5000)
        lnd = LndRestAdapter(srv.base_url, ledger=ledger)
        sm = SubmarineSwapStateMachine(ledger, lnd, book_role="USER")
        try:
            intent = IntentV1(
                direction=SwapDirection.FORWARD,
                requester_pubkey=debtor.pubkey,
                erg_amount_nanoerg=erg_atoms,
                btc_amount_sats=btc_sats,
                payment_hash=ph,
                created_at=ts,
            ).sign(debtor)
            quote = SwapQuote(
                intent_id=intent.intent_id(),
                direction=SwapDirection.FORWARD,
                provider_pubkey=provider.pubkey,
                user_pubkey=debtor.pubkey,
                erg_amount_nanoerg=erg_atoms,
                btc_amount_sats=btc_sats,
                fee_sats=1_250,
                payment_hash=ph,
                ergo_timeout_blocks=240,
                btc_timeout_blocks=24,
                quoted_at=ts,
            ).sign(provider)

            # Unsigned quote rejected
            unsigned_quote = SwapQuote(
                intent_id=intent.intent_id(),
                direction=SwapDirection.FORWARD,
                provider_pubkey=provider.pubkey,
                user_pubkey=debtor.pubkey,
                erg_amount_nanoerg=erg_atoms,
                btc_amount_sats=btc_sats,
                fee_sats=1_250,
                payment_hash=ph,
                ergo_timeout_blocks=240,
                btc_timeout_blocks=24,
                quoted_at=ts,
            )
            with pytest.raises(SwapQuoteError, match="Schnorr"):
                sm.register_quote(unsigned_quote)

            rec = sm.register_quote(quote)
            sid = rec.swap_id

            # 1. Expired 30s accept window rejected
            with pytest.raises(SwapQuoteError, match="30s"):
                sm.accept_forward_swap(
                    sid,
                    invoice=bolt11,
                    expected_description_hash=desc_hash,
                    now_ts=ts + 31,
                    q_e_001_sec=28_000,
                    q_b_999_sec=18_000,
                    f_e_sec=1_200,
                )

            # 2. Unsafe forward timelock rejected
            with pytest.raises(SwapTimelockError):
                sm.accept_forward_swap(
                    sid,
                    invoice=bolt11,
                    expected_description_hash=desc_hash,
                    now_ts=ts + 10,
                    q_e_001_sec=15_000,
                    q_b_999_sec=18_000,
                    f_e_sec=1_200,
                )

            # 3. Direct-to-creditor collusion guard:
            #    (a) missing discharge agreement -> blocked!
            with pytest.raises(DirectToCreditorBlockedError, match="irrevocable"):
                sm.accept_forward_swap(
                    sid,
                    invoice=bolt11,
                    expected_description_hash=desc_hash,
                    now_ts=ts + 10,
                    q_e_001_sec=28_000,
                    q_b_999_sec=18_000,
                    f_e_sec=1_200,
                    direct_to_creditor=True,
                    discharge_agreement=None,
                )

            #    (b) revocable (irrevocable=False) agreement -> blocked!
            revocable = CreditorDischargeAgreement(
                swap_id=sid,
                obligation_id="ob-fwd-1",
                payment_hash=ph,
                debtor_pubkey=debtor.pubkey,
                creditor_pubkey=creditor.pubkey,
                amount_sats=btc_sats,
                irrevocable=False,
            ).sign(creditor)
            with pytest.raises(DirectToCreditorBlockedError):
                sm.accept_forward_swap(
                    sid,
                    invoice=bolt11,
                    expected_description_hash=desc_hash,
                    now_ts=ts + 10,
                    q_e_001_sec=28_000,
                    q_b_999_sec=18_000,
                    f_e_sec=1_200,
                    direct_to_creditor=True,
                    discharge_agreement=revocable,
                )

            #    (c) forged signature (wrong key) -> blocked!
            forged_agree = CreditorDischargeAgreement(
                swap_id=sid,
                obligation_id="ob-fwd-1",
                payment_hash=ph,
                debtor_pubkey=debtor.pubkey,
                creditor_pubkey=creditor.pubkey,
                amount_sats=btc_sats,
                irrevocable=True,
                creditor_signature=debtor.sign(sha256(b"fake")),
            )
            with pytest.raises(DirectToCreditorBlockedError):
                sm.accept_forward_swap(
                    sid,
                    invoice=bolt11,
                    expected_description_hash=desc_hash,
                    now_ts=ts + 10,
                    q_e_001_sec=28_000,
                    q_b_999_sec=18_000,
                    f_e_sec=1_200,
                    direct_to_creditor=True,
                    discharge_agreement=forged_agree,
                )

            #    (d) valid creditor-signed irrevocable preimage=discharge agreement -> accepted!
            valid_agree = CreditorDischargeAgreement(
                swap_id=sid,
                obligation_id="ob-fwd-1",
                payment_hash=ph,
                debtor_pubkey=debtor.pubkey,
                creditor_pubkey=creditor.pubkey,
                amount_sats=btc_sats,
                irrevocable=True,
            ).sign(creditor)
            rec = sm.accept_forward_swap(
                sid,
                invoice=bolt11,
                expected_description_hash=desc_hash,
                now_ts=ts + 15,
                q_e_001_sec=28_000,
                q_b_999_sec=18_000,
                f_e_sec=1_200,
                direct_to_creditor=True,
                discharge_agreement=valid_agree,
            )
            assert rec.state == SwapState.ACCEPTED
            assert rec.fund_deadline == ts + 15 + 120

            # 4. Expired 120s fund window rejected
            htlc_box = sha256(b"ergo-fwd-htlc-box-1").hex()
            with pytest.raises(SwapQuoteError, match="120s"):
                sm.lock_forward_ergo_htlc(
                    sid,
                    ergo_htlc_box_id=htlc_box,
                    ergo_timeout_height=1_500_240,
                    fee_inputs=_good_erg_fee_inputs(),
                    now_ts=ts + 15 + 121,
                )

            # 5. Babel Fees rejected on Ergo HTLC lock!
            babel_fee = ErgoFeeInputs(
                erg_box_ids=(sha256(b"babel-box").hex(),),
                fee_nanoerg=2_000_000,
                uses_babel_fees=True,
            )
            with pytest.raises(BabelFeeForbiddenError, match="Babel Fees"):
                sm.lock_forward_ergo_htlc(
                    sid,
                    ergo_htlc_box_id=htlc_box,
                    ergo_timeout_height=1_500_240,
                    fee_inputs=babel_fee,
                    now_ts=ts + 40,
                )

            # Lock with independent ERG fee inputs succeeds
            rec = sm.lock_forward_ergo_htlc(
                sid,
                ergo_htlc_box_id=htlc_box,
                ergo_timeout_height=1_500_240,
                fee_inputs=_good_erg_fee_inputs(),
                now_ts=ts + 40,
            )
            assert rec.state == SwapState.ERGO_HTLC_LOCKED

            # 6. Execute LN payment -> preimage revealed!
            rec, pay_rec = sm.execute_forward_ln_payment(sid, max_fee_msat=200_000, now_ts=ts + 50)
            assert rec.state == SwapState.LN_PAID
            assert pay_rec.state == PaymentState.SUCCEEDED
            assert rec.preimage == preimage

            # 7. Babel Fees rejected on HTLC claim, and forged preimage rejected!
            with pytest.raises(BabelFeeForbiddenError):
                sm.claim_forward_ergo_htlc(sid, preimage=preimage, fee_inputs=babel_fee, now_ts=ts + 60)
            with pytest.raises(SwapSecurityError, match="invalid preimage"):
                sm.claim_forward_ergo_htlc(
                    sid, preimage=sha256(b"wrong"), fee_inputs=_good_erg_fee_inputs(), now_ts=ts + 60
                )

            # 8. Claim with independent ERG fee inputs -> COMPLETED + segregated ERG & BTC_SATS books!
            erg_before = ledger.reserve_balance(ERG_ASSET_ID)
            btc_before = ledger.reserve_balance(BTC_SATS_ASSET_ID)
            rec = sm.claim_forward_ergo_htlc(
                sid, preimage=preimage, fee_inputs=_good_erg_fee_inputs(), now_ts=ts + 60
            )
            assert rec.state == SwapState.COMPLETED
            assert len(rec.ledger_journal_ids) == 2

            assert ledger.reserve_balance(ERG_ASSET_ID) == erg_before - erg_atoms
            assert ledger.reserve_balance(BTC_SATS_ASSET_ID) == btc_before + btc_sats

            # Verify both segregated journal entries share ref_id=f"swap:{sid.hex()}" and each is single-asset!
            for jid in rec.ledger_journal_ids:
                jrow = ledger._conn.execute("SELECT * FROM journal WHERE journal_id = ?", (jid,)).fetchone()
                assert jrow["ref_id"] == f"swap:{sid.hex()}"
                assets = {
                    r["asset_id"]
                    for r in ledger._conn.execute(
                        "SELECT asset_id FROM postings WHERE journal_id = ?", (jid,)
                    ).fetchall()
                }
                assert len(assets) == 1  # strictly single-asset book!

            # Verify cross-asset posting is impossible on ValunLedger
            with pytest.raises(ConservationError):
                ledger.post_journal_entry(
                    event_type="ILLEGAL_CROSS_ASSET",
                    ref_id="bad",
                    memo="cross asset attempt",
                    postings=(
                        PostingSpec(f"reserve:{ERG_ASSET_ID}", ERG_ASSET_ID, -1000),
                        PostingSpec(f"reserve:{BTC_SATS_ASSET_ID}", BTC_SATS_ASSET_ID, 1000),
                    ),
                    now_ts=ts + 70,
                )

            audit = ledger.verify_integrity()
            assert audit["ok"] is True, audit["errors"]
        finally:
            lnd.close()
            ledger.close()


def test_forward_swap_refund_rejects_babel_fees_and_early_refund() -> None:
    debtor, creditor, provider = _mk_keys()
    ts = 1_765_500_000
    preimage = sha256(b"forward-refund-preimage")
    ph = sha256(preimage)
    desc_hash = compute_valun_description_hash("ob-ref-1", 50_000, debtor.pubkey.hex(), creditor.pubkey.hex())
    bolt11 = encode_test_bolt11(
        payment_hash=ph, timestamp=ts, network="bcrt", amount_sats=50_000, description_hash=desc_hash, expiry=1800
    )

    ledger = ValunLedger(":memory:")
    with MockLndServer(has_list_accepted_htlcs=True) as srv:
        srv.state.script_payment(ph, send_mode="FAIL", failure_reason="FAILURE_REASON_NO_ROUTE")
        lnd = LndRestAdapter(srv.base_url, ledger=ledger)
        sm = SubmarineSwapStateMachine(ledger, lnd)
        try:
            intent = IntentV1(
                direction=SwapDirection.FORWARD,
                requester_pubkey=debtor.pubkey,
                erg_amount_nanoerg=20_000_000_000,
                btc_amount_sats=50_000,
                payment_hash=ph,
                created_at=ts,
            ).sign(debtor)
            quote = SwapQuote(
                intent_id=intent.intent_id(),
                direction=SwapDirection.FORWARD,
                provider_pubkey=provider.pubkey,
                user_pubkey=debtor.pubkey,
                erg_amount_nanoerg=20_000_000_000,
                btc_amount_sats=50_000,
                fee_sats=250,
                payment_hash=ph,
                ergo_timeout_blocks=240,
                btc_timeout_blocks=24,
                quoted_at=ts,
            ).sign(provider)
            sid = sm.register_quote(quote).swap_id
            sm.accept_forward_swap(
                sid,
                invoice=bolt11,
                expected_description_hash=desc_hash,
                now_ts=ts + 5,
                q_e_001_sec=28_000,
                q_b_999_sec=18_000,
                f_e_sec=1_200,
                direct_to_creditor=False,
            )
            sm.lock_forward_ergo_htlc(
                sid,
                ergo_htlc_box_id=sha256(b"fwd-ref-box").hex(),
                ergo_timeout_height=1_500_240,
                fee_inputs=_good_erg_fee_inputs(),
                now_ts=ts + 20,
            )
            rec, pay_rec = sm.execute_forward_ln_payment(sid, max_fee_msat=50_000, now_ts=ts + 30)
            assert pay_rec.state == PaymentState.FAILED
            assert rec.state == SwapState.ERGO_HTLC_LOCKED

            # Early refund blocked
            with pytest.raises(SwapTimelockError, match="not yet reached"):
                sm.refund_forward_ergo_htlc(sid, ergo_height=1_500_239, fee_inputs=_good_erg_fee_inputs())

            # Babel Fees recovery rejected!
            with pytest.raises(BabelFeeForbiddenError, match="Babel Fees"):
                sm.refund_forward_ergo_htlc(
                    sid,
                    ergo_height=1_500_240,
                    fee_inputs=ErgoFeeInputs(erg_box_ids=(sha256(b"b").hex(),), fee_nanoerg=2_000_000, uses_babel_fees=True),
                )

            # Empty ERG fee boxes or dust fee rejected!
            with pytest.raises(BabelFeeForbiddenError):
                sm.refund_forward_ergo_htlc(
                    sid,
                    ergo_height=1_500_240,
                    fee_inputs=ErgoFeeInputs(erg_box_ids=(), fee_nanoerg=2_000_000, uses_babel_fees=False),
                )
            with pytest.raises(BabelFeeForbiddenError):
                sm.refund_forward_ergo_htlc(
                    sid,
                    ergo_height=1_500_240,
                    fee_inputs=ErgoFeeInputs(
                        erg_box_ids=(sha256(b"x").hex(),),
                        fee_nanoerg=MIN_ERGO_TX_FEE_NANOERG - 1,
                        uses_babel_fees=False,
                    ),
                )

            # Independent ERG fee inputs at timeout -> REFUNDED!
            rec = sm.refund_forward_ergo_htlc(sid, ergo_height=1_500_240, fee_inputs=_good_erg_fee_inputs())
            assert rec.state == SwapState.REFUNDED
        finally:
            lnd.close()
            ledger.close()


def test_reverse_submarine_swap_hold_invoice_complete_and_cancel_lifecycles() -> None:
    user, _, provider = _mk_keys()
    ts = 1_765_500_000
    erg_atoms = 80_000_000_000  # 80 ERG
    btc_sats = 200_000

    # Fail-closed check: Reverse swap quote registration MUST fail if node lacks list_accepted_htlcs!
    ledger_fail = ValunLedger(":memory:")
    with MockLndServer(has_list_accepted_htlcs=False) as srv_no_cap:
        lnd_no_cap = LndRestAdapter(srv_no_cap.base_url)
        sm_no_cap = SubmarineSwapStateMachine(ledger_fail, lnd_no_cap)
        try:
            ph_nc = sha256(b"no-cap-rev")
            q_nc = SwapQuote(
                intent_id=sha256(b"intent-nc"),
                direction=SwapDirection.REVERSE,
                provider_pubkey=provider.pubkey,
                user_pubkey=user.pubkey,
                erg_amount_nanoerg=erg_atoms,
                btc_amount_sats=btc_sats,
                fee_sats=1_000,
                payment_hash=ph_nc,
                ergo_timeout_blocks=120,
                btc_timeout_blocks=144,
                quoted_at=ts,
            ).sign(provider)
            with pytest.raises(LightningCapabilityError, match="list_accepted_htlcs"):
                sm_no_cap.register_quote(q_nc)
        finally:
            lnd_no_cap.close()
            ledger_fail.close()

    # Full Reverse Swap: (A) Happy Path -> COMPLETED + segregated books, (B) Timeout -> Ergo refund + Hold CANCELLED
    ledger = ValunLedger(":memory:")
    ledger.fund_reserve(ERG_ASSET_ID, 200_000_000_000, now_ts=ts)
    ledger.fund_reserve(BTC_SATS_ASSET_ID, 500_000, now_ts=ts)

    with MockLndServer(has_list_accepted_htlcs=True, block_height=850_000) as srv:
        lnd = LndRestAdapter(srv.base_url, ledger=ledger)
        sm = SubmarineSwapStateMachine(ledger, lnd, book_role="USER")
        try:
            # --- (A) Happy Path: LN Hold Invoice ACCEPTED -> Ergo HTLC Locked -> Claim + Settle -> COMPLETED ---
            pre_rev = sha256(b"reverse-swap-happy-preimage")
            ph_rev = sha256(pre_rev)
            desc_rev = compute_valun_description_hash("rev-1", btc_sats, user.pubkey.hex(), provider.pubkey.hex())
            q_rev = SwapQuote(
                intent_id=sha256(b"intent-rev-1"),
                direction=SwapDirection.REVERSE,
                provider_pubkey=provider.pubkey,
                user_pubkey=user.pubkey,
                erg_amount_nanoerg=erg_atoms,
                btc_amount_sats=btc_sats,
                fee_sats=1_000,
                payment_hash=ph_rev,
                ergo_timeout_blocks=120,
                btc_timeout_blocks=144,
                quoted_at=ts,
            ).sign(provider)
            sid = sm.register_quote(q_rev).swap_id

            # Unsafe reverse timelocks rejected
            with pytest.raises(SwapTimelockError):
                sm.accept_reverse_swap(
                    sid,
                    description_hash=desc_rev,
                    now_ts=ts + 10,
                    q_b_001_sec=20_000,
                    q_e_999_sec=25_000,
                    q_e_001_sec=10_000,
                    f_b_sec=2_000,
                    f_e_sec=1_200,
                )

            rec = sm.accept_reverse_swap(
                sid,
                description_hash=desc_rev,
                now_ts=ts + 10,
                q_b_001_sec=45_000,
                q_e_999_sec=30_000,
                q_e_001_sec=10_000,
                f_b_sec=2_000,
                f_e_sec=1_200,
            )
            assert rec.state == SwapState.ACCEPTED
            assert rec.hold_invoice is not None and rec.hold_invoice.state == "OPEN"

            # Before payer funds hold invoice -> coverage is 0, confirm fails!
            with pytest.raises(SwapSecurityError, match="zero effective coverage"):
                sm.confirm_reverse_hold_accepted(
                    sid, btc_height=850_000, now_ts=ts + 20, settlement_deadline=ts + 1500
                )

            # Payer routes exact full HTLC (expiry_height=850_144 -> H_force = 850_080)
            srv.state.accept_hold_htlcs(
                ph_rev,
                [
                    {
                        "chan_id": "1000001",
                        "htlc_index": 10,
                        "amt_msat": str(btc_sats * 1000),
                        "accept_height": 850_000,
                        "expiry_height": 850_144,
                        "state": "ACCEPTED",
                    }
                ],
            )
            rec, dec_acc = sm.confirm_reverse_hold_accepted(
                sid, btc_height=850_000, now_ts=ts + 30, settlement_deadline=ts + 1500
            )
            assert rec.state == SwapState.LN_HOLD_ACCEPTED
            assert dec_acc.coverage_msat == btc_sats * 1000
            assert rec.force_settle_height == 850_080

            # Lock Ergo HTLC (blocked if btc_height already >= H_force!)
            with pytest.raises(SwapTimelockError, match="H_force"):
                sm.lock_reverse_ergo_htlc(
                    sid,
                    ergo_htlc_box_id=sha256(b"rev-htlc-1").hex(),
                    ergo_timeout_height=1_500_120,
                    fee_inputs=_good_erg_fee_inputs(),
                    btc_height=850_080,
                )

            rec = sm.lock_reverse_ergo_htlc(
                sid,
                ergo_htlc_box_id=sha256(b"rev-htlc-1").hex(),
                ergo_timeout_height=1_500_120,
                fee_inputs=_good_erg_fee_inputs(),
                btc_height=850_005,
            )
            assert rec.state == SwapState.ERGO_HTLC_LOCKED

            # Babel Fees blocked on reverse Ergo HTLC claim!
            with pytest.raises(BabelFeeForbiddenError):
                sm.claim_reverse_ergo_and_settle_hold(
                    sid,
                    preimage=pre_rev,
                    fee_inputs=ErgoFeeInputs(erg_box_ids=(sha256(b"bb").hex(),), fee_nanoerg=2_000_000, uses_babel_fees=True),
                    btc_height=850_010,
                    now_ts=ts + 90,
                    settlement_deadline=ts + 1500,
                )

            # Claim Ergo HTLC & settle hold invoice -> segregated BTC_SATS disposal & ERG acquisition!
            erg_before = ledger.reserve_balance(ERG_ASSET_ID)
            btc_before = ledger.reserve_balance(BTC_SATS_ASSET_ID)
            rec, dec_settled = sm.claim_reverse_ergo_and_settle_hold(
                sid,
                preimage=pre_rev,
                fee_inputs=_good_erg_fee_inputs(),
                btc_height=850_010,
                now_ts=ts + 90,
                settlement_deadline=ts + 1500,
                early_release=True,
            )
            assert rec.state == SwapState.COMPLETED
            assert dec_settled.action == HoldInvoiceAction.SETTLE
            assert rec.hold_invoice is not None and rec.hold_invoice.state == "SETTLED"
            assert ledger.reserve_balance(ERG_ASSET_ID) == erg_before + erg_atoms
            assert ledger.reserve_balance(BTC_SATS_ASSET_ID) == btc_before - btc_sats

            # --- (B) Refund & Hold Invoice Cancel Path: Ergo HTLC expires -> Refund + Cancel -> CANCELLED ---
            ph_cancel = sha256(b"reverse-swap-cancel-ph")
            desc_cancel = compute_valun_description_hash("rev-2", btc_sats, user.pubkey.hex(), provider.pubkey.hex())
            q_cancel = SwapQuote(
                intent_id=sha256(b"intent-rev-2"),
                direction=SwapDirection.REVERSE,
                provider_pubkey=provider.pubkey,
                user_pubkey=user.pubkey,
                erg_amount_nanoerg=erg_atoms,
                btc_amount_sats=btc_sats,
                fee_sats=1_000,
                payment_hash=ph_cancel,
                ergo_timeout_blocks=120,
                btc_timeout_blocks=144,
                quoted_at=ts + 200,
            ).sign(provider)
            sid2 = sm.register_quote(q_cancel).swap_id
            sm.accept_reverse_swap(
                sid2,
                description_hash=desc_cancel,
                now_ts=ts + 210,
                q_b_001_sec=45_000,
                q_e_999_sec=30_000,
                q_e_001_sec=10_000,
                f_b_sec=2_000,
                f_e_sec=1_200,
            )
            srv.state.accept_hold_htlcs(
                ph_cancel,
                [
                    {
                        "chan_id": "1000001",
                        "htlc_index": 11,
                        "amt_msat": str(btc_sats * 1000),
                        "accept_height": 850_010,
                        "expiry_height": 850_154,
                        "state": "ACCEPTED",
                    }
                ],
            )
            sm.confirm_reverse_hold_accepted(
                sid2, btc_height=850_010, now_ts=ts + 220, settlement_deadline=ts + 1700
            )
            sm.lock_reverse_ergo_htlc(
                sid2,
                ergo_htlc_box_id=sha256(b"rev-htlc-2").hex(),
                ergo_timeout_height=1_500_300,
                fee_inputs=_good_erg_fee_inputs(),
                btc_height=850_012,
            )

            # Babel Fees blocked on reverse Ergo HTLC refund recovery!
            with pytest.raises(BabelFeeForbiddenError):
                sm.refund_reverse_ergo_and_cancel_hold(
                    sid2,
                    ergo_height=1_500_300,
                    fee_inputs=ErgoFeeInputs(erg_box_ids=(sha256(b"bf").hex(),), fee_nanoerg=2_000_000, uses_babel_fees=True),
                    btc_height=850_020,
                    now_ts=ts + 500,
                    settlement_deadline=ts + 1700,
                )

            rec2, dec_cancel = sm.refund_reverse_ergo_and_cancel_hold(
                sid2,
                ergo_height=1_500_300,
                fee_inputs=_good_erg_fee_inputs(),
                btc_height=850_020,
                now_ts=ts + 500,
                settlement_deadline=ts + 1700,
            )
            assert rec2.state == SwapState.CANCELLED
            assert dec_cancel.action == HoldInvoiceAction.CANCEL
            assert rec2.hold_invoice is not None and rec2.hold_invoice.state == "CANCELLED"
            assert ph_cancel in srv.state.cancel_calls

            audit = ledger.verify_integrity()
            assert audit["ok"] is True, audit["errors"]
        finally:
            lnd.close()
            ledger.close()


# ---------------------------------------------------------------------------
# 6. Exact V06 Liquidity Make-vs-Buy & Imbalance Cliff Economics
# ---------------------------------------------------------------------------


def test_v06_liquidity_make_vs_buy_exact_breakeven_and_imbalance_cliff() -> None:
    # 1. Exact $100,000/mo benchmark (avg_ticket_usd=250, inventory_days=2)
    cmp_100k = compare_external_vs_own_liquidity(100_000, avg_ticket_usd=250, inventory_days=2)

    # Exact rational break-even: $1,200,000 / 121 = $9,917.35537... -> $9,917.36/mo
    assert cmp_100k.breakeven_volume_usd == Fraction(1_200_000, 121)
    assert cmp_100k.breakeven_volume_usd_2dp == Decimal("9917.36")
    # Whole-ticket break-even: ceil(9917.36 / 250) = 40 tickets = $10,000
    assert cmp_100k.whole_ticket_breakeven_count == 40
    assert cmp_100k.whole_ticket_breakeven_usd == Fraction(10_000, 1)
    assert cmp_100k.whole_ticket_breakeven_usd_2dp == Decimal("10000.00")

    # $100,000/mo drops 64 bp ($640.00) -> 27.67 bp ($276.67)
    assert cmp_100k.external_effective_bps == Fraction(64, 1)
    assert cmp_100k.external_effective_bps_2dp == Decimal("64.00")
    assert cmp_100k.external_monthly_cost_usd == Fraction(640, 1)
    assert cmp_100k.external_monthly_cost_usd_2dp == Decimal("640.00")

    assert cmp_100k.own_effective_bps == Fraction(83, 3)
    assert cmp_100k.own_effective_bps_2dp == Decimal("27.67")
    assert cmp_100k.own_monthly_cost_usd == Fraction(830, 3)
    assert cmp_100k.own_monthly_cost_usd_2dp == Decimal("276.67")
    assert cmp_100k.monthly_savings_usd == Fraction(1090, 3)
    assert cmp_100k.recommendation == "OWN_LIQUIDITY"

    # Directional imbalance cliff: d_critical = 141 / 10 = 14.1 days
    assert cmp_100k.d_critical_days == Fraction(141, 10)
    assert cmp_100k.d_critical_days_1dp == Decimal("14.1")
    assert cmp_100k.above_imbalance_cliff is False

    # 2. Exact equality AT mathematical break-even volume
    at_be = compare_external_vs_own_liquidity(Fraction(1_200_000, 121), avg_ticket_usd=250, inventory_days=2)
    assert at_be.external_monthly_cost_usd == at_be.own_monthly_cost_usd
    assert at_be.monthly_savings_usd == 0

    # 3. 39 whole tickets ($9,750) -> EXTERNAL_LIQUIDITY; 40 whole tickets ($10,000) -> OWN_LIQUIDITY
    below_wt = compare_external_vs_own_liquidity(9_750, avg_ticket_usd=250, inventory_days=2)
    assert below_wt.recommendation == "EXTERNAL_LIQUIDITY"
    assert below_wt.monthly_savings_usd < 0

    at_wt = compare_external_vs_own_liquidity(10_000, avg_ticket_usd=250, inventory_days=2)
    assert at_wt.recommendation == "OWN_LIQUIDITY"
    assert at_wt.monthly_savings_usd > 0

    # 4. Directional imbalance cliff behavior at d = 14.0, 14.1, and 15.0 days
    just_below_cliff = compare_external_vs_own_liquidity(100_000, avg_ticket_usd=250, inventory_days=14.0)
    assert just_below_cliff.above_imbalance_cliff is False
    assert just_below_cliff.breakeven_volume_usd == Fraction(1_200_000, 1)  # $1.2M/mo!
    assert just_below_cliff.recommendation == "EXTERNAL_LIQUIDITY"

    at_cliff = compare_external_vs_own_liquidity(10_000_000, avg_ticket_usd=250, inventory_days=14.1)
    assert at_cliff.above_imbalance_cliff is True
    assert at_cliff.breakeven_volume_usd is None
    assert at_cliff.whole_ticket_breakeven_usd is None
    assert at_cliff.own_monthly_cost_usd - at_cliff.external_monthly_cost_usd == Fraction(40, 1)
    assert at_cliff.recommendation == "EXTERNAL_LIQUIDITY"

    past_cliff = compare_external_vs_own_liquidity(10_000_000, avg_ticket_usd=250, inventory_days=15)
    assert past_cliff.above_imbalance_cliff is True
    assert past_cliff.breakeven_volume_usd is None
    assert past_cliff.recommendation == "EXTERNAL_LIQUIDITY"

    # Serialization audit view
    d = cmp_100k.to_dict()
    assert d["breakeven_volume_usd"] == "9917.36"
    assert d["whole_ticket_breakeven_usd"] == "10000.00"
    assert d["external_effective_bps"] == "64.00"
    assert d["own_effective_bps"] == "27.67"
    assert d["d_critical_days"] == "14.1"


def test_forward_swap_crash_mid_payment_blocks_refund_until_reconciled_and_provider_books() -> None:
    debtor, creditor, provider = _mk_keys()
    ts = 1_765_500_000
    preimage = sha256(b"fwd-crash-reconcile-preimage")
    ph = sha256(preimage)
    erg_atoms = 40_000_000_000
    btc_sats = 100_000
    desc_hash = compute_valun_description_hash("ob-crash-fwd", btc_sats, debtor.pubkey.hex(), creditor.pubkey.hex())
    bolt11 = encode_test_bolt11(
        payment_hash=ph, timestamp=ts, network="bcrt", amount_sats=btc_sats, description_hash=desc_hash, expiry=1800
    )

    ledger = ValunLedger(":memory:")
    ledger.fund_reserve(ERG_ASSET_ID, 500_000_000_000, now_ts=ts)
    ledger.fund_reserve(BTC_SATS_ASSET_ID, 500_000, now_ts=ts)

    with MockLndServer(has_list_accepted_htlcs=True) as srv:
        srv.state.script_payment(ph, send_mode="DROP_CONNECTION", preimage=preimage, track_status="SUCCEEDED")
        lnd = LndRestAdapter(srv.base_url, ledger=ledger)
        sm = SubmarineSwapStateMachine(ledger, lnd, book_role="PROVIDER")
        try:
            quote = SwapQuote(
                intent_id=sha256(b"intent-crash-fwd"),
                direction=SwapDirection.FORWARD,
                provider_pubkey=provider.pubkey,
                user_pubkey=debtor.pubkey,
                erg_amount_nanoerg=erg_atoms,
                btc_amount_sats=btc_sats,
                fee_sats=500,
                payment_hash=ph,
                ergo_timeout_blocks=240,
                btc_timeout_blocks=24,
                quoted_at=ts,
            ).sign(provider)
            sid = sm.register_quote(quote).swap_id

            # Mismatched BOLT11 payment_hash rejected
            wrong_bolt11 = encode_test_bolt11(
                payment_hash=sha256(b"other"), timestamp=ts, network="bcrt", amount_sats=btc_sats, description_hash=desc_hash, expiry=1800
            )
            with pytest.raises(Bolt11ValidationError, match="payment_hash"):
                sm.accept_forward_swap(
                    sid, invoice=wrong_bolt11, expected_description_hash=desc_hash, now_ts=ts + 5,
                    q_e_001_sec=28_000, q_b_999_sec=18_000, f_e_sec=1_200
                )

            sm.accept_forward_swap(
                sid, invoice=bolt11, expected_description_hash=desc_hash, now_ts=ts + 5,
                q_e_001_sec=28_000, q_b_999_sec=18_000, f_e_sec=1_200
            )
            sm.lock_forward_ergo_htlc(
                sid, ergo_htlc_box_id=sha256(b"crash-box").hex(), ergo_timeout_height=1_500_240,
                fee_inputs=_good_erg_fee_inputs(), now_ts=ts + 20
            )

            # Mid-payment crash puts swap in LN_PAYING (UNKNOWN)
            with pytest.raises(PaymentOutcomeUnknownError):
                sm.execute_forward_ln_payment(sid, max_fee_msat=100_000, now_ts=ts + 30)
            assert sm.get_swap(sid).state == SwapState.LN_PAYING

            # Cannot refund while LN_PAYING is UNKNOWN!
            with pytest.raises(Exception):
                sm.refund_forward_ergo_htlc(sid, ergo_height=1_500_300, fee_inputs=_good_erg_fee_inputs())

            # Reconcile via TrackPaymentV2 -> LN_PAID -> Claim -> PROVIDER acquires ERG, disposes BTC_SATS!
            rec, pay_rec = sm.reconcile_forward_ln_payment(sid, now_ts=ts + 40)
            assert rec.state == SwapState.LN_PAID
            assert pay_rec.preimage == preimage

            erg_before = ledger.reserve_balance(ERG_ASSET_ID)
            btc_before = ledger.reserve_balance(BTC_SATS_ASSET_ID)
            sm.claim_forward_ergo_htlc(sid, preimage=preimage, fee_inputs=_good_erg_fee_inputs(), now_ts=ts + 50)
            assert ledger.reserve_balance(ERG_ASSET_ID) == erg_before + erg_atoms
            assert ledger.reserve_balance(BTC_SATS_ASSET_ID) == btc_before - btc_sats
            assert ledger.verify_integrity()["ok"] is True
        finally:
            lnd.close()
            ledger.close()


def test_mainnet_spend_guard_and_multi_htlc_min_force_settle_height() -> None:
    # Multi-HTLC hold invoice uses min(expiry_height) across all accepted HTLCs
    ph = sha256(b"multi-htlc-hold")
    snap = HoldInvoiceSnapshot(
        payment_hash=ph,
        state="ACCEPTED",
        expected_msat=100_000_000,
        htlcs=(
            AcceptedHtlc("c1", 0, 40_000_000, 850_000, 850_150, "ACCEPTED"),
            AcceptedHtlc("c2", 1, 60_000_000, 850_000, 850_090, "ACCEPTED"),
        ),
    )
    assert snap.coverage_msat == 100_000_000
    dec = check_hold_invoice_action(
        snap, btc_height=850_026, now_ts=1_765_500_010, settlement_deadline=1_765_501_000
    )
    # min(850_150, 850_090) - 40 - 24 = 850_026 -> triggers SETTLE!
    assert dec.force_settle_height == 850_026
    assert dec.action == HoldInvoiceAction.SETTLE

    # Mainnet broadcast guard refuses spend when allow_mainnet=False
    with MockLndServer(has_list_accepted_htlcs=True, network="mainnet") as srv:
        adapter = LndRestAdapter(srv.base_url, allow_mainnet=False)
        try:
            caps = adapter.probe_capabilities()
            assert caps.network == "mainnet"
            with pytest.raises(Exception, match="mainnet"):
                adapter.add_hold_invoice(ph, amount_msat=10_000_000)
        finally:
            adapter.close()

