"""End-to-end tests for the V12 Autonomous Smart-Contract Clearing Bank & 3-Stream Economic Engine."""

from __future__ import annotations

import json
import pathlib
import urllib.error
import urllib.request

from valun_core.bank_engine import BankRiskConfig
from valun_core.cbor import blake2b256, domain_hash_cbor
from valun_core.ergo_mainnet import (
    ErgoMainnetClient,
    ErgoMainnetError,
    _B58_ALPHABET,
    btc_address_to_scriptpubkey,
    decode_mainnet_p2pk_address,
    decode_v12_vault_box,
    decode_v13_work_bill_box,
    decode_v14_btc_bill_box,
)
from valun_core.ergo_tx import DEFAULT_TX_FEE_NANOERG, p2pk_ergo_tree_hex
from valun_core.node import ValunNode
from valun_core.schnorr import KeyPair, schnorr_verify
from valun_core.valun_cli import verify_bundled_contracts


def _encode_ergo_p2pk(pubkey33: bytes, *, prefix: int = 0x01) -> str:
    body = bytes([prefix]) + pubkey33
    raw = body + blake2b256(body)[:4]
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    for b in raw:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _http_json(url: str, payload: dict | None = None, accept: str = "application/json") -> tuple[int, dict | str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": accept}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if "json" in resp.headers.get("Content-Type", "") else raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, json.loads(raw)


def test_v12_contracts_vm_proofs_and_mainnet_genesis_bundle() -> None:
    res = verify_bundled_contracts()
    assert res["ok"] is True
    assert res["v12_bank_vault_ergotree_bytes"] == 1041
    assert res["v12_discount_claim_ergotree_bytes"] == 67
    assert res["v12_bank_vm_proofs_passed"] == "12/12"
    assert res["v12_bank_adversarial_rejections"] == 5
    assert res["v13_work_bill_ergotree_bytes"] == 509
    assert res["v13_syndicate_pool_ergotree_bytes"] == 757
    assert res["v13_industrial_vm_proofs_passed"] == "15/15"
    assert res["v13_industrial_adversarial_rejections"] == 7
    assert res["v14_btc_relay_ergotree_bytes"] == 2935
    assert res["v14_btc_bill_ergotree_bytes"] == 3212
    assert res["v14_btc_spv_vm_proofs_passed"] == "86/86"
    assert res["v14_btc_spv_adversarial_rejections"] == 62
    assert res["v15_dark_bill_ergotree_bytes"] == 1960
    assert res["v15_solvency_vault_ergotree_bytes"] == 2031
    assert res["v15_zk_privacy_vm_proofs_passed"] == "155/155"
    assert res["v15_zk_privacy_adversarial_rejections"] == 110
    assert res["v16_dark_bank_ergotree_bytes"] == 3182
    assert res["v16_dark_bank_vm_proofs_passed"] == "122/122"
    assert res["v17_dark_bank_ergotree_bytes"] == 3425
    assert res["v17_batch_bill_ergotree_bytes"] == 1948
    assert res["v17_batch_btc_vm_proofs_passed"] == "144/144"
    assert res["total_ergo6_vm_proofs_passed"] == "1287/1287"
    assert res["all_covenants_within_4096_bytes"] is True
    assert res["all_serialized_boxes_within_4096_bytes"] is True
    assert res["max_serialized_box_bytes"] == 3889

    genesis = json.loads((ROOT / "contracts" / "V12_MAINNET_BANK_GENESIS.json").read_text(encoding="utf-8"))
    assert genesis["status"] == "STAGED_AWAITING_OWNER_COLD_KEY_FUNDING"
    assert genesis["mainnet_funds_spent_nanoerg"] == 0
    assert len(bytes.fromhex(genesis["pinned_r5_tree_hashes_hex"])) == 64


def test_live_autonomous_bank_desks_signatures_revenue_and_circuit_breaker(tmp_path: pathlib.Path) -> None:
    owner = KeyPair.generate()
    bank = KeyPair.generate()
    cfg = BankRiskConfig(
        reserve_balance_nanoerg=20_000_000_000,
        min_reserve_floor_nanoerg=2_000_000_000,
        max_single_bill_cap_nanoerg=2_000_000_000,
        max_aggregate_exposure_nanoerg=10_000_000_000,
        min_fee_bps=50,
        max_drawdown_cap_nanoerg=500_000_000,
        clearing_toll_bps=10,
    )
    node = ValunNode(
        peer_id="test-v12-bank",
        db_path=tmp_path / "bank.sqlite3",
        owner_pubkey=owner.pubkey,
        bank_keypair=bank,
        host="127.0.0.1",
        port=0,
        ergo_node_url="",
        bank_risk_config=cfg,
        auto_start=True,
    )
    try:
        base = node.endpoint_url

        # 1. GET /bank/status JSON + GET /bank HTML Desk UI
        st, bstat = _http_json(f"{base}/bank/status")
        assert st == 200 and isinstance(bstat, dict)
        assert bstat["ok"] is True
        assert bstat["keys"]["two_key_separation_enforced_in_ergoscript"] is True
        assert bstat["circuit_breaker"]["state"] == "OPEN"
        assert bstat["smart_contracts"]["v12_vm_proofs_passed"] == "12/12"

        st_html, html_body = _http_json(f"{base}/bank", accept="text/html")
        assert st_html == 200 and isinstance(html_body, str)
        assert "Autonomous <em>Smart-Contract Bank.</em>" in html_body
        assert "innerHTML" not in html_body

        # 2. Desk 1: Underwriting (unbacked rejected; work-backed signed + V12 Action 0 blueprint)
        st_u0, u0 = _http_json(
            f"{base}/bank/quote/underwrite",
            {"face_nanoerg": 1_000_000_000, "work_proof_verified": False},
        )
        assert st_u0 == 200 and u0["approved"] is False and u0["quoted_bid_bps"] == 0

        st_u1, u1 = _http_json(
            f"{base}/bank/quote/underwrite",
            {"face_nanoerg": 1_000_000_000, "cap_nanoerg": 1_000_000_000, "blocks_to_maturity": 720, "work_proof_verified": True},
        )
        assert st_u1 == 200 and u1["ok"] is True
        assert u1["quote"]["fee_bps"] == 95
        assert u1["quote"]["fee_nanoerg"] == 9_500_000
        assert u1["ergo_v12_tx_blueprint"]["action"] == 0
        # Verify real Schnorr signature on the quote!
        u_digest = domain_hash_cbor("valun/bank/quote-underwrite/1", u1["quote"])
        assert schnorr_verify(bytes.fromhex(u1["signature_hex"]), u_digest, bank.pubkey)

        # 3. Desk 2: Instant-Liquidity Secondary Discount Desk (0-covered -> NO BID; covered -> 9,850 bps + V12 Action 2)
        st_d0, d0 = _http_json(
            f"{base}/bank/quote/discount",
            {"face_nanoerg": 1_000_000_000, "covered_nanoerg": 0, "blocks_to_maturity": 720},
        )
        assert st_d0 == 200 and d0["approved"] is False and d0["executable_bid_bps"] == 0

        st_d1, d1 = _http_json(
            f"{base}/bank/quote/discount",
            {"face_nanoerg": 1_000_000_000, "covered_nanoerg": 1_000_000_000, "blocks_to_maturity": 720},
        )
        assert st_d1 == 200 and d1["ok"] is True
        assert d1["quote"]["executable_bid_bps"] == 9_850
        assert d1["quote"]["instant_payout_nanoerg"] == 985_000_000
        assert d1["quote"]["bank_spread_nanoerg"] == 15_000_000
        assert d1["quote"]["annualized_yield_bps"] > 50_000  # >500% annualized capital velocity on 1-day covered notes
        assert d1["ergo_v12_tx_blueprint"]["action"] == 2
        d_digest = domain_hash_cbor("valun/bank/quote-discount/1", d1["quote"])
        assert schnorr_verify(bytes.fromhex(d1["signature_hex"]), d_digest, bank.pubkey)

        # 4. Desk 3: Multilateral Clearinghouse Toll Desk (A->B->C->A 60M -> 0 ERG outflow, 60,000 toll)
        st_c, clr = _http_json(
            f"{base}/bank/clear/quote",
            {
                "edges": [
                    {"debtor": "peer-a", "creditor": "peer-b", "amount": 20_000_000},
                    {"debtor": "peer-b", "creditor": "peer-c", "amount": 20_000_000},
                    {"debtor": "peer-c", "creditor": "peer-a", "amount": 20_000_000},
                ]
            },
        )
        assert st_c == 200 and clr["ok"] is True
        assert clr["quote"]["extinguished_nanoerg"] == 60_000_000
        assert clr["quote"]["reserve_erg_moved_nanoerg"] == 0
        assert clr["quote"]["clearing_toll_nanoerg"] == 60_000
        assert clr["ergo_v12_tx_blueprint"]["bank_vault_action"] == 3
        c_digest = domain_hash_cbor("valun/bank/quote-clearing/1", clr["quote"])
        assert schnorr_verify(bytes.fromhex(clr["signature_hex"]), c_digest, bank.pubkey)

        # 5. Single-bill cap enforcement (3.0 ERG > 2.0 ERG max_single_bill_cap -> 400 E_EXCEEDS_SINGLE_CAP)
        st_over, over = _http_json(
            f"{base}/bank/quote/underwrite",
            {"face_nanoerg": 3_000_000_000, "cap_nanoerg": 3_000_000_000, "work_proof_verified": True},
        )
        assert st_over == 400 and over["error"] == "E_EXCEEDS_SINGLE_CAP"

        # 6. Revenue compounding across all 3 streams
        node.bank_engine.record_settled_revenue(desk="UNDERWRITE", action_code=0, principal_nanoerg=1_000_000_000, revenue_nanoerg=9_500_000)
        node.bank_engine.record_settled_revenue(desk="DISCOUNT", action_code=1, principal_nanoerg=985_000_000, revenue_nanoerg=15_000_000)
        after_rev = node.bank_engine.record_settled_revenue(desk="CLEARING", action_code=3, principal_nanoerg=60_000_000, revenue_nanoerg=60_000)
        rev = after_rev["economic_engine"]["revenue_breakdown_nanoerg"]
        assert rev["gross_revenue"] == 24_560_000
        assert after_rev["balance_sheet_nanoerg"]["reserve_equity"] == 20_024_560_000

        # 7. Drawdown Circuit Breaker trips HALTED at cumulative_losses >= max_drawdown_cap -> blocks new risk!
        halted = node.bank_engine.record_settled_revenue(
            desk="UNDERWRITE", action_code=1, principal_nanoerg=500_000_000, revenue_nanoerg=0, loss_nanoerg=500_000_000
        )
        assert halted["circuit_breaker"]["state"] == "HALTED"
        st_h1, h1 = _http_json(
            f"{base}/bank/quote/underwrite",
            {"face_nanoerg": 100_000_000, "work_proof_verified": True},
        )
        assert st_h1 == 400 and h1["error"] == "E_CIRCUIT_BREAKER_HALTED"
        st_h2, h2 = _http_json(
            f"{base}/bank/quote/discount",
            {"face_nanoerg": 100_000_000, "covered_nanoerg": 100_000_000},
        )
        assert st_h2 == 400 and h2["error"] == "E_CIRCUIT_BREAKER_HALTED"
        # Clearing remains allowed during HALTED runoff!
        st_hc, _ = _http_json(
            f"{base}/bank/clear/quote",
            {"edges": [{"debtor": "a", "creditor": "b", "amount": 10}, {"debtor": "b", "creditor": "a", "amount": 10}]},
        )
        assert st_hc == 200
    finally:
        node.stop()


def test_ergo_mainnet_p2pk_decoder_genesis_builder_watchdog_and_endpoints(tmp_path: pathlib.Path) -> None:
    owner_kp = KeyPair.generate()
    bank_kp = KeyPair.generate()
    owner_mainnet_addr = _encode_ergo_p2pk(owner_kp.pubkey, prefix=0x01)
    owner_testnet_addr = _encode_ergo_p2pk(owner_kp.pubkey, prefix=0x11)

    # 1. Strict Mainnet P2PK validation (accepts Mainnet 0x01, rejects Testnet 0x11 & bad checksum)
    assert decode_mainnet_p2pk_address(owner_mainnet_addr) == owner_kp.pubkey
    try:
        decode_mainnet_p2pk_address(owner_testnet_addr)
        raise AssertionError("testnet address must be rejected")
    except ErgoMainnetError as exc:
        assert exc.error_code == "E_NOT_MAINNET_P2PK"

    corrupted = owner_mainnet_addr[:-1] + ("1" if owner_mainnet_addr[-1] != "1" else "2")
    try:
        decode_mainnet_p2pk_address(corrupted)
        raise AssertionError("corrupted checksum must be rejected")
    except ErgoMainnetError as exc:
        assert exc.error_code == "E_BAD_CHECKSUM"

    # 2. Build real EIP-12 & Ergo 6.0.8 Mainnet V12 Genesis TX preserving non-ERG tokens & minting EIP-4 NFT
    client = ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None)
    existing_tok_id = "ab" * 32
    utxo_box_id = "11" * 32
    synthetic_utxos = [
        {
            "boxId": utxo_box_id,
            "transactionId": "22" * 32,
            "index": 0,
            "ergoTree": p2pk_ergo_tree_hex(owner_kp.pubkey),
            "creationHeight": 1_937_700,
            "value": 3_000_000_000,
            "assets": [{"tokenId": existing_tok_id, "amount": 42}],
            "additionalRegisters": {"R4": {"serializedValue": "0e02abcd"}},
        }
    ]
    tx_bundle = client.build_mainnet_v12_genesis_tx(
        owner_address=owner_mainnet_addr,
        bank_hot_pubkey33=bank_kp.pubkey,
        vault_funding_nanoerg=1_000_000_000,
        provided_utxos=synthetic_utxos,
        creation_height=1_937_715,
    )
    assert tx_bundle["ok"] is True
    assert tx_bundle["bank_vault_nft_id"] == utxo_box_id
    assert tx_bundle["summary"]["preserved_non_erg_tokens"] == 1

    # EIP-12 input registers normalized to flat hex strings
    eip12_in0 = tx_bundle["eip12_unsigned_tx"]["inputs"][0]
    assert eip12_in0["additionalRegisters"] == {"R4": "0e02abcd"}
    # Output 0 is V12 vault holding EIP-4 singleton NFT == inputs[0].boxId
    v12_out = tx_bundle["ergo_node_unsigned_tx"]["outputs"][0]
    assert v12_out["assets"] == [{"tokenId": utxo_box_id, "amount": 1}]
    # Output 1 is owner change box preserving ALL non-ERG tokens (zero burn!)
    change_out = tx_bundle["ergo_node_unsigned_tx"]["outputs"][1]
    assert change_out["assets"] == [{"tokenId": existing_tok_id, "amount": 42}]

    # 3. Decode & invariant-check the generated V12 output box directly via watchdog decoder
    fake_live_box = {
        "boxId": "33" * 32,
        "transactionId": "44" * 32,
        "value": v12_out["value"],
        "creationHeight": v12_out["creationHeight"],
        "assets": v12_out["assets"],
        "additionalRegisters": v12_out["additionalRegisters"],
    }
    dec = decode_v12_vault_box(fake_live_box, expected_r5_hex=client.expected_r5_hex)
    assert dec["valid_v12_layout"] is True
    assert dec["invariants_ok"] is True
    assert dec["owner_cold_pubkey"] == owner_kp.pubkey.hex()
    assert dec["bank_hot_pubkey"] == bank_kp.pubkey.hex()
    assert dec["circuit_breaker_state"] == "OPEN"

    # Tampered R5 covenant hash triggers watchdog alert immediately
    bad_dec = decode_v12_vault_box(fake_live_box, expected_r5_hex="00" * 64)
    assert bad_dec["invariants_ok"] is False
    assert "R5_COVENANT_HASH_MISMATCH" in bad_dec["alerts"]

    # 4. Enforce hard safety caps & two-key separation
    try:
        client.build_mainnet_v12_genesis_tx(
            owner_address=owner_mainnet_addr,
            bank_hot_pubkey33=owner_kp.pubkey,
            vault_funding_nanoerg=1_000_000_000,
            provided_utxos=synthetic_utxos,
            creation_height=1_937_715,
        )
        raise AssertionError("same cold/hot key must be rejected")
    except ErgoMainnetError as exc:
        assert exc.error_code == "E_TWO_KEY_VIOLATION"

    try:
        client.build_mainnet_v12_genesis_tx(
            owner_address=owner_mainnet_addr,
            bank_hot_pubkey33=bank_kp.pubkey,
            vault_funding_nanoerg=30_000_000_000,
            provided_utxos=synthetic_utxos,
            creation_height=1_937_715,
        )
        raise AssertionError(">25 ERG hard cap must be rejected")
    except ErgoMainnetError as exc:
        assert exc.error_code == "E_EXCEEDS_GENESIS_CAP"

    # 5. Live HTTP endpoints on ValunNode (`/bank/mainnet`, `/bank/mainnet/prepare-genesis`, `/bank` Nautilus UI)
    node = ValunNode(
        peer_id="test-v12-mainnet-http",
        db_path=tmp_path / "mn.sqlite3",
        owner_pubkey=owner_kp.pubkey,
        bank_keypair=bank_kp,
        host="127.0.0.1",
        port=0,
        ergo_node_url="",
        mainnet_client=client,
        auto_start=True,
    )
    try:
        base = node.endpoint_url
        st_m, mn_resp = _http_json(f"{base}/bank/mainnet")
        assert st_m == 200 and isinstance(mn_resp, dict)
        assert mn_resp["bank_hot_pubkey"] == bank_kp.pubkey.hex()
        assert "v12_autonomous_bank_vault" in mn_resp["contracts"]

        st_p, prep_resp = _http_json(
            f"{base}/bank/mainnet/prepare-genesis",
            {
                "owner_address": owner_mainnet_addr,
                "vault_funding_nanoerg": 1_000_000_000,
                "utxos": synthetic_utxos,
                "creation_height": 1_937_715,
            },
        )
        assert st_p == 200 and isinstance(prep_resp, dict) and prep_resp["ok"] is True
        assert prep_resp["bank_vault_nft_id"] == utxo_box_id

        st_bad, bad_resp = _http_json(
            f"{base}/bank/mainnet/prepare-genesis",
            {"owner_address": owner_testnet_addr, "vault_funding_nanoerg": 1_000_000_000},
        )
        assert st_bad == 400 and bad_resp["error"] == "E_NOT_MAINNET_P2PK"

        st_h, html_body = _http_json(f"{base}/bank", accept="text/html")
        assert st_h == 200 and isinstance(html_body, str)
        assert "Deploy V12 Vault (Nautilus)" in html_body
        assert "Deploy V15 ZK Vault (Nautilus)" in html_body
        assert "V12 Action 4 Reclaim" in html_body
        assert "V15 Action 2 Reclaim" in html_body
        assert "Mint V13 Real Bill (Nautilus)" in html_body
        assert "Signed Proof-of-Reserves JSON" in html_body
        assert "explorer.ergoplatform.com/en/addresses/" in html_body
        assert "innerHTML" not in html_body

        # 6. Action 4 Sovereign Cold-Key Withdraw TX (exact Ergo Sigma SByte(4) = "0204")
        fake_vault_input = {
            "boxId": "55" * 32,
            "transactionId": "66" * 32,
            "index": 0,
            "ergoTree": v12_out["ergoTree"],
            "creationHeight": 1_937_715,
            "value": v12_out["value"],
            "assets": v12_out["assets"],
            "additionalRegisters": v12_out["additionalRegisters"],
        }
        st_wd, wd_resp = _http_json(
            f"{base}/bank/mainnet/prepare-withdraw",
            {"owner_address": owner_mainnet_addr, "vault_box": fake_vault_input, "creation_height": 1_937_720},
        )
        assert st_wd == 200 and wd_resp["ok"] is True and wd_resp["action"] == 4
        assert wd_resp["eip12_unsigned_tx"]["inputs"][0]["extension"] == {"0": "0204"}
        assert wd_resp["summary"]["returned_tokens"] == 1
        assert wd_resp["summary"]["owner_reclaim_nanoerg"] == 1_000_000_000 - DEFAULT_TX_FEE_NANOERG

        other_addr = _encode_ergo_p2pk(KeyPair.generate().pubkey, prefix=0x01)
        st_wd_bad, wd_bad = _http_json(
            f"{base}/bank/mainnet/prepare-withdraw",
            {"owner_address": other_addr, "vault_box": fake_vault_input, "creation_height": 1_937_720},
        )
        assert st_wd_bad == 400 and wd_bad["error"] == "E_OWNER_KEY_MISMATCH"

        # 7. V13 Negotiable Industrial Real Bill Mint TX + register roundtrip
        st_bill, bill_resp = _http_json(
            f"{base}/bank/mainnet/prepare-real-bill",
            {
                "buyer_address": owner_mainnet_addr,
                "beneficiary_address": other_addr,
                "face_nanoerg": 100_000_000,
                "predicate_spec": "repo:fitzss/valun-core#fail-to-pass-1",
                "utxos": synthetic_utxos,
                "creation_height": 1_937_720,
            },
        )
        assert st_bill == 200 and bill_resp["ok"] is True
        assert bill_resp["summary"]["preserved_non_erg_tokens"] == 1
        bill_out0 = bill_resp["ergo_node_unsigned_tx"]["outputs"][0]
        dec_bill = decode_v13_work_bill_box({
            "boxId": "77" * 32,
            "transactionId": "88" * 32,
            "value": bill_out0["value"],
            "creationHeight": bill_out0["creationHeight"],
            "additionalRegisters": bill_out0["additionalRegisters"],
        })
        assert dec_bill["valid_v13_bill"] is True
        assert dec_bill["bill_id"] == bill_resp["bill_id_hex"]
        assert dec_bill["endorsement_count"] == 0
        assert dec_bill["min_factor_floor_nanoerg"] == 95_000_000

        # 8. Pure-Python Bitcoin Mainnet address codec (P2PKH 1..., Bech32 bc1q, Taproot bc1p) + V14 BTC-Settled Real Bill
        spk_p2pkh = btc_address_to_scriptpubkey("1EMn43edopBG6837YwqQ21m4jcjKJDGnaK")
        assert len(spk_p2pkh) == 25 and spk_p2pkh.startswith(b"\x76\xa9\x14")
        spk_segwit = btc_address_to_scriptpubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        assert len(spk_segwit) == 22 and spk_segwit.startswith(b"\x00\x14")
        spk_taproot = btc_address_to_scriptpubkey("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
        assert len(spk_taproot) == 34 and spk_taproot.startswith(b"\x51\x20")
        try:
            btc_address_to_scriptpubkey("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
            raise AssertionError("Bitcoin testnet address must be rejected")
        except ErgoMainnetError as exc:
            assert exc.error_code == "E_BAD_BTC_ADDRESS"

        st_v14, v14_resp = _http_json(
            f"{base}/bank/mainnet/prepare-btc-bill",
            {
                "debtor_address": owner_mainnet_addr,
                "beneficiary_btc_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "beneficiary_ergo_address": other_addr,
                "min_sats": 25_000,
                "collateral_nanoerg": 50_000_000,
                "utxos": synthetic_utxos,
                "creation_height": 1_937_750,
            },
        )
        assert st_v14 == 200 and v14_resp["ok"] is True
        assert v14_resp["summary"]["zero_erg_agent_default_claim"] is True
        assert v14_resp["summary"]["preserved_non_erg_tokens"] == 1
        v14_out0 = v14_resp["ergo_node_unsigned_tx"]["outputs"][0]
        dec_v14 = decode_v14_btc_bill_box({
            "boxId": "99" * 32,
            "transactionId": "aa" * 32,
            "value": v14_out0["value"],
            "creationHeight": v14_out0["creationHeight"],
            "additionalRegisters": v14_out0["additionalRegisters"],
        })
        assert dec_v14["valid_v14_btc_bill"] is True
        assert dec_v14["expected_btc_spk_hex"] == spk_segwit.hex()
        assert dec_v14["min_sats"] == 25_000
        assert dec_v14["endorsement_count"] == 0

        # 9. Schnorr-signed Public Proof-of-Reserves (`GET /bank/reserves.json`)
        st_res, por = _http_json(f"{base}/bank/reserves.json")
        assert st_res == 200 and por["ok"] is True
        assert por["attestation"]["ergo6_vm_proofs_total"] == 1287
        assert len(por["contracts"]) == 15
        assert "v14_bitcoin_header_relay" in por["contracts"]
        assert "v17_btc_spv_batch_dark_bank" in por["contracts"]
        assert "v17_batchable_dark_pool_bill" in por["contracts"]
        assert "v15_zk_dark_pool_bill" in por["contracts"]
        assert "v15_zk_solvency_vault" in por["contracts"]
        assert "v14_btc_settled_real_bill" in por["contracts"]
        assert "v13_work_escrow_bill" in por["contracts"]
        assert "v13_clearing_syndicate_pool" in por["contracts"]
        por_digest = domain_hash_cbor("valun/bank/proof-of-reserves/1", por["attestation"])
        assert schnorr_verify(bytes.fromhex(por["signature_hex"]), por_digest, bank_kp.pubkey)

        # Keep GET / Peer Observatory lean (< 8,000 bytes)
        st_root, obs_html = _http_json(f"{base}/", accept="text/html")
        assert st_root == 200 and isinstance(obs_html, str)
        assert len(obs_html.encode("utf-8")) < 8000
    finally:
        node.stop()
