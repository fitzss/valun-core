"""End-to-end tests for the V12 Autonomous Smart-Contract Clearing Bank & 3-Stream Economic Engine."""

from __future__ import annotations

import json
import pathlib
import urllib.error
import urllib.request

from valun_core.bank_engine import BankRiskConfig
from valun_core.cbor import domain_hash_cbor
from valun_core.node import ValunNode
from valun_core.schnorr import KeyPair, schnorr_verify
from valun_core.valun_cli import verify_bundled_contracts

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
