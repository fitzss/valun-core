"""Comprehensive unit, adversarial, CLI, and live HTTP tests for Valun V15 Zero-Knowledge Privacy."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import urllib.error
import urllib.request

from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.node import ValunNode
from valun_core.schnorr import KeyPair
from valun_core.valun_cli import run_privacy_demo
from valun_core.zk_privacy import (
    NUMS_H_HEX,
    StealthIdentity,
    create_selective_disclosure_audit_cert,
    create_shielded_dark_pool_bill,
    decrypt_with_viewing_key,
    pedersen_add,
    pedersen_commit,
    pedersen_prove_conservation,
    pedersen_verify_conservation,
    pedersen_verify_opening,
    prove_dark_pool_solvency,
    prove_dh_tuple,
    recover_stealth_spend_keypair,
    ring_sign_1_of_n,
    ring_verify_1_of_n,
    verify_dark_pool_solvency,
    verify_dh_tuple,
    verify_nums_h,
    verify_selective_disclosure_audit_cert,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _http_req(url: str, payload: dict | None = None, accept: str = "application/json") -> tuple[int, dict | str]:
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
        return exc.code, json.loads(exc.read().decode("utf-8", errors="replace"))


def test_v15_pedersen_homomorphism_conservation_and_inflation_rejection() -> None:
    assert verify_nums_h() is True
    assert NUMS_H_HEX == "024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53"

    c1, r1 = pedersen_commit(600_000_000)
    c2, r2 = pedersen_commit(400_000_000)
    c_sum = pedersen_add(c1, c2)
    assert pedersen_verify_opening(c_sum, 1_000_000_000, r1 + r2) is True
    assert pedersen_verify_opening(c_sum, 1_000_000_001, r1 + r2) is False

    _, r_in = pedersen_commit(1_000_000_000)
    proof = pedersen_prove_conservation(v_in=1_000_000_000, r_in=r_in, outputs=[(600_000_000, r1), (400_000_000, r2)])
    assert pedersen_verify_conservation(proof) is True

    # Adversarial inflation tamper (+1 nanoERG) MUST fail stateless verification
    c1_bad, _ = pedersen_commit(600_000_001, r1)
    assert pedersen_verify_conservation(dict(proof, c_outs_hex=[c1_bad.hex(), proof["c_outs_hex"][1]])) is False


def test_v15_stealth_viewing_key_chaum_pedersen_audit_and_adversarial_forgeries() -> None:
    alice = StealthIdentity.from_seed(b"v15-unit-alice")
    bob = StealthIdentity.from_seed(b"v15-unit-bob")

    bill = create_shielded_dark_pool_bill(
        recipient_spend_pubkey33=alice.spend_kp.pubkey,
        recipient_view_pubkey33=alice.view_kp.pubkey,
        amount_nanoerg=2_500_000_000,
        work_spec="confidential-h100-training-batch-42",
    )
    regs = bill["public_onchain_box_registers"]
    assert all(v is False for v in bill["public_leakage_audit"].values())

    # 1. Alice's read-only viewing key decrypts exact amount & verifies Pedersen commitment (no spend key!)
    dec = decrypt_with_viewing_key(
        view_secret_bytes=alice.view_kp.secret_bytes,
        spend_pubkey33=alice.spend_kp.pubkey,
        public_registers=regs,
        expected_work_spec="confidential-h100-training-batch-42",
    )
    assert dec["ok"] is True
    assert dec["amount_nanoerg"] == 2_500_000_000
    assert dec["pedersen_commitment_verified"] is True
    assert dec["work_spec_matches"] is True

    # 2. Bob's wrong viewing key CANNOT decrypt or link the bill
    dec_bob = decrypt_with_viewing_key(
        view_secret_bytes=bob.view_kp.secret_bytes,
        spend_pubkey33=bob.spend_kp.pubkey,
        public_registers=regs,
    )
    assert dec_bob["ok"] is False

    # 3. Spend keypair recovery matches R5 one-time pubkey exactly
    one_time_kp = recover_stealth_spend_keypair(
        spend_secret_bytes=alice.spend_kp.secret_bytes,
        view_secret_bytes=alice.view_kp.secret_bytes,
        ephemeral_r33=bytes.fromhex(regs["R4_ephemeral_pubkey_hex"]),
    )
    assert one_time_kp.pubkey.hex() == regs["R5_stealth_one_time_pubkey_hex"]

    # 4. Single-bill Chaum-Pedersen DHTuple Selective-Disclosure Audit Certificate
    cert = create_selective_disclosure_audit_cert(
        view_secret_bytes=alice.view_kp.secret_bytes,
        spend_pubkey33=alice.spend_kp.pubkey,
        public_registers=regs,
    )
    assert verify_selective_disclosure_audit_cert(cert) is True
    # Tampered disclosed amount rejected
    assert verify_selective_disclosure_audit_cert(dict(cert, disclosed_amount_nanoerg=1_000_000)) is False
    # Tampered Chaum-Pedersen z scalar rejected
    bad_dht = dict(cert["dht_proof"], z_hex="00" * 31 + "01")
    assert verify_dh_tuple(bad_dht) is False
    assert verify_selective_disclosure_audit_cert(dict(cert, dht_proof=bad_dht)) is False

    # Direct DHTuple roundtrip
    ephem_r = bytes.fromhex(regs["R4_ephemeral_pubkey_hex"])
    dht = prove_dh_tuple(secret_scalar=int.from_bytes(alice.view_kp.secret_bytes, "big"), r_point33=ephem_r)
    assert verify_dh_tuple(dht) is True


def test_v15_1of4_anonymous_ring_and_dark_pool_solvency() -> None:
    houses = [KeyPair.from_seed(f"v15-test-house-{i}".encode()) for i in range(4)]
    ring_pks = [h.pubkey for h in houses]
    msg = b"v15-confidential-endorsement-payload"

    for idx in range(4):
        sig = ring_sign_1_of_n(signer_kp=houses[idx], ring_pubkeys33=ring_pks, message=msg)
        assert ring_verify_1_of_n(sig) is True
        # Tampered message rejected
        assert ring_verify_1_of_n(dict(sig, message_hex=b"tampered".hex())) is False

    # Dark-Pool Aggregate Solvency Proof (5 hidden bills = 6.0 ERG vs 10.0 ERG reserve + 2.0 ERG floor)
    bills = [(v, pedersen_commit(v)[1]) for v in (1_000_000_000, 1_500_000_000, 500_000_000, 2_000_000_000, 1_000_000_000)]
    solv = prove_dark_pool_solvency(
        reserve_nanoerg=10_000_000_000,
        min_reserve_floor_nanoerg=2_000_000_000,
        shielded_bills=bills,
    )
    assert verify_dark_pool_solvency(solv) is True
    assert solv["bill_count"] == 5
    assert solv["disclosed_aggregate_liabilities_nanoerg"] == 6_000_000_000

    # FTX off-book omission tamper (dropping 1 commitment or understating total) rejected
    assert verify_dark_pool_solvency(dict(solv, individual_bill_commitments_hex=solv["individual_bill_commitments_hex"][:-1])) is False
    assert verify_dark_pool_solvency(dict(solv, disclosed_aggregate_liabilities_nanoerg=5_000_000_000)) is False

    # Insolvent reserve raises immediately
    try:
        prove_dark_pool_solvency(reserve_nanoerg=7_000_000_000, min_reserve_floor_nanoerg=2_000_000_000, shielded_bills=bills)
        raise AssertionError("insolvent dark-pool bank must fail")
    except ValueError as exc:
        assert "INSOLVENT" in str(exc)


def test_v15_live_http_privacy_workbench_endpoints_and_cli(tmp_path: pathlib.Path) -> None:
    # 1. Local CLI demo (`run_privacy_demo` + subprocess `python -m valun_core privacy demo --json`)
    demo = run_privacy_demo()
    assert demo["ok"] is True
    assert demo["chaum_pedersen_audit_cert_verified"] is True
    assert demo["anonymous_1of4_ring_verified"] is True
    assert demo["zk_pedersen_split_conservation_verified"] is True
    assert demo["pedersen_inflation_attack_rejected"] is True
    assert demo["dark_pool_solvency_verified"] is True
    assert demo["individual_clients_leaked"] == 0

    proc = subprocess.run(
        [sys.executable, "-m", "valun_core", "privacy", "demo", "--json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    cli_res = json.loads(proc.stdout)
    assert cli_res["ok"] is True and cli_res["dark_pool_solvency_verified"] is True

    # 2. Live HTTP server: GET /privacy HTML + JSON & 4 POST /bank/privacy/* endpoints
    owner = KeyPair.generate()
    bank = KeyPair.generate()
    node = ValunNode(
        peer_id="test-v15-privacy-node",
        db_path=tmp_path / "v15.sqlite3",
        owner_pubkey=owner.pubkey,
        bank_keypair=bank,
        host="127.0.0.1",
        port=0,
        ergo_node_url="",
        mainnet_client=ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None),
        auto_start=True,
    )
    try:
        base = node.endpoint_url

        st_html, html_doc = _http_req(f"{base}/privacy", accept="text/html")
        assert st_html == 200 and isinstance(html_doc, str)
        assert "Private Dark-Pool Clearing." in html_doc
        assert "innerHTML" not in html_doc

        st_j, priv_status = _http_req(f"{base}/privacy", accept="application/json")
        assert st_j == 200 and isinstance(priv_status, dict)
        assert priv_status["v15_vm_proofs_passed"] == "14/14"
        assert priv_status["total_ergo6_vm_proofs"] == "67/67"

        st_s, shielded = _http_req(
            f"{base}/bank/privacy/shield-bill",
            {"amount_nanoerg": 1_250_000_000, "work_spec": "private-h100-epoch-9"},
        )
        assert st_s == 200 and shielded["ok"] is True
        assert shielded["anonymous_1of4_house_ring_sig"]["verified"] is True
        assert shielded["public_leakage_audit"]["amount_visible_onchain"] is False

        vk = shielded["demo_recipient_read_only_viewing_key"]
        st_v, viewed = _http_req(
            f"{base}/bank/privacy/view-decrypt",
            {
                "view_secret_hex": vk["view_secret_hex"],
                "spend_pubkey_hex": vk["spend_pubkey_hex"],
                "public_registers": shielded["public_onchain_box_registers"],
                "expected_work_spec": "private-h100-epoch-9",
            },
        )
        assert st_v == 200 and viewed["ok"] is True
        assert viewed["decrypted"]["amount_nanoerg"] == 1_250_000_000
        assert viewed["audit_cert_stateless_verified"] is True
        assert viewed["master_view_key_exposed_to_auditor"] is False

        st_c, cons = _http_req(
            f"{base}/bank/privacy/zk-conservation",
            {"v_in_nanoerg": 1_000_000_000, "v_out0_nanoerg": 600_000_000, "v_out1_nanoerg": 400_000_000},
        )
        assert st_c == 200 and cons["ok"] is True
        assert cons["conservation_verified"] is True
        assert cons["adversarial_inflation_attack_rejected"] is True

        st_solv, solv = _http_req(
            f"{base}/bank/privacy/zk-solvency",
            {"reserve_nanoerg": 10_000_000_000, "min_reserve_floor_nanoerg": 2_000_000_000},
        )
        assert st_solv == 200 and solv["ok"] is True
        assert solv["solvency_verified"] is True
        assert solv["ftx_off_book_omission_rejected"] is True
        assert solv["individual_clients_or_amounts_disclosed"] == 0

        # Ensure bundled V15 VM proof receipt matches contracts/ copy byte-for-byte
        c_proof = REPO_ROOT / "contracts" / "V15_ZK_PRIVACY_VM_PROOFS.json"
        p_proof = REPO_ROOT / "valun_core" / "package_data" / "V15_ZK_PRIVACY_VM_PROOFS.json"
        assert c_proof.read_bytes() == p_proof.read_bytes()
    finally:
        node.stop()
