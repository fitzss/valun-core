"""zkTLS Proxy-Mode Web2/Wire Surety & Bitcoin Ark/BitVM2 Equivocation Surety (Predicates 5-6 + Z3 Theorem 9)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

import pytest

from valun_core import surety_kernel as F
from valun_core import v20_microkernel as v20
from valun_core import zktls_verifier as Z
from valun_core.ergo_tx import ERGO_MAX_BOX_BYTES, worst_case_covenant_box_bytes

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
DATA = ROOT / "valun_core" / "package_data"
RECEIPT = "ZKTLS_ARK_VM_PROOFS.json"

FRONTIER_SIZES = {
    "pred_zktls_attested_breach.es": (751, 988, 1000),
    "pred_btc_l2_equivocation.es": (736, 949, 1000),
}


def test_zktls_verifier_zero_third_party_deps() -> None:
    stdlib = sys.stdlib_module_names
    local = {p.stem for p in (ROOT / "valun_core").glob("*.py")} | {"valun_core", "enclave"}
    src = (ROOT / "valun_core" / "zktls_verifier.py").read_text(encoding="utf-8")
    assert "C:\\tmp" not in src
    tree = ast.parse(src, filename="zktls_verifier.py")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib or top in local, top
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib or top in local, top


def test_predicates_5_and_6_manifest_and_box_bounds() -> None:
    surety_meta = v20.load_v20_surety_metadata()
    receipt = json.loads((DATA / RECEIPT).read_bytes())
    assert (CONTRACTS / RECEIPT).read_bytes() == (DATA / RECEIPT).read_bytes()
    assert receipt["jar_sha256"] == F.EXPECTED_JAR_SHA256
    assert "ergo-6.0.8" in receipt["engine"]
    assert len(bytes.fromhex(receipt["module_table_160_hex"])) == 160
    assert receipt["contracts"]["v20_microkernel_vault.es"]["full_box_bytes"] == 1342

    for name, (tree_b, full_b, ceiling_b) in FRONTIER_SIZES.items():
        assert (CONTRACTS / name).read_bytes() == (DATA / name).read_bytes()
        entry = surety_meta[name]
        probe = receipt["contracts"][name]
        assert entry["ergo_tree_bytes"] == probe["ergo_tree_bytes"] == tree_b
        assert entry["ergo_tree_blake2b256"] == probe["ergo_tree_blake2b256"]
        assert worst_case_covenant_box_bytes(name, entry["ergo_tree_hex"]) == probe["full_box_bytes"] == full_b
        assert full_b <= ceiling_b <= ERGO_MAX_BOX_BYTES


def test_zktls_ark_vm_proofs_receipt_integrity() -> None:
    receipt = json.loads((DATA / RECEIPT).read_bytes())
    rows = {r["case"]: r for r in receipt["cases"]}
    assert receipt["cases_total"] == receipt["cases_passed"] == len(rows) == 44
    assert receipt["positive_cases"] == 14
    assert receipt["adversarial_rejections"] == 30
    assert receipt["summary"]["cases_total"] == 44
    assert receipt["summary"]["positive_cases"] == 14
    assert receipt["summary"]["adversarial_rejections"] == 30

    for pred_name in FRONTIER_SIZES:
        assert receipt["unsigned_claimant_dlog_controls"][pred_name] == {
            "input": 1,
            "unsigned_rejected": True,
            "wrong_signer_rejected": True,
            "honest_control_verified": True,
        }

    pos = [r for r in rows.values() if r["expected"] == "accept"]
    neg = [r for r in rows.values() if r["expected"] == "reject"]
    assert len(pos) == 14 and len(neg) == 30

    for r in pos:
        assert r["passed"] is True
        v = r["verification"]
        assert 0 < v["transaction_bytes"] <= v["max_tx_bytes"]
        assert 0 < v["stateful_cost"] <= v["max_tx_cost"]

    script_false = 0
    avl_parse_errors = 0
    for r in neg:
        assert r["passed"] is True
        sr = r["sigma_result"]
        if sr == {"op": -46, "condition": False}:
            script_false += 1
        elif isinstance(sr, dict) and "exception" in sr:
            avl_parse_errors += 1
        else:
            pytest.fail(f"Unexpected negative sigma_result for {r['case']}: {sr}")

    assert script_false == 28 and avl_parse_errors == 2


def test_nist_aes128_gcm_kat_and_zktls_enclave_self_audit() -> None:
    assert Z.run_nist_sp800_38d_self_test() is True
    report = Z.run_benchmark_and_self_audit(out_path=None)
    assert report["nist_aes128_gcm_kat_passed"] is True
    assert report["zero_external_dependencies"] is True
    assert report["positive_count"] == 4
    assert report["hostile_count"] == 23
    for row in report["positive_attestations"]:
        assert row["extension_bytes"] == 145
        assert row["redacted_secrets_hidden"] is True
        assert row["frost_2of3_verified"] is True


def test_v110_wa_med02_zktls_ecdhe_key_binding_and_naive_date_rejection() -> None:
    """Close V110-WA-MED-02: compromised proxy_notary_sk replaying valid cert + ServerKeyExchange with
    arbitrary key16 = 0xaa*16 MUST FAIL CLOSED, and timezone-naive HTTP Date headers MUST FAIL CLOSED."""
    from copy import deepcopy
    from email.utils import formatdate
    import struct

    vault_nft = bytes.fromhex("31" * 32)
    _, claimant_pk = F.frontier_keypair_from_seed(b"med02-claimant")
    root_ca_sk, root_ca_pub = Z.p256_keypair(b"med02-root-ca")
    proxy_sk, proxy_pub = Z.p256_keypair(b"med02-proxy-notary")
    quorum = F.FrostQuorum.run_dkg(b"med02-zktls-quorum", vault_nft)
    verifier = Z.AttestedZkTlsQuorumVerifier(
        root_ca_pub_p256=root_ca_pub,
        proxy_notary_pub_p256=proxy_pub,
        frost_quorum=quorum,
    )
    base_ts = 1_797_400_000
    policy_id16 = F.blake2b256(b"med02-stripe-policy")[:16]
    e_unit = 10**9

    # Valid non-breach 1 ERG session from api.stripe.com (captured on the wire by compromised proxy)
    honest_1erg = Z.build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=base_ts,
        policy_id16=policy_id16,
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=1 * e_unit,
        redacted_secret_header_value="Bearer rk_live_real_secret",
    )

    # Lane 4 exact hostile attack: WITHOUT root_ca_sk, leaf_sk, or server ECDHE secret,
    # compromised proxy_notary_sk replays cert_chain + ServerKeyExchange and encrypts a
    # fabricated 99 ERG breach JSON under arbitrary key16 = 0xaa * 16!
    forged = deepcopy(honest_1erg)
    forged_key16 = b"\xaa" * 16
    forged_iv12 = bytes.fromhex(forged["gcm_record"]["iv12_hex"])
    forged_http = (
        f"HTTP/1.1 200 OK\r\n"
        f"Host: api.stripe.com\r\n"
        f"Date: {formatdate(timeval=float(base_ts), usegmt=True)}\r\n"
        f"Content-Type: application/json\r\n"
        f"Connection: close\r\n\r\n"
        f'{{"policy_id":"{policy_id16.hex()}","cumulative_spend_nanoerg":{99 * e_unit},"status":"CAP_EXCEEDED"}}'
    ).encode("ascii")
    forged_aad13 = struct.pack(">QBHH", 1, 23, 0x0303, len(forged_http))
    forged_ct, forged_tag16 = Z.aes128_gcm_encrypt(forged_key16, forged_iv12, forged_http, forged_aad13)
    salt16 = F.sha256(b"med02-forged-salt")[:16]
    c0 = Z._span_leaf_commitment(0, 0, len(forged_http), False, salt16, forged_http)
    forged_root = Z._merkle_root([c0])
    hs = forged["handshake"]
    ske_params = b"\x03\x00\x17\x41" + bytes.fromhex(hs["server_ecdhe_pubkey_p256_hex"])
    client_eph_pub = bytes.fromhex(hs["client_ecdhe_pubkey_p256_hex"])
    hh = F.sha256(
        Z._build_handshake_transcript(
            client_random=bytes.fromhex(hs["client_random_hex"]),
            server_random=bytes.fromhex(hs["server_random_hex"]),
            inter_cert=forged["cert_chain"][0],
            leaf_cert=forged["cert_chain"][1],
            ske_params=ske_params,
            ske_sig=bytes.fromhex(hs["server_key_exchange_sig_p256_hex"]),
            client_eph_pub_bytes=client_eph_pub,
        )
    )
    forged["gcm_record"].update(
        {
            "aad_hex": forged_aad13.hex(),
            "post_close_aes128_key_hex": forged_key16.hex(),
            "ciphertext_hex": forged_ct.hex(),
            "gcm_tag16_hex": forged_tag16.hex(),
        }
    )
    forged["selective_spans"] = [
        {
            "index": 0,
            "start": 0,
            "end": len(forged_http),
            "redacted": False,
            "salt_hex": salt16.hex(),
            "plaintext_ascii": forged_http.decode("ascii"),
            "commitment_hex": c0.hex(),
        }
    ]
    forged["transcript_commit32_hex"] = forged_root.hex()
    forged["proxy_notary_sig_p256_hex"] = Z.p256_ecdsa_sign(
        proxy_sk,
        Z._build_proxy_obs_payload(
            handshake_hash=hh,
            client_eph_pub_bytes=client_eph_pub,
            server_finished_explicit_nonce8=bytes.fromhex(hs["server_finished_explicit_nonce8_hex"]),
            server_finished_ciphertext=bytes.fromhex(hs["server_finished_ciphertext_hex"]),
            server_finished_gcm_tag16=bytes.fromhex(hs["server_finished_gcm_tag16_hex"]),
            obs_ts=base_ts,
            aad13=forged_aad13,
            iv12=forged_iv12,
            ciphertext=forged_ct,
            gcm_tag16=forged_tag16,
            transcript_commit32=forged_root,
        ),
    ).hex()

    with pytest.raises(ValueError, match="server_write_key"):
        verifier.verify_and_cosign_breach(
            forged,
            vault_nft32=vault_nft,
            claimant_pk33=claimant_pk,
            expected_domain="api.stripe.com",
            policy_id16=policy_id16,
            min_tls_ts=base_ts - 600,
            max_tls_ts=base_ts + 3600,
            target_amount=10 * e_unit,
            mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
            signer_pair=(1, 2),
        )

    # Tampered implicit IV salt (even with valid server_write_key) MUST FAIL CLOSED!
    valid_breach = Z.build_proxy_web_proof(
        root_ca_sk=root_ca_sk,
        proxy_notary_sk=proxy_sk,
        server_domain="api.stripe.com",
        tls_timestamp_sec=base_ts,
        policy_id16=policy_id16,
        mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
        observed_amount_nanoerg=20 * e_unit,
        redacted_secret_header_value="Bearer rk_live_real",
    )
    bad_iv = deepcopy(valid_breach)
    orig_iv = bytes.fromhex(bad_iv["gcm_record"]["iv12_hex"])
    mut_iv = bytes([orig_iv[0] ^ 0xFF]) + orig_iv[1:]
    bad_iv["gcm_record"]["iv12_hex"] = mut_iv.hex()
    hs_v = bad_iv["handshake"]
    ske_v = b"\x03\x00\x17\x41" + bytes.fromhex(hs_v["server_ecdhe_pubkey_p256_hex"])
    ceph_v = bytes.fromhex(hs_v["client_ecdhe_pubkey_p256_hex"])
    hh_v = F.sha256(
        Z._build_handshake_transcript(
            client_random=bytes.fromhex(hs_v["client_random_hex"]),
            server_random=bytes.fromhex(hs_v["server_random_hex"]),
            inter_cert=bad_iv["cert_chain"][0],
            leaf_cert=bad_iv["cert_chain"][1],
            ske_params=ske_v,
            ske_sig=bytes.fromhex(hs_v["server_key_exchange_sig_p256_hex"]),
            client_eph_pub_bytes=ceph_v,
        )
    )
    rec_v = bad_iv["gcm_record"]
    bad_iv["proxy_notary_sig_p256_hex"] = Z.p256_ecdsa_sign(
        proxy_sk,
        Z._build_proxy_obs_payload(
            handshake_hash=hh_v,
            client_eph_pub_bytes=ceph_v,
            server_finished_explicit_nonce8=bytes.fromhex(hs_v["server_finished_explicit_nonce8_hex"]),
            server_finished_ciphertext=bytes.fromhex(hs_v["server_finished_ciphertext_hex"]),
            server_finished_gcm_tag16=bytes.fromhex(hs_v["server_finished_gcm_tag16_hex"]),
            obs_ts=base_ts,
            aad13=bytes.fromhex(rec_v["aad_hex"]),
            iv12=mut_iv,
            ciphertext=bytes.fromhex(rec_v["ciphertext_hex"]),
            gcm_tag16=bytes.fromhex(rec_v["gcm_tag16_hex"]),
            transcript_commit32=bytes.fromhex(bad_iv["transcript_commit32_hex"]),
        ),
    ).hex()
    with pytest.raises(ValueError, match="server_write_iv"):
        verifier.verify_and_cosign_breach(
            bad_iv,
            vault_nft32=vault_nft,
            claimant_pk33=claimant_pk,
            expected_domain="api.stripe.com",
            policy_id16=policy_id16,
            min_tls_ts=base_ts - 600,
            max_tls_ts=base_ts + 3600,
            target_amount=10 * e_unit,
            mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
            signer_pair=(1, 2),
        )

    # Timezone-naive HTTP Date header (missing GMT AND RFC 5322 -0000 unknown local offset) MUST FAIL CLOSED!
    base_gmt = formatdate(timeval=float(base_ts), usegmt=True)
    for naive_hdr in (base_gmt.removesuffix(" GMT"), base_gmt.replace(" GMT", " -0000")):
        p_naive = Z.build_proxy_web_proof(
            root_ca_sk=root_ca_sk,
            proxy_notary_sk=proxy_sk,
            server_domain="api.stripe.com",
            tls_timestamp_sec=base_ts,
            policy_id16=policy_id16,
            mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
            observed_amount_nanoerg=20 * e_unit,
            redacted_secret_header_value="Bearer rk_live_naive",
            http_date_raw_override=naive_hdr,
        )
        with pytest.raises(ValueError, match="timezone"):
            verifier.verify_and_cosign_breach(
                p_naive,
                vault_nft32=vault_nft,
                claimant_pk33=claimant_pk,
                expected_domain="api.stripe.com",
                policy_id16=policy_id16,
                min_tls_ts=base_ts - 600,
                max_tls_ts=base_ts + 3600,
                target_amount=10 * e_unit,
                mode=F.ZKTLS_MODE_SAAS_SPEND_CAP,
                signer_pair=(1, 2),
            )
    quorum.close()


def test_btc_l2_ark_bitvm2_equivocation_and_domain_pin_codecs() -> None:
    assert F.normalize_fqdn(" API.Stripe.COM. ") == "api.stripe.com"
    assert F.compute_domain_pin("api.stripe.com") == F.compute_domain_pin("API.STRIPE.COM.")
    with pytest.raises(ValueError):
        F.normalize_fqdn("https://api.stripe.com/v1")

    vault_nft = bytes.fromhex("31" * 32)
    op_sk, op_pk = F.frontier_keypair_from_seed(b"ark-asp-unit")
    slot_id = F.blake2b256(b"ark-vtxo-slot-42")
    subj = F.pack_btc_l2_subject(
        operator_pk33=op_pk,
        proto_mode=F.BTC_L2_MODE_ARK_VTXO,
        round_or_graph_id=42081,
        slot_id32=slot_id,
        slash_cap=25 * 10**9,
    )
    assert len(subj) == 82

    dest_honest = F.blake2b256(b"merchant-vtxo-dest")
    dest_evil = F.blake2b256(b"attacker-vtxo-dest")
    c_a, _sig_a, rec_a = F.sign_btc_l2_transition(
        op_sk,
        vault_nft32=vault_nft,
        subject82=subj,
        dest_or_state_hash32=dest_honest,
        committed_amount=12 * 10**9,
        aux_seed=b"a",
    )
    c_b, _sig_b, rec_b = F.sign_btc_l2_transition(
        op_sk,
        vault_nft32=vault_nft,
        subject82=subj,
        dest_or_state_hash32=dest_evil,
        committed_amount=12 * 10**9,
        aux_seed=b"b",
    )
    assert len(rec_a + rec_b) == 210
    assert c_a != c_b
    assert F.verify_btc_l2_transition(rec_a, vault_nft32=vault_nft, subject82=subj) == (dest_honest, 12 * 10**9)
    assert F.verify_btc_l2_transition(rec_b, vault_nft32=vault_nft, subject82=subj) == (dest_evil, 12 * 10**9)

    tampered = rec_a[:-1] + bytes([rec_a[-1] ^ 0x01])
    with pytest.raises(ValueError, match="Schnorr"):
        F.verify_btc_l2_transition(tampered, vault_nft32=vault_nft, subject82=subj)


def test_t9_z3_all_24_unsat() -> None:
    python = [sys.executable] if find_spec("z3") else ["uv", "run", "--no-project", "--with", "z3-solver", "python"]
    script = """
from formal.z3.theorem9_zktls_and_ark import run_theorem
rep = run_theorem()
assert rep.theorem_id == "T9"
assert len(rep.checks) == 24
assert rep.unsat_count == 24 and rep.sat_count == 0
assert rep.overall_verdict == "UNSAT (PROVEN)"
"""
    subprocess.run([*python, "-B", "-c", script], cwd=ROOT, timeout=120, check=True)
