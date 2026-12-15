"""Minimized deterministic regression tests for Crypto & Attestation Parity findings on valun-core feat/v095-rc1 (163cd01).

Every test asserts the REQUIRED SECURE BEHAVIOR / 100% CONSENSUS & PARITY so Session 1 can drop
this suite directly into valun-core/tests/fuzz/: on unpatched commit 163cd01 every active defect
FAILS deterministically, and each test will PASS once fixed.
"""
from __future__ import annotations

import base64
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fuzz_helpers import (
    DIGEST,
    NOW,
    PersistentNodeVerifier,
    b64u_json,
    build_cert,
    make_base_claims,
    make_rsa_jwk_and_key,
    pub_from_scalar,
    sign_rs256_raw,
)
from enclave import tee_attestation as tee
from enclave import verify_attestation as att
from valun_core import ergo_sigma_prover as sigma
from valun_core import schnorr as sc
from valun_core import zk_range_and_clearing as zkr


# ---------------------------------------------------------------------------
# PARITY-EPHEMERAL-KEY-REUSE (HIGH)
# ---------------------------------------------------------------------------
def test_reg_parity_browser_rejects_ephemeral_equals_peer_key() -> None:
    """Browser WebCrypto verifier must reject ephemeralPubkey == peerPubkey just like Python E_EPHEMERAL_REUSE."""
    priv, jwks, _ = make_rsa_jwk_and_key(2048, kid="reg-1")
    nonce = "11" * 32
    peer_hex = sc.KeyPair.from_seed(b"reg-peer").pubkey.hex()
    binding = tee.compute_ephemeral_binding_hash(nonce, peer_hex, peer_hex)
    tok = sign_rs256_raw(priv, b64u_json({"alg": "RS256", "kid": "reg-1"}), b64u_json(make_base_claims(binding)))

    with pytest.raises(att.AttestationVerificationError) as py_exc:
        att.verify_attestation_token(
            tok,
            expected_digest=DIGEST,
            caller_nonce=nonce,
            peer_pubkey=peer_hex,
            ephemeral_pubkey=peer_hex,
            jwks=jwks,
            now_ts=NOW,
        )
    assert py_exc.value.code == "E_EPHEMERAL_REUSE"

    node = PersistentNodeVerifier()
    try:
        nd = node.call(
            "oidc",
            token=tok,
            options={
                "expectedDigest": DIGEST,
                "callerNonce": nonce,
                "peerPubkey": peer_hex,
                "ephemeralPubkey": peer_hex,
                "jwks": jwks,
                "nowTs": NOW,
            },
        )
    finally:
        node.close()
    assert "error" in nd, f"Node WebCrypto ACCEPTED persistent key reuse as ephemeral key: {nd}"


# ---------------------------------------------------------------------------
# PARITY-EMPTY-EPHEMERAL-DOWNGRADE (MEDIUM)
# ---------------------------------------------------------------------------
def test_reg_parity_browser_rejects_empty_ephemeral_string_no_v1_downgrade() -> None:
    """Passing ephemeralPubkey='' must fail closed (like Python E_BINDING_INPUT), not silently downgrade to v1."""
    priv, jwks, _ = make_rsa_jwk_and_key(2048, kid="reg-2")
    nonce = "11" * 32
    peer_hex = sc.KeyPair.from_seed(b"reg-peer-2").pubkey.hex()
    v1_binding = tee.compute_binding_hash(nonce, peer_hex)
    tok = sign_rs256_raw(priv, b64u_json({"alg": "RS256", "kid": "reg-2"}), b64u_json(make_base_claims(v1_binding)))

    with pytest.raises(att.AttestationVerificationError) as py_exc:
        att.verify_attestation_token(
            tok,
            expected_digest=DIGEST,
            caller_nonce=nonce,
            peer_pubkey=peer_hex,
            ephemeral_pubkey="",
            jwks=jwks,
            now_ts=NOW,
        )
    assert py_exc.value.code == "E_BINDING_INPUT"

    node = PersistentNodeVerifier()
    try:
        nd = node.call(
            "oidc",
            token=tok,
            options={
                "expectedDigest": DIGEST,
                "callerNonce": nonce,
                "peerPubkey": peer_hex,
                "ephemeralPubkey": "",
                "jwks": jwks,
                "nowTs": NOW,
            },
        )
    finally:
        node.close()
    assert "error" in nd, f"Node WebCrypto silently downgraded ephemeralPubkey='' to v1 and ACCEPTED: {nd}"


# ---------------------------------------------------------------------------
# CRYPTO-ERGO-SIGMA-STRICTNESS (INTENTIONAL HARDENING: Python rejects e_0 == 0 & z >= N)
# Note: ergo-6.0.8.jar reduces z mod N and accepts simulated e_0 == 0 (0*pk = O).
# Valun's Python off-chain verifier intentionally remains strictly canonical (rejecting
# non-canonical z >= N and degenerate zero-challenge e_0 == 0) so our signers never emit
# and our verifiers never accept malleable non-canonical witnesses.
# ---------------------------------------------------------------------------
def test_reg_ergo_sigma_cor_zero_challenge_intentionally_rejected_by_python() -> None:
    """Python verify_cor_dlog_sigma intentionally rejects degenerate e_0 == 0 witnesses."""
    d1, d2 = 7, 13
    pk1, pk2 = pub_from_scalar(d1), pub_from_scalar(d2)
    msg = b"ergo-6.0.8-edge-differential"
    r0_sim, r1_real = 123456789, 987654321
    leaf0 = sigma._fs_leaf(sigma._ergo_prop_prove_dlog(pk1), sc.encode_point(sc._point_mul(r0_sim, sc.G)))
    leaf1 = sigma._fs_leaf(sigma._ergo_prop_prove_dlog(pk2), sc.encode_point(sc._point_mul(r1_real, sc.G)))
    e_root = sigma.blake2b256(sigma._fs_cor([leaf0, leaf1]) + msg)[:24]
    z1_real = (r1_real + int.from_bytes(e_root, "big") * d2) % sc.N
    proof = e_root + bytes(24) + r0_sim.to_bytes(32, "big") + z1_real.to_bytes(32, "big")
    assert sigma.verify_cor_dlog_sigma([pk1, pk2], msg, proof) is False


def test_reg_ergo_sigma_cand_cor_zero_challenge_intentionally_rejected_by_python() -> None:
    """Python verify_cand_cor_dlog_sigma intentionally rejects degenerate e_0 == 0 witnesses."""
    d1, d2, d3 = 7, 13, 29
    pk1, pk2, pk3 = pub_from_scalar(d1), pub_from_scalar(d2), pub_from_scalar(d3)
    msg = b"ergo-6.0.8-edge-differential"
    r0_sim, r1_real, r_co = 123456789, 987654321, 555555
    leaf0 = sigma._fs_leaf(sigma._ergo_prop_prove_dlog(pk1), sc.encode_point(sc._point_mul(r0_sim, sc.G)))
    leaf1 = sigma._fs_leaf(sigma._ergo_prop_prove_dlog(pk2), sc.encode_point(sc._point_mul(r1_real, sc.G)))
    leaf_co = sigma._fs_leaf(sigma._ergo_prop_prove_dlog(pk3), sc.encode_point(sc._point_mul(r_co, sc.G)))
    cor_fs = sigma._fs_cor([leaf0, leaf1])
    e_root = sigma.blake2b256(sigma._fs_cand([cor_fs, leaf_co]) + msg)[:24]
    z1 = (r1_real + int.from_bytes(e_root, "big") * d2) % sc.N
    z_co = (r_co + int.from_bytes(e_root, "big") * d3) % sc.N
    proof = e_root + bytes(24) + r0_sim.to_bytes(32, "big") + z1.to_bytes(32, "big") + z_co.to_bytes(32, "big")
    assert sigma.verify_cand_cor_dlog_sigma([pk1, pk2], pk3, msg, proof) is False


def test_reg_ergo_sigma_cor_z_ge_n_intentionally_rejected_by_python() -> None:
    """Python verify_cor_dlog_sigma intentionally rejects non-canonical z_0 = N + 1 >= N."""
    d1, d2 = 7, 13
    pk1, pk2 = pub_from_scalar(d1), pub_from_scalar(d2)
    msg = b"ergo-6.0.8-edge-differential"
    r1_real = 987654321
    e0_ov = (7).to_bytes(24, "big")
    epk0 = sc._point_mul(7, sc.decode_point(pk1))
    a0 = sc._point_add(sc.G, (epk0[0], (-epk0[1]) % sc.P))
    leaf0 = sigma._fs_leaf(sigma._ergo_prop_prove_dlog(pk1), sc.encode_point(a0))
    leaf1 = sigma._fs_leaf(sigma._ergo_prop_prove_dlog(pk2), sc.encode_point(sc._point_mul(r1_real, sc.G)))
    e_root = sigma.blake2b256(sigma._fs_cor([leaf0, leaf1]) + msg)[:24]
    e1 = sigma._xor_bytes24([e_root, e0_ov])
    z1 = (r1_real + int.from_bytes(e1, "big") * d2) % sc.N
    proof = e_root + e0_ov + (sc.N + 1).to_bytes(32, "big") + z1.to_bytes(32, "big")
    assert sigma.verify_cor_dlog_sigma([pk1, pk2], msg, proof) is False


# ---------------------------------------------------------------------------
# PKI-POLICY RFC 5280 HARDENING (3 MEDIUM findings in verify_attestation.py)
# ---------------------------------------------------------------------------
def _make_pki_fixture():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa

    root_priv = rsa.generate_private_key(65537, 2048)
    inter_priv = rsa.generate_private_key(65537, 2048)
    leaf_priv = rsa.generate_private_key(65537, 2048)
    root_cert = build_cert("Root", "Root", root_priv, root_priv.public_key(), is_ca=True, key_cert_sign=True)
    inter_cert = build_cert("Inter", "Root", root_priv, inter_priv.public_key(), is_ca=True, key_cert_sign=True, path_length=0)
    return root_priv, inter_priv, leaf_priv, root_cert, inter_cert


def _cert_b64(c) -> str:
    from cryptography.hazmat.primitives import serialization

    return base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode("ascii")


def _verify_pki_case(leaf_cert, inter_cert, root_cert, leaf_priv) -> None:
    from cryptography.hazmat.primitives import serialization

    nonce = "11" * 32
    peer_hex = sc.KeyPair.from_seed(b"reg-pki-peer").pubkey.hex()
    eph_hex = sc.KeyPair.from_seed(b"reg-pki-eph").pubkey.hex()
    binding = tee.compute_ephemeral_binding_hash(nonce, peer_hex, eph_hex)
    h = b64u_json({"alg": "RS256", "x5c": [_cert_b64(leaf_cert), _cert_b64(inter_cert)]})
    tok = sign_rs256_raw(leaf_priv, h, b64u_json(make_base_claims(binding)))
    att.verify_attestation_token(
        tok,
        expected_digest=DIGEST,
        caller_nonce=nonce,
        peer_pubkey=peer_hex,
        ephemeral_pubkey=eph_hex,
        token_type="pki",
        pki_root_pem=root_cert.public_bytes(serialization.Encoding.PEM),
        now_ts=NOW,
    )


def test_reg_pki_rejects_leaf_without_digital_signature_key_usage() -> None:
    """RFC 5280: Leaf cert with KeyUsage(digital_signature=False, key_encipherment=True) must be rejected."""
    _, inter_priv, leaf_priv, root_cert, inter_cert = _make_pki_fixture()
    enc_leaf = build_cert(
        "EncOnly", "Inter", inter_priv, leaf_priv.public_key(),
        is_ca=False, digital_signature=False, key_encipherment=True,
    )
    with pytest.raises(att.AttestationVerificationError):
        _verify_pki_case(enc_leaf, inter_cert, root_cert, leaf_priv)


def test_reg_pki_rejects_unrecognized_critical_x509_extension() -> None:
    """RFC 5280 §4.2: Unrecognized critical X.509 extension on any cert in chain must fail closed."""
    _, inter_priv, leaf_priv, root_cert, inter_cert = _make_pki_fixture()
    crit_leaf = build_cert(
        "CritExt", "Inter", inter_priv, leaf_priv.public_key(),
        is_ca=False, extra_critical_ext=True,
    )
    with pytest.raises(att.AttestationVerificationError):
        _verify_pki_case(crit_leaf, inter_cert, root_cert, leaf_priv)


def test_reg_pki_rejects_intermediate_ca_missing_key_usage() -> None:
    """Intermediate CA lacking KeyUsage(keyCertSign) extension should fail closed."""
    root_priv, inter_priv, leaf_priv, root_cert, _ = _make_pki_fixture()
    noku_inter = build_cert("NoKU", "Root", root_priv, inter_priv.public_key(), is_ca=True, include_ku=False)
    leaf = build_cert("Leaf", "NoKU", inter_priv, leaf_priv.public_key(), is_ca=False)
    with pytest.raises(att.AttestationVerificationError):
        _verify_pki_case(leaf, noku_inter, root_cert, leaf_priv)


# ---------------------------------------------------------------------------
# PARITY-BIND-OFFCURVE-KEY & CRYPTO-RANGE64-INT64-UINT64-BOUNDARY (LOW)
# ---------------------------------------------------------------------------
def test_reg_binding_input_rejects_off_curve_secp256k1_point() -> None:
    """Binding helpers should validate secp256k1 curve membership, rejecting 02 || 00..00 (x=0 not on curve)."""
    off_curve = "02" + "00" * 32
    with pytest.raises(ValueError):
        tee.compute_binding_hash("11" * 32, off_curve)


def test_reg_range64_aligns_with_ergoscript_signed_int64_max() -> None:
    """prove_pedersen_range64 should align with pedersen_commit's signed int64 max (< 2**63) for ErgoScript safety."""
    with pytest.raises(ValueError):
        zkr.prove_pedersen_range64(value=2**63, blinding=7, bit_length=64, context_tag=b"reg-int64")
