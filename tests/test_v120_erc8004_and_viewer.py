"""Cross-Runtime Verification Suite for Lane 3: ERC-8004 Slot-4 Accountability & Zero-RPC Viewer (`v1.2.0`).

Proves:
  (a) Valid Tier-1 `ERC-8004` Agent Registration JSON, `ValidationResponse`, and `#proof=v1z.<base64url>`
      bundle verify cleanly offline across all 4 cryptographic gates,
  (b) Two presentations of the exact same `149 B` `BlindCreditCredential` are cryptographically
      unlinkable (`0` shared curve points or NIZK scalars, `0` `pk_rep` leakage) yet both verify,
  (c) Cross-agent `agentId` / `agentRegistry` transplants, tampered `evidenceHash`, missing `PeerCard`
      Schnorr (`bind_pq=1`), and synthetic/low-work `NiPoPoW` bundles fail closed,
  (d) Post-slash revoked cohort credentials fail closed in BOTH `erc8004_accountability.py` AND live
      unmodified `ergo-6.0.8.jar` Sidecar Slot 4 (`v20_credit_tier_verifier.es`) Sigma VM execution,
      while un-slashed peers in the exact same cohort continue verifying cleanly.
"""

from __future__ import annotations

import ast
import base64
import copy
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
from typing import Any
import zlib

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from valun_core import erc8004_accountability as E8
from valun_core import nipopow_builder as nb
from valun_core import pq_hybrid_envelope as pq
from valun_core import surety_kernel as S
from valun_core import zk_credit_bureau as zk
from valun_core.ergo_tx import (
    p2pk_ergo_tree_hex,
    serialize_ergo_box,
    sigma_avl_tree,
    sigma_byte,
    sigma_coll_group_element,
    sigma_coll_int,
    sigma_group_element,
    vlq_encode,
)
from valun_core.p2p import PeerCard
from valun_core.schnorr import KeyPair, schnorr_sign

# Deterministic 2048-bit RSA test primes strictly isolated inside test harness (never in valun_core)
_TEST_RSA_P = int(
    "ee62f85025eff64dca612bbab323736db50ab59d58981255ae7f35981b7305c3"
    "924c4ea0e16ab7a5077b608bb0198ab1b88e9f5f4f2f14ee19d579de236602e3"
    "8acb8a04da1477f1656be44cebbf0374dde2d265b68ac5b10aa4199a6f111906"
    "dc03619dd53303f8c16002a16e8a96b1a8e28e60179f2eec787a6ef83989e9c5",
    16,
)
_TEST_RSA_Q = int(
    "e6c7fcdde4ca8da27c9aecd393027e4aae5095adef5ea278d136b46d6aeb5f45"
    "2ce6f34cb04b54df7774b682abffc0717647e9f4f2ee4c7842ff1c0a377ab92a"
    "5a100157783ef77988074562a22a2eaff8c0ebb2d5d7e12356758e630a26677c"
    "ca37320b09c6eab9dfda617a07008ce83fb2a1226b0986dbca953ae86007a179",
    16,
)
_TEST_RSA_N = _TEST_RSA_P * _TEST_RSA_Q
_TEST_IMAGE_DIGEST = "sha256:" + ("c4" * 32)
_TEST_NOW_TS = 1_800_000_000
_TEST_HEIGHT = 1_950_000
_TEST_EXPIRY_HEIGHT = 2_000_000
_TEST_REGISTRY = "eip155:8453:0x8004000000000000000000000000000000008004"
_TEST_VALIDATOR = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
_TEST_REQ_HASH_A = "0x" + ("a1" * 32)
_TEST_REQ_HASH_B = "0x" + ("b2" * 32)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


_TEST_JWKS = {
    "keys": [
        {
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": "tdx-erc8004-key-1",
            "n": _b64u(_TEST_RSA_N.to_bytes(256, "big")),
            "e": "AQAB",
        }
    ]
}


def _sign_rs256_jwt(claims: dict[str, Any], kid: str = "tdx-erc8004-key-1") -> str:
    hdr_b64 = _b64u(json.dumps({"alg": "RS256", "kid": kid}, separators=(",", ":")).encode("utf-8"))
    pay_b64 = _b64u(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    msg = f"{hdr_b64}.{pay_b64}"
    digest = hashlib.sha256(msg.encode("ascii")).digest()
    em = b"\x00\x01" + (b"\xff" * 202) + bytes.fromhex("003031300d060960864801650304020105000420") + digest
    m_int = int.from_bytes(em, "big")
    dp = pow(65537, -1, _TEST_RSA_P - 1)
    dq = pow(65537, -1, _TEST_RSA_Q - 1)
    qinv = pow(_TEST_RSA_Q, -1, _TEST_RSA_P)
    s1 = pow(m_int, dp, _TEST_RSA_P)
    s2 = pow(m_int, dq, _TEST_RSA_Q)
    sig_int = s2 + _TEST_RSA_Q * (((s1 - s2) * qinv) % _TEST_RSA_P)
    return f"{msg}.{_b64u(sig_int.to_bytes(256, 'big'))}"


def _find_two_free_ports() -> tuple[int, int]:
    socks = []
    try:
        for _ in range(2):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            socks.append(s)
        return socks[0].getsockname()[1], socks[1].getsockname()[1]
    finally:
        for s in socks:
            s.close()


def _sigma_coll_coll_byte(items: list[bytes]) -> str:
    out = bytearray([0x1A])
    out.extend(vlq_encode(len(items)))
    for raw in items:
        out.extend(vlq_encode(len(raw)))
        out.extend(raw)
    return out.hex()


@pytest.fixture(scope="module")
def accountability_env() -> dict[str, Any]:
    """Construct real cryptographic Slot 4, Slot 3 FROST Warrant, VALUNPQ1 PeerCard, TDX JWT, & Autolykos2 NiPoPoW fixtures."""
    bureau = zk.FrostCreditBureau.setup_2of3(b"v120-erc8004-frost-bureau-seed")
    registry = zk.SlashRevocationRegistry()

    firms_sk = [
        zk.hedged_nonce_scalar(
            b"v120-erc8004-agent-sk",
            i.to_bytes(4, "big"),
            aux_rand=zk.blake2b256(f"v120-agent-aux-{i}".encode()),
        )
        for i in range(4)
    ]
    reqs = [
        bureau.create_blind_request(
            firms_sk[i],
            tier_bucket=1,
            clean_settlement_count=14 + i * 4,
            default_epoch_bitmap=0,
            expiry_height=_TEST_EXPIRY_HEIGHT,
            aux_rand=zk.blake2b256(f"v120-iss-aux-{i}".encode()),
        )
        for i in range(4)
    ]
    creds, cohort = bureau.issue_blind_batch_cohort(
        reqs, signer_ids=(1, 3), aux_rand=zk.blake2b256(b"v120-cohort-aux")
    )

    y_slash_sk = zk.hedged_nonce_scalar(b"v120-slash-escrow", b"y", aux_rand=zk.blake2b256(b"v120-ys"))
    y_slash_pk = zk.encode_point(zk.point_mul(y_slash_sk, zk.G))

    vault_nft_bytes = bytes.fromhex("df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16")
    vault_r8_hex = "6f9c28a5d4108b7e3c51f29a4b07e8d61c39a2f5804b7d1e9c2a6f30518d4e7b"
    bank_kp = KeyPair.from_seed(b"v120-erc8004-enclave-bank-kp")
    eph_kp = KeyPair.from_seed(b"v120-erc8004-enclave-eph-kp")
    pq_kp = pq.derive_hybrid_keypair_from_seed(bank_kp.secret_bytes)

    peer_card = PeerCard(
        peer_id="valun-erc8004-enclave-1",
        bank_pubkey33=bank_kp.pubkey,
        endpoint_url=E8.TEE_DEFAULT_AUDIENCE,
        capabilities=("BANK", "ERC8004", "P2P", "WARRANTY"),
        created_at=_TEST_NOW_TS - 60,
        pq_hybrid_pubkey=pq_kp.composite_pubkey_bytes,
    ).sign(bank_kp)

    # Mine genuine Autolykos2 (N = 2^26, k = 32) chain & upgrade fixture to chain-backed production format
    raw_nipopow = nb.build_synthetic_nipopow_fixture(
        chain_length=48,
        m=6,
        k=6,
        anchor_offset_from_tip=2,
        vault_nft_id_hex=vault_nft_bytes.hex(),
        bank_hot_pubkey_hex=bank_kp.pubkey.hex(),
        vault_r8_hex=vault_r8_hex,
        ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
        audience=E8.TEE_DEFAULT_AUDIENCE,
        seed=20261216,
    )
    nipopow_bundle = {
        "schema": raw_nipopow["schema"],
        "mode": "l1_autolykos2_nipopow",
        "live_l1_chain_backed": True,
        "proof": raw_nipopow["proof"],
    }
    anchor_h = raw_nipopow["proof"]["anchor_proof"]["anchor_height"]
    anchor_bh = raw_nipopow["proof"]["anchor_proof"]["anchor_block_hash"]

    caller_nonce_hex = "42" * 32
    binding_v3 = E8.compute_pq_hybrid_binding_hash_v3(
        caller_nonce_hex,
        bank_kp.pubkey.hex(),
        eph_kp.pubkey.hex(),
        pq_kp.composite_pubkey_hex,
    )
    jwt_token = _sign_rs256_jwt(
        {
            "iss": E8.TEE_EXPECTED_ISSUER,
            "aud": E8.TEE_DEFAULT_AUDIENCE,
            "iat": _TEST_NOW_TS - 30,
            "exp": _TEST_NOW_TS + 300,
            "hwmodel": E8.TEE_DEFAULT_HWMODEL,
            "swname": E8.TEE_EXPECTED_SWNAME,
            "secboot": True,
            "dbgstat": E8.TEE_EXPECTED_DBGSTAT,
            "submods": {"container": {"image_digest": _TEST_IMAGE_DIGEST}},
            "eat_nonce": [binding_v3],
        }
    )

    sr_unsigned = {
        "schema": E8.STATE_RECEIPT_SCHEMA_V2,
        "audience": E8.TEE_DEFAULT_AUDIENCE,
        "caller_nonce_hex": caller_nonce_hex,
        "peer_pubkey_hex": bank_kp.pubkey.hex(),
        "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
        "state_root_hex": vault_r8_hex + "00",
        "l1_vault_nft_id": vault_nft_bytes.hex(),
        "l1_vault_r8_hex": vault_r8_hex,
        "l1_anchor_height": anchor_h,
        "l1_anchor_block_hash": anchor_bh,
        "l1_anchor_verified": True,
        "issued_at": _TEST_NOW_TS - 5,
        "signature_alg": "secp256k1-schnorr-v1",
    }
    sr_sig = schnorr_sign(E8.build_state_receipt_v2_message(sr_unsigned), eph_kp.secret_bytes, eph_kp.pubkey)
    state_receipt = {**sr_unsigned, "signature_hex": sr_sig.hex()}

    tee_attestation = {
        "schema": E8.TEE_ATTESTATION_SCHEMA_V3,
        "enclave_mode": True,
        "caller_nonce_hex": caller_nonce_hex,
        "peer_pubkey_hex": bank_kp.pubkey.hex(),
        "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
        "pq_hybrid_pubkey_hex": pq_kp.composite_pubkey_hex,
        "token": jwt_token,
        "state_receipt": state_receipt,
    }

    quorum = S.FrostQuorum.run_dkg(b"v120-erc8004-surety-quorum", vault_nft_bytes)
    _, merchant_pk = S.keypair_from_seed(b"v120-erc8004-claimant")
    pred_hash = bytes.fromhex(E8.SLOT3_PREDICATE_HASHES["pred_agent_mandate_breach.es"])
    subject57 = bank_kp.pubkey + (b"\x77" * 16) + struct.pack(">Q", 10_000_000_000)
    warrant_id = S.compute_warrant_id(vault_nft_bytes, merchant_pk, subject57)
    warrant = S.ValunBearerWarrant.issue(
        quorum,
        vault_nft_id=vault_nft_bytes,
        warrant_id=warrant_id,
        claimant_pk=merchant_pk,
        payout_cap=10_000_000_000,
        expiry_height=_TEST_HEIGHT + 720,
        predicate_hash=pred_hash,
        pair=(1, 2),
    )
    quorum_pk = quorum.group_pk
    quorum.close()

    pinned_nipopow_policy = {
        "genesis_id": raw_nipopow["policy"]["genesis_id"],
        "autolykos_n": raw_nipopow["policy"]["autolykos_n"],
        "m": raw_nipopow["policy"]["m"],
        "k": raw_nipopow["policy"]["k"],
        "min_confirmations": 2,
        "max_anchor_age_blocks": 30,
        "min_nipopow_score": str(int(raw_nipopow["policy"]["min_nipopow_score"]) * 8),
        "min_cumulative_work": raw_nipopow["policy"]["min_cumulative_work"],
        "expected_vault_nft_id": vault_nft_bytes.hex(),
        "expected_bank_pubkey_hex": bank_kp.pubkey.hex(),
        "expected_ergo_tree_hash": nb.DEFAULT_ERGO_TREE_HASH_HEX,
        "max_target_nbits_hex": raw_nipopow["proof"]["prefix"][0]["nbits_hex"],
        "allow_synthetic_bundle": False,
    }

    base_policy = E8.Erc8004VerificationPolicy(
        expected_bureau_pubkey_hex=bureau.group_pubkey_bytes.hex(),
        expected_frost_quorum_pubkey_hex=quorum_pk.hex(),
        expected_image_digest=_TEST_IMAGE_DIGEST,
        jwks=_TEST_JWKS,
        nipopow_policy=pinned_nipopow_policy,
        current_height=_TEST_HEIGHT,
        now_ts=_TEST_NOW_TS,
        required_max_tier=1,
        required_min_clean_cycles=12,
        expected_avl_root_digest33_hex=registry.root_digest33.hex(),
        expected_active_slash_count=0,
        expected_bank_pubkey_hex=bank_kp.pubkey.hex(),
        y_slash_pubkey_hex=y_slash_pk.hex(),
    )

    return {
        "bureau": bureau,
        "firms_sk": firms_sk,
        "creds": creds,
        "cohort": cohort,
        "y_slash_sk": y_slash_sk,
        "y_slash_pk": y_slash_pk,
        "bank_kp": bank_kp,
        "eph_kp": eph_kp,
        "pq_kp": pq_kp,
        "peer_card": peer_card,
        "tee_attestation": tee_attestation,
        "nipopow_bundle": nipopow_bundle,
        "warrant": warrant,
        "quorum_pk": quorum_pk,
        "base_policy": base_policy,
    }


def _build_bundle(env: dict[str, Any], **overrides: Any) -> E8.Erc8004AccountabilityArtifacts:
    reg = overrides.pop("revocation_registry", None) or zk.SlashRevocationRegistry()
    idx = overrides.pop("agent_cred_idx", 0)
    raw_149b = E8.encode_blind_credential_149b(env["creds"][idx])
    params: dict[str, Any] = {
        "agent_registry": _TEST_REGISTRY,
        "agent_id": 42,
        "agent_name": "valun-prime-clearing-agent",
        "agent_description": "Zero-KYC Tier-1 ERC-8004 agent backed by Valun Slot 4 ZK credit and Slot 3 funded reserve surety.",
        "request_hash": _TEST_REQ_HASH_A,
        "validator_address": _TEST_VALIDATOR,
        "credential_or_149b": raw_149b,
        "sk_rep": env["firms_sk"][idx],
        "cohort": env["cohort"],
        "bureau_pubkey33": env["bureau"].group_pubkey_bytes,
        "revocation_registry": reg,
        "warrant": env["warrant"],
        "frost_quorum_pubkey33": env["quorum_pk"],
        "bank_keypair": env["bank_kp"],
        "peer_card": env["peer_card"],
        "tee_attestation": env["tee_attestation"],
        "nipopow_bundle": env["nipopow_bundle"],
        "current_height": _TEST_HEIGHT,
        "y_slash_pubkey33": env["y_slash_pk"],
    }
    params.update(overrides)
    return E8.build_erc8004_accountability_bundle(**params)


def test_erc8004_zero_third_party_imports_viewer_csp_and_frozen_rng_hedging(
    accountability_env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enforce zero third-party imports in `valun_core/erc8004_accountability.py`, strict offline CSP on
    `enclave/valun_proof_viewer.html`, and hedged nonces under completely frozen `os.urandom`."""
    stdlib = set(sys.stdlib_module_names)
    local_mods = {p.stem for p in (ROOT / "valun_core").glob("*.py")} | {"valun_core"}
    py_path = ROOT / "valun_core" / "erc8004_accountability.py"
    src = py_path.read_text(encoding="utf-8")
    assert "C:\\tmp" not in src and "c:\\tmp" not in src.lower()

    tree = ast.parse(src, filename=str(py_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib or top in local_mods, f"Forbidden third-party import: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib or top in local_mods, f"Forbidden third-party from-import: {node.module}"

    html_src = (ROOT / "enclave" / "valun_proof_viewer.html").read_text(encoding="utf-8")
    assert "connect-src 'none'" in html_src
    assert "./nipopow_verifier.mjs" in html_src
    assert "./verify_attestation_browser.js" in html_src
    for forbidden in ("fonts.googleapis.com", "cdn.", "unpkg.com", "jsdelivr.net", "fetch(", "XMLHttpRequest", "policyInput.value ="):
        assert forbidden not in html_src, f"Forbidden external/RPC/policy-overwrite token in viewer HTML: {forbidden}"
    assert "E_UNTRUSTED_POLICY_REJECTED" in html_src
    assert "verificationRunId" in html_src

    # Freeze OS RNG and verify two distinct ERC-8004 presentations still hedge every curve point & Schnorr nonce
    monkeypatch.setattr(os, "urandom", lambda n: b"\x00" * n)
    art1 = _build_bundle(accountability_env, agent_id=101, request_hash=_TEST_REQ_HASH_A)
    art2 = _build_bundle(accountability_env, agent_id=102, request_hash=_TEST_REQ_HASH_B)
    assert art1.proof_bundle["accountabilitySigHex"][:66] != art2.proof_bundle["accountabilitySigHex"][:66]
    pts1 = set(art1.proof_bundle["proofCore"]["slot4BlindCredit"]["points"].values())
    pts2 = set(art2.proof_bundle["proofCore"]["slot4BlindCredit"]["points"].values())
    assert len(pts1 & pts2) == 0


def test_a_valid_tier1_erc8004_bundle_and_fragment_guards(accountability_env: dict[str, Any]) -> None:
    """(a) Prove valid Tier-1 ERC-8004 registration, ValidationResponse, and `#proof=` URL verify cleanly
    and enforce strict byte/query-leak/base64url/duplicate-key bounds."""
    art = _build_bundle(accountability_env)
    assert art.zero_rpc_proof_url.startswith("enclave/valun_proof_viewer.html#proof=v1z.")
    assert len(art.zero_rpc_proof_url) < E8.MAX_PROOF_FRAGMENT_CHARS
    assert art.registration_json["type"] == E8.ERC8004_REGISTRATION_TYPE
    assert art.registration_json["supportedTrust"] == list(E8.SUPPORTED_TRUST_MODELS)
    assert {ep["name"] for ep in art.registration_json["endpoints"]} == {"MCP", "A2A", "valun-warranty"}
    assert art.validation_response["response"] == 100
    assert art.validation_response["evidenceHash"] == art.evidence_hash

    res = E8.verify_erc8004_accountability_bundle(
        art.zero_rpc_proof_url,
        policy=accountability_env["base_policy"],
        registration_json=art.registration_json,
        validation_response=art.validation_response,
    )
    assert res["ok"] is True
    assert res["zero_rpc"] is True
    assert res["validation_score"] == 100
    assert res["caip10_subject"] == f"{_TEST_REGISTRY}:42"
    assert res["gates"]["slot4_credit_and_slot3_warranty"]["slot4"]["tier_bucket"] == 1

    # Uncompressed v1j.<base64url> fragment also round-trips and verifies
    uncomp_url = E8.build_zero_rpc_proof_url(art.proof_bundle, compress=False)
    assert "#proof=v1j." in uncomp_url
    assert E8.verify_erc8004_accountability_bundle(uncomp_url, policy=accountability_env["base_policy"])["ok"] is True

    # HTTP query leak (`?proof=...`) MUST be rejected fail-closed!
    with pytest.raises(E8.Erc8004AccountabilityError) as err_q:
        E8.decode_proof_fragment(f"https://valun.tech/enclave/valun_proof_viewer.html?proof={art.proof_fragment}")
    assert err_q.value.code == "E_QUERY_LEAK_FORBIDDEN"

    # Decompression bomb (> 131,072 B decompressed from tiny DEFLATE payload) MUST fail closed!
    comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    bomb = comp.compress(b'{"a":"' + (b"x" * (E8.MAX_PROOF_BUNDLE_BYTES + 4096)) + b'"}') + comp.flush()
    bomb_frag = "#proof=v1z." + _b64u(bomb)
    assert len(bomb_frag) < 1024
    with pytest.raises(E8.Erc8004AccountabilityError) as err_bomb:
        E8.decode_proof_fragment(bomb_frag)
    assert err_bomb.value.code == "E_BUNDLE_TOO_LARGE"

    # Oversized fragment string (> 65,536 chars) rejected before base64 decoding
    with pytest.raises(E8.Erc8004AccountabilityError) as err_frag_big:
        E8.decode_proof_fragment("#proof=v1j." + ("A" * (E8.MAX_PROOF_FRAGMENT_CHARS + 10)))
    assert err_frag_big.value.code == "E_FRAGMENT_TOO_LARGE"

    # Duplicate JSON key smuggling rejected
    dup_raw = b'{"proofCore":1,"proofCore":2}'
    with pytest.raises(E8.Erc8004AccountabilityError) as err_dup:
        E8.decode_proof_fragment("#proof=v1j." + _b64u(dup_raw))
    assert err_dup.value.code == "E_DUPLICATE_JSON_KEY"


def test_b_two_presentations_of_same_149b_credential_unlinkable_and_both_verify(
    accountability_env: dict[str, Any],
) -> None:
    """(b) Prove two presentations rerandomized from the exact same `149 B` `BlindCreditCredential`
    share zero static curve points or scalars, leak zero bytes of `sk_rep`/`pk_rep`/`beta_blind`, and both verify."""
    cred0 = accountability_env["creds"][0]
    sk0 = accountability_env["firms_sk"][0]
    pk_rep0 = zk.encode_point(zk.point_mul(sk0, zk.G))
    raw_149 = E8.encode_blind_credential_149b(cred0)
    assert len(raw_149) == 149
    assert E8.decode_blind_credential_149b(raw_149) == cred0

    pres_1 = E8.rerandomize_erc8004_accountability_bundle(
        agent_registry=_TEST_REGISTRY,
        agent_id=42,
        agent_name="valun-agent-show-1",
        agent_description="First ERC-8004 ValidationRegistry presentation",
        request_hash=_TEST_REQ_HASH_A,
        validator_address=_TEST_VALIDATOR,
        credential_or_149b=raw_149,
        sk_rep=sk0,
        cohort=accountability_env["cohort"],
        bureau_pubkey33=accountability_env["bureau"].group_pubkey_bytes,
        revocation_registry=zk.SlashRevocationRegistry(),
        warrant=accountability_env["warrant"],
        frost_quorum_pubkey33=accountability_env["quorum_pk"],
        bank_keypair=accountability_env["bank_kp"],
        peer_card=accountability_env["peer_card"],
        tee_attestation=accountability_env["tee_attestation"],
        nipopow_bundle=accountability_env["nipopow_bundle"],
        current_height=_TEST_HEIGHT,
        y_slash_pubkey33=accountability_env["y_slash_pk"],
    )
    pres_2 = E8.rerandomize_erc8004_accountability_bundle(
        agent_registry=_TEST_REGISTRY,
        agent_id=42,
        agent_name="valun-agent-show-2",
        agent_description="Second ERC-8004 ValidationRegistry presentation",
        request_hash=_TEST_REQ_HASH_B,
        validator_address=_TEST_VALIDATOR,
        credential_or_149b=raw_149,
        sk_rep=sk0,
        cohort=accountability_env["cohort"],
        bureau_pubkey33=accountability_env["bureau"].group_pubkey_bytes,
        revocation_registry=zk.SlashRevocationRegistry(),
        warrant=accountability_env["warrant"],
        frost_quorum_pubkey33=accountability_env["quorum_pk"],
        bank_keypair=accountability_env["bank_kp"],
        peer_card=accountability_env["peer_card"],
        tee_attestation=accountability_env["tee_attestation"],
        nipopow_bundle=accountability_env["nipopow_bundle"],
        current_height=_TEST_HEIGHT,
        y_slash_pubkey33=accountability_env["y_slash_pk"],
    )

    r1 = E8.verify_erc8004_accountability_bundle(pres_1.zero_rpc_proof_url, policy=accountability_env["base_policy"])
    r2 = E8.verify_erc8004_accountability_bundle(pres_2.zero_rpc_proof_url, policy=accountability_env["base_policy"])
    assert r1["ok"] is True and r2["ok"] is True
    assert r1["validation_score"] == r2["validation_score"] == 100

    s4_1 = pres_1.proof_bundle["proofCore"]["slot4BlindCredit"]
    s4_2 = pres_2.proof_bundle["proofCore"]["slot4BlindCredit"]
    pts_1 = set(s4_1["points"].values()) | {
        s4_1["slashRevocation"]["slashEscrow"]["c1Hex"],
        s4_1["slashRevocation"]["slashEscrow"]["c2Hex"],
        s4_1["slashRevocation"]["slashEscrow"]["f1Hex"],
        s4_1["slashRevocation"]["slashEscrow"]["f2Hex"],
    }
    pts_2 = set(s4_2["points"].values()) | {
        s4_2["slashRevocation"]["slashEscrow"]["c1Hex"],
        s4_2["slashRevocation"]["slashEscrow"]["c2Hex"],
        s4_2["slashRevocation"]["slashEscrow"]["f1Hex"],
        s4_2["slashRevocation"]["slashEscrow"]["f2Hex"],
    }
    assert len(pts_1 & pts_2) == 0, "Rerandomized Slot 4 presentations must share zero curve points"
    assert set(s4_1["proofs"]["cohortRingProof"]["challengesHex"]).isdisjoint(
        s4_2["proofs"]["cohortRingProof"]["challengesHex"]
    )

    # Zero secret/static identity leakage inside serialized registration & proof JSON
    serialized_json = json.dumps(pres_1.proof_bundle)
    assert pk_rep0.hex() not in serialized_json
    assert f"{sk0:064x}" not in serialized_json
    assert f"{cred0.beta_blind:064x}" not in serialized_json


def test_c_cross_agent_transplant_tamper_peercard_pq_and_nipopow_rejections(
    accountability_env: dict[str, Any],
) -> None:
    """(c) Prove cross-agent `agentId` transplant, `evidenceHash` tamper, missing `PeerCard` Schnorr (`bind_pq=1`),
    and synthetic/low-work `NiPoPoW` bundles all fail closed."""
    art = _build_bundle(accountability_env)
    pol: E8.Erc8004VerificationPolicy = accountability_env["base_policy"]
    bank_kp: KeyPair = accountability_env["bank_kp"]

    # 1. Policy expects agentId=999 while proof is bound to agentId=42 -> E_ERC8004_CONTEXT_MISMATCH
    pol_wrong_agent = dataclasses.replace(pol, expected_agent_id=999)
    with pytest.raises(E8.Erc8004AccountabilityError) as e_pol_aid:
        E8.verify_erc8004_accountability_bundle(art.zero_rpc_proof_url, policy=pol_wrong_agent)
    assert e_pol_aid.value.code == "E_ERC8004_CONTEXT_MISMATCH"

    # 2. Naive `agentId` mutation without recomputing `evidenceHash` -> E_EVIDENCE_HASH_MISMATCH
    naive_transplant = copy.deepcopy(art.proof_bundle)
    naive_transplant["proofCore"]["agentId"] = 777
    naive_transplant["proofCore"]["caip10Subject"] = f"{_TEST_REGISTRY}:777"
    with pytest.raises(E8.Erc8004AccountabilityError) as e_hash:
        E8.verify_erc8004_accountability_bundle(naive_transplant, policy=pol)
    assert e_hash.value.code == "E_EVIDENCE_HASH_MISMATCH"

    # 3. Full Sybil transplant: attacker rewrites `agentId=777` + `validationSummary`, recomputes `evidenceHash`,
    #    and EVEN signs with `bank_kp`, keeping Agent 42's Slot-4 ZK proof -> E_ERC8004_CONTEXT_MISMATCH!
    rehashed_transplant = copy.deepcopy(art.proof_bundle)
    rehashed_transplant["proofCore"]["agentId"] = 777
    rehashed_transplant["proofCore"]["caip10Subject"] = f"{_TEST_REGISTRY}:777"
    rehashed_transplant["validationSummary"]["agentId"] = 777
    new_ev = E8.compute_evidence_hash(rehashed_transplant["proofCore"])
    rehashed_transplant["evidenceHash"] = new_ev
    rehashed_transplant["accountabilitySigHex"] = schnorr_sign(
        E8.accountability_signing_digest(new_ev), bank_kp.secret_bytes, bank_kp.pubkey
    ).hex()
    with pytest.raises(E8.Erc8004AccountabilityError) as e_ctx:
        E8.verify_erc8004_accountability_bundle(rehashed_transplant, policy=pol)
    assert e_ctx.value.code == "E_ERC8004_CONTEXT_MISMATCH"

    # 4. Attacker ALSO overwrites `verifierContextHex` to match `agentId=777` -> NIZK Fiat-Shamir fails closed!
    forged_vc_transplant = copy.deepcopy(rehashed_transplant)
    new_vc = E8.compute_erc8004_verifier_context(
        agent_registry=_TEST_REGISTRY,
        agent_id=777,
        request_hash=_TEST_REQ_HASH_A,
        vault_nft_id_hex=accountability_env["warrant"].vault_nft_id.hex(),
        warrant_id_hex=accountability_env["warrant"].warrant_id.hex(),
        peer_pubkey_hex=bank_kp.pubkey.hex(),
    )
    forged_vc_transplant["proofCore"]["slot4BlindCredit"]["verifierContextHex"] = new_vc.hex()
    new_ev2 = E8.compute_evidence_hash(forged_vc_transplant["proofCore"])
    forged_vc_transplant["evidenceHash"] = new_ev2
    forged_vc_transplant["accountabilitySigHex"] = schnorr_sign(
        E8.accountability_signing_digest(new_ev2), bank_kp.secret_bytes, bank_kp.pubkey
    ).hex()
    with pytest.raises(E8.Erc8004AccountabilityError) as e_nizk:
        E8.verify_erc8004_accountability_bundle(forged_vc_transplant, policy=pol)
    assert e_nizk.value.code == "E_SLOT4_PROOF_INVALID"

    # 5. Missing PeerCard Schnorr signature (`bind_pq=1`) -> E_CARD_SIGNATURE
    no_card_sig = copy.deepcopy(art.proof_bundle)
    no_card_sig["proofCore"]["peerCard"]["signature_hex"] = ""
    ev_nc = E8.compute_evidence_hash(no_card_sig["proofCore"])
    no_card_sig["evidenceHash"] = ev_nc
    no_card_sig["accountabilitySigHex"] = schnorr_sign(
        E8.accountability_signing_digest(ev_nc), bank_kp.secret_bytes, bank_kp.pubkey
    ).hex()
    with pytest.raises(E8.Erc8004AccountabilityError) as e_csig:
        E8.verify_erc8004_accountability_bundle(no_card_sig, policy=pol)
    assert e_csig.value.code == "E_CARD_SIGNATURE"

    # 6. PQ downgrade (`valun-tee-attestation/2`) -> E_PQ_DOWNGRADE
    pq_down = copy.deepcopy(art.proof_bundle)
    pq_down["proofCore"]["teeAttestation"]["schema"] = "valun-tee-attestation/2"
    ev_pq = E8.compute_evidence_hash(pq_down["proofCore"])
    pq_down["evidenceHash"] = ev_pq
    pq_down["accountabilitySigHex"] = schnorr_sign(
        E8.accountability_signing_digest(ev_pq), bank_kp.secret_bytes, bank_kp.pubkey
    ).hex()
    with pytest.raises(E8.Erc8004AccountabilityError) as e_pq:
        E8.verify_erc8004_accountability_bundle(pq_down, policy=pol)
    assert e_pq.value.code == "E_PQ_DOWNGRADE"

    # 7. Synthetic NiPoPoW bundle (`live_l1_chain_backed: False`) rejected under production policy -> E_SYNTHETIC_BUNDLE
    syn_bundle = copy.deepcopy(art.proof_bundle)
    syn_bundle["proofCore"]["nipopowBundle"]["live_l1_chain_backed"] = False
    ev_syn = E8.compute_evidence_hash(syn_bundle["proofCore"])
    syn_bundle["evidenceHash"] = ev_syn
    syn_bundle["accountabilitySigHex"] = schnorr_sign(
        E8.accountability_signing_digest(ev_syn), bank_kp.secret_bytes, bank_kp.pubkey
    ).hex()
    with pytest.raises(E8.Erc8004AccountabilityError) as e_syn:
        E8.verify_erc8004_accountability_bundle(syn_bundle, policy=pol)
    assert e_syn.value.code == "E_SYNTHETIC_BUNDLE"


def test_d_post_slash_revoked_cohort_fails_closed_on_python_and_live_ergo_608_vm(
    accountability_env: dict[str, Any],
) -> None:
    """(d) Execute real Sidecar Slot 4 (`v20_credit_tier_verifier.es`) verification on live unmodified
    `ergo-6.0.8.jar` proving pre-slash acceptance, L1 slash AVL+ registration, post-slash Sybil reuse
    fail-closed rejection, and honest cohort peer survival."""
    ergo_jar = S.resolve_ergo_jar()
    assert ergo_jar.is_file(), f"Required unmodified ergo-6.0.8.jar missing at {ergo_jar}"

    bureau: zk.FrostCreditBureau = accountability_env["bureau"]
    cohort: zk.EpochCohortRing = accountability_env["cohort"]
    creds: list[zk.BlindCreditCredential] = accountability_env["creds"]
    firms_sk: list[int] = accountability_env["firms_sk"]
    y_slash_sk: int = accountability_env["y_slash_sk"]
    bank_kp: KeyPair = accountability_env["bank_kp"]
    pol: E8.Erc8004VerificationPolicy = accountability_env["base_policy"]

    # Step 1: Pre-slash Agent 0 builds valid ERC-8004 bundle with VerifiableSlashEscrow
    live_reg = zk.SlashRevocationRegistry()
    art_agent0_pre = _build_bundle(accountability_env, revocation_registry=live_reg, agent_cred_idx=0, agent_id=42)
    assert E8.verify_erc8004_accountability_bundle(art_agent0_pre.zero_rpc_proof_url, policy=pol)["ok"] is True

    pres0_pre, _, _ = E8.deserialize_slot4_presentation(
        art_agent0_pre.proof_bundle["proofCore"]["slot4BlindCredit"]
    )
    assert pres0_pre.slash_escrow is not None

    # Step 2: Agent 0 defaults on L1 -> decrypt VerifiableSlashEscrow -> register Q_rep into Scorex AVL+ tree
    recovered_q0 = zk.decrypt_slash_escrow_on_l1_default(pres0_pre.slash_escrow, y_slash_sk)
    assert recovered_q0 == zk.compute_revocation_point(firms_sk[0])
    live_reg.register_l1_slash(recovered_q0, slash_height=_TEST_HEIGHT + 5)
    assert live_reg.active_slash_count == 1

    pol_post_slash = dataclasses.replace(
        pol,
        expected_avl_root_digest33_hex=live_reg.root_digest33.hex(),
        expected_active_slash_count=1,
    )

    # (i) Replaying Agent 0's pre-slash `#proof=` URL fails closed against updated AVL+ root
    with pytest.raises(E8.Erc8004AccountabilityError) as e_stale:
        E8.verify_erc8004_accountability_bundle(art_agent0_pre.zero_rpc_proof_url, policy=pol_post_slash)
    assert e_stale.value.code == "E_SLOT4_REVOKED_STALE_ROOT"

    # (ii) Slashed Agent 0 attempting to mint fresh Sybil `agentId = 99` with its 149 B credential fails closed
    with pytest.raises(E8.Erc8004AccountabilityError) as e_slashed_build:
        _build_bundle(accountability_env, revocation_registry=live_reg, agent_cred_idx=0, agent_id=99)
    assert e_slashed_build.value.code == "E_SLOT4_CREDENTIAL_SLASHED"

    # (iii) Honest Peer Agent 1 in the EXACT SAME Tier-1 cohort builds & verifies cleanly post-slash!
    art_peer1_post = _build_bundle(accountability_env, revocation_registry=live_reg, agent_cred_idx=1, agent_id=88)
    peer1_res = E8.verify_erc8004_accountability_bundle(art_peer1_post.zero_rpc_proof_url, policy=pol_post_slash)
    assert peer1_res["ok"] is True and peer1_res["validation_score"] == 100
    pres1_post, _, _ = E8.deserialize_slot4_presentation(
        art_peer1_post.proof_bundle["proofCore"]["slot4BlindCredit"]
    )

    # (iv) Slashed attacker manually crafts raw post-slash bundle with W_0 == V -> fails closed in Python verifier!
    crafted_slashed_bundle = copy.deepcopy(art_peer1_post.proof_bundle)
    v_hex = crafted_slashed_bundle["proofCore"]["slot4BlindCredit"]["points"]["vHex"]
    crafted_slashed_bundle["proofCore"]["slot4BlindCredit"]["slashRevocation"]["slashExclusions"][0]["wSlashHex"] = v_hex
    ev_craft = E8.compute_evidence_hash(crafted_slashed_bundle["proofCore"])
    crafted_slashed_bundle["evidenceHash"] = ev_craft
    crafted_slashed_bundle["accountabilitySigHex"] = schnorr_sign(
        E8.accountability_signing_digest(ev_craft), bank_kp.secret_bytes, bank_kp.pubkey
    ).hex()
    with pytest.raises(E8.Erc8004AccountabilityError) as e_craft:
        E8.verify_erc8004_accountability_bundle(crafted_slashed_bundle, policy=pol_post_slash)
    assert e_craft.value.code == "E_SLOT4_CREDENTIAL_SLASHED"

    # Step 3: Execute live unmodified `ergo-6.0.8.jar` Sigma VM verification on `v20_credit_tier_verifier.es`!
    slot4_src = S.load_contract_source("v20_credit_tier_verifier.es")
    manifest = json.loads((ROOT / "contracts" / "COMPILED_MANIFEST.json").read_text(encoding="utf-8"))["contracts"]
    ergo_tree_hex = manifest["v20_credit_tier_verifier.es"]["ergo_tree_hex"]
    bill_auth_hex = "32" * 32

    def _mk_box(val: int, tree_hex: str, ch: int, assets: list[dict[str, Any]], regs: dict[str, str], tx_hex: str) -> dict[str, Any]:
        raw = serialize_ergo_box(
            value=val,
            ergo_tree_hex=tree_hex,
            creation_height=ch,
            assets=assets,
            registers=regs,
            tx_id_hex=tx_hex,
            index=0,
        )
        return {
            "boxId": zk.blake2b256(raw).hex(),
            "value": val,
            "ergoTree": tree_hex,
            "assets": assets,
            "creationHeight": ch,
            "additionalRegisters": regs,
            "transactionId": tx_hex,
            "index": 0,
        }

    def _mk_slot4_box(root33: bytes, slash_cnt: int, tx_hex: str) -> dict[str, Any]:
        return _mk_box(
            2_000_000,
            ergo_tree_hex,
            1_940_000,
            [{"tokenId": bill_auth_hex, "amount": 1}],
            {
                "R4": sigma_avl_tree(root33, tree_flags=0x07, key_length=32),
                "R5": sigma_coll_int([1, 12, slash_cnt]),
                "R6": sigma_group_element(bureau.group_pubkey_bytes),
            },
            tx_hex,
        )

    def _mk_action0_ext(p: zk.CreditPresentation) -> dict[str, str]:
        pts8 = [
            p.c_cred_bytes,
            p.j_ctx_bytes,
            p.w_ctx_bytes,
            p.d_prime_bytes,
            p.u_bytes,
            p.v_bytes,
            p.e_bytes,
            p.delta_bytes,
        ]
        return {
            "0": sigma_byte(0),
            "1": sigma_coll_group_element(pts8),
            "3": sigma_coll_group_element([ex.w_slash_bytes for ex in p.slash_exclusions]),
            "4": _sigma_coll_coll_byte([ex.avl_lookup_proof for ex in p.slash_exclusions]),
        }

    def _mk_ctx(h: int, in_b: dict[str, Any], out_b: dict[str, Any], data_b: list[dict[str, Any]], ext: dict[str, str]) -> dict[str, Any]:
        return {
            "lastBlockUtxoRoot": {
                "digest": zk.SCOREX_EMPTY_DIGEST_HEX,
                "treeFlags": 7,
                "keyLength": 32,
                "valueLength": None,
            },
            "headers": [],
            "preHeader": {
                "timestamp": 1_765_580_000_000,
                "version": 3,
                "nBits": 19857408,
                "height": h,
                "parentId": "00" * 32,
                "votes": "000000",
                "minerPk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            },
            "dataBoxes": data_b,
            "boxesToSpend": [in_b],
            "spendingTransaction": {
                "id": zk.blake2b256(f"erc8004-vm-{h}-{in_b['boxId']}".encode()).hex(),
                "inputs": [{"boxId": in_b["boxId"], "spendingProof": {"proofBytes": "", "extension": ext}}],
                "dataInputs": [{"boxId": d["boxId"]} for d in data_b],
                "outputs": [out_b],
            },
            "selfIndex": 0,
            "extension": ext,
            "validationSettings": S.ERGO_VALIDATION_SETTINGS_HEX,
            "costLimit": 1_000_000,
            "initCost": 0,
            "scriptVersion": 1,
        }

    coh_attr_b = zk.compute_cohort_attribute_point(cohort.tier_bucket, cohort.min_clean_cycles, cohort.expiry_height)
    cohort_data_box = _mk_box(
        1_000_000,
        p2pk_ergo_tree_hex(bureau.group_pubkey_bytes),
        1_940_000,
        [{"tokenId": bill_auth_hex, "amount": 1}],
        {
            "R4": sigma_coll_group_element(cohort.neg_leaf_commitments),
            "R5": sigma_coll_int([cohort.tier_bucket, cohort.min_clean_cycles, cohort.expiry_height]),
            "R6": sigma_group_element(zk.encode_point(zk.H_REV)),
            "R7": sigma_group_element(coh_attr_b),
        },
        "cc" * 32,
    )

    empty_root33 = bytes.fromhex(zk.SCOREX_EMPTY_DIGEST_HEX)
    box_pre_in = _mk_slot4_box(empty_root33, 0, "11" * 32)
    box_pre_out = _mk_slot4_box(empty_root33, 0, "12" * 32)
    box_slashed_in = _mk_slot4_box(live_reg.root_digest33, 1, "13" * 32)
    box_slashed_out = _mk_slot4_box(live_reg.root_digest33, 1, "14" * 32)

    api_port, p2p_port = _find_two_free_ports()
    with S.OfflineErgo6VM(api_port=api_port, p2p_port=p2p_port, api_key="valun-v120-erc8004-vm", ergo_jar=ergo_jar) as vm:
        assert vm.version == "6.0.8"

        # 1. Pre-slash ERC-8004 Slot-4 presentation reduces cleanly to non-trivial SigmaTree (not False!)
        res_pre = vm.execute_with_context(
            slot4_src,
            _mk_ctx(_TEST_HEIGHT, box_pre_in, box_pre_out, [cohort_data_box], _mk_action0_ext(pres0_pre)),
            tree_version=1,
        )
        assert res_pre["value"] != {"op": -46, "condition": False}

        # 2. Action 1 L1 slash root transition accepted by Sidecar Slot 4 covenant
        res_slash_reg = vm.execute_with_context(
            slot4_src,
            _mk_ctx(_TEST_HEIGHT + 5, box_pre_in, box_slashed_in, [], {"0": sigma_byte(1)}),
            tree_version=1,
        )
        assert res_slash_reg["value"] != {"op": -46, "condition": False}

        # 3. Post-slash revoked Agent 0 replay (`W_0 == V`) REJECTED (`condition: False`) on live ergo-6.0.8.jar!
        ext_revoked_w_eq_v = _mk_action0_ext(pres1_post)
        ext_revoked_w_eq_v["3"] = sigma_coll_group_element([pres1_post.v_bytes])
        res_revoked_1 = vm.execute_with_context(
            slot4_src,
            _mk_ctx(_TEST_HEIGHT + 10, box_slashed_in, box_slashed_out, [cohort_data_box], ext_revoked_w_eq_v),
            tree_version=1,
        )
        assert res_revoked_1["value"] == {"op": -46, "condition": False}

        # 4. Post-slash Agent 0 replaying pre-slash empty-witness extension (`ws = []` against `slashCnt == 1`) REJECTED!
        res_revoked_2 = vm.execute_with_context(
            slot4_src,
            _mk_ctx(_TEST_HEIGHT + 10, box_slashed_in, box_slashed_out, [cohort_data_box], _mk_action0_ext(pres0_pre)),
            tree_version=1,
        )
        assert res_revoked_2["value"] == {"op": -46, "condition": False}

        # 5. Honest Peer Agent 1's post-slash ERC-8004 presentation ACCEPTED on live ergo-6.0.8.jar!
        res_peer1 = vm.execute_with_context(
            slot4_src,
            _mk_ctx(_TEST_HEIGHT + 10, box_slashed_in, box_slashed_out, [cohort_data_box], _mk_action0_ext(pres1_post)),
            tree_version=1,
        )
        assert res_peer1["value"] != {"op": -46, "condition": False}
