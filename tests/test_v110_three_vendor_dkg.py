"""Tests for Wave 5 3-Vendor Zero-Trust Mutual-Attestation DKG & nonroot-A Enclave Hardening.

Covers:
  1. Pure-stdlib RFC crypto test vectors (Ed25519 RFC 8032, ChaCha20-Poly1305 RFC 8439,
     HKDF-SHA256 RFC 5869, P-256/P-384/secp256k1 ECDSA+ECDH, RSA-2048 RS256, RFC 5280 X.509 DER).
  2. `enclave/RELEASE_MEASUREMENTS.json` schema & Ed25519 signature verification.
  3. Full 4-stage 3-vendor mutual-attestation DKG (`GCP_INTEL_TDX`, `GCP_AMD_SEV_SNP`,
     `AWS_NITRO_ENCLAVE`), 2-of-3 FROST Ergo Schnorr receipts, all 36/36 operator-injection
     rejections (12/12 required classes + 24 sub-mutations), 11 symbolic delivery/spot invariants,
     and 3-vendor FinOps stack totals.
  4. `nonroot-A` enclave hardening across Dockerfile, Caddyfile, Terraform, entrypoint, and
     `enclave/verify_reproducible.py --static-only`.
  5. Zero third-party pip imports AST audit across all of `valun_core/`.
"""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import secrets
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from valun_core import three_vendor_dkg as dkg
from valun_core.schnorr import schnorr_verify


# ---------------------------------------------------------------------------
# 1. Pure-Python RFC Crypto Vector Self-Tests
# ---------------------------------------------------------------------------

def test_rfc8032_ed25519_vectors_and_rejections():
    # RFC 8032 §7.1 TEST 1 (empty message)
    sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert dkg.ed25519_public_key(sk1) == pk1
    assert dkg.ed25519_sign(sk1, b"") == sig1
    dkg.ed25519_verify(pk1, sig1, b"")

    # RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
    sk2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    sig2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert dkg.ed25519_public_key(sk2) == pk2
    assert dkg.ed25519_sign(sk2, b"\x72") == sig2
    dkg.ed25519_verify(pk2, sig2, b"\x72")

    # RFC 8032 §7.1 TEST 3 (2-byte message 0xaf82)
    sk3 = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    pk3 = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
    sig3 = bytes.fromhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    )
    assert dkg.ed25519_public_key(sk3) == pk3
    assert dkg.ed25519_sign(sk3, bytes.fromhex("af82")) == sig3
    dkg.ed25519_verify(pk3, sig3, bytes.fromhex("af82"))

    # Tampered message, tampered signature, and non-canonical S >= L MUST fail
    with pytest.raises(ValueError):
        dkg.ed25519_verify(pk1, sig1, b"\x00")
    with pytest.raises(ValueError):
        dkg.ed25519_verify(pk1, dkg.flip(sig1), b"")
    s_noncanon = (int.from_bytes(sig1[32:], "little") + dkg._ED_L).to_bytes(32, "little")
    with pytest.raises(ValueError, match="non-canonical"):
        dkg.ed25519_verify(pk1, sig1[:32] + s_noncanon, b"")


def test_rfc8439_chacha20_poly1305_and_rfc5869_hkdf():
    # RFC 8439 §2.8.2 AEAD test vector
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    expected_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    )
    expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

    aead = dkg.ChaCha20Poly1305(key)
    sealed = aead.encrypt(nonce, pt, aad)
    assert sealed == expected_ct + expected_tag
    assert aead.decrypt(nonce, sealed, aad) == pt

    # Any bit flip in ciphertext, tag, nonce, or AAD fails authentication
    for bad_nonce, bad_ct, bad_aad in (
        (dkg.flip(nonce), sealed, aad),
        (nonce, dkg.flip(sealed), aad),
        (nonce, bytes([sealed[0] ^ 1]) + sealed[1:], aad),
        (nonce, sealed, aad + b"!"),
        (nonce, sealed[:15], aad),
    ):
        with pytest.raises(ValueError):
            aead.decrypt(bad_nonce, bad_ct, bad_aad)

    # RFC 5869 Appendix A.1 HKDF-SHA256 Test Case 1
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected_okm = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    assert dkg.hkdf_sha256(ikm, 42, salt=salt, info=info) == expected_okm


def test_ec_curves_ecdsa_ecdh_and_x509_der_strictness():
    # Verify all 3 curves (secp256k1, P-256, P-384) ECDSA raw/DER + ECDH symmetry
    for curve in (dkg.SECP256K1, dkg.P256, dkg.P384):
        sk1 = dkg.ECPrivateKey.generate(curve)
        sk2 = dkg.ECPrivateKey.generate(curve)
        pk1, pk2 = sk1.public_key(), sk2.public_key()
        assert dkg.ECPublicKey.from_encoded_point(curve, pk1.compressed()) == pk1
        assert dkg.ECPublicKey.from_encoded_point(curve, pk1.uncompressed()) == pk1
        assert sk1.ecdh(pk2) == sk2.ecdh(pk1)
        assert len(sk1.ecdh(pk2)) == curve.size

        msg = b"valun-3vendor-curve-check:" + curve.name.encode()
        raw_sig = sk1.sign_ecdsa_raw(msg)
        pk1.verify_ecdsa_raw(raw_sig, msg)
        with pytest.raises(ValueError):
            pk1.verify_ecdsa_raw(dkg.flip(raw_sig), msg)
        with pytest.raises(ValueError):
            pk2.verify_ecdsa_raw(raw_sig, msg)

        der_sig = sk1.sign_ecdsa_der(msg)
        pk1.verify_ecdsa_der(der_sig, msg)
        with pytest.raises(ValueError):
            pk1.verify_ecdsa_der(der_sig + b"\x00", msg)

    # X.509 strict DER chain checks (unrecognized critical extension & trailing garbage rejected)
    clock = datetime(2026, 12, 16, 18, 0, 0, tzinfo=timezone.utc)
    auth = dkg.Authority.make(2, clock=clock)
    ders = auth.ders()
    pub = dkg.chain_key(2, ders, ders[-1], clock=clock)
    assert pub == auth.key.public_key()
    with pytest.raises(dkg.Reject, match="certificate encoding"):
        dkg.chain_key(2, [ders[0] + b"\x00", ders[1], ders[2]], ders[-1], clock=clock)


# ---------------------------------------------------------------------------
# 2. Signed `enclave/RELEASE_MEASUREMENTS.json` Schema & Signature Gate
# ---------------------------------------------------------------------------

def test_release_measurements_manifest_schema_and_ed25519_signature():
    manifest_path = REPO_ROOT / "enclave" / "RELEASE_MEASUREMENTS.json"
    assert manifest_path.is_file()
    raw = manifest_path.read_bytes()
    release = dkg.authenticate_manifest(raw)

    assert release["profile"] == "OFFLINE_FIXTURE_ONLY/v1"
    assert not hasattr(dkg, "REVISION"), "mutable REVISION must be externalized out of three_vendor_dkg.py"
    assert re.fullmatch(r"[0-9a-f]{40}", release["commit"])
    assert release["minimum_swversion"] == 261200
    assert release["epoch"] == 1
    staged = set(dkg.staged_source_files(REPO_ROOT))
    assert set(release["git_sources"]) == staged
    assert dkg.MANIFEST_RELPATH not in release["git_sources"]
    assert "valun_core/node.py" in release["git_sources"]
    assert "valun_core/package_data/COMPILED_MANIFEST.json" in release["git_sources"]
    assert "enclave/requirements-enclave.lock" in release["git_sources"]
    m = release["measurements"]
    assert m["tdx_oci_sha256"].startswith("sha256:") and len(m["tdx_oci_sha256"]) == 71
    assert m["sev_snp_oci_sha256"].startswith("sha256:") and len(m["sev_snp_oci_sha256"]) == 71
    for key in ("tdx_mrtd", "snp_measurement", "nitro_eif_pcr0_sha384", "pcr1", "pcr2", "pcr8", "rtmr0", "rtmr1", "rtmr2", "rtmr3"):
        assert re.fullmatch(r"[0-9a-f]{96}", m[key])

    # Any tampering with the signed manifest fails Ed25519 verification
    tampered = json.loads(raw)
    tampered["release"]["minimum_swversion"] = 261001
    with pytest.raises(dkg.Reject, match="release signature"):
        dkg.authenticate_manifest(dkg.canonical(tampered))

    # Live worktree source_projection() signed with a fresh Ed25519 release key passes verify_source_tree=True
    seed = secrets.token_bytes(32)
    pub_hex = dkg.ed25519_public_key(seed).hex()
    proj = dkg.source_projection(REPO_ROOT)
    sig_hex = dkg.ed25519_sign(seed, dkg.canonical(proj)).hex()
    fresh_manifest = dkg.canonical({"release": proj, "ed25519_signature": sig_hex})
    authenticated = dkg.authenticate_manifest(
        fresh_manifest,
        release_public_hex=pub_hex,
        verify_source_tree=True,
        repo_root=REPO_ROOT,
    )
    assert authenticated["source_sha256"] == proj["source_sha256"]
    assert dkg.authenticate_manifest(raw, verify_source_tree=True, repo_root=REPO_ROOT)["source_sha256"] == release["source_sha256"]


def test_authenticate_manifest_prod_profile_and_stage_context_excludes_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Blocker #7 regression: non-fixture VALUN_THREE_VENDOR_PROD/v1 validates git_sources + source_sha256,
    OFFLINE_FIXTURE_ONLY/v1 stays strict, and stage_context / .dockerignore exclude RELEASE_MEASUREMENTS.json."""
    from enclave import verify_reproducible as vr

    seed = secrets.token_bytes(32)
    pub_hex = dkg.ed25519_public_key(seed).hex()
    commit = "b" * 40
    proj = dkg.source_projection(REPO_ROOT, commit=commit)
    prod_measurements = {
        "tdx_oci_sha256": "sha256:" + "11" * 32,
        "sev_snp_oci_sha256": "sha256:" + "11" * 32,
        "tdx_mrtd": "22" * 48,
        "snp_measurement": "33" * 48,
        "nitro_eif_pcr0_sha384": "44" * 48,
        "pcr1": "55" * 48,
        "pcr2": "66" * 48,
        "pcr8": "77" * 48,
        "rtmr0": "88" * 48,
        "rtmr1": "99" * 48,
        "rtmr2": "aa" * 48,
        "rtmr3": "bb" * 48,
    }
    prod_release = {
        "profile": "VALUN_THREE_VENDOR_PROD/v1",
        "commit": commit,
        "git_sources": proj["git_sources"],
        "source_sha256": proj["source_sha256"],
        "measurements": prod_measurements,
        "minimum_swversion": 261201,
        "network": "cc" * 32,
        "vault": "dd" * 32,
        "epoch": 2,
    }
    prod_raw = dkg.canonical({"release": prod_release, "ed25519_signature": dkg.ed25519_sign(seed, dkg.canonical(prod_release)).hex()})
    verified = dkg.authenticate_manifest(
        prod_raw, release_public_hex=pub_hex, verify_source_tree=True, repo_root=REPO_ROOT, expected_commit=commit
    )
    assert verified["profile"] == "VALUN_THREE_VENDOR_PROD/v1"
    assert verified["measurements"] == prod_measurements

    # Mismatched commit or tampered git_sources (even re-signed) MUST fail closed
    with pytest.raises(dkg.Reject, match="source projection"):
        dkg.authenticate_manifest(
            prod_raw, release_public_hex=pub_hex, verify_source_tree=True, repo_root=REPO_ROOT, expected_commit="c" * 40
        )
    bad_sources = json.loads(json.dumps(proj["git_sources"]))
    bad_sources["valun_core/__init__.py"]["sha256"] = "00" * 32
    bad_release = {**prod_release, "git_sources": bad_sources, "source_sha256": dkg.h(dkg.canonical(bad_sources)).hex()}
    bad_raw = dkg.canonical({"release": bad_release, "ed25519_signature": dkg.ed25519_sign(seed, dkg.canonical(bad_release)).hex()})
    with pytest.raises(dkg.Reject, match="source projection"):
        dkg.authenticate_manifest(bad_raw, release_public_hex=pub_hex, verify_source_tree=True, repo_root=REPO_ROOT)

    # OFFLINE_FIXTURE_ONLY/v1 still rejects custom measurements even when re-signed
    bad_offline = {**proj, "measurements": prod_measurements}
    bad_offline_raw = dkg.canonical({"release": bad_offline, "ed25519_signature": dkg.ed25519_sign(seed, dkg.canonical(bad_offline)).hex()})
    with pytest.raises(dkg.Reject, match="source projection"):
        dkg.authenticate_manifest(bad_offline_raw, release_public_hex=pub_hex, verify_source_tree=True, repo_root=REPO_ROOT)

    # stage_context and .dockerignore exclude enclave/RELEASE_MEASUREMENTS.json (no Commit A/B OCI circularity)
    monkeypatch.setattr(vr.os, "utime", lambda *a, **kw: None)
    stage_dir = tmp_path / "staged"
    vr.stage_context(REPO_ROOT, stage_dir, allow_stub_core=False)
    assert not (stage_dir / "enclave" / "RELEASE_MEASUREMENTS.json").exists()
    staged_rels = sorted(
        p.relative_to(stage_dir).as_posix()
        for p in stage_dir.rglob("*")
        if p.is_file() and p.relative_to(stage_dir).as_posix() != ".dockerignore"
    )
    assert staged_rels == vr.list_staged_source_files(REPO_ROOT)

    dockerignore_lines = [ln.strip() for ln in (REPO_ROOT / "enclave" / ".dockerignore").read_text(encoding="utf-8").splitlines()]
    assert "!enclave/**" in dockerignore_lines
    assert "enclave/RELEASE_MEASUREMENTS.json" in dockerignore_lines
    assert dockerignore_lines.index("enclave/RELEASE_MEASUREMENTS.json") > dockerignore_lines.index("!enclave/**")


def test_resign_manifest_helper_cli_and_offline_fixture_guard(tmp_path: Path):
    """V110-WB-HIGH-02: resign_release_manifest CLI passes verify_source_tree=True cleanly,
    and admit() rejects OFFLINE_FIXTURE_ONLY/v1 unless allow_offline_fixture=True."""
    import subprocess

    target_commit = "a" * 40
    out_manifest = tmp_path / "RELEASE_MEASUREMENTS.json"
    seed_hex = "11" * 32
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "valun_core.three_vendor_dkg",
            "resign-manifest",
            "--repo-root",
            str(REPO_ROOT),
            "--commit",
            target_commit,
            "--signing-seed-hex",
            seed_hex,
            "--out",
            str(out_manifest),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    assert report["ok"] is True
    assert report["verify_source_tree"] is True
    assert report["commit"] == target_commit
    assert report["updated_module_pins"] is False
    assert out_manifest.is_file()

    # Independent verify-manifest CLI with --verify-source-tree passes cleanly
    vproc = subprocess.run(
        [
            sys.executable,
            "-m",
            "valun_core.three_vendor_dkg",
            "verify-manifest",
            "--repo-root",
            str(REPO_ROOT),
            "--manifest",
            str(out_manifest),
            "--release-public",
            report["release_public"],
            "--expected-commit",
            target_commit,
            "--verify-source-tree",
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=30,
    )
    assert vproc.returncode == 0, vproc.stdout + vproc.stderr
    vrep = json.loads(vproc.stdout)
    assert vrep["ok"] is True and vrep["verify_source_tree"] is True

    # admit() rejects OFFLINE_FIXTURE_ONLY/v1 by default (allow_offline_fixture=False)
    clock = datetime(2026, 12, 16, 18, 30, 0, tzinfo=timezone.utc)
    manifest_bytes = out_manifest.read_bytes()
    release = dkg.authenticate_manifest(
        manifest_bytes,
        release_public_hex=report["release_public"],
        verify_source_tree=True,
        repo_root=REPO_ROOT,
        expected_commit=target_commit,
    )
    authorities = {i: dkg.Authority.make(i, clock=clock) for i in dkg.IDS}
    anchors = {i: ca.ders()[-1] for i, ca in authorities.items()}
    issuer = dkg.RsaPrivateKey.generate(2048)
    oidc = issuer.public_key()
    channel = {i: dkg.ECPrivateKey.generate(dkg.SECP256K1) for i in dkg.IDS}
    identity = {i: dkg.ECPrivateKey.generate(dkg.SECP256K1) for i in dkg.IDS}
    roster = {
        i: dkg.Hello(
            channel[i].public_key().compressed(),
            secrets.token_bytes(32),
            identity[i].public_key().compressed(),
        )
        for i in dkg.IDS
    }
    evidence = {i: dkg.issue(i, authorities[i], issuer, release, roster, clock=clock) for i in dkg.IDS}

    with pytest.raises(dkg.Reject, match="offline fixture profile"):
        dkg.admit(
            roster,
            evidence,
            manifest_bytes,
            anchors,
            oidc,
            clock=clock,
            release_public_hex=report["release_public"],
        )

    # Explicit opt-in with verify_source_tree=True succeeds cleanly
    digests = dkg.admit(
        roster,
        evidence,
        manifest_bytes,
        anchors,
        oidc,
        clock=clock,
        release_public_hex=report["release_public"],
        allow_offline_fixture=True,
        verify_source_tree=True,
        repo_root=REPO_ROOT,
        expected_commit=target_commit,
    )
    assert len(digests) == 3

    # V110-FINAL-MED-02: mutating ANY staged file (including valun_core/*.py, package_data, lockfile, .mjs)
    # MUST fail authenticate_manifest(..., verify_source_tree=True)!
    import shutil

    clone_root = tmp_path / "repo_clone"
    for rel in dkg.staged_source_files(REPO_ROOT):
        dst = clone_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dst)
    for victim in (
        "valun_core/node.py",
        "valun_core/pq_hybrid_envelope.py",
        "valun_core/package_data/v20_microkernel_vault.es",
        "enclave/requirements-enclave.lock",
        "enclave/nipopow_verifier.mjs",
    ):
        vp = clone_root / victim
        orig = vp.read_bytes()
        try:
            vp.write_bytes(orig + b"\n# tampered\n")
            with pytest.raises(dkg.Reject, match="source projection"):
                dkg.authenticate_manifest(
                    manifest_bytes,
                    release_public_hex=report["release_public"],
                    verify_source_tree=True,
                    repo_root=clone_root,
                    expected_commit=target_commit,
                )
        finally:
            vp.write_bytes(orig)


# ---------------------------------------------------------------------------
# 3. Full 3-Vendor Mutual-Attestation DKG + All 36/36 Operator-Injection Rejections
# ---------------------------------------------------------------------------

def test_full_3vendor_dkg_and_all_36_operator_injection_rejections():
    clock = datetime(2026, 12, 16, 18, 30, 0, tzinfo=timezone.utc)
    result = dkg.run_3vendor_dkg_conformance(clock=clock)

    assert result["status"] == "PASS"
    assert result["versions"]["third_party_deps"] == 0
    assert result["hardware"] == {1: "GCP_INTEL_TDX", 2: "GCP_AMD_SEV_SNP", 3: "AWS_NITRO_ENCLAVE"}
    assert result["peer_checks"] == 6
    assert len(result["evidence_sha256"]) == 3
    assert len(set(result["evidence_sha256"])) == 3

    # Dual-role Commit-Reveal Feldman DKG (Role 1 = hot key, Role 2 = receipt key)
    assert len(result["roles"]) == 2
    assert result["roles"][0]["role"] == 1
    assert result["roles"][1]["role"] == 2
    assert result["roles"][0]["group"] != result["roles"][1]["group"]
    for role_res in result["roles"]:
        assert role_res["label_bytes"] == 434
        assert role_res["proofs"] == 3
        assert role_res["evaluations"] == 9
        assert role_res["interpolations"] == 3
        assert role_res["ready_acks"] == 3

    # Exact wire framing invariants
    assert result["application_bytes"]["hellos"] == 594
    assert result["application_bytes"]["dkg_and_activation"] == 5364

    # All 3 pairs (1,2), (1,3), (2,3) produce valid 2-of-3 FROST Ergo Schnorr receipts
    assert len(result["signatures"]) == 3
    receipt_pk = bytes.fromhex(result["roles"][1]["group"])
    seen_pairs = set()
    for sig_rec in result["signatures"]:
        seen_pairs.add(tuple(sig_rec["pair"]))
        assert sig_rec["independent_verify"] is True
        msg_bytes = bytes.fromhex(sig_rec["message"])
        sig_bytes = bytes.fromhex(sig_rec["signature"])
        assert len(sig_bytes) == 65
        assert schnorr_verify(sig_bytes, msg_bytes, receipt_pk)
        assert not schnorr_verify(sig_bytes, dkg.flip(msg_bytes), receipt_pk)
    assert seen_pairs == {(1, 2), (1, 3), (2, 3)}

    # CRITICAL GATE: All 36/36 operator-injection mutations rejected (12/12 required + 24 sub-mutations)
    assert result["required_passed"] == "12/12"
    assert result["negative_count"] == 36
    assert len(result["negative_vectors"]) == 36
    assert all(v["rejected"] is True for v in result["negative_vectors"])

    expected_36_cases = {
        "D3_independent_root", "D1_image", "D2_image", "D3_pcr0",
        "D1_debug", "D1_tdx_debug", "D2_snp_debug", "D3_nitro_debug",
        "D2_second_tdx", "D1_old", "D3_old", "D3_other_channel",
        "D3_expired_leaf", "D3_cose_payload", "D1_other_report", "D2_other_report",
        "D2_snp_sig", "D1_tdx_sig", "D2_jwt_sig", "D2_version",
        "D1_audience", "D2_expired", "D3_pcr8",
        "partial_roster", "manifest_change", "changed_hello_epk",
        "extra_cbor", "different_valid_evidence",
        "round_auth", "round_context", "digest", "opening",
        "proof", "tag", "evaluation", "partial_ack",
    }
    actual_cases = {v["case"] for v in result["negative_vectors"]}
    assert actual_cases == expected_36_cases
    assert set(dkg.REQUIRED_CONFORMANCE_CASES) <= actual_cases

    # All 11 exhaustive finite symbolic invariants match Wave 5 Z3 proofs
    inv = result["invariants"]
    assert inv["valid_activation"] == "SAT"
    assert inv["unmeasured_enrollment"] == "UNSAT"
    assert inv["fewer_than_three_vendors"] == "UNSAT"
    assert inv["repeated_endpoint"] == "UNSAT"
    assert inv["stale_participant"] == "UNSAT"
    assert inv["without_measurement_binding"] == "SAT"
    assert inv["without_key_binding"] == "SAT"
    assert inv["without_issuer_integrity"] == "SAT"
    assert inv["two_gates_only"] == "SAT"
    assert inv["two_spot_losses_with_one_spot"] == "UNSAT"
    assert inv["two_spot_losses_with_two_spot"] == "SAT"

    # FinOps 3-vendor stack model sanity
    min_stack = result["costs"]["topologies"]["minimum"]
    assert min_stack["skus"] == ("c3-standard-4", "n2d-standard-2", "c7g.xlarge")
    assert min_stack["on_demand"] == 399.67
    assert min_stack["one_year"] == 290.64
    assert min_stack["one_spot_with_one_year"]["1"] == 242.07
    assert min_stack["three_year"] == 231.88


# ---------------------------------------------------------------------------
# 4. `nonroot-A` Enclave Hardening & Static Reproducibility Gate
# ---------------------------------------------------------------------------

def test_nonroot_a_hardening_across_enclave_and_terraform():
    dockerfile = (REPO_ROOT / "enclave" / "Dockerfile.enclave").read_text(encoding="utf-8")
    assert "USER 65532:65532" in dockerfile
    assert "USER root" not in dockerfile
    assert "removexattr" in dockerfile
    assert "security.capability" in dockerfile
    # V110-WB-LOW-01: removexattr MUST execute BEFORE touch -h -d "@${SOURCE_DATE_EPOCH}" in the same RUN layer
    idx_remove = dockerfile.index("removexattr")
    idx_touch = dockerfile.index('find /app /etc/caddy /usr/bin/caddy -exec touch -h -d "@${SOURCE_DATE_EPOCH}"')
    assert idx_remove < idx_touch, "removexattr must run before SOURCE_DATE_EPOCH timestamp clamping"
    assert "\nRUN " not in dockerfile[idx_remove:idx_touch], "removexattr and touch must share one RUN layer"
    assert "EXPOSE 8443" in dockerfile
    assert "EXPOSE 443" not in dockerfile

    caddyfile = (REPO_ROOT / "infra" / "gcp-enclave" / "Caddyfile").read_text(encoding="utf-8")
    assert "https_port 8443" in caddyfile
    assert "auto_https off" in caddyfile
    assert "https://{$VALUN_TLS_DOMAIN:enclave.valun.tech}:8443" in caddyfile
    assert "tls {$VALUN_ORIGIN_CERT} {$VALUN_ORIGIN_KEY}" in caddyfile
    assert "header_up -Fly-Client-IP" in caddyfile
    assert "header_up X-Real-Client-IP {remote_host}" in caddyfile

    variables_tf = (REPO_ROOT / "infra" / "gcp-enclave" / "variables.tf").read_text(encoding="utf-8")
    assert re.search(r'variable\s+"cloudflare_only"\s*\{[^}]*default\s*=\s*true', variables_tf, re.S)
    assert "condition     = var.cloudflare_only" in variables_tf
    assert 'lookup(var.public_env, "VALUN_TLS_MODE", "origin") == "origin"' in variables_tf

    main_tf = (REPO_ROOT / "infra" / "gcp-enclave" / "main.tf").read_text(encoding="utf-8")
    assert re.search(r'VALUN_TLS_MODE\s*=\s*"origin"', main_tf)
    assert "int(assertion.swversion[0]) >= 261200" in main_tf
    assert re.search(r'ports\s*=\s*\["8443"\]', main_tf)
    assert not re.search(r'ports\s*=\s*\["443"\]', main_tf)

    entrypoint = (REPO_ROOT / "enclave" / "enclave_entrypoint.py").read_text(encoding="utf-8")
    assert "def prepare_origin(" in entrypoint
    assert 'self.name.startswith("origin/")' in entrypoint
    assert 'if state is not None and tls_mode != "origin":' in entrypoint
    assert "prepare_origin(state, ram, caddy_env)" in entrypoint

    from enclave import verify_reproducible

    audit = verify_reproducible.audit_reproducibility_static(REPO_ROOT)
    assert len(audit["bases"]) == 2
    assert len(audit["packages"]) == 3


# ---------------------------------------------------------------------------
# 5. Strict Zero-Third-Party-Dependencies AST Gate
# ---------------------------------------------------------------------------

def test_three_vendor_dkg_and_valun_core_zero_third_party_imports_ast():
    allowed = set(sys.stdlib_module_names) | {"valun_core", "enclave"}
    pkg_dir = REPO_ROOT / "valun_core"
    target = pkg_dir / "three_vendor_dkg.py"
    assert target.is_file()

    checked = 0
    for py_file in sorted(pkg_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        checked += 1
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in allowed, f"Third-party import {top!r} in {py_file.name}"
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    assert top in allowed, f"Third-party import {top!r} in {py_file.name}"
    assert checked >= 31
