"""Comprehensive Valun v1.1 tests for Zero-RPC Browser NiPoPoW & VALUNPQ1 Hybrid PQ Envelopes.

Covers:
1. `valun_core/nipopow_builder.py` + `enclave/nipopow_verifier.mjs` cross-verification,
   `GET /bank/l1-nipopow-bundle`, `/assets/nipopow_verifier.mjs`, `/assets/verify_attestation_browser.js`.
2. `valun_core/pq_hybrid_envelope.py` pure-Python vs OpenSSL 3.5 C & Node OpenSSL 3.5 cross-KAT,
   1,216 B composite pubkey, 1,157 B fixed overhead, 10/10 tamper/modulus/AAD rejections, & latency benchmark.
3. `enclave/kms_seal.py` `VALUNPQ1` dual-keyed SQLite snapshot seal/restore + legacy `VALUNENC1`
   auto-detected backward compatibility + fail-closed tamper rejections.
4. `enclave/tee_attestation.py` & `enclave/verify_attestation.py` `valun-tee-bind/3` binding
   `SHA-256(pq_hybrid_pubkey)` alongside `peer_pubkey` and `ephemeral_pubkey` + HTTP `bind_pq=1`.
5. `/valun/p2p/card.json` & `/valun/p2p/card` `pq_hybrid_pubkey` advertisement + Schnorr `PeerCard` integrity.
6. AST zero-third-party-dependencies invariant across all `valun_core/*.py` modules.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from contextlib import closing

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from enclave import kms_seal
from enclave import tee_attestation as tee
from enclave import verify_attestation as verify_att
from valun_core import nipopow_builder as nb
from valun_core import pq_hybrid_envelope as pq
from valun_core.ergo_mainnet import ErgoMainnetClient
from valun_core.node import ValunNode
from valun_core.p2p import P2PError, PeerCard
from valun_core.schnorr import KeyPair, schnorr_sign


def _http_get(url: str, *, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def _make_offline_node(tmp_path: pathlib.Path, *, peer_id: str = "v110-pq-node") -> ValunNode:
    owner = KeyPair.generate()
    bank = KeyPair.generate()
    return ValunNode(
        peer_id=peer_id,
        db_path=tmp_path / f"{peer_id}.sqlite3",
        owner_pubkey=owner.pubkey,
        bank_keypair=bank,
        host="127.0.0.1",
        port=0,
        mainnet_client=ErgoMainnetClient(primary_url=None, secondary_url=None, explorer_api_url=None),
        auto_start=True,
    )


# ---------------------------------------------------------------------------
# 1. Zero-RPC NiPoPoW Builder + Node JS Cross-Verification + HTTP Routes
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required for JS verifier cross-check")
def test_nipopow_builder_node_cross_verify_and_selftest(tmp_path: pathlib.Path) -> None:
    verifier_mjs = ROOT / "enclave" / "nipopow_verifier.mjs"
    assert verifier_mjs.is_file()

    # 1. Built-in JS --selftest executes valun_core/nipopow_builder.py + 20/20 negative vectors
    selftest = subprocess.run(
        ["node", str(verifier_mjs), "--selftest"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=60,
    )
    assert selftest.returncode == 0, f"STDOUT:\n{selftest.stdout}\nSTDERR:\n{selftest.stderr}"
    report = json.loads(selftest.stdout.strip().splitlines()[-1])
    assert report["ok"] is True
    assert report["negative_tests_rejected"] == 20
    assert report["compact_wire_bytes"] > 0

    # 2. Build fixture directly from valun_core.nipopow_builder and cross-verify via --verify
    bundle = nb.build_synthetic_nipopow_fixture(chain_length=96, m=6, k=6, anchor_offset_from_tip=2)
    assert bundle["schema"] == "valun-ergo-nipopow-bundle/1"
    assert bundle["mode"] == "synthetic_self_contained"
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    policy_path = tmp_path / "policy.json"
    client_policy = {
        **bundle["policy"],
        "expected_ergo_tree_hash": nb.DEFAULT_ERGO_TREE_HASH_HEX,
        "max_target_nbits_hex": bundle["proof"]["prefix"][0]["nbits_hex"],
    }
    policy_path.write_text(json.dumps(client_policy), encoding="utf-8")

    # (a) Without --policy -> fails closed with E_POLICY_REQUIRED
    proc_no_pol = subprocess.run(
        ["node", str(verifier_mjs), "--verify", str(bundle_path)],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=30,
    )
    assert proc_no_pol.returncode == 2
    assert json.loads(proc_no_pol.stdout.strip().splitlines()[-1])["error_code"] == "E_POLICY_REQUIRED"

    # (b) Without --allow-synthetic -> fails closed with E_SYNTHETIC_BUNDLE
    proc_no_syn = subprocess.run(
        ["node", str(verifier_mjs), "--verify", str(bundle_path), "--policy", str(policy_path)],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=30,
    )
    assert proc_no_syn.returncode == 2
    assert json.loads(proc_no_syn.stdout.strip().splitlines()[-1])["error_code"] == "E_SYNTHETIC_BUNDLE"

    # (c) With explicit --policy + --allow-synthetic -> succeeds cleanly
    proc = subprocess.run(
        ["node", str(verifier_mjs), "--verify", str(bundle_path), "--policy", str(policy_path), "--allow-synthetic"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["ok"] is True
    assert out["zero_rpc"] is True
    assert out["vault_box"]["vaultNftIdHex"] == bundle["policy"]["expected_vault_nft_id"]


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js required for HTTP bundle JS verification")
def test_http_nipopow_bundle_and_asset_endpoints_zero_network(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    verifier_mjs = ROOT / "enclave" / "nipopow_verifier.mjs"
    with _make_offline_node(tmp_path, peer_id="nipopow-http-node") as node:
        base = node.endpoint_url

        # Serve /assets/nipopow_verifier.mjs and /assets/verify_attestation_browser.js cleanly
        for asset_path, expected_token in (
            ("/assets/nipopow_verifier.mjs", "verifyNipopowAndL1BootAnchor"),
            ("/assets/verify_attestation_browser.js", "verifyRemoteEnclave"),
            ("/bank/attestation/nipopow_verifier.mjs", "toBrowserAttestationLiveVault"),
        ):
            st, hdrs, body = _http_get(f"{base}{asset_path}")
            assert st == 200
            assert "application/javascript" in hdrs["content-type"]
            assert hdrs.get("x-content-type-options") == "nosniff"
            assert expected_token in body.decode("utf-8")

        # GET /bank/l1-nipopow-bundle returns honest, verifiable bundle with zero external RPC calls
        st1, hdr1, body1 = _http_get(f"{base}/bank/l1-nipopow-bundle")
        assert st1 == 200
        assert "application/json" in hdr1["content-type"]
        bundle = json.loads(body1.decode("utf-8"))
        assert bundle["ok"] is True
        assert bundle["schema"] == "valun-ergo-nipopow-bundle/1"
        assert bundle["mode"] == "synthetic_self_contained"
        assert bundle["live_l1_chain_backed"] is False
        assert bundle["zero_rpc_verifiable"] is True
        assert bundle["policy"]["expected_bank_pubkey_hex"] == node.bank_pubkey33.hex()

        # Verify exact HTTP bundle in Node JS verifier (explicit client policy + --allow-synthetic)
        bundle_file = tmp_path / "http_bundle.json"
        bundle_file.write_text(json.dumps(bundle), encoding="utf-8")
        policy_file = tmp_path / "http_policy.json"
        policy_file.write_text(json.dumps(bundle["policy"]), encoding="utf-8")
        proc_prod = subprocess.run(
            ["node", str(verifier_mjs), "--verify", str(bundle_file), "--policy", str(policy_file)],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            timeout=30,
        )
        assert proc_prod.returncode == 2
        assert json.loads(proc_prod.stdout.strip().splitlines()[-1])["error_code"] == "E_SYNTHETIC_BUNDLE"

        proc = subprocess.run(
            ["node", str(verifier_mjs), "--verify", str(bundle_file), "--policy", str(policy_file), "--allow-synthetic"],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            timeout=30,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        js_res = json.loads(proc.stdout.strip().splitlines()[-1])
        assert js_res["ok"] is True
        assert js_res["vault_box"]["bankHotPubkeyHex"] == node.bank_pubkey33.hex()

        # In production enclave mode (VALUN_ENCLAVE_MODE=1), /bank/l1-nipopow-bundle refuses synthetic fixtures fail-closed!
        monkeypatch.setenv("VALUN_ENCLAVE_MODE", "1")
        st_encl, _, body_encl = _http_get(f"{base}/bank/l1-nipopow-bundle")
        assert st_encl == 200
        encl_bundle = json.loads(body_encl.decode("utf-8"))
        assert encl_bundle["ok"] is False
        assert encl_bundle["error"] == "E_LIVE_L1_NIPOPOW_UNAVAILABLE"
        assert encl_bundle["live_l1_chain_backed"] is False
        assert encl_bundle["zero_rpc_verifiable"] is False
        monkeypatch.delenv("VALUN_ENCLAVE_MODE", raising=False)

        # Cached second call matches deterministically
        st2, _, body2 = _http_get(f"{base}/bank/l1-nipopow-bundle")
        assert st2 == 200
        assert json.loads(body2.decode("utf-8"))["proof"]["anchor_proof"]["anchor_block_hash"] == (
            bundle["proof"]["anchor_proof"]["anchor_block_hash"]
        )

        # Rate limit enforcement on non-localhost proxied client IP (> 20 req / 60s -> 429)
        monkeypatch.setenv("VALUN_TRUST_LOCAL_PROXY_HEADER", "1")
        for _ in range(20):
            st_ok, _, _ = _http_get(
                f"{base}/bank/l1-nipopow-bundle", headers={"X-Real-Client-IP": "198.51.100.77"}
            )
            assert st_ok == 200
        st_429, _, body_429 = _http_get(
            f"{base}/bank/l1-nipopow-bundle", headers={"X-Real-Client-IP": "198.51.100.77"}
        )
        assert st_429 == 429
        assert json.loads(body_429.decode("utf-8"))["error"] == "E_RATE_LIMITED"


# ---------------------------------------------------------------------------
# 2. VALUNPQ1 Hybrid PQ Envelope Cross-KAT, 10/10 Tamper Matrix & Latency
# ---------------------------------------------------------------------------


def test_pq_hybrid_envelope_cross_kat_10of10_tamper_and_benchmark(tmp_path: pathlib.Path) -> None:
    kp = pq.generate_hybrid_keypair(backend="auto")
    assert len(kp.x25519_pk) == 32 and len(kp.x25519_sk) == 32
    assert len(kp.mlkem768_ek) == 1184 and len(kp.mlkem768_dk) == 2400
    assert len(kp.composite_pubkey_bytes) == 1216
    assert len(kp.composite_pubkey_hex) == 2432
    assert pq.split_composite_pubkey(kp.composite_pubkey_hex) == (kp.x25519_pk, kp.mlkem768_ek)

    # Bidirectional pure-Python vs OpenSSL 3.5 C cross-KAT
    if pq._OPENSSL is not None:
        cross = pq.cross_verify_fips203_backends()
        assert cross["pure_to_openssl_match"] is True
        assert cross["openssl_to_pure_match"] is True
        assert cross["envelope_ossl_to_pure_ok"] is True
        assert cross["envelope_pure_to_ossl_ok"] is True

    # Independent Node OpenSSL 3.5+ ML-KEM-768 SPKI encapsulation KAT
    if shutil.which("node"):
        kp_pure = pq.generate_hybrid_keypair(backend="pure_python")
        spki_prefix = bytes.fromhex("308204b2300b0609608648016503040402038204a100")
        spki_der_hex = (spki_prefix + kp_pure.mlkem768_ek).hex()
        node_script = (
            "const c = require('crypto');"
            f"const spki = Buffer.from('{spki_der_hex}', 'hex');"
            "const pub = c.createPublicKey({key: spki, format: 'der', type: 'spki'});"
            "const {sharedKey, ciphertext} = c.encapsulate(pub);"
            "console.log(JSON.stringify({ct: ciphertext.toString('hex'), ss: sharedKey.toString('hex')}));"
        )
        nk = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=15)
        if nk.returncode == 0:
            nout = json.loads(nk.stdout.strip())
            ss_dec = pq.mlkem768_decaps_internal(kp_pure.mlkem768_dk, bytes.fromhex(nout["ct"]))
            assert ss_dec == bytes.fromhex(nout["ss"])

    # Exact 1,157 B fixed overhead & round-trip
    ingress_msg = json.dumps({"protocol": "x402", "amount_nanoerg": 25_000_000}).encode("utf-8")
    env = pq.seal_ingress_payload(ingress_msg, kp.x25519_pk, kp.mlkem768_ek, route="/p2p/clear")
    assert len(env) - len(ingress_msg) == 1157
    assert env.startswith(b"VALUNPQ1")
    assert pq.open_ingress_payload(env, kp, route="/p2p/clear") == ingress_msg

    # 10/10 fail-closed tamper, AAD, FIPS 203 modulus, and snapshot checks
    tamper_rejected = 0
    tamper_offsets = {
        "1_magic_header": 2,
        "2_x25519_ephemeral_pk": 12,
        "3_mlkem768_ct_head": 45,
        "4_mlkem768_ct_tail": 1100,
        "5_aesgcm_nonce": 8 + 1 + 32 + 1088 + 3,
        "6_ciphertext_body": 8 + 1 + 32 + 1088 + 12 + 4,
        "7_aesgcm_tag": len(env) - 1,
    }
    for _name, offset in tamper_offsets.items():
        mutated = bytearray(env)
        mutated[offset] ^= 0x01
        with pytest.raises(pq.EnvelopeAuthenticationError):
            pq.open_ingress_payload(bytes(mutated), kp, route="/p2p/clear")
        tamper_rejected += 1

    # 8. Wrong route AAD rejected
    with pytest.raises(pq.EnvelopeAuthenticationError):
        pq.open_ingress_payload(env, kp, route="/p2p/wrong-route")
    tamper_rejected += 1

    # 9. Non-canonical ML-KEM-768 ek (FIPS 203 §7.2 coeff >= 3329) rejected
    bad_ek = b"\xff\xff\xff" + kp.mlkem768_ek[3:]
    with pytest.raises(ValueError, match="3329"):
        pq.seal_hybrid_envelope(b"test", kp.x25519_pk, bad_ek)
    tamper_rejected += 1

    # 10. Tampered SQLite snapshot fails closed with zero disk write
    src_db = tmp_path / "trade.db"
    bad_dst = tmp_path / "tampered.db"
    with closing(sqlite3.connect(src_db)) as conn:
        conn.execute("CREATE TABLE bills (id TEXT PRIMARY KEY)")
        conn.execute("INSERT INTO bills VALUES ('bill-pq-001')")
        conn.commit()
    dek = hashlib.sha256(b"pq-test-dek").digest()
    snap = pq.seal_sqlite_snapshot_pq(src_db, kp, state_dek32=dek)
    bad_snap = bytearray(snap)
    bad_snap[100] ^= 0x40
    with pytest.raises(pq.EnvelopeAuthenticationError):
        pq.restore_sqlite_snapshot_pq(bytes(bad_snap), bad_dst, kp, state_dek32=dek)
    assert not bad_dst.exists()
    tamper_rejected += 1
    assert tamper_rejected == 10

    # Truncation & cross-mode replay fail closed too
    with pytest.raises(pq.EnvelopeAuthenticationError):
        pq.open_hybrid_envelope(env[:100], kp)
    with pytest.raises(pq.EnvelopeAuthenticationError):
        pq.open_hybrid_envelope(env, kp, aad=b"valun-enclave-ingress/1:/p2p/clear", expected_mode=pq.MODE_SQLITE_SNAPSHOT)

    # Round-trip latency benchmark (OpenSSL 3.5 C fast path)
    if pq._OPENSSL is not None:
        bench = pq.benchmark_hybrid_envelope(iterations=50)
        assert bench["envelope_overhead_bytes"] == 1157
        assert bench["composite_public_key_bytes"] == 1216
        assert bench["l1_ergoscript_byte_delta"] == 0
        assert bench["openssl_roundtrip_us"] > 0


# ---------------------------------------------------------------------------
# 3. enclave/kms_seal.py VALUNPQ1 Dual-Keyed + Legacy VALUNENC1 Compatibility
# ---------------------------------------------------------------------------


def test_kms_seal_valunpq1_and_legacy_valunenc1_auto_detect(tmp_path: pathlib.Path) -> None:
    dek = kms_seal.derive_state_dek(bytes(range(32)))
    other_dek = kms_seal.derive_state_dek(bytes(range(32, 64)))
    aad = b"valun-enclave-sqlite/1:https://enclave.valun.tech"
    kp = pq.generate_hybrid_keypair(backend="auto")
    other_kp = pq.generate_hybrid_keypair(backend="auto")

    src_db = tmp_path / "live.db"
    pq_restored = tmp_path / "pq_restored.db"
    bad_restored = tmp_path / "bad_restored.db"
    with closing(sqlite3.connect(src_db)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE secrets (k TEXT, v TEXT)")
        conn.execute("INSERT INTO secrets VALUES ('blinding', 'hndl-secret-scalar-0x99')")
        conn.commit()

        # 1. Seal with VALUNPQ1 using 2,432-hex composite pubkey
        pq_blob = kms_seal.sqlite_snapshot(src_db, dek, aad, pq_public_key=kp.composite_pubkey_hex)

    assert pq_blob.startswith(b"VALUNPQ1")
    assert b"hndl-secret-scalar-0x99" not in pq_blob

    # 2. Restore auto-detects VALUNPQ1 magic and decrypts cleanly
    kms_seal.restore_sqlite_snapshot(pq_blob, pq_restored, dek, aad, pq_keypair=kp)
    with closing(sqlite3.connect(pq_restored)) as rconn:
        assert rconn.execute("SELECT k, v FROM secrets").fetchall() == [("blinding", "hndl-secret-scalar-0x99")]

    # 3. Fail-closed on missing pq_keypair, wrong state_dek32, wrong pq_keypair, wrong aad, tampered ciphertext
    with pytest.raises(pq.EnvelopeAuthenticationError):
        kms_seal.restore_sqlite_snapshot(pq_blob, bad_restored, dek, aad, pq_keypair=None)
    with pytest.raises(pq.EnvelopeAuthenticationError):
        kms_seal.restore_sqlite_snapshot(pq_blob, bad_restored, other_dek, aad, pq_keypair=kp)
    with pytest.raises(pq.EnvelopeAuthenticationError):
        kms_seal.restore_sqlite_snapshot(pq_blob, bad_restored, dek, aad, pq_keypair=other_kp)
    with pytest.raises(pq.EnvelopeAuthenticationError):
        kms_seal.restore_sqlite_snapshot(pq_blob, bad_restored, dek, b"wrong-aad", pq_keypair=kp)
    tampered = bytearray(pq_blob)
    tampered[60] ^= 0x80
    with pytest.raises(pq.EnvelopeAuthenticationError):
        kms_seal.restore_sqlite_snapshot(bytes(tampered), bad_restored, dek, aad, pq_keypair=kp)
    assert not bad_restored.exists()

    # 4. Legacy VALUNENC1 silent downgrade MUST be rejected fail-closed by default (require_pq=True),
    #    even when `cryptography` is not installed; explicit opt-in (`allow_legacy_valunenc1=True`) required.
    legacy_restored = tmp_path / "legacy_restored.db"
    fake_legacy_blob = b"VALUNENC1" + bytes(12) + b"legacy-sqlite-bytes" + bytes(16)
    with pytest.raises(pq.EnvelopeAuthenticationError, match="VALUNENC1"):
        kms_seal.restore_sqlite_snapshot(fake_legacy_blob, legacy_restored, dek, aad, pq_keypair=kp)
    assert not legacy_restored.exists()

    try:
        import cryptography  # noqa: F401
    except ImportError:
        return
    legacy_blob = kms_seal.sqlite_snapshot(src_db, dek, aad)
    assert legacy_blob.startswith(b"VALUNENC1")
    # Silent downgrade blocked fail-closed!
    with pytest.raises(pq.EnvelopeAuthenticationError, match="VALUNENC1"):
        kms_seal.restore_sqlite_snapshot(legacy_blob, legacy_restored, dek, aad, pq_keypair=kp)
    assert not legacy_restored.exists()
    # Explicit legacy migration opt-in succeeds cleanly
    kms_seal.restore_sqlite_snapshot(
        legacy_blob, legacy_restored, dek, aad, pq_keypair=kp, allow_legacy_valunenc1=True
    )
    with closing(sqlite3.connect(legacy_restored)) as lconn:
        assert lconn.execute("SELECT k, v FROM secrets").fetchall() == [("blinding", "hndl-secret-scalar-0x99")]


# ---------------------------------------------------------------------------
# 4. enclave/tee_attestation.py valun-tee-bind/3 + verify_attestation.py
# ---------------------------------------------------------------------------


def test_tee_attestation_valun_tee_bind_v3_and_http_query(tmp_path: pathlib.Path) -> None:
    bank_kp = KeyPair.generate()
    eph_kp = KeyPair.generate()
    pq_kp = pq.generate_hybrid_keypair(backend="auto")
    other_pq_kp = pq.generate_hybrid_keypair(backend="auto")
    nonce_hex = "0123456789abcdef0123456789abcdef"

    # Exact valun-tee-bind/3 hash formula
    expected_v3 = hashlib.sha256(
        b"valun-tee-bind/3:"
        + bytes.fromhex(nonce_hex)
        + bank_kp.pubkey
        + hashlib.sha256(eph_kp.pubkey).digest()
        + hashlib.sha256(pq_kp.composite_pubkey_bytes).digest()
    ).hexdigest()
    computed_v3 = tee.compute_pq_binding_hash(nonce_hex, bank_kp.pubkey, eph_kp.pubkey, pq_kp.composite_pubkey_bytes)
    assert computed_v3 == expected_v3
    assert computed_v3 == tee.compute_pq_binding_hash(
        nonce_hex, bank_kp.pubkey.hex(), eph_kp.pubkey.hex(), pq_kp.composite_pubkey_hex
    )
    # Distinct from v1 and v2 hashes
    assert computed_v3 != tee.compute_binding_hash(nonce_hex, bank_kp.pubkey)
    assert computed_v3 != tee.compute_ephemeral_binding_hash(nonce_hex, bank_kp.pubkey, eph_kp.pubkey)

    # Rejects non-canonical ML-KEM-768 ek (coeff >= 3329) and missing ephemeral_pubkey
    bad_pq = pq_kp.x25519_pk + b"\xff\xff\xff" + pq_kp.mlkem768_ek[3:]
    with pytest.raises(ValueError, match="3329"):
        tee.compute_pq_binding_hash(nonce_hex, bank_kp.pubkey, eph_kp.pubkey, bad_pq)
    with pytest.raises(ValueError, match="ephemeral_pubkey"):
        tee.build_attestation_payload(nonce_hex, bank_kp.pubkey, pq_hybrid_pubkey=pq_kp.composite_pubkey_bytes)

    # build_attestation_payload emits valun-tee-attestation/3 with SHA-256(pq_hybrid_pubkey)
    st, payload = tee.build_attestation_payload(
        nonce_hex,
        bank_kp.pubkey,
        ephemeral_pubkey=eph_kp.pubkey,
        ephemeral_sign_fn=lambda m: schnorr_sign(m, eph_kp.secret_bytes, eph_kp.pubkey),
        state_root_hex="aa" * 33,
        pq_hybrid_pubkey=pq_kp.composite_pubkey_bytes,
        socket_path=str(tmp_path / "missing.sock"),
    )
    assert st == 200
    assert payload["schema"] == "valun-tee-attestation/3"
    assert payload["binding_hash"] == expected_v3
    assert payload["pq_hybrid_pubkey_hex"] == pq_kp.composite_pubkey_hex
    assert payload["pq_hybrid_pubkey_sha256"] == hashlib.sha256(pq_kp.composite_pubkey_bytes).hexdigest()
    assert payload["bound_nonce_preimage"]["domain"] == "valun-tee-bind/3:"

    # verify_attestation_token verifies v3 JWT and rejects swapped PQ pubkey
    from tests.test_tee_attestation import CLAIMS, DIGEST, JWKS, NOW, sign as sign_test_jwt

    tok_v3 = sign_test_jwt({**CLAIMS, "eat_nonce": [expected_v3]})
    res_v3 = verify_att.verify_attestation_token(
        tok_v3,
        expected_digest=DIGEST,
        caller_nonce=nonce_hex,
        peer_pubkey=bank_kp.pubkey,
        ephemeral_pubkey=eph_kp.pubkey,
        pq_hybrid_pubkey=pq_kp.composite_pubkey_hex,
        jwks=JWKS,
        now_ts=NOW,
    )
    assert res_v3.ok is True
    assert res_v3.binding_hash == expected_v3
    assert res_v3.pq_hybrid_pubkey_sha256 == hashlib.sha256(pq_kp.composite_pubkey_bytes).hexdigest()

    with pytest.raises(verify_att.AttestationVerificationError) as err_swap:
        verify_att.verify_attestation_token(
            tok_v3,
            expected_digest=DIGEST,
            caller_nonce=nonce_hex,
            peer_pubkey=bank_kp.pubkey,
            ephemeral_pubkey=eph_kp.pubkey,
            pq_hybrid_pubkey=other_pq_kp.composite_pubkey_hex,
            jwks=JWKS,
            now_ts=NOW,
        )
    assert err_swap.value.code == "E_BINDING"

    # Live HTTP ValunNode: default /bank/attestation stays v2; bind_pq=1 emits v3 bound to card pq_hybrid_pubkey
    with _make_offline_node(tmp_path, peer_id="att-v3-node") as node:
        st_v2, _, b_v2 = _http_get(f"{node.endpoint_url}/bank/attestation?nonce={nonce_hex}")
        assert st_v2 == 200
        j_v2 = json.loads(b_v2.decode("utf-8"))
        assert j_v2["schema"] == "valun-tee-attestation/2"

        st_v3, _, b_v3 = _http_get(f"{node.endpoint_url}/bank/attestation?nonce={nonce_hex}&bind_pq=1")
        assert st_v3 == 200
        j_v3 = json.loads(b_v3.decode("utf-8"))
        assert j_v3["schema"] == "valun-tee-attestation/3"
        assert j_v3["pq_hybrid_pubkey_hex"] == node.pq_hybrid_pubkey_hex
        assert j_v3["binding_hash"] == tee.compute_pq_binding_hash(
            nonce_hex,
            node.bank_pubkey33,
            j_v3["ephemeral_pubkey_hex"],
            node.pq_hybrid_pubkey_bytes,
        )


# ---------------------------------------------------------------------------
# 5. /valun/p2p/card.json pq_hybrid_pubkey Advertisement & PeerCard Integrity
# ---------------------------------------------------------------------------


def test_p2p_card_json_advertises_pq_hybrid_pubkey_and_preserves_peercard_compat(
    tmp_path: pathlib.Path,
) -> None:
    with _make_offline_node(tmp_path, peer_id="pq-card-house") as node:
        # 1. GET /valun/p2p/card.json advertises 1,216 B (2,432-hex) pq_hybrid_pubkey
        st_j, _, body_j = _http_get(f"{node.endpoint_url}/valun/p2p/card.json")
        assert st_j == 200
        card_j = json.loads(body_j.decode("utf-8"))
        assert card_j["signature_valid"] is True
        assert card_j["bank_pubkey"] == node.bank_pubkey33.hex()
        assert card_j["pq_hybrid_alg"] == "X25519+ML-KEM-768"
        assert card_j["pq_hybrid_pubkey_bytes"] == 1216
        assert len(card_j["pq_hybrid_pubkey"]) == 2432
        assert card_j["pq_hybrid_pubkey"] == node.pq_hybrid_pubkey_hex

        # 2. GET /valun/p2p/card (CBOR) decodes, verifies, and carries exact pq_hybrid_pubkey
        st_c, _, body_c = _http_get(f"{node.endpoint_url}/valun/p2p/card")
        assert st_c == 200
        decoded_card = PeerCard.from_cbor(body_c)
        assert decoded_card.verify() is True
        assert decoded_card.pq_hybrid_pubkey == node.pq_hybrid_pubkey_bytes
        assert decoded_card.to_cbor().hex() == card_j["card_cbor_hex"]

        # 3. Tampering even 1 byte of pq_hybrid_pubkey breaks PeerCard Schnorr signature!
        tampered_pq = bytes([decoded_card.pq_hybrid_pubkey[0] ^ 0x01]) + decoded_card.pq_hybrid_pubkey[1:]
        forged_card = PeerCard(
            peer_id=decoded_card.peer_id,
            bank_pubkey33=decoded_card.bank_pubkey33,
            endpoint_url=decoded_card.endpoint_url,
            capabilities=decoded_card.capabilities,
            created_at=decoded_card.created_at,
            signature65=decoded_card.signature65,
            pq_hybrid_pubkey=tampered_pq,
        )
        assert forged_card.verify() is False

        # 4. External client seals an x402 payload using card.json's pq_hybrid_pubkey -> node decrypts cleanly!
        x_pk, mlkem_ek = pq.split_composite_pubkey(card_j["pq_hybrid_pubkey"])
        secret_intent = b'{"rail":"x402","merchant":"acme","amount":42000000}'
        sealed = pq.seal_ingress_payload(secret_intent, x_pk, mlkem_ek, route="/p2p/clear")
        assert node.open_pq_ingress_payload(sealed, route="/p2p/clear") == secret_intent

        # 5. Legacy v1 PeerCard without pq_hybrid_pubkey stays 100% compatible
        legacy_kp = KeyPair.generate()
        legacy_card = PeerCard(
            peer_id="legacy-v1-peer",
            bank_pubkey33=legacy_kp.pubkey,
            endpoint_url="http://127.0.0.1:9999",
            capabilities=("BILL",),
            created_at=1_700_000_000,
        ).sign(legacy_kp)
        assert legacy_card.pq_hybrid_pubkey == b""
        assert legacy_card.verify() is True
        rt_legacy = PeerCard.from_cbor(legacy_card.to_cbor())
        assert rt_legacy == legacy_card and rt_legacy.verify() is True

        # 6. Non-canonical FIPS 203 ek rejected in PeerCard constructor
        bad_pq = x_pk + b"\xff\xff\xff" + mlkem_ek[3:]
        with pytest.raises(P2PError):
            PeerCard(
                peer_id="bad-pq",
                bank_pubkey33=legacy_kp.pubkey,
                endpoint_url="http://127.0.0.1:9999",
                capabilities=("BILL",),
                created_at=1_700_000_000,
                pq_hybrid_pubkey=bad_pq,
            )


def test_verify_remote_enclave_enforces_bind_pq_and_peercard_sig_and_blocks_downgrade() -> None:
    """V110-WB-MED-02: verify_remote_enclave sends bind_pq=1, verifies PeerCard Schnorr signature
    over pq_hybrid_pubkey, and fails closed on v2 downgrade (E_PQ_DOWNGRADE) or unsigned/MITM PQ key (E_CARD_SIGNATURE)."""
    import time as _time
    from unittest.mock import patch
    from tests.test_tee_attestation import CLAIMS, DIGEST, JWKS, sign as sign_test_jwt

    bank_kp = KeyPair.from_seed(b"med02-remote-enclave-bank")
    eph_kp = KeyPair.from_seed(b"med02-remote-enclave-eph")
    pq_kp = pq.derive_hybrid_keypair_from_seed(bank_kp.secret_bytes)
    mitm_pq_kp = pq.derive_hybrid_keypair_from_seed(b"mitm-attacker-seed-32-bytes-0000")
    state_root = "aa" * 33
    now = int(_time.time())

    signed_card = PeerCard(
        peer_id="med02-enclave",
        bank_pubkey33=bank_kp.pubkey,
        endpoint_url="https://enclave.valun.tech",
        capabilities=("BANK", "P2P"),
        created_at=now,
        pq_hybrid_pubkey=pq_kp.composite_pubkey_bytes,
    ).sign(bank_kp)
    card_json = {
        "peer_id": signed_card.peer_id,
        "bank_pubkey": signed_card.bank_pubkey33.hex(),
        "endpoint_url": signed_card.endpoint_url,
        "capabilities": list(signed_card.capabilities),
        "created_at": signed_card.created_at,
        "signature_hex": signed_card.signature65.hex(),
        "card_cbor_hex": signed_card.to_cbor().hex(),
        "pq_hybrid_pubkey": signed_card.pq_hybrid_pubkey.hex(),
    }

    def make_evidence(url: str, *, force_v2: bool = False) -> dict:
        from urllib.parse import parse_qs, urlsplit

        qs = parse_qs(urlsplit(url).query)
        nonce = qs["nonce"][0]
        is_v3 = (not force_v2) and qs.get("bind_pq", [""])[0] == "1"
        binding = (
            tee.compute_pq_binding_hash(nonce, bank_kp.pubkey, eph_kp.pubkey, pq_kp.composite_pubkey_bytes)
            if is_v3
            else tee.compute_ephemeral_binding_hash(nonce, bank_kp.pubkey, eph_kp.pubkey)
        )
        tok = sign_test_jwt({**CLAIMS, "iat": now - 10, "exp": now + 300, "eat_nonce": [binding]})
        msg = tee.build_state_receipt_message(
            caller_nonce_hex=nonce,
            peer_pubkey_hex=bank_kp.pubkey.hex(),
            ephemeral_pubkey_hex=eph_kp.pubkey.hex(),
            state_root_hex=state_root,
            audience=CLAIMS["aud"],
            issued_at=now,
        )
        sig = schnorr_sign(msg, eph_kp.secret_bytes, eph_kp.pubkey)
        ev = {
            "ok": True,
            "schema": "valun-tee-attestation/3" if is_v3 else "valun-tee-attestation/2",
            "enclave_mode": True,
            "peer_pubkey_hex": bank_kp.pubkey.hex(),
            "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
            "token": tok,
            "state_receipt": {
                "schema": tee.STATE_RECEIPT_SCHEMA,
                "audience": CLAIMS["aud"],
                "caller_nonce_hex": nonce,
                "peer_pubkey_hex": bank_kp.pubkey.hex(),
                "ephemeral_pubkey_hex": eph_kp.pubkey.hex(),
                "state_root_hex": state_root,
                "issued_at": now,
                "signature_alg": tee.EPHEMERAL_KEY_ALG,
                "signature_hex": sig.hex(),
            },
        }
        if is_v3:
            ev["pq_hybrid_pubkey_hex"] = pq_kp.composite_pubkey_hex
        return ev

    seen_urls: list[str] = []

    def dispatch(card_override=None, *, force_v2: bool = False):
        def _fake_get(url: str, _timeout: float) -> dict:
            seen_urls.append(url)
            if "/bank/attestation" in url:
                return make_evidence(url, force_v2=force_v2)
            if "/valun/p2p/card.json" in url:
                return copy.deepcopy(card_json if card_override is None else card_override)
            if "/health" in url:
                return {"avl_digest_hex": state_root, "tee_ephemeral_pubkey": eph_kp.pubkey.hex()}
            raise AssertionError(f"unexpected URL {url}")
        return _fake_get

    # 1. Positive: requests &bind_pq=1, verifies PeerCard signature & valun-tee-bind/3 hardware binding!
    with patch.object(verify_att, "_get_json", side_effect=dispatch()):
        res = verify_att.verify_remote_enclave(
            "https://enclave.valun.tech",
            expected_digest=DIGEST,
            expected_pubkey=bank_kp.pubkey.hex(),
            jwks=JWKS,
        )
    assert res.ok is True
    assert res.pq_hybrid_pubkey_sha256 == hashlib.sha256(pq_kp.composite_pubkey_bytes).hexdigest()
    assert any("&bind_pq=1" in u for u in seen_urls)

    # 2. Hostile downgrade: server returns valun-tee-attestation/2 while card.json advertises pq_hybrid_pubkey -> E_PQ_DOWNGRADE
    with patch.object(verify_att, "_get_json", side_effect=dispatch(force_v2=True)):
        with pytest.raises(verify_att.AttestationVerificationError) as err_down:
            verify_att.verify_remote_enclave(
                "https://enclave.valun.tech",
                expected_digest=DIGEST,
                expected_pubkey=bank_kp.pubkey.hex(),
                jwks=JWKS,
            )
    assert err_down.value.code == "E_PQ_DOWNGRADE"

    # 3. Hostile unsigned card.json advertising pq_hybrid_pubkey -> E_CARD_SIGNATURE
    unsigned_card = {"bank_pubkey": bank_kp.pubkey.hex(), "pq_hybrid_pubkey": pq_kp.composite_pubkey_hex}
    with patch.object(verify_att, "_get_json", side_effect=dispatch(card_override=unsigned_card)):
        with pytest.raises(verify_att.AttestationVerificationError) as err_unsig:
            verify_att.verify_remote_enclave(
                "https://enclave.valun.tech",
                expected_digest=DIGEST,
                expected_pubkey=bank_kp.pubkey.hex(),
                jwks=JWKS,
            )
    assert err_unsig.value.code == "E_CARD_SIGNATURE"

    # 4. Hostile MITM-substituted pq_hybrid_pubkey in signed card.json -> E_CARD_SIGNATURE
    mitm_card = {**card_json, "pq_hybrid_pubkey": mitm_pq_kp.composite_pubkey_hex}
    with patch.object(verify_att, "_get_json", side_effect=dispatch(card_override=mitm_card)):
        with pytest.raises(verify_att.AttestationVerificationError) as err_mitm:
            verify_att.verify_remote_enclave(
                "https://enclave.valun.tech",
                expected_digest=DIGEST,
                expected_pubkey=bank_kp.pubkey.hex(),
                jwks=JWKS,
            )
    assert err_mitm.value.code == "E_CARD_SIGNATURE"

    # 5. Hostile tampered card_cbor_hex -> E_CARD_SIGNATURE
    bad_cbor_card = {**card_json, "card_cbor_hex": "00" + card_json["card_cbor_hex"][2:]}
    with patch.object(verify_att, "_get_json", side_effect=dispatch(card_override=bad_cbor_card)):
        with pytest.raises(verify_att.AttestationVerificationError) as err_cbor:
            verify_att.verify_remote_enclave(
                "https://enclave.valun.tech",
                expected_digest=DIGEST,
                expected_pubkey=bank_kp.pubkey.hex(),
                jwks=JWKS,
            )
    assert err_cbor.value.code == "E_CARD_SIGNATURE"

    # 6. Explicit require_pq_binding=True against v2 server with minimal card -> E_PQ_DOWNGRADE
    with patch.object(
        verify_att,
        "_get_json",
        side_effect=dispatch(card_override={"bank_pubkey": bank_kp.pubkey.hex()}, force_v2=True),
    ):
        with pytest.raises(verify_att.AttestationVerificationError) as err_req:
            verify_att.verify_remote_enclave(
                "https://enclave.valun.tech",
                expected_digest=DIGEST,
                expected_pubkey=bank_kp.pubkey.hex(),
                require_pq_binding=True,
                jwks=JWKS,
            )
    assert err_req.value.code == "E_PQ_DOWNGRADE"

    # 7. V110-FINAL-MED-01: DEFAULT options reject simultaneous proxy strip of &bind_pq=1 (v2 response)
    #    AND stripping pq_hybrid_pubkey/signature_hex/card_cbor_hex to minimal {"bank_pubkey": key} -> E_PQ_DOWNGRADE
    with patch.object(
        verify_att,
        "_get_json",
        side_effect=dispatch(card_override={"bank_pubkey": bank_kp.pubkey.hex()}, force_v2=True),
    ):
        with pytest.raises(verify_att.AttestationVerificationError) as err_def_down:
            verify_att.verify_remote_enclave(
                "https://enclave.valun.tech",
                expected_digest=DIGEST,
                expected_pubkey=bank_kp.pubkey.hex(),
                jwks=JWKS,
            )
    assert err_def_down.value.code == "E_PQ_DOWNGRADE"

    # 8. V110-FINAL-MED-01: DEFAULT options reject v3 response paired with unsigned minimal {"bank_pubkey": key} -> E_CARD_SIGNATURE
    with patch.object(
        verify_att,
        "_get_json",
        side_effect=dispatch(card_override={"bank_pubkey": bank_kp.pubkey.hex()}, force_v2=False),
    ):
        with pytest.raises(verify_att.AttestationVerificationError) as err_def_unsigned:
            verify_att.verify_remote_enclave(
                "https://enclave.valun.tech",
                expected_digest=DIGEST,
                expected_pubkey=bank_kp.pubkey.hex(),
                jwks=JWKS,
            )
    assert err_def_unsigned.value.code == "E_CARD_SIGNATURE"

    # 9. Explicit opt-out require_pq_binding=False permits legacy v2 server with minimal card
    with patch.object(
        verify_att,
        "_get_json",
        side_effect=dispatch(card_override={"bank_pubkey": bank_kp.pubkey.hex()}, force_v2=True),
    ):
        legacy_res = verify_att.verify_remote_enclave(
            "https://enclave.valun.tech",
            expected_digest=DIGEST,
            expected_pubkey=bank_kp.pubkey.hex(),
            require_pq_binding=False,
            jwks=JWKS,
        )
    assert legacy_res.ok is True and legacy_res.pq_hybrid_pubkey_sha256 is None


# ---------------------------------------------------------------------------
# 6. AST Zero-Third-Party-Dependencies Check Across All of `valun_core/`
# ---------------------------------------------------------------------------


def test_valun_core_ast_zero_third_party_dependencies() -> None:
    """Every module in valun_core/ must import ONLY Python stdlib and internal valun_core/enclave modules."""
    stdlib = set(sys.stdlib_module_names)
    allowed_local = {"valun_core", "enclave"}
    valun_core_dir = ROOT / "valun_core"
    checked_files = sorted(valun_core_dir.glob("*.py"))
    assert len(checked_files) >= 30

    violations: list[str] = []
    for py_file in checked_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in stdlib and top not in allowed_local:
                        violations.append(f"{py_file.name}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue  # relative internal import
                if node.module:
                    top = node.module.split(".")[0]
                    if top not in stdlib and top not in allowed_local:
                        violations.append(f"{py_file.name}:{node.lineno}: from {node.module} import ...")
    assert not violations, "Third-party imports found in valun_core/:\n" + "\n".join(violations)
