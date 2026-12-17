import test from "node:test";
import assert from "node:assert/strict";
import cp from "node:child_process";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import url from "node:url";
import zlib from "node:zlib";

import {
  AUTOLYKOS2_N_MAINNET_BASE,
  blake2b256,
  fromHex,
  serializeHeaderWithoutPow,
  toHex,
  verifyAutolykos2Header,
  verifyNipopowAndL1BootAnchor,
} from "../enclave/nipopow_verifier.mjs";
import { buildStateReceiptMessage } from "../enclave/verify_attestation_browser.js";

globalThis.crypto ??= webcrypto;

const HERE = path.dirname(url.fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");
const VIEWER_HTML_PATH = path.join(REPO_ROOT, "enclave", "valun_proof_viewer.html");
const NIPOPOW_MJS_URL = url.pathToFileURL(path.join(REPO_ROOT, "enclave", "nipopow_verifier.mjs")).href;
const ATTEST_JS_URL = url.pathToFileURL(path.join(REPO_ROOT, "enclave", "verify_attestation_browser.js")).href;

// Extract `<script type="module" id="valun-proof-viewer-module">` directly from `enclave/valun_proof_viewer.html`
// and dynamically import it wired to `enclave/nipopow_verifier.mjs` and `enclave/verify_attestation_browser.js`.
async function loadViewerModuleFromHtml() {
  const html = fs.readFileSync(VIEWER_HTML_PATH, "utf8");
  const match = /<script\s+type="module"\s+id="valun-proof-viewer-module">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(match, "Could not locate #valun-proof-viewer-module inside enclave/valun_proof_viewer.html");
  const rewritten = match[1]
    .replaceAll('"./nipopow_verifier.mjs"', JSON.stringify(NIPOPOW_MJS_URL))
    .replaceAll('"./verify_attestation_browser.js"', JSON.stringify(ATTEST_JS_URL));

  const tmpMjs = path.join(
    os.tmpdir(),
    `valun-proof-viewer-extracted-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.mjs`,
  );
  fs.writeFileSync(tmpMjs, rewritten, "utf8");
  try {
    return await import(url.pathToFileURL(tmpMjs).href);
  } finally {
    try {
      fs.unlinkSync(tmpMjs);
    } catch {}
  }
}

function generatePythonFixtures() {
  const pyScript = `
import base64, copy, hashlib, json, struct
from valun_core import erc8004_accountability as E8
from valun_core import nipopow_builder as nb
from valun_core import pq_hybrid_envelope as pq
from valun_core import surety_kernel as S
from valun_core import zk_credit_bureau as zk
from valun_core.p2p import PeerCard
from valun_core.schnorr import KeyPair, schnorr_sign

P = int("ee62f85025eff64dca612bbab323736db50ab59d58981255ae7f35981b7305c3924c4ea0e16ab7a5077b608bb0198ab1b88e9f5f4f2f14ee19d579de236602e38acb8a04da1477f1656be44cebbf0374dde2d265b68ac5b10aa4199a6f111906dc03619dd53303f8c16002a16e8a96b1a8e28e60179f2eec787a6ef83989e9c5", 16)
Q = int("e6c7fcdde4ca8da27c9aecd393027e4aae5095adef5ea278d136b46d6aeb5f452ce6f34cb04b54df7774b682abffc0717647e9f4f2ee4c7842ff1c0a377ab92a5a100157783ef77988074562a22a2eaff8c0ebb2d5d7e12356758e630a26677cca37320b09c6eab9dfda617a07008ce83fb2a1226b0986dbca953ae86007a179", 16)
N_MOD = P * Q
NOW_TS = 1800000000
HEIGHT = 1950000
EXPIRY_H = 2000000
DIGEST = "sha256:" + ("c4" * 32)
REGISTRY = "eip155:8453:0x8004000000000000000000000000000000008004"
VALIDATOR = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"

def b64u(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")

jwks = {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "tdx-js-1", "n": b64u(N_MOD.to_bytes(256, "big")), "e": "AQAB"}]}

def sign_jwt(claims):
    h = b64u(json.dumps({"alg": "RS256", "kid": "tdx-js-1"}, separators=(",", ":")).encode())
    p = b64u(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    msg = f"{h}.{p}"
    d = hashlib.sha256(msg.encode()).digest()
    em = b"\\x00\\x01" + (b"\\xff" * 202) + bytes.fromhex("003031300d060960864801650304020105000420") + d
    m = int.from_bytes(em, "big")
    s1 = pow(m, pow(65537, -1, P - 1), P)
    s2 = pow(m, pow(65537, -1, Q - 1), Q)
    sig = s2 + Q * (((s1 - s2) * pow(Q, -1, P)) % P)
    return f"{msg}.{b64u(sig.to_bytes(256, 'big'))}"

bureau = zk.FrostCreditBureau.setup_2of3(b"v120-node-parity-bureau")
reg = zk.SlashRevocationRegistry()
firms_sk = [zk.hedged_nonce_scalar(b"node-firm", i.to_bytes(4, "big"), aux_rand=zk.blake2b256(f"nf-{i}".encode())) for i in range(3)]
reqs = [
    bureau.create_blind_request(firms_sk[i], tier_bucket=1, clean_settlement_count=15 + i * 3, default_epoch_bitmap=0, expiry_height=EXPIRY_H, aux_rand=zk.blake2b256(f"nreq-{i}".encode()))
    for i in range(3)
]
creds, cohort = bureau.issue_blind_batch_cohort(reqs, signer_ids=(2, 3), aux_rand=zk.blake2b256(b"ncoh"))
y_slash_sk = zk.hedged_nonce_scalar(b"node-slash", b"y", aux_rand=zk.blake2b256(b"nys"))
y_slash_pk = zk.encode_point(zk.point_mul(y_slash_sk, zk.G))

vault_nft = bytes.fromhex("df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16")
vault_r8 = "6f9c28a5d4108b7e3c51f29a4b07e8d61c39a2f5804b7d1e9c2a6f30518d4e7b"
bank_kp = KeyPair.from_seed(b"node-parity-bank-kp")
eph_kp = KeyPair.from_seed(b"node-parity-eph-kp")
pq_kp = pq.derive_hybrid_keypair_from_seed(bank_kp.secret_bytes)

card = PeerCard(
    peer_id="valun-node-parity-enclave",
    bank_pubkey33=bank_kp.pubkey,
    endpoint_url=E8.TEE_DEFAULT_AUDIENCE,
    capabilities=("BANK", "ERC8004", "P2P", "WARRANTY"),
    created_at=NOW_TS - 45,
    pq_hybrid_pubkey=pq_kp.composite_pubkey_bytes,
).sign(bank_kp)

raw_np = nb.build_synthetic_nipopow_fixture(
    chain_length=48, m=6, k=6, anchor_offset_from_tip=2,
    vault_nft_id_hex=vault_nft.hex(), bank_hot_pubkey_hex=bank_kp.pubkey.hex(),
    vault_r8_hex=vault_r8, ephemeral_pubkey_hex=eph_kp.pubkey.hex(), seed=20261216,
)
nipopow_bundle = {"schema": raw_np["schema"], "mode": "l1_autolykos2_nipopow", "live_l1_chain_backed": True, "proof": raw_np["proof"]}
anchor_h = raw_np["proof"]["anchor_proof"]["anchor_height"]
anchor_bh = raw_np["proof"]["anchor_proof"]["anchor_block_hash"]

nonce_hex = "55" * 32
bind_v3 = E8.compute_pq_hybrid_binding_hash_v3(nonce_hex, bank_kp.pubkey.hex(), eph_kp.pubkey.hex(), pq_kp.composite_pubkey_hex)
tok = sign_jwt({
    "iss": E8.TEE_EXPECTED_ISSUER, "aud": E8.TEE_DEFAULT_AUDIENCE,
    "iat": NOW_TS - 20, "exp": NOW_TS + 300, "hwmodel": E8.TEE_DEFAULT_HWMODEL,
    "swname": E8.TEE_EXPECTED_SWNAME, "secboot": True, "dbgstat": E8.TEE_EXPECTED_DBGSTAT,
    "submods": {"container": {"image_digest": DIGEST}}, "eat_nonce": [bind_v3],
})
sr_u = {
    "schema": E8.STATE_RECEIPT_SCHEMA_V2, "audience": E8.TEE_DEFAULT_AUDIENCE,
    "caller_nonce_hex": nonce_hex, "peer_pubkey_hex": bank_kp.pubkey.hex(),
    "ephemeral_pubkey_hex": eph_kp.pubkey.hex(), "state_root_hex": vault_r8 + "00",
    "l1_vault_nft_id": vault_nft.hex(), "l1_vault_r8_hex": vault_r8,
    "l1_anchor_height": anchor_h, "l1_anchor_block_hash": anchor_bh,
    "l1_anchor_verified": True, "issued_at": NOW_TS - 5, "signature_alg": "secp256k1-schnorr-v1",
}
sr = {**sr_u, "signature_hex": schnorr_sign(E8.build_state_receipt_v2_message(sr_u), eph_kp.secret_bytes, eph_kp.pubkey).hex()}
tee_att = {
    "schema": E8.TEE_ATTESTATION_SCHEMA_V3, "enclave_mode": True,
    "caller_nonce_hex": nonce_hex, "peer_pubkey_hex": bank_kp.pubkey.hex(),
    "ephemeral_pubkey_hex": eph_kp.pubkey.hex(), "pq_hybrid_pubkey_hex": pq_kp.composite_pubkey_hex,
    "token": tok, "state_receipt": sr,
}

quorum = S.FrostQuorum.run_dkg(b"node-parity-quorum", vault_nft)
_, merch_pk = S.keypair_from_seed(b"node-parity-merch")
pred_h = bytes.fromhex(E8.SLOT3_PREDICATE_HASHES["pred_agent_mandate_breach.es"])
subj = bank_kp.pubkey + (b"\\x99" * 16) + struct.pack(">Q", 10_000_000_000)
wid = S.compute_warrant_id(vault_nft, merch_pk, subj)
warrant = S.ValunBearerWarrant.issue(quorum, vault_nft_id=vault_nft, warrant_id=wid, claimant_pk=merch_pk, payout_cap=10_000_000_000, expiry_height=HEIGHT + 720, predicate_hash=pred_h)
q_pk = quorum.group_pk
quorum.close()

common = dict(
    agent_registry=REGISTRY, agent_name="valun-browser-parity-agent",
    agent_description="Python-to-Browser Zero-RPC ERC-8004 verification fixture.",
    validator_address=VALIDATOR, cohort=cohort, bureau_pubkey33=bureau.group_pubkey_bytes,
    warrant=warrant, frost_quorum_pubkey33=q_pk, bank_keypair=bank_kp, peer_card=card,
    tee_attestation=tee_att, nipopow_bundle=nipopow_bundle, current_height=HEIGHT,
    y_slash_pubkey33=y_slash_pk,
)

art_show1 = E8.build_erc8004_accountability_bundle(
    agent_id=42, request_hash="0x" + ("11" * 32),
    credential_or_149b=E8.encode_blind_credential_149b(creds[0]),
    sk_rep=firms_sk[0], revocation_registry=reg, **common,
)
art_show2 = E8.rerandomize_erc8004_accountability_bundle(
    agent_id=42, request_hash="0x" + ("22" * 32),
    credential_or_149b=E8.encode_blind_credential_149b(creds[0]),
    sk_rep=firms_sk[0], revocation_registry=reg, **common,
)

# Register L1 slash on Firm 0
pres1, _, _ = E8.deserialize_slot4_presentation(art_show1.proof_bundle["proofCore"]["slot4BlindCredit"])
q0 = zk.decrypt_slash_escrow_on_l1_default(pres1.slash_escrow, y_slash_sk)
reg.register_l1_slash(q0, slash_height=HEIGHT + 5)

# Honest peer Firm 1 presents against post-slash AVL+ root
art_peer1_post = E8.build_erc8004_accountability_bundle(
    agent_id=88, request_hash="0x" + ("33" * 32),
    credential_or_149b=E8.encode_blind_credential_149b(creds[1]),
    sk_rep=firms_sk[1], revocation_registry=reg, **common,
)

# Craft revoked W_0 == V bundle and forged W_0 != V bundle signed by bank_kp so Gate 1..3 pass and Gate 4 catches revocation!
revoked_w_eq_v = copy.deepcopy(art_peer1_post.proof_bundle)
v_hex = revoked_w_eq_v["proofCore"]["slot4BlindCredit"]["points"]["vHex"]
revoked_w_eq_v["proofCore"]["slot4BlindCredit"]["slashRevocation"]["slashExclusions"][0]["wSlashHex"] = v_hex
ev_rev = E8.compute_evidence_hash(revoked_w_eq_v["proofCore"])
revoked_w_eq_v["evidenceHash"] = ev_rev
revoked_w_eq_v["accountabilitySigHex"] = schnorr_sign(E8.accountability_signing_digest(ev_rev), bank_kp.secret_bytes, bank_kp.pubkey).hex()

forged_w_neq_v = copy.deepcopy(art_peer1_post.proof_bundle)
u_hex = forged_w_neq_v["proofCore"]["slot4BlindCredit"]["points"]["uHex"]
forged_w_neq_v["proofCore"]["slot4BlindCredit"]["slashRevocation"]["slashExclusions"][0]["wSlashHex"] = u_hex
ev_frg = E8.compute_evidence_hash(forged_w_neq_v["proofCore"])
forged_w_neq_v["evidenceHash"] = ev_frg
forged_w_neq_v["accountabilitySigHex"] = schnorr_sign(E8.accountability_signing_digest(ev_frg), bank_kp.secret_bytes, bank_kp.pubkey).hex()

# Rehashed cross-agent Sybil transplant (agentId 42 -> 777 signed by bank_kp without sk_rep)
transplant_777 = copy.deepcopy(art_show1.proof_bundle)
transplant_777["proofCore"]["agentId"] = 777
transplant_777["proofCore"]["caip10Subject"] = f"{REGISTRY}:777"
transplant_777["validationSummary"]["agentId"] = 777
ev_tr = E8.compute_evidence_hash(transplant_777["proofCore"])
transplant_777["evidenceHash"] = ev_tr
transplant_777["accountabilitySigHex"] = schnorr_sign(E8.accountability_signing_digest(ev_tr), bank_kp.secret_bytes, bank_kp.pubkey).hex()

# Signed synthetic NiPoPoW bundle (live_l1_chain_backed=False) to verify Gate 3 E_SYNTHETIC_BUNDLE fail-closed
syn_b = copy.deepcopy(art_show1.proof_bundle)
syn_b["proofCore"]["nipopowBundle"]["live_l1_chain_backed"] = False
ev_syn = E8.compute_evidence_hash(syn_b["proofCore"])
syn_b["evidenceHash"] = ev_syn
syn_b["accountabilitySigHex"] = schnorr_sign(E8.accountability_signing_digest(ev_syn), bank_kp.secret_bytes, bank_kp.pubkey).hex()

js_policy_pre = {
    "expectedBureauPubkeyHex": bureau.group_pubkey_bytes.hex(),
    "expectedFrostQuorumPubkeyHex": q_pk.hex(),
    "expectedImageDigest": DIGEST,
    "expectedBankPubkeyHex": bank_kp.pubkey.hex(),
    "ySlashPubkeyHex": y_slash_pk.hex(),
    "jwks": jwks,
    "currentHeight": HEIGHT,
    "nowTs": NOW_TS,
    "requiredMaxTier": 1,
    "requiredMinCleanCycles": 12,
    "expectedAvlRootDigest33Hex": zk.SCOREX_EMPTY_DIGEST_HEX,
    "expectedActiveSlashCount": 0,
    "nipopowPolicy": {
        "genesis_id": raw_np["policy"]["genesis_id"],
        "autolykos_n": raw_np["policy"]["autolykos_n"],
        "m": raw_np["policy"]["m"],
        "k": raw_np["policy"]["k"],
        "min_confirmations": 2,
        "max_anchor_age_blocks": 30,
        "min_nipopow_score": str(int(raw_np["policy"]["min_nipopow_score"]) * 8),
        "min_cumulative_work": raw_np["policy"]["min_cumulative_work"],
        "expected_vault_nft_id": vault_nft.hex(),
        "expected_bank_pubkey_hex": bank_kp.pubkey.hex(),
        "expected_ergo_tree_hash": nb.DEFAULT_ERGO_TREE_HASH_HEX,
        "max_target_nbits_hex": raw_np["proof"]["prefix"][0]["nbits_hex"],
        "allow_synthetic_bundle": False,
    },
}

js_policy_post = {
    **js_policy_pre,
    "expectedAvlRootDigest33Hex": reg.root_digest33.hex(),
    "expectedActiveSlashCount": 1,
}

print(json.dumps({
    "show1Url": art_show1.zero_rpc_proof_url,
    "show1Registration": art_show1.registration_json,
    "show1Validation": art_show1.validation_response,
    "show1Bundle": art_show1.proof_bundle,
    "show2Url": art_show2.zero_rpc_proof_url,
    "peer1PostUrl": art_peer1_post.zero_rpc_proof_url,
    "revokedWEqVUrl": E8.build_zero_rpc_proof_url(revoked_w_eq_v),
    "forgedWNeqVUrl": E8.build_zero_rpc_proof_url(forged_w_neq_v),
    "transplant777Url": E8.build_zero_rpc_proof_url(transplant_777),
    "syntheticNipopowUrl": E8.build_zero_rpc_proof_url(syn_b),
    "policyPre": js_policy_pre,
    "policyPost": js_policy_post,
}))
`;

  const stdout = cp.execFileSync(process.env.PYTHON || "python", ["-c", pyScript], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return JSON.parse(stdout.trim());
}

const VIEWER_PROMISE = loadViewerModuleFromHtml();
const FIXTURES = generatePythonFixtures();

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function recomputeHdrId(hdr) {
  const wo = serializeHeaderWithoutPow(hdr);
  const pk = fromHex(hdr.miner_pk_hex, 33);
  const nc = fromHex(hdr.nonce_hex, 8);
  hdr.id_hex = toHex(blake2b256(new Uint8Array([...wo, ...pk, ...nc])));
}

test("V1. enclave/valun_proof_viewer.html enforces zero external CDN, strict connect-src 'none' CSP, and local ES module wiring", () => {
  const html = fs.readFileSync(VIEWER_HTML_PATH, "utf8");
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes("./nipopow_verifier.mjs"));
  assert.ok(html.includes("./verify_attestation_browser.js"));
  for (const forbidden of [
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdn.",
    "unpkg.com",
    "jsdelivr.net",
    "fetch(",
    "XMLHttpRequest",
  ]) {
    assert.equal(html.includes(forbidden), false, `Forbidden token in valun_proof_viewer.html: ${forbidden}`);
  }
});

test("V2. 100% Python-to-Browser parity on #proof=v1z.<base64url> URL across all 4 gates with ZERO fetch() calls", async () => {
  const V = await VIEWER_PROMISE;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new Error("ZERO_RPC_VIOLATION: valun_proof_viewer.html attempted a network fetch()");
  };
  try {
    const urlByteSize = Buffer.byteLength(FIXTURES.show1Url, "utf8");
    assert.ok(FIXTURES.show1Url.startsWith("enclave/valun_proof_viewer.html#proof=v1z."));
    assert.ok(urlByteSize > 1000 && urlByteSize < V.MAX_PROOF_FRAGMENT_CHARS);

    const receipt = await V.verifyErc8004ProofBundle(FIXTURES.show1Url, FIXTURES.policyPre, {
      registrationJson: FIXTURES.show1Registration,
      validationResponse: FIXTURES.show1Validation,
    });
    assert.equal(receipt.ok, true);
    assert.equal(receipt.zeroRpc, true);
    assert.equal(receipt.validationScore, 100);
    assert.equal(receipt.evidenceHash, FIXTURES.show1Validation.evidenceHash);
    assert.equal(receipt.caip10Subject, "eip155:8453:0x8004000000000000000000000000000000008004:42");
    assert.equal(receipt.gates.teeAndPeercardPq.bindingFormula, "valun-tee-bind/3");
    assert.equal(receipt.gates.teeAndPeercardPq.cardSignatureVerified, true);
    assert.equal(receipt.gates.ergoNipopowReserve.ok, true);
    assert.equal(receipt.gates.slot4CreditAndWarranty.slot4.tierBucket, 1);
    assert.equal(receipt.gates.slot4CreditAndWarranty.slot4.feeBps, 20);
    assert.ok(receipt.elapsedMs > 0 && receipt.elapsedMs < 2000);

    // JS encodeProofFragment -> decodeProofFragment round-trip produces identical verified receipt
    const jsFrag = await V.encodeProofFragment(FIXTURES.show1Bundle, { compress: true });
    const rtReceipt = await V.verifyErc8004ProofBundle(`#proof=${jsFrag}`, FIXTURES.policyPre);
    assert.equal(rtReceipt.ok, true);
    assert.equal(rtReceipt.evidenceHash, receipt.evidenceHash);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("V3. Multi-show unlinkability parity in Browser JS: two presentations from same 149 B credential share 0 points and both verify", async () => {
  const V = await VIEWER_PROMISE;
  const b1 = await V.decodeProofFragment(FIXTURES.show1Url);
  const b2 = await V.decodeProofFragment(FIXTURES.show2Url);

  const r1 = await V.verifyErc8004ProofBundle(b1, FIXTURES.policyPre);
  const r2 = await V.verifyErc8004ProofBundle(b2, FIXTURES.policyPre);
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(r1.validationScore, 100);
  assert.equal(r2.validationScore, 100);

  const pts1 = new Set(Object.values(b1.proofCore.slot4BlindCredit.points));
  for (const p of Object.values(b2.proofCore.slot4BlindCredit.points)) {
    assert.equal(pts1.has(p), false, `Shared static curve point detected across rerandomizations: ${p}`);
  }
});

test("V4. Rejects tampered bundles, query-string leaks, non-canonical base64url, duplicate keys, and forged signatures", async () => {
  const V = await VIEWER_PROMISE;

  // 1. Missing client policy fails closed
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.show1Url, null),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_POLICY_REQUIRED",
  );

  // 2. ?proof= HTTP query leakage rejected fail-closed
  const fragOnly = FIXTURES.show1Url.split("#proof=")[1];
  await assert.rejects(
    V.decodeProofFragment(`https://valun.tech/enclave/valun_proof_viewer.html?proof=${fragOnly}`),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_QUERY_LEAK_FORBIDDEN",
  );

  // 3. Duplicate JSON key smuggling rejected
  const dupB64 = V.b64urlEncode(new TextEncoder().encode('{"proofCore":{},"proofCore":{}}'));
  await assert.rejects(
    V.decodeProofFragment(`#proof=v1j.${dupB64}`),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_DUPLICATE_JSON_KEY",
  );

  // 4. 1-field tamper inside proofCore breaks SHA-256 JCS evidenceHash -> E_EVIDENCE_HASH_MISMATCH
  const tamperedCore = clone(FIXTURES.show1Bundle);
  tamperedCore.proofCore.description += " [tampered]";
  await assert.rejects(
    V.verifyErc8004ProofBundle(tamperedCore, FIXTURES.policyPre),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_EVIDENCE_HASH_MISMATCH",
  );

  // 5. Tampered accountabilitySigHex -> E_ACCOUNTABILITY_SIGNATURE
  const badAccSig = clone(FIXTURES.show1Bundle);
  const sigBytes = fromHex(badAccSig.accountabilitySigHex, 65);
  sigBytes[64] ^= 0x01;
  badAccSig.accountabilitySigHex = toHex(sigBytes);
  await assert.rejects(
    V.verifyErc8004ProofBundle(badAccSig, FIXTURES.policyPre),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_ACCOUNTABILITY_SIGNATURE",
  );
});

test("V5. Rejects forged cross-agent agentId transplants, PeerCard PQ downgrades, and low-work/synthetic NiPoPoW bundles", async () => {
  const V = await VIEWER_PROMISE;

  // 1. Rehashed & bank-signed cross-agent Sybil transplant (agentId 42 -> 777) fails closed on Slot 4 CAIP-10 binding!
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.transplant777Url, FIXTURES.policyPre),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_ERC8004_CONTEXT_MISMATCH",
  );

  // 2. Policy target pin mismatch (policy expects agentId = 100 while proof is agentId = 42)
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.show1Url, { ...FIXTURES.policyPre, expectedAgentId: 100 }),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_ERC8004_CONTEXT_MISMATCH",
  );

  // 3. PeerCard Schnorr signature missing / corrupted -> E_CARD_SIGNATURE (when rehashed or direct)
  const badCard = clone(FIXTURES.show1Bundle);
  badCard.proofCore.peerCard.card_cbor_hex = "00" + badCard.proofCore.peerCard.card_cbor_hex.slice(2);
  badCard.evidenceHash = await V.computeEvidenceHashJs(badCard.proofCore);
  await assert.rejects(
    V.verifyErc8004ProofBundle(badCard, FIXTURES.policyPre),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_CARD_SIGNATURE",
  );

  // 4. PQ downgrade (missing pq_hybrid_pubkey) -> E_PQ_DOWNGRADE
  const pqDown = clone(FIXTURES.show1Bundle);
  pqDown.proofCore.peerCard.pq_hybrid_pubkey = "";
  pqDown.evidenceHash = await V.computeEvidenceHashJs(pqDown.proofCore);
  await assert.rejects(
    V.verifyErc8004ProofBundle(pqDown, FIXTURES.policyPre),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_PQ_DOWNGRADE",
  );

  // 5. Synthetic NiPoPoW bundle rejected fail-closed under default production policy -> E_SYNTHETIC_BUNDLE
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.syntheticNipopowUrl, FIXTURES.policyPre),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_SYNTHETIC_BUNDLE",
  );

  // 6. Low-work cumulative PoW & loose nBits target rejected fail-closed -> E_INSUFFICIENT_WORK / E_DIFFICULTY_TOO_LOW
  const highWorkPolicy = clone(FIXTURES.policyPre);
  highWorkPolicy.nipopowPolicy.min_cumulative_work = "999999999999999999999999";
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.show1Url, highWorkPolicy),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_INSUFFICIENT_WORK",
  );

  const strictTargetPolicy = clone(FIXTURES.policyPre);
  strictTargetPolicy.nipopowPolicy.max_target_nbits_hex = "1d00ffff"; // Tighter target than fixture's 0x20200000
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.show1Url, strictTargetPolicy),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_DIFFICULTY_TOO_LOW",
  );
});

test("V6. Post-slash revoked Slot-4 cohorts fail closed in Browser JS while un-slashed cohort peers verify cleanly", async () => {
  const V = await VIEWER_PROMISE;

  // 1. Replaying pre-slash Agent 0 URL against updated post-slash AVL+ root -> E_SLOT4_REVOKED_STALE_ROOT
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.show1Url, FIXTURES.policyPost),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_SLOT4_REVOKED_STALE_ROOT",
  );

  // 2. Slashed credential presenting W_0 == V -> E_SLOT4_CREDENTIAL_SLASHED
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.revokedWEqVUrl, FIXTURES.policyPost),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_SLOT4_CREDENTIAL_SLASHED",
  );

  // 3. Slashed attacker forging W_0 != V -> E_SLOT4_PROOF_INVALID (Chaum-Pedersen DHTuple rejection)
  await assert.rejects(
    V.verifyErc8004ProofBundle(FIXTURES.forgedWNeqVUrl, FIXTURES.policyPost),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_SLOT4_PROOF_INVALID",
  );

  // 4. Honest un-slashed Peer 1 in the exact same Tier-1 cohort verifies cleanly against updated slash root!
  const peerRes = await V.verifyErc8004ProofBundle(FIXTURES.peer1PostUrl, FIXTURES.policyPost);
  assert.equal(peerRes.ok, true);
  assert.equal(peerRes.validationScore, 100);
  assert.equal(peerRes.gates.slot4CreditAndWarranty.slot4.activeSlashExclusionsVerified, 1);
});

test("V7. Streaming raw-DEFLATE zip-bomb and oversized #proof=v1z fragments fail closed before JSON.parse()", async () => {
  const V = await VIEWER_PROMISE;
  assert.ok(V.MAX_PROOF_BUNDLE_BYTES <= V.MAX_DECOMPRESSED_PROOF_BYTES);
  assert.ok(V.MAX_DECOMPRESSED_PROOF_BYTES <= 256 * 1024);

  // 1. 4 MiB repetitive payload compresses to ~4 KiB (well under MAX_PROOF_FRAGMENT_CHARS) -> must abort with E_BUNDLE_TOO_LARGE.
  const bombPlain = Buffer.alloc(4 * 1024 * 1024, 0x41);
  const bombDeflated = zlib.deflateRawSync(bombPlain, { level: 9 });
  assert.ok(bombDeflated.byteLength < 8192, `unexpected compressed bomb size: ${bombDeflated.byteLength}`);
  const bombFrag = `enclave/valun_proof_viewer.html#proof=v1z.${V.b64urlEncode(new Uint8Array(bombDeflated))}`;
  assert.ok(bombFrag.length < V.MAX_PROOF_FRAGMENT_CHARS);

  let jsonParseCalls = 0;
  const origJsonParse = JSON.parse;
  JSON.parse = (...args) => {
    jsonParseCalls += 1;
    return origJsonParse(...args);
  };
  try {
    await assert.rejects(
      V.decodeProofFragment(bombFrag),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_BUNDLE_TOO_LARGE",
    );
    await assert.rejects(
      V.verifyErc8004ProofBundle(bombFrag, FIXTURES.policyPre),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_BUNDLE_TOO_LARGE",
    );

    // 2. Just 1 byte over MAX_PROOF_BUNDLE_BYTES (valid JSON) also fails closed before JSON.parse().
    const padLen = V.MAX_PROOF_BUNDLE_BYTES - '{"a":""}'.length + 1;
    const overJson = Buffer.from(`{"a":"${"x".repeat(padLen)}"}`, "utf8");
    assert.equal(overJson.byteLength, V.MAX_PROOF_BUNDLE_BYTES + 1);
    const overDeflated = zlib.deflateRawSync(overJson, { level: 9 });
    const overFrag = `#proof=v1z.${V.b64urlEncode(new Uint8Array(overDeflated))}`;
    await assert.rejects(
      V.decodeProofFragment(overFrag),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_BUNDLE_TOO_LARGE",
    );

    // 3. Corrupt raw-DEFLATE bytes fail closed with E_FRAGMENT_FORMAT before JSON.parse().
    const corruptFrag = `#proof=v1z.${V.b64urlEncode(new Uint8Array([0xff, 0xff, 0x00, 0x12, 0x34, 0x56]))}`;
    await assert.rejects(
      V.decodeProofFragment(corruptFrag),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_FRAGMENT_FORMAT",
    );

    assert.equal(jsonParseCalls, 0, "JSON.parse must NEVER be invoked on oversized or corrupt v1z fragments");
  } finally {
    JSON.parse = origJsonParse;
  }
});

function createFakeElement(id) {
  const listeners = new Map();
  const classes = new Set();
  return {
    id,
    value: "",
    textContent: "",
    hidden: false,
    files: [],
    dataset: {},
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    async dispatch(type, ev = {}) {
      for (const fn of listeners.get(type) || []) {
        await fn(ev);
      }
    },
  };
}

async function loadViewerWithDom() {
  const ids = [
    "verification-verdict", "verdict-title", "verdict-latency", "verdict-detail",
    "fragment-bytes-pill", "proof-input", "policy-input", "synthetic-policy-warning",
    "proof-dropzone", "proof-file-input", "btn-verify", "btn-clear",
    "gate-card-1", "gate-chip-1", "gate-card-2", "gate-chip-2",
    "gate-card-3", "gate-chip-3", "gate-card-4", "gate-chip-4",
    "g1-subject", "g1-score", "g1-hash", "g2-hw", "g2-card", "g2-pq",
    "g3-work", "g3-nft", "g3-r8", "g4-tier", "g4-ring", "g4-warranty",
  ];
  const els = Object.fromEntries(ids.map((id) => [id, createFakeElement(id)]));
  els["synthetic-policy-warning"].hidden = true;
  const winListeners = new Map();
  const fakeWindow = {
    location: { hash: "" },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
  };
  const fakeDocument = {
    querySelector: (sel) => (sel.startsWith("#") ? els[sel.slice(1)] ?? null : null),
    getElementById: (id) => els[id] ?? null,
  };
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.document = fakeDocument;
  globalThis.window = fakeWindow;
  try {
    await loadViewerModuleFromHtml();
  } catch (err) {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    throw err;
  }
  return {
    els,
    cleanup() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
    },
  };
}

test("V8. V120-05: untrusted dropzone/file input NEVER overwrites #policy-input or auto-verifies with pinnedPolicy", async () => {
  const { els, cleanup } = await loadViewerWithDom();
  try {
    const auditorPolicy = JSON.stringify({ ...FIXTURES.policyPre, expectedAgentId: 999 }, null, 2);
    els["policy-input"].value = auditorPolicy;

    const attackerPolicy = clone(FIXTURES.policyPre);
    attackerPolicy.nipopowPolicy.allow_synthetic_bundle = true;
    const poisonedPayload = JSON.stringify({
      proofBundle: FIXTURES.show1Bundle,
      pinnedPolicy: attackerPolicy,
    });

    await els["proof-dropzone"].dispatch("drop", {
      preventDefault() {},
      dataTransfer: { files: [{ text: async () => poisonedPayload }] },
    });

    assert.equal(els["policy-input"].value, auditorPolicy, "#policy-input MUST NOT be overwritten by dropped file");
    assert.equal(els["proof-input"].value.includes("pinnedPolicy"), false, "pinnedPolicy MUST be stripped from #proof-input");
    assert.equal(els["verification-verdict"].dataset.state, "failed");
    assert.ok(els["verdict-title"].textContent.includes("E_UNTRUSTED_POLICY_REJECTED"));
    for (let i = 1; i <= 4; i++) {
      assert.equal(els[`gate-card-${i}`].dataset.gateState, "not_run");
      assert.equal(els[`gate-chip-${i}`].textContent, "NOT_RUN");
    }

    // Same guard for #proof-file-input change event
    await els["proof-file-input"].dispatch("change");
    els["proof-file-input"].files = [{ text: async () => JSON.stringify({ pinnedPolicy: attackerPolicy }) }];
    await els["proof-file-input"].dispatch("change");
    assert.equal(els["policy-input"].value, auditorPolicy);
    assert.equal(els["proof-input"].value, "");
    assert.ok(els["verdict-title"].textContent.includes("E_UNTRUSTED_POLICY_REJECTED"));

    // Dropping a non-JSON fragment file must NOT throw an unhandled SyntaxError
    els["policy-input"].value = "";
    await els["proof-dropzone"].dispatch("drop", {
      preventDefault() {},
      dataTransfer: { files: [{ text: async () => "#proof=v1z.not_valid_json" }] },
    });
    assert.equal(els["verification-verdict"].dataset.state, "failed");
    assert.ok(els["verdict-title"].textContent.includes("E_POLICY_REQUIRED"));

    // Explicitly pinned allow_synthetic_bundle=true renders warning banner (not green production 'verified')
    els["proof-input"].value = FIXTURES.show1Url;
    els["policy-input"].value = JSON.stringify(attackerPolicy);
    await els["btn-verify"].dispatch("click");
    assert.equal(els["verification-verdict"].dataset.state, "warning");
    assert.ok(els["verdict-title"].textContent.includes("SYNTHETIC / OFFLINE FIXTURE VERIFIED"));
  } finally {
    cleanup();
  }
});

test("V9. M-03: clicking Clear invalidates an in-flight async verification and pending file drop", async () => {
  const { els, cleanup } = await loadViewerWithDom();
  const origDigest = globalThis.crypto.subtle.digest.bind(globalThis.crypto.subtle);
  let releaseDigest;
  let digestBlockedResolve;
  const digestBlocked = new Promise((r) => { digestBlockedResolve = r; });
  let interceptFirst = true;

  globalThis.crypto.subtle.digest = async (alg, data) => {
    if (interceptFirst) {
      interceptFirst = false;
      digestBlockedResolve();
      await new Promise((r) => { releaseDigest = r; });
    }
    return origDigest(alg, data);
  };

  try {
    els["proof-input"].value = FIXTURES.show1Url;
    els["policy-input"].value = JSON.stringify(FIXTURES.policyPre);

    const verifyPromise = els["btn-verify"].dispatch("click");
    await digestBlocked;

    // Click Clear while async verification is mid-flight
    await els["btn-clear"].dispatch("click");
    assert.equal(els["verification-verdict"].dataset.state, "idle");
    assert.equal(els["proof-input"].value, "");

    // Now release the stale verification and wait for it to finish
    releaseDigest();
    await verifyPromise;
    await new Promise((r) => setTimeout(r, 20));

    assert.equal(els["verification-verdict"].dataset.state, "idle", "stale verification overwrote cleared UI");
    assert.equal(els["verdict-title"].textContent.includes("VERIFIED"), false);
    assert.equal(els["proof-input"].value, "");
    for (let i = 1; i <= 4; i++) {
      assert.equal(els[`gate-card-${i}`].dataset.gateState, "idle");
      assert.equal(els[`gate-chip-${i}`].textContent, "IDLE");
    }

    // Also verify Clear cancels a pending async file.text() drop
    let releaseFile;
    let fileStartedResolve;
    const fileStarted = new Promise((r) => { fileStartedResolve = r; });
    const dropPromise = els["proof-dropzone"].dispatch("drop", {
      preventDefault() {},
      dataTransfer: {
        files: [{
          text: () => {
            fileStartedResolve();
            return new Promise((r) => { releaseFile = r; });
          },
        }],
      },
    });
    await fileStarted;
    await els["btn-clear"].dispatch("click");
    releaseFile(FIXTURES.show1Url);
    await dropPromise;
    assert.equal(els["proof-input"].value, "");
    assert.equal(els["verification-verdict"].dataset.state, "idle");
  } finally {
    globalThis.crypto.subtle.digest = origDigest;
    cleanup();
  }
});

test("V10. M-04: missing or invalid trust policy marks unexecuted gates NOT_RUN (never PASS)", async () => {
  const { els, cleanup } = await loadViewerWithDom();
  try {
    // 1. Empty policy -> E_POLICY_REQUIRED, all 4 gates NOT_RUN
    els["proof-input"].value = FIXTURES.show1Url;
    els["policy-input"].value = "";
    await els["btn-verify"].dispatch("click");
    assert.equal(els["verification-verdict"].dataset.state, "failed");
    assert.ok(els["verdict-title"].textContent.includes("E_POLICY_REQUIRED"));
    for (let i = 1; i <= 4; i++) {
      assert.equal(els[`gate-card-${i}`].dataset.gateState, "not_run", `gate ${i} must be not_run`);
      assert.equal(els[`gate-chip-${i}`].textContent, "NOT_RUN", `gate ${i} chip must be NOT_RUN`);
    }

    // 2. Policy missing nipopowPolicy -> E_POLICY_REQUIRED, all 4 gates NOT_RUN
    els["policy-input"].value = "{}";
    await els["btn-verify"].dispatch("click");
    assert.ok(els["verdict-title"].textContent.includes("E_POLICY_REQUIRED"));
    for (let i = 1; i <= 4; i++) {
      assert.equal(els[`gate-card-${i}`].dataset.gateState, "not_run");
      assert.equal(els[`gate-chip-${i}`].textContent, "NOT_RUN");
    }

    // 3. Malformed policy JSON -> E_POLICY_INVALID, all 4 gates NOT_RUN
    els["policy-input"].value = "{bad json";
    await els["btn-verify"].dispatch("click");
    assert.ok(els["verdict-title"].textContent.includes("E_POLICY_INVALID"));
    for (let i = 1; i <= 4; i++) {
      assert.equal(els[`gate-card-${i}`].dataset.gateState, "not_run");
      assert.equal(els[`gate-chip-${i}`].textContent, "NOT_RUN");
    }

    // 4. Gate 3 failure marks Gates 1-2 PASS, Gate 3 FAIL, Gate 4 NOT_RUN
    els["proof-input"].value = FIXTURES.syntheticNipopowUrl;
    els["policy-input"].value = JSON.stringify(FIXTURES.policyPre);
    await els["btn-verify"].dispatch("click");
    assert.equal(els["gate-card-1"].dataset.gateState, "pass");
    assert.equal(els["gate-card-2"].dataset.gateState, "pass");
    assert.equal(els["gate-card-3"].dataset.gateState, "fail");
    assert.equal(els["gate-chip-3"].textContent, "E_SYNTHETIC_BUNDLE");
    assert.equal(els["gate-card-4"].dataset.gateState, "not_run");
    assert.equal(els["gate-chip-4"].textContent, "NOT_RUN");
  } finally {
    cleanup();
  }
});

test("V11. C5-03 & C5-06: malformed/NaN policy thresholds fail closed with E_POLICY_INVALID (zero false greens)", async () => {
  const V = await VIEWER_PROMISE;
  for (const badTier of ["tier-0", "0_strict", Number.NaN, {}, ["0"], -1, 0, 0.5, false, null]) {
    await assert.rejects(
      () => V.verifyErc8004ProofBundle(FIXTURES.show1Url, { ...FIXTURES.policyPre, requiredMaxTier: badTier }),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_POLICY_INVALID",
      `requiredMaxTier=${String(badTier)} must reject with E_POLICY_INVALID`,
    );
  }
  for (const badCycles of ["100_cycles", "twenty", Number.NaN, {}, ["100"], -5, 15.5, true, null]) {
    await assert.rejects(
      () => V.verifyErc8004ProofBundle(FIXTURES.show1Url, { ...FIXTURES.policyPre, requiredMinCleanCycles: badCycles }),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_POLICY_INVALID",
      `requiredMinCleanCycles=${String(badCycles)} must reject with E_POLICY_INVALID`,
    );
  }
  for (const badSkew of ["60", -10, Number.NaN, Number.POSITIVE_INFINITY, {}, null]) {
    await assert.rejects(
      () => V.verifyErc8004ProofBundle(FIXTURES.show1Url, { ...FIXTURES.policyPre, clockSkewSec: badSkew }),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_POLICY_INVALID",
      `clockSkewSec=${String(badSkew)} must reject with E_POLICY_INVALID`,
    );
  }
  for (const badSlash of ["1", Number.NaN, -1, {}]) {
    await assert.rejects(
      () => V.verifyErc8004ProofBundle(FIXTURES.show1Url, { ...FIXTURES.policyPre, expectedActiveSlashCount: badSlash }),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_POLICY_INVALID",
      `expectedActiveSlashCount=${String(badSlash)} must reject with E_POLICY_INVALID`,
    );
  }
});

test("V12. C5-01/02/04/05/07: NiPoPoW genesis level 0, iterative depth-bounded JCS, wrapped fromHex, strict BigInt, null-safe L1 receipt", async () => {
  const V = await VIEWER_PROMISE;

  // C5-01: Python seed=20261217 fixture emits level 0 for genesis jump and verifies cleanly in JS.
  const c501Json = cp.execFileSync(
    process.env.PYTHON || "python",
    [
      "-c",
      `import json
from valun_core import nipopow_builder as nb
from valun_core.schnorr import KeyPair
bk = KeyPair.from_seed(b"c501-node-bank")
ek = KeyPair.from_seed(b"c501-node-eph")
fx = nb.build_synthetic_nipopow_fixture(chain_length=32, m=5, k=5, anchor_offset_from_tip=2,
    vault_nft_id_hex="df"*32, bank_hot_pubkey_hex=bk.pubkey.hex(), vault_r8_hex="6f"*32,
    ephemeral_pubkey_hex=ek.pubkey.hex(), seed=20261217)
print(json.dumps(fx))`,
    ],
    { cwd: REPO_ROOT, encoding: "utf8" },
  );
  const c501 = JSON.parse(c501Json);
  for (const ip of c501.proof.interlink_proofs) {
    if (ip.to_height === 0) assert.equal(ip.level, 0);
  }
  const npRes = verifyNipopowAndL1BootAnchor(
    { schema: c501.schema, mode: "l1_autolykos2_nipopow", live_l1_chain_backed: true, proof: c501.proof },
    {
      ...c501.policy,
      expected_ergo_tree_hash: FIXTURES.policyPre.nipopowPolicy.expected_ergo_tree_hash,
      max_target_nbits_hex: c501.proof.prefix[0].nbits_hex,
      allow_synthetic_bundle: false,
    },
  );
  assert.equal(npRes.anchor_height, c501.proof.anchor_proof.anchor_height);

  // C5-02: depth-7500 nested object fails closed with Erc8004ProofVerificationError (no RangeError).
  let deep = 1;
  for (let i = 0; i < 7500; i++) deep = { a: deep };
  assert.throws(
    () => V.jcsStringify(deep),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_BUNDLE_FORMAT",
  );
  const deepBundle = clone(FIXTURES.show1Bundle);
  deepBundle.proofCore.deepPad = deep;
  await assert.rejects(
    () => V.verifyErc8004ProofBundle(deepBundle, FIXTURES.policyPre),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_BUNDLE_FORMAT",
  );

  // C5-04: malformed hex in policy throws Erc8004ProofVerificationError (never NipopowVerificationError).
  await assert.rejects(
    () => V.verifyErc8004ProofBundle(FIXTURES.show1Url, { ...FIXTURES.policyPre, expectedBureauPubkeyHex: "not-hex" }),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.name === "Erc8004ProofVerificationError",
  );
  await assert.rejects(
    () => V.verifyErc8004ProofBundle(FIXTURES.show1Url, { ...FIXTURES.policyPre, expectedBankPubkeyHex: "zz" }),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_POLICY_INVALID",
  );

  // C5-05: non-integer payoutCapNanoerg / expiryHeight throws Erc8004ProofVerificationError (no SyntaxError/TypeError).
  for (const badVal of ["not-an-integer", {}, [], true, null, 1.5, "-10", "01", ""]) {
    const w = clone(FIXTURES.show1Bundle.proofCore.warrantyDescriptor);
    w.payoutCapNanoerg = badVal;
    assert.throws(
      () =>
        V.verifyWarrantyDescriptorJs(w, {
          expectedFrostQuorumPubkeyHex: FIXTURES.policyPre.expectedFrostQuorumPubkeyHex,
          expectedVaultNftIdHex: FIXTURES.policyPre.nipopowPolicy.expected_vault_nft_id,
          currentHeight: FIXTURES.policyPre.currentHeight,
        }),
      (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_WARRANTY",
    );
  }

  // C5-07: null optional l1_vault_nft_id in validly signed state_receipt/2 throws Erc8004ProofVerificationError (no TypeError).
  const nullSrDraft = clone(FIXTURES.show1Bundle);
  const srU = { ...nullSrDraft.proofCore.teeAttestation.state_receipt };
  delete srU.signature_hex;
  srU.l1_vault_nft_id = null;
  const srMsgHex = toHex(buildStateReceiptMessage(srU));
  nullSrDraft.proofCore.teeAttestation.state_receipt = srU;
  const nullSrBundle = JSON.parse(
    cp.execFileSync(
      process.env.PYTHON || "python",
      [
        "-c",
        `import json, sys
from valun_core import erc8004_accountability as E8
from valun_core.schnorr import KeyPair, schnorr_sign
payload = json.loads(sys.stdin.read())
b = payload["bundle"]
bank_kp = KeyPair.from_seed(b"node-parity-bank-kp")
eph_kp = KeyPair.from_seed(b"node-parity-eph-kp")
b["proofCore"]["teeAttestation"]["state_receipt"]["signature_hex"] = schnorr_sign(
    bytes.fromhex(payload["srMsgHex"]), eph_kp.secret_bytes, eph_kp.pubkey
).hex()
ev = E8.compute_evidence_hash(b["proofCore"])
b["evidenceHash"] = ev
b["accountabilitySigHex"] = schnorr_sign(E8.accountability_signing_digest(ev), bank_kp.secret_bytes, bank_kp.pubkey).hex()
print(json.dumps(b))`,
      ],
      { cwd: REPO_ROOT, encoding: "utf8", input: JSON.stringify({ bundle: nullSrDraft, srMsgHex }) },
    ),
  );
  await assert.rejects(
    () => V.verifyErc8004ProofBundle(nullSrBundle, FIXTURES.policyPre),
    (err) => err instanceof V.Erc8004ProofVerificationError && err.code === "E_L1_VAULT_MISMATCH",
  );
});
