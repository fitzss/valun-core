import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

import {
  DEFAULT_AUDIENCE,
  DEFAULT_HWMODEL,
  EMPTY_AVL_DIGEST_HEX32,
  EXPECTED_ISSUER,
  STATE_RECEIPT_SCHEMA,
  STATE_RECEIPT_SCHEMA_V2,
  AttestationVerificationError,
  buildStateReceiptMessage,
  computeBindingHash,
  computeEphemeralBindingHash,
  verifyAttestationToken,
  verifyRemoteEnclave,
} from "../enclave/verify_attestation_browser.js";

globalThis.crypto ??= webcrypto;

const EXPECTED_DIGEST = "sha256:" + "a".repeat(64);
const CALLER_NONCE = "11".repeat(32);
const PEER_PUBKEY = "02" + "22".repeat(32);
const EPHEMERAL_PUBKEY = "03" + "33".repeat(32);
const NOW_TS = 1_800_000_000;

function b64url(bytes) {
  return Buffer.from(bytes)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

function b64urlJson(obj) {
  return b64url(Buffer.from(JSON.stringify(obj), "utf8"));
}

async function makeKeySet(kid = "tdx-key-1") {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    privateKey: pair.privateKey,
    jwks: { keys: [{ kty: "RSA", alg: "RS256", use: "sig", kid, n: pubJwk.n, e: pubJwk.e }] },
    kid,
  };
}

async function signJwt(privateKey, header, claimsOrRawJson) {
  const h = b64urlJson(header);
  const p =
    typeof claimsOrRawJson === "string"
      ? b64url(Buffer.from(claimsOrRawJson, "utf8"))
      : b64urlJson(claimsOrRawJson);
  const input = new TextEncoder().encode(`${h}.${p}`);
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, input));
  return `${h}.${p}.${b64url(sig)}`;
}

function baseClaims(bindingHash, overrides = {}) {
  return {
    iss: EXPECTED_ISSUER,
    aud: DEFAULT_AUDIENCE,
    iat: NOW_TS - 30,
    exp: NOW_TS + 300,
    hwmodel: DEFAULT_HWMODEL,
    swname: "CONFIDENTIAL_SPACE",
    secboot: true,
    dbgstat: "disabled-since-boot",
    submods: { container: { image_digest: EXPECTED_DIGEST } },
    eat_nonce: [bindingHash],
    ...overrides,
  };
}

const keyPromise = makeKeySet();

test("1. accepts valid Intel TDX JWT with v2 RAM-only ephemeral key binding", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeEphemeralBindingHash(CALLER_NONCE, PEER_PUBKEY, EPHEMERAL_PUBKEY);
  const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(binding));
  const res = await verifyAttestationToken(token, {
    expectedDigest: EXPECTED_DIGEST,
    callerNonce: CALLER_NONCE,
    peerPubkey: PEER_PUBKEY,
    ephemeralPubkey: EPHEMERAL_PUBKEY,
    jwks,
    nowTs: NOW_TS,
  });
  assert.equal(res.ok, true);
  assert.equal(res.hwmodel, "GCP_INTEL_TDX");
  assert.equal(res.binding_hash, binding);
  assert.equal(res.binding_formula, "valun-tee-bind/2");
  assert.equal(res.ephemeral_pubkey_hex, EPHEMERAL_PUBKEY);
});

test("1b. buildStateReceiptMessage accepts 33-byte Scorex AVL+ state_root_hex canonically", () => {
  const receipt = {
    audience: DEFAULT_AUDIENCE,
    caller_nonce_hex: CALLER_NONCE,
    ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
    issued_at: NOW_TS,
    peer_pubkey_hex: PEER_PUBKEY,
    schema: STATE_RECEIPT_SCHEMA,
    state_root_hex: "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900",
  };
  const msg = new TextDecoder().decode(buildStateReceiptMessage(receipt));
  assert(msg.startsWith("valun-tee-state-receipt/1:{"));
  assert(msg.includes('"state_root_hex":"4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900"'));
});

test("2. accepts valid Intel TDX JWT with v1 peer binding", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeBindingHash(CALLER_NONCE, PEER_PUBKEY);
  const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(binding));
  const res = await verifyAttestationToken(token, {
    expectedDigest: EXPECTED_DIGEST,
    callerNonce: CALLER_NONCE,
    peerPubkey: PEER_PUBKEY,
    jwks,
    nowTs: NOW_TS,
  });
  assert.equal(res.ok, true);
  assert.equal(res.hwmodel, "GCP_INTEL_TDX");
});

test("3. rejects non-TDX hwmodel (GCP_AMD_SEV_SNP) under default policy", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeEphemeralBindingHash(CALLER_NONCE, PEER_PUBKEY, EPHEMERAL_PUBKEY);
  const token = await signJwt(
    privateKey,
    { alg: "RS256", kid },
    baseClaims(binding, { hwmodel: "GCP_AMD_SEV_SNP" }),
  );
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      ephemeralPubkey: EPHEMERAL_PUBKEY,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_HWMODEL",
  );
});

test("4. rejects debug-enabled enclave (E_DBGSTAT)", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeBindingHash(CALLER_NONCE, PEER_PUBKEY);
  const token = await signJwt(
    privateKey,
    { alg: "RS256", kid },
    baseClaims(binding, { dbgstat: "enabled" }),
  );
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_DBGSTAT",
  );
});

test("5. rejects disabled secure boot (E_SECBOOT)", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeBindingHash(CALLER_NONCE, PEER_PUBKEY);
  const token = await signJwt(
    privateKey,
    { alg: "RS256", kid },
    baseClaims(binding, { secboot: false }),
  );
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_SECBOOT",
  );
});

test("6. rejects mismatched container image digest (E_DIGEST)", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeBindingHash(CALLER_NONCE, PEER_PUBKEY);
  const token = await signJwt(
    privateKey,
    { alg: "RS256", kid },
    baseClaims(binding, { submods: { container: { image_digest: "sha256:" + "b".repeat(64) } } }),
  );
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_DIGEST",
  );
});

test("7. rejects swapped or peer-identical ephemeral pubkey binding (E_BINDING / E_BINDING_INPUT)", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeEphemeralBindingHash(CALLER_NONCE, PEER_PUBKEY, EPHEMERAL_PUBKEY);
  const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(binding));
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      ephemeralPubkey: "03" + "44".repeat(32),
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_BINDING",
  );
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      ephemeralPubkey: PEER_PUBKEY,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_BINDING_INPUT",
  );
});

test("8. rejects forged RS256 signature (E_SIGNATURE)", async () => {
  const { jwks, kid } = await keyPromise;
  const rogue = await makeKeySet(kid);
  const binding = await computeBindingHash(CALLER_NONCE, PEER_PUBKEY);
  const token = await signJwt(rogue.privateKey, { alg: "RS256", kid }, baseClaims(binding));
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_SIGNATURE",
  );
});

test("9. rejects expired token beyond clock skew (E_EXPIRED)", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeBindingHash(CALLER_NONCE, PEER_PUBKEY);
  const token = await signJwt(
    privateKey,
    { alg: "RS256", kid },
    baseClaims(binding, { iat: NOW_TS - 400, exp: NOW_TS - 120 }),
  );
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_EXPIRED",
  );
});

test("10. rejects duplicate JSON member smuggling in JWT claims (E_JWT)", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeBindingHash(CALLER_NONCE, PEER_PUBKEY);
  const raw =
    `{"iss":"${EXPECTED_ISSUER}","aud":"${DEFAULT_AUDIENCE}","iat":${NOW_TS - 30},"exp":${NOW_TS + 300},` +
    `"hwmodel":"FAKE","hwmodel":"${DEFAULT_HWMODEL}","swname":"CONFIDENTIAL_SPACE","secboot":true,` +
    `"dbgstat":"disabled-since-boot","submods":{"container":{"image_digest":"${EXPECTED_DIGEST}"}},` +
    `"eat_nonce":["${binding}"]}`;
  const token = await signJwt(privateKey, { alg: "RS256", kid }, raw);
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_JWT",
  );
});

test("11. rejects empty ephemeralPubkey string (no silent v1 downgrade) and off-curve pubkey (E_BINDING_INPUT)", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const binding = await computeBindingHash(CALLER_NONCE, PEER_PUBKEY);
  const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(binding));
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: CALLER_NONCE,
      peerPubkey: PEER_PUBKEY,
      ephemeralPubkey: "",
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_BINDING_INPUT",
  );
  // x = 5 is off-curve on secp256k1 (5^3 + 7 = 132 is a non-residue mod P)
  const offCurve = "02" + "0".repeat(62) + "05";
  await assert.rejects(
    computeBindingHash(CALLER_NONCE, offCurve),
    (err) => err instanceof AttestationVerificationError && err.code === "E_BINDING_INPUT",
  );
});

test("12. buildStateReceiptMessage supports valun-tee-state-receipt/2 canonically", () => {
  const nft = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16";
  const r8 = "ab".repeat(32);
  const receipt = {
    audience: DEFAULT_AUDIENCE,
    caller_nonce_hex: CALLER_NONCE,
    ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
    issued_at: NOW_TS,
    l1_anchor_block_hash: "cd".repeat(32),
    l1_anchor_height: 1_938_505,
    l1_anchor_verified: true,
    l1_vault_nft_id: nft,
    l1_vault_r8_hex: r8,
    peer_pubkey_hex: PEER_PUBKEY,
    schema: STATE_RECEIPT_SCHEMA_V2,
    state_root_hex: r8 + "00",
  };
  const msg = new TextDecoder().decode(buildStateReceiptMessage(receipt));
  assert(msg.startsWith("valun-tee-state-receipt/2:{"));
  assert(msg.includes(`"l1_vault_nft_id":"${nft}"`));
  assert(msg.includes('"l1_anchor_verified":true'));
});

test("13. verifyRemoteEnclave fails closed on stripped state_receipt, missing verifySchnorr, and L1 rollback", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const nft = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16";
  const r8 = "ab".repeat(32);
  const stateRoot = r8 + "00";
  const origFetch = globalThis.fetch;
  let mode = "stripped";
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("/valun/p2p/card.json")) {
      return new Response(JSON.stringify({ bank_pubkey: PEER_PUBKEY }), { status: 200 });
    }
    const nonce = new URL(s).searchParams.get("nonce");
    const binding = await computeEphemeralBindingHash(nonce, PEER_PUBKEY, EPHEMERAL_PUBKEY);
    const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(binding));
    const sr = mode === "stripped" ? null : {
      schema: STATE_RECEIPT_SCHEMA_V2,
      audience: DEFAULT_AUDIENCE,
      caller_nonce_hex: nonce,
      peer_pubkey_hex: PEER_PUBKEY,
      ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
      state_root_hex: stateRoot,
      l1_vault_nft_id: nft,
      l1_vault_r8_hex: r8,
      l1_anchor_height: 1_938_500,
      l1_anchor_block_hash: "cd".repeat(32),
      l1_anchor_verified: mode !== "unverified",
      issued_at: NOW_TS,
      signature_alg: "secp256k1-schnorr-v1",
      signature_hex: "aa".repeat(65),
    };
    return new Response(JSON.stringify({
      ok: true,
      enclave_mode: true,
      peer_pubkey_hex: PEER_PUBKEY,
      ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
      token,
      state_receipt: sr,
    }), { status: 200 });
  };
  try {
    // Default requireStateReceipt=true rejects null state_receipt (legacy v2 mock opts out of PQ binding)
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, verifySchnorr: () => true, requirePqBinding: false,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_STATE_RECEIPT",
    );
    // Default requireStateReceipt=true rejects omitted verifySchnorr callback
    mode = "v2";
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, requirePqBinding: false,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_STATE_RECEIPT",
    );
    // Matching live L1 vault passes full client cross-check
    const okRes = await verifyRemoteEnclave("https://enclave.valun.tech", {
      expectedDigest: EXPECTED_DIGEST,
      jwks,
      nowTs: NOW_TS,
      verifySchnorr: () => true,
      requirePqBinding: false,
      expectedVaultNftId: nft,
      liveVault: { vault_nft_id: nft, bank_hot_pubkey: PEER_PUBKEY, avl_digest_r8: r8 },
      liveChainHeight: 1_938_510,
    });
    assert.equal(okRes.l1_anchor_verified, true);
    assert.equal(okRes.l1_client_crosscheck_verified, true);
    // L1 rollback rejected with E_L1_STATE_ROLLBACK
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: () => true,
        requirePqBinding: false,
        expectedVaultNftId: nft,
        liveVault: { vault_nft_id: nft, bank_hot_pubkey: PEER_PUBKEY, avl_digest_r8: "ff".repeat(32) },
        liveChainHeight: 1_938_510,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_L1_STATE_ROLLBACK",
    );
    // Unanchored enclave rejected with E_L1_ANCHOR_UNVERIFIED when expectedVaultNftId set
    mode = "unverified";
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: () => true,
        requirePqBinding: false,
        expectedVaultNftId: nft,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_L1_ANCHOR_UNVERIFIED",
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("14. rejects legacy v1 JWT (ephemeral_pubkey_hex: null) paired with unbound state_receipt (V095-RC3-MED-01)", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("/valun/p2p/card.json")) {
      return new Response(JSON.stringify({ bank_pubkey: PEER_PUBKEY }), { status: 200 });
    }
    const nonce = new URL(s).searchParams.get("nonce");
    const v1Binding = await computeBindingHash(nonce, PEER_PUBKEY);
    const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(v1Binding));
    return new Response(JSON.stringify({
      ok: true,
      enclave_mode: true,
      peer_pubkey_hex: PEER_PUBKEY,
      ephemeral_pubkey_hex: null,
      token,
      state_receipt: {
        schema: STATE_RECEIPT_SCHEMA,
        audience: DEFAULT_AUDIENCE,
        caller_nonce_hex: nonce,
        peer_pubkey_hex: PEER_PUBKEY,
        ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
        state_root_hex: EMPTY_AVL_DIGEST_HEX32 + "00",
        issued_at: NOW_TS,
        signature_alg: "secp256k1-schnorr-v1",
        signature_hex: "aa".repeat(65),
      },
    }), { status: 200 });
  };
  try {
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: () => true,
        requirePqBinding: false,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_STATE_RECEIPT",
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("15. Lemma_1C parity: rejects future height, block-hash mismatch, unverified requireL1Anchor, and bad genesis 00..00 R8", async () => {
  const { privateKey, jwks, kid } = await keyPromise;
  const nft = "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16";
  const r8 = "ab".repeat(32);
  const bh = "cd".repeat(32);
  let curR8 = r8;
  let curStateRoot = r8 + "00";
  let curHeight = 1_938_500;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("/valun/p2p/card.json")) {
      return new Response(JSON.stringify({ bank_pubkey: PEER_PUBKEY }), { status: 200 });
    }
    const nonce = new URL(s).searchParams.get("nonce");
    const binding = await computeEphemeralBindingHash(nonce, PEER_PUBKEY, EPHEMERAL_PUBKEY);
    const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(binding));
    return new Response(JSON.stringify({
      ok: true,
      enclave_mode: true,
      peer_pubkey_hex: PEER_PUBKEY,
      ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
      token,
      state_receipt: {
        schema: STATE_RECEIPT_SCHEMA_V2,
        audience: DEFAULT_AUDIENCE,
        caller_nonce_hex: nonce,
        peer_pubkey_hex: PEER_PUBKEY,
        ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
        state_root_hex: curStateRoot,
        l1_vault_nft_id: nft,
        l1_vault_r8_hex: curR8,
        l1_anchor_height: curHeight,
        l1_anchor_block_hash: bh,
        l1_anchor_verified: true,
        issued_at: NOW_TS,
        signature_alg: "secp256k1-schnorr-v1",
        signature_hex: "aa".repeat(65),
      },
    }), { status: 200 });
  };
  try {
    // 1. requireL1Anchor without liveVault fails closed
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, verifySchnorr: () => true,
        requirePqBinding: false, requireL1Anchor: true, expectedVaultNftId: nft,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_L1_ANCHOR_UNVERIFIED",
    );
    // 2. Future anchor height (> liveChainHeight) rejected with E_L1_ANCHOR_FUTURE
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, verifySchnorr: () => true,
        requirePqBinding: false, expectedVaultNftId: nft,
        liveVault: { vault_nft_id: nft, bank_hot_pubkey: PEER_PUBKEY, avl_digest_r8: r8 },
        liveChainHeight: 1_938_499,
        liveBlockHash: bh,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_L1_ANCHOR_FUTURE",
    );
    // 3. Block hash mismatch rejected with E_L1_BLOCK_HASH_MISMATCH
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, verifySchnorr: () => true,
        requirePqBinding: false, expectedVaultNftId: nft,
        liveVault: { vault_nft_id: nft, bank_hot_pubkey: PEER_PUBKEY, avl_digest_r8: r8 },
        liveChainHeight: 1_938_505,
        liveBlockHash: "ef".repeat(32),
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_L1_BLOCK_HASH_MISMATCH",
    );
    // 4. Matching block hash + valid height passes
    const okMatch = await verifyRemoteEnclave("https://enclave.valun.tech", {
      expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, verifySchnorr: () => true,
      requirePqBinding: false, expectedVaultNftId: nft,
      liveVault: { vault_nft_id: nft, bank_hot_pubkey: PEER_PUBKEY, avl_digest_r8: r8 },
      liveChainHeight: 1_938_505,
      liveBlockHash: bh,
    });
    assert.equal(okMatch.l1_client_crosscheck_verified, true);
    // 5. Genesis 00..00 R8: accepts ONLY empty AVL+ digest & active_bill_count=0
    curR8 = "00".repeat(32);
    curStateRoot = EMPTY_AVL_DIGEST_HEX32 + "00";
    const okGen = await verifyRemoteEnclave("https://enclave.valun.tech", {
      expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, verifySchnorr: () => true,
      requirePqBinding: false, expectedVaultNftId: nft,
      liveVault: { vault_nft_id: nft, bank_hot_pubkey: PEER_PUBKEY, avl_digest_r8: curR8, active_bill_count: 0 },
      liveChainHeight: 1_938_505,
      liveBlockHash: bh,
    });
    assert.equal(okGen.l1_client_crosscheck_verified, true);
    // Non-zero active_bill_count with 00..00 R8 -> E_L1_STATE_ROLLBACK
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, verifySchnorr: () => true,
        requirePqBinding: false, expectedVaultNftId: nft,
        liveVault: { vault_nft_id: nft, bank_hot_pubkey: PEER_PUBKEY, avl_digest_r8: curR8, active_bill_count: 1 },
        liveChainHeight: 1_938_505,
        liveBlockHash: bh,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_L1_STATE_ROLLBACK",
    );
    // Non-empty state_root with 00..00 R8 -> E_L1_STATE_ROLLBACK
    curStateRoot = "12".repeat(32) + "00";
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST, jwks, nowTs: NOW_TS, verifySchnorr: () => true,
        requirePqBinding: false, expectedVaultNftId: nft,
        liveVault: { vault_nft_id: nft, bank_hot_pubkey: PEER_PUBKEY, avl_digest_r8: curR8, active_bill_count: 0 },
        liveChainHeight: 1_938_505,
        liveBlockHash: bh,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_L1_STATE_ROLLBACK",
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});
