import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

import {
  DEFAULT_AUDIENCE,
  DEFAULT_HWMODEL,
  EXPECTED_ISSUER,
  STATE_RECEIPT_SCHEMA,
  AttestationVerificationError,
  buildStateReceiptMessage,
  computeBindingHash,
  computeEphemeralBindingHash,
  verifyAttestationToken,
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
