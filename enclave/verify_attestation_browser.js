// ES module for secure contexts. All trust inputs come from the calling application.
import {
  blake2b256,
  toBrowserAttestationLiveVault,
  verifyNipopowAndL1BootAnchor,
} from "./nipopow_verifier.mjs";

export const EXPECTED_ISSUER = "https://confidentialcomputing.googleapis.com";
export const OIDC_DISCOVERY_URL = EXPECTED_ISSUER + "/.well-known/openid-configuration";
export const GOOGLE_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com";
export const DEFAULT_AUDIENCE = "https://enclave.valun.tech";
export const DEFAULT_HWMODEL = "GCP_INTEL_TDX";
export const EMPTY_AVL_DIGEST_HEX32 = "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e1609";
export const STATE_RECEIPT_SCHEMA = "valun-tee-state-receipt/1";
export const STATE_RECEIPT_SCHEMA_V2 = "valun-tee-state-receipt/2";
export const PQ_HYBRID_PUBKEY_BYTES = 1216;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const domain = encoder.encode("valun-tee-bind/1:");
const domainV2 = encoder.encode("valun-tee-bind/2:");
const domainV3 = encoder.encode("valun-tee-bind/3:");
const stateReceiptDomain = encoder.encode("valun-tee-state-receipt/1:");
const stateReceiptDomainV2 = encoder.encode("valun-tee-state-receipt/2:");
const SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const SECP_EXP = (SECP_P - 1n) >> 1n;

function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function assertSecp256k1Compressed(key) {
  if (key.length !== 33 || (key[0] !== 2 && key[0] !== 3)) {
    fail("E_BINDING_INPUT", "Compressed secp256k1 key required");
  }
  let x = 0n;
  for (let i = 1; i < 33; i++) x = (x << 8n) | BigInt(key[i]);
  if (x <= 0n || x >= SECP_P) fail("E_BINDING_INPUT", "Compressed key x-coordinate out of field");
  const rhs = (modPow(x, 3n, SECP_P) + 7n) % SECP_P;
  if (modPow(rhs, SECP_EXP, SECP_P) !== 1n) {
    fail("E_BINDING_INPUT", "Compressed key is not a valid secp256k1 curve point");
  }
}

export class AttestationVerificationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "AttestationVerificationError";
    this.code = code;
  }
}

function fail(code, message) {
  throw new AttestationVerificationError(code, message);
}

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hex(bytes) {
  return Array.from(bytes, x => x.toString(16).padStart(2, "0")).join("");
}

function inputBytes(value, min, max) {
  if (typeof value === "string" && value.length >= 2 * min && value.length <= 2 * max &&
      /^(?:[a-fA-F0-9]{2})+$/.test(value)) {
    return Uint8Array.from(value.match(/../g), pair => parseInt(pair, 16));
  }
  if (value instanceof Uint8Array && value.length >= min && value.length <= max) {
    return new Uint8Array(value);
  }
  fail("E_BINDING_INPUT", "Invalid hex or byte length");
}

function bindingInputs(callerNonce, peerPubkey) {
  const nonce = inputBytes(callerNonce, 8, 64);
  const key = inputBytes(peerPubkey, 33, 33);
  assertSecp256k1Compressed(key);
  return [nonce, key];
}

export async function computeBindingHash(callerNonce, peerPubkey) {
  const [nonce, key] = bindingInputs(callerNonce, peerPubkey);
  const bytes = new Uint8Array([...domain, ...nonce, ...key]);
  if (!globalThis.crypto?.subtle) fail("E_CRYPTO", "WebCrypto unavailable");
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function assertPqHybridPubkey(key) {
  if (!(key instanceof Uint8Array) || key.length !== PQ_HYBRID_PUBKEY_BYTES) {
    fail("E_BINDING_INPUT", "Composite X25519 + ML-KEM-768 public key must be 1,216 bytes");
  }
  // FIPS 203 Section 7.2 modulus check on trailing 1,184-byte ML-KEM-768 ek (first 1,152 bytes = 768 12-bit coeffs < 3329)
  const ekStart = 32;
  for (let off = 0; off < 1152; off += 3) {
    const b0 = key[ekStart + off];
    const b1 = key[ekStart + off + 1];
    const b2 = key[ekStart + off + 2];
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >>> 4) | (b2 << 4);
    if (c0 >= 3329 || c1 >= 3329) {
      fail("E_BINDING_INPUT", "Non-canonical ML-KEM-768 ek coefficient >= 3329");
    }
  }
}

export async function computeEphemeralBindingHash(callerNonce, peerPubkey, ephemeralPubkey) {
  const [nonce, key] = bindingInputs(callerNonce, peerPubkey);
  const [, eph] = bindingInputs(callerNonce, ephemeralPubkey);
  if (hex(eph) === hex(key)) fail("E_BINDING_INPUT", "Ephemeral key must differ from peer key");
  if (!globalThis.crypto?.subtle) fail("E_CRYPTO", "WebCrypto unavailable");
  const ephFp = new Uint8Array(await crypto.subtle.digest("SHA-256", eph));
  const bytes = new Uint8Array([...domainV2, ...nonce, ...key, ...ephFp]);
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

export async function computePqHybridBindingHash(callerNonce, peerPubkey, ephemeralPubkey, pqHybridPubkey) {
  const [nonce, key] = bindingInputs(callerNonce, peerPubkey);
  const [, eph] = bindingInputs(callerNonce, ephemeralPubkey);
  if (hex(eph) === hex(key)) fail("E_BINDING_INPUT", "Ephemeral key must differ from peer key");
  const pqBytes = inputBytes(pqHybridPubkey, PQ_HYBRID_PUBKEY_BYTES, PQ_HYBRID_PUBKEY_BYTES);
  assertPqHybridPubkey(pqBytes);
  if (!globalThis.crypto?.subtle) fail("E_CRYPTO", "WebCrypto unavailable");
  const ephFp = new Uint8Array(await crypto.subtle.digest("SHA-256", eph));
  const pqFp = new Uint8Array(await crypto.subtle.digest("SHA-256", pqBytes));
  const bytes = new Uint8Array([...domainV3, ...nonce, ...key, ...ephFp, ...pqFp]);
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function decode64(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]+$/.test(text) || text.length % 4 === 1) {
    throw new Error("Invalid base64url");
  }
  const raw = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
  if (btoa(raw).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "") !== text) {
    throw new Error("Noncanonical base64url");
  }
  return Uint8Array.from(raw, ch => ch.charCodeAt(0));
}

function parseObject(text) {
  const value = JSON.parse(text);
  if (!object(value)) throw new Error("Expected JSON object");
  // JSON.parse silently overwrites duplicate keys. Scan the validated JSON tokens
  // to reject repeats, including escaped spellings of the same member name.
  const stack = [];
  for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}]/g)) {
    if (token === "{") stack.push(new Set());
    else if (token === "}") stack.pop();
    else if (token.endsWith(":")) {
      const name = JSON.parse(token.slice(0, -1));
      const fields = stack.at(-1);
      if (fields.has(name)) throw new Error("Duplicate JSON member");
      fields.add(name);
    }
  }
  return value;
}

async function getObject(url, timeoutMs) {
  try {
    const response = await fetch(url, {
      cache: "no-store", credentials: "omit", redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (response.status !== 200) throw new Error("HTTP error");
    return parseObject(decoder.decode(await response.arrayBuffer()));
  } catch {
    fail("E_FETCH", "Could not read JSON from " + new URL(url).hostname);
  }
}

function keysOf(jwks) {
  if (!Array.isArray(jwks?.keys) || !jwks.keys.length || !jwks.keys.every(object)) {
    fail("E_JWKS", "Invalid signing key set");
  }
  return jwks.keys;
}

export async function fetchGcpJwks({ jwksUrl, useDiscovery = false, timeoutMs = 10000 } = {}) {
  let url = GOOGLE_JWKS_URL;
  if (jwksUrl !== undefined) {
    // Explicitly configured trusted mirror. Never take this URL from the peer.
    try {
      url = new URL(jwksUrl, globalThis.location?.href);
    } catch {
      fail("E_URL", "Invalid key URL");
    }
    if (url.protocol !== "https:" || url.username || url.password) fail("E_URL", "HTTPS required");
  } else if (useDiscovery) {
    let discovery;
    try {
      discovery = await getObject(OIDC_DISCOVERY_URL, timeoutMs);
    } catch (error) {
      // A CORS failure is indistinguishable from a network error in fetch.
      // Only the pinned Google endpoint is eligible for direct fallback.
      if (error.code !== "E_FETCH") throw error;
    }
    if (discovery && discovery.issuer !== EXPECTED_ISSUER) fail("E_ISSUER", "Discovery issuer mismatch");
    if (discovery && discovery.jwks_uri !== GOOGLE_JWKS_URL) fail("E_JWKS", "Unexpected Google key URL");
  }
  const jwks = await getObject(url, timeoutMs);
  keysOf(jwks);
  return jwks;
}

async function authenticate(token, options) {
  const parts = typeof token === "string" ? token.split(".") : [];
  if (parts.length !== 3) fail("E_JWT", "Compact JWT required");
  let header, claims, signature;
  try {
    header = parseObject(decoder.decode(decode64(parts[0])));
    claims = parseObject(decoder.decode(decode64(parts[1])));
    if (header.alg === "RS256") signature = decode64(parts[2]);
  } catch {
    fail("E_JWT", "Malformed compact JWT");
  }
  if (header.alg !== "RS256" || "crit" in header || "b64" in header) fail("E_ALG", "Ordinary RS256 required");
  const kid = header.kid;
  if ("kid" in header && (typeof kid !== "string" || !kid)) fail("E_KID", "Invalid key ID");
  const jwks = options.jwks ?? await fetchGcpJwks(options);
  const matches = keysOf(jwks).filter(k =>
    k.kty === "RSA" && (k.alg == null || k.alg === "RS256") &&
    (k.use == null || k.use === "sig") && (kid === undefined || k.kid === kid));
  if (matches.length !== 1) fail("E_KID", "No unique matching RSA signing key");
  const { n, e } = matches[0];
  let verified = false;
  try {
    const modulus = decode64(n);
    const exponent = decode64(e);
    const start = modulus.findIndex(x => x !== 0);
    const length = modulus.length - start;
    const bits = length * 8 - (Math.clz32(modulus[start]) - 24);
    if (start < 0 || bits < 2048 || signature.length !== length || !(exponent.at(-1) & 1) ||
        (!exponent.slice(0, -1).some(Boolean) && exponent.at(-1) < 3)) throw new Error("Invalid RSA key or signature length");
    const key = await crypto.subtle.importKey(
      "jwk", { kty: "RSA", n, e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"],
    );
    verified = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature,
      encoder.encode(parts[0] + "." + parts[1]));
  } catch {
    fail("E_SIGNATURE", "Invalid RSA key or signature");
  }
  if (!verified) fail("E_SIGNATURE", "Invalid RS256 signature");
  return { claims, kid: kid ?? null };
}

function optHex32(value, label) {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string" || !/^[0-9a-fA-F]{64}$/.test(value)) {
    fail("E_STATE_RECEIPT", `Invalid ${label}`);
  }
  return value.toLowerCase();
}

export function buildStateReceiptMessage(receipt) {
  if (!object(receipt) || (receipt.schema !== STATE_RECEIPT_SCHEMA && receipt.schema !== STATE_RECEIPT_SCHEMA_V2)) {
    fail("E_STATE_RECEIPT", "Unexpected state receipt schema");
  }
  const [nonce, peer] = bindingInputs(receipt.caller_nonce_hex, receipt.peer_pubkey_hex);
  const [, eph] = bindingInputs(receipt.caller_nonce_hex, receipt.ephemeral_pubkey_hex);
  const root = inputBytes(receipt.state_root_hex, 32, 33);
  if (typeof receipt.audience !== "string" || !receipt.audience) {
    fail("E_STATE_RECEIPT", "Invalid state receipt audience");
  }
  if (!Number.isSafeInteger(receipt.issued_at) || receipt.issued_at < 0) {
    fail("E_STATE_RECEIPT", "Invalid state receipt issued_at");
  }
  if (receipt.schema === STATE_RECEIPT_SCHEMA_V2) {
    const l1BlockHash = optHex32(receipt.l1_anchor_block_hash, "l1_anchor_block_hash");
    const l1Height = receipt.l1_anchor_height ?? null;
    if (l1Height !== null && (!Number.isSafeInteger(l1Height) || l1Height < 0)) {
      fail("E_STATE_RECEIPT", "Invalid state receipt l1_anchor_height");
    }
    if (typeof receipt.l1_anchor_verified !== "boolean") {
      fail("E_STATE_RECEIPT", "Invalid state receipt l1_anchor_verified");
    }
    const l1Nft = optHex32(receipt.l1_vault_nft_id, "l1_vault_nft_id");
    const l1R8 = optHex32(receipt.l1_vault_r8_hex, "l1_vault_r8_hex");
    const canonical = JSON.stringify({
      audience: receipt.audience,
      caller_nonce_hex: hex(nonce),
      ephemeral_pubkey_hex: hex(eph),
      issued_at: receipt.issued_at,
      l1_anchor_block_hash: l1BlockHash,
      l1_anchor_height: l1Height,
      l1_anchor_verified: receipt.l1_anchor_verified,
      l1_vault_nft_id: l1Nft,
      l1_vault_r8_hex: l1R8,
      peer_pubkey_hex: hex(peer),
      schema: STATE_RECEIPT_SCHEMA_V2,
      state_root_hex: hex(root),
    });
    const body = encoder.encode(canonical);
    return new Uint8Array([...stateReceiptDomainV2, ...body]);
  }
  const canonical = JSON.stringify({
    audience: receipt.audience,
    caller_nonce_hex: hex(nonce),
    ephemeral_pubkey_hex: hex(eph),
    issued_at: receipt.issued_at,
    peer_pubkey_hex: hex(peer),
    schema: STATE_RECEIPT_SCHEMA,
    state_root_hex: hex(root),
  });
  const body = encoder.encode(canonical);
  return new Uint8Array([...stateReceiptDomain, ...body]);
}

export async function verifyAttestationToken(token, options = {}) {
  const { expectedDigest, callerNonce, peerPubkey, expectedAudience = DEFAULT_AUDIENCE,
    expectedHwmodel = DEFAULT_HWMODEL, clockSkewSec = 60, nowTs } = options;
  if (typeof expectedDigest !== "string" || !/^sha256:[a-f0-9]{64}$/.test(expectedDigest)) {
    fail("E_EXPECTED_DIGEST", "Expected sha256: and 64 lowercase hex digits");
  }
  const [nonce, key] = bindingInputs(callerNonce, peerPubkey);
  const ephKey = options.ephemeralPubkey;
  const hasEph = ephKey !== undefined && ephKey !== null;
  const ephBytes = hasEph ? bindingInputs(callerNonce, ephKey)[1] : null;
  const pqKey = options.pqHybridPubkey;
  const hasPq = pqKey !== undefined && pqKey !== null;
  let pqBytes = null;
  let pqFpHex = null;
  let binding;
  let bindingFormula;
  if (hasPq) {
    if (!ephBytes) fail("E_BINDING_INPUT", "valun-tee-bind/3 requires ephemeralPubkey");
    pqBytes = inputBytes(pqKey, PQ_HYBRID_PUBKEY_BYTES, PQ_HYBRID_PUBKEY_BYTES);
    assertPqHybridPubkey(pqBytes);
    if (!globalThis.crypto?.subtle) fail("E_CRYPTO", "WebCrypto unavailable");
    pqFpHex = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", pqBytes)));
    binding = await computePqHybridBindingHash(nonce, key, ephBytes, pqBytes);
    bindingFormula = "valun-tee-bind/3";
  } else if (ephBytes) {
    binding = await computeEphemeralBindingHash(nonce, key, ephBytes);
    bindingFormula = "valun-tee-bind/2";
  } else {
    binding = await computeBindingHash(nonce, key);
    bindingFormula = "valun-tee-bind/1";
  }
  const { claims: c, kid } = await authenticate(token, options);
  const now = nowTs ?? Math.floor(Date.now() / 1000);
  if (c.iss !== EXPECTED_ISSUER) fail("E_ISSUER", "Unexpected issuer");
  const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
  if (typeof expectedAudience !== "string" || !expectedAudience ||
      !aud.every(x => typeof x === "string") || !aud.includes(expectedAudience)) {
    fail("E_AUDIENCE", "Unexpected audience");
  }
  if (![now, clockSkewSec, c.iat, c.exp].every(Number.isFinite) || clockSkewSec < 0 ||
      ("nbf" in c && !Number.isFinite(c.nbf))) fail("E_TIME", "Invalid timestamps");
  if (c.exp <= now - clockSkewSec) fail("E_EXPIRED", "Token expired");
  if (c.iat > now + clockSkewSec || c.nbf > now + clockSkewSec) fail("E_NOT_YET_VALID", "Future token");
  if (c.exp <= c.iat) fail("E_TIME", "exp must follow iat");
  if (c.hwmodel !== expectedHwmodel) {
    fail("E_HWMODEL", expectedHwmodel === "GCP_INTEL_TDX" ? "Intel TDX (GCP_INTEL_TDX) required" : `Unexpected hardware model (expected ${expectedHwmodel})`);
  }
  if (c.swname !== "CONFIDENTIAL_SPACE") fail("E_SWNAME", "Confidential Space required");
  if (c.secboot !== true) fail("E_SECBOOT", "Secure boot required");
  if (c.dbgstat !== "disabled-since-boot") fail("E_DBGSTAT", "Debug must be disabled since boot");
  if (c.submods?.container?.image_digest !== expectedDigest) fail("E_DIGEST", "Container digest mismatch");
  const nonces = Array.isArray(c.eat_nonce) ? c.eat_nonce : [c.eat_nonce];
  if (!nonces.includes(binding)) fail("E_BINDING", "Challenge or peer key mismatch");
  return {
    ok: true, issuer: c.iss, audience: expectedAudience, kid, iat: c.iat, exp: c.exp,
    verified_at: now, hwmodel: c.hwmodel, swname: c.swname, secboot: true, dbgstat: c.dbgstat,
    image_digest: expectedDigest, caller_nonce_hex: hex(nonce), peer_pubkey_hex: hex(key),
    ephemeral_pubkey_hex: ephBytes ? hex(ephBytes) : null,
    pq_hybrid_pubkey_sha256: pqFpHex,
    binding_formula: bindingFormula,
    binding_hash: binding,
  };
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

function cborEncodeUint(major, value) {
  const v = BigInt(value);
  if (v < 0n || v > 0xffffffffffffffffn) fail("E_CARD_SIGNATURE", "PeerCard integer out of uint64 range");
  const prefix = major << 5;
  if (v < 24n) return Uint8Array.of(prefix | Number(v));
  if (v <= 0xffn) return Uint8Array.of(prefix | 24, Number(v));
  if (v <= 0xffffn) return Uint8Array.of(prefix | 25, Number((v >> 8n) & 0xffn), Number(v & 0xffn));
  if (v <= 0xffffffffn) {
    return Uint8Array.of(
      prefix | 26,
      Number((v >> 24n) & 0xffn),
      Number((v >> 16n) & 0xffn),
      Number((v >> 8n) & 0xffn),
      Number(v & 0xffn),
    );
  }
  const out = new Uint8Array(9);
  out[0] = prefix | 27;
  let tmp = v;
  for (let i = 8; i >= 1; i--) {
    out[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return out;
}

function cborEncodeBytes(bytes) {
  return concatBytes(cborEncodeUint(2, bytes.length), bytes);
}

function cborEncodeText(text) {
  const raw = encoder.encode(text);
  return concatBytes(cborEncodeUint(3, raw.length), raw);
}

export function buildPeerCardSigningDigest(card) {
  if (!object(card)) fail("E_CARD_SIGNATURE", "PeerCard JSON object required");
  if (typeof card.peer_id !== "string" || card.peer_id.length < 1 || card.peer_id.length > 128) {
    fail("E_CARD_SIGNATURE", "PeerCard peer_id missing or invalid");
  }
  const bankPubkey = inputBytes(card.bank_pubkey, 33, 33);
  assertSecp256k1Compressed(bankPubkey);
  if (typeof card.endpoint_url !== "string" || !card.endpoint_url) {
    fail("E_CARD_SIGNATURE", "PeerCard endpoint_url missing or invalid");
  }
  if (!Array.isArray(card.capabilities) || !card.capabilities.every(c => typeof c === "string" && c.length >= 1 && c.length <= 64)) {
    fail("E_CARD_SIGNATURE", "PeerCard capabilities missing or invalid");
  }
  for (let i = 1; i < card.capabilities.length; i++) {
    if (card.capabilities[i - 1] >= card.capabilities[i]) {
      fail("E_CARD_SIGNATURE", "PeerCard capabilities must be strictly sorted and unique");
    }
  }
  if (typeof card.created_at !== "number" || !Number.isSafeInteger(card.created_at) || card.created_at < 0) {
    fail("E_CARD_SIGNATURE", "PeerCard created_at missing or invalid");
  }
  let pqBytes = null;
  if (card.pq_hybrid_pubkey !== undefined && card.pq_hybrid_pubkey !== null && card.pq_hybrid_pubkey !== "") {
    pqBytes = inputBytes(card.pq_hybrid_pubkey, PQ_HYBRID_PUBKEY_BYTES, PQ_HYBRID_PUBKEY_BYTES);
    assertPqHybridPubkey(pqBytes);
  }

  const capsCbor = concatBytes(
    cborEncodeUint(4, card.capabilities.length),
    ...card.capabilities.map(cborEncodeText),
  );
  const headPairs = [
    Uint8Array.of(0x00, 0x01),
    Uint8Array.of(0x01), cborEncodeText(card.peer_id),
    Uint8Array.of(0x02), cborEncodeBytes(bankPubkey),
    Uint8Array.of(0x03), cborEncodeText(card.endpoint_url),
    Uint8Array.of(0x04), capsCbor,
    Uint8Array.of(0x05), cborEncodeUint(0, card.created_at),
  ];
  const unsignedChunks = [
    cborEncodeUint(5, pqBytes ? 7 : 6),
    ...headPairs,
    ...(pqBytes ? [Uint8Array.of(0x07), cborEncodeBytes(pqBytes)] : []),
  ];
  const unsignedCbor = concatBytes(...unsignedChunks);
  const digest = blake2b256(concatBytes(encoder.encode("valun/p2p/peer-card/1"), Uint8Array.of(0x00), unsignedCbor));
  return { digest, headPairs, bankPubkey, pqBytes };
}

function verifyPeerCardJson(card, expectedBankPubkeyHex, verifySchnorr) {
  const { digest, headPairs, bankPubkey, pqBytes } = buildPeerCardSigningDigest(card);
  if (hex(bankPubkey) !== expectedBankPubkeyHex.toLowerCase()) {
    fail("E_CARD", "PeerCard bank_pubkey mismatch");
  }
  let sigBytes;
  try {
    sigBytes = inputBytes(card.signature_hex, 65, 65);
  } catch {
    fail("E_CARD_SIGNATURE", "PeerCard signature_hex missing or invalid");
  }
  if (card.card_cbor_hex !== undefined && card.card_cbor_hex !== null) {
    const signedCbor = concatBytes(
      cborEncodeUint(5, pqBytes ? 8 : 7),
      ...headPairs,
      Uint8Array.of(0x06), cborEncodeBytes(sigBytes),
      ...(pqBytes ? [Uint8Array.of(0x07), cborEncodeBytes(pqBytes)] : []),
    );
    if (typeof card.card_cbor_hex !== "string" || card.card_cbor_hex.toLowerCase() !== hex(signedCbor)) {
      fail("E_CARD_SIGNATURE", "PeerCard card_cbor_hex does not match signed JSON fields");
    }
  }
  if (typeof verifySchnorr !== "function") {
    fail("E_CARD_SIGNATURE", "verifySchnorr callback required to verify signed PeerCard");
  }
  if (verifySchnorr(sigBytes, digest, bankPubkey) !== true) {
    fail("E_CARD_SIGNATURE", "Invalid PeerCard Schnorr signature");
  }
  return { pqHex: pqBytes ? hex(pqBytes) : null };
}

export async function verifyRemoteEnclave(baseUrl, options = {}) {
  const {
    expectedPubkey,
    crossCheckCard = true,
    verifySchnorr,
    requireStateReceipt = true,
    expectedVaultNftId = null,
    requireL1Anchor = expectedVaultNftId !== null && expectedVaultNftId !== undefined,
    liveVault = null,
    liveChainHeight = null,
    liveBlockHash = null,
    nipopowBundle = null,
    nipopowPolicy = null,
    allowSyntheticNipopow = false,
    verifyNipopow = null,
    pqHybridPubkey = null,
    requirePqBinding = true,
    maxAnchorAgeBlocks = 30,
    clockSkewSec = 60,
    nowTs,
    timeoutMs = 15000,
  } = options;
  if (!globalThis.crypto?.subtle) fail("E_CRYPTO", "WebCrypto unavailable");
  let url;
  try {
    url = new URL(baseUrl);
  } catch {
    fail("E_URL", "Invalid base URL");
  }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || /[?#]/.test(url.href)) {
    fail("E_URL", "Expected HTTP(S) base URL without credentials, query or fragment");
  }

  let resolvedLiveVault = liveVault;
  let resolvedLiveChainHeight = liveChainHeight;
  let resolvedLiveBlockHash = liveBlockHash;
  let nipopowVerified = false;
  let nipopowReceipt = null;
  if (nipopowBundle != null) {
    if (!object(nipopowBundle)) {
      fail("E_BUNDLE_FORMAT", "nipopowBundle must be a JSON object");
    }
    if (
      allowSyntheticNipopow !== true &&
      (nipopowBundle.live_l1_chain_backed !== true || nipopowBundle.mode === "synthetic_self_contained")
    ) {
      fail(
        "E_SYNTHETIC_BUNDLE",
        "Synthetic / non-live-L1 NiPoPoW bundle rejected in production verification (live_l1_chain_backed !== true)",
      );
    }
    if (!object(nipopowPolicy)) {
      fail("E_POLICY_REQUIRED", "Pinned nipopowPolicy object required (untrusted bundle.policy is never trusted)");
    }
    const policyOverride = {
      ...nipopowPolicy,
      ...(allowSyntheticNipopow === true ? { allow_synthetic_bundle: true } : {}),
      ...(expectedVaultNftId != null && nipopowPolicy.expected_vault_nft_id === undefined
        ? { expected_vault_nft_id: String(expectedVaultNftId).toLowerCase() }
        : {}),
      ...(expectedPubkey != null && nipopowPolicy.expected_bank_pubkey_hex === undefined
        ? { expected_bank_pubkey_hex: String(expectedPubkey).toLowerCase() }
        : {}),
      ...(options.maxAnchorAgeBlocks !== undefined && nipopowPolicy.max_anchor_age_blocks === undefined
        ? { max_anchor_age_blocks: options.maxAnchorAgeBlocks }
        : {}),
    };
    const verifierFn = typeof verifyNipopow === "function"
      ? verifyNipopow
      : verifyNipopowAndL1BootAnchor;
    try {
      nipopowReceipt = verifierFn(nipopowBundle, policyOverride);
      const adapted = toBrowserAttestationLiveVault(nipopowReceipt);
      resolvedLiveVault = adapted.liveVault;
      resolvedLiveChainHeight = adapted.liveChainHeight;
      resolvedLiveBlockHash = adapted.liveBlockHash;
      nipopowVerified = true;
    } catch (err) {
      if (err instanceof AttestationVerificationError) throw err;
      fail(err?.code || "E_NIPOPOW_INVALID", err?.message || "NiPoPoW verification failed");
    }
  }

  const base = url.href.replace(/\/+$/, "");
  const nonce = hex(crypto.getRandomValues(new Uint8Array(32)));
  const sendBindPq =
    requirePqBinding === true ||
    pqHybridPubkey != null ||
    (requirePqBinding !== false && requireStateReceipt);
  const querySuffix = sendBindPq ? "&bind_pq=1" : "";
  const evidence = await getObject(base + "/bank/attestation?nonce=" + nonce + querySuffix, timeoutMs);
  if (evidence.enclave_mode !== true || typeof evidence.token !== "string" || !evidence.token) {
    fail("E_UNAVAILABLE", "Live enclave token required");
  }
  const key = evidence.peer_pubkey_hex;
  if (typeof key !== "string" || (expectedPubkey != null && key !== expectedPubkey)) {
    fail("E_PUBKEY", "Missing or unexpected peer key");
  }
  let cardPqPubkey = null;
  let cardSignatureVerified = false;
  if (crossCheckCard) {
    const card = await getObject(base + "/valun/p2p/card.json", timeoutMs);
    if (card.bank_pubkey !== key) fail("E_CARD", "PeerCard bank_pubkey mismatch");
    const hasCardPq =
      card.pq_hybrid_pubkey !== undefined &&
      card.pq_hybrid_pubkey !== null &&
      card.pq_hybrid_pubkey !== "";
    const hasSignedCard =
      hasCardPq ||
      "signature_hex" in card ||
      "card_cbor_hex" in card;
    if (hasSignedCard) {
      const checked = verifyPeerCardJson(card, key, verifySchnorr);
      cardPqPubkey = checked.pqHex;
      cardSignatureVerified = true;
    }
  }

  const pqBindingRequired = sendBindPq || cardPqPubkey != null;
  if (pqBindingRequired) {
    if (
      evidence.schema !== "valun-tee-attestation/3" ||
      typeof evidence.pq_hybrid_pubkey_hex !== "string" ||
      !evidence.pq_hybrid_pubkey_hex
    ) {
      fail(
        "E_PQ_DOWNGRADE",
        "Enclave downgraded below valun-tee-attestation/3 while PQ binding is required",
      );
    }
    if (crossCheckCard && !cardSignatureVerified) {
      fail(
        "E_CARD_SIGNATURE",
        "Signed PeerCard required when crossCheckCard and PQ binding are enabled",
      );
    }
  }

  const evidencePqHex =
    evidence.schema === "valun-tee-attestation/3"
      ? (typeof evidence.pq_hybrid_pubkey_hex === "string" && evidence.pq_hybrid_pubkey_hex
          ? evidence.pq_hybrid_pubkey_hex.toLowerCase()
          : fail("E_PQ_DOWNGRADE", "valun-tee-attestation/3 missing pq_hybrid_pubkey_hex"))
      : null;

  const pinnedPqHex =
    pqHybridPubkey != null
      ? hex(inputBytes(pqHybridPubkey, PQ_HYBRID_PUBKEY_BYTES, PQ_HYBRID_PUBKEY_BYTES))
      : null;

  if (pinnedPqHex != null && evidencePqHex != null && pinnedPqHex !== evidencePqHex) {
    fail("E_CARD", "Pinned pq_hybrid_pubkey diverges from attested pq_hybrid_pubkey_hex");
  }
  if (evidencePqHex != null && cardPqPubkey != null && evidencePqHex !== cardPqPubkey) {
    fail("E_CARD", "PeerCard pq_hybrid_pubkey mismatch");
  }
  if (evidencePqHex != null && cardSignatureVerified && cardPqPubkey == null) {
    fail("E_CARD", "Signed PeerCard omitted pq_hybrid_pubkey attested by enclave");
  }
  const effectivePqPubkey = pinnedPqHex ?? evidencePqHex ?? null;

  const verified = await verifyAttestationToken(evidence.token, {
    ...options,
    callerNonce: nonce,
    peerPubkey: key,
    ephemeralPubkey: evidence.ephemeral_pubkey_hex,
    pqHybridPubkey: effectivePqPubkey,
  });
  let stateReceiptVerified = false;
  let stateRootHex = null;
  let l1AnchorVerified = false;
  let l1VaultNftId = null;
  let l1VaultR8Hex = null;
  let l1AnchorHeight = null;
  let l1AnchorBlockHash = null;
  let l1ClientCrosscheckVerified = false;
  if (evidence.state_receipt == null) {
    if (requireStateReceipt) {
      fail("E_STATE_RECEIPT", "Signed state_receipt required (anti-downgrade)");
    }
  } else {
    const sr = evidence.state_receipt;
    const msg = buildStateReceiptMessage(sr);
    const sig = inputBytes(sr.signature_hex, 65, 65);
    const eph = inputBytes(sr.ephemeral_pubkey_hex, 33, 33);
    assertSecp256k1Compressed(eph);
    const now = nowTs ?? Math.floor(Date.now() / 1000);
    if (sr.issued_at > now + clockSkewSec || sr.issued_at < now - 300 - clockSkewSec) {
      fail("E_STATE_RECEIPT", "State receipt issued_at outside freshness window");
    }
    if (sr.caller_nonce_hex.toLowerCase() !== nonce ||
        sr.peer_pubkey_hex.toLowerCase() !== key.toLowerCase() ||
        (!verified.ephemeral_pubkey_hex || sr.ephemeral_pubkey_hex.toLowerCase() !== verified.ephemeral_pubkey_hex) ||
        sr.audience !== verified.audience) {
      fail("E_STATE_RECEIPT", "State receipt binding mismatch");
    }
    stateRootHex = sr.state_root_hex.toLowerCase();
    if (typeof verifySchnorr !== "function") {
      if (requireStateReceipt) {
        fail("E_STATE_RECEIPT", "verifySchnorr callback required when requireStateReceipt is true");
      }
    } else {
      if (verifySchnorr(sig, msg, eph) !== true) {
        fail("E_STATE_RECEIPT", "Invalid state receipt Schnorr signature");
      }
      stateReceiptVerified = true;
    }
    if (sr.schema === STATE_RECEIPT_SCHEMA_V2) {
      l1AnchorVerified = sr.l1_anchor_verified === true;
      l1VaultNftId = sr.l1_vault_nft_id ? sr.l1_vault_nft_id.toLowerCase() : null;
      l1VaultR8Hex = sr.l1_vault_r8_hex ? sr.l1_vault_r8_hex.toLowerCase() : null;
      l1AnchorHeight = sr.l1_anchor_height ?? null;
      l1AnchorBlockHash = sr.l1_anchor_block_hash ? sr.l1_anchor_block_hash.toLowerCase() : null;
    }
  }
  if (requireL1Anchor || expectedVaultNftId != null || resolvedLiveVault != null) {
    if (evidence.state_receipt?.schema !== STATE_RECEIPT_SCHEMA_V2 || !l1AnchorVerified || !l1VaultNftId || !l1VaultR8Hex || l1AnchorHeight === null || !l1AnchorBlockHash) {
      fail("E_L1_ANCHOR_UNVERIFIED", "Verified Ergo L1 boot anchor (state_receipt/2) required");
    }
    if (expectedVaultNftId != null && l1VaultNftId !== String(expectedVaultNftId).toLowerCase()) {
      fail("E_L1_VAULT_MISMATCH", "Attested l1_vault_nft_id mismatch");
    }
    if (resolvedLiveVault == null) {
      if (requireL1Anchor) {
        fail("E_L1_ANCHOR_UNVERIFIED", "Independent liveVault Ergo L1 cross-check required when requireL1Anchor is true");
      }
    } else {
      const liveNft = String(resolvedLiveVault.vault_nft_id || "").toLowerCase();
      const liveHot = String(resolvedLiveVault.bank_hot_pubkey || "").toLowerCase();
      const liveR8 = String(resolvedLiveVault.avl_digest_r8 || "").toLowerCase();
      if (liveNft !== l1VaultNftId) fail("E_L1_VAULT_MISMATCH", "Live Ergo L1 vault NFT mismatch");
      if (liveHot !== key.toLowerCase()) fail("E_HOTKEY_ROTATED_OR_MISMATCH", "Live L1 bankHotPk mismatch");
      if (liveR8 !== l1VaultR8Hex) fail("E_L1_STATE_ROLLBACK", "Live L1 V17_Vault.R8 diverges from attested anchor");
      if (liveR8 === "00".repeat(32)) {
        if (Number(resolvedLiveVault.active_bill_count ?? 0) !== 0) {
          fail("E_L1_STATE_ROLLBACK", "Genesis zero R8 invalid with non-zero active_bill_count");
        }
        if (stateRootHex && stateRootHex.slice(0, 64) !== EMPTY_AVL_DIGEST_HEX32) {
          fail("E_L1_STATE_ROLLBACK", "Genesis zero R8 requires empty Scorex AVL+ state_root_hex");
        }
      } else if (stateRootHex && stateRootHex.slice(0, 64) !== liveR8) {
        fail("E_L1_STATE_ROLLBACK", "Attested state_root_hex diverges from live L1 V17_Vault.R8");
      }
      if (resolvedLiveChainHeight != null) {
        if (Number(l1AnchorHeight) > Number(resolvedLiveChainHeight)) {
          fail("E_L1_ANCHOR_FUTURE", "Attested l1_anchor_height exceeds live Ergo L1 chain height");
        }
        if (Number(maxAnchorAgeBlocks) >= 0 && Number(resolvedLiveChainHeight) - Number(l1AnchorHeight) > Number(maxAnchorAgeBlocks)) {
          fail("E_L1_ANCHOR_STALE", "Attested l1_anchor_height is stale vs live Ergo L1 chain height");
        }
      }
      const expectedBh = resolvedLiveBlockHash ?? resolvedLiveVault.anchor_block_hash ??
        (resolvedLiveChainHeight != null && Number(l1AnchorHeight) === Number(resolvedLiveChainHeight) ? resolvedLiveVault.best_block_id : null);
      if (expectedBh != null && l1AnchorBlockHash !== String(expectedBh).toLowerCase()) {
        fail("E_L1_BLOCK_HASH_MISMATCH", "Attested l1_anchor_block_hash does not match confirmed Ergo L1 block hash");
      }
      l1ClientCrosscheckVerified = true;
    }
  }
  return {
    ...verified,
    pki_available: evidence.pki_available === true,
    state_root_hex: stateRootHex,
    state_receipt_verified: stateReceiptVerified,
    state_receipt: evidence.state_receipt ?? null,
    l1_anchor_verified: l1AnchorVerified,
    l1_vault_nft_id: l1VaultNftId,
    l1_vault_r8_hex: l1VaultR8Hex,
    l1_anchor_height: l1AnchorHeight,
    l1_anchor_block_hash: l1AnchorBlockHash,
    l1_client_crosscheck_verified: l1ClientCrosscheckVerified,
    l1_nipopow_verified: nipopowVerified,
    l1_zero_rpc: nipopowVerified,
    l1_nipopow_receipt: nipopowReceipt,
    card_signature_verified: cardSignatureVerified,
  };
}
