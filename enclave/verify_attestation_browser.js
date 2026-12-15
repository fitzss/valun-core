// ES module for secure contexts. All trust inputs come from the calling application.
export const EXPECTED_ISSUER = "https://confidentialcomputing.googleapis.com";
export const OIDC_DISCOVERY_URL = EXPECTED_ISSUER + "/.well-known/openid-configuration";
export const GOOGLE_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com";
export const DEFAULT_AUDIENCE = "https://enclave.valun.tech";
export const DEFAULT_HWMODEL = "GCP_INTEL_TDX";
export const STATE_RECEIPT_SCHEMA = "valun-tee-state-receipt/1";
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const domain = encoder.encode("valun-tee-bind/1:");
const domainV2 = encoder.encode("valun-tee-bind/2:");
const stateReceiptDomain = encoder.encode("valun-tee-state-receipt/1:");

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
  if (key[0] !== 2 && key[0] !== 3) fail("E_BINDING_INPUT", "Compressed key required");
  return [nonce, key];
}

export async function computeBindingHash(callerNonce, peerPubkey) {
  const [nonce, key] = bindingInputs(callerNonce, peerPubkey);
  const bytes = new Uint8Array([...domain, ...nonce, ...key]);
  if (!globalThis.crypto?.subtle) fail("E_CRYPTO", "WebCrypto unavailable");
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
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

export function buildStateReceiptMessage(receipt) {
  if (!object(receipt) || receipt.schema !== STATE_RECEIPT_SCHEMA) {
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
  const ephBytes = ephKey ? bindingInputs(callerNonce, ephKey)[1] : null;
  const binding = ephBytes
    ? await computeEphemeralBindingHash(nonce, key, ephBytes)
    : await computeBindingHash(nonce, key);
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
    binding_formula: ephBytes ? "valun-tee-bind/2" : "valun-tee-bind/1",
    binding_hash: binding,
  };
}

export async function verifyRemoteEnclave(baseUrl, options = {}) {
  const { expectedPubkey, crossCheckCard = true, verifySchnorr, timeoutMs = 15000 } = options;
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
  const base = url.href.replace(/\/+$/, "");
  const nonce = hex(crypto.getRandomValues(new Uint8Array(32)));
  const evidence = await getObject(base + "/bank/attestation?nonce=" + nonce, timeoutMs);
  if (evidence.enclave_mode !== true || typeof evidence.token !== "string" || !evidence.token) {
    fail("E_UNAVAILABLE", "Live enclave token required");
  }
  const key = evidence.peer_pubkey_hex;
  if (typeof key !== "string" || (expectedPubkey != null && key !== expectedPubkey)) {
    fail("E_PUBKEY", "Missing or unexpected peer key");
  }
  if (crossCheckCard) {
    const card = await getObject(base + "/valun/p2p/card.json", timeoutMs);
    if (card.bank_pubkey !== key) fail("E_CARD", "PeerCard bank_pubkey mismatch");
  }
  const verified = await verifyAttestationToken(evidence.token, {
    ...options,
    callerNonce: nonce,
    peerPubkey: key,
    ephemeralPubkey: evidence.ephemeral_pubkey_hex,
  });
  let stateReceiptVerified = false;
  let stateRootHex = null;
  if (evidence.state_receipt != null) {
    const sr = evidence.state_receipt;
    const msg = buildStateReceiptMessage(sr);
    const sig = inputBytes(sr.signature_hex, 65, 65);
    const eph = inputBytes(sr.ephemeral_pubkey_hex, 33, 33);
    if (sr.caller_nonce_hex.toLowerCase() !== nonce ||
        sr.peer_pubkey_hex.toLowerCase() !== key.toLowerCase() ||
        (verified.ephemeral_pubkey_hex && sr.ephemeral_pubkey_hex.toLowerCase() !== verified.ephemeral_pubkey_hex) ||
        sr.audience !== verified.audience) {
      fail("E_STATE_RECEIPT", "State receipt binding mismatch");
    }
    stateRootHex = sr.state_root_hex.toLowerCase();
    if (typeof verifySchnorr === "function") {
      if (verifySchnorr(sig, msg, eph) !== true) {
        fail("E_STATE_RECEIPT", "Invalid state receipt Schnorr signature");
      }
      stateReceiptVerified = true;
    }
  }
  return {
    ...verified,
    pki_available: evidence.pki_available === true,
    state_root_hex: stateRootHex,
    state_receipt_verified: stateReceiptVerified,
    state_receipt: evidence.state_receipt ?? null,
  };
}
