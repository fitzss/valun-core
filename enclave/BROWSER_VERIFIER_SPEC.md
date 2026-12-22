# Verifying the enclave from /privacy

Serve [the ES module](./verify_attestation_browser.js) as JavaScript at
`/assets/verify_attestation_browser.js` on the trusted UI origin. Use HTTPS
and a secure context with WebCrypto. Publish the approved image digest with
the reviewed UI release. The peer cannot supply its own trust policy, signing
keys, or verification code.

## Session 2 integration

Replace `RELEASE_DIGEST` at build time with the approved `sha256:` value
followed by 64 lowercase hex digits. The placeholder fails closed. If a bank
key has been pinned independently, also set `expectedPubkey` to its exact
66-character compressed hex encoding. Put the script in an approved module
bundle or use your page's script nonce if required by CSP.

```html
<output id="tee-status" role="status" data-state="idle">Unchecked</output>
<button id="tee-check" type="button">Verify enclave</button>
<script type="module">
  import { verifyRemoteEnclave } from "/assets/verify_attestation_browser.js";

  const badge = document.querySelector("#tee-status");
  const button = document.querySelector("#tee-check");
  const policy = {
    expectedDigest: "RELEASE_DIGEST",
    expectedAudience: "https://enclave.valun.tech",
    crossCheckCard: true,
    timeoutMs: 15000,
  };
  let expiryTimer;
  function show(state, label) {
    badge.dataset.state = state;
    badge.textContent = label;
  }

  async function check() {
    if (button.disabled) return;
    button.disabled = true;
    clearTimeout(expiryTimer);
    show("checking", "Checking enclave…");
    try {
      const receipt = await verifyRemoteEnclave("https://enclave.valun.tech", policy);
      const remaining = receipt.exp * 1000 - Date.now();
      if (remaining <= 0) {
        show("expired", "Evidence expired");
        return;
      }
      show("verified", "Verified Intel TDX · " + receipt.image_digest.slice(0, 19) + "…");
      expiryTimer = setTimeout(() => show("expired", "Verify again"),
                               Math.min(remaining, 2_147_483_647));
    } catch (error) {
      const code = error.code || "E_UNKNOWN";
      const unavailable = ["E_UNAVAILABLE", "E_FETCH", "E_CRYPTO"].includes(code);
      show(unavailable ? "unavailable" : "failed",
           (unavailable ? "Verification unavailable " : "Verification failed ") + code);
    } finally {
      button.disabled = false;
    }
  }
  button.addEventListener("click", check);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) check();
  });
  check();
</script>
```

Only `verified` gets a green badge. Use neutral text for `idle`, `checking`,
`unavailable`, and `expired`. Show `failed` in red with the error code.
Never retain a previous success while retrying. Keep text labels visible for
screen readers. A successful check applies to the challenge, key, and image
shown in the receipt. A PeerCard comparison alone establishes consistency
with that endpoint. Pin the expected key to establish a specific bank identity.

## Requests and trust boundaries

1. Each call generates 32 random bytes using `crypto.getRandomValues`. The
   browser sends `GET /bank/attestation?nonce=<64 lowercase hex digits>`.
   Require HTTP 200, JSON, `enclave_mode === true`, a compact `token`, and
   `peer_pubkey_hex`. A local fallback with no token yields `E_UNAVAILABLE`.
   Ignore the response's displayed claims, audience, echoed nonce and hash.
2. When configured, compare the key with `expectedPubkey` exactly. By default
   also fetch `GET /valun/p2p/card.json` and compare `bank_pubkey` exactly.
   A mismatch yields `E_PUBKEY` or `E_CARD`.
3. Verify the original JWT locally. The browser sends no token, nonce, or
   peer key to Google. The two peer endpoints must allow the UI origin for
   cross-origin GET requests. Return `Cache-Control: no-store` for attestation.
   The module omits cookies, bypasses the HTTP cache and rejects redirects.

### Google keys and CORS

Allow the enclave origin, `https://confidentialcomputing.googleapis.com` and
`https://www.googleapis.com` in `connect-src` when using default discovery.
CORS applies independently to each origin. An HTTP 200 in a separate tab
does not establish that JavaScript can read the response. Check the actual
GET with the deployed page's Origin in Chrome DevTools. For credential-free
requests the response needs `Access-Control-Allow-Origin: *` or the UI origin.
Do not use `no-cors`, which gives the verifier an opaque response.

| Request | Browser behavior |
| --- | --- |
| [Google OIDC discovery](https://confidentialcomputing.googleapis.com/.well-known/openid-configuration) | If readable, require the exact issuer and pinned JWKS URI. A mismatch stops verification. If the JSON cannot be fetched, including CORS blocking, try the pinned Google URL directly. |
| [Google signing keys](https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com) | Fetch this URL independently even when discovery is unreadable. If this GET is also blocked, direct verification ends with `E_FETCH`. |

No particular Google CORS header is assumed. The exported
`GOOGLE_JWKS_URL` is the exact signing-key URL above. If the UI needs a
mirror, choose one trusted option in the release configuration.

- Set `policy.jwksUrl = "/api/confidential-space-jwks"` for a trusted HTTPS
  proxy on the UI origin. It must fetch only the fixed Google signing-key URL
  over verified HTTPS, reject redirects, and return the unmodified JWKS.
  This option bypasses discovery. The proxy becomes a trust anchor.
- Set `policy.jwks = trustedSnapshot` for a separately authenticated, fresh
  `{ keys: [...] }` object. This takes precedence and bypasses both Google
  requests. Honor the original cache lifetime. On an unknown key ID refresh
  from the trusted source and repeat the entire check with a new nonce.
  Do not accept stale keys on refresh failure.

## Module API and verification rules

All four functions return promises. Failures throw
`AttestationVerificationError` with `.code` and `.message`.

| Export | Contract |
| --- | --- |
| `computeBindingHash(callerNonce, peerPubkey)` | Accepts strict hex strings or Uint8Array values and returns 64 lowercase hex digits. |
| `fetchGcpJwks({ jwksUrl, timeoutMs } = {})` | Returns the signing key set. Default timeout is 10 seconds per fetch. |
| `verifyAttestationToken(token, options)` | Requires `expectedDigest`, `callerNonce`, and `peerPubkey`. Optional `expectedAudience` defaults to `https://enclave.valun.tech`. `clockSkewSec` defaults to 60. Reserve `nowTs` for tests. Supports the key options above. |
| `verifyRemoteEnclave(baseUrl, options)` | Supplies nonce and key itself. Requires `expectedDigest`. Accepts the token policy plus `expectedPubkey`, `crossCheckCard` (default true), and `timeoutMs` (default 15000 for peer GETs). |

The binding is `sha256(b"valun-tee-bind/1:" + caller_nonce_bytes + peer_pubkey_compressed_bytes).hexdigest()`.
Use 8–64 raw challenge bytes and a 33-byte key starting with 02 or 03.
The launcher receives the hash as one 64-byte ASCII nonce.

| Gate | Required evidence | Failure codes |
| --- | --- | --- |
| 1 | Strict compact JWT, ordinary RS256, one matching RSA signing key of at least 2048 bits, valid SHA-256 PKCS#1 v1.5 signature, issuer `https://confidentialcomputing.googleapis.com`, expected audience as string or array member, finite numeric dates | `E_JWT`, `E_ALG`, `E_KID`, `E_JWKS`, `E_SIGNATURE`, `E_ISSUER`, `E_AUDIENCE`, `E_TIME`, `E_EXPIRED`, `E_NOT_YET_VALID` |
| 2 | `hwmodel === "GCP_INTEL_TDX"` | `E_HWMODEL` |
| 3 | `swname === "CONFIDENTIAL_SPACE"` | `E_SWNAME` |
| 4 | `secboot === true` | `E_SECBOOT` |
| 5 | `dbgstat === "disabled-since-boot"` | `E_DBGSTAT` |
| 6 | Exact approved `submods.container.image_digest` and the computed binding in the string or array `eat_nonce` | `E_EXPECTED_DIGEST`, `E_DIGEST`, `E_BINDING_INPUT`, `E_BINDING` |

A missing `kid` requires exactly one eligible key. Dates are Unix seconds.
Require `exp > iat`, `exp > now - skew`, `iat <= now + skew` and, when present,
`nbf <= now + skew`. The UI expires the badge at the nominal expiration.

Both verification functions resolve to a JSON-friendly receipt containing
`ok`, `issuer`, `audience`, `kid`, `iat`, `exp`, `verified_at`, `hwmodel`,
`swname`, `secboot`, `dbgstat`, `image_digest`, `caller_nonce_hex`,
`peer_pubkey_hex`, and `binding_hash`. Keep raw tokens out of logs and analytics.

## Acceptance checks

For a deterministic cross-language check use these values.

```js
import { computeBindingHash } from "/assets/verify_attestation_browser.js";
const hash = await computeBindingHash(
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
);
console.assert(hash === "b34c0536898eaf54cd4beb1313d759d7f884266ae40cd35f967dc2e0c47256f6");
```

Before enabling a production badge, inspect a freshly signed token from the
target deployment. Google's [Confidential Space claim reference](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims)
does not list the required SNP literal among the documented hardware models.
Keep the check exact. If the platform reports another model or omits the
image digest, verification must fail. Test the unavailable state with the
launcher absent and the failed state with a different approved digest.
