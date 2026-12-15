// JSON lines over stdio only. All trust material comes from local test fixtures.
import { createInterface } from "node:readline";
import {
  computeBindingHash, computeEphemeralBindingHash, verifyAttestationToken,
} from "../../enclave/verify_attestation_browser.js";

globalThis.fetch = async () => { throw new Error("Network disabled for offline tests"); };

async function check({ op, nonce, peer, ephemeral, token, options }) {
  switch (op) {
    case "v1": return computeBindingHash(nonce, peer);
    case "v2": return computeEphemeralBindingHash(nonce, peer, ephemeral);
    case "oidc":
      if (!options?.jwks) throw new Error("Local JWKS required");
      return verifyAttestationToken(token, options);
    default: throw new Error("Unknown conformance operation");
  }
}

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of lines) {
  try {
    const result = await check(JSON.parse(line));
    console.log(JSON.stringify({ result }));
  } catch (error) {
    console.log(JSON.stringify({ error: error.code ?? error.message }));
  }
}
