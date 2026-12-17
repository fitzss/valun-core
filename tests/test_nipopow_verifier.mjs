import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import url from "node:url";
import cp from "node:child_process";
import { webcrypto } from "node:crypto";

import {
  AUTOLYKOS2_N_MAINNET_BASE,
  DEFAULT_MAX_TARGET_NBITS_HEX,
  NipopowVerificationError,
  blake2b256,
  compareNipopowProofs,
  fromHex,
  parseAndVerifyVaultBox,
  parseNipopowBundleJson,
  serializeHeaderWithoutPow,
  toBrowserAttestationLiveVault,
  toHex,
  verifyAutolykos2Header,
  verifyNipopowAndL1BootAnchor,
} from "../enclave/nipopow_verifier.mjs";

import {
  AttestationVerificationError,
  DEFAULT_AUDIENCE,
  DEFAULT_HWMODEL,
  EXPECTED_ISSUER,
  PQ_HYBRID_PUBKEY_BYTES,
  STATE_RECEIPT_SCHEMA_V2,
  buildPeerCardSigningDigest,
  computeEphemeralBindingHash,
  computePqHybridBindingHash,
  verifyAttestationToken,
  verifyRemoteEnclave,
} from "../enclave/verify_attestation_browser.js";

globalThis.crypto ??= webcrypto;

const HERE = path.dirname(url.fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "..");
const BUILDER_PATH = path.join(REPO_ROOT, "valun_core", "nipopow_builder.py");
const VERIFIER_PATH = path.join(REPO_ROOT, "enclave", "nipopow_verifier.mjs");

const EXPECTED_DIGEST = "sha256:" + "a".repeat(64);
const EPHEMERAL_PUBKEY = "03" + "33".repeat(32);
const NOW_TS = 1_800_000_000;

function buildFixtureFromPython(extraArgs = []) {
  const tmpFile = path.join(
    os.tmpdir(),
    `valun-nipopow-test-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`,
  );
  try {
    cp.execFileSync(process.env.PYTHON || "python", [BUILDER_PATH, "--out", tmpFile, ...extraArgs], {
      stdio: "pipe",
    });
    return JSON.parse(fs.readFileSync(tmpFile, "utf8"));
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch {}
  }
}

const BASE_BUNDLE = buildFixtureFromPython();
const BASE_VAULT = parseAndVerifyVaultBox(
  BASE_BUNDLE.proof.anchor_proof.vault_box_id_hex,
  BASE_BUNDLE.proof.anchor_proof.vault_box_bytes_hex,
);

function makePinnedClientPolicy(bundle = BASE_BUNDLE, overrides = {}) {
  const v = parseAndVerifyVaultBox(
    bundle.proof.anchor_proof.vault_box_id_hex,
    bundle.proof.anchor_proof.vault_box_bytes_hex,
  );
  return {
    genesis_id: bundle.policy.genesis_id,
    autolykos_n: bundle.policy.autolykos_n,
    m: bundle.policy.m,
    k: bundle.policy.k,
    min_confirmations: bundle.policy.min_confirmations,
    max_anchor_age_blocks: bundle.policy.max_anchor_age_blocks,
    min_nipopow_score: String(BigInt(bundle.policy.min_nipopow_score) * 8n),
    min_cumulative_work: bundle.policy.min_cumulative_work,
    expected_vault_nft_id: bundle.policy.expected_vault_nft_id,
    expected_bank_pubkey_hex: bundle.policy.expected_bank_pubkey_hex,
    expected_ergo_tree_hash: v.ergoTreeHashHex,
    max_target_nbits_hex: bundle.proof.prefix[0].nbits_hex,
    allow_synthetic_bundle: true,
    ...overrides,
  };
}

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function flipHex(hexStr, idx = 0, mask = 0x01) {
  const b = fromHex(hexStr);
  b[idx % b.length] ^= mask;
  return toHex(b);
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

function recomputeHdrId(hdr) {
  const wo = serializeHeaderWithoutPow(hdr);
  const pk = fromHex(hdr.miner_pk_hex, 33);
  const nc = fromHex(hdr.nonce_hex, 8);
  hdr.id_hex = toHex(blake2b256(concatBytes(wo, pk, nc)));
}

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

async function makeKeySet(kid = "tdx-nipopow-key-1") {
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

async function signJwt(privateKey, header, claims) {
  const h = b64urlJson(header);
  const p = b64urlJson(claims);
  const input = new TextEncoder().encode(`${h}.${p}`);
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, input));
  return `${h}.${p}.${b64url(sig)}`;
}

function baseClaims(bindingHash) {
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
  };
}

const KEY_PROMISE = makeKeySet();

test("N1. nipopow_verifier.mjs has zero RPC / network / node:crypto runtime dependencies", () => {
  const src = fs.readFileSync(VERIFIER_PATH, "utf8");
  for (const forbidden of [
    "fetch(",
    "XMLHttpRequest",
    "http://",
    "https://",
    "node:http",
    "node:https",
    "node:crypto",
  ]) {
    assert.equal(src.includes(forbidden), false, `Forbidden token found in nipopow_verifier.mjs: ${forbidden}`);
  }
});

test("N2. positive full Autolykos2 (N=2^26) + KMZ superchain + Extension Merkle + Scorex AVL+ Vault proof", () => {
  const clientPolicy = makePinnedClientPolicy(BASE_BUNDLE);
  const res = verifyNipopowAndL1BootAnchor(BASE_BUNDLE, clientPolicy);
  assert.equal(res.ok, true);
  assert.equal(res.zero_rpc, true);
  assert.equal(BASE_BUNDLE.policy.autolykos_n, AUTOLYKOS2_N_MAINNET_BASE);
  assert.equal(res.tip_height, 95);
  assert.equal(res.anchor_height, 93);
  assert.equal(res.confirmations, 2);
  assert.ok(res.prefix_headers > 0 && res.prefix_headers < 96);
  assert.equal(res.suffix_headers, 6);
  // Difficulty-weighted KMZ score = unweighted_score * difficulty(8)
  assert.equal(BigInt(res.nipopow_score), BigInt(res.nipopow_unweighted_score) * 8n);
  assert.ok(BigInt(res.nipopow_score) >= BigInt(clientPolicy.min_nipopow_score));
  assert.ok(BigInt(res.cumulative_work) >= BigInt(clientPolicy.min_cumulative_work));
  assert.equal(res.vault_box.vaultNftIdHex, BASE_BUNDLE.policy.expected_vault_nft_id);
  assert.equal(res.vault_box.bankHotPubkeyHex, BASE_BUNDLE.policy.expected_bank_pubkey_hex);
  assert.equal(res.vault_box.ergoTreeHashHex, BASE_VAULT.ergoTreeHashHex);
  assert.equal(res.vault_box.vaultR8Hex, BASE_BUNDLE.state_receipt.l1_vault_r8_hex);

  const adapted = toBrowserAttestationLiveVault(res);
  assert.equal(adapted.liveVault.vault_nft_id, res.vault_box.vaultNftIdHex);
  assert.equal(adapted.liveVault.bank_hot_pubkey, res.vault_box.bankHotPubkeyHex);
  assert.equal(adapted.liveVault.avl_digest_r8, res.vault_box.vaultR8Hex);
  assert.equal(adapted.liveVault.anchor_block_hash, res.anchor_block_hash);
  assert.equal(adapted.liveVault.best_block_id, res.tip_block_hash);
  assert.equal(adapted.liveChainHeight, res.tip_height);
  assert.equal(adapted.liveBlockHash, res.anchor_block_hash);

  // KMZ comparator returns 0 for identical bundles and 1 when longer chain beats shorter chain
  assert.equal(compareNipopowProofs(BASE_BUNDLE, BASE_BUNDLE, clientPolicy), 0);
  const shorter = buildFixtureFromPython(["--chain-length", "48", "--m", "6", "--k", "6"]);
  const cmpPolicy = makePinnedClientPolicy(shorter, {
    min_nipopow_score: "1",
    min_cumulative_work: "1",
  });
  assert.equal(compareNipopowProofs(BASE_BUNDLE, shorter, cmpPolicy), 1);
  assert.equal(compareNipopowProofs(shorter, BASE_BUNDLE, cmpPolicy), -1);
});

const NEGATIVE_VECTORS = [
  [
    "1. forged_pow_nonce",
    "E_POW_INVALID",
    (b, p) => {
      const tip = b.proof.suffix[b.proof.suffix.length - 1];
      for (let c = 1; c < 64; c++) {
        const cand = clone(tip);
        const nb = fromHex(cand.nonce_hex, 8);
        nb[7] = (nb[7] + c) & 0xff;
        cand.nonce_hex = toHex(nb);
        recomputeHdrId(cand);
        try {
          verifyAutolykos2Header(cand, p.autolykos_n);
        } catch (e) {
          if (e.code === "E_POW_INVALID") {
            Object.assign(tip, cand);
            return;
          }
        }
      }
      throw new Error("Failed to construct invalid PoW nonce candidate");
    },
  ],
  ["2. forged_header_payload", "E_HEADER_ID_MISMATCH", (b) => { b.proof.suffix[0].timestamp += 500; }],
  ["3. wrong_genesis_id", "E_GENESIS_MISMATCH", (_b, p) => { p.genesis_id = flipHex(p.genesis_id, 0); }],
  [
    "4. tampered_interlink_merkle",
    "E_INTERLINK_MERKLE_INVALID",
    (b) => {
      b.proof.interlink_proofs[0].siblings[0].hash_hex = flipHex(
        b.proof.interlink_proofs[0].siblings[0].hash_hex,
        2,
      );
    },
  ],
  ["5. invalid_interlink_level", "E_INTERLINK_LEVEL_INVALID", (b) => { b.proof.interlink_proofs[0].level = 99; }],
  [
    "6. broken_suffix_parent",
    "E_HEADER_ID_MISMATCH",
    (b) => {
      const tip = b.proof.suffix[b.proof.suffix.length - 1];
      tip.parent_id_hex = flipHex(tip.parent_id_hex, 1);
    },
  ],
  [
    "7. suffix_height_gap",
    "E_HEADER_ID_MISMATCH",
    (b) => {
      b.proof.suffix[b.proof.suffix.length - 1].height += 3;
    },
  ],
  [
    "8. insufficient_cumulative_work",
    "E_INSUFFICIENT_WORK",
    (b, p) => {
      p.min_cumulative_work = (BigInt(b.metrics.cumulative_work) * 50n).toString();
    },
  ],
  [
    "9. insufficient_nipopow_score",
    "E_INSUFFICIENT_WORK",
    (b, p) => {
      p.min_nipopow_score = (BigInt(b.metrics.nipopow_score) * 500n + 100n).toString();
    },
  ],
  ["10. insufficient_confirmations", "E_INSUFFICIENT_CONFIRMATIONS", (_b, p) => { p.min_confirmations = 10; }],
  ["11. stale_anchor", "E_ANCHOR_STALE", (_b, p) => { p.max_anchor_age_blocks = 1; }],
  ["12. anchor_outside_suffix", "E_ANCHOR_NOT_IN_SUFFIX", (b) => { b.proof.anchor_proof.anchor_height = 999999; }],
  [
    "13. wrong_stateroot_avl_branch",
    "E_STATEROOT_PROOF_INVALID",
    (b) => {
      b.proof.anchor_proof.avl_proof.path[0].sibling_hex = flipHex(
        b.proof.anchor_proof.avl_proof.path[0].sibling_hex,
        0,
      );
    },
  ],
  [
    "14. tampered_vault_box_bytes",
    "E_VAULT_BOX_MISMATCH",
    (b) => {
      b.proof.anchor_proof.vault_box_bytes_hex = flipHex(b.proof.anchor_proof.vault_box_bytes_hex, 50);
    },
  ],
  [
    "15. state_receipt_r8_rollback",
    "E_L1_STATE_ROLLBACK",
    (b) => {
      b.state_receipt.l1_vault_r8_hex = flipHex(b.state_receipt.l1_vault_r8_hex, 3);
      b.state_receipt.state_root_hex = b.state_receipt.l1_vault_r8_hex + "00";
    },
  ],
];

for (const [label, expectedCode, mutate] of NEGATIVE_VECTORS) {
  test(`N-NEG ${label} rejects with ${expectedCode}`, () => {
    const candidate = clone(BASE_BUNDLE);
    const candPolicy = makePinnedClientPolicy(BASE_BUNDLE);
    mutate(candidate, candPolicy);
    assert.throws(
      () => verifyNipopowAndL1BootAnchor(candidate, candPolicy),
      (err) => err instanceof NipopowVerificationError && err.code === expectedCode,
    );
  });
}

test("N3. Zero-RPC verifyRemoteEnclave integrates nipopowBundle with ZERO fetch() calls to any Ergo Explorer", async () => {
  const { privateKey, jwks, kid } = await KEY_PROMISE;
  const bankHotPk = BASE_BUNDLE.policy.expected_bank_pubkey_hex;
  const vaultNft = BASE_BUNDLE.policy.expected_vault_nft_id;
  const vaultR8 = BASE_BUNDLE.state_receipt.l1_vault_r8_hex;
  const anchorHeight = BASE_BUNDLE.proof.anchor_proof.anchor_height;
  const anchorHash = BASE_BUNDLE.proof.anchor_proof.anchor_block_hash;

  // Strip bundle.state_receipt to confirm verifyRemoteEnclave binds liveVault directly from stateRoot proof
  const bundleWithoutReceipt = clone(BASE_BUNDLE);
  bundleWithoutReceipt.state_receipt = null;

  const origFetch = globalThis.fetch;
  const fetchedUrls = [];
  let tamperEnclaveR8 = false;

  globalThis.fetch = async (targetUrl) => {
    const s = String(targetUrl);
    fetchedUrls.push(s);
    assert.equal(s.includes("ergoplatform"), false, `Unexpected Ergo Explorer RPC call: ${s}`);
    assert.equal(s.includes("/blocks"), false, `Unexpected Ergo node RPC call: ${s}`);
    if (s.includes("/valun/p2p/card.json")) {
      return new Response(JSON.stringify({ bank_pubkey: bankHotPk }), { status: 200 });
    }
    const nonce = new URL(s).searchParams.get("nonce");
    const binding = await computeEphemeralBindingHash(nonce, bankHotPk, EPHEMERAL_PUBKEY);
    const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(binding));
    const reportedR8 = tamperEnclaveR8 ? flipHex(vaultR8, 0) : vaultR8;
    return new Response(
      JSON.stringify({
        ok: true,
        enclave_mode: true,
        peer_pubkey_hex: bankHotPk,
        ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
        token,
        state_receipt: {
          schema: STATE_RECEIPT_SCHEMA_V2,
          audience: DEFAULT_AUDIENCE,
          caller_nonce_hex: nonce,
          peer_pubkey_hex: bankHotPk,
          ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
          state_root_hex: reportedR8 + "00",
          l1_vault_nft_id: vaultNft,
          l1_vault_r8_hex: reportedR8,
          l1_anchor_height: anchorHeight,
          l1_anchor_block_hash: anchorHash,
          l1_anchor_verified: true,
          issued_at: NOW_TS,
          signature_alg: "secp256k1-schnorr-v1",
          signature_hex: "aa".repeat(65),
        },
      }),
      { status: 200 },
    );
  };

  try {
    const pinnedPolicy = makePinnedClientPolicy(bundleWithoutReceipt);
    delete pinnedPolicy.allow_synthetic_bundle;

    // 0. Production default MUST reject synthetic bundles (live_l1_chain_backed !== true) fail-closed!
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        expectedPubkey: bankHotPk,
        expectedVaultNftId: vaultNft,
        requireL1Anchor: true,
        nipopowBundle: { ...bundleWithoutReceipt, live_l1_chain_backed: false },
        nipopowPolicy: pinnedPolicy,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: () => true,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_SYNTHETIC_BUNDLE",
    );
    assert.equal(fetchedUrls.length, 0, "Synthetic bundle rejected locally with zero network calls");

    // 1. Positive Zero-RPC end-to-end verification (with explicit allowSyntheticNipopow & requirePqBinding opt-out for legacy v2 offline fixture)
    const res = await verifyRemoteEnclave("https://enclave.valun.tech", {
      expectedDigest: EXPECTED_DIGEST,
      expectedPubkey: bankHotPk,
      expectedVaultNftId: vaultNft,
      requireL1Anchor: true,
      requirePqBinding: false,
      nipopowBundle: bundleWithoutReceipt,
      nipopowPolicy: pinnedPolicy,
      allowSyntheticNipopow: true,
      jwks,
      nowTs: NOW_TS,
      verifySchnorr: () => true,
    });
    assert.equal(res.ok, true);
    assert.equal(res.l1_anchor_verified, true);
    assert.equal(res.l1_client_crosscheck_verified, true);
    assert.equal(res.l1_nipopow_verified, true);
    assert.equal(res.l1_zero_rpc, true);
    assert.equal(res.l1_vault_nft_id, vaultNft);
    assert.equal(res.l1_vault_r8_hex, vaultR8);
    assert.equal(res.l1_anchor_height, anchorHeight);
    assert.equal(res.l1_anchor_block_hash, anchorHash);
    assert.equal(res.l1_nipopow_receipt.ok, true);
    // Only the enclave attestation & card endpoints were called — ZERO Ergo RPC calls!
    assert.equal(fetchedUrls.length, 2);
    assert.ok(fetchedUrls[0].startsWith("https://enclave.valun.tech/bank/attestation?nonce="));
    assert.equal(fetchedUrls[1], "https://enclave.valun.tech/valun/p2p/card.json");

    // 2. Enclave claiming a rolled-back R8 against valid Zero-RPC NiPoPoW bundle MUST fail closed!
    tamperEnclaveR8 = true;
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        expectedPubkey: bankHotPk,
        expectedVaultNftId: vaultNft,
        requireL1Anchor: true,
        requirePqBinding: false,
        nipopowBundle: bundleWithoutReceipt,
        nipopowPolicy: pinnedPolicy,
        allowSyntheticNipopow: true,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: () => true,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_L1_STATE_ROLLBACK",
    );

    // 3. Tampered NiPoPoW bundle fails closed locally BEFORE any network fetch!
    tamperEnclaveR8 = false;
    fetchedUrls.length = 0;
    const badBundle = clone(bundleWithoutReceipt);
    badBundle.proof.anchor_proof.avl_proof.path[0].sibling_hex = flipHex(
      badBundle.proof.anchor_proof.avl_proof.path[0].sibling_hex,
      0,
    );
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        expectedPubkey: bankHotPk,
        expectedVaultNftId: vaultNft,
        requireL1Anchor: true,
        nipopowBundle: badBundle,
        nipopowPolicy: pinnedPolicy,
        allowSyntheticNipopow: true,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: () => true,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_STATEROOT_PROOF_INVALID",
    );
    assert.equal(fetchedUrls.length, 0, "Tampered NiPoPoW bundle should fail closed with zero network calls");

    // 4. Custom verifyNipopow callback hook works seamlessly
    let hookCalled = false;
    const resHook = await verifyRemoteEnclave("https://enclave.valun.tech", {
      expectedDigest: EXPECTED_DIGEST,
      expectedPubkey: bankHotPk,
      expectedVaultNftId: vaultNft,
      requireL1Anchor: true,
      requirePqBinding: false,
      nipopowBundle: bundleWithoutReceipt,
      nipopowPolicy: { ...pinnedPolicy, min_confirmations: 2 },
      allowSyntheticNipopow: true,
      verifyNipopow: (b, p) => {
        hookCalled = true;
        return verifyNipopowAndL1BootAnchor(b, p);
      },
      jwks,
      nowTs: NOW_TS,
      verifySchnorr: () => true,
    });
    assert.equal(hookCalled, true);
    assert.equal(resHook.l1_nipopow_verified, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("N4. valun-tee-bind/3 binds SHA-256(pq_hybrid_pubkey) in browser verifier and rejects non-canonical ML-KEM-768 ek", async () => {
  const { privateKey, jwks, kid } = await KEY_PROMISE;
  const bankHotPk = BASE_BUNDLE.policy.expected_bank_pubkey_hex;
  const nonce = "22".repeat(32);
  // Canonical 1,216-byte composite key (all 12-bit ek coeffs = 0 < 3329)
  const validPqKey = "11".repeat(32) + "00".repeat(1184);
  assert.equal(validPqKey.length, PQ_HYBRID_PUBKEY_BYTES * 2);

  const bindingV3 = await computePqHybridBindingHash(nonce, bankHotPk, EPHEMERAL_PUBKEY, validPqKey);
  const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(bindingV3));
  const res = await verifyAttestationToken(token, {
    expectedDigest: EXPECTED_DIGEST,
    callerNonce: nonce,
    peerPubkey: bankHotPk,
    ephemeralPubkey: EPHEMERAL_PUBKEY,
    pqHybridPubkey: validPqKey,
    jwks,
    nowTs: NOW_TS,
  });
  assert.equal(res.ok, true);
  assert.equal(res.binding_formula, "valun-tee-bind/3");
  assert.equal(res.binding_hash, bindingV3);
  assert.equal(res.pq_hybrid_pubkey_sha256.length, 64);

  // Swapped PQ pubkey rejected with E_BINDING
  const otherPqKey = "44".repeat(32) + "00".repeat(1184);
  await assert.rejects(
    verifyAttestationToken(token, {
      expectedDigest: EXPECTED_DIGEST,
      callerNonce: nonce,
      peerPubkey: bankHotPk,
      ephemeralPubkey: EPHEMERAL_PUBKEY,
      pqHybridPubkey: otherPqKey,
      jwks,
      nowTs: NOW_TS,
    }),
    (err) => err instanceof AttestationVerificationError && err.code === "E_BINDING",
  );

  // Non-canonical FIPS 203 ML-KEM-768 ek (0xFFF = 4095 >= 3329) rejected with E_BINDING_INPUT
  const nonCanonicalPqKey = "11".repeat(32) + "ffffff" + "00".repeat(1181);
  await assert.rejects(
    computePqHybridBindingHash(nonce, bankHotPk, EPHEMERAL_PUBKEY, nonCanonicalPqKey),
    (err) => err instanceof AttestationVerificationError && err.code === "E_BINDING_INPUT",
  );
});

test("N5. V110-WB-HIGH-01 Lane 4 reproducers: nBits=0x207fffff low-work fork, live_l1_chain_backed=false, untrusted bundle.policy, & malformed JSON/types", () => {
  const pinnedPolicy = makePinnedClientPolicy(BASE_BUNDLE);

  // 1. Mine Lane 4's exact fake low-work fork (nBits = 0x207fffff, difficulty = 2)
  //    off the EXACT SAME pinned genesis_id with matching m=6, k=6 suffix length.
  const genesisHdr = clone(BASE_BUNDLE.proof.prefix[0]);
  const fakeForkHeaders = [genesisHdr];
  let prev = genesisHdr;
  for (let h = 1; h <= 12; h++) {
    let mined = null;
    for (let nonce = 1; nonce < 512; nonce++) {
      const cand = {
        version: 2,
        parent_id_hex: prev.id_hex,
        ad_proofs_root_hex: "11".repeat(32),
        transactions_root_hex: "22".repeat(32),
        state_root_hex: BASE_BUNDLE.proof.suffix[BASE_BUNDLE.proof.suffix.length - 1].state_root_hex,
        timestamp: prev.timestamp + 120_000,
        extension_hash_hex: prev.extension_hash_hex,
        nbits_hex: "207fffff", // target ~= 2^255, difficulty = 2!
        height: h,
        votes_hex: "000000",
        miner_pk_hex: genesisHdr.miner_pk_hex,
        nonce_hex: nonce.toString(16).padStart(16, "0"),
        id_hex: "",
      };
      recomputeHdrId(cand);
      try {
        // Mine valid Autolykos2 PoW at nBits = 0x207fffff (unconstrained maxTarget)
        verifyAutolykos2Header(cand, AUTOLYKOS2_N_MAINNET_BASE);
        mined = cand;
        break;
      } catch {}
    }
    assert.ok(mined, `Expected to mine valid 0x207fffff header at height ${h}`);
    fakeForkHeaders.push(mined);
    prev = mined;
  }
  const fakeForkBundle = {
    schema: "valun-ergo-nipopow-bundle/1",
    live_l1_chain_backed: true,
    proof: {
      prefix: fakeForkHeaders.slice(0, 7),
      suffix: fakeForkHeaders.slice(7),
      interlink_proofs: [],
      anchor_proof: {
        ...clone(BASE_BUNDLE.proof.anchor_proof),
        anchor_height: 10,
        anchor_block_hash: fakeForkHeaders[10].id_hex,
      },
    },
    policy: {
      genesis_id: genesisHdr.id_hex,
      autolykos_n: AUTOLYKOS2_N_MAINNET_BASE,
      m: 6,
      k: 6,
      min_confirmations: 2,
      min_cumulative_work: "1",
      min_nipopow_score: "1",
    },
  };

  // (a) Rejected under pinned client policy with E_DIFFICULTY_TOO_LOW (even if caller omits max_target!)
  const policyWithoutMaxTarget = makePinnedClientPolicy(BASE_BUNDLE, {
    min_cumulative_work: "1",
    min_nipopow_score: "1",
  });
  delete policyWithoutMaxTarget.max_target_nbits_hex;
  assert.throws(
    () => verifyNipopowAndL1BootAnchor(fakeForkBundle, policyWithoutMaxTarget),
    (err) => err instanceof NipopowVerificationError && err.code === "E_DIFFICULTY_TOO_LOW",
  );
  assert.throws(
    () => compareNipopowProofs(fakeForkBundle, BASE_BUNDLE, pinnedPolicy),
    (err) => err instanceof NipopowVerificationError && err.code === "E_DIFFICULTY_TOO_LOW",
  );

  // (b) Even if a caller deliberately set an absurd max_target=0x207fffff, Ergo intra-epoch
  //     retarget bounds STILL reject jumping from genesis 0x20200000 to 0x207fffff!
  assert.throws(
    () =>
      verifyNipopowAndL1BootAnchor(
        fakeForkBundle,
        makePinnedClientPolicy(BASE_BUNDLE, {
          min_cumulative_work: "1",
          min_nipopow_score: "1",
          max_target_nbits_hex: "207fffff",
        }),
      ),
    (err) => err instanceof NipopowVerificationError && err.code === "E_DIFFICULTY_RETARGET_INVALID",
  );

  // 2. Omitting client overridePolicy fails closed (untrusted bundle.policy is NEVER trusted)
  assert.throws(
    () => verifyNipopowAndL1BootAnchor(BASE_BUNDLE),
    (err) => err instanceof NipopowVerificationError && err.code === "E_POLICY_REQUIRED",
  );
  assert.throws(
    () => verifyNipopowAndL1BootAnchor(BASE_BUNDLE, null),
    (err) => err instanceof NipopowVerificationError && err.code === "E_POLICY_REQUIRED",
  );

  // 3. Synthetic bundle (live_l1_chain_backed === false OR mode === "synthetic_self_contained")
  //    fails closed with E_SYNTHETIC_BUNDLE unless allow_synthetic_bundle: true is explicitly set
  const prodPolicy = { ...pinnedPolicy };
  delete prodPolicy.allow_synthetic_bundle;
  assert.throws(
    () => verifyNipopowAndL1BootAnchor({ ...clone(BASE_BUNDLE), live_l1_chain_backed: false }, prodPolicy),
    (err) => err instanceof NipopowVerificationError && err.code === "E_SYNTHETIC_BUNDLE",
  );
  assert.throws(
    () => verifyNipopowAndL1BootAnchor({ ...clone(BASE_BUNDLE), live_l1_chain_backed: true }, prodPolicy),
    (err) => err instanceof NipopowVerificationError && err.code === "E_SYNTHETIC_BUNDLE",
  );
  assert.equal(DEFAULT_MAX_TARGET_NBITS_HEX, "20200000");

  // 4. Wrong expected_ergo_tree_hash in client policy fails closed with E_VAULT_TREE_MISMATCH
  assert.throws(
    () =>
      verifyNipopowAndL1BootAnchor(
        BASE_BUNDLE,
        makePinnedClientPolicy(BASE_BUNDLE, {
          expected_ergo_tree_hash: flipHex(BASE_VAULT.ergoTreeHashHex, 0),
        }),
      ),
    (err) => err instanceof NipopowVerificationError && err.code === "E_VAULT_TREE_MISMATCH",
  );

  // 5. Malformed JSON / schema / BigInt / array-type boundaries MUST throw NipopowVerificationError
  //    (ZERO raw TypeError, SyntaxError, or RangeError escapes!)
  const malformedCases = [
    ["raw_json_syntax", () => parseNipopowBundleJson("{not valid json"), "E_JSON_SYNTAX"],
    ["json_array_bundle", () => parseNipopowBundleJson("[1,2,3]"), "E_BUNDLE_FORMAT"],
    [
      "interlink_proofs_int",
      () => {
        const b = clone(BASE_BUNDLE);
        b.proof.interlink_proofs = 12345;
        return verifyNipopowAndL1BootAnchor(b, pinnedPolicy);
      },
      "E_INTERLINK_FORMAT",
    ],
    [
      "interlink_proofs_null_elem",
      () => {
        const b = clone(BASE_BUNDLE);
        b.proof.interlink_proofs = [null];
        return verifyNipopowAndL1BootAnchor(b, pinnedPolicy);
      },
      "E_INTERLINK_FORMAT",
    ],
    [
      "min_cumulative_work_non_int",
      () =>
        verifyNipopowAndL1BootAnchor(
          BASE_BUNDLE,
          makePinnedClientPolicy(BASE_BUNDLE, { min_cumulative_work: "not-an-integer" }),
        ),
      "E_POLICY_INVALID",
    ],
    [
      "min_nipopow_score_non_int",
      () =>
        verifyNipopowAndL1BootAnchor(
          BASE_BUNDLE,
          makePinnedClientPolicy(BASE_BUNDLE, { min_nipopow_score: "NaN" }),
        ),
      "E_POLICY_INVALID",
    ],
    [
      "prefix_null_header",
      () => {
        const b = clone(BASE_BUNDLE);
        b.proof.prefix = [null];
        return verifyNipopowAndL1BootAnchor(b, pinnedPolicy);
      },
      "E_HEADER_FORMAT",
    ],
    [
      "anchor_proof_array",
      () => {
        const b = clone(BASE_BUNDLE);
        b.proof.anchor_proof = [];
        return verifyNipopowAndL1BootAnchor(b, pinnedPolicy);
      },
      "E_ANCHOR_MISSING",
    ],
    [
      "avl_proof_corrupt_path_elem",
      () => {
        const b = clone(BASE_BUNDLE);
        b.proof.anchor_proof.avl_proof.path = [null];
        return verifyNipopowAndL1BootAnchor(b, pinnedPolicy);
      },
      "E_STATEROOT_PROOF_INVALID",
    ],
    [
      "state_receipt_string",
      () => {
        const b = clone(BASE_BUNDLE);
        b.state_receipt = "not-an-object";
        return verifyNipopowAndL1BootAnchor(b, pinnedPolicy);
      },
      "E_STATE_RECEIPT_SCHEMA",
    ],
    [
      "toBrowserAttestationLiveVault_missing_box",
      () => toBrowserAttestationLiveVault({ ok: true }),
      "E_UNVERIFIED_PROOF",
    ],
  ];
  for (const [label, fn, expectedCode] of malformedCases) {
    assert.throws(
      fn,
      (err) => err instanceof NipopowVerificationError && err.code === expectedCode,
      `Expected NipopowVerificationError(${expectedCode}) for ${label}`,
    );
  }
});

test("N6. V110-WB-MED-02 browser verifyRemoteEnclave enforces bind_pq=1, PeerCard Schnorr digest parity, & rejects downgrade/unsigned PQ key", async () => {
  const { privateKey, jwks, kid } = await KEY_PROMISE;

  // Ask Python PeerCard to generate a genuine Schnorr-signed card with pq_hybrid_pubkey
  // so we also assert byte-for-byte PeerCard.signing_digest() parity between Python and JS!
  const pyCardJson = cp.execFileSync(
    process.env.PYTHON || "python",
    [
      "-c",
      [
        "import json",
        "from valun_core.p2p import PeerCard",
        "from valun_core.schnorr import KeyPair",
        "from valun_core.pq_hybrid_envelope import derive_hybrid_keypair_from_seed",
        "kp = KeyPair.from_seed(b'browser-med02-peer-card-test')",
        "pq = derive_hybrid_keypair_from_seed(kp.secret_bytes)",
        "card = PeerCard(peer_id='enclave-alpha', bank_pubkey33=kp.pubkey, endpoint_url='https://enclave.valun.tech', capabilities=('BANK','P2P'), created_at=1800000000, pq_hybrid_pubkey=pq.composite_pubkey_bytes).sign(kp)",
        "print(json.dumps({",
        "  'card': {",
        "    'peer_id': card.peer_id,",
        "    'bank_pubkey': card.bank_pubkey33.hex(),",
        "    'endpoint_url': card.endpoint_url,",
        "    'capabilities': list(card.capabilities),",
        "    'created_at': card.created_at,",
        "    'signature_hex': card.signature65.hex(),",
        "    'card_cbor_hex': card.to_cbor().hex(),",
        "    'pq_hybrid_pubkey': card.pq_hybrid_pubkey.hex(),",
        "  },",
        "  'signing_digest_hex': card.signing_digest().hex(),",
        "}))",
      ].join("\n"),
    ],
    { encoding: "utf8", cwd: REPO_ROOT },
  );
  const { card: signedCard, signing_digest_hex: pySigningDigestHex } = JSON.parse(pyCardJson.trim());
  const jsDigest = buildPeerCardSigningDigest(signedCard).digest;
  assert.equal(toHex(jsDigest), pySigningDigestHex, "JS buildPeerCardSigningDigest must match Python PeerCard.signing_digest() byte-for-byte");

  const bankPk = signedCard.bank_pubkey;
  const pqPk = signedCard.pq_hybrid_pubkey;
  const origFetch = globalThis.fetch;
  let attMode = "v3";
  let cardPayload = clone(signedCard);
  let lastAttUrl = "";

  globalThis.fetch = async (targetUrl) => {
    const s = String(targetUrl);
    if (s.includes("/valun/p2p/card.json")) {
      return new Response(JSON.stringify(cardPayload), { status: 200 });
    }
    lastAttUrl = s;
    const nonce = new URL(s).searchParams.get("nonce");
    const isV3 = attMode === "v3";
    const binding = isV3
      ? await computePqHybridBindingHash(nonce, bankPk, EPHEMERAL_PUBKEY, pqPk)
      : await computeEphemeralBindingHash(nonce, bankPk, EPHEMERAL_PUBKEY);
    const token = await signJwt(privateKey, { alg: "RS256", kid }, baseClaims(binding));
    return new Response(
      JSON.stringify({
        ok: true,
        schema: isV3 ? "valun-tee-attestation/3" : "valun-tee-attestation/2",
        enclave_mode: true,
        peer_pubkey_hex: bankPk,
        ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
        ...(isV3 ? { pq_hybrid_pubkey_hex: pqPk } : {}),
        token,
        state_receipt: {
          schema: STATE_RECEIPT_SCHEMA_V2,
          audience: DEFAULT_AUDIENCE,
          caller_nonce_hex: nonce,
          peer_pubkey_hex: bankPk,
          ephemeral_pubkey_hex: EPHEMERAL_PUBKEY,
          state_root_hex: "ab".repeat(32) + "00",
          l1_vault_nft_id: BASE_BUNDLE.policy.expected_vault_nft_id,
          l1_vault_r8_hex: "ab".repeat(32),
          l1_anchor_height: 100,
          l1_anchor_block_hash: "cd".repeat(32),
          l1_anchor_verified: true,
          issued_at: NOW_TS,
          signature_alg: "secp256k1-schnorr-v1",
          signature_hex: "aa".repeat(65),
        },
      }),
      { status: 200 },
    );
  };

  const strictVerifySchnorr = (sig, msg, pk) => {
    // Verify PeerCard signature matches exact signed digest + signature bytes, accept state_receipt mock sig
    if (toHex(pk) === bankPk) {
      return toHex(msg) === pySigningDigestHex && toHex(sig) === signedCard.signature_hex;
    }
    return true;
  };

  try {
    // 1. Positive: bind_pq=1 requested, PeerCard signature verified, valun-tee-bind/3 succeeds
    const okRes = await verifyRemoteEnclave("https://enclave.valun.tech", {
      expectedDigest: EXPECTED_DIGEST,
      expectedPubkey: bankPk,
      jwks,
      nowTs: NOW_TS,
      verifySchnorr: strictVerifySchnorr,
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.binding_formula, "valun-tee-bind/3");
    assert.equal(okRes.card_signature_verified, true);
    assert.ok(lastAttUrl.includes("bind_pq=1"));

    // 2. Hostile downgrade: server returns valun-tee-attestation/2 while signed card advertises pq_hybrid_pubkey -> E_PQ_DOWNGRADE
    attMode = "v2";
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        expectedPubkey: bankPk,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: strictVerifySchnorr,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_PQ_DOWNGRADE",
    );

    // 3. Hostile unsigned card.json advertising pq_hybrid_pubkey -> E_CARD_SIGNATURE
    attMode = "v3";
    cardPayload = { bank_pubkey: bankPk, pq_hybrid_pubkey: pqPk };
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        expectedPubkey: bankPk,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: strictVerifySchnorr,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_CARD_SIGNATURE",
    );

    // 4. Hostile MITM-substituted pq_hybrid_pubkey in signed card -> E_CARD_SIGNATURE
    cardPayload = clone(signedCard);
    cardPayload.pq_hybrid_pubkey = flipHex(pqPk, 0);
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        expectedPubkey: bankPk,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: strictVerifySchnorr,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_CARD_SIGNATURE",
    );

    // 5. V110-FINAL-MED-01: DEFAULT options reject simultaneous proxy strip of &bind_pq=1 (v2 response)
    //    AND minimal unsigned {"bank_pubkey": bankPk} card -> E_PQ_DOWNGRADE
    attMode = "v2";
    cardPayload = { bank_pubkey: bankPk };
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        expectedPubkey: bankPk,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: strictVerifySchnorr,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_PQ_DOWNGRADE",
    );

    // 6. V110-FINAL-MED-01: DEFAULT options reject v3 response paired with minimal unsigned {"bank_pubkey": bankPk} -> E_CARD_SIGNATURE
    attMode = "v3";
    cardPayload = { bank_pubkey: bankPk };
    await assert.rejects(
      verifyRemoteEnclave("https://enclave.valun.tech", {
        expectedDigest: EXPECTED_DIGEST,
        expectedPubkey: bankPk,
        jwks,
        nowTs: NOW_TS,
        verifySchnorr: strictVerifySchnorr,
      }),
      (err) => err instanceof AttestationVerificationError && err.code === "E_CARD_SIGNATURE",
    );

    // 7. Explicit requirePqBinding: false permits legacy v2 + minimal card
    attMode = "v2";
    cardPayload = { bank_pubkey: bankPk };
    const legacyRes = await verifyRemoteEnclave("https://enclave.valun.tech", {
      expectedDigest: EXPECTED_DIGEST,
      expectedPubkey: bankPk,
      requirePqBinding: false,
      jwks,
      nowTs: NOW_TS,
      verifySchnorr: strictVerifySchnorr,
    });
    assert.equal(legacyRes.ok, true);
    assert.equal(legacyRes.pq_hybrid_pubkey_sha256, null);
  } finally {
    globalThis.fetch = origFetch;
  }
});
