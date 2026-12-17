# Valun ERC-8004 Accountability Plugin Specification (`v1.2.0`)

**Status:** Normative Specification (`feat/v120-erc8004`)  
**Modules:** `valun_core/erc8004_accountability.py`, `enclave/valun_proof_viewer.html`  
**Upstream Primitives:** `valun_core/zk_credit_bureau.py` (Sidecar Slot 4), `valun_core/surety_kernel.py` (Sidecar Slot 3), `enclave/verify_attestation_browser.js`, `enclave/nipopow_verifier.mjs`

---

## 1. Problem Statement: Open `ERC-8004` Sybil Reputation Spam vs. Trade-Graph Privacy

`ERC-8004` (*Trustless Agents*) standardizes three EVM contract interfaces for autonomous agents:
1. **Identity Registry** (`ERC-721` `agentId` bound to `{namespace}:{chainId}:{identityRegistry}` and an off-chain Agent Registration JSON file),
2. **Reputation Registry** (`giveFeedback` counterparty attestations), and
3. **Validation Registry** (`validationRequest` / `validationResponse` independent verification receipts).

Without a capital-backed credit and liability primitive, open `ERC-8004` deployments face a structural trilemma:
- **Zero-Cost Sybil Reputation Spam:** Minting `10,000` `ERC-8004` `agentId`s on an L2 costs pennies. Colluding Sybil rings can cross-sign `100/100` `ReputationRegistry` scores at near-zero marginal capital cost (`Funding-Cost Scarcity = 0`), then execute a single high-value mandate breach or `x402` non-payment and abandon the `agentId`.
- **Post-Default Identity Rotation:** When an `agentId` defaults, nothing in vanilla `ERC-8004` prevents the same operator from minting `agentId + 1` and re-entering commerce unless registries resort to centralized KYC allowlists.
- **Public Collateral Graph Leakage:** Naively binding an on-chain collateral wallet to `agentId` exposes the operator's entire bilateral commercial graph (`Merchant A <-> Agent <-> Supplier B`) to public chain surveillance.

Valun resolves all three failure modes without KYC by plugging Sidecar Slot 4 (`v20_credit_tier_verifier.es`), Sidecar Slot 3 (`v20_mod_predicate_claim.es`), `{GCP_INTEL_TDX, GCP_AMD_SEV_SNP, AWS_NITRO}` hardware attestation (`VALUNPQ1` PQ-hybrid binding), and Zero-RPC Ergo `NiPoPoW` header-chain verification directly into `ERC-8004`'s native `Identity Registry` registration JSON and `Validation Registry` evidence interface.

---

## 2. Cryptographic Accountability Architecture

| Layer | `supportedTrust` Identifier | Backing Primitive | Security & Privacy Guarantee |
| :--- | :--- | :--- | :--- |
| **Anonymous Capital & Clean-Settlement History** | `valun-zk-credit-slot4` | `149 B` 2-of-3 FROST `BlindCreditCredential` (`zk_credit_bureau.py`) -> freshly rerandomized `CreditPresentation` | Proves Tier-1 Prime standing (`>= 12` clean funded reserve settlements, `0` slashes in trailing 16-epoch bitmap) inside a 1-of-`R` `CDS94` cohort ring. Multi-show presentations share `0` static curve points or scalars. |
| **Capped Breach Liability & Blast-Radius Control** | `valun-tee-surety-slot3` | `X-Valun-Warranty` (`210 B` binary / `280` Base64URL chars, `surety_kernel.py`) + 6 Ergo 6.0.8 Slot 3 predicates | Binds an active Capped Guarantee (`ValunBearerWarrant`) to a live Funded Reserve Lock (`vault_nft_id`) under a rolling `720`-block (`DISPUTE_EPOCH_BLOCKS`) blast-radius ceiling (`R6 = [lastDisputeH, epochPaid, maxEpochCap]`). |
| **Hardware Enclave, `VALUNPQ1` & L1 Reserve Anchor** | `tee-attestation` | `valun-tee-attestation/3` (`valun-tee-bind/3`), signed `PeerCard` (`bind_pq=1`), `state_receipt/2`, Autolykos2 `NiPoPoW` | Proves in-browser (`0` RPC calls) that the enclave runs an approved reproducible Intel TDX image, advertises a Schnorr-signed `1,216 B` `X25519 + ML-KEM-768` (`FIPS 203` `< 3329`) public key, and anchors its `stateRoot` to a PoW-verified Ergo L1 Vault UTXO. |

### 2.1 Why Sybil Spam and Post-Slash Rotation Fail Closed

1. **Funding-Cost Scarcity (`Amount x Time`):** Earning a Tier-1 (`20 bps`) `149 B` `BlindCreditCredential` requires locking real reserve capital across `>= 12` clean settlement cycles verified by the 3-vendor `{TDX, SEV-SNP, Nitro}` 2-of-3 FROST Credit Bureau. Sybil minting `N` fake `ERC-8004` `agentId`s cannot multiply capital capacity.
2. **Canonical CAIP-10 Subject Binding (`Zero Cross-Agent Replay`):** Every rerandomized Slot 4 presentation binds its Fiat-Shamir challenge transcript (`verifier_context`) to the exact `ERC-8004` identity tuple and warrant anchor:
   ```text
   canonical_subject = "{namespace}:{chainId}:{lowercase_0x_registry}:{agentId}"
   ctx_preimage      = "valun/erc8004/slot4-bind/1:" || canonical_subject
                       || ":" || request_hash_hex
                       || ":" || vault_nft_id_hex
                       || ":" || warrant_id_hex
                       || ":" || peer_pubkey_hex
   verifier_context  = "valun/erc8004/vc/1:" || hex(BLAKE2b256(ctx_preimage))
   ```
   Transplanting a valid proof from `agentId = 42` to `agentId = 43` alters `verifier_context` and invalidates all 7 NIZK Fiat-Shamir equations (`CDS94` cohort ring, 8-bit Pedersen excess range proof, zero-bitmap Dlog, `sk_rep` ownership `DHTuple`, `E = r_rev * D'` linkage `DHTuple`, `Delta = E - V` binding Dlog, and Scorex `AVL+` slash-exclusion `DHTuple`s).
3. **Deterministic L1 Slash Revocation (`Zero Post-Slash Reuse`):** Each `149 B` `BlindCreditCredential` is algebraically bound to the agent's private reputation scalar `sk_rep` via `M_rep = sk_rep * H_REV + beta_blind * G`, `U = r_rev * H_REV`, and `V = sk_rep * U`. If the agent defaults or breaches a mandate on L1 (`Sidecar Slot 3` / `v20_prorata_liquidation_pool.es`), the L1-gated `VerifiableSlashEscrow` reveals `Q_rep = sk_rep * H_REV` and registers `Q_rep` into Sidecar Slot 4's (`v20_credit_tier_verifier.es`) authenticated Scorex `AVL+` tree (`R4`) at key `BLAKE2b256(int64BE(slash_index))`. Every subsequent presentation must prove `W_d = r_rev * Q_d != V` with a `DHTuple(H_REV, Q_d, U, W_d)` witness against every active slash `d`. For the slashed operator, `r_rev * Q_rep == V` identically, so **every past and future rerandomization fails closed** across Python, Chrome JS, and unmodified `ergo-6.0.8.jar` — without deanonymizing un-slashed cohort peers.

---

## 3. Exact `ERC-8004` Agent Registration JSON Schema

An `ERC-8004` `IdentityRegistry` `tokenURI(agentId)` resolves to the following deterministic JSON document:

```json
{
  "type": "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
  "name": "valun-prime-clearing-agent",
  "description": "Autonomous x402/MPP commerce agent backed by Valun Slot 4 ZK credit and Slot 3 funded reserve surety.",
  "agentRegistry": "eip155:8453:0x8004000000000000000000000000000000008004",
  "agentId": 42,
  "registrations": [
    {
      "agentId": 42,
      "agentRegistry": "eip155:8453:0x8004000000000000000000000000000000008004"
    }
  ],
  "endpoints": [
    {
      "name": "MCP",
      "endpoint": "https://enclave.valun.tech/mcp",
      "version": "2025-06-18"
    },
    {
      "name": "A2A",
      "endpoint": "https://enclave.valun.tech/.well-known/agent.json",
      "version": "0.2.1"
    },
    {
      "name": "valun-warranty",
      "endpoint": "https://enclave.valun.tech/valun/p2p/card.json",
      "version": "1.2.0"
    }
  ],
  "supportedTrust": [
    "valun-zk-credit-slot4",
    "valun-tee-surety-slot3",
    "tee-attestation"
  ],
  "valunAccountability": {
    "schema": "valun-erc8004-accountability/1",
    "caip10Subject": "eip155:8453:0x8004000000000000000000000000000000008004:42",
    "requestHash": "0x...",
    "currentHeight": 1950000,
    "slot4BlindCredit": {
      "schema": "valun-slot4-zk-presentation/1",
      "sourceCredentialBytes": 149,
      "bureauPubkeyHex": "02...",
      "claimedTierBucket": 1,
      "underwritingFeeBps": 20,
      "provenMinCleanCycles": 12,
      "expiryHeight": 2000000,
      "verifierContextHex": "...",
      "points": {
        "cCredHex": "02...",
        "cCountHex": "03...",
        "cBmpHex": "02...",
        "dPrimeHex": "03...",
        "uHex": "02...",
        "vHex": "03...",
        "eHex": "02...",
        "deltaHex": "03...",
        "jCtxHex": "02...",
        "wCtxHex": "03..."
      },
      "proofs": {
        "cohortRingProof": { "challengesHex": ["..."], "responsesHex": ["..."] },
        "countRangeProof": {
          "bitCommitmentsHex": ["..."],
          "bitOrProofs": [{ "challengesHex": ["..."], "responsesHex": ["..."] }]
        },
        "zeroBitmapProof": { "eHex": "...", "zHex": "..." },
        "skOwnershipDht": { "eHex": "...", "zHex": "..." },
        "linkageDht": { "eHex": "...", "zHex": "..." },
        "bindingDeltaDlog": { "eHex": "...", "zHex": "..." }
      },
      "cohortRing": {
        "tierBucket": 1,
        "minCleanCycles": 12,
        "expiryHeight": 2000000,
        "leafCommitmentsHex": ["02..."],
        "negLeafCommitmentsHex": ["03..."],
        "frostCohortSig65Hex": "..."
      },
      "slashRevocation": {
        "avlRootDigest33Hex": "4ec61f485b98eb87153f7c57db4f5ecd75556fddbc403b41acf8441fde8e160900",
        "activeSlashCount": 0,
        "emptySentinelAvlProofHex": "...",
        "slashExclusions": [],
        "slashEscrow": null
      }
    },
    "warrantyDescriptor": {
      "schema": "valun-slot3-warranty-descriptor/1",
      "httpHeaderName": "X-Valun-Warranty",
      "httpHeaderValue": "<280-char Base64URL encoding 210 B ValunBearerWarrant>",
      "frostQuorumPubkeyHex": "02...",
      "vaultNftIdHex": "df41443ff8ab3f14f3b7039bdfe83d73544a52ffa251c3fd1316df302f269a16",
      "warrantIdHex": "...",
      "claimantPubkeyHex": "02...",
      "payoutCapNanoerg": 10000000000,
      "expiryHeight": 1950720,
      "activePredicate": "pred_agent_mandate_breach.es",
      "activePredicateHashHex": "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4",
      "slot3Predicates": {
        "pred_agent_mandate_breach.es": "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4",
        "pred_btc_l2_equivocation.es": "6294945c293244ec36312bdb3f6eb35ceaee4fddf1f3e9879386aa2f7a0ca179",
        "pred_btc_non_delivery.es": "b89b162b57e9380c78d6e03b8c9501bf5272f491b138d8325f5d94db3ad333dc",
        "pred_l2_equivocation.es": "0eb9509ea440217f5c84521a3b889bec43b5adbfa36224f290885bcb955d66c8",
        "pred_unpaid_bill.es": "924c7c20d5812b7f19cc4c1a797333ffc50f83aa91c3882847de978788045fee",
        "pred_zktls_attested_breach.es": "6d15b0ba6b7bf6616ffc15877dad2a86273162c1413ca7a214dbf8f299708a8f"
      },
      "blastRadius": {
        "disputeEpochBlocks": 720,
        "maxEpochCapNanoerg": 50000000000,
        "epochPaidNanoerg": 0,
        "lastDisputeHeight": 0,
        "graceBlocks": 2160,
        "optionDeferBlocks": 5040,
        "unitNanoerg": 100000,
        "maxBillFaceNanoerg": 1677721500000
      }
    },
    "evidenceHash": "0x...",
    "accountabilitySigHex": "<130-char hex 65 B ErgoScript Schnorr signature by PeerCard.bank_pubkey>",
    "zeroRpcProofUrl": "enclave/valun_proof_viewer.html#proof=v1z.<base64url>"
  }
}
```

### 3.1 `149 B` `BlindCreditCredential` Privacy Rule

The agent's raw `149 B` `BlindCreditCredential` (`header19 || beta_blind32 || b_leaf33 || frost_sig65` in `zk_credit_bureau.py`) is **strictly private holder secret material** alongside `sk_rep`. It is never serialized verbatim into public `ERC-8004` JSON or URL fragments because `b_leaf33` and `cohort_index` would link two presentations. Instead, `build_erc8004_accountability_bundle` consumes the `149 B` credential (`encode_blind_credential_149b` / `decode_blind_credential_149b`) and emits a freshly rerandomized `slot4BlindCredit` NIZK transcript per verifier or registration update.

---

## 4. Exact `ERC-8004` `ValidationResponse` Payload & `evidenceHash`

When an `ERC-8004` validator (or self-verifying relying party) processes `ValidationRegistry.validationRequest`, Valun emits the deterministic `ValidationResponse` JSON object matching `IERC8004ValidationRegistry`:

```json
{
  "schema": "valun-erc8004-validation-response/1",
  "requestHash": "0x5f4e3d2c1b0a99887766554433221100ffeeddccbbaa99887766554433221100",
  "validatorAddress": "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
  "agentRegistry": "eip155:8453:0x8004000000000000000000000000000000008004",
  "agentId": 42,
  "response": 100,
  "tag": "valun-zk-credit-slot4",
  "evidenceURI": "enclave/valun_proof_viewer.html#proof=v1z.<base64url>",
  "evidenceHash": "0x9c84..."
}
```

### 4.1 Deterministic `evidenceHash` Formula

Let `proof_core` denote the canonical accountability bundle object containing:
- `schema`: `"valun-erc8004-proof-bundle/1"`
- `agentRegistry`, `agentId`, `caip10Subject`, `requestHash`, `validatorAddress`, `currentHeight`
- `endpoints`, `supportedTrust`
- `slot4BlindCredit` (rerandomized Slot 4 NIZK transcript + `cohortRing` + `slashRevocation`)
- `warrantyDescriptor` (`X-Valun-Warranty` + Slot 3 predicate manifest + `blastRadius`)
- `teeAttestation` (`valun-tee-attestation/3` token, `caller_nonce_hex`, `peer_pubkey_hex`, `ephemeral_pubkey_hex`, `pq_hybrid_pubkey_hex`, `state_receipt` v2)
- `peerCard` (Schnorr-signed `PeerCard` with `1,216 B` `VALUNPQ1` `X25519 + ML-KEM-768` `pq_hybrid_pubkey` and `card_cbor_hex`)
- `nipopowBundle` (Ergo Autolykos2 `N = 2^26` KMZ `NiPoPoW` header chain + Extension Merkle branches + Scorex `AVL+` `stateRoot` Vault UTXO inclusion proof)

`evidenceHash` is computed over the RFC 8785 Canonical JSON (`JCS`) UTF-8 byte serialization of `proof_core`:

```text
evidenceHash = "0x" || lowercase_hex(SHA256("valun/erc8004/evidence-bundle/1\x00" || JCS(proof_core)))
```

Using `SHA-256` allows EVM `ValidationRegistry` hooks to verify digest commitments directly via EVM precompile `0x02` (`60` base gas), while `accountabilitySigHex` binds `evidenceHash` to `peerCard.bank_pubkey` under ErgoScript-compatible secp256k1 Schnorr:

```text
accountabilitySig = SchnorrSignErgo(bank_sk, BLAKE2b256("valun/erc8004/accountability-sig/1\x00" || raw32(evidenceHash)))
```

### 4.2 Response Score Mapping (`0..100`)

- `100`: All 4 cryptographic gates pass with **Tier-1 Prime** (`tier_bucket == 1`, `>= 12` clean settlements, `0` slashes, active Slot 3 warranty, verified Intel TDX + `VALUNPQ1` `bind_pq=1` `PeerCard`, and verified Ergo `NiPoPoW` reserve anchor).
- `80`: All 4 gates pass with **Tier-2 Standard** (`tier_bucket == 2`, `>= 4` clean settlements).
- `50`: All 4 gates pass with **Tier-3 Unproven** (`tier_bucket == 3`).
- `0`: Fail-closed rejection (revoked/slashed Slot 4 credential, cross-agent `agentId` mismatch, tampered `evidenceHash`, missing `bind_pq=1` `PeerCard` signature, expired warrant/JWT, or low-work/synthetic `NiPoPoW` bundle).

---

## 5. Self-Contained Zero-RPC Proof URL (`#proof=<base64url>`)

### 5.1 Zero-Server-Leakage Fragment Transport

Per RFC 3986 Section 3.5, the URI fragment (`#proof=...`) is stripped by the browser client prior to issuing any HTTP request and is **never transmitted in HTTP request lines, `Referer` headers, or server access logs**.

- **Format:** `enclave/valun_proof_viewer.html#proof=v1z.<base64url>` (raw RFC 1951 `DEFLATE` stream encoded in canonical unpadded RFC 4648 Base64URL) or `v1j.<base64url>` (uncompressed UTF-8 JSON in canonical unpadded Base64URL).
- **Strict Byte Ceilings (Anti-DoS / Decompression-Bomb Guard):**
  - Maximum encoded fragment length: `MAX_PROOF_FRAGMENT_CHARS = 98,304` (`96 KiB`).
  - Maximum decoded JSON payload size: `MAX_PROOF_BUNDLE_BYTES = 131,072` (`128 KiB`). Streaming decompression aborts immediately if output exceeds `131,072` bytes.
  - Non-canonical Base64URL padding (`=`), whitespace, non-canonical trailing bits, or duplicate JSON object keys fail closed (`E_FRAGMENT_FORMAT` / `E_DUPLICATE_JSON_KEY`).

### 5.2 Four-Gate Offline Browser Verification Pipeline (`enclave/valun_proof_viewer.html`)

`enclave/valun_proof_viewer.html` executes 100% offline with zero external CDNs, zero RPC calls (`connect-src 'none'`), and client-pinned trust policy:

1. **Gate 1 — `ERC-8004` `agentRegistry:agentId` & `evidenceHash` Integrity:**
   Validates CAIP-2/CAIP-10 `agentRegistry:agentId` syntax, recomputes `JCS(proof_core)` -> `SHA-256` `evidenceHash` (`E_EVIDENCE_HASH_MISMATCH` on 1-bit tamper), verifies `ValidationResponse` alignment, and verifies `accountabilitySigHex` under `peerCard.bank_pubkey`.
2. **Gate 2 — Hardware TEE Attestation + `PeerCard` Schnorr + `VALUNPQ1` PQ Binding (`verify_attestation_browser.js`):**
   Verifies `PeerCard` CBOR digest + 65-byte secp256k1 Schnorr signature (`bind_pq=1`), validates `1,216 B` `X25519 + ML-KEM-768` composite key (`FIPS 203 §7.2` modulus `< 3329`), verifies Confidential Space Intel TDX RS256 JWT + `valun-tee-bind/3` hardware binding against pinned JWKS & container `image_digest`, and verifies `valun-tee-state-receipt/2` ephemeral Schnorr signature.
3. **Gate 3 — Ergo `NiPoPoW` Header-Chain Reserve Proof (`nipopow_verifier.mjs`):**
   Verifies Autolykos2 (`N = 2^26`, `k = 32`) PoW headers, pinned difficulty ceiling (`max_target_nbits_hex = 0x20200000`, rejecting low-work `0x207fffff` forks and synthetic `live_l1_chain_backed !== true` bundles under production policy), KMZ superchain interlink Extension Merkle branches, Scorex `AVL+` `stateRoot` Vault UTXO inclusion, and exact cross-check against `state_receipt/2` (`vault_nft_id`, `bank_hot_pubkey`, `l1_vault_r8_hex`, `l1_anchor_block_hash`).
4. **Gate 4 — Sidecar Slot 4 Blind Credit & Sidecar Slot 3 `X-Valun-Warranty` Verification:**
   Verifies the `280`-char `X-Valun-Warranty` 2-of-3 FROST Schnorr signature, vault binding, Slot 3 predicate pin, and `720`-block rolling blast-radius bounds; then verifies all 7 NIZK equations of `slot4BlindCredit` bound to `verifier_context(agentRegistry:agentId)` plus every binary Scorex `BatchAVLProver` lookup proof against `avlRootDigest33Hex` (`W_d != V`), rendering a green/red cryptographic receipt with sub-millisecond `performance.now()` latency telemetry.
