# x402 V2 `"valun-netted"` Scheme & Google AP2 SD-JWT Bridge Specification

- **Status:** Implemented (`valun_core.x402_netted`, `valun_core.ap2_bridge`)
- **Wire Versions:** Linux Foundation `x402` V2 (`x402Version: 2`), RFC 9901 SD-JWT, Google AP2 Payment Mandates (`mandate.payment.1`, `mandate.payment.open.1`)
- **Covenant ABI:** Valun V20 `v20_microkernel_vault.es`, Sidecar Slot 3 (`v20_mod_predicate_claim.es`), Predicate 1 (`pred_agent_mandate_breach.es`, BLAKE2b-256 `7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4`), Sidecar Slot 4 (`v20_credit_tier_verifier.es`)
- **Runtime Dependencies:** Zero third-party Python packages (Python 3.12+ standard library only)

---

## 1. Overview & Protocol Flow

The `"valun-netted"` x402 V2 scheme lets autonomous AI agents and merchants settle HTTP 402 API calls off-chain as signed mutual-credit vouchers backed by threshold-signed `ValunBearerWarrant` surety and verified Google AP2 SD-JWT payment mandates:

1. **Happy Path (0 L1 TXs, `$0` L1 gas):** Client sends an HTTP request -> server returns `402 Payment Required` with `PAYMENT-REQUIRED` -> client signs a URL-, method-, amount-, and expiry-bound voucher + 97-byte `pred_agent_mandate_breach.es` spend receipt -> client retries with `PAYMENT-SIGNATURE` and `X-Valun-Warranty` -> server records the obligation into a single-asset `MultilateralNettingBook` (backed by Valun's V07 exact canonical cycle-netting engine `valun_core.clearing`) and responds `200 OK` with `PAYMENT-RESPONSE`.
2. **Multilateral Netting (0 L1 TXs, `$0` L1 gas):** Circular obligations (e.g., `A -> B -> C -> A`) cancel via iterative Tarjan SCC decomposition and exact integer primal-dual min-cost circulation (`solve_canonical_circulation`). Only net residuals require external settlement.
3. **Instant Zero-Committee Breach Escalation (L1 Slot 3 Slash):** If an agent overruns its AP2 mandate `max_amount` across `k in 2..4` strictly ascending sequence numbers (`capBreach`) or signs conflicting receipts for the same `seq` (`equivBreach`), the server deterministically constructs the `pred_agent_mandate_breach.es` witness and Sidecar Slot 3 Branch A slashing transaction verified directly by unmodified `ergo-6.0.8.jar`.

> **Evidence Honesty:** An accepted off-chain `valun-netted` voucher or `PAYMENT-RESPONSE` with `l1Transactions: 0` is a signed mutual-credit obligation backed by a surety warrant — **not** an observed Bitcoin or Lightning settlement. Real-BTC mainnet settlement remains fail-closed under `MainnetActivationBlockedError` (`valun_core.taproot_adaptor.assert_btc_network_allowed`).

---

## 2. Encoding & Parsing Rules

- **`PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`:** Canonical RFC 4648 **standard Base64** (ASCII, padded with `=`) encoding compact UTF-8 JSON (`separators=(",", ":")`, `sort_keys=True`, `allow_nan=False`). Decoders enforce `validate=True`, a 64 KiB cap, and reject duplicate JSON keys as well as `NaN`/`Infinity`.
- **AP2 SD-JWT & Disclosures:** RFC 4648 §5 **unpadded Base64url** segments separated by `~`. Decoders reject non-canonical padding, non-base64url characters, duplicate JSON keys, and `NaN`/`Infinity`.
- **`X-Valun-Warranty`:** Unpadded Base64url encoding of the exact 210-byte `ValunBearerWarrant` (`vault_nft_id[32] || body113[113] || frost_signature[65]`, **280** Base64url characters).
- **Amounts:** In `x402` V2 JSON objects, `amount` is a canonical positive base-10 integer **string** matching `^[1-9][0-9]*$` (no floats, no leading zeros, no signs).
- **URL Normalization:** Scheme and host lowercased, default port (`80`/`443`) omitted, fragment stripped, empty path normalized to `/`, exact path and query string preserved.

---

## 3. HTTP Wire Headers

### 3.1 Server `402` Challenge: `PAYMENT-REQUIRED`

Returned when a protected endpoint is requested without `PAYMENT-SIGNATURE` (and also re-issued alongside `PAYMENT-RESPONSE` on retryable `402` validation failures):

```json
{
  "x402Version": 2,
  "error": "Payment Required",
  "resource": {
    "url": "http://127.0.0.1:8080/v1/infer",
    "description": "Paid inference endpoint",
    "mimeType": "application/json"
  },
  "accepts": [
    {
      "scheme": "valun-netted",
      "network": "valun:btc-spv-ergo-v20",
      "amount": "1000000",
      "asset": "BTC-SAT",
      "payTo": "agent-b",
      "maxTimeoutSeconds": 60,
      "extra": {
        "vaultId": "<64-hex vault NFT ID>",
        "slot3PredicateHash": "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4",
        "creditTierRequired": 0,
        "warrantyRequired": true,
        "quoteId": "<64-hex server HMAC-SHA256 quote ID>",
        "merchantId16": "<32-hex merchant identifier>",
        "expiresAt": 1797500060,
        "method": "POST",
        "latticeScale": 1
      }
    }
  ]
}
```

Required `extra` keys: `vaultId`, `slot3PredicateHash`, `creditTierRequired`, `warrantyRequired` (default `true`). Additional scheme-binding `extra` keys: `quoteId` (single-use server HMAC-SHA256 quote token), `merchantId16` (default `BLAKE2b256("valun/x402/merchant/1:" || utf8(payTo))[:16]`), `expiresAt` (UNIX seconds), `method` (uppercase HTTP method), and `latticeScale` (positive integer converting asset units into Ergo's 100,000-nanoERG Slot 3 lattice).

### 3.2 Client Retry: `PAYMENT-SIGNATURE` + `X-Valun-Warranty`

```json
{
  "x402Version": 2,
  "scheme": "valun-netted",
  "network": "valun:btc-spv-ergo-v20",
  "resource": { "...": "copied from PAYMENT-REQUIRED" },
  "accepted": { "...": "chosen entry from accepts[]" },
  "payload": {
    "voucher": {
      "version": 2,
      "quoteId": "<64-hex>",
      "method": "POST",
      "url": "http://127.0.0.1:8080/v1/infer",
      "amount": "1000000",
      "asset": "BTC-SAT",
      "payTo": "agent-b",
      "payer": "<66-hex compressed secp256k1 agentPk>",
      "nonce": "<unique hex nonce>",
      "seq": 1,
      "issuedAt": 1797500000,
      "expiresAt": 1797500060,
      "vaultId": "<64-hex>",
      "mandateId": "<32-hex mandateId16>",
      "merchantId16": "<32-hex>",
      "receipt97Hex": "<194-hex 97-byte pred_agent_mandate_breach receipt>",
      "signatureHex": "<130-hex 65-byte ErgoScript Schnorr signature>"
    },
    "warranty": "<optional copy of X-Valun-Warranty 280-char b64url>",
    "ap2Mandate": "<optional compact AP2 ES256 SD-JWT>",
    "creditProof149": "<optional unpadded b64url of 149-byte Slot 4 proof>"
  }
}
```

- **Header Pairing:** Clients send `X-Valun-Warranty: <280-char b64url>` as an HTTP header and may also include the identical string in `payload.warranty`. If both are present and differ, the server rejects with `warranty_header_mismatch`.
- **Canonical Voucher Signing Digest (`signatureHex`):**
  Let `F(s) = u32_be(len(utf8(s))) || utf8(s)`. The agent signs (with hedged ErgoScript Schnorr, `0 < e, z < 2^255`):
  ```text
  msg = BLAKE2b256(
      "valun/x402-netted/voucher/2:"
      || F(version) || F(quoteId) || F(upper(method)) || F(normalize(url))
      || F(amount) || F(asset) || F(payTo) || F(lower(payer))
      || F(nonce) || F(seq) || F(issuedAt) || F(expiresAt)
      || F(lower(vaultId)) || F(lower(mandateId)) || F(lower(merchantId16))
      || F(lower(receipt97Hex))
      || SHA256(warranty_or_empty) || SHA256(ap2_or_empty) || SHA256(creditProof_or_empty)
  )
  ```
- **97-Byte `pred_agent_mandate_breach.es` Receipt (`receipt97Hex`):**
  ```text
  receipt97 = u64_be(seq) || u64_be(amount * latticeScale) || merchantId16[16] || sig65[65]
  m         = BLAKE2b256(0x01 || vaultId[32] || agentPk[33] || mandateId16[16]
                         || u64_be(seq) || u64_be(amount * latticeScale) || merchantId16[16])
  ```
  where `sig65 = A[33] || z[32]` is a hedged ErgoScript-compatible Schnorr signature (`e = BLAKE2b256(A || m || agentPk)`, `0 < e, z < 2^255`, `z*G == A + e*agentPk`).
- **Optional 149-Byte Slot 4 Blind Credit Proof (`creditProof149`):**
  Exact `BlindCreditCredential.to_bytes()` layout from `valun_core.zk_credit_bureau`:
  `tier_bucket(u8) || clean_settlement_count(u32) || default_epoch_bitmap(u64) || expiry_height(u32) || cohort_index(u16) || beta_blind(32B) || b_leaf(33B) || frost_signature65(65B)` (19 + 32 + 33 + 65 = 149 B).
  Verified against the 2-of-3 FROST credit bureau key over `"valun/v20/zk-credit/leaf/1" || b_leaf || tier(u8) || expiry(u32)`, plus `tier_bucket <= creditTierRequired`, `current_height <= expiry_height`, and zero trailing slash bits. *(Privacy note: for multi-show unlinkable presentation without exposing `beta_blind`, use `zk_credit_bureau.present_credit_credential` / L1 `v20_credit_tier_verifier.es`.)*

### 3.3 Server Response: `PAYMENT-RESPONSE` (Mandatory on Success AND Error)

`PAYMENT-RESPONSE` is **always** emitted on HTTP `200` after payment settlement **and** on every payment validation, settlement, or breach failure (never omitted).

**HTTP `200 OK`:**
```json
{
  "x402Version": 2,
  "success": true,
  "transaction": "<64-hex voucher tx id>",
  "network": "valun:btc-spv-ergo-v20",
  "payer": "<66-hex compressed secp256k1 agentPk>",
  "nettingBatchId": "pending-epoch-1",
  "warrantyId": "<64-hex warrantId32>",
  "l1Transactions": 0,
  "settlementMode": "offchain-netted"
}
```

**Failure (`402` validation/settlement error, `400` malformed `/verify` or `/settle` body, `409` slashable breach):**
```json
{
  "x402Version": 2,
  "success": false,
  "errorReason": "quote_url_mismatch",
  "errorMessage": "voucher url ... != request url ...",
  "network": "valun:btc-spv-ergo-v20",
  "transaction": "",
  "payer": "<66-hex or empty>",
  "slashTriggered": false
}
```
When `slashTriggered` is `true` (`mandate_cap_breach` or `mandate_nonce_equivocation`), the object additionally includes `breachType` (`"cap_breach"` or `"equivocation"`), `slashPayout` (integer lattice units), `warrantyId`, `breachWitnessDigest`, and (when an L1 builder is attached) `slashingTxId`.

### 3.4 Structured `errorReason` Registry

| `errorReason` | HTTP | Trigger |
|---|---|---|
| `invalid_payment_signature` | 402 / 400 | Bad Base64, invalid JSON, duplicate keys, missing fields |
| `unsupported_x402_version` | 402 | `x402Version != 2` or `voucher.version != 2` |
| `unsupported_scheme` | 402 | `scheme != "valun-netted"` |
| `unsupported_network` | 402 | `network` does not match server's configured network |
| `quote_url_mismatch` | 402 | Normalized voucher or quote URL != request URL |
| `quote_method_mismatch` | 402 | Voucher or quote HTTP method != request method |
| `quote_already_used` | 402 | Single-use `quoteId` already redeemed |
| `quote_expired` | 402 | `now > quote.expiresAt` or `now > voucher.expiresAt` |
| `quote_not_found` | 402 | Unknown `quoteId` (no external requirements provided) |
| `quote_amount_mismatch` | 402 | Amount format invalid or differs from quote/route/receipt |
| `quote_asset_mismatch` | 402 | Asset differs from quote/route |
| `quote_payto_mismatch` | 402 | `payTo` or `merchantId16` differs from server |
| `self_payment_forbidden` | 402 | Resolved payer party equals `payTo` party |
| `missing_warranty` | 402 | `warrantyRequired: true` and no warrant supplied |
| `warranty_header_mismatch` | 402 | `X-Valun-Warranty` header differs from `payload.warranty` |
| `invalid_warranty` | 402 | Malformed 210 B warrant, bad FROST sig, expired, or `subject57` mismatch |
| `invalid_ap2_mandate` | 402 | Bad ES256 signature, unsupported `vct`, malformed claims, or key mismatch |
| `invalid_ap2_disclosure_hash` | 402 | Tampered/unmatched/duplicate SD-JWT disclosure or bad `_sd` hash |
| `ap2_mandate_expired` | 402 | `now > expires_at` (or `exp`) or `now < nbf` |
| `ap2_merchant_not_allowed` | 402 | `payTo` not authorized by mandate's `merchant_allowlist` |
| `ap2_currency_mismatch` | 402 | Mandate `currency` != voucher `asset` |
| `ap2_amount_exceeds_cap` | 402 | Exceeds `per_tx_max_amount` or single-receipt cap overrun (`k < 2`) |
| `invalid_credit_proof` | 402 | Missing/malformed/expired 149 B proof or invalid FROST signature |
| `insufficient_credit_tier` | 402 | `tier_bucket > creditTierRequired` or trailing slash bit set |
| `invalid_voucher_signature` | 402 | Bad Schnorr signature on canonical voucher digest |
| `invalid_receipt_signature` | 402 | Bad 97 B receipt length, `seq` mismatch, or Schnorr signature |
| `nonce_replay` | 402 | Identical `(seq, amount, merchantId16)` replayed on a new quote |
| `mandate_nonce_equivocation` | 409 | Same `seq` signed with differing `amount` or `merchantId16` (slashable) |
| `mandate_cap_breach` | 409 | `k in 2..4` valid receipts exceed `spendCap` (slashable) |
| `settlement_failed` | 402 | Underlying clearing book rejected the obligation |

### 3.5 Facilitator-Free Local `/verify` and `/settle` Endpoints

`X402NettedServer` exposes local `POST /verify` and `POST /settle` endpoints accepting JSON:
```json
{
  "x402Version": 2,
  "paymentHeader": "<base64 PAYMENT-SIGNATURE>",
  "paymentRequirements": { "...": "optional accept entry" },
  "warrantyHeader": "<optional X-Valun-Warranty>",
  "url": "http://127.0.0.1:8080/v1/infer",
  "method": "POST"
}
```
(`/verify` also accepts an already-decoded `paymentPayload` object and performs zero state mutation; `/settle` atomically burns the quote/nonce, triggers breach escalation on cap overrun or equivocation, or appends to `MultilateralNettingBook`.) Both endpoints always include the `PAYMENT-RESPONSE` header.

---

## 4. Google AP2 SD-JWT Mandate Bridge

### 4.1 Supported Mandate Types (`vct`)

- **`mandate.payment.1` (Closed Mandate):** MUST supply a non-empty `merchant_allowlist` containing no wildcard `"*"` entries.
- **`mandate.payment.open.1` (Open / Standing Mandate):** `merchant_allowlist` is optional; if omitted, empty, or containing `"*"`, any merchant is authorized. May optionally enforce `per_tx_max_amount`.

### 4.2 Cryptographic Verification

- **JWS:** Protected header MUST have `alg == "ES256"` and (if present) `typ` in `{"dc+sd-jwt", "vc+sd-jwt", "ap2+sd-jwt", "sd-jwt"}`. Signature MUST be 64-byte IEEE P1363 raw `r || s` over NIST P-256 (`secp256r1`), verified with `valun_core.three_vendor_dkg.ECPublicKey.verify_ecdsa_raw`. Issuance uses hedged ECDSA nonces (`hedged_nonce_scalar` + `os.urandom(32)`).
- **Selective Disclosure:** `_sd_alg` defaults to `"sha-256"` (only `"sha-256"` accepted). Every supplied disclosure `[salt, name, value]` is decoded strictly, hashed as `b64url(SHA256(ascii(disclosure)))`, and MUST match an unused digest inside `_sd` (supporting nested objects up to depth 12). Unmatched disclosures, duplicate digests, and claim-name collisions fail closed with `invalid_ap2_disclosure_hash`.
- **Optional Key Binding (`kb+jwt`):** If present (or required), verified with `ES256` against `cnf.jwk`, checking `typ == "kb+jwt"`, `sd_hash == b64url(SHA256(sd_jwt_without_kb))`, and optional `aud`/`nonce`.

### 4.3 Canonical Binding to `pred_agent_mandate_breach.es`

```text
mandateId16 = BLAKE2b256(
    "valun/ap2/mandate-id16/1:"
    || F(vct) || F(iss) || F(mandate_id) || F(currency)
    || u64_be(max_amount) || u64_be(expires_at)
    || F(concat(F(m) for m in sorted(unique(merchant_allowlist))))
)[:16]

subject57   = agentPk[33] || mandateId16[16] || u64_be(max_amount * latticeScale)
warrantId32 = BLAKE2b256(vaultNftId[32] || claimantPk[33] || subject57[57])
```

The 2-of-3 FaFROST (`surety_kernel.FrostQuorum`) or 2-of-3 blind threshold (`blind_warrant.EnclaveWarrantSigner`, `ROLE_WARRANT = 0x03`) quorum signs `ValunBearerWarrant` over `"valun-warrant/1" || vaultNftId || body113` (zero ErgoTree delta on `v20_mod_predicate_claim.es`).

### 4.4 Lattice Alignment & Slashing Witness

Sidecar Slot 3 (`v20_mod_predicate_claim.es:73-74`) enforces `payout >= 100,000` and `payout % 100,000 == 0` nanoERG. For `asset == "BTC-SAT"`, set `latticeScale = 100_000` (1 sat = 1 lattice unit of 100,000 nanoERG) or price in multiples of `100_000` with `latticeScale = 1`. Breach payouts are clamped to `min(overrun, warrant.payout_cap)` and floored to a multiple of `100,000`.

- **`cap_breach`:** `k in 2..4` verified receipts with strictly ascending `seq` and `sum(amts) > spendCap`, `payout <= sum(amts) - spendCap`.
- **`equivocation`:** `k == 2` verified receipts with `seq_0 == seq_1` and `(amt_0 != amt_1 or merchantId16_0 != merchantId16_1)`, `payout <= max(amt_0, amt_1)`.

---

## 5. Multilateral Netting & Mainnet Gate

- **Clearing:** `MultilateralNettingBook.clear_batch()` delegates to `valun_core.clearing.build_clearing_proposal()` (single-asset, strictly rejecting mixed assets and self-owed edges). Compression ratio is `(gross_amount - residual_amount) / gross_amount`.
- **Mainnet Gate:** `assert_x402_network_allowed()` calls `valun_core.taproot_adaptor.assert_btc_network_allowed()`. Allowed `btc_network` values are `"offline"`, `"regtest"`, and `"signet"`. `"mainnet"`, unknown values, or x402 network strings containing `"mainnet"` or the Bitcoin mainnet BIP-122 genesis (`bip122:000000000019d6689c085ae165831e93`) raise `MainnetActivationBlockedError` unless a pinned `_READINESS_KEY` verifies a `ReadinessAttestation`.
