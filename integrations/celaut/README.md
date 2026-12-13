# Celaut `#265` (`basis_credit_v1`) & `#711` (`ergo_prepaid_v1`) Reference Integration Packet

Standalone, neutral, zero-external-dependency reference specification and 20-vector cryptographic test suite for integrating two strictly separated Ergo payment adapters in Celaut / Nodo:

- **Celaut `#265` (`basis_credit_v1`)**: Tracker-based circulating Basis credit notes (`BasisCreditAdapter` / `BasisCreditNote`), compatible with upstream 80-byte `basis-tracker` Schnorr messages.
- **Celaut `#711` (`ergo_prepaid_v1`)**: Bilateral single-spend prepaid Ergo collateral channels (`ErgoPrepaidChannelAdapter` / `PrepaidChannelVoucher` / `ChannelRedemptionClaim`) backed by the compiled `V03C` ErgoScript covenant (`contracts/v03c_prepaid_channel.es`).

## 1. Strict Cross-Adapter Separation (EIP-4 `boxId == tokenId` Safety)

On Ergo, EIP-4 token issuance derives a newly minted token ID from the first input box ID. A `tracker_nft_id` and a prepaid channel `opening_box_id` can therefore share identical 32-byte raw digests. Both adapters enforce two independent layers of cryptographic separation:

1. **33-Byte Typed References (`TypedRef33`)**:
   - `basis_credit_v1`: `0x02 || tracker_nft_id` (`RefKind.TRACKER`)
   - `ergo_prepaid_v1`: `0x04 || opening_box_id` (`RefKind.CHANNEL`)
2. **Disjoint RFC 8949 CBOR Domain Tags** (`BLAKE2b256(UTF8(tag) || 0x00 || CBOR(payload))`):
   - `"valun/celaut/basis-credit/v1"` — `#265` cumulative Basis credit note
   - `"valun/celaut/ergo-prepaid/v1"` — `#711` cumulative prepaid channel voucher
   - `"valun/celaut/ergo-prepaid-redeem/v1"` — `#711` payee-signed unilateral redemption claim
   - `"valun/celaut/ergo-prepaid-refund/v1"` — `#711` post-expiry payer collateral refund

Even when `tracker_nft_id == channel_box_id` (tested explicitly in golden vectors `F18`, `F19`, and `F20`), cross-adapter instruments and replayed 65-byte Schnorr signatures are deterministically rejected in both directions.

## 2. Exact Integer Rational MU Compute Metering

Both adapters meter compute work (`MU`) using identical float-free integer floor arithmetic:

$$\text{charge}(M) = \left\lfloor \frac{M \cdot p}{q} \right\rfloor, \qquad \Delta = \text{charge}(M_{\text{new}}) - \text{charge}(M_{\text{old}})$$

- Monotonic `session_epoch`, `cumulative_mu`, and `cumulative_charge` are enforced on every update.
- Duplicate readings (`M_new == M_old`) are idempotent (`delta == 0`).
- Durable `MeterSnapshot(session_epoch, cumulative_mu, cumulative_charge)` enables crash/restart recovery without permitting rollback replay (`F10`).

## 3. ErgoScript-Compatible Strong Fiat-Shamir Schnorr Signatures

All 65-byte signatures (`A33 || z32`, compressed 33-byte secp256k1 pubkeys) use challenge `e = BLAKE2b256(A33 || message || pubkey33)` and enforce `z[0] < 0x80` **and** `e[0] < 0x80` so ErgoScript's signed two's-complement `byteArrayToBigInt` never produces a negative exponent on-chain.

## 4. Compiled `V03C` Covenant (`ergo-6.0.8`)

From `contracts/COMPILED_MANIFEST.json`:

- **Source:** `contracts/v03c_prepaid_channel.es`
- **Source SHA-256:** `931d257cf3def3dd6cf4de79f1fc990a3e4e182d6f6da305070c9d9347b7c332`
- **ErgoTree Size:** `310` bytes
- **ErgoTree BLAKE2b-256:** `cb1b0f31c5f417a114c656a1baddac772733bf8b933df188a029f39cd163bb2f`
- **Anti-Griefing Rule:** Voucher redemption requires BOTH a valid payer Schnorr voucher AND `proveDlog(payee)` (`F16`), blocking third-party or payer stale-voucher griefing before `expiry_height`.

## 5. Golden Test Vector Matrix (`F01..F20`)

All 20 canonical JSON/CBOR/hex vectors are stored in `celaut_265_711_golden_vectors.json`:

| ID | Issue | Adapter | Coverage |
|---|---|---|---|
| `F01` | `#265` | `basis_credit_v1` | Rational MU metering (`7/3`) + 80-byte upstream Basis Schnorr signature |
| `F02` | `#265` | `basis_credit_v1` | Idempotent duplicate reading yields `delta == 0` |
| `F03` | `#265` | `basis_credit_v1` | Decreasing `cumulative_mu` rejected |
| `F04` | `#265` | `basis_credit_v1` | Metering mismatch `cumulative_debt != floor(M * p / q)` rejected |
| `F05` | `#265` | `basis_credit_v1` | Stale `session_epoch` rollback rejected |
| `F06` | `#265` | `basis_credit_v1` | Peer `credit_limit` ceiling enforced |
| `F07` | `#265` | `basis_credit_v1` | Mismatched `tracker_ref` rejected |
| `F08` | `#265` | `basis_credit_v1` | Forged attacker Schnorr signature rejected |
| `F09` | `#265` | `basis_credit_v1` | Cross-network replay (`ergo-testnet` -> `ergo-mainnet`) rejected |
| `F10` | `#265` | `basis_credit_v1` | Durable `MeterSnapshot` restart recovery blocks stale MU replay |
| `F11` | `#711` | `ergo_prepaid_v1` | Rational MU vouchers + terminal payee-signed redemption (`payout`, `change`) |
| `F12` | `#711` | `ergo_prepaid_v1` | Idempotent duplicate voucher yields `delta == 0` |
| `F13` | `#711` | `ergo_prepaid_v1` | Prepaid channel collateral `capacity` ceiling enforced |
| `F14` | `#711` | `ergo_prepaid_v1` | Decreasing `cumulative_mu` and stale `session_epoch` rejected |
| `F15` | `#711` | `ergo_prepaid_v1` | Strict `expiry_height` boundary: redeem `< expiry`, refund `>= expiry` |
| `F16` | `#711` | `ergo_prepaid_v1` | `V03C` stale-voucher griefing blocked by mandatory `proveDlog(payee)` |
| `F17` | `#711` | `ergo_prepaid_v1` | Terminal single-spend blocks double-redeem and post-close refund |
| `F18` | `#265/#711` | `cross_adapter` | `PrepaidChannelVoucher` rejected by `BasisCreditAdapter` (identical raw 32B ID) |
| `F19` | `#265/#711` | `cross_adapter` | `BasisCreditNote` rejected by `ErgoPrepaidChannelAdapter` (identical raw 32B ID) |
| `F20` | `#265/#711` | `cross_adapter` | Raw 65-byte Schnorr signature replay rejected in both directions (identical raw 32B ID) |

## 6. Regenerate & Independently Verify

```bash
# Regenerate celaut_265_711_golden_vectors.json and replay-verify all 20/20 vectors
python integrations/celaut/export_golden_vectors.py

# Verify existing JSON vectors without modifying disk
python integrations/celaut/export_golden_vectors.py --verify-only
```
