# ADR-001: Valun Sovereign Free-Banking Canonical Baseline (`valun-core v0.1`)

- **Status:** Accepted & Frozen (`Wave 127`)
- **License:** MIT (all original Valun code, ErgoScript contracts, specifications, and test vectors)
- **Scope:** Canonical wire formats, cryptography, denomination staging, Ergo covenant boundaries, tracker misconduct proofs (`FP-01..FP-05`), and founder-offline neutrality invariants (`N01–N15`).

## 1. Constitutional Neutrality Invariants (`N01–N15`, Release Blockers)

Valun is state-independent, founder-offline digital free-banking infrastructure:

$$\text{Capabilities}(N \setminus F) = \text{Capabilities}(N), \qquad \text{FinancialPrivileges}(F) = \emptyset$$

- **Zero native Valun token**, zero governance DAO, zero protocol fees/royalties/rebates (`N03`, `N09`, `N11`).
- **Zero founder custody, signing keys, recovery overrides, or mandatory DNS/API/relay/oracle dependencies** (`N01`, `N02`, `N05`).
- **Zero compulsory par, zero central clearing authority, zero centralized credit scores** (`N04`, `N07`, `N08`).
- **Strict `RESEARCH` vs. `LIVE` separation:** separate keys, manifests, and namespaces; demo balances are never convertible to real obligations.
- **No fake cross-rail atomicity:** Ergo and Bitcoin Lightning maintain strictly segregated native accounting books.

## 2. Canonical Wire Encoding, Domain Separation & Typed IDs

1. **Core Commercial Objects (`Order`, `Delivery`, `Facility`, `Receipt`, `NoteTerms`, `ClearingRound`, `FaultProof`):**
   - **Deterministic RFC 8949 CBOR** (canonical key ordering, minimal integer widths, no indefinite lengths, no floats, reject duplicate keys).
   - **Domain-separated BLAKE2b-256 commitments:** `H_tag(x) = BLAKE2b256(UTF8(tag) || 0x00 || CBOR(x))`.
   - **Exact integer arithmetic:** unsigned 64-bit atomic units (`<= 2^63 - 1`), checked `u128`/`i128` intermediates, floor rounding unless rounding risk/discount up.
   - **33-byte typed references** (preventing EIP-4 `boxId == tokenId` aliasing):
     - `0x01` `BoxRef33`
     - `0x02` `TrackerRef33`
     - `0x03` `ReserveRef33`
     - `0x04` `ChannelRef33`
     - `0x05` `AssetRef33`
     - `0x06` `ReceiptRef33`
2. **Agent MCP Stdio (`valun-bank/1`) & Upstream Basis HTTP Routes:**
   - **RFC 8785 JCS JSON** at the human/agent stdio boundary (`<= 64 KiB`, closed schemas, integer amounts as decimal strings) and on upstream `basis-tracker` HTTP compatibility routes.
   - **SHA-256** is reserved strictly for Bitcoin Lightning BOLT11 payment/description hashes, HTLC preimages, and `valun-bank/1` MCP envelopes.

## 3. Unified Cryptography & 5-Key Isolation

- **5 strictly separated key roles:** `K_owner` (offline mandate authority), `K_bank` (isolated online policy signer), `K_peer` (transport), `K_ergo` (Ergo spending), `K_ln` (Lightning node).
- **Strong Fiat-Shamir Schnorr (Basis & ErgoScript byte-compatible):**
  - 33-byte compressed secp256k1 public keys (`0x02` / `0x03`).
  - 65-byte signatures `A33 || z32` with challenge `e = BLAKE2b256(A33 || message || pubkey33)` and verification `g^z == A * X^e`.
  - **Signed-`BigInt` contract compatibility invariant:** Deterministic nonce retry enforces **both** `z[0] < 0x80` AND `e[0] < 0x80` so ErgoScript's signed two's-complement `byteArrayToBigInt` never produces a negative exponent on-chain.

## 4. Denomination Staging & Mainnet `USE` Blocker

Assets are identified strictly by `(network, asset_id, decimals)` — tickers carry zero authority.

| Stage | Unit | Status | Activation Gate |
|---|---|---|---|
| **Stage 1** | **Native `ERG` (`nanoERG`, 9 dec)** | **Active** | Direct Ergo mainnet/local node verification |
| **Stage 2** | **Bitcoin Lightning `sats` (`msat`)** | **Active** | Fixed-amount single-path BOLT11 / Hold Invoice, `list_accepted_htlcs`, MPP disabled |
| **Stage 3** | **`MU[class]` GPU-second forwards** | **Active (Delivery-gated)** | Pinned `SHA256(CBOR(spec))`, `<= 80%` overlapping capacity sold; excluded from real-bill pool until delivered |
| **Stage 4** | **`USE` Stablecoin** | **DISABLED (`limit = 0`)** | **Blocked** until local full-node EIP-4 `R6` resolves 3- vs. 6-decimal (`1,000x`) discrepancy on candidate ID `a55b8735...92669`, Dexy/USE liveness resumes, 30-day TWAP dev `<= 1%` / max `<= 3%`, and `>2% / 30m` peg circuit breaker is active |
| **Stage 5** | **Cross-Denom `ERG`-backing-`USE`** | **DISABLED** | `53.28%` stress haircut (`CR_min = 214.05%`) + permissionless 5-block Dutch auction + US counsel clearance (`L06` GENIUS Act, Jan 18, 2027) |

## 5. Ergo Covenants, `basis.es` Boundary & Confirmation Depths

- **Upstream `basis.es` / `basis-token.es` Boundary:** Kept strictly isolated as a read-compatible adapter because upstream's 2,160-block emergency path still unconditionally executes `trackerTree.get(...)` (permanently trapping omitted debts) and derives timeouts from refreshable `tracker.creationInfo._1`, and lacks creditor-signed debt decreases for multilateral clearing.
- **Valun Enforceable Covenants (`contracts/`):**
  - `V03C` (`v03c_prepaid_channel.es`): Bilateral single-spend channel requiring `proveDlog(payee)` on voucher redemption (preventing third-party stale-voucher griefing).
  - `V03R` (`v03r_anti_omission_reserve.es`): Anti-omission shared reserve with immutable `R5` creditor roster, public `R6` cumulative redeemed counters, absolute immutable `R8 = [opening, M, R = M + 6480]`, **short-circuited tracker-free direct claim at `HEIGHT >= M + 2160`**, and atomic cooperative `clear(i, x)` counter advancement.
  - `V09` Acceptance House `FIFO-INTERVAL-1`: Exact principal-interval lot conservation (`U_t + K_t + R_t = C`) across arbitrary splits with zero cap multiplication.
- **Value-Tiered Ergo Confirmations:** `6` blocks (`< $50`), `12` blocks (`$50–$250`), `20–30` blocks (high-value & multilateral clearing discharge).
- **Non-Timeout Lock Safety:** Once a signing intent or clearing preparation signature is released, wall-clock timeout NEVER unlocks the obligation; recovery requires on-chain anchor refresh/spend or confirmed conflict exclusion.

## 6. Canonical Tracker Accountability Registry (`FP-01..FP-05`)

All proofs verify statelessly via `verify_fault(proof) -> VALID_MISCONDUCT | INVALID | INDETERMINATE` and trigger **local quarantine only** (HTTP/network unavailability returns `INDETERMINATE`, never auto-fraud):

- **`FP-01` Equivocation:** Two valid signatures from the same witness/tracker on the same `(genesis, epoch, seq/phase)` with distinct roots or incompatible anchor transitions.
- **`FP-02` On-Chain Root Substitution / Unauthorized Mutation:** Confirmed tracker box root differs from certified `CommitmentQC`, or state mutation lacks required debtor signature / creditor reduction consent.
- **`FP-03` Certified Replay Root Mismatch:** Deterministic replay `BuildBasis(Fold(M_{e-1}, J_e))` disagrees with the signed root `R_e`.
- **`FP-04` Admitted Key Omission / Under-Credit:** Valid `AdmissionQC` + inclusion path proves an admitted note/increase is absent or under-credited in committed `R_e`.
- **`FP-05` Publication Deadline Miss / False Redemption Accounting:** Confirmed Ergo header at/after epoch deadline `D_e` shows unadvanced tracker box, or claimed redemption exceeds verified on-chain payout.
