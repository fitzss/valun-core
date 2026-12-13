# Draft Technical Contribution for `celaut-project/nodo#711` & `#265`

> **STATUS:** Staged locally for Fitz's manual review & posting. Zero external posts sent automatically.

**Target:** Follow-up technical drop-in on `https://github.com/celaut-project/nodo/issues/711` (and `#265` Basis metering)

---

Following up on the prepaid channel vs. Basis side-by-side design — we implemented, compiled, and executed both adapters against Ergo `6.0.8` (`treeVersion = 1`) with strict cross-adapter isolation and `20 / 20` deterministic golden test vectors (MIT licensed, zero runtime dependencies):

### 1. Prepaid Channel Covenant (`contracts/v03c_prepaid_channel.es`, `310 B` ErgoTree)
Addresses the two concrete edge cases from `#711`:
- **EIP-4 `boxId == tokenId` Aliasing:** Signs over a 33-byte typed `ChannelRef33 = 0x04 || SELF.id` (vs `0x02 || trackerNftId` for Basis), so a Basis note and a prepaid channel voucher can never collide even when a genesis box ID equals a token ID.
- **Third-Party Stale-Voucher Griefing:** The voucher claim branch enforces `... && proveDlog(payee)` so an adversary observing an earlier voucher cannot broadcast a stale lower-value claim on the payee's behalf.
- **Ergo `6.0.8` Sigma VM Measurements (`/script/executeWithContext`):**
  - Valid payee voucher claim: `ProveDlog(payee)` at **`cost = 469`**
  - 1-byte tampered payer Schnorr signature: rejected (`TrivialProp(False)`, **`cost = 432`**)
  - Post-expiry payer refund (`HEIGHT >= expiryHeight`): `ProveDlog(payer)` at **`cost = 45`**

### 2. Side-by-Side Reference Adapters + `20 / 20` Golden Vectors
- `basis_credit_v1` (`#265`): Exact integer rational MU metering `charge(M) = (M * price_num) // price_den`, monotonic counter/epoch checks, idempotent duplicate readings, and restart snapshot recovery.
- `ergo_prepaid_v1` (`#711`): Capacity & expiry bounds, single-spend enforcement, and ErgoScript-compatible Strong Fiat-Shamir Schnorr (`z[0] < 0x80` and `e[0] < 0x80`).
- **Cross-Adapter Rejection Proof (`F17–F20`):** Channel vouchers are deterministically rejected by `basis_credit_v1` and Basis notes are rejected by `ergo_prepaid_v1`, including raw-signature replay under identical 32-byte IDs.

### Reproduce in 10 Seconds
```bash
git clone https://github.com/fitzss/valun-core && cd valun-core
python integrations/celaut/export_golden_vectors.py   # verifies 20/20 vectors
python contracts/verify_ergo6_vm.py                   # executes V03C on Ergo 6.0.8 VM
```

Artifacts live in `integrations/celaut/` (`README.md`, `export_golden_vectors.py`, `celaut_265_711_golden_vectors.json`) and `contracts/v03c_prepaid_channel.es`. Feel free to lift the `.es` contract or the 20 JSON vectors straight into `nodo` tests.
