# Draft Technical Contribution for `celaut-project/nodo#711` & `#265`

> **STATUS:** LIVE on GitHub at `https://github.com/celaut-project/nodo/issues/711#issuecomment-7665498889` (2026-12-13, backed by `integrations/celaut/verify_r5_sigmaprop_ergo6.py`).

**Target:** Follow-up technical drop-in on `https://github.com/celaut-project/nodo/issues/711` (and `#265` Basis metering)

---

Following up on the prepaid channel vs. Basis side-by-side design — we implemented, compiled, and executed both adapters against Ergo `6.0.8` (`treeVersion = 1`) with strict cross-adapter isolation and `20 / 20` deterministic golden test vectors (MIT licensed, zero runtime dependencies):

### 1. Prepaid Channel Covenant (`contracts/v03c_prepaid_channel.es`, `310 B` ErgoTree)
Addresses the two concrete edge cases from `#711`:
- **EIP-4 `boxId == tokenId` Aliasing:** Signs over a 33-byte typed `ChannelRef33 = 0x04 || SELF.id` (vs `0x02 || trackerNftId` for Basis), so a Basis note and a prepaid channel voucher can never collide even when a genesis box ID equals a token ID.
- **Third-Party Stale-Voucher Griefing:** The voucher claim branch enforces `... && proveDlog(payee)` so an adversary observing an earlier voucher cannot broadcast a stale lower-value claim on the payee's behalf.
- **Ergo `6.0.8` Sigma VM & Full-Chain Mined Receipts (`contracts/ERGO6_CHAIN_PROOFS.json`):**
  - Valid payee voucher claim: `ProveDlog(payee)` at **`cost = 469`**; full mined Ergo `6.0.8` devnet tx `657ea5b9adb0fd9e...` (`509 B`, real `56 B` Sigma proofs, exact payer remainder returned)
  - Third-party stale-voucher griefing (missing `proveDlog(payee)`) & forged voucher amount: rejected by Ergo `6.0.8` (`HTTP 400`, `UnprovenSchnorr` / `Script reduced to false`, VM `cost = 432`)
  - Post-expiry payer refund (`HEIGHT >= expiryHeight`): `ProveDlog(payer)` at **`cost = 45`**; full mined tx `51ceeebd9d03fafd...` (`255 B`)

### 2. Side-by-Side Reference Adapters + `20 / 20` Golden Vectors
- `basis_credit_v1` (`#265`): Exact integer rational MU metering `charge(M) = (M * price_num) // price_den`, monotonic counter/epoch checks, idempotent duplicate readings, and restart snapshot recovery.
- `ergo_prepaid_v1` (`#711`): Capacity & expiry bounds, single-spend enforcement, and ErgoScript-compatible Strong Fiat-Shamir Schnorr (`z[0] < 0x80` and `e[0] < 0x80`).
- **Cross-Adapter Rejection Proof (`F17–F20`):** Channel vouchers are deterministically rejected by `basis_credit_v1` and Basis notes are rejected by `ergo_prepaid_v1`, including raw-signature replay under identical 32-byte IDs.

### 3. Direct Technical Notes on `@0xf965`'s Open Questions (`2026-12-12`)
1. **`R5: SigmaProp` with multisig / threshold + context-reading impossibility:**
   - Ergo registers store evaluated **constants** (`SigmaPropConstant` wrapping `SigmaBoolean`), not AST expressions. A `2-of-2` `CAND` or `2-of-3` `CTHRESHOLD` (`atLeast`) serializes cleanly into `R5[SigmaProp]` for both the claim path and 1-line cooperative close (`proveDlog(payer) && payeeProp`), and a context-reading script (`HEIGHT`, `OUTPUTS`, `CONTEXT`) is **structurally unrepresentable** in a `SigmaProp` register constant.
2. **Unread deposit-token register (`R7`) cost & min-box-value impact:**
   - **Sigma execution cost:** `+0` (Ergo only charges register lookup/deserialization when the script accesses `SELF.R7`).
   - **Minimum box value (`360 nanoERG/byte` mainnet parameter):** A 32-byte `Coll[Byte]` constant (`0x0e || 0x20 || 32B`) adds `34 B` to serialized box size -> `+12,240 nanoERG` (`0.00001224 ERG`) minimum box value overhead.
3. **When Basis / cycle clearing comes off hold:**
   - Whenever you revisit shared reserves + cycle clearing, `contracts/v03r_anti_omission_reserve.es` (`869 B`, `treeVersion = 1`) solves both the upstream `basis.es` omitted-key 2,160-block trap (`dataInputs = []` direct exit mined at `c1cc89680d5c211e...`) and 3-reserve atomic multilateral cycle clearing with `0` ERG moved (`b20917a1208b9d4e...`).

### Reproduce in 10 Seconds
```bash
git clone https://github.com/fitzss/valun-core && cd valun-core
python integrations/celaut/export_golden_vectors.py   # verifies 20/20 vectors
python contracts/verify_ergo6_vm.py                   # executes V03C on Ergo 6.0.8 VM
```

Artifacts live in `integrations/celaut/` (`README.md`, `export_golden_vectors.py`, `celaut_265_711_golden_vectors.json`) and `contracts/v03c_prepaid_channel.es`. Feel free to lift the `.es` contract or the 20 JSON vectors straight into `nodo` tests.
