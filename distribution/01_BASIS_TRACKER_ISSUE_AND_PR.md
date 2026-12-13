# Draft Issue / Technical Proposal for `BetterMoneyLabs/basis-tracker`

> **STATUS:** LIVE on GitHub at `https://github.com/BetterMoneyLabs/basis-tracker/issues/29` (2026-12-13).

**Title:** `contract/basis.es`: 2,160-block emergency exit still traps omitted keys (reproducible Ergo 6.0.8 VM proof) + `869 B` `V03R` reserve covenant adding tracker-free exit & atomic `clear(i, x)`

---

### Summary (Code & Ergo `6.0.8` Sigma VM Measurements Only)

While building a Basis-compatible clearing/underwriting stack against `contract/basis.es` (rev `43e2173`), we verified two concrete structural limits directly on an offline Ergo `6.0.8` Sigma VM (`/script/p2sAddress` + `/script/executeWithContext`):

1. **2,160-Block Emergency Exit Cannot Rescue Omitted Keys or a Vanished Tracker (`basis.es:273, 300-303, 337-338`):**
   - Even when `HEIGHT > tracker.creationInfo._1 + 2160` and context var `#6` (tracker signature) is empty (`b""`), `basis.es` still unconditionally executes:
     ```scala
     val tracker = CONTEXT.dataInputs(0)
     ...
     val trackerDebtBytes = trackerTree.get(key, trackerLookupProof).get
     ```
   - If a tracker omits a creditor's key from its `R5` AVL+ commitment, no valid lookup proof exists and redemption fails permanently at runtime. If the tracker box is absent (`dataInputs = []`), `CONTEXT.dataInputs(0)` throws `Index 0 out of bounds for length 0`.
   - Separately, because `enoughTimeSpent` derives from `tracker.creationInfo._1`, any tracker that refreshes its box every `< 2,160` blocks resets the emergency clock indefinitely.

2. **Multilateral Clearing / Creditor-Signed Debt Reduction (`basis.es:73-76`):**
   - Upstream comments explicitly note that per-creditor cumulative totals cannot decrease on-chain (`"a creditor-signed decrease mechanism is future work"`), which blocks atomic multilateral cycle cancellation on shared reserves.

### Proposed Alternative Reserve Profile: `V03R` (`869 B` ErgoTree, `+105 B` vs `basis.es`)

In `contracts/v03r_anti_omission_reserve.es`, we trade unbounded per-reserve creditor cardinality for a bounded immutable roster (`K <= 16` creditors × `41 B` in `R5`, publicly readable redeemed/cleared counters `[p_0..p_{K-1}]` in `R6`, and absolute immutable genesis heights `[opening, M, R = M + 6480]` in `R8`).

This removes the reserve-side AVL+ witness dependency completely, compiles at universal `treeVersion = 1` (vs `treeVersion = 3` for `AvlTree.insertOrUpdate`), and adds two paths:
- **Short-circuited tracker-free direct exit (`HEIGHT >= M + 2160`):** `if (trackerDisabled || HEIGHT >= maturityHeight + 2160) { true } else { /* reads CONTEXT.dataInputs(0) */ }` — creditors redeem with issuer Schnorr sig + public `R6` state even with `dataInputs = []`.
- **Action `#1` atomic cooperative `clear(i, x)`:** `proveDlog(issuer) && proveDlog(creditor)` advances `R6(i)` by `x` (`clearDelta <= slotLimit - prevPaid`, overflow-safe) with `selfOut.value >= SELF.value` (`0` ERG moved), allowing multi-input atomic cycle clearing across distinct reserve boxes in one Ergo tx.

### Live Ergo `6.0.8` Sigma VM Benchmark Table

| Case (Ergo `6.0.8` `/script/executeWithContext`) | Upstream `basis.es` (`764 B`) | `V03R` (`869 B`, `K=16` box `1,917 B`) |
|---|---:|---:|
| Fast path (`HEIGHT < M + 2160`, real Scorex `SerializedAdProof`) | Supported | `ProveDlog(creditor)`, **`cost = 774`** |
| Emergency exit (`HEIGHT >= M + 2160`), **omitted key** | **Trapped (`HTTP 400`)** | `ProveDlog(creditor)`, **`cost = 712`** |
| Emergency exit (`HEIGHT >= M + 2160`), **vanished tracker (`dataInputs = []`)** | **Trapped (`Index 0 out of bounds`)** | `ProveDlog(creditor)`, **`cost = 712`** |
| Atomic cooperative clearing `clear(i, x)` (`0` ERG moved) | Missing (`future work`) | `CAND(issuer, creditor)`, **`cost = 332`** |
| 3-input atomic cycle clearing tx (`A->B, B->C, C->A`) | Missing | **`3/3` inputs verified, total `cost = 1,092`** |
| Signed `Long.MaxValue` overflow attack on `clear` | N/A | Rejected (`TrivialProp(False)`, **`cost = 316`**) |

### Full-Chain Mined Ergo `6.0.8` Consensus Receipts (`contracts/ERGO6_CHAIN_PROOFS.json`, Devnet PoW)
In addition to `/script/executeWithContext`, we executed and mined the entire lifecycle on a real Ergo `6.0.8` full node (`heights 41,854–41,902`, real Sigma `proofBytes`):
- Fast-path claim with pure-Python Scorex `SerializedAdProof` (`dataInputs = 1`): `d65e28a6e119f3c6...` (`1,772 B`)
- Atomic cooperative `clear(i, x)` (`0` ERG moved, `Long.MaxValue` overflow rejected `HTTP 400`): `c100235c4feaca38...` (`1,535 B`)
- Omitted-tracker direct exit (`dataInputs = 0`, real non-zero `trackerRef`, `HEIGHT >= M + 2160`): `c1cc89680d5c211e...` (`1,624 B`)
- 3-reserve atomic multilateral cycle clearing (`A -> B -> C -> A` in 1 tx, `0` ERG moved): `b20917a1208b9d4e...` (`3,975 B`)

### 2-Command Local Reproduction (MIT, Zero External Deps)

```bash
git clone https://github.com/fitzss/valun-core && cd valun-core
python contracts/prove_basis_vs_v03r_ergo6.py
python contracts/verify_ergo6_vm.py
```

Happy to open a clean PR adding `v03r_anti_omission_reserve.es` + the Ergo `6.0.8` VM regression script as an optional reserve profile alongside `basis.es` if useful to the maintainers.
