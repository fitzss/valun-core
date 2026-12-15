# Valun Core Z3 SMT Formal Verification Report (`v0.9.5-rc2` @ `774b4c2`)

**Target Repository:** `valun-core` (`feat/v095-rc1` @ `774b4c2`, strictly read-only clone)  
**SMT Engine:** `z3-solver 5.5.0` (exact `BitVec(32)` / `BitVec(64)` / `BitVec(256)` + canonical secp256k1 scalar-field arithmetic)  
**Real L1 VM Oracle:** Unmodified `ergo-6.0.8.jar` (`SHA-256: e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346`, offline loopback `/script/executeWithContext`, `treeVersion=1` & `treeVersion=3`)  
**RC3 Patch Spec:** `C:\tmp\valun-formal-z3\Z3_RC3_PATCH_SPEC.md` (empirically compiled & VM-tested on `ergo-6.0.8.jar`, all 19/19 covenants `<= 4,096 B`)

---

## 1. RC2 (`774b4c2`) Executive Scoreboard

| Theorem | Contracts Modeled | RC2 Verdict | Checks | `UNSAT` (Proven) | `SAT` (Witness) | Open 0-Days | Overflow Traps | Z3 Runtime |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **T1** | `v15`, `v16`, `v17` (+ Action 8), `v03r` | **SAT (LEGACY V15 ONLY)** | 96 | **76** | 20 | **0** *(2 legacy V15 findings)* | 8 | 1,517.2 ms |
| **T2** | `v14_bitcoin_header_relay.es` (73B R9), `v14_btc_settled_real_bill.es` | **SAT (NEW RC2 0-DAY)** | 32 | **24** | 8 | **2** *(new RC2 `R9` desync + lockout)* | 5 | 650.3 ms |
| **T3** | `v18_zk_cycle_netting.es` ($K \in [2, 16]$) | **UNSAT (PROVEN)** | 135 | **127** | 8 | **0** | 0 (+1 VM) | 778.1 ms |
| **T4** | `v14b_relay_tip_bounty.es` + `v14_bitcoin_header_relay.es` | **SAT (CONCRETE EXPLOIT)** | 31 | **22** | 9 | **1** *(+2 dust-lock bands)* | 2 | 5,591.1 ms |
| **ALL** | **10 ErgoScript Covenants** | **1 UNSAT / 3 SAT** | **294** | **249** | **45** | **3 open 0-days** | **15** | **8,537.0 ms** |

- **Theorem 5 VM Loop (`ergo-6.0.8.jar`):** **30/30** real-semantics `vm_target=True` SAT checks + **14** RC2 closure/Action 8/behavioral cross-checks = **44/44 confirmed (0 modeling artifacts, 0 `UNKNOWN`)**.

---

## 2. RC2 (`774b4c2`) Closure Verification & Action 8 Verdict

1. **V16 & V17 Action 0 Maturity Bounds (`de20cb4`) — CLOSED (`UNSAT (PROVEN)`):**
   - All 6 former RC1 0-day checks (`T1.2.v16.a0.{zero,late,immediate}`, `T1.2.v17.a0.{zero,late,immediate}`) turned **`UNSAT`** universally and now return **`200 TrivialProp(False)`** on `ergo-6.0.8.jar` (`cost=641..919`).
2. **V15–V17 Action 8 `ownerColdPk` Hot-Key Rotation/Pause (`de20cb4`) — CLEAN (`8/8 UNSAT`, `0` Bypasses):**
   - Z3 proved `UNSAT` across V15, V16, V17 on: unauthorized execution without `ownerColdPk` (`T1.5.v{15,16,17}.a8.auth`), any reserve loss / token / `R5`–`R8` / `ownerColdPk` / `ownerTreasuryPk` mutation or invalid/identity `newHotPk` (`T1.5.v{15,16,17}.a8.preserve`), co-spending with any bill Path 0–4 (`T1.5.a8.cospend`), and disabling Action 7 bearer exits after rotation/pause (`T1.5.a8.escape_preserved`).
   - Tokenized V15 Action 1 (`V095-MED-02`, `T1.4.v15.a1.tokenized`) also proved **`UNSAT`**.
   - Confirmed on `ergo-6.0.8.jar`: Action 8 with `activeBills=3` reduces solely to `ProveDlog(ownerColdPk)` (costs `372`/`461`/`462`) and rejects a 1-nanoERG reserve drop (`TrivialProp(False)`).
3. **V14 `R9` 73B Canonical Replay & Lower-Work Overwrite (`b5d5037`) — CLOSED (`UNSAT (PROVEN)`):**
   - `T2.3.a` (lower-work overwrite), `T2.3.a.equal` (equal-work overwrite), `T2.3.a.forged_work` (forged `stagedWork`), `T2.3.b.prefix` (1-header canonical prefix replay), and `T2.3.b.tip` (1-header canonical tip replay) ALL turned **`UNSAT`** and return **`200 TrivialProp(False)`** on `ergo-6.0.8.jar` (`cost=899..3500`).

---

## 3. Brand-New RC2 (`774b4c2`) `SAT` Vectors Discovered & Confirmed on `ergo-6.0.8.jar`

### New RC2 0-Day A (`T2.3.e.append_desync` — CRITICAL): `mode=0` Append Preserving `R9` Desyncs `stagedDigest` Keys from `tipHeight`
- **Root Cause (`v14_bitcoin_header_relay.es` lines 253–265 & 274):** RC2 changed line 274 to `outStage == (if (isAppend) stage else Coll[Byte]())`. When `R9` is staged at `tip0 = 977,760` (`stagedDigest` max key = `key(977,760)`), a single ordinary `mode=0` append to `tip1 = 977,761` preserves `R9` verbatim (still missing `key(977,761)`!). Resuming `R9` computes `overlap` / `remove` against the new `tipHeight = 977,761`, forcing `tree.update` (or `updated.remove`) on `key(977,761)` which **does not exist in `stagedDigest`**.
- **Unmodified `ergo-6.0.8.jar` Confirmation:**
  - `Stage (977753..977758 @ tip0=977760)`: `200 TrivialProp(True)` (`cost=5041`)
  - `Append (mode=0, 977760 -> 977761, preserving R9)`: `200 TrivialProp(True)` (`cost=1261`)
  - `Resume (977759..977761)`: `ScorexBatchAVLProver` raises `E_AVL_NOT_FOUND` (no 3-key update proof exists), and feeding the true 2-update + 1-insert proof crashes `ergo-6.0.8.jar` with **`HTTP 400: None.get`**!

### New RC2 Lockout B (`T2.3.f.stalled_lockout` — HIGH): Stalled `>=7`-Block `R9` Stage Blocks Fresh 6-Header Challenges Indefinitely
- **Root Cause (`v14_bitcoin_header_relay.es` lines 248 & 274):** Because `R9` has no inactivity expiry and `mode=0` appends preserve `R9` forever, a stalled 2-batch (`>=7`-block) stage with `stagedWork > ancWork + 6 * blockWork` blocks any fresh `count <= 6` `mode=2` challenge (`finalWork <= stagedWork`).
- **Unmodified `ergo-6.0.8.jar` Confirmation:** Fresh 6-header `mode=2` challenge off `#977,752` against occupied 7-block stage (`#977,759`) returns **`200 TrivialProp(False)` (`cost=4830`)**.

---

## 4. Remaining Open RC1 Findings (Closed by `Z3_RC3_PATCH_SPEC.md`)

1. **V14B 6-Header Solo Relay Deadlock (`T4.2a`):** Confirmed on `774b4c2` (`RelaySolo6=200 TrivialProp(True)` `cost=4559` -> `A0=TrivialProp(False)` `cost=317` -> `A3=TrivialProp(False)` `cost=156`). Closed by Patch 1 (`paidHeaders` clamp + `dataInputs(0)` relay unlock).
2. **V14B Action 3 Self-Funded Dust-Lock (`T4.3e3`, `T4.3f3`):** Confirmed on `774b4c2` (`<= 1,000,000` nanoERG at `fee=1`; `< 51,000,000` nanoERG at `fee=1,000,000`, dust-locking our live `0.0034 ERG` box). Closed by Patch 1 terminal sweep (`200 TrivialProp(True)` `cost=257` on live `0.0034 ERG`).
3. **Legacy V15 Action 0 Reserve Drain & Unranged Issuance (`T1.2.v15.a0.{reserve,range}`):** Confirmed on `774b4c2` (`200 SigmaProp`, `cost=455`). Closed by Patch 2 (`-60 B`, `2,031 B`).
4. **V14 Relay `nBits = 0x03000001` (`target == 1`) 256-Bit `BigInt` Overflow (`T2.2.b`):** Confirmed (`HTTP 400: BigInteger out of 256 bit range`). Closed by Patch 3 (`target > 1.toBigInt`, `+0 B`).
