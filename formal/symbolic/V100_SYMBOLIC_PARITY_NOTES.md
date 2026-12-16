# Valun v1.0 Sovereign — Formal Symbolic Parity Closure (`V100-SYM-MED-01`)

**Baseline Audited:** `valun-core @ feat/v095-rc1 -> feat/v100-sovereign (00c467b)` + Phase 1–5 Hardening Specs  
**Red-Team Finding Closed:** `V100-SYM-MED-01` (`C:\tmp\valun-redteam\REDTEAM_V100_P3P5.md` & `REDTEAM_V100_P1P2.md`)  
**Provers Executed Inside `wsl -d Ubuntu` (Ubuntu 26.04.1 LTS):**
- **ProVerif `2.05`** (`/usr/local/bin/proverif`)
- **Tamarin Prover `1.12.0`** (`/usr/local/bin/tamarin-prover`, Maude `3.5.1`) with `--derivcheck-timeout=30`

---

## 1. Exact Machine-Verified Solver Verdicts

| Prover | Model File | Verdict Summary | Wall-Clock Time | Open Chains / Warnings |
| :--- | :--- | :--- | :--- | :--- |
| **ProVerif 2.05** | `v100_protocols.pv` | **58 / 58 PASS** (`28/28` safety & correspondence `RESULT ... is true.`; `30/30` positive reachability & boundary diagnostic witnesses `RESULT not event(...) is false.`) | **49.92 s** | `0` warnings, `0` `cannot be proved` |
| **Tamarin 1.12.0** (Unified Precompute) | `v100_protocols.spthy` | **75 cases (`Raw` & `Refined`) — deconstructions complete** | **15.29 s** | `0` open chains, `0` wellformedness errors |
| **Tamarin 1.12.0** (`-D=FROST`) | `v100_protocols.spthy` | **12 / 12 verified** (`7` `all-traces` + `5` `exists-trace`) | **9.99 s** | `All wellformedness checks were successful.` |
| **Tamarin 1.12.0** (`-D=SWAPS`) | `v100_protocols.spthy` | **17 / 17 verified** (`10` `all-traces` + `7` `exists-trace`) | **4.77 s** | `All wellformedness checks were successful.` |
| **Tamarin 1.12.0** (`-D=VAULT`) | `v100_protocols.spthy` | **18 / 18 verified** (`9` `all-traces` + `9` `exists-trace`) | **20.12 s** | `All wellformedness checks were successful.` |
| **Tamarin 1.12.0** (`-D=V182`) | `v100_protocols.spthy` | **5 / 5 verified** (`3` `all-traces` + `2` `exists-trace`) | **0.68 s** | `All wellformedness checks were successful.` |
| **Tamarin 1.12.0** (Unified Full Theory, no `-D`) | `v100_protocols.spthy` | **52 / 52 verified** (`29` `all-traces` + `23` `exists-trace`) | **51.09 s** (`50.86 s` solver) | `All wellformedness checks were successful.` |

Raw machine-captured logs:
- `proverif_v100.log`
- `tamarin_v100.log`

---

## 2. Gap-by-Gap `V100-SYM-MED-01` Parity Closure Matrix

| # | Red-Team Parity Gap (`REDTEAM_V100_P3P5.md` / `P1P2.md`) | Real Spec / Code Reference | Symbolic Closure in `v100_protocols.pv` & `v100_protocols.spthy` | Proven Safety Lemmas / Queries | Reachability Witnesses |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Phase 1 FROST: single-use linear `Local2`/`Local3` masked retry signing on the SAME locked `Proposal`, omitted `valun-tee-state-receipt/2` field binding (`V100-P1-HIGH-02`), and omitted Coordinator fraud-proof quarantine (`V100-P1-HIGH-01` / `P1-HIGH-03`)** | `valun_core/frost_threshold.py` (`NonceJournal.lock_parent`, `valun-tee-state-receipt/2`, hedged nonces, cryptographic equivocation quarantine) | Replaced one-shot receipt signing with linear `Local2`/`Local3` -> persistent `!Locked2`/`!Locked3` per parent `p` binding `receipt_v2(p, vault_nft, r8, anchor_h, anchor_blk, peer_pk, aud)`, permitting unlimited retries (`i1 != i2`) on the SAME locked proposal while forbidding conflicting payloads. Added identity-signed Round-1 `commit_row(d, sid, hedged_nonce(...))` and cryptographic equivocation fraud-proof quarantine (`Quarantine_Equivocation_D1/D2/D3`, `Quarantine_False_Accuser`). | `FROST_Unforgeability_Under_Single_Vendor_Disclosure`, `Single_Domain_No_Conflicting_Receipt_On_Retry`, `Receipt_V2_L1_Fields_Bound`, `No_False_Quarantine_Of_Honest_Domain` (`Quarantined(d) ==> d = D1`), `Split_Quorum_Finality_vs_ZeroConf`, `isolation`, `identity_key_isolation` | `retry_same_proposal_reachable`, `false_accuser_quarantined_reachable`, `split_without_finality`, `recovery23`, `disclosed_issue` |
| **2** | **Phase 5 Swaps: uncoupled `Ergo_Deadline` vs `Csv_Matures`, outdated `Csv36` vs real `bitcoind v28.1.0` `H_fund + 35` `OP_CSV` cliff + `confirmations >= 1` TRUC v3 fee guard, missing non-identity `R4`/`R5` checks (`V100-P5-LOW-01`), and missing 3rd-replica `observe()` + hedged nonces on `frost_cand_pre_sign` (`V100-P5-HIGH-01`)** | `valun_core/taproot_adaptor.py:441` (`confirmations >= 1`, `H_fund + 35` cliff), `contracts/v100_adaptor_lock.es:25,28` (`ks(0)!=0 && ks(33)!=0`, `refund.getEncoded(0)!=0`), `frost_cand_pre_sign` 3rd-replica `observe()` | Coupled `Ergo_Deadline` strictly after `Csv_Matures` (`CsvCliff35`, `!CsvReached(x)`). Bound `complete_0x83` & `verify_btc_claim` strictly to `conf_ge_1` (`CONF_GE_1`). Enforced `NonIdentity` on `R4 = (pk(b), pub_adaptor(t))` (`p != q`) and `R5 = pk(a)` (`!= ID_POINT`). Modeled `FrostCand_Session12_Observe` (`!Observed3rd('D2', nc)` / `observed_cand_nonces`) + `FrostCand_Session23_Reject_Replay` blocking cross-quorum `(1,2)->(2,3)` replay extraction of `s2`. | `CrossChain_Timelock_Ordering` (`ExpiredErgo(x) ==> CsvCliff35(x) < ExpiredErgo(x)`), `principal_and_vault_bound` (`cf = conf_ge_1`), `Adaptor_NonIdentity_R4_R5`, `Taproot_0x83_Adaptor_Atomicity`, `no_double_collection_with_priority`, `ergo_single_spend`, `no_leak_before_completion`, `reverse_no_early_leak`, `FrostCand_3rdReplica_Observe_No_Share_Extraction` | `frost_cand_replay_blocked_reachable`, `reverse_extraction`, `two_fee_choices`, `extraction_before_confirmation`, `both_refunds`, `no_cutoff_race`, `cutoff_alone_insufficient` |
| **3** | **Phase 2 & 3 Vault / Clearing / Pool: unilateral `Pair_Clear` omitted Bank B's linear `Vault`, omitted both cross-held bills & openings, omitted `v20_prorata_liquidation_pool` registration/settlement lifecycle, and used outdated `7,200`-block stagger (`V100-P3-MED-01`)** | `contracts/v20_pair_clear.es`, `contracts/v20_prorata_liquidation_pool.es`, `valun_core/interbank_clearing.py:52` (hardened `V20_STAGGER_MIN_BLOCKS = 9,360 = 2*2,160 + 5,040`) | `Issue` mints linear `Bill(n, ~bid, t, bearer, face, mat)` + `UniqueBill(~bid)` (`ledgerBill` in ProVerif). `Pair_Clear` atomically consumes **BOTH** Bank A & Bank B linear `Vault` UTXOs (`nA != nB`, `gA != gB`, `pA != pB`, identical genesis `R7` table `t`, both live) **AND BOTH** cross-held bills (`bidX` held by `gB`, `bidY` held by `gA`), producing both adequate successor vaults. Added full Selgin pool lifecycle (`Freeze_* -> Pool_TopUp -> Pool_Register / Pool_Register_After_TopUp -> Pool_Settle('M_A_PLUS_9360') -> BankB_Stagger_9360_Bridge('M_B_PLUS_2160')`). | `R7_immutable_and_floor`, `V20_Sidecar_Dispatch_Integrity`, `cold_isolation`, `cold_verified`, `cold_only`, `No_Double_Clearing_Bill`, `No_Cross_Path_PairClear_Vs_PoolRegister`, `Bilateral_Pair_Clear_Distinct_Banks_And_Bills`, `Stagger_9360_PoolA_Precedes_BankB_Deadline` (plus ProVerif `PoolRegistered ==> PoolFrozen && BillIssued`) | `clear_reachable` (genuinely bilateral 2-bank 2-bill), `pool_register_and_stagger9360_reachable`, `issue_reachable`, `custom_true_reachable`, `three_live_hops`, `redeem_reachable`, `timeout_reachable`, `option_reachable`, `exit_reachable` |
| **4** | **Phase 4 V18.2 (`v18_constant_shape_zeroleak_v2.es`): completely absent from `v100_protocols.{pv,spthy}` (`V100-P4-MED-01` & `P4-MED-02`)** | `contracts/v18_constant_shape_zeroleak_v2.es` (`Action 0` dual-endpoint consent, `tags(a)(0) != 0` non-identity `R4`, slack-funded cover lot `amount = delta + slack`, `Action 1` `returnHash != claimHash`) | Added dedicated `v182_protocol` process in `.pv` and `#ifdef`-selectable `V182` section in `.spthy`. Enforces dual-endpoint (`deb && cred`) signatures over fresh non-identity output `R4` keys (`d_out != ID_POINT`, `c_out != ID_POINT`, `d_out != c_out`) with `COVER_SLACK_POS`, and mutually exclusive linear `Action 1` close (`ret_h != clm_h`). | `V182_Key_Isolation`, `V182_Dual_Consent_And_NonIdentity_R4`, `V182_Single_Close_NonShadowing` | `v182_shuffle_reachable`, `v182_close_reachable` |

---

## 3. Explicit Algebraic vs. Symbolic Verification Boundary (`V18.2`)

ProVerif and Tamarin operate in the symbolic Dolev-Yao model (unforgeable signatures, linear UTXO consumption, non-identity group-element guards, timelock ordering, and protocol-level authorization invariants). The remaining algebraic and concrete ErgoTree properties of Phase 4 (`v18_constant_shape_zeroleak_v2.es`) are **explicitly verified outside the symbolic provers** by:
- **Z3 SMT Theorem `T6` (`55/55` UNSAT):** base-16 permutation bijection soundness, quaternary `range64` non-negativity, and zero-inflation conservation of value across shuffled lots + slack-funded cover lots (`amount = delta + slack`).
- **Unmodified Ergo 6.0.8 Sigma VM (`65/65` tests):** concrete ErgoTree compilation, `tags(a)(0) != 0` byte-prefix rejection of `0x00*33` identity points, and worst-case `K = 8` `2-of-3` signed JNI transaction wire size (`98,236 B <= 98,304 B` consensus cap; P2PK `98,147 B`).

---

## 4. Drop-In Integration Notes for Session 1 (`formal/symbolic/`)

All files in `C:\tmp\valun-formal-symbolic\v100_patch\` are drop-in replacements for `formal/symbolic/`:
1. Copy `v100_protocols.pv` and `v100_protocols.spthy` directly over `formal/symbolic/v100_protocols.{pv,spthy}`.
2. Copy `proverif_v100.log`, `tamarin_v100.log`, and `V100_SYMBOLIC_PARITY_NOTES.md` into `formal/symbolic/` (or `formal/symbolic/logs/` per repo convention).
3. Update `formal/symbolic/run_symbolic_proofs.py` allowlists & watchdog:
   - Raise per-invocation watchdog from `10s` to `90s` (`ProVerif` completes in `49.92s`; `Tamarin` per-group runs complete in `0.68s`–`20.12s`, unified in `51.09s`).
   - Add `"V182"` to `GROUPS` (`"V182_Key_Isolation V182_Dual_Consent_And_NonIdentity_R4 V182_Single_Close_NonShadowing"`, `"v182_shuffle_reachable v182_close_reachable"`) and add the new Phase 1/2/3/5 universal & existential lemma names listed in Section 1 to `FROST`, `SWAPS`, `VAULT`, and `SAFETY`/`WITNESSES`.
   - Note: `v100_protocols.spthy` uses two small Tamarin 1.12.0 custom tactics (`bill_unique`, `reach_vault`) inside `VAULT`; Tamarin 1.12.0 prints tactic trace lines to `stderr` while keeping the clean proof & `summary of summaries` on `stdout`, so `run_symbolic_proofs.py` should capture `stdout` separately from `stderr` (or filter tactic trace blocks) when asserting zero warnings.
