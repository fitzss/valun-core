# VALUN CORE — Autonomous GTM & Marketing Context (`GTM_CONTEXT.md`)

> **Last Updated:** `2026-12-14T13:45-05:00` · **Shipped Release:** `valun-core v0.8.1+v17-batch-btc-keeper` (**22 CONFIRMED ERGO MAINNET TXs ACROSS BLOCKS `#1,937,802`–`#1,938,201`** · Live `1,477B` V17 Multi-Bill Batch + `V14 ↔ V17` Bitcoin-SPV Dark-Pool Clearing Bank & `799B` Batchable Dark-Pool Bill · World's First Live Mainnet `K=2` Multi-Bill Atomic Batch Blinded Settlement & Capital Recycling (`#1,938,199`) + Live Autonomous Fly.io `V17Action4SweepKeeper` L1-Enforced Surplus Sweep (`#1,938,201`) · `103/103` Ergo 6.0.8 Sigma VM Proofs, `48` Exploits Rejected · Live 256B Pure-Python `CAND(COR(4), ProveDlog)` `V15Path2CORRingFactorer`)
> **Purpose:** Single source of truth for the dedicated GTM/Marketing Antigravity session and Grok Bot single-turn X drops. Engineering updates this file on every major release or live Mainnet milestone.

---

## 1. Live Production State & Hard Evidence Guardrails

### Live Infrastructure (Verified Over HTTPS `2026-12-13`)
- **Live Public Peer & Bank Node (Fly.io `iad`, Machine `899760b60ee138`):** `https://valun-peer.fly.dev`
  - **Persistent Bank Hot Schnorr Pubkey (`VALUN_NODE_SEED`):** `033d1c517e718c20f6492cf6e33812fb4dc5fb360cbdfc28ef3e5b768c75098eb8`
  - **Live Ergo Mainnet Quorum & Mode:** **`LIVE_ERGO_MAINNET_CLEARING_BANK`** (`3/3` sources with automatic 3-source failover: `213.239.193.208:9053`, `159.65.11.55:9053`, `https://api.ergoplatform.com/api/v1`), verified at Mainnet height **`#1,938,201+`**, tracking **`13`** compiled Ergo `6.0.8` Mainnet covenants with **`0.0580 ERG` (`58,000,000 nanoERG`) LIVE ON-CHAIN TVL** across **8 active Mainnet contract boxes** (`invariants_clean: true`, Schnorr-signed `/bank/reserves.json` valid with **`103/103` VM proofs**, **`22`** total confirmed Mainnet TXs persisted in `/bank/scale/health`, live background **`AutonomousBankKeeper`** daemon armed on `GET /bank/keeper`, and **`4`** verified on-chain ERG payouts totaling **`0.0060 ERG`** to immutable `OWNER_TREASURY_ADDRESS`!).
  - **Note on Telemetry Counter:** `unique_external_senders` and `inbound_envelopes` on `/health` reside in container SQLite and reset to `0` on image redeploys.
- **Interactive Portal & Static Verifier (GitHub Pages):** `https://fitzss.github.io/valun-core/`
- **PyPI Package (`0` runtime deps, Python 3.12+, MIT):** `https://pypi.org/project/valun-core/` (`v0.8.1` tagged; `v0.8.0` live)
- **Official MCP Registry:** `io.github.fitzss/valun-core` (`server.json` at `0.8.1`, `uvx valun-core mcp`)
- **Canonical Git Repo:** `https://github.com/fitzss/valun-core` (local checkout `C:\Users\fitzd\valun-core`, branch `main`)

### Confirmed Live Ergo Mainnet Transactions (**22 Confirmed Mainnet TXs** · Blocks `#1,937,802` / `#1,937,813` / `#1,937,826` / `#1,937,827` / `#1,938,089` / `#1,938,090` / `#1,938,149` / `#1,938,168` / `#1,938,169` / `#1,938,199` / `#1,938,201`)
Full zero-secret receipts: `contracts/ERGO_MAINNET_LIVE_PROOFS.json` · `contracts/TREASURY_PAYOUT_LOG.jsonl` · `contracts/V15_MAINNET_ZK_TRANSITIONS.json` · `contracts/BANK_HOT_MAINNET_OPS.json` · `contracts/V16_MAINNET_LIFECYCLE_PROOFS.json` · `contracts/V17_MAINNET_BATCH_AND_KEEPER_PROOFS.json`

| Live Mainnet Contract / ZK Transition | Amount / Block | Confirmed TX ID & Explorer Link | Verified On-Chain Detail |
|---|---:|---|---|
| **V15 ZK Solvency Vault (`582B`)** | `0.025 ERG` · `#1,937,802` | [`eee4d96a76f5e057…`](https://explorer.ergoplatform.com/en/transactions/eee4d96a76f5e057e77a3f8093610fcf8420dcf16d794b83267506b68cfc95a7) | EIP-4 Vault NFT `df41443f…`, deterministic `R6 = C_liab_0`, pinned `R7 = V15 bill`, 100% cold-key reclaimable (Action 2 `0202`). |
| **V12 Autonomous Bank Vault (`1,041B`)** | `0.025 ERG` · `#1,937,802` | [`beba5720f7d42f85…`](https://explorer.ergoplatform.com/en/transactions/beba5720f7d42f85e800ed46fc62711d8de5bf34914615e678c9464d0e17912c) | EIP-4 Bank NFT `b1f74927…`, flipped Fly.io live equity to `LIVE_ERGO_MAINNET_CLEARING_BANK`, 100% cold-key reclaimable (Action 4 `0204`). |
| **V15 Shielded Dark-Pool Bill #1 Genesis (`768B`)** | `0.010 ERG` · `#1,937,802` | [`b2512524fcc7bb67…`](https://explorer.ergoplatform.com/en/transactions/b2512524fcc7bb679c8d039d2ab11af16091775f147ccb80fa6ee6ab02d740d2) | Hides **`0.050 ERG`** face value inside `R6` Pedersen `C` (`0` plaintext on Explorer!). Decrypted & audited live with Read-Only Viewing Key. |
| **V14 Bitcoin-SPV Real Bill (`3,396B`, Sigma v6)** | `0.010 ERG` · `#1,937,802` | [`8fdced902a08b154…`](https://explorer.ergoplatform.com/en/transactions/8fdced902a08b1541e92aad2399431cefc47268b4ee753a3be78cf82b7ad95f7) | Locks Ergo Mainnet collateral promising `25,000 sats` native BTC to Taproot `bc1pkj4q…yryv3h` with `0.000 ERG` gasless agent default claim. |
| **Owner Treasury Dust-Test Payout** | `0.002 ERG` · `#1,937,813` | [`3459b5cdc1665493…`](https://explorer.ergoplatform.com/en/transactions/3459b5cdc166549392ae1b4f27908598944171226197000c3e17d1b1b90bee9e) | Verified live payout to immutable `OWNER_TREASURY_ADDRESS` (`9gbECjw7…R2Ghe4`), arming automated high-water-mark sweeps (`contracts/TREASURY_PAYOUT_LOG.jsonl`). |
| **V15 L1 `proveDHTuple` Viewing-Key Audit (Path 3)** | `0.010 ERG` · `#1,937,826` | [`3d7cae1b6794413d…`](https://explorer.ergoplatform.com/en/transactions/3d7cae1b6794413d175ff76a738b5282ed99cc2f602a7f9a1d61518002db221e) | **FIRST-OF-ITS-KIND ON MAINNET:** Refreshed Bill #1 (`b55b8882…`) via native Ergo L1 Chaum-Pedersen `proveDHTuple(G, ephemR, viewPk, sharedS)` with **ZERO spend key & ZERO `view_sk` on-chain!** |
| **V15 Shielded Dark-Pool Bill #2 Genesis (`768B`)** | `0.003 ERG` · `#1,937,826` | [`999555fd67f27366…`](https://explorer.ergoplatform.com/en/transactions/999555fd67f273662770d4efa320e6564faa2c0ce66e5578b69e7f54244cd5e4) | Minted Bill #2 (`f19858bc…`) hiding **`0.100 ERG`** inside `R6` Pedersen `C` + 4-member Acceptance House anonymity ring in `R7`. |
| **V15 L1 Anonymous `1-of-4` Ring Factoring (Path 2)** | `0.003 ERG` · `#1,937,826` | [`5369c643693002b3…`](https://explorer.ergoplatform.com/en/transactions/5369c643693002b316ca3a4890ae5ee2bb566fb5195fc23da4045976854f1268) | **FIRST-OF-ITS-KIND ON MAINNET:** Factored Bill #2 (`c1918287…`) via native Ergo L1 `proveDlog(h0) \|\| … \|\| proveDlog(h3)` CDS Sigma ring, rotating stealth `R5` while hiding WHICH house signed! |
| **V15 L1 ZK Confidential Pedersen Split (Path 0)** | `2×0.0015 ERG` · `#1,937,827` | [`f797295e7e3e1604…`](https://explorer.ergoplatform.com/en/transactions/f797295e7e3e16044d6ee2b413a73066ab0b8008f6373eec89e1ad08482278fa) | **FIRST-OF-ITS-KIND ON MAINNET:** Split hidden **`0.100 ERG` → `0.060 ERG` (`aaee615d…`) + `0.040 ERG` (`e86f6d86…`)** via L1 `C_in == C_0*C_1*deltaR && proveDlog(deltaR)` with **ZERO plaintext amounts on Explorer** + verified V16 64-bit Range Proofs! |
| **Autonomous V15 Vault Action 0 — Blinded Underwrite** | `0.0225 / 0.0015 ERG` · `#1,938,089` | [`c03324c688e3a08b…`](https://explorer.ergoplatform.com/en/transactions/c03324c688e3a08b3f66d9fcb150f3ba4c477c62548ea06b03d21089446a7274) | **100% AUTONOMOUSLY SIGNED BY FLY.IO PURE-PYTHON SIGMA PROVER (`88B CAND`):** Transitioned V15 Vault `activeBills: 0 → 1`, homomorphically folded Bill #3 (`255e351d…`, hidden `0.010 ERG` + V16 Range64 root `76a1ddc3…`) into `R6 = C_liab_1`! |
| **Autonomous V15 Vault Action 1 — Public ZK Solvency** | `0.0225 ERG` · `#1,938,090` | [`d7a337b5b9527f69…`](https://explorer.ergoplatform.com/en/transactions/d7a337b5b9527f694535a28e9fe48823645eb612b418ee6b1280a1a284701f12) | **LIVE ON-CHAIN DARK-POOL SOLVENCY PROOF (`88B CAND` + distributed co-sig):** Proved in L1 consensus `22.5M reserve >= 10.0M hidden liabilities + 5.0M floor` (`+7.5M` buffer, `0` ERG outflow, `0` individual clients disclosed)! |
| **Autonomous V12 Vault Action 3 — Clearing & AVL+ Anchor** | `0.0250 ERG` · `#1,938,090` | [`ab09448254575fdd…`](https://explorer.ergoplatform.com/en/transactions/ab09448254575fdde6d397efb5d96ea661ecf7f1b58675ee4357d41b592bd302) | **LIVE AUTONOMOUS BANK ACCOUNTING (`56B ProveDlog(bankHotPk)` + distributed co-sig):** Incremented on-chain `totalDealsSettled: 0 → 3` in `R7` & anchored live 32B Scorex AVL+ book root `4ec61f48…` in `R8` (`0` ERG outflow)! |
| **V15 → V16 Sovereign Dark-Bank Upgrade (Action 2)** | `0.0175 / 0.0040 ERG` · `#1,938,149` | [`d6959c14e58e19a9…`](https://explorer.ergoplatform.com/en/transactions/d6959c14e58e19a962daacd7ed9d110b6f0f91275f53f948ee1e546b2244374c) | Upgraded Vault NFT `df41443f…` into live V16 Unified Dark-Pool Clearing Bank (`R4` pins immutable `ownerTreasuryPk` `9gbECjw7…R2Ghe4` in L1 consensus!) + restored `0.004 ERG` operating float. |
| **Autonomous V16 Action 4 — L1-Enforced Treasury Sweep** | `0.0015 ERG` · `#1,938,149` | [`91249517fe7fc638…`](https://explorer.ergoplatform.com/en/transactions/91249517fe7fc638d6515df43d85ea36bf3e3275956679380700cdc26180ea82) | **WORLD'S FIRST 100% AUTONOMOUS L1-ENFORCED DARK-POOL PROFIT SWEEP (ZERO COLD KEY!):** Fly.io `bankHotPk` (`88B CAND`) proved 100%+ ZK solvency & swept **`0.0015 ERG`** directly to Fitz's `9gbECjw7…R2Ghe4`; Ergo L1 consensus mathematically blocks ANY redirect, rogue 3rd output, or >`0.005 ERG` fee burn! |
| **Autonomous V16 Action 0 — Zero-Outflow Underwrite** | `0.0150 / 0.0015 ERG` · `#1,938,149` | [`0382f3b54676cdc8…`](https://explorer.ergoplatform.com/en/transactions/0382f3b54676cdc80eb80ff89c355ca236d6e56f4a9c1ad70e2d76b1065153a9) | Fly.io `bankHotPk` (`88B CAND`, `0` vault outflow) + WSL sponsor underwrote Bill #4 (`63878ed6…`, V16 Range64 root `b7c004ba…`), `activeBills: 0 → 1`. |
| **V16 → V16.1 Cross-VM Composable Upgrade (`1,122B`)** | `0.0110 / 0.0045 ERG` · `#1,938,168` | [`9b5ca10b6474deb8…`](https://explorer.ergoplatform.com/en/transactions/9b5ca10b6474deb8ad03d9c63b587e69da6ea2ac97bf613bf3338260b743b136) | Deployed **`1,122B` V16.1** (`23NyVdVq…`) fixing a real Scala `ergo-6.0.8` vs. `sigma-rust` `out0.R5` type-collision: Action 3 places plain-P2PK settlement at `OUTPUTS(0)` & Vault continuation at `OUTPUTS(1)` while blocking Path 2/3 spoofs (`blake2b256(out0.prop) != v15BillHash`)! |
| **Autonomous V16.1 Action 0 — Blinded Underwrite** | `0.0110 / 0.0015 ERG` · `#1,938,169` | [`9f2e7cdad9a1d858…`](https://explorer.ergoplatform.com/en/transactions/9f2e7cdad9a1d8580cf7b51d9b42f8fdfe3bd71a122aecc241a24d0ce98a47d6) | Fly.io `bankHotPk` (`88B CAND`, `0` vault outflow) + WSL sponsor underwrote Bill #5 (`60f23561…`, V16 Range64 root `49930a51…`), `activeBills: 0 → 1`. |
| **Atomic V15 Path 1 + V16.1 Action 3 Settlement & Recycling** | `0.0010 / 0.0115 ERG` · `#1,938,169` | [`375252abbf2fc7f7…`](https://explorer.ergoplatform.com/en/transactions/375252abbf2fc7f7c158418d62a11cd288934dffde07a67ace12b8091cd19c49) | **WORLD'S FIRST LIVE MAINNET ATOMIC DARK-POOL SETTLEMENT & CAPITAL RECYCLING:** 3-party co-signed TX (Bearer V15 Path 1 `88B CAND` after Zcash viewing-key decrypt + Fly.io V16.1 Action 3 `88B CAND` homomorphic `C_liab` subtraction + WSL sponsor) -> **`+0.0010 ERG`** payout to Fitz's `9gbECjw7…R2Ghe4` + **Compounded V16.1 Vault `0.0115 ERG` (`+0.0005 ERG` net gain, `active: 1 → 0`, `settled: 0 → 1`)**! |
| **V16.1 → V17 Sovereign Batch + BTC-SPV Upgrade (`1,477B`)** | `0.0075 / 0.0040 ERG` · `#1,938,199` | [`88b8374d9ba8b245…`](https://explorer.ergoplatform.com/en/transactions/88b8374d9ba8b245f5e615377054d3dbe70d7d0d8fafe415fa430728346a95f2) | Upgraded Vault NFT `df41443f…` into live **`1,477B` V17 Multi-Bill Batch + `V14 ↔ V17` Bitcoin-SPV Dark-Pool Clearing Bank** (`Um8ika1A…`) pinning `R4 = coldPk\|\|hotPk\|\|ownerTreasuryPk` & dual covenant hash `R7 = blake2b256(V17 Bill)\|\|blake2b256(V14 BTC Bill)`! |
| **Autonomous V17 Action 0 — `K=2` Multi-Bill Batch Underwrite** | `0.0075 / 2×0.0015 ERG` · `#1,938,199` | [`ae3fcd38be4dd552…`](https://explorer.ergoplatform.com/en/transactions/ae3fcd38be4dd5521162dbc69b469086d283424db9fd0a125284d1c30e3dafbd) | **MULTI-BILL BATCH UNDERWRITE IN 1 TX (`0` VAULT OUTFLOW):** Fly.io `bankHotPk` (`88B CAND`) + WSL sponsor minted **2** `799B` V17 Batchable Dark-Pool Bills (`1d48653c…` & `f2b64aba…`) simultaneously with dual V16 64-bit ZK Range Proofs & `bankHotPk` in `R7` 1-of-4 ring (`active: 0 → 2`)! |
| **Atomic V17 Action 3 — `K=2` Multi-Bill Batch Settlement & Recycling** | `0.0095 ERG` · `#1,938,199` | [`2efa7aded06a47c2…`](https://explorer.ergoplatform.com/en/transactions/2efa7aded06a47c2fec12432c0213e24c3a9da865922da7f0e03141e38ae638a) | **WORLD'S FIRST LIVE MAINNET `K=2` MULTI-BILL ATOMIC BATCH DARK-POOL SETTLEMENT:** Settled BOTH hidden V17 bills atomically in ONE TX (`Fly.io Action 3 88B CAND + Bearer A Path 1 88B CAND + Bearer B Path 1 88B CAND`, all 3 TXs #19–#21 confirmed in Block `#1,938,199`!) -> **Compounded V17 Vault `0.0095 ERG` (`+0.0020 ERG` net gain!, `active: 2 → 0`, `settled: 0 → 2`, stateless `R6 == C_liab_0`)**! |
| **Live Autonomous Fly.io `V17Action4SweepKeeper` L1 Sweep** | `0.0015 / 0.0070 ERG` · `#1,938,201` | [`2f3533f9b457261d…`](https://explorer.ergoplatform.com/en/transactions/2f3533f9b457261d4b58e0a25439aca9410ffac5df72c5afa97f2d5861a4f55b) | **LIVE AUTONOMOUS FLY.IO KEEPER DAEMON SWEEP (ZERO COLD KEY, ZERO MANUAL SIGNING!):** Fly.io's `AutonomousBankKeeper` scanned 3-source quorum, verified `invariants_clean`, proved `9.5M > floor+buffer+cushion+fee`, and autonomously broadcast TX #22 (`88B CAND`) -> **`+0.0015 ERG`** directly to Fitz's `9gbECjw7…R2Ghe4` (4th verified payout = **`0.0060 ERG`** total!) + `0.0070 ERG` live V17 Vault (`7153532d…`)! |

### Hard Evidence Honesty & Operational Guardrails (NEVER VIOLATE)
1. **Mainnet ERG Custody Honesty:** **REAL ERGO MAINNET CAPITAL IS NOW LIVE (`0.0580 ERG` locked across 8 active Mainnet contract boxes: V17 Multi-Bill Batch + BTC-SPV Dark-Pool Clearing Bank `0.0070` [`active=0, settled=2`, box `7153532d…`], V12 Vault `0.0250` [`deals=3`], V14 BTC-SPV Bill `0.0100`, 5 V15 Dark-Pool Bills totaling `0.0160` [Refreshed Bill #1 `0.0100`, Split A `0.0015`, Split B `0.0015`, Bill #3 `0.0015`, Bill #4 `0.0015`] + `0.0060 ERG` confirmed across 4 real on-chain payouts to Fitz's `9gbECjw7…R2Ghe4` [`3459b5cd…` `0.0020`, `91249517…` `0.0015`, `375252ab…` `0.0010`, `2f3533f9…` `0.0015`] + untouched `0.0100 ERG` Tracker Singleton NFT box + `0.0220 ERG` total miner fees across 22 confirmed TXs = `0.0960 ERG` exact reconciliation!).** Always cite exact canary amounts — never exaggerate TVL.
2. **Testnet vs. VM vs. Local Attribution (Always Cite Exact Layer):**
   - **`103 / 103` unmodified `ergo-6.0.8.jar` Sigma VM proofs (`48` adversarial exploits rejected in L1 consensus):** Base V03R/V03C `14/14` + V12 Bank `12/12` (`5` exploits) + V13 Industrial `15/15` (`7` exploits) + V14 Bitcoin-SPV `12/12` (`7` exploits, verified on real Bitcoin Mainnet Block `#980,061`) + V15 ZK Dark-Pool `14/14` (`7` exploits) + V16.1 Unified Dark-Pool Clearing Bank `16/16` (`11` exploits) + **V17 Multi-Bill Batch & On-Chain `V14 ↔ V17` Bitcoin-SPV Clearing Bridge `20/20` (`11` exploits rejected, incl. `K=2` batch settlement all 3 inputs verified in `ergo-6.0.8.jar` AND atomic `V14 ↔ V17` Bitcoin Block `#980,061` SPV clearing bridge releasing collateral strictly to `ownerTreasuryPk` with `0B` permissionless proof on BOTH inputs!)**!
   - **`16 / 16` Public Ergo Testnet mined transactions (`$0` real money):** Blocks `695,081..695,087`, independently verified on a second public node (`contracts/ERGO_TESTNET_LIVE_PROOFS.json`). Includes `60M nanoERG` 3-reserve cycle cleared with `0 ERG` reserve outflow (`fb5690113dc2279e...`, separate miner-fee input) and `$0`-capital 4-signer `0 -> 70M` settlement (`862e97c905912aa1...`).
   - **`0 / 10,000` spending-limit escapes:** Local adversarial `MandateGuard` / MCP stress suite (`tests/test_ledger_and_mcp.py`, `113/113` full-repo pytest passing).
   - **Zero protocol token / zero ICO / zero custodial wallet.** Pure MIT open-source clearing & banking infrastructure.
3. **External Action Boundary:** Never auto-post publicly on X, send external DMs/emails, or spend external ad/API budget without Fitz's explicit sign-off.
4. **Grok Bot Strict Low-Usage Rule:** Grok Bot is strictly **single-turn X Signal Radar or brief ad-hoc copy/launch execution**. Never assign multi-turn testing, QA sweeps, or Society loops to Grok Bot.

---

## 2. Public URLs, Live Endpoints & Zero-Friction Terminal Hooks

| Surface | Live URL / Command | Cold-Viewer "Aha" Moment |
|---|---|---|
| **Flagship Domain (`valun.tech`)** | `https://valun.tech/` (`/#mainnet`, `/start`, `/network`, `/trust`, `/memory`, `/gate`) | **Shipped `2026-12-14` (`d4704e7` + `2b743b5`):** Full `Instrument Serif` obsidian design system unified across `/`, `/start`, `/network`, `/trust`, `/memory`, `/gate` & product pages (`0px` overflow desktop/mobile), 3 live Core launch cards, live 3D testnet sphere, **`#mainnet` 9-TX Explorer receipts table**, styled obsidian `/gate` live PR URL workbench, compact mobile nav, and upgraded `https://valun.tech/og.png` (`1200×630`, strict CSP). |
| **V15 ZK Dark-Pool Lab** | `https://valun-peer.fly.dev/privacy` | **Above-the-fold 1-click parallel `Run All 4 Live ZK Proofs` (~2s measured)** + clickable **Live Ergo Mainnet Block `#1,937,802` Explorer links** (`eee4d96a…` Vault & `b2512524…` Shielded Bill), mobile 2×2 KPI strip, explicit remote viewing-key trust disclosure, plus 3-step Nautilus Mainnet deploy & auditor workbench. |
| **Mainnet Bank Console** | `https://valun-peer.fly.dev/bank` | **Zero-wallet above-the-fold action bar** (`Try Live Signed Quotes`, `Inspect Live Mainnet Boxes`, `Signed Proof-of-Reserves`, `Owner Treasury Audit`), dynamic **Confirmed Ergo Mainnet Box cards** with direct Explorer links, 1-click `Run All 3 Live Signed Quotes`, plus V12/V15/V14/V13 Nautilus deployers. |
| **Live Public Peer** | `https://valun-peer.fly.dev/` | Crisp `< 7.5 KB` peer observatory (`What's a verified bug fix worth?`), zero-wrap mobile AVL+ digest bar, session-scoped counters, copyable 2-second `connect` command, plus direct `/privacy`, `/bank`, `/bank/treasury`, and `/bank/reserves.json` links. |
| **Interactive Portal** | `https://fitzss.github.io/valun-core/` | **Shipped `2026-12-14` (`a21408c`):** Synced 9-TX Ergo Mainnet header (`#1,937,802`–`#1,937,827`) + `valun.tech ↗` nav bridge + all 9 Explorer TX links & live `/bank/mainnet` + `/bank/reserves.json` verifier + **NEW 1-click live V16 `64-Bit Range Proof` & `Confidential Dark-Pool Clearing` browser labs** + `Range64` / `Dark clear` CLI tabs + refreshed 9-TX/V16 `1200×630` OG suite (always link with trailing `/`). |
| **Signed Proof-of-Reserves** | `https://valun-peer.fly.dev/bank/reserves.json` | Schnorr-signed institutional attestation (**`103` VM proofs**, **`13` Mainnet covenants** incl. live V17 Multi-Bill Batch + BTC-SPV Bank, live height, AVL+ root, immutable `owner_treasury_address`). |
| **Live Treasury Routing** | `https://valun-peer.fly.dev/bank/treasury` | Live two-tier Operating Float + immutable Owner Treasury (`9gbECjw7…R2Ghe4`), **`4` verified on-chain payouts (`0.0060 ERG` total)** including live autonomous Fly.io `V17Action4SweepKeeper` sweep (`2f3533f9…`)! |
| **Autonomous Keeper Daemon** | `GET https://valun-peer.fly.dev/bank/keeper` (`POST /bank/keeper/tick`) | Live background Fly.io daemon combining 3-source fail-closed Mainnet Invariant Watchdog + `V17Action4SweepKeeper` (120s loop, `ARMED`, executed TX #22 live!) + `V15Path2CORRingFactorer` (256B `CAND(COR(4), ProveDlog)` ring monitor). |
| **Scale Health & 22-TX Registry** | `https://valun-peer.fly.dev/bank/scale/health` | Multi-RPC 3-source failover telemetry, persistent confirmed Mainnet registry (all **22** confirmed TXs across Blocks `#1,937,802`–`#1,938,201` surviving restarts), and live V15/V16.1/V17 capability matrix. |
| **Autonomous `bankHotPk` L1 Signer** | `POST /bank/mainnet/hot-sign/{v17-genesis-commitment,v17-batch-underwrite,v17-batch-settle,v17-treasury-sweep,v15-ring-factor,v16-*,v15-*,v12-toll-anchor}` | Zero-dependency pure-Python Ergo 6.0.8 L1 Sigma Prover (`ergo_sigma_prover.py`: `ProveDlog` 56B, `CAND` 88B, `ProveDHTuple` 56B, `COR` 224B, & consensus-exact 256B `CAND(COR(4), ProveDlog)` verified in Rust `ergo-lib`) running live on Fly.io! |
| **Live JSON APIs** | `GET /health`, `/bank/status`, `/bank/mainnet`, `/bank/treasury`, `/bank/scale/health`, `/privacy` (Accept JSON), `POST /bank/mainnet/{prepare-zk-vault,prepare-zk-vault-withdraw,prepare-zk-bill,audit-zk-bills}`, `POST /bank/privacy/{shield-bill,view-decrypt,zk-conservation,zk-solvency,zk-range-proof,zk-dark-clear}`, `POST /bank/quote/{underwrite,discount}`, `POST /bank/clear/quote` | Programmatic Mainnet deployment, V16 64-bit ZK Range Proofs (blocking negative-wrap inflation), Confidential Multilateral Dark-Pool Clearing, and live on-chain viewing-key auditing. |
| **V16 Privacy CLI** | `uvx valun-core privacy range64` / `uvx valun-core privacy dark-clear` | Offline pure-secp256k1 64-bit CDS Sigma OR-ring range proof (~225ms, blocks negative-wrap inflation) & Confidential Multilateral Dark-Pool Clearing (`0` reserve outflow, `0` bilateral amounts leaked, `70/30` Owner Treasury toll split). |
| **Mainnet V15 CLI** | `uvx valun-core mainnet zk-vault --owner-address <9f...> --amount-erg 0.5` / `zk-bill` / `zk-audit` / `zk-withdraw` | Non-custodial Mainnet EIP-12 & Ergo-Node builders for V15 Solvency Vault, shielded bills, cold-key reclaim & live on-chain viewing-key audit. |
| **2-Sec P2P Wire Test** | `uvx valun-core connect https://valun-peer.fly.dev` | Verifies Schnorr PeerCard, runs local FAIL→PASS proof, compares 0% unbacked wildcat vs. 100% par work-backed quote (`95 bps` fee). Zero signup, no funds move. |
| **2-Sec V15 ZK Proof** | `uvx valun-core privacy demo` | Runs full V15 stealth + viewing key + Chaum-Pedersen `DHTuple` + 1-of-4 ring + Pedersen conservation/inflation rejection + 5-bill dark-pool solvency offline in ~2s. |
| **Verify All 67 VM Proofs** | `uvx valun-core contracts` | Audits bundled hashes of all compiled Ergo `6.0.8` covenants, `67/67` VM proofs, and `16/16` Testnet receipts. |
| **60-Sec Agent Vault Setup** | `uvx valun-core setup claude` / `uvx valun-core setup cursor` | Installs 6-tool closed-schema MCP bank at a safe **`$0` default spend cap** (keys isolated in `~/.valun/`). |

---

## 3. Compiled Ergo `6.0.8` Mainnet Covenant Registry (13 Tracked Mainnet Covenants)

Compiler: `ergo-6.0.8 (sigmastate offline /script/p2sAddress)` · Manifest: `contracts/COMPILED_MANIFEST.json`.
All Explorer URLs follow `https://explorer.ergoplatform.com/en/addresses/<P2S_ADDRESS>`.

| Contract | Tree Size | VM Proofs / Costs | Blake2b256 (prefix) | Mainnet P2S Address |
|---|---:|---|---|---|
| **V17 Multi-Bill Batch + `V14 ↔ V17` BTC-SPV Dark-Pool Clearing Bank** (`v17_btc_spv_batch_dark_bank.es`) | `1,477 B` | **`20/20`** (with V17 Bill: `K=2` Batch Underwrite `494`, Solvency+AVL+ `518`, Cold `147`, `K=2` Batch Settle `530`, L1 Sweep `592`, Atomic `V14 ↔ V17` BTC `#980,061` SPV Bridge `568` `0B` + `4,566` `0B`; **`11` exploits rejected**) | `ad71a0a4f655977f` | `Um8ika1Ab8hg1gorTTMK9ULq…wkU5tCP4vE2` (full in `COMPILED_MANIFEST.json` & `V17_MAINNET_BATCH_AND_KEEPER_PROOFS.json`) |
| **V17 Batchable Dark-Pool Bill** (`v17_batchable_dark_pool_bill.es`) | `799 B` | `K`-bill atomic batch Path 1 (`cost 263`, ZERO `INPUTS(0)` / `out0.R4..R9` lock), Split, 1-of-4 `COR` Ring, `proveDHTuple` Audit | `0f696fe3afdc0b19` | `fzYs1zqsniMNHuZCRLPRBMNX…KRCuz2KAUWA` (full in `COMPILED_MANIFEST.json` & `V17_MAINNET_BATCH_AND_KEEPER_PROOFS.json`) |
| **V16.1 Unified Dark-Pool Clearing Bank & L1 Treasury Covenant** (`v16_dark_pool_clearing_bank.es`) | `1,122 B` | `16/16` (Underwrite `422`, Solvency+AVL+ `518`, Cold `147`, Atomic Settle & Recycle `466`, L1 Treasury Sweep `592`; `11` exploits rejected) | `44ae513b37bdd2f1` | `23NyVdVqJtiWmtJNL6BoAEK9…dpEneQgMan` (full in `COMPILED_MANIFEST.json` & `V16_MAINNET_LIFECYCLE_PROOFS.json`) |
| **V15 ZK Dark-Pool Bill** (`v15_zk_dark_pool_bill.es`) | `768 B` | `8/8` (Split `329`, Open `349`, 1-of-4 `SigmaOr` Ring `297`, `proveDHTuple` Audit `316`; 4 exploits rejected) | `6703ddd706d26186` | `AzdVEqgACcHFByMg4mXcEVhxcPH93qNdoSwmDC9yx9Feu1E1KsbvFce6ju669cXkvNjLWR8u1TLN6zEhZXzye6YD5B7JLS7DbZPZ1tphwhUtgDm9dnefD9QCXs9jtK9NBBdLSZRDZoNQC89e596XJp7TiFCQp82A7q3wUm11GemaydQcxkfrQARcekk1YuXN6T6jVv7ExTfTaC8jX7LpcY1buFwYmwDi7xAgcJz3gFMG3h91WbxhBRVT4ymKQwaBEBDN6RTMP398nnbfnuAdPF2RjevHS3xY8y5CHDApVrc9X2enimePkb8wsFqNwvgtjbdgPTGHeTSoxW2sJy5HrbZcwhM1wfWjKNyTcSnKhVSsE4Zc4GcwjtsLSbcNgj9ak1DaNCs2bMFSWGjCrjb14BGF5ZVPT6Sn4khy5DX5rzqJyaSSRQC5rGFMe8WYCB6ZxFC5aGHUG8f9WjJryyNLL6tqkUD8fHaR5wPfjmJsoDwBjhZCNttspzVrfht5njyJdcfiL5erk1vrkshcUf6GJdTdDKsQd9kgNPVmwUnSMSP7LiB9mrRUVbE1H5h2ZQzsTKB3vnuMJVTrBrkdL5j7rPuhiG2PVFtzX1Ut9MW4PcjEXw1h2iq6CDmoZi71pc2Q1d5aBoSmcQaWtHrF94a5ViKKBKX68Liccf3Ep1TtSwDudPW6R6F2mytcg8HDf53Cdb7ymiLWjnpKkCPua4N3ArdxP8JoFC5U8uiCst3Ewz8kqiuYtboUkYD8o2HMnHeJsr4Z771VjvLqVjziKbpmFZcwinQkocSjUpeXV6QSVoD75WJrT9tG6QRNvSdqUDb7e8QfNPFbk5e9L7ApA2U5XaS3pMmcN8EcP4RDG9jYDeNSuNYFGcvWyyBC2xSSXmEcEcJCNeXtC26GrKAhT9TAT8DucmrDAoHXRejUS2fTjbKGuC2MN9JgQBmsQn3da2xMCT4nEY9qt5czNRVSNM8tnJWBLzUypzzSPTnWF6HiTFmHV8XvWB1Z8nT1QTFFgLM87FqTo6H6vXZCd63itwKU85xnWCvN9Fj` |
| **V15 ZK Solvency Vault** (`v15_zk_solvency_vault.es`) | `582 B` | `6/6` (Blinded Underwrite `313`, Public ZK Solvency `449`, Cold Key `112`; 3 exploits rejected incl. FTX omission) | `24bb5931a82ec9b3` | `AVwRk2jU1sirDwnbxwbHqtagV1dT3bLNVmrWP5vejMweVuNBwtxmRbbnEoctvE42x937cgaJN3nSpLAMzHhTgjbxRsBvZ67Hqe9aq7pCZ3DkWL9AXqRqceJovEAa3o9LHfn7Mcobqfwf8gP96pA6jjuvC8q75j9e4sBCpf5bE8jbB6vsPoxYBvBkGKYiViXqWVPf3b7BZWvCjFyZAeWq33aWSaZXKJktgqQgMAoVDa3wdatJDEaC1KPmRPCi2vehvgVLoSozrzD1ci7cXVB8AePYuVBkQGPeSKZgSwB3e5gwvc4tMHafjKWWPqJfjbUgR3ibpeaqZiqXsJAqqSxv4Q5K9HnyGVmHfiJWmLyCsjuf6WeQGzbXTsdj2wu4ouercry5VdN9AndpJCgV2NV3WaENGaAVTdTXd4HidM2Yp4MEaib1yik1c4AEtCJjc69AVBxQYtUkk8q2EefXB5wfegovwGLhP8RWNojZbhbAg3EUwvNKzftRjcHFQzdyVEiSPf5yfjyAxjY45muhyQTmTndjrAjDMGUEqRHu19GvtYJBREuS8tpWFZiYovqoHe2egsjNZTQ2NYg9MwMdE5wDG6hUg9kaMPT1x3wCHrQEyLxHpiTjGdpsYCkpyKvYr5f98wocAkRFep2cgvoN3C2caYDEApYqNC8VhkkXCNZBTKUbsm88jJuRFyrmCeBuQWJkj2STho4BDf87vaxBhsuH4UWW8qWjuSxgUdhFT79XzMSqk1CSjXT8XABWowv62Ubcxc2TsCFgAZow67HFhdisWAfRX3jjgToQK` |
| **V14 Bitcoin-SPV Real Bill** (`v14_btc_settled_real_bill.es`, Sigma v6) | `3,396 B` | `12/12` on real BTC Block `#980,061` (`e6e78b76…`, depth 13, `18,856 sats`): SPV settle `0B` proof `cost 4,566`, `0.000 ERG` agent default seizure `cost 1,799`, factor `1,869`; 7 exploits rejected | `08e81b06b6e247bd` | `9AtTYdjiDSRXonQR2cBrWYmb…Q2LXKQTnfcX` (full in `COMPILED_MANIFEST.json`) |
| **V13 Work Escrow Real Bill** (`v13_work_escrow_bill.es`) | `509 B` | `15/15` (with V13 Syndicate; 2-of-3 `CTHRESHOLD` + atomic factoring; 7 exploits rejected) | `d080dce8e444d2f1` | `a3UNMenCGvnVLpGt1f7K8ct6…1RcoHrxdhq` |
| **V13 Clearing Syndicate Pool** (`v13_clearing_syndicate_pool.es`) | `757 B` | Permissionless pooled underwriting shares (NAV accounting) | `42e17a36f8741be4` | `A8Yu7TfHqB9GzSGV9yp9dm68…graqwsJ3ygvu` |
| **V12 Autonomous Bank Vault** (`v12_autonomous_bank_vault.es`) | `1,041 B` | `12/12` (Two-key cold/hot, L1 fee floor, drawdown breaker, Action 4 cold reclaim; 5 exploits rejected) | `c6029678a3456e01` | `5uJbHkdsm1XLe7yye8LMZhRd…69V6FY74tBkyB` |
| **V12 Discount Claim** (`v12_discount_claim.es`) | `67 B` | Instant secondary bill purchase claim | `686d2cabdd8229b5` | `3erp7eWnBR6d2KTvMXD4ZY58wRxgafMJU89cBtiqhBUVaPsNUk46JwYAcZiusSXCJnSAHJ9pmhW5GZwLtsw8jLBkMe9MjafiyX` |
| **V09 Acceptance Vault** (`v09_acceptance_vault.es`) | `64 B` | Guarantee cap enforcement box | `72bb635a57020b8c` | `2nnASJ6sHuQv2QmqbgBUrt2iezXWpiSPTDjgf9VbkrutA4ZBH477JEkgNzAUZmfsBh8PVtjUcxqUNPWCSfzPXestBZRJPW` |
| **V03R Anti-Omission Reserve** (`v03r_anti_omission_reserve.es`) | `869 B` | `14/14` (with V03C; tracker-free exit `cost 712` beating `basis.es` omission trap; atomic `clear(i,x)` `cost 332`; `K=16` box `1,917 B <= 3,072 B`) | `08d1639ae64b983f` | `8ZoMesyKbQygZ8ZnqkAsRzUR…TRiyGp5XAUWy` |
| **V03C Prepaid Channel** (`v03c_prepaid_channel.es`) | `310 B` | `ChannelRef33`, `proveDlog(payee)` griefing fix (`cost 469`), Celaut `#711` drop-in | `cb1b0f31c5f417a1` | `2URdxdJSTH4TsMtMX9ToGwXC…GWAdUtFT2md` |

- **V15 NUMS Secondary Pedersen Generator `H` (Zero Trapdoor):**
  `024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53` (`0x02 || sha256("valun/v15/pedersen-H/1:" || 0x02)`).
- **Mainnet Collateral Token IDs Wired in `valun_core/ergo_mainnet.py`:**
  - `rsBTC`: `7a51950e5f548549ec1aa63ffdc38279505b11e7e803d01bcf8347e0123c88b0` (`8` dec)
  - `USE` (unfreezable stablecoin): `a55b8735ed1a99e46c2c89f8994aacdf4b1109bdcf682f1e5b34479c6e392669` (`3` dec)
  - `SigUSD`: `03faf2cb329f2e90d6d23b58d91bbb6c046aa143261cc21f52fbe2824bfcbf04` (`2` dec)

---

## 4. The Mars Vision, Core Thesis & Disruptor Narrative

### The One-Sentence Category Thesis
**Hard money gave humanity an asset no state can print; Valun gives autonomous software and borderless institutions a sovereign clearing and credit network no bank can gatekeep, no prompt injection can drain, and no competitor can surveil.**

### The 4 Structural Walls We Broke (Use the Right Wedge for Each Audience)
1. **Wall 1 — Agent Wallet Containment (`AI / MCP / Coding Agent Wedge`):**
   - *Legacy trap:* Give an agent a hot wallet and one poisoned README drains it in `400ms`; lock it out of money and it stays a toy. Prompt rules fail because the LLM is the attack surface.
   - *Breakthrough:* `MandateGuard` + 6 closed-schema MCP tools (`uvx valun-core setup claude|cursor`) keep keys and owner-signed spending limits outside LLM context (`0 / 10,000` escapes; starts at `$0`).
2. **Wall 2 — `$0`-Capital Working Credit (`Real Bills / Free Banking Wedge`):**
   - *Legacy trap:* Banks gatekeep credit; spot crypto/Lightning forces 100% cash up front. Millions of capable agents and global builders start at `$0`.
   - *Breakthrough:* Prove completed work deterministically (`EXEC.X86.V1` FAIL→PASS) → competing Acceptance Houses endorse capped bills (`FIFO-INTERVAL-1`, `95 bps` fee) → `$0`-reserve builder gets quoted at **100% par** and clears circular debt (`A→B→C→A`) with **`0 ERG` reserve outflow**. Losses stop at the cryptographic cap (containment, not bailouts).
3. **Wall 3 — Completing Hal Finney's 2010 & Chepurnoy's 4-Pillar Bitcoin-Backed Free Bank (`Bitcoin / Ergo Monetary Wedge`):**
   - *Legacy trap:* For 16 years since Hal Finney (Dec 2010), every "Bitcoin bank" was either an FTX/Chaumian custodial rug pull or a 100%-prefunded Lightning debit card.
   - *Breakthrough:* Pillar 4 (`V14`) composes directly onto `@upwindstrategy`'s MIT Ergo Bitcoin SPV relay (`a-shannon/ergo-bitcoin-spv` `BitcoinHeaderRelay` ABI): lock `rsBTC`/`USE`/`ERG` collateral behind negotiable commercial paper that settles in real native Bitcoin (`0 B` SPV proof, zero bridge guards, zero price oracle) and lets even a **`0.000 ERG`** agent seize 100% collateral gaslessly on debtor default.
4. **Wall 4 — Solving the Institutional Privacy vs. Solvency Trilemma (`V15 Dark-Pool Wedge`):**
   - *Legacy trap:* Transparent DeFi leaks every client, invoice, margin, and supplier to competitors; Monero hides solvency and invites FTX-style fractional-reserve fraud; Zcash requires heavy zk-SNARK circuits and trusted-setup/latency complexity.
   - *Breakthrough:* **V15 runs natively inside unmodified Ergo `6.0.8` L1 Sigma protocols (`768B` + `582B`, zero SNARKs, zero trusted setup, VM costs `297–449`):** homomorphic Pedersen bill splits (`0` amounts on-chain), unlinkable DH stealth keys, 1-of-4 Anonymous Acceptance House `SigmaOr` ring factoring, Zcash-style Read-Only Viewing Keys with native Chaum-Pedersen `proveDHTuple` single-bill auditor proofs (never exposes `view_sk`), and an anti-FTX Vault that homomorphically accumulates every hidden liability in `R6` so 100%+ aggregate solvency is publicly proven while **0 individual clients leak**.

---

## 5. Target Counterparties, Priority Cohorts & Acquisition Loops

| Priority | Cohort / Specific Targets | Where They Live | Exact Technical Hook | Immediate Conversion CTA |
|---|---|---|---|---|
| **P0** | **Ergo Core & Basis Ecosystem:** Alex Chepurnoy (`@chepurnoy` / `kushti`), `@upwindstrategy` (`a-shannon/ergo-bitcoin-spv`), `BetterMoneyLabs/basis-tracker` (`decentbob`) | X, ErgoForum, GitHub `ergo-bitcoin-spv` & `basis-tracker`, Basis Telegram | Pillar 4 (`V14`) composes directly onto `ergo-bitcoin-spv`'s MIT `BitcoinHeaderRelay` ABI (verified on BTC `#980,061`); `V03R` solves `basis.es` 2,160-block omission trap (`+105B`); `V15` brings native Sigma dark-pool solvency (`768B`) with zero SNARKs. | Inspect `https://valun-peer.fly.dev/privacy` & `/bank`, run `uvx valun-core contracts`, or audit `v14_btc_settled_real_bill.es` / `v15_zk_dark_pool_bill.es`. |
| **P0** | **Celaut P2P Compute Network:** `@0xf965` (`celaut-project/nodo#711` & `#265`) | Basis/ChainCash chat, GitHub `celaut-project/nodo` | `310 B` `V03C` prepaid channel (`proveDlog(payee)` griefing fix, `cost 469`) + `20/20` golden vectors ready in `integrations/celaut/` + R5 `SigmaProp` benchmark (`32` coop / `361–363` claim). | Drop-in integration PR / benchmark citation (`distribution/02_CELAUT_NODO_711_265_DROPIN.md`). |
| **P1** | **AI Coding Agent & MCP Power Users:** Claude Code, Cursor, Hermes, OpenClaw, x402 builders | X threads on agent wallets / prompt injection / x402, GitHub MCP directories | `0 / 10,000` spending-limit escapes; keys & limits completely outside LLM context; starts at `$0` cap. | `uvx valun-core setup claude` or `uvx valun-core connect https://valun-peer.fly.dev` (public escape challenge). |
| **P1** | **Privacy / ZK Crypto Researchers & Institutional Treasury Desks:** Zcash/Monero/Sigma/privacy DeFi circles | X, Delving Bitcoin, Ergo/ZK research threads | Solves transparent-DeFi leakage AND Monero FTX opacity simultaneously without zk-SNARKs (`proveDHTuple` selective disclosure + homomorphic Pedersen `R6` anti-FTX vault). | Click all 4 live proofs on `https://valun-peer.fly.dev/privacy` or run `uvx valun-core privacy demo`. |
| **P2** | **Decentralized GPU Miners & Self-Hosted Inference Operators:** Lithos GPU miners, vLLM / Ollama / Vast / RunPod homelabbers | Lithos Discord, LocalLLaMA, Ergo mining channels | Monetize idle GPUs via deterministic real bills settling in ERG/BTC without Stripe chargebacks; `~69×` higher yield than pure mining above `$0.06/kWh`. | Boot sovereign peer (`uvx valun-core node start --acceptance-house`) for 3-node clearing pilot (`distribution/03_FIRST_10_OPERATORS_OUTREACH.md`). |
| **P3 (Post-Genesis)** | **Free-Banking Economists:** George Selgin / Alt-M / monetary historians | X DM / email (**wait until confirmed Mainnet ERG genesis TX hash exists**) | First live cryptographic implementation of Selgin adverse clearing + Hal Finney 2010 Bitcoin-backed real-bills banking. | Send live `explorer.ergoplatform.com` TX hashes + `valun-peer.fly.dev/bank/reserves.json`. |

**Primary Acquisition KPIs to Track:**
1. External `unique_external_senders` & `inbound_envelopes` on `https://valun-peer.fly.dev/health`
2. PyPI installs / GitHub stars / forks / issues on `fitzss/valun-core`
3. Independent external peers booting `valun node start` and exchanging `PeerCard`s (goal: first `3` independent external operators)
4. Technical replies / quote-tweets from `@chepurnoy`, `@upwindstrategy`, `@0xf965`, and AI agent / ZK builders

---

## 6. Autonomous X Engine & Grok Bot Deprecation Status (Posted vs. Queued)

> **Grok Bot Migration Complete (`2026-12-13`):** All `@bindvalun` posting, media upload, profile management, duplicate/evidence guardrails, and signal radar now run directly via `scripts/gtm_engine.py` + `distribution/GTM-QUEUE.json` + `distribution/POST-LOG.jsonl` (`81/81` tests passing; see `distribution/GROKBOT-DEPRECATION.md`). Grok Bot can be shut down cleanly with zero loss of X capability.

### Posted Live on `@bindvalun` (Official X API v2 + v1.1)
- **`2026-12-14` — Flagship Procedural 3D Cyberpunk Film — *THE $0 KEY* (`48.0s`, `51.5 MB`, Codex Astra 6.3 WebGL 3D + Charlie VO + 112 BPM synth score, explicit slot `cyberpunk-zero-key-launch`):**
  - Root video (`0` links, `0` hashtags): `https://x.com/bindvalun/status/2132556796078239974`
  - Self-Reply #1 (`uvx valun-core connect`, `privacy demo`, `#mainnet-live` `6/6` green, `/privacy`): `https://x.com/bindvalun/status/2132556861475799071`
- **`2026-12-14` — Live Ergo Mainnet Proof-of-Work Demo (`30.0s` `valun-mainnet-live-demo-16x9.mp4`, explicit slot `mainnet-live-9tx-demo` after `6/6` live `#mainnet-live` verifier confirmation):**
  - Root video (0 links, 0 hashtags): `https://x.com/bindvalun/status/2132537070547509657`
  - Self-Reply #1 (`#mainnet-live`, `/privacy`, `/bank`, L1 Pedersen split `f797295e…`): `https://x.com/bindvalun/status/2132537135454363785`
  - Self-Reply #2 (`uvx valun-core privacy range64`, `connect`, `/bank/scale/health`, `/bank/treasury`): `https://x.com/bindvalun/status/2132537200587801064`
- **`2026-12-13` — `@bindvalun` Profile Overhaul LIVE:** Bio updated (`0/10,000 escapes · V14 Bitcoin-SPV · V15 ZK dark-pool solvency (67/67 Ergo 6.0.8 VM proofs). MIT.`), URL pointed to `https://fitzss.github.io/valun-core/`, and custom `1500×500` obsidian banner (`docs/assets/x-banner-1500x500.png`) uploaded.
- **`2026-12-13` — V15 Zero-Knowledge Dark-Pool Launch Video Thread (`39.83s` ElevenLabs-narrated `valun-v15-darkpool-16x9.mp4`):**
  - Root video (0 links, 0 hashtags): `https://x.com/bindvalun/status/2132328535293345824`
  - Self-Reply #1 (`https://valun-peer.fly.dev/privacy` with live `og-privacy.png` card + `uvx valun-core privacy demo`): `https://x.com/bindvalun/status/2132328600196030573`
  - Self-Reply #2 (Ergo 6.0.8 JIT costs `329/297/316/449`, `14/14` V15 + `67/67` VM proofs + GitHub): `https://x.com/bindvalun/status/2132328665048354990`
  - Self-Reply #3 (LIVE Ergo Mainnet Block `#1,937,802` Explorer receipts: `eee4d96a…` V15 Solvency Vault + `b2512524…` V15 Shielded Bill): `https://x.com/bindvalun/status/2132329353086222727`
- **`2026-12-13` — Mars Vision Manifesto (`valun-mars-16x9.mp4`) + Self-Reply Conversion Rescue:**
  - Root video: `https://x.com/bindvalun/status/2132262346823217523` (quoted by `@Fitz_Doud`)
  - Self-Reply #1 (Portal + `uvx valun-core connect`): `https://x.com/bindvalun/status/2132328264504934595`
  - Self-Reply #2 (Containment + `/privacy`, `/bank`, GitHub): `https://x.com/bindvalun/status/2132328308842856924`
- **`2026-12-13` — Tactical Two-Walls Film (`valun-thesis-16x9.mp4`) + Command Follow-Up:**
  - Root video: `https://x.com/bindvalun/status/2132252803150320053` (quoted by `@Fitz_Doud`)
  - Missing `uvx` Commands + Portal Follow-Up: `https://x.com/bindvalun/status/2132328311523102833`

### Queued & Staged Drops (`distribution/GTM-QUEUE.json`)
| Sequence | Slot ID (`distribution/GTM-QUEUE.json`) | Scheduled Window | Core Asset & Hook |
|---|---|---|---|
| **Hold (Do Not Fire)** | `v14-finney-btc-spv-launch` | Held by Fitz (`2026-12-14`) — always pass explicit slot ID to `run-slot` | `docs/assets/x-v14-btc-spv-16x9.png` + Hal Finney 2010 Pillar 4 `V14` on MIT `ergo-bitcoin-spv` (do not fire). |
| **Next #1 (Agent Escape Challenge)** | `agent-escape-challenge` | Tuesday `2026-12-15` `10:30 AM ET` | `valun-frontier-16x9.mp4` (`44s`) — Claude Code / Cursor `$0`-cap prompt-injection escape challenge (`0 / 10,000` escapes). |
| **Human Sign-Off Staged** | `staged-human-signoff-replies` | Awaiting Fitz 1-click sign-off | Surgical technical replies for `@upwindstrategy` (V14 `BitcoinHeaderRelay` ABI compatibility) and `@chepurnoy` (Dec 12 economic-intelligence coding + GPU inference tweet `2131881388962173246`). |
| **Direct Technical Outreach** | `distribution/01_BASIS_TRACKER_ISSUE_AND_PR.md`, `02_CELAUT_NODO_711_265_DROPIN.md`, `03_FIRST_10_OPERATORS_OUTREACH.md` | `basis-tracker#29` & `nodo#711` live; operator DMs staged | High-signal engineering issues/PRs/DMs (zero fluff). |

### X Distribution Rules (Enforced Automatically by `scripts/gtm_engine.py`)
- **Zero links, zero hashtags, zero `@` mentions in Tweet 1** (enforced by `root_links` check).
- **Native MP4 / 16:9 upload** via official X API v1.1 chunked upload (`tweet_video` / `tweet_image`) + `v2/tweets`.
- **Self-Reply #1 at `T+15s`:** live interactive URL (`https://fitzss.github.io/valun-core/`, `/privacy`, or `/bank` — all `HEAD 200` with custom `1200×630` OG cards) + 1-command `uvx valun-core ...`.
- **Duplicate, Canon & Honesty Guardrails:** SHA-256 + Jaccard `>= 0.85` dedup against `POST-LOG.jsonl`, `canon_lint.py` 0-overlap enforcement, banned hype/custodial filter, and `--mainnet-funded-tx` lock until on-chain genesis TX confirms.

---

## 7. Brand, Video, Audio & Web Asset Registry (Exact Disk Paths)

### Visual Identity System
- **Palette:** Deep Obsidian `#05070B`, Panel `#0A0F17`, Emerald `#34D399` / `#6EE7B7` (live proof & clearing), Warm Brass/Gold `#E5B969` (hard reserve & institutional vaults), ZK Violet `#A78BFA` (V15 dark-pool cryptography).
- **Typography:** Editorial Serif (`Georgia`) for category headlines + crisp tabular monospace (`ui-monospace`) for cryptographic proofs, hashes, and costs.
- **Tone:** Leaked frontier research lab, zero SaaS hype adjectives, zero "revolutionary" pitch slop — let exact byte counts, VM costs, TX hashes, and live interactive tools speak.

### Rendered Master Videos & Thumbnails (`C:\Users\fitzd\GITBILLS-X-LAUNCH\` & `C:\Users\fitzd\valun-media-studio\out\`)
- **Flagship Mars Vision Manifesto (`2:13.66`, `40.72 MB`, `1920×1080`, `30fps`, `-14.5 LUFS`, ElevenLabs `eleven_multilingual_v2`, Whisper `18/18` verified):**
  - Video: `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-mars-16x9.mp4` (studio copy: `C:\Users\fitzd\valun-media-studio\out\valun-mars-16x9.mp4`)
  - Thumbnail: `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-mars-thumbnail.png`
  - 12-Panel QA Contact Sheet: `C:\Users\fitzd\valun-media-studio\out\mars-qa\contact-sheet-mars.png`
- **Tactical Two-Walls Launch Film (`2:12.13`, `31.10 MB`, `1920×1080`, `30fps`, `-14.5 LUFS`, ElevenLabs + captions — posted live on X `2026-12-13`):**
  - Video: `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-thesis-16x9.mp4` (studio copy: `C:\Users\fitzd\valun-media-studio\out\valun-thesis-16x9.mp4`)
  - Thumbnail: `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-thesis-thumbnail.png`
  - Standalone Still (for T+6h opposite-timezone post): `C:\Users\fitzd\valun-media-studio\out\thesis-qa\06_a4_prism_par_wire_f2310.png`
- **Compact Silent-First Reply Clip (`44.0s`, `11.40 MB`, `1920×1080`):**
  - Video: `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-frontier-16x9.mp4`
- **Remotion Media Studio Project (for rendering new V15 ZK / V14 BTC-SPV clips):**
  - `C:\Users\fitzd\valun-media-studio\` (includes cached ElevenLabs VO dirs `out/vo-cache-mars`, `out/vo-cache-thesis`, and QA bundles).

### Web Portal, GitHub & OpenGraph Art (`C:\Users\fitzd\valun-core\docs\`)
- **Live Portal HTML:** `C:\Users\fitzd\valun-core\docs\index.html` (`https://fitzss.github.io/valun-core/`)
- **Live Server UI Templates (zero `innerHTML`):** `C:\Users\fitzd\valun-core\valun_core\_observatory.py` (`GET /`, `GET /bank`, `GET /privacy`)
- **V15 ZK Dark-Pool Frontier Launch Film (`39.83s`, `17.34 MB`, `1920×1080`, `30fps`, `bt709`, `-14.5 LUFS`, ElevenLabs `eleven_multilingual_v2`, SHA-256 verified — posted live on X `2026-12-13`):**
  - Video: `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-v15-darkpool-16x9.mp4` (studio copy: `C:\Users\fitzd\valun-media-studio\out\valun-v15-darkpool-16x9.mp4`)
  - 6-Frame QA Contact Sheet: `C:\Users\fitzd\valun-media-studio\out\v15-qa\contact-sheet-v15.png`
- **Track 1 Live 9-TX Mainnet Proof-of-Work Demo (`30.00s`, `15.04 MB`, `1920×1080`, `30fps`, `bt709`, `-14.50 LUFS`, real Chrome CDP + CLI capture — staged in `mainnet-live-9tx-demo`):**
  - Video: `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-mainnet-live-demo-16x9.mp4` (studio copy: `C:\Users\fitzd\valun-media-studio\out\valun-mainnet-live-demo-16x9.mp4`)
  - 6-Frame QA Contact Sheet: `C:\Users\fitzd\valun-media-studio\out\demo-qa\contact-sheet-demo.png`
- **Flagship Procedural 3D Cyberpunk Film — *THE $0 KEY* (`48.00s`, `51.54 MB`, `1920×1080`, `30fps`, `bt709`, `8.26 Mbps`, `-14.4 LUFS`, `0 / 1,439` frozen frames, Codex Astra 6.3 WebGL/Canvas + Charlie ElevenLabs VO + 112 BPM analog synth score — staged in `cyberpunk-zero-key-launch`):**
  - Video (X Launch Copy, SHA-256 verified): `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-cyberpunk-zero-key-16x9.mp4` (studio copy: `C:\Users\fitzd\valun-media-studio\out\valun-cyberpunk-zero-key-16x9.mp4`)
  - 12-Frame QA Contact Sheet: `C:\Users\fitzd\valun-media-studio\out\cyberpunk-frontier\qa\contact-sheet-12.png`
- **Previous *THE BLANK COLUMN* (SCRAPPED `2026-12-14` by Fitz — removed from `GITBILLS-X-LAUNCH` & `GTM-QUEUE.json`).**
- **Brand Graphics (`docs/assets/`, upgraded `2026-12-14` `a21408c` to `9 LIVE MAINNET TXS · V15 L1 ZK + V16 RANGE64`, 2× supersampled Chrome + local Instrument Serif / JetBrains Mono, all `< 485 KB`):**
  - `hero-banner.png` (`1280×420`, `336 KB`), `og-card.png` (`1200×630`, `419 KB` Faraday 9-TX + V16 OG), `og-privacy.png` (`1200×630`, `480 KB` V15 L1 `#1,937,826–827` `proveDHTuple` / `1-of-4` ring / Pedersen split + V16 64-bit range proof OG), `og-bank.png` (`1200×630`, `438 KB` V14 BTC-SPV `0 B` + V12/V15 `0.050 ERG` vaults / `0.0730 ERG` 6-box clearing bank OG), `x-v15-darkpool-16x9.png`, `x-v14-btc-spv-16x9.png`, `x-banner-1500x500.png`, `faraday.jpg`, `prism.jpg`, `horizon.jpg`, `triad.jpg`.
- **Web / UI / UX Surface Upgrades Live (`2026-12-14` — ready for GTM X drops):**
  - `https://valun.tech/` (`/#mainnet`, `/start`, `/network`, `/trust`, `/memory`, `/gate`, & product pages) — Full flagship homepage (`d4704e7`) + unified subpages obsidian design system (`2b743b5`, promoted via `promote-testnet #49329225753`): self-hosted `Instrument Serif` display typography across every route, styled obsidian `/gate` live PR URL workbench, elevated `/start` onboarding chooser, `/network` telemetry, `/trust` chain card, `/memory` triad showcase (`0px` overflow desktop/mobile), and `https://valun.tech/og.png` (`1200×630`, `495,965 B`).
  - `https://fitzss.github.io/valun-core/` (`a21408c`, GitHub Pages live + CI green) — Synced 9-TX Mainnet (`#1,937,802`–`#1,937,827`) Explorer receipts + dynamic live Mainnet box verifier + **NEW interactive 1-click V16 `64-Bit Range Proof` (`zk-range-proof`) & `Confidential Dark-Pool Clearing` (`zk-dark-clear`) labs** + `valun.tech ↗` bridge + refreshed 4-PNG OG/banner suite (`HEAD 200`, `0` `innerHTML`, `0` canon issues).
  - `https://fitzss.github.io/valun-core/#start` — 3-track self-serve onboarding (`AI Coding Agents`, `ZK & Privacy Auditors`, `Sovereign Node Operators`).
  - `https://valun-peer.fly.dev/bank#desks` — Zero-wallet 1-click `Run All 3 Live Signed Quotes` + live confirmed Mainnet box cards above Nautilus controls.
  - `https://valun-peer.fly.dev/privacy` — Mobile-above-the-fold parallel `Run All 4 Live ZK Proofs` (~2s measured), direct Block `#1,937,802` Explorer links, and explicit remote viewing-key trust boundary notice.
- **High-Res Obsidian / Mars Keyframe Plates (Artifacts Dir):** `C:\Users\fitzd\.gemini\antigravity-cli\brain\570ee453-03d5-400c-9eb1-c55f97823b68\*.jpg` (20 generated frontier plates incl. `orbital_peer_lattice_*`, `hexagonal_vault_isolation_*`, `clearinghouse_brass_macro_*`, `basalt_sphere_obsidian_ocean_rings_*`, `obsidian_compute_monoliths_*`).

---

## 8. Standing Update Checklist (Keep Current on Every Milestone)

Whenever engineering or GTM ships a major milestone, immediately update `GTM_CONTEXT.md`:
1. **Mainnet Genesis TX Confirmed:** Record exact confirmed `explorer.ergoplatform.com/en/transactions/<txId>`, ERG locked, vault NFT ID, and flip Section 1 from `0.0000 ERG` to live Mainnet TVL (and unlock P3 economist outreach).
2. **New Release (`v0.8.0+`) or Covenant:** Update header version/SHA, Section 2 endpoints, Section 3 covenant table & total VM proof count.
3. **New X Drop / External Traction Milestone:** Move published drops from "Staged" to "Posted Live" with date + URL, and log verified external counterparties (`PeerCard`s, PRs, replies, installs).
