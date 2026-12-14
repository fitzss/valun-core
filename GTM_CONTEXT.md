# VALUN CORE — Autonomous GTM & Marketing Context (`GTM_CONTEXT.md`)

> **Last Updated:** `2026-12-13T23:00-05:00` · **Shipped Release:** `valun-core v0.8.0` (live on PyPI + GitHub Release + Fly.io)
> **Purpose:** Single source of truth for the dedicated GTM/Marketing Antigravity session and Grok Bot single-turn X drops. Engineering updates this file on every major release or live Mainnet milestone.

---

## 1. Live Production State & Hard Evidence Guardrails

### Live Infrastructure (Verified Over HTTPS `2026-12-13`)
- **Live Public Peer & Bank Node (Fly.io `iad`, Machine `899760b60ee138`):** `https://valun-peer.fly.dev`
  - **Persistent Bank Hot Schnorr Pubkey (`VALUN_NODE_SEED`):** `033d1c517e718c20f6492cf6e33812fb4dc5fb360cbdfc28ef3e5b768c75098eb8`
  - **Live Ergo Mainnet Quorum:** `3/3` sources (`213.239.193.208:9053`, `159.65.11.55:9053`, `https://api.ergoplatform.com/api/v1`), verified at Mainnet height **`#1,937,788`**, tracking **`10`** compiled Ergo `6.0.8` Mainnet covenants.
  - **Note on Telemetry Counter:** `unique_external_senders` and `inbound_envelopes` on `/health` reside in container SQLite and reset to `0` on image redeploys (currently `0` immediately post-`v0.7.0` deploy).
- **Interactive Portal & Static Verifier (GitHub Pages):** `https://fitzss.github.io/valun-core/`
- **PyPI Package (`0` runtime deps, Python 3.12+, MIT):** `https://pypi.org/project/valun-core/` (`v0.8.0` live; `Release` CI green)
- **Official MCP Registry:** `io.github.fitzss/valun-core` (`server.json` at `0.8.0`, `uvx valun-core mcp`)
- **Canonical Git Repo:** `https://github.com/fitzss/valun-core` (local checkout `C:\Users\fitzd\valun-core`, branch `main`)

### Hard Evidence Honesty & Operational Guardrails (NEVER VIOLATE)
1. **Mainnet ERG Custody Honesty:** **`0.0000 ERG` of real Mainnet capital is funded on-chain yet.** All `10` Ergo Mainnet P2S covenants are compiled, live-indexed, and ready for 1-click Nautilus cold-key genesis funding (`https://valun-peer.fly.dev/bank`, recommended canary `0.5–1.0 ERG`), **never claim real Mainnet ERG is locked or settled until a confirmed `explorer.ergoplatform.com/en/transactions/<txId>` hash is recorded here.**
2. **Testnet vs. VM vs. Local Attribution (Always Cite Exact Layer):**
   - **`67 / 67` unmodified `ergo-6.0.8.jar` Sigma VM proofs (`26` adversarial exploits rejected in L1 consensus):** Base V03R/V03C `14/14` + V12 Bank `12/12` (`5` exploits) + V13 Industrial `15/15` (`7` exploits) + V14 Bitcoin-SPV `12/12` (`7` exploits, verified on real Bitcoin Mainnet Block `#980,061`) + V15 ZK Dark-Pool `14/14` (`7` exploits).
   - **`16 / 16` Public Ergo Testnet mined transactions (`$0` real money):** Blocks `695,081..695,087`, independently verified on a second public node (`contracts/ERGO_TESTNET_LIVE_PROOFS.json`). Includes `60M nanoERG` 3-reserve cycle cleared with `0 ERG` reserve outflow (`fb5690113dc2279e...`, separate miner-fee input) and `$0`-capital 4-signer `0 -> 70M` settlement (`862e97c905912aa1...`).
   - **`0 / 10,000` spending-limit escapes:** Local adversarial `MandateGuard` / MCP stress suite (`tests/test_ledger_and_mcp.py`, `113/113` full-repo pytest passing).
   - **Zero protocol token / zero ICO / zero custodial wallet.** Pure MIT open-source clearing & banking infrastructure.
3. **External Action Boundary:** Never auto-post publicly on X, send external DMs/emails, or spend external ad/API budget without Fitz's explicit sign-off.
4. **Grok Bot Strict Low-Usage Rule:** Grok Bot is strictly **single-turn X Signal Radar or brief ad-hoc copy/launch execution**. Never assign multi-turn testing, QA sweeps, or Society loops to Grok Bot.

---

## 2. Public URLs, Live Endpoints & Zero-Friction Terminal Hooks

| Surface | Live URL / Command | Cold-Viewer "Aha" Moment |
|---|---|---|
| **V15 ZK Dark-Pool Lab** | `https://valun-peer.fly.dev/privacy` | **Live Ergo Mainnet 1-click Nautilus deployer** for the `582B` V15 Solvency Vault + Action 2 Cold-Key Reclaim + 1-click Shielded Mainnet Bill (`768B`) mint + **Live Mainnet On-Chain Viewing-Key Auditor** (`POST /bank/mainnet/audit-zk-bills`), plus 4 interactive secp256k1 ZK desks. |
| **Mainnet Bank Console** | `https://valun-peer.fly.dev/bank` | Live Ergo Mainnet 3-source consensus desk, 1-click Nautilus V12 Vault (`1,041B`) & V15 ZK Vault (`582B`) Deploy + Cold-Key Reclaim (V12 Action 4 / V15 Action 2), V14 Native BTC-Settled Real Bill mint, V13 Commercial Paper mint, 3 live Schnorr-signed revenue desks. |
| **Live Public Peer** | `https://valun-peer.fly.dev/` | Live peer observatory + copyable 2-second `connect` command + `Distinct senders` counter. |
| **Interactive Portal** | `https://fitzss.github.io/valun-core/` | 3 browser labs + 16/16 public Ergo Testnet receipts + `1200×630` Faraday OG card (always link with trailing `/`). |
| **Signed Proof-of-Reserves** | `https://valun-peer.fly.dev/bank/reserves.json` | Schnorr-signed institutional attestation (`67` VM proofs, `10` Mainnet covenants, live height, AVL+ root). |
| **Live JSON APIs** | `GET /health`, `/bank/status`, `/bank/mainnet`, `/privacy` (Accept JSON), `POST /bank/mainnet/{prepare-zk-vault,prepare-zk-vault-withdraw,prepare-zk-bill,audit-zk-bills}`, `POST /bank/privacy/{shield-bill,view-decrypt,zk-conservation,zk-solvency}`, `POST /bank/quote/{underwrite,discount}`, `POST /bank/clear/quote` | Programmatic Mainnet deployment, on-chain viewing-key auditing & live demos for agents/devs. |
| **Mainnet V15 CLI** | `uvx valun-core mainnet zk-vault --owner-address <9f...> --amount-erg 0.5` / `zk-bill` / `zk-audit` / `zk-withdraw` | Non-custodial Mainnet EIP-12 & Ergo-Node builders for V15 Solvency Vault, shielded bills, cold-key reclaim & live on-chain viewing-key audit. |
| **2-Sec P2P Wire Test** | `uvx valun-core connect https://valun-peer.fly.dev` | Verifies Schnorr PeerCard, runs local FAIL→PASS proof, compares 0% unbacked wildcat vs. 100% par work-backed quote (`95 bps` fee). Zero signup, no funds move. |
| **2-Sec V15 ZK Proof** | `uvx valun-core privacy demo` | Runs full V15 stealth + viewing key + Chaum-Pedersen `DHTuple` + 1-of-4 ring + Pedersen conservation/inflation rejection + 5-bill dark-pool solvency offline in ~2s. |
| **Verify All 67 VM Proofs** | `uvx valun-core contracts` | Audits bundled hashes of all compiled Ergo `6.0.8` covenants, `67/67` VM proofs, and `16/16` Testnet receipts. |
| **60-Sec Agent Vault Setup** | `uvx valun-core setup claude` / `uvx valun-core setup cursor` | Installs 6-tool closed-schema MCP bank at a safe **`$0` default spend cap** (keys isolated in `~/.valun/`). |

---

## 3. Compiled Ergo `6.0.8` Mainnet Covenant Registry (10 Tracked Mainnet Covenants)

Compiler: `ergo-6.0.8 (sigmastate offline /script/p2sAddress)` · Manifest: `contracts/COMPILED_MANIFEST.json`.
All Explorer URLs follow `https://explorer.ergoplatform.com/en/addresses/<P2S_ADDRESS>`.

| Contract | Tree Size | VM Proofs / Costs | Blake2b256 (prefix) | Mainnet P2S Address |
|---|---:|---|---|---|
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

## 6. Grok Bot & X Launch Status (Posted vs. Staged)

### Already Posted Live by Fitz
- **`2026-12-13` (Live on X):** Fitz posted the tactical **`valun-thesis-16x9.mp4`** (`2:12` narrated demo / two-walls film) live on X. Monitor incoming replies, quote-tweets, and `valun-peer.fly.dev/health` hits; reply to every comment in Hour 1.

### Staged Drops Ready for Fitz Approval (ZERO Auto-Posts Sent)
| Sequence | Drop File (in `distribution/`) | Recommended Window | Core Asset & Hook |
|---|---|---|---|
| **Next #1 (Pinned Manifesto)** | `distribution/GROKBOT-MARS-MANIFESTO-DROP.md` | 18–24h after tactical demo drop (weekday 10:30–11:00 AM ET) | **`valun-mars-16x9.mp4`** (`2:13.66` ElevenLabs narrated Mars Vision Manifesto) + `valun-mars-thumbnail.png`. Hook: *"Hard money gave humanity an asset no state can print. Open clearing gives software an economy no bank can gatekeep."* |
| **Next #2 (Pillar 4 / BTC SPV)** | `distribution/GROKBOT-MAINNET-BANK-DROP.md` | After Mars drop or directly as technical reply under `@upwindstrategy` / `@chepurnoy` | Hal Finney 2010 + Pillar 4 `V14` composed on MIT `ergo-bitcoin-spv` (verified on BTC `#980,061`, `0 B` SPV proof, `0.000 ERG` agent default claim) → links `/bank` + `/bank/reserves.json` in Self-Reply #1. |
| **Next #3 (V15 ZK Dark-Pool)** | `distribution/GROKBOT-V15-ZK-PRIVACY-DROP.md` | Standalone frontier breakthrough drop (or paired right after Mainnet canary funding) | V15 Dark-Pool Clearing & Public Solvency (`768B` + `582B`, zero SNARKs, 1-of-4 `SigmaOr` ring, Chaum-Pedersen `proveDHTuple` viewing-key audit, anti-FTX solvency) → links `https://valun-peer.fly.dev/privacy` + `uvx valun-core privacy demo` in Self-Reply #1. |
| **Reference Playbooks** | `distribution/X-GOING-LIVE-PLAYBOOK.md`, `distribution/GROKBOT-VIDEO-DROP.md`, `distribution/GROKBOT-DISTRIBUTION-BRIEF.md` | Ongoing reply & conversion loops | Exact reply templates for AI agent skeptics, crypto/chain skeptics, and operator onboarding. |
| **Direct Technical Outreach** | `distribution/01_BASIS_TRACKER_ISSUE_AND_PR.md`, `distribution/02_CELAUT_NODO_711_265_DROPIN.md`, `distribution/03_FIRST_10_OPERATORS_OUTREACH.md` | Ready for manual GitHub/DM send | High-signal engineering issues/PRs/DMs (zero fluff). |

### X Distribution Rules (Mandatory for All Drops)
- **Zero links, zero hashtags, zero `@` mentions in Tweet 1** (prevents X outbound-link algorithmic throttling).
- **Native MP4 upload (`< 2:20`) + custom `1920×1080` thumbnail** via X Media Studio.
- **Self-Reply #1 at `T+15s`:** live interactive URL (trailing `/` on `https://fitzss.github.io/valun-core/` for `1200×630` OG card) + 1-command `uvx valun-core ...`.
- **Self-Reply #2 at `T+45s`:** interactive stress-test challenge or contrarian thesis quote-tweet magnet.
- **Grok Bot 1-Turn Signal Radar:** Reply with compact clips/proofs under large active threads on **x402 / Claude Code wallets / prompt injection / Bitcoin L2 & SPV / Zcash & privacy DeFi / autonomous agent economies**.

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
- **Brand Graphics (`docs/assets/`):**
  - `hero-banner.png` (GitHub README hero), `og-card.png` (`1200×630` Faraday OG card), `faraday.jpg`, `prism.jpg`, `horizon.jpg`, `triad.jpg`.
- **High-Res Obsidian / Mars Keyframe Plates (Artifacts Dir):** `C:\Users\fitzd\.gemini\antigravity-cli\brain\570ee453-03d5-400c-9eb1-c55f97823b68\*.jpg` (20 generated frontier plates incl. `orbital_peer_lattice_*`, `hexagonal_vault_isolation_*`, `clearinghouse_brass_macro_*`, `basalt_sphere_obsidian_ocean_rings_*`, `obsidian_compute_monoliths_*`).

---

## 8. Standing Update Checklist (Keep Current on Every Milestone)

Whenever engineering or GTM ships a major milestone, immediately update `GTM_CONTEXT.md`:
1. **Mainnet Genesis TX Confirmed:** Record exact confirmed `explorer.ergoplatform.com/en/transactions/<txId>`, ERG locked, vault NFT ID, and flip Section 1 from `0.0000 ERG` to live Mainnet TVL (and unlock P3 economist outreach).
2. **New Release (`v0.8.0+`) or Covenant:** Update header version/SHA, Section 2 endpoints, Section 3 covenant table & total VM proof count.
3. **New X Drop / External Traction Milestone:** Move published drops from "Staged" to "Posted Live" with date + URL, and log verified external counterparties (`PeerCard`s, PRs, replies, installs).
