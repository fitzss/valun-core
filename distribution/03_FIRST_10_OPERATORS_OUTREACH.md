# First-10-External-Operators Acquisition Playbook (`valun-core v0.1.0`)

> **STATUS:** Staged locally for Fitz's manual outreach. Zero automated DMs, emails, or public posts sent.
> **Rule:** Lead strictly with runnable code, compiled Ergo `6.0.8` VM numbers, and exact problems solved — zero tokens, zero "bonds", zero hype, zero play money.

## Goal
Recruit **3 committed independent external operators** (from **10–15** high-signal technical targets) to install `valun-core`, exchange signed `PeerCard`s, and complete the 7-day 3-node ERG compute-clearing pilot + 72-hour founder-offline verification.

---

## The 10 Highest-Signal Target Cohorts (Exact Entry Wedge)

| # | Target / Cohort | Where They Already Live | Exact Technical Hook (Why They Care Today) |
|---|---|---|---|
| **1** | **Alex Chepurnoy (`kushti`) & `BetterMoneyLabs/basis-tracker` maintainers** | GitHub `BetterMoneyLabs/basis-tracker`, ErgoForum, Basis Telegram | Already quoted `@Fitz_Doud` / `@bindvalun` 3×. Hook: live Ergo `6.0.8` VM repro of `basis.es` 2,160-block omission trap + `+105 B` `V03R` anti-omission & atomic `clear(i, x)` (`cost = 332`). |
| **2** | **`@0xf965` & Celaut `nodo` contributors** | `celaut-project/nodo#711` & `#265`, Basis/ChainCash group chat | Actively designing prepaid Ergo compute channels right now. Hook: `310 B` `V03C` (`proveDlog(payee)` griefing fix, `cost = 469`) + `20/20` golden vectors ready to drop into `nodo`. |
| **3** | **`@a-shannon` / ErgoScript contract reviewers** | `celaut-project/nodo#711` comments, Ergo Discord `#ergoscript` | Already auditing `channel.es` byte counts and cost. Hook: pure-Python `ScorexAvlTree.serialize_ergo_lookup_proof()` verified live on Ergo `6.0.8` `AvlTree.get` (`cost = 774`) + `14/14` VM benchmarks. |
| **4** | **Basis Tracker PR contributors (`decentbob` et al.)** | `BetterMoneyLabs/basis-tracker` PR #15/#16/#21 | Hardening Schnorr signed-`BigInt` and multi-collateral reserves right now. Hook: `V03R` signed-Long overflow guard + stateless `FP-01..FP-05` tracker misconduct verifier. |
| **5** | **Lithos decentralized GPU mining operators** | Lithos Discord / Ergo mining channels | Sitting on idle GPUs earning ERG above `$0.06/kWh` where paid inference/verification pays `~69×` faster than pure mining (`v05`). Hook: monetize idle GPU bursts via `EXEC.X86.V1` / `INF.<MODEL>` real bills settling in ERG. |
| **6** | **Ergo Machina / Rosen / DEX infra builders** | Ergo DeFi dev channels | Need real two-way ERG <-> Lightning residual settlement volume (`v06` break-even `$9,917/mo`). Hook: pure-stdlib `V06` Ergo-HTLC <-> LND Hold-Invoice swap engine with fail-closed `list_accepted_htlcs`. |
| **7** | **Independent AI Agent framework devs (Hermes / OpenClaw / Claude Code power users)** | GitHub Discussions / Discord MCP channels | Terrified of prompt-injection draining agent wallets. Hook: `valun mcp` — 6 atomic tools, isolated `MandateGuard` outside LLM context, `0` escapes across `10,000` adversarial trials, `79 ms` zero-fund cold start. |
| **8** | **Self-hosted open-weight GPU inference sellers (vLLM / Ollama / RunPod / Vast homelabbers)** | LocalLLaMA / self-hosted compute communities | Want permissionless per-256-token metered billing without Stripe chargebacks. Hook: `INF.<MODEL>` signed cumulative receipts + `valun node start` P2P clearing. |
| **9** | **Bitcoin Lightning / OpenSats builders** | Delving Bitcoin / OpenSats grant channel | Care about standalone crash-safe BOLT11/Hold-Invoice reconciliation without custodial middlemen. Hook: pure-stdlib BIP-173 BOLT11 validator + SQLite `WAL` persist-before-send `UNKNOWN` double-pay immunity. |
| **10** | **Free-banking monetary economists (George Selgin & Alt-M / Cato / free-banking circle)** | Direct email / X DM (strictly post-mainnet `v19` proof!) | Only contact **after** the `< $5` real Ergo Mainnet tx hashes (`Demo 1` Par vs Wildcat, `Demo 2` `96.43%` 3-agent clearing + `0.001 ERG` AVL+ anchor, `Demo 3` `$0`-capital atomic 4-signer tx) are confirmed on-chain and byte-verifiable. |

---

## Short 4-Line Direct Outreach Template (Ergo / Celaut / Compute Operators)

> Hey [Name] — saw your work on [basis-tracker / nodo#711 / Lithos]. We just shipped an MIT, zero-dependency Ergo `6.0.8` contract + P2P clearing kernel (`valun-core`) that solves the `basis.es` 2,160-block omission trap (`869 B`, tracker-free direct exit `cost = 712`) and runs 3-input atomic cycle clearing (`cost = 1,092`, `0` ERG moved).
>
> You can verify all `14/14` Ergo `6.0.8` VM proofs locally in 20 seconds (`python contracts/verify_ergo6_vm.py`) or run a 6-node local clearing proof with `pip install . && valun demo`.
>
> Looking for 2 independent operators to run a bounded `$5–$10` ERG-only 3-node compute clearing pilot (your keys, your node, zero tokens, zero central server). Interested in testing a node or tearing apart `v03r_anti_omission_reserve.es`?
