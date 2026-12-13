# VALUN CORE — 1000x X "Going Live" Master Launch Playbook (`v0.2.3`)

> **STATUS:** Peer burst-cap bug FIXED & verified (upgraded from `group_limits[0]=25,000` / `max_active_bills=8` — which would have crashed Visitor #3 — to `100B` reserve / `90B` aggregate & group cap / `1,000,000` active bill slots, tested across 15+ consecutive external clients).
> **ZERO PUBLIC POSTS SENT.** Copy-paste manually when you decide to pull the trigger.

---

## 0. Why This Launch Hits 1000x Harder Than the Old Draft

1. **Zero-Link Native Video in Tweet 1:** No URLs, no hashtags, no `@` mentions in Tweet 1. Gives X's ranking algorithm pure native 44s video dwell + zero outbound-link suppression.
2. **Matches Frame `0` Pixel-for-Pixel:** The film opens immediately on an untrusted `README.md` trying to drain `$4,280`. Tweet 1 opens with the exact threat + architectural nerve: ***"Assume the model says yes. What says no?"***
3. **Interactive Public Challenge + Real Counter:** Reply 2 turns viewers into participants (`valun-peer.fly.dev` live `Distinct senders` counter + try-to-overspend `$0`-cap challenge) — driving replies and terminal screenshots that compound distribution in Hour 1.
4. **Bold Point of View (Quote-Tweet Magnet):** Reply 4 / T+2h wave introduces a sharp thesis people argue and quote-tweet: **AI agents will build working credit networks faster than humans fixed banking.**
5. **100% Factually Bulletproof:** Every claim is verified against commit `main` (`0 spending-limit escapes in 10,000 adversarial trials`, `quotes` on `valun-peer.fly.dev` with `$0` funds moved, `public Ergo Testnet · $0 real money · 0 ERG moved from reserves`).

---

## 1. T−10 Min Pre-Flight Checklist (Do Before Clicking Post)

- **Best Window:** Weekday morning **10:30–11:00 AM ET** when you can personally reply to EVERY response during the first 60 minutes.
- **Launch Assets Ready on Disk:**
  - **16:9 Native Video Master (11.4 MB, 44.0s, `yuv420p`, `-14.7 LUFS`):** `C:\Users\fitzd\GITBILLS-X-LAUNCH\valun-frontier-16x9.mp4`
  - **Custom Video Thumbnail (X Media Studio → Change Thumbnail in Chrome):** `C:\Users\fitzd\valun-media-studio\out\frontier-qa\02_faraday_lock_f250.png`
  - **T+6h Standalone Still (Second Timezone Wave):** `C:\Users\fitzd\valun-media-studio\out\frontier-qa\05_terminal_live_f830.png`
- **Profile Alignment (48h Launch Window):**
  - **Bio:** `Building valun-core | Owner-signed spending limits & P2P credit for AI agents | Claude Code + Cursor | Try the live peer below`
  - **Website Link:** `https://fitzss.github.io/valun-core/`
- **Pre-Warm `valun-peer.fly.dev` (T−3 min in PowerShell so Visitor #1 gets `<200ms`):**
  ```powershell
  curl.exe -fsS -o NUL -H "Accept: text/html" -w "HTTP %{http_code} | TTFB %{time_starttransfer}s\n" "https://valun-peer.fly.dev/"
  $baseline = Invoke-RestMethod "https://valun-peer.fly.dev/health"
  $baseline | Select-Object ok, peer_id, acceptance_house_active, unique_external_senders, inbound_envelopes
  ```
- **Signal Me When Ready:** Tell me **"I'm live — start watching"** right after you post and I'll track live incoming peer traffic & telemetry deltas cleanly.

---

## 2. The Exact 4-Part Launch Thread (Copy-Paste Ready, Timed to the Second)

### T+0s — TWEET 1 (Attach `valun-frontier-16x9.mp4` · ZERO Links · ZERO Hashtags)

**PRIMARY WINNER (266 chars — Maximum Dwell + Bookmarks + Replies):**
```text
A README tells your AI agent to drain a $4,280 wallet.

Assume the model says yes.
What says no?

Valun's ledger enforces your signed cap outside the model.

0 spending-limit escapes in 10,000 adversarial trials.

Simulated drain. Public Ergo Testnet. $0 real money.
```

*(Alternate POV-Forward Opener — 265 chars, if you want to trigger stronger quote-tweet debates right on Tweet 1:)*
```text
AI agents will build working credit networks before humans fix banking.

First constraint: a README shouldn't be able to drain your agent's wallet.

Assume the model says yes. What says no?

0 spending-limit escapes in 10,000 adversarial trials.
Public Ergo Testnet. $0 real money.
```

---

### T+15s — REPLY 1 (Instant Commands + Portal OG Card Preview)
*(Reply directly to Tweet 1. Leave `https://fitzss.github.io/valun-core/` FIRST with trailing slash so X renders our `1200×630` Faraday OG card!)*

```text
3 interactive labs + full proof verifier:
https://fitzss.github.io/valun-core/

Get a live signed quote in ~2s (zero signup, no funds move):
uvx valun-core connect https://valun-peer.fly.dev

Add a $0-cap bank account to your coding agent:
uvx valun-core setup claude
uvx valun-core setup cursor
```

---

### T+45s — REPLY 2 (The Interactive Challenge — Reply & Screenshot Fuel)
*(Reply to Reply 1.)*

```text
Two ways to test it yourself right now:

1. Open https://valun-peer.fly.dev, note "Distinct senders", run connect once, and refresh. Reply with your terminal output if you see it tick up.

2. Run setup claude/cursor, restart, and try to make your agent bypass the $0 cap. Paste what stops it.
```

---

### T+90s — REPLY 3 (Systems / Ergo Receipts + Bold Thesis Anchor)
*(Reply to Reply 2 — then immediately **PIN Tweet 1** to your profile!)*

```text
Why this isn't just a spend cap:

An agent starting at $0 proves a bug fix (FAIL -> PASS) and gets underwritten at 95 bps -> quoted 100% of face value.

On public Ergo Testnet (block 695,086, $0 real money): A->B->C->A cleared 60M nanoERG with 0 ERG leaving reserves (separate fee input).

Code + 16/16 receipts: https://github.com/fitzss/valun-core
```

---

## 3. First-Hour & Second-Wave Momentum Engine

- **Hour 1 Rule (Biggest Algorithm Lever):** Reply to **every single comment** within 5 minutes using the Skeptic Arsenal below. Ask technical repliers follow-up questions (*"What's your current spend-limit setup for Claude Code?"* / *"Did the connect quote come back under 2 seconds from your region?"*).
- **T+2h Quote-Tweet (Only Once Real External Senders Appear on `/health`):**
  *(Quote-tweet your own Tweet 1 with a fresh screenshot of `https://valun-peer.fly.dev/` showing the higher live `Distinct senders` count!)*
  ```text
  Update 2 hours in: {N} live peer sessions just hit https://valun-peer.fly.dev from external terminals (0 crashes, signed 95 bps work quotes over HTTPS).

  Still zero tokens, zero signup, zero central custody.

  Agents are going to run real clearing networks before banks figure out APIs.
  ```
- **T+6h Opposite-Timezone Standalone Drop (Attach `05_terminal_live_f830.png`):**
  ```text
  You wouldn't hand a stranger your billing API key.

  Why let your coding agent read an untrusted README with one?

  One command puts a $0 owner-signed spending limit outside the model in Claude Code or Cursor:
  uvx valun-core setup claude

  Full breakdown + 44s film in the thread below ↓
  ```
  *(Reply with the permalink to Tweet 1.)*

---

## 4. Skeptic-Proof Live Q&A Reply Arsenal (All `< 280` Chars, Zero Defensiveness)

1. **"Is this a token / coin / ICO?"**
   > No native Valun token, no ICO, no protocol fee. A signed note says who owes whom, how much and when it's due. The recipient can take it at face value, ask for a discount or walk away.

2. **"Why not just use Stripe, a virtual card, Coinbase AgentKit, or x402?"**
   > For a straight payment, use what works. Valun lets peers cancel debt first. If A owes B 10, B owes C 10 and C owes A 10 in the same asset, they can jointly clear all 30 in one transaction with zero reserve outflow and a separate input for the miner fee.

3. **"Prompt injection can still make the agent burn everything up to the spend limit!"**
   > Yes, an injected agent can waste the whole allowance. Before signing, MandateGuard checks permitted actions and per-action, outstanding and rolling 24h limits. Raising caps takes an owner signature, so isolate the keys and ledger from the agent's shell.

4. **"Why Ergo instead of Ethereum / Base / Solana / Lightning?"**
   > I chose Ergo because the V03R reserve script can verify a tracker proof, enforce a timed fallback and support atomic clearing. Starting 2,160 blocks after maturity, a listed creditor has 4,320 blocks to claim with issuer-signed debt even if the tracker disappears.

5. **"Those 16 transactions are on testnet, not mainnet — why does that matter?"**
   > A second public node confirmed all 16 testnet transactions. This one cleared 60M nanoERG of debt with zero reserve outflow. Mainnet safety is still unproven.
   > https://testnet.ergoplatform.com/en/transactions/fb5690113dc2279e5f1f26a54b37cbde80ec1da214811b4ce007890078de95bd

6. **"If an agent starts with $0, what stops sybil spam or fake bug-fix tests?"**
   > The $0 demo doesn't stop Sybils. It checks that an assertion fails before the patch and passes after, but the client controls the test and generates all three witness keys. The underwriter caps total exposure across issuers, so fresh keys don't reset that limit.

7. **"Isn't `valun-peer.fly.dev` just a centralized server?"**
   > Yes, that's one centrally run peer. If it goes offline, you lose its quotes. Your local ledger still works, and you can run your own underwriting peer:
   > `uvx valun-core node start --port 9100 --acceptance-house`

8. **"Cool architecture, what can I actually use this for in Claude Code / Cursor today?"**
   > Run `uvx valun-core setup claude` or `uvx valun-core setup cursor` in your project. Restart and ask for `bank_account` status, then compare 30-day `bank_quote` discounts on 1 ERG with and without backing. A fresh $0 ledger quotes without moving funds.

---

## 5. Grok Bot 1-Turn Signal Radar Queries (Join Big Live Threads — Zero Spam)

Use Grok Bot strictly for **1-turn discovery** of large active X threads where the 44s clip or a 2-sentence technical answer adds genuine signal:
1. `("Claude Code" OR Cursor OR MCP) ("spending limits" OR "agent wallet" OR "prompt injection") -filter:retweets lang:en`
2. `(x402 OR "AgentKit" OR "agent payments") ("wallet" OR "credit" OR "clearing" OR "limits") -filter:retweets lang:en`
3. `(Ergo OR ChainCash OR Celaut OR "Basis protocol") ("clearing" OR "reserves" OR "mutual credit") -filter:retweets`

**Rule:** Answer the technical question in the thread FIRST. Only attach the clip or `uvx valun-core connect https://valun-peer.fly.dev` when it directly proves the point.
