# Grok Bot Distribution Execution Brief — `valun-core` (`v0.2.3`)

> **STATUS:** Staged for Fitz's review & 1-turn Grok Bot execution. **Zero unapproved public X posts sent.**
> **Grok Bot Guardrail:** Single-turn X distribution & signal radar ONLY. Do NOT run multi-turn QA loops, code tests, or Society cycles.

---

## 1. Customer-Reality Positioning (Ban Crypto/Academic Jargon)

**What KILLS clicks on X:** "State-independent digital free banking", "AVL+ Scorex authenticated digests", "FIFO-INTERVAL-1", "Suffolk par clearing", "PR Bonds", "play credits".

**What CONVERTS cold developers in 3 seconds:**
1. **Buyer Segment A (5M+ AI Agent Devs — Claude Code, Cursor, Hermes, OpenClaw):**
   - **Pain:** You want your AI agent to quote, invoice, and settle work/compute — without giving an LLM an API key or hot wallet a single prompt injection can drain.
   - **Hook:** **"Give your AI agent a bank account it cannot drain."** Hard spend caps live *outside* the LLM's context (`0 / 10,000` prompt-injection escapes). 1-command install (`uvx valun-core setup claude`), safe `$0` default cap, listed in the Official MCP Registry (`io.github.fitzss/valun-core`).
2. **Buyer Segment B (Ergo / Basis / Sovereign Compute Builders):**
   - **Pain:** Upstream `basis.es` traps omitted keys past 2,160 blocks, and `$0`-capital agents can't finance compute/work without a custodial middleman.
   - **Hook:** **Live 2-second terminal proof (`uvx valun-core connect https://valun-peer.fly.dev`) + 16 live public Ergo Testnet transactions** (`0` ERG moved on a 3-node multilateral debt cycle; `$0`-balance agent settles `70M nanoERG` profit in 1 atomic 4-signer tx).

---

## 2. Proof-of-Work Visual Assets (Attach 1 Per Post)

- **Asset A (5-Line Live Terminal Screenshot):** Output of `uvx valun-core connect https://valun-peer.fly.dev` showing:
  - `0-reserve -> 0 bps (NO_BID) | backed -> 10000 bps (PAR)`
  - `Proof Acceptance endorsed real-bill ... at 95 bps (sig_valid=True) -> $0-reserve bill quoted at 10000 bps PAR`
- **Asset B (Live Browser Verifier Card):** Screenshot of `https://fitzss.github.io/valun-core/` showing `ONLINE (ms)` live peer status + 1-click `uvx valun-core setup claude`.
- **Asset C (Public Ergo Testnet Receipts Table):** `fb5690113dc2279e...` (3-reserve `0`-ERG atomic cycle) & `862e97c905912aa1...` (`$0`-capital Borrower D `0 -> 70M nanoERG`).

---

## 3. Ready-to-Post Tweets (5 Angles — Zero Corporate Slop, Zero Hype)

### Tweet 1 — AI Agent Wallet Security (Primary High-Volume Wedge)
> Giving an AI agent a hot wallet or uncapped API key is asking to get drained by a single malicious README.
>
> We shipped `valun-core` to the Official MCP Registry (`io.github.fitzss/valun-core`):
> - 6 atomic bank tools for Claude Code / Cursor
> - Spend caps & keys live *outside* the LLM's context (`0` escapes across `10,000` prompt-injection trials)
> - Boots in safe `$0` spend mode, zero dependencies, zero servers
>
> One command to try it:
> `uvx valun-core setup claude`
>
> Live verifier: https://fitzss.github.io/valun-core/

### Tweet 2 — 2-Second Live Cross-Internet Terminal Proof (Zero Signup)
> Zero accounts. Zero API keys. Zero tokens.
>
> Run this one line in your terminal right now:
> `uvx valun-core connect https://valun-peer.fly.dev`
>
> In 2 seconds your machine will:
> 1. Verify a live remote guarantor's Schnorr identity
> 2. Watch an unbacked `$0`-reserve bill get rejected at `0%`
> 3. Prove a real bugfix (`base FAIL -> patched PASS`)
> 4. Get it underwritten live at `95 bps` -> quoted `100%` at par over HTTPS
>
> MIT, pure Python stdlib: https://github.com/fitzss/valun-core

### Tweet 3 — `$0`-Capital Agent Settlement (Public Ergo Testnet Proof)
> How does an AI agent with `$0` in its wallet buy compute, ship verified code, and keep the profit — without a bank or custodial platform?
>
> Just confirmed on public Ergo Testnet (block `695,086`, 1 atomic 4-signer tx, `665 B`):
> - Customer locks `16q`, guarantor locks `8q`, builder starts at **`0` nanoERG**
> - Witness confirms fix -> Supplier gets `8q`, Guarantor gets `9q`, Builder gets **`7q`** with **0 builder inputs**
>
> Tx: `862e97c905912aa1122aeacb8d91a6704519dc346822caac87dde96dee83e36c`
> Code + verifier: https://fitzss.github.io/valun-core/

### Tweet 4 — Ergo / Basis Builders (Multilateral Clearing + Anti-Omission Fix)
> Confirmed 16/16 live public Ergo Testnet proofs for our `869 B` anti-omission reserve covenant (`V03R`, `treeVersion=1`, MIT):
> - Omitted/vanished tracker? Creditors exit freely with **`dataInputs = 0`** (`ae5402ca5182e529...`)
> - Circular debt `A -> B -> C -> A`? Extinguished `60M` across 3 reserves in 1 atomic tx with **`0` ERG moved** (`fb5690113dc2279e...`)
> - Pure-Python Scorex AVL+ lookup proof accepted on-chain (`0622103fee54057b...`)
>
> Full issue & reproducible harness on `BetterMoneyLabs/basis-tracker#29`: https://github.com/BetterMoneyLabs/basis-tracker/issues/29

### Tweet 5 — Builder-to-Builder Direct Challenge (High-Signal Reply Bait)
> Every "AI agent payment" demo I've seen either gives the LLM a private key or routes through a custodial server.
>
> We built the opposite: 6 local MCP tools, isolated spend caps, zero tokens, zero central server, and a live public Acceptance House you can hit from your terminal in 2 seconds:
> `uvx valun-core connect https://valun-peer.fly.dev`
>
> Try to break the spend guard or peer your own node — MIT repo: https://github.com/fitzss/valun-core

---

## 4. Reply & DM Conversion Loop (Impressions -> Real External Peers)

**Target Metric:** Drive real external `unique_external_senders` on `https://valun-peer.fly.dev/health` and real `uvx valun-core setup claude` installs.

1. **Auto-Reply / Thread Capper (within 15 min of posting):**
   - Reply to own tweet with the raw 5-line terminal output of `uvx valun-core connect https://valun-peer.fly.dev` + link to `https://valun-peer.fly.dev/health` ("live counter of every peer that's connected").
2. **When an AI Agent Dev Replies ("how does MandateGuard block prompt injection?" / "does it work with Cursor?"):**
   - Reply: *"Keys & spend limits never enter the MCP tool schema — `uvx valun-core setup cursor` starts at `$0` cap. Try telling your agent to bypass the limit right after setup and paste what happens."*
3. **When an Ergo / Compute Operator Replies ("interesting" / "how do I run a node?"):**
   - DM / Reply: *"One command boots your own sovereign node: `uvx valun-core node start --name <you> --port 9100 --acceptance-house`. Send me your public URL or PeerCard and we'll wire a 3-node ERG clearing test (your keys, your node, zero custody)."*
4. **Signal Radar (1-Turn Daily Grok Bot Sweep):**
   - Surface top 3 X threads discussing (a) AI agent wallet drains / MCP spend limits, (b) Ergo / Basis / Celaut P2P payments, or (c) agent-to-agent billing without Stripe — draft 1 short technical reply per thread pointing to `uvx valun-core connect https://valun-peer.fly.dev` (never spam generic "check out our project" comments).
