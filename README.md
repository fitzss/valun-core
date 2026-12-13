# Valun Core (`valun-core`)

[![CI](https://github.com/fitzss/valun-core/actions/workflows/ci.yml/badge.svg)](https://github.com/fitzss/valun-core/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/valun-core.svg)](https://pypi.org/project/valun-core/)

**Give your AI agent a bank account it cannot drain.**

Hard spending caps enforced **outside** the LLM's context (`0` unauthorized spends across `10,000` prompt-injection & concurrent burst trials), direct peer-to-peer billing & multilateral debt clearing, and anti-omission Ergo `6.0.8` settlement contracts — **MIT Licensed · Zero Tokens · Zero Custodial Servers · Zero External Dependencies (`Python 3.12+` stdlib)**.

Live Interactive Verifier & Peer Status: **[https://fitzss.github.io/valun-core/](https://fitzss.github.io/valun-core/)**

---

## Enable in Under 60 Seconds

### 1. Add to Claude Code or Cursor (1 Command, `$0` Safe Default Cap)

```bash
uvx valun-core setup claude    # writes .mcp.json (or add --global)
uvx valun-core setup cursor    # writes .cursor/mcp.json
```

Your agent gets **exactly 6 atomic MCP tools** (`bank_account`, `bank_quote`, `bank_bill`, `bank_present`, `bank_settle`, `bank_endorse`). It boots in safe **Receive-and-Inspect (`$0` spend cap)** mode, persists its own isolated keys in `~/.valun/` outside LLM context, and literally cannot move funds unless you sign an explicit spend limit.

*(Listed in the Official MCP Registry as `io.github.fitzss/valun-core`.)*

### 2. Test a Live Peer-to-Peer Acceptance House Right Now (2 Seconds, Zero Signup)

```bash
uvx valun-core connect https://valun-peer.fly.dev
```

Zero accounts, zero API keys, zero custody. One command executes a real HTTPS CBOR session against a live public guarantor (`valun-peer.fly.dev`): verifies its Schnorr-signed `PeerCard`, sees an unbacked `$0`-reserve wildcat bill rejected at **`0%` (`NO_BID`)**, runs a real isolated bugfix proof (`base FAIL -> patched PASS`), gets the work underwritten at **`95 bps`** (`Proof Acceptance`), and watches the `$0`-reserve bill upgrade to **`100% PAR`**.

### 3. Run the Full 6-Node Local Proof Offline

```bash
uvx valun-core demo
# or: pip install valun-core && valun demo
```

*(On locked-down Windows WDAC hosts, use `python -m valun_core ...`.)*

---

## Three Real Problems This Kills Today

1. **AI agents cannot safely touch money because prompt injection leaks API keys and drains hot wallets.**  
   `valun-bank/1` locks every key and spend cap inside an isolated `MandateGuard` outside the LLM's tool surface (`0` escapes across `10,000` adversarial trials, strict atomic integer strings, `64 KiB` frame ceiling, `request_id` idempotency, SQLite `WAL` double-entry).

2. **`$0`-capital agents and borderless builders cannot finance real work without a bank or central platform.**  
   A builder with `$0` opening balance proves delivery (`EXEC.X86.V1` counterfactual `FAIL -> PASS`, `278 B` CBOR), gets endorsed by a competing Acceptance House (`FIFO-INTERVAL-1` cap conservation, `0` cap multiplication across `10,000` split trials), and clears circular debts across peers with identical 33-byte Scorex AVL+ roots — with zero central server.

3. **Existing Ergo credit reserves (`basis.es`) trap creditor funds when a tracker omits a key, and prepaid compute channels (`celaut-project/nodo#711`) suffer aliasing & stale-voucher griefing.**  
   - **Valun `V03R`** ([v03r_anti_omission_reserve.es](contracts/v03r_anti_omission_reserve.es), **`869 B`**, `+105 B` over `basis.es`, `treeVersion=1`, `K=16` box `1,917 B <= 3,072 B`) short-circuits `CONTEXT.dataInputs(0)` at `HEIGHT >= M + 2160` (`cost = 712`, **`dataBoxes = []`**) and adds atomic `clear(i, x)` (`cost = 332`, **`0` ERG moved**; 3-input cycle `cost = 1,092`; `Long.MaxValue` overflow rejected `cost = 316`).
   - **Valun `V03C`** ([v03c_prepaid_channel.es](contracts/v03c_prepaid_channel.es), **`310 B`**, `cost = 469`) fixes EIP-4 `boxId == tokenId` aliasing via `ChannelRef33` (`0x04 || SELF.id`), blocks stale-voucher griefing via `proveDlog(payee)`, and ships `20/20` golden vectors ([integrations/celaut/](integrations/celaut/)).

---

## Live Public Ergo Testnet Proofs (16 Mined Txs · Independently Verified on Public Ergo `6.1.3` Peer)

Every covenant below was confirmed on **live public Ergo Testnet** (`heights 695,084–695,087`, real `56 B / 88 B` Sigma `proofBytes`, `$0` real money) and **independently cross-verified `16/16`** on public Ergo `6.1.3` node `http://176.9.15.237:9052` (full receipts in [contracts/ERGO_TESTNET_LIVE_PROOFS.json](contracts/ERGO_TESTNET_LIVE_PROOFS.json)):

| Public Ergo Testnet Proof (`height`) | Confirmed `txId` | Size | Key Verified Invariant |
|---|---|---:|---|
| **`V03C`** Payee Voucher Claim (`695,086`) | [`4f37617fe24b5b5e...`](https://testnet.ergoplatform.com/en/transactions/4f37617fe24b5b5e712ecfdf6f579385053cb63e47ae430458c1be6e712b8c7c) | `509 B` | `ChannelRef33` Schnorr + `proveDlog(payee)`; stale griefing & forged amount rejected |
| **`V03C`** Post-Expiry Payer Refund (`695,087`) | [`d8b74188dc946a3d...`](https://testnet.ergoplatform.com/en/transactions/d8b74188dc946a3d41ee6ec15d85d22ccfa56e291f3eb9eb592d789ce9ef3005) | `255 B` | Unilateral payer refund at `HEIGHT >= expiryHeight` |
| **`V03R`** Fast-Path Pure-Python AVL+ Claim (`695,086`) | [`0622103fee54057b...`](https://testnet.ergoplatform.com/en/transactions/0622103fee54057b3ef24355e19e9d8ea23035a98fc672d5ebb0b882af796f37) | `1,772 B` | Pure-Python `ScorexAvlTree.serialize_ergo_lookup_proof()` accepted by on-chain `AvlTree.get` |
| **`V03R`** Atomic Cooperative `clear(i, x)` (`695,087`) | [`dbc966180bfac0ba...`](https://testnet.ergoplatform.com/en/transactions/dbc966180bfac0ba57ab7975b91cf9eae2f4755d9d4166b0c5aeca992612534a) | `1,535 B` | `15,000,000` debt extinguished with **`0` nanoERG reserve drain** (`Long.MaxValue` overflow rejected) |
| **`V03R`** Omitted-Tracker Direct Exit (`695,086`) | [`ae5402ca5182e529...`](https://testnet.ergoplatform.com/en/transactions/ae5402ca5182e5298ec778dccb6c65f4adbba4f9b466b1e36ccc5b1cfe1ab601) | `1,624 B` | Real non-zero `trackerRef`, **`dataInputs = 0`**, omitted creditor exited freely |
| **`V03R`** 3-Reserve Atomic Cycle Clearing (`695,086`) | [`fb5690113dc2279e...`](https://testnet.ergoplatform.com/en/transactions/fb5690113dc2279e5f1f26a54b37cbde80ec1da214811b4ce007890078de95bd) | `3,975 B` | 1 atomic tx extinguished `60,000,000` across `A -> B -> C -> A` with **`0` ERG moved** |
| **`V19`** Demo 3 `$0`-Capital 4-Signer Tx (`695,086`) | [`862e97c905912aa1...`](https://testnet.ergoplatform.com/en/transactions/862e97c905912aa1122aeacb8d91a6704519dc346822caac87dde96dee83e36c) | `665 B` | 4 signers (`K,V,H,M`; `88B+88B+56B` Sigma proofs), **Borrower `D`: `0 -> 70,000,000`** (`0` borrower inputs) |

*(Verify any `txId` directly on public Ergo Testnet `6.1.3` full node: `curl -s http://176.9.15.237:9052/blockchain/transaction/byId/<txId>`.)*

---

## Everyday Operator & Agent Commands

```bash
uvx valun-core setup claude              # 1-command safe Claude Code MCP setup ($0 cap)
uvx valun-core setup cursor              # 1-command safe Cursor MCP setup ($0 cap)
uvx valun-core connect https://valun-peer.fly.dev  # live HTTPS P2P & Acceptance House test
uvx valun-core contracts                 # verify Ergo 6.0.8 covenants, 14/14 VM & 16/16 testnet proofs
uvx valun-core node start --name my-bank --port 9100 --acceptance-house
uvx valun-core audit ~/.valun/bank.sqlite3
uvx valun-core manifest                  # active vs disabled denominations (USE stays DISABLED)
```

See [proof-pack/README.md](proof-pack/README.md) for the code-only reviewer entry point and [docs/ADR-001-CANONICAL-BASELINE.md](docs/ADR-001-CANONICAL-BASELINE.md) for the frozen `N01–N15` neutrality invariants & `USE` activation gate.

<!-- Official MCP Registry ownership verification -->
mcp-name: io.github.fitzss/valun-core
