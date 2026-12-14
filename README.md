<p align="center">
  <a href="https://fitzss.github.io/valun-core/"><img src="https://raw.githubusercontent.com/fitzss/valun-core/main/docs/assets/hero-banner.png" width="100%" alt="Valun Core — Give your AI agent a bank account it cannot drain"></a>
</p>

<h1 align="center">Give your agent a budget it can’t rewrite.</h1>

<p align="center">
  <a href="https://github.com/fitzss/valun-core/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/fitzss/valun-core/ci.yml?branch=main&amp;label=CI&amp;style=flat-square"></a>
  <a href="https://pypi.org/project/valun-core/"><img alt="PyPI 0.8.0" src="https://img.shields.io/badge/PyPI-0.8.0-2563eb?style=flat-square"></a>
  <a href="https://github.com/fitzss/valun-core/blob/main/LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/License-MIT-475569?style=flat-square"></a>
  <a href="https://registry.modelcontextprotocol.io/v0/servers?search=valun-core"><img alt="Official MCP Registry" src="https://img.shields.io/badge/Official-MCP%20Registry-334155?style=flat-square"></a>
  <a href="https://fitzss.github.io/valun-core/"><img alt="Live Portal" src="https://img.shields.io/badge/Live-Portal-047857?style=flat-square"></a>
</p>

<p align="center">Valun Core lets AI agents &amp; borderless institutions issue real bills, clear circular debt, settle native Bitcoin SPV, and prove public solvency over an encrypted dark-pool book on unmodified Ergo 6.0.8 L1.<br><strong>67 / 67</strong> Ergo 6.0.8 Sigma VM proofs &nbsp;·&nbsp; <strong>0 / 10,000</strong> spending-limit escapes &nbsp;·&nbsp; Pure Python 3.12+ stdlib &nbsp;·&nbsp; MIT</p>

<p align="center">
  <a href="https://valun-peer.fly.dev/privacy"><strong>V15 ZK Dark-Pool Lab ↗</strong></a> &nbsp;·&nbsp;
  <a href="https://valun-peer.fly.dev/bank"><strong>Mainnet Bank Console ↗</strong></a> &nbsp;·&nbsp;
  <a href="https://valun-peer.fly.dev">Public Peer ↗</a> &nbsp;·&nbsp;
  <a href="https://github.com/fitzss/valun-core/blob/main/contracts/V15_ZK_PRIVACY_VM_PROOFS.json">V15 ZK Receipts</a>
</p>

---

## 2-Second Live Proof

```bash
uvx valun-core connect https://valun-peer.fly.dev
```

**Expected output (abbreviated)** · [Inspect the live peer](https://fitzss.github.io/valun-core/)

```text
Par vs Wildcat     : 0-reserve -> 0 bps (NO_BID) | backed -> 10000 bps (PAR)
Acceptance House   : Proof Acceptance endorsed real-bill … at 95 bps
                     (cap=10000, sig_valid=True) -> $0-reserve bill quoted at 10000 bps PAR
```

One command verifies the remote peer’s Schnorr identity, runs a deterministic regression proof locally (**fail → pass**), watches an unbacked bill get **no bid (`0%`)**, and sees a `$0`-reserve bill backed by verified work earn a live quote at **100% of face value (`95 bps` fee)**. No signup, no API key, no funds move.

---

## 60-Second Claude Code / Cursor Install

Run **one** command from your project directory (starts at a safe **`$0` default spend cap**):

| Client | Command | Project config |
|---|---|---|
| **Claude Code** | `uvx valun-core setup claude` | `.mcp.json` |
| **Cursor** | `uvx valun-core setup cursor` | `.cursor/mcp.json` |

Restart your client and ask: **“What’s my Valun spending limit?”**

A new ledger starts at **`$0`**; raising it requires your explicit owner signature. Signing keys stay in `~/.valun/` outside the six closed-schema MCP tools. Append `--dry-run` to preview without writing.

---

## How Valun Works

| Pillar | What it does | Verified evidence |
|---|---|---|
| **Spending-Limit Isolation** | Exposes six closed-schema MCP tools (`bank_account`, `bank_quote`, `bank_bill`, `bank_present`, `bank_settle`, `bank_endorse`). Signing keys and signed mandates live outside model context. | [`0 / 10,000`](https://github.com/fitzss/valun-core/blob/main/tests/test_ledger_and_mcp.py#L875) spending-limit escapes across prompt-injection, concurrent-burst, and limit-stress trials. |
| **`$0`-Capital Work Underwriting** | A builder with `$0` reserve proves a bug fix (`base FAIL → patched PASS`). A competing peer signs a capped guarantee and quotes the bill at full face value (`95 bps` fee). | [Local 6-node demo](https://github.com/fitzss/valun-core/blob/main/tests/test_valun_cli_packaging.py#L28) · Builder nets `9,905` on a `10,000` bill after the `95`-unit underwriting fee. |
| **Direct Multilateral Clearing** | Peers cancel circular obligations (`A → B → C → A`) atomically without draining reserves, and creditors keep a direct exit path if a tracker omits a debt. | [16/16 public Ergo Testnet proofs](https://github.com/fitzss/valun-core/blob/main/contracts/ERGO_TESTNET_LIVE_PROOFS.json) · `60M nanoERG` cleared with **`0` ERG moved from reserves**. |
| **V14 Native Bitcoin-SPV Real Bills** | Ergo collateral (`ERG`/`rsBTC`/`USE`) unlocks permissionlessly upon real Bitcoin Mainnet SPV delivery (`0 B` proof via MIT `ergo-bitcoin-spv` header relay) with `0.000 ERG` gasless agent default seizure. | [12/12 real Bitcoin Block #980,061 Sigma v6 proofs](https://github.com/fitzss/valun-core/blob/main/contracts/V14_BTC_SPV_VM_PROOFS.json) (`3,396 B`, 7 exploits rejected). |
| **V15 ZK Dark-Pool & Public Solvency** | Homomorphic Pedersen bill splits (`C = v·H + r·G`), unlinkable DH stealth keys, 1-of-4 `SigmaOr` Acceptance House ring factoring, Zcash-style Read-Only Viewing Keys (`proveDHTuple`), and public reserve solvency over an encrypted book — zero zk-SNARKs, zero trusted setup. | [14/14 V15 Sigma VM proofs](https://github.com/fitzss/valun-core/blob/main/contracts/V15_ZK_PRIVACY_VM_PROOFS.json) (`768 B` bill + `582 B` vault, VM costs `297–449`) · Run `uvx valun-core privacy demo` or open [`/privacy`](https://valun-peer.fly.dev/privacy). |

<details>
<summary><strong>Protocol &amp; Ergo 6.0.8 Covenant Specs</strong></summary>

- **[MCP Server](https://github.com/fitzss/valun-core/blob/main/valun_core/mcp_server.py)** · `valun-bank/1` enforces a `64 KiB` request frame ceiling, strict atomic integer strings, `request_id` idempotency, and SQLite `WAL` double-entry storage (`~/.valun/bank.sqlite3`).
- **[Underwriting &amp; Proof Oracle](https://github.com/fitzss/valun-core/blob/main/valun_core/acceptance_house.py)** · `EXEC.X86.V1` counterfactual proof receipts (`278 B` CBOR) paired with `FIFO-INTERVAL-1` cap conservation (`0` cap multiplication across `10,000` split trials).
- **[V03R Anti-Omission Reserve](https://github.com/fitzss/valun-core/blob/main/contracts/v03r_anti_omission_reserve.es)** · `treeVersion=1`, `869 B` ErgoTree (`+105 B` over `basis.es`), `K=16` max box `1,917 B <= 3,072 B`. Fast AVL+ claim costs `774`; omitted/vanished tracker direct exit (`M + 2160 <= HEIGHT < M + 6480`, `dataBoxes = []`) costs `712`; cooperative `clear(i, x)` costs `332` (`3`-input cycle `1,092`; `Long.MaxValue` overflow rejected at `316`).
- **[V03C Prepaid Channel](https://github.com/fitzss/valun-core/blob/main/contracts/v03c_prepaid_channel.es)** · `310 B` ErgoTree using `ChannelRef33 = 0x04 || SELF.id` (prevents EIP-4 `boxId == tokenId` aliasing), mandatory `proveDlog(payee)` voucher claim (`cost = 469`), and post-expiry payer refund (`cost = 45`).

[14 VM cases](https://github.com/fitzss/valun-core/blob/main/contracts/VM_EXECUTION_BENCHMARKS.json) · [Basis comparison](https://github.com/fitzss/valun-core/blob/main/contracts/BASIS_VS_V03R_VM_PROOF.json) · [20 Celaut vectors](https://github.com/fitzss/valun-core/tree/main/integrations/celaut)

</details>

---

## Live Public Ergo Testnet Proofs

**16 mined transactions · `$0` real money · heights `695,084–695,087`**

Every transaction below confirmed on public Ergo Testnet and was **independently cross-verified `16/16`** on public Ergo `6.1.3` peer `http://176.9.15.237:9052` (full JSON receipts in [contracts/ERGO_TESTNET_LIVE_PROOFS.json](https://github.com/fitzss/valun-core/blob/main/contracts/ERGO_TESTNET_LIVE_PROOFS.json)).

| Proof | Height | Transaction | Verified outcome |
|---|---:|---|---|
| **V03R · Three-peer clearing** | `695,086` | [`fb5690113d…`](https://testnet.ergoplatform.com/en/transactions/fb5690113dc2279e5f1f26a54b37cbde80ec1da214811b4ce007890078de95bd) | `A → B → C → A` cleared `60,000,000 nanoERG` in one atomic tx with **0 ERG moved from reserves**. |
| **V19 · Four-signer settlement** | `695,086` | [`862e97c905…`](https://testnet.ergoplatform.com/en/transactions/862e97c905912aa1122aeacb8d91a6704519dc346822caac87dde96dee83e36c) | Borrower `D` started with `0` inputs and went **`0 → 70,000,000 nanoERG`** (`665 B`). |
| **V03R · Direct creditor claim** | `695,086` | [`ae5402ca51…`](https://testnet.ergoplatform.com/en/transactions/ae5402ca5182e5298ec778dccb6c65f4adbba4f9b466b1e36ccc5b1cfe1ab601) | Creditor claimed `30,000,000 nanoERG` with **`dataInputs = 0`** (tracker omitted). |
| **V03R · Joint cancellation** | `695,087` | [`dbc966180b…`](https://testnet.ergoplatform.com/en/transactions/dbc966180bfac0ba57ab7975b91cf9eae2f4755d9d4166b0c5aeca992612534a) | Issuer and creditor canceled `15,000,000 nanoERG` with **0 reserve outflow**. |
| **V03R · Pure-Python AVL+ claim** | `695,086` | [`0622103fee…`](https://testnet.ergoplatform.com/en/transactions/0622103fee54057b3ef24355e19e9d8ea23035a98fc672d5ebb0b882af796f37) | Contract verified a `113 B` Scorex AVL+ lookup proof generated in pure Python. |
| **V03C · Voucher claim** | `695,086` | [`4f37617fe2…`](https://testnet.ergoplatform.com/en/transactions/4f37617fe24b5b5e712ecfdf6f579385053cb63e47ae430458c1be6e712b8c7c) | Payee claimed `30,000,000 nanoERG` with `ChannelRef33` Schnorr + `proveDlog(payee)`. |
| **V03C · Expiry refund** | `695,087` | [`d8b74188dc…`](https://testnet.ergoplatform.com/en/transactions/d8b74188dc946a3d41ee6ec15d85d22ccfa56e291f3eb9eb592d789ce9ef3005) | Payer unilaterally reclaimed locked funds at expiry (`255 B`). |

*Five additional adversarial attempts (stale voucher without payee signature, forged voucher amount, forged issuer signature, missing settlement signer, `Long.MaxValue` clearing overflow) were rejected at signing. A separate fee input paid the miner fee on clearing transactions. Public Ergo Testnet only (`$0` real money).*

---

## CLI Reference

```bash
# Connect Claude Code or Cursor ($0 default spend cap)
uvx valun-core setup claude
uvx valun-core setup cursor

# Request live quotes from the public underwriting peer (zero signup)
uvx valun-core connect https://valun-peer.fly.dev

# Run six peers locally (works offline once cached)
uvx valun-core demo

# Verify bundled Ergo 6.0.8 contracts & recorded proofs
uvx valun-core contracts

# Start your own underwriting peer
uvx valun-core node start --name my-bank --port 9100 --acceptance-house

# Audit local SQLite WAL ledger & inspect enabled denominations
uvx valun-core audit ~/.valun/bank.sqlite3
uvx valun-core manifest
```

*(On locked-down Windows WDAC hosts, invoke `python -m valun_core ...`.)*

See [proof-pack/README.md](https://github.com/fitzss/valun-core/blob/main/proof-pack/README.md) for the engineer-only reviewer entry point and [docs/ADR-001-CANONICAL-BASELINE.md](https://github.com/fitzss/valun-core/blob/main/docs/ADR-001-CANONICAL-BASELINE.md) for the frozen `N01–N15` neutrality invariants & `USE` activation gate.

<!-- Official MCP Registry ownership verification -->
mcp-name: io.github.fitzss/valun-core
