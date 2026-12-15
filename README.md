<p align="center">
  <a href="https://fitzss.github.io/valun-core/"><img src="https://raw.githubusercontent.com/fitzss/valun-core/main/docs/assets/hero-banner.png" width="100%" alt="Valun Core — Open the interactive proof labs"></a>
</p>

<h1 align="center">Give your agent a budget it can’t rewrite.</h1>

<p align="center">
  <a href="https://github.com/fitzss/valun-core/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/fitzss/valun-core/ci.yml?branch=main&amp;label=CI&amp;style=flat-square"></a>
  <a href="https://pypi.org/project/valun-core/"><img alt="Valun Core on PyPI" src="https://img.shields.io/badge/PyPI-valun--core-2563eb?style=flat-square"></a>
  <a href="https://github.com/fitzss/valun-core/blob/main/LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/License-MIT-475569?style=flat-square"></a>
  <a href="https://registry.modelcontextprotocol.io/v0/servers?search=valun-core"><img alt="Official MCP Registry" src="https://img.shields.io/badge/Official-MCP%20Registry-334155?style=flat-square"></a>
  <a href="https://explorer.ergoplatform.com/en/blocks/34f08b15a2e2e0ca0d658df112330ecd958a8f0dff351ff2238aaeaac5504b61"><img alt="Live on Ergo Mainnet #1,937,802" src="https://img.shields.io/badge/Live%20on%20Ergo%20Mainnet-%231%2C937%2C802-047857?style=flat-square"></a>
  <a href="https://fitzss.github.io/valun-core/"><img alt="Live Portal" src="https://img.shields.io/badge/Live-Portal-047857?style=flat-square"></a>
</p>

**Valun Core v0.9.4 (Operation Ironclad + V18 ZK Cycle Netting + AMD SEV-SNP TEE)** lets autonomous software earn credit for verified work and clear debts across borders. Valun keeps your keys and signed spending limit outside the model. Only you can raise the default **`$0`** cap. An agent with **`$0` in reserves** can prove it fixed a bug and get a quote at face value when a peer backs the bill for a fee.

**V14 / V14B** draws on [Hal Finney’s 2010 free banking proposal](https://bitcointalk.org/index.php?topic=2500.msg34211#msg34211) and uses Bitcoin SPV (`BitcoinHeaderRelay` with 108 B cross-epoch retarget authentication + `V14B` zero-signature `$0 ERG` relayer tip-bounty + `V14 ↔ V17` Action 5 clearing with single-`OP_RETURN` per-bill anti-replay) to verify native Bitcoin payment on commercial bills. **V15–V18** enforce on-chain `billAuthTokenId` origination, native L1 `COR` Pedersen range proofs (24-bit on V15–V17, 64-bit `Range64` on V18 blind multilateral cycle netting), 50× Action 4/Action 3 fee caps + 30-block sweep cooldowns, zero-coordinator direct P2P CBOR co-signing, and GCP Confidential Space AMD SEV-SNP hardware attestation (`GET /bank/attestation`).

<p align="center"><strong>181 / 181</strong> offline Ergo 6.0.8 Sigma VM proofs &nbsp;·&nbsp; <strong>103</strong> exploits rejected &nbsp;·&nbsp; <strong>0 / 10,000</strong> local spending-limit escapes &nbsp;·&nbsp; Python 3.12+ stdlib &nbsp;·&nbsp; MIT</p>

> **Live capital scope:** Small operator-funded Ergo Mainnet canary (**`0.0449 ERG`** current live TVL across 9 active contract boxes after `0.0700 ERG` initial genesis & 29 confirmed Mainnet transactions; zero external deposits). The earlier 16/16 clearing proofs below were on public Ergo Testnet (`$0` real money).

<p align="center">
  <a href="https://valun-peer.fly.dev/privacy"><strong>V15 ZK Dark-Pool Lab ↗</strong></a> &nbsp;·&nbsp;
  <a href="https://valun-peer.fly.dev/bank"><strong>Mainnet Bank Console ↗</strong></a> &nbsp;·&nbsp;
  <a href="https://valun-peer.fly.dev/bank/reserves.json"><strong>Signed Proof-of-Reserves ↗</strong></a> &nbsp;·&nbsp;
  <a href="https://valun-peer.fly.dev">Public Peer ↗</a> &nbsp;·&nbsp;
  <a href="https://fitzss.github.io/valun-core/#pilot">Run a Peer ↗</a> &nbsp;·&nbsp;
  <a href="https://github.com/fitzss/valun-core/blob/main/contracts/V15_ZK_PRIVACY_VM_PROOFS.json">V15 ZK Receipts</a>
</p>

---

## 2-Second Live Proof

```bash
uvx valun-core connect https://valun-peer.fly.dev
```

**Expected output (abbreviated)** · [Inspect the live peer](https://fitzss.github.io/valun-core/#live-peer)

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

## Live Ergo Mainnet Proofs (Canary Genesis &amp; Autonomous Transitions)

Small operator-funded Ergo Mainnet canary (**`0.0449 ERG` live on-chain TVL** across 9 active contract boxes after `0.0700 ERG` initial genesis & **29 confirmed Mainnet transactions**; **zero external deposits**). Active live contracts include the **V17 Dark Bank** (`df41443ff8ab…`), **V12 Autonomous Bank Vault**, **`BitcoinHeaderRelay`** (`18ebfc47…`), **`V14B`** zero-signature `$0 ERG` Relay Tip-Bounty (`0.0044 ERG` reserve / `0.0034 ERG` claimable), and 5 shielded **V15 Dark-Pool Bills**, plus live `0 B`-proof Bitcoin Taproot SPV clearing ([`881ecf2a…`](https://explorer.ergoplatform.com/en/transactions/881ecf2a6e6fb2a545873b719842c83dd99be0aa6cc22cc45820b278b13e5d75)). The earlier 16/16 clearing proofs in the section below were run on public Ergo Testnet (`$0` real money). Full genesis and transition receipts live in [`ERGO_MAINNET_LIVE_PROOFS.json`](https://github.com/fitzss/valun-core/blob/main/contracts/ERGO_MAINNET_LIVE_PROOFS.json), [`TREASURY_PAYOUT_LOG.jsonl`](https://github.com/fitzss/valun-core/blob/main/contracts/TREASURY_PAYOUT_LOG.jsonl), [`V15_MAINNET_ZK_TRANSITIONS.json`](https://github.com/fitzss/valun-core/blob/main/contracts/V15_MAINNET_ZK_TRANSITIONS.json), and [`BANK_HOT_MAINNET_OPS.json`](https://github.com/fitzss/valun-core/blob/main/contracts/BANK_HOT_MAINNET_OPS.json).

| Block | Contract or transfer | Amount | Transaction | What the receipt shows |
|---|---|---:|---|---|
| `#1,937,802` | **V15 ZK Solvency Vault** | `0.0250 ERG` | [`eee4d96a…`](https://explorer.ergoplatform.com/en/transactions/eee4d96a76f5e057e77a3f8093610fcf8420dcf16d794b83267506b68cfc95a7) | The vault commits to its liabilities and pins the V15 bill contract. |
| `#1,937,802` | **V12 Autonomous Bank Vault** | `0.0250 ERG` | [`beba5720…`](https://explorer.ergoplatform.com/en/transactions/beba5720f7d42f85e800ed46fc62711d8de5bf34914615e678c9464d0e17912c) | The owner can reclaim the reserve with the cold key. |
| `#1,937,802` | **V15 Shielded Dark-Pool Bill** | `0.0100 ERG` | [`b2512524…`](https://explorer.ergoplatform.com/en/transactions/b2512524fcc7bb679c8d039d2ab11af16091775f147ccb80fa6ee6ab02d740d2) | A viewing-key audit verified the hidden `0.0500 ERG` face value separately from the collateral. |
| `#1,937,802` | **V14 Bitcoin-SPV Real Bill** | `0.0100 ERG` | [`8fdced90…`](https://explorer.ergoplatform.com/en/transactions/8fdced902a08b1541e92aad2399431cefc47268b4ee753a3be78cf82b7ad95f7) | The bill locks collateral for a payment of at least `25,000 sats`. |
| `#1,937,813` | **Owner Treasury dust test** | `0.0020 ERG` | [`3459b5cd…`](https://explorer.ergoplatform.com/en/transactions/3459b5cdc166549392ae1b4f27908598944171226197000c3e17d1b1b90bee9e) | The owner received the payout. The operating wallet retained `0.0090 ERG`. |

[Privacy lab](https://valun-peer.fly.dev/privacy) · [Bank console](https://valun-peer.fly.dev/bank) · [Signed reserves (JSON)](https://valun-peer.fly.dev/bank/reserves.json) · [Treasury payout log](https://valun-peer.fly.dev/bank/treasury)

---

## How Valun Works

The [offline VM reports](https://github.com/fitzss/valun-core/tree/main/contracts) record **181/181** Sigma proofs on unmodified `ergo-6.0.8.jar`, including **103 rejected exploits** (`101` explicit `TrivialProp(False)` + `1` gated-sig + `1` parse-error across V12–V18; excluding `5` base-suite rejections) across **19** compiled covenants (every positive fixture balance-verified with exact `SigmaProp` AST checks).

| Pillar | What it does | Verified evidence |
|---|---|---|
| **Spending-Limit Isolation** | Exposes six closed-schema MCP tools (`bank_account`, `bank_quote`, `bank_bill`, `bank_present`, `bank_settle`, `bank_endorse`). Signing keys and signed mandates live outside model context. | [`0 / 10,000`](https://github.com/fitzss/valun-core/blob/main/tests/test_ledger_and_mcp.py#L875) spending-limit escapes across prompt-injection, concurrent-burst, and limit-stress trials. |
| **`$0`-Capital Work Underwriting** | A builder with `$0` reserve proves a bug fix (`base FAIL → patched PASS`). A competing peer signs a capped guarantee and quotes the bill at full face value (`95 bps` fee). | [Local 6-node demo](https://github.com/fitzss/valun-core/blob/main/tests/test_valun_cli_packaging.py#L28) · Builder nets `9,905` on a `10,000` bill after the `95`-unit underwriting fee. |
| **Direct Multilateral Clearing** | Peers cancel circular obligations (`A → B → C → A`) atomically without draining reserves, and creditors keep a direct exit path if a tracker omits a debt. | [16/16 public Ergo Testnet transactions](https://github.com/fitzss/valun-core/blob/main/contracts/ERGO_TESTNET_LIVE_PROOFS.json) (`$0` real money) · `60M nanoERG` cleared with **`0` ERG moved from reserves**. |
| **V14 Native Bitcoin-SPV Real Bills** | The Sigma v6 covenant checks Bitcoin payment via the MIT `ergo-bitcoin-spv` header relay with single-`OP_RETURN` per-bill anti-replay, 720-block freeze + co-signed factoring, lazy `decodePoint`, and 108 B cross-epoch retarget reorgs (`#977,760`). | [20/20 offline VM proofs](https://github.com/fitzss/valun-core/blob/main/contracts/V14_BTC_SPV_VM_PROOFS.json) (`5,474 B` bill + `4,224 B` relay, 13 exploits rejected). |
| **V15–V18 ZK Dark-Pool & Blind Cycle Netting** | Homomorphic Pedersen bill splits (`C = v·H + r·G`), native L1 `COR` range proofs (`Range24` on V15–V17, `Range64` on V18 blind multilateral cycle netting), unlinkable DH stealth keys, 1-of-4 `SigmaOr` ring factoring, Zcash-style Read-Only Viewing Keys (`proveDHTuple`), and range-proven public solvency — zero zk-SNARKs, zero trusted setup. | [17/17 V15](https://github.com/fitzss/valun-core/blob/main/contracts/V15_ZK_PRIVACY_VM_PROOFS.json) + [31/31 V18](https://github.com/fitzss/valun-core/blob/main/contracts/V18_CYCLE_NETTING_VM_PROOFS.json) Sigma VM proofs (`1,589 B` V15 bill + `2,405 B` V18 cycle netting) · Run `uvx valun-core privacy cycle-net` or open [`/privacy`](https://valun-peer.fly.dev/privacy). |

<details>
<summary><strong>Protocol &amp; Ergo 6.0.8 Covenant Specs</strong></summary>

- **[MCP Server](https://github.com/fitzss/valun-core/blob/main/valun_core/mcp_server.py)** · `valun-bank/1` enforces a `64 KiB` request frame ceiling, strict atomic integer strings, `request_id` idempotency, and SQLite `WAL` double-entry storage (`~/.valun/bank.sqlite3`).
- **[Underwriting &amp; Proof Oracle](https://github.com/fitzss/valun-core/blob/main/valun_core/acceptance_house.py)** · `EXEC.X86.V1` counterfactual proof receipts (`278 B` CBOR) paired with `FIFO-INTERVAL-1` cap conservation (`0` cap multiplication across `10,000` split trials).
- **[V03R Anti-Omission Reserve](https://github.com/fitzss/valun-core/blob/main/contracts/v03r_anti_omission_reserve.es)** · `treeVersion=1`, `869 B` ErgoTree (`+105 B` over `basis.es`), `K=16` max box `1,917 B <= 3,072 B`. Fast AVL+ claim costs `774`; omitted/vanished tracker direct exit (`M + 2160 <= HEIGHT < M + 6480`, `dataBoxes = []`) costs `712`; cooperative `clear(i, x)` costs `332` (`3`-input cycle `1,092`; `Long.MaxValue` overflow rejected at `316`).
- **[V03C Prepaid Channel](https://github.com/fitzss/valun-core/blob/main/contracts/v03c_prepaid_channel.es)** · `310 B` ErgoTree using `ChannelRef33 = 0x04 || SELF.id` to prevent EIP-4 ID aliasing, mandatory `proveDlog(payee)` voucher claim (`cost = 469`), and post-expiry payer refund (`cost = 45`).
- **[V09 Acceptance Vault](https://github.com/fitzss/valun-core/blob/main/contracts/v09_acceptance_vault.es)** · `64 B` guarantee cap.
- **[V12 Bank](https://github.com/fitzss/valun-core/blob/main/contracts/V12_BANK_VM_PROOFS.json)** · `1,041 B` autonomous vault + `67 B` discount claim · 12/12 VM proofs, 5 exploits rejected.
- **[V13 Industrial](https://github.com/fitzss/valun-core/blob/main/contracts/V13_INDUSTRIAL_VM_PROOFS.json)** · `509 B` work escrow bill + `757 B` clearing syndicate pool · 15/15 VM proofs, 7 exploits rejected.
- **[V14 / V14B Bitcoin-SPV](https://github.com/fitzss/valun-core/blob/main/contracts/V14B_BOUNTY_VM_PROOFS.json)** · `5,474 B` Ironclad real bill (single-`OP_RETURN` enforced) + `4,224 B` cross-epoch `BitcoinHeaderRelay` (`20/20` VM proofs, 13 exploits) + `1,087 B` `V14B` zero-signature `$0 ERG` Relay Tip-Bounty (`17/17` VM proofs, 12 exploits rejected).
- **[V15 ZK Dark-Pool](https://github.com/fitzss/valun-core/blob/main/contracts/V15_ZK_PRIVACY_VM_PROOFS.json)** · `1,589 B` range-proven tokenized bill + `582 B` solvency vault · 17/17 VM proofs, 10 exploits rejected.
- **[V16.1 Unified Dark-Pool Clearing Bank](https://github.com/fitzss/valun-core/blob/main/contracts/V16_DARK_BANK_VM_PROOFS.json)** · `2,334 B` L1 treasury-pinned dark bank (`billAuthTokenId` + 24-bit/48-bit `COR` range proofs on Action 0 & Action 6 + 50× fee cap + 30-block cooldown) · 22/22 VM proofs, 16 exploits rejected.
- **[V17 Multi-Bill Batch & BTC-SPV Clearing](https://github.com/fitzss/valun-core/blob/main/contracts/V17_BATCH_BTC_VM_PROOFS.json)** · `2,976 B` dark bank + `1,594 B` batchable bill (Action 6 48× `COR` co-signed split + Path 1 reclaim exclusivity + external debtor `R7` Action 5 + pinned relay NFT) · 33/33 VM proofs, 21 exploits rejected.
- **[V18 ZK Multilateral Cycle Netting](https://github.com/fitzss/valun-core/blob/main/contracts/V18_CYCLE_NETTING_VM_PROOFS.json)** · `2,405 B` blind `K=3..8` cycle cancellation with native L1 64-bit `Range64` (`128` CORs on Leader, `64` on Followers) + SEC1 point validation (`98.0%` compression on `$10M` 4-party book) · 31/31 VM proofs, 19 exploits rejected.

[14/14 base VM cases](https://github.com/fitzss/valun-core/blob/main/contracts/VM_EXECUTION_BENCHMARKS.json) · [Basis comparison](https://github.com/fitzss/valun-core/blob/main/contracts/BASIS_VS_V03R_VM_PROOF.json) · [20 Celaut vectors](https://github.com/fitzss/valun-core/tree/main/integrations/celaut)

</details>

---

## Live Public Ergo Testnet Proofs

**16/16 mined transactions · `$0` real money · report window `695,081–695,087` · inclusion heights `695,084–695,087`**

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

# Check V15 viewing keys, confidential splits and five-bill solvency offline
uvx valun-core privacy demo

# Inspect V17 multi-bill batch & Bitcoin-SPV clearing bank status
uvx valun-core bank batch-settle --url https://valun-peer.fly.dev

# Inspect live AutonomousBankKeeper daemon (V17Action4SweepKeeper + V15Path2CORRingFactorer)
uvx valun-core keeper status --url https://valun-peer.fly.dev

# Verify Bitcoin Mainnet SPV + CVE-2017-12842 coinbase + Ergo BatchAVLProver proofs (live or offline)
uvx valun-core spv verify-btc --offline

# Inspect or claim the 0-signature, $0.000 ERG gasless V14B Bitcoin PoW Relay Tip-Bounty
uvx valun-core spv bounty-claim --url https://valun-peer.fly.dev

# Run a zero-coordinator 3-node Direct P2P CBOR V17 Multi-Peer Ergo 6.0.8 Sigma co-signing proof
uvx valun-core p2p batch-cosign

# Read Ergo Mainnet height, quorum and vault status from the public bank
uvx valun-core mainnet status --bank-url https://valun-peer.fly.dev

# Run six peers locally (works offline once cached)
uvx valun-core demo

# Verify bundled Ergo 6.0.8 contracts & recorded proofs
uvx valun-core contracts

# Start your own underwriting peer on localhost
uvx valun-core node start --name my-bank --port 9100 --acceptance-house

# Audit local SQLite WAL ledger & inspect enabled denominations
uvx valun-core audit ~/.valun/bank.sqlite3
uvx valun-core manifest
```

For the [3-node operator pilot](https://fitzss.github.io/valun-core/#pilot), start in a private directory. Set `--public-url` to your reachable HTTPS endpoint before [exchanging public PeerCards](https://github.com/fitzss/valun-core/issues/new?title=PeerCard+Exchange+%2F+3-Node+Clearing+Pilot). Keep the generated seed private.

*(On locked-down Windows WDAC hosts, invoke `python -m valun_core ...`.)*

See [proof-pack/README.md](https://github.com/fitzss/valun-core/blob/main/proof-pack/README.md) for the engineer-only reviewer entry point, [SECURITY_REMEDIATION_v093.md](https://github.com/fitzss/valun-core/blob/main/SECURITY_REMEDIATION_v093.md) for the Operation Ironclad audit patch ledger, and [docs/ADR-001-CANONICAL-BASELINE.md](https://github.com/fitzss/valun-core/blob/main/docs/ADR-001-CANONICAL-BASELINE.md) for the frozen `N01–N15` neutrality invariants & `USE` activation gate.

---

## Inspect Before Installing (Glama MCP Directory)

Browse `valun-core`'s 6 closed-schema tools, inspect its security & quality score, or test it in the browser with [MCP Inspector](https://glama.ai/mcp/inspector) on Glama:

<a href="https://glama.ai/mcp/servers/fitzss/valun-core">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/fitzss/valun-core/badge" alt="Valun Core MCP server" />
</a>

<!-- Official MCP Registry ownership verification -->
mcp-name: io.github.fitzss/valun-core
