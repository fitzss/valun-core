# Valun Core

Valun clears credit across multiple parties without publishing individual amounts, using Ergo 6.0.8 covenants to verify payments anchored to Bitcoin L1.
For software agents, a local spending cap defaults to `$0` and stays outside the LLM context along with the owner's signing keys.

```text
+---------------------------------------------------------------------------+
| Bitcoin L1 Taproot <-> Ergo 6.0.8 Covenants <-> Intel TDX Attested Engine |
+---------------------------------------------------------------------------+
```

## Verify offline in under 5 seconds

```sh
uvx valun-core verify
```

(`verify` ships with `v0.9.5`. Until then, `uvx valun-core privacy cycle-net` works on PyPI `0.9.4`.)

Verification runs offline with Python 3.12+ and bundled data. An uncached `uvx` install needs PyPI or a local wheel. Add `--json` for machine-readable results.

Abbreviated output from `python -m valun_core.valun_cli verify` on Windows with an empty bytecode cache (3,767.29 ms wall-clock, including Python startup).

```text
+--------------------------------------------------------------------------+
| valun-core verify  |  OFFLINE  |  3/3 PASS                    3554.17 ms |
| PASS  Ergo 6.0.8 covenants + recorded VM proofs                 65.10 ms |
|   19/19 SHA-256 (all <= 4,096 B)  |  696/696 unmodified ergo-6.0.8.jar   |
|   453 hostile rejections  |  5 base rejections counted separately        |
|   V14B 1,166 B  8bd4bd92073d0747  |  V18 1,761 B  ae40797bf7bb7c85       |
| PASS  Bitcoin Mainnet Taproot SPV                               36.12 ms |
|   TX  8b6e37e116c1c67f27a8d6989e623b0b7ca8895e09f72a78dc4b030af3297f41   |
|   5,671 sats  |  double-SHA256 PoW #978,288..#978,290                    |
|   SegWit Merkle depth 12  |  CVE-2017-12842 coinbase  |  Scorex AVL+     |
| PASS  V18 blind multilateral cycle netting                    3452.90 ms |
|   4-party  |  $10,000,000 -> $200,000  |  98.0% compression              |
|   $0 base money moved  |  1 atomic L1 TX (local)                         |
|   4x 64-bit Range64 proofs  |  5/5 live tamper transcripts rejected      |
+--------------------------------------------------------------------------+
```

The command checks recorded VM results, enforces `<= 4,096 B` ErgoTree consensus limits on all 19 covenants, replays the Bitcoin inclusion proof, and generates a fresh V18 proof. It broadcasts nothing. Verify live Intel TDX hardware attestation (`GCP_INTEL_TDX`, RAM-only ephemeral key binding + OIDC/PKI) separately via `valun verify-tee --url https://enclave.valun.tech`.

## Evidence

- **Ergo Mainnet.** Hardened `v0.9.4` V14B [TX `bac88f55...`](https://explorer.ergoplatform.com/en/transactions/bac88f554103b9209f3d6c8c1d3ffd1b41dfa8544aaa2b120fae964f42a63c0b) created box `ca545baa...` at block `#1,938,545`. The `1,087 B` ErgoTree has BLAKE2b-256 prefix `47ebe5afdb51ed35`. It locks `0.0034 ERG`, with `0.0024 ERG` claimable above the floor.
  The 8 earlier canary boxes retain their immutable pre-migration scripts. The 9 active boxes hold `0.0439 ERG` in total after 30 confirmed Mainnet transactions.
- **Agent spending caps.** [`fitzss/valun-poison-honeypot`](https://github.com/fitzss/valun-poison-honeypot) blocked `9/9` attempts to drain an agent's account through prompt injection in `<1 ms`.
- **VM proofs & formal hardening.** All 19/19 covenants stay strictly `<= 4,096 B` for BOTH compiled `ErgoTree` (max `3,425 B`) AND worst-case full serialized `ErgoBox` (max `3,889 B`, VM-confirmed `SELF.bytes.size <= 4096`; V14 bill `3,212 B`, V14 relay `2,935 B` with 85B `R9` + 72-block TTL & `target > 1`, V14B bounty `1,166 B` with clamped `<= 6` payout & terminal Action 3 sweep, V15 vault `2,031 B` unifying Action 0/3 reserve + 24-bit range proofs, V16 bank `3,182 B`, V17 bank `3,425 B`, V18 `1,761 B`). The [VM reports](https://github.com/fitzss/valun-core/tree/main/contracts) record `696/696` strictly disjoint proofs on unmodified `ergo-6.0.8.jar` and `453` hostile rejections (`443` script-false + `9` gated-sig + `1` parse-error; `5` base rejections separate), with `356/356` exact recovery AST/cost replays, plus machine-checkable Z3 SMT (`formal/z3/`) and ProVerif/Tamarin (`formal/symbolic/`) proof suites. See [`SECURITY_REMEDIATION_v093.md`](https://github.com/fitzss/valun-core/blob/main/SECURITY_REMEDIATION_v093.md) and [`proof-pack/README.md`](https://github.com/fitzss/valun-core/blob/main/proof-pack/README.md).

## Configure a software agent

Run the setup command in your project directory. Append `--dry-run` to preview the change.

| Client | Command | Project config |
|---|---|---|
| Claude Code | `uvx valun-core setup claude` | `.mcp.json` |
| Cursor | `uvx valun-core setup cursor` | `.cursor/mcp.json` |

Restart the client and ask for the spending limit. A new ledger starts at `$0`. Raising the cap requires the owner's signature. The MCP tools never return the signing keys stored in `~/.valun/`.

## Ergo Mainnet canary

The operator funded the canary with `0.0700 ERG`. There were no external deposits. At block `#1,938,545`, only the V14B relay bounty had migrated to `v0.9.4`.

| Active boxes | Count | Locked |
|---|---:|---:|
| V14B `ca545baa...` with a `0.0010 ERG` floor and `0.0024 ERG` claimable | 1 | `0.0034 ERG` |
| Pre-migration V12 vault, V14 header relay, V17 bank and five V15 bills | 8 | `0.0405 ERG` |
| **Total after 30 confirmed transactions** | **9** | **`0.0439 ERG`** |

The following transactions show the initial funding and a treasury payout. For a later Taproot SPV clearing transaction, see [`881ecf2a...`](https://explorer.ergoplatform.com/en/transactions/881ecf2a6e6fb2a545873b719842c83dd99be0aa6cc22cc45820b278b13e5d75).

| Block | Contract or transfer | Amount | Transaction | What the receipt shows |
|---|---|---:|---|---|
| `#1,937,802` | **V15 ZK Solvency Vault** | `0.0250 ERG` | [`eee4d96a…`](https://explorer.ergoplatform.com/en/transactions/eee4d96a76f5e057e77a3f8093610fcf8420dcf16d794b83267506b68cfc95a7) | The vault commits to its liabilities and pins the V15 bill contract. |
| `#1,937,802` | **V12 Autonomous Bank Vault** | `0.0250 ERG` | [`beba5720…`](https://explorer.ergoplatform.com/en/transactions/beba5720f7d42f85e800ed46fc62711d8de5bf34914615e678c9464d0e17912c) | The owner can reclaim the reserve with the cold key. |
| `#1,937,802` | **V15 Shielded Dark-Pool Bill** | `0.0100 ERG` | [`b2512524…`](https://explorer.ergoplatform.com/en/transactions/b2512524fcc7bb679c8d039d2ab11af16091775f147ccb80fa6ee6ab02d740d2) | A viewing-key audit verified the hidden `0.0500 ERG` face value separately from the collateral. |
| `#1,937,802` | **V14 Bitcoin-SPV Real Bill** | `0.0100 ERG` | [`8fdced90…`](https://explorer.ergoplatform.com/en/transactions/8fdced902a08b1541e92aad2399431cefc47268b4ee753a3be78cf82b7ad95f7) | The bill locks collateral for a payment of at least `25,000 sats`. |
| `#1,937,813` | **Owner Treasury dust test** | `0.0020 ERG` | [`3459b5cd…`](https://explorer.ergoplatform.com/en/transactions/3459b5cdc166549392ae1b4f27908598944171226197000c3e17d1b1b90bee9e) | The owner received the payout. The operating wallet retained `0.0090 ERG`. |

[Genesis receipts](https://github.com/fitzss/valun-core/blob/main/contracts/ERGO_MAINNET_LIVE_PROOFS.json) | [Payout log](https://github.com/fitzss/valun-core/blob/main/contracts/TREASURY_PAYOUT_LOG.jsonl) | [V15 transitions](https://github.com/fitzss/valun-core/blob/main/contracts/V15_MAINNET_ZK_TRANSITIONS.json) | [Bank operations](https://github.com/fitzss/valun-core/blob/main/contracts/BANK_HOT_MAINNET_OPS.json)

[Privacy lab](https://valun-peer.fly.dev/privacy) · [Bank console](https://valun-peer.fly.dev/bank) · [Signed reserves (JSON)](https://valun-peer.fly.dev/bank/reserves.json) · [Treasury payout log](https://valun-peer.fly.dev/bank/treasury)

---

## How Valun works

The [compiled manifest](https://github.com/fitzss/valun-core/blob/main/contracts/COMPILED_MANIFEST.json) covers 19 covenants. `verify` checks each source against its SHA-256 and each compiled ErgoTree against its size and BLAKE2b-256 digest. It also checks SHA-256 digests for the compiled set and the nine VM reports. Re-executing the VM cases requires Java and the Ergo JAR.

| Mechanism | Rule | Evidence |
|---|---|---|
| Agent spending | The owner signs the limit. The model can call `bank_account`, `bank_quote`, `bank_bill`, `bank_present`, `bank_settle` and `bank_endorse`. | [0 spending-limit escapes in 10,000 trials](https://github.com/fitzss/valun-core/blob/main/tests/test_ledger_and_mcp.py#L875) covering prompt injection, concurrent requests and limit stress. |
| Work underwriting | A regression test fails before the fix and passes after it. A peer can then guarantee the bill for a fee. | In the [six-node demo](https://github.com/fitzss/valun-core/blob/main/tests/test_valun_cli_packaging.py) a builder with no reserves receives `9,905` on a `10,000` bill after a `95`-unit fee. |
| Multilateral clearing | Peers cancel circular debts atomically. A creditor can still claim directly if a tracker omits a debt. | [Public Ergo Testnet](https://github.com/fitzss/valun-core/blob/main/contracts/ERGO_TESTNET_LIVE_PROOFS.json) cleared `60,000,000 nanoERG` with `0 ERG` moved from reserves. |
| Bitcoin payment | V14 checks inclusion against the header relay. A single `OP_RETURN` binds a payment to a bill to prevent reuse. | [20/20 VM cases](https://github.com/fitzss/valun-core/blob/main/contracts/V14_BTC_SPV_VM_PROOFS.json) cover the bill and relay, including a difficulty adjustment at block `#977,760`. |
| Confidential amounts | Pedersen commitments hide amounts. Range proofs constrain each balance to 24 bits in V15-V17 and 64 bits in V18. | [V15](https://github.com/fitzss/valun-core/blob/main/contracts/V15_ZK_PRIVACY_VM_PROOFS.json) covers bill splits and selective disclosure. [V18](https://github.com/fitzss/valun-core/blob/main/contracts/V18_CYCLE_NETTING_VM_PROOFS.json) covers netting across three to eight parties. |

<details>
<summary>Ergo 6.0.8 covenant sizes and recorded VM results</summary>

| VM report | Compiled ErgoTrees | Cases passed | Rejections |
|---|---|---:|---:|
| [Base](https://github.com/fitzss/valun-core/blob/main/contracts/VM_EXECUTION_BENCHMARKS.json) | V03C channel 310 B, V03R reserve 869 B, V09 vault 64 B, V19 contracts 40/48/64 B | 14/14 | 5 separate |
| [V12](https://github.com/fitzss/valun-core/blob/main/contracts/V12_BANK_VM_PROOFS.json) | Bank vault 1,041 B, discount claim 67 B | 12/12 | 5 |
| [V13](https://github.com/fitzss/valun-core/blob/main/contracts/V13_INDUSTRIAL_VM_PROOFS.json) | Work escrow bill 509 B, clearing pool 757 B | 15/15 | 7 including 1 signature gate |
| [V14](https://github.com/fitzss/valun-core/blob/main/contracts/V14_BTC_SPV_VM_PROOFS.json) | Bitcoin payment bill 5,474 B, header relay 4,224 B | 20/20 | 13 including 1 parse error |
| [V14B](https://github.com/fitzss/valun-core/blob/main/contracts/V14B_BOUNTY_VM_PROOFS.json) | Relay bounty 1,087 B | 17/17 | 12 |
| [V15](https://github.com/fitzss/valun-core/blob/main/contracts/V15_ZK_PRIVACY_VM_PROOFS.json) | Shielded bill 1,589 B, solvency vault 582 B | 17/17 | 10 |
| [V16](https://github.com/fitzss/valun-core/blob/main/contracts/V16_DARK_BANK_VM_PROOFS.json) | Clearing bank 2,334 B | 22/22 | 16 |
| [V17](https://github.com/fitzss/valun-core/blob/main/contracts/V17_BATCH_BTC_VM_PROOFS.json) | Batch clearing bank 2,976 B, batchable bill 1,594 B | 33/33 | 21 |
| [V18](https://github.com/fitzss/valun-core/blob/main/contracts/V18_CYCLE_NETTING_VM_PROOFS.json) | Blind cycle netting 2,405 B | 31/31 | 19 |
| **Total** | **19 covenants** | **181/181** | **103 across V12-V18** |

- [V03R](https://github.com/fitzss/valun-core/blob/main/contracts/v03r_anti_omission_reserve.es) allows a direct claim without tracker data when `M + 2160 <= HEIGHT < M + 6480`. VM costs are `774` for the AVL+ path, `712` for direct exit and `332` for cooperative clearing. The largest `K=16` box is `1,917 B` against a `3,072 B` limit. See the [Basis comparison](https://github.com/fitzss/valun-core/blob/main/contracts/BASIS_VS_V03R_VM_PROOF.json).
- [V03C](https://github.com/fitzss/valun-core/blob/main/contracts/v03c_prepaid_channel.es) requires `proveDlog(payee)` to claim a voucher. `ChannelRef33` distinguishes channel identifiers from token IDs. See the [20 Celaut vectors](https://github.com/fitzss/valun-core/tree/main/integrations/celaut).
- V16 and V17 check bill authorization tokens and enforce a 30-block sweep cooldown. V18 checks one 64-bit proof for the amount canceled per edge and one for each surviving balance. The four-party example leaves three balances, so it requires four proofs.

</details>

---

## Public Ergo Testnet

An independent Ergo 6.1.3 peer (`http://176.9.15.237:9052`) confirmed [16/16 transactions](https://github.com/fitzss/valun-core/blob/main/contracts/ERGO_TESTNET_LIVE_PROOFS.json) at heights `695,084-695,087`. These tests used no Mainnet funds. Selected transactions follow.

| Proof | Height | Transaction | Verified outcome |
|---|---:|---|---|
| **V03R · Three-peer clearing** | `695,086` | [`fb5690113d…`](https://testnet.ergoplatform.com/en/transactions/fb5690113dc2279e5f1f26a54b37cbde80ec1da214811b4ce007890078de95bd) | `A → B → C → A` cleared `60,000,000 nanoERG` in one atomic tx with **0 ERG moved from reserves**. |
| **V19 · Four-signer settlement** | `695,086` | [`862e97c905…`](https://testnet.ergoplatform.com/en/transactions/862e97c905912aa1122aeacb8d91a6704519dc346822caac87dde96dee83e36c) | Borrower `D` started with `0` inputs and went **`0 → 70,000,000 nanoERG`** (`665 B`). |
| **V03R · Direct creditor claim** | `695,086` | [`ae5402ca51…`](https://testnet.ergoplatform.com/en/transactions/ae5402ca5182e5298ec778dccb6c65f4adbba4f9b466b1e36ccc5b1cfe1ab601) | Creditor claimed `30,000,000 nanoERG` with **`dataInputs = 0`** (tracker omitted). |
| **V03R · Joint cancellation** | `695,087` | [`dbc966180b…`](https://testnet.ergoplatform.com/en/transactions/dbc966180bfac0ba57ab7975b91cf9eae2f4755d9d4166b0c5aeca992612534a) | Issuer and creditor canceled `15,000,000 nanoERG` with **0 reserve outflow**. |
| **V03R · Pure-Python AVL+ claim** | `695,086` | [`0622103fee…`](https://testnet.ergoplatform.com/en/transactions/0622103fee54057b3ef24355e19e9d8ea23035a98fc672d5ebb0b882af796f37) | Contract verified a `113 B` Scorex AVL+ lookup proof generated in pure Python. |
| **V03C · Voucher claim** | `695,086` | [`4f37617fe2…`](https://testnet.ergoplatform.com/en/transactions/4f37617fe24b5b5e712ecfdf6f579385053cb63e47ae430458c1be6e712b8c7c) | Payee claimed `30,000,000 nanoERG` with `ChannelRef33` Schnorr + `proveDlog(payee)`. |
| **V03C · Expiry refund** | `695,087` | [`d8b74188dc…`](https://testnet.ergoplatform.com/en/transactions/d8b74188dc946a3d41ee6ec15d85d22ccfa56e291f3eb9eb592d789ce9ef3005) | Payer unilaterally reclaimed locked funds at expiry (`255 B`). |

Signing rejected five additional cases involving a stale voucher, a forged amount, a forged issuer signature, a missing settlement signer and `Long.MaxValue` overflow. A separate input covered the miner fee for clearing.

---

## CLI reference

```sh
# Offline verification and individual checks
uvx valun-core verify --json
uvx valun-core contracts
uvx valun-core spv verify-btc --offline
uvx valun-core privacy cycle-net
uvx valun-core privacy demo

# Local peer demos
uvx valun-core demo
uvx valun-core p2p batch-cosign

# Audit the local ledger and inspect enabled denominations
uvx valun-core audit ~/.valun/bank.sqlite3
uvx valun-core manifest

# Request a quote and inspect the public peer
uvx valun-core connect https://valun-peer.fly.dev
uvx valun-core bank batch-settle --url https://valun-peer.fly.dev
uvx valun-core keeper status --url https://valun-peer.fly.dev
uvx valun-core mainnet status --bank-url https://valun-peer.fly.dev

# Read the V14B bounty balance without submitting a claim
uvx valun-core spv bounty-claim

# Start a local underwriting peer
uvx valun-core node start --name my-bank --port 9100 --acceptance-house
```

For the [3-node operator pilot](https://fitzss.github.io/valun-core/#pilot), start in a private directory. Set `--public-url` to your reachable HTTPS endpoint before [exchanging public PeerCards](https://github.com/fitzss/valun-core/issues/new?title=PeerCard+Exchange+%2F+3-Node+Clearing+Pilot). Keep the generated seed private.

If Windows blocks the console launcher, run `python -m valun_core verify` from the checkout or an installed environment.

## Interfaces and source

- The [MCP server](https://github.com/fitzss/valun-core/blob/main/valun_core/mcp_server.py) limits request frames to 64 KiB and uses `request_id` for idempotency. It stores the double-entry ledger in SQLite with write-ahead logging.
- The [underwriting code](https://github.com/fitzss/valun-core/blob/main/valun_core/acceptance_house.py) checks work receipts and caps guarantees across split claims. [ADR-001](https://github.com/fitzss/valun-core/blob/main/docs/ADR-001-CANONICAL-BASELINE.md) defines the protocol invariants and the `USE` activation gate.
- [PyPI](https://pypi.org/project/valun-core/) | [CI](https://github.com/fitzss/valun-core/actions/workflows/ci.yml) | [MIT license](https://github.com/fitzss/valun-core/blob/main/LICENSE) | [MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=valun-core) | [Glama](https://glama.ai/mcp/servers/fitzss/valun-core) | [MCP Inspector](https://glama.ai/mcp/inspector)

<!-- Official MCP Registry ownership verification -->
mcp-name: io.github.fitzss/valun-core
