# Valun Core (`valun-core`)

[![CI](https://github.com/fitzss/valun-core/actions/workflows/ci.yml/badge.svg)](https://github.com/fitzss/valun-core/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/valun-core.svg)](https://pypi.org/project/valun-core/)

**Founder-offline digital free banking, anti-omission Ergo reserve covenants, and prompt-injection-proof agent bank accounts.**

**MIT Licensed · Zero Tokens · Zero Founder Custody · Zero External Runtime Dependencies (`Python 3.12+` stdlib)**

---

## Three Concrete Problems This Kills Today

1. **Upstream `basis.es` traps creditor funds when a tracker omits a key or vanishes — and cannot clear cycles on-chain.**  
   In `BetterMoneyLabs/basis-tracker` (`contract/basis.es:300-338`), the 2,160-block emergency path still unconditionally evaluates `trackerTree.get(key, proof).get` against `CONTEXT.dataInputs(0)`, and `basis.es:75` leaves creditor-signed debt reduction as `"future work"`.  
   **Valun `V03R`** ([v03r_anti_omission_reserve.es](contracts/v03r_anti_omission_reserve.es), **`869 B`** — `+105 B` over `basis.es`, universal `treeVersion=1`, `K=16` roster box `1,917 B <= 3,072 B`) fixes both — **proven live on Ergo `6.0.8` Sigma VM**:
   - Fast path (`HEIGHT < M + 2160`, pure-Python Scorex `SerializedAdProof`): **`ProveDlog(creditor)` at `cost = 774`**
   - Tracker-free direct exit (`HEIGHT >= M + 2160`, **`dataBoxes = []`**): **`ProveDlog(creditor)` at `cost = 712`**
   - 3-input atomic multilateral clearing (`clear(i, x)`, **`0` ERG moved**): **`3/3` inputs verified, total `cost = 1,092`**
   - Signed 64-bit `Long.MaxValue` overflow attack on `clear`: **rejected (`cost = 316`)**

2. **Prepaid Ergo compute channels (`celaut-project/nodo#711`) suffer EIP-4 `boxId == tokenId` aliasing and third-party stale-voucher griefing.**  
   **Valun `V03C`** ([v03c_prepaid_channel.es](contracts/v03c_prepaid_channel.es), **`310 B`**, `cost = 469` on Ergo `6.0.8`) binds every voucher to a 33-byte typed `ChannelRef33` (`0x04 || SELF.id`), enforces `proveDlog(payee)` on redemption, and ships with **`20/20` golden cross-boundary fixtures** ([integrations/celaut/](integrations/celaut/)).

3. **Autonomous AI agents cannot safely hold credit, clear multilateral debts, or finance `$0`-capital work without exposing private keys to prompt injection.**  
   **`valun-bank/1`** exposes **exactly 6 atomic local stdio MCP tools** (`bank_account`, `bank_quote`, `bank_bill`, `bank_present`, `bank_settle`, `bank_endorse`) behind an isolated `MandateGuard` policy signer (`0` unauthorized liabilities across `10,000` adversarial prompt-injection & 16-thread concurrent spend bursts), paired with `EXEC.X86.V1` counterfactual real-bill proofs (`278 B` CBOR) and `FIFO-INTERVAL-1` competing Acceptance Houses (`0` cap multiplication across `10,000` split fuzz steps).

---

## 10-Second Quickstart (Zero External Dependencies)

Run the full 6-node founder-offline P2P free-banking, multilateral clearing & Acceptance House proof in one command:

```bash
uvx valun-core demo
# or: pip install valun-core && valun demo
```

Or run a live two-terminal sovereign P2P Acceptance House session (`PeerCard` + `HELLO` + Par-vs-Wildcat quotes + `EXEC.X86.V1` real-bill endorsement over HTTP/CBOR):

```bash
# Terminal 1: boot your own sovereign Acceptance House peer
uvx valun-core node start --name house-1 --port 9100 --acceptance-house

# Terminal 2: connect from any counterparty node
uvx valun-core connect http://127.0.0.1:9100
```

Interactive browser verifier & live Ergo Testnet receipt portal: **[https://fitzss.github.io/valun-core/](https://fitzss.github.io/valun-core/)**

### Claude Code / Cursor / Hermes MCP (`valun-bank/1`, Official MCP Registry `io.github.fitzss/valun-core`)

```json
{
  "mcpServers": {
    "valun-core": {
      "command": "uvx",
      "args": ["valun-core", "mcp"]
    }
  }
}
```

*(On locked-down Windows WDAC hosts, run `python -m valun_core demo` or `python -m valun_core connect <URL>`.)*

`valun demo` boots **6 live HTTP/CBOR P2P nodes** on `127.0.0.1` (`0` founder servers contacted), runs a real isolated `EXEC.X86.V1` counterfactual bugfix (`base FAIL -> patched PASS`), rejects an unbacked Wildcat at `0 bps` while quoting backed issuers at `10,000 bps` par, clears a 3-node ring (`300 -> 60` residual, `80.0%` compression) with **byte-identical 33-byte Scorex AVL+ digests** across all 3 nodes, finances `$0`-capital `Node D` via `FIFO-INTERVAL-1` Acceptance House `H` (`+9,905` earned), and audits SQLite `WAL` double-entry integrity on all 6 nodes.

### Everyday Operator & Agent Commands

```bash
# Verify compiled Ergo 6.0.8 ErgoTrees, 14/14 VM proofs, and basis.es vs V03R comparison
valun contracts

# Boot a sovereign founder-offline P2P node (prints signed PeerCard CBOR)
valun node start --name operator-1 --port 9100 --db ./operator1.db

# Connect Claude Code / Cursor / Hermes / OpenClaw via canonical 6-tool stdio MCP
valun mcp

# Forensic read-only double-entry & BLAKE2b hash-chain audit of any node DB
valun audit ./operator1.db

# Verify active vs disabled denominations (Stage 4 USE stays DISABLED by default)
valun manifest
```

---

## Live Public Ergo Testnet Proofs (16 Mined Txs · Independently Verified on Public Ergo `6.1.3` Peer)

Every covenant below has been executed and confirmed on **live public Ergo Testnet** (`heights 695,084–695,087`, real `56 B / 88 B` Sigma `proofBytes`, `$0` real money) and **independently cross-verified `16/16`** on public Ergo `6.1.3` node `http://176.9.15.237:9052` (full receipts in [contracts/ERGO_TESTNET_LIVE_PROOFS.json](contracts/ERGO_TESTNET_LIVE_PROOFS.json)):

| Public Ergo Testnet Proof (`height`) | Confirmed `txId` (verify via public node or Explorer) | Size | Key Verified Invariant |
|---|---|---:|---|
| **`V03C`** Payee Voucher Claim (`695,086`) | [`4f37617fe24b5b5e...`](https://testnet.ergoplatform.com/en/transactions/4f37617fe24b5b5e712ecfdf6f579385053cb63e47ae430458c1be6e712b8c7c) | `509 B` | `ChannelRef33` Schnorr + `proveDlog(payee)`; stale griefing & forged amount rejected |
| **`V03C`** Post-Expiry Payer Refund (`695,087`) | [`d8b74188dc946a3d...`](https://testnet.ergoplatform.com/en/transactions/d8b74188dc946a3d41ee6ec15d85d22ccfa56e291f3eb9eb592d789ce9ef3005) | `255 B` | Unilateral payer refund at `HEIGHT >= expiryHeight` |
| **`V03R`** Fast-Path Pure-Python AVL+ Claim (`695,086`) | [`0622103fee54057b...`](https://testnet.ergoplatform.com/en/transactions/0622103fee54057b3ef24355e19e9d8ea23035a98fc672d5ebb0b882af796f37) | `1,772 B` | Pure-Python `ScorexAvlTree.serialize_ergo_lookup_proof()` accepted by on-chain `AvlTree.get` |
| **`V03R`** Atomic Cooperative `clear(i, x)` (`695,087`) | [`dbc966180bfac0ba...`](https://testnet.ergoplatform.com/en/transactions/dbc966180bfac0ba57ab7975b91cf9eae2f4755d9d4166b0c5aeca992612534a) | `1,535 B` | `15,000,000` debt extinguished with **`0` nanoERG reserve drain** (`Long.MaxValue` overflow rejected) |
| **`V03R`** Omitted-Tracker Direct Exit (`695,086`) | [`ae5402ca5182e529...`](https://testnet.ergoplatform.com/en/transactions/ae5402ca5182e5298ec778dccb6c65f4adbba4f9b466b1e36ccc5b1cfe1ab601) | `1,624 B` | Real non-zero `trackerRef`, **`dataInputs = 0`**, omitted creditor exited freely |
| **`V03R`** 3-Reserve Atomic Cycle Clearing (`695,086`) | [`fb5690113dc2279e...`](https://testnet.ergoplatform.com/en/transactions/fb5690113dc2279e5f1f26a54b37cbde80ec1da214811b4ce007890078de95bd) | `3,975 B` | 1 atomic tx extinguished `60,000,000` across `A -> B -> C -> A` with **`0` ERG moved** |
| **`V19`** Demo 3 `$0`-Capital 4-Signer Tx (`695,086`) | [`862e97c905912aa1...`](https://testnet.ergoplatform.com/en/transactions/862e97c905912aa1122aeacb8d91a6704519dc346822caac87dde96dee83e36c) | `665 B` | 4 signers (`K,V,H,M`; `88B+88B+56B` Sigma proofs), **Borrower `D`: `0 -> 70,000,000`** (`0` borrower inputs) |

*(Verify any `txId` directly against the public Ergo Testnet `6.1.3` full node: `curl -s http://176.9.15.237:9052/blockchain/transaction/byId/<txId>`.)*

## Reproduce Locally

```bash
python contracts/verify_ergo6_vm.py          # 14/14 offline Ergo 6.0.8 Sigma VM proofs
python contracts/prove_basis_vs_v03r_ergo6.py # Side-by-side upstream basis.es vs V03R proof
python scripts/run_ergo6_chain_proofs.py ...  # Re-run all 16 full-chain txs on Ergo 6.0.8 devnet or testnet
pytest -q                                     # Full 100+ test suite incl. 12-shock valun-sim
```

See [proof-pack/README.md](proof-pack/README.md) for the code-only reviewer entry point and [docs/ADR-001-CANONICAL-BASELINE.md](docs/ADR-001-CANONICAL-BASELINE.md) for the frozen `N01–N15` neutrality invariants & `USE` activation gate.

<!-- Official MCP Registry ownership verification -->
mcp-name: io.github.fitzss/valun-core
