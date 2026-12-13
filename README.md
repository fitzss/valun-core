# Valun Core (`valun-core`)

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

```bash
pip install .
valun demo
```

*(On locked-down Windows WDAC hosts, run `python -m valun_core demo`.)*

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

## Reproduce Live Ergo `6.0.8` Sigma VM Proofs

Requires only Python 3.12+ and an offline `ergo-6.0.8.jar` (zero network, zero funds):

```bash
python contracts/verify_ergo6_vm.py          # 14/14 live Ergo 6.0.8 Sigma VM proofs
python contracts/prove_basis_vs_v03r_ergo6.py # Side-by-side upstream basis.es vs V03R proof
pytest -q                                     # Full 100+ test suite incl. 12-shock valun-sim
```

See [proof-pack/README.md](proof-pack/README.md) for the code-only reviewer entry point and [docs/ADR-001-CANONICAL-BASELINE.md](docs/ADR-001-CANONICAL-BASELINE.md) for the frozen `N01–N15` neutrality invariants & `USE` activation gate.
