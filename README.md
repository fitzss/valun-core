# `valun-core` — State-Independent Digital Free Banking for AI Agents & Borderless Humans

**MIT Licensed · Zero Tokens · Zero Founder Custody · Zero Runtime Dependencies · Founder-Offline by Construction**

`valun-core` is the sovereign monetary kernel for peer-to-peer commercial credit, rival adverse clearing, secondary par-vs-wildcat discounting, competing Acceptance Houses, cryptographic Real-Bill delivery verification (`valun-real-bill/1`), and Ergo + Bitcoin Lightning settlement.

See [docs/ADR-001-CANONICAL-BASELINE.md](docs/ADR-001-CANONICAL-BASELINE.md) for the frozen canonical specification, `N01–N15` neutrality invariants, `USE` disabled-by-default activation gate, and `FP-01..FP-05` accountability registry.

## Architecture

- **`valun_core/`** (Pure Python 3.12+ stdlib — zero external runtime dependencies):
  - `cbor.py` — Deterministic RFC 8949 CBOR + RFC 8785 JCS JSON + BLAKE2b-256 domain separation + 33-byte typed refs (`0x01..0x06` preventing EIP-4 `boxId == tokenId` aliasing).
  - `schnorr.py` — Pure secp256k1 Strong Fiat-Shamir Schnorr (`A33 || z32`, enforcing both `z[0] < 0x80` and `e[0] < 0x80` for byte-for-byte `basis.es` / ErgoScript `byteArrayToBigInt` compatibility).
  - `avl.py` — Byte-for-byte Ergo/Scorex AVL+ tree (`BatchAVLProver` + `BatchAVLVerifier`, 33-byte root digest matching Ergo Mainnet).
  - `real_bill.py` — `valun-real-bill/1` compact CBOR delivery oracle (`<=768 B` unsigned, 4 commercial classes, 30/70 witness-gated tranches, draw nullifiers `N_i`, non-circular `valun-guarantee/2` binding).
  - `fault_proofs.py` — Stateless `FP-01..FP-05` tracker misconduct verifier (`VALID_MISCONDUCT | INVALID | INDETERMINATE`).
  - `ledger.py` — Founder-offline SQLite `WAL` (`synchronous=FULL`, 9 `STRICT` tables) segregated single-asset double-entry ledger + hash-chained journal + isolated `MandateGuard` policy signer strictly outside LLM context.
  - `clearing.py` — Selgin arbitrary-length adverse-clearing engine (`min-cost max-circulation` + lexicographic tie-breaking + opt-in par novation + dishonor receipts).
  - `discounting.py` — Secondary par-vs-wildcat note market (`V08-RISK-1` integer pricing, `V08-LIMIT-1` quartic credit contraction, `V11` ERG-backing-USE haircut & Dutch auction).
  - `acceptance_house.py` — Competing Acceptance Houses (`V09` `FIFO-INTERVAL-1` exact portable cap conservation `U_t + K_t + R_t = C`, 16-group correlated exposure masks, 32-bill permanent `HALTED -> RUNOFF` circuit breakers).
  - `celaut_adapters.py` — Strictly isolated Celaut `#265` (`basis_credit_v1`) and `#711` (`ergo_prepaid_v1`) adapters with cross-boundary rejection fixtures.
  - `mcp_server.py` & `cli.py` — Canonical 6-tool `valun-bank/1` stdio MCP server (`bank_account`, `bank_quote`, `bank_bill`, `bank_present`, `bank_settle`, `bank_endorse`) + `valun-audit` offline verification CLI.
- **`contracts/`** — Standalone ErgoScript covenants (`v03c_prepaid_channel.es`, `v03r_anti_omission_reserve.es`, `v19_demo_boxes.es`) compiled & byte-benchmarked directly against Ergo `6.0.8` (`ergo-6.0.8.jar`).
- **`sim/`** — `valun-sim` 12-shock (`S0–S11`) multi-agent free-banking stress lab (information-blindness test + 15 quantitative equilibrium gates) + offline deterministic verifier for all 3 `$5–$30` Mainnet Proofs (`v19`, including `12/12` negative tests).

## Verification

```bash
pytest -q
```
