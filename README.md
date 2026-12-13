# `valun-core` — State-Independent Digital Free Banking for AI Agents & Borderless Humans

**MIT Licensed · Zero Tokens · Zero Founder Custody · Zero Runtime Dependencies · Founder-Offline by Construction**

`valun-core` is the sovereign monetary kernel for peer-to-peer commercial credit, rival adverse clearing, secondary par-vs-wildcat discounting, competing Acceptance Houses, cryptographic Real-Bill delivery verification (`valun-real-bill/1`), live P2P multi-node operation, and Ergo + Bitcoin Lightning settlement.

See [docs/ADR-001-CANONICAL-BASELINE.md](docs/ADR-001-CANONICAL-BASELINE.md) for the frozen canonical specification, `N01–N15` neutrality invariants, `USE` disabled-by-default activation gate, and `FP-01..FP-05` accountability registry.

## Architecture

- **`valun_core/`** (Pure Python 3.12+ stdlib — **zero external runtime dependencies**):
  - `cbor.py` — Deterministic RFC 8949 CBOR + RFC 8785 JCS JSON + BLAKE2b-256 domain separation + 33-byte typed refs (`0x01..0x06` preventing EIP-4 `boxId == tokenId` aliasing).
  - `schnorr.py` — Pure secp256k1 Strong Fiat-Shamir Schnorr (`A33 || z32`, enforcing both `z[0] < 0x80` and `e[0] < 0x80` for byte-for-byte ErgoScript `byteArrayToBigInt` compatibility — verified live on Ergo `6.0.8` Sigma VM).
  - `avl.py` — Byte-for-byte Ergo/Scorex AVL+ tree (`ScorexAvlTree` + stateless `AvlLookupProof`, exact empty root `4ec61f48...160900`).
  - `real_bill.py` & `work_oracle.py` — `valun-real-bill/1` compact CBOR delivery oracle (`278 B` unsigned / `608 B` 3-witness envelope), real `EXEC.X86.V1` counterfactual subprocess execution + anti-reward-hacking `audit_test_integrity`, and `INF.<MODEL>` metered open-weight inference verifier.
  - `fault_proofs.py` — Stateless `FP-01..FP-05` tracker misconduct verifier (`VALID_MISCONDUCT | INVALID | INDETERMINATE`).
  - `ledger.py` — Founder-offline SQLite `WAL` (`synchronous=FULL`, `STRICT` tables) segregated single-asset double-entry ledger + hash-chained journal + isolated `MandateGuard` policy signer strictly outside LLM context.
  - `clearing.py` — Selgin arbitrary-length adverse-clearing engine (`min-cost max-circulation` verified 200/200 vs `networkx.network_simplex`, lexicographic tie-breaking, opt-in par novation, dishonor receipts).
  - `discounting.py` — Secondary par-vs-wildcat note market (`V08-RISK-1`, quartic `V08-LIMIT-1`, `V11` ERG-backing-USE stress haircut & 5-block Dutch auction).
  - `acceptance_house.py` — Competing Acceptance Houses (`V09` `FIFO-INTERVAL-1` exact portable cap conservation `U_t + K_t + R_t = C`, 16-group correlated exposure masks, 32-bill permanent `HALTED -> RUNOFF` circuit breakers).
  - `celaut_adapters.py` — Strictly isolated Celaut `#265` (`basis_credit_v1`) and `#711` (`ergo_prepaid_v1`) adapters (`20/20` golden vectors in `integrations/celaut/`).
  - `ergo_tx.py` — Pure-Python Ergo Sigma-constant serializer, exact `compute_ergo_box_id`, and unsigned tx builders for `V03C`, `V03R`, `V09`, and `V19`.
  - `lightning.py` — Pure-Python BIP-173 Bech32/BOLT11 validator, fail-closed `list_accepted_htlcs` LND REST adapter, SQLite `WAL` persist-before-send `UNKNOWN` double-pay immunity, CLTV force-settle boundary, and `V06` Forward/Reverse Ergo-HTLC <-> Lightning Submarine Swaps.
  - `p2p.py` & `node.py` — Founder-offline direct HTTP/CBOR P2P transport (`PeerCard`, `SignedEnvelope`, automatic `FP-01` equivocation quarantine, 20,000-replay idempotency) and runnable standalone `ValunNode`.
  - `mcp_server.py` & `cli.py` — Canonical 6-tool `valun-bank/1` stdio MCP server (`bank_account`, `bank_quote`, `bank_bill`, `bank_present`, `bank_settle`, `bank_endorse`) + `valun-audit` offline verification CLI.
- **`contracts/`** — All 6 ErgoScript covenants (`v03c_prepaid_channel.es`, `v03r_anti_omission_reserve.es`, `v09_acceptance_vault.es`, `v19_demo1/3*.es`) compiled (`COMPILED_MANIFEST.json`) and executed live (`10/10` proofs, `VM_EXECUTION_BENCHMARKS.json`) on Ergo `6.0.8`.
- **`integrations/celaut/`** — Standalone zero-spam Celaut `#265`/`#711` integration kit with `20/20` verified golden JSON/CBOR vectors.
- **`scripts/stage_v19_mainnet.py`** — Strictly read-only `v19` Mainnet preflight & unsigned-tx stager (`0` sats / `0` ERG broadcast).
- **`sim/`** — `valun-sim` 12-shock (`S0–S11`) multi-agent stress lab (`15/15` equilibrium gates) + offline deterministic verifier for all 3 `$5–$30` Mainnet Proofs (`v19`, `12/12` negative tests).

## Verification

```bash
pytest -q
```
