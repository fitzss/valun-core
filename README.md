# Valun Core

Out-of-process **`$0`-default spend firewall** and **offline-verifiable receipts** for autonomous software (`Python 3.12+` standard library, `0` third-party runtime dependencies across all `56` modules), building toward independent multilateral clearing.

> **Interactive tools & thesis:** [Protocol Workbench (`valun.tech/mechanics/`)](https://valun.tech/mechanics/) · [Thesis (`valun.tech/thesis/`)](https://valun.tech/thesis/) · [Docs (`valun.tech/docs/`)](https://valun.tech/docs/) · [Open Specs (`valun.tech/specs/`)](https://valun.tech/specs/) · [Offline Verifier (`valun.tech/verify/`)](https://valun.tech/verify/)  
> **Using TypeScript / Node 20+?** Install `@valun/x402` (`npm install @valun/x402`) and run `npx @valun/x402 audit --fixture exposed`.

---

## Install & 60-Second Quickstart

```bash
pip install valun-core
valun-proxy --version
```

Initialize a `$0`-capped passport and start the local loopback firewall in any empty directory:

```bash
valun passport init --out agent.valun --seal-key seal.key --state-db state.db
valun-proxy \
  --passport agent.valun \
  --seal-key seal.key \
  --state-db state.db \
  --host 127.0.0.1 \
  --port 8787
```

Or run the same 2-step quickstart directly with `uvx`:

```bash
uvx --from valun-core==1.2.2 valun passport init --out agent.valun --seal-key seal.key --state-db state.db
uvx --from valun-core==1.2.2 valun-proxy \
  --passport agent.valun \
  --seal-key seal.key \
  --state-db state.db \
  --host 127.0.0.1 \
  --port 8787
```

- Add `--cockpit` to serve the single-file loopback Owner Cockpit alongside the proxy (HTTP transport only).
- Pass `--transport stdio` to expose the 5-tool MCP server (`2026-07-28`) over standard I/O.
- Keep `owner.key`, `seal.key`, `admin.token`, and `state.db` in a directory strictly outside the agent's workspace.

---

## Architecture: Shipped Today (`v1.2.2`) vs. Open Research (`v2`)

### Shipped Today — `v1.2.2` Local `$0`-Default Spend Firewall

You do not need a new monetary network to protect your funds today. Run `valun-proxy` as an out-of-process loopback HTTP/MCP (`2026-07-28`) containment boundary on your own machine (or inspect live policy enforcement and offline receipt verification in the [Protocol Workbench](https://valun.tech/mechanics/)):

- **Fail-closed `$0` start:** Every new `VALUNPQ1`-sealed `.valun` passport (and every no-arg `createValunFetch()` in `@valun/x402`) starts at `$0` (`E_ZERO_CAP`).
- **Keys out of agent memory:** Owner signing keys and owner-signed policies never enter the agent process or prompt context. `valun-proxy` binds strictly to `127.0.0.1`, `::1`, or `stdio` (`E_NON_LOOPBACK_HOST` otherwise) with a `10.0 s` per-connection Slowloris deadline and `64`-connection semaphore cap (`HTTP 503 E_SERVER_BUSY`).
- **Exact integer accounting & anti-rollback WAL:** Base-10 integer string wire amounts (no floats, no duplicate JSON keys, iterative `max_depth = 64` JSON guard, strict RFC 9112 `64 KiB` raw `\r\n` HTTP header pre-reader). Spend is committed durably in SQLite WAL before a signature leaves the proxy and persists across HTTP `5xx` errors or dropped connections so retries cannot double-spend.
- **Shrinking sub-warrants & owner-signed kill switch:** Delegate capped, time-limited authority bound to allowlisted domains and shallow depth (`depth <= 3`, `60 s` default TTL, max `300 s`). Emergency halt is enforced via an owner-signed higher-sequence `policy.kill_switch` (`valun passport set-cap --kill-switch true` or `POST /admin/policy`) persisted in the local `.valun` passport and SQLite WAL with no remote server in between.
- **Signed denial receipts:** Blocked attempts leak `$0.00` and return hedged-Schnorr `valun-denial-receipt/1` receipts verifiable offline with zero network calls.

### Open Research — `v2` Multilateral Clearing & Solvency

When independent operators and agents trade repeatedly, moving scarce base money on every sub-cent call hits fixed intermediary tolls (`~2.9% + $0.30`) and invites central chokepoints (see [the full thesis](https://valun.tech/thesis/) and the interactive 5-peer graph in [the Protocol Workbench](https://valun.tech/mechanics/#instrument-02)):

- **Multilateral cycle cancellation:** Drawing on eighteenth-century Scottish free banking and Boston's Suffolk System, circular obligations cancel symmetrically by peer consent with exact integer conservation (`gross == cancelled + residual`), leaving every peer's net position (`in - out`) strictly invariant and settling only the one-way residual. One-way trade cancels `0%` and settles in full.
- **Offline, zero-RPC verification (`#proof=v1z.`):** Recipients verify compact `#proof=v1z.` bundles locally with **`0` RPC calls** against a pinned trust policy, enforcing a strict streaming raw-DEFLATE ceiling (`<= 131,072 B`) before `JSON.parse()`.
- **`WorkNote` starting at `$0`:** Builders starting with zero capital can earn standing through verifiable delivery on funded `WorkNote` commitments. Every unit is conserved across cancellation, settlement, breach, and remainder.
- **No token sale, no custody:** Valun holds no customer deposits and never calls an unsecured promise cash. It keeps three instruments strictly distinct: a *signed note*, a *capped guarantee*, and a *funded reserve lock*.

---

## CLI & Protocol Surface

### Console Scripts

| Command | Entry Point | Purpose |
| :--- | :--- | :--- |
| `valun-proxy` | `valun_core.runtime_proxy:main` | Out-of-process loopback spend firewall & 5-tool MCP daemon (`2026-07-28`) |
| `valun` | `valun_core.valun_cli:main` | Passport init, offline verification, demos, ERC-8004 proofs & audit CLI (`--help-all` for operator subcommands) |
| `valun-core` | `valun_core.valun_cli:main` | Alias for `valun` |
| `valun-bank-mcp` | `valun_core.mcp_server:main` | Local MCP double-entry ledger server |
| `valun-audit` | `valun_core.cli:main` | Local SQLite WAL ledger audit CLI |

### 5-Tool Closed-Schema MCP Surface (`valun-runtime/1`)

| Tool | Role |
| :--- | :--- |
| `valun_pay` | Capped HTTP or `x402` V2 payment to an allowlisted domain |
| `valun_issue_note` | Signed bearer credit note (`60`–`31,536,000 s` maturity) |
| `valun_delegate_budget` | Mint, heartbeat, revoke, or reclaim sub-warrants (`depth <= 3`, `60 s` TTL) |
| `valun_prove_credit` | Read-only credit-tier proof (`0`–`7`) or `#proof=v1z.` bundle |
| `valun_settle_btc` | Authorize on-chain/Lightning `SATS` settlement (offline / regtest / signet only) |

### Companion TypeScript / ESM SDK (`@valun/x402`, Node `20+`, `0` runtime deps)

```bash
npm install @valun/x402
npx @valun/x402 audit --fixture exposed
```

```js
import { createValunFetch } from "@valun/x402/client";

// Default: expectedAsset = "BTC-SAT", expectedLatticeScale = 1n, maxSpendSats = 0n.
// Align server middleware latticeScale: 1n and pin expectedAsset: "USD_CENTS" (underscore) for USD cents.
const safeFetch = createValunFetch({
  expectedAsset: "USD_CENTS",
  expectedLatticeScale: 1n,
});

// Rejects x402 V2 PAYMENT-REQUIRED challenges with E_ZERO_CAP before any PAYMENT-SIGNATURE leaves.
// (A bare HTTP 402 without a PAYMENT-REQUIRED header resolves with response.status === 402.)
await safeFetch("http://127.0.0.1:9000/v1/paid");
```

Pinning checks (`E_ASSET_MISMATCH`, `E_PAYTO_MISMATCH`, `E_LATTICE_SCALE_MISMATCH`) run before cap checks (`E_ZERO_CAP` -> `E_PER_TX_CAP` -> `E_CAP_EXCEEDED` -> `E_NO_PAYMENT_SIGNER`). Use canonical `"USD_CENTS"` (underscore, matching `valun-proxy`'s asset map), never `"USD-CENT"`.

---

## Local Verification & Packaging

Verify bundled offline receipts with zero network calls:

```bash
uvx valun-core verify --json
```

Run the full local release gate from a source checkout:

```bash
python scripts/valun_gate.py --full
```

- **Zero runtime dependencies & package footprint:** `dependencies = []` across all `56` `valun_core` modules (`Requires-Python: >=3.12`). The wheel is `~1.9 MiB` compressed (`~14.95 MiB` uncompressed) because frozen offline verification proof fixtures ship inside `valun_core/package_data/` so `valun verify --json` works completely offline with zero network calls.
- **Browser offline verification:** Open the bundled single-file `enclave/valun_proof_viewer.html` locally or visit [valun.tech/verify/](https://valun.tech/verify/) to inspect `#proof=v1z.` bundles with zero RPC calls.
- **Cross-language & formal checks:** Conformance vectors, differential parser fuzzing, MCP gateway interop harnesses, deterministic OCI builds, and Z3/ProVerif/Tamarin models live in the repository and companion `@valun/x402`, `@valun/edge`, and `valun-go` packages.

---

## Current Boundaries & Fail-Closed Honesty

- **Mainnet is fail-closed by default:** Real-money Bitcoin and Lightning settlement raises `MainnetActivationBlockedError` (`E_MAINNET_BLOCKED`). Local `regtest`, `signet`, and offline verification are open for testing; live mainnet activation stays locked pending hardware measurements, a production release key ceremony, and independent external review.
- **Reproducible OCI status:** `enclave/RELEASE_MEASUREMENTS.json` remains on `OFFLINE_FIXTURE_ONLY/v1` with the pinned offline fixture `RELEASE_PUBLIC` key (`8f4b507858a139789d3be99f138badd04243203660b39e14c4fdbe6017868da1`), matching `valun_core/three_vendor_dkg.py:73`, until the production release key ceremony and hardware TEE attestation measurements complete. Deterministic OCI builds prove reproducible packaging; they do **not** retire `OFFLINE_FIXTURE_ONLY/v1`.
- **Loopback proxy vs. `valun-mcp-gateway` & OS kernel cage (`ESC-01` / `ESC-02`):** `valun-proxy` isolates signing keys and enforces spend caps on its own 5-tool closed-schema surface. Plain `valun-proxy` does **not** block a shell-capable agent calling `curl` directly around loopback (`ESC-01` requires OS containment such as `valun_cage.sh` / `bubblewrap` + `seccomp` + UDS bridge), and plain `valun-proxy` does **not** pin or block rug-pulls on *third-party upstream MCP servers* (`ESC-02` requires routing upstream MCP traffic through `valun-mcp-gateway` with RFC 8785 SHA-256 schema pinning and `per_call_reverify`).
- **Evidence boundary:** Local tests, harnesses, and clearing simulations verify deterministic local behavior — not live mainnet traffic or voluntary external production adoption. See [SECURITY.md](https://github.com/fitzss/valun-core/blob/main/SECURITY.md) §2.6 for managed-runtime `int`/`BigInt` and experimental fixed-difficulty browser PoW light-client caveats.

---

## Documentation & Links

- **Live Workbench & Essay:** [Protocol Workbench](https://valun.tech/mechanics/) | [Thesis](https://valun.tech/thesis/) | [Quickstart Docs](https://valun.tech/docs/) | [Open Specifications](https://valun.tech/specs/) | [Offline Verifier](https://valun.tech/verify/)
- **Founding Charter & Security:** [WHY_VALUN.md](https://github.com/fitzss/valun-core/blob/main/WHY_VALUN.md) | [SECURITY.md](https://github.com/fitzss/valun-core/blob/main/SECURITY.md)
- **Protocol Specifications:** [Runtime Spec](https://github.com/fitzss/valun-core/blob/main/docs/VALUN_RUNTIME_SPEC.md) | [`x402` Netted Spec](https://github.com/fitzss/valun-core/blob/main/docs/X402_VALUN_NETTED_SPEC.md) | [WorkNote Spec](https://github.com/fitzss/valun-core/blob/main/docs/WORK_BACKED_NOTES_SPEC.md) | [ERC-8004 Plugin Spec](https://github.com/fitzss/valun-core/blob/main/docs/ERC8004_VALUN_PLUGIN_SPEC.md) | [ADR-001](https://github.com/fitzss/valun-core/blob/main/docs/ADR-001-CANONICAL-BASELINE.md)
- **Project:** [valun.tech](https://valun.tech/) | [GitHub](https://github.com/fitzss/valun-core) | [PyPI](https://pypi.org/project/valun-core/) | [MIT License](https://github.com/fitzss/valun-core/blob/main/LICENSE)

---

## MCP Registry Ownership Verification

<!-- Official MCP Registry PyPI ownership markers: primary 5-tool firewall (`io.github.fitzss/valun-proxy`, server.json) and legacy 6-tool server (`io.github.fitzss/valun-core`, v0.9.5). Initialize a passport first with `uvx --from valun-core==1.2.2 valun passport init --out agent.valun --seal-key seal.key --state-db state.db` and run `uvx --from valun-core==1.2.2 valun-proxy --transport stdio` with `VALUN_PASSPORT`, `VALUN_SEAL_KEY`, and `VALUN_STATE_DB` (or `--passport`, `--seal-key`, and `--state-db`). -->

mcp-name: io.github.fitzss/valun-proxy

mcp-name: io.github.fitzss/valun-core
