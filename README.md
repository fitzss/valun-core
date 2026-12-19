# Valun Core

**Free Machines. Sovereign Humans.**

A flight instrument does not exist to make you fear the sky. It exists so humanity can fly.

Valun is the **`$0`-default local spend firewall** and **open clearing protocol** for autonomous software — built strictly on the Python `3.12+` standard library (`0` third-party runtime dependencies across all `56` modules), with signing keys kept outside the agent process and compact proofs verified offline with zero network calls.

---

## Two-Beat Architecture

### Beat 1 — Local `$0`-Default Spend Firewall (Day 1)

You do not need a theory of money to protect your funds today. Run `valun-proxy` as an out-of-process loopback HTTP/MCP (`2026-07-28`) firewall on your own machine:

- **Fail-closed `$0` start:** Every new `VALUNPQ1`-sealed `.valun` passport (and every no-arg `createValunFetch()` in the companion `@valun/x402` TypeScript SDK) starts at `$0` (`E_ZERO_CAP`).
- **Keys out of the agent:** Owner signing keys and owner-signed policies never enter the agent process or prompt context. `valun-proxy` binds strictly to `127.0.0.1`, `::1`, or `stdio` (`E_NON_LOOPBACK_HOST` otherwise).
- **Exact integer accounting & anti-rollback WAL:** Base-10 integer string wire amounts (no floats, no duplicate JSON keys, strict `64 KiB` raw `\r\n` HTTP header reader). Spend is committed durably in SQLite WAL and persists across HTTP `5xx` errors or dropped connections so retries cannot double-spend.
- **Shrinking sub-warrants & hardware touch:** Delegate capped, time-limited authority bound to allowlisted domains and shallow depth (`depth <= 3`, `60 s` default TTL, max `300 s`). Authorizations above `$25.00` require a WebAuthn `ES256` hardware-touch threshold. One local file activates the kill switch with no remote server in between.
- **Signed denial receipts:** Blocked attempts leak `$0.00` and return hedged-Schnorr `valun-denial-receipt/1` receipts verifiable offline.

### Beat 2 — Optional Multilateral Clearing & `0`-RPC Verification

When independent people and agents trade repeatedly in a network, moving scarce base money on every call wastes resources and invites central tollbooths:

- **Multilateral clearing (`94.74%`–`98.36%`):** Inspired by eighteenth-century Scottish free banking and New England's Suffolk System, circular balances cancel with exact integer arithmetic (`gross == cancelled + residual`), leaving only the net remainder to settle. In measured circular-loop tests, `9,500` sats cancelled `9,000` sats (`94.74%`) into one `500`-sat settlement; a 24-hour, 12-operator diurnal ring simulation reached `98.36%` compression. One-way trade cancels `0%` and settles in full.
- **Offline, zero-RPC verification (`#proof=v1z.`):** Recipients verify compact `#proof=v1z.` bundles locally (~`282 ms` 4-gate verify; `257.7 ms` selftest median) with **`0` RPC calls** against a pinned trust policy, enforcing a strict streaming raw-DEFLATE ceiling (`<= 131,072 B`) before `JSON.parse()`.
- **`WorkNote` starting at `$0`:** Builders starting with zero capital can accept funded `WorkNote` commitments payable on objective, verifiable delivery. Every unit is conserved across cancellation, settlement, breach, and remainder.
- **No token sale, no custody:** Valun holds no customer deposits and never calls an unsecured promise cash. It keeps three instruments strictly distinct: a *signed note*, a *capped guarantee*, and a *funded reserve lock*.

---

## Install & 60-Second Quickstart

> **Release staging note:** `valun-core` `1.2.1` and `@valun/x402` `1.2.1` are staged pending final release sign-off. Until published on PyPI/npm, install from a verified local checkout or wheel (`pip install --no-deps dist/valun_core-1.2.1-py3-none-any.whl`).

### Python (`valun-proxy`, Python `3.12+`, `0` runtime deps)

```bash
pip install valun-core
valun-proxy --help
```

Or launch directly with `uvx`:

```bash
uvx --from valun-core==1.2.1 valun-proxy \
  --passport agent.valun \
  --seal-key seal.key \
  --state-db state.db \
  --host 127.0.0.1 \
  --port 8787
```

- Add `--cockpit` to serve the single-file loopback Owner Cockpit alongside the proxy (HTTP transport only).
- Pass `--transport stdio` to expose the 5-tool MCP server over standard I/O.
- Keep `owner.key`, `seal.key`, `admin.token`, and `state.db` in a directory strictly outside the agent's workspace.

### Console Scripts

| Command | Entry Point | Purpose |
| :--- | :--- | :--- |
| `valun-proxy` | `valun_core.runtime_proxy:main` | Out-of-process loopback spend firewall & 5-tool MCP daemon |
| `valun` | `valun_core.valun_cli:main` | Offline verification, local demos, manifest & peer commands |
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

### Offline Verification

```bash
uvx valun-core verify --json
```

For browser-side `#proof=v1z.` inspection with zero RPC calls, open the bundled single-file `enclave/valun_proof_viewer.html` (or visit `https://valun.tech/verify/`).

---

## Verified `v1.2.1` RC Proof Table (`65301f2`)

All checks below were recorded against `v1.2.1` RC Commit B `65301f21f631493df76898a44bc174eafb802288` (manifest-only commit over parent Commit A `e760c2c7d77dfbe721da9a8405446a24868d829b`) on local Linux/Windows loopback harnesses.

| Check | Result | Verified Evidence & Scope |
| :--- | :---: | :--- |
| **Full Release Gate** (`valun_gate.py --full`) | **`9 / 9` PASS** | `EXIT 0` in `1,552.64 s` (report schema `valun-gate/1`) |
| **Pytest Suite** (`pytest_full`) | **`999` effective passed** | `993` passed, `0` failed, `6` skipped on zero-dep Python `3.14.7` + `6` passed, `0` failed, `0` skipped in isolated crypto venv (`0` overlap) |
| **Runtime Dependencies** (`ast_zero_deps`) | **`0` third-party deps** | Across all `56` `valun_core` modules (`dependencies = []`, `Requires-Python: >=3.12`) |
| **Adversarial Chaos Gauntlet** (`KC-01`..`KC-10`) | **`1,000 / 1,000` blocked** | `$0.00` leaked vs. `$2,187.58` unprotected counterfactual, `0` P0, `34.68 s` (initial run stopped `998 / 1,000`; `KC-04` `\r\r` stdlib HTTP header truncation sealed in `e760c2c` across all `3` local HTTP servers) |
| **Spend-Safety Benchmark** (`valun-firewall-bench`) | **`25 / 25` vs. `4 / 25`** | Iron Shield & `valun-proxy`: `25 / 25` (`100.0%`, `$0.00` leaked) vs. steel-manned naive `if (amt <= 5)` + regex guard: `4 / 25` (`16.0%`, `$512.01` leaked) vs. unprotected: `0 / 25` (`$675.01` leaked) |
| **Linux OCI Double-Build** (WSL2 Ubuntu `26.04.1`) | **`4 / 4` byte-identical** | BuildKit `v0.35.2` `--no-cache` across `tmpfs` & `ext4` (`80,486,400 B`, `13 / 13` identical layers); Commit A `e760c2c` == Commit B `65301f2` (`cmp` `EXIT 0`, `0` `RELEASE_MEASUREMENTS` entries inside image). `manifest_digest`: `sha256:1b4f396c2eef46261de5f47e499f59cdbca169b5683d64b601e702766d449c2b` |
| **VM & Formal Proofs** | **PASS** | `1,287 / 1,287` recorded VM proof receipts (`0 B` frozen diff vs. `f906a5d`), `9 / 9 UNSAT` Z3 `5.5.0` (`493` checks, `0` UNKNOWN), `128 / 128` ProVerif/Tamarin (`0` open chains, `0` timeouts) |
| **Crash & Differential Fuzzer** | **`0 / 100,200` crashers** | Seed `20261217`: `75,200` unmodified + `25,000` Campaign 3 with 2-line `seq <= 4` harness fixture alignment |
| **Node & TS SDK Interop** | **`60 / 60` + `8 / 8`** | `60 / 60` Node verifier/cockpit tests + `8 / 8` live TS-to-Python interop against `@valun/x402@1.2.1` (`9ad7729`) |

---

## Current Boundaries & Fail-Closed Honesty

- **Mainnet is fail-closed by default:** Real-money Bitcoin and Lightning settlement raises `MainnetActivationBlockedError` (`E_MAINNET_BLOCKED`). Local `regtest`, `signet`, and offline verification are open for testing; live mainnet activation stays locked pending hardware measurements, a production release key ceremony, and independent external review.
- **Reproducible OCI status:** `enclave/RELEASE_MEASUREMENTS.json` remains on `OFFLINE_FIXTURE_ONLY/v1` with an ephemeral fixture `RELEASE_PUBLIC` key (`8248843155887eb9a7947e2d046b83e7d1fda82dd831c619524402bd781eaa99`). The `4 / 4` WSL2 Linux double-build (`sha256:1b4f396c2eef46261de5f47e499f59cdbca169b5683d64b601e702766d449c2b`) proves BuildKit determinism and manifest exclusion; it does **not** retire `OFFLINE_FIXTURE_ONLY/v1` or substitute for hardware TEE attestation and the Ubuntu release key ceremony.
- **Loopback proxy vs. OS kernel cage:** `valun-proxy` isolates signing keys and enforces spend caps on traffic routed through it. It cannot block a shell-capable agent from calling `curl` directly around loopback (`ESC-01` bypasses plain `valun-proxy` with `$100.00` leaked unless wrapped in a Linux kernel cage such as `bubblewrap` / `seccomp` + a Unix-domain socket bridge, where Iron Shield blocks both `ESC-01` and `ESC-02` MCP schema drift).
- **Evidence boundary:** All numbers above reflect deterministic local loopback, SQLite WAL, regtest, and simulation runs — not live mainnet traffic or voluntary external production adoption.

---

## Documentation & Links

- **Founding Charter:** [WHY_VALUN.md](https://github.com/fitzss/valun-core/blob/main/WHY_VALUN.md) *(staged to be committed at repo root alongside this README before release)*
- **Security Policy & Disclosure:** [SECURITY.md](https://github.com/fitzss/valun-core/blob/main/SECURITY.md) *(staged to be committed at repo root alongside this README before release)*
- **Protocol Specifications:** [Runtime Spec](https://github.com/fitzss/valun-core/blob/main/docs/VALUN_RUNTIME_SPEC.md) | [`x402` Netted Spec](https://github.com/fitzss/valun-core/blob/main/docs/X402_VALUN_NETTED_SPEC.md) | [WorkNote Spec](https://github.com/fitzss/valun-core/blob/main/docs/WORK_BACKED_NOTES_SPEC.md) | [ERC-8004 Plugin Spec](https://github.com/fitzss/valun-core/blob/main/docs/ERC8004_VALUN_PLUGIN_SPEC.md) | [ADR-001](https://github.com/fitzss/valun-core/blob/main/docs/ADR-001-CANONICAL-BASELINE.md)
- **Project:** [valun.tech](https://valun.tech/) | [GitHub](https://github.com/fitzss/valun-core) | [PyPI](https://pypi.org/project/valun-core/) | [MIT License](https://github.com/fitzss/valun-core/blob/main/LICENSE)

---

## MCP Registry Ownership Verification

The MCP Registry PyPI verifier matches the `mcp-name` prefix followed by a colon, a space, and the exact server name in the published package description (terminated by a clean whitespace or newline boundary, with no trailing punctuation glued to the name). Before publishing `1.2.1`, confirm with the live MCP Registry PyPI parser rule that both plain-text lines below (including the primary `valun-proxy` entry) are accepted cleanly in `METADATA` / `PKG-INFO` without needing HTML comment wrappers.

mcp-name: io.github.fitzss/valun-proxy

mcp-name: io.github.fitzss/valun-core
