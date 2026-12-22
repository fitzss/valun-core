# Security Policy & Threat Model

This document defines the supported versions, threat model, explicit trust boundaries, known implementation limits, and responsible vulnerability disclosure process for Valun (`valun-core`, `@valun/x402`, `@valun/edge`, `valun-go`, and `valun-public-edge`). It is written to be copied unchanged into `fitzss/valun-core`, `fitzss/valun-sdk-ts`, and `fitzss/valun-edge-runtime`.

---

## 1. Supported Versions & Runtime Scope

| Component | Package / Artifact | Supported Version | Runtime Dependency Policy |
| :--- | :--- | :--- | :--- |
| **Core Proxy & Runtime** | `valun-core` (`valun-proxy`, Python `>= 3.12`) | `1.2.x` (`>= 1.2.1`) | `dependencies = []` (Python stdlib only; AST-enforced) |
| **TypeScript SDK** | `@valun/x402` (`valun-sdk-ts`, Node.js `>= 20` ESM) | `1.2.x` (`>= 1.2.1`) | `"dependencies": {}` (Node built-ins only) |
| **WinterCG Edge Runtime** | `@valun/edge` (`valun-edge-runtime`, Web-standard ESM) | `1.2.x` (`>= 1.2.1`) | `"dependencies": {}` (Web Crypto / WinterCG built-ins only) |
| **Go SDK** | `valun-go` (`github.com/fitzss/valun-go`, Go `>= 1.23`) | `1.2.x` (`>= 1.2.1`) | Go standard library only (`0` third-party `go.mod` deps) |
| **Public Verification Edge** | `valun-public-edge` (`api.valun.tech`) & `/verify/` | `1.2.1` | Python 3.12+ stdlib + `valun_core`; single-file zero-CDN HTML |

Pre-`1.2.1` tags receive security fixes by forward upgrade to the latest `1.2.x` release.

---

## 2. Threat Model & Trust Boundaries

Valun is a fail-closed local financial firewall and cryptographic receipt layer for autonomous software. Security properties depend on keeping untrusted agent code on the unprivileged side of explicit process, credential, and OS boundaries.

### 2.1 In-Process Agent Compromise (Assumed Hostile)

Valun assumes the LLM or agent runtime **will** eventually process hostile input—indirect prompt injection, poisoned MCP tool descriptions or outputs, untrusted web pages, or runaway retry loops.

- **Why in-process checks fail:** Any budget check (`if amount <= limit:`) inside the agent process shares memory, environment variables, and file descriptors with prompt-injected tool execution.
- **Credential separation rule:** Never place `owner.key`, `.valun` seal passphrases/keys, unrestricted payment bearer tokens, raw virtual card numbers, or funded wallet private keys inside the agent process's environment or readable filesystem. If the agent already holds raw spending credentials directly, it does not need `valun-proxy` to spend them.

### 2.2 Out-of-Process Loopback Proxy Boundary (`127.0.0.1` / `::1`)

`valun-proxy` runs as a separate OS process exposing a closed-schema 5-tool MCP interface over loopback Streamable HTTP (`http://127.0.0.1:8787/mcp`) or `stdio`.

- **`$0` default authority:** Every new passport initializes with `root_cap = 0`, `per_tx_cap = 0`, `daily_cap = 0`, and an empty domain allowlist. Unconfigured spend attempts fail closed (`E_ZERO_CAP`) and emit a 65-byte hedged-Schnorr `valun-denial-receipt/1`.
- **Loopback-only binding:** `valun-proxy` and `@valun/x402` reject non-loopback bind addresses (`0.0.0.0`, LAN IPs) and non-loopback proxy URLs fail-closed (`E_NON_LOOPBACK_HOST`).
- **Offline owner governance:** Policy raises, domain allowlist edits, passport imports, and Kill Switch release (`/admin/*`) require a detached cryptographic signature (`sign_admin_request`) produced by `owner.key`. `owner.key` remains offline and is never loaded into `valun-proxy`.
- **Monotonic sub-warrant attenuation:** Sub-agent budgets (`valun_delegate_budget`) enforce strict subset attenuation on `cap`, `domains`, and `schemes`, bounded to `MAX_DELEGATION_DEPTH = 3`, `60–300 s` TTL, and a `30 s` worker heartbeat lease (`reclaim_stale` recovers unspent budget from dead workers after lease expiry).
- **Domain & redirect pinning:** Hostnames pass through strict ASCII DNS label validation (`normalize_domain`), rejecting Unicode/Cyrillic homoglyphs (`E_INVALID_DOMAIN`). Outbound `x402` probes disable HTTP redirects (`_NoRedirectHandler`) and verify final URL equality, blocking `301`/`302`/`307`/`308` cross-host redirect hijacks.

### 2.3 SQLite WAL Durability & Irrevocable Post-Wire Commitment

Spend accounting, monotonic high-water marks (`passport_hwm`: `max_policy_seq`, `max_state_seq`, `max_total_spent`), idempotency journals, and `WarrantNonceJournal` share a single SQLite database connection configured with `journal_mode=WAL` and `synchronous=FULL`, serialized by `FairFifoWriterLock` inside `BEGIN IMMEDIATE` transactions.

- **Anti-rollback sealing:** `.valun` passport files are sealed under `VALUNPQ1` (hybrid `X25519 + ML-KEM-768`; envelope downgrades fail closed). Restoring an older `.valun` file against an active SQLite HWM database raises `PassportRollbackError` (`E_ROLLBACK_REJECTED`).
- **3-Phase Commit-Before-Wire (`_tool_pay`):**
  1. *Phase 0 & Phase 1 (outside writer lock):* Read-only policy preflight followed by an unauthenticated HTTP `402` quote probe.
  2. *Phase 2 (under writer lock):* Re-validate quoted amount, asset, `payTo`, `latticeScale`, and caps; allocate monotonic `state_seq`; sign payment authorization; and **commit the spend to SQLite WAL + write-through `.valun` strictly before any `PAYMENT-SIGNATURE` is transmitted**.
  3. *Phase 3 (outside writer lock):* Transmit the signed payment header over the network.
- **Irrevocable post-wire accounting:** If the remote server returns HTTP `5xx`, resets the TCP socket, or times out in Phase 3 **after** the signed commitment has been written to the wire, `valun-proxy` **never rolls back the local spend** (`spend_committed: true`). Only pre-wire failures roll back. Reusing a `request_id` with mutated arguments fails closed (`E_IDEMPOTENCY_CONFLICT`). This prevents double-spend under adversarial merchant timeouts, at the explicit trade-off that dropped post-payment responses consume local budget until out-of-band or expiry reconciliation.

### 2.4 Strict RFC 9112 Raw HTTP Framing & Bounded Parsers

Python's `http.server` delegates header parsing to `http.client.parse_headers()` and `email.feedparser`, which treat two consecutive bare carriage returns (`\r\r`) inside a header block as end-of-headers without flagging a defect (`KC-04`), potentially hiding subsequent headers such as `Origin` or `Transfer-Encoding`.

- **Raw pre-parser gate:** Every Valun HTTP server (`valun-proxy`, cockpit bridge, netted server, and `valun-public-edge`) executes `read_strict_http_headers` / `_parse_strict_http_request` **before** stdlib header parsing:
  - Hard `65,536 B` (`64 KiB`) total request-line + header ceiling.
  - Exact `\r\n` line termination; any bare `\r`, bare `\n`, NUL, control byte, `obs-fold` continuation, whitespace before `:`, or non-RFC-9110 header token is rejected immediately with `HTTP 400` and `Connection: close`.
  - Duplicate security-critical headers and `Transfer-Encoding: chunked` on bounded JSON endpoints are rejected fail-closed.
- **Strict JSON & `#proof=v1z.` bounds:** Monetary and verification JSON parsers reject duplicate object keys (`E_DUPLICATE_KEY`) and floating-point / `NaN` / `Infinity` tokens (`E_FLOAT_FORBIDDEN`). `#proof=v1z.` decoders reject `?proof=` URL query-string leaks (`E_QUERY_LEAK_FORBIDDEN`), cap encoded fragments at `98,304` chars, and stream raw-DEFLATE (`wbits=-15`) decompression under a hard `131,072 B` (`128 KiB`) output ceiling.

### 2.5 When OS Kernel Containment (`valun_cage.sh`) Is Required

A loopback proxy alone is **not** an OS kernel sandbox. If an untrusted agent runs under the same OS UID as `valun-proxy` with unrestricted network access:
1. The agent can read or overwrite files permitted by standard OS user permissions (`.valun`, SQLite WAL, or host sockets).
2. The agent can invoke `curl` or `socket.connect()` directly to exfiltrate workspace data or spend any external credentials exposed to it.

For untrusted tool or shell execution, run `valun-proxy` outside the agent's UID/container and wrap the agent in **`valun_cage.sh` + `uds_bridge.py`** (Linux / WSL2 `bubblewrap` `>= 0.8`) or equivalent container/VM isolation:
- Unshares user, network, PID, IPC, and UTS namespaces (`--unshare-all --disable-userns --cap-drop ALL --clearenv`, `NoNewPrivs=1`, zero external network routes).
- Applies a classic-BPF `seccomp` filter denying `ptrace`, `mount`, `unshare`, `setns`, `bpf`, `userfaultfd`, `io_uring_*`, and raw/packet/vsock socket families (plus optional `--deny-inet-socket`).
- Mounts fresh `tmpfs` over `/home`, `/tmp`, `/var`, `/run`, and `/mnt` (hiding `.valun` passports, SQLite state files, host sockets, and WSL2 Windows interop binaries).
- Exposes a single `0600` Unix domain socket (`/run/valun/proxy.sock`) bridged in `http-gate` mode exclusively to `GET /health` and `POST /mcp` (`<= 65,536 B`), blocking `/admin/*` and stripping spoofed admin headers before frames reach `valun-proxy`.

On native macOS or native Windows (outside Linux containers or WSL2), deploy `valun-proxy` under a dedicated local service account and enforce OS firewall / sandbox egress rules so only `valun-proxy` can reach external payment endpoints.

### 2.6 Known Cryptographic, Host, and Mainnet Scope Limits

- **Managed-runtime `int` / `BigInt` arithmetic & constant-time ladder scope:** Both `valun-core` (`schnorr._point_mul` / `surety_kernel.point_mul`, Python) and `@valun/x402` (`src/crypto.mjs` `pointMul`, Node.js) execute `secp256k1` hedged-Schnorr scalar multiplication via a fixed-256-bit Montgomery ladder with complete Renes-Costello-Batina projective addition/doubling, fixed 257-bit scalar normalization (`k + N` / `k + 2N`), symmetric bitwise conditional swaps, and public-exponent Fermat inversion (`P - 2`), eliminating algorithmic Hamming-weight and zero-window branches (`|t|_p99 = 0.47` in Python and `0.90` in Node across 10,000 interleaved Dudect trials of `2^250` vs `2^251 - 1`). However, these implementations—together with `X25519 + ML-KEM-768`, NIST `P-256`, and auxiliary Python scalar helpers—still execute over heap-allocated arbitrary-precision Python `int` and V8 `BigInt` primitives rather than constant-time native machine-word assembly (e.g., `libsecp256k1`), so allocator, GC, CPU cache, and power side channels cannot be fully ruled out at the runtime layer. Do not co-locate high-value signing keys on shared untrusted multi-tenant CPU cores.
- **Experimental `v1.2` light-client verifier (`enclave/nipopow_verifier.mjs`):** The bundled `enclave/nipopow_verifier.mjs` module is an **experimental fixed-difficulty / single-proof baseline**, not a production variable-difficulty PoW light client. Specifically: `assertEpochRetargetValid` (`enclave/nipopow_verifier.mjs:627`) checks self-declared `nBits` only inside a symmetric `2^Δepochs` corridor and ignores header timestamps (no full epoch difficulty-retarget recomputation); `bestWorkScore = count * 2^μ * minSubchainDiff` (`enclave/nipopow_verifier.mjs:861-874`) allows a single early low-difficulty header to collapse post-surge difficulty weighting back to `d_min` (fooled `10/10` times by low-difficulty forks in internal red-team testing); `compareNipopowProofs` (`enclave/nipopow_verifier.mjs:1021`) compares global genesis-to-tip scores rather than intersecting proofs at their lowest common ancestor (and is not called by the browser viewer); default parameters `m = 6, k = 1` are weak (with `k = 1` below `min_confirmations = 2`) and interlinks are flat (no MARBLE RLE); and at `1M`–`10M` block heights, hex-JSON proof bundles reach `~174–894 KB`, overflowing the `131,072 B` (`128 KiB`) browser inflate cap (`MAX_PROOF_BUNDLE_BYTES`). The `v2` roadmap replaces this with CCS '25 variable-difficulty post-LCA scoring (`Σ 2^μ · d(B)`), MARBLE RLE interlinks, and compact binary Delta-NiPoPoW proofs.
- **Loopback Slowloris, concurrency, and parser bounds (`v1.2.1` sealed):** `ValunProxyHttpServer` enforces a `10.0 s` per-connection timeout (`DEFAULT_HTTP_REQUEST_TIMEOUT_SEC = 10.0`, emitting `HTTP/1.1 408 Request Timeout`) and a `BoundedSemaphore(64)` concurrent-connection ceiling (rejecting overflow immediately with `HTTP/1.1 503 Service Unavailable` / `E_SERVER_BUSY`) to prevent Slowloris thread exhaustion; still bind strictly to loopback and pair with `valun_cage.sh` for untrusted shell agents. Across Python (`valun_core/cbor.py`, `passport.py`, `erc8004_accountability.py`), Node (`@valun/x402`), Edge (`@valun/edge`), and Go (`valun-go`), iterative `max_depth = 64` (`E_JSON_DEPTH`, eliminating Python `RecursionError`) and a `308`-digit JSON integer ceiling (`E_JSON_FORMAT` on Node/Edge/Go; CPython `sys.int_max_str_digits = 4300`) are enforced fail-closed.
- **Full-disk wipe / VM snapshot rollback:** Local SQLite HWM anti-rollback holds only while the SQLite database (or an external `state_seq` checkpoint) persists and the filesystem honors `fsync`. Restoring an entire pre-spend VM snapshot rolls back both the `.valun` file and the local SQLite database together.
- **Enclave measurement fixture status:** Checked-in `enclave/RELEASE_MEASUREMENTS.json` currently carries the `"OFFLINE_FIXTURE_ONLY/v1"` profile (`admit(..., allow_offline_fixture=False)` rejects it fail-closed) pending reproducible Linux key-ceremony signing and hardware TEE (`TDX` / `SEV-SNP` / `Nitro`) attestation measurements.
- **Fail-closed Bitcoin mainnet gate:** Local `bitcoin-regtest` and off-chain/testnet verification paths are active, whereas real-funds Bitcoin mainnet settlement is hardcoded fail-closed (`MainnetActivationBlockedError` / `E_MAINNET_BLOCKED`) until reproducible enclave builds, air-gapped release key ceremony, and independent external cryptographic review are completed.
- **Public edge (`api.valun.tech`) fail-closed facilitator gate:** `POST /v1/verify-before-pay` emits HTTP `402` challenges by default and refuses all `PAYMENT-SIGNATURE` settlements fail-closed unless an owner-approved non-zero Base USDC `payTo` address and HTTPS Coinbase CDP Facilitator credentials are configured.

---

## 3. Responsible Vulnerability Disclosure

**Do not report suspected security vulnerabilities in public GitHub issues, pull requests, or discussion forums.**

### 3.1 Reporting Channels

1. **GitHub Private Vulnerability Reporting (Preferred):** Open the **Security** tab on `https://github.com/fitzss/valun-core` or `https://github.com/fitzss/valun-sdk-ts` and select **Report a vulnerability**.
2. **Direct Security Email:** Send a report to **`security@valun.tech`**.

Please include:
- Affected package, version or commit SHA, and OS / Python / Node.js version.
- Minimal deterministic reproduction script or raw wire payload tested strictly against your own local loopback (`127.0.0.1`) or local `bitcoin-regtest` environment.
- Which trust boundary or invariant in Section 2 is violated and the resulting impact.

### 3.2 Authorized Good-Faith Testing Scope

Good-faith security research is authorized against:
- Local deployments of `valun-core`, `valun-proxy`, `@valun/x402`, and `valun_cage.sh` on hardware you own or control.
- Single-request protocol verification against `api.valun.tech` and `valun.tech` that respects the `30 req/min/IP` rate limit, does not degrade availability (no volumetric DoS/flooding), and never targets third-party accounts, wallets, or infrastructure.

---

## 4. Triage SLA & Coordinated Disclosure Timeline

| Milestone | Target SLA |
| :--- | :--- |
| **Initial Acknowledgment** | Within **48 hours** of report receipt |
| **Technical Triage & Reproduction Verdict** | Within **5 business days** (severity classification + affected version range) |
| **Critical / High Fix & Regression Gate** | Within **7–14 days** (cap/allowlist bypass, key exposure, signature forgery, HTTP framing/smuggling bypass, rollback bypass, RCE, bounded-memory DoS) |
| **Medium / Low Hardening Fix** | Next scheduled point release (within **30 days**) |
| **Coordinated Public Advisory** | Up to **90 days** maximum embargo (typically published immediately once patched packages ship to PyPI, npm, and GHCR) |

---

## 5. Advisory & Researcher Credit Policy

Valun maintains a permanent, engineering-led security advisory record with zero gamified leaderboards or marketing gimmicks:

- Every confirmed vulnerability affecting a released package receives a published **GitHub Security Advisory (GHSA)** (and CVE assignment where applicable), a regression test in the release gate, and an explicit entry in `CHANGELOG.md`.
- Reporters of valid, previously unknown vulnerabilities receive formal attribution (name/handle and optional URL, or full anonymity at the reporter's request) in the GitHub Security Advisory and release notes upon patch publication.
