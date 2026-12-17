# Valun Sovereign Runtime Specification (`valun-runtime/1`)

**Status:** Pillar 1 — Canonical Wire & Security Specification (`feat/v120-runtime`)
**Frozen Cryptographic Base:** `v1.1.0-surety-verified` (`f906a5d20b682ca8cdb70bf8c1d1372ee50038e3`)
**Implementation Modules:** `valun_core/passport.py`, `valun_core/delegation.py`, `valun_core/runtime_proxy.py`, `valun_core/valun_cli.py`

---

## 1. Scope, Trust Model & Hard Invariants

Valun Sovereign Runtime is a portable, owner-sovereign economic control plane built strictly **above** the frozen `v1.1.0-surety-verified` cryptographic core and 35 audited covenants.

1. **Zero Covenant & Package-Data Drift:** Zero modifications to `contracts/*.es`, `contracts/COMPILED_MANIFEST.json`, or `valun_core/package_data/*`.
2. **Zero Third-Party Dependencies:** Pure Python 3.12+ standard library only across all modules in `valun_core/`.
3. **Fail-Closed Defaults:**
   - Every newly initialized `.valun` passport begins with `root_cap = 0`, `per_tx_cap = 0`, `daily_cap = 0`, `allowed_domains = []`, `allowed_schemes = ["https"]`, `kill_switch = false`, and `policy_seq = 0`.
   - Zero value can leave a passport without an explicit, cryptographically verified owner-signed `OwnerPolicy` (`policy_seq >= 1` or explicit non-zero caps signed by `owner_pubkey`).
   - Bitcoin/Lightning settlement enforces `valun_core.taproot_adaptor.assert_btc_network_allowed` (`MainnetActivationBlockedError` on `mainnet` and any unapproved network).
4. **Hedged Nonces Everywhere:** All Schnorr signatures delegate to `valun_core.surety_kernel.schnorr_sign_ergo` (65-byte `A33 || z32`, Strong Fiat-Shamir `e = BLAKE2b256(A33 || msg || pk33)` with `0 < e, z < 2^255 < N`), backed by `valun_core.schnorr.hedged_nonce_scalar` with explicit 4-byte length framing, `os.urandom(32)`, monotonic counter, and `time.time_ns()`. All Pedersen blinding scalars derive from `hedged_nonce_scalar`. Zero unhedged `randbelow`/`urandom` calls appear in signing paths.
5. **Process & Key Isolation:** The owner's secp256k1 signing key (`owner_sk`) is **never** stored inside a `.valun` file and **never** loaded into `valun-proxy`. The root agent signing key (`root_agent_sk`) is sealed inside the `VALUNPQ1` passport and held strictly inside an isolated closure in the out-of-process `valun-proxy` daemon. The LLM/agent process never receives raw owner keys, root signing keys, or direct write access to policy state.
6. **Float-Free Atomic Arithmetic:** Floating-point literals, `NaN`, and `Infinity` are rejected at every JSON boundary. Amounts are exact integers in `[0, 2^63 - 1]`. On the MCP wire, amounts are encoded as canonical base-10 integer strings matching `^(0|[1-9][0-9]*)$` (or `^[1-9][0-9]*$` where strictly positive).
7. **Deterministic Canonical Serialization:** All signed JSON objects are serialized via RFC 8785 JCS (`valun_core.cbor.jcs_encode`: UTF-8, sorted keys, `separators=(",", ":")`, floats forbidden) and hashed with domain-separated `BLAKE2b-256`:
   ```
   digest = BLAKE2b256(UTF8(domain_tag) || 0x00 || jcs_encode(unsigned_object))
   ```

---

## 2. Shared Identifiers, Units & Domain Normalization

### 2.1 Supported Passport Units
| Unit | Meaning | Max Value |
|---|---|---|
| `USD_CENTS` | Integer US cents (`100` = `$1.00`, `501` = `$5.01`) | `2^63 - 1` |
| `SATS` | Integer Bitcoin satoshis | `2^63 - 1` |
| `ATOMIC` | Generic dimensionless atomic unit | `2^63 - 1` |

### 2.2 Hex & Key Encodings
- `hex32`: 64 lowercase hex characters (`32` bytes).
- `hex16`: 32 lowercase hex characters (`16` bytes).
- `pubkey33`: 66 lowercase hex characters (compressed SEC1 secp256k1, prefix `02` or `03`, validated on curve).
- `sig65`: 130 lowercase hex characters (`A33 || z32`, top bit of `e[0]` and `z[0]` clear).

### 2.3 Strict Domain & URL Normalization (Anti-Spoofing)
`normalize_domain(domain)`:
- Must be an ASCII `str` of length `1..253`.
- Rejects leading/trailing whitespace, control characters (`< 0x20` or `0x7f`), leading/trailing `.`, empty labels (`..`), and any character outside `[A-Za-z0-9.-]`. This rejects `@`, `:`, `/`, `\`, `?`, `#`, `%`, `[`, `]`, spaces, and non-ASCII Unicode homoglyphs.
- Lowercases to canonical ASCII; each `.`-separated label must be `1..63` chars matching `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`.
- Allowlist matching is **exact** normalized hostname equality (no implicit wildcard or suffix matching).

`parse_target_url(url)`:
- Rejects control characters and backslashes (`\`).
- Splits via `urllib.parse.urlsplit`; rejects missing scheme, missing hostname, non-empty `username` or `password`, or `@` in `netloc`.
- Validates `scheme` (lowercase ASCII matching `^[a-z][a-z0-9+.-]{0,15}$`) and `normalize_domain(hostname)`.
- When both `url` and `(scheme, domain)` are supplied, the parsed `(scheme, domain)` MUST equal the declared `(scheme, domain)`.

---

## 3. `.valun` Portable Economic Passport (`VALUNPQ1`-Sealed)

### 3.1 Outer Binary Envelope
A `.valun` file is a raw `VALUNPQ1` Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203) + `AES-256-GCM` envelope produced by `valun_core.pq_hybrid_envelope.seal_hybrid_envelope`:

```
Offset   Size   Field
0        8      magic          = b"VALUNPQ1" (0x56 41 4C 55 4E 50 51 31)
8        1      mode           = 0x02 (MODE_SQLITE_SNAPSHOT)
9        32     eph_x25519_pk  = Ephemeral X25519 public key
41       1088   mlkem768_ct    = FIPS 203 ML-KEM-768 ciphertext
1129     12     aesgcm_nonce   = 96-bit AES-256-GCM nonce
1141     N      ciphertext     = AES-256-GCM encrypted JCS plaintext
1141+N   16     aesgcm_tag     = 128-bit authentication tag
```

- **Total envelope overhead:** `1,157` bytes.
- **Domain-separated AAD:** `b"valun-passport/1:"` (distinct from `valun-enclave-sqlite-pq/1:` and `valun-enclave-ingress/1:` so cross-context replay fails closed).
- **Optional dual-layer key:** optional 32-byte `state_dek32` passed through to `seal_hybrid_envelope` / `open_hybrid_envelope`.
- **Fail-Closed Downgrade Guard:** Unsealing MUST inspect the leading magic bytes before any parsing:
  - Prefix `b"VALUNENC1"` -> immediately raise `PassportDowngradeError` (`E_DOWNGRADE_REJECTED`).
  - Any prefix other than `b"VALUNPQ1"` or length `< 1157` or `mode != 0x02` -> immediately raise `PassportAuthError` (`E_ENVELOPE_AUTH`).
- **Maximum plaintext size:** `4,194,304` bytes (4 MiB).

### 3.2 Inner Plaintext Schema (`valun-passport/1`)
Closed RFC 8785 JCS JSON object (unknown keys rejected):

```json
{
  "schema": "valun-passport/1",
  "passport_id": "<hex32>",
  "owner_pubkey": "<pubkey33>",
  "root_agent_pubkey": "<pubkey33>",
  "root_agent_secret_hex": "<hex32>",
  "policy": { ... },
  "state": { ... },
  "credit_tier_handle": null,
  "warrant_authority": null,
  "state_hash": "<hex32>",
  "snapshot_signature": "<sig65>"
}
```

- `owner_pubkey` is verified to match `policy.owner_pubkey`. `owner_sk` is **never** present.
- `root_agent_pubkey` is verified to match `KeyPair.from_secret(root_agent_secret_hex).pubkey` and `policy.root_agent_pubkey`.

### 3.3 Owner-Signed Hard-Cap Policy (`valun-passport-policy/1`)
Domain tag: `"valun-passport-policy/1"`. Signed by `owner_sk` over all fields except `owner_signature`:

```json
{
  "schema": "valun-passport-policy/1",
  "passport_id": "<hex32>",
  "owner_pubkey": "<pubkey33>",
  "root_agent_pubkey": "<pubkey33>",
  "policy_seq": 0,
  "unit": "USD_CENTS",
  "root_cap": 0,
  "per_tx_cap": 0,
  "daily_cap": 0,
  "daily_window_sec": 86400,
  "allowed_domains": [],
  "allowed_schemes": ["https"],
  "kill_switch": false,
  "max_delegation_depth": 3,
  "issued_at": 1765966262,
  "expires_at": null,
  "owner_signature": "<sig65>"
}
```

Invariants:
- `0 <= policy_seq <= 2^63 - 1`
- `0 <= per_tx_cap <= root_cap <= 2^63 - 1`
- `0 <= daily_cap <= root_cap <= 2^63 - 1`
- `60 <= daily_window_sec <= 31_536_000`
- `0 <= max_delegation_depth <= 8`
- `allowed_domains`: strictly sorted unique normalized FQDNs (max 256).
- `allowed_schemes`: strictly sorted unique normalized lowercase schemes (max 16).
- `expires_at`: `null` or integer `> issued_at`.
- Policy updates strictly require `new.policy_seq > current.policy_seq`, identical `(passport_id, owner_pubkey, root_agent_pubkey, unit)`, and a valid `owner_signature`.

### 3.4 Monotonic State Snapshot (`valun-passport-state/1`)
Domain tag for `state_hash`: `"valun-passport-state/1"`.

```json
{
  "state_seq": 0,
  "total_spent": 0,
  "reserved": 0,
  "window_started_at": 1765966262,
  "window_spent": 0,
  "local_frozen": false,
  "local_frozen_reason": null,
  "pedersen_balance_commitment_hex": "<pubkey33>",
  "notes": [],
  "warrants": [],
  "consumed_spend_nonces": [],
  "vault_nft_id": null,
  "updated_at": 1765966262
}
```

- `pedersen_balance_commitment_hex`: compressed secp256k1 point `C = remaining * H + r * G` (using `valun_core.zk_privacy.NUMS_H_POINT` and hedged blinding `r`).
- `remaining = max(0, policy.root_cap - total_spent - reserved)`. Note: if an owner lowers `root_cap` below `total_spent + reserved`, `remaining` is `0` (fail-closed) and no further spend/delegation is allowed until raised or unused warrants are reclaimed.
- `snapshot_signature`: signed by `root_agent_sk` with domain tag `"valun-passport-snapshot/1"` over:
  ```json
  {
    "passport_id": "<hex32>",
    "policy_seq": 0,
    "state_seq": 0,
    "state_hash": "<hex32>",
    "credit_tier_digest": "<hex32>",
    "warrant_authority_digest": "<hex32>"
  }
  ```

### 3.5 Slot 4 Blind Credit Tier Handle & Active Warrant Authority
- `credit_tier_handle` (`null` or closed object):
  ```json
  {
    "tier_bucket": 1,
    "clean_settlement_count": 12,
    "default_epoch_bitmap": 0,
    "expiry_height": 2100000,
    "cohort_index": 0,
    "credential_bytes_hex": "<149B hex = 298 chars>",
    "credential_commitment_hex": "<hex32>",
    "bureau_pubkey_hex": "<pubkey33>",
    "sk_rep_hex": null
  }
  ```
  `credential_bytes_hex` is the exact 149-byte `BlindCreditCredential.to_bytes()` payload from `valun_core.zk_credit_bureau`. `credential_commitment_hex = BLAKE2b256(b"valun-credit-handle/1\x00" || credential_bytes)`. `sk_rep_hex` (optional sealed 32-byte scalar) is never emitted on the MCP or CLI inspection surface.
- `warrant_authority` (`null` or closed object):
  ```json
  {
    "x_valun_warranty_header": "<280-char unpadded base64url = 210B>",
    "warrant_id": "<hex32>",
    "quorum_pubkey": "<pubkey33>",
    "vault_nft_id": "<hex32>",
    "claimant_pubkey": "<pubkey33>",
    "payout_cap": 10000000000,
    "expiry_height": 1942720,
    "predicate_hash": "<hex32>"
  }
  ```
  Matches `valun_core.surety_kernel.ValunBearerWarrant.to_http_header()` (210B raw = `vault_nft_id(32) || body113 || frost_signature65`).

### 3.6 Atomic SQLite WAL Anti-Rollback Store (`PassportStateStore`)
- Opened with `isolation_level=None`, `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=30000`.
- Every mutation executes inside a `BEGIN IMMEDIATE` transaction.
- Persistent high-water mark table `passport_hwm`:
  - `passport_id TEXT PRIMARY KEY`
  - `max_policy_seq INTEGER NOT NULL`
  - `max_state_seq INTEGER NOT NULL`
  - `max_total_spent INTEGER NOT NULL`
  - `last_state_hash TEXT NOT NULL`
  - `local_frozen INTEGER NOT NULL`
  - `updated_at INTEGER NOT NULL`
- **Import / Mount Anti-Rollback Check:**
  1. `policy_seq < hwm.max_policy_seq` -> raise `PassportRollbackError`.
  2. `state_seq < hwm.max_state_seq` -> raise `PassportRollbackError`.
  3. `total_spent < hwm.max_total_spent` -> raise `PassportRollbackError`.
  4. `policy_seq == hwm.max_policy_seq and state_seq == hwm.max_state_seq and state_hash != hwm.last_state_hash` -> raise `PassportRollbackError` (same-sequence fork rejected).
  5. `policy_seq == hwm.max_policy_seq and hwm.local_frozen == 1 and not state.local_frozen` -> raise `PassportRollbackError` (unfreeze requires strictly higher `policy_seq`).

---

## 4. Recursive Sub-Agent Delegated Sub-Warrant (`valun-subwarrant/1`)

### 4.1 Wire Schema
Domain tag: `"valun-subwarrant/1"`. Signed by `issuer_sk` (where `issuer_pubkey` is `root_agent_pubkey` at `depth = 1`, or the parent warrant's `delegate_pubkey` at `depth >= 2`) over all fields except `signature`:

```json
{
  "schema": "valun-subwarrant/1",
  "warrant_id": "<hex32>",
  "passport_id": "<hex32>",
  "parent_warrant_id": null,
  "depth": 1,
  "max_depth": 3,
  "domain_id": 1,
  "issuer_pubkey": "<pubkey33>",
  "delegate_pubkey": "<pubkey33>",
  "unit": "USD_CENTS",
  "cap": 500,
  "issued_at": 1765966262,
  "expires_at": 1765969862,
  "domains": ["api.data.local"],
  "schemes": ["https"],
  "nonce": "<hex32>",
  "parent_policy_seq": 1,
  "mandate_id_hex": "<hex16>",
  "signature": "<sig65>"
}
```

### 4.2 Strictly Monotonic Narrowing Rules
For every delegation hop `parent -> child`:
1. `child.passport_id == parent.passport_id`
2. `child.depth == parent.depth + 1` (root policy has virtual `depth = 0`)
3. `1 <= child.depth <= child.max_depth <= parent.max_depth <= policy.max_delegation_depth <= 8`
4. `child.issuer_pubkey == parent.delegate_pubkey` (or `policy.root_agent_pubkey` at `depth = 1`)
5. `child.unit == parent.unit`
6. `0 <= child.cap <= parent.remaining` (where `parent.remaining = parent.cap - parent.spent - parent.children_spent - parent.reserved - parent.reclaimed`)
7. `child.issued_at < child.expires_at`
8. `child.expires_at <= parent.expires_at` (when `parent.expires_at` is set)
9. `child.domains` is strictly a subset of `parent.domains` (sorted unique normalized FQDNs)
10. `child.schemes` is strictly a subset of `parent.schemes` (sorted unique normalized schemes)
11. `child.domain_id in {1, 2, 3}` (matching `frost_threshold.IDS`)
12. `child.warrant_id` is globally unique and not an AVL sentinel (`00*32` or `ff*32`).
13. `(child.domain_id, child.nonce)` is unique and recorded in `WarrantNonceJournal`.
14. `child.parent_policy_seq == policy.policy_seq` at mint time (and `<= policy.policy_seq` on verification).

### 4.3 Budget Reservation, Conservation & Automatic Reclamation
- Minting `child` of `cap = c` atomically increments `parent.reserved += c`.
- Spending `x` on `child` checks:
  - `child` and every ancestor are `ACTIVE` and unexpired (`now <= expires_at`).
  - `policy.kill_switch` is `false` and `local_frozen` is `false`.
  - `(domain, scheme)` allowed at `child` (and therefore every ancestor and root policy).
  - `x <= child.remaining`, `x <= policy.per_tx_cap`, `window_spent + x <= policy.daily_cap`.
  - Updates `child.spent += x`, propagates up every ancestor `anc.reserved -= x; anc.children_spent += x`, and updates `root.reserved -= x; root.total_spent += x; root.window_spent += x`.
- **Automatic Reclamation:** Before every mint, spend, inspect, or explicit `reclaim`, expired `ACTIVE` warrants (`now > expires_at`) are transitioned to `EXPIRED` bottom-up (deepest first). Revoking a warrant cascades to all `ACTIVE` descendants. Unused budget `u = w.cap - w.spent - w.children_spent - w.reserved - w.reclaimed` is moved to `w.reclaimed += u` and subtracted from `parent.reserved -= u` (or `root.reserved -= u`).
- **Exact Conservation Invariant:**
  - Every warrant `w`: `w.spent + w.children_spent + w.reserved + w.reclaimed + w.remaining == w.cap`.
  - Root passport: `total_spent + reserved + remaining == policy.root_cap` (whenever `total_spent + reserved <= policy.root_cap`).

### 4.4 Per-`domain_id` `NonceJournal` Anti-Replay
`WarrantNonceJournal` wraps `valun_core.frost_threshold.NonceJournal` (SQLite WAL, `synchronous=FULL`) for the three FROST fault domains `domain_id in {1, 2, 3}`:
- Every warrant mint records `(domain_id, nonce)` and observes a deterministic secp256k1 commitment pair in `frost_threshold.NonceJournal` (rejecting duplicate nonces or commitment x-coordinates with `WarrantNonceReplayError`).
- Every signed delegated spend receipt (97 bytes: `seq8 || amount8 || merchant16 || sig65`, signed under `pred_agent_mandate_breach.es` domain `0x01`) is recorded in `warrant_spend_receipts(domain_id, warrant_id, seq, ...)`:
  - Duplicate `(domain_id, warrant_id, seq)` with a differing `(amount, merchant16)` immediately raises `WarrantBreachDetectedError` carrying the two conflicting signed receipts for `equivBreach` slashing.
  - Identical duplicate `(domain_id, warrant_id, seq, amount, merchant16)` raises `WarrantNonceReplayError`.

### 4.5 Live Slot 3 Breach Proof Bridge (`surety_kernel.py`)
When a sub-agent either equivocates on a delegated warrant sequence number (`equivBreach`) or signs receipts whose cumulative amount exceeds `spend_cap_nanoerg` (`capBreach`):
1. Receipt signing message matches `contracts/pred_agent_mandate_breach.es` byte-for-byte:
   ```
   m = BLAKE2b256(0x01 || vault_nft32 || agent_pk33 || mandate_id16 || seq_u64be || amount_u64be || merchant16)
   ```
2. `subject57 = agent_pk33 || mandate_id16 || spend_cap_u64be`.
3. `warrant_id = BLAKE2b256(vault_nft32 || claimant_pk33 || subject57)`.
4. `ValunBearerWarrant` (210B raw, 280-char `X-Valun-Warranty` Base64URL header) is issued by `surety_kernel.FrostQuorum` over `predicate_hash = BLAKE2b256(pred_agent_mandate_breach_ergotree)`.
5. `build_slot3_slash_tx(...)` constructs the 3-input, 4-output transaction (`vault_in`, `slot3_in`, `pred_in` -> `vault_out`, `slot3_out`, `pay_out`, `fee_out`) with a bit-exact `ScorexBatchAVLProver` insertion proof for `warrant_id`.
6. `verify_slot3_breach_on_ergo6(...)` verifies all 3 input scripts (plus a non-breach negative control) against unmodified `ergo-6.0.8.jar` (SHA-256 verified) via `OfflineErgo6VM`.

---

## 5. Out-of-Process Firewall Boundary (`valun-proxy`)

### 5.1 Transports & Framing
- **HTTP/JSON-RPC + MCP:** Loopback-only (`127.0.0.1` / `::1`; non-loopback bind addresses fail closed).
  - `POST /mcp`, `POST /rpc`, `POST /`: JSON-RPC 2.0 MCP endpoint.
  - `GET /health`: public non-secret status (`passport_id`, `status`, `policy_seq`, `state_seq`, `unit`).
  - `POST /admin/policy`: installs an owner-signed `OwnerPolicy` with strictly higher `policy_seq`.
  - `POST /admin/import`: imports a `VALUNPQ1`-sealed passport snapshot (subject to downgrade guard, signature verification, and anti-rollback HWM).
  - Hard request body limit: `65,536` bytes (64 KiB) checked before JSON parsing; `Transfer-Encoding: chunked` rejected.
- **Stdio MCP:** Newline-delimited JSON-RPC 2.0 frames bounded at `65,536` bytes per line.
- **Strict JSON Parser:** Rejects floats, `NaN`/`Infinity`, duplicate object keys, invalid UTF-8, and unknown fields (`additionalProperties: false`).

### 5.2 Thin 5-Tool MCP Surface (Zero Ergo Concepts Exposed)
Protocol version: `2024-11-05`. Server name: `valun-runtime/1`.

1. `valun_pay(domain, amount, request_id, scheme="https", url=None, unit=None, warrant_id=None, memo=None)`
2. `valun_issue_note(recipient, domain, amount, maturity_sec, request_id, scheme="https", memo=None)`
3. `valun_delegate_budget(request_id, op="mint", delegate_pubkey=None, cap=None, ttl_sec=None, domains=None, schemes=None, parent_warrant_id=None, signed_warrant=None, max_depth=None, domain_id=1, warrant_id=None, reason=None)`
4. `valun_prove_credit(verifier_context, required_max_tier, request_id, min_clean_cycles=0)`
5. `valun_settle_btc(network, rail, destination, amount_sats, domain, request_id, scheme="https", warrant_id=None, max_fee_sats="0")`

Tool descriptions, schemas, error codes, and response payloads contain **zero** Ergo-layer concepts or identifiers.

### 5.3 Signed Denial & Escalation Receipts (`valun-denial-receipt/1`)
Every rejected request (tool call denial, JSON-RPC error, malformed payload, oversized payload, policy mutation rejection, or downgrade attempt) emits a signed denial receipt:

```json
{
  "schema": "valun-denial-receipt/1",
  "receipt_id": "<hex32>",
  "passport_id": "<hex32>",
  "tool": "valun_pay",
  "error_code": "E_CAP_EXCEEDED",
  "reason": "...",
  "escalation_required": true,
  "request_hash": "<hex32>",
  "policy_seq": 1,
  "state_seq": 2,
  "issued_at": 1765966262,
  "signature": "<sig65>"
}
```

Signed by `root_agent_sk` (hedged Schnorr) inside the proxy's isolated signer closure. Callers and auditors verify `signature` against the public `root_agent_pubkey`.

### 5.4 CLI Surface (`valun`)
- `valun passport init --out <file.valun> [--owner-key ...] [--seal-key ...] [--unit USD_CENTS|SATS|ATOMIC] [--state-db ...] [--json]`
- `valun passport inspect --passport <file.valun> --seal-key <file> [--json]`
- `valun passport set-cap --passport <file.valun> --seal-key <file> --owner-key <file> [--root-cap N] [--per-tx-cap N] [--daily-cap N] [--domain FQDN]... [--scheme S]... [--kill-switch true|false] [--max-depth N] [--expires-in SEC] [--state-db ...] [--json]`
- `valun delegate mint --passport <file.valun> --seal-key <file> --state-db <db> --delegate-pubkey <pubkey33> --cap N --ttl SEC --domain FQDN... [--scheme S]... [--parent-warrant-id ...] [--parent-key ...] [--max-depth N] [--domain-id 1|2|3] [--out ...] [--json]`
- `valun delegate revoke --passport <file.valun> --seal-key <file> --state-db <db> --warrant-id <hex32> [--reason ...] [--json]`
- `valun proxy start --passport <file.valun> --seal-key <file> --state-db <db> [--transport http|stdio] [--host 127.0.0.1] [--port 0] [--save-on-exit] [--export-path ...] [--duration-sec ...]`
