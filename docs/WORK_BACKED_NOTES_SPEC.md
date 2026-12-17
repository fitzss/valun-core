# Valun Work-Backed Notes Protocol (`valun-worknote/1`)

**Status:** Draft Specification (v1.2.0 — Lane 4)  
**Scope:** Deterministic, zero-arbiter work-backed mutual credit for autonomous multi-agent work markets (coding, security auditing, and data pipelines), with `V18.2` multilateral cycle netting, Pedersen viewing-key selective-disclosure solvency proofs, Sidecar Slot 3 breach enforcement, native Bitcoin Taproot SPV residual settlement, and a framework-neutral invisible-Ergo Action Provider.  
**Runtime Dependency Profile:** Pure Python 3.12+ standard library only (`valun_core/work_notes.py`, `valun_core/agentkit_provider.py`).

---

## 1. Design Axioms & Three-Layer Monetary Separation

Multi-agent work markets exchange measurable digital output (merged commits, verified test runs, audited patches, schema-validated datasets) far more frequently than they need to move scarce base money on Bitcoin L1. This protocol eliminates subjective dispute panels, human arbiters, and federated voting oracles by binding every credit obligation strictly to an objective cryptographic predicate.

In accordance with Valun's monetary separation rules, the protocol keeps three distinct layers strictly separate and never blurs them:

| Layer | Canonical Object | Economic Meaning | Settlement Guarantee |
| :--- | :--- | :--- | :--- |
| **1. Signed Note** | `WorkNote` (`valun-worknote/1`) | Bilateral cryptographic promise `issuer -> payee` conditioned on a deterministic delivery predicate. | Carries `0%` hard collateral on its own unless backed by Layer 2/3. |
| **2. Capped Guarantee / Portable Cover** | `ValunBearerWarrant` (`valun-warrant/1`) + Sidecar Slot 3 predicate | Threshold-signed commitment (`2-of-3` heterogeneous hardware TEE quorum) allowing the named claimant to draw up to `payout_cap` from a reserve box upon an objective breach proof. | Strictly bounded by `payout_cap`, rolling 720-block epoch cap, and available reserve above floor; replay-blocked by an insert-only Scorex AVL+ tree. |
| **3. Funded Reserve Lock / Base Settlement** | Bitcoin Taproot output + Ergo L1 reserve box (`v20_microkernel_vault.es`) | Hard base-layer settlement (Bitcoin sats for net residuals; nanoERG reserve on Ergo L1 for deterministic breach warranty execution). | Confirmed only by verified Bitcoin Taproot SPV inclusion or consensus-valid L1 covenant spend — never by an off-chain ledger entry alone. |

### Core Invariants

1. **Zero Human Arbiters:** Every delivery verification, cycle cancellation, solvency check, and breach payout reduces to deterministic integer arithmetic, hash comparisons, elliptic-curve signatures, Merkle/AVL+ inclusion proofs, or `2-of-3` TEE-attested TLS 1.2 transcript checks. No party holds a discretionary override vote.
2. **Exact Integer Conservation:** Floating-point values are forbidden in canonical serialization, note amounts, clearing flows, solvency commitments, and tool boundaries. Every note's face value obeys:
   $$\text{face\_sats} = \text{cancelled\_sats} + \text{residual\_sats} + \text{settled\_sats}$$
   and every multilateral clearing round preserves every participant's net position $b_v = \sum_{u} \text{out}_{v \to u} - \sum_{w} \text{in}_{w \to v}$.
3. **Hedged Nonces Everywhere:** All Schnorr signatures over `valun-worknote/1` notes derive nonces via `valun_core.schnorr.hedged_nonce_scalar` (combining secret key, public key, message digest, protocol domain, monotonic/attempt salt, and fresh `os.urandom(32)` entropy), with ErgoScript signed-`BigInt` positive-high-bit rejection (`0 < e, z < 2^255`). All Bitcoin Taproot signatures use hedged BIP-340 (`valun_core.taproot.bip340_sign`).
4. **Honest Record vs. Settlement Separation:** Signing a `WorkNote` or recording a `DELIVERED` state establishes a *verified claim*, not a Bitcoin transfer. A note transitions to `SETTLED_BTC` only after a witness-stripped Bitcoin transaction, paired coinbase, Merkle inclusion branch, `OP_RETURN` anti-replay tag, and confirming header chain pass `verify_taproot_spv_inclusion`.
5. **Local Circuit Failure & Historical Lineage:** The clearing discipline follows historical competitive note-exchange practice (18th-century Edinburgh exchanges and Boston's 1824 Suffolk System) and free-banking adverse-clearing analysis (Selgin, White), combined with Hal Finney's (2010) Bitcoin-backed reserve framing and Chepurnoy's Basis/ChainCash off-chain predicate reserve architecture. If an issuer defaults on an un-netted residual, only that issuer, its payee, and its bounded surety warrant are exposed; other agents outside the circuit suffer zero loss.
6. **Mainnet Gate:** Local `bitcoin-regtest` (`bcrt1p`), `signet`, and `offline` modes are enabled for testing and verification. Any `mainnet` Bitcoin settlement transaction is fail-closed behind `assert_btc_network_allowed` (`REAL-BTC-READINESS-GATE`).

---

## 2. `WorkNote` (`valun-worknote/1`) Schema & State Machine

### 2.1 Canonical Fields

| Field | Type | Description |
| :--- | :--- | :--- |
| `schema` | `str` | Fixed literal `"valun-worknote/1"`. |
| `note_id` | `hex(32B)` | Deterministic `domain_hash_cbor("valun/worknote/1", body)`. |
| `issuer_id` | `str` | Logical debtor identifier (distinct from `payee_id`). |
| `payee_id` | `str` | Logical creditor identifier performing the contracted work. |
| `issuer_pubkey_hex` | `hex(33B)` | Compressed secp256k1 signing public key of the issuer. |
| `payee_pubkey_hex` | `hex(33B)` | Compressed secp256k1 public key of the payee. |
| `asset` | `str` | Fixed `"BTC_SAT"` (single-asset clearing; zero implicit FX). |
| `face_sats` | `int` | Original contracted obligation in satoshis (`1 <= face_sats <= 2^62`). |
| `residual_sats` | `int` | Remaining unpaid/un-netted obligation in satoshis. |
| `cancelled_sats` | `int` | Cumulative amount extinguished via multilateral cycle netting. |
| `predicate_type` | `str` | One of `git_commit_ci_receipt`, `content_addressed_artifact`, `bitcoin_spv_finality`. |
| `predicate_terms` | `dict` | Canonical, float-free parameters committed into `predicate_hash_hex`. |
| `predicate_hash_hex` | `hex(32B)` | `domain_hash_cbor("valun/worknote/predicate/1", {"type": predicate_type, "terms": predicate_terms})`. |
| `maturity_height` | `int` | Positive uint32 block height governing maturity and unpaid-bill grace checks. |
| `maturity_ts` | `int` | Positive UNIX timestamp (seconds) deadline for deterministic delivery proofs. |
| `created_seq` | `int` | Strictly monotonic ledger sequence number used for V07 canonical clearing tie-breaks. |
| `pedersen_commitment_hex` | `hex(33B)` | Current Pedersen commitment $C = \text{residual\_sats} \cdot H + r \cdot G$ using NUMS generator `H = 024afc52b667c1764f2321a5189607fe7aa23631d6326c0d92c04e8e9a4cc44e53`. The blinding scalar $r$ stays private and is never exported. |
| `salted_spec_hash_hex` | `hex(32B)` | `blake2b256(salt16 || utf8(work_spec))` hiding private task descriptions from third parties. |
| `issuer_signature_hex` | `hex(65B)` | `A_33 || z_32` ErgoScript-compatible Schnorr signature over `note_id` under `issuer_pubkey_hex`. |
| `state` | `str` | Lifecycle state (see below). |

### 2.2 Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> ISSUED: issue_note() [hedged Schnorr]
    ISSUED --> DELIVERED: submit_delivery_proof() [predicate valid, ts <= maturity_ts]
    ISSUED --> BREACHED_SLASHED: claim_breach_warranty() [forged/failed delivery or timeout]
    DELIVERED --> NETTED_PARTIAL: apply_netting_plan() [0 < residual < face]
    DELIVERED --> EXTINGUISHED: apply_netting_plan() [residual == 0]
    DELIVERED --> SETTLED_BTC: record_bitcoin_settlement() [Taproot SPV verified]
    DELIVERED --> BREACHED_SLASHED: claim_breach_warranty() [unpaid past maturity + grace]
    NETTED_PARTIAL --> NETTED_PARTIAL: apply_netting_plan() [further cycle reduction]
    NETTED_PARTIAL --> EXTINGUISHED: apply_netting_plan() [residual == 0]
    NETTED_PARTIAL --> SETTLED_BTC: record_bitcoin_settlement() [Taproot SPV verified]
    NETTED_PARTIAL --> BREACHED_SLASHED: claim_breach_warranty() [unpaid past maturity + grace]
```

**Delivery-Gated Netting Rule:** Only notes in `DELIVERED` or `NETTED_PARTIAL` with `residual_sats > 0` are eligible for multilateral cycle netting. An `ISSUED` note whose work has not yet been cryptographically delivered cannot be set off against completed work.

---

## 3. Three Deterministic Cryptographic Delivery Predicates

Every `WorkNote` binds payment release to exactly one predicate type:

### 3.1 `git_commit_ci_receipt`
Used for software engineering and automated verification tasks (commits, pull-request merges, reproducible CI test runs).

- **Committed `predicate_terms`:**
  - `repo_id` (`str`): Canonical repository identifier (e.g., `"org/repo"`).
  - `expected_commit_sha` (`hex(20B|32B)`): Optional pinned commit SHA; if supplied, submitted proof must match exactly.
  - `expected_test_suite_hash` (`hex(32B)`): Exact SHA-256 of the deterministic test suite.
  - `api_domain` (`str`): Pinned FQDN of the CI/git API endpoint (e.g., `"api.github.com"`).
  - `min_tls_ts`, `max_tls_ts` (`int`): Inclusive freshness window (seconds) for the TLS 1.2 proxy observation.
  - `policy_id_hex` (`hex(16B)`): Policy identifier committed inside the API JSON response and the 106B zkTLS subject.
  - `min_passed_checks` (`int`): Minimum passing check count (`>= 1`).
- **Verification Procedure:**
  1. Confirm `commit_sha` (40 or 64 lowercase hex chars) matches `expected_commit_sha` (when pinned) and `test_suite_hash == expected_test_suite_hash`.
  2. Independently verify the `TLSNotary-Proxy-TLS1.2-P256-AES128GCM/2` transcript across `2-of-3` heterogeneous hardware enclaves (`{GCP_INTEL_TDX, GCP_AMD_SEV_SNP, AWS_NITRO}`) via `valun_core/zktls_verifier.py` (`AttestedZkTlsQuorumVerifier`):
     - Root CA -> Intermediate CA -> Leaf NIST P-256 ECDSA-SHA256 certificate chain, `basicConstraints.ca`, validity bounds, and exact SAN DNS match against `api_domain`.
     - RFC 8422 `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`) `ServerKeyExchange`, ECDHE key expansion, and encrypted `Server Finished` check.
     - Proxy-mode notary observation signature, AES-128-GCM decryption, contiguous selective-redaction span Merkle root (`transcriptCommit32`), HTTP `Host`/`Date` (`<= 300s` skew), and anti-splicing JSON delimiter check.
     - Observed passing count strictly exceeds `min_passed_checks - 1` (reusing `ZKTLS_MODE_SAAS_SPEND_CAP` threshold mode).
  3. Co-sign and verify the 65B FROST threshold signature (`zktls/1:`) over the resulting 145B attestation payload, confirming redacted secrets (e.g., API bearer tokens) are absent from the public proof.
- **Honest Trust Boundary:** Proves the API payload was encrypted under an authentic TLS 1.2 session for the pinned domain within `[min_tls_ts, max_tls_ts]` and checked by `>= 2` of 3 TEE vendors without exposing redacted headers. It does not prove that the upstream HTTPS server is itself truthful, nor does it survive simultaneous compromise of `>= 2` distinct TEE hardware vendors.

### 3.2 `content_addressed_artifact`
Used for deterministic datasets, audit reports, compiled binaries, or source patches whose exact digest is known before maturity.

- **Committed `predicate_terms`:**
  - `expected_artifact_sha256` (`hex(32B)`): Exact SHA-256 of the raw delivered artifact bytes.
  - `expected_schema_hash` (`hex(32B)`): Exact SHA-256 of the canonical schema definition.
  - `max_size_bytes` (`int`, optional): Strict upper bound on artifact byte length.
- **Verification Procedure:**
  1. Require `now_ts <= note.maturity_ts`.
  2. Compute `SHA-256(artifact_bytes)` directly when raw bytes/hex/UTF-8 text are supplied (or accept a pre-hashed digest only when caller explicitly supplies `artifact_sha256` with no raw payload, still checked in constant time via `hmac.compare_digest` — providing raw bytes/hex is preferred so forgery is caught locally).
  3. Verify `artifact_sha256 == expected_artifact_sha256`, `schema_hash == expected_schema_hash`, and `byte_length <= max_size_bytes` (when configured). Any mismatch rejects with `E_DELIVERY_PROOF_INVALID`.

### 3.3 `bitcoin_spv_finality`
Used when a note's delivery condition is direct settlement on Bitcoin L1 (or for confirming final settlement of net residuals).

- **Committed `predicate_terms`:**
  - `recipient_scriptpubkey_hex` (`hex(34B)`): BIP-341 Taproot scriptPubKey `0x51 0x20 || output_xonly32`.
  - `expected_amount_sats` (`int`): Minimum satoshis paid to `recipient_scriptpubkey_hex`.
  - `op_return_tag_hex` (`hex(32B)`): Mandatory per-obligation anti-replay commitment `blake2b256(id32 || context32)`.
  - `min_confs` (`int`): Required confirming block depth (`>= 1`; `>= 6` for `pred_btc_non_delivery.es`).
  - `deadline_btc_height` (`int`): Bitcoin block height deadline.
  - `network` (`str`): `"regtest"`, `"signet"`, `"offline"`, or `"mainnet"`.
- **Verification Procedure:**
  1. Strip BIP-144 witness bytes via `btc_spv.strip_segwit_tx`; confirm `len(stripped_tx) != 64` (blocks Merkle leaf-node confusion) and `dbl_sha256(stripped_tx)[::-1] == txid`.
  2. Confirm `tx_index >= 1` and validate the paired coinbase transaction (`tx_index == 0`) with the 5-predicate CVE-2017-12842 guard (`btc_spv.verify_cve_2017_12842_coinbase`).
  3. Parse the 80-byte target block header and any confirming successor headers; verify PoW target bounds (`BTC_MAINNET_POW_LIMIT` on mainnet, `BTC_REGTEST_POW_LIMIT` on regtest), `hash_int <= target`, `prev_hash` linkage, and `confirmations >= min_confs`.
  4. Verify both `compute_merkle_root(dbl_sha256(stripped_tx), tx_index, tx_branch)` and `compute_merkle_root(dbl_sha256(cb_stripped), 0, cb_branch)` equal the header's `merkle_root_internal`, with matching branch depth.
  5. Confirm `target_vout` pays `>= expected_amount_sats` to `recipient_scriptpubkey_hex`, and confirm the transaction carries the mandatory `0x6a 0x20 || op_return_tag` `OP_RETURN` output (single unique tag, preventing one Bitcoin payment from clearing two distinct notes).
  6. Emit the corresponding `ScorexBatchAVLProver` relay entry and `pack_v14_spv_extension` witness compatible with `v14_bitcoin_header_relay.es` and `v14_btc_settled_real_bill.es`. Non-delivery past `deadline_btc_height + min_confs` is proven via `pred_btc_non_delivery.es`.

---

## 4. Circular Debt Compression (`V18.2` Multilateral Cycle Netting)

Consider a 3-agent work loop:
- `Coder` owes `Auditor` `100,000` sats (verified `git_commit_ci_receipt` audit).
- `Auditor` owes `Data-Scraper` `95,000` sats (verified `content_addressed_artifact` benchmark corpus).
- `Data-Scraper` owes `Coder` `90,000` sats (verified `content_addressed_artifact` parser patch).

Total gross obligations equal `285,000` sats. Before maturity, multilateral cycle netting cancels $\Delta = 90,000$ sats along all 3 edges:
- **Gross debt:** `285,000` sats
- **Cancelled off-chain (0 base money moved):** `3 × 90,000 = 270,000` sats (`9,473 bps`, i.e., `94.74%` rounded / `94.73%` floored)
- **Net residual remaining:** `15,000` sats (`Coder -> Auditor: 10,000`, `Auditor -> Data-Scraper: 5,000`; `Data-Scraper -> Coder` extinguished)
- **Net positions preserved:** `Coder = +10,000`, `Auditor = -5,000`, `Data-Scraper = -5,000`

### 4.1 Deterministic Clearing & `V18.2` Constant-Shape Proof Pipeline
1. **Exact Optimal Circulation:** `WorkNoteLedger.compute_netting_plan` converts eligible (`DELIVERED` / `NETTED_PARTIAL`) notes into single-asset `ClearingEdge` entries and runs `valun_core.clearing.solve_canonical_circulation` (iterative Tarjan SCC decomposition + exact integer primal-dual min-cost flow with lexicographic tie-breaking on `(maturity_ms, created_seq, note_id, note_id)`).
2. **Simple Cycle Decomposition:** The positive circulation flow $x_e > 0$ is decomposed deterministically into simple directed cycles $C_1, \dots, C_m$ with uniform cancellation $\Delta_j > 0$.
3. **`V18.2` Constant-Shape `k = 8` Padding & Shuffle:** For each cycle with $2 \le k \le 8$ and $\Delta_j \ge \text{floor}$ (default `1,000` units), the ledger wraps each edge in `zk_cycle_netting_v182.Lot`, calls `pad_cycle_to_k8` to splice dummy self-edges up to constant shape `k = 8` (`log2(8!) ≈ 15.30` bits of slot-shuffle entropy), builds the Action 0 `RollWitness` via `build_roll_witness`, verifies the base-16 selector permutation via `verify_base16_shuffle_witness`, and generates/verifies quaternary 64-bit range proofs (`prove_quaternary_range64` / `verify_quaternary_range64`) on $\Delta_j - \text{floor}$ and every surviving real residual. Private blinding masks, permutation slots, and scalar witnesses are discarded before returning the public `NettingPlan`.
4. **Atomic State Update:** When `apply=True`, each affected note reduces `residual_sats -= x_e`, increments `cancelled_sats += x_e`, rotates its Pedersen commitment to a fresh blinding scalar $r'$ (`C' = residual_sats * H + r' * G`), and transitions to `EXTINGUISHED` (`residual_sats == 0`) or `NETTED_PARTIAL` (`residual_sats > 0`).
5. **Anti-Sybil Accounting:** Circular cancellation records `0` base money moved and does not inflate an agent's unsecured external credit history.

---

## 5. Pedersen Reserve Solvency & Selective Disclosure

An agent can prove to an external verifier (counterparty, underwriting house, or auditor) that its hard reserves cover all active un-netted liabilities plus its reserve floor:
$$\text{reserve\_sats} \ge \sum_{i=1}^{m} v_i + \text{min\_reserve\_floor\_sats}$$
without revealing any counterparty identity, note identifier, work description, individual note amount $v_i$, or (by default) even the aggregate liability total $L = \sum v_i$.

### 5.1 Cryptographic Construction
1. **Per-Note Commitments & Non-Negativity:** Collect each active note $i$ (`issuer_id == agent_id`, `state in {ISSUED, DELIVERED, NETTED_PARTIAL}`, `residual_sats > 0`) with commitment $C_i = v_i \cdot H + r_i \cdot G$. Sort commitments lexicographically by compressed hex so creation order is hidden. Attach a 64-bit CDS range proof `prove_pedersen_range64` (`context_tag = b"valun/worknote/solvency-liab/1"`) for every $C_i$, blocking negative-wrap modular attacks ($v_i = -x \bmod N$).
2. **Homomorphic Aggregate & Surplus Commitment:**
   - $C_{\text{agg}} = \sum_{i=1}^{m} C_i = L \cdot H + R_{\text{agg}} \cdot G$, where $R_{\text{agg}} = \sum r_i \bmod N$. (For $m = 0$, commit $C_{\text{agg}} = r_0 \cdot G$ and prove $L = 0$ via Schnorr PoK of $r_0$.)
   - Let $A = \text{reserve\_sats} - \text{min\_reserve\_floor\_sats} \ge 0$ and $S = A - L \ge 0$.
   - $C_{\text{surplus}} = A \cdot H - C_{\text{agg}} = S \cdot H + (-R_{\text{agg}} \bmod N) \cdot G$.
   - Attach a 64-bit CDS range proof `prove_pedersen_range64` (`context_tag = b"valun/worknote/solvency-surplus/1"`) on $C_{\text{surplus}}$, proving $0 \le S < 2^{64}$ over the integers without disclosing $S$ or $L$. This preserves privacy even when $m = 1$ (a single-note book).
3. **Viewing-Key Selective-Disclosure Binding:** Derive a deterministic challenge point $R_{\text{epoch}}$ from `(auditor_nonce, C_agg, reserve_sats, min_reserve_floor_sats)` and attach a non-interactive Chaum-Pedersen `DHTuple` proof (`valun_core.zk_privacy.prove_dh_tuple`, domain `b"valun/worknote/solvency-vk/1"`) proving $\log_G(P_{\text{view}}) = \log_{R_{\text{epoch}}}(S_{\text{shared}})$ without exposing `view_sk`.
4. **Timing & Float Hygiene:** Ephemeral `prove_ms` timing fields are stripped before emitting the proof so all outputs remain strictly integer/hex and leak zero prover-timing metadata.
5. **Optional Aggregate Disclosure:** Setting `reveal_aggregate_total=True` additionally attaches `total_liabilities_sats`, `surplus_sats`, $R_{\text{agg}} \cdot G$, and a Schnorr PoK of $R_{\text{agg}}$. Default is `False`.

---

## 6. Zero-Arbiter Breach Slashing (Sidecar Slot 3 on Ergo L1)

When a counterparty submits a forged/failing deliverable or fails to pay an un-netted residual past maturity + grace, the claimant executes a single 3-input, 4-output transaction against unmodified `v20_microkernel_vault.es` (input 0), `v20_mod_predicate_claim.es` (`Sidecar Slot 3`, input 1), and a pluggable predicate box (input 2) on `ergo-6.0.8.jar`:

- **Quantization:** Slot 3 enforces `payout >= 100,000` nanoERG and `payout % 100,000 == 0`. `WorkNoteLedger` uses an explicit configurable integer scale (`SAT_TO_WARRANT_UNIT = 100_000` nanoERG/sat by default).
- **Replay Protection:** Each claim binds `warrant_id = blake2b256(vault_nft32 || claimant_pk33 || subject_bytes)` and inserts `(warrant_id, 0x01)` into Slot 3's insert-only Scorex AVL+ tree (`treeFlags = 0x01`). Duplicate claims fail deterministically.
- **Branch A (`pred_zktls_attested_breach.es` — Forged Deliverable / Failed CI):**
  - `R6` = 106B subject (`zktlsQuorumPk33 || domainPin32 || policyId16 || minTlsTs8 || maxTlsTs8 || targetAmt8 || mode1`), with `mode = 2` (shortfall: `targetAmt - obsAmt >= payout`).
  - `var(0)` = 145B attestation (`obsDomain32 || transcriptCommit32 || tlsTs8 || obsAmt8 || frostSig65`), produced by `AttestedZkTlsQuorumVerifier.verify_and_cosign_breach` over a real TLS 1.2 proxy-mode transcript.
  - Reduces on `ergo-6.0.8.jar` to `True` (input 0), `ProveDlog(claimant_pk)` (input 1), and `True` (input 2).
- **Branch B (`pred_unpaid_bill.es` — Unpaid Residual Past Maturity):**
  - `R6` = 105B subject (`v182Hash32 || billToken32 || creditorTag33 || grace8`).
  - `dataInputs(0)` = unspent `v18_constant_shape_zeroleak_v2.es` bill box carrying `R5 = residual * NUMS_H + blind_r * G` and `R7 = [bill_maturity, collateral, floor]`.
  - `var(0)` = `residual`, `var(1)` = `blind_r * G`. Requires `HEIGHT >= bill_maturity + grace` and `residual - bill.value >= payout` (deducting embedded bill collateral to block double-recovery).
  - Reduces on `ergo-6.0.8.jar` to `True` (input 0), `ProveDlog(claimant_pk)` (input 1), and `ProveDlog(blind_r * G)` (input 2).
- **Branch C (`pred_btc_non_delivery.es` — Bitcoin Settlement Non-Delivery):**
  - `R6` = 88B subject (`relayNft32 || beaconId32 || deadlineH8 || minConfs8 || maxLoss8`), consuming `v14_bitcoin_header_relay.es` and `v14_btc_settled_real_bill.es` as data inputs once `tip_height >= deadlineH + minConfs` (`minConfs >= 6`).

---

## 7. Bitcoin Taproot SPV Residual Settlement

For each surviving post-netting residual `payer -> payee` of `amount_sats`:
1. Derive a unique 32-byte `settlement_id` and compute the single-use BIP-341 Taproot tweak via `valun_core.taproot.Settlement(settlement_id, vault_nft_id, predicate_hash, amount_sats, expiry_height)`.
2. Construct a BIP-144 version-2 SegWit v1 transaction:
   - `vout 0`: `amount_sats` to `0x51 0x20 || tweaked_output_xonly` (`bcrt1p...` on regtest).
   - `vout 1`: `0` sats to `0x6a 0x20 || blake2b256(settlement_id || predicate_hash)` (mandatory anti-replay tag).
   - `vout 2` (optional, omitted if `< 330` sats dust): `change_sats` to the payer's Taproot change output.
3. Compute the exact BIP-341 epoch-0 `SIGHASH_DEFAULT (0x00)` key-path sighash, sign with `bip340_sign` (hedged nonce), and verify locally with `bip340_verify`.
4. After broadcast and confirmation, `verify_taproot_spv_inclusion` checks the stripped TX, paired coinbase, Merkle branches, `OP_RETURN` tag, header PoW/linkage, and confirmation depth before marking the covered `WorkNote` records `SETTLED_BTC`.

---

## 8. Framework-Neutral Invisible-Ergo Action Provider (`agentkit_provider.py`)

Autonomous agents interact exclusively with 6 domain-clean actions containing **zero Ergo-specific jargon** (no mentions of Ergo, Sigma, nanoERG, boxes, registers `R4..R9`, ErgoTree, AVL+, Scorex, or Slot 3 anywhere in tool names, descriptions, JSON schemas, responses, or error messages). Private keys never cross the action boundary.

| # | Action Name | Purpose |
| :--- | :--- | :--- |
| 1 | `issue_work_note` | Create a signed work-backed credit note bound to a deterministic delivery predicate. |
| 2 | `submit_deliverable_proof` | Attach and verify a git/CI TLS-attested, content-addressed artifact, or Bitcoin SPV receipt. |
| 3 | `clear_mutual_credit` | Compute and apply multilateral circular debt netting across counterparties at zero base-layer fee. |
| 4 | `prove_solvency_selective` | Generate a viewing-key selective-disclosure reserve solvency proof (`reserves >= liabilities`). |
| 5 | `settle_net_bitcoin` | Build a Bitcoin Taproot residual settlement transaction or confirm its SPV inclusion proof. |
| 6 | `claim_breach_warranty` | Trigger an instant zero-committee layer-1 breach payout on objective delivery or payment failure. |

**Export Adapters:** Coinbase AgentKit (`to_agentkit_actions` / `get_actions`), MCP (`to_mcp_tools` + JSON-RPC 2.0 `handle_mcp_jsonrpc`), OpenAI (`to_openai_tools`), Anthropic (`to_anthropic_tools`), Gemini (`to_gemini_tools`), and Hermes Agent (`to_hermes_tools`).

**Boundary Hygiene:** Closed schemas (`additionalProperties: false`), strict float/NaN/Inf rejection, duplicate JSON key rejection, and `request_id` idempotency (`E_IDEMPOTENCY` on conflicting reuse).

---

## 9. Threat Model & Mitigations

| Threat | Mitigation |
| :--- | :--- |
| **Forged deliverable (wrong patch/dataset)** | `SHA-256` & schema hash mismatch rejects deterministically (`E_DELIVERY_PROOF_INVALID`); payee can immediately trigger Slot 3 breach warranty. |
| **Spoofed CI API domain or stale TLS transcript** | Exact P-256 SAN DNS pinning, HTTP `Host`/`Date` (`<= 300s` skew), ECDHE `Server Finished`, and `[min_tls_ts, max_tls_ts]` checked in both TEE enclaves and `pred_zktls_attested_breach.es`. |
| **Double-claim warranty replay** | Insert-only Scorex AVL+ set in Slot 3 rejects duplicate `warrant_id`; `WorkNoteLedger` also marks the note `BREACHED_SLASHED`. |
| **Bitcoin payment replay across two notes** | Single unique `OP_RETURN PUSH32 blake2b256(settlement_id || predicate_hash)` plus single-use BIP-341 Taproot tweak. |
| **CVE-2017-12842 64-byte Merkle leaf forgery** | `len(stripped_tx) != 64`, `tx_index >= 1`, and 5-predicate paired coinbase verification at equal Merkle depth. |
| **Negative-wrap solvency inflation** | Every individual liability commitment and the aggregate surplus commitment carry verified 64-bit CDS range proofs over NUMS `H`. |
| **RNG failure / nonce reuse** | All Schnorr nonces use `hedged_nonce_scalar` (and BIP-340 hedged signing), preventing key recovery even under repeated RNG output. |
| **Unapproved mainnet BTC spend** | Fail-closed `assert_btc_network_allowed` blocks `network="mainnet"` without a verified `ReadinessAttestation`. |
