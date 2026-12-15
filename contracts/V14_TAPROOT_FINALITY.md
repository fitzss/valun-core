# V14 settlement and finality

The V14 bill now compiles to **3,212 bytes** (previously 5,637); the RC3 relay, including staged fork recovery, compiles to **2,935 bytes** (RC2: 2,799). Both use Sigma v6, `treeVersion=3`, on the unmodified Ergo 6.0.8 jar. Ergo [validates output size and proposition size](https://github.com/ergoplatform/ergo/blob/v6.0.8/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L158-L159) separately from script execution; both [limits are 4,096 bytes](https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/data/SigmaConstants.scala#L21-L40). The proof harness also checks serialized example boxes, including the staged register and two-token bill collateral. Arbitrarily large token collections still require an issuance size check. Existing V17 vaults pin a specific V14 tree hash in R7 and cannot automatically accept the new bill.

## Payment binding

The optional single-bill builder check takes `taproot_internal_key_hex` and `vault_nft_id_hex` together. Agree on an exact creation height and first funding input before exchanging the address. For a single issuance that input can be consumed only once. The resulting bill box ID depends on its own R4 script, so the builder uses the funding box ID as the pre-issuance bill ID.

```python
from valun_core.taproot import Settlement

terms = Settlement(first_input_id32, vault_nft_id32, work_pred_hash32, min_sats, maturity_height)
beneficiary_btc_address = terms.address(internal_xonly)
```

Each party must check the vault identity, terms, and derived R4 before accepting or endorsing the bill. V14 checks the paid script against R4 and enforces a single zero-value OP_RETURN binding the **actual** bill box ID and R9. It checks the shape of OP_1 scripts. It does not derive the tweak, authenticate the chosen vault identity, or prevent further payments to an address.

[Bitcoin signing](https://bips.dev/340/) uses the normalized key, message and auxiliary bytes. Repeated auxiliary bytes still leave the key and message in the nonce hash. Scalars d and n−d share the same x-only identity. Uniqueness relies on cryptographic collision resistance. The Python curve arithmetic is variable-time. Keep production secrets out of this implementation.

## Work policy

The previous settlement path checked inclusive depth. The NFT-pinned relay already validates header PoW, retargets, timestamps and heavier reorgs. Depth alone places no independent lower bound on the work accumulated since payment.

Both AVL formats index big-endian height plus one. The first 96 bytes contain the internal block hash, Merkle root and big-endian cumulative work in three 32-byte fields. The additional 12 bytes in v2 contain timestamp, nBits and epoch start. The tip's cumulative work comes from the same relay box's R7. The offline Python relay reconstruction still targets the 96-byte format.

The payment block contributes to both work values. Require at least `minConfs - 1` successors and a delta of at least `(minConfs - 1) × 2^78`. Both values must be positive, equal at the tip and strictly increasing otherwise. The floor is a policy choice below the per-header work of the bundled settlement examples. A difficulty drop can delay settlement past the requested depth, potentially into the default window. One confirmation at the tip requires no successor work.

## Staged fork recovery

R4 through R8 retain the canonical hash, metadata, MTP timestamps, cumulative work and AVL tree. R9 is empty (or absent for existing boxes), or exactly **85 bytes**:

| Offset | Width | Field |
| --- | ---: | --- |
| 0 | 8 | `stagedHeight`, big-endian Long |
| 8 | 33 | `stagedDigest` |
| 41 | 32 | `stagedWork`, signed big-endian BigInt, `0 <= work < 2^255 - 1` |
| 73 | 8 | `stageMaxKeyH`, nonnegative big-endian Long |
| 81 | 4 | `stagedAtH`, unsigned big-endian Ergo height |

The 73-byte RC2 encoding is rejected. Each staging output records the current Ergo height and the maximum key height of its computed tree. The digest refers to a tree with the same flags, eight-byte keys and 108-byte values as canonical R8. It authenticates all previously validated challenger headers; it is never accepted from an unchecked caller value.

Context variable 0 supplies one through six 80-byte headers. Variable 2 selects:

| Metadata | Behavior |
| --- | --- |
| `[0]` | Append to the canonical tip; preserve any pending R9 byte-for-byte. |
| `[1, ancestorHeight, windowLength]` | Existing direct reorg; must immediately exceed canonical work. |
| `[2, ancestorHeight, windowLength]` | Start from canonical R8; replace occupied R9 only with more work or after expiry. |
| `[2, windowLength]` | Continue at the height and authenticated digest in R9. |

Append keeps its raw insertion proof in variable 1. Other modes use `u16be(lookupLength) || lookupProof || u16be(updateLength) || updateProof || tailProof`. Lookups authenticate every timestamp in the ancestor's MTP window, difficulty, epoch start and cumulative work. A window shorter than eleven also proves the immediately preceding record absent. This applies to both starting and resuming a challenge. Header validation retains linkage, PoW, compact target rules, epoch retargets, MTP and signed work bounds. The future-time allowance is now **7,200 seconds**, inclusive, relative to the Ergo preheader timestamp.

Each accepted batch strictly increases challenger work. Until that work exceeds canonical R7, the successor must preserve R4 through R8 byte-for-byte and commit the computed height, digest, work, maximum key height and current Ergo height in R9. That staged tree retains the incumbent suffix above the staged height; those records are excluded from the authoritative challenger prefix. Updates replace overlapping leaves and insert beyond `refTip`: the stored `stageMaxKeyH` for a resume, or the canonical tip otherwise. This also controls orphan removal and its proof bound, so intervening canonical appends cannot desynchronize the staged tree. Once strictly heavier, promotion is automatic: publish the computed hash, metadata, MTP window, work and AVL tree in R4 through R8, and empty R9. A shorter winning fork must authenticate deletion of every remaining orphan leaf in `tailProof`. Ties remain staged. There is no separate mode 3.

Refresh and canonical append preserve R9. The Python append builder (`build_relay_tip_advance_tx`) copies a nonempty serialized R9 exactly, including explorer-style `serializedValue` input. A fresh mode-2 challenge must diverge from canonical history and exceed occupied staged work until `HEIGHT >= stagedAtH + 72`; at that inclusive boundary, a lower-work fresh replacement can start. Resumes still require strictly increasing staged work. Canonical header replay remains rejected after expiry. This bounds stalled-stage lockout while preserving authenticated resume progress. Large shorter winning forks also need a deletion proof that fits the transaction limits. These permissionless relay transactions still depend on transaction inclusion.

## Compression and offline evidence

The bill shares an indexed Merkle fold between payment and coinbase and shares one canonical CompactSize script parser between inputs and outputs. Invalid lengths advance into a rejecting sink. Fixed-width reads use total accessors because the compiler can hoist them across guards. The five coinbase predicates, single-OP_RETURN rule, stripped transaction requirement, lazy point decoding, factoring freeze and work floor remain enforced. The relay replaces byte-by-byte integer assembly, target construction and work serialization with bounded conversions, helpers and folds. RC3 rejects `target <= 1` before work division and widens the storage-rent refresh comparison to Long arithmetic.

Set `VALUN_ERGO_API_PORT=19180` and `VALUN_ERGO_P2P_PORT=19181`. Run sequentially:

```powershell
python contracts/compile_contracts_ergo6.py
python contracts/verify_v14_btc_spv_vm.py
python contracts/verify_v14b_bounty_vm.py
```

The V14 receipt preserves the original 20 release cases and 14 `finality` cases: `combined` remains 34/34 (11 positive, 23 negative). The 18 `encoding` cases include four positive and fourteen negative parser cases. RC3 `staged` has **34/34** cases (9 positive, 25 negative), giving **86/86 V14 cases, 24 positive and 62 rejections**. All RC3 negative cases require exact `TrivialProp(False)` results; the original malformed AVL-proof case retains its fail-closed VM-error expectation. The prior V17 compatibility evidence remains unchanged because its bill-tree and JAR hashes still match; this worker has not rerun that separate suite.

The primary staged proof replaces eight synthetic orphan records after height 977,752 with nine linked recorded mainnet PoW headers in 6 + 3 batches, crossing retarget #977,760 and promoting at #977,761. The append/resume regression stages six headers, canonically appends while preserving 85-byte R9, then resumes with two updates plus one insertion across the new tip. Expiry cases reject at 71 Ergo blocks and allow fresh lower-work replacement at 72; another case rejects `nBits = 0x03000001` (`target == 1`). Legacy 73-byte stages, negative staged work and negative maximum key heights are rejected.

Full serialized ErgoBox examples are **3,169 bytes canonical** and **3,254 bytes staged**. A conservative staged bound with maximum-width Long metadata, 11 timestamps, BigInt work, value, creation height and transaction index is **3,356 bytes**. The unmodified VM independently checks `SELF.bytes.size` against the staged and worst-case serialized lengths; both fit the **4,096-byte** consensus limit. The requested **3,100-byte** full-box target is **not met** by the exact 2,935-byte proven patch; the spec's approximately 3,006-byte estimate understates this checkout's serialized box. The receipt records this explicitly. The two-token bill remains 3,567 bytes, or 3,609 bytes with a 67-byte destination. These are offline evaluations, not mainnet transactions.

V14B compiles to **1,166 bytes**. Action 0 pays at most six headers even when the watermark gap is larger, advances the watermark to the capped tip, and divides before multiplying to avoid Long overflow. Action 3 terminates the bounty box, paying the immutable treasury in output 0 and an optional canonical miner fee of at most 1,100,000 nanoERG in output 1. The watermark or the singleton relay in `dataInputs(0)` can unlock it. A 3,400,000-nanoERG box pays 2,400,000 to treasury and 1,000,000 to fees with no continuation; sponsored one-output recovery also handles small boxes. The V14B receipt has **53/53 cases, 16 positive and 37 rejections**, including fee-cap, wrong-treasury, token, malformed-relay and continuation-siphon cases.

| V14 path | Before JIT cost | Compressed JIT cost |
| --- | ---: | ---: |
| Sponsored SPV | 13,331 | 1,681 |
| Self-funded SPV | 13,371 | 1,722 |
| Factoring | 12,885 | 571 |
| Default | 12,664 | 354 |
| Cooperative release | 12,695 | 385 |
| Relay cross-epoch reorg | 4,364 | 2,620 |
| Stage six challenger headers | unavailable | 5,063 |
| Append three and promote across retarget | unavailable | 3,339 |

Before values are from the preceding 5,637/4,224-byte V14 receipt, using the same original scenarios. Costs depend on path and fixture; they are not transaction-wide cost bounds.

Python regression command:

```powershell
uv run --no-project --python 3.12 --with cryptography==44.0.2 --with pytest python -m pytest -q tests/test_taproot_spv_hardening.py tests/test_btc_spv_and_v090_cli.py
```

The required Python command passes **68/68** tests. The append tests cover nonempty raw and explorer-style R9, plus empty and absent R9 compatibility. V14B receipt, builder and HTTP tests pass **3/3**. The complete V14B/P2P test file yields **4 passed, 2 failed**: `test_global_vm_ledger_totals` and `test_cli_p2p_batch_cosign_and_contracts_exit_zero` both stop at the stale compiled-tree SHA-256 pin. Global CLI ledger totals and compiled-tree/transcript pins remain an integration responsibility: this worker does not edit `valun_cli.py` or the existing `648/648` global assertions.
