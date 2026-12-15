# V14 settlement and finality

The V14 bill now compiles to **3,212 bytes** (previously 5,637); the relay, including staged fork recovery, compiles to **2,583 bytes** (previously 4,224). Both use Sigma v6, `treeVersion=3`, on the unmodified Ergo 6.0.8 jar. Ergo [validates output size and proposition size](https://github.com/ergoplatform/ergo/blob/v6.0.8/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L158-L159) separately from script execution; both [limits are 4,096 bytes](https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/data/SigmaConstants.scala#L21-L40). The proof harness also checks serialized example boxes, including the staged register and two-token bill collateral. Arbitrarily large token collections still require an issuance size check. Existing V17 vaults pin a specific V14 tree hash in R7 and cannot automatically accept the new bill.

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

R4 through R8 retain the canonical hash, metadata, MTP timestamps, cumulative work and AVL tree. R9 is empty (or absent for existing boxes), or exactly `be64(stagedHeight) || stagedDigest33`. The digest refers to a tree with the same flags, eight-byte keys and 108-byte values as canonical R8. It authenticates all previously validated challenger headers; it is never accepted from an unchecked caller value.

Context variable 0 supplies one through six 80-byte headers. Variable 2 selects:

| Metadata | Behavior |
| --- | --- |
| `[0]` | Append to the canonical tip; clear any pending challenge. |
| `[1, ancestorHeight, windowLength]` | Existing direct reorg; must immediately exceed canonical work. |
| `[2, ancestorHeight, windowLength]` | Start or replace a challenge from canonical R8, regardless of occupied R9. |
| `[2, windowLength]` | Continue at the height and authenticated digest in R9. |

Append keeps its raw insertion proof in variable 1. Other modes use `u16be(lookupLength) || lookupProof || u16be(updateLength) || updateProof || tailProof`. Lookups authenticate every timestamp in the ancestor's MTP window, difficulty, epoch start and cumulative work. A window shorter than eleven also proves the immediately preceding record absent. This applies to both starting and resuming a challenge. Header validation retains linkage, PoW, compact target rules, epoch retargets, MTP and signed work bounds. The future-time allowance is now **7,200 seconds**, inclusive, relative to the Ergo preheader timestamp.

Each accepted batch strictly increases challenger work. Until that work exceeds canonical R7, the successor must preserve R4 through R8 byte-for-byte and commit the computed tree digest and height in R9. That staged tree retains the incumbent suffix above the staged height; those records are excluded from the authoritative challenger prefix. Updates replace overlapping leaves and insert beyond the canonical tip. Once strictly heavier, promotion is automatic: publish the computed hash, metadata, MTP window, work and AVL tree in R4 through R8, and empty R9. A shorter winning fork must authenticate deletion of every remaining orphan leaf in `tailProof`. Ties remain staged. There is no separate mode 3.

Refresh preserves R9. Canonical append clears it, so a challenge cannot resume against a changed canonical root. A new challenge can always replace an occupied slot. This prevents permanent slot squatting, although competing relayers can race to replace each other's staging progress. Large shorter winning forks also need a deletion proof that fits the transaction limits. These permissionless relay transactions still depend on transaction inclusion.

## Compression and offline evidence

The bill shares an indexed Merkle fold between payment and coinbase and shares one canonical CompactSize script parser between inputs and outputs. Invalid lengths advance into a rejecting sink. Fixed-width reads use total accessors because the compiler can hoist them across guards. The five coinbase predicates, single-OP_RETURN rule, stripped transaction requirement, lazy point decoding, factoring freeze and work floor remain enforced. The relay replaces byte-by-byte integer assembly, target construction and work serialization with bounded conversions, helpers and folds.

Set `VALUN_ERGO_API_PORT=19140` and `VALUN_ERGO_P2P_PORT=19141`. Run sequentially:

```powershell
python contracts/compile_contracts_ergo6.py
python contracts/verify_v14_btc_spv_vm.py
python contracts/verify_v14_btc_spv_vm.py --v17-compatibility
```

The last command calls the unmodified `verify_v17_batch_btc_vm.py` main and all its checks. It captures the new V17 result in the V14 receipt's `v17_compatibility` section and verifies package copies are identical, preserving the task's V14-only file scope. Running the V17 verifier directly performs the same scenarios but rewrites its own receipt.

The V14 receipt preserves the original 20 release cases and 14 `finality` cases: `combined` remains 34/34 (11 positive, 23 negative). Additional `encoding` cases exercise parser bounds and all five coinbase predicates: 18/18 (4 positive, 14 negative). `staged` covers the multi-transaction reorg and invalid transitions: 20/20 (5 positive, 15 negative). Total: **72/72, 20 positive and 52 negative**. The primary staged proof replaces **eight distinct orphan records** after height 977,752 with nine linked, recorded Bitcoin headers in **6 + 3** batches. The second batch crosses retarget #977,760 and promotes at #977,761. The incumbent suffix is synthetic; the challenger PoW headers are recorded mainnet data. All mandatory new negative cases require the exact `TrivialProp(False)` result. The original malformed AVL-proof case retains its existing fail-closed VM-error expectation. The receipt records the jar SHA-256, context hashes, serialized example box sizes and separate V17 compatibility results: **33/33** (12 positive, 21 negative), plus **54/54** recovery checks. Serialized examples are 3,567 bytes for the two-token bill, 3,609 with a 67-byte destination, 2,817 for the canonical relay and 2,858 while staged. These are offline VM evaluations.

| V14 path | Before JIT cost | Compressed JIT cost |
| --- | ---: | ---: |
| Sponsored SPV | 13,331 | 1,681 |
| Self-funded SPV | 13,371 | 1,722 |
| Factoring | 12,885 | 571 |
| Default | 12,664 | 354 |
| Cooperative release | 12,695 | 385 |
| Relay cross-epoch reorg | 4,364 | 2,577 |
| Stage six challenger headers | unavailable | 4,934 |
| Append three and promote across retarget | unavailable | 3,262 |

Before values are from the preceding 5,637/4,224-byte V14 receipt, using the same original scenarios. Costs depend on path and fixture; they are not transaction-wide cost bounds.

The requested Python regression command (`uv run --no-project --python 3.12 --with cryptography==44.0.2 --with pytest --with networkx --with numpy python -m pytest -q tests/test_taproot_spv_hardening.py tests/test_btc_spv_and_v090_cli.py`) currently gives **63 passed, 1 failed**. `tests/test_taproot_spv_hardening.py:231` still asserts that the issued bill exceeds the proposition limit. Compression correctly changes that returned flag to `False`; updating this assertion requires permission to extend the task's file scope to tests. No production behavior was changed to retain the obsolete flag.
