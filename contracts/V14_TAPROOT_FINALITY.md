# V14 settlement and finality

**Deployment is blocked.** Ergo 6.0.8 [validates output size and proposition size](https://github.com/ergoplatform/ergo/blob/v6.0.8/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L158-L159) separately from script execution. Both [limits are 4,096 bytes](https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/data/SigmaConstants.scala#L21-L40). The bill grew from 5,474 to 5,637 bytes. The relay remains 4,224 bytes. Both need smaller propositions with room for the rest of each box. Existing V17 vaults pin a specific V14 tree hash in R7 and cannot automatically accept the new bill.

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

## Offline evidence

Set `VALUN_ERGO_API_PORT=19130` and `VALUN_ERGO_P2P_PORT=19131`. Run `compile_contracts_ergo6.py`, `verify_v14_btc_spv_vm.py` and `verify_v17_batch_btc_vm.py` sequentially. The V14 receipt retains the 20 release cases and adds 14 in `finality`. The `combined` section counts both. Settlement fixtures use synthetic tagged transactions with matching Merkle and AVL proofs. The retarget reorg uses recorded Bitcoin headers. These are offline VM evaluations.

| V14 path | Original JIT cost | Hardened JIT cost |
| --- | ---: | ---: |
| Sponsored SPV | 13,270 | 13,331 |
| Self-funded SPV | 13,310 | 13,371 |
| Factoring | 12,885 | 12,885 |
| Default | 12,664 | 12,664 |
| Cooperative release | 12,695 | 12,695 |
| Relay cross-epoch reorg | 4,364 | 4,364 |
