# Frontier B: unilateral L1 escape hatch and Dragon B seal

Dragon B baseline: `773c24036eddeb047316a0760b48d2dd00406bc3` on `wt/dragon-b`. All verification uses the supplied, unmodified `C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar`, API `127.0.0.1:19150`, P2P `127.0.0.1:19151`, zero peers, and UPnP disabled. No transaction is broadcast.

JAR SHA-256: `e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346`.

## Action 2 cannot override bearer obligations

Action 2 now conjoins the cold-key proof with an on-chain zero-active-bill predicate. V15 checks `SELF.R5[Coll[Long]].get(2) == 0L` in both its legacy three-field and tokenized four-field layouts. V16 and V17 check index `3`. The existing unique-vault-input and key-layout checks remain in force.

A cold-key signature cannot satisfy a false predicate. Balanced sweeps transfer all reserves except the miner fee, plus all vault tokens, to a plain cold-key P2PK output. Their exact reductions are:

| Active count | V15 legacy | V15 tokenized | V16 | V17 |
|---:|---|---|---|---|
| 0 | `ProveDlog(ownerColdPk)` | `ProveDlog(ownerColdPk)` | `ProveDlog(ownerColdPk)` | `ProveDlog(ownerColdPk)` |
| 1 | `TrivialProp(False)` | `TrivialProp(False)` | `TrivialProp(False)` | `TrivialProp(False)` |
| 2 | `TrivialProp(False)` | `TrivialProp(False)` | `TrivialProp(False)` | `TrivialProp(False)` |
| -1 | `TrivialProp(False)` | `TrivialProp(False)` | `TrivialProp(False)` | `TrivialProp(False)` |
| 9223372036854775807 | `TrivialProp(False)` | `TrivialProp(False)` | `TrivialProp(False)` | `TrivialProp(False)` |

The negative AST is exactly `{"op": -46, "condition": false}`. These Action 2 fixtures cost **157** for V15 and **226** for V16/V17. Each version also proves that the zero-active successor of the last bearer exit permits exactly the cold-key proof. The original V15 positive Action 2 fixture now has zero active bills and a blinded zero liability; the original V16/V17 positives already had zero active bills.

For reachable tokenized states, issuance decrements the auth pool and increments the active count, while settlement reclaims the token and decrements the count. The count therefore gates custody while tokens are held by outstanding authenticated bills. `maxActiveBills` is a policy cap, not a separately stored immutable total auth supply. A zero-liability commitment may retain a nonzero blinding point, so requiring `cLiab` to be the group identity would incorrectly block retired vaults.

## Zero operator r_liab and zero operator signatures

V15-V17 unilateral recovery uses bank **Action 7** plus bill **Path 4** at `HEIGHT >= maturity + 2160`. The bearer supplies its own secret and the bill opening `(face, r_bill)`. It supplies **zero knowledge of the operator's aggregate `r_liab`**, and neither `bankHotPk` nor `ownerColdPk` signs.

In additive group notation, the builder computes `outLiab = cLiab - commitment` using public points. Equivalently, ErgoScript checks:

```text
cLiab == outLiab.multiply(commitment)
```

Cancellation establishes this equality without opening `cLiab`. Context variable `#1` is `r_bill * G`, not `r_liab * G`. The exact successful Sigma AST for both inputs is `CAND(ProveDlog(bearerPk), ProveDlog(r_bill * G))`, with no additional operator witness.

The `bank_unknown_operator_r_liab` and `bill_unknown_operator_r_liab` receipts strengthen this check: set public `cLiab = commitment * H`, where `H` is the NUMS generator with no known discrete logarithm relative to `G`. Treating `H` as the residual aggregate blinding point, no scalar opening is available to the fixture. The unchanged builder nevertheless computes `outLiab = H`, and the unmodified VM requires exactly the two bearer witnesses. The Python tests repeat the public-point subtraction and inspect the exact stored AST and extensions.

At `HEIGHT = maturity + 2160 - 1`, both bank and bill reduce to exactly `TrivialProp(False)` across all three versions. Recreating a bill cannot reset its immutable maturity. Existing tests retain authentication, reserve-floor, fee, payout, counter, token-recycling, and commitment-subtraction checks.

## Exact compiled sizes

| Contract | Before bytes | After bytes | Delta | Headroom to 4096 |
|---|---:|---:|---:|---:|
| `v15_zk_solvency_vault.es` | 1731 | 1748 | +17 | 2348 |
| `v16_dark_pool_clearing_bank.es` | 2799 | 2818 | +19 | 1278 |
| `v17_btc_spv_batch_dark_bank.es` | 3465 | 3484 | +19 | 612 |

All 19 contracts compile. V15/V16/V17 remain below `MaxPropositionBytes = 4096`. V16/V17 retain `reconstruct24` compression. The other contract sources, including V14 and V18, are unchanged. Manifest entries bind the exact sources and serialized trees, with matching package copies.

## VM proof counts

The original receipt counters remain versioned separately. New control and opaque-blinding cases are additive under `recovery`.

| Version | Existing positive / negative | Recovery positive / negative | All passed / total | All positive / negative |
|---|---:|---:|---:|---:|
| V15 | 7 / 10 | 18 / 47 | 82 / 82 | 25 / 57 |
| V16 | 6 / 16 | 17 / 44 | 83 / 83 | 23 / 60 |
| V17 | 12 / 21 | 17 / 45 | 95 / 95 | 29 / 66 |
| V18, unchanged | 12 / 19 | 3 / 7 | 41 / 41 | 15 / 26 |
| Total | 37 / 66 | 55 / 143 | 301 / 301 | 92 / 209 |

All original V15 **69/69**, V16 **75/75**, V17 **87/87**, and **169/169** escape-hatch cases are retained. The recovery/control collection adds 29 cases, giving **198/198** exact AST/cost replays: V15 **65/65**, V16 **61/61**, V17 **62/62**, and unchanged V18 **10/10**. V18's existing non-recovery counters above are preserved from its checked-in receipt; this task replays only its recovery cases.

Recovery positives comprise 45 unilateral reductions, three authenticated issuance reductions, and seven zero-active cold-control reductions. Recovery negatives comprise 140 literal-false reductions and three unchanged V18 bilateral fallbacks. Counts describe input-script reductions, not distinct signed transactions or network inclusion.

## Exact recovery JIT costs

These per-input `/script/executeWithContext` costs exclude signature verification and extra P2PK funding inputs.

| Version | Bank at grace / unknown r_liab | Bill at grace / unknown r_liab | Bank early | Bill early | Bank with fee input | Bank without change | Issuance |
|---|---:|---:|---:|---:|---:|---:|---:|
| V15 | 837 | 552 | 588 | 326 | 867 | 812 | 1952 |
| V16 | 930 | 553 | 669 | 326 | 959 | 905 | 1300 |
| V17 | 910 | 440 | 646 | 200 | 939 | 885 | 1365 |

V18's unchanged creditor redemption costs 335 at/after maturity and 355 with a creditor fee input. Its bilateral fallbacks cost 357 (early), 364 (redirected), and 389 (underpaid).

## Reproduce

Run in PowerShell from this worktree:

```powershell
$env:VALUN_ERGO_API_PORT='19150'
$env:VALUN_ERGO_P2P_PORT='19151'
uv run --no-project --python 3.12 --with cryptography==44.0.2 python contracts/compile_contracts_ergo6.py
$harnesses = @('verify_v15_zk_privacy_vm.py', 'verify_v16_dark_bank_vm.py', 'verify_v17_batch_btc_vm.py')
foreach ($harness in $harnesses) {
  uv run --no-project --python 3.12 --with cryptography==44.0.2 python (Join-Path contracts $harness)
  if ($LASTEXITCODE -ne 0) { throw "VM harness failed: $harness" }
  uv run --no-project --python 3.12 --with cryptography==44.0.2 python (Join-Path contracts $harness) --replay-recovery
  if ($LASTEXITCODE -ne 0) { throw "Receipt replay failed: $harness" }
}
uv run --no-project --python 3.12 --with cryptography==44.0.2 python contracts/verify_v18_cycle_netting_vm.py --replay-recovery
uv run --no-project --python 3.12 --with cryptography==44.0.2 --with pytest --with networkx --with numpy python -m pytest -q tests/test_escape_hatch_l1.py tests/test_v15_zk_privacy.py
```

Pytest validation: pending receipt persistence; 129 tests collected (124 escape-hatch tests and five V15 regression tests).

## Remaining liveness limits & `bankHotPk` vs `ownerColdPk` blast radius (RC2)

- **No 0-block hot-key drain (`V095-CRIT-01`):** V15 Action 3, V16 Action 0, and V17 Action 0 enforce `R8.size == 32 && HEIGHT < maturity <= 2147481487L` on every minted bill. Because Action 7 requires `maturity <= HEIGHT - 2160L`, no newly issued bill can claim reserves in 0 blocks or trigger a 32-bit `maturity + 2160` overflow.
- **Non-custodial `ownerColdPk` Action 8 hot-key rotation / pause:** While Action 2 cold custody stays strictly locked whenever `activeBills != 0L`, `ownerColdPk` can execute Action 8 at any `activeBills >= 0L` to rotate `bankHotPk` to a fresh compressed secp256k1 pubkey (or set `bankHotPk = ownerColdPk` to pause hot underwriting immediately). Action 8 verifies valid secp256k1 point encoding (`decodePoint(nh).getEncoded == nh`, preventing bricked vault boxes) and preserves every reserve nanoERG (`out.value >= SELF.value`), singleton NFT, `billAuth` pool, `R5` counters, `R6` liabilities, `R7` pins, and `R8` treasury/book digest — leaving honest bearers' Action 7 exits unblocked.
- **Residual hot-key trust boundary:** Any bill already minted and signed by a compromised `bankHotPk` *prior* to Action 8 rotation remains eligible for Action 7 claim (`<= (2^24 - 1) * 100,000 nanoERG` per bill in V16/V17) once `maturity + 2,160` blocks pass. Treasury reserves beyond the bounded operating float should therefore stay outside the hot-underwriting vault.
- **Tokenized V15 Action 1 (`V095-MED-02`):** V15 Action 1 accepts both legacy (3-long `R5`, 1 token) and tokenized (4-long `R5`, 2 tokens) vault layouts while enforcing full register/token preservation and solvency coverage.
- **Competing exits & V18:** Recovery requires the current vault UTXO, accepted vault/auth token IDs, the bearer secret and bill opening, sufficient fee funding, and reserves remaining above the floor. Competing exits from an underfunded shared vault depend on available reserves. V18 `verify_v18_creditor_cover` accepts both legacy 32-byte and dual 64-byte `R8` (`debtorReturn32 || creditorDefault32`). These updated bytes apply to newly created or explicitly migrated UTXOs.
