# V18 cycle size and verification costs

Run `python contracts/verify_v18_cycle_netting_vm.py` from a checkout containing
`ca85eb735be7fcf8360fa751dbbf2fe38c77bc35`. Use Python 3.12 and Java 21.
The driver reads the unmodified `C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar`.
The loopback API and peer ports default to 19160 and 19161. Override them with
`VALUN_ERGO_API_PORT` and `VALUN_ERGO_P2P_PORT`.

The Python harness compiles ErgoScript through the jar's P2S endpoint and reads
back the serialized tree. It also compiles [V18Signed.scala](V18Signed.scala)
using Scala 2.12.20. For offline runs, set `VALUN_SCALA_DIR` to a directory with
`scala-compiler.jar`, `scala-library.jar` and `scala-reflect.jar`. Otherwise it
fetches those three artifacts from Maven Central into the temporary work
directory. Both paths check SHA-256. The runtime classpath contains just the
test driver classes and the node jar.

## Reading the receipt

[V18_CYCLE_NETTING_VM_PROOFS.json](V18_CYCLE_NETTING_VM_PROOFS.json) keeps the
31 original cases in the published v0.9.4 count. The upper-bound rejection now
uses K=17. The benchmark separately reruns the old K=9 rejection against its
original tree and validates a nine-party wipeout on the new tree.
`scaling` adds 28 positive input reductions and six negative reductions.
`hardening` adds 20 reductions (seven positive, 13 negative) for the minimum
delta floor and dual R8 recovery. `combined_vm` counts all three groups:
85/85 cases, with 47 positive and 38 negative outcomes. The separate recovery
receipt has 10/10 cases (three positive, seven negative) and supports exact
AST/cost replay with `--replay-recovery`.
Two further tests in `benchmark.prover_rejections`
check statements that still reduce to nontrivial Sigma propositions. The
driver signs the honest proposition over the same message, checks the
signature, and requires rejection under the altered proposition.
`benchmark.consent_checks` verifies the correct creditor, rejects missing and
wrong creditor witnesses, and rejects an empty proof for every input at K=4
and K=16, including extinguished obligations.

Each profile lists the leader, followers in order, then a P2PK fee sponsor.
`cycle_jit` sums reduction costs for only the K covenant inputs.
`verified_costs` includes cryptographic verification per input. The complete
`stateful_cost` also includes transaction and token overhead.
`transaction_bytes` measures signed wire bytes after building one shared
transaction with every extension present. The driver parses those bytes,
checks the signing message, runs stateless validation, verifies every input,
and runs stateful validation against the supplied synthetic boxes.

The local state is the jar's empty upcoming block at height 1 with block
version 4 for Sigma v6 and launch limits of 1,000,000 cost and 524,288 bytes.
The jar's mainnet configuration sets 4,900,000 cost and 98,304 bytes for
transaction relay. These are local configuration measurements. No live chain
parameters, admission, inclusion or wallet activity are asserted.

| Version 1 cycle | Survivors | Cycle JIT | Cycle proof bytes | Signed bytes | Stateful cost |
|---|---:|---:|---:|---:|---:|
| Original K=4 | 2 | 9,391 | 17,072 | 29,324 | 186,096 |
| New K=4 | 2 | 9,222 | 17,248 | 28,077 | 187,523 |
| Original K=8 | 6 | 23,600 | 39,824 | 71,340 | 415,639 |
| New K=8 | 6 | 21,549 | 40,128 | 67,513 | 416,784 |
| New K=12 | 6 | 27,011 | 40,480 | 68,385 | 434,236 |
| New K=16 | 8 | 37,531 | 52,096 | 88,507 | 559,218 |
| New K=16 | 9 | 39,614 | 57,728 | 98,228 | 612,537 |
| New K=16 | 10 | 41,695 | 63,360 | 107,949 | 665,854 |
| New K=16 | 16 | 54,189 | 97,152 | 166,275 | 985,764 |

The last two rows exceed relay size despite passing the jar's stateful checks.
The K=12 and K=16 profiles use dual 64-byte R8 registers. Nine survivors leave
only 76 bytes for variation in the measured layout. Actual
return scripts, tokens, funding inputs and change outputs affect size.
The Python transcript has its own proof encoding and cannot establish relay
admission. It omits the one-transaction claim above nine survivors.

## Design decisions

The shipped tree keeps binary Range64 and version 1. A shared helper checks
the exact 64 digits, Horner sum and every binary OR. Each edge consumes one
DLog proof for the difference between input, shared delta and optional residual.
The leader derives those points directly. Variable 3 can be omitted. If present,
the complete vector must equal the derived points. This saves 3 + 33K extension
bytes and retains each edge's individual knowledge requirement. Indexed
lookups check the first occurrence of each debtor and bill prefix. Input shape,
collateral, fee, token burn and action isolation checks remain in the covenant.
Every Action 0 input also requires its own creditor's transaction signature,
including full wipeouts. The delta range proves delta minus the highest
R7(3) floor, starting at the protocol minimum of 1,000. A zero R7(3) selects
that minimum; other values below 1,000 are invalid.

R8 accepts the legacy shared 32-byte destination or the 64-byte concatenation
of debtor return and creditor default destinations. The creditor can claim
the latter destination at maturity. At maturity plus 2,160 blocks, the debtor
can recover to the first destination. Both paths preserve collateral and burn
the authorization token. A shared destination allows either signer after
grace. The legacy format has no unilateral debtor rescue.

The signed K=4 measurements below use the same two surviving obligations.
The leader proves both delta minus the minimum floor and its residual.

| Range encoding | Tree bytes | Leader extension | Surviving follower extension | Follower proof | Cycle JIT | Signed bytes |
|---|---:|---:|---:|---:|---:|---:|
| Binary | 1,761 | 4,272 | 2,122 | 5,688 | 9,222 | 28,077 |
| Base 4 | 1,790 | 2,160 | 1,066 | 6,456 | 8,686 | 27,271 |
| Base 8 | 1,861 | 1,500 | 736 | 9,048 | 9,596 | 34,200 |

Base 8 uses one binary high digit and 21 octal digits. Base 4 saves 2,360
signed bytes at K=16 with eight survivors. It changes the digit format and
increases the serialized proof. Even ten survivors with base 4 would require
at least 11 x (6,432 + 1,056) + 10 x (1,790 + 66 + 33 + 64 + 32) = 102,218
bytes before transaction framing. Binary retains the original range format
and smallest measured tree while reaching the same survivor ceiling.

Version 3 leaves tree and extension sizes unchanged and saves 19 cycle JIT
units at K=4 and 42 at K=8 on the new binary tree. Converting K bounds to
UnsignedBigInt in version 3 gives 1,779 bytes and 9,242 cycle JIT at K=4.
Naming the repeated 64 constant leaves size and cost unchanged. Combining
Horner reconstruction and Sigma conjunction in one fold increases the
version 1 tree to 1,783 bytes and cycle JIT to 9,553.

The jar exposes 118 byte accessors on `sigma.serialization.OpCodes` and seven
on `sigma.data.SigmaPropCodes`. Inspection found no native Bulletproof or
inner-product proof opcode. The latter registry contains DLog, DH tuple,
AND, OR, threshold and the two trivial propositions. The measured range
proofs use native ORs of DLogs.

The separate Python transcript models positive delta conservation. L1 also
requires the floor and transaction consent described above. The transcript's
proof encoding and size flag alone do not establish transaction admission.
Custom API edges return `blind_commitments_only` without aggregate amount
fields. Explicit `disclose_demo_plaintext: true` and default showcase calls
return `public_showcase_demo` with a plaintext disclosure warning.
