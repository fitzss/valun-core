# V18 cycle size and verification costs

Run `python contracts/verify_v18_cycle_netting_vm.py` from a checkout containing
`ca85eb735be7fcf8360fa751dbbf2fe38c77bc35`. Use Python 3.12 and Java 21.
The driver reads the unmodified `C:\Users\fitzd\ergo-mainnet\ergo-6.0.8.jar`.
The loopback API and peer ports default to 19110 and 19111. Override them with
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
`combined_vm` counts both groups. Two further tests in `benchmark.prover_rejections`
check statements that still reduce to nontrivial Sigma propositions. The
driver signs the honest proposition over the same message, checks the
signature, and requires rejection under the altered proposition.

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
| New K=4 | 2 | 8,888 | 17,072 | 27,627 | 185,593 |
| Original K=8 | 6 | 23,600 | 39,824 | 71,340 | 415,639 |
| New K=8 | 6 | 20,919 | 39,824 | 66,387 | 412,958 |
| New K=12 | 6 | 25,992 | 39,952 | 66,843 | 428,429 |
| New K=16 | 8 | 36,098 | 51,392 | 86,451 | 551,401 |
| New K=16 | 9 | 38,163 | 57,048 | 96,027 | 604,700 |
| New K=16 | 10 | 40,235 | 62,704 | 105,603 | 658,006 |
| New K=16 | 16 | 52,655 | 96,640 | 163,059 | 977,830 |

The last two rows exceed relay size despite passing the jar's stateful checks.
Nine survivors leave 2,277 bytes for variation in the measured layout. Actual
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

The signed K=4 measurements below use the same two surviving obligations.
The leader proves both delta minus one and its residual.

| Range encoding | Tree bytes | Leader extension | Surviving follower extension | Follower proof | Cycle JIT | Signed bytes |
|---|---:|---:|---:|---:|---:|---:|
| Binary | 1,624 | 4,272 | 2,122 | 5,656 | 8,888 | 27,627 |
| Base 4 | 1,653 | 2,160 | 1,066 | 6,424 | 8,351 | 26,821 |
| Base 8 | 1,724 | 1,500 | 736 | 9,016 | 9,266 | 33,750 |

Base 8 uses one binary high digit and 21 octal digits. Base 4 saves 2,360
signed bytes at K=16 with eight survivors. It changes the digit format and
increases the serialized proof. Even ten survivors with base 4 would require
at least 11 x (6,400 + 1,056) + 10 x (1,653 + 66 + 33 + 64 + 32) = 100,496
bytes before transaction framing. Binary retains the original range format
and smallest measured tree while reaching the same survivor ceiling.

Version 3 leaves tree and extension sizes unchanged and saves 24 cycle JIT
units at K=4 and 50 at K=8 on the new binary tree. Converting K bounds to
UnsignedBigInt in version 3 gives 1,642 bytes and 8,902 cycle JIT at K=4.
Naming the repeated 64 constant leaves size and cost unchanged. Combining
Horner reconstruction and Sigma conjunction in one fold increases the
version 1 tree to 1,646 bytes and cycle JIT to 9,219.

The jar exposes 118 byte accessors on `sigma.serialization.OpCodes` and seven
on `sigma.data.SigmaPropCodes`. Inspection found no native Bulletproof or
inner-product proof opcode. The latter registry contains DLog, DH tuple,
AND, OR, threshold and the two trivial propositions. The measured range
proofs use native ORs of DLogs.

V16 and V17 share a 24-digit reconstruction helper across issuance and both
split children. V16 falls from 2,334 to 2,258 tree bytes and V17 from 2,976
to 2,894. Issuance and split JIT change from 1,292/2,230 to 1,298/2,238
and from 2,108/2,205 to 2,115/2,213 respectively. Their 24-bit units,
commitment layouts and required proof branches are unchanged.
All three script hashes change. Existing boxes retain their original scripts.
