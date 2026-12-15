# Valun Ergo `6.0.8` Minimal Reviewer Proof Pack (`V03R` + `V03C`)

Reviewer entry point for Ergo, Basis (`BetterMoneyLabs/basis-tracker`), and Celaut (`celaut-project/nodo#711` / `#265`) engineers. VM costs below were measured locally on offline `ergo-6.0.8.jar` (`/script/p2sAddress` + `/script/executeWithContext`); public Ergo Testnet transactions and independent public-node confirmations are documented separately in `contracts/ERGO_TESTNET_LIVE_PROOFS.json`.

## 1. Upstream `basis.es` vs. `v03r_anti_omission_reserve.es` (`+105` Bytes)

| Ergo `6.0.8` Sigma VM Check | Upstream `basis.es` | Valun `v03r_anti_omission_reserve.es` |
|---|---:|---:|
| Compiled ErgoTree Size | `764 B` (requires `treeVersion=3`) | **`869 B`** (`treeVersion=1`, `K=16` max box `1,917 B <= 3,072 B`) |
| Fast path (`HEIGHT < M + 2160`, real Scorex AVL+ proof) | Supported | **`ProveDlog(creditor)` at `cost = 774`** |
| Emergency exit (`HEIGHT >= M + 2160`) if tracker **omits debt key** | **TRAPPED** (`trackerTree.get` throws) | **`ProveDlog(creditor)` at `cost = 712`** (`dataBoxes = []`) |
| Emergency exit (`HEIGHT >= M + 2160`) if tracker **vanishes** | **TRAPPED** (`Index 0 out of bounds`) | **`ProveDlog(creditor)` at `cost = 712`** (`dataBoxes = []`) |
| Atomic cooperative multilateral clearing `clear(i, x)` (`0` ERG moved) | Missing (`basis.es:75` "future work") | **`CAND(issuer, creditor)` at `cost = 332`** |
| 3-input atomic cycle clearing tx (`A->B, B->C, C->A` in 1 tx) | Missing | **`3/3` inputs verified, total `cost = 1,092`** (`364` each) |
| Signed 64-bit `Long.MaxValue` overflow attack on `clear(i, x)` | N/A | **Rejected (`TrivialProp(False)`, `cost = 316`)** |

## 2. Celaut `#711` / `#265` Prepaid Channel (`v03c_prepaid_channel.es`, `310 B`)

- Fixes EIP-4 `boxId == tokenId` aliasing via 33-byte typed `ChannelRef33` (`0x04 || SELF.id`).
- Fixes third-party stale-voucher griefing via mandatory `proveDlog(payee)` on voucher claim (`cost = 469`, tampered 1-byte Schnorr sig rejected at `cost = 432`, post-expiry payer refund at `cost = 45`).
- `20 / 20` deterministic cross-adapter & rational MU metering golden vectors live in `integrations/celaut/celaut_265_711_golden_vectors.json`.

## 3. Reproduce the VM Checks and Test Vectors

Requires Python 3.12+ (zero external runtime dependencies). The two local VM scripts also require Java + `ergo-6.0.8.jar` (update `ERGO_JAR` / `UPSTREAM_BASIS_ES` paths for your local checkout):

```bash
# 1. Live 14/14 Ergo 6.0.8 Sigma VM proofs (V03C, V03R fast+direct+3-input clearing+overflow, V09, V19)
python contracts/verify_ergo6_vm.py

# 2. Live Ergo 6.0.8 side-by-side comparison vs upstream basis.es
python contracts/prove_basis_vs_v03r_ergo6.py

# 3. Verify all 20/20 Celaut #265/#711 golden vectors (read-only)
python integrations/celaut/export_golden_vectors.py --verify-only
```

### Exact Artifacts
- `contracts/v03r_anti_omission_reserve.es` (`869 B` ErgoTree)
- `contracts/v03c_prepaid_channel.es` (`310 B` ErgoTree)
- `contracts/COMPILED_MANIFEST.json` (`19` compiled Ergo `6.0.8` covenants)
- `contracts/VM_EXECUTION_BENCHMARKS.json` (`14/14` base VM proofs, including `5` base adversarial rejections)
- `contracts/V12_BANK_VM_PROOFS.json` .. `contracts/V18_CYCLE_NETTING_VM_PROOFS.json` (`181/181` total unmodified Ergo `6.0.8` Sigma VM proofs across all 9 suites; `103` recorded V12–V18 hostile rejections break down transparently as **`101` explicit `TrivialProp(False)` script rejections + `1` additional signature gate (`V13` creditor sig) + `1` HTTP 400 parse/decode rejection (`V14` malformed pubkey)**, excluding the `5` base `VM_EXECUTION_BENCHMARKS.json` rejections)
- `contracts/ERGO_TESTNET_LIVE_PROOFS.json` (**16 mined public Ergo Testnet transactions** confirmed at heights `695,084–695,087` + `5` adversarial rejections, independently cross-verified `16/16` on public Ergo `6.1.3` peer `http://176.9.15.237:9052`)
- `contracts/ERGO6_CHAIN_PROOFS.json` (`16` mined Ergo `6.0.8` devnet transactions + `5` adversarial rejections with real `56 B / 88 B` Sigma proofs)
- `contracts/BASIS_VS_V03R_VM_PROOF.json`
- `scripts/run_ergo6_chain_proofs.py` (reproducible Ergo `6.0.8` devnet/testnet full-chain runner, zero external Python deps)
- `valun_core/avl.py` (pure-stdlib Scorex `SerializedAdProof` binary generator verified by Ergo `6.0.8`)
- `integrations/celaut/celaut_265_711_golden_vectors.json` (`20/20` golden vectors)
