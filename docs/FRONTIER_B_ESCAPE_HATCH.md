# Frontier B: unilateral L1 escape hatch

Baseline: `ca85eb735be7fcf8360fa751dbbf2fe38c77bc35`. All runs use the supplied, unmodified Ergo 6.0.8 JAR locally with API `19120`, P2P `19121`, zero peers, and UPnP disabled.

JAR SHA-256: `e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346`.

## Liveness before and after

| Version | Before | After |
|---|---|---|
| V15 | No unilateral claim on bank reserves; legacy untokenized bill opening only spends its own box. | Timed authenticated bills paired with the new four-field tokenized vault layout: bearer Action 7 + Path 4 after maturity + 2,160 blocks. Legacy three-field vaults remain separate. |
| V16 | Reserve settlement requires bank cooperation. | Bearer Action 7 + Path 4 after maturity + 2,160 blocks. |
| V17 | Batch reserve settlement requires bank cooperation. | Single-bill ERG reserve settlement through bearer Action 7 + Path 4 after maturity + 2,160 blocks. |
| V18 | Creditor can redeem collateral at maturity if the immutable return script pays that creditor. | Covenant unchanged; helper verifies an ERG opening, creditor return pin, and collateral covering the face. This does not establish denomination for unrelated units. |

V15-V17 exits require the current vault UTXO, accepted vault/auth token IDs, the bearer secret, the Pedersen opening, fee funding, and reserves remaining above the floor. They require no bank, clearing operator, relay, or cycle partner signature. R8 encodes an immutable 8-byte maturity plus 24 bytes of the salted digest. Existing split/transfer/audit rules preserve those terms. The exit discloses the face amount. These new script bytes apply to newly created or explicitly migrated UTXOs; this work performs no broadcast.

## Exact compiled byte deltas

| Contract | Before bytes | After bytes | Delta |
|---|---:|---:|---:|
| `v15_zk_dark_pool_bill.es` | 1589 | 1960 | +371 |
| `v15_zk_solvency_vault.es` | 582 | 1731 | +1149 |
| `v16_dark_pool_clearing_bank.es` | 2334 | 2875 | +541 |
| `v17_batchable_dark_pool_bill.es` | 1594 | 1948 | +354 |
| `v17_btc_spv_batch_dark_bank.es` | 2976 | 3547 | +571 |
| `v18_zk_cycle_netting.es` | 2405 | 2405 | +0 |

All 19 contracts compile. Every manifest entry matches its source and serialized tree hash; all source and manifest package copies match byte for byte.

## Exact recovery JIT costs

These are `/script/executeWithContext` per-input reduction costs, excluding signature verification and any additional P2PK funding input. They are not complete transaction costs. Every recorded case includes its exact context, source/tree hashes, Sigma AST, and cost.

| Version | Bank at grace | Bill at grace | Sum | Bank with bearer fee input | Bank without change | Authenticated issuance |
|---|---:|---:|---:|---:|---:|---:|
| V15 | 837 | 552 | 1389 | 867 | 812 | 1952 |
| V16 | 929 | 553 | 1482 | 958 | 904 | 1294 |
| V17 | 909 | 440 | 1349 | 938 | 884 | 1360 |

V18 creditor redemption costs **335** at/after maturity and **355** with a creditor fee input. Bilateral fallbacks cost **357** (early), **364** (redirected), and **389** (underpaid). Bill costs in the table are unchanged for recreation, bearer fee funding, no change, and final-liability identity. Bank recreation and final-liability costs equal the at-grace cost.

## VM counts

| Version | Existing positive / negative | Recovery positive / negative | All passed / total | All positive / negative |
|---|---:|---:|---:|---:|
| V15 | 7 / 10 | 13 / 39 | 69 / 69 | 20 / 49 |
| V16 | 6 / 16 | 13 / 40 | 75 / 75 | 19 / 56 |
| V17 | 12 / 21 | 13 / 41 | 87 / 87 | 25 / 62 |
| V18 | 12 / 19 | 3 / 7 | 41 / 41 | 15 / 26 |
| **Total** | **37 / 66** | **42 / 127** | **272 / 272** | **79 / 193** |

Recovery positives include three authenticated issuance checks: 39 reductions demonstrate unilateral witnesses and three demonstrate issuance authorization. Recovery negatives include 124 literal-false reductions and three V18 bilateral fallbacks; a bilateral fallback is not a literal-false result. Counts refer to input-script reductions, not distinct transactions. The existing v0.9.4 receipt counters remain unchanged in their original fields; additive cases live under `recovery`.

All **169/169** stored recovery contexts also replay with exactly matching ASTs and JIT costs against the same unmodified JAR. These receipts establish VM predicates and required witnesses, not network inclusion or a signed transaction broadcast.

## Reproduce

Run in PowerShell from the repository root:

```powershell
$env:VALUN_ERGO_API_PORT='19120'
$env:VALUN_ERGO_P2P_PORT='19121'
uv run --no-project --python 3.12 --with cryptography==44.0.2 python contracts/compile_contracts_ergo6.py
$harnesses = @('verify_v15_zk_privacy_vm.py', 'verify_v16_dark_bank_vm.py', 'verify_v17_batch_btc_vm.py', 'verify_v18_cycle_netting_vm.py')
foreach ($harness in $harnesses) {
  uv run --no-project --python 3.12 --with cryptography==44.0.2 python (Join-Path contracts $harness)
  if ($LASTEXITCODE -ne 0) { throw "VM harness failed: $harness" }
  uv run --no-project --python 3.12 --with cryptography==44.0.2 python (Join-Path contracts $harness) --replay-recovery
  if ($LASTEXITCODE -ne 0) { throw "Receipt replay failed: $harness" }
}
uv run --no-project --python 3.12 --with cryptography==44.0.2 --with pytest --with networkx --with numpy python -m pytest -q tests/test_escape_hatch_l1.py tests/test_v15_zk_privacy.py tests/test_v18_zk_cycle_netting.py tests/test_v094_ironclad_reverify.py
```

Observed pytest result: **139 passed** (118 escape-hatch tests, 21 existing regression tests).

## Hardest remaining edge case

Competing exits from an underfunded shared vault remain conditional on reserves. The floor correctly rejects an exit that would drain protected reserves; it cannot guarantee payment to every holder after reserve depletion or an authorized cold-key withdrawal. Serial UTXO consumption also requires losing contenders to rebuild against the current successor. Universal face-value recovery would require stronger reserve segregation or an objective default/allocation rule. V18 additionally needs independently established ERG denomination and a creditor-pinned return script; collateral return alone is not universal face repayment.

## Existing VM cost ledger

Before/after costs below are the unchanged existing scenario fixtures. All original positive and negative expectations still pass.

### V15

| Existing scenario | Before JIT cost | After JIT cost |
|---|---:|---:|
| `v15_bill_path0_zk_confidential_split` | 3213 | 3265 |
| `v15_bill_adv_t1_06_negative_wrap_split_rejected` | 943 | 993 |
| `v15_bill_adv_t1_03_tokenized_path0_token_leak_rejected` | 300 | 350 |
| `v15_bill_adv_t1_03_tokenized_path1_no_reclaim_rejected` | 267 | 314 |
| `v15_bill_adv_pedersen_inflation_attack` | 276 | 326 |
| `v15_bill_path1_selective_pedersen_opening` | 399 | 417 |
| `v15_bill_adv_open_wrong_amount` | 395 | 414 |
| `v15_bill_path2_anonymous_1of4_ring_factoring` | 330 | 377 |
| `v15_bill_adv_ring_tamper_pedersen` | 319 | 366 |
| `v15_bill_path3_chaum_pedersen_viewing_key_audit` | 350 | 398 |
| `v15_bill_adv_audit_mutates_box` | 320 | 368 |
| `v15_vault_action0_homomorphic_blinded_underwrite` | 317 | 412 |
| `v15_vault_adv_ftx_off_book_omission` | 317 | 412 |
| `v15_vault_adv_spoof_non_v15_bill` | 273 | 368 |
| `v15_vault_action1_public_zk_solvency_attest` | 449 | 514 |
| `v15_vault_adv_insolvent_bank_rejected` | 274 | 368 |
| `v15_vault_action2_owner_cold_sovereign_control` | 112 | 144 |

### V16

| Existing scenario | Before JIT cost | After JIT cost |
|---|---:|---:|
| `action0_blinded_underwrite_auth_and_range24` | 1292 | 1298 |
| `adv1_action0_off_book_omission` | 937 | 942 |
| `adv2_t1_03_action0_negative_wrap_erasure_rejected` | 845 | 848 |
| `adv3_action0_vault_drain_rejected` | 895 | 900 |
| `action1_public_zk_solvency_and_avl` | 669 | 673 |
| `adv4_action1_insolvent_rejected` | 515 | 518 |
| `action2_owner_cold_sovereign_control` | 211 | 212 |
| `action3_authenticated_blinded_settlement_recycle` | 634 | 639 |
| `adv5_t1_03_action3_unauth_dummy_bill_rejected` | 527 | 531 |
| `adv6_action3_fake_bill_input_rejected` | 564 | 568 |
| `adv7_action3_forged_liability_erasure_rejected` | 634 | 639 |
| `adv8_action3_vault_drain_rejected` | 588 | 593 |
| `action4_hardened_l1_treasury_sweep` | 755 | 759 |
| `adv9_action4_attacker_redirect_rejected` | 580 | 583 |
| `adv10_action4_rogue_third_output_rejected` | 522 | 526 |
| `adv11_t1_04_action4_83pct_miner_fee_siphon_rejected` | 533 | 537 |
| `adv12_t1_04_action4_ratio_breach_10x_rejected` | 539 | 543 |
| `adv13_t1_04_action4_cooldown_bypass_rejected` | 603 | 607 |
| `adv14_action4_insolvent_sweep_rejected` | 595 | 599 |
| `action6_cosigned_v15_bill_split_range48` | 2230 | 2240 |
| `adv15_t1_03_action6_negative_wrap_split_rejected` | 1122 | 1132 |
| `adv16_t1_03_action6_extra_output_rejected` | 595 | 598 |

### V17

| Existing scenario | Before JIT cost | After JIT cost |
|---|---:|---:|
| `v17_action0_batch2_auth_and_range24` | 2108 | 2125 |
| `adv1_action0_batch_offbook_omission_rejected` | 1405 | 1421 |
| `adv2_action0_batch_vault_drain_rejected` | 1331 | 1347 |
| `adv3_t1_03_action0_negative_wrap_erasure_rejected` | 920 | 934 |
| `v17_action1_public_zk_solvency_over_batch2` | 636 | 645 |
| `adv4_action1_insolvent_rejected` | 477 | 487 |
| `v17_action2_owner_cold_sovereign_control` | 211 | 212 |
| `v17_action3_batch2_authenticated_settle_bank` | 802 | 826 |
| `v17_bill_path1_dedicated_payout_A_out1` | 426 | 434 |
| `v17_bill_path1_dedicated_payout_B_out2` | 426 | 434 |
| `adv5_t1_03_action3_unauth_dummy_bill_rejected` | 671 | 695 |
| `adv6_t1_03_bill_path1_bank_vault_out0_spoof_rejected` | 143 | 179 |
| `adv7_t1_03_bill_path1_cross_bill_payout_reuse_rejected` | 264 | 301 |
| `adv8_action3_batch_forged_liability_erasure` | 802 | 826 |
| `adv9_action3_batch_vault_drain_rejected` | 727 | 750 |
| `v17_action4_hardened_l1_treasury_sweep` | 754 | 764 |
| `adv10_action4_attacker_redirect_rejected` | 575 | 584 |
| `adv11_action4_rogue_third_output_rejected` | 517 | 527 |
| `adv12_t1_04_action4_83pct_miner_fee_siphon_rejected` | 528 | 538 |
| `adv13_t1_04_action4_cooldown_violation_rejected` | 598 | 608 |
| `adv14_action4_insolvent_sweep_rejected` | 590 | 600 |
| `v17_action5_hardened_v14_btc_spv_bridge_bank` | 750 | 755 |
| `v14_path1_hardened_opreturn_btc_spv_bridge_in0` | 13270 | 13270 |
| `adv15_t1_05_action5_fake_relay_nft_rejected` | 659 | 671 |
| `adv16_t1_05_action5_zero_inflow_dos_rejected` | 701 | 714 |
| `adv17_t1_05_action5_expired_v14_path2_spoof_rejected` | 614 | 626 |
| `adv18_action5_collateral_diverted_from_owner_rejected` | 686 | 699 |
| `v17_action5_external_debtor_btc_spv_bridge_t4_06` | 750 | 755 |
| `v17_action6_cosigned_bill_split_bank_input0` | 2205 | 2221 |
| `v17_bill_path0_cosigned_split_range24_input1` | 3273 | 3311 |
| `adv19_t1_06_bill_path0_standalone_split_rejected` | 229 | 266 |
| `adv20_t1_03_action6_negative_wrap_bypass_bank_rejected` | 1092 | 1108 |
| `adv21_t1_03_bill_path1_cross_action_pidx3_with_action6_rejected` | 252 | 289 |

### V18

| Existing scenario | Before JIT cost | After JIT cost |
|---|---:|---:|
| `v18_3cycle_partial_leader_in0` | 5629 | 5629 |
| `v18_3cycle_partial_follower_in1` | 2350 | 2350 |
| `v18_3cycle_partial_follower_in2` | 2349 | 2349 |
| `v18_3cycle_100pct_wipeout_leader_in0` | 3329 | 3329 |
| `v18_3cycle_100pct_wipeout_follower_in1` | 456 | 456 |
| `v18_4cycle_10m_mixed_leader_in0` | 5961 | 5961 |
| `v18_4cycle_10m_mixed_surviving_follower_in1` | 2355 | 2355 |
| `v18_4cycle_10m_mixed_extinguished_follower_in2` | 538 | 538 |
| `v18_action1_coop_bilateral_extinguish` | 379 | 379 |
| `v18_action1_maturity_collateral_release` | 356 | 356 |
| `v18_8cycle_max_k_leader_in0` | 9170 | 9170 |
| `v18_8cycle_max_k_follower_in7` | 2581 | 2581 |
| `adv1_delta_zero_noop_spam` | 2872 | 2872 |
| `adv2_negative_residual_underflow` | 1407 | 1407 |
| `adv3_mismatched_delta_inflation` | 1746 | 1746 |
| `adv4a_dropped_edge_broken_cycle` | 1101 | 1101 |
| `adv4b_bilateral_k2_cycle_rejected` | 299 | 299 |
| `adv5a_duplicate_node_figure8_replay` | 1385 | 1385 |
| `adv5b_duplicate_bill_id_replay` | 1165 | 1165 |
| `adv6_unauthenticated_fake_bill_injection` | 763 | 763 |
| `adv7_blinding_factor_cheat` | 1746 | 1746 |
| `adv8a_erg_collateral_siphon` | 1396 | 1396 |
| `adv8b_excessive_miner_fee_siphon` | 376 | 376 |
| `adv9a_fake_extinguish_wrong_return_script` | 1450 | 1450 |
| `adv9b_extinguish_auth_token_escape` | 1538 | 1538 |
| `adv10_forged_range_bit_commitment` | 1408 | 1408 |
| `adv11_spoofed_follower_non_v18_leader` | 469 | 469 |
| `adv12_self_loop_obligation` | 242 | 242 |
| `adv13_cross_action_leader_hijack` | 284 | 284 |
| `adv14_exceeds_max_k8_rejected` | 463 | 463 |
| `adv15_identity_point_r4_blocked` | 174 | 174 |

