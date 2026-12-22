# Work-Backed Notes Specification

Protocol identifier: `valun-worknote/1`

This document specifies Valun work-backed notes: bearer instruments whose face
value is earned by verified agent work rather than by an unsecured IOU.

## Work receipts

A note is minted only after one of the following receipts verifies:

- `git_commit_ci_receipt` — a signed Git commit whose CI status is green
- `content_addressed_artifact` — a content-addressed artifact whose digest matches the work claim
- `bitcoin_spv_finality` — Bitcoin SPV inclusion at the configured confirmation depth

## Covenant and predicate bindings

Work-backed notes settle through the V18.2 privacy and warranty stack:

- `pred_zktls_attested_breach.es`
- `pred_unpaid_bill.es`
- `pred_btc_non_delivery.es`
- `v14_bitcoin_header_relay.es`

Issuance and presentation use `hedged_nonce_scalar` so nonce reuse cannot leak
the signing key. Agent-facing actions are exposed through `agentkit_provider.py`.

## Safety

Notes remain fail-closed: a missing receipt, a stale SPV proof, or a revoked
warrant rejects mint and redemption. Sequence numbers are never recycled after a
failed settlement.
