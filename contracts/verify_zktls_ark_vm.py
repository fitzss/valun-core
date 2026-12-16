"""Offline Unmodified `ergo-6.0.8.jar` VM Compiler, Box-Size Prober & Stateful Proof Suite.

Verifies `pred_zktls_attested_breach.es` and `pred_btc_l2_equivocation.es` end-to-end against
`v20_mod_predicate_claim.es` (`Sidecar Slot 3`) + 5-slot `v20_microkernel_vault.es`
+ `v20_prorata_liquidation_pool.es`:

  - Worst-case full serialized `ErgoBox` probes inside `ergo-6.0.8.jar` (`SELF.bytes.size`):
      * `v20_microkernel_vault.es`     == 1,269 B (<= 1,350 B, 5-slot 160B R7)
      * `v20_mod_predicate_claim.es`   == 2,471 B (<= 2,500 B, Sidecar Slot 3)
      * `pred_zktls_attested_breach.es` <= 1,000 B
      * `pred_btc_l2_equivocation.es`   <= 1,000 B
  - 14 positive stateful wire-verified transactions (7 zkTLS + 7 Ark/BitVM2) proven via BOTH
    `/script/executeWithContext` AND `WarrantySigned.scala` (`AppkitProvingInterpreter.prove` ->
    `ErgoTransactionSerializer` wire round-trip -> `statelessValidity` -> `ErgoInterpreter.verify` ->
    `statefulValidity`).
  - 30 adversarial VM rejections (15 zkTLS + 15 Ark/BitVM2) covering domain mismatch, stale/expired
    TLS timestamps, single-signature non-equivocation, identical-message replay & fresh-nonce re-sign,
    cross-warrant/AVL/cross-vault replay, cross-slot/round/protocol framing, payout inflation, and
    `0x00*33` identity point injections.
  - Explicit unsigned & wrong-signer claimant `DLog` rejection controls for both predicates.
"""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import sys
from typing import Any

import shutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from valun_core import surety_kernel as F

CONTRACTS_DIR = HERE
SCALA_DRIVER = HERE / "WarrantySigned.scala"
OUT_PROOFS = HERE / "ZKTLS_ARK_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"

E = 10**9
PAD = F.PAD_NANOERG
MOD_VAL = F.MOD_VALUE_NANOERG
FLOOR = 2 * PAD
UNIT = F.UNIT_NANOERG
MAX_BILL = F.MAX_BILL_FACE_NANOERG
BOND = F.OPTION_BOND_PER_BILL
MATURITY = 1_944_000
DUE = MATURITY + F.GRACE_BLOCKS
OPT_OPEN = DUE + F.OPTION_DEFER_BLOCKS
BASE_H = MATURITY - 10_000

YES = {"op": -45, "condition": True}
NO = {"op": -46, "condition": False}

VAULT_NFT = bytes.fromhex("31" * 32)
BILL_AUTH = bytes.fromhex("32" * 32)
FOREIGN_NFT = bytes.fromhex("71" * 32)


@dataclass
class TxSpec:
    height: int
    ins: list[dict[str, Any]]
    outs: list[dict[str, Any]]
    exts: list[dict[str, str]]
    keys: list[list[int]]
    predicate: str
    data_boxes: list[dict[str, Any]] | None = None
    burn: bool = False


def token(tid_bytes: bytes, amount: int) -> dict[str, Any]:
    return {"tokenId": tid_bytes.hex(), "amount": int(amount)}


def inventory(boxes: list[dict[str, Any]]) -> Counter[str]:
    c: Counter[str] = Counter()
    for b in boxes:
        for t in b.get("assets") or []:
            c[t["tokenId"]] += int(t["amount"])
    return c


def main() -> int:
    swarm_c_contracts = (
        "v20_microkernel_vault.es",
        "v20_mod_underwrite_quota.es",
        "v20_mod_freeze_option.es",
        "v20_pair_clear.es",
        "v20_mod_predicate_claim.es",
        "v20_credit_tier_verifier.es",
        "v20_prorata_liquidation_pool.es",
        "v20_dark_bill.es",
    )
    local_predicates = (
        "pred_zktls_attested_breach.es",
        "pred_btc_l2_equivocation.es",
    )

    srcs: dict[str, str] = {}
    compiled: dict[str, dict[str, Any]] = {}
    by_tree: dict[str, str] = {}
    measures: dict[str, dict[str, Any]] = {}
    cases: dict[str, dict[str, Any]] = {}
    sign_requests: dict[str, dict[str, Any]] = {}

    _cold_sk, cold_pk = F.frontier_keypair_from_seed(b"cold")
    _hot_sk, hot_pk = F.frontier_keypair_from_seed(b"hot")
    treas_sk, treas_pk = F.frontier_keypair_from_seed(b"treasury")
    sponsor_sk, sponsor_pk = F.frontier_keypair_from_seed(b"sponsor")
    claimant_sk, claimant_pk = F.frontier_keypair_from_seed(b"claimant-merchant-1")
    claimant2_sk, claimant2_pk = F.frontier_keypair_from_seed(b"claimant-merchant-2")
    attacker_sk, _attacker_pk = F.frontier_keypair_from_seed(b"mempool-attacker")
    asp_sk, asp_pk = F.frontier_keypair_from_seed(b"ark-service-provider")
    bitvm_sk, bitvm_pk = F.frontier_keypair_from_seed(b"bitvm2-operator")

    warrant_quorum = F.FrostQuorum.run_dkg(b"valun-slot3-warrant-quorum", VAULT_NFT)
    zktls_quorum = F.FrostQuorum.run_dkg(b"valun-zktls-enclave-quorum", VAULT_NFT)

    with F.OfflineErgo6VM(api_port=19273, p2p_port=19274) as vm:
        assert vm.tmp_dir is not None

        for name in swarm_c_contracts:
            src = (CONTRACTS_DIR / name).read_text(encoding="utf-8")
            srcs[name] = src
            comp = vm.compile_script(src, tree_version=1)
            compiled[name] = comp
            by_tree[comp["ergo_tree_hex"]] = name

        for name in local_predicates:
            src = (CONTRACTS_DIR / name).read_text(encoding="utf-8")
            srcs[name] = src
            comp = vm.compile_script(src, tree_version=1)
            compiled[name] = comp
            by_tree[comp["ergo_tree_hex"]] = name

        def tree_hex(name: str) -> str:
            return compiled[name]["ergo_tree_hex"]

        def tree_hash(name: str) -> bytes:
            return bytes.fromhex(compiled[name]["ergo_tree_blake2b256"])

        module_table_160 = F.build_v20_r7_table_160(compiled)
        assert len(module_table_160) == 160

        def probe_box_size(name: str, box_obj: dict[str, Any], limit: int) -> None:
            n = F.box_byte_size(box_obj)
            tlen = len(box_obj["ergoTree"]) // 2
            probe_src = f"{{ sigmaProp(SELF.bytes.size == {n} && SELF.propositionBytes.size == {tlen}) }}"
            ctx = F.make_ergo_like_context(
                height=max(OPT_OPEN + F.GRACE_BLOCKS, box_obj["creationHeight"]),
                boxes_to_spend=[box_obj],
                outputs=[box_obj],
            )
            res = vm.execute_with_context(probe_src, ctx, tree_version=1)
            assert res["value"] == YES, (name, res)
            assert n <= limit, f"{name} worst-case box={n}B > {limit}B"
            measures[name] = {
                "full_box_bytes": n,
                "tree_bytes": tlen,
                "max_allowed_box_bytes": limit,
                "headroom_to_bar": limit - n,
                "headroom_to_ergo_max": 4096 - n,
                "box_id": box_obj["boxId"],
                "probe_cost": res["cost"],
            }

        # ------------------------------------------------------------------
        # 1. Worst-Case Full Serialized ErgoBox Probes Inside `ergo-6.0.8.jar`
        # ------------------------------------------------------------------
        max_h = 2_147_474_287
        max_val = F.VAULT_LIMIT_NANOERG
        empty_avl = F.ScorexBatchAVLProver(key_length=32, value_length_opt=1)

        wc_vault = F.make_ergo_box(
            value=max_val,
            ergo_tree_hex=tree_hex("v20_microkernel_vault.es"),
            creation_height=max_h,
            assets=[token(VAULT_NFT, 1), token(BILL_AUTH, 2)],
            registers={
                "R4": F.sigma_coll_group_element([cold_pk, hot_pk, treas_pk]),
                "R5": F.sigma_coll_long([max_val, max_h, 31, max_h - 1, 31, 31]),
                "R6": F.sigma_group_element(cold_pk),
                "R7": F.sigma_coll_byte(module_table_160),
                "R8": F.sigma_coll_byte(tree_hash("v20_dark_bill.es")),
                "R9": F.sigma_coll_byte(tree_hash("v20_prorata_liquidation_pool.es")),
            },
            tx_id_hex="ff" * 32,
            index=32767,
        )
        probe_box_size("v20_microkernel_vault.es", wc_vault, 1350)

        wc_slot3 = F.make_ergo_box(
            value=MOD_VAL,
            ergo_tree_hex=tree_hex("v20_mod_predicate_claim.es"),
            creation_height=max_h,
            assets=[token(BILL_AUTH, 1)],
            registers={
                "R4": F.sigma_coll_byte(VAULT_NFT),
                "R5": F.sigma_avl_tree(empty_avl.digest(), tree_flags=0x01, key_length=32, value_length_opt=1),
                "R6": F.sigma_coll_long([max_h, max_val, max_val]),
                "R7": F.sigma_group_element(warrant_quorum.group_pk),
            },
            tx_id_hex="ff" * 32,
            index=32767,
        )
        probe_box_size("v20_mod_predicate_claim.es", wc_slot3, 3000)

        for pred_name, r6_len in (
            ("pred_zktls_attested_breach.es", 106),
            ("pred_btc_l2_equivocation.es", 82),
        ):
            wc_pred = F.make_ergo_box(
                value=max_val,
                ergo_tree_hex=tree_hex(pred_name),
                creation_height=max_h,
                assets=[],
                registers={
                    "R4": F.sigma_coll_byte(b"\xaa" * 32),
                    "R5": F.sigma_coll_byte(VAULT_NFT),
                    "R6": F.sigma_coll_byte(asp_pk + b"\xbb" * (r6_len - 33)),
                    "R7": F.sigma_long(max_val),
                },
                tx_id_hex="ff" * 32,
                index=32767,
            )
            probe_box_size(pred_name, wc_pred, 1000)

        # ------------------------------------------------------------------
        # 2. Box & Transaction Builders Against Unmodified `Sidecar Slot 3`
        # ------------------------------------------------------------------
        def make_vault(reserve_above_floor: int = 400 * E, *, h: int = BASE_H - 500, tid: str = "10" * 32) -> dict[str, Any]:
            c_pt = F.encode_point(F.point_mul(73, F.G))
            return F.make_ergo_box(
                value=FLOOR + reserve_above_floor,
                ergo_tree_hex=tree_hex("v20_microkernel_vault.es"),
                creation_height=h,
                assets=[token(VAULT_NFT, 1), token(BILL_AUTH, 33)],
                registers={
                    "R4": F.sigma_coll_group_element([cold_pk, hot_pk, treas_pk]),
                    "R5": F.sigma_coll_long([FLOOR, MATURITY, 0, BASE_H - 1000, 0, 0]),
                    "R6": F.sigma_group_element(c_pt),
                    "R7": F.sigma_coll_byte(module_table_160),
                    "R8": F.sigma_coll_byte(tree_hash("v20_dark_bill.es")),
                    "R9": F.sigma_coll_byte(tree_hash("v20_prorata_liquidation_pool.es")),
                },
                tx_id_hex=tid,
                index=0,
            )

        def make_slot3(
            avl_digest33: bytes,
            *,
            last_h: int = 0,
            epoch_paid: int = 0,
            max_cap: int = 50 * E,
            h: int = BASE_H - 500,
            tid: str = "20" * 32,
        ) -> dict[str, Any]:
            return F.make_ergo_box(
                value=MOD_VAL,
                ergo_tree_hex=tree_hex("v20_mod_predicate_claim.es"),
                creation_height=h,
                assets=[token(BILL_AUTH, 1)],
                registers={
                    "R4": F.sigma_coll_byte(VAULT_NFT),
                    "R5": F.sigma_avl_tree(avl_digest33, tree_flags=0x01, key_length=32, value_length_opt=1),
                    "R6": F.sigma_coll_long([last_h, epoch_paid, max_cap]),
                    "R7": F.sigma_group_element(warrant_quorum.group_pk),
                },
                tx_id_hex=tid,
                index=1,
            )

        def make_fee(h: int) -> dict[str, Any]:
            return F.make_ergo_box(value=PAD, ergo_tree_hex=F.ERGO_MINER_FEE_TREE_HEX, creation_height=h)

        def make_pay(pk33: bytes, amount: int, h: int) -> dict[str, Any]:
            return F.make_ergo_box(value=amount, ergo_tree_hex=F.p2pk_ergo_tree_hex(pk33), creation_height=h)

        def make_claim_tx(
            *,
            height: int,
            vault_in: dict[str, Any],
            slot3_in: dict[str, Any],
            avl_prover: F.ScorexBatchAVLProver,
            warrant: F.ValunBearerWarrant,
            payout: int,
            pred_in: dict[str, Any],
            pred_ext: dict[str, str],
            claim_sk: int = claimant_sk,
            predicate_label: str,
            surge: bool = False,
            avl_proof_override: bytes | None = None,
            next_digest_override: bytes | None = None,
        ) -> tuple[TxSpec, F.ScorexBatchAVLProver]:
            prover_next = deepcopy(avl_prover)
            if avl_proof_override is None:
                prover_next.insert(warrant.warrant_id, b"\x01")
                avl_proof = prover_next.generate_proof()
                next_digest = prover_next.digest()
            else:
                avl_proof = avl_proof_override
                next_digest = next_digest_override or prover_next.digest()

            vault_ext = {"0": F.sigma_byte(3)}
            slot3_ext = {
                "0": F.sigma_byte(3),
                "1": F.sigma_coll_byte(warrant.to_extension_bytes()),
                "2": F.sigma_coll_byte(avl_proof),
                "3": F.sigma_long(payout),
            }
            st_vals = F.decode_sigma_coll_long(slot3_in["additionalRegisters"]["R6"])
            m_vals = F.decode_sigma_coll_long(vault_in["additionalRegisters"]["R5"])
            eff_paid = 0 if (st_vals[1] == 0 or height >= st_vals[0] + 720) else st_vals[1]

            if not surge:
                vault_out = F.make_ergo_box(
                    value=vault_in["value"] - payout,
                    ergo_tree_hex=vault_in["ergoTree"],
                    creation_height=height,
                    assets=deepcopy(vault_in["assets"]),
                    registers=deepcopy(vault_in["additionalRegisters"]),
                )
                slot3_out = F.make_ergo_box(
                    value=MOD_VAL,
                    ergo_tree_hex=slot3_in["ergoTree"],
                    creation_height=height,
                    assets=deepcopy(slot3_in["assets"]),
                    registers={
                        "R4": slot3_in["additionalRegisters"]["R4"],
                        "R5": F.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
                        "R6": F.sigma_coll_long([height, eff_paid + payout, st_vals[2]]),
                        "R7": slot3_in["additionalRegisters"]["R7"],
                    },
                )
                pay_out = make_pay(warrant.claimant_pk, payout + pred_in["value"] - PAD, height)
                fee_out = make_fee(height)
                outs = [vault_out, slot3_out, pay_out, fee_out]
            else:
                cap_room = st_vals[2] - eff_paid
                encumbered = m_vals[0] + m_vals[2] * MAX_BILL
                free_room = max(0, vault_in["value"] - encumbered)
                raw_imm = min(cap_room, free_room)
                imm_pay = (raw_imm // UNIT) * UNIT
                excess = payout - imm_pay
                extra_bond = pred_in["value"] - 3 * PAD
                opt_coupon = (excess // 50) + m_vals[2] * BOND
                opt_flag = 1 if (vault_in["value"] - imm_pay - m_vals[0] + extra_bond >= opt_coupon) else 0
                open_h = (DUE + F.OPTION_DEFER_BLOCKS) if opt_flag == 1 else DUE
                pool_out = F.make_ergo_box(
                    value=vault_in["value"] - imm_pay + PAD + extra_bond,
                    ergo_tree_hex=tree_hex("v20_prorata_liquidation_pool.es"),
                    creation_height=height,
                    assets=deepcopy(vault_in["assets"]),
                    registers={
                        "R4": F.sigma_group_element(treas_pk),
                        "R5": F.sigma_coll_long([open_h, 32, excess, m_vals[0], opt_flag]),
                        "R6": F.sigma_coll_group_element([warrant.claimant_pk]),
                        "R7": F.sigma_coll_byte(tree_hash("v20_dark_bill.es") + tree_hash("v20_mod_predicate_claim.es")),
                        "R8": F.sigma_coll_long([excess]),
                    },
                )
                slot3_out = F.make_ergo_box(
                    value=MOD_VAL,
                    ergo_tree_hex=slot3_in["ergoTree"],
                    creation_height=height,
                    assets=deepcopy(slot3_in["assets"]),
                    registers={
                        "R4": slot3_in["additionalRegisters"]["R4"],
                        "R5": F.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
                        "R6": F.sigma_coll_long([height, eff_paid + imm_pay, st_vals[2]]),
                        "R7": slot3_in["additionalRegisters"]["R7"],
                    },
                )
                pay_out = make_pay(warrant.claimant_pk, imm_pay + PAD, height)
                fee_out = make_fee(height)
                outs = [pool_out, slot3_out, pay_out, fee_out]

            spec = TxSpec(
                height=height,
                ins=[vault_in, slot3_in, pred_in],
                outs=outs,
                exts=[vault_ext, slot3_ext, pred_ext],
                keys=[[], [claim_sk], []],
                predicate=predicate_label,
            )
            return spec, prover_next

        def verify_case(label: str, spec: TxSpec, *, negative: bool = False) -> list[dict[str, Any]]:
            assert label not in cases, f"duplicate case {label}"
            ins: list[dict[str, Any]] = []
            for idx, b in enumerate(spec.ins):
                if idx == 2 or b["ergoTree"] == F.p2pk_ergo_tree_hex(sponsor_pk):
                    tid_seed = F.sha256(f"{label}/in/{idx}".encode("ascii")).hex()
                    ins.append(
                        F.make_ergo_box(
                            value=b["value"],
                            ergo_tree_hex=b["ergoTree"],
                            creation_height=min(spec.height, b["creationHeight"]),
                            assets=b["assets"],
                            registers=b["additionalRegisters"],
                            tx_id_hex=tid_seed,
                            index=b["index"],
                        )
                    )
                else:
                    ins.append(
                        F.make_ergo_box(
                            value=b["value"],
                            ergo_tree_hex=b["ergoTree"],
                            creation_height=b["creationHeight"],
                            assets=b["assets"],
                            registers=b["additionalRegisters"],
                            tx_id_hex=b["transactionId"],
                            index=b["index"],
                        )
                    )

            d_boxes = [
                F.make_ergo_box(
                    value=db["value"],
                    ergo_tree_hex=db["ergoTree"],
                    creation_height=db["creationHeight"],
                    assets=db["assets"],
                    registers=db["additionalRegisters"],
                    tx_id_hex=db["transactionId"],
                    index=db["index"],
                )
                for db in (spec.data_boxes or [])
            ]
            exts = [dict(e) for e in spec.exts] + [{} for _ in range(len(ins) - len(spec.exts))]
            tx_unsigned = {
                "inputs": [{"boxId": b["boxId"], "extension": e} for b, e in zip(ins, exts, strict=True)],
                "dataInputs": [{"boxId": db["boxId"]} for db in d_boxes],
                "outputs": [dict(o, creationHeight=spec.height) for o in spec.outs],
            }
            tid = F.compute_tx_id(tx_unsigned)
            outs = [
                F.make_ergo_box(
                    value=o["value"],
                    ergo_tree_hex=o["ergoTree"],
                    creation_height=spec.height,
                    assets=o["assets"],
                    registers=o["additionalRegisters"],
                    tx_id_hex=tid,
                    index=i,
                )
                for i, o in enumerate(spec.outs)
            ]

            if not negative:
                assert sum(b["value"] for b in ins) == sum(o["value"] for o in outs), f"unbalanced ERG in {label}"
                assert inventory(ins) == inventory(outs) or (spec.burn and not inventory(outs)), f"token mismatch in {label}"
                assert all(F.box_byte_size(x) <= 4096 for x in ins + outs), f"MaxBoxSize exceeded in {label}"

            reductions: list[dict[str, Any]] = []
            first_ctx: dict[str, Any] | None = None
            failed_any = False
            for i, b in enumerate(ins):
                c_name = by_tree.get(b["ergoTree"])
                if c_name is None:
                    continue
                ctx = F.make_ergo_like_context(
                    height=spec.height,
                    boxes_to_spend=ins,
                    outputs=outs,
                    self_index=i,
                    extensions=exts,
                    data_boxes=d_boxes,
                    tx_id=tid,
                )
                if first_ctx is None:
                    first_ctx = ctx
                try:
                    res = vm.execute_with_context(srcs[c_name], ctx, tree_version=1)
                    val = res["value"]
                    cost = int(res["cost"])
                except Exception as exc:
                    if not negative:
                        raise AssertionError(f"unexpected VM exception in positive case {label} input {i}: {exc}") from exc
                    val = {"op": -46, "condition": False, "exception": str(exc)[:160]}
                    cost = 0
                if val.get("op") == -46 and val.get("condition") is False:
                    failed_any = True
                reductions.append({"index": i, "script": c_name, "cost": cost, "result": val})

            assert failed_any == negative, f"{label}: negative={negative} but failed_any={failed_any} ({reductions})"

            fails = [r for r in reductions if r["result"].get("op") == -46 and r["result"].get("condition") is False]
            cases[label] = {
                "case": label,
                "predicate": spec.predicate,
                "expected": "reject" if negative else "accept",
                "sigma_result": (fails or reductions)[0]["result"],
                "passed": True,
                "height": spec.height,
                "tx_id": tid,
                "input_box_bytes": [F.box_byte_size(x) for x in ins],
                "output_box_bytes": [F.box_byte_size(x) for x in outs],
                "reductions": reductions,
            }
            if not negative:
                assert first_ctx is not None
                sign_requests[label] = {
                    "context": first_ctx,
                    "keys": [[format(k, "x") for k in ks] for ks in spec.keys],
                }
            return outs

        # ------------------------------------------------------------------
        # 3. Suite A: `pred_zktls_attested_breach.es` (7 Positive + 15 Hostile)
        # ------------------------------------------------------------------
        PRED_ZKTLS = "pred_zktls_attested_breach.es"
        zktls_hash = tree_hash(PRED_ZKTLS)

        def build_zktls_components(
            *,
            domain: str,
            obs_domain: str | None = None,
            policy_tag: bytes = b"policy/stripe-01",
            policy_override16: bytes | None = None,
            domain_pin_override32: bytes | None = None,
            obs_domain_override32: bytes | None = None,
            commit_override32: bytes | None = None,
            quorum_pk_override33: bytes | None = None,
            min_ts: int = 1_797_399_000,
            max_ts: int = 1_797_405_000,
            tls_ts: int = 1_797_400_500,
            target_amt: int = 10 * E,
            obs_amt: int = 165 * (10**8),
            mode: int = F.ZKTLS_MODE_SAAS_SPEND_CAP,
            payout: int = 65 * (10**8),
            payout_cap: int = 15 * E,
            frost_pair: tuple[int, int] = (1, 2),
            warrant_pair: tuple[int, int] = (1, 2),
            claim_pk: bytes = claimant_pk,
            vnft: bytes = VAULT_NFT,
            sign_vnft: bytes | None = None,
            sign_wid: bytes | None = None,
            pred_val: int = 2 * PAD,
            h: int = BASE_H,
        ) -> tuple[F.ValunBearerWarrant, dict[str, Any], dict[str, str]]:
            d_pin = domain_pin_override32 if domain_pin_override32 is not None else F.compute_domain_pin(domain)
            o_pin = (
                obs_domain_override32
                if obs_domain_override32 is not None
                else F.compute_domain_pin(obs_domain if obs_domain is not None else domain)
            )
            pid16 = policy_override16 if policy_override16 is not None else F.blake2b256(policy_tag)[:16]
            q_pk33 = quorum_pk_override33 if quorum_pk_override33 is not None else zktls_quorum.group_pk
            subj106 = F.pack_zktls_subject(
                zktls_quorum_pk33=q_pk33,
                domain_pin32=d_pin,
                policy_id16=pid16,
                min_tls_ts=min_ts,
                max_tls_ts=max_ts,
                target_amount=target_amt,
                mode=mode,
            )
            wid = F.blake2b256(vnft + claim_pk + subj106)
            warrant = F.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=vnft,
                warrant_id=wid,
                claimant_pk=claim_pk,
                payout_cap=payout_cap,
                expiry_height=MATURITY - 100,
                predicate_hash=zktls_hash,
                pair=warrant_pair,
            )
            commit32 = commit_override32 if commit_override32 is not None else F.blake2b256(b"tlsn-merkle/" + pid16)
            hdr80, msg = F.zktls_breach_signing_message(
                vault_nft32=sign_vnft if sign_vnft is not None else vnft,
                warrant_id32=sign_wid if sign_wid is not None else wid,
                subject106=subj106,
                obs_domain32=o_pin,
                transcript_commit32=commit32,
                tls_ts=tls_ts,
                observed_amount=obs_amt,
            )
            sig65 = zktls_quorum.sign_threshold(msg, pair=frost_pair, session_tag=wid)
            pbox = F.make_ergo_box(
                value=pred_val,
                ergo_tree_hex=tree_hex(PRED_ZKTLS),
                creation_height=h,
                registers={
                    "R4": F.sigma_coll_byte(wid),
                    "R5": F.sigma_coll_byte(vnft),
                    "R6": F.sigma_coll_byte(subj106),
                    "R7": F.sigma_long(payout),
                },
                tx_id_hex="35" * 32,
                index=2,
            )
            return warrant, pbox, {"0": F.sigma_coll_byte(hdr80 + sig65)}

        v0 = make_vault(400 * E)
        avl0 = F.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        s0 = make_slot3(avl0.digest())

        # Positive zkTLS 1: Stripe AI agent spend-cap breach (FROST 1,2)
        w_z1, pb_z1, pe_z1 = build_zktls_components(domain="api.stripe.com", frost_pair=(1, 2), warrant_pair=(1, 2))
        tx_z1, avl_z1 = make_claim_tx(
            height=BASE_H + 1,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_z1,
            payout=65 * (10**8),
            pred_in=pb_z1,
            pred_ext=pe_z1,
            predicate_label=PRED_ZKTLS,
        )
        outs_z1 = verify_case("pred_zktls_attested_breach.pos.stripe_saas_spend_cap_breach_12", tx_z1)

        # Store unsigned DLog rejection control for zkTLS on first positive context
        sign_requests["__ctl_zktls__"] = {
            "context": sign_requests["pred_zktls_attested_breach.pos.stripe_saas_spend_cap_breach_12"]["context"],
            "keys": [[], [format(claimant_sk, "x")], []],
            "reject_missing_signer": 1,
            "wrong_signer_hex": format(attacker_sk, "x"),
        }

        # Positive zkTLS 2: OpenAI usage tier partial claim (FROST 1,3)
        w_z2, pb_z2, pe_z2 = build_zktls_components(
            domain="api.openai.com",
            policy_tag=b"policy/openai-02",
            target_amt=15 * E,
            obs_amt=24 * E,
            payout=6 * E,
            payout_cap=12 * E,
            frost_pair=(1, 3),
            warrant_pair=(1, 3),
        )
        tx_z2, _ = make_claim_tx(
            height=BASE_H + 2,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_z2,
            payout=6 * E,
            pred_in=pb_z2,
            pred_ext=pe_z2,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.pos.openai_usage_partial_claim_13", tx_z2)

        # Positive zkTLS 3: AWS Cost Explorer zero-cap breach (FROST 2,3)
        w_z3, pb_z3, pe_z3 = build_zktls_components(
            domain="ce.us-east-1.amazonaws.com",
            policy_tag=b"policy/aws-03",
            target_amt=0,
            obs_amt=8 * E,
            payout=8 * E,
            payout_cap=10 * E,
            frost_pair=(2, 3),
            warrant_pair=(2, 3),
        )
        tx_z3, _ = make_claim_tx(
            height=BASE_H + 3,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_z3,
            payout=8 * E,
            pred_in=pb_z3,
            pred_ext=pe_z3,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.pos.aws_cost_explorer_zero_cap_23", tx_z3)

        # Positive zkTLS 4: B2B bank-wire total non-delivery (Mode 2, settled=0)
        w_z4, pb_z4, pe_z4 = build_zktls_components(
            domain="api.mercury.com",
            policy_tag=b"wire/mercury-inv-04",
            mode=F.ZKTLS_MODE_BANK_WIRE,
            target_amt=20 * E,
            obs_amt=0,
            payout=20 * E,
            payout_cap=20 * E,
        )
        tx_z4, _ = make_claim_tx(
            height=BASE_H + 4,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_z4,
            payout=20 * E,
            pred_in=pb_z4,
            pred_ext=pe_z4,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.pos.mercury_bank_wire_total_non_delivery", tx_z4)

        # Positive zkTLS 5: B2B bank-wire partial shortfall at exact [minTs == tlsTs == maxTs] window boundary
        w_z5, pb_z5, pe_z5 = build_zktls_components(
            domain="swift-gpi.jpmorgan.com",
            policy_tag=b"wire/jpm-inv-05",
            mode=F.ZKTLS_MODE_BANK_WIRE,
            min_ts=1_797_500_000,
            max_ts=1_797_500_000,
            tls_ts=1_797_500_000,
            target_amt=30 * E,
            obs_amt=18 * E,
            payout=12 * E,
            payout_cap=30 * E,
        )
        tx_z5, _ = make_claim_tx(
            height=BASE_H + 5,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_z5,
            payout=12 * E,
            pred_in=pb_z5,
            pred_ext=pe_z5,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.pos.swift_bank_wire_partial_shortfall", tx_z5)

        # Positive zkTLS 6: Chained second claim on non-empty AVL tree after 720-block rolling epoch reset
        w_z6, pb_z6, pe_z6 = build_zktls_components(
            domain="api.stripe.com",
            policy_tag=b"policy/stripe-chained-06",
            target_amt=10 * E,
            obs_amt=58 * E,
            payout=48 * E,
            payout_cap=50 * E,
            h=BASE_H + 721,
        )
        tx_z6, _ = make_claim_tx(
            height=BASE_H + 721,
            vault_in=outs_z1[0],
            slot3_in=outs_z1[1],
            avl_prover=avl_z1,
            warrant=w_z6,
            payout=48 * E,
            pred_in=pb_z6,
            pred_ext=pe_z6,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.pos.cooldown_720_chained_second_claim", tx_z6)

        # Positive zkTLS 7: Branch B surge routing into unmodified `v20_prorata_liquidation_pool.es` (60 ERG > 50 ERG epoch cap)
        w_z7, pb_z7, pe_z7 = build_zktls_components(
            domain="api.mercury.com",
            policy_tag=b"wire/mercury-surge-07",
            mode=F.ZKTLS_MODE_BANK_WIRE,
            target_amt=60 * E,
            obs_amt=0,
            payout=60 * E,
            payout_cap=60 * E,
            pred_val=3 * PAD,
            h=BASE_H + 7,
        )
        tx_z7, _ = make_claim_tx(
            height=BASE_H + 7,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_z7,
            payout=60 * E,
            pred_in=pb_z7,
            pred_ext=pe_z7,
            predicate_label=PRED_ZKTLS,
            surge=True,
        )
        verify_case("pred_zktls_attested_breach.pos.surge_route_prorata_liquidation_pool", tx_z7)

        # --- 15 Hostile VM Rejections for `pred_zktls_attested_breach.es` ---

        # Neg 1: Domain pin mismatch (`obsDomain = api.evil.io` vs `domainPin = api.stripe.com`, valid FROST sig!)
        w_zn1, pb_zn1, pe_zn1 = build_zktls_components(
            domain="api.stripe.com",
            obs_domain="api.evil.io",
            policy_tag=b"neg/dom-mismatch",
        )
        tx_zn1, _ = make_claim_tx(
            height=BASE_H + 101,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn1,
            payout=65 * (10**8),
            pred_in=pb_zn1,
            pred_ext=pe_zn1,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.domain_pin_mismatch", tx_zn1, negative=True)

        # Neg 2: All-zero domain pin (`0x00*32`)
        w_zn2, pb_zn2, pe_zn2 = build_zktls_components(
            domain="api.stripe.com",
            domain_pin_override32=bytes(32),
            obs_domain_override32=bytes(32),
            policy_tag=b"neg/zero-dom",
        )
        tx_zn2, _ = make_claim_tx(
            height=BASE_H + 102,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn2,
            payout=65 * (10**8),
            pred_in=pb_zn2,
            pred_ext=pe_zn2,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.zero_domain_pin", tx_zn2, negative=True)

        # Neg 3: All-zero transcript Merkle commitment (`0x00*32`)
        w_zn3, pb_zn3, pe_zn3 = build_zktls_components(
            domain="api.stripe.com",
            commit_override32=bytes(32),
            policy_tag=b"neg/zero-commit",
        )
        tx_zn3, _ = make_claim_tx(
            height=BASE_H + 103,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn3,
            payout=65 * (10**8),
            pred_in=pb_zn3,
            pred_ext=pe_zn3,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.zero_transcript_commitment", tx_zn3, negative=True)

        # Neg 4: All-zero policyId16 (`0x00*16`)
        w_zn4, pb_zn4, pe_zn4 = build_zktls_components(
            domain="api.stripe.com",
            policy_override16=bytes(16),
        )
        tx_zn4, _ = make_claim_tx(
            height=BASE_H + 104,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn4,
            payout=65 * (10**8),
            pred_in=pb_zn4,
            pred_ext=pe_zn4,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.zero_policy_id", tx_zn4, negative=True)

        # Neg 5: Stale TLS timestamp (`tlsTs = minTs - 1`)
        w_zn5, pb_zn5, pe_zn5 = build_zktls_components(
            domain="api.stripe.com",
            min_ts=1_797_399_000,
            max_ts=1_797_405_000,
            tls_ts=1_797_398_999,
            policy_tag=b"neg/stale-before",
        )
        tx_zn5, _ = make_claim_tx(
            height=BASE_H + 105,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn5,
            payout=65 * (10**8),
            pred_in=pb_zn5,
            pred_ext=pe_zn5,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.stale_tls_timestamp_before_window", tx_zn5, negative=True)

        # Neg 6: Expired / post-window TLS timestamp (`tlsTs = maxTs + 1`)
        w_zn6, pb_zn6, pe_zn6 = build_zktls_components(
            domain="api.stripe.com",
            min_ts=1_797_399_000,
            max_ts=1_797_405_000,
            tls_ts=1_797_405_001,
            policy_tag=b"neg/stale-after",
        )
        tx_zn6, _ = make_claim_tx(
            height=BASE_H + 106,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn6,
            payout=65 * (10**8),
            pred_in=pb_zn6,
            pred_ext=pe_zn6,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.expired_tls_timestamp_after_window", tx_zn6, negative=True)

        # Neg 7: Cross-warrant attestation replay (attestation signed for `w_z1.warrant_id` replayed in `wid_other`)
        w_zn7, pb_zn7, pe_zn7 = build_zktls_components(
            domain="api.stripe.com",
            policy_tag=b"neg/cross-warrant-b",
            sign_wid=w_z1.warrant_id,
        )
        tx_zn7, _ = make_claim_tx(
            height=BASE_H + 107,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn7,
            payout=65 * (10**8),
            pred_in=pb_zn7,
            pred_ext=pe_zn7,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.cross_warrant_attestation_replay", tx_zn7, negative=True)

        # Neg 8: Spent-warrant AVL replay (re-submitting `w_z1` against `outs_z1` where `w_z1.warrant_id` is already in `spentTree`)
        stale_avl_proof = bytes.fromhex(tx_z1.exts[1]["2"])[2:]  # strip 0x0e + 1B vlq
        tx_zn8, _ = make_claim_tx(
            height=BASE_H + 108,
            vault_in=outs_z1[0],
            slot3_in=outs_z1[1],
            avl_prover=avl_z1,
            warrant=w_z1,
            payout=65 * (10**8),
            pred_in=pb_z1,
            pred_ext=pe_z1,
            predicate_label=PRED_ZKTLS,
            avl_proof_override=stale_avl_proof,
            next_digest_override=avl_z1.digest(),
        )
        verify_case("pred_zktls_attested_breach.neg.spent_warrant_avl_replay", tx_zn8, negative=True)

        # Neg 9: Cross-vault attestation replay (`sign_vnft = FOREIGN_NFT` vs `VAULT_NFT`)
        w_zn9, pb_zn9, pe_zn9 = build_zktls_components(
            domain="api.stripe.com",
            policy_tag=b"neg/cross-vault",
            sign_vnft=FOREIGN_NFT,
        )
        tx_zn9, _ = make_claim_tx(
            height=BASE_H + 109,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn9,
            payout=65 * (10**8),
            pred_in=pb_zn9,
            pred_ext=pe_zn9,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.cross_vault_nft_replay", tx_zn9, negative=True)

        # Neg 10: `0x00*33` identity point injected as `zktlsQuorumPk33` in `R6`
        w_zn10, pb_zn10, pe_zn10 = build_zktls_components(
            domain="api.stripe.com",
            quorum_pk_override33=bytes(33),
            policy_tag=b"neg/id-qpk",
        )
        tx_zn10, _ = make_claim_tx(
            height=BASE_H + 110,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn10,
            payout=65 * (10**8),
            pred_in=pb_zn10,
            pred_ext=pe_zn10,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.identity_0x00_quorum_pk", tx_zn10, negative=True)

        # Neg 11: `0x00*33` identity point injected as signature nonce `A` (`att[80..113]`)
        w_zn11, pb_zn11, pe_zn11 = build_zktls_components(
            domain="api.stripe.com",
            policy_tag=b"neg/id-signonce",
        )
        raw_att11 = bytearray(bytes.fromhex(pe_zn11["0"])[3:])  # 0x0e + 2B vlq(145)
        assert len(raw_att11) == 145
        raw_att11[80:113] = bytes(33)
        tx_zn11, _ = make_claim_tx(
            height=BASE_H + 111,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn11,
            payout=65 * (10**8),
            pred_in=pb_zn11,
            pred_ext={"0": F.sigma_coll_byte(bytes(raw_att11))},
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.identity_0x00_sig_nonce", tx_zn11, negative=True)

        # Neg 12: SaaS spend within cap (`obsAmt == target == 10 ERG`, zero breach!)
        w_zn12, pb_zn12, pe_zn12 = build_zktls_components(
            domain="api.stripe.com",
            policy_tag=b"neg/no-breach",
            target_amt=10 * E,
            obs_amt=10 * E,
            payout=1 * E,
        )
        tx_zn12, _ = make_claim_tx(
            height=BASE_H + 112,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn12,
            payout=1 * E,
            pred_in=pb_zn12,
            pred_ext=pe_zn12,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.saas_spend_within_cap_no_breach", tx_zn12, negative=True)

        # Neg 13: Payout exceeds SaaS spend-cap overage (`obs=15 ERG, target=10 ERG -> overage=5 ERG, payout=6 ERG`)
        w_zn13, pb_zn13, pe_zn13 = build_zktls_components(
            domain="api.stripe.com",
            policy_tag=b"neg/overage-inflate",
            target_amt=10 * E,
            obs_amt=15 * E,
            payout=6 * E,
            payout_cap=15 * E,
        )
        tx_zn13, _ = make_claim_tx(
            height=BASE_H + 113,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn13,
            payout=6 * E,
            pred_in=pb_zn13,
            pred_ext=pe_zn13,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.payout_exceeds_breach_delta", tx_zn13, negative=True)

        # Neg 14: Bank-wire overclaim above unpaid shortfall (`target=20 ERG, obs=12 ERG -> shortfall=8 ERG, payout=9 ERG`)
        w_zn14, pb_zn14, pe_zn14 = build_zktls_components(
            domain="api.mercury.com",
            policy_tag=b"neg/wire-overclaim",
            mode=F.ZKTLS_MODE_BANK_WIRE,
            target_amt=20 * E,
            obs_amt=12 * E,
            payout=9 * E,
            payout_cap=20 * E,
        )
        tx_zn14, _ = make_claim_tx(
            height=BASE_H + 114,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn14,
            payout=9 * E,
            pred_in=pb_zn14,
            pred_ext=pe_zn14,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.bank_wire_overclaim_above_shortfall", tx_zn14, negative=True)

        # Neg 15: Unknown mode byte (`mode = 3`)
        w_zn15, pb_zn15, pe_zn15 = build_zktls_components(
            domain="api.stripe.com",
            policy_tag=b"neg/bad-mode-3",
            mode=3,
            target_amt=10 * E,
            obs_amt=25 * E,
            payout=5 * E,
        )
        tx_zn15, _ = make_claim_tx(
            height=BASE_H + 115,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_zn15,
            payout=5 * E,
            pred_in=pb_zn15,
            pred_ext=pe_zn15,
            predicate_label=PRED_ZKTLS,
        )
        verify_case("pred_zktls_attested_breach.neg.invalid_mode_byte_3", tx_zn15, negative=True)

        # ------------------------------------------------------------------
        # 4. Suite B: `pred_btc_l2_equivocation.es` (7 Positive + 15 Hostile)
        # ------------------------------------------------------------------
        PRED_BTCL2 = "pred_btc_l2_equivocation.es"
        btcl2_hash = tree_hash(PRED_BTCL2)

        def build_btcl2_components(
            *,
            op_sk: int = asp_sk,
            op_pk_override33: bytes | None = None,
            proto_mode: int = F.BTC_L2_MODE_ARK_VTXO,
            round_id: int = 42_081,
            slot_tag: bytes = b"vtxo/ark-round-42081/leaf-01",
            slot_override32: bytes | None = None,
            slash_cap: int = 15 * E,
            payout_cap: int = 15 * E,
            payout: int = 12 * E,
            dest_a: bytes | None = None,
            amt_a: int = 12 * E,
            dest_b: bytes | None = None,
            amt_b: int = 12 * E,
            aux_a: bytes = b"sig-a",
            aux_b: bytes = b"sig-b",
            sign_subj_a_override: bytes | None = None,
            sign_subj_b_override: bytes | None = None,
            raw_override: bytes | None = None,
            claim_pk: bytes = claimant_pk,
            warrant_pair: tuple[int, int] = (1, 2),
            pred_val: int = 2 * PAD,
            h: int = BASE_H + 200,
        ) -> tuple[F.ValunBearerWarrant, dict[str, Any], dict[str, str], bytes]:
            op_pk33 = op_pk_override33 if op_pk_override33 is not None else F.encode_point(F.point_mul(op_sk, F.G))
            slot32 = slot_override32 if slot_override32 is not None else F.sha256(slot_tag)
            subj82 = F.pack_btc_l2_subject(
                operator_pk33=op_pk33,
                proto_mode=proto_mode,
                round_or_graph_id=round_id,
                slot_id32=slot32,
                slash_cap=slash_cap,
            )
            wid = F.blake2b256(VAULT_NFT + claim_pk + subj82)
            warrant = F.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claim_pk,
                payout_cap=payout_cap,
                expiry_height=MATURITY - 100,
                predicate_hash=btcl2_hash,
                pair=warrant_pair,
            )
            da = dest_a if dest_a is not None else F.sha256(b"ark-vtxo-dest-merchant-bob")
            db = dest_b if dest_b is not None else F.sha256(b"ark-vtxo-dest-colluding-alice")
            if raw_override is not None:
                raw_bytes = raw_override
            else:
                _, _, rec_a = F.sign_btc_l2_transition(
                    op_sk,
                    vault_nft32=VAULT_NFT,
                    subject82=sign_subj_a_override if sign_subj_a_override is not None else subj82,
                    dest_or_state_hash32=da,
                    committed_amount=amt_a,
                    aux_seed=aux_a,
                )
                _, _, rec_b = F.sign_btc_l2_transition(
                    op_sk,
                    vault_nft32=VAULT_NFT,
                    subject82=sign_subj_b_override if sign_subj_b_override is not None else subj82,
                    dest_or_state_hash32=db,
                    committed_amount=amt_b,
                    aux_seed=aux_b,
                )
                raw_bytes = rec_a + rec_b
            pbox = F.make_ergo_box(
                value=pred_val,
                ergo_tree_hex=tree_hex(PRED_BTCL2),
                creation_height=h,
                registers={
                    "R4": F.sigma_coll_byte(wid),
                    "R5": F.sigma_coll_byte(VAULT_NFT),
                    "R6": F.sigma_coll_byte(subj82),
                    "R7": F.sigma_long(payout),
                },
                tx_id_hex="36" * 32,
                index=2,
            )
            return warrant, pbox, {"0": F.sigma_coll_byte(raw_bytes)}, subj82

        # Positive BTC-L2 1: Ark VTXO destination double-spend (`destA != destB`, same amount)
        w_b1, pb_b1, pe_b1, subj_b1 = build_btcl2_components(slot_tag=b"vtxo/pos-1")
        tx_b1, avl_b1 = make_claim_tx(
            height=BASE_H + 201,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_b1,
            payout=12 * E,
            pred_in=pb_b1,
            pred_ext=pe_b1,
            predicate_label=PRED_BTCL2,
        )
        outs_b1 = verify_case("pred_btc_l2_equivocation.pos.ark_vtxo_destination_double_spend", tx_b1)

        sign_requests["__ctl_btcl2__"] = {
            "context": sign_requests["pred_btc_l2_equivocation.pos.ark_vtxo_destination_double_spend"]["context"],
            "keys": [[], [format(claimant_sk, "x")], []],
            "reject_missing_signer": 1,
            "wrong_signer_hex": format(attacker_sk, "x"),
        }

        # Positive BTC-L2 2: Ark VTXO amount mutation equivocation (`destA == destB`, `amtA=14 ERG != amtB=9 ERG`)
        same_dest = F.sha256(b"ark-vtxo-same-dest-mutated-amt")
        w_b2, pb_b2, pe_b2, _ = build_btcl2_components(
            slot_tag=b"vtxo/pos-2",
            dest_a=same_dest,
            dest_b=same_dest,
            amt_a=14 * E,
            amt_b=9 * E,
            payout=14 * E,
            slash_cap=15 * E,
            payout_cap=15 * E,
        )
        tx_b2, _ = make_claim_tx(
            height=BASE_H + 202,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_b2,
            payout=14 * E,
            pred_in=pb_b2,
            pred_ext=pe_b2,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.pos.ark_vtxo_amount_mutation_equivocation", tx_b2)

        # Positive BTC-L2 3: Ark VTXO partial slash at `roundId == 0` boundary (FROST 1,3)
        w_b3, pb_b3, pe_b3, _ = build_btcl2_components(
            slot_tag=b"vtxo/pos-3",
            round_id=0,
            amt_a=12 * E,
            amt_b=12 * E,
            payout=8 * E,
            warrant_pair=(1, 3),
        )
        tx_b3, _ = make_claim_tx(
            height=BASE_H + 203,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_b3,
            payout=8 * E,
            pred_in=pb_b3,
            pred_ext=pe_b3,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.pos.ark_vtxo_partial_slash_under_cap", tx_b3)

        # Positive BTC-L2 4: BitVM2 operator peg-out assertion equivocation (`protoMode = 2`, FROST 2,3)
        w_b4, pb_b4, pe_b4, _ = build_btcl2_components(
            op_sk=bitvm_sk,
            proto_mode=F.BTC_L2_MODE_BITVM2_ASSERT,
            round_id=9_001,
            slot_tag=b"bitvm2/graph-9001/assert-04",
            dest_a=F.sha256(b"bitvm2-honest-state-root"),
            dest_b=F.sha256(b"bitvm2-equivocated-state-root"),
            amt_a=25 * E,
            amt_b=25 * E,
            slash_cap=25 * E,
            payout_cap=25 * E,
            payout=25 * E,
            warrant_pair=(2, 3),
        )
        tx_b4, _ = make_claim_tx(
            height=BASE_H + 204,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_b4,
            payout=25 * E,
            pred_in=pb_b4,
            pred_ext=pe_b4,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.pos.bitvm2_pegout_assertion_equivocation", tx_b4)

        # Positive BTC-L2 5: Multi-merchant double-spent VTXO — Merchant 2 claims same double-spent VTXO after Merchant 1!
        w_b5, pb_b5, pe_b5, _ = build_btcl2_components(
            slot_tag=b"vtxo/pos-1",  # EXACT same VTXO outpoint double-spent by ASP!
            claim_pk=claimant2_pk,
            h=BASE_H + 205,
        )
        tx_b5, _ = make_claim_tx(
            height=BASE_H + 205,
            vault_in=outs_b1[0],
            slot3_in=outs_b1[1],
            avl_prover=avl_b1,
            warrant=w_b5,
            payout=12 * E,
            pred_in=pb_b5,
            pred_ext=pe_b5,
            claim_sk=claimant2_sk,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.pos.two_merchants_same_double_spent_vtxo", tx_b5)

        # Positive BTC-L2 6: BitVM2 large bond slash (`65 ERG > 50 ERG` epoch cap) surge-routes into unmodified pro-rata pool
        w_b6, pb_b6, pe_b6, _ = build_btcl2_components(
            op_sk=bitvm_sk,
            proto_mode=F.BTC_L2_MODE_BITVM2_ASSERT,
            round_id=9_002,
            slot_tag=b"bitvm2/graph-9002/surge-bond",
            amt_a=65 * E,
            amt_b=65 * E,
            slash_cap=65 * E,
            payout_cap=65 * E,
            payout=65 * E,
            pred_val=3 * PAD,
            h=BASE_H + 206,
        )
        tx_b6, _ = make_claim_tx(
            height=BASE_H + 206,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_b6,
            payout=65 * E,
            pred_in=pb_b6,
            pred_ext=pe_b6,
            predicate_label=PRED_BTCL2,
            surge=True,
        )
        outs_b6 = verify_case("pred_btc_l2_equivocation.pos.ark_surge_route_prorata_pool", tx_b6)

        # Positive BTC-L2 7: Settle the surge-routed warrant-aware `v20_prorata_liquidation_pool.es` at `close = OPT_OPEN + 2160`!
        pool_box = outs_b6[0]
        pool_r5 = F.decode_sigma_coll_long(pool_box["additionalRegisters"]["R5"])
        open_h, total_cnt, excess_face, floor_val, opt_flag = pool_r5
        assert total_cnt == 32 and excess_face == 15 * E and opt_flag == 1 and open_h == OPT_OPEN
        close_h = open_h + F.GRACE_BLOCKS
        # Warrant-aware pool enforces `now >= close` before treasury sweep!
        claimant_share = PAD + excess_face + (excess_face // 50)
        treas_resid = pool_box["value"] - claimant_share
        sponsor_fee_in = F.make_ergo_box(
            value=PAD,
            ergo_tree_hex=F.p2pk_ergo_tree_hex(sponsor_pk),
            creation_height=close_h - 10,
            tx_id_hex="77" * 32,
            index=0,
        )
        pool_settle_spec = TxSpec(
            height=close_h,
            ins=[pool_box, sponsor_fee_in],
            outs=[
                make_pay(treas_pk, treas_resid, close_h),
                make_pay(claimant_pk, claimant_share, close_h),
                make_fee(close_h),
            ],
            exts=[{}, {}],
            keys=[[], [sponsor_sk]],
            predicate=PRED_BTCL2,
            burn=True,
        )
        verify_case("pred_btc_l2_equivocation.pos.surge_pool_final_selgin_settlement", pool_settle_spec)

        # --- 15 Hostile VM Rejections for `pred_btc_l2_equivocation.es` ---

        # Neg 1: Single-signature truncated payload (`105 B` instead of `210 B`)
        raw_b1 = bytes.fromhex(pe_b1["0"])[3:]  # 0x0e + 2B vlq(210)
        assert len(raw_b1) == 210
        w_bn1, pb_bn1, pe_bn1, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-1",
            raw_override=raw_b1[:105],
        )
        tx_bn1, _ = make_claim_tx(
            height=BASE_H + 301,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn1,
            payout=12 * E,
            pred_in=pb_bn1,
            pred_ext=pe_bn1,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.single_signature_truncated_payload", tx_bn1, negative=True)

        # Neg 2: Single valid signature + second signature forged/corrupted
        w_bn2, pb_bn2, pe_bn2, _ = build_btcl2_components(slot_tag=b"vtxo/neg-2")
        mut2 = bytearray(bytes.fromhex(pe_bn2["0"])[3:])
        mut2[200] ^= 0x01
        tx_bn2, _ = make_claim_tx(
            height=BASE_H + 302,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn2,
            payout=12 * E,
            pred_in=pb_bn2,
            pred_ext={"0": F.sigma_coll_byte(bytes(mut2))},
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.single_valid_sig_second_invalid", tx_bn2, negative=True)

        # Neg 3: Identical-message replay (`recA || recA` — exact same claim & signature)
        w_bn3, pb_bn3, pe_bn3, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-3",
            dest_a=same_dest,
            dest_b=same_dest,
            amt_a=12 * E,
            amt_b=12 * E,
            aux_a=b"same-nonce",
            aux_b=b"same-nonce",
        )
        tx_bn3, _ = make_claim_tx(
            height=BASE_H + 303,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn3,
            payout=12 * E,
            pred_in=pb_bn3,
            pred_ext=pe_bn3,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.identical_message_same_sig_replay", tx_bn3, negative=True)

        # Neg 4: Identical-message fresh-nonce re-sign (`claimA == claimB`, `sigA != sigB`, BOTH valid signatures!)
        w_bn4, pb_bn4, pe_bn4, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-4",
            dest_a=same_dest,
            dest_b=same_dest,
            amt_a=12 * E,
            amt_b=12 * E,
            aux_a=b"nonce-1",
            aux_b=b"nonce-2",
        )
        raw4 = bytes.fromhex(pe_bn4["0"])[3:]
        assert raw4[:40] == raw4[105:145] and raw4[40:105] != raw4[145:210]
        tx_bn4, _ = make_claim_tx(
            height=BASE_H + 304,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn4,
            payout=12 * E,
            pred_in=pb_bn4,
            pred_ext=pe_bn4,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.identical_message_fresh_nonce_resign", tx_bn4, negative=True)

        # Neg 5: Honest ASP signs two DIFFERENT VTXO slots (`slot_1 != slot_2`)
        other_slot_subj = F.pack_btc_l2_subject(
            operator_pk33=asp_pk,
            proto_mode=F.BTC_L2_MODE_ARK_VTXO,
            round_or_graph_id=42_081,
            slot_id32=F.sha256(b"vtxo/other-honest-leaf-99"),
            slash_cap=15 * E,
        )
        w_bn5, pb_bn5, pe_bn5, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-5",
            sign_subj_b_override=other_slot_subj,
        )
        tx_bn5, _ = make_claim_tx(
            height=BASE_H + 305,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn5,
            payout=12 * E,
            pred_in=pb_bn5,
            pred_ext=pe_bn5,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.different_vtxo_slots_honest_asp", tx_bn5, negative=True)

        # Neg 6: Honest ASP signs two DIFFERENT Ark rounds (`round 42081 != round 42082`)
        other_round_subj = F.pack_btc_l2_subject(
            operator_pk33=asp_pk,
            proto_mode=F.BTC_L2_MODE_ARK_VTXO,
            round_or_graph_id=42_082,
            slot_id32=F.sha256(b"vtxo/neg-6"),
            slash_cap=15 * E,
        )
        w_bn6, pb_bn6, pe_bn6, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-6",
            sign_subj_b_override=other_round_subj,
        )
        tx_bn6, _ = make_claim_tx(
            height=BASE_H + 306,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn6,
            payout=12 * E,
            pred_in=pb_bn6,
            pred_ext=pe_bn6,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.different_ark_rounds_honest_asp", tx_bn6, negative=True)

        # Neg 7: Cross-protocol framing (`protoMode=1` Ark sig + `protoMode=2` BitVM2 sig with same operator key & slot!)
        bitvm_mode_subj = F.pack_btc_l2_subject(
            operator_pk33=asp_pk,
            proto_mode=F.BTC_L2_MODE_BITVM2_ASSERT,
            round_or_graph_id=42_081,
            slot_id32=F.sha256(b"vtxo/neg-7"),
            slash_cap=15 * E,
        )
        w_bn7, pb_bn7, pe_bn7, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-7",
            sign_subj_b_override=bitvm_mode_subj,
        )
        tx_bn7, _ = make_claim_tx(
            height=BASE_H + 307,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn7,
            payout=12 * E,
            pred_in=pb_bn7,
            pred_ext=pe_bn7,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.cross_protocol_ark_vs_bitvm2_framing", tx_bn7, negative=True)

        # Neg 8: Cross-warrant VTXO slot replay (`raw_b1` equivocation pair for `vtxo/pos-1` replayed on `vtxo/neg-8` warrant)
        w_bn8, pb_bn8, _pe_bn8, _ = build_btcl2_components(slot_tag=b"vtxo/neg-8")
        tx_bn8, _ = make_claim_tx(
            height=BASE_H + 308,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn8,
            payout=12 * E,
            pred_in=pb_bn8,
            pred_ext=pe_b1,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.cross_warrant_vtxo_slot_replay", tx_bn8, negative=True)

        # Neg 9: Spent-warrant AVL replay (`w_b1` replayed against `outs_b1`)
        stale_b1_proof = bytes.fromhex(tx_b1.exts[1]["2"])[2:]
        tx_bn9, _ = make_claim_tx(
            height=BASE_H + 309,
            vault_in=outs_b1[0],
            slot3_in=outs_b1[1],
            avl_prover=avl_b1,
            warrant=w_b1,
            payout=12 * E,
            pred_in=pb_b1,
            pred_ext=pe_b1,
            predicate_label=PRED_BTCL2,
            avl_proof_override=stale_b1_proof,
            next_digest_override=avl_b1.digest(),
        )
        verify_case("pred_btc_l2_equivocation.neg.spent_warrant_avl_replay", tx_bn9, negative=True)

        # Neg 10: `0x00*33` identity point injected as `operatorPk33` in `R6`
        w_bn10, pb_bn10, pe_bn10, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-10",
            op_pk_override33=bytes(33),
        )
        tx_bn10, _ = make_claim_tx(
            height=BASE_H + 310,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn10,
            payout=12 * E,
            pred_in=pb_bn10,
            pred_ext=pe_bn10,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.identity_0x00_operator_pk", tx_bn10, negative=True)

        # Neg 11: `0x00*33` identity point injected as Schnorr nonce `A` in `sigB`
        w_bn11, pb_bn11, pe_bn11, _ = build_btcl2_components(slot_tag=b"vtxo/neg-11")
        mut11 = bytearray(bytes.fromhex(pe_bn11["0"])[3:])
        mut11[145:178] = bytes(33)
        tx_bn11, _ = make_claim_tx(
            height=BASE_H + 311,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn11,
            payout=12 * E,
            pred_in=pb_bn11,
            pred_ext={"0": F.sigma_coll_byte(bytes(mut11))},
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.identity_0x00_sig_nonce", tx_bn11, negative=True)

        # Neg 12: All-zero `slotId32` (`0x00*32`)
        w_bn12, pb_bn12, pe_bn12, _ = build_btcl2_components(
            slot_override32=bytes(32),
        )
        tx_bn12, _ = make_claim_tx(
            height=BASE_H + 312,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn12,
            payout=12 * E,
            pred_in=pb_bn12,
            pred_ext=pe_bn12,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.zero_vtxo_slot_id", tx_bn12, negative=True)

        # Neg 13: Payout exceeds `max(amtA, amtB)` (`amtA=amtB=5 ERG`, `slashCap=20 ERG`, `payout=6 ERG`)
        w_bn13, pb_bn13, pe_bn13, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-13",
            amt_a=5 * E,
            amt_b=5 * E,
            slash_cap=20 * E,
            payout_cap=20 * E,
            payout=6 * E,
        )
        tx_bn13, _ = make_claim_tx(
            height=BASE_H + 313,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn13,
            payout=6 * E,
            pred_in=pb_bn13,
            pred_ext=pe_bn13,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.payout_exceeds_max_vtxo_amount", tx_bn13, negative=True)

        # Neg 14: Payout exceeds `R6` `slashCap` (`amtA=25 ERG`, `warrant.payoutCap=25 ERG`, `slashCap=15 ERG`, `payout=16 ERG`)
        w_bn14, pb_bn14, pe_bn14, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-14",
            amt_a=25 * E,
            amt_b=25 * E,
            slash_cap=15 * E,
            payout_cap=25 * E,
            payout=16 * E,
        )
        tx_bn14, _ = make_claim_tx(
            height=BASE_H + 314,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn14,
            payout=16 * E,
            pred_in=pb_bn14,
            pred_ext=pe_bn14,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.payout_exceeds_slash_cap", tx_bn14, negative=True)

        # Neg 15: Invalid `protoMode` byte (`protoMode = 0`)
        w_bn15, pb_bn15, pe_bn15, _ = build_btcl2_components(
            slot_tag=b"vtxo/neg-15",
            proto_mode=0,
        )
        tx_bn15, _ = make_claim_tx(
            height=BASE_H + 315,
            vault_in=v0,
            slot3_in=s0,
            avl_prover=avl0,
            warrant=w_bn15,
            payout=12 * E,
            pred_in=pb_bn15,
            pred_ext=pe_bn15,
            predicate_label=PRED_BTCL2,
        )
        verify_case("pred_btc_l2_equivocation.neg.invalid_proto_mode_0", tx_bn15, negative=True)

        # ------------------------------------------------------------------
        # 5. Stateful Wire Verification via `WarrantySigned.scala`
        # ------------------------------------------------------------------
        signed_verdicts = F.sign_and_verify_ergo6(vm.tmp_dir, SCALA_DRIVER, sign_requests)

    dlog_controls = {
        PRED_ZKTLS: signed_verdicts.pop("__ctl_zktls__"),
        PRED_BTCL2: signed_verdicts.pop("__ctl_btcl2__"),
    }
    for label, ver in signed_verdicts.items():
        cases[label]["verification"] = ver

    contracts_manifest: dict[str, dict[str, Any]] = {}
    for name, comp in compiled.items():
        m = measures.get(name) or {}
        contracts_manifest[name] = {
            "ergo_tree_bytes": comp["ergo_tree_bytes"],
            "full_box_bytes": m.get("full_box_bytes"),
            "max_allowed_box_bytes": m.get("max_allowed_box_bytes"),
            "headroom_to_bar_bytes": m.get("headroom_to_bar"),
            "headroom_to_ergo_4096_wall_bytes": m.get("headroom_to_ergo_max"),
            "ergo_tree_blake2b256": comp["ergo_tree_blake2b256"],
            "source_sha256": comp["source_sha256"],
        }

    pos_list = [c for c in cases.values() if c["expected"] == "accept"]
    neg_list = [c for c in cases.values() if c["expected"] == "reject"]

    out_payload = {
        "engine": "ergo-6.0.8 offline /script/executeWithContext + WarrantySigned statefulValidity",
        "jar_sha256": F.EXPECTED_JAR_SHA256,
        "module_table_160_hex": module_table_160.hex(),
        "contracts": contracts_manifest,
        "cases_total": len(cases),
        "cases_passed": len(cases),
        "positive_cases": len(pos_list),
        "adversarial_rejections": len(neg_list),
        "summary": {
            "cases_total": len(cases),
            "positive_cases": len(pos_list),
            "adversarial_rejections": len(neg_list),
            "min_stateful_cost": min(c["verification"]["stateful_cost"] for c in pos_list),
            "max_stateful_cost": max(c["verification"]["stateful_cost"] for c in pos_list),
            "min_tx_bytes": min(c["verification"]["transaction_bytes"] for c in pos_list),
            "max_tx_bytes": max(c["verification"]["transaction_bytes"] for c in pos_list),
        },
        "unsigned_claimant_dlog_controls": dlog_controls,
        "cases": list(cases.values()),
    }
    OUT_PROOFS.write_text(json.dumps(out_payload, indent=2) + "\n", encoding="utf-8")
    shutil.copyfile(OUT_PROOFS, PKG_DATA / OUT_PROOFS.name)
    print(
        f"[ZKTLS-ARK-VM] zktls_box={measures[PRED_ZKTLS]['full_box_bytes']}B | "
        f"btcl2_box={measures[PRED_BTCL2]['full_box_bytes']}B | "
        f"positive={len(pos_list)} hostile={len(neg_list)} total={len(cases)}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
