"""Offline Ergo 6.0.8 Compiler, Full-Box Byte Sizer & Sigma VM Verification Harness for Sidecar Slot 4.

Boots unmodified `ergo-6.0.8.jar` bound strictly to `127.0.0.1` with `0` network peers
(`offlineGeneration = true`, `maxConnections = 0`), compiles `v20_credit_tier_verifier.es`
(`Sidecar Slot 4`, pinned in 5-slot `v20_microkernel_vault.es` `R7[128..160]`), measures exact
serialized `ErgoTree` and full `ErgoBox.bytes` (both live and consensus worst-case `<= 1,000 B`,
verified via `SELF.bytes.size` inside the Sigma VM), executes 15 Sigma VM proofs via
`/script/executeWithContext` (5 positive including co-spend against 5-slot `v20_microkernel_vault.es`
+ 10 hostile rejections), writes `contracts/V20_CREDIT_BUREAU_VM_PROOFS.json`, and syncs to
`valun_core/package_data/V20_CREDIT_BUREAU_VM_PROOFS.json`.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import sys
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from valun_core import surety_kernel as S
from valun_core import v20_microkernel as v20
from valun_core import zk_credit_bureau as zk
from valun_core.ergo_tx import (
    p2pk_ergo_tree_hex,
    serialize_ergo_box,
    sigma_avl_tree,
    sigma_byte,
    sigma_coll_byte,
    sigma_coll_group_element,
    sigma_coll_int,
    sigma_coll_long,
    sigma_group_element,
    sigma_int,
    vlq_encode,
    worst_case_covenant_box_bytes,
)


def sigma_coll_coll_byte(items: list[bytes] | tuple[bytes, ...]) -> str:
    """Serialize Ergo `Coll[Coll[Byte]]` constant (NestedCollectionTypeCode 24 + SByte 2 = 0x1a)."""
    out = bytearray([0x1A])
    out.extend(vlq_encode(len(items)))
    for raw in items:
        b = bytes(raw)
        out.extend(vlq_encode(len(b)))
        out.extend(b)
    return out.hex()

CONTRACT_PATH = HERE / "v20_credit_tier_verifier.es"
OUT_PROOFS = HERE / "V20_CREDIT_BUREAU_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"

API_PORT = 19283
P2P_PORT = 19284
API_KEY = "valun-v20-zk-credit-offline"

YES = {"op": -45, "condition": True}
NO = {"op": -46, "condition": False}


def make_ergo_box(
    *,
    value: int,
    ergo_tree_hex: str,
    creation_height: int,
    assets: list[dict[str, Any]] | None = None,
    registers: dict[str, str] | None = None,
    tx_id_hex: str = "11" * 32,
    index: int = 0,
) -> dict[str, Any]:
    raw = serialize_ergo_box(
        value=value,
        ergo_tree_hex=ergo_tree_hex,
        creation_height=creation_height,
        assets=assets,
        registers=registers,
        tx_id_hex=tx_id_hex,
        index=index,
    )
    box_id = zk.blake2b256(raw).hex()
    return {
        "boxId": box_id,
        "value": int(value),
        "ergoTree": ergo_tree_hex,
        "assets": list(assets or []),
        "creationHeight": int(creation_height),
        "additionalRegisters": dict(registers or {}),
        "transactionId": tx_id_hex,
        "index": int(index),
        "_serialized_bytes_len": len(raw),
    }


def strip_box_meta(b: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in b.items() if not k.startswith("_")}


def make_ergo_context(
    *,
    height: int,
    boxes_to_spend: list[dict[str, Any]],
    outputs: list[dict[str, Any]],
    self_index: int = 0,
    extension: dict[str, str] | None = None,
    extensions: list[dict[str, str]] | None = None,
    data_boxes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    clean_in = [strip_box_meta(b) for b in boxes_to_spend]
    clean_out = [strip_box_meta(b) for b in outputs]
    clean_data = [strip_box_meta(b) for b in (data_boxes or [])]
    if extensions is not None:
        exts = [dict(e) for e in extensions]
        ext = exts[self_index]
    else:
        ext = dict(extension or {})
        exts = [ext if idx == self_index else {} for idx in range(len(clean_in))]
    return {
        "lastBlockUtxoRoot": {
            "digest": zk.SCOREX_EMPTY_DIGEST_HEX,
            "treeFlags": 7,
            "keyLength": 32,
            "valueLength": None,
        },
        "headers": [],
        "preHeader": {
            "timestamp": 1_765_580_000_000,
            "version": 3,
            "nBits": 19857408,
            "height": int(height),
            "parentId": "00" * 32,
            "votes": "000000",
            "minerPk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        },
        "dataBoxes": clean_data,
        "boxesToSpend": clean_in,
        "spendingTransaction": {
            "id": zk.blake2b256(f"zk-credit-tx-{height}-{self_index}-{len(clean_in)}".encode()).hex(),
            "inputs": [
                {
                    "boxId": b["boxId"],
                    "spendingProof": {
                        "proofBytes": "",
                        "extension": exts[idx],
                    },
                }
                for idx, b in enumerate(clean_in)
            ],
            "dataInputs": [{"boxId": d["boxId"]} for d in clean_data],
            "outputs": clean_out,
        },
        "selfIndex": int(self_index),
        "extension": ext,
        "validationSettings": S.ERGO_VALIDATION_SETTINGS_HEX,
        "costLimit": 1_000_000,
        "initCost": 0,
        "scriptVersion": 1,
    }


def _collect_sigma_leaves(node: Any) -> tuple[list[dict], list[dict]]:
    """Extract all ProveDlog (op -51 / 205) and ProveDHTuple (op -50 / 206) leaves from reduced SigmaTree."""
    dlogs: list[dict] = []
    dhts: list[dict] = []
    if isinstance(node, dict):
        op = node.get("op")
        if op in (-51, 205) or ("h" in node and "g" not in node and len(node) <= 3):
            dlogs.append(node)
        elif op in (-50, 206) or ("g" in node and "h" in node and "u" in node and "v" in node):
            dhts.append(node)
        for v in node.values():
            sub_d, sub_h = _collect_sigma_leaves(v)
            dlogs.extend(sub_d)
            dhts.extend(sub_h)
    elif isinstance(node, list):
        for item in node:
            sub_d, sub_h = _collect_sigma_leaves(item)
            dlogs.extend(sub_d)
            dhts.extend(sub_h)
    return dlogs, dhts


def run_ergo6_verification(*, write_receipt: bool = True) -> dict[str, Any]:
    """Compile and execute 15 positive & hostile Sigma VM scenarios on unmodified ergo-6.0.8.jar."""
    v20_names = (
        "v20_microkernel_vault.es",
        "v20_mod_underwrite_quota.es",
        "v20_mod_freeze_option.es",
        "v20_pair_clear.es",
        "v20_mod_predicate_claim.es",
        "v20_credit_tier_verifier.es",
        "v20_prorata_liquidation_pool.es",
        "v20_dark_bill.es",
    )
    srcs = {name: (HERE / name).read_text(encoding="utf-8") for name in v20_names}
    src = srcs["v20_credit_tier_verifier.es"]
    src_sha256 = hashlib.sha256(src.encode("utf-8")).hexdigest()

    manifest = json.loads((HERE / "COMPILED_MANIFEST.json").read_text(encoding="utf-8"))["contracts"]

    with S.OfflineErgo6VM(api_port=API_PORT, p2p_port=P2P_PORT, api_key=API_KEY) as vm:
        app_version = vm.version
        compiled: dict[str, dict[str, Any]] = {}
        for name in v20_names:
            comp = vm.compile_script(srcs[name], tree_version=1)
            for k in ("source_sha256", "p2s_address", "ergo_tree_hex", "ergo_tree_bytes", "ergo_tree_blake2b256"):
                if manifest[name][k] != comp[k]:
                    raise RuntimeError(f"Manifest mismatch on {name}.{k}")
            compiled[name] = comp

        credit_comp = compiled["v20_credit_tier_verifier.es"]
        vault_comp = compiled["v20_microkernel_vault.es"]
        ergo_tree_hex = credit_comp["ergo_tree_hex"]
        ergo_tree_bytes = credit_comp["ergo_tree_bytes"]
        ergo_tree_digest = credit_comp["ergo_tree_blake2b256"]
        p2s_addr = credit_comp["p2s_address"]

        module_table_160 = S.build_v20_r7_table_160(compiled)
        assert len(module_table_160) == 160
        assert module_table_160[128:160] == bytes.fromhex(ergo_tree_digest)

        # Build real cryptographic fixtures from valun_core.zk_credit_bureau
        # Sidecar Slot 4 carries 1 EIP-4 `BILL_AUTH` singleton token matching Vault's `SELF.tokens(1)._1`.
        bureau = zk.FrostCreditBureau.setup_2of3(b"valun-ergo6-vm-seed")
        registry = zk.SlashRevocationRegistry()
        vault_nft = "31" * 32
        bill_auth = "32" * 32
        bureau_nft = bill_auth
        height = 1_950_000
        expiry_h = 2_000_000
        maturity = 1_960_000
        floor = 2_000_000

        firms_sk = [
            zk.hedged_nonce_scalar(
                b"vm-firm", i.to_bytes(4, "big"), aux_rand=zk.blake2b256(f"vm-f{i}".encode())
            )
            for i in range(4)
        ]
        reqs = [
            bureau.create_blind_request(
                firms_sk[i],
                tier_bucket=1,
                clean_settlement_count=12 + i * 4,
                default_epoch_bitmap=0,
                expiry_height=expiry_h,
                aux_rand=zk.blake2b256(f"vm-req{i}".encode()),
            )
            for i in range(4)
        ]
        creds, cohort = bureau.issue_blind_batch_cohort(
            reqs, signer_ids=(1, 2), aux_rand=zk.blake2b256(b"vm-coh")
        )

        def make_verifier_box(
            reg_tree_digest: bytes,
            max_tier: int = 1,
            min_cycles: int = 12,
            slash_cnt: int = 0,
            tx_id: str = "aa" * 32,
            val: int = 2_000_000,
            ch: int = 1_940_000,
            idx: int = 0,
        ) -> dict[str, Any]:
            return make_ergo_box(
                value=val,
                ergo_tree_hex=ergo_tree_hex,
                creation_height=ch,
                assets=[{"tokenId": bureau_nft, "amount": 1}],
                registers={
                    "R4": sigma_avl_tree(reg_tree_digest, tree_flags=0x07, key_length=32),
                    "R5": sigma_coll_int([max_tier, min_cycles, slash_cnt]),
                    "R6": sigma_group_element(bureau.group_pubkey_bytes),
                },
                tx_id_hex=tx_id,
                index=idx,
            )

        live_box = make_verifier_box(registry.root_digest33)
        live_full_box_bytes = live_box["_serialized_bytes_len"]

        max_long = (1 << 63) - 1
        max_int = (1 << 31) - 1
        max_cfg_int = (1 << 30) - 1
        worst_box = make_verifier_box(
            registry.root_digest33,
            max_tier=max_cfg_int,
            min_cycles=max_cfg_int,
            slash_cnt=max_cfg_int,
            val=max_long,
            ch=max_int,
            idx=32767,
        )
        worst_full_box_bytes = worst_box["_serialized_bytes_len"]
        assert worst_full_box_bytes == worst_case_covenant_box_bytes("v20_credit_tier_verifier.es", ergo_tree_hex)
        assert worst_full_box_bytes <= 1000

        # Live SELF.bytes.size & SELF.id probe inside unmodified ergo-6.0.8.jar
        probe_src = (
            f"{{ sigmaProp(SELF.bytes.size == {worst_full_box_bytes} && "
            f"SELF.propositionBytes.size == {ergo_tree_bytes} && "
            f"SELF.id == fromBase16(\"{worst_box['boxId']}\")) }}"
        )
        probe_ctx = make_ergo_context(
            height=max_int,
            boxes_to_spend=[worst_box],
            outputs=[worst_box],
        )
        probe_res = vm.execute_with_context(probe_src, probe_ctx, tree_version=1)
        assert probe_res["value"] == YES, probe_res

        # Verify `Coll[Coll[Byte]]` (type code 0x1a) deserialization round-trip inside ergo-6.0.8.jar
        coll_probe_ctx = make_ergo_context(
            height=height,
            boxes_to_spend=[live_box],
            outputs=[live_box],
            extension={"4": sigma_coll_coll_byte([b"\x01\x02", bytes.fromhex("deadbeef")])},
        )
        coll_probe_res = vm.execute_with_context(
            '{ val p = getVar[Coll[Coll[Byte]]](4).get; sigmaProp(p.size == 2 && p(1) == fromBase16("deadbeef")) }',
            coll_probe_ctx,
            tree_version=1,
        )
        assert coll_probe_res["value"] == YES, coll_probe_res

        g_b = zk.encode_point(zk.G)
        h_rev_b = zk.encode_point(zk.H_REV)
        coh_attr_b = zk.compute_cohort_attribute_point(
            cohort.tier_bucket, cohort.min_clean_cycles, cohort.expiry_height
        )

        cohort_data_box = make_ergo_box(
            value=1_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(bureau.group_pubkey_bytes),
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_coll_group_element(cohort.neg_leaf_commitments),
                "R5": sigma_coll_int(
                    [cohort.tier_bucket, cohort.min_clean_cycles, cohort.expiry_height]
                ),
                "R6": sigma_group_element(h_rev_b),
                "R7": sigma_group_element(coh_attr_b),
            },
            tx_id_hex="cc" * 32,
        )

        def exec_vm(ctx: dict[str, Any], script_src: str = src) -> tuple[int, Any]:
            return vm.http_json(
                "POST",
                "/script/executeWithContext",
                {
                    "script": script_src,
                    "treeVersion": 1,
                    "env": {},
                    "namedConstants": {},
                    "context": ctx,
                },
            )

        cases: list[dict[str, Any]] = []

        def record_case(
            name: str,
            expected: str,
            st: int,
            res: Any,
            passed: bool,
            extra: dict[str, Any] | None = None,
        ) -> None:
            cost = res.get("cost", -1) if isinstance(res, dict) else -1
            if st == 200 and isinstance(res, dict):
                sigma_val = res.get("value")
            else:
                sigma_val = {"op": -46, "condition": False, "exception": f"executeWithContext HTTP {st}: {str(res)[:240]}"}
            if not passed:
                raise AssertionError(f"Ergo 6.0.8 VM case {name!r} FAILED ({st}): {res}")
            row: dict[str, Any] = {
                "case": name,
                "expected": expected,
                "http_status": st,
                "cost": cost,
                "passed": passed,
                "sigma_result": sigma_val,
            }
            if extra:
                row.update(extra)
            cases.append(row)

        def build_action0_ext(pres: zk.CreditPresentation) -> dict[str, str]:
            pts8 = [
                pres.c_cred_bytes,
                pres.j_ctx_bytes,
                pres.w_ctx_bytes,
                pres.d_prime_bytes,
                pres.u_bytes,
                pres.v_bytes,
                pres.e_bytes,
                pres.delta_bytes,
            ]
            w_slashes = [ex.w_slash_bytes for ex in pres.slash_exclusions]
            prfs = [ex.avl_lookup_proof for ex in pres.slash_exclusions]
            return {
                "0": sigma_byte(0),
                "1": sigma_coll_group_element(pts8),
                "3": sigma_coll_group_element(w_slashes),
                "4": sigma_coll_coll_byte(prfs),
            }

        # --- CASE 1 (Positive): Action 0 Clean Prime Tier Presentation + Cohort-Folded Strip ---
        pres0 = zk.present_credit_credential(
            creds[0],
            firms_sk[0],
            cohort,
            registry,
            verifier_context=b"Ergo6/Action0",
            current_height=height,
            required_max_tier=1,
            min_clean_cycles=12,
            aux_rand=zk.blake2b256(b"vm-pres0"),
        )
        in_box0 = make_verifier_box(registry.root_digest33, slash_cnt=0, tx_id="01" * 32)
        out_box0 = make_verifier_box(registry.root_digest33, slash_cnt=0, tx_id="02" * 32)
        ctx1 = make_ergo_context(
            height=height,
            boxes_to_spend=[in_box0],
            outputs=[out_box0],
            data_boxes=[cohort_data_box],
            extension=build_action0_ext(pres0),
        )
        st1, res1 = exec_vm(ctx1)
        dlogs1, dhts1 = _collect_sigma_leaves(res1.get("value"))
        record_case(
            "pos_action0_clean_tier1_and_avl_empty_proof",
            "accept",
            st1,
            res1,
            st1 == 200 and len(dlogs1) == 5 and len(dhts1) == 2,
            {"dlog_leaves": len(dlogs1), "dht_leaves": len(dhts1)},
        )

        # --- CASE 2 (Positive): Action 0 Co-Spent as V20 Sidecar Slot 4 (`INPUTS(0)=v20_microkernel_vault.es`, `INPUTS(1)=SELF`) ---
        _, cold_pk = S.keypair_from_seed(b"credit-vault-cold")
        _, hot_pk = S.keypair_from_seed(b"credit-vault-hot")
        _, treas_pk = S.keypair_from_seed(b"credit-vault-treasury")
        vault_regs = {
            "R4": sigma_coll_group_element([cold_pk, hot_pk, treas_pk]),
            "R5": sigma_coll_long([floor, maturity, 0, height - 100, 0, 16]),
            "R6": sigma_group_element(zk.encode_point(zk.point_mul(73, zk.G))),
            "R7": sigma_coll_byte(module_table_160),
            "R8": sigma_coll_byte(bytes.fromhex(compiled["v20_dark_bill.es"]["ergo_tree_blake2b256"])),
            "R9": sigma_coll_byte(bytes.fromhex(compiled["v20_prorata_liquidation_pool.es"]["ergo_tree_blake2b256"])),
        }
        v20_vault_in = make_ergo_box(
            value=10_000_000_000,
            ergo_tree_hex=vault_comp["ergo_tree_hex"],
            creation_height=1_940_000,
            assets=[{"tokenId": vault_nft, "amount": 1}, {"tokenId": bill_auth, "amount": 33}],
            registers=vault_regs,
            tx_id_hex="03" * 32,
            index=0,
        )
        v20_vault_out = make_ergo_box(
            value=10_000_000_000,
            ergo_tree_hex=vault_comp["ergo_tree_hex"],
            creation_height=height,
            assets=[{"tokenId": vault_nft, "amount": 1}, {"tokenId": bill_auth, "amount": 33}],
            registers=vault_regs,
            tx_id_hex="04" * 32,
            index=0,
        )
        assert v20.validate_credit_slot4_genesis(
            v20_vault_in, in_box0, expected_bureau_pk=bureau.group_pubkey_bytes
        )
        cospend_exts = [{"0": sigma_byte(4)}, build_action0_ext(pres0)]
        # Verify BOTH INPUTS(0) (5-slot v20_microkernel_vault.es a==4 -> COR(hot, cold)) AND INPUTS(1) (Sidecar Slot 4)
        ctx2_vault = make_ergo_context(
            height=height,
            boxes_to_spend=[v20_vault_in, in_box0],
            outputs=[v20_vault_out, out_box0],
            self_index=0,
            data_boxes=[cohort_data_box],
            extensions=cospend_exts,
        )
        st2_v, res2_v = exec_vm(ctx2_vault, script_src=srcs["v20_microkernel_vault.es"])
        v_dlogs, v_dhts = _collect_sigma_leaves(res2_v.get("value"))
        assert (
            st2_v == 200
            and isinstance(res2_v.get("value"), dict)
            and res2_v["value"].get("op") in (-105, 151)
            and len(v_dlogs) == 2
            and {d.get("h") for d in v_dlogs} == {hot_pk.hex(), cold_pk.hex()}
            and len(v_dhts) == 0
        ), (st2_v, res2_v)

        ctx2_slot4 = make_ergo_context(
            height=height,
            boxes_to_spend=[v20_vault_in, in_box0],
            outputs=[v20_vault_out, out_box0],
            self_index=1,
            data_boxes=[cohort_data_box],
            extensions=cospend_exts,
        )
        st2, res2 = exec_vm(ctx2_slot4)
        dlogs2, dhts2 = _collect_sigma_leaves(res2.get("value"))
        record_case(
            "pos_action0_v20_sidecar_slot4_cospend",
            "accept",
            st2,
            res2,
            st2 == 200 and len(dlogs2) == 5 and len(dhts2) == 2,
            {
                "vault_slot4_dispatch_cost": res2_v.get("cost"),
                "vault_slot4_dispatch_sigma": res2_v.get("value"),
                "dlog_leaves": len(dlogs2),
                "dht_leaves": len(dhts2),
            },
        )

        # --- CASE 3 (Positive): Action 1 L1 Slash Registration into Scorex AVL+ Tree ---
        q_slashed0 = zk.compute_revocation_point(firms_sk[0])
        registry.register_l1_slash(q_slashed0, slash_height=height + 5)
        out_box_slashed = make_verifier_box(
            registry.root_digest33, slash_cnt=1, tx_id="05" * 32
        )
        ctx3 = make_ergo_context(
            height=height + 5,
            boxes_to_spend=[in_box0],
            outputs=[out_box_slashed],
            extension={"0": sigma_byte(1)},
        )
        st3, res3 = exec_vm(ctx3)
        dlogs3, _ = _collect_sigma_leaves(res3.get("value"))
        record_case(
            "pos_action1_l1_slash_avl_root_registration",
            "accept",
            st3,
            res3,
            st3 == 200 and len(dlogs3) == 1 and dlogs3[0].get("h") == bureau.group_pubkey_bytes.hex(),
            {"dlog_leaves": len(dlogs3)},
        )

        # --- CASE 4 (Positive): Action 0 Honest Peer Passes Non-Revocation Against Non-Empty AVL+ Slash Tree ---
        pres1_post_slash = zk.present_credit_credential(
            creds[1],
            firms_sk[1],
            cohort,
            registry,
            verifier_context=b"Ergo6/PostSlashPeer",
            current_height=height + 10,
            required_max_tier=1,
            min_clean_cycles=12,
            aux_rand=zk.blake2b256(b"vm-peer1"),
        )
        in_box1 = make_verifier_box(registry.root_digest33, slash_cnt=1, tx_id="06" * 32)
        out_box1 = make_verifier_box(registry.root_digest33, slash_cnt=1, tx_id="07" * 32)
        ctx4 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[cohort_data_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st4, res4 = exec_vm(ctx4)
        dlogs4, dhts4 = _collect_sigma_leaves(res4.get("value"))
        record_case(
            "pos_action0_honest_peer_with_live_avl_slash_exclusion_dht",
            "accept",
            st4,
            res4,
            st4 == 200 and len(dlogs4) == 5 and len(dhts4) == 3,
            {"dlog_leaves": len(dlogs4), "dht_leaves": len(dhts4)},
        )

        # --- CASE 5 (Positive): Action 2 O(1) L1 Optimistic Dispute Fallback Verification ---
        idx0_key = zk.compute_indexed_slash_key(0)
        idx0_prf = registry.avl_tree.serialize_ergo_lookup_proof(idx0_key)
        ex0 = pres1_post_slash.slash_exclusions[0]
        ctx5 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[cohort_data_box],
            extension={
                "0": sigma_byte(2),
                "1": sigma_coll_group_element(
                    [g_b, g_b, g_b, g_b, pres1_post_slash.u_bytes, pres1_post_slash.v_bytes]
                ),
                "2": sigma_int(0),
                "3": sigma_coll_group_element([ex0.w_slash_bytes]),
                "4": sigma_coll_coll_byte([idx0_prf]),
            },
        )
        st5, res5 = exec_vm(ctx5)
        _, dhts5 = _collect_sigma_leaves(res5.get("value"))
        record_case(
            "pos_action2_o1_l1_avl_dispute_fallback",
            "accept",
            st5,
            res5,
            st5 == 200 and len(dhts5) == 1,
            {"dht_leaves": len(dhts5)},
        )

        # ------------------------------------------------------------------
        # 13 HOSTILE / ADVERSARIAL EXPLOIT REJECTIONS (All Must Reduce to False!)
        # ------------------------------------------------------------------

        # --- ADV 1: Slashed Firm 0 Replays `W_0 == V` Against Live AVL+ Slash Tree ---
        ext_slashed_replay = build_action0_ext(pres1_post_slash)
        ext_slashed_replay["3"] = sigma_coll_group_element([pres1_post_slash.v_bytes])
        ctx_adv1 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[cohort_data_box],
            extension=ext_slashed_replay,
        )
        st_a1, res_a1 = exec_vm(ctx_adv1)
        record_case(
            "adv_slashed_firm_revocation_tag_replay_rejected",
            "reject",
            st_a1,
            res_a1,
            st_a1 == 200 and res_a1.get("value") == NO,
        )

        # --- ADV 2: Slashed Firm Omits Active Slash Exclusion Witness (`ws = []` when `cfg(2) == 1`) ---
        ext_omit = dict(build_action0_ext(pres1_post_slash))
        ext_omit["3"] = sigma_coll_group_element([])
        ext_omit["4"] = sigma_coll_coll_byte([])
        ctx_adv2 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[cohort_data_box],
            extension=ext_omit,
        )
        st_a2, res_a2 = exec_vm(ctx_adv2)
        record_case(
            "adv_omit_active_slash_witness_rejected",
            "reject",
            st_a2,
            res_a2,
            st_a2 == 200 and res_a2.get("value") == NO,
        )

        # --- ADV 3: Expired Credential Replay (`HEIGHT == expiry_height + 1`) ---
        ctx_adv3 = make_ergo_context(
            height=expiry_h + 1,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[cohort_data_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st_a3, res_a3 = exec_vm(ctx_adv3)
        record_case(
            "adv_expired_credential_replay_rejected",
            "reject",
            st_a3,
            res_a3,
            st_a3 == 200 and res_a3.get("value") == NO,
        )

        # --- ADV 4: Tier Upgrade Forgery (Tier-3 Cohort Presented to Prime Max-Tier-1 Vault) ---
        tier3_coh_box = make_ergo_box(
            value=1_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(bureau.group_pubkey_bytes),
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_coll_group_element(cohort.neg_leaf_commitments),
                "R5": sigma_coll_int([3, 0, cohort.expiry_height]),
                "R6": sigma_group_element(h_rev_b),
                "R7": sigma_group_element(
                    zk.compute_cohort_attribute_point(3, 0, cohort.expiry_height)
                ),
            },
            tx_id_hex="cd" * 32,
        )
        ctx_adv4 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[tier3_coh_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st_a4, res_a4 = exec_vm(ctx_adv4)
        record_case(
            "adv_tier3_upgrade_to_prime_tier1_rejected",
            "reject",
            st_a4,
            res_a4,
            st_a4 == 200 and res_a4.get("value") == NO,
        )

        # --- ADV 5: Insufficient Clean Settlement Cycles (`minCycles = 4 < cfg(1) = 12`) ---
        low_cycles_coh_box = make_ergo_box(
            value=1_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(bureau.group_pubkey_bytes),
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_coll_group_element(cohort.neg_leaf_commitments),
                "R5": sigma_coll_int([1, 4, cohort.expiry_height]),
                "R6": sigma_group_element(h_rev_b),
                "R7": sigma_group_element(
                    zk.compute_cohort_attribute_point(1, 4, cohort.expiry_height)
                ),
            },
            tx_id_hex="ce" * 32,
        )
        ctx_adv5 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[low_cycles_coh_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st_a5, res_a5 = exec_vm(ctx_adv5)
        record_case(
            "adv_insufficient_clean_settlement_cycles_rejected",
            "reject",
            st_a5,
            res_a5,
            st_a5 == 200 and res_a5.get("value") == NO,
        )

        # --- ADV 6: Unauthenticated Forged Cohort Box (Wrong Singleton Token ID) ---
        fake_tok_coh_box = make_ergo_box(
            value=1_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(bureau.group_pubkey_bytes),
            creation_height=1_940_000,
            assets=[{"tokenId": "99" * 32, "amount": 1}],
            registers={
                "R4": sigma_coll_group_element(cohort.neg_leaf_commitments),
                "R5": sigma_coll_int(
                    [cohort.tier_bucket, cohort.min_clean_cycles, cohort.expiry_height]
                ),
                "R6": sigma_group_element(h_rev_b),
                "R7": sigma_group_element(coh_attr_b),
            },
            tx_id_hex="cf" * 32,
        )
        ctx_adv6 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[fake_tok_coh_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st_a6, res_a6 = exec_vm(ctx_adv6)
        record_case(
            "adv_unauthenticated_cohort_token_spoof_rejected",
            "reject",
            st_a6,
            res_a6,
            st_a6 == 200 and res_a6.get("value") == NO,
        )

        # --- ADV 7: Algebraic `sk_rep` Binding Tamper (`V + Delta != E`) ---
        bad_bind_ext = build_action0_ext(pres1_post_slash)
        tampered_pts = [
            pres1_post_slash.c_cred_bytes,
            pres1_post_slash.j_ctx_bytes,
            pres1_post_slash.w_ctx_bytes,
            pres1_post_slash.d_prime_bytes,
            pres1_post_slash.u_bytes,
            pres1_post_slash.u_bytes,  # Corrupted V := U -> breaks V + Delta == E
            pres1_post_slash.e_bytes,
            pres1_post_slash.delta_bytes,
        ]
        bad_bind_ext["1"] = sigma_coll_group_element(tampered_pts)
        ctx_adv7 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[cohort_data_box],
            extension=bad_bind_ext,
        )
        st_a7, res_a7 = exec_vm(ctx_adv7)
        record_case(
            "adv_sk_rep_homomorphic_binding_tamper_rejected",
            "reject",
            st_a7,
            res_a7,
            st_a7 == 200 and res_a7.get("value") == NO,
        )

        # --- ADV 8: Degenerate Dynamic DHT Base (`jCtx == uPt`) Rejected ---
        degen_ext = build_action0_ext(pres1_post_slash)
        degen_pts = [
            pres1_post_slash.c_cred_bytes,
            pres1_post_slash.u_bytes,  # jCtx == uPt forbidden
            pres1_post_slash.v_bytes,
            pres1_post_slash.d_prime_bytes,
            pres1_post_slash.u_bytes,
            pres1_post_slash.v_bytes,
            pres1_post_slash.e_bytes,
            pres1_post_slash.delta_bytes,
        ]
        degen_ext["1"] = sigma_coll_group_element(degen_pts)
        ctx_adv8 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[cohort_data_box],
            extension=degen_ext,
        )
        st_a8, res_a8 = exec_vm(ctx_adv8)
        record_case(
            "adv_degenerate_jctx_equals_u_rejected",
            "reject",
            st_a8,
            res_a8,
            st_a8 == 200 and res_a8.get("value") == NO,
        )

        # --- ADV 9: AVL+ Slash Tree Root Wipe Attempt on Action 0 ---
        wiped_out = make_verifier_box(
            bytes.fromhex(zk.SCOREX_EMPTY_DIGEST_HEX), slash_cnt=1, tx_id="08" * 32
        )
        ctx_adv9 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[wiped_out],
            data_boxes=[cohort_data_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st_a9, res_a9 = exec_vm(ctx_adv9)
        record_case(
            "adv_avl_slash_tree_root_mutation_on_action0_rejected",
            "reject",
            st_a9,
            res_a9,
            st_a9 == 200 and res_a9.get("value") == NO,
        )

        # --- ADV 10: Wrong V20 Sidecar Slot 4 Module Digest Pin (`R7[128..160]`) Rejected ---
        wrong_v20_vault_in = make_ergo_box(
            value=10_000_000_000,
            ergo_tree_hex=vault_comp["ergo_tree_hex"],
            creation_height=1_940_000,
            assets=[{"tokenId": vault_nft, "amount": 1}, {"tokenId": bill_auth, "amount": 33}],
            registers={**vault_regs, "R7": sigma_coll_byte(b"\x22" * 160)},
            tx_id_hex="09" * 32,
            index=0,
        )
        ctx_adv10_vault = make_ergo_context(
            height=height,
            boxes_to_spend=[wrong_v20_vault_in, in_box0],
            outputs=[v20_vault_out, out_box0],
            self_index=0,
            data_boxes=[cohort_data_box],
            extensions=cospend_exts,
        )
        st_a10_v, res_a10_v = exec_vm(ctx_adv10_vault, script_src=srcs["v20_microkernel_vault.es"])
        assert st_a10_v == 200 and res_a10_v.get("value") == NO, (st_a10_v, res_a10_v)

        ctx_adv10 = make_ergo_context(
            height=height,
            boxes_to_spend=[wrong_v20_vault_in, in_box0],
            outputs=[v20_vault_out, out_box0],
            self_index=1,
            data_boxes=[cohort_data_box],
            extensions=cospend_exts,
        )
        st_a10, res_a10 = exec_vm(ctx_adv10)
        record_case(
            "adv_wrong_v20_sidecar_slot4_digest_pin_rejected",
            "reject",
            st_a10,
            res_a10,
            st_a10 == 200 and res_a10.get("value") == NO,
            {"vault_rejected_false": res_a10_v.get("value") == NO},
        )

        # --- ADV 11 (`V110-WB-CRIT-01`): Unprivileged `500.002 ERG + VAULT_NFT + 33 BILL_AUTH` Drain on `a == 4` ---
        _, caller_pk = S.keypair_from_seed(b"wb-crit01-unprivileged-drainer")
        dummy_tok = "ab" * 32
        vault_500_in = make_ergo_box(
            value=500_002_000_000,
            ergo_tree_hex=vault_comp["ergo_tree_hex"],
            creation_height=1_940_000,
            assets=[{"tokenId": vault_nft, "amount": 1}, {"tokenId": bill_auth, "amount": 33}],
            registers=vault_regs,
            tx_id_hex="1a" * 32,
            index=0,
        )
        dummy_slot4_in = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=1_940_000,
            assets=[{"tokenId": dummy_tok, "amount": 1}],
            registers={
                "R4": sigma_avl_tree(bytes.fromhex(zk.SCOREX_EMPTY_DIGEST_HEX), tree_flags=0x07, key_length=32),
                "R5": sigma_coll_int([1, 0, 0]),
                "R6": sigma_group_element(caller_pk),
            },
            tx_id_hex="1b" * 32,
            index=0,
        )
        caller_drain_out = make_ergo_box(
            value=500_001_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(caller_pk),
            creation_height=height,
            assets=[{"tokenId": vault_nft, "amount": 1}, {"tokenId": bill_auth, "amount": 33}],
            registers={},
            tx_id_hex="1c" * 32,
            index=0,
        )
        dummy_slot4_out = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=height,
            assets=[{"tokenId": dummy_tok, "amount": 1}],
            registers={
                "R4": sigma_avl_tree(registry.root_digest33, tree_flags=0x07, key_length=32),
                "R5": sigma_coll_int([1, 0, 1]),
                "R6": sigma_group_element(caller_pk),
            },
            tx_id_hex="1c" * 32,
            index=1,
        )
        drain_exts = [{"0": sigma_byte(4)}, {"0": sigma_byte(1)}]
        # Sub-check A1: Exact Lane 4 empty-register P2PK drain -> Vault throws None.get (HTTP 400), Slot 4 returns NO
        ctx_crit01_empty_regs = make_ergo_context(
            height=height,
            boxes_to_spend=[vault_500_in, dummy_slot4_in],
            outputs=[caller_drain_out, dummy_slot4_out],
            self_index=0,
            extensions=drain_exts,
        )
        st_c1_empty, res_c1_empty = exec_vm(ctx_crit01_empty_regs, script_src=srcs["v20_microkernel_vault.es"])
        assert st_c1_empty == 400 or res_c1_empty.get("value") == NO, (st_c1_empty, res_c1_empty)

        # Sub-check A2: Register-stuffed P2PK drain (copies R4..R9 to avoid None.get) -> BOTH reduce to HTTP 200 NO
        caller_drain_with_regs_out = make_ergo_box(
            value=500_001_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(caller_pk),
            creation_height=height,
            assets=[{"tokenId": vault_nft, "amount": 1}, {"tokenId": bill_auth, "amount": 33}],
            registers=vault_regs,
            tx_id_hex="1c" * 32,
            index=0,
        )
        ctx_crit01_vault = make_ergo_context(
            height=height,
            boxes_to_spend=[vault_500_in, dummy_slot4_in],
            outputs=[caller_drain_with_regs_out, dummy_slot4_out],
            self_index=0,
            extensions=drain_exts,
        )
        st_c1_v, res_c1_v = exec_vm(ctx_crit01_vault, script_src=srcs["v20_microkernel_vault.es"])
        assert st_c1_v == 200 and res_c1_v.get("value") == NO, (st_c1_v, res_c1_v)

        ctx_crit01_slot4 = make_ergo_context(
            height=height,
            boxes_to_spend=[vault_500_in, dummy_slot4_in],
            outputs=[caller_drain_with_regs_out, dummy_slot4_out],
            self_index=1,
            extensions=drain_exts,
        )
        st_c1_s, res_c1_s = exec_vm(ctx_crit01_slot4)
        assert st_c1_s == 200 and res_c1_s.get("value") == NO, (st_c1_s, res_c1_s)

        # Also verify 1-nanoERG shave even with real `(BILL_AUTH, 1L)` Slot 4 on `act == 0` reduces to NO on BOTH inputs
        vault_500_shaved_out = make_ergo_box(
            value=500_001_999_999,
            ergo_tree_hex=vault_comp["ergo_tree_hex"],
            creation_height=height,
            assets=[{"tokenId": vault_nft, "amount": 1}, {"tokenId": bill_auth, "amount": 33}],
            registers=vault_regs,
            tx_id_hex="1d" * 32,
            index=0,
        )
        ctx_crit01_shave_v = make_ergo_context(
            height=height,
            boxes_to_spend=[vault_500_in, in_box0],
            outputs=[vault_500_shaved_out, out_box0],
            self_index=0,
            data_boxes=[cohort_data_box],
            extensions=cospend_exts,
        )
        st_c1_sv, res_c1_sv = exec_vm(ctx_crit01_shave_v, script_src=srcs["v20_microkernel_vault.es"])
        assert st_c1_sv == 200 and res_c1_sv.get("value") == NO, (st_c1_sv, res_c1_sv)
        ctx_crit01_shave_s = make_ergo_context(
            height=height,
            boxes_to_spend=[vault_500_in, in_box0],
            outputs=[vault_500_shaved_out, out_box0],
            self_index=1,
            data_boxes=[cohort_data_box],
            extensions=cospend_exts,
        )
        st_c1_ss, res_c1_ss = exec_vm(ctx_crit01_shave_s)
        assert st_c1_ss == 200 and res_c1_ss.get("value") == NO, (st_c1_ss, res_c1_ss)

        record_case(
            "adv_wb_crit01_unprivileged_500erg_vault_drain_rejected",
            "reject",
            st_c1_v,
            res_c1_v,
            st_c1_v == 200 and res_c1_v.get("value") == NO and res_c1_s.get("value") == NO,
            {
                "vault_drain_rejected": res_c1_v.get("value") == NO,
                "slot4_dummy_act1_rejected": res_c1_s.get("value") == NO,
                "vault_1nanoerg_shave_rejected": res_c1_sv.get("value") == NO and res_c1_ss.get("value") == NO,
            },
        )

        # --- ADV 12 (`V110-WB-CRIT-02`): Lane 4 Zero-Secret Tier-1 Prime Forgery (`p1 = p0 - p3 - gens(1) - p2`, `slashCnt = 1`) ---
        # Sole cohort member `firms_sk[0]` is already slashed in `in_box1.R4` (`slashCnt = 1`).
        _, sole_cohort = bureau.issue_blind_batch_cohort(
            [reqs[0]], signer_ids=(1, 2), aux_rand=zk.blake2b256(b"vm-sole-slashed-coh")
        )
        sole_coh_attr_b = zk.compute_cohort_attribute_point(
            sole_cohort.tier_bucket, sole_cohort.min_clean_cycles, sole_cohort.expiry_height
        )
        sole_slashed_coh_box = make_ergo_box(
            value=1_000_000,
            ergo_tree_hex=p2pk_ergo_tree_hex(bureau.group_pubkey_bytes),
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_coll_group_element(sole_cohort.neg_leaf_commitments),
                "R5": sigma_coll_int(
                    [sole_cohort.tier_bucket, sole_cohort.min_clean_cycles, sole_cohort.expiry_height]
                ),
                "R6": sigma_group_element(h_rev_b),
                "R7": sigma_group_element(sole_coh_attr_b),
            },
            tx_id_hex="2a" * 32,
        )
        # Attacker knows ZERO bureau secrets: picks arbitrary scalars k0, s_fake != firms_sk[0], r_f, d_f, z_ctx
        k0_f = 1337
        s_fake = 424242
        r_f = 987654321
        d_f = 555555
        z_ctx_f = 777777
        nb0_pt = zk.decode_point(sole_cohort.neg_leaf_commitments[0])
        b0_pt = (nb0_pt[0], (-nb0_pt[1]) % zk.P)
        p0_f = zk.point_add(b0_pt, zk.point_mul(k0_f, zk.G))
        u_f = zk.point_mul(r_f, zk.H_REV)
        v_f = zk.point_mul((r_f * s_fake) % zk.N, zk.H_REV)
        delta_f = zk.point_mul(d_f, zk.G)
        e_f = zk.point_add(v_f, delta_f)
        r_f_inv = pow(r_f, -1, zk.N)
        p3_f = zk.point_mul(r_f_inv, e_f)
        p1_f = zk.point_mul(z_ctx_f, u_f)
        p2_wctx_f = zk.point_mul(z_ctx_f, v_f)
        w0_f = zk.point_mul(r_f, zk.decode_point(q_slashed0))  # r_f * (firms_sk[0] * H_REV) != v_f
        forged_ext_crit02 = {
            "0": sigma_byte(0),
            "1": sigma_coll_group_element(
                [
                    zk.encode_point(p0_f),
                    zk.encode_point(p1_f),
                    zk.encode_point(p2_wctx_f),
                    zk.encode_point(p3_f),
                    zk.encode_point(u_f),
                    zk.encode_point(v_f),
                    zk.encode_point(e_f),
                    zk.encode_point(delta_f),
                ]
            ),
            "3": sigma_coll_group_element([zk.encode_point(w0_f)]),
            "4": sigma_coll_coll_byte([idx0_prf]),
        }
        ctx_crit02 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[sole_slashed_coh_box],
            extension=forged_ext_crit02,
        )
        st_c2, res_c2 = exec_vm(ctx_crit02)
        assert st_c2 == 200 and res_c2.get("value") == NO, (st_c2, res_c2)

        # Sub-check B: If attacker forces `p3_alt = p0_f - coh.R7` and `e_alt = r_f * p3_alt`,
        # then for any provable `<G>` point `delta_f`, `v_f * delta_f == e_alt` fails closed (`NO`)!
        coh_attr_pt = zk.decode_point(sole_coh_attr_b)
        neg_coh_attr_pt = (coh_attr_pt[0], (-coh_attr_pt[1]) % zk.P)
        p3_alt = zk.point_add(p0_f, neg_coh_attr_pt)
        e_alt = zk.point_mul(r_f, p3_alt)
        forged_ext_crit02_alt = dict(forged_ext_crit02)
        forged_ext_crit02_alt["1"] = sigma_coll_group_element(
            [
                zk.encode_point(p0_f),
                zk.encode_point(p1_f),
                zk.encode_point(p2_wctx_f),
                zk.encode_point(p3_alt),
                zk.encode_point(u_f),
                zk.encode_point(v_f),
                zk.encode_point(e_alt),
                zk.encode_point(delta_f),
            ]
        )
        ctx_crit02_alt = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[out_box1],
            data_boxes=[sole_slashed_coh_box],
            extension=forged_ext_crit02_alt,
        )
        st_c2_alt, res_c2_alt = exec_vm(ctx_crit02_alt)
        assert st_c2_alt == 200 and res_c2_alt.get("value") == NO, (st_c2_alt, res_c2_alt)

        record_case(
            "adv_wb_crit02_zero_secret_p1_tier1_forgery_post_slash_rejected",
            "reject",
            st_c2,
            res_c2,
            st_c2 == 200 and res_c2.get("value") == NO and res_c2_alt.get("value") == NO,
            {
                "zero_secret_p1_forgery_rejected": res_c2.get("value") == NO,
                "forced_p3_delta_mismatch_rejected": res_c2_alt.get("value") == NO,
            },
        )

        # --- ADV 13 (`V110-WB-MED-01`): `AvlTree.keyLength = 1` Bricking + `R7` Box-Stuffing Wall ---
        bricked_keylen1_act0_out = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_avl_tree(registry.root_digest33, tree_flags=0x07, key_length=1),
                "R5": sigma_coll_int([1, 12, 1]),
                "R6": sigma_group_element(bureau.group_pubkey_bytes),
            },
            tx_id_hex="3a" * 32,
        )
        ctx_med01_k1_act0 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[bricked_keylen1_act0_out],
            data_boxes=[cohort_data_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st_m1_a0, res_m1_a0 = exec_vm(ctx_med01_k1_act0)
        assert st_m1_a0 == 200 and res_m1_a0.get("value") == NO, (st_m1_a0, res_m1_a0)

        # Variant B: `act == 1` slash update trying to brick `keyLength = 1`
        bricked_keylen1_act1_out = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_avl_tree(registry.root_digest33, tree_flags=0x07, key_length=1),
                "R5": sigma_coll_int([1, 12, 1]),
                "R6": sigma_group_element(bureau.group_pubkey_bytes),
            },
            tx_id_hex="3b" * 32,
        )
        ctx_med01_k1_act1 = make_ergo_context(
            height=height + 5,
            boxes_to_spend=[in_box0],
            outputs=[bricked_keylen1_act1_out],
            extension={"0": sigma_byte(1)},
        )
        st_m1_a1, res_m1_a1 = exec_vm(ctx_med01_k1_act1)
        assert st_m1_a1 == 200 and res_m1_a1.get("value") == NO, (st_m1_a1, res_m1_a1)

        # Variant C: `R7` stuffing (both 2,800B > 1,000B AND 8B small R7 <= 1,000B)
        stuffed_2800_out = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_avl_tree(registry.root_digest33, tree_flags=0x07, key_length=32),
                "R5": sigma_coll_int([1, 12, 1]),
                "R6": sigma_group_element(bureau.group_pubkey_bytes),
                "R7": sigma_coll_byte(b"\xee" * 2800),
            },
            tx_id_hex="3c" * 32,
        )
        ctx_med01_r7_big = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[stuffed_2800_out],
            data_boxes=[cohort_data_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st_m1_big, res_m1_big = exec_vm(ctx_med01_r7_big)
        assert st_m1_big == 200 and res_m1_big.get("value") == NO, (st_m1_big, res_m1_big)

        stuffed_8b_out = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_avl_tree(registry.root_digest33, tree_flags=0x07, key_length=32),
                "R5": sigma_coll_int([1, 12, 1]),
                "R6": sigma_group_element(bureau.group_pubkey_bytes),
                "R7": sigma_coll_byte(b"\xee" * 8),
            },
            tx_id_hex="3d" * 32,
        )
        ctx_med01_r7_small = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[in_box1],
            outputs=[stuffed_8b_out],
            data_boxes=[cohort_data_box],
            extension=build_action0_ext(pres1_post_slash),
        )
        st_m1_sm, res_m1_sm = exec_vm(ctx_med01_r7_small)
        assert st_m1_sm == 200 and res_m1_sm.get("value") == NO, (st_m1_sm, res_m1_sm)

        record_case(
            "adv_wb_med01_avl_keylength1_and_r7_box_stuffing_rejected",
            "reject",
            st_m1_a0,
            res_m1_a0,
            (
                st_m1_a0 == 200
                and res_m1_a0.get("value") == NO
                and res_m1_a1.get("value") == NO
                and res_m1_big.get("value") == NO
                and res_m1_sm.get("value") == NO
            ),
            {
                "act0_keylength1_rejected": res_m1_a0.get("value") == NO,
                "act1_keylength1_rejected": res_m1_a1.get("value") == NO,
                "r7_2800b_stuffing_rejected": res_m1_big.get("value") == NO,
                "r7_8b_stuffing_rejected": res_m1_sm.get("value") == NO,
            },
        )

        # --- ADV 14 (`V110-FINAL-HIGH-02`): `act == 2` Unprivileged `R6 -> P_burn` via `R7` Suffix Shift ---
        hot_sk_h2 = 1
        while True:
            cand_hot = zk.encode_point(zk.point_mul(hot_sk_h2, zk.G))
            if cand_hot[31] == 0x02:  # valid 2-byte Sigma SByte constant `0x02 || cand_hot[32]`
                break
            hot_sk_h2 += 1
        p_burn = None
        for x0 in range(256):
            x_int = int.from_bytes(bytes([x0]) + cand_hot[:31], "big")
            if x_int == 0 or x_int >= zk.P:
                continue
            rhs = (pow(x_int, 3, zk.P) + 7) % zk.P
            y_int = pow(rhs, (zk.P + 1) // 4, zk.P)
            if (y_int * y_int) % zk.P == rhs:
                p_burn = bytes([0x02 if (y_int % 2 == 0) else 0x03, x0]) + cand_hot[:31]
                break
        assert p_burn is not None and p_burn != cand_hot and (p_burn[2:33] + cand_hot[31:33]) == cand_hot

        h2_in = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=1_940_000,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": sigma_avl_tree(registry.root_digest33, tree_flags=0x07, key_length=32),
                "R5": sigma_coll_int([1, 12, 1]),
                "R6": sigma_group_element(cand_hot),
            },
            tx_id_hex="3e" * 32,
        )
        h2_mut_out = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=1_940_010,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": h2_in["additionalRegisters"]["R4"],
                "R5": h2_in["additionalRegisters"]["R5"],
                "R6": sigma_group_element(p_burn),
                "R7": cand_hot[31:33].hex(),
            },
            tx_id_hex="3f" * 32,
        )
        raw_h2_mut = serialize_ergo_box(
            value=h2_mut_out["value"],
            ergo_tree_hex=h2_mut_out["ergoTree"],
            creation_height=h2_mut_out["creationHeight"],
            assets=h2_mut_out["assets"],
            registers=h2_mut_out["additionalRegisters"],
            tx_id_hex=h2_mut_out["transactionId"],
            index=h2_mut_out["index"],
        )
        assert len(raw_h2_mut) <= 1000
        assert raw_h2_mut[-66:-33] == cand_hot
        r_h2 = 5
        u_h2 = zk.encode_point(zk.point_mul(r_h2, zk.H_REV))
        slashed_q0 = zk.point_mul(firms_sk[0], zk.H_REV)
        w_h2 = zk.encode_point(zk.point_mul(r_h2, slashed_q0))
        v_h2 = zk.encode_point(zk.point_mul(7, zk.G))
        ext_h2_act2 = {
            "0": sigma_byte(2),
            "1": sigma_coll_group_element([g_b, g_b, g_b, g_b, u_h2, v_h2]),
            "2": sigma_int(0),
            "3": sigma_coll_group_element([w_h2]),
            "4": sigma_coll_coll_byte([idx0_prf]),
        }
        ctx_h2_overlap = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[h2_in],
            outputs=[h2_mut_out],
            data_boxes=[cohort_data_box],
            extension=ext_h2_act2,
        )
        st_h2, res_h2 = exec_vm(ctx_h2_overlap)
        assert st_h2 == 200 and res_h2.get("value") == NO, (st_h2, res_h2)

        # Variant B: preserve `R6 == cand_hot` while stuffing a 2-byte `SByte` `R7` -> must also reject
        h2_r7_2b_out = make_ergo_box(
            value=2_000_000,
            ergo_tree_hex=ergo_tree_hex,
            creation_height=1_940_010,
            assets=[{"tokenId": bureau_nft, "amount": 1}],
            registers={
                "R4": h2_in["additionalRegisters"]["R4"],
                "R5": h2_in["additionalRegisters"]["R5"],
                "R6": sigma_group_element(cand_hot),
                "R7": "0201",
            },
            tx_id_hex="40" * 32,
        )
        ctx_h2_r7 = make_ergo_context(
            height=height + 10,
            boxes_to_spend=[h2_in],
            outputs=[h2_r7_2b_out],
            data_boxes=[cohort_data_box],
            extension=ext_h2_act2,
        )
        st_h2_r7, res_h2_r7 = exec_vm(ctx_h2_r7)
        assert st_h2_r7 == 200 and res_h2_r7.get("value") == NO, (st_h2_r7, res_h2_r7)

        record_case(
            "adv_final_high02_r6_overwrite_p_burn_via_r7_suffix_rejected",
            "reject",
            st_h2,
            res_h2,
            (
                st_h2 == 200
                and res_h2.get("value") == NO
                and st_h2_r7 == 200
                and res_h2_r7.get("value") == NO
            ),
            {
                "hot_key_trial_index": hot_sk_h2,
                "mutated_box_bytes": h2_mut_out["_serialized_bytes_len"],
                "r6_p_burn_suffix_shift_rejected": res_h2.get("value") == NO,
                "r7_2b_sbyte_stuffing_rejected": res_h2_r7.get("value") == NO,
            },
        )

    pos_count = sum(1 for c in cases if c["expected"] == "accept")
    adv_count = sum(1 for c in cases if c["expected"] == "reject")

    receipt: dict[str, Any] = {
        "engine": f"ergo-{app_version} offline /script/executeWithContext",
        "jar_sha256": S.EXPECTED_JAR_SHA256,
        "contract_file": CONTRACT_PATH.name,
        "source_sha256": src_sha256,
        "p2s_address": p2s_addr,
        "ergo_tree_hex": ergo_tree_hex,
        "ergo_tree_bytes": ergo_tree_bytes,
        "ergo_tree_blake2b256": ergo_tree_digest,
        "module_table_160_hex": module_table_160.hex(),
        "live_full_ergo_box_bytes": live_full_box_bytes,
        "worst_case_full_ergo_box_bytes": worst_full_box_bytes,
        "under_1000b_full_box_limit": worst_full_box_bytes <= 1000,
        "headroom_below_1000b_bytes": 1000 - worst_full_box_bytes,
        "size_probe": {
            "full_box_bytes": worst_full_box_bytes,
            "tree_bytes": ergo_tree_bytes,
            "box_id": worst_box["boxId"],
            "check_script": probe_src,
            "result": probe_res,
        },
        "contracts": {
            "v20_credit_tier_verifier.es": {
                "file": "v20_credit_tier_verifier.es",
                "source_sha256": src_sha256,
                "p2s_address": p2s_addr,
                "ergo_tree_bytes": ergo_tree_bytes,
                "ergo_tree_blake2b256": ergo_tree_digest,
                "live_full_box_bytes": live_full_box_bytes,
                "full_box_bytes": worst_full_box_bytes,
                "max_allowed_box_bytes": 1000,
                "headroom_to_bar": 1000 - worst_full_box_bytes,
                "headroom_to_ergo_max": 4096 - worst_full_box_bytes,
            },
            "v20_microkernel_vault.es": {
                "file": "v20_microkernel_vault.es",
                "source_sha256": vault_comp["source_sha256"],
                "p2s_address": vault_comp["p2s_address"],
                "ergo_tree_bytes": vault_comp["ergo_tree_bytes"],
                "ergo_tree_blake2b256": vault_comp["ergo_tree_blake2b256"],
                "full_box_bytes": worst_case_covenant_box_bytes(
                    "v20_microkernel_vault.es", vault_comp["ergo_tree_hex"]
                ),
            },
        },
        "cases_passed": len(cases),
        "cases_total": len(cases),
        "positive_cases": pos_count,
        "adversarial_rejections": adv_count,
        "cases": cases,
    }

    if write_receipt:
        OUT_PROOFS.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        shutil.copyfile(OUT_PROOFS, PKG_DATA / OUT_PROOFS.name)

    return receipt


def main() -> int:
    receipt = run_ergo6_verification(write_receipt=True)
    print(
        f"V20_CREDIT_BUREAU_VM_PROOFS_OK: {receipt['cases_passed']}/{receipt['cases_total']} "
        f"({receipt['positive_cases']} positive, {receipt['adversarial_rejections']} hostile) | "
        f"tree={receipt['ergo_tree_bytes']}B | live_box={receipt['live_full_ergo_box_bytes']}B | "
        f"worst_box={receipt['worst_case_full_ergo_box_bytes']}B (<= 1,000B)",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
