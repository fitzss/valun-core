"""Offline Unmodified `ergo-6.0.8.jar` VM Compiler, Box-Size Prober & Stateful Proof Suite.

Compiles & verifies:
  - `v20_microkernel_vault.es` (5-slot 160B R7 table, full worst-case box <= 1,350 B)
  - `v20_mod_predicate_claim.es` (`Sidecar Slot 3`, full worst-case box <= 2,500 B)
  - `pred_agent_mandate_breach.es` (full worst-case box <= 1,000 B)
  - `pred_btc_non_delivery.es` (full worst-case box <= 1,000 B)
  - `pred_unpaid_bill.es` (full worst-case box <= 1,000 B)
  - `pred_l2_equivocation.es` (full worst-case box <= 1,000 B)
  - Companion V20 (`v20_prorata_liquidation_pool.es`, `v20_dark_bill.es`, `v20_mod_underwrite_quota.es`,
    `v20_mod_freeze_option.es`, `v20_pair_clear.es`), V14 (`v14_bitcoin_header_relay.es`), and
    V18.2 (`v18_constant_shape_zeroleak_v2.es`) covenants.

Every positive transaction is verified BOTH via `/script/executeWithContext` AND full wire
serialization + `AppkitProvingInterpreter` + `ErgoInterpreter.verify` + `statefulValidity`
in `WarrantySigned.scala` on unmodified `ergo-6.0.8.jar`.
"""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
import json
from pathlib import Path
import struct
from typing import Any

import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from enclave.tee_attestation import build_state_receipt_message
from valun_core import blind_warrant as BW
from valun_core import frost_threshold as FT
from valun_core import surety_kernel as S
from valun_core.schnorr import schnorr_verify as ft_schnorr_verify

CONTRACTS_DIR = HERE
SCALA_DRIVER = HERE / "WarrantySigned.scala"
OUT_PROOFS = HERE / "WARRANTY_KERNEL_VM_PROOFS.json"
PKG_DATA = ROOT / "valun_core" / "package_data"

E = 10**9
PAD = S.PAD_NANOERG
MOD_VAL = S.MOD_VALUE_NANOERG
FLOOR = 2 * PAD
UNIT = S.UNIT_NANOERG
MAX_BILL = S.MAX_BILL_FACE_NANOERG
BOND = S.OPTION_BOND_PER_BILL
MATURITY = 1_944_000
DUE = MATURITY + S.GRACE_BLOCKS
OPT_OPEN = DUE + S.OPTION_DEFER_BLOCKS
BASE_H = MATURITY - 10_000

YES = {"op": -45, "condition": True}
NO = {"op": -46, "condition": False}

VAULT_NFT = bytes.fromhex("31" * 32)
BILL_AUTH = bytes.fromhex("32" * 32)
FOREIGN_NFT = bytes.fromhex("71" * 32)
FOREIGN_AUTH = bytes.fromhex("72" * 32)
RELAY_NFT = bytes.fromhex("51" * 32)
BEACON_NFT = bytes.fromhex("52" * 32)
V182_BILL_TOKEN = bytes.fromhex("61" * 32)


@dataclass
class TxSpec:
    height: int
    ins: list[dict[str, Any]]
    outs: list[dict[str, Any]]
    exts: list[dict[str, str]]
    keys: list[list[int]]
    data_boxes: list[dict[str, Any]] | None = None
    burn: bool = False
    predicate: str | None = None


def token(tid_bytes: bytes, amount: int) -> dict[str, Any]:
    return {"tokenId": tid_bytes.hex(), "amount": int(amount)}


def inventory(boxes: list[dict[str, Any]]) -> Counter[str]:
    c: Counter[str] = Counter()
    for b in boxes:
        for t in b.get("assets") or []:
            c[t["tokenId"]] += int(t["amount"])
    return c


def main() -> int:
    contract_versions = {
        "v20_microkernel_vault.es": 1,
        "v20_mod_underwrite_quota.es": 1,
        "v20_mod_freeze_option.es": 1,
        "v20_pair_clear.es": 1,
        "v20_mod_predicate_claim.es": 1,
        "v20_credit_tier_verifier.es": 1,
        "v20_prorata_liquidation_pool.es": 1,
        "v20_dark_bill.es": 1,
        "pred_agent_mandate_breach.es": 1,
        "pred_btc_non_delivery.es": 1,
        "pred_unpaid_bill.es": 1,
        "pred_l2_equivocation.es": 1,
        "v14_bitcoin_header_relay.es": 3,
        "v14_btc_settled_real_bill.es": 3,
        "v18_constant_shape_zeroleak_v2.es": 1,
    }

    srcs: dict[str, str] = {}
    compiled: dict[str, dict[str, Any]] = {}
    by_tree: dict[str, str] = {}
    measures: dict[str, dict[str, Any]] = {}
    cases: dict[str, dict[str, Any]] = {}
    sign_requests: dict[str, dict[str, Any]] = {}

    # Deterministic keys & 2-of-3 FROST quorums
    cold_sk, cold_pk = S.keypair_from_seed(b"cold")
    hot_sk, hot_pk = S.keypair_from_seed(b"hot")
    hot2_sk, hot2_pk = S.keypair_from_seed(b"hot2")
    treas_sk, treas_pk = S.keypair_from_seed(b"treasury")
    sponsor_sk, sponsor_pk = S.keypair_from_seed(b"sponsor")
    claimant_sk, claimant_pk = S.keypair_from_seed(b"claimant-merchant")
    bob_sk, bob_pk = S.keypair_from_seed(b"claimant-merchant-bob")
    attacker_sk, attacker_pk = S.keypair_from_seed(b"mempool-attacker")
    agent_sk, agent_pk = S.keypair_from_seed(b"ai-shopping-agent")
    bill_owner_sk, bill_owner_pk = S.keypair_from_seed(b"dark-bill-holder")
    debtor_sk, debtor_pk = S.keypair_from_seed(b"v182-debtor")
    creditor_sk, creditor_pk = S.keypair_from_seed(b"v182-creditor")

    warrant_quorum = S.FrostQuorum.run_dkg(b"valun-warrant-quorum", VAULT_NFT)
    rogue_quorum = S.FrostQuorum.run_dkg(b"rogue-foreign-quorum", FOREIGN_NFT)

    def make_real_frost_receipt_quorum(
        vnft: bytes, seed_base: int
    ) -> tuple[FT.Coordinator, list[FT.KeyShare], list[FT.NonceJournal], bytes]:
        pt = lambda i: S.encode_point(S.point_mul(i, S.G))
        roster = tuple(
            FT.Domain(i, pt(seed_base + i), S.blake2b256(bytes([seed_base & 0xFF, i])), pt(seed_base + 10 + i))
            for i in FT.IDS
        )
        ctx = FT.DKGContext(
            bytes(32),
            vnft,
            S.blake2b256(b"valun-l2-receipt-policy"),
            1,
            FT.ROLE_RECEIPT,
            S.blake2b256(f"l2-receipt-dkg-{seed_base}".encode()),
            roster,
        )
        cer = FT.Ceremony(ctx)
        dealers = {i: FT.FaFrostDealer(ctx, i) for i in FT.IDS}
        for i, d in dealers.items():
            cer.commit(i, d.seal)
        for i, d in dealers.items():
            cer.open(i, d.reveal(cer))
        shares = [cer.receive(i, {j: d.evaluation(cer, i) for j, d in dealers.items()}) for i in FT.IDS]
        journals = [FT.NonceJournal(":memory:") for _ in shares]
        signers = [FT.Signer(s, j, identity_secret=seed_base + s.id) for s, j in zip(shares, journals, strict=True)]
        return FT.Coordinator(signers), shares, journals, pt(seed_base + 99)

    def sign_byzantine_frost_receipt(
        shares: list[FT.KeyShare], group_pk: bytes, message: bytes, pair: tuple[int, int], tag: bytes
    ) -> bytes:
        lam = FT.lagrange(pair)
        a_id, b_id = pair
        sa = shares[a_id - 1].secret
        sb = shares[b_id - 1].secret
        for ctr in range(10_000):
            ka = S.det_scalar(b"valun/byz-l2-a/" + group_pk + message + tag + ctr.to_bytes(4, "big"))
            kb = S.det_scalar(b"valun/byz-l2-b/" + group_pk + message + tag + ctr.to_bytes(4, "big"))
            a_pt = S.point_add(S.point_mul(ka, S.G), S.point_mul(kb, S.G))
            if a_pt is None:
                continue
            a_bytes = S.encode_point(a_pt)
            e_bytes = S.blake2b256(a_bytes + message + group_pk)
            if e_bytes[0] >= 0x80:
                continue
            e_int = int.from_bytes(e_bytes, "big")
            if e_int == 0:
                continue
            za = (ka + e_int * lam[a_id] * sa) % S.N
            zb = (kb + e_int * lam[b_id] * sb) % S.N
            z = (za + zb) % S.N
            if not (0 < z < S.LIMIT_255):
                continue
            sig = a_bytes + z.to_bytes(32, "big")
            assert ft_schnorr_verify(sig, message, group_pk)
            return sig
        raise RuntimeError("exhausted Byzantine FROST retry loop")

    l2_coord, l2_shares, l2_journals, l2_peer_pk = make_real_frost_receipt_quorum(VAULT_NFT, 300)
    rogue_l2_coord, rogue_l2_shares, rogue_l2_journals, _ = make_real_frost_receipt_quorum(FOREIGN_NFT, 500)
    l2_quorum_pk = l2_coord.group.key

    with S.OfflineErgo6VM(api_port=19263, p2p_port=19264) as vm:
        assert vm.tmp_dir is not None
        for name, ver in contract_versions.items():
            src = (CONTRACTS_DIR / name).read_text(encoding="utf-8")
            srcs[name] = src
            comp = vm.compile_script(src, tree_version=ver)
            compiled[name] = comp
            by_tree[comp["ergo_tree_hex"]] = name

        def tree_hex(name: str) -> str:
            return compiled[name]["ergo_tree_hex"]

        def tree_hash(name: str) -> bytes:
            return bytes.fromhex(compiled[name]["ergo_tree_blake2b256"])

        assert compiled["v20_microkernel_vault.es"]["ergo_tree_blake2b256"] in srcs["v20_dark_bill.es"]
        assert compiled["v20_prorata_liquidation_pool.es"]["ergo_tree_blake2b256"] in srcs["v20_dark_bill.es"]

        module_table_160 = S.build_v20_r7_table_160(compiled)
        assert len(module_table_160) == 160

        def probe_box_size(name: str, box_obj: dict[str, Any], limit: int) -> None:
            n = S.box_byte_size(box_obj)
            tlen = len(box_obj["ergoTree"]) // 2
            probe_src = f"{{ sigmaProp(SELF.bytes.size == {n} && SELF.propositionBytes.size == {tlen}) }}"
            ctx = S.make_ergo_like_context(
                height=max(OPT_OPEN + S.GRACE_BLOCKS, box_obj["creationHeight"]),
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
        # 1. Worst-Case Full Serialized ErgoBox Probes on `ergo-6.0.8.jar`
        # ------------------------------------------------------------------
        max_h = 2_147_474_287
        max_val = S.VAULT_LIMIT_NANOERG
        empty_spent_avl = S.ScorexBatchAVLProver(key_length=32, value_length_opt=1)

        wc_vault = S.make_ergo_box(
            value=max_val,
            ergo_tree_hex=tree_hex("v20_microkernel_vault.es"),
            creation_height=max_h,
            assets=[token(VAULT_NFT, 1), token(BILL_AUTH, 2)],
            registers={
                "R4": S.sigma_coll_group_element([cold_pk, hot_pk, treas_pk]),
                "R5": S.sigma_coll_long([max_val, max_h, 31, max_h - 1, 31, 31]),
                "R6": S.sigma_group_element(cold_pk),
                "R7": S.sigma_coll_byte(module_table_160),
                "R8": S.sigma_coll_byte(tree_hash("v20_dark_bill.es")),
                "R9": S.sigma_coll_byte(tree_hash("v20_prorata_liquidation_pool.es")),
            },
            tx_id_hex="ff" * 32,
            index=32767,
        )
        probe_box_size("v20_microkernel_vault.es", wc_vault, 1350)

        wc_slot3 = S.make_ergo_box(
            value=MOD_VAL,
            ergo_tree_hex=tree_hex("v20_mod_predicate_claim.es"),
            creation_height=max_h,
            assets=[token(BILL_AUTH, 1)],
            registers={
                "R4": S.sigma_coll_byte(VAULT_NFT),
                "R5": S.sigma_avl_tree(empty_spent_avl.digest(), tree_flags=0x01, key_length=32, value_length_opt=1),
                "R6": S.sigma_coll_long([max_h, max_val, max_val]),
                "R7": S.sigma_group_element(warrant_quorum.group_pk),
            },
            tx_id_hex="ff" * 32,
            index=32767,
        )
        probe_box_size("v20_mod_predicate_claim.es", wc_slot3, 3000)

        for pred_name, r6_len in (
            ("pred_agent_mandate_breach.es", 57),
            ("pred_btc_non_delivery.es", 88),
            ("pred_unpaid_bill.es", 105),
            ("pred_l2_equivocation.es", 73),
        ):
            wc_pred = S.make_ergo_box(
                value=max_val,
                ergo_tree_hex=tree_hex(pred_name),
                creation_height=max_h,
                assets=[],
                registers={
                    "R4": S.sigma_coll_byte(b"\xaa" * 32),
                    "R5": S.sigma_coll_byte(VAULT_NFT),
                    "R6": S.sigma_coll_byte(agent_pk + b"\xbb" * (r6_len - 33)),
                    "R7": S.sigma_long(max_val),
                },
                tx_id_hex="ff" * 32,
                index=32767,
            )
            probe_box_size(pred_name, wc_pred, 1000)

        # ------------------------------------------------------------------
        # 2. Helper Builders for Vault, Sidecar Slot 3, Pool, Dark Bill & 4 Predicates
        # ------------------------------------------------------------------
        def make_vault(
            reserve_above_floor: int = 500 * E,
            *,
            live_notes: tuple[tuple[int, int, bytes], ...] = (),
            hot: bytes = hot_pk,
            nft: bytes = VAULT_NFT,
            auth: bytes = BILL_AUTH,
            h: int = BASE_H - 500,
            tid: str = "10" * 32,
        ) -> dict[str, Any]:
            c_pt = S.point_mul(73, S.G)
            for face, blind, _owner in live_notes:
                note_c = S.point_add(S.point_mul(face, S.NUMS_H), S.point_mul(blind, S.G))
                c_pt = S.point_add(c_pt, note_c)
            live = len(live_notes)
            return S.make_ergo_box(
                value=FLOOR + reserve_above_floor,
                ergo_tree_hex=tree_hex("v20_microkernel_vault.es"),
                creation_height=h,
                assets=[token(nft, 1), token(auth, 33 - live)],
                registers={
                    "R4": S.sigma_coll_group_element([cold_pk, hot, treas_pk]),
                    "R5": S.sigma_coll_long([FLOOR, MATURITY, live, BASE_H - 1000, live, 32]),
                    "R6": S.sigma_group_element(S.encode_point(c_pt)),
                    "R7": S.sigma_coll_byte(module_table_160),
                    "R8": S.sigma_coll_byte(tree_hash("v20_dark_bill.es")),
                    "R9": S.sigma_coll_byte(tree_hash("v20_prorata_liquidation_pool.es")),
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
            nft: bytes = VAULT_NFT,
            auth: bytes = BILL_AUTH,
            q_pk: bytes = warrant_quorum.group_pk,
            h: int = BASE_H - 500,
            tid: str = "20" * 32,
        ) -> dict[str, Any]:
            return S.make_ergo_box(
                value=MOD_VAL,
                ergo_tree_hex=tree_hex("v20_mod_predicate_claim.es"),
                creation_height=h,
                assets=[token(auth, 1)],
                registers={
                    "R4": S.sigma_coll_byte(nft),
                    "R5": S.sigma_avl_tree(avl_digest33, tree_flags=0x01, key_length=32, value_length_opt=1),
                    "R6": S.sigma_coll_long([last_h, epoch_paid, max_cap]),
                    "R7": S.sigma_group_element(q_pk),
                },
                tx_id_hex=tid,
                index=1,
            )

        def make_fee(h: int) -> dict[str, Any]:
            return S.make_ergo_box(value=PAD, ergo_tree_hex=S.ERGO_MINER_FEE_TREE_HEX, creation_height=h)

        def make_pay(pk33: bytes, amount: int, h: int) -> dict[str, Any]:
            return S.make_ergo_box(value=amount, ergo_tree_hex=S.p2pk_ergo_tree_hex(pk33), creation_height=h)

        def make_dark_bill(face: int, blind: int, owner_pk: bytes, h: int = BASE_H - 400, tid: str = "44" * 32) -> dict[str, Any]:
            c_pt = S.point_add(S.point_mul(face, S.NUMS_H), S.point_mul(blind, S.G))
            return S.make_ergo_box(
                value=2 * PAD,
                ergo_tree_hex=tree_hex("v20_dark_bill.es"),
                creation_height=h,
                assets=[token(BILL_AUTH, 1)],
                registers={
                    "R4": S.sigma_long(MATURITY),
                    "R5": S.sigma_group_element(owner_pk),
                    "R6": S.sigma_group_element(S.encode_point(c_pt)),
                    "R7": S.sigma_group_element(S.encode_point(S.point_mul(81, S.G))),
                    "R8": S.sigma_coll_byte(VAULT_NFT),
                    "R9": S.sigma_coll_byte(bytes(72)),
                },
                tx_id_hex=tid,
                index=2,
            )

        # Predicate 1 builder (`pred_agent_mandate_breach.es`)
        def build_pred_agent(
            *,
            mandate_tag: bytes,
            spend_cap: int,
            receipts: list[tuple[int, int, bytes]],
            payout: int,
            a_sk: int = agent_sk,
            a_pk: bytes = agent_pk,
            claim_pk: bytes = claimant_pk,
            vnft: bytes = VAULT_NFT,
            pred_val: int = 2 * PAD,
            h: int = BASE_H,
            tid: str = "31" * 32,
        ) -> tuple[bytes, dict[str, Any], dict[str, str], list[int]]:
            mid16 = S.blake2b256(mandate_tag)[:16]
            subj = a_pk + mid16 + struct.pack(">Q", spend_cap)
            wid = S.compute_warrant_id(vnft, claim_pk, subj)
            raw = bytearray()
            seqs: list[int] = []
            amts: list[int] = []
            for seq, amt, merch_tag in receipts:
                merch16 = S.blake2b256(merch_tag)[:16]
                msg = S.blake2b256(b"\x01" + vnft + a_pk + mid16 + struct.pack(">QQ", seq, amt) + merch16)
                sig = S.schnorr_sign_ergo(a_sk, msg, aux_seed=merch16)
                raw.extend(merch16 + sig)
                seqs.append(seq)
                amts.append(amt)
            pbox = S.make_ergo_box(
                value=pred_val,
                ergo_tree_hex=tree_hex("pred_agent_mandate_breach.es"),
                creation_height=h,
                registers={
                    "R4": S.sigma_coll_byte(wid),
                    "R5": S.sigma_coll_byte(vnft),
                    "R6": S.sigma_coll_byte(subj),
                    "R7": S.sigma_long(payout),
                },
                tx_id_hex=tid,
                index=2,
            )
            pext = {
                "0": S.sigma_coll_byte(bytes(raw)),
                "1": S.sigma_coll_long(seqs),
                "2": S.sigma_coll_long(amts),
            }
            return wid, pbox, pext, []

        # Predicate 2 builder (`pred_btc_non_delivery.es`)
        def build_pred_btc(
            *,
            deadline_btc_h: int,
            tip_btc_h: int,
            min_confs: int,
            max_loss: int,
            payout: int,
            rec_len: int = 108,
            extra_heights: tuple[int, ...] = (),
            block_work: int = 1 << 90,
            tip_work: int | None = None,
            vnft: bytes = VAULT_NFT,
            rnft: bytes = RELAY_NFT,
            bnft: bytes = BEACON_NFT,
            h: int = BASE_H,
            tid: str = "32" * 32,
        ) -> tuple[bytes, dict[str, Any], dict[str, str], list[int], list[dict[str, Any]]]:
            prover = S.ScorexBatchAVLProver(key_length=8, value_length_opt=rec_len)
            for eh in sorted({deadline_btc_h, *extra_heights}):
                key8 = struct.pack(">Q", eh + 1)
                bh32 = S.blake2b256(f"btc-hdr-{eh}".encode())
                mr32 = S.blake2b256(f"btc-merkle-{eh}".encode())
                w32 = block_work.to_bytes(32, "big")
                rec = (bh32 + mr32 + w32 + struct.pack(">III", 1_765_000_000 + eh * 600, 0x17034219, 1_764_000_000))[:rec_len]
                prover.insert(key8, rec)
                prover.generate_proof()
            relay_digest = prover.digest()
            assert prover.lookup(struct.pack(">Q", deadline_btc_h + 1)) is not None
            lookup_proof = prover.generate_proof()

            relay_box = S.make_ergo_box(
                value=10 * PAD,
                ergo_tree_hex=tree_hex("v14_bitcoin_header_relay.es"),
                creation_height=h - 10,
                assets=[token(rnft, 1)],
                registers={
                    "R4": S.sigma_coll_byte(S.blake2b256(b"btc-tip")),
                    "R5": S.sigma_coll_long([tip_btc_h, 0x17034219, 1_764_000_000]),
                    "R6": S.sigma_coll_long([1_765_000_000 + i * 600 for i in range(11)]),
                    "R7": S.sigma_big_int(block_work * 2 if tip_work is None else tip_work),
                    "R8": S.sigma_avl_tree(relay_digest, tree_flags=0x07, key_length=8, value_length_opt=rec_len),
                },
                tx_id_hex="55" * 32,
                index=0,
            )
            beacon_box = S.make_ergo_box(
                value=5 * PAD,
                ergo_tree_hex=tree_hex("v14_btc_settled_real_bill.es"),
                creation_height=h - 20,
                assets=[token(bnft, 1)],
                registers={
                    "R4": S.sigma_coll_byte(bytes.fromhex("5120") + S.sha256(b"btc-taproot-spk")),
                    "R5": S.sigma_coll_long([100_000, min_confs, deadline_btc_h - 100, MATURITY, 0]),
                    "R6": S.sigma_coll_byte(debtor_pk + creditor_pk),
                    "R7": S.sigma_coll_byte(
                        S.blake2b256(bytes.fromhex(S.p2pk_ergo_tree_hex(debtor_pk)))
                        + S.blake2b256(bytes.fromhex(S.p2pk_ergo_tree_hex(creditor_pk)))
                    ),
                    "R8": S.sigma_coll_byte(rnft),
                    "R9": S.sigma_coll_byte(S.blake2b256(b"work-pred")),
                },
                tx_id_hex="56" * 32,
                index=0,
            )
            subj = rnft + bnft + struct.pack(">QQQ", deadline_btc_h, min_confs, max_loss)
            wid = S.compute_warrant_id(vnft, claimant_pk, subj)
            pbox = S.make_ergo_box(
                value=2 * PAD,
                ergo_tree_hex=tree_hex("pred_btc_non_delivery.es"),
                creation_height=h,
                registers={
                    "R4": S.sigma_coll_byte(wid),
                    "R5": S.sigma_coll_byte(vnft),
                    "R6": S.sigma_coll_byte(subj),
                    "R7": S.sigma_long(payout),
                },
                tx_id_hex=tid,
                index=2,
            )
            return wid, pbox, {"0": S.sigma_coll_byte(lookup_proof)}, [], [relay_box, beacon_box]

        # Predicate 3 builder (`pred_unpaid_bill.es`)
        def build_pred_bill(
            *,
            bill_maturity: int,
            grace_blocks: int,
            unpaid_residual: int,
            payout: int,
            blind_seed: bytes,
            cred_tag: bytes = creditor_pk,
            btok: bytes = V182_BILL_TOKEN,
            vnft: bytes = VAULT_NFT,
            h: int = BASE_H,
            tid: str = "33" * 32,
        ) -> tuple[bytes, dict[str, Any], dict[str, str], list[int], list[dict[str, Any]]]:
            blind_r = S.det_scalar(b"v182-blind/" + blind_seed)
            blind_pt = S.encode_point(S.point_mul(blind_r, S.G))
            c_pt = S.encode_point(S.point_add(S.point_mul(unpaid_residual, S.NUMS_H), S.point_mul(blind_r, S.G)))
            v182_hash = tree_hash("v18_constant_shape_zeroleak_v2.es")
            bill_box = S.make_ergo_box(
                value=5 * PAD,
                ergo_tree_hex=tree_hex("v18_constant_shape_zeroleak_v2.es"),
                creation_height=max(1, bill_maturity - 500),
                assets=[token(btok, 1)],
                registers={
                    "R4": S.sigma_coll_byte(debtor_pk + cred_tag),
                    "R5": S.sigma_group_element(c_pt),
                    "R6": S.sigma_coll_byte(S.blake2b256(b"ret") + S.blake2b256(b"clm")),
                    "R7": S.sigma_coll_long([bill_maturity, 5 * PAD, 1000]),
                    "R8": S.sigma_coll_byte(S.blake2b256(b"mark1") + S.blake2b256(b"mark2")),
                    "R9": S.sigma_coll_group_element([debtor_pk, cred_tag, sponsor_pk]),
                },
                tx_id_hex="66" * 32,
                index=0,
            )
            subj = v182_hash + btok + cred_tag + struct.pack(">Q", grace_blocks)
            wid = S.compute_warrant_id(vnft, claimant_pk, subj)
            pbox = S.make_ergo_box(
                value=2 * PAD,
                ergo_tree_hex=tree_hex("pred_unpaid_bill.es"),
                creation_height=h,
                registers={
                    "R4": S.sigma_coll_byte(wid),
                    "R5": S.sigma_coll_byte(vnft),
                    "R6": S.sigma_coll_byte(subj),
                    "R7": S.sigma_long(payout),
                },
                tx_id_hex=tid,
                index=2,
            )
            pext = {
                "0": S.sigma_long(unpaid_residual),
                "1": S.sigma_group_element(blind_pt),
            }
            return wid, pbox, pext, [blind_r], [bill_box]

        # Predicate 4 builder (`pred_l2_equivocation.es` — Canonical JSON v2 via Coordinator.sign_receipt + build_state_receipt_message)
        l2_slot_counter = [10]

        def build_pred_l2(
            *,
            l2_epoch: int,
            seq_height: int,
            slash_cap: int,
            payout: int,
            root_a: bytes,
            root_b: bytes,
            pair_a: tuple[int, int] = (1, 2),
            pair_b: tuple[int, int] = (2, 3),
            vnft: bytes = VAULT_NFT,
            h: int = BASE_H,
            tid: str = "34" * 32,
        ) -> tuple[bytes, dict[str, Any], dict[str, str], list[int]]:
            vnft_tag_hash = S.blake2b256(b',"l1_vault_nft_id":"' + vnft.hex().encode("ascii") + b'",')
            subj = l2_quorum_pk + vnft_tag_hash + struct.pack(">Q", slash_cap)
            assert len(subj) == 73
            wid = S.compute_warrant_id(vnft, claimant_pk, subj)
            slot_id = l2_slot_counter[0]
            l2_slot_counter[0] += 1
            issued_at = 1_765_580_000 + l2_epoch * 10_000 + seq_height
            r8_hex = S.blake2b256(f"r8-{l2_epoch}-{seq_height}".encode()).hex()
            bhash_hex = S.blake2b256(f"blk-{l2_epoch}-{seq_height}".encode()).hex()
            binding = FT.ReceiptBinding(
                schema="valun-tee-state-receipt/2",
                peer_pubkey_hex=l2_peer_pk.hex(),
                audience="https://enclave.valun.tech",
                issued_at=issued_at,
                l1_vault_r8_hex=r8_hex,
                l1_anchor_height=h,
                l1_anchor_block_hash=bhash_hex,
                l1_anchor_verified=True,
            )
            parent_box_id = S.blake2b256(f"l2-parent-{slot_id}-{l2_epoch}-{seq_height}".encode())
            prop_a = FT.Proposal(
                l2_coord.group.context.network,
                vnft,
                l2_coord.group.context.epoch,
                slot_id,
                parent_box_id,
                S.encode_point(S.point_mul(7, S.G)),
                root_a,
                l2_coord.group.context.policy_digest,
                S.blake2b256(f"journal-{slot_id}".encode()),
                S.blake2b256(f"utx-{slot_id}".encode()),
                receipt_binding=binding,
                profile=b"receipt",
            )
            tmp_journals = [FT.NonceJournal(":memory:") for _ in l2_shares]
            tmp_signers = [FT.Signer(s, j, identity_secret=300 + s.id) for s, j in zip(l2_shares, tmp_journals, strict=True)]
            tmp_coord = FT.Coordinator(tmp_signers)
            for j in tmp_journals:
                j.initialize_parent(prop_a)
            res_a = tmp_coord.sign_receipt(prop_a, pair=pair_a)
            for j in tmp_journals:
                j.close()
            sig_a = res_a.proof
            caller_nonce_hex = S.blake2b256(prop_a.wire()).hex()
            msg_a = build_state_receipt_message(
                caller_nonce_hex=caller_nonce_hex,
                peer_pubkey_hex=l2_peer_pk.hex(),
                ephemeral_pubkey_hex=l2_quorum_pk.hex(),
                state_root_hex=root_a.hex(),
                audience="https://enclave.valun.tech",
                issued_at=issued_at,
                schema="valun-tee-state-receipt/2",
                l1_vault_nft_id=vnft.hex(),
                l1_vault_r8_hex=r8_hex,
                l1_anchor_height=h,
                l1_anchor_block_hash=bhash_hex,
                l1_anchor_verified=True,
            )
            assert msg_a == FT._receipt_message(prop_a, l2_quorum_pk)
            assert ft_schnorr_verify(sig_a, msg_a, l2_quorum_pk)

            # Byzantine equivocating twin: identical canonical JSON prefix (`caller_nonce_hex`, `l1_vault_nft_id`,
            # `l1_anchor_height`, `issued_at`, ...), conflicting `state_root_hex = root_b.hex()` signed by real 2-of-3 shares!
            msg_b = build_state_receipt_message(
                caller_nonce_hex=caller_nonce_hex,
                peer_pubkey_hex=l2_peer_pk.hex(),
                ephemeral_pubkey_hex=l2_quorum_pk.hex(),
                state_root_hex=root_b.hex(),
                audience="https://enclave.valun.tech",
                issued_at=issued_at,
                schema="valun-tee-state-receipt/2",
                l1_vault_nft_id=vnft.hex(),
                l1_vault_r8_hex=r8_hex,
                l1_anchor_height=h,
                l1_anchor_block_hash=bhash_hex,
                l1_anchor_verified=True,
            )
            sig_b = sign_byzantine_frost_receipt(
                l2_shares, l2_quorum_pk, msg_b, pair_b, f"B-{slot_id}".encode()
            )
            tail_marker = b',"state_root_hex":"'
            prefix_end = msg_a.index(tail_marker) + len(tail_marker)
            shared_prefix = msg_a[:prefix_end]
            assert msg_b[:prefix_end] == shared_prefix
            vnft_marker = b'"l1_vault_nft_id":"' + vnft.hex().encode("ascii") + b'"'
            vnft_off = shared_prefix.index(vnft_marker)
            root_hex_a = root_a.hex().encode("ascii")
            root_hex_b = root_b.hex().encode("ascii")
            assert len(root_hex_a) == 66 and len(root_hex_b) == 66
            packed = (
                struct.pack(">HH", vnft_off, len(shared_prefix))
                + shared_prefix
                + root_hex_a
                + sig_a
                + root_hex_b
                + sig_b
            )
            pbox = S.make_ergo_box(
                value=2 * PAD,
                ergo_tree_hex=tree_hex("pred_l2_equivocation.es"),
                creation_height=h,
                registers={
                    "R4": S.sigma_coll_byte(wid),
                    "R5": S.sigma_coll_byte(vnft),
                    "R6": S.sigma_coll_byte(subj),
                    "R7": S.sigma_long(payout),
                },
                tx_id_hex=tid,
                index=2,
            )
            return wid, pbox, {"0": S.sigma_coll_byte(packed)}, []

        def make_claim_tx(
            *,
            height: int,
            vault_in: dict[str, Any],
            slot3_in: dict[str, Any],
            avl_prover: S.ScorexBatchAVLProver,
            warrant: S.ValunBearerWarrant,
            payout: int,
            pred_in: dict[str, Any],
            pred_ext: dict[str, str],
            pred_keys: list[int],
            data_boxes: list[dict[str, Any]] | None = None,
            surge: bool = False,
            live_notes: tuple[tuple[int, int, bytes], ...] = (),
            claim_sk: int = claimant_sk,
            predicate_label: str | None = None,
        ) -> tuple[TxSpec, bytes]:
            prover_copy = deepcopy(avl_prover)
            prover_copy.insert(warrant.warrant_id, b"\x01")
            avl_proof = prover_copy.generate_proof()
            next_digest = prover_copy.digest()

            # Decode current R6 [last_h, epoch_paid, max_cap] from slot3_in
            # Build exact outputs
            vault_ext = {"0": S.sigma_byte(3)}
            slot3_ext = {
                "0": S.sigma_byte(3),
                "1": S.sigma_coll_byte(warrant.to_extension_bytes()),
                "2": S.sigma_coll_byte(avl_proof),
                "3": S.sigma_long(payout),
            }

            # Re-read last_h, epoch_paid, max_cap from slot3_in register R6 via helper tracking
            st_vals = _decode_coll_long(slot3_in["additionalRegisters"]["R6"])
            m_vals = _decode_coll_long(vault_in["additionalRegisters"]["R5"])
            eff_paid = 0 if (st_vals[1] == 0 or height >= st_vals[0] + 720) else st_vals[1]

            if not surge:
                vault_out = S.make_ergo_box(
                    value=vault_in["value"] - payout,
                    ergo_tree_hex=vault_in["ergoTree"],
                    creation_height=height,
                    assets=deepcopy(vault_in["assets"]),
                    registers=deepcopy(vault_in["additionalRegisters"]),
                )
                slot3_out = S.make_ergo_box(
                    value=MOD_VAL,
                    ergo_tree_hex=slot3_in["ergoTree"],
                    creation_height=height,
                    assets=deepcopy(slot3_in["assets"]),
                    registers={
                        "R4": slot3_in["additionalRegisters"]["R4"],
                        "R5": S.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
                        "R6": S.sigma_coll_long([height, eff_paid + payout, st_vals[2]]),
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
                open_h = (DUE + S.OPTION_DEFER_BLOCKS) if opt_flag == 1 else DUE
                pool_out = S.make_ergo_box(
                    value=vault_in["value"] - imm_pay + PAD + extra_bond,
                    ergo_tree_hex=tree_hex("v20_prorata_liquidation_pool.es"),
                    creation_height=height,
                    assets=deepcopy(vault_in["assets"]),
                    registers={
                        "R4": S.sigma_group_element(treas_pk),
                        "R5": S.sigma_coll_long([open_h, 32, excess, m_vals[0], opt_flag]),
                        "R6": S.sigma_coll_group_element([warrant.claimant_pk]),
                        "R7": S.sigma_coll_byte(tree_hash("v20_dark_bill.es") + tree_hash("v20_mod_predicate_claim.es")),
                        "R8": S.sigma_coll_long([excess]),
                    },
                )
                slot3_out = S.make_ergo_box(
                    value=MOD_VAL,
                    ergo_tree_hex=slot3_in["ergoTree"],
                    creation_height=height,
                    assets=deepcopy(slot3_in["assets"]),
                    registers={
                        "R4": slot3_in["additionalRegisters"]["R4"],
                        "R5": S.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
                        "R6": S.sigma_coll_long([height, eff_paid + imm_pay, st_vals[2]]),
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
                keys=[[], [claim_sk], pred_keys],
                data_boxes=data_boxes,
                predicate=predicate_label,
            )
            # Advance caller's prover only if caller wants it; return next_digest & updated copy
            return spec, next_digest

        def make_pool_warrant_reg_tx(
            *,
            height: int,
            pool_in: dict[str, Any],
            slot3_in: dict[str, Any],
            avl_prover: S.ScorexBatchAVLProver,
            warrant: S.ValunBearerWarrant,
            payout: int,
            pred_in: dict[str, Any],
            pred_ext: dict[str, str],
            pred_keys: list[int],
            claim_sk: int,
            data_boxes: list[dict[str, Any]] | None = None,
            predicate_label: str | None = None,
        ) -> tuple[TxSpec, bytes]:
            """Branch C: register concurrent breached warrant onto live warrant-aware pool preserving Sidecar Slot 3."""
            prover_copy = deepcopy(avl_prover)
            prover_copy.insert(warrant.warrant_id, b"\x01")
            avl_proof = prover_copy.generate_proof()
            next_digest = prover_copy.digest()

            pm = _decode_coll_long(pool_in["additionalRegisters"]["R5"])
            owners = _decode_coll_group_element(pool_in["additionalRegisters"]["R6"])
            faces = _decode_coll_long(pool_in["additionalRegisters"]["R8"])

            pool_out = S.make_ergo_box(
                value=pool_in["value"] + PAD,
                ergo_tree_hex=pool_in["ergoTree"],
                creation_height=height,
                assets=deepcopy(pool_in["assets"]),
                registers={
                    "R4": pool_in["additionalRegisters"]["R4"],
                    "R5": S.sigma_coll_long([pm[0], pm[1], pm[2] + payout, pm[3], pm[4]]),
                    "R6": S.sigma_coll_group_element([*owners, warrant.claimant_pk]),
                    "R7": pool_in["additionalRegisters"]["R7"],
                    "R8": S.sigma_coll_long([*faces, payout]),
                },
            )
            slot3_out = S.make_ergo_box(
                value=MOD_VAL,
                ergo_tree_hex=slot3_in["ergoTree"],
                creation_height=height,
                assets=deepcopy(slot3_in["assets"]),
                registers={
                    "R4": slot3_in["additionalRegisters"]["R4"],
                    "R5": S.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
                    "R6": slot3_in["additionalRegisters"]["R6"],
                    "R7": slot3_in["additionalRegisters"]["R7"],
                },
            )
            slot3_ext = {
                "0": S.sigma_byte(3),
                "1": S.sigma_coll_byte(warrant.to_extension_bytes()),
                "2": S.sigma_coll_byte(avl_proof),
                "3": S.sigma_long(payout),
            }
            spec = TxSpec(
                height=height,
                ins=[pool_in, slot3_in, pred_in],
                outs=[pool_out, slot3_out, make_fee(height)],
                exts=[{}, slot3_ext, pred_ext],
                keys=[[], [claim_sk], pred_keys],
                data_boxes=data_boxes,
                predicate=predicate_label,
            )
            return spec, next_digest

        def verify_case(label: str, spec: TxSpec, *, negative: bool = False) -> list[dict[str, Any]]:
            assert label not in cases, f"duplicate case {label}"
            # Stamp distinct transactionIds on sponsor/ephemeral inputs so every case has a unique tx_id
            ins: list[dict[str, Any]] = []
            for idx, b in enumerate(spec.ins):
                if idx == 2 or b["ergoTree"] == S.p2pk_ergo_tree_hex(sponsor_pk):
                    tid_seed = S.sha256(f"{label}/in/{idx}".encode()).hex()
                    ins.append(
                        S.make_ergo_box(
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
                        S.make_ergo_box(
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
                S.make_ergo_box(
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
            tid = S.compute_tx_id(tx_unsigned)
            outs = [
                S.make_ergo_box(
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
                assert all(S.box_byte_size(x) <= 4096 for x in ins + outs), f"MaxBoxSize exceeded in {label}"

            reductions: list[dict[str, Any]] = []
            first_ctx: dict[str, Any] | None = None
            failed_any = False
            for i, b in enumerate(ins):
                c_name = by_tree.get(b["ergoTree"])
                if c_name is None:
                    continue
                ctx = S.make_ergo_like_context(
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
                    res = vm.execute_with_context(srcs[c_name], ctx, tree_version=contract_versions[c_name])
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

            if not negative:
                assert first_ctx is not None
                sign_requests[label] = {
                    "context": first_ctx,
                    "keys": [[format(k, "x") for k in ks] for ks in spec.keys],
                }

            fails = [r for r in reductions if r["result"].get("op") == -46 and r["result"].get("condition") is False]
            entry: dict[str, Any] = {
                "case": label,
                "tx_id": tid,
                "height": spec.height,
                "expected": "reject" if negative else "accept",
                "passed": True,
                "cost": sum(r["cost"] for r in reductions),
                "unsigned_bytes": len(S.tx_bytes_to_sign(tx_unsigned)),
                "sigma_result": (fails or reductions)[0]["result"],
                "reductions": reductions,
            }
            if spec.predicate:
                entry["predicate"] = spec.predicate
            cases[label] = entry
            return outs

        # ------------------------------------------------------------------
        # 3. Execute Dedicated Sidecar Slot 3 Kernel Proof Suite
        # ------------------------------------------------------------------
        pred1_hash = tree_hash("pred_agent_mandate_breach.es")
        pred2_hash = tree_hash("pred_btc_non_delivery.es")
        pred3_hash = tree_hash("pred_unpaid_bill.es")
        pred4_hash = tree_hash("pred_l2_equivocation.es")

        avl_chain = S.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        v_box = make_vault(500 * E)
        s3_box = make_slot3(avl_chain.digest(), last_h=0, epoch_paid=0, max_cap=50 * E)

        # Claim 1: valid 2-of-3 FROST (pair 1,2)
        wid1, pbox1, pext1, pkeys1 = build_pred_agent(
            mandate_tag=b"slot3-m1",
            spend_cap=10 * E,
            receipts=[(1, 8 * E, b"shopA"), (2, 22 * E, b"shopB")],
            payout=20 * E,
            h=BASE_H,
        )
        war1 = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid1,
            claimant_pk=claimant_pk,
            payout_cap=25 * E,
            expiry_height=BASE_H + 500,
            predicate_hash=pred1_hash,
            pair=(1, 2),
        )
        tx1, _ = make_claim_tx(
            height=BASE_H,
            vault_in=v_box,
            slot3_in=s3_box,
            avl_prover=avl_chain,
            warrant=war1,
            payout=20 * E,
            pred_in=pbox1,
            pred_ext=pext1,
            pred_keys=pkeys1,
        )
        outs1 = verify_case("slot3.valid_frost_claim", tx1)
        # Also verify cryptographic unsigned/wrong-key rejection on input 1 (`Sidecar Slot 3`)
        sign_requests["slot3.control.unsigned_claimant_rejected"] = {
            "context": deepcopy(sign_requests["slot3.valid_frost_claim"]["context"]),
            "keys": deepcopy(sign_requests["slot3.valid_frost_claim"]["keys"]),
            "reject_missing_signer": 1,
            "wrong_signer_hex": format(attacker_sk, "x"),
        }

        avl_chain.insert(wid1, b"\x01")
        avl_chain.generate_proof()
        v_box, s3_box = outs1[0], outs1[1]

        # Replay of wid1 against updated non-empty spentTree MUST fail!
        replay_tx = deepcopy(tx1)
        replay_tx.height = BASE_H + 1
        replay_tx.ins = [v_box, s3_box, pbox1]
        verify_case("slot3.reject.replay_warrant_id", replay_tx, negative=True)

        # Claim 2: FROST failover pair (1, 3) within same 720-block window (20 + 15 = 35 <= 50 ERG)
        wid2, pbox2, pext2, pkeys2 = build_pred_agent(
            mandate_tag=b"slot3-m2",
            spend_cap=5 * E,
            receipts=[(1, 10 * E, b"shopA"), (2, 10 * E, b"shopB")],
            payout=15 * E,
            h=BASE_H + 10,
        )
        war2 = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid2,
            claimant_pk=claimant_pk,
            payout_cap=15 * E,
            expiry_height=BASE_H + 500,
            predicate_hash=pred1_hash,
            pair=(1, 3),
        )
        tx2, _ = make_claim_tx(
            height=BASE_H + 10,
            vault_in=v_box,
            slot3_in=s3_box,
            avl_prover=avl_chain,
            warrant=war2,
            payout=15 * E,
            pred_in=pbox2,
            pred_ext=pext2,
            pred_keys=pkeys2,
        )
        outs2 = verify_case("slot3.frost_failover_pair_1_3", tx2)
        avl_chain.insert(wid2, b"\x01")
        avl_chain.generate_proof()
        v_box, s3_box = outs2[0], outs2[1]

        # Claim 3: FROST failover pair (2, 3) reaching exact 50 ERG cap (35 + 15 == 50 ERG)
        wid3, pbox3, pext3, pkeys3 = build_pred_agent(
            mandate_tag=b"slot3-m3",
            spend_cap=5 * E,
            receipts=[(1, 12 * E, b"shopA"), (2, 8 * E, b"shopB")],
            payout=15 * E,
            h=BASE_H + 719,
        )
        war3 = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid3,
            claimant_pk=claimant_pk,
            payout_cap=15 * E,
            expiry_height=BASE_H + 2000,
            predicate_hash=pred1_hash,
            pair=(2, 3),
        )
        tx3, _ = make_claim_tx(
            height=BASE_H + 719,
            vault_in=v_box,
            slot3_in=s3_box,
            avl_prover=avl_chain,
            warrant=war3,
            payout=15 * E,
            pred_in=pbox3,
            pred_ext=pext3,
            pred_keys=pkeys3,
        )
        outs3 = verify_case("slot3.frost_failover_pair_2_3", tx3)
        avl_chain.insert(wid3, b"\x01")
        avl_chain.generate_proof()
        v_box, s3_box = outs3[0], outs3[1]

        # Epoch-edge reset abuse (`split_burst`): claiming at BASE_H + 721 (< (BASE_H + 719) + 720)
        # while trying to reset effPaid to 0 MUST be rejected!
        wid4, pbox4, pext4, pkeys4 = build_pred_agent(
            mandate_tag=b"slot3-m4",
            spend_cap=5 * E,
            receipts=[(1, 15 * E, b"shopA"), (2, 15 * E, b"shopB")],
            payout=25 * E,
            h=BASE_H + 721,
        )
        war4 = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid4,
            claimant_pk=claimant_pk,
            payout_cap=25 * E,
            expiry_height=BASE_H + 3000,
            predicate_hash=pred1_hash,
        )
        tx_edge_abuse, _ = make_claim_tx(
            height=BASE_H + 721,
            vault_in=v_box,
            slot3_in=s3_box,
            avl_prover=avl_chain,
            warrant=war4,
            payout=25 * E,
            pred_in=pbox4,
            pred_ext=pext4,
            pred_keys=pkeys4,
        )
        # Attacker fakes reset in slot3_out R6 = [BASE_H + 721, 25*E, 50*E]
        tx_edge_abuse.outs[1]["additionalRegisters"]["R6"] = S.sigma_coll_long([BASE_H + 721, 25 * E, 50 * E])
        verify_case("slot3.reject.epoch_edge_reset_abuse", tx_edge_abuse, negative=True)

        # Same-block race exceeding cap at exact same height BASE_H + 719 -> REJECTED on direct payout!
        tx_same_block, _ = make_claim_tx(
            height=BASE_H + 719,
            vault_in=v_box,
            slot3_in=s3_box,
            avl_prover=avl_chain,
            warrant=war4,
            payout=25 * E,
            pred_in=pbox4,
            pred_ext=pext4,
            pred_keys=pkeys4,
        )
        verify_case("slot3.reject.same_block_race_cap_breach", tx_same_block, negative=True)

        # Direct Branch A breach of max_epoch_dispute_cap -> REJECTED!
        tx_cap_breach = deepcopy(tx_same_block)
        tx_cap_breach.height = BASE_H + 800
        verify_case("slot3.reject.breach_max_epoch_dispute_cap", tx_cap_breach, negative=True)

        # Claim 4: After full 720-block rolling cooldown (`(BASE_H + 719) + 720 = BASE_H + 1439`), reset succeeds!
        tx4_reset, _ = make_claim_tx(
            height=BASE_H + 1439,
            vault_in=v_box,
            slot3_in=s3_box,
            avl_prover=avl_chain,
            warrant=war4,
            payout=25 * E,
            pred_in=pbox4,
            pred_ext=pext4,
            pred_keys=pkeys4,
        )
        outs4 = verify_case("slot3.cooldown_reset_after_720", tx4_reset)
        avl_chain.insert(wid4, b"\x01")
        avl_chain.generate_proof()
        v_box, s3_box = outs4[0], outs4[1]

        # Claim 5: Vault `a == 8` hot-key rotation resilience (cold rotates R4(1) -> hot2_pk, warrant still settles!)
        sponsor_in = S.make_ergo_box(value=PAD, ergo_tree_hex=S.p2pk_ergo_tree_hex(sponsor_pk), creation_height=BASE_H + 1440)
        rotated_vault_out = deepcopy(v_box)
        rotated_vault_out["additionalRegisters"]["R4"] = S.sigma_coll_group_element([cold_pk, hot2_pk, treas_pk])
        rot_tx = TxSpec(
            height=BASE_H + 1440,
            ins=[v_box, sponsor_in],
            outs=[rotated_vault_out, make_fee(BASE_H + 1440)],
            exts=[{"0": S.sigma_byte(8)}, {}],
            keys=[[cold_sk], [sponsor_sk]],
        )
        rot_outs = verify_case("slot3.vault_rotate_hot_key", rot_tx)
        wid5, pbox5, pext5, pkeys5 = build_pred_agent(
            mandate_tag=b"slot3-m5",
            spend_cap=5 * E,
            receipts=[(1, 10 * E, b"shopA"), (2, 10 * E, b"shopB")],
            payout=10 * E,
            h=BASE_H + 1445,
        )
        war5 = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid5,
            claimant_pk=claimant_pk,
            payout_cap=15 * E,
            expiry_height=BASE_H + 3000,
            predicate_hash=pred1_hash,
        )
        tx5, _ = make_claim_tx(
            height=BASE_H + 1445,
            vault_in=rot_outs[0],
            slot3_in=s3_box,
            avl_prover=avl_chain,
            warrant=war5,
            payout=10 * E,
            pred_in=pbox5,
            pred_ext=pext5,
            pred_keys=pkeys5,
        )
        verify_case("slot3.hot_key_rotation_resilience", tx5)

        # Claim 6 (V110-WA-HIGH-02): Real blind 2-of-3 `ROLE_WARRANT = 0x03` warrant from `blind_warrant.py`
        # bound via `from_frost_keyshare` over a `FaFrostDealer` DKG, spent directly on unmodified `ergo-6.0.8.jar`!
        bw_pt = lambda i: S.encode_point(S.point_mul(i, S.G))
        bw_roster = tuple(
            FT.Domain(i, bw_pt(700 + i), S.blake2b256(bytes([0xB3, i])), bw_pt(710 + i))
            for i in FT.IDS
        )
        bw_ctx = FT.DKGContext(
            bytes(32),
            VAULT_NFT,
            S.blake2b256(b"valun-blind-warrant-policy-v11"),
            1,
            FT.ROLE_WARRANT,
            S.blake2b256(b"valun-blind-warrant-dkg-vm-proof"),
            bw_roster,
        )
        bw_cer = FT.Ceremony(bw_ctx)
        bw_dealers = {i: FT.FaFrostDealer(bw_ctx, i) for i in FT.IDS}
        for i, d in bw_dealers.items():
            bw_cer.commit(i, d.seal)
        for i, d in bw_dealers.items():
            bw_cer.open(i, d.reveal(bw_cer))
        bw_shares = [bw_cer.receive(i, {j: d.evaluation(bw_cer, i) for j, d in bw_dealers.items()}) for i in FT.IDS]
        bw_signers = {s.id: BW.from_frost_keyshare(s) for s in bw_shares}
        for signer in bw_signers.values():
            signer.configure_quota("merchant-blind-slot3", "AP2", max_warrants=8, max_nanoerg=100 * E)
        blind_group_pk = bw_shares[0].group.key
        wid_blind, pbox_blind, pext_blind, pkeys_blind = build_pred_agent(
            mandate_tag=b"slot3-blind-m6",
            spend_cap=5 * E,
            receipts=[(1, 10 * E, b"shopA"), (2, 10 * E, b"shopB")],
            payout=10 * E,
            h=BASE_H + 1450,
            tid="38" * 32,
        )
        wire178_blind = BW.issue_blind_warrant_for_slot3(
            [bw_signers[1], bw_signers[3]],
            vault_nft_id=VAULT_NFT,
            warrant_id=wid_blind,
            claimant_pk=claimant_pk,
            payout_cap=15 * E,
            expiry_height=BASE_H + 3000,
            predicate_hash=pred1_hash,
            session_id=S.blake2b256(b"slot3-blind-vm-session-1"),
            merchant_id="merchant-blind-slot3",
            rail="AP2",
        )
        assert len(wire178_blind) == 178
        war_blind = S.ValunBearerWarrant(
            VAULT_NFT, wid_blind, claimant_pk, 15 * E, BASE_H + 3000, pred1_hash, wire178_blind[113:178]
        )
        assert war_blind.to_extension_bytes() == wire178_blind
        assert war_blind.verify_offchain(blind_group_pk, current_height=BASE_H + 1450)
        v_blind = make_vault(500 * E, tid="18" * 32)
        s3_blind = make_slot3(empty_spent_avl.digest(), q_pk=blind_group_pk, tid="28" * 32)
        tx_blind, _ = make_claim_tx(
            height=BASE_H + 1450,
            vault_in=v_blind,
            slot3_in=s3_blind,
            avl_prover=S.ScorexBatchAVLProver(key_length=32, value_length_opt=1),
            warrant=war_blind,
            payout=10 * E,
            pred_in=pbox_blind,
            pred_ext=pext_blind,
            pred_keys=pkeys_blind,
        )
        verify_case("slot3.blind_warrant_role03_spend", tx_blind)
        for signer in bw_signers.values():
            signer.close()

        # Genesis series supply & pure-surety authenticator check (rejects BILL_AUTH supply != 34!)
        v_gen = make_vault(500 * E)
        v_gen["additionalRegisters"]["R5"] = S.sigma_coll_long([FLOOR, MATURITY, 0, BASE_H - 1000, 0, 0])
        s3_gen = make_slot3(empty_spent_avl.digest())
        assert S.validate_surety_series_genesis(
            v_gen,
            s3_gen,
            minted_token_supplies={VAULT_NFT.hex(): 1, BILL_AUTH.hex(): 34},
            expected_quorum_pk=warrant_quorum.group_pk,
            pure_surety=True,
        )
        try:
            S.validate_surety_series_genesis(
                v_gen,
                s3_gen,
                minted_token_supplies={VAULT_NFT.hex(): 1, BILL_AUTH.hex(): 35},
                expected_quorum_pk=warrant_quorum.group_pk,
                pure_surety=True,
            )
            raise AssertionError("expected genesis over-minting rejection")
        except ValueError:
            pass

        # Premature cold-key `a == 9` retire rug-pull BEFORE `MATURITY + 2160` -> REJECTED!
        v_empty = make_vault(100 * E, tid="90" * 32)
        retire_early = TxSpec(
            height=DUE - 1,
            ins=[v_empty, S.make_ergo_box(value=PAD, ergo_tree_hex=S.p2pk_ergo_tree_hex(sponsor_pk), creation_height=DUE - 1)],
            outs=[make_pay(cold_pk, v_empty["value"], DUE - 1), make_fee(DUE - 1)],
            exts=[{"0": S.sigma_byte(9)}, {}],
            keys=[[cold_sk], [sponsor_sk]],
            burn=True,
        )
        verify_case("slot3.reject.premature_cold_retire_rugpull", retire_early, negative=True)

        # Authorized cold-key `a == 9` retire AT/AFTER `DUE = MATURITY + 2160` -> ACCEPTED!
        retire_due = TxSpec(
            height=DUE,
            ins=[v_empty, S.make_ergo_box(value=PAD, ergo_tree_hex=S.p2pk_ergo_tree_hex(sponsor_pk), creation_height=DUE)],
            outs=[make_pay(cold_pk, v_empty["value"], DUE), make_fee(DUE)],
            exts=[{"0": S.sigma_byte(9)}, {}],
            keys=[[cold_sk], [sponsor_sk]],
            burn=True,
        )
        verify_case("slot3.cold_retire_after_due", retire_due)

        # Colluding Sybil merchant attempting to burn honest merchant's warrant_id on same AP2 subject -> REJECTED!
        war_sybil = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid1,  # attempts to reuse honest merchant's wid1 under attacker_pk!
            claimant_pk=attacker_pk,
            payout_cap=25 * E,
            expiry_height=BASE_H + 500,
            predicate_hash=pred1_hash,
        )
        t_sybil, _ = make_claim_tx(
            height=BASE_H + 2,
            vault_in=make_vault(500 * E),
            slot3_in=make_slot3(empty_spent_avl.digest()),
            avl_prover=empty_spent_avl,
            warrant=war_sybil,
            payout=20 * E,
            pred_in=pbox1,
            pred_ext=pext1,
            pred_keys=pkeys1,
        )
        t_sybil.keys[1] = [attacker_sk]
        verify_case("slot3.reject.sybil_merchant_warrant_burn", t_sybil, negative=True)

        # Invalid vault with `m(2) == 32` live bills (exceeding 31-bill 4-slot ceiling) -> REJECTED!
        v_32 = make_vault(500 * E, tid="91" * 32)
        v_32["assets"] = [token(VAULT_NFT, 1), token(BILL_AUTH, 1)]
        v_32["additionalRegisters"]["R5"] = S.sigma_coll_long([FLOOR, MATURITY, 32, BASE_H - 1000, 32, 32])
        t_v32, _ = make_claim_tx(
            height=BASE_H + 3,
            vault_in=v_32,
            slot3_in=make_slot3(empty_spent_avl.digest()),
            avl_prover=empty_spent_avl,
            warrant=war1,
            payout=20 * E,
            pred_in=pbox1,
            pred_ext=pext1,
            pred_keys=pkeys1,
        )
        verify_case("slot3.reject.vault_live_32_overflow", t_v32, negative=True)

        # Claim 6, 7, 8: Correlated Claim Surge -> Unmodified `v20_prorata_liquidation_pool.es` + 200 bps Scottish Option
        # Vault has 1 live dark bill (face = 100 ERG) and reserve = 2,000 ERG (> MAX_BILL); max_cap = 50 ERG; effPaid = 40 ERG (capRoom = 10 ERG).
        # Surge warrant claims 60 ERG -> pays 10 ERG immediately (`immPay`) and queues 50 ERG `excess` into pool with optFlag = 1!
        note1 = (100 * E, 555, bill_owner_pk)
        avl_surge = S.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        v_surge = make_vault(2_000 * E, live_notes=(note1,), tid="80" * 32)
        s3_surge = make_slot3(avl_surge.digest(), last_h=BASE_H, epoch_paid=40 * E, max_cap=50 * E, tid="81" * 32)
        dbill1 = make_dark_bill(note1[0], note1[1], note1[2], tid="82" * 32)

        wid_s, pbox_s, pext_s, pkeys_s = build_pred_agent(
            mandate_tag=b"slot3-surge",
            spend_cap=20 * E,
            receipts=[(1, 45 * E, b"shopA"), (2, 45 * E, b"shopB")],
            payout=60 * E,
            pred_val=3 * PAD,
            h=BASE_H + 20,
        )
        war_s = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid_s,
            claimant_pk=claimant_pk,
            payout_cap=60 * E,
            expiry_height=BASE_H + 1000,
            predicate_hash=pred1_hash,
        )
        tx_surge, _ = make_claim_tx(
            height=BASE_H + 20,
            vault_in=v_surge,
            slot3_in=s3_surge,
            avl_prover=avl_surge,
            warrant=war_s,
            payout=60 * E,
            pred_in=pbox_s,
            pred_ext=pext_s,
            pred_keys=pkeys_s,
            surge=True,
            live_notes=(note1,),
        )
        surge_outs = verify_case("slot3.surge_route_prorata_pool", tx_surge)
        pool_box_0 = surge_outs[0]
        assert surge_outs[2]["value"] == 10 * E + PAD  # 10 ERG cap headroom paid immediately!

        # Also prove under-reserved surge (`reserve = 250 ERG < MAX_BILL`) forces `immPay = 0` (zero priority-jumping ahead of blinded bill!)
        tx_under_surge, _ = make_claim_tx(
            height=BASE_H + 21,
            vault_in=make_vault(250 * E, live_notes=(note1,), tid="83" * 32),
            slot3_in=make_slot3(avl_surge.digest(), last_h=BASE_H, epoch_paid=40 * E, max_cap=50 * E, tid="84" * 32),
            avl_prover=avl_surge,
            warrant=war_s,
            payout=60 * E,
            pred_in=pbox_s,
            pred_ext=pext_s,
            pred_keys=pkeys_s,
            surge=True,
            live_notes=(note1,),
        )
        under_outs = verify_case("slot3.surge_underreserved_zero_immpay", tx_under_surge)
        assert under_outs[2]["value"] == PAD  # 0 immediate drain; entire 60 ERG queued pro-rata!

        # Register the live dark bill (100 ERG) into the warrant-aware surge-frozen pool at OPT_OPEN
        pool_box_1 = S.make_ergo_box(
            value=pool_box_0["value"] + PAD,
            ergo_tree_hex=pool_box_0["ergoTree"],
            creation_height=OPT_OPEN,
            assets=[
                deepcopy(pool_box_0["assets"][0]),
                {"tokenId": BILL_AUTH.hex(), "amount": pool_box_0["assets"][1]["amount"] + 1},
            ],
            registers={
                "R4": pool_box_0["additionalRegisters"]["R4"],
                "R5": S.sigma_coll_long([OPT_OPEN, 32, 50 * E + 100 * E, FLOOR, 1]),
                "R6": S.sigma_coll_group_element([claimant_pk, bill_owner_pk]),
                "R7": pool_box_0["additionalRegisters"]["R7"],
                "R8": S.sigma_coll_long([50 * E, 100 * E]),
            },
        )
        reg_bill_tx = TxSpec(
            height=OPT_OPEN,
            ins=[pool_box_0, dbill1],
            outs=[pool_box_1, make_fee(OPT_OPEN)],
            exts=[
                {},
                {
                    "0": S.sigma_byte(3),
                    "1": S.sigma_group_element(S.encode_point(S.point_mul(note1[1], S.G))),
                    "2": S.sigma_long(note1[0]),
                },
            ],
            keys=[[], [bill_owner_sk, note1[1]]],
        )
        reg_outs = verify_case("slot3.surge_pool_register_dark_bill", reg_bill_tx)

        # Settle warrant-aware `v20_prorata_liquidation_pool.es` at mandatory `close = OPT_OPEN + 2160`!
        pool_full = reg_outs[0]
        close_opt_h = OPT_OPEN + S.GRACE_BLOCKS
        faces = [50 * E, 100 * E]
        total_l = sum(faces)  # 150 ERG
        interest = total_l // 50  # 3 ERG (200 bps senior coupon)
        avail = pool_full["value"] - FLOOR - 2 * PAD - interest
        prin = min(avail, total_l)
        pay_claimant = PAD + (faces[0] // 50) + (prin * faces[0] // total_l)
        pay_bill = PAD + (faces[1] // 50) + (prin * faces[1] // total_l)
        treas_rem = pool_full["value"] - pay_claimant - pay_bill
        settle_tx = TxSpec(
            height=close_opt_h,
            ins=[pool_full, S.make_ergo_box(value=PAD, ergo_tree_hex=S.p2pk_ergo_tree_hex(sponsor_pk), creation_height=close_opt_h)],
            outs=[
                make_pay(treas_pk, treas_rem, close_opt_h),
                make_pay(claimant_pk, pay_claimant, close_opt_h),
                make_pay(bill_owner_pk, pay_bill, close_opt_h),
                make_fee(close_opt_h),
            ],
            exts=[{}, {}],
            keys=[[], [sponsor_sk]],
            burn=True,
        )
        verify_case("slot3.surge_pool_settle_with_dark_bill", settle_tx)

        # ------------------------------------------------------------------
        # V110-WA-HIGH-01 Multi-Warrant Surge Proofs (Alice W1 + Bob W2 + Anti-Early-Sweep + Option Freeze)
        # ------------------------------------------------------------------
        # 1. Alice W1 (60 ERG on 500 ERG pure-surety vault, maxEpochCap = 50 ERG, m(2) = 0) -> Branch B:
        #    pays 50 ERG immediately, creates warrant-aware pool (10 ERG excess, 64B R7), preserves Sidecar Slot 3!
        avl_mw = S.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        v_mw = make_vault(500 * E, tid="85" * 32)
        s3_mw = make_slot3(avl_mw.digest(), last_h=0, epoch_paid=0, max_cap=50 * E, tid="86" * 32)
        wid_alice, pbox_alice, pext_alice, pkeys_alice = build_pred_agent(
            mandate_tag=b"mw-alice-w1",
            spend_cap=10 * E,
            receipts=[(1, 35 * E, b"shopAlice"), (2, 35 * E, b"shopAlice2")],
            payout=60 * E,
            claim_pk=claimant_pk,
            pred_val=3 * PAD,
            h=BASE_H + 30,
        )
        war_alice = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid_alice,
            claimant_pk=claimant_pk,
            payout_cap=60 * E,
            expiry_height=BASE_H + 2000,
            predicate_hash=pred1_hash,
            pair=(1, 2),
        )
        tx_mw_alice, _ = make_claim_tx(
            height=BASE_H + 30,
            vault_in=v_mw,
            slot3_in=s3_mw,
            avl_prover=avl_mw,
            warrant=war_alice,
            payout=60 * E,
            pred_in=pbox_alice,
            pred_ext=pext_alice,
            pred_keys=pkeys_alice,
            surge=True,
            claim_sk=claimant_sk,
        )
        mw_outs_1 = verify_case("slot3.multi_warrant_surge.alice_w1_branch_b", tx_mw_alice)
        pool_mw_1, s3_mw_1 = mw_outs_1[0], mw_outs_1[1]
        assert mw_outs_1[2]["value"] == 50 * E + PAD
        avl_mw.insert(wid_alice, b"\x01")
        avl_mw.generate_proof()

        # 2. Hostile early treasury sweep at openH (now < close, n == 1) -> MUST REJECT (`script_false`)!
        alice_only_pay = PAD + 10 * E + (10 * E // 50)
        early_sweep_tx = TxSpec(
            height=OPT_OPEN,
            ins=[pool_mw_1, S.make_ergo_box(value=PAD, ergo_tree_hex=S.p2pk_ergo_tree_hex(sponsor_pk), creation_height=OPT_OPEN)],
            outs=[
                make_pay(treas_pk, pool_mw_1["value"] - alice_only_pay, OPT_OPEN),
                make_pay(claimant_pk, alice_only_pay, OPT_OPEN),
                make_fee(OPT_OPEN),
            ],
            exts=[{}, {}],
            keys=[[], [sponsor_sk]],
            burn=True,
        )
        verify_case("slot3.multi_warrant_surge.reject_early_treasury_sweep", early_sweep_tx, negative=True)

        # 3. Bob W2 (60 ERG breached warrant) registers via Branch C `[pool, sidecar3, predIn_bob]`!
        wid_bob, pbox_bob, pext_bob, pkeys_bob = build_pred_agent(
            mandate_tag=b"mw-bob-w2",
            spend_cap=10 * E,
            receipts=[(1, 35 * E, b"shopBob"), (2, 35 * E, b"shopBob2")],
            payout=60 * E,
            claim_pk=bob_pk,
            pred_val=2 * PAD,
            h=BASE_H + 35,
        )
        war_bob = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid_bob,
            claimant_pk=bob_pk,
            payout_cap=60 * E,
            expiry_height=BASE_H + 2000,
            predicate_hash=pred1_hash,
            pair=(2, 3),
        )
        tx_mw_bob, _ = make_pool_warrant_reg_tx(
            height=BASE_H + 35,
            pool_in=pool_mw_1,
            slot3_in=s3_mw_1,
            avl_prover=avl_mw,
            warrant=war_bob,
            payout=60 * E,
            pred_in=pbox_bob,
            pred_ext=pext_bob,
            pred_keys=pkeys_bob,
            claim_sk=bob_sk,
        )
        mw_outs_2 = verify_case("slot3.multi_warrant_surge.bob_w2_branch_c_register", tx_mw_bob)
        pool_mw_2, s3_mw_2 = mw_outs_2[0], mw_outs_2[1]
        avl_mw.insert(wid_bob, b"\x01")
        avl_mw.generate_proof()

        # 4. Hostile Bob replay against updated spentTree -> MUST REJECT!
        bob_replay_tx = deepcopy(tx_mw_bob)
        bob_replay_tx.height = BASE_H + 36
        bob_replay_tx.ins = [pool_mw_2, s3_mw_2, pbox_bob]
        verify_case("slot3.multi_warrant_surge.reject_bob_replay", bob_replay_tx, negative=True)

        # 5. At HEIGHT == close, pool settles -> pays BOTH Alice AND Bob full pro-rata + 2% Scottish Option!
        mw_faces = [10 * E, 60 * E]
        mw_l = sum(mw_faces)
        mw_int = mw_l // 50
        mw_avail = pool_mw_2["value"] - FLOOR - 2 * PAD - mw_int
        assert mw_avail >= mw_l
        pay_alice_final = PAD + (mw_faces[0] // 50) + mw_faces[0]
        pay_bob_final = PAD + (mw_faces[1] // 50) + mw_faces[1]
        treas_mw_rem = pool_mw_2["value"] - pay_alice_final - pay_bob_final
        settle_mw_tx = TxSpec(
            height=close_opt_h,
            ins=[pool_mw_2, S.make_ergo_box(value=PAD, ergo_tree_hex=S.p2pk_ergo_tree_hex(sponsor_pk), creation_height=close_opt_h)],
            outs=[
                make_pay(treas_pk, treas_mw_rem, close_opt_h),
                make_pay(claimant_pk, pay_alice_final, close_opt_h),
                make_pay(bob_pk, pay_bob_final, close_opt_h),
                make_fee(close_opt_h),
            ],
            exts=[{}, {}],
            keys=[[], [sponsor_sk]],
            burn=True,
        )
        verify_case("slot3.multi_warrant_surge.settle_both_alice_and_bob", settle_mw_tx)

        # 6. Extreme insolvent multi-warrant surge (`rawAvail < interest`) -> senior coupon clamps to 0L (zero deadlock!)
        ext_faces = [10 * E, 5000 * E]  # total L = 5,010 ERG -> 2% interest = 100.2 ERG > rawAvail (40 ERG)!
        ext_l = sum(ext_faces)
        ext_raw_avail = 40 * E
        pool_ext = S.make_ergo_box(
            value=FLOOR + 2 * PAD + ext_raw_avail,
            ergo_tree_hex=tree_hex("v20_prorata_liquidation_pool.es"),
            creation_height=BASE_H + 40,
            assets=[token(VAULT_NFT, 1), token(BILL_AUTH, 33)],
            registers={
                "R4": S.sigma_group_element(treas_pk),
                "R5": S.sigma_coll_long([OPT_OPEN, 32, ext_l, FLOOR, 1]),
                "R6": S.sigma_coll_group_element([claimant_pk, bob_pk]),
                "R7": S.sigma_coll_byte(tree_hash("v20_dark_bill.es") + tree_hash("v20_mod_predicate_claim.es")),
                "R8": S.sigma_coll_long(ext_faces),
            },
            tx_id_hex="87" * 32,
            index=0,
        )
        # senior == 0 because rawAvail (40 ERG) < interest (100.2 ERG); 100% of rawAvail distributes pro-rata!
        pay_ext_alice = PAD + (ext_raw_avail * ext_faces[0] // ext_l)
        pay_ext_bob = PAD + (ext_raw_avail * ext_faces[1] // ext_l)
        treas_ext = pool_ext["value"] - pay_ext_alice - pay_ext_bob
        assert treas_ext >= FLOOR
        settle_ext_tx = TxSpec(
            height=close_opt_h,
            ins=[pool_ext, S.make_ergo_box(value=PAD, ergo_tree_hex=S.p2pk_ergo_tree_hex(sponsor_pk), creation_height=close_opt_h)],
            outs=[
                make_pay(treas_pk, treas_ext, close_opt_h),
                make_pay(claimant_pk, pay_ext_alice, close_opt_h),
                make_pay(bob_pk, pay_ext_bob, close_opt_h),
                make_fee(close_opt_h),
            ],
            exts=[{}, {}],
            keys=[[], [sponsor_sk]],
            burn=True,
        )
        verify_case("slot3.multi_warrant_surge.extreme_surge_senior_clamp_no_deadlock", settle_ext_tx)

        # 7. Hybrid vault Option Freeze (`v20_mod_freeze_option.es` at HEIGHT == MATURITY) preserves warrant-aware pool
        #    (64B R7 = billPin || slot3Pin) so Bob STILL registers his breached warrant via Branch C!
        avl_fz = S.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        v_fz = make_vault(500 * E, live_notes=(note1,), tid="88" * 32)
        s3_fz = make_slot3(avl_fz.digest(), last_h=0, epoch_paid=0, max_cap=50 * E, tid="8a" * 32)
        fz_mod_in = S.make_ergo_box(value=MOD_VAL, ergo_tree_hex=tree_hex("v20_mod_freeze_option.es"), creation_height=BASE_H, tx_id_hex="8b" * 32)
        fz_pool_out = S.make_ergo_box(
            value=v_fz["value"] + BOND,
            ergo_tree_hex=tree_hex("v20_prorata_liquidation_pool.es"),
            creation_height=MATURITY,
            assets=deepcopy(v_fz["assets"]),
            registers={
                "R4": S.sigma_group_element(treas_pk),
                "R5": S.sigma_coll_long([OPT_OPEN, 1, 0, FLOOR, 1]),
                "R6": S.sigma_coll_group_element([]),
                "R7": S.sigma_coll_byte(tree_hash("v20_dark_bill.es") + tree_hash("v20_mod_predicate_claim.es")),
                "R8": S.sigma_coll_long([]),
            },
        )
        fz_tx = TxSpec(
            height=MATURITY,
            ins=[v_fz, fz_mod_in, S.make_ergo_box(value=BOND + PAD, ergo_tree_hex=S.p2pk_ergo_tree_hex(sponsor_pk), creation_height=MATURITY)],
            outs=[fz_pool_out, S.make_ergo_box(value=MOD_VAL, ergo_tree_hex=tree_hex("v20_mod_freeze_option.es"), creation_height=MATURITY), make_fee(MATURITY)],
            exts=[{"0": S.sigma_byte(1)}, {"0": S.sigma_byte(1)}, {}],
            keys=[[], [hot_sk], [sponsor_sk]],
        )
        fz_outs = verify_case("slot3.option_freeze.hybrid_vault_freeze", fz_tx)
        wid_bob_fz, pbox_bob_fz, pext_bob_fz, pkeys_bob_fz = build_pred_agent(
            mandate_tag=b"opt-freeze-bob",
            spend_cap=10 * E,
            receipts=[(1, 25 * E, b"shopFz1"), (2, 25 * E, b"shopFz2")],
            payout=40 * E,
            claim_pk=bob_pk,
            pred_val=2 * PAD,
            h=MATURITY + 10,
        )
        war_bob_fz = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid_bob_fz,
            claimant_pk=bob_pk,
            payout_cap=40 * E,
            expiry_height=MATURITY + 1000,
            predicate_hash=pred1_hash,
            pair=(1, 3),
        )
        tx_fz_bob, _ = make_pool_warrant_reg_tx(
            height=MATURITY + 10,
            pool_in=fz_outs[0],
            slot3_in=s3_fz,
            avl_prover=avl_fz,
            warrant=war_bob_fz,
            payout=40 * E,
            pred_in=pbox_bob_fz,
            pred_ext=pext_bob_fz,
            pred_keys=pkeys_bob_fz,
            claim_sk=bob_sk,
        )
        verify_case("slot3.option_freeze.warrant_branch_c_on_frozen_pool", tx_fz_bob)

        # 8. Hostile `V110-FINAL-HIGH-01`: 32nd dust warrant (`0.0001 ERG`) on hybrid pool with 1 live unregistered
        #    senior dark bill (`BILL_AUTH == 32`, `n == 31`) MUST reject `TrivialProp(False)` on BOTH pool & Slot 3!
        avl_lock = S.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        pool_hybrid_31 = S.make_ergo_box(
            value=FLOOR + 2_000 * E + 31 * PAD,
            ergo_tree_hex=tree_hex("v20_prorata_liquidation_pool.es"),
            creation_height=MATURITY + 10,
            assets=[token(VAULT_NFT, 1), token(BILL_AUTH, 32)],  # 33 - 1 = 32 -> 1 live dark bill unregistered!
            registers={
                "R4": S.sigma_group_element(treas_pk),
                "R5": S.sigma_coll_long([OPT_OPEN, 1, 31 * UNIT, FLOOR, 1]),
                "R6": S.sigma_coll_group_element([claimant_pk] * 31),
                "R7": S.sigma_coll_byte(tree_hash("v20_dark_bill.es") + tree_hash("v20_mod_predicate_claim.es")),
                "R8": S.sigma_coll_long([UNIT] * 31),
            },
            tx_id_hex="8c" * 32,
            index=0,
        )
        s3_lock = make_slot3(avl_lock.digest(), last_h=0, epoch_paid=0, max_cap=50 * E, tid="8d" * 32)
        wid_dust32, pbox_dust32, pext_dust32, pkeys_dust32 = build_pred_agent(
            mandate_tag=b"high01-dust-warrant-32",
            spend_cap=UNIT,
            receipts=[(1, UNIT, b"dustM1"), (2, UNIT, b"dustM2")],
            payout=UNIT,
            claim_pk=claimant_pk,
            pred_val=2 * PAD,
            h=MATURITY + 20,
            tid="8e" * 32,
        )
        war_dust32 = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid_dust32,
            claimant_pk=claimant_pk,
            payout_cap=UNIT,
            expiry_height=MATURITY + 1000,
            predicate_hash=pred1_hash,
            pair=(1, 2),
        )
        tx_lockout, _ = make_pool_warrant_reg_tx(
            height=MATURITY + 20,
            pool_in=pool_hybrid_31,
            slot3_in=s3_lock,
            avl_prover=avl_lock,
            warrant=war_dust32,
            payout=UNIT,
            pred_in=pbox_dust32,
            pred_ext=pext_dust32,
            pred_keys=pkeys_dust32,
            claim_sk=claimant_sk,
        )
        verify_case("slot3.reject.hybrid_pool_32nd_dust_warrant_lockout", tx_lockout, negative=True)
        lock_reds = cases["slot3.reject.hybrid_pool_32nd_dust_warrant_lockout"]["reductions"]
        assert lock_reds[0]["script"] == "v20_prorata_liquidation_pool.es"
        assert lock_reds[0]["result"] == {"op": -46, "condition": False}, lock_reds
        assert lock_reds[1]["script"] == "v20_mod_predicate_claim.es"
        assert lock_reds[1]["result"] == {"op": -46, "condition": False}, lock_reds

        # Hostile Slot 3 kernel rejections
        # 1. Expired warrant
        t_exp = deepcopy(tx1)
        t_exp.height = BASE_H + 501
        verify_case("slot3.reject.expired_warrant", t_exp, negative=True)

        # 2. Substituted predicate_hash (warrant signed for pred2_hash, but predIn is pred1)
        war_sub = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid1,
            claimant_pk=claimant_pk,
            payout_cap=25 * E,
            expiry_height=BASE_H + 500,
            predicate_hash=pred2_hash,
        )
        t_sub, _ = make_claim_tx(
            height=BASE_H,
            vault_in=make_vault(500 * E),
            slot3_in=make_slot3(empty_spent_avl.digest()),
            avl_prover=empty_spent_avl,
            warrant=war_sub,
            payout=20 * E,
            pred_in=pbox1,
            pred_ext=pext1,
            pred_keys=pkeys1,
        )
        verify_case("slot3.reject.substituted_predicate_hash", t_sub, negative=True)

        # 3. Mismatched predIn.R4 cross-warrant replay (war2 paired with pbox1)
        t_r4, _ = make_claim_tx(
            height=BASE_H,
            vault_in=make_vault(500 * E),
            slot3_in=make_slot3(empty_spent_avl.digest()),
            avl_prover=empty_spent_avl,
            warrant=war2,
            payout=15 * E,
            pred_in=pbox1,
            pred_ext=pext1,
            pred_keys=pkeys1,
        )
        verify_case("slot3.reject.mismatched_pred_r4_cross_warrant", t_r4, negative=True)

        # 4. Mismatched predIn.R5 cross-vault replay
        t_r5 = deepcopy(tx1)
        t_r5.ins[2] = deepcopy(pbox1)
        t_r5.ins[2]["additionalRegisters"]["R5"] = S.sigma_coll_byte(FOREIGN_NFT)
        verify_case("slot3.reject.mismatched_pred_r5_cross_vault", t_r5, negative=True)

        # 5. Forged FROST signature (rogue quorum / tampered z scalar)
        war_forged = S.ValunBearerWarrant.issue(
            rogue_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid1,
            claimant_pk=claimant_pk,
            payout_cap=25 * E,
            expiry_height=BASE_H + 500,
            predicate_hash=pred1_hash,
        )
        t_forged, _ = make_claim_tx(
            height=BASE_H,
            vault_in=make_vault(500 * E),
            slot3_in=make_slot3(empty_spent_avl.digest()),
            avl_prover=empty_spent_avl,
            warrant=war_forged,
            payout=20 * E,
            pred_in=pbox1,
            pred_ext=pext1,
            pred_keys=pkeys1,
        )
        verify_case("slot3.reject.forged_frost_signature", t_forged, negative=True)

        # 6. 0x00*33 identity claimant_pk
        id_pk = b"\x00" * 33
        id_body = wid1 + id_pk + struct.pack(">QQ", 25 * E, BASE_H + 500) + pred1_hash
        id_sig = warrant_quorum.sign_threshold(S.blake2b256(S.WARRANT_DOMAIN + VAULT_NFT + id_body))
        t_id = deepcopy(tx1)
        t_id.exts[1]["1"] = S.sigma_coll_byte(id_body + id_sig)
        verify_case("slot3.reject.identity_0x00_claimant_pk", t_id, negative=True)

        # 7. 0x00*33 identity signature nonce A
        t_id_nonce = deepcopy(tx1)
        bad_wbytes = war1.body113() + (b"\x00" * 33) + war1.frost_signature[33:]
        t_id_nonce.exts[1]["1"] = S.sigma_coll_byte(bad_wbytes)
        verify_case("slot3.reject.identity_0x00_sig_nonce", t_id_nonce, negative=True)

        # 8. Payout > payout_cap
        wid_over, pbox_over, pext_over, pkeys_over = build_pred_agent(
            mandate_tag=b"slot3-over",
            spend_cap=5 * E,
            receipts=[(1, 20 * E, b"shopA"), (2, 20 * E, b"shopB")],
            payout=30 * E,
            h=BASE_H,
        )
        war_over = S.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=VAULT_NFT,
            warrant_id=wid_over,
            claimant_pk=claimant_pk,
            payout_cap=25 * E,
            expiry_height=BASE_H + 500,
            predicate_hash=pred1_hash,
        )
        t_over, _ = make_claim_tx(
            height=BASE_H,
            vault_in=make_vault(500 * E),
            slot3_in=make_slot3(empty_spent_avl.digest()),
            avl_prover=empty_spent_avl,
            warrant=war_over,
            payout=30 * E,
            pred_in=pbox_over,
            pred_ext=pext_over,
            pred_keys=pkeys_over,
        )
        verify_case("slot3.reject.payout_above_cap", t_over, negative=True)

        # 9. R8/R9 box-stuffing on successor Sidecar Slot 3 box (`mod`)
        t_stuff_mod = deepcopy(tx1)
        t_stuff_mod.outs[1]["additionalRegisters"]["R8"] = S.sigma_coll_byte(b"stuffed" * 40)
        verify_case("slot3.reject.box_stuffing_r9_mod", t_stuff_mod, negative=True)

        # 10. R9 box-stuffing on surge-routed `v20_prorata_liquidation_pool.es` box
        t_stuff_pool = deepcopy(tx_surge)
        t_stuff_pool.outs[0]["additionalRegisters"]["R9"] = S.sigma_coll_byte(b"stuffed" * 40)
        verify_case("slot3.reject.box_stuffing_r9_pool", t_stuff_pool, negative=True)

        # 11. Partial-drain griefing (front-runner lowers var(3) payout to 0.0001 ERG while predIn.R7 is 20 ERG)
        t_grief = deepcopy(tx1)
        t_grief.exts[1]["3"] = S.sigma_long(UNIT)
        t_grief.outs[0]["value"] = tx1.ins[0]["value"] - UNIT
        t_grief.outs[2]["value"] = UNIT + PAD
        verify_case("slot3.reject.partial_drain_griefing", t_grief, negative=True)

        # 12. Fake sidecar singleton token (attacker spawns fresh Sidecar Slot 3 with foreign token & empty AvlTree)
        t_fake_tok = deepcopy(tx1)
        t_fake_tok.ins[1] = make_slot3(empty_spent_avl.digest(), auth=FOREIGN_AUTH, tid="99" * 32)
        t_fake_tok.outs[1]["assets"] = [token(FOREIGN_AUTH, 1)]
        verify_case("slot3.reject.fake_sidecar_token", t_fake_tok, negative=True)

        # 13. Direct Branch A drain below live dark-bill backing (`floor + live * MAX_BILL`)
        v_tight = make_vault(MAX_BILL + 5 * E, live_notes=(note1,), tid="89" * 32)
        t_drain_floor, _ = make_claim_tx(
            height=BASE_H,
            vault_in=v_tight,
            slot3_in=make_slot3(empty_spent_avl.digest()),
            avl_prover=empty_spent_avl,
            warrant=war1,
            payout=20 * E,
            pred_in=pbox1,
            pred_ext=pext1,
            pred_keys=pkeys1,
        )
        verify_case("slot3.reject.drain_below_live_bill_floor", t_drain_floor, negative=True)

        # 14. Scorex AVL sentinel 0x00*32 warrant_id
        zero_wid = b"\x00" * 32
        z_body = zero_wid + claimant_pk + struct.pack(">QQ", 25 * E, BASE_H + 500) + pred1_hash
        z_sig = warrant_quorum.sign_threshold(S.blake2b256(S.WARRANT_DOMAIN + VAULT_NFT + z_body))
        t_zero_wid = deepcopy(tx1)
        t_zero_wid.exts[1]["1"] = S.sigma_coll_byte(z_body + z_sig)
        t_zero_wid.ins[2]["additionalRegisters"]["R4"] = S.sigma_coll_byte(zero_wid)
        verify_case("slot3.reject.sentinel_zero_warrant_id", t_zero_wid, negative=True)

        # ------------------------------------------------------------------
        # 4. Predicate 1 End-to-End Proofs (`pred_agent_mandate_breach.es`: 6 pos + 11 neg)
        # ------------------------------------------------------------------
        p1 = "pred_agent_mandate_breach.es"
        for idx, (label, cap, recs, pay_amt) in enumerate(
            [
                ("cap_breach_2_receipts", 10 * E, [(0, 6 * E, b"m1"), (1, 9 * E, b"m2")], 5 * E),
                ("cap_breach_3_receipts", 20 * E, [(1, 8 * E, b"m1"), (4, 9 * E, b"m2"), (9, 11 * E, b"m3")], 8 * E),
                ("cap_breach_4_receipts", 15 * E, [(10, 5 * E, b"m1"), (11, 5 * E, b"m2"), (12, 5 * E, b"m3"), (13, 5 * E, b"m4")], 5 * E),
                ("cap_breach_partial_claim", 10 * E, [(0, 12 * E, b"m1"), (1, 12 * E, b"m2")], 7 * E),
                ("equivocation_conflicting_amount", 100 * E, [(42, 6 * E, b"m1"), (42, 9 * E, b"m1")], 9 * E),
                ("equivocation_conflicting_merchant", 100 * E, [(7, 5 * E, b"m1"), (7, 5 * E, b"m2")], 5 * E),
            ]
        ):
            h_i = BASE_H + 100 + idx
            wid, pb, pe, pk_list = build_pred_agent(
                mandate_tag=f"p1-{label}".encode(),
                spend_cap=cap,
                receipts=recs,
                payout=pay_amt,
                h=h_i,
            )
            w_i = S.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claimant_pk,
                payout_cap=pay_amt + 5 * E,
                expiry_height=h_i + 400,
                predicate_hash=pred1_hash,
            )
            tx_i, _ = make_claim_tx(
                height=h_i,
                vault_in=make_vault(500 * E),
                slot3_in=make_slot3(empty_spent_avl.digest()),
                avl_prover=empty_spent_avl,
                warrant=w_i,
                payout=pay_amt,
                pred_in=pb,
                pred_ext=pe,
                pred_keys=pk_list,
                predicate_label=p1,
            )
            verify_case(f"pred_agent_mandate_breach.pos.{label}", tx_i)

        # 11 Hostiles for `pred_agent_mandate_breach.es`
        def base_p1_tx(tag: str, cap: int = 10 * E, recs: list[tuple[int, int, bytes]] | None = None, pay_amt: int = 5 * E) -> TxSpec:
            recs = recs if recs is not None else [(0, 8 * E, b"m1"), (1, 7 * E, b"m2")]
            wid, pb, pe, pk_list = build_pred_agent(mandate_tag=tag.encode(), spend_cap=cap, receipts=recs, payout=pay_amt, h=BASE_H + 200)
            w_i = S.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claimant_pk,
                payout_cap=25 * E,
                expiry_height=BASE_H + 600,
                predicate_hash=pred1_hash,
            )
            tx_i, _ = make_claim_tx(
                height=BASE_H + 200,
                vault_in=make_vault(500 * E),
                slot3_in=make_slot3(empty_spent_avl.digest()),
                avl_prover=empty_spent_avl,
                warrant=w_i,
                payout=pay_amt,
                pred_in=pb,
                pred_ext=pe,
                pred_keys=pk_list,
                predicate_label=p1,
            )
            return tx_i

        verify_case("pred_agent_mandate_breach.neg.within_spend_cap", base_p1_tx("n1", cap=20 * E, recs=[(0, 8 * E, b"m1"), (1, 7 * E, b"m2")]), negative=True)
        verify_case("pred_agent_mandate_breach.neg.duplicate_identical_receipt", base_p1_tx("n2", cap=10 * E, recs=[(1, 8 * E, b"m1"), (1, 8 * E, b"m1")]), negative=True)
        verify_case("pred_agent_mandate_breach.neg.descending_sequences", base_p1_tx("n3", cap=10 * E, recs=[(5, 8 * E, b"m1"), (2, 7 * E, b"m2")]), negative=True)
        verify_case("pred_agent_mandate_breach.neg.payout_exceeds_breach_loss", base_p1_tx("n4", cap=10 * E, recs=[(0, 8 * E, b"m1"), (1, 7 * E, b"m2")], pay_amt=6 * E), negative=True)
        verify_case("pred_agent_mandate_breach.neg.single_receipt_batch", base_p1_tx("n5", cap=5 * E, recs=[(0, 10 * E, b"m1")]), negative=True)
        verify_case("pred_agent_mandate_breach.neg.five_receipt_batch", base_p1_tx("n6", cap=5 * E, recs=[(i, 3 * E, b"m1") for i in range(5)]), negative=True)

        t_forged_agent = base_p1_tx("n7")
        raw_p1 = bytearray.fromhex(t_forged_agent.exts[2]["0"])[3:]  # corrupt signature byte
        t_forged_agent.exts[2]["0"] = S.sigma_coll_byte(bytes(raw_p1[:161]) + bytes([raw_p1[161] ^ 0x01]))
        verify_case("pred_agent_mandate_breach.neg.forged_agent_sig", t_forged_agent, negative=True)

        # Wrong agent signer key vs R6 agent_pk
        wid_w, pb_w, pe_w, _ = build_pred_agent(
            mandate_tag=b"n8", spend_cap=10 * E, receipts=[(0, 8 * E, b"m1"), (1, 7 * E, b"m2")], payout=5 * E, a_sk=attacker_sk, a_pk=agent_pk
        )
        w_w = S.ValunBearerWarrant.issue(warrant_quorum, vault_nft_id=VAULT_NFT, warrant_id=wid_w, claimant_pk=claimant_pk, payout_cap=20 * E, expiry_height=BASE_H + 600, predicate_hash=pred1_hash)
        t_wrong_ag, _ = make_claim_tx(height=BASE_H + 201, vault_in=make_vault(500 * E), slot3_in=make_slot3(empty_spent_avl.digest()), avl_prover=empty_spent_avl, warrant=w_w, payout=5 * E, pred_in=pb_w, pred_ext=pe_w, pred_keys=[], predicate_label=p1)
        verify_case("pred_agent_mandate_breach.neg.wrong_agent_key", t_wrong_ag, negative=True)

        # Zero-amount receipt
        t_zero_amt = base_p1_tx("n9")
        t_zero_amt.exts[2]["2"] = S.sigma_coll_long([0, 15 * E])
        verify_case("pred_agent_mandate_breach.neg.zero_receipt_amount", t_zero_amt, negative=True)

        # Tampered R6 subject (breaks wid == blake2b256(vnft ++ subj) inside predIn)
        t_bad_subj = base_p1_tx("n10")
        t_bad_subj.ins[2]["additionalRegisters"]["R6"] = S.sigma_coll_byte(agent_pk + (b"\xff" * 16) + struct.pack(">Q", 10 * E))
        verify_case("pred_agent_mandate_breach.neg.subject_warrant_hash_mismatch", t_bad_subj, negative=True)

        # Equivocation payout > max(amt0, amt1)
        verify_case("pred_agent_mandate_breach.neg.equivocation_overclaim", base_p1_tx("n11", cap=100 * E, recs=[(9, 4 * E, b"m1"), (9, 6 * E, b"m2")], pay_amt=7 * E), negative=True)

        # ------------------------------------------------------------------
        # 5. Predicate 2 End-to-End Proofs (`pred_btc_non_delivery.es`: 6 pos + 11 neg)
        # ------------------------------------------------------------------
        p2 = "pred_btc_non_delivery.es"
        for idx, (label, dl_h, tip_h, confs, mloss, pay_amt, rlen, extras) in enumerate(
            [
                ("otc_6conf_108b", 980_000, 980_006, 6, 30 * E, 30 * E, 108, ()),
                ("lightning_submarine_144conf", 980_100, 980_300, 144, 25 * E, 20 * E, 108, ()),
                ("taproot_ptlc_partial_cover", 980_200, 980_212, 12, 40 * E, 15 * E, 108, ()),
                ("legacy_96b_canary_record", 980_300, 980_306, 6, 10 * E, 10 * E, 96, ()),
                ("multi_header_avl_tree", 980_400, 980_420, 6, 20 * E, 20 * E, 108, (980_398, 980_399, 980_401, 980_405)),
                ("deep_finality_1008conf", 980_500, 981_508, 1008, 18 * E, 18 * E, 108, (980_499, 981_508)),
            ]
        ):
            h_i = BASE_H + 300 + idx
            wid, pb, pe, pk_list, dbs = build_pred_btc(
                deadline_btc_h=dl_h,
                tip_btc_h=tip_h,
                min_confs=confs,
                max_loss=mloss,
                payout=pay_amt,
                rec_len=rlen,
                extra_heights=extras,
                h=h_i,
            )
            w_i = S.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claimant_pk,
                payout_cap=mloss,
                expiry_height=h_i + 500,
                predicate_hash=pred2_hash,
            )
            tx_i, _ = make_claim_tx(
                height=h_i,
                vault_in=make_vault(500 * E),
                slot3_in=make_slot3(empty_spent_avl.digest()),
                avl_prover=empty_spent_avl,
                warrant=w_i,
                payout=pay_amt,
                pred_in=pb,
                pred_ext=pe,
                pred_keys=pk_list,
                data_boxes=dbs,
                predicate_label=p2,
            )
            verify_case(f"pred_btc_non_delivery.pos.{label}", tx_i)

        def base_p2_tx(tag_idx: int, **kw: Any) -> TxSpec:
            params: dict[str, Any] = dict(deadline_btc_h=980_000 + tag_idx, tip_btc_h=980_010 + tag_idx, min_confs=6, max_loss=20 * E, payout=15 * E, h=BASE_H + 350 + tag_idx)
            params.update(kw)
            wid, pb, pe, pk_list, dbs = build_pred_btc(**params)
            w_i = S.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claimant_pk,
                payout_cap=30 * E,
                expiry_height=BASE_H + 900,
                predicate_hash=pred2_hash,
            )
            tx_i, _ = make_claim_tx(
                height=params["h"],
                vault_in=make_vault(500 * E),
                slot3_in=make_slot3(empty_spent_avl.digest()),
                avl_prover=empty_spent_avl,
                warrant=w_i,
                payout=params["payout"],
                pred_in=pb,
                pred_ext=pe,
                pred_keys=pk_list,
                data_boxes=dbs,
                predicate_label=p2,
            )
            return tx_i

        verify_case("pred_btc_non_delivery.neg.premature_one_conf_short", base_p2_tx(1, deadline_btc_h=981_000, tip_btc_h=981_005, min_confs=6), negative=True)
        verify_case("pred_btc_non_delivery.neg.below_6_min_confs_floor", base_p2_tx(2, deadline_btc_h=981_010, tip_btc_h=981_015, min_confs=5), negative=True)
        verify_case("pred_btc_non_delivery.neg.payout_exceeds_max_loss", base_p2_tx(3, max_loss=10 * E, payout=15 * E), negative=True)
        verify_case("pred_btc_non_delivery.neg.tip_work_below_block_work", base_p2_tx(4, block_work=1 << 90, tip_work=(1 << 90) - 1), negative=True)
        verify_case("pred_btc_non_delivery.neg.zero_block_work", base_p2_tx(5, block_work=0, tip_work=1 << 90), negative=True)
        verify_case("pred_btc_non_delivery.neg.invalid_record_size_72b", base_p2_tx(6, rec_len=72), negative=True)

        t_wrong_relay = base_p2_tx(7)
        assert t_wrong_relay.data_boxes is not None
        t_wrong_relay.data_boxes[0]["assets"] = [token(FOREIGN_NFT, 1)]
        verify_case("pred_btc_non_delivery.neg.wrong_relay_nft", t_wrong_relay, negative=True)

        t_wrong_beacon = base_p2_tx(8)
        assert t_wrong_beacon.data_boxes is not None
        t_wrong_beacon.data_boxes[1]["assets"] = [token(FOREIGN_AUTH, 1)]
        verify_case("pred_btc_non_delivery.neg.extinguished_or_wrong_beacon", t_wrong_beacon, negative=True)

        t_missing_beacon = base_p2_tx(9)
        assert t_missing_beacon.data_boxes is not None
        t_missing_beacon.data_boxes = t_missing_beacon.data_boxes[:1]
        verify_case("pred_btc_non_delivery.neg.missing_beacon_datainput", t_missing_beacon, negative=True)

        t_bad_avl = base_p2_tx(10)
        t_bad_avl.exts[2]["0"] = S.sigma_coll_byte(b"\x04\x00")
        verify_case("pred_btc_non_delivery.neg.corrupted_avl_lookup_proof", t_bad_avl, negative=True)

        t_tamper_subj2 = base_p2_tx(11)
        t_tamper_subj2.ins[2]["additionalRegisters"]["R6"] = S.sigma_coll_byte(b"\xee" * 88)
        verify_case("pred_btc_non_delivery.neg.tampered_subject_hash", t_tamper_subj2, negative=True)

        # 12. V110-WA-CRIT-01 Lane 4 exact spoof: honest debtor settled v14_btc_settled_real_bill.es into
        #     a P2PK box retaining (BEACON_NFT, 1L) -> MUST reject (`{"op": -46, "condition": False}`)!
        t_settled_p2pk = base_p2_tx(12)
        assert t_settled_p2pk.data_boxes is not None
        t_settled_p2pk.data_boxes[1] = S.make_ergo_box(
            value=5 * PAD,
            ergo_tree_hex=S.p2pk_ergo_tree_hex(debtor_pk),
            creation_height=BASE_H + 340,
            assets=[token(BEACON_NFT, 1)],
            tx_id_hex="57" * 32,
            index=0,
        )
        verify_case("pred_btc_non_delivery.neg.settled_v14_debtor_p2pk_spoof", t_settled_p2pk, negative=True)

        # 13. V110-WA-CRIT-01 spoofed relay script (non-V14 P2PK box holding (RELAY_NFT, 1L) + fake R5/R7/R8) -> MUST reject!
        t_fake_relay = base_p2_tx(13)
        assert t_fake_relay.data_boxes is not None
        t_fake_relay.data_boxes[0]["ergoTree"] = S.p2pk_ergo_tree_hex(attacker_pk)
        verify_case("pred_btc_non_delivery.neg.fake_relay_script_spoof", t_fake_relay, negative=True)

        # ------------------------------------------------------------------
        # 6. Predicate 3 End-to-End Proofs (`pred_unpaid_bill.es`: 6 pos + 11 neg)
        # ------------------------------------------------------------------
        p3 = "pred_unpaid_bill.es"
        for idx, (label, b_mat, gr, resid, pay_amt) in enumerate(
            [
                ("exact_maturity_plus_grace", BASE_H - 100, 100, 20 * E + 5 * PAD, 20 * E),
                ("netting_compressed_residual_18erg", BASE_H - 300, 144, 18 * E + 5 * PAD, 18 * E),
                ("partial_surety_cover", BASE_H - 500, 72, 30 * E, 12 * E),
                ("zero_grace_immediate_default", BASE_H, 0, 15 * E + 5 * PAD, 15 * E),
                ("deep_overdue_trade_bill", BASE_H - 5000, 720, 25 * E + 5 * PAD, 25 * E),
                ("institutional_high_face", BASE_H - 1000, 360, 45 * E, 40 * E),
            ]
        ):
            h_i = BASE_H + idx
            wid, pb, pe, pk_list, dbs = build_pred_bill(
                bill_maturity=b_mat,
                grace_blocks=gr,
                unpaid_residual=resid,
                payout=pay_amt,
                blind_seed=label.encode(),
                h=h_i,
            )
            w_i = S.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claimant_pk,
                payout_cap=45 * E,
                expiry_height=h_i + 500,
                predicate_hash=pred3_hash,
            )
            tx_i, _ = make_claim_tx(
                height=h_i,
                vault_in=make_vault(500 * E),
                slot3_in=make_slot3(empty_spent_avl.digest()),
                avl_prover=empty_spent_avl,
                warrant=w_i,
                payout=pay_amt,
                pred_in=pb,
                pred_ext=pe,
                pred_keys=pk_list,
                data_boxes=dbs,
                predicate_label=p3,
            )
            verify_case(f"pred_unpaid_bill.pos.{label}", tx_i)

        def base_p3_tx(tag_idx: int, **kw: Any) -> TxSpec:
            h_i = BASE_H + 420 + tag_idx
            params: dict[str, Any] = dict(bill_maturity=h_i - 200, grace_blocks=100, unpaid_residual=20 * E, payout=15 * E, blind_seed=f"p3-neg-{tag_idx}".encode(), h=h_i)
            params.update(kw)
            wid, pb, pe, pk_list, dbs = build_pred_bill(**params)
            w_i = S.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claimant_pk,
                payout_cap=30 * E,
                expiry_height=h_i + 600,
                predicate_hash=pred3_hash,
            )
            tx_i, _ = make_claim_tx(
                height=h_i,
                vault_in=make_vault(500 * E),
                slot3_in=make_slot3(empty_spent_avl.digest()),
                avl_prover=empty_spent_avl,
                warrant=w_i,
                payout=params["payout"],
                pred_in=pb,
                pred_ext=pe,
                pred_keys=pk_list,
                data_boxes=dbs,
                predicate_label=p3,
            )
            return tx_i

        verify_case("pred_unpaid_bill.neg.pre_maturity_one_block_early", base_p3_tx(1, bill_maturity=BASE_H + 322, grace_blocks=100), negative=True)
        verify_case("pred_unpaid_bill.neg.payout_above_compressed_residual", base_p3_tx(2, unpaid_residual=10 * E, payout=15 * E), negative=True)

        t_gross_claim = base_p3_tx(3, unpaid_residual=18 * E, payout=18 * E)
        t_gross_claim.exts[2]["0"] = S.sigma_long(100 * E)  # tries to claim pre-netting 100 ERG!
        verify_case("pred_unpaid_bill.neg.inflated_prenetting_gross_opening", t_gross_claim, negative=True)

        t_wrong_blind = base_p3_tx(4)
        t_wrong_blind.exts[2]["1"] = S.sigma_group_element(attacker_pk)
        verify_case("pred_unpaid_bill.neg.wrong_pedersen_blinding_point", t_wrong_blind, negative=True)

        t_wrong_v182_script = base_p3_tx(5)
        assert t_wrong_v182_script.data_boxes is not None
        t_wrong_v182_script.data_boxes[0]["ergoTree"] = S.p2pk_ergo_tree_hex(debtor_pk)
        verify_case("pred_unpaid_bill.neg.fake_bill_covenant_script", t_wrong_v182_script, negative=True)

        t_wrong_btok = base_p3_tx(6)
        assert t_wrong_btok.data_boxes is not None
        t_wrong_btok.data_boxes[0]["assets"] = [token(FOREIGN_AUTH, 1)]
        verify_case("pred_unpaid_bill.neg.wrong_bill_token_id", t_wrong_btok, negative=True)

        t_wrong_cred = base_p3_tx(7)
        assert t_wrong_cred.data_boxes is not None
        t_wrong_cred.data_boxes[0]["additionalRegisters"]["R4"] = S.sigma_coll_byte(debtor_pk + attacker_pk)
        verify_case("pred_unpaid_bill.neg.wrong_creditor_tag_pk", t_wrong_cred, negative=True)

        t_no_data = base_p3_tx(8)
        t_no_data.data_boxes = []
        verify_case("pred_unpaid_bill.neg.missing_bill_datainput", t_no_data, negative=True)

        t_no_blind_var = base_p3_tx(9)
        del t_no_blind_var.exts[2]["1"]
        verify_case("pred_unpaid_bill.neg.missing_blinding_var", t_no_blind_var, negative=True)

        t_excess_grace = base_p3_tx(10, grace_blocks=600_000, bill_maturity=100)
        verify_case("pred_unpaid_bill.neg.grace_exceeds_max_bound", t_excess_grace, negative=True)

        t_tamper_subj3 = base_p3_tx(11)
        t_tamper_subj3.ins[2]["additionalRegisters"]["R6"] = S.sigma_coll_byte(b"\xdd" * 105)
        verify_case("pred_unpaid_bill.neg.tampered_subject_hash", t_tamper_subj3, negative=True)

        # Double-recovery attack: trying to claim full `unpaid_residual` without subtracting `bill.value` (5 * PAD) collateral!
        verify_case("pred_unpaid_bill.neg.double_recovery_unsubtracted_collateral", base_p3_tx(12, unpaid_residual=20 * E, payout=20 * E), negative=True)

        # ------------------------------------------------------------------
        # 7. Predicate 4 End-to-End Proofs (`pred_l2_equivocation.es` — Canonical JSON v2 via real FaFROST Coordinator.sign_receipt!)
        # ------------------------------------------------------------------
        p4 = "pred_l2_equivocation.es"
        ra_base = S.blake2b256(b"l2-root-A") + b"\x04"
        rb_base = S.blake2b256(b"l2-root-B") + b"\x05"

        for idx, (label, ep, seq_h, scap, pay_amt, p_a, p_b) in enumerate(
            [
                ("seq0_genesis_fork_12_vs_23", 1, 0, 30 * E, 30 * E, (1, 2), (2, 3)),
                ("seq42000_same_prefix_diff_roots", 1, 42_000, 25 * E, 25 * E, (1, 2), (1, 3)),
                ("seq99_diff_roots_13_vs_23", 2, 99, 40 * E, 40 * E, (1, 3), (2, 3)),
                ("same_quorum_pair_double_sign", 3, 500, 20 * E, 20 * E, (1, 2), (1, 2)),
                ("partial_slash_claim", 4, 777, 35 * E, 15 * E, (1, 2), (2, 3)),
                ("epoch7_high_seq_equivocation", 7, 1_000_000, 22 * E, 22 * E, (2, 3), (1, 3)),
            ]
        ):
            h_i = BASE_H + 500 + idx
            wid, pb, pe, pk_list = build_pred_l2(
                l2_epoch=ep,
                seq_height=seq_h,
                slash_cap=scap,
                payout=pay_amt,
                root_a=ra_base,
                root_b=rb_base,
                pair_a=p_a,
                pair_b=p_b,
                h=h_i,
            )
            w_i = S.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claimant_pk,
                payout_cap=scap,
                expiry_height=h_i + 500,
                predicate_hash=pred4_hash,
            )
            tx_i, _ = make_claim_tx(
                height=h_i,
                vault_in=make_vault(500 * E),
                slot3_in=make_slot3(empty_spent_avl.digest()),
                avl_prover=empty_spent_avl,
                warrant=w_i,
                payout=pay_amt,
                pred_in=pb,
                pred_ext=pe,
                pred_keys=pk_list,
                predicate_label=p4,
            )
            verify_case(f"pred_l2_equivocation.pos.{label}", tx_i)

        def base_p4_tx(tag_idx: int, **kw: Any) -> TxSpec:
            h_i = BASE_H + 560 + tag_idx
            params: dict[str, Any] = dict(
                l2_epoch=1,
                seq_height=100 + tag_idx,
                slash_cap=20 * E,
                payout=15 * E,
                root_a=ra_base,
                root_b=rb_base,
                h=h_i,
            )
            params.update(kw)
            wid, pb, pe, pk_list = build_pred_l2(**params)
            w_i = S.ValunBearerWarrant.issue(
                warrant_quorum,
                vault_nft_id=VAULT_NFT,
                warrant_id=wid,
                claimant_pk=claimant_pk,
                payout_cap=30 * E,
                expiry_height=h_i + 600,
                predicate_hash=pred4_hash,
            )
            tx_i, _ = make_claim_tx(
                height=h_i,
                vault_in=make_vault(500 * E),
                slot3_in=make_slot3(empty_spent_avl.digest()),
                avl_prover=empty_spent_avl,
                warrant=w_i,
                payout=params["payout"],
                pred_in=pb,
                pred_ext=pe,
                pred_keys=pk_list,
                predicate_label=p4,
            )
            return tx_i

        # 1. Identical roots -> NOT equivocation!
        verify_case("pred_l2_equivocation.neg.identical_state_roots", base_p4_tx(1, root_a=ra_base, root_b=ra_base), negative=True)
        # 2. Payout > slashCap
        verify_case("pred_l2_equivocation.neg.payout_exceeds_slash_cap", base_p4_tx(2, slash_cap=10 * E, payout=15 * E), negative=True)

        # 3. Two honest sequential `Coordinator.sign_receipt` receipts (slot 1 vs slot 2 at SAME timestamp) -> MUST REJECT!
        t_seq_honest = base_p4_tx(3, seq_height=300)
        raw_sh = _decode_coll_byte(t_seq_honest.exts[2]["0"])
        pfx_len_sh = struct.unpack(">H", raw_sh[2:4])[0]
        off_a_sh = 4 + pfx_len_sh
        binding_sh = FT.ReceiptBinding(
            schema="valun-tee-state-receipt/2",
            peer_pubkey_hex=l2_peer_pk.hex(),
            audience="https://enclave.valun.tech",
            issued_at=1_765_580_000 + 10_000 + 300,
            l1_vault_r8_hex=S.blake2b256(b"r8-1-300").hex(),
            l1_anchor_height=BASE_H + 563,
            l1_anchor_block_hash=S.blake2b256(b"blk-1-300").hex(),
            l1_anchor_verified=True,
        )
        prop_honest_2 = FT.Proposal(
            l2_coord.group.context.network,
            VAULT_NFT,
            l2_coord.group.context.epoch,
            999,
            S.blake2b256(b"l2-parent-honest-next"),
            ra_base,
            rb_base,
            l2_coord.group.context.policy_digest,
            S.blake2b256(b"journal-999"),
            S.blake2b256(b"utx-999"),
            receipt_binding=binding_sh,
            profile=b"receipt",
        )
        tmp_j_sh = [FT.NonceJournal(":memory:") for _ in l2_shares]
        tmp_s_sh = [FT.Signer(s, j, identity_secret=300 + s.id) for s, j in zip(l2_shares, tmp_j_sh, strict=True)]
        tmp_c_sh = FT.Coordinator(tmp_s_sh)
        for j in tmp_j_sh:
            j.initialize_parent(prop_honest_2)
        sig_honest_2 = tmp_c_sh.sign_receipt(prop_honest_2, pair=(2, 3)).proof
        for j in tmp_j_sh:
            j.close()
        t_seq_honest.exts[2]["0"] = S.sigma_coll_byte(raw_sh[: off_a_sh + 131 + 66] + sig_honest_2)
        verify_case("pred_l2_equivocation.neg.two_honest_sequential_frost_receipts", t_seq_honest, negative=True)

        # 4. Receipt B signed for different issued_at / anchor height
        t_diff_ep = base_p4_tx(4, l2_epoch=1, seq_height=304)
        raw_ep = _decode_coll_byte(t_diff_ep.exts[2]["0"])
        pfx_len_ep = struct.unpack(">H", raw_ep[2:4])[0]
        off_a_ep = 4 + pfx_len_ep
        msg_diff_ts = raw_ep[4:off_a_ep].replace(b'"issued_at":', b'"issued_at":1') + rb_base.hex().encode() + b'"}'
        sig_ep2 = sign_byzantine_frost_receipt(l2_shares, l2_quorum_pk, msg_diff_ts, (2, 3), b"diff-ts")
        t_diff_ep.exts[2]["0"] = S.sigma_coll_byte(raw_ep[: off_a_ep + 131 + 66] + sig_ep2)
        verify_case("pred_l2_equivocation.neg.different_l2_epochs", t_diff_ep, negative=True)

        # 5. Receipt B signed for foreign vault_nft (replaces vault_nft inside sharedPrefix)
        t_diff_vnft = base_p4_tx(5, seq_height=305)
        raw_vn = _decode_coll_byte(t_diff_vnft.exts[2]["0"])
        vn_off, pfx_len_vn = struct.unpack(">HH", raw_vn[:4])
        off_a_vn = 4 + pfx_len_vn
        pfx_foreign = raw_vn[4:off_a_vn].replace(VAULT_NFT.hex().encode(), FOREIGN_NFT.hex().encode())
        sig_fnft_a = sign_byzantine_frost_receipt(l2_shares, l2_quorum_pk, pfx_foreign + ra_base.hex().encode() + b'"}', (1, 2), b"fa")
        sig_fnft_b = sign_byzantine_frost_receipt(l2_shares, l2_quorum_pk, pfx_foreign + rb_base.hex().encode() + b'"}', (2, 3), b"fb")
        t_diff_vnft.exts[2]["0"] = S.sigma_coll_byte(
            struct.pack(">HH", vn_off, len(pfx_foreign)) + pfx_foreign + ra_base.hex().encode() + sig_fnft_a + rb_base.hex().encode() + sig_fnft_b
        )
        verify_case("pred_l2_equivocation.neg.foreign_vault_receipt", t_diff_vnft, negative=True)

        # 6. Receipt signed under wrong schema prefix ("valun-tee-state-receipt/1:{")
        t_v1_schema = base_p4_tx(6, seq_height=306)
        raw_v1 = _decode_coll_byte(t_v1_schema.exts[2]["0"])
        vn_off_v1, pfx_len_v1 = struct.unpack(">HH", raw_v1[:4])
        off_a_v1 = 4 + pfx_len_v1
        pfx_v1 = b"valun-tee-state-receipt/1:{" + raw_v1[31:off_a_v1]
        sig_v1_a = sign_byzantine_frost_receipt(l2_shares, l2_quorum_pk, pfx_v1 + ra_base.hex().encode() + b'"}', (1, 2), b"v1a")
        sig_v1_b = sign_byzantine_frost_receipt(l2_shares, l2_quorum_pk, pfx_v1 + rb_base.hex().encode() + b'"}', (2, 3), b"v1b")
        t_v1_schema.exts[2]["0"] = S.sigma_coll_byte(
            struct.pack(">HH", vn_off_v1, len(pfx_v1)) + pfx_v1 + ra_base.hex().encode() + sig_v1_a + rb_base.hex().encode() + sig_v1_b
        )
        verify_case("pred_l2_equivocation.neg.wrong_receipt_schema_v1", t_v1_schema, negative=True)

        # 7. Forged signature on Receipt B
        t_forged_b = base_p4_tx(7)
        raw_fb = bytearray(_decode_coll_byte(t_forged_b.exts[2]["0"]))
        raw_fb[-1] ^= 0x01
        t_forged_b.exts[2]["0"] = S.sigma_coll_byte(bytes(raw_fb))
        verify_case("pred_l2_equivocation.neg.forged_second_receipt_sig", t_forged_b, negative=True)

        # 8. Rogue quorum signed Receipt B
        t_rogue_b = base_p4_tx(8, seq_height=308)
        raw_rg = _decode_coll_byte(t_rogue_b.exts[2]["0"])
        pfx_len_rg = struct.unpack(">H", raw_rg[2:4])[0]
        off_a_rg = 4 + pfx_len_rg
        msg_rg_b = raw_rg[4:off_a_rg] + rb_base.hex().encode() + b'"}'
        sig_rogue = sign_byzantine_frost_receipt(rogue_l2_shares, rogue_l2_coord.group.key, msg_rg_b, (1, 2), b"rogue")
        t_rogue_b.exts[2]["0"] = S.sigma_coll_byte(raw_rg[: off_a_rg + 131 + 66] + sig_rogue)
        verify_case("pred_l2_equivocation.neg.foreign_quorum_signature", t_rogue_b, negative=True)

        # 9. Truncated extension payload (1 byte short)
        t_trunc = base_p4_tx(9)
        raw_tr = _decode_coll_byte(t_trunc.exts[2]["0"])[:-1]
        t_trunc.exts[2]["0"] = S.sigma_coll_byte(raw_tr)
        verify_case("pred_l2_equivocation.neg.truncated_payload", t_trunc, negative=True)

        # 10. Identity 0x00*33 nonce in Receipt A signature
        t_id_sig_a = base_p4_tx(10)
        raw_ia = bytearray(_decode_coll_byte(t_id_sig_a.exts[2]["0"]))
        pfx_len_ia = struct.unpack(">H", raw_ia[2:4])[0]
        sig_a_off = 4 + pfx_len_ia + 66
        raw_ia[sig_a_off : sig_a_off + 33] = b"\x00" * 33
        t_id_sig_a.exts[2]["0"] = S.sigma_coll_byte(bytes(raw_ia))
        verify_case("pred_l2_equivocation.neg.identity_nonce_in_sig_a", t_id_sig_a, negative=True)

        # 11. Tampered R6 subject
        t_tamper_subj4 = base_p4_tx(11)
        t_tamper_subj4.ins[2]["additionalRegisters"]["R6"] = S.sigma_coll_byte(l2_quorum_pk + b"\xcc" * 40)
        verify_case("pred_l2_equivocation.neg.tampered_subject_hash", t_tamper_subj4, negative=True)

        # 12. JSON quote/brace injection inside rootHexB (`"` = 0x22 rejected by ASCII byte bounds!)
        t_json_inj = base_p4_tx(12)
        raw_inj = _decode_coll_byte(t_json_inj.exts[2]["0"])
        pfx_len_inj = struct.unpack(">H", raw_inj[2:4])[0]
        off_a_inj = 4 + pfx_len_inj
        evil_root = b'","x":"' + b"a" * (66 - 7)
        sig_inj = sign_byzantine_frost_receipt(l2_shares, l2_quorum_pk, raw_inj[4:off_a_inj] + evil_root + b'"}', (2, 3), b"inj")
        t_json_inj.exts[2]["0"] = S.sigma_coll_byte(raw_inj[: off_a_inj + 131] + evil_root + sig_inj)
        verify_case("pred_l2_equivocation.neg.json_quote_injection_in_root", t_json_inj, negative=True)

        # ------------------------------------------------------------------
        # 8. Stateful Wire Round-Trip & Signature Verification on `ergo-6.0.8.jar`
        # ------------------------------------------------------------------
        signed_results = S.sign_and_verify_ergo6(vm.tmp_dir, SCALA_DRIVER, sign_requests)
        version_str = vm.version

    ctrl = signed_results.pop("slot3.control.unsigned_claimant_rejected")
    assert ctrl == {
        "input": 1,
        "unsigned_rejected": True,
        "wrong_signer_rejected": True,
        "honest_control_verified": True,
    }, ctrl

    for label, sres in signed_results.items():
        row = cases[label]
        row["verification"] = sres
        assert sres["transaction_bytes"] <= sres["max_tx_bytes"], label
        assert sres["stateful_cost"] <= sres["max_tx_cost"], label

    pos_count = sum(1 for c in cases.values() if c["expected"] == "accept")
    neg_count = sum(1 for c in cases.values() if c["expected"] == "reject")

    contract_report: dict[str, Any] = {}
    for name, comp in compiled.items():
        entry = {"file": name, **comp}
        if name in measures:
            entry.update(measures[name])
        contract_report[name] = entry

    receipt = {
        "engine": f"ergo-{version_str} offline /script/executeWithContext + WarrantySigned statefulValidity",
        "jar_sha256": S.EXPECTED_JAR_SHA256,
        "module_table_160_hex": module_table_160.hex(),
        "frost_warrant_quorum_pk": warrant_quorum.group_pk.hex(),
        "frost_l2_quorum_pk": l2_quorum_pk.hex(),
        "contracts": contract_report,
        "cases_total": len(cases),
        "cases_passed": len(cases),
        "positive_cases": pos_count,
        "adversarial_rejections": neg_count,
        "unsigned_claimant_control": ctrl,
        "cases": list(cases.values()),
    }
    OUT_PROOFS.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    shutil.copyfile(OUT_PROOFS, PKG_DATA / OUT_PROOFS.name)
    print(
        f"WARRANTY_VM_PROOFS_OK: {len(cases)} total ({pos_count} positive, {neg_count} hostile) | "
        f"vault_box={measures['v20_microkernel_vault.es']['full_box_bytes']}B | "
        f"slot3_box={measures['v20_mod_predicate_claim.es']['full_box_bytes']}B | "
        f"preds={[measures[p]['full_box_bytes'] for p in ('pred_agent_mandate_breach.es','pred_btc_non_delivery.es','pred_unpaid_bill.es','pred_l2_equivocation.es')]}",
        flush=True,
    )
    return 0


def _read_vlq(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _unzigzag(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def _decode_coll_byte(hex_str: str) -> bytes:
    raw = bytes.fromhex(hex_str)
    assert raw[0] == 0x0E
    length, pos = _read_vlq(raw, 1)
    return raw[pos : pos + length]


def _decode_coll_long(hex_str: str) -> list[int]:
    raw = bytes.fromhex(hex_str)
    assert raw[0] == 0x11
    count, pos = _read_vlq(raw, 1)
    out: list[int] = []
    for _ in range(count):
        zz, pos = _read_vlq(raw, pos)
        out.append(_unzigzag(zz))
    return out


def _decode_coll_group_element(hex_str: str) -> list[bytes]:
    raw = bytes.fromhex(hex_str)
    assert raw[0] == 0x13
    count, pos = _read_vlq(raw, 1)
    out: list[bytes] = []
    for _ in range(count):
        out.append(raw[pos : pos + 33])
        pos += 33
    return out


if __name__ == "__main__":
    raise SystemExit(main())
