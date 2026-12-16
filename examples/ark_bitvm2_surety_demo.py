"""Zero-Dependency Bitcoin `Ark` 0-Conf VTXO & `BitVM2` Pre-Confirmation Surety Demo (`python -I`).

Demonstrates end-to-end:
  1. Happy Path (`99.9%`): Instant 0-conf `Ark` Out-of-Round (`arkoor`) VTXO merchant payment over
     live loopback HTTP backed by an `X-Valun-Warranty` header (`280` Base64URL chars / `298` wire
     header bytes) — `0` Ergo L1 transactions and `$0` L1 gas.
  2. Dispute Path (`0.1%`): Before Bitcoin L1 round confirmation, a rogue/colluding Ark ASP
     equivocates by double-signing a conflicting forfeit/spend transition on the exact same
     `(round_id, vtxo_slot_id32)`. The merchant watchtower automatically builds the stateless
     `pred_btc_l2_equivocation.es` (`949 B` worst-case box) + Swarm C `Sidecar Slot 3` slashing
     transaction and proves full wire `statelessValidity` + `ErgoInterpreter.verify` +
     `statefulValidity` on unmodified `ergo-6.0.8.jar` — ZERO oracle, ZERO committee, ZERO BTC fork.
  3. Bonus `BitVM2` Peg-Out Operator Assertion Equivocation (`protoMode = 2`): Same compact
     ErgoScript covenant slashes a BitVM2 operator double-signing conflicting peg-out state roots.
"""

from __future__ import annotations

import base64
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
from typing import Any
import urllib.error
import urllib.request

import argparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from valun_core import surety_kernel as F

CONTRACTS_DIR = ROOT / "contracts"
SCALA_DRIVER = CONTRACTS_DIR / "WarrantySigned.scala"

E = 10**9
PAD = F.PAD_NANOERG
MOD_VAL = F.MOD_VALUE_NANOERG
FLOOR = 2 * PAD
MATURITY = 1_944_000
DEMO_HEIGHT = MATURITY - 2_500


def b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64u_dec(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * ((4 - len(text) % 4) % 4))


class ArkMerchantGatewayState:
    def __init__(
        self,
        *,
        quorum_pk: bytes,
        vault_nft: bytes,
        merchant_pk: bytes,
        expected_pred_hash: bytes,
        subject82: bytes,
        expected_vtxo_dest32: bytes,
        expected_amount_nanoerg: int,
    ) -> None:
        self.quorum_pk = quorum_pk
        self.vault_nft = vault_nft
        self.merchant_pk = merchant_pk
        self.expected_pred_hash = expected_pred_hash
        self.subject82 = subject82
        self.expected_vtxo_dest32 = expected_vtxo_dest32
        self.expected_amount_nanoerg = expected_amount_nanoerg
        self.accepted_warrant: F.ValunBearerWarrant | None = None
        self.accepted_preconf105: bytes | None = None
        self.equivocation_pair210: bytes | None = None


def run_loopback_ark_0conf_checkout(
    state: ArkMerchantGatewayState,
    *,
    warrant_hdr: str,
    honest_vtxo_rec105: bytes,
) -> dict[str, Any]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            w_hdr = self.headers.get("X-Valun-Warranty")
            v_hdr = self.headers.get("X-Ark-Vtxo-Preconf")
            if not w_hdr or not v_hdr:
                body = json.dumps(
                    {
                        "error": "ark_surety_required",
                        "reason": "0-conf Ark VTXO requires X-Valun-Warranty ASP equivocation cover",
                        "vault_nft": state.vault_nft.hex(),
                        "price_nanoerg": state.expected_amount_nanoerg,
                    }
                ).encode("utf-8")
                self.send_response(402)
                self.send_header("WWW-Authenticate", 'Ark-VTXO-Surety realm="valun-ark-0conf"')
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            warrant = F.ValunBearerWarrant.from_http_header(w_hdr)
            if (
                not warrant.verify_offchain(
                    state.quorum_pk,
                    DEMO_HEIGHT,
                    expected_subject=state.subject82,
                    vault_maturity=MATURITY,
                )
                or warrant.vault_nft_id != state.vault_nft
                or warrant.claimant_pk != state.merchant_pk
                or warrant.predicate_hash != state.expected_pred_hash
                or warrant.payout_cap < state.expected_amount_nanoerg
            ):
                self.send_response(403)
                self.end_headers()
                return

            rec105 = b64u_dec(v_hdr)
            dest32, amt = F.verify_btc_l2_transition(
                rec105,
                vault_nft32=state.vault_nft,
                subject82=state.subject82,
            )
            if dest32 != state.expected_vtxo_dest32 or amt < state.expected_amount_nanoerg:
                self.send_response(403)
                self.end_headers()
                return

            state.accepted_warrant = warrant
            state.accepted_preconf105 = rec105
            body = json.dumps(
                {
                    "status": "ark_0conf_vtxo_accepted_instantly",
                    "ergo_l1_txs_on_happy_path": 0,
                    "btc_l1_confs_required": 0,
                    "covered_amount_nanoerg": amt,
                    "warrant_id": warrant.warrant_id.hex(),
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/ark/checkout"
    try:
        # Step 1: Unbacked 0-conf attempt -> HTTP 402
        req_unbacked = urllib.request.Request(url, data=b"{}", method="POST")
        try:
            urllib.request.urlopen(req_unbacked, timeout=5)
            raise RuntimeError("expected HTTP 402 without X-Valun-Warranty")
        except urllib.error.HTTPError as exc:
            if exc.code != 402:
                raise RuntimeError(f"expected HTTP 402, got {exc.code}") from exc
            challenge = json.loads(exc.read().decode("utf-8"))

        # Step 2: Warrant-backed 0-conf Ark VTXO pre-confirmation -> instant HTTP 200 OK (0 L1 TXs)
        req_backed = urllib.request.Request(
            url,
            data=b'{"order":"instant-sats-compute"}',
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Valun-Warranty": warrant_hdr,
                "X-Ark-Vtxo-Preconf": b64u_enc(honest_vtxo_rec105),
            },
        )
        with urllib.request.urlopen(req_backed, timeout=5) as resp:
            status_ok = resp.status
            accepted_body = json.loads(resp.read().decode("utf-8"))
        return {
            "challenge_402": challenge,
            "http_status": status_ok,
            "accepted_response": accepted_body,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bitcoin Ark 0-Conf VTXO & BitVM2 Equivocation Surety Demo")
    parser.add_argument("--ergo-jar", type=Path, default=None, help="Path to unmodified ergo-6.0.8.jar (or set ERGO_JAR)")
    parser.add_argument("--out", type=Path, default=None, help="Optional path to write JSON demo receipt")
    args = parser.parse_args(argv)
    ergo_jar = F.resolve_ergo_jar(args.ergo_jar)
    vault_nft = bytes.fromhex("41" * 32)
    bill_auth = bytes.fromhex("42" * 32)

    _cold_sk, cold_pk = F.frontier_keypair_from_seed(b"ark-demo-cold")
    _hot_sk, hot_pk = F.frontier_keypair_from_seed(b"ark-demo-hot")
    _treas_sk, treas_pk = F.frontier_keypair_from_seed(b"ark-demo-treasury")
    merchant_sk, merchant_pk = F.frontier_keypair_from_seed(b"ark-merchant-bob")
    asp_sk, asp_pk = F.frontier_keypair_from_seed(b"ark-service-provider-asp")
    bitvm_op_sk, bitvm_op_pk = F.frontier_keypair_from_seed(b"bitvm2-bridge-operator")

    warrant_quorum = F.FrostQuorum.run_dkg(b"ark-demo-warrant-quorum", vault_nft)

    with F.OfflineErgo6VM(api_port=19275, p2p_port=19276, ergo_jar=ergo_jar) as vm:
        assert vm.tmp_dir is not None
        # Load Swarm C's unmodified kernel & sidecar contracts read-only
        swarm_c_names = (
            "v20_microkernel_vault.es",
            "v20_mod_underwrite_quota.es",
            "v20_mod_freeze_option.es",
            "v20_pair_clear.es",
            "v20_mod_predicate_claim.es",
            "v20_prorata_liquidation_pool.es",
            "v20_dark_bill.es",
        )
        srcs: dict[str, str] = {}
        compiled: dict[str, dict[str, Any]] = {}
        for name in swarm_c_names:
            src = (CONTRACTS_DIR / name).read_text(encoding="utf-8")
            srcs[name] = src
            compiled[name] = vm.compile_script(src, tree_version=1)

        pred_name = "pred_btc_l2_equivocation.es"
        pred_src = (CONTRACTS_DIR / pred_name).read_text(encoding="utf-8")
        srcs[pred_name] = pred_src
        compiled[pred_name] = vm.compile_script(pred_src, tree_version=1)

        pred_tree_hex = compiled[pred_name]["ergo_tree_hex"]
        pred_tree_hash = bytes.fromhex(compiled[pred_name]["ergo_tree_blake2b256"])

        module_table_128 = (
            bytes.fromhex(compiled["v20_mod_underwrite_quota.es"]["ergo_tree_blake2b256"])
            + bytes.fromhex(compiled["v20_mod_freeze_option.es"]["ergo_tree_blake2b256"])
            + bytes.fromhex(compiled["v20_pair_clear.es"]["ergo_tree_blake2b256"])
            + bytes.fromhex(compiled["v20_mod_predicate_claim.es"]["ergo_tree_blake2b256"])
        )

        # ------------------------------------------------------------------
        # 1. Issue Off-Chain `X-Valun-Warranty` for Ark 0-Conf VTXO Payment
        # ------------------------------------------------------------------
        ark_round_id = 42_081
        vtxo_slot_id32 = F.sha256(b"btc-ark-round-txid-42081:vout0:leaf17")
        vtxo_price = 12 * E
        slash_cap = 15 * E

        ark_subject82 = F.pack_btc_l2_subject(
            operator_pk33=asp_pk,
            proto_mode=F.BTC_L2_MODE_ARK_VTXO,
            round_or_graph_id=ark_round_id,
            slot_id32=vtxo_slot_id32,
            slash_cap=slash_cap,
        )
        ark_warrant_id = F.compute_warrant_id(vault_nft, merchant_pk, ark_subject82)
        ark_warrant = F.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=vault_nft,
            warrant_id=ark_warrant_id,
            claimant_pk=merchant_pk,
            payout_cap=slash_cap,
            expiry_height=MATURITY - 200,
            predicate_hash=pred_tree_hash,
            pair=(1, 2),
        )
        warrant_hdr_val = ark_warrant.to_http_header()
        wire_header_line = f"X-Valun-Warranty: {warrant_hdr_val}"

        merchant_vtxo_dest32 = F.sha256(b"arkoor:vtxo:tapscript:merchant-bob:" + merchant_pk)
        claim_a, _sig_a, honest_rec105 = F.sign_btc_l2_transition(
            asp_sk,
            vault_nft32=vault_nft,
            subject82=ark_subject82,
            dest_or_state_hash32=merchant_vtxo_dest32,
            committed_amount=vtxo_price,
            aux_seed=b"arkoor-to-bob",
        )

        gw_state = ArkMerchantGatewayState(
            quorum_pk=warrant_quorum.group_pk,
            vault_nft=vault_nft,
            merchant_pk=merchant_pk,
            expected_pred_hash=pred_tree_hash,
            subject82=ark_subject82,
            expected_vtxo_dest32=merchant_vtxo_dest32,
            expected_amount_nanoerg=vtxo_price,
        )
        http_flow = run_loopback_ark_0conf_checkout(
            gw_state,
            warrant_hdr=warrant_hdr_val,
            honest_vtxo_rec105=honest_rec105,
        )
        assert http_flow["http_status"] == 200 and gw_state.accepted_preconf105 == honest_rec105

        # ------------------------------------------------------------------
        # 2. Rogue Ark ASP Equivocates on Same `(round_id, vtxo_slot_id32)`!
        # ------------------------------------------------------------------
        colluding_forfeit_dest32 = F.sha256(b"ark-forfeit:colluding-sender-alice-double-spend")
        claim_b, _sig_b, conflicting_rec105 = F.sign_btc_l2_transition(
            asp_sk,
            vault_nft32=vault_nft,
            subject82=ark_subject82,
            dest_or_state_hash32=colluding_forfeit_dest32,
            committed_amount=vtxo_price,
            aux_seed=b"ark-asp-equivocation",
        )
        assert claim_a != claim_b
        equiv_payload210 = honest_rec105 + conflicting_rec105

        # Build genesis Funded Reserve Lock (`250 ERG` above floor) & Sidecar Slot 3
        c_pt = F.encode_point(F.point_mul(73, F.G))
        vault_in = F.make_ergo_box(
            value=FLOOR + 250 * E,
            ergo_tree_hex=compiled["v20_microkernel_vault.es"]["ergo_tree_hex"],
            creation_height=DEMO_HEIGHT - 400,
            assets=[
                {"tokenId": vault_nft.hex(), "amount": 1},
                {"tokenId": bill_auth.hex(), "amount": 33},
            ],
            registers={
                "R4": F.sigma_coll_group_element([cold_pk, hot_pk, treas_pk]),
                "R5": F.sigma_coll_long([FLOOR, MATURITY, 0, DEMO_HEIGHT - 900, 0, 0]),
                "R6": F.sigma_group_element(c_pt),
                "R7": F.sigma_coll_byte(module_table_128),
                "R8": F.sigma_coll_byte(bytes.fromhex(compiled["v20_dark_bill.es"]["ergo_tree_blake2b256"])),
                "R9": F.sigma_coll_byte(bytes.fromhex(compiled["v20_prorata_liquidation_pool.es"]["ergo_tree_blake2b256"])),
            },
            tx_id_hex="10" * 32,
            index=0,
        )

        avl = F.ScorexBatchAVLProver(key_length=32, value_length_opt=1)
        slot3_in = F.make_ergo_box(
            value=MOD_VAL,
            ergo_tree_hex=compiled["v20_mod_predicate_claim.es"]["ergo_tree_hex"],
            creation_height=DEMO_HEIGHT - 400,
            assets=[{"tokenId": bill_auth.hex(), "amount": 1}],
            registers={
                "R4": F.sigma_coll_byte(vault_nft),
                "R5": F.sigma_avl_tree(avl.digest(), tree_flags=0x01, key_length=32, value_length_opt=1),
                "R6": F.sigma_coll_long([0, 0, 50 * E]),
                "R7": F.sigma_group_element(warrant_quorum.group_pk),
            },
            tx_id_hex="20" * 32,
            index=1,
        )

        def build_and_prove_slash_tx(
            label: str,
            *,
            cur_vault: dict[str, Any],
            cur_slot3: dict[str, Any],
            cur_avl: F.ScorexBatchAVLProver,
            warrant: F.ValunBearerWarrant,
            subject82: bytes,
            raw210: bytes,
            payout: int,
            height: int,
        ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
            pred_box = F.make_ergo_box(
                value=2 * PAD,
                ergo_tree_hex=pred_tree_hex,
                creation_height=height,
                assets=[],
                registers={
                    "R4": F.sigma_coll_byte(warrant.warrant_id),
                    "R5": F.sigma_coll_byte(vault_nft),
                    "R6": F.sigma_coll_byte(subject82),
                    "R7": F.sigma_long(payout),
                },
                tx_id_hex=F.sha256(label.encode("ascii")).hex(),
                index=2,
            )
            cur_avl.insert(warrant.warrant_id, b"\x01")
            avl_proof = cur_avl.generate_proof()
            next_digest = cur_avl.digest()

            st_vals = F.decode_sigma_coll_long(cur_slot3["additionalRegisters"]["R6"])
            eff_paid = 0 if (st_vals[1] == 0 or height >= st_vals[0] + 720) else st_vals[1]

            vault_ext = {"0": F.sigma_byte(3)}
            slot3_ext = {
                "0": F.sigma_byte(3),
                "1": F.sigma_coll_byte(warrant.to_extension_bytes()),
                "2": F.sigma_coll_byte(avl_proof),
                "3": F.sigma_long(payout),
            }
            pred_ext = {"0": F.sigma_coll_byte(raw210)}
            exts = [vault_ext, slot3_ext, pred_ext]

            cand_outs = [
                F.make_ergo_box(
                    value=cur_vault["value"] - payout,
                    ergo_tree_hex=cur_vault["ergoTree"],
                    creation_height=height,
                    assets=deepcopy(cur_vault["assets"]),
                    registers=deepcopy(cur_vault["additionalRegisters"]),
                ),
                F.make_ergo_box(
                    value=MOD_VAL,
                    ergo_tree_hex=cur_slot3["ergoTree"],
                    creation_height=height,
                    assets=deepcopy(cur_slot3["assets"]),
                    registers={
                        "R4": cur_slot3["additionalRegisters"]["R4"],
                        "R5": F.sigma_avl_tree(next_digest, tree_flags=0x01, key_length=32, value_length_opt=1),
                        "R6": F.sigma_coll_long([height, eff_paid + payout, st_vals[2]]),
                        "R7": cur_slot3["additionalRegisters"]["R7"],
                    },
                ),
                F.make_ergo_box(
                    value=payout + pred_box["value"] - PAD,
                    ergo_tree_hex=F.p2pk_ergo_tree_hex(warrant.claimant_pk),
                    creation_height=height,
                ),
                F.make_ergo_box(
                    value=PAD,
                    ergo_tree_hex=F.ERGO_MINER_FEE_TREE_HEX,
                    creation_height=height,
                ),
            ]
            ins = [cur_vault, cur_slot3, pred_box]
            unsigned_tx = {
                "inputs": [{"boxId": b["boxId"], "extension": e} for b, e in zip(ins, exts, strict=True)],
                "dataInputs": [],
                "outputs": cand_outs,
            }
            tid = F.compute_tx_id(unsigned_tx)
            outs = [
                F.make_ergo_box(
                    value=o["value"],
                    ergo_tree_hex=o["ergoTree"],
                    creation_height=height,
                    assets=o["assets"],
                    registers=o["additionalRegisters"],
                    tx_id_hex=tid,
                    index=idx,
                )
                for idx, o in enumerate(cand_outs)
            ]

            for idx, (b, script_name) in enumerate(
                (
                    (ins[0], "v20_microkernel_vault.es"),
                    (ins[1], "v20_mod_predicate_claim.es"),
                    (ins[2], pred_name),
                )
            ):
                ctx_i = F.make_ergo_like_context(
                    height=height,
                    boxes_to_spend=ins,
                    outputs=outs,
                    self_index=idx,
                    extensions=exts,
                    tx_id=tid,
                )
                res_i = vm.execute_with_context(srcs[script_name], ctx_i, tree_version=1)
                expected_reduction = (
                    {"op": -51, "h": warrant.claimant_pk.hex()}
                    if idx == 1
                    else {"op": -45, "condition": True}
                )
                if res_i.get("value") != expected_reduction:
                    raise RuntimeError(f"{label} input {idx} ({script_name}) failed: {res_i}")

            ctx0 = F.make_ergo_like_context(
                height=height,
                boxes_to_spend=ins,
                outputs=outs,
                self_index=0,
                extensions=exts,
                tx_id=tid,
            )
            return (
                {
                    "tx_id": tid,
                    "pred_box_bytes": F.box_byte_size(pred_box),
                    "request": {
                        "context": ctx0,
                        "keys": [[], [format(merchant_sk, "x")], []],
                    },
                },
                outs[0],
                outs[1],
            )

        ark_tx_meta, vault_after_ark, slot3_after_ark = build_and_prove_slash_tx(
            "ark.asp.vtxo.equivocation.slash",
            cur_vault=vault_in,
            cur_slot3=slot3_in,
            cur_avl=avl,
            warrant=ark_warrant,
            subject82=ark_subject82,
            raw210=equiv_payload210,
            payout=vtxo_price,
            height=DEMO_HEIGHT,
        )

        # ------------------------------------------------------------------
        # 3. Bonus: `BitVM2` Peg-Out Assertion Equivocation (`protoMode = 2`)
        # ------------------------------------------------------------------
        bitvm_graph_id = 9_001
        bitvm_slot32 = F.sha256(b"bitvm2:pegout-graph-9001:assert-chunk-04")
        bitvm_bond = 20 * E
        bitvm_subject82 = F.pack_btc_l2_subject(
            operator_pk33=bitvm_op_pk,
            proto_mode=F.BTC_L2_MODE_BITVM2_ASSERT,
            round_or_graph_id=bitvm_graph_id,
            slot_id32=bitvm_slot32,
            slash_cap=bitvm_bond,
        )
        bitvm_wid = F.compute_warrant_id(vault_nft, merchant_pk, bitvm_subject82)
        bitvm_warrant = F.ValunBearerWarrant.issue(
            warrant_quorum,
            vault_nft_id=vault_nft,
            warrant_id=bitvm_wid,
            claimant_pk=merchant_pk,
            payout_cap=bitvm_bond,
            expiry_height=MATURITY - 200,
            predicate_hash=pred_tree_hash,
            pair=(2, 3),
        )
        _, _, b_rec_a = F.sign_btc_l2_transition(
            bitvm_op_sk,
            vault_nft32=vault_nft,
            subject82=bitvm_subject82,
            dest_or_state_hash32=F.sha256(b"bitvm2-trace-root-honest"),
            committed_amount=bitvm_bond,
            aux_seed=b"bitvm-a",
        )
        _, _, b_rec_b = F.sign_btc_l2_transition(
            bitvm_op_sk,
            vault_nft32=vault_nft,
            subject82=bitvm_subject82,
            dest_or_state_hash32=F.sha256(b"bitvm2-trace-root-forged"),
            committed_amount=bitvm_bond,
            aux_seed=b"bitvm-b",
        )
        bitvm_tx_meta, _, _ = build_and_prove_slash_tx(
            "bitvm2.operator.assertion.equivocation.slash",
            cur_vault=vault_after_ark,
            cur_slot3=slot3_after_ark,
            cur_avl=avl,
            warrant=bitvm_warrant,
            subject82=bitvm_subject82,
            raw210=b_rec_a + b_rec_b,
            payout=bitvm_bond,
            height=DEMO_HEIGHT + 1,
        )

        signed_verdicts = F.sign_and_verify_ergo6(
            vm.tmp_dir,
            SCALA_DRIVER,
            {
                "ark_slash": ark_tx_meta["request"],
                "bitvm2_slash": bitvm_tx_meta["request"],
            },
            ergo_jar=ergo_jar,
        )

    ark_ver = signed_verdicts["ark_slash"]
    bitvm_ver = signed_verdicts["bitvm2_slash"]

    receipt = {
        "demo": "Bitcoin Ark 0-Conf VTXO + BitVM2 Pre-Confirmation Equivocation Surety on Unmodified Sidecar Slot 3",
        "zero_external_dependencies": True,
        "happy_path_l1_txs": 0,
        "happy_path_l1_gas_nanoerg": 0,
        "merchant_0conf_vtxo_accepted": True,
        "warrant_extension_bytes": len(ark_warrant.to_extension_bytes()),
        "x_valun_warranty_value_chars": len(warrant_hdr_val),
        "x_valun_warranty_header_bytes": len(wire_header_line.encode("ascii")),
        "ark_vtxo_preconf_binary_bytes": len(honest_rec105),
        "http_checkout_trace": http_flow,
        "ark_asp_equivocation_l1_slash": {
            "ergo6_vm_verified": True,
            "jar_sha256": F.EXPECTED_JAR_SHA256,
            "round_id": ark_round_id,
            "vtxo_slot_id32_hex": vtxo_slot_id32.hex(),
            "claim_a_hex": claim_a.hex(),
            "claim_b_hex": claim_b.hex(),
            "slashed_payout_nanoerg": vtxo_price,
            "tx_id": ark_tx_meta["tx_id"],
            "pred_ergo_tree_bytes": compiled[pred_name]["ergo_tree_bytes"],
            "pred_box_bytes": ark_tx_meta["pred_box_bytes"],
            "tx_bytes": ark_ver["transaction_bytes"],
            "stateful_cost": ark_ver["stateful_cost"],
            "max_tx_cost": ark_ver["max_tx_cost"],
        },
        "bitvm2_operator_equivocation_l1_slash": {
            "ergo6_vm_verified": True,
            "graph_instance_id": bitvm_graph_id,
            "assertion_slot32_hex": bitvm_slot32.hex(),
            "slashed_payout_nanoerg": bitvm_bond,
            "tx_id": bitvm_tx_meta["tx_id"],
            "pred_box_bytes": bitvm_tx_meta["pred_box_bytes"],
            "tx_bytes": bitvm_ver["transaction_bytes"],
            "stateful_cost": bitvm_ver["stateful_cost"],
            "max_tx_cost": bitvm_ver["max_tx_cost"],
        },
    }
    if args.out is not None:
        args.out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(
        f"[ARK-BITVM2-DEMO] happy_path_l1_txs=0 | X-Valun-Warranty={receipt['x_valun_warranty_header_bytes']}B | "
        f"Ark slash tx={ark_ver['transaction_bytes']}B cost={ark_ver['stateful_cost']} | "
        f"BitVM2 slash tx={bitvm_ver['transaction_bytes']}B cost={bitvm_ver['stateful_cost']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
